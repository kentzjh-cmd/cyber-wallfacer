# 沙箱环境迭代计划（轻量优先 · 覆盖设计与验证需求）

> **历史基线归档**：本文保留 `v0.5.0` 沙箱规划基线（2026-12-04），历史盘点数据保持原样未改动。
> 目标：用**最少的容器与零新增第三方依赖**，为 Cyber Wallfacer 的「设计验证」与「运行时验证」提供可复现、可进 CI、结论强度可判读的沙箱体系。
> 定位：本文是沙箱方向的**专项迭代计划**；与 [docs/ITERATION_PLAN.md](ITERATION_PLAN.md) §4.2（M3-B `SB-1`..`SB-6`）为**收敛替代关系**（映射见 §9），不重复立项。
> **真实实验对接**：轻量层不是「平行世界」，§11 逐条列出项目完成后实弹验收（Juice Shop + SafeLine CE + Wazuh）的需求与缺口，并把它们落位到 S1/S2/S4/S5。
> 事实基线：`main` 当前树实测（2026-12-04）；本机 `docker 29.10.1` 可用、无 QEMU、8C / 31GB。

---

## 1. 轻量预算（硬约束，先于一切设计）

| 预算项 | 上限 | 说明 |
| --- | --- | --- |
| 新增 Python 第三方依赖 | **0** | 保持核心路径纯 stdlib（`tests/test_architecture_guard.py` 机械校验） |
| CI 必跑层级 | **L0 + L1** | CI 不得依赖 Docker；L2 仅作可选冒烟，无 docker 必须 skip 而非红 |
| L2 容器数 | **≤ 3**（waf / target / canary） | DB 合并进 target（SQLite），不设独立 db service |
| L2 资源 | 内存 **≤ 512MB**、`up → healthy` **≤ 90s** | 超出即视为设计失败，必须减组件而不是加机器 |
| 镜像 | 全部 **pin tag + digest**，禁 `latest` | 复用现有 `owasp/modsecurity-crs:nginx` / `python:3.12-alpine` 口径 |
| 网络 | `internal: true`，发布端口仅 `127.0.0.1` | 沿用现有生成器语义，不放开 |
| 单 PR 规模 | **≤ 400 行** | 沿用 M2 精准重构纪律 |
| 靶场模板 | **不新增** | `lab/` 冻结；沙箱只**消费**既有模板与渲染能力 |
| 探针契约 | **唯一**：`LiveProbeProfile` | L1/L2/L3 一律复用既有 profile 语义（`blocked_status` / `block_markers` / `event_id_pattern` / `sink` / `waf_host_header`），**禁止另立第二套契约** |

---

## 2. 现状盘点（实测事实）

> 该表是本计划的**起始盘点**（`S0`–`S5` 收敛前实测）。各行逐字保留，以便计划的动机始终可审计；
> **当前**状态记录在 §2.1。

| 事实 | 位置 | 影响 |
| --- | --- | --- |
| `LocalRuleSandbox` 仅支持 `WAF_BYPASS` / `INITIAL_ACCESS`，其余阶段一律 `INCONCLUSIVE` | `src/wallfacer/sandbox/local.py:189-191`、`local.py:322-347` | P1/P2 门（横向、EDR、基线、持久化）**没有任何沙箱实证路径** |
| `LocalRuleSandbox` 用图谱里的 `WAF_POLICY/WAF_RULE` 属性做**字符串/变换集匹配**，无真实 HTTP | `local.py:394-556` | 结论是「规则语义模拟」，不能声明真实 WAF 有效性 |
| `verify_gate()` 无条件写 `VerificationLevel.SANDBOX_CONFIRMED` | `local.py:204-216` | 模拟结论与真实重放**在证据强度上不可区分**（当前最大口径风险） |
| `generate_sandbox_compose()` **只返回 YAML 字符串，无执行器** | `local.py:143-183` | 「双容器隔离沙箱」目前是纸面能力 |
| canary 容器是 `python -m http.server`，**无 169.254 语义、无 canary 凭证** | `local.py:173-179` | SSRF→凭证可达性无法实证，只能静态推断 |
| 生成器无 healthcheck / 无资源限制 / 镜像未 pin digest / target 用 `build: ../repos` | `local.py:150-172` | 不可复现、不可判定就绪、不可控资源 |
| `factory` 只认 `local_rule` 与 `live`，其它直接 `ValueError`；**无 `sandbox_backend` 遥测、无降级路径** | `sandbox/factory.py:29-53`（全仓 grep `sandbox_backend` = 0 命中） | 环境缺失时无法优雅降级，只能失败 |
| `LiveHttpSandbox` 强依赖静态 `probe.json`，未命中即 `INCONCLUSIVE / no_probe_match` | `sandbox/live.py:765-880` | 与 S3-5「参数化探针合成」直接冲突 |
| eval 已有**进程内 loopback 靶桩**（`/waf/*` + `/direct/*`）驱动 `live_http` 用例 | `scripts/run_eval.py:33-120` | L1 的现成范式，**不需要新发明** |
| 代码体量：`sandbox/` 1,731 LOC vs `lab/` 2,478 LOC | `wc -l` 实测 | 沙箱应向 `sandbox/` 收敛，不再往 `lab/` 加码 |
| 沙箱相关测试仅 7 个文件 33 处引用，无 compose/执行器测试 | `tests/` grep | L2 落地时需同步补测 |

### 2.1 `S0`–`S5` 收敛后的当前状态

在 `main` @ `v0.5.0`（`a9c3767`）上实测：

| 上表行 | 当前状态 | 证据 |
| --- | --- | --- |
| `verify_gate()` 写 `SANDBOX_CONFIRMED` | **已修复。** 非实证档（L0 `rule`、L1 `twin`）**禁止**产出 `SANDBOX_CONFIRMED`，该门控降级为 `STATIC_ANALYSIS` | `sandbox/local.py:225-227`、`models.py:162` 的 `SandboxTier.confirms_empirically` |
| `factory` 只认 `local_rule` / `live` | **已修复。** 工厂现在可解析 `local_rule`、`live` **以及 `twin`**（L1 进程内契约靶标） | `sandbox/factory.py:198-315` |
| 无 `sandbox_backend` 遥测 | **已修复。** `sandbox_backend` 已记入遥测并由 CLI 渲染 | `cli/render.py:220`、`cli/commands/run.py:94` |
| `LiveHttpSandbox` 强依赖静态 `probe.json` | **已修复。** 受控、非破坏性的探针合成（`synthesize_live_probe`）从 `VerificationContext` + `ExploitHypothesis` 实例化请求，回放记录 `probe_synthesized` | `sandbox/probe_synthesis.py:440`、`sandbox/live.py:1191` |
| 实时路径无载荷溯源 | **已修复。** 实时路径通过共享的 `sandbox/payload.py` 辅助函数打上 `canonical_payload_match` 标记 | `sandbox/live.py:1313-1325` |
| `LocalRuleSandbox` 仅支持 2 个阶段 | **L0 层面按设计仍然如此。** P1/P2 门控证据现来自运行时 EDR 观测路径（`sandbox/edr_observer.py`）与实弹靶场，而非本地规则匹配器 | `sandbox/local.py:197-199` |
| `generate_sandbox_compose()` 无执行器 | **仍然如此。** L2 `compose-lite` 执行器保持**冻结**；本地 L3 实弹靶场 + L1 Twin 沙箱优先 | [docs/TASKS.md](TASKS.md) §1（M3-B `L2 Frozen`） |
| `sandbox/` 与 `lab/` 代码体量 | **已反转。** `sandbox/` 现为 **6 499 LOC**，`lab/` 为 **3 142 LOC** | `wc -l` 实测 |
| 沙箱测试覆盖 | **已扩展。** L1 twin 沙箱、EDR 平面与探针合成路径各有专属测试套件 | `tests/test_sandbox_twin.py`、`tests/test_sandbox_tier_telemetry.py`、`tests/test_dynamic_probe_synthesis.py` |

---

## 3. 验证需求 × 最小真实度（覆盖矩阵）

「最小真实度」= 得出**可写进证据链的结论**所需的最低层级；低于该层必须留 `UNKNOWN` / `INCONCLUSIVE`，**禁止用模拟结果冒充**。

| # | 验证需求 | 判定对象 | 最小真实度 | 轻量载体 | 现状 |
| --- | --- | --- | --- | --- | --- |
| V1 | WAF 门（P3 `gate-p3-waf`）**真实**拦截有效性 | 真实 WAF 引擎 | **L2** | 单 `waf` 容器 + 真实 audit log | ❌ 仅 L0 模拟 |
| V2 | 解析器差异 / 编码绕过（unicode、url、double-url） | 真实 WAF transforms | **L2** | 同上 | ⚠️ L0 近似（`local.py:504-535`），结论需降级 |
| V3 | Sink 是否**真实**触发 | 真实 target | **L2** | 单 `target` 容器 | ❌ 无 |
| V4 | 路由改写 / Method / 参数位 / 鉴权 / 配置漂移 | 运行时快照 | **L2**（provisioning 产出） | `runtime-config.json` → 现有 `collectors/nginx.py` 离线管道 | ❌ 仅离线快照 |
| V5 | 系统漏洞基线（P2 baseline 门） | 镜像/包清单 | **L0 fixture**（CI）+ 手动 trivy（非 CI） | 预计算 `baseline.json` | ⚠️ 离线快照，无实测 |
| V6 | EDR 静默（P1 `EDR_EVASION`） | 控制面策略 + 告警窗口 | **L1-Mock**（设计验证）+ 手动 wazuh（验收） | 纯 stdlib `MockEdrControlPlane` | ❌ 仅静态快照推断 |
| V7 | 横向移动 / 影响可达性（P1） | canary 凭证可达 | **L2** canary + 图谱爆炸半径 | 真 169.254 语义 canary | ❌ canary 无语义 |
| V8 | 闭环证明（proof-of-closure） | 同层重放 | 与原判定**同层** | L0 overlay / L1 契约补丁 / L2 虚拟补丁挂载 | ⚠️ 仅 L0 overlay |
| V9 | 回归评测（eval 硬指标） | 确定性 + 速度 | **L0 + L1** | 进程内 loopback | ✅ 已有（20/20） |
| V10 | 探针合成 / Pre-flight 拦截（S3-4、S3-5） | 契约一致性 | **L1** | 声明式 target 契约 | ❌ 无载体 |

**结论**：真正需要「真实」的只有 V1–V4、V7（全部落在 P3 入口层 + P1 canary），而 **P1/P2 的设计验证（V6、V10）与全部回归（V9）都可以在零容器下完成**——这就是「小而轻」的切分依据。

**同构前提**：上表所有「轻量载体」必须消费**同一份探针契约**。现有 `LiveProbeProfile`（`sandbox/live.py:187-250`、加载见 `live.py:309-352`）已经是后端无关的声明式结构——`blocked_status` / `block_markers` / `event_id_pattern` / `sink{type,path,value}` / `waf_host_header` 全部由 profile 声明，实弹 profile 见 `examples/juice-shop-lab/probes/juice-shop.probes.json`。因此 L1 twin 与 L2 compose **直接复用该 profile**，只替换「WAF 与 target 由谁实现」，不替换判定语义。这是轻量层结论能外推到真实实验的**唯一机制**，也是 S1-7 / S2-5 的由来。

---

## 4. 分层架构（三档 + 一档冻结）

```text
L0  rule    纯进程内确定性规则模拟（现状 LocalRuleSandbox）      0 容器  0 依赖  CI 必跑
L1  twin    进程内 loopback「契约靶标」+ 规则快照 WAF 垫片        0 容器  0 依赖  CI 必跑   ← 新增，主力
L2  compose 真实 waf + target + canary（≤3 容器，internal 网络）  3 容器  0 依赖  可选冒烟   ← 新增执行器
L3  lab     KVM / SafeLine / Wazuh / Neo4j 全栈靶场               重      —      手动冻结（现状）
```

各层**允许的结论强度**（写进 `Evidence.source` 与 `runtime_artifacts.sandbox_tier`，机器可判读）：

| 层 | 可证明 | **不可**证明 |
| --- | --- | --- |
| L0 `rule` | 我方判定逻辑、overlay 语义、状态机与证据管道正确 | 真实 WAF 是否拦截、真实 sink 是否触发 |
| L1 `twin` | 探针合成 / Pre-flight / 上下文编译 / 编排 FSM 与真实契约一致；回归确定性 | 同上（契约由人声明，非被测系统实测） |
| L2 `compose` | 真实 WAF 拦截、真实 sink 触发、真实路由改写与漂移、canary 凭证可达 | 生产等价性（仍是克隆/副本环境） |
| L3 `lab` | 人工验收与全栈联调 | — |

**关键设计判断**：L1 的价值**不是**「模拟靶机」，而是给 S3-2 / S3-4 / S3-5（上下文编译、Pre-flight、参数化探针）提供一个**零 Docker、确定性、可断言**的被测对象，并成为 eval 的新底座。它同时把「跑一次真容器」从日常开发动作降级为**发布前冒烟**。

---

## 5. 迭代计划（S0 → S5，合计 ≈ 12.5 人日）

> 通用门禁（每个 PR）：`make check` 全绿；链路级 eval **零退化**；`mypy --strict` 0 error；Ruff 含 `S` 干净；核心包覆盖率棘轮不降；无新增第三方依赖；`git status` 无 `.env.local`；**不得改变 `LiveHttpSandbox` 现有行为与 `tests/test_live_collectors_and_sandbox.py` 契约**（真实实验路径零回归）。

### S0 — 口径统一与冻结边界（1d，先做，零新基建） — `✅ Done`

| ID | 任务 | 文件 | 验收 |
| --- | --- | --- | --- |
| S0-1 | 沙箱层级标签：新增 `SandboxTier`（`rule`/`twin`/`compose`/`lab`），写入 `Evidence.source` 前缀与 `ExecutionObservation.runtime_artifacts["sandbox_tier"]` | `models.py`、`sandbox/{local,live}.py` | 现有 20 用例 eval **零 delta**；所有沙箱产出可判读层级 |
| S0-2 | `sandbox_backend` 遥测落盘（`rule`/`live`/`downgraded`） | `sandbox/factory.py`、`workspace/runs.py` | `--save-run` JSON 含该字段 |
| S0-3 | 结论强度护栏**分两步**落：S0 只加标签不改判定；语义收紧（tier ≠ `compose`/`live` 时禁止 `SANDBOX_CONFIRMED`）留到 S5，并同步刷新 eval 基线 | `sandbox/local.py:204-216`、`docs/BENCHMARK.md` | S0 阶段 eval 零退化；收紧方案在 S5 前不落地 |
| S0-4 | 沙箱契约文档化：把 §3 覆盖矩阵与 §4 结论强度表写进 `docs/ARCHITECTURE.md` §6 | `docs/ARCHITECTURE.md` | 文档与代码标签一致 |

> 为什么先做 S0：现在 `LocalRuleSandbox` 会写 `SANDBOX_CONFIRMED`（`local.py:204-216`），在扩层之前先把「谁说的话」标清楚，否则层越多，口径越糊。

### S1 — L1 契约靶标（twin，3d，本计划主力） — `✅ Done`

| ID | 任务 | 文件 | 验收 |
| --- | --- | --- | --- |
| S1-1 | 声明式 target 契约 schema（routes / method / 参数载体 / 鉴权前提 / sink 判据 / 改写规则），纯 stdlib 校验，精确报错路径 | 新增 `src/wallfacer/sandbox/twin/contract.py` | 契约错误定位到字段路径；非法契约拒绝启动 |
| S1-2 | 进程内 loopback twin server（复用 `scripts/run_eval.py:33-120` 范式）：按契约应答，sink 判据用**无害 canary 标记**而非真实利用 | `sandbox/twin/server.py` | 单进程、随机端口、`127.0.0.1` only、确定性应答 |
| S1-3 | WAF 垫片：消费**真实规则快照**（图谱 `WAF_RULE` 或 `SecRule` 文本），输出 `matched_rule_ids` + 伪 `event_id`；证据 source 强制 `twin-*` | `sandbox/twin/waf_shim.py` | 规则快照变更即改变 twin 判定（可测）；**不得**产出 `SANDBOX_CONFIRMED` |
| S1-4 | `TwinSandbox` 实现 `VerificationSandbox` 协议（`verify_gate` / `replay_chain` / `replay_task` / `verify_closure`），`SUPPORTED_STAGES` 按契约声明 | `sandbox/twin/sandbox.py`、`sandbox/factory.py` | 与 L0/L2 同契约；未声明阶段返回 `INCONCLUSIVE` |
| S1-5 | eval 接入：新增 twin 用例族（探针合成、Pre-flight 拦截、漂移/改写），保持 20 旧用例零退化 | `benchmarks/eval/`、`scripts/run_eval.py` | `make eval` 全绿；无 docker 环境下 100% 可跑 |
| S1-6 | 单测：契约校验、twin 应答、垫片规则命中、层级标签、越权/非 loopback 拒绝 | `tests/test_sandbox_twin.py` | 新增单测覆盖 L1 全部分支 |
| **S1-7** | **探针契约唯一化**：twin 直接消费既有 `LiveProbeProfile`，不新增第二套 schema；twin 的 target 契约只补 profile 未表达的部分（路由表 / 鉴权前提 / 改写），并保持 `sink` 判据形状一致 | `sandbox/twin/*`、`sandbox/live.py:187-250` | `examples/juice-shop-lab/probes/juice-shop.probes.json` **原样**驱动 twin；同一 profile 在 `twin` 与 `live` 下判定语义一致，差异仅在 `sandbox_tier` 与证据 source |

**S1 出口**：零 Docker 即可端到端跑通「契约 → 探针 → 判定 → 证据 → 闭环」；S3-4/S3-5 拥有可断言被测对象。

### S2 — L2 compose-lite 执行器（3d） — `❄️ Frozen`（仅可插拔 WAF 判据 `S2-5` 落地；compose-lite 执行器已冻结，改由本地 L3 实弹靶场 + L1 Twin 承担）

| ID | 任务 | 文件 | 验收 |
| --- | --- | --- | --- |
| S2-1 | 生成器硬化：镜像 pin digest、healthcheck、`mem_limit` / `cpus`、只读挂载、target 改为**预构建镜像或固定 context**（去掉裸 `build: ../repos`）、canary 换成真 169.254 语义 + 固定 canary 凭证 | `sandbox/local.py:143-183` | 渲染结果单测覆盖：禁 `latest`、禁外网、禁写挂载、canary 响应含凭证字段 |
| S2-2 | factory 新增 `kind: compose`：`up → health → replay → down` 生命周期，`subprocess` **显式参数列表**（禁 shell 拼接），超时与失败清理 | `sandbox/factory.py`、新增 `sandbox/compose.py` | 失败/超时后无残留容器与网络（单测 + 手动各一次） |
| S2-3 | 优雅降级：docker 不可用 / 超时 / 健康检查失败 → 降级 L0 并记 `sandbox_backend=downgraded`，结论 **`INCONCLUSIVE`**（禁止假成功） | `sandbox/factory.py` | 负向单测：mock docker 缺失时不得产出 `BLOCKED`/`TRIGGERED` |
| S2-4 | `wallfacer sandbox up/down/status` 薄 CLI（仅生命周期，不含业务逻辑） | `cli/commands/` | 端口仅 `127.0.0.1`；`status` 输出健康与层级 |
| **S2-5** | **WAF 后端可插拔**：L2 的拦截判据完全由 profile 驱动（`blocked_status` / `block_markers` / `event_id_pattern`），不硬编码 CRS；`matched_rule_ids` 归一为后端无关语义（CRS `rule_id` 与 SafeLine 派生 id `safeline-global-*` / `safeline-event-*` 走同一字段） | `sandbox/compose.py`、`sandbox/live.py:534-556`、`collectors/live/safeline.py:124-157,526-545` | 单测：同一 profile 在「CRS 判据」与「SafeLine 判据」两套参数下结论可切换，且**无需起 SafeLine**；L2 结论可标注后端来源 |

**S2 出口**：一条命令起停 ≤3 容器 / ≤512MB / ≤90s；无 docker 时自动降级且不产生假结论。

### S3 — 沙箱内快照生产者（2d） — `❄️ Frozen`（已被运行时 EDR 观测路径与实弹靶场实测取代）

| ID | 任务 | 文件 | 验收 |
| --- | --- | --- | --- |
| S3-1 | provisioning 产出 `runtime-config.json`（真实路由 / nginx 改写 / Method / 鉴权 / env 快照），挂到 `sandbox/artifacts/` | `sandbox/` provisioning | **零新判定代码**：原样喂现有 `collectors/nginx.py` 离线管道进图谱 |
| S3-2 | 基线快照：CI 用**预计算 fixture**；手动 profile 可选跑 trivy 产 `baseline.json`（不进 CI、不新增依赖） | `sandbox/`、`templates/` | `collectors/baseline.py` 无改动消费 |
| S3-3 | 配置漂移门消费沙箱实测快照（静态审计 vs 运行时） | `deduction/engine.py` | 漂移用例在 eval 中可复现；缺快照时保持原降级路径 |

### S4 — EDR 静默实测（2d，纯 stdlib） — `✅ Done`

| ID | 任务 | 文件 | 验收 |
| --- | --- | --- | --- |
| S4-1 | `MockEdrControlPlane`：agent 注册 / 心跳（`online`/`offline`）/ 策略分发（`block`/`detect_only`）/ 告警查询，**零第三方依赖** | 新增 `sandbox/edr_plane.py` | 与 `EdrCollector` **同一只读快照契约**；策略切换即时生效 |
| S4-2 | 目标侧 agent 桩（心跳 + 按策略上报告警） | `sandbox/` provisioning | 心跳/策略/告警三面单测 |
| S4-3 | `SUPPORTED_STAGES` 扩展 `EDR_EVASION` + `observe_edr(chain, window)`；sink 触发 + 窗口内无告警 → `edr_silent_observed` 证据；仅 `detect_only` 告警 → 「可见不可阻断」证据 | `sandbox/{__init__,local,live}.py`、`deduction/engine.py` | `gate-p1-edr` 可选消费实测证据，**保留静态快照推断为降级路径**；无证据不得写结论（`enforce_verdict_evidence` 不变） |
| **S4-4** | **Mock ↔ Wazuh 字段级对齐**：Mock 平面快照必须产出 `collectors/edr.py` 认识的全部字段（`policy_id` / `name` / `policy_mode` / `covered_tactics` / `agent_id` / `agent_status` / `host` / `service`），并复用 `WAZUH_RULE_TACTICS` | `sandbox/edr_plane.py`、`collectors/edr.py:30-160`、`collectors/live/wazuh.py:336-414` | 以 `examples/juice-shop-lab/sources/edr/wazuh/wazuh-edr.json` 为**契约夹具**：Mock 快照喂 `EdrCollector` 与真实 Wazuh 快照产出同构节点（字段级单测）；`policy_mode` 语义与 Wazuh「active-response 是否 enforce」一致 |

### S5 — 闭环实证与口径收紧（1.5d） — `✅ Done`（`S5-3` / `S5-4`）；`S5-1` / `S5-2` 随 L2 执行器一并冻结

| ID | 任务 | 文件 | 验收 |
| --- | --- | --- | --- |
| S5-1 | L2 闭环：虚拟补丁以只读挂载注入**沙箱自身** WAF 容器后重放（沙箱不改外部状态） | `sandbox/compose.py`、`closure/planner.py` | `verify_closure` 在 L2 产出可落盘 `ProofOfClosureResult` |
| S5-2 | eval 增加 L2 冒烟用例：无 docker 时 **skip 不红** | `benchmarks/eval/` | CI 在无 docker runner 上保持绿 |
| S5-3 | 结论强度收紧（承接 S0-3）：tier ≠ `compose`/`live` 时禁止 `SANDBOX_CONFIRMED`，同步刷新 `baseline.json` 与 `docs/BENCHMARK.md` | `sandbox/local.py`、`docs/BENCHMARK.md` | 收紧前后 eval diff 全部可解释；旧基线迁移说明入 CHANGELOG |
| **S5-4** | **实弹验收清单固化**：把 `docs/LAB_ENV_REPRODUCTION.md` 的实测判据写成 L3 验收用例（WAF 入口 `403` + `slg-title` + `event_id`；直连 `200` 且 `data` items > 阈值；`q=';` → `500 SQLITE_ERROR`；门分布 `gate-p3-waf` 少量 `BLOCKED` + 大量 `UNKNOWN`），并要求 L1/L2 用例与之**同构** | `docs/LAB_ENV_REPRODUCTION.md`、`benchmarks/eval/` | 清单可逐条勾验；轻量层用例与实弹用例共用同一 profile 语义；**真实 EDR（Wazuh）未跑通**作为外部依赖显式登记（见 §11 R2/G4），不得用 Mock 结果顶替 |

---

## 6. 里程碑与出口判据

| 里程碑 | 覆盖 | 版本建议 | 出口判据 | 工时 |
| --- | --- | --- | --- | --- |
| **SB-A 口径与 twin** | S0 + S1 | `v0.4.0-rc1` 增补 | 零 Docker 跑通契约→探针→判定→证据→闭环；eval 零退化；层级标签全量可判读；**真实实验就绪**：实弹 profile 可原样驱动 twin | 4d |
| **SB-B 真实最小闭环** | S2 + S3 | `v0.4.0` | ≤3 容器 / ≤512MB / ≤90s 起停；docker 缺失优雅降级为 `INCONCLUSIVE`；漂移门消费实测快照；**真实实验就绪**：WAF 判据后端可插拔（CRS ↔ SafeLine），L2 结论可标注后端 | 5d |
| **SB-C EDR 实测与收紧** | S4 + S5 | `v0.4.1` | `EDR_EVASION` 产出可落盘证据；L2 闭环实证；结论强度收紧且基线迁移可解释；**真实实验就绪**：Mock EDR 与 Wazuh 快照字段级同构 + 实弹验收清单固化 | 3.5d |

排序原则：**先 L1 后 L2**。L1 零容器、零依赖、直接服务 S3-4/S3-5 与 eval；L2 引入真实组件与运维面，必须在 L1 已能覆盖日常回归之后再上，避免「为了跑一次真容器」挤占核心审计推理的迭代带宽。

---

## 7. 明确不做 / 冻结

- ❄️ **不新增靶场模板**、不扩 `lab/builder.py` / `lab/target.py`（沿用 ITERATION_PLAN §8 冻结结论）；
- ❄️ **KVM / SafeLine / Wazuh 全栈不进 CI**，L3 保持手动验收档（`wazuh-manager` 单容器档仍为 P3 延后）；
- ❌ **CI 不跑 trivy**，基线走预计算 fixture；
- ❌ **不引入新运行时第三方依赖**、不加通用 Agent Memory / Web SSE 等平台基建；
- ❌ **不做「全阶段沙箱化」**：P1 横向/影响仍以图谱爆炸半径 + canary 可达性为主，不为每个阶段造容器；
- ❌ **不让沙箱改外部状态**：L2 虚拟补丁只作用于沙箱自身容器；生产侧 remediation 永远由操作者执行。
- ❌ **不改真实实验路径语义**：`LiveHttpSandbox`、实弹 profile 与 `tests/test_live_collectors_and_sandbox.py` 契约保持不变；S3-5 参数化探针仍受 loopback / RFC1918 与预定义载荷边界约束；
- ❌ **不用轻量层顶替实弹结论**：真实 EDR（Wazuh）跑通前，`gate-p1-edr` 只能出静态 / Mock 结论并显式标 tier，不得声称实弹验证。

---

## 8. 风险与对策

| 风险 | 概率/影响 | 对策 |
| --- | --- | --- |
| L1 twin 被误当作「真实证据」 | 中/**高** | 证据 source 强制 `twin-*` + `sandbox_tier` 标签 + S5 结论强度收紧；覆盖矩阵写进 ARCHITECTURE |
| twin 契约与真实系统漂移，掩盖真实问题 | 中/高 | L2 冒烟用例专门校验「契约声明 vs 运行时快照」差异；漂移即 fail，不静默通过 |
| L2 起停慢/资源超预算，沦为「重靶场」 | 中/中 | 预算写进验收（≤3 容器 / ≤512MB / ≤90s）；超标即减组件，不加机器 |
| docker 缺失导致 CI 红或假成功 | 中/高 | S2-3 降级路径 + 负向单测；L2 用例无 docker 必须 skip |
| S0/S5 口径收紧引起 eval 基线跳变 | 中/中 | 分两步：先标签后收紧；收紧时同步刷新 `baseline.json` 并在 CHANGELOG 说明迁移 |
| 与 M3-A 主线（上下文对齐）争抢带宽 | 中/高 | SB-A 与 M3-A 可并行（L1 是 M3-A 的被测对象）；SB-B/SB-C 排在 M3-A 出口之后 |
| 轻量层与真实 WAF/EDR 语义不一致，结论无法外推 | 中/**高** | S1-7 契约唯一化 + S2-5 后端可插拔 + S4-4 字段级夹具；实弹验收清单（S5-4）作为最终闸门 |
| 真实 EDR 实验被外部依赖阻塞（镜像不可达） | **高**/中 | 登记为外部依赖（§11 R2/G4），不阻塞主线；Mock 档只做设计验证并标 tier；实弹 EDR 单独排期 |

---

## 9. 与既有 M3-B（`SB-1`..`SB-6`）的映射

| 既有任务 | 本计划处置 |
| --- | --- |
| `SB-1` 拓扑硬化 | **收敛为 S2-1**（新增 canary 语义、pin digest、healthcheck、资源限制；去掉 CRS 全量规则集扩张诉求） |
| `SB-2` `MockEdrControlPlane` | **保留为 S4-1/S4-2**（纯 stdlib，零依赖，符合轻量预算） |
| `SB-3` 快照生产者 | **保留为 S3-1/S3-2**，但 **trivy 移出 CI**（预计算 fixture） |
| `SB-4` EDR 静默实测 | **保留为 S4-3** |
| `SB-5` `kind: compose` 执行器 + 降级 | **保留为 S2-2/S2-3/S2-4** |
| `SB-6` wazuh 单容器验收档 | **继续 P3 延后**（L3 手动档） |
| （新增，无对应项） | **S0 层级标签与结论强度**、**S1 L1 契约靶标**、**S5-3 口径收紧** |

> 净变化：在既有 M3-B 之上**增加 L1（≈3d）与口径护栏（≈1d）**，**削减** CI 内 trivy 与靶场扩张；总工时由 ≈9.5d 调整为 ≈12.5d，换取「日常回归零 Docker」与「结论强度可判读」。

---

## 10. 建议执行顺序（与主线的关系）

1. **S0**（1d）：先标签，不改判定 —— 为后续所有层提供可判读口径；
2. **S1**（3d）：L1 twin —— 与 M3-A 的 `S3-2`/`S3-4`/`S3-5` **并行且互补**（L1 就是它们的被测对象）；
3. **M3-A 出口达成后**再启动 **S2 → S3**（真实最小闭环）；
4. **S4 → S5** 收口 EDR 实测与结论强度收紧，随后进入 M4。
5. **实弹验收**：SB-C 完成后按 §11.2 的 R1–R8 与 S5-4 清单跑一次 L3 实弹（Juice Shop + SafeLine CE），EDR 部分视 Wazuh 镜像可达性单独排期。

---

## 11. 真实实验需求覆盖与对接（项目完成后的实弹验收）

> 本节回答：「项目做完后要跑真实实验，这套轻量沙箱够不够？」——结论是**够，但必须满足 G1–G6 六条对接约束**，否则轻量层的结论无法外推到实弹。

### 11.1 实弹实验的真实构成（实测事实）

| 组件 | 真实形态 | 证据位置 |
| --- | --- | --- |
| 靶机 | Juice Shop 容器，源码固定 commit `bbcf269`，`127.0.0.1:18080`；容器档镜像 `wallfacer-target-agent:4.14.11`（Wazuh agent 预装进镜像） | `docs/LAB_ENV_REPRODUCTION.md` §1–§2、`examples/juice-shop-lab/wallfacer.yaml` |
| WAF | **SafeLine CE**（7 容器，L3 实弹档案）：控制台 `https://127.0.0.1:9444`，tengine 入口 `127.0.0.1:8080`；语义规则族（`m_sqli` 等）+ 攻击事件 `event_id`。**CRS 档（L2 预演）**：`owasp/modsecurity-crs:nginx`，入口 `127.0.0.1:8080`，规则快照从运行中的容器导出 | `collectors/live/safeline.py:124-157,526-545`、复现记录 §2.4 / §2.5、`examples/juice-shop-lab/sources/waf/crs/` |
| EDR | **Wazuh 4.14.11**（`https://127.0.0.1:55000`）：agent 状态、active-response 是否 enforce 决定 `policy_mode`，规则→tactics 覆盖。**实弹已跑通**：agent online、`policy_mode=block`、tactics 覆盖 5 | `collectors/live/wazuh.py:336-414`、`collectors/edr.py:30-160`、`examples/juice-shop-lab/sources/edr/wazuh/wazuh-edr.json` |
| 基线 | trivy 离线快照：**运行态**文件系统漏洞（2370 条 OS CVE）+ 镜像 Dockerfile misconfig（DS-0002 / DS-0026） | `examples/juice-shop-lab/sources/baseline/trivy_target.json` |
| 图谱 | Neo4j 5.26.2（可选；默认 `SecurityGraph`） | 复现记录 §2.3 |
| 探针 | 声明式 profile：WAF 入口 + 直连双路、`blocked_status`、`block_markers`、`event_id_pattern`、`sink`；同构两档（SafeLine / CRS） | `examples/juice-shop-lab/probes/juice-shop.probes.json`、`examples/juice-shop-lab/probes/juice-shop-crs.probes.json` |
| 闭环 | 操作者改靶机 / WAF 策略后重放；沙箱只观测，不改外部状态 | `sandbox/live.py` 模块文档、复现记录 §2.5 |

### 11.2 实弹需求 R1–R8 与覆盖判定

| # | 真实实验需求 | 覆盖层 | 判定 |
| --- | --- | --- | --- |
| **R1** | 真实 WAF 控制面：语义规则族 + 攻击日志 `event_id` 交叉验证，WAF 入口 vs 直连双路对照 | L3 实弹（`live`）+ **L2 预演**（S2-5） | ✅ 现有 `LiveHttpSandbox` 已具备；L2 需保证判据同构 |
| **R2** | 真实 EDR：agent 覆盖 / `policy_mode` / tactics 覆盖 / 告警窗口 | L3 实弹 + **L1-Mock 预演**（S4-1/S4-4） | ✅ **实弹已跑通**（agent 预装进目标镜像，agent online / `policy_mode=block` / tactics 覆盖 5）；仍未做的是 indexer 侧的告警窗口检索 |
| **R3** | 真实靶机：真实路由 / 真实 sink（SQLite）/ 真实鉴权 | L3 + **L2 target 容器**（S2-1/S3-1） | ✅ L2 需支持真实应用镜像而非仅最小复现服务 |
| **R4** | 真实基线：镜像/包漏洞 | L3 手动 trivy + CI fixture（S3-2） | ✅ 覆盖（CI 不跑 trivy） |
| **R5** | 真实图谱后端：Neo4j 5 | L3（冻结） | ✅ 保持 `GraphStore` 兼容即可，不新增 Cypher |
| **R6** | 真实闭环：改完再打，proof-of-closure | L3（操作者执行）+ L2 虚拟补丁自证（S5-1） | ✅ 沙箱不改外部状态的原则不变 |
| **R7** | 可复现纪律：源码 commit、镜像 digest、网段避让（`172.28+`）、SafeLine 内部令牌、profile 版本化 | L2/L3 共同遵守 | ✅ L2 继承同一纪律（S2-1 pin digest） |
| **R8** | 实弹验收判据固化：`403` + `slg-title` + `event_id`；直连 `200` 且 items > 阈值；`q=';` → `500 SQLITE_ERROR` | L3 验收（S5-4） | ✅ 由 S5-4 固化为可勾验清单 |

### 11.3 缺口 G1–G6 与落位

| 缺口 | 风险 | 落位 |
| --- | --- | --- |
| **G1** 轻量层若另立探针契约，结论无法外推 | **高** | **S1-7**：L1/L2 一律复用 `LiveProbeProfile` |
| **G2** WAF 判据若硬编码 CRS，实弹（SafeLine）语义不一致 | **高** | **S2-5**：判据全部由 profile 声明；`matched_rule_ids` 归一 |
| **G3** Mock EDR 与 Wazuh 快照字段不一致，`gate-p1-edr` 结论不可比 | 高 | **S4-4**：以 `wazuh-edr.json` 为夹具做字段级对齐 |
| **G4** 真实 EDR 实验被外部依赖阻塞（镜像不可达） | 中 | ✅ **已解（2026-12-07）**：绕开镜像源，把 agent 预装进目标镜像 + 具名卷持久化 `client.keys` + entrypoint 自动注册；由此得到的 `wazuh-edr.json` 成为 S4-4 的真实字段级夹具 |
| **G5** 扩层改动破坏既有真实实验路径 | 中 | **通用门禁**：`LiveHttpSandbox` 行为与 `tests/test_live_collectors_and_sandbox.py` 契约零回归 |
| **G6** 轻量层用例与实弹判据不同构，「预演」失去意义 | 中 | **S5-4**：实弹验收清单固化，且 L1/L2 用例共用同一 profile 语义 |

### 11.4 结论

- 实弹所需的**判定语义、探针契约、EDR 快照契约、闭环纪律**在现有代码里已经存在（`LiveProbeProfile` / `collectors/edr.py` / `lab/waf.py` 唯一写路径）；本计划**不新造语义**，只补「零容器预演层」与「可判读的结论强度」。
- 因此轻量沙箱满足真实实验需求的前提不是「更强的模拟」，而是 **G1–G3 的同构约束**——这也是 S1-7 / S2-5 / S4-4 三项任务优先级高于其它 L1/L2 细节的原因。
- **R2 真实 EDR 的外部依赖已解除**（2026-12-07）：目标镜像预装 agent 的方案让 Wazuh 实弹跑通，`examples/juice-shop-lab` 里的 `wazuh-edr.json` 由此成为 S4-4 的真实字段级夹具，而不是 Mock 画像。仍未覆盖的是 **告警窗口检索**（indexer 侧事件查询），它不影响 `gate-p1-edr` 的策略与覆盖判定。

