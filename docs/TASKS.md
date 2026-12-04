# 执行任务看板（Live Task Board）

> 当前基线：`main` @ `65a4ca2`（已含 Phase 0 收敛 PR [#19](https://github.com/kentzjh-cmd/cyber-wallfacer/pull/19)/[#21](https://github.com/kentzjh-cmd/cyber-wallfacer/pull/21)/[#22](https://github.com/kentzjh-cmd/cyber-wallfacer/pull/22)/[#23](https://github.com/kentzjh-cmd/cyber-wallfacer/pull/23) 与 Sprint 3 沙箱规划 PR [#24](https://github.com/kentzjh-cmd/cyber-wallfacer/pull/24)；当前加固追踪 [#25](https://github.com/kentzjh-cmd/cyber-wallfacer/issues/25)）  
> 当前聚焦：**Phase 0 轨道 `P0-7`（外部 SAST 规则集增强 + LLM 研判）→ `P0-9`（L6 端到端验收）**，随后按 **M3-A（主线上下文对齐）→ M3-B（运行时仿真沙箱）** 两段推进 Sprint 3  
> 真源分工：[docs/ITERATION_PLAN.md](ITERATION_PLAN.md) 承载战略原则、架构诊断与长期路线；本文档承载**日常可核对的实时任务进度、依赖与验收状态**。

状态图例：`✅ Done`（已合入 `main`） · `🔜 Next`（下一优先） · `📋 Planned`（已排期） · `❄️ Frozen / Dropped`（明确冻结/放弃）

---

## 1. 里程碑总览（Milestones）

| 里程碑 | 覆盖 Sprint | 目标版本 | GitHub Issue | 进度 | 状态 | 关键交付 / 出口判据 |
| --- | --- | --- | --- | --- | --- | --- |
| **M1 质量门禁与遥测底座** | Sprint 1 | `v0.3.0` | [#8](https://github.com/kentzjh-cmd/cyber-wallfacer/issues/8) | `6 / 6` (`100%`) | `✅ Done` | PR [#12](https://github.com/kentzjh-cmd/cyber-wallfacer/pull/12)（`a090d6a`）+ `815c787`；`mypy --strict` 0 error、`85%` 核心覆盖率棘轮、`lab/waf.py` 单测、Token/探测遥测 |
| **M2 评测基准与精准热点重构** | Sprint 2 | `v0.3.1` | [#9](https://github.com/kentzjh-cmd/cyber-wallfacer/issues/9) | `6 / 6` (`100%`) | `✅ Done` | 20 用例评测基线、正交遥测口径、`observability.py`、`make check` 与 `align` / `run` 两处 rank F 清零全部完成 |
| **M3-A 静态审计 ↔ 运行时上下文精确对齐** | Sprint 3 (主线) | `v0.4.0-rc1` | [#10](https://github.com/kentzjh-cmd/cyber-wallfacer/issues/10) | `0 / 6` (`0%`) | `🔜 Next` | `VerificationContextCompiler` + Pre-flight 拦截 + 参数化探针，在 `≥2` 个 LLM 模型上跑赢 M2 基线（不被 SB 阻塞） |
| **M3-B 运行时仿真沙箱（EDR 静默实测）** | Sprint 3 (增补) | `v0.4.0` | [#10](https://github.com/kentzjh-cmd/cyber-wallfacer/issues/10) | `0 / 6` (`0%`) | `📋 Planned` | compose 拓扑硬化 + `MockEdrControlPlane` + `runtime-config`/`baseline` 快照 + `EDR_EVASION` 实测（`SB-1~SB-5`，`SB-6` 延后） |
| **M4 轻量化 Agent 入口闭环** | Sprint 4 | `v0.5.0` | [#11](https://github.com/kentzjh-cmd/cyber-wallfacer/issues/11) | `0 / 4` (`0%`) | `📋 Planned` | `gaps --json` + `discover --dry-run` + 零依赖 `wallfacer mcp` + `SKILL.md` + CI SARIF |
| **P0 Phase 0 静态审查双块稳固** | Phase 0 Track | `v0.3.2` | [#18](https://github.com/kentzjh-cmd/cyber-wallfacer/issues/18) | `8 / 10` (`80%`) | `🚧 In Progress` | OWASP Benchmark 度量基线 + 坐标/身份统一（L1）+ 解析失败可观测性 + 漏洞词表与 CWE 优先分类（L2）+ 分层属性写入与节点级证据（L4）+ LLM 块契约（L5）已落地；精确率与召回补齐（L3）、端到端验收（L6）待做 |

---

## 2. 当前冲刺看板（Sprint 2 / M2 — Issue `#9`）

| ID | 状态 | 优先级 | 任务 | 依赖 | 目标文件 | 验收标准 | 交付记录 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| **S2-1** | `✅ Done` | P0 | 轻量评测运行器与指标面板 | S1-5 | `scripts/run_eval.py` | 纯 stdlib + 进程内 loopback HTTP 靶桩 + `LocalRuleSandbox`，聚合 Recall/FPR/Gate/WAF/Token/耗时 P50&P95 | PR [#13](https://github.com/kentzjh-cmd/cyber-wallfacer/pull/13) (`e9abfe8`) |
| **S2-2** | `✅ Done` | P0 | 20 用例回归评测集（4 类场景） | S2-1 | `benchmarks/eval/cases.json` | 覆盖 TP(6)/TN(6)/WAF拦截(4)/漂移改写(4)，20/20 PASS | PR [#13](https://github.com/kentzjh-cmd/cyber-wallfacer/pull/13) (`e9abfe8`) |
| **S2-3** | `✅ Done` | P0 | 固化评测基线与 CI 回归检查 | S2-2 | `benchmarks/eval/baseline.json`、`docs/BENCHMARK.md`、`.github/workflows/ci.yml` | 固化基线 JSON、Markdown 报告与 `--fail-on-regression` CI 门禁 | PR [#13](https://github.com/kentzjh-cmd/cyber-wallfacer/pull/13) (`e9abfe8`) |
| **S2-3b** | `✅ Done` | P0 | 遥测语义修正、纯 stdlib 日志与发布收口 | S2-3 | `deduction/collaboration.py`、`observability.py`、`scripts/run_eval.py`、`Makefile`、`.github/workflows/release.yml`、`py.typed` | 拆清 `probes_sent`/`wasted_probes`/`unexecuted_probes` 与 `waf_blocked` 口径，重算基线；上线 `wallfacer.observability`；补 `make check`、`py.typed` 与 `SHA256SUMS`/provenance | PR [#14](https://github.com/kentzjh-cmd/cyber-wallfacer/pull/14) (`50b7048`) |
| **S2-4** | `✅ Done` | P0 | 精准重构 #1：`aligner.align` 规则表化 | S2-3b | `src/wallfacer/graph/aligner.py`、`tests/test_aligner_rules.py` | 抽出 `AlignmentRule` 与 `DEFAULT_ALIGNMENT_RULES` 9 条规则表；`align` 从 CC 191 降至 **CC 4**（全模块最高 CC 18，`< 25`）；补全规则边界用例、固定种子不变量与 `orders-benchmark` 12 条对齐边黄金回归；`run_eval` 零退化 | PR [#16](https://github.com/kentzjh-cmd/cyber-wallfacer/pull/16) (`16a8d7c`) |
| **S2-5** | `✅ Done` | P0 | 精准重构 #2：`collaboration.run` 状态机显式化 | S2-4 | `src/wallfacer/deduction/collaboration.py`、`tests/test_collaboration_fsm.py` | 抽出 `CollaborationPhase`、`COLLABORATION_TRANSITIONS` 转移表与 `_CoordinatorSession` 处理器；`run` 从 CC 78 降至 **CC 4**（会话处理器最高 CC 11，`< 25`）；补表驱动状态机/版本/优先级裁剪与并发交错不变量测试；`run_eval` 零退化 | PR [#17](https://github.com/kentzjh-cmd/cyber-wallfacer/pull/17) (`0d23588`) |

**Sprint 2 出口检验命令**：
```bash
make check
radon cc src/wallfacer/graph/aligner.py src/wallfacer/deduction/collaboration.py -s
```

---

## 3. Phase 0 静态审查双块稳固（Issue `#18`）

> 背景：Phase 0（确定性静态审查 + LLM 分析审查）**从未在真实源码上跑过完整流程**；仅在合成样例 `examples/orders-benchmark`（3 端点 / 2 规则）上验证过。  
> 本轨道以 **OWASP Benchmark**（官方 ground truth）建立度量基线，再按 L0→L6 逐层稳固。  
> 基线报告：[`docs/BENCHMARK.md`](BENCHMARK.md) 的 `phase0-sast-v2-semgrep` 章节；基线数字：[`benchmarks/phase0/baseline.json`](../benchmarks/phase0/baseline.json)；评审修复追踪：[#20](https://github.com/kentzjh-cmd/cyber-wallfacer/issues/20)。  
> **分支收敛记录（2026-12-03）**：本轨道三条分支已按「PR 合入 → 回归 → 删除分支」收敛为单一 `main` —— [#19](https://github.com/kentzjh-cmd/cyber-wallfacer/pull/19)（主干 `feat/phase0-sast-solidify`）、[#22](https://github.com/kentzjh-cmd/cyber-wallfacer/pull/22)（评审修复 `fix/phase0-semgrep-review`）、[#21](https://github.com/kentzjh-cmd/cyber-wallfacer/pull/21)（L5 契约 `feat/phase0-llm-contract`）。合并回归在 `main` @ `732e24c` 上重跑通过：`make check` 全绿（281 单测、覆盖率 89.93%、链路级 eval 20/20 零 delta、Phase 0 门禁 `no regression`：`P=0.4906 R=0.4298 F1=0.4581` / 400 连通 sink / 777 CALLS 边、`orders-benchmark` 3 链零回退），本地与远端均只剩 `main`。

| ID | 状态 | 优先级 | 任务 | 依赖 | 目标文件 | 验收标准 | 交付记录 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| **P0-1** | `✅ Done` | P0 | 引入 OWASP Benchmark 固定 commit 固化件（不 vendor GPL 源码，仅派生标注） | — | `scripts/fetch_owasp_benchmark.py` | 1 230 用例物化成功，产出 `annotations.jsonl` + `manifest.json`；缓存不入库 | PR [#19](https://github.com/kentzjh-cmd/cyber-wallfacer/pull/19) |
| **P0-2** | `✅ Done` | P0 | Phase 0 量化评测运行器（分类 P/R/F1 + 耗时 + 幂等性） | P0-1 | `scripts/eval_phase0.py` | 在 311 个 in-scope 用例上输出分类指标与总体指标，幂等检查通过 | PR [#19](https://github.com/kentzjh-cmd/cyber-wallfacer/pull/19) |
| **P0-3** | `✅ Done` | P0 | 基线入库 + 外包开源 SAST（Semgrep OSS `1.188.0`）+ CI 回归门禁 | P0-2 | `benchmarks/phase0/baseline.json`、`docs/BENCHMARK.md`、`.github/workflows/ci.yml`、`Makefile` | 基线：**P=0.4906 R=0.4298 F1=0.4581**（`777 CALLS` 边 / `400` 连通 sink）；CI 检出指标或连通率退化即失败 | PR [#19](https://github.com/kentzjh-cmd/cyber-wallfacer/pull/19) + [#20](https://github.com/kentzjh-cmd/cyber-wallfacer/issues/20) |
| **P0-4** | `✅ Done` | P0 | L1 坐标与身份统一（`{repo_id}/{rel_path}` + 绝对 URI 归一化 + 严格匹配） | P0-2 | `src/wallfacer/paths.py`、`collectors/code.py`、`collectors/code_ts.py`、`agentcore/code_tools.py`、`tests/test_paths_coordinates.py` | 跨仓库同名文件不串扰；绝对路径 SARIF URI 正常绑定 `CALLS` 边；Phase 0 指标零退化 | PR [#19](https://github.com/kentzjh-cmd/cyber-wallfacer/pull/19) + [#20](https://github.com/kentzjh-cmd/cyber-wallfacer/issues/20) |
| **P0-4b** | `✅ Done` | P0 | 解析失败可观测性（不再静默跳过无法解析的文件） | P0-4 | `collectors/code.py`、`scripts/eval_phase0.py` | `CodeCollector.unparsed_files` + 基线含 `unparsed_file_count`；CI 首次运行即靠此发现 3.10/3.11 盲区 | PR [#19](https://github.com/kentzjh-cmd/cyber-wallfacer/pull/19) |
| **P0-5** | `✅ Done` | P0 | L2 词表与规则：`VulnType` 枚举 + CWE 优先映射 + 规则集版本化 | P0-4 | `src/wallfacer/vulns.py`、`src/wallfacer/models.py`、`collectors/code.py`、`agentcore/code_tools.py`、`tests/test_vuln_vocabulary.py` | `vuln_type` 100% 落在受控词表内；`CWE-95` / `CWE-1336` 不再退化为 rule_id 字符串；真实 Semgrep 规则集上 `rce`⊂`source` 误判已消除 | PR [#19](https://github.com/kentzjh-cmd/cyber-wallfacer/pull/19) |
| **P0-6** | `✅ Done` | P1 | L4 证据与写入语义：属性分层写入 + 节点级 evidence + FP 显式 `suppressed` + 快照指纹 | P0-5 | `graph/attributes.py`、`graph/__init__.py`、`graph/neo4j_store.py`、`agentcore/code_tools.py`、`workspace/manager.py`、`tests/test_graph_layered_attributes.py` | `source sync` 不再抹掉 Agent 复核结论；一个 sink 可同时展示多来源证据；被抑制的 sink 不再进入攻击链；快照指纹标记已消失的结论 | PR [#19](https://github.com/kentzjh-cmd/cyber-wallfacer/pull/19) |
| **P0-7** | `🔜 Next` | P1 | L3 精确率与召回补齐：外部 SAST 规则集增强（`PATH_TRAVERSAL`）+ LLM 污点/缓解研判 | P0-6 | `dev/sast/`、`deduction/code_audit.py` | in-scope 精确率 ≥ 0.6（当前 0.4906）且补齐 `PATH_TRAVERSAL` 召回；FP 显式标记 `suppressed` | — |
| **P0-8** | `✅ Done` | P1 | L5 LLM 块契约：入口多样化 + 空转不发请求 + 写回证据校验 + 读过的严格定义 | P0-6 | `deduction/code_audit.py`、`agentcore/code_tools.py`、`tests/test_code_audit_llm_contract.py` | 无 endpoint 的仓库不再空转烧 Token；写回必须带机器可验 `evidence_refs` | PR [#21](https://github.com/kentzjh-cmd/cyber-wallfacer/pull/21)（`feat/phase0-llm-contract`）：入口扩到 `endpoint`/`sink`/`changed_file`/`high_risk_dir` 四类；无审计目标时 **0 次** LLM 请求（报告给出 `llm_skipped` + `skip_reason`）；`record_code_finding`/`review_ast_finding` 强制 `evidence_refs`（必须落在工作区内、指向真实在范围行、被 `read_code_context` 实际读过、且覆盖待写区间），校验通过后写入节点 `evidence_refs` 与 `code-audit-read` 节点证据；`search_code` 命中不再解锁写回。验收：278 单测全绿（新增 8 例契约单测）、覆盖率 89.93%、链路级 eval 20/20 零 delta、Phase 0 基线无回归（3.12）、`orders-benchmark` 3 链零回退；CI [run 47137303571](https://github.com/kentzjh-cmd/cyber-wallfacer/actions/runs/47137303571) 5 job 全绿 |
| **P0-9** | `📋 Planned` | P2 | L6 端到端验收：真实项目链质量指标 + CI 门禁收紧 | P0-7, P0-8 | `docs/BENCHMARK.md`、`.github/workflows/ci.yml` | 噪声链比例 / 闸门正确率 / 复现率入基线 | — |

---

## 4. 计划中任务（Sprint 3 & Sprint 4）

### 4.1 Sprint 3 / M3（Issue `#10`）— 两段式交付（M3-A 主线对齐 → M3-B 仿真沙箱）

#### 4.1a M3-A：静态审计与运行时上下文精确对齐（`v0.4.0-rc1`，优先交付）

| ID | 状态 | 优先级 | 任务 | 依赖 | 目标文件 | 验收标准 |
| --- | --- | --- | --- | --- | --- | --- |
| **S3-1** | `🔜 Next` | P0 | 修复协作阶段配置根断层 | S2-5 | `src/wallfacer/service/pipeline.py` (L205) | `collaborate()` 传入 `resolve_workspace_code_roots(ws) + resolve_workspace_config_roots(ws)` |
| **S3-2** | `📋 Planned` | P0 | 实现确定性 `VerificationContextCompiler` | S3-1 | `src/wallfacer/deduction/context_compiler.py` | 零 LLM Token 沿 `AttackChain` 编译入口契约（rewrite/Method/参数位/鉴权）、防线画像（WAF/EDR 模式与规则特征）与 Sink 判据 |
| **S3-3** | `📋 Planned` | P0 | `ThreatStrategistAgent` 首轮约束注入 | S3-2 | `src/wallfacer/deduction/collaboration.py`、`agentcore/strategist_tools.py` | `plan_initial()` / `react_to_observations()` 自动注入编译后的 `VerificationContext` |
| **S3-4** | `📋 Planned` | P0 | `dispatch_verification_task` Pre-flight 约束校验 | S3-2 | `src/wallfacer/agentcore/strategist_tools.py`、`deduction/collaboration.py` | 入队前确定性拦截偏离路由表 / 非法 Method / 重复撞击已知阻断规则的请求并返回结构化原因 |
| **S3-5** | `📋 Planned` | P1 | `LiveHttpSandbox` 参数化受控探针合成 + Live 只读契约单测 | S3-2 | `src/wallfacer/sandbox/live.py`、`tests/` | 严守 loopback/RFC1918 与无破坏性 canary，支持从 `VerificationContext` 合成探针；补 `collectors/live/{safeline,wazuh}.py` 只读契约单测 |
| **S3-6** | `📋 Planned` | P0 | 多模型评测对比与基线刷新 | S3-3..S3-5 | `docs/BENCHMARK.md`、`benchmarks/eval/` | 在评测集（至少 `≥2` 个不同 LLM 模型）验证 FPR、无效探测率与单次 Token/轮次均优于 M2 基线 |

#### 4.1b M3-B：运行时仿真沙箱（`v0.4.0`，M3-A 收口后接续交付）

| ID | 状态 | 优先级 | 任务 | 依赖 | 目标文件 | 验收标准 |
| --- | --- | --- | --- | --- | --- | --- |
| **SB-1** | `📋 Planned` | P1 | 运行时仿真沙箱拓扑硬化 | 无 | `src/wallfacer/sandbox/local.py`、`templates/` | 真 Mock IMDS（169.254 路径 + canary credential）、coraza audit log 挂载、healthcheck、镜像 pin、资源限制与只读挂载 |
| **SB-2** | `📋 Planned` | P1 | `MockEdrControlPlane` 纯 stdlib EDR 控制平面 + agent 桩 | SB-1 | 新增 `src/wallfacer/sandbox/edr_plane.py` | agent 注册/心跳/策略分发（`block`/`detect_only`）/告警查询 API；与 `EdrCollector` 同一只读快照契约；零第三方依赖 |
| **SB-3** | `📋 Planned` | P1 | 沙箱内快照生产者（配置 + 漏洞基线） | SB-1 | `sandbox/` provisioning 脚本 | provisioning 产出 `runtime-config.json` + trivy 产出 `baseline.json` → 原样喂现有 `collectors/{nginx,baseline}.py` 离线管道进图谱；零新判定代码 |
| **SB-4** | `📋 Planned` | P1 | EDR 静默实测（`EDR_EVASION` 沙箱实证） | SB-2 | `src/wallfacer/sandbox/{__init__,local,live}.py`、`deduction/engine.py` | `SUPPORTED_STAGES` 扩展 `EDR_EVASION` + `observe_edr(chain, window)`；sink 触发 + 无告警 → `edr_silent_observed` 证据；detect_only 告警 → 「可见不可阻断」证据 |
| **SB-5** | `📋 Planned` | P2 | factory `kind: compose` 执行器 + 优雅降级 | SB-1..SB-4 | `src/wallfacer/sandbox/factory.py`、`benchmarks/` | `up → health → replay → down` 生命周期（subprocess 显式参数）；docker 不可用时降级 L0 并记 `sandbox_backend=downgraded`，结论 `INCONCLUSIVE`；eval L1 冒烟无 docker skip |
| **SB-6** | `📋 Planned` | P3 | `wazuh-manager` 单容器验收档 | SB-2 | `templates/`、`docs/` | manual-only optional profile；仅 55000/1514/1515；`EdrCollector` 快照契约与 Mock 档一致，factory 开关切换（延后） |

> DB 取舍：沙箱目标容器内合并 SQLite（与 `orders-benchmark` 语义一致、零额外容器），不设独立 db service。SB 详见 [ITERATION_PLAN.md §4.1](ITERATION_PLAN.md)。

### 4.2 Sprint 4 / M4（Issue `#11`）— 轻量化 Agent 入口暴露（`v0.5.0`）

| ID | 状态 | 优先级 | 任务 | 依赖 | 目标文件 | 验收标准 |
| --- | --- | --- | --- | --- | --- | --- |
| **S4-1** | `📋 Planned` | P1 | `wallfacer gaps --json` | S3-6 | `src/wallfacer/cli/`、`src/wallfacer/service/` | 输出稳定版本化结构清单，动作与 `agentcore` 工具一一对应 |
| **S4-2** | `📋 Planned` | P1 | manifest 轻量 Schema 校验 + `wallfacer discover --dry-run` | S4-1 | `src/wallfacer/workspace/`、`src/wallfacer/cli/` | pure stdlib 校验 `wallfacer.yaml`；`discover` 默认只预览不写盘（需 `--write`） |
| **S4-3** | `📋 Planned` | P0 | 零依赖 `wallfacer mcp`（stdio MCP Server）+ 越权负向测试 | S4-1 | `src/wallfacer/cli/`、`src/wallfacer/agentcore/`、`tests/` | 暴露安全工具并强制复用 `enforce_verdict_evidence`，含无证据写 `CLOSED` 被拦截负向单测 |
| **S4-4** | `📋 Planned` | P1 | `skills/wallfacer/SKILL.md` + 本仓 CI SARIF 接入 | S4-3 | `skills/wallfacer/SKILL.md`、`.github/workflows/` | 外部 Agent 端到端剧本就绪，CI 产出 `wallfacer run --format sarif` |

---

## 5. 已完成归档（Sprint 1 / M1 — Issue `#8`）

| ID | 状态 | 任务 | 交付记录 |
| --- | --- | --- | --- |
| **S1-1** | `✅ Done` | 核心 7 包覆盖率门禁（`--cov-fail-under=85`） | PR [#12](https://github.com/kentzjh-cmd/cyber-wallfacer/pull/12) (`a090d6a`) |
| **S1-2** | `✅ Done` | `mypy --strict` 19 处错误清零并开启 `strict = true` | PR [#12](https://github.com/kentzjh-cmd/cyber-wallfacer/pull/12) (`a090d6a`) |
| **S1-3** | `✅ Done` | Ruff `E/F/I/B/UP` + `S` 口径归一 | PR [#12](https://github.com/kentzjh-cmd/cyber-wallfacer/pull/12) (`a090d6a`) |
| **S1-4** | `✅ Done` | 控制面唯一写路径 `lab/waf.py` 安全单测（`100%` 覆盖） | PR [#12](https://github.com/kentzjh-cmd/cyber-wallfacer/pull/12) (`a090d6a`) |
| **S1-5** | `✅ Done` | Token 拆分、`elapsed_ms` 与探测/WAF 遥测落盘 `--save-run` | PR [#12](https://github.com/kentzjh-cmd/cyber-wallfacer/pull/12) (`a090d6a`) |
| **S1-6** | `✅ Done` | `0.3.0` 版本号与 `CHANGELOG.md` 对齐 + 冻结边界 | `815c787` |

---

## 6. 明确冻结与放弃清单（严禁回流范围）

| 类别 | 范围 | 处置结论 | 原因 |
| --- | --- | --- | --- |
| 重型靶场扩展 | KVM 模板（`templates/juice-shop-node.yaml`、`dev/vm/`）、新增靶场模板、`lab/builder.py` / `target.py` 补测 | `❄️ Frozen` | 避免基础设施编排挤占核心审计推理精力 |
| 图数据库扩展 | 单项目分析扩展重型 Neo4j Cypher 查询（保持现有 `GraphStore` 接口与 CI 基线不变） | `❄️ Frozen` | 单项目下纯 stdlib `SecurityGraph` 已覆盖核心遍历需求 |
| 非核心平台基建 | 跨 run 持久化记忆库 / 通用 Agent Memory DB、Web SSE / OpenAPI / UI 深度美化、进程级 worker 并发重写、独立 ADR/扩展手册、新运行时三方依赖 | `❄️ Dropped` | 对标 ARTEX 后主动收敛，防止稀释 M2 重构与 M3 上下文对齐焦点 |

---

## 7. 看板维护纪律

1. 每个功能 PR 合入 `main` 前，同步更新本文件对应任务状态、交付 PR/Commit 与 [CHANGELOG.md](../CHANGELOG.md) `[Unreleased]`；
2. 同步勾选对应 GitHub Milestone Issue（`#9` / `#10` / `#11`）的任务复选框并在收官时附实测结果关闭 Issue；
3. 合并前执行 `make check` 确认静态门禁、单测、覆盖率棘轮（`≥85%`）、20 用例回归评测与 `orders-benchmark` clean 状态全绿。
