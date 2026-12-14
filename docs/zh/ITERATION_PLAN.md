# 下一步迭代规划（Sprint 路线图 — 战略重构版）

> 当前基线：`main` @ `2b1c422`（**v0.5.0** + PR `#73`、`#76`–`#87` 交付的 M11–M13，含 PR `#82`–`#83` 的 live 沙箱 / 推演引擎按需拆分，2026-12-14）。**M1–M13 里程碑已全部交付**：M1–M3-B 在 `v0.3.0`–`v0.4.0`，M4（Agent 入口）与 M5/M6（真实上游靶场闭环 + 运行时 EDR 证据）在 `v0.4.0`，M7（自动化补救闭环）与 M8（Go / Java Spring 提取器）在 `v0.5.0`，M9（真实公网蓝队试点与声明式登录态闭环，见 [docs/MEMOS_CLOUD_PILOT_REPORT.md](MEMOS_CLOUD_PILOT_REPORT.md)）、M10（MCP 引导式接入、IDOR/BOLA 审计、CVE 可达性与运行时验证）与 M11（确定性 APT 逆推核心 + 跨链咽喉点收敛，PR `#73`）面向 `v0.6.0`，M12（双图探索谱系、可复核收据与 `ModelPool` 分级路由，PR `#76`–`#81`）面向 `v0.6.5`，**M13 已交付**（`7/7`，面向 `v0.7.0`：带租约与 0-intent 完成语义的 `AuditIntent`/`WorkerReceipt` 调度器、带 argv 白名单与 nonce 隔离的 Trivy/Semgrep 只读 Worker、内部 `playbooks/` + `test_skill_contract.py`、有界 `select_many` 探针、Coverage Delta 停滞刹车与按需拆分 M13-6/M13-7）。**M14 进行中**（`v0.8.0`：M14-1 首切片——正交 `HOST`/`CLOUD` P2 适用性门控——已落地，后续继续推进 Identity Pivot、局部 `requires_all` 前置条件与 M14-2..M14-4）。M3-B 的 L2 `compose-lite` 项仍为**冻结**状态；Phase 0 继续沿用 Semgrep OSS 开源规则集，并保留 CI Py 3.12 ratchet。当前主线转向 [docs/TASKS.md](TASKS.md) 中跟踪的 **M10 之后防御侧演进路线图（M11–M14，以及 M14 之后候选方向 `M15`）**；沙箱方向另见 [docs/SANDBOX_PLAN.md](SANDBOX_PLAN.md)，本文 §4.2 已被其收敛替代。
> 上游依据：[docs/RETROSPECTIVE.md](RETROSPECTIVE.md)（阶段复盘）及靶场成本 / Neo4j ROI / 量化评测 / 上下文对齐四项战略评估
> 真源分工：本文档为路线图与架构取舍真源；日常实时进度与任务状态看板见 [docs/TASKS.md](TASKS.md)（对齐 GitHub Issue `#8`–`#11`）。

---

## 0. 战略纠偏与已完成的收敛（Stage A）

### 0.1 四项战略原则（核心加减法）

1. **冻结靶场基础形态，避免维护成本反客为主**：
   - 保留**容器单模式**（`templates/juice-shop-container.yaml`）与轻量本地 HTTP 靶桩作为可复现基线；
   - KVM 模式（`templates/juice-shop-node.yaml`、`dev/vm/`）标记为 `frozen / manual-only`，**停止横向扩充新靶场模板**；
   - 仅补齐控制面唯一写路径 [src/wallfacer/lab/waf.py](../../src/wallfacer/lab/waf.py) 与配置渲染 [src/wallfacer/lab/render.py](../../src/wallfacer/lab/render.py) 的安全边界单测；**砍掉原计划中 `lab/builder.py` / `lab/target.py` 的低 ROI 生命周期补测**。
2. **明确 Neo4j 5 的投入产出比（ROI）边界**：
   - 保留现有的 `GraphStore` Protocol 隔离与 CI 基线，**不做增量特性投入**；
   - 日常开发、评测基准与单项目运行一律以纯 stdlib 的 `SecurityGraph`（+ 轻量 JSON 快照）为一等路径；
   - 在出现明确“必须依赖跨多仓 / 万级节点 / 跨账号 IAM 信任链多跳图遍历才能做出的攻击链决策”之前，**不再要求每次模型微调同步扩展 Cypher 查询**。
3. **量化评测基准前置（从“跑通单个靶标”转向“硬指标回归”）**：
   - 不依赖重型 KVM/SafeLine 栈，基于轻量可控 HTTP 靶桩 + `LocalRuleSandbox` + 真实规则快照建立包含 **真阳性（TP）、负样本（TN 防误报）、WAF 有效拦截、配置漂移/路由改写** 四类场景的回归评测集；
   - 每次调整 Prompt、切换模型或重构核心引擎，必须产出 Recall / FPR / Gate 准确率 / WAF 触发率 / 无效探测率 / Token（`prompt` + `completion`）/ 耗时 P50/P95 对比。
4. **深耕核心护城河：静态审计与运行时上下文精确对齐**：
   - 用确定性 `VerificationContextCompiler` 将 `ConfigReconAgent` 与只读 live collectors 收集到的真实路由、Nginx/Ingress 改写、HTTP Method、参数载体、鉴权要求与 WAF 策略，直接编译为 Stage 3/4 的强约束输入；
   - 配合 `dispatch_verification_task` 的 Pre-flight 校验与参数化受控探针合成，将无效探测与噪音告警消灭在发包前。

### 0.2 已完成的收敛（Stage A）

| 动作 | 结果 |
| --- | --- |
| PR #6 `fix/p0-impact-gate-and-web-security` | CLOSED（被 #7 取代） |
| PR #7 `feat/lab-container-env` | MERGED → squash `4c54ca9` |
| 远端特性分支 | 两条全部删除，`origin/` 仅剩 `main` |
| P0 语义 | `ImpactLevel` 与 gate 解耦；`gate-p1-lateral` 不再因“无 crown jewel”被判 `BLOCKED` |
| Web 加固 | `innerHTML` 零残留；`Origin`/`Sec-Fetch-Site` 校验 + CSP/X-Frame-Options/X-Content-Type-Options |
| 回归 | 189 单测通过；`chain_counts_by_status == {'mitigated':1,'closed':2}` 未变 |

---

## 1. 实测基线与结构诊断

### 1.1 工程指标实测对比（收敛起点 `4c54ca9` → Sprint 2 收敛 `50b7048`）

| 指标 | 起点值 (`4c54ca9`) | Sprint 2 收敛 (`50b7048`) | 采集命令 |
| --- | --- | --- | --- |
| 核心 7 包行覆盖率 | —（全仓 81%） | **89.96%**（门禁 `--cov-fail-under=85`） | `make coverage` |
| 单测通过数 | 185 passed / 4 skipped | **205 tests OK**（skipped=4） | `make test` |
| Ruff (`src/tests/scripts` + `S`) | All checks passed | **0 issue**（含 `--select S`） | `make lint && make security-lint` |
| `mypy --strict` | **19 errors / 10 files** | **0 error（65 files，`strict = true`）** | `make typecheck` |
| 量化评测 (`wallfacer-core-eval-v1`) | 未建（依赖重型单靶烟测） | **20/20 (100.0%)**；Recall `1.0000` / FPR `0.0000` / Gate `19/19` / `probes_sent=8` / `waf_triggered=5 (62.5%)` / `wasted_probes=0` / `unexecuted_probes=1` | `make eval` |
| **radon 圈复杂度** | 785 blocks，平均 CC 6.36；`align` CC 191 / `run` CC 78 | **`align` CC 4 / `run` CC 4**（两处热点 rank F 清零，模块/会话均 `< 25`） | `radon cc src/wallfacer -s` |

> 本表是一份**冻结的 Sprint 1 → Sprint 2 收敛记录**：两列都是各自具名 commit 上的实测值。**当前**基线是文首声明的那个（`main` @ `a9c3767`，v0.5.0）；§1.3 是那一收敛点冻结的复杂度排名，**当前**实测登记册见 [docs/TECHDEBT.md](TECHDEBT.md)。

### 1.2 结构成本与断层实测表

| 维度 | 实测事实 | 文件定位 | 规划决策 |
| --- | --- | --- | --- |
| 靶场代码比重 | `src/wallfacer/lab/` 累计 ~2,400 LOC（占总源码 >11%，不含 `dev/` 与模板），其中 `builder.py` 856 行、`render.py` 759 行、`template.py` 421 行、`target.py` 271 行 | `src/wallfacer/lab/*` | **冻结形态**，只测安全写路径 |
| 图后端复杂度 | `Neo4jGraphStore` 700 LOC；核心引擎仅调用 `find_backward_paths` 与 `find_blast_radius`，纯 stdlib `SecurityGraph`（329 LOC）已完整覆盖 | `src/wallfacer/graph/neo4j_store.py`、`graph/__init__.py` | **冻结 Neo4j 增量开发**，默认 `SecurityGraph` |
| 遥测缺口 | 仅记录合并后的 `tokens_used`（`total_tokens`），缺少 `prompt`/`completion` 拆分、分阶段耗时 `elapsed_ms` 及探测/WAF/无效探测计数 | `src/wallfacer/agentcore/harness.py:29,98-118`、`agentcore/llm.py:64-96` | **Sprint 1 补齐**，服务 Sprint 2 评测 |
| 协作配置根断层 | `collaborate()` 仅传入 `resolve_workspace_code_roots(ws)`，遗漏 `resolve_workspace_config_roots(ws)` | `src/wallfacer/service/pipeline.py:181-215`（L205） | **Sprint 3 首个修复项** |
| 首轮上下文缺失 | `plan_initial()` 仅序列化极简 `chain` 摘要，未注入 Nginx 改写/Method/鉴权与 WAF 规则摘要 | `src/wallfacer/deduction/collaboration.py:903-980` | **Sprint 3 引入 `VerificationContextCompiler`** |
| 探针静态耦合 | `replay_task()` 强制命中静态 `probe.json` 才发包，否则返回 `INCONCLUSIVE / no_probe_match` | `src/wallfacer/sandbox/live.py:863-900` | **Sprint 3 改为受控参数化探针合成** |

### 1.3 复杂度 Top 10（radon，实测于 `main` @ `v0.5.0` / `a9c3767`）

| CC | 文件:行 | 函数 | 处理策略 |
| --- | --- | --- | --- |
| **192/191 → 3/4** | `graph/aligner.py` | `DeterministicEntityAligner` / `.align`（`S2-4` 已拆为 9 规则注册表） | `✅ Done`（PR `#16` / `16a8d7c`） |
| **78 → 4** | `deduction/collaboration.py` | `AsyncCollaborationCoordinator.run`（`S2-5` 已拆为 `CollaborationPhase` FSM） | `✅ Done`（`S2-5`） |
| 103 | `sandbox/probe_synthesis.py:440` | `synthesize_live_probe` | 登记 [docs/TECHDEBT.md](TECHDEBT.md)，按需拆分 |
| 79 | `cli/commands/run.py:54` | `handle_pipeline` | 登记 [docs/TECHDEBT.md](TECHDEBT.md)，按需拆分 |
| 67 | `lab/template.py:499` | `validate_document` | 登记 [docs/TECHDEBT.md](TECHDEBT.md)，按需拆分 |
| 60 | `workspace/runs.py:482` | `_build_run_record` | 登记 [docs/TECHDEBT.md](TECHDEBT.md)，按需拆分 |
| 60 | `sandbox/probe_profile.py:447` | `load_probe_profile` | 登记 [docs/TECHDEBT.md](TECHDEBT.md)，按需拆分 |
| 56 | `closure/brief.py:77` | `build_remediation_brief` | 登记 [docs/TECHDEBT.md](TECHDEBT.md)，按需拆分 |
| 56 | `workspace/discovery.py:74` | `discover_workspace` | 登记 [docs/TECHDEBT.md](TECHDEBT.md)，按需拆分 |
| 50 | `agentcore/strategist_tools.py:280` | `validate_dispatch_preflight` | 登记 [docs/TECHDEBT.md](TECHDEBT.md)，按需拆分 |
| 47 | `closure/planner.py:49` | `_extract_chain_context` | 登记 [docs/TECHDEBT.md](TECHDEBT.md)，按需拆分 |
| 46 | `agentcore/config_tools.py:190` | `_parse_yaml_sections` | 登记 [docs/TECHDEBT.md](TECHDEBT.md)，按需拆分 |

### 1.4 覆盖洼地与处置策略

| 模块 | 覆盖率 | 未覆盖 | 处置策略 |
| --- | --- | --- | --- |
| `lab/waf.py` | **0%** | 29 | **Sprint 1 必测**（全仓唯一允许变更控制面的写路径） |
| `lab/builder.py` / `lab/target.py` | 31% / 33% | 303 / 93 | **冻结，不追测试覆盖**（核心包门禁剔除 `lab/` 绑架） |
| `cli/commands/{workspace,lab,common,source}.py` | 31%~60% | 174 | 随入口与评测按需补测，不单独列高优 Sprint |
| `agentcore/llm.py` | 48% | 26 | **Sprint 1 随遥测拆分一并补测** |
| `collectors/live/{wazuh,safeline}.py` | 53% / 67% | 97 / 73 | **Sprint 3 随上下文对齐补齐只读契约测试** |

### 1.5 本地环境注意（影响复现）

- pip 默认指向 `http://mirrors.tencentyun.com/pypi/simple`，该镜像代理被重置 → **必须显式换源**；
- 系统无 `ensurepip` → **无法创建带 pip 的 venv**，只能用 `--user --break-system-packages`；
- pypi.org 与 files.pythonhosted.org 直连可达。

```bash
python3 -m pip install --user --break-system-packages \
  --index-url https://pypi.org/simple pytest pytest-cov ruff mypy radon
```

---

## 2. Sprint 1 — 质量门禁收口与遥测底座（Issue `#8`，已完成）

> 目标：在冻结重型基建的前提下，将工程门禁锁死，并补齐 Sprint 2 量化评测必需的细粒度成本与行为遥测。

| ID | 状态 | 任务 | 文件 | 验收标准 | 工时 |
| --- | --- | --- | --- | --- | --- |
| **S1-1** | `✅ Done` | 核心包覆盖率门禁与棘轮 | `.github/workflows/ci.yml`、`pyproject.toml` | CI 对核心引擎包（`models/graph/deduction/agentcore/sandbox/closure/service`）执行 `--cov-fail-under=85`，避免被冻结的 `lab/` 拉低（PR `#12` / `a090d6a`） | 0.5d |
| **S1-2** | `✅ Done` | `mypy --strict` 19 处错误收敛与开关启用 | `pyproject.toml`、`deduction/collaboration.py` 等 10 文件 | `strict = true` 达到 **0 error**，无 blanket ignore（PR `#12` / `a090d6a`） | 1d |
| **S1-3** | `✅ Done` | Ruff 口径归一 | `pyproject.toml:49`、`AGENTS.md` §4 | 明确 `S` 安全规则口径并保持本地与 CI 一致（PR `#12` / `a090d6a`） | 0.2d |
| **S1-4** | `✅ Done` | `lab/waf.py` 唯一控制面写路径安全单测 | `tests/test_lab_waf.py` | 覆盖非声明应用/越权目标拒绝与零写操作；`lab/waf.py` **100%** 覆盖（PR `#12` / `a090d6a`） | 0.5d |
| **S1-5** | `✅ Done` | 细粒度成本与行为遥测埋点 | `agentcore/llm.py`、`agentcore/harness.py`、`deduction/collaboration.py`、`workspace/runs.py` | 拆分 `prompt_tokens` / `completion_tokens`，记录 `elapsed_ms`、`probes_sent` / `waf_triggered` / `wasted_probes` 并持久化 `--save-run`（PR `#12` / `a090d6a`） | 1d |
| **S1-6** | `✅ Done` | 版本口径对齐与冻结边界声明 | `pyproject.toml`、`CHANGELOG.md`、`AGENTS.md` | `0.3.0` 与 `[0.3.0]` CHANGELOG 对齐（`815c787`） | 0.2d |

**Sprint 1 出口条件**：CI 核心包覆盖率门禁与 `mypy --strict src`（0 error）全绿；`tests/test_lab_waf.py` 通过；遥测 JSON 落盘可用（Issue `#8` 已关闭）。

---

## 3. Sprint 2 — 量化评测基准 + 精准热点重构（Issue `#9`，已完成）

> 目标：建立不依赖重型容器/KVM 的量化评测体系，为后续 Prompt 调优、模型切换和上下文对齐提供硬指标锚点；并在此护航下只拆解直接影响审计精准度的 2 个核心复杂度热点。
> 注：**明确砍掉原规划 `S2-7`（`lab/builder.py` / `lab/target.py` 生命周期补测）以及与核心推理无关的批量 CC 清偿。**

| ID | 状态 | 任务 | 文件 / 载体 | 验收标准 | 工时 |
| --- | --- | --- | --- | --- | --- |
| **S2-1** | `✅ Done` | 轻量评测运行器与指标面板 | `benchmarks/eval/`、`scripts/run_eval.py` | 纯 stdlib + 本地轻量 HTTP 靶桩 + `LocalRuleSandbox`，零 Docker/KVM 依赖，聚合 Recall / FPR / Gate / WAF / Token / P50 & P95（PR `#13` / `e9abfe8`） | 3d |
| **S2-2** | `✅ Done` | 20 用例回归评测样本集 | `benchmarks/eval/cases.json` | 覆盖 **TP(6) / TN(6) / WAF 拦截(4) / 配置漂移与路由改写(4)**，20/20 PASS（PR `#13` / `e9abfe8`） | 4d |
| **S2-3** | `✅ Done` | 固化评测基线与 CI 回归 | `docs/BENCHMARK.md`、`benchmarks/eval/baseline.json`、`.github/workflows/ci.yml` | 产出基线并接入 `--baseline` diff 与 `--fail-on-regression` CI 检查（PR `#13` / `e9abfe8`） | 1d |
| **S2-3b** | `✅ Done` | 遥测语义修正、纯 stdlib 结构化日志与发布工程收敛 | `deduction/collaboration.py`、`observability.py`、`py.typed`、`Makefile`、`.github/workflows/release.yml` | 1) 按 `probe_executed` 拆清 `probes_sent` / `wasted_probes` / `unexecuted_probes` 并修正 `waf_triggered` 判据与评测分母，重算 `baseline.json`；2) 新增纯 stdlib `wallfacer.observability`（`contextvars` + JSON line）接入执行链；3) 补 `src/wallfacer/py.typed`、顶层 `Makefile`（`make check`）与 `release.yml` `SHA256SUMS` + provenance attestation（PR `#14` / `50b7048`） | 0.5d |
| **S2-4** | `✅ Done` | 精准重构 #1：`aligner.align` 规则表化 | `src/wallfacer/graph/aligner.py`、`tests/test_aligner_rules.py` | 抽出 `AlignmentRule` / `AlignmentContext` / `AlignmentMatch` 与 `DEFAULT_ALIGNMENT_RULES` 9 条规则表，`align` 由 CC 191 降至 **CC 4**（全模块最高 CC 18）；补全每条规则边界测试、固定种子不变量与 `orders-benchmark` 12 条对齐边黄金回归，评测基线零退化（PR `#16` / `16a8d7c`） | 3d |
| **S2-5** | `✅ Done` | 精准重构 #2：`collaboration.run` 状态机显式化 | `src/wallfacer/deduction/collaboration.py`、`tests/test_collaboration_fsm.py` | 抽出 `CollaborationPhase` 枚举 + `COLLABORATION_TRANSITIONS` 转移表 + `_CoordinatorSession`，`run` 由 CC 78 降至 **CC 4**（新增方法最高 CC 11）；补表驱动状态机/版本/优先级裁剪与并发交错不变量测试，**评测基线零退化** | 3d |

**Sprint 2 出口条件**：一条命令完成全量评测并生成 `docs/BENCHMARK.md` 基线；`aligner.align` 与 `collaboration.run` 两处 rank F 热点清零且评测分数无退化；形成“改 Prompt/换模型/改引擎先跑 eval diff”的铁律。

---

## 4. Sprint 3 — 核心深水区（Issue `#10`，两段式交付）

> 为防止 12 项任务在同一迭代周期内并行导致主线失焦，Sprint 3 明确拆分为两段连续交付：
> - **M3-A（主线上下文对齐 · `v0.4.0-rc1`）**：`S3-1`..`S3-6` 优先闭环，不被容器仿真基础设施阻塞；
> - **M3-B（运行时仿真沙箱 · `v0.4.0`）**：`SB-1`..`SB-5` 在 M3-A 主线指标验证后接续交付（`SB-6` 保持 P3 延后）。

### 4.1 M3-A — 静态审计与运行时上下文精确对齐（`S3-1..S3-6`）

> 目标：打通 `ConfigReconAgent` / 只读 live collectors 与 Stage 3/4 载荷验证之间的数据断层，用精确的静态+运行时约束驱动探测，显著降低误报率、无效探测率与 Token 消耗。

| ID | 状态 | 任务 | 文件 | 验收标准 | 工时 |
| --- | --- | --- | --- | --- | --- |
| **S3-1** | `✅ Done` | 修复协作阶段配置根断层 | `src/wallfacer/service/pipeline.py` (`resolve_workspace_collaboration_roots`) | `collaborate()` 向 `AsyncCollaborationCoordinator` 传入合并后的 `resolve_workspace_code_roots(ws) + resolve_workspace_config_roots(ws)`，使 Stage 3/4 可读取 Nginx/Compose/WAF 配置文件 | 0.5d |
| **S3-2** | `✅ Done` | 确定性 `VerificationContextCompiler` | `src/wallfacer/models.py`、`src/wallfacer/deduction/context_compiler.py` | 零 LLM Token 成本，沿 `AttackChain` 编译强类型 `VerificationContext`：1) **入口契约**（叠加 Nginx/Ingress `location`/`rewrite` 后的真实外部路径、HTTP Method、参数载体、鉴权前提）；2) **防线画像**（WAF `block`/`detect_only`、生效规则族/正则摘要、EDR 策略）；3) **Sink 判据**（漏洞类型与无害触发特征） | 4d |
| **S3-3** | `✅ Done` | `ThreatStrategistAgent` 首轮约束注入 | `src/wallfacer/deduction/collaboration.py`、`agentcore/strategist_tools.py` | `plan_initial()`、`react_to_observations()` 与 `expand_chain_anchor` 自动携带脱敏后的编译态 `VerificationContext`（PR [#29](https://github.com/kentzjh-cmd/cyber-wallfacer/pull/29) / `3d50692`） | 2d |
| **S3-4** | `✅ Done` | `dispatch_verification_task` Pre-flight 约束校验 | `src/wallfacer/agentcore/strategist_tools.py`、`deduction/collaboration.py` | 在入队前对探测请求做确定性拦截（路由偏差 / Method 不匹配 / 重复撞击已阻断规则载荷）并返回结构化原因；不计入发包且记录 `preflight_rejections` 遥测（PR [#29](https://github.com/kentzjh-cmd/cyber-wallfacer/pull/29) / `3d50692`） | 3d |
| **S3-5** | `✅ Done` | `LiveHttpSandbox` 参数化受控探针合成 | `src/wallfacer/sandbox/live.py`、`tests/test_live_{probe_synthesis,collectors_contract}.py` | 在严守 loopback/RFC1918、无破坏性 canary、预算熔断边界的前提下，支持从 `VerificationContext` + `ExploitHypothesis` 自动实例化请求，摆脱对静态手写 `probe.json` 的强绑定；补 `collectors/live/{safeline,wazuh}.py` 只读契约单测（`feat/m3a-live-probe-synthesis`） | 4d |
| **S3-6** | `✅ Done` | 多模型评测对比与回归验收 | `docs/BENCHMARK.md` | 在 Sprint 2 同一套评测集（至少覆盖 **2 个不同 LLM 模型**）跑出前后对比：验证 **FPR 下降、无效探测率下降、WAF 拦截判准率上升、单次审计 Token 与平均轮次下降** | 2d |

**M3-A 出口条件**：在 `docs/BENCHMARK.md` 上证明对齐增强版在 2 个不同模型上均显著优于 Sprint 2 基线（FPR、无效探测率、Token 成本三项正向改善），且 `juice-shop-container` 实弹冒烟无需手写专属新探针即可覆盖目标路径。

### 4.2 M3-B — 运行时仿真沙箱（Runtime Emulation Sandbox，`SB-1..SB-6`）

> **⚠️ 已被 [docs/SANDBOX_PLAN.md](SANDBOX_PLAN.md) 收敛替代（2026-12-04）**：本节 `SB-1`..`SB-6` 保留为历史立项依据，
> 实际执行以 SANDBOX_PLAN 的 `S0`..`S5`（里程碑 `SB-A`/`SB-B`/`SB-C`）为准。差异：新增 **L1 契约靶标（零 Docker）**
> 与**结论强度分层**、**trivy 移出 CI**，并新增**真实实验对接约束**（SANDBOX_PLAN §11）。逐项映射见 SANDBOX_PLAN §9。

> 目标：把当前「纸面」的全栈双容器编排（`generate_sandbox_compose` 仅渲染 YAML 字符串、无执行器）落地为一个**自包含、确定性、可进 CI 的运行时仿真环境**，实证三类门控：**运行时环境配置检查**、**系统漏洞分析**、**WAF 规则分析**，并首次将 **EDR 静默（`EDR_EVASION`）从静态快照推断升级为沙箱实测证据**。
> 定位：与 `S3-5`（参数化探针合成）互补——S3-5 解决「探针怎么来」，本节解决「探针打到哪里、打完看什么」。不触碰已冻结的 `lab/` 模板体系。

#### 拓扑（单 compose，`internal: true`，发布端口仅绑定 `127.0.0.1`）

```text
sandbox-net (internal)
├─ waf-nginx        nginx + modsecurity (CRS)，audit log 挂出供 event_id 解析
│    └─→ target      Ubuntu 容器：web app + SQLite（DB 合并在目标容器内，零额外容器）
│                     ├─ provisioning → runtime-config.json（真实路由/nginx 改写/鉴权/env 快照）
│                     └─ trivy 扫描 → baseline.json（系统漏洞基线快照）
├─ edr-manager      EDR 控制平面（CI 档：纯 stdlib MockEdrControlPlane）
│    └─← edr-agent   目标容器内 agent 桩（心跳 + 按策略上报告警）
└─ canary-imds      真 Mock IMDS（169.254.169.254 路径 + 固定 credential 响应）
```

关键取舍：**DB 使用 SQLite 合并在目标容器内**（与 `orders-benchmark` 语义一致、少一个容器）；`wazuh-manager` 单容器验收档（复用 `collectors/live/wazuh.py` 只读适配器）作为 optional profile 延后交付，不进 CI。

| ID | 状态 | 优先级 | 任务 | 文件 | 验收标准 | 工时 |
| --- | --- | --- | --- | --- | --- | --- |
| **SB-1** | `✅ Done` | P1 | compose 拓扑硬化：真 Mock IMDS（169.254 路径 + canary credential）、coraza audit log 挂载、healthcheck、镜像 pin、资源限制与只读挂载 | `src/wallfacer/sandbox/local.py`（`generate_sandbox_compose`）、`templates/` | 渲染出的 compose 具备有语义的 canary 响应；audit log 可被 `event_id_pattern` 解析；全部镜像 pin tag、无 `latest`；模板单测覆盖新语义 | 1d |
| **SB-2** | `✅ Done` | P1 | `MockEdrControlPlane`（纯 stdlib HTTP 控制平面）：agent 注册/心跳（`agent_status: online/offline`）、策略分发（`policy_mode: block/detect_only`）、告警查询 API + 目标容器内 agent 桩（心跳 + 按策略规则上报告警） | 新增 `src/wallfacer/sandbox/edr_plane.py` | 对上层暴露与 `EdrCollector` 相同的只读快照契约；零第三方依赖；`policy_mode` 切换即时生效；单测覆盖心跳/策略/告警三面 | 2d |
| **SB-3** | `✅ Done` | P1 | 沙箱内快照生产者：provisioning 产出 `runtime-config.json`（真实路由/nginx 改写/Method/鉴权/env）+ trivy 产出 `baseline.json` → 挂载到 `sandbox/artifacts/` 并原样喂现有 `collectors/{nginx,baseline}.py` 离线管道进图谱 | `sandbox/` provisioning 脚本、`src/wallfacer/sandbox/` | 配置漂移检测（静态审计 vs 运行时快照）与 P2 门控判定消费沙箱实测快照；零新判定代码，仅快照生成 | 1.5d |
| **SB-4** | `✅ Done` | P1 | EDR 静默实测：沙箱 `SUPPORTED_STAGES` 扩展 `EDR_EVASION`，新增 `observe_edr(chain, window)` 协议方法；探针重放后按相关性窗口查询控制面告警（复用 `WAZUH_RULE_TACTICS` tactics 映射） | `src/wallfacer/sandbox/{__init__,local,live}.py`、`src/wallfacer/deduction/engine.py` | sink 触发 + 窗口内无告警 → `edr_silent_observed` 证据 + `BYPASSED`；sink 触发 + 仅 detect_only 告警 → 「可见不可阻断」证据；`gate-p1-edr` 可选消费实测证据（保留静态快照推断为降级路径） | 2d |
| **SB-5** | `❄️ Frozen` | P2 | factory 第三档 `kind: compose` 执行器（`up → health → replay → down`，subprocess 显式参数列表）+ docker 不可用/超时优雅降级到 L0 并记录 `sandbox_backend=downgraded` 遥测；`benchmarks/eval` 增加 L1 冒烟用例（CI 无 docker 时 skip） | `src/wallfacer/sandbox/factory.py`、`benchmarks/` | 降级路径结论为 `INCONCLUSIVE` 而非假成功；eval 冒烟在无 docker 环境 skip 不红 | 2d |
| **SB-6** | `❄️ Deferred` | P3 | `wazuh-manager` 单容器验收档（仅 55000/1514/1515，不拉 indexer/dashboard）对接 `collectors/live/wazuh.py` 冒烟 | `templates/`、`docs/` | manual-only optional profile；`EdrCollector` 快照契约与 Mock 档一致，factory 开关切换 | 延后 |

**SB 出口条件**：E2E 起一套内存 ≤ 512MB（wazuh 验收档另计）；CI 仅跑 Mock 档；EDR 静默场景产出可落盘 `Evidence`（无证据禁写结论护栏不变）；不新增任何 Python 第三方依赖。

---

## 5. Sprint 4 — 轻量化 Agent 入口暴露（Issue `#11`，已排期）

> 目标：在审计内核与评测指标过硬之后，将能力以最小摩擦暴露给外部 Coding Agent 与 CI 流水线。Web 工作台深度美化与复杂连接器延后。

| ID | 状态 | 任务 | 验收标准 | 工时 |
| --- | --- | --- | --- | --- |
| **S4-1** | `✅ Done` | `wallfacer gaps --json` | 输出带版本号的稳定结构化缺口清单（`{gap_type, evidence, impacted_chains, suggested_action}`），动作与 `agentcore` 工具一一对应 | 3d |
| **S4-2** | `✅ Done` | manifest 轻量 Schema 校验 + `wallfacer discover --dry-run` | stdlib 实现 `wallfacer.yaml` 与 `options` 校验（精确报错路径）；`discover` 自动嗅探源码/IaC/代理配置产出候选 manifest diff，**默认不写盘**，需 `--write` | 5d |
| **S4-3** | `✅ Done` | 零依赖 `wallfacer mcp`（stdio MCP Server）+ 越权测试 | 暴露 `record_gate_verdict` / `query_graph` / `replay_in_sandbox` / `read_code_context`，**全部复用 `agentcore` 证据与权限护栏**；必含外部 Agent 尝试无证据写 `CLOSED` 被拦截的负向单测 | 5d |
| **S4-4** | `✅ Done` | `skills/wallfacer/SKILL.md` + 本仓 CI 无人值守 | 提供面向 Claude Code / Codex 的标准剧本；本仓库 CI 接入 `wallfacer run --format sarif` 产出 SARIF 扫描结果 | 2d |

**Sprint 4 出口条件**：外部 Coding Agent 可通过 `discover` → `gaps --json` → `mcp` 完成端到端验证与修复闭环，且机制上无法绕过 `enforce_verdict_evidence`。

---

## 6. 里程碑与发布

| 里程碑 | 覆盖 Sprint | Issue | 版本 | 当前进度 | 发布判据 |
| --- | --- | --- | --- | --- | --- |
| **M1 门禁与遥测** | S1 | `#8` | `v0.3.0` | `✅ 6/6 (100%)` | 核心包覆盖率与 `mypy --strict` 门禁生效；`lab/waf.py` 补测；细粒度 Token/耗时/探测遥测上线；版本号对齐 |
| **M2 评测与精准清偿** | S2 | `#9` | `v0.3.1` | `✅ 6/6 (100%)` | 20 案例评测集、正交遥测口径、stdlib 日志、`docs/BENCHMARK.md` 与 `aligner.align` / `collaboration.run` rank F 清零全部完成，评测零退化 |
| **M3-A 上下文精确对齐** | S3 (主线) | `#10` | `v0.4.0-rc1` | `✅ 6/6 (100%)` | `VerificationContextCompiler` + Pre-flight 校验 + 参数化探针上线；在 ≥2 个 LLM 模型上跑赢 M2 基线指标 |
| **M3-B 运行时仿真沙箱** | S3 (增补) | `#10` | `v0.4.0` | `✅ 18/28 (64%, L2 Frozen)` | 按 [docs/SANDBOX_PLAN.md](SANDBOX_PLAN.md) 的 `SB-A`/`SB-B`/`SB-C` 交付：L1 契约靶标（零 Docker）+ L2 真实最小闭环 + EDR 静默实测 + 结论强度分层；真实实验对接约束（G1–G6）满足，`SB-6` 延后 |
| **M4 Agent 入口闭环** | S4 | `#11` | `v0.4.0` | `✅ 4/4 (100%)` | `gaps --json` + `discover` + `mcp` + `SKILL.md` 齐备，外部 Agent 闭环与证据护栏负测通过 |
| **M5 真实上游靶场闭环** | S5 | — | `v0.4.0` | `✅ 6/6 (100%)` | 以真实上游开源项目（SearXNG，commit `4101794`）跑通完整白盒闭环：182 findings → 152 链 → 20 条带 source-to-sink 路径 → 实弹 SSRF 确认 → 5 条排序补救方案；过程中修复 4 项**通用**平台缺陷 |
| **M6 运行时 EDR 证据闭环** | S6 | — | `v0.4.0` | `✅ 3/3 (100%)` | `edr_evasion` 门控从静态姿态快照升级为运行时证据，并精确归属到监控该链靶机工作负载的 EDR 智能体；实测推翻了快照结论（`policy_mode=block` → `edr_silent_observed`，门控翻转为 bypassed） |
| **M7 自动化补救闭环** | S7 | — | `v0.5.0` | `✅ 4/4 (100%)` | MCP `wallfacer_get_remediation_brief` 工具、良性对照闭环回归护栏（拦截破坏正常请求的过宽修复），以及可直接贴进 PR 的 `pr_proof_block` 全部交付 |
| **M8 多语言静态提取器** | S8 | — | `v0.5.0` | `✅ 4/4 (100%)` | 在 Python 与 TypeScript/Express 之外，新增 **Go**（`net/http`、Gin、Echo、Chi）与 **Java Spring**（Spring Boot / Spring MVC）的零依赖路由、认证中间件与调用图提取，统一挂在共享的 `CodeStructureExtractor` 协议之下 |
| **M9 真实公网蓝队试点与登录态闭环** | S9 | — | `v0.6.0` | `✅ 4/4 (100%)` | 在远端云主机完成端到端蓝队试点（`usememos/memos v0.18.2` + 公网 HTTPS ModSecurity OWASP CRS + SSH 直连隧道 + 远端 `wazuh-agent` → 本地 Manager），交付 `AuthSessionProvider` + `verify_tls`、Go 跨文件路由组传播、`${ENV_VAR}` 占位符豁免与自建 Nginx/宿主机缓解建议（[docs/MEMOS_CLOUD_PILOT_REPORT.md](MEMOS_CLOUD_PILOT_REPORT.md)） |
| **M10 Coding Agent 接入、访问控制审计与 CVE 验证** | S10 | — | `v0.6.0` | `✅ 4/4 (100%)` | 带 `disabled_layers` 的 MCP 引导式冷启动接入、带差分探针的多角色 IDOR/BOLA 与鉴权绕过审计、带升级闭环的系统/组件 CVE 可达性验证，以及非破坏性 P1–P3 CVE 动态运行时验证（PR `#68`–`#71`，详见 [docs/TASKS.md](TASKS.md) §4.7） |
| **M11 确定性 APT 逆推核心与全局咽喉点收敛** | S11 | — | `v0.6.0` | `✅ 5/5 (100%)` | `PrimitiveType` + 控制面适用性矩阵（严禁基于盲区控制面执行 P1 早剪枝）、正交 `detection_coverage`、`deduce_from_crown_jewels()` + `Assume Breach`、跨链贪心 Choke Point 排序，以及 `benchmarks/eval/` 0-Token 回归用例 |
| **M12 双图探索谱系、可复核证据收据与 ModelPool 路由** | S12 | — | `v0.6.5` | `✅ 7/7 (100%)` | 纯 stdlib `ExplorationGraph`（追加写 `exploration.jsonl` + `TRACE_REF` + `audit_anchors`，Neo4j 保持冻结）、指纹失效 `--resume-run`、`CodeAuditAgent` ↔ `ConfigReconAgent` 线索回流与 `agent_engine.py` 预算透传、`TerminationReason`、`HttpReceipt` + 逐字引用校验（保留 `raw_ref`），以及 `ModelPool` 路由（优先级列表、429/500/超时自动冷却切换、Planner/Worker 分级路由） |
| **M13 意图驱动闭环、只读防御 Worker、技能契约与刹车** | S13 | [#84](https://github.com/kentzjh-cmd/cyber-wallfacer/issues/84) | `v0.7.0` | `✅ 7/7 (100%)` | `AuditIntent` / `WorkerReceipt` + 意图租约与 0-intent 完成语义、首批 Trivy/Semgrep 只读 Worker（argv 前缀白名单 + nonce 隔离，排除红队进攻性二进制工具）、内部 `playbooks/` + 机器可校验技能契约（`test_skill_contract.py`）、有界 `select_many` 非破坏性探针、Coverage Delta 停滞刹车，以及实弹沙箱与逆推引擎的按需拆解 |
| **M14 高级 APT 平面、MCP 扩充与轻量可视化** | S14 | — | `v0.8.0` | `🔜 1/4 (25%)` | M14-1 已交付（正交 `HOST`/`CLOUD` P2 适用性 + Identity Pivot + 局部 Gate/Edge 级 `requires_all` AND 前置条件）；剩余：ControlPlane/CI 与 K8s RBAC/NetworkPolicy/IAM 离线快照夹具、MCP 暴露 Assume Breach / Choke Point / 增量恢复，以及 `web/` 轻量 SVG/Mermaid 覆盖率与谱系面板 |

---

## 7. 风险与对策

| 风险 | 概率/影响 | 对策 |
| --- | --- | --- |
| 评测集样本本身存在偏差或过拟合靶桩 | 中/中 | 样本必须包含真实代码/配置/WAF 规则快照的负样本与改写样本；至少在 2 个不同 LLM 上跑对比 |
| `VerificationContext` 编译丢失边界情况导致误拦合法探测 | 中/高 | Pre-flight 校验只拦截“确定性冲突”（如路由不存在/Method 绝对不匹配），不确定时放行并在评测集跟踪 Recall 变化 |
| `aligner.align` 与 `collaboration.run` 拆解引入隐蔽回归 | 中/高 | 先落 S2-1~S2-3 评测基线再重构；单 PR ≤ 400 行，用 `orders-benchmark` 12 条对齐边 + 评测集双保险 |
| 覆盖率门禁上线后因冻结目录波动拉红 CI | 中/中 | 门禁作用域明确限定为核心引擎包（`models/graph/deduction/agentcore/sandbox/closure/service`），不与 `lab/` 绑定 |
| 外部 Agent 通过 MCP 绕过证据守卫 | 低/高 | MCP 服务端强制复用 `agentcore.enforce_verdict_evidence` 与红线校验，配套负向回归测试 |
| 跨 `run_id` 复用已证伪 `Intent` 在代码或配置变更后掩盖新引入风险 | 中/高 | 将探索图证伪缓存键绑定到关联资产/文件内容指纹（复用 `paths.py` 与 `attributes.py` staleness 机制），任何变更自动失效旧证伪 |
| M13 一次性封装过多外部安全 CLI 导致子进程安全边界与 CI 矩阵膨胀 | 高/中 | M13 首批收敛为 **Trivy**（SCA/SBOM + IaC）与 **Semgrep**（定向 SAST）两个只读 Worker，统一走 `WorkerReceipt` 契约；Grype/OSV-Scanner/Checkov/OPA 预留协议扩展点 |
| 通用 AND-OR 超图遍历引发路径爆炸并破坏 `AttackChain` / SARIF / MCP 消费端 | 中/高 | M14 将合取条件限定为局部 Gate/Edge 级 `requires_all` 前置条件而非完整超图枚举，保持 `AttackChain` 数据契约平滑兼容 |
| 自主 Planner 循环在无新发现时持续空转烧 Token | 高/中 | `ModelPool` 分级路由/冷却已在 M12 落地（Planner 走强推理档，检索/提取 Worker 走低成本或本地档）；并在 M13 将 Coverage Delta 停滞刹车内置进 `CollaborationBudget` |

---

## 8. 明确不做与冻结清单（本轮）

- ❄️ **冻结靶场形态扩展**：KVM 模式（`templates/juice-shop-node.yaml`、`dev/vm/`）标记只读维护，**不新增靶场模板**，不做 `lab/builder.py` / `lab/target.py` 的低 ROI 覆盖率补测；
- ❄️ **冻结 Neo4j 新特性开发**：保持 `GraphStore` 接口兼容与现有 CI 集成，不再为单机分析新增重型 Cypher 逻辑，默认走 `SecurityGraph`；
- ❌ **不引入新的运行时第三方依赖**：保持 `models.py` 及核心路径纯 Python stdlib 可移植性；
- ❌ **不做全面降 CC 运动**：除 `aligner.align` 与 `collaboration.run` 外，其余高 CC 函数仅登记 [docs/TECHDEBT.md](TECHDEBT.md) 按需重构；
- ❌ **延后低杠杆功能**：Web 工作台 UI 深度美化、AWS/阿里云/Defender 在线连接器、多租户与审批流。（Go/Java AST 抽取器与 Web SSE 实时推送通道原列于此，二者已分别作为 **M8** 与 `#54` 只读仪表盘工作交付，不再属于延后范围。）
- ❌ **明确放弃核心流程之外的重型平台基建（ARTEX 对标收敛）**：跨 run 持久化记忆库 / 通用 Agent Memory DB、OpenAPI 契约、进程级 worker 并发重写、独立 ADR 目录与贡献者扩展手册，均不纳入本轮 Sprint，确保单人迭代聚焦在 M2 重构与 M3 静态-运行时上下文对齐。（Web SSE 实时推送通道原列于此，已随 `#54` 只读仪表盘工作交付，不再属于放弃范围。）

---

## 9. M10 之后防御侧演进路线图（`M11–M14`，`v0.6.0` ~ `v0.8.0`）

> **演进定位**：严格保持 Cyber Wallfacer 的蓝队白盒防御与**非利用式验证（Non-Exploitative Verification）**定位——不引入主动漏洞利用载荷或自动化进攻执行，而是围绕两条主线升级：（1）**Agent 编排与双图数据交换**（`ExplorationGraph` + `AuditIntent` + 只读防御 Worker + `ModelPool`）；（2）**APT 级攻击链逆推核心**（`PrimitiveType` 控制面适用性矩阵 + Crown-Jewel 双向逆推 + Identity Pivot / 局部 AND 条件 + 跨链 Choke Point 收敛）。
> **排期原则**：按“最低风险、最快见效”排序——先落地纯 0-Token 确定性引擎修复与全局咽喉点排序（`M11`），再铺平双图谱系底座与多模型容错（`M12`），随后开放带收敛刹车的 `AuditIntent` 编排与只读工具层（`M13`），最后补齐高级 APT 平面采集、MCP 暴露与轻量工作台可视化（`M14`）。

### 9.1 `M11–M14` 三条不可妥协护栏

1. **0-Token 确定性快路径不可退化**：基础同步、跨层对齐、确定性 P1–P3 剪枝、`cve_verifier.py` 静态初筛与 `wallfacer-core-eval-v1`（20/20）回归基线持续零 LLM 可运行。
2. **证据强绑定与防注入隔离**：所有结论保留 `evidence_refs` / 源码行号校验与 `enforce_verdict_evidence`；外部扫描器输出与代码注释文本进入 Planner 前统一做 Schema 归一化与 Prompt-Injection Framing。
3. **轻量自研内核与冻结边界**：继续基于 `src/wallfacer/agentcore/` 演进，不引入新的运行时 Python 第三方依赖；**Neo4j 保持冻结**（`ExplorationGraph` 与 `audit_anchors` 采用纯 stdlib 落盘在 `runs/<run_id>/`）。

### 9.2 阶段总览

| 里程碑 | 目标版本 | 主题 | 核心解决的痛点 | 关键产出 |
| --- | --- | --- | --- | --- |
| **M11** | `v0.6.0` | 确定性 APT 逆推核心与全局咽喉点收敛 | 应用层越权（`IDOR`/`AUTH_BYPASS`）被 EDR 盲区误剪枝、单 `CODE_SINK` 锚点局限、单链点状修复杠杆低 | `PrimitiveType` 控制面适用性矩阵、正交 `detection_coverage`、`deduce_from_crown_jewels()` + `Assume Breach`、跨链贪心 Choke Point 排序、0-Token 回归用例 |
| **M12** | `v0.6.5` | 双图谱系底座、可复核证据收据与 `ModelPool` | 阶段间丢失线索；预算耗尽与正常完成无法区分；`chains.json` 丢弃 `raw_ref`；单模型 429/500 中断任务 | 纯 stdlib `ExplorationGraph`（`exploration.jsonl` + `TRACE_REF`）+ `audit_anchors`、指纹失效 `--resume-run`、`agent_engine.py` 预算透传、`TerminationReason`、`HttpReceipt` + 逐字引用校验、`ModelPool` 冷却与分级路由 |
| **M13** | `v0.7.0` | 意图驱动闭环、只读 Worker、技能契约与刹车 | 单向瀑布流僵化；缺少 SCA/SAST/IaC Worker 与深度 CVE 剧本；技能与模型静默漂移；单探针局限 | `AuditIntent` / `WorkerReceipt` + 租约与 0-intent 完成、Trivy/Semgrep Worker（argv 白名单 + nonce 隔离，排除红队二进制工具）、内部 `playbooks/` + `test_skill_contract.py`、有界 `select_many` 非破坏探针、Coverage Delta 刹车 |
| **M14** | `v0.8.0` | 高级 APT 平面、MCP 暴露与轻量可视化 | P2 主机/出向门控未按原语隔离导致误判应用层漏洞、缺少身份切换与合取前置条件、CI/K8s/IAM 真实快照采集偏薄、工作台覆盖率与收敛视图缺失 | 正交 P2 适用性（`HOST`/`CLOUD`）+ Identity Pivot + 局部 Gate/Edge `requires_all` 前置条件、ControlPlane/CI 与 K8s RBAC/NetworkPolicy/IAM 快照夹具、MCP 暴露（`Assume Breach` / Choke Point / 增量恢复）、轻量 SVG/Mermaid 工作台面板 |

---

## 10. 当前可执行队列（v0.5.0 之后）

1. **`S3-1` + `S3-2`（`✅ Done`）**：已修复 `collaborate()` 配置根断层并落地纯 stdlib 确定性 `VerificationContextCompiler`（PR `#28`）；
2. **`S3-3` + `S3-4`（`✅ Done`）**：已在 `ThreatStrategistAgent` 注入脱敏后的 `VerificationContext`，并在 `dispatch_verification_task` 落地确定性 Pre-flight 约束校验与 `preflight_rejections` 遥测；
3. **`S3-5`（`✅ Done`）**：已在 `LiveHttpSandbox` 落地受控参数化探针合成（含无破坏性 canary、安全 Method 与合成预算熔断护栏）并补齐 `collectors/live/{safeline,wazuh}.py` HTTP 级只读契约单测（`feat/m3a-live-probe-synthesis`）；
4. **`S3-6`（`✅ Done`）**：`≥2` 模型对比验收已接入，**M3-A** 出口达成（双真实 LLM `glm-5.3-flash` / `deepseek-v4.1-flash`，0.0000 FPR、~3.8k–5.6k tokens/turn）；
5. **M3-B（`✅ Done (L2 Frozen)`）**：[docs/SANDBOX_PLAN.md](SANDBOX_PLAN.md) 的 `S0`–`S5` 收敛已交付；L2 `compose-lite` 执行器冻结，优先本地 L3 实弹靶场 + L1 Twin 组合；
6. **M4（`✅ Done`）**：`wallfacer gaps --json`、`wallfacer discover --dry-run`、零依赖 `wallfacer mcp` 服务与 `skills/wallfacer/SKILL.md` 全部就位；
7. **M5 + M6（`✅ Done`）**：真实上游 SearXNG 闭环与运行时 EDR 证据归属已归档于 [docs/SEARXNG_LAB_REPORT.md](SEARXNG_LAB_REPORT.md)；
8. **M7 + M8（`✅ Done`，`v0.5.0`）**：MCP 补救简报与良性对照护栏、Go / Java Spring 静态提取器已落地；
9. **M9（`✅ Done`，`v0.6.0`）**：真实公网蓝队试点（`usememos/memos v0.18.2` + 公网 HTTPS OWASP CRS + 远端 Wazuh + 声明式登录态闭环）已归档于 [docs/MEMOS_CLOUD_PILOT_REPORT.md](MEMOS_CLOUD_PILOT_REPORT.md)（PR `#63`–`#66`）；
10. **M10（`✅ Done`，未发版，面向 `v0.6.0`）**：MCP 引导式接入、IDOR/BOLA 与鉴权绕过审计、CVE 可达性与 CVE 动态运行时验证已合入（PR `#68`–`#71`）；
11. **M11（`✅ Done`，面向 `v0.6.0`）**：确定性 APT 逆推核心（`PrimitiveType` 控制面适用性矩阵、正交 `detection_coverage`、`deduce_from_crown_jewels()` / `Assume Breach`）、跨链贪心 Choke Point 收敛，以及 0-Token 回归用例（`benchmarks/eval/apt_m11_cases.json`）；
12. **M12–M13（`✅ Done`，`v0.6.5` ~ `v0.7.0`）与 M14（`📋 Planned`，`v0.8.0`）**：双图 `ExplorationGraph`（`exploration.jsonl`）+ `TerminationReason` + `HttpReceipt` 逐字校验 + `ModelPool` 分级路由/冷却（`M12`）、带租约的 `AuditIntent` 闭环 + Trivy/Semgrep Worker（nonce 隔离、不引入红队二进制工具）+ 内部剧本与 `test_skill_contract.py` + 有界 `select_many` 探针 + Coverage Delta 刹车（`M13`），以及正交 P2 适用性（`HOST`/`CLOUD`）+ Identity Pivot / 局部 AND 条件 + 新平面快照 + MCP 与轻量工作台面板（`M14`），并按 [docs/TECHDEBT.md](TECHDEBT.md) 规则对触碰到的复杂度热点按需拆分。M14 之后候选方向（`M15`）：基于有状态多步沙箱探针的应用层多漏洞级联，以及受证据门控的代码侧业务逻辑漏洞动态发现。

> 完整实时状态与逐项依赖追踪请随时查看 [docs/TASKS.md](TASKS.md)。
