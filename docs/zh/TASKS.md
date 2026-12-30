# 执行任务看板（Live Task Board）

> **基线**：@ `d84d666` / `v0.13.0`（N1–N6、Phase 4 及 ExplorationFSM / FindingCritic / 4 轴增量引擎 `PR #204–#212` 已交付）。
> **文档状态**：v0.13.0——N7 阶段的实时看板（N1–N6 与增量引擎已交付）。已交付里程碑 M1–M16-A 归档于 [DELIVERED_MILESTONES.md](DELIVERED_MILESTONES.md)。
> **配套文档**：[PRD](PRD.md) · [系统架构](ARCHITECTURE.md) · [迭代计划](ITERATION_PLAN.md) · [已交付里程碑](DELIVERED_MILESTONES.md) · [技术债登记](TECHDEBT.md) · [仓库约定](../../AGENTS.md)

---

## 0. 看板约定

- **任务 ID** 为 `N<阶段>-<序号>`。阶段范围与理由见 [ITERATION_PLAN.md](ITERATION_PLAN.md)；规范性要求见 [PRD.md](PRD.md) §6。
- **状态标签**：`🔜 Next`（可开始）、`🚧 In progress`、`📋 Planned`、`✅ Done`、`❄️ Frozen`、`❌ Dropped`。
- **一次只推进一项任务**，除非任务明确标注可并行。
- **任务完成的定义**：验收标准通过、新契约有测试覆盖、中英文文档保持镜像一致，且 `CHANGELOG.md` 记录用户可见变更。
- **目标契约不是已交付事实。** 引入目标契约的任务必须保持旧字段可读，并在测试证明之前把新行为标注为目标。

---

## 1. 阶段总览

| 阶段 | 优先级 | 主题 | 版本（暂定） | 看板章节 | 退出标准 |
| --- | --- | --- | --- | --- | --- |
| **N1** | P0 | 面向真实攻击链的语义纠偏 — **✅ 已完成（`N1-1a`..`N1-6`）** | `v0.9.0` | §2 N1 看板（已交付） | PRD §7.2 第 1–4 条与第 8–11 条；20/20 评测不变；离线夹具（含非代码 Workspace）在 CI 绿色 — 全部满足 |
| **N2** | P1 | MCP 优先的易用性与产品化 — **✅ 完成（`N2-5`、`N2-1`..`N2-4`、`N2-6`）** | `v0.10.0` | §3 N2 看板（已交付） | 优先交付 MCP 层信号与走廊工具（`N2-5`）；未修改仓库或纯 IaC/K8s/Trivy 目录上的免 Docker 引导路径 — 全部达成 |
| **N3** | P1 | 证据与状态连续性 — **✅ 完成（`N3-1`..`N3-6`）** | `v0.10.x` | §4 N3 看板（已交付） | PRD §7.2 第 5–6 条；状态化闭合重放；动作实例截断成本与 K8s 建议性动作类型 — 全部达成 |
| **N4** | P2 | 层间对等与阶段深度 — **✅ 完成（`N4-0`..`N4-4`）** | `v0.11.0` | §5 N4 看板（已交付） | PRD §7.2 第 12 条（`L13`）；真实产品按层指标；在线只读云/K8s 层 — 全部达成 |
| **N5** | P0 | Agent 优先的有机融合、防幻觉与防模型偷懒 — **✅ 完成（`N5-1`..`N5-5`）** | `v0.12.0` | §6 N5 看板（已交付） | 零新增硬编码单品类/单语言解析器；伪造锚点 100% 拦截；未审查外部侵入面全程追踪闭环 — 全部达成 |
| **N6 与 Phase 4** | P0 | 对抗性最小阻力前沿、ExplorationFSM、FindingCritic 与 4 轴增量引擎 — **✅ 完成（`PR #150–#151`、`#204–#212`）** | `v0.12.x` | §6b N6 看板（已交付） | Teedy `6/6` 批次 `fsm_converged`、`FindingCritic` 客观分层落地、Exp-A/B/C/D 增量矩阵实测通过 — 全部达成 |
| **N7** | P0 | 开放标准漏斗、GitHub 原生 CI 与蓝队运营 — **✅ 已完成（`N7-0`..`N7-4`）** | `v0.13.0` | §6c N7 看板（已交付） | `impact_router.py <= 500 LOC`；SARIF/CycloneDX/OCSF 与求值 IaC/网关 IR 零 Token 夹具全绿；SARIF/OpenVEX 导出与 GitHub Action 闭环验证通过 |
| **N8** | P0 | Token 效率、证据包、Stage 6 验证与活文档收口 — **🚧 进行中（`N8-1`..`N8-4`）** | `v0.13.x` | §6d 当前阶段看板 | `N8-1`/`N8-2` 已交付，`N8-3` 经 Stage 6 A/B 证伪剪枝，`N8-4` 活文档收口进行中 |

---

## 2. 已交付阶段看板 — N1（语义纠偏）

| ID | 状态 | 优先级 | 任务 | PRD / ARCH 引用 | 依赖 | 目标文件 | 验收标准 | 交付记录 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| **N1-1a** | ✅ Done | P0 | 显式锚点角色（终局/高价值、暴露/缺陷、控制上下文修饰器）、Crown Jewel 作为一等输入、走廊-攻击链合流规则与 4 条零 token 缺陷断言 | PRD §6.1、§6.11、§3.1；ARCH §4.3、§9.2 L7、L11 | — | `src/wallfacer/models.py`、`src/wallfacer/deduction/engine.py`、`src/wallfacer/deduction/engine_impact.py`、`src/wallfacer/workspace/discovery.py`、`src/wallfacer/closure/planner.py` | 每个锚点声明角色：从终局/高价值目标出发的逆向推演构建**潜在暴露走廊**（Assume Breach 上下文，不替业务判断 IAM 合规性）；只有走廊与暴露/缺陷原语合流时才实例化为 `AttackChain`；控制上下文修饰器绝不发起链；发现提出 crown jewel 候选且影响评估对高价值目标分级；零 token 测试断言未识别锚点类型不回退 `code_sink`、暴露/控制类锚点保留在 Choke Point 可控集合中、控制缺口信号不单独成链、无缺陷走廊保持为走廊；20/20 评测不变 | 已实现（`AnchorRole`、`ExposureCorridor`、`deduce_exposure_corridors()`、分级 `assess_impact()`、发现 `crown_jewel_candidates`、planner 可控集合修复）；由 `tests/test_n1_anchor_roles.py` 测试；20/20 评测不变 |
| **N1-1b** | ✅ Done | P0 | 全层 `RiskSignal` 契约与按到高价值目标可达性排序的信号枚举（带按层限量）、`unconsumed_signals` 暴露及分阶段切到 `deduce_all_signals()` 默认 | PRD §6.1、§3.1；ARCH §4.2–§4.3、§9.2 L7 | N1-1a | `src/wallfacer/deduction/signals.py`（新增）、`src/wallfacer/deduction/engine.py`、`src/wallfacer/service/pipeline.py`、`src/wallfacer/service/gaps.py`、`src/wallfacer/cli/app.py`、`src/wallfacer/cli/commands/run.py` | 暴露/身份/基线/CVE/EDR/WAF/代码 sink 信号被枚举、去重、按到高价值目标的可达性与影响等级排序，并以按层限量作为体积保护手段；`gaps`/`coverage` 输出 `unconsumed_signals`；无代码层的 Workspace 能产出排序链；切换默认前先在 Gogs/评测验证限量；`deduce_all_sinks()` 仍可用；20/20 评测不变 | 已实现（`signals.py` 的 `RiskSignal`/`DEFAULT_SIGNAL_CAPS`/`SignalRanking`/`enumerate_risk_signals`/`rank_signals`/`unconsumed_signal_summary`；`engine.deduce_all_signals()`；`pipeline.deduce(detect_mode='signals'|'sinks', signal_caps=...)`；gaps `unconsumed_signals`）；由 `tests/test_n1_signals.py` 覆盖；20/20 评测不变 |
| **N1-2** | ✅ Done | P0 | 三态门控认识论模型（`configured`/`effective`/`verified`）+ 环境 `scope` + 证据分级的认识论状态 + run 级剪枝失效 | PRD §6.2、§6.8；ARCH §5.3、§5.7、§9.2 L2–L3 | N1-1b | `src/wallfacer/models.py`、`src/wallfacer/deduction/engine_gates.py`、`src/wallfacer/deduction/engine_p3.py`、`src/wallfacer/deduction/engine.py`、`src/wallfacer/deduction/policies.py`、`src/wallfacer/workspace/runs.py`、`src/wallfacer/service/gaps.py`、`src/wallfacer/cli/render.py`、`src/wallfacer/cli/sarif.py` | `ControlGate` 报告认识论状态与 `scope`；纯 `configured` 绝不剪枝、缓解或闭合；经适用性/绕过分析并记录 `scope` 的 `effective` 可剪枝或映射为旧 `MITIGATED`，但不闭合也不产出 `SANDBOX_CONFIRMED`（保持 20/20 评测绿色）；只有 `verified` 可闭合或经验确认；认识论状态是证据分级的，因此 `effective` 判定必须携带支撑它的适用性/绕过分析证据（裸的 `epistemic_state` 字段是缺陷，因为 `enforce_verdict_evidence` 只检查判定是否带有证据）；剪枝决策记录门控/证据/`scope` 并在对齐或快照指纹变化时失效（`L13` 按层时间戳失效后移至 `N4-0`）；测试覆盖全部转移 | 已实现（`EpistemicState`、`ControlGate.epistemic_state`/`scope`/`resolved_epistemic_state`、`AttackChain.is_blocked`/`blocking_gate` 以 `allows_prune` 为准、`PruningDecision` + `build_pruning_decision()`、`enforce_epistemic_grading()`、`invalidate_stale_pruning_decisions()`）；由 `tests/test_n1_gates.py` 覆盖；20/20 评测不变 |
| **N1-3** | ✅ Done | P0 | 正交 `reachability` × `exploitability` 链状态；没有反向路径则不生成单节点链；`no_route` 链不计入风险权重 | PRD §6.3；ARCH §5.4、§9.2 L4、L11 | N1-2 | `src/wallfacer/models.py`、`src/wallfacer/deduction/engine.py`、`src/wallfacer/closure/planner.py`、`src/wallfacer/cli/render.py`、`src/wallfacer/cli/sarif.py`、`src/wallfacer/service/gaps.py` | `no_route` 链绝不报告为 `exploitable`，且不参与 Choke Point 排序；没有反向路径的锚点产出 `reachability = no_route` 加覆盖缺口，而不是伪造的单节点 `[anchor]` 链；两个轴都出现在 JSON/SARIF/报告中；旧 `ChainStatus` 可清晰映射 | 已实现（`Reachability`/`Exploitability`、`AttackChain.reachability`/`exploitability`、无路径锚点转为 `no_route` 标记链、`deduce_chains(allow_single_node_fallback=False)` 为 `deduce_all_sinks`/评测保留旧回退、`gap-no-route-*` 覆盖缺口、`rank_choke_points` 排除 `no_route`）；由 `tests/test_n1_reachability.py` 覆盖；20/20 评测不变 |
| **N1-4** | ✅ Done | P1 | 正向、反向与爆炸半径遍历的带类型攻击转移允许表（附确定性路径权重），以及只来自带类型转移路径的 Choke Point 候选集合 | PRD §6.7、§6.11；ARCH §4.4、§9.2 L5、L12 | N1-3 | `src/wallfacer/graph/__init__.py`、`src/wallfacer/deduction/engine_paths.py`、`src/wallfacer/deduction/engine_impact.py`、`src/wallfacer/closure/planner.py` | 遍历按关系类型使用显式允许表；不可穿越的上下文边不再膨胀爆炸半径；路径按确定性规则排序；Choke Point 可控节点候选集合只来自带类型的攻击转移路径，因此爆炸半径过近似不再抬高 `cut_ratio` / `cumulative_cut_ratio` | 已实现（`graph/transitions.py` 带类型允许表 + 权重 + `typed_blast_radius_nodes`/`typed_path_node_ids`/`rank_paths_by_transition_weight`；`deduction/transitions.py` 兼容垫片；`engine_paths.find_forward_paths` 与 `engine_impact.collect_typed_blast_radius` 使用该允许表；`planner._collect_chain_choke_candidates` 只从带类型转移路径取候选；`tests/test_n1_transitions.py`）；20/20 评测不变 |
| **N1-5** | ✅ Done | P0 | 真实产品精确率基线：纯 stdlib `SecurityGraph` 上免 Docker 可跑的离线五层快照、Gogs/SearXNG 标注夹具与非代码 Workspace 夹具（每次 PR CI 必跑） | PRD §6.9、§7.2 第 4 条与第 10 条；ARCH §10、§9.2 L9 | N1-3 | `benchmarks/real/`（新增）、Gogs 回归 harness、`.github/workflows/` | 离线快照夹具无需 Docker 在每次 PR 运行，并报告按层召回/精确率与噪声削减（反映 N1-2 门控与 N1-3 `no_route` 剔除）及可复现命令；夹具集包含一个非代码 Workspace（Terraform/K8s/IAM 快照），使 PRD §7.2 第 1 条能在代码仓库之外被验证；实时 Docker/Neo4j 靶场 harness 保留为可选 | 已实现（`benchmarks/real/fixtures.json` + `README.md`、`src/wallfacer/service/real_baseline.py` 的 `run_fixture_suite()`/`evaluate_fixture()`、`scripts/run_real_product_baseline.py`、CI 步骤“Run offline real-product precision baseline (no Docker)”、`tests/test_n1_real_baseline.py`）；夹具：Gogs v0.14.4、SearXNG 与非代码 K8s/IAM/CI Workspace；20/20 评测不变 |
| **N1-6** | ✅ Done | P0 | N1 契约的评测刷新、文档与镜像同步、CHANGELOG 记录 | PRD §7.2；ARCH §10 | N1-1a..N1-5 | `benchmarks/eval/*`（新套件文件）、`docs/*`、`docs/zh/*`、`CHANGELOG.md` | 新的零 token 用例覆盖信号、限量、`unconsumed_signals`、锚点角色正确性与走廊合流、三态门控、证据分级、run 级剪枝失效、正交状态、转移与 Choke Point 候选集合健全性；既有 20/20 套件保持不变；`make docs-guard` 通过 | 已实现（`benchmarks/eval/n1_contract_cases.json` + `tests/test_n1_contract_eval.py` 覆盖 19 个 N1 契约用例；N1-1a..N1-5 的文档/镜像同步；CHANGELOG 的 N1 条目；`make docs-guard` 通过）；20/20 套件保持不变 |

---

## 3. 看板 — N2（MCP 优先的易用性与产品化）

| ID | 状态 | 优先级 | 任务 | PRD / ARCH 引用 | 依赖 | 目标文件 | 验收标准 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| **N2-5** | ✅ Done | P0 | **（N2 第一顺位——MCP 易用性优先）** 层信号、潜在暴露走廊、`unconsumed_signals` 与上下文查询的 MCP 工具 | PRD §1、§5；ARCH §7.2 | N1-1b | `src/wallfacer/cli/mcp_server.py` | 外部 Agent 在 N1-1b 后即可通过 stdio JSON-RPC 查询层信号、潜在暴露走廊、`unconsumed_signals`、覆盖度与缺口 | 已实现（`cli/mcp_server.py` 中的 `wallfacer_layer_signals`、`wallfacer_exposure_corridors`、`wallfacer_unconsumed_signals`、`wallfacer_context_query`；记录于 `skills/wallfacer/SKILL.md` 及打包副本；`tests/test_n2_mcp_layer_tools.py`）；20/20 评测不变 |
| **N2-1** | ✅ Done | P1 | 从未修改仓库**或纯 IaC/K8s/Trivy 快照目录**到排序风险报告的免 Docker 上手路径，并把非 HTTP 修复标注为建议性 / 不可闭合 | PRD §4、§6.1、§6.11；ARCH §8、§6.6、§9.2 L12 | N1-6 | `src/wallfacer/cli/`、`src/wallfacer/service/onboarding.py`、`src/wallfacer/closure/planner.py`、文档 | 一条引导命令路径在无 Docker 的全新机器上同时支持代码仓库与纯 IaC/K8s/Trivy 目录，产出带显式覆盖缺口的排序报告；非 HTTP 修复（`sg_tighten` / `iam_least_privilege` / `baseline_harden` / `edr_policy_harden`）被标注为建议性且在当前仅 HTTP 验证契约下不可闭合，而不是作为有效果保证或可闭合选项呈现 | 已实现（`wallfacer onboard` 与 `run_guided_onboarding()`、按内容嗅探非代码 IaC/K8s/IAM/Trivy 发现、`RemediationOption.advisory`/`closable`/`closure_note`、沙箱分级与自动闭合不再闭合建议性修复、`select_remediation_option` 优先选择可闭合选项、`tests/test_n2_onboarding.py`）；20/20 评测不变 |
| **N2-2** | ✅ Done | P1 | PR 门禁与 GitHub Action：diff 感知门禁、基线抑制、SARIF 上传 | PRD §5；ARCH §8 | N2-1 | `.github/workflows/`、`src/wallfacer/cli/sarif.py`、新增 diff 门禁模块 | 只有新引入的可达风险才让门禁失败；SARIF 正常上传；既有发现可建立基线 | 已实现（`service/diff_gate.py` `evaluate_pr_gate()`/`build_baseline()`、`wallfacer gate` CLI、`scripts/run_pr_gate.py`、含 `upload-sarif` 的 `.github/workflows/pr-gate.yml`、`.wallfacer/baseline.json`、`tests/test_n2_pr_gate.py`）；20/20 评测不变 |
| **N2-3** | ✅ Done | P1 | 决策优先报告：噪声削减、已确认链、锚定率、闭合证明与 Top Choke Points | PRD §5、§6.11、§7；ARCH §8、§6.6、§9.2 L12 | N1-6 | `src/wallfacer/cli/render.py`、`src/wallfacer/web/` | 报告首屏在原始发现之前展示五个决策视图，其中包含 Top Choke Points 及其各自切断的高危路径占比；Choke Point 已由默认流水线计算并渲染在链之上，因此这是用 golden 测试固化 CLI 与 Web 契约，而不是新的渲染工作 | 已实现（`service/decision_report.py` `build_decision_report()` 输出五个视图；CLI JSON `decision_report` 与 Markdown/文本 Decision Summary 置于链列表之前；Web `get_status`/`deduce` 载荷与仪表盘 Decision Summary 卡片优先渲染；`tests/test_n2_decision_report.py`）；20/20 评测不变 |
| **N2-4** | ✅ Done | P1 | 层优先 Web 上下文矩阵 | PRD §3、§5；ARCH §8 | N1-6 | `src/wallfacer/web/` | 工作台在一屏内展示按层覆盖度、信号来源、控制姿态与缺口 | 已实现（`service/layer_context.py` 的 `build_layer_context_matrix()` 输出 `wallfacer.layer_context.v1`：按层的 `sources`/`signal_count`/`cap`/`asset_count`/`control_posture`/`gaps` 以及 `unconsumed_signals`；Web 新增 `GET /api/workspaces/<pid>/context-matrix` 与仪表盘 Context Matrix 卡片并置于首位；`tests/test_n2_layer_context.py`）；20/20 eval 不变 |
| **N2-6** | ✅ Done | P1 | 打包、快速开始与文档镜像更新 | PRD §5；ARCH §8 | N2-1..N2-5 | `pyproject.toml`、`README.md`、`docs/*`、`docs/zh/*` | 干净 wheel 安装后按快速开始即可使用，无需额外依赖；镜像保持一致 | 已实现（`tests/test_n2_packaging_quickstart.py` 固定零运行时依赖、`py.typed`、`SKILL.md`/剧本/靶场资产 package-data、版本与 pyproject 一致性，以及 README 快速开始命令对真实 CLI 解析器；`scripts/verify_blank_client_wheel.py` 现在也会在干净 wheel 中执行 `wallfacer onboard` 与 `wallfacer gate`；README 与 `docs/zh/README.md` 快速开始新增 PR 门禁步骤，ARCH §10 记录打包契约）；镜像保持一致，`make docs-guard` 通过 |

---

## 4. 看板 — N3（证据与状态连续性）

| ID | 状态 | 优先级 | 任务 | PRD / ARCH 引用 | 依赖 | 目标文件 | 验收标准 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| **N3-1** | ✅ Done | P1 | 分层锚定验证：配置引用、云/K8s 只读 receipt、运行时观测窗口 | PRD §6.6；ARCH §6.2、§9.2 L8 | N1-6 | `src/wallfacer/guardrails/confinement.py`、`src/wallfacer/models/`、新增锚定验证器 | 每层产出带哈希/行范围或 receipt 窗口的可验证锚点；非代码锚点与代码锚点同等分级与报告 | 已实现（`guardrails/layered_anchors.py` 的 `AnchorLayer`/`AnchorKind`/`LayeredAnchor`/`verify_layered_anchor`/`verify_layered_anchors`/`layered_anchor_summary` 输出 `wallfacer.layered_anchor.v1`：`code_quote`/`config_quote` 校验受限文件行号区间+逐字引用+内容指纹，`cloud_receipt` 要求只读调用加摘要，`runtime_window` 要求有序 ISO-8601 时间戳；MCP 工具 `wallfacer_verify_layered_anchor` 暴露该能力；`tests/test_n3_layered_anchors.py`）；20/20 eval 不变 |
| **N3-2** | ✅ Done | P1 | `ChainStep` 能力模型：前置条件、原语、适用控制、后置条件/能力增量 | PRD §6.4；ARCH §5.1、§9.2 L1 | N1-4 | `src/wallfacer/models.py`、`src/wallfacer/deduction/engine.py`、`src/wallfacer/cli/render.py`、`src/wallfacer/cli/sarif.py` | 链步骤携带带类型能力；无步骤的旧链仍可加载与渲染 | 已实现（`models.py` 的 `CapabilityKind` + `ChainStep`；`deduction/chain_steps.py` 的 `derive_chain_steps()`/`step_capability_handoff()`；推演引擎为每条链挂接 `AttackChain.steps`；`steps` 仅在填充时序列化到 run 产物、CLI JSON 与 Neo4j 往返；`tests/test_n3_chain_steps.py`）；20/20 eval 不变 |
| **N3-3** | ✅ Done | P1 | 将 M15 状态化 receipt 作为后置条件证据挂接到链步骤 | PRD §6.4、§6.8；ARCH §6.3、§6.5、§9.2 L1 | N3-2 | `src/wallfacer/agentcore/session_tools.py`、`src/wallfacer/sandbox/http_session.py`、`src/wallfacer/workspace/runs.py` | receipt 绑定到步骤 ID；run 产物保持向后兼容；报告中出现步骤级证据 | 已实现（`derive_chain_steps()` 从节点的状态化会话 `receipt_ids` 填充 `ChainStep.receipt_ids`，仅非空时序列化；run `summary.json` 携带 `step_receipt_ids`；CLI Markdown/文本报告渲染带 receipt 的 Steps 表；`tests/test_n3_step_receipts.py`）；20/20 eval 不变 |
| **N3-4** | ✅ Done | P1 | M16-B 锚定策略：分层锚定与运行时观测的阈值与门控规则 | PRD §6.6；ARCH §6.2、§9.2 L8 | N3-1 | `src/wallfacer/agentcore/`、`src/wallfacer/service/gaps.py` | 锚定率与未锚定观测缺口使用分层规则；阈值可配置并有测试 | 已实现（`service/anchoring_policy.py` 的 `AnchoringPolicy`/`resolve_anchoring_policy`/`evaluate_anchoring_policy` 输出 `wallfacer.anchoring_policy.v1`，`min_anchoring_rate`/`layers`/`require_layered_anchor` 阈值读取自 `verification.options.anchoring_policy`；`analyze_workspace_gaps()` 报告策略结果并在违规时产出 `gap-anchoring-<rule>` 缺口；`tests/test_n3_anchoring_policy.py`）；20/20 eval 不变 |
| **N3-5** | ✅ Done | P1 | 状态化多步闭合评测（例如泄露 → 凭证 → 特权操作） | PRD §7.2 第 5 条；ARCH §6.5–§6.6、§9.2 L1/L10 | N3-2、N3-3 | `benchmarks/eval/`（新增状态化套件）、`src/wallfacer/closure/planner.py` | 多步链表示为一条链，经 receipt 验证，并在保持良性对照下闭合 | 已实现（`closure/stateful.py` 的 `evaluate_stateful_closure()`/`step_receipt_map()` 输出 `wallfacer.stateful_closure.v1` — 闭合要求每一步都被中和且良性对照保持；MCP `wallfacer_replay_stateful_closure` 接受可选 `chain_id` 并返回步骤级 `stateful_closure`；新增零 token 套件 `benchmarks/eval/n3_stateful_closure_cases.json` + `tests/test_n3_stateful_closure.py`）；20/20 eval 不变 |
| **N3-6** | ✅ Done | P1 | 动作实例截断成本、Kubernetes 建议性动作类型，以及 `ChainStep` 之后的跨层 AND/OR 截断杠杆建模 | PRD §6.11；ARCH §6.6、§9.2 L12 | N3-2、N1-4 | `src/wallfacer/closure/planner.py`、`src/wallfacer/closure/brief.py`、`src/wallfacer/models.py` | `_CHOKE_POINT_SPEC` 节点类型常量被动作实例成本（规则条数、受影响工作负载、爆炸面）替换，使"边缘加 N 条规则"与"在共享控制处一刀截断"可比；Kubernetes `NetworkPolicy` 与 RBAC 绑定拥有自己的建议性修复动作类型；跨层最小割 / 集合覆盖建模遵守 `ChainStep` 前置条件，使 `requires_all` 条件不再过近似单点杠杆；非 HTTP 修复保持显式建议性（不做重型离线策略模拟器） | Implemented（`_action_instance_cost()` 在节点类型基线上叠加动作实例成本（WAF `rule_count`、NetworkPolicy `pod_selector_selects_all`）；`k8s_network_policy_deny` / `k8s_rbac_least_privilege` 加入 `ADVISORY_ACTION_TYPES`，并由 `_k8s_action_type()` + `plan_remediations()` 产出；`ChokePointRecommendation.advisory` 在 JSON/MCP/Web/决策报告/Markdown 中渲染；`_chain_step_cut_eligible()` 把位于未满足 `ChainStep` AND 前置条件之后的节点移出集合覆盖；`tests/test_n3_action_cost.py`）；20/20 eval 不变 |

---

## 5. 看板 — N4（层间对等与阶段深度）

| ID | 状态 | 优先级 | 任务 | PRD / ARCH 引用 | 依赖 | 目标文件 | 验收标准 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| **N4-0** | ✅ Done | P2 | 按层上下文新鲜度、跨层时间漂移缺口与以按层时间戳为键的剪枝失效（在线连接器前置） | PRD §6.10、§6.8；ARCH §3.4、§9.2 L13 | N1-6 | `src/wallfacer/models.py`、`src/wallfacer/workspace/runs.py`、`src/wallfacer/service/gaps.py`、`src/wallfacer/deduction/engine.py` | 每层记录快照时间戳与采集模式（离线 vs 在线）；跨度超阈值时报告跨层时间漂移缺口；时间偏斜路径上的 `effective` 声称与剪枝决策随之降级或失效；剪枝失效以按层时间戳为键 | 已实现（`agentcore/layer_freshness.py` 的 `LayerSnapshot`/`collect_layer_snapshots()`/`evaluate_layer_freshness()` 输出 `wallfacer.layer_freshness.v1`；`sync_sources()` 给节点打上 `collected_at` + `collection_mode`；`analyze_workspace_gaps()` 产出 `gap-cross-layer-time-drift` 并返回 `layer_freshness`；`degrade_gates_on_skewed_layers()` 降级 `effective` 门控声称；`PruningDecision.layers`/`layer_timestamps` + `invalidate_stale_pruning_decisions(layer_timestamps=…)` 只失效时间真的移动的层；`tests/test_n4_layer_freshness.py`）；20/20 评测不变 |
| **N4-1** | ✅ Done | P2 | 在线只读云/K8s 连接器（仅 `Describe*`/`Get*`/`List*`） | PRD §4；ARCH §3.3 | N4-0 | `src/wallfacer/collectors/live/` | 连接器仅执行只读调用，凭证只以环境变量名引用，并有离线 mock 测试 | 已实现（`collectors/live/k8s.py` 的 `K8sApiClient`/`K8sSnapshotExporter` — 仅 GET，`token_env` bearer token 永不落盘；`collectors/live/aws_iam.py` 的 `AwsIamApiClient`/`AwsIamSnapshotExporter` — 仅 `Get*`/`List*`/`Describe*`，凭证以环境变量名引用，签名器可注入；两者写出的快照由 `CloudCollector` 归一化，与离线清单完全一致；registry 的 `k8s`/`aws-iam` provider 支持 `online_readonly`；`wallfacer source pull` 已分发；`tests/test_n4_live_connectors.py`）；20/20 评测不变 |
| **N4-2** | ✅ Done | P2 | ATT&CK 对齐阶段词汇与前置条件元数据（吸收原 N1-5） | PRD §6.5；ARCH §5.5、§9.2 L6 | N3-2 | `src/wallfacer/models.py`、[ARCHITECTURE.md](ARCHITECTURE.md) §5.5 | 阶段名称覆盖执行、凭证访问、发现、命令与控制、收集/外泄与影响；可选前置条件在不破坏 P1→P2→P3 顺序的前提下参与评估；旧阶段值仍可加载 | 已实现（`KillChainStage` 现有 13 个取值 — 新增 `execution`、`credential_access`、`discovery`、`command_and_control`、`collection_exfiltration`；`default_priority` 把 P1→P2→P3 扩展到新阶段；`ATTACK_STAGE_MAPPING`/`AttackStageMapping` 为每个阶段给出 ATT&CK `tactic`、`technique_hints` 与可选 `precondition`；`stage_attack_metadata()` 以 `stage_attack` 序列化进 CLI 门控载荷；`stage_precondition_satisfied(stage, available=…)` 在不改变顺序的前提下评估前置条件；`tests/test_n4_attack_stages.py`）；20/20 评测不变 |
| **N4-3** | ✅ Done | P2 | 跨层组合式多漏洞级联 | PRD §6.4；ARCH §5.1、§9.2 L1 | N3-5 | `src/wallfacer/deduction/`、`src/wallfacer/closure/` | 两个及以上漏洞通过能力传递组合成一条带 receipt 的链 | 已实现（`deduction/composition.py` 的 `compose_chains()` / `ChainComposition` / `composition_summary()` — 含未满足前置条件的后缀链与每个产出该能力的可达前缀链组合，产出含合并路径、门控、带 `composed_from` 的重新编号步骤与双方 receipt 的组合；被阻断或 `no_route` 的前缀永不交接；不修改输入）；`closure/composed.py` 的 `evaluate_composed_closure()` 仅在每个组合步骤都被阻断且良性对照通过时判定闭合；`build_decision_report()` 暴露 `composed_chains`；`deduction.engine`/`service.pipeline` 暴露 `compose_multi_vulnerability_chains()`/`compose_chains()`；`benchmarks/eval/n4_composition_cases.json` + `tests/test_n4_composition.py`）；20/20 评测不变 |
| **N4-4** | ✅ Done | P2 | 真实产品按层精确率/召回率评估与可选经验层级 | PRD §7.2；ARCH §10、§9.2 L10 | N1-5、N3-5 | `benchmarks/`、`docs/BENCHMARK.md` | 至少两个真实产品公布按层指标；可选经验层级仍标注在 `compose`/`lab` 之下 | 已实现（`service/per_layer_metrics.py` 的 `build_per_layer_metrics()`/`write_per_layer_metrics()`/`render_per_layer_markdown()` 输出 `wallfacer.per_layer_metrics.v1`；`scripts/run_per_layer_metrics.py` 发布 `benchmarks/real/per_layer_metrics.json`，含 gogs 与 searxng 的按层召回率/精确率 — 在 664 / 278 条链上 `noise_reduction` 分别为 0.6988 / 0.5000；`EMPIRICAL_TIER_ORDER` 使可选经验层级排在 `rule < twin < compose < lab`，并记录 `empirical_tier_rank` 让更弱声称可见；`docs/BENCHMARK.md` R1–R4 发布该表；`tests/test_n4_per_layer_metrics.py`）；20/20 评测不变 |

---

## 6. 已交付阶段看板 — N5（Agent 优先融合、防幻觉与防模型偷懒）

| ID | 状态 | 优先级 | 任务 | PRD / ARCH 引用 | 依赖 | 目标文件 | 验收标准 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| **N5-1** | ✅ Done | P0 | 双源持久化图契约（`provenance`、`review_status`、`layered_anchors`）、基于内容哈希的过期失效与存储往返 | PRD §6.12；ARCH §1.1、§7.2 | N1–N4 | `src/wallfacer/models.py`、`src/wallfacer/graph/__init__.py`、`src/wallfacer/graph/neo4j_store.py`、`src/wallfacer/graph/snapshot.py` | 已实现（`GraphProvenance`/`ReviewStatus`/`EdgeOrigin.AGENT_ANCHORED`、`SecurityNode`/`SecurityEdge` 字段、`is_suppressed` 识别 `REFUTED`、collector 重同步保留审查状态、纯 stdlib `graph/snapshot.py`、Neo4j 往返与 `service/review_queue.py:invalidate_stale_reviews`）；由 `tests/test_n5_dual_source_graph.py` 覆盖 |
| **N5-2** | ✅ Done | P0 | 防幻觉 MCP 注图与附证据排除闸门（`wallfacer_assert_finding`、`wallfacer_assert_link`、`wallfacer_refute_item`） | PRD §6.12；ARCH §7.2 | N5-1 | `src/wallfacer/cli/mcp/assert_refute.py`、`src/wallfacer/guardrails/layered_anchors.py` | 已实现落库前机械调用 `verify_layered_anchor()`；`_CONFIG_BASENAMES` 支持无扩展名代理配置（`Caddyfile`、`httpd.conf`、`apache2.conf`、`envoy.yaml`、`haproxy.cfg` 等）；缺失/篡改/越界/写操作云锚点 100% 拦截 |
| **N5-3** | ✅ Done | P0 | 防模型偷懒的持久化 `review_queue`（`wallfacer_get_review_queue`）与轻量配置文件枚举 | PRD §6.12；ARCH §7.2 | N5-1 | `src/wallfacer/service/review_queue.py`、`src/wallfacer/service/gaps.py`、`src/wallfacer/cli/mcp/orient.py` | 已实现 `build_review_queue()` + 纯路径 `discover_proxy_config_files()`（零指令正则解析）、加载时自动哈希失效回退、`wallfacer_get_review_queue` MCP 工具，并在 `gaps.py` 输出 `review_queue` 与 `gap-review-queue-incomplete` 缺口 |
| **N5-4** | ✅ Done | P1 | 将 `cli/mcp_server.py`（2,500+ 行）拆分为 `cli/mcp/` 工作流子包并重写框架型 Playbook | PRD §6.12；ARCH §7.2 | N5-1（可与 N5-2/N5-3 并行） | `src/wallfacer/cli/mcp/`、`skills/wallfacer/SKILL.md`、`src/wallfacer/playbooks/SKILL.md` | 已于 `P4-B`（PR #150）完成并在 N7 收敛：`cli/mcp_server.py` 缩减为轻量兼容壳并委托给 `cli/mcp/`，历史 33 个 MCP 工具已收敛为 **10 个标准正交原语**并配备 `_state` 游标信封（与 `SKILL.md` 字节一致） |
| **N5-5** | ✅ Done | P0 | 在未内置解析器的 Web 代理 + 应用仓库上执行零新解析器端到端验收（含篡改与失效用例） | PRD §6.12、§7.2；ARCH §10 | N5-2、N5-3、N5-4 | `tests/test_n5_agent_first_e2e.py` | 在 Apache `httpd.conf` + Caddy `Caddyfile` + Python 应用上零新增解析器跑通闭环：发现未审查配置、篡改锚点 100% 被拒、跨 MCP 实例持久化 `agent_anchored` 发现与边、支持附证据排除，并在修改文件后自动将 `refuted` 回退为 `unreviewed` |

---

## 6b. 已交付阶段看板 — N6 与 Phase 4（对抗性最小阻力前沿、咽喉点收敛与架构减负）

| ID | 状态 | 优先级 | 任务 | 目标文件 | 验收标准 |
| --- | --- | --- | --- | --- | --- |
| **N6** | ✅ Done | P0 | 对抗性最小阻力贪心前沿（`Impact * Evidence / Resistance`）、Tier 0/1/2 角色分层、多角色 `sandbox_diff_request`、运行时到源码只读跳转，以及 PHP + Java 双栈实弹验证（PR #148） | `src/wallfacer/deduction/frontier.py`、`src/wallfacer/deduction/agent_engine.py`、`src/wallfacer/sandbox/auth_matrix.py`、`src/wallfacer/agentcore/session_tools.py`、`src/wallfacer/agentcore/code_write_tools.py` | 在 Dolibarr 24.0.4（PHP）与 RuoYi-Vue v3.9.3（Java）双栈实弹验收通过，均落盘 `sandbox_confirmed exploitable` 攻击链与带收据的有状态发现（`tests/test_phase2_greedy_frontier.py`、`tests/test_cross_stack_n6_fixes.py`） |
| **P4-A** | ✅ Done | P0 | 将咽喉点与 N6 最小阻力前沿强绑定（`frontier_risk_reduction`、`top_frontier_chains_cut`、`target_summary`），统一 CLI、MCP 与 Web 多角色口径（PR #150、PR #151） | `src/wallfacer/models.py`、`src/wallfacer/deduction/frontier.py`、`src/wallfacer/closure/planner.py`、`src/wallfacer/closure/brief.py`、`src/wallfacer/web/insights.py` | 保持无环分层（`closure` 不依赖 `deduction`）；Dolibarr 实弹回归跨模型稳定将 `/install/inc.php`（#1）与 `/admin/tools/ui/components/test_buttons.php`（#3）置顶于粗粒度代理回退项之上（`tests/test_p4a_choke_frontier.py`） |
| **P4-B** | ✅ Done | P0 | 拆解 `cli/mcp_server.py`（2,525 -> 28 行兼容壳）为全员 `<700` 行的 `cli/mcp/` 子包（历史 31 -> 33 个 MCP 工具，后于 N7 收敛为 **10 个标准正交原语**），并补齐复合快照新鲜度校验（PR #150、PR #151） | `src/wallfacer/cli/mcp/*`、`src/wallfacer/cli/mcp_server.py`、`skills/wallfacer/SKILL.md` | `cli/mcp/*.py` 全员 `<700` 行；Blank-Client Wheel & Pure-MCP E2E 通过（历史 33 工具面后于 N7 收敛为 10 原语） |
| **P4-C** | ✅ Done | P1 | 在 `RecordGateVerdictTool` 中增加受控同源门禁批量传播（`propagate_to_sibling_chains` / `sibling_chain_ids`），严格维持 `enforce_verdict_evidence` 并收紧 `ControlLayer.WAF` 跨路由/跨漏洞类型防过传播护栏（PR #150、PR #151） | `src/wallfacer/agentcore/graph_tools.py`、`src/wallfacer/deduction/agent_engine.py`、`src/wallfacer/agentcore/code_write_tools.py`、`src/wallfacer/guardrails/confinement.py` | Java 同模型（`glm-5.3-flash`）Stage 3 对照中单次敲章产出由 `1.0` 提升至 `2.44` 条链（`9` 次完成 `22` 条链落盘，调用降 `59%`），同时 WAF 护栏实弹拦截非同源传播（`tests/test_p4c_gate_propagation.py`） |
| **P4-D** | ✅ Done | P1 | 将 4 个已冻结旧双 Agent 黑板文件（4,185 行）整体迁入 `src/wallfacer/legacy/`，仅在 `service/pipeline.py::collaborate()` 保留单一懒加载入口（PR #150） | `src/wallfacer/legacy/*`、`src/wallfacer/service/pipeline.py`、`tests/test_architecture_guard.py` | 消除 3 条历史跨包边；`test_legacy_package_only_lazy_imported_from_single_entrypoint` 锁死零主干新依赖，并保持 `wallfacer-core-eval-v1` 20/20 |

---

## 6c. 已交付阶段看板 — N7（开放标准漏斗与蓝队运营）

| ID | 状态 | 依赖 | 任务与目标文件 | 验收标准 |
| --- | --- | --- | --- | --- |
| **N7-0** | ✅ Done | — | **架构卫生与模块化门禁（PR #213）**：将 `src/wallfacer/service/impact_router.py` 从 `667` 行瘦身至 `<= 500 LOC`，抽出 `src/wallfacer/workspace/chain_codec.py`，统一 CLI（`cli/commands.py`）与 MCP（`cli/mcp/`）增量推演入口，并将 `_package_import_patterns` 提升为公共辅助函数 | `service/impact_router.py <= 500 LOC`；CLI 与 MCP 增量执行共享单一 service 入口；全部单测与 `wallfacer-core-eval-v1` 保持全绿 |
| **N7-1** | ✅ Done | N7-0 | **开放标准漏洞与 SBOM 接入**：在 `src/wallfacer/collectors/standards/` 新增 stdlib 适配器（`sarif.py`、`cyclonedx.py`、`ocsf.py`），接入 `wallfacer.yaml` 的 `(layer, provider)` 路由与 `AssetManifest` | 零新增核心依赖解析 SARIF 2.1.0、CycloneDX 1.5+（SBOM + VEX）与 OCSF `2002`/`2003`；脱敏零 Token 夹具断言节点/边对齐精度与增量 `RiskDelta` 确定性 |
| **N7-2** | ✅ Done | N7-0 | **通用求值 IaC 与网关/策略 IR**：新增 `src/wallfacer/collectors/standards/iac_ir.py`（`terraform show -json`、`terraform.tfstate`、渲染后的 K8s YAML）与 `gateway_ir.py`（`IngressRoute` / `PolicyRule`，统一归一 Nginx、K8s Ingress/Gateway API、Envoy/Caddy 与 WAF 导出） | 无需自研 HCL 或 Helm 模板求值器即可将云/K8s 资源与代理/WAF 规则映射为 `CloudResource` / `Exposure` / `PolicyRule`；零 Token 夹具验证跨层对齐与代理/WAF 规则差分 |
| **N7-3** | ✅ Done | N7-1 | **标准输出契约与 GitHub 原生 CI 闭环**：实现 `wallfacer export --format sarif\|openvex`（`src/wallfacer/cli/sarif.py`、`src/wallfacer/cli/openvex.py`、`src/wallfacer/cli/commands/export.py`）、`RiskDelta` PR 评论渲染器，以及可复用的 `.github/workflows/wallfacer-pr-gate.yml` | 导出的 SARIF 2.1.0 通过 Schema 校验并携带 `EvidenceTier` 与 `codeFlows`；OpenVEX 输出带实证依据的 `not_affected`/`affected` 声明；GitHub Action 在样例 PR 上成功回写 `RiskDelta` 摘要 |
| **N7-4** | ✅ Done | N7-1, N7-2 | **社区采集器插件边界**：在 `src/wallfacer/collectors/registry.py` 中实现 `wallfacer.collectors` Python `entry_points` 发现机制，在 `docs/INPUT_SPEC.md` 固化插件契约，并在 `examples/plugins/` 提供 1 个离线导出适配器模板 | 外部插件可通过 `pyproject.toml` `entry_points` 注册而无需修改核心代码；`wallfacer source catalog` 可自省发现插件规格并强制执行只读与凭证隔离规则 |

---

## 6d. 当前阶段看板 — N8（Token 效率、Stage 6 验证与活文档收口）

| ID | Status | Deps | 任务与目标文件 | 验收标准 |
| --- | --- | --- | --- | --- |
| **N8-1** | ✅ Done | N7-4 | **工具出口蒸馏与 Token 效率账本（PR #223）**：在工具出口蒸馏冗长载荷，暴露 `expand_receipt` 并输出 Token 效率遥测 | E2b Token 压降 `-79.1%`、耗时压降 `-67.4%`，护栏零放松 |
| **N8-2** | ✅ Done | N8-1 | **`UncertaintyItem` 前沿、等价类折叠、第 0 轮证据包与 `deduce_subgraph`（PR #224）**：折叠等价的**已路由**链并避免全图重推 | `deduce_subgraph` `2.55ms`（提速 `14,868×`）；折叠仅作用于控制边界已知的已路由链 |
| **N8-3** | ❌ Dropped | N8-2 | **无状态隔离短 Episode（PR #225 — 经 Stage 6 A/B 证伪剪枝）**：验证按 Episode 清空跨目标上下文 | 经 Stage 6 A/B 回归证伪后剪枝（`sandbox_confirmed` 从 `6` 跌至 `1`，耗时超标）；见 [N7_LIVEFIRE_REPORT.md](N7_LIVEFIRE_REPORT.md) §9 |
| **N8-4** | 🚧 In progress | N8-3 | **3-PR 全仓活文档收口**：将 README/AGENTS/ARCHITECTURE、PRD/ITERATION_PLAN/TASKS/INPUT_SPEC/N7 报告与 TECHDEBT/归档横幅对齐到 `main` 真值 | 3 个 PR 均通过 `make docs-guard`、`scripts/mirror_links.py --check` 与 `test_n2_packaging_quickstart.py` |

---

## 7. 跨任务护栏

| 护栏 | 执行方式 |
| --- | --- |
| 确定性内核，零 LLM 调用 | `make check` 与 `wallfacer-core-eval-v1` 离线运行；LLM 仍为可选 BYOK |
| 核心包纯 stdlib | `tests/test_architecture_guard.py` 与依赖分层规则 |
| 生产采集器只读 | 一次登录握手加 GET 请求；仅 `lab/waf.py` 可修改已声明的靶场 WAF |
| 证据支撑的判定 | `enforce_verdict_evidence`、`AttackChain.mark_closed`、`SANDBOX_CONFIRMED` 层级限制 |
| 序列化向后兼容 | 增量字段加旧字段映射；`chains.json`、SARIF、MCP 有 golden 测试 |
| 文档镜像一致 | 同一次变更内更新中英镜像；`make docs-guard` |
| 上下文保真度 | extractor/对齐变更需运行未修改上游回归并公布修复前后计数 |
| 技术债触碰即偿还 | 修改 [TECHDEBT.md](TECHDEBT.md) 所列热点时（如 `cli/commands/run.py:handle_pipeline`、`workspace/runs.py:_build_run_record`、`deduction/engine_p3.py:evaluate_p3_gates`、`closure/planner.py:plan_remediations`、`cli/render.py:_render_report`、`service/onboarding.py:check_workspace_readiness`），在能提升可读性时做局部拆分（不发起全局重构运动） |

---

## 8. 冻结与放弃清单

| 项目 | 范围 | 状态 | 理由 |
| --- | --- | --- | --- |
| 单品类/单语言硬编码正则解析器 | 在 `collectors/` 中新增 `httpd.py`、`caddy.py`、`code_php.py`、`code_rust.py` 等硬编码解析器 | ❄️ Frozen | 由模型决定发现能力上限；现有解析器仅作零 token 预热层，新栈统一走 Agent 检视 + 锚定 MCP 注图 |
| 重型靶场扩展 | 新增 KVM/容器模板、扩展 `lab/builder.py` / `target.py` | ❄️ Frozen | 基础设施编排不得挤占核心推演 |
| 图数据库扩展 | 为单项目分析扩展重量级 Neo4j Cypher 查询（接口与 CI 基线不变） | ❄️ Frozen | stdlib `SecurityGraph` 已覆盖单项目遍历 |
| 非核心平台基础设施 | 跨 run 记忆存储、Web SSE/OpenAPI/UI 美化、worker 并发重写、独立 ADR、新增运行时依赖 | ❌ Dropped | 保持零依赖确定性内核与最短产品路径 |
| 旧双 Agent 协作黑板 | `src/wallfacer/legacy/{blackboard,collaboration,collab_agents,strategist_tools}.py` | 🗑️ Removed | 已从仓库删除并由 `tests/test_architecture_guard.py::test_legacy_package_does_not_exist` 机械锁定；Stage 3/4 仅基于 `SecurityGraph` + `AsyncProbeDispatcher` 运行 |
| 本地 Web 工作台 | `src/wallfacer/web/`（`serve` CLI 子命令） | 🗑️ Removed | 已在 N7 交互面收敛中移除；MCP（`cli/mcp/`）与 CLI（`onboard`/`gate`/`export`）为唯一规范交互面 |
| 沙箱形态扩展 | 原始 SB-1..SB-6、新靶场模板、独立探针契约 | ❄️ Converged-Superseded | 通过 [SANDBOX_PLAN.md](SANDBOX_PLAN.md) 的 L0/L1/L2/L3 执行；L2 `compose-lite` 执行器保持冻结 |
| 商业安全产品专有在线 API 连接器 | 在 `collectors/live/` 中为商业厂商编写专有在线拉取器（Microsoft Defender、Qualys、CrowdStrike、Tenable、Wiz 等） | ❄️ Frozen | 个人维护缺乏商业租户与测试环境且不可持续；统一通过开放标准（SARIF、CycloneDX/VEX、OCSF）或社区 `wallfacer.collectors` 插件接入 |
| 原始 IaC 与模板求值引擎 | 自研 HCL 表达式求值器、Terraform 远程状态解析器、Helm/Kustomize Go 模板渲染器 | ❄️ Frozen | 直接解析求值后的机读产物（`terraform show -json`、`terraform.tfstate`、渲染后的 K8s YAML）与通用 Gateway/Policy IR，不重复造上游编译器 |

---

## 9. 决策记录

| 日期 | 决策 | 理由 |
| --- | --- | --- |
| v0.9 重写 | PRD 与系统架构按多层上下文平台重写；代码分析只是其中一层 | 契合产品真正的差异化与真实攻击链评估结论 |
| v0.9 重写 | 已交付 M1–M16-A 看板迁至 [DELIVERED_MILESTONES.md](DELIVERED_MILESTONES.md) | 让实时看板聚焦当前阶段 |
| v0.9 重写 | N1–N4 版本号暂定（`v0.9.0` / `v0.10.0` / `v0.10.x` / `v0.11.0`） | 个人项目；排期标签不是承诺 |
| v0.9 评审修正 | 纯 `configured` 姿态绝不能剪枝、缓解或闭合；经适用性/绕过分析并记录 `scope` 的 `effective` 可剪枝或映射为旧 `MITIGATED`，但不闭合也不产出 `SANDBOX_CONFIRMED`；只有 `verified` 可闭合或经验确认 | 消除对乐观静态姿态的顾虑与保持 `wallfacer-core-eval-v1` 20/20 不变之间的冲突 |
| v0.9 评审修正 | 将“分发与产品化”提前为 N2（位于 N3 证据与状态连续性之前），并将原 `N1-5`（阶段词汇）并入 `N4-2` | 让免 Docker 路径（含代码仓库与 IaC/K8s/Trivy 目录）在 N1 后立即到达用户手中，并避免在 `ChainStep` 落地前改动 `KillChainStage` |
| v0.9 评审修正 | `no_route` 链不计入 Choke Point 风险权重；N1-5（离线真实产品夹具）在 N1-3 后以无 Docker 方式在 CI 中必跑 | 保持可达性与可利用性正交，并让真实产品精度回归成为每次 PR 的必跑门禁 |
| v0.9 评审修正 | 锚点声明角色（终局/高价值、暴露/缺陷、控制上下文修饰器）；排序由到高价值目标的可达性与影响等级驱动，按层限量作为体积保护手段；Crown Jewel 成为一等输入 | 产品的差异化是"基于重要攻击链逆向推导"，因此跨层信号平铺不得取代高价值逆向主干 |
| v0.9 评审修正 | 锚点角色正确性由零 token 测试断言（不回退 `code_sink`、无路径不生成单节点链、锚点绝不被排除在可控集合之外、控制缺口不成链）；N1-5 增加非代码夹具 | 这些是当前代码缺陷，而不是评审措辞；否则第 1 条验收标准无法在代码仓库之外验证 |
| v0.9 评审修正 | Choke Point 健全性被拆分：候选集合与动作实例成本在 N1-4/N3-6，跨层 AND/OR 最小割排在 `ChainStep`（N3-2）之后；非 HTTP 修复自 N2-1 起标注为不可闭合 | 截断杠杆依赖步骤前置条件，且纯 IaC/K8s Workspace 不应被提供仅 HTTP 验证永远无法达成的闭合 |
| v0.9 评审修正 | 认识论状态在 N1-2 实现证据分级；按层采集时间戳、跨层时间漂移缺口与按层失效（`L13`）后移至 `N4-0` 作为在线连接器（`N4-1`）前置 | 让 N1 聚焦核心语义纠偏，同时确保在线层与离线层混跑前补齐按层新鲜度 |
| v0.9 需求对齐 | `N1-1` 拆分为 `N1-1a`（锚点角色 + 走廊-攻击链合流）与 `N1-1b`（全层限量 + 默认切换）；不含缺陷原语的纯拓扑路径保持为**潜在暴露走廊**而非 `EXPLOITABLE` 链；跨层截断明确定位为建议性（`N3-6` 不做重型非 HTTP 模拟器）；`N2-5` MCP 工具提至 N2 第一顺位 | 系统不能判断 IAM 配置是否符合业务诉求，截断建议不拍胸脯保证生产效果，且以跨层整合发现为核心、MCP 易用性优先、不锁死单一用户定位 |
| N4 交付 | N4-2 保持增量式：原有八个 `KillChainStage` 取值不变、P1→P2→P3 顺序不变，只新增 ATT&CK 对齐阶段与 `precondition` 元数据；N4-3 组合对已阻断或 `no_route` 的前缀降级（永不交接能力）且不修改输入；N4-4 只为真实上游产品发布按层指标，并让可选经验层级始终排在 `compose`/`lab` 之下（`EMPIRICAL_TIER_ORDER`） | 新契约不得破坏旧阶段加载，也不得夸大组合或经验结论强度；隐藏层级或夸大组合会让守卫变成负担 |
| v0.12 Agent 优先对齐 | 冻结新增单品类/单语言硬编码正则解析器；采用与 `EdgeOrigin`/`AttrLayer` 对齐的双源持久化融合（`N5-1`）、防幻觉 `verify_layered_anchor()` 闸门（`N5-2`）、带纯路径代理发现的防偷懒 `review_queue`（`N5-3`）及哈希过期回退；将 `cli/mcp_server.py` 拆为 `cli/mcp/` 并与 N5-2/N5-3 协同推进 | 由模型决定发现能力上限，框架负责持久化融合、防幻觉与防偷懒；并移除 N5-1 中不存在的 SQLite GraphStore 表述 |
| Phase 4 交付（`PR #150`、`PR #151`） | 通过调用方注入 `build_frontier_choke_inputs()` 将咽喉点与 N6 前沿强绑定（恪守 `closure -> deduction` 禁止边），完成 `cli/mcp/` 模块化（全员 `<700` 行、33 工具），将 `ControlLayer.WAF` 同源传播收紧至 `same_root` 或 `(same_entry + 同 vuln_type)` 并阻断冲突漏洞类型，将 4 个旧黑板文件隔离至 `src/wallfacer/legacy/` | 在不放松防幻觉底线、不破坏 20/20 评测基线的前提下，交付最小阻力防守收敛与产品化 N6 MCP 能力 |
| v0.13 收口交付（`PR #204–#212`） | 交付结构化 `ExplorationFSM` + `update_plan`、客观 `FindingCritic` / `EvidenceTier` 分级、4 轴 `AssetManifest` + `ImpactRouter` + `RiskDelta`、Stage-3 增量隔离（`preserved_cve_chains` 与 `_RULE_SEMANTIC_ATTRS`），并将 `harness.py` 瘦身至 907 行 | 经 Live-LLM Teedy 收口基准验证（`6/6` 批次 `fsm_converged`，单 Controller 变更总 Token `-89.44%`，WAF/CVE/空变更增量差分均 `0` Token） |
| N7 开放标准漏斗再校准 | 冻结个人维护的商业产品专有在线 API 连接器与原始 HCL/Helm 求值器；采用 5 进 3 出开放标准沙漏架构（SARIF 2.1.0、CycloneDX 1.5+、OCSF `2002`/`2003`、求值后 IaC IR、Gateway/Policy IR → SARIF、OpenVEX、`risk_delta.json`）与 GitHub 原生 CI 闭环 | 让使用商业扫描器/CSPM/EDR 的蓝队零厂商 API 债接入，同时让零依赖内核持续聚焦攻击链推演与增量实证 |

---

## 10. 已交付基线

M1–M16-A、Sprint 1–4 规划期、Gogs D1–D4 修复记录与已完成任务归档保留在 [DELIVERED_MILESTONES.md](DELIVERED_MILESTONES.md)。当前产品契约见 [PRD.md](PRD.md) §6 与 [ARCHITECTURE.md](ARCHITECTURE.md) §4–§6。
