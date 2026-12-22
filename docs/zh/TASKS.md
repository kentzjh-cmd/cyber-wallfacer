# 执行任务看板（Live Task Board）

> **基线**：@ `e107cf4` / `v0.8.1`（含 Gogs 靶场缺陷修复 D1–D4）。
> **文档状态**：v0.9——N1–N4 阶段的实时看板。已交付里程碑 M1–M16-A 归档于 [DELIVERED_MILESTONES.md](DELIVERED_MILESTONES.md)。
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
| **N1** | P0 | 面向真实攻击链的语义纠偏 | `v0.9.0` | §2 当前阶段看板 | PRD §7.2 第 1–4 条；20/20 评测不变；离线夹具在 CI 绿色 |
| **N2** | P1 | 分发与产品化 | `v0.10.0` | §3 N2 计划看板 | 未修改仓库或纯 IaC/K8s/Trivy 目录上的免 Docker 引导路径 |
| **N3** | P1 | 证据与状态连续性 | `v0.10.x` | §4 N3 计划看板 | PRD §7.2 第 5–6 条；状态化闭合重放 |
| **N4** | P2 | 层间对等与阶段深度 | `v0.11.0` | §5 N4 计划看板 | 真实产品按层指标；在线只读云/K8s 层 |

---

## 2. 当前阶段看板 — N1（语义纠偏）

| ID | 状态 | 优先级 | 任务 | PRD / ARCH 引用 | 依赖 | 目标文件 | 验收标准 | 交付记录 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| **N1-1** | 🔜 Next | P0 | `RiskSignal` 契约、带按层限量/去重/排序的全层信号枚举、`unconsumed_signals` 暴露，以及分阶段切到 `deduce_all_signals()` 默认 | PRD §6.1、§3.1；ARCH §4.2–§4.3、§9.2 L7 | — | `src/wallfacer/models.py`、`src/wallfacer/deduction/signals.py`（新增）、`src/wallfacer/deduction/engine.py`、`src/wallfacer/service/pipeline.py`、`src/wallfacer/service/gaps.py`、`src/wallfacer/cli/app.py`、`src/wallfacer/cli/commands/run.py`、`src/wallfacer/cli/mcp_server.py` | 暴露/身份/基线/CVE/EDR/WAF/代码 sink 信号被枚举、去重、排序并按层限量；`gaps`/`coverage` 输出 `unconsumed_signals`；无代码层的 Workspace 能产出排序链；切换默认前先在 Gogs/评测验证限量；`deduce_all_sinks()` 仍可用；20/20 评测不变 | — |
| **N1-2** | 📋 Planned | P0 | 三态门控认识论模型（`configured`/`effective`/`verified`）+ 环境 `scope` + 对齐/快照变化时的剪枝失效 | PRD §6.2、§6.8；ARCH §5.3、§5.7、§9.2 L2–L3 | N1-1 | `src/wallfacer/models.py`、`src/wallfacer/deduction/engine_gates.py`、`src/wallfacer/deduction/engine_p3.py`、`src/wallfacer/deduction/engine.py`、`src/wallfacer/deduction/policies.py`、`src/wallfacer/workspace/runs.py`、`src/wallfacer/cli/render.py`、`src/wallfacer/cli/sarif.py` | `ControlGate` 报告认识论状态与 `scope`；纯 `configured` 绝不剪枝、缓解或闭合；经适用性/绕过分析并记录 `scope` 的 `effective` 可剪枝或映射为旧 `MITIGATED`，但不闭合也不产出 `SANDBOX_CONFIRMED`（保持 20/20 评测绿色）；只有 `verified` 可闭合或经验确认；剪枝决策记录门控/证据/作用域并在对齐或输入快照变化时失效；测试覆盖全部转移 | — |
| **N1-3** | 📋 Planned | P0 | 正交 `reachability` × `exploitability` 链状态；`no_route` 链不计入风险权重 | PRD §6.3；ARCH §5.4、§9.2 L4 | N1-2 | `src/wallfacer/models.py`、`src/wallfacer/deduction/engine.py`、`src/wallfacer/closure/planner.py`、`src/wallfacer/cli/render.py`、`src/wallfacer/cli/sarif.py`、`src/wallfacer/service/gaps.py` | `no_route` 链绝不报告为 `exploitable`，且不参与 Choke Point 排序；两个轴都出现在 JSON/SARIF/报告中；旧 `ChainStatus` 可清晰映射 | — |
| **N1-4** | 📋 Planned | P1 | 正向、反向与爆炸半径遍历的带类型攻击转移允许表，附确定性路径权重 | PRD §6.7；ARCH §4.4、§9.2 L5 | N1-3 | `src/wallfacer/graph/__init__.py`、`src/wallfacer/deduction/engine_paths.py`、`src/wallfacer/deduction/engine_impact.py` | 遍历按关系类型使用显式允许表；不可穿越的上下文边不再膨胀爆炸半径；路径按确定性规则排序 | — |
| **N1-5** | 📋 Planned | P0 | 真实产品精确率基线：纯 stdlib `SecurityGraph` 上免 Docker 可跑的离线五层快照与 Gogs/SearXNG 标注夹具（每次 PR CI 必跑） | PRD §6.9、§7.2 第 4 条；ARCH §10、§9.2 L9 | N1-3 | `benchmarks/real/`（新增）、Gogs 回归 harness、`.github/workflows/` | 离线快照夹具无需 Docker 在每次 PR 运行，并报告按层召回/精确率与噪声削减（反映 N1-2 门控与 N1-3 `no_route` 剔除）及可复现命令；实时 Docker/Neo4j 靶场 harness 保留为可选 | — |
| **N1-6** | 📋 Planned | P0 | N1 契约的评测刷新、文档与镜像同步、CHANGELOG 记录 | PRD §7.2；ARCH §10 | N1-1..N1-5 | `benchmarks/eval/*`（新套件文件）、`docs/*`、`docs/zh/*`、`CHANGELOG.md` | 新的零 token 用例覆盖信号、限量、`unconsumed_signals`、三态门控、剪枝失效、正交状态与转移；既有 20/20 套件保持不变；`make docs-guard` 通过 | — |

---

## 3. 计划看板 — N2（分发与产品化）

| ID | 状态 | 优先级 | 任务 | PRD / ARCH 引用 | 依赖 | 目标文件 | 验收标准 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| **N2-1** | 📋 Planned | P1 | 从未修改仓库**或纯 IaC/K8s/Trivy 快照目录**到排序风险报告的免 Docker 上手路径 | PRD §4、§6.1；ARCH §8 | N1-6 | `src/wallfacer/cli/`、`src/wallfacer/service/onboarding.py`、文档 | 一条引导命令路径在无 Docker 的全新机器上同时支持代码仓库与纯 IaC/K8s/Trivy 目录，产出带显式覆盖缺口的排序报告 |
| **N2-2** | 📋 Planned | P1 | PR 门禁与 GitHub Action：diff 感知门禁、基线抑制、SARIF 上传 | PRD §5；ARCH §8 | N2-1 | `.github/workflows/`、`src/wallfacer/cli/sarif.py`、新增 diff 门禁模块 | 只有新引入的可达风险才让门禁失败；SARIF 正常上传；既有发现可建立基线 |
| **N2-3** | 📋 Planned | P1 | 决策优先报告：噪声削减、已确认链、锚定率、闭合证明 | PRD §5、§7；ARCH §8 | N1-6 | `src/wallfacer/cli/render.py`、`src/wallfacer/web/` | 报告首屏在原始发现之前展示四个决策指标 |
| **N2-4** | 📋 Planned | P1 | 层优先 Web 上下文矩阵 | PRD §3、§5；ARCH §8 | N1-6 | `src/wallfacer/web/` | 工作台在一屏内展示按层覆盖度、信号来源、控制姿态与缺口 |
| **N2-5** | 📋 Planned | P1 | 层信号、`unconsumed_signals` 与上下文查询的 MCP 工具 | PRD §5；ARCH §7.2 | N1-1 | `src/wallfacer/cli/mcp_server.py` | 外部 coding agent 可通过 stdio JSON-RPC 查询层信号、`unconsumed_signals`、覆盖度与缺口 |
| **N2-6** | 📋 Planned | P1 | 打包、快速开始与文档镜像更新 | PRD §5；ARCH §8 | N2-1..N2-5 | `pyproject.toml`、`README.md`、`docs/*`、`docs/zh/*` | 干净 wheel 安装后按快速开始即可使用，无需额外依赖；镜像保持一致 |

---

## 4. 计划看板 — N3（证据与状态连续性）

| ID | 状态 | 优先级 | 任务 | PRD / ARCH 引用 | 依赖 | 目标文件 | 验收标准 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| **N3-1** | 📋 Planned | P1 | 分层锚定验证：配置引用、云/K8s 只读 receipt、运行时观测窗口 | PRD §6.6；ARCH §6.2、§9.2 L8 | N1-6 | `src/wallfacer/agentcore/confinement.py`、`src/wallfacer/models.py`、新增锚定验证器 | 每层产出带哈希/行范围或 receipt 窗口的可验证锚点；非代码锚点与代码锚点同等分级与报告 |
| **N3-2** | 📋 Planned | P1 | `ChainStep` 能力模型：前置条件、原语、适用控制、后置条件/能力增量 | PRD §6.4；ARCH §5.1、§9.2 L1 | N1-4 | `src/wallfacer/models.py`、`src/wallfacer/deduction/engine.py`、`src/wallfacer/cli/render.py`、`src/wallfacer/cli/sarif.py` | 链步骤携带带类型能力；无步骤的旧链仍可加载与渲染 |
| **N3-3** | 📋 Planned | P1 | 将 M15 状态化 receipt 作为后置条件证据挂接到链步骤 | PRD §6.4、§6.8；ARCH §6.3、§6.5、§9.2 L1 | N3-2 | `src/wallfacer/agentcore/session_tools.py`、`src/wallfacer/sandbox/http_session.py`、`src/wallfacer/workspace/runs.py` | receipt 绑定到步骤 ID；run 产物保持向后兼容；报告中出现步骤级证据 |
| **N3-4** | 📋 Planned | P1 | M16-B 锚定策略：分层锚定与运行时观测的阈值与门控规则 | PRD §6.6；ARCH §6.2、§9.2 L8 | N3-1 | `src/wallfacer/agentcore/`、`src/wallfacer/service/gaps.py` | 锚定率与未锚定观测缺口使用分层规则；阈值可配置并有测试 |
| **N3-5** | 📋 Planned | P1 | 状态化多步闭合评测（例如泄露 → 凭证 → 特权操作） | PRD §7.2 第 5 条；ARCH §6.5–§6.6、§9.2 L1/L10 | N3-2、N3-3 | `benchmarks/eval/`（新增状态化套件）、`src/wallfacer/closure/planner.py` | 多步链表示为一条链，经 receipt 验证，并在保持良性对照下闭合 |

---

## 5. 计划看板 — N4（层间对等与阶段深度）

| ID | 状态 | 优先级 | 任务 | PRD / ARCH 引用 | 依赖 | 目标文件 | 验收标准 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| **N4-1** | 📋 Planned | P2 | 在线只读云/K8s 连接器（仅 `Describe*`/`Get*`/`List*`） | PRD §4；ARCH §3.3 | N1-6 | `src/wallfacer/collectors/live/` | 连接器仅执行只读调用，凭证只以环境变量名引用，并有离线 mock 测试 |
| **N4-2** | 📋 Planned | P2 | ATT&CK 对齐阶段词汇与前置条件元数据（吸收原 N1-5） | PRD §6.5；ARCH §5.5、§9.2 L6 | N3-2 | `src/wallfacer/models.py`、[ARCHITECTURE.md](ARCHITECTURE.md) §5.5 | 阶段名称覆盖执行、凭证访问、发现、命令与控制、收集/外泄与影响；可选前置条件在不破坏 P1→P2→P3 顺序的前提下参与评估；旧阶段值仍可加载 |
| **N4-3** | 📋 Planned | P2 | 跨层组合式多漏洞级联 | PRD §6.4；ARCH §5.1、§9.2 L1 | N3-5 | `src/wallfacer/deduction/`、`src/wallfacer/closure/` | 两个及以上漏洞通过能力传递组合成一条带 receipt 的链 |
| **N4-4** | 📋 Planned | P2 | 真实产品按层精确率/召回率评估与可选经验层级 | PRD §7.2；ARCH §10、§9.2 L10 | N1-5、N3-5 | `benchmarks/`、`docs/BENCHMARK.md` | 至少两个真实产品公布按层指标；可选经验层级仍标注在 `compose`/`lab` 之下 |

---

## 6. 跨任务护栏

| 护栏 | 执行方式 |
| --- | --- |
| 确定性内核，零 LLM 调用 | `make check` 与 `wallfacer-core-eval-v1` 离线运行；LLM 仍为可选 BYOK |
| 核心包纯 stdlib | `tests/test_architecture_guard.py` 与依赖分层规则 |
| 生产采集器只读 | 一次登录握手加 GET 请求；仅 `lab/waf.py` 可修改已声明的靶场 WAF |
| 证据支撑的判定 | `enforce_verdict_evidence`、`AttackChain.mark_closed`、`SANDBOX_CONFIRMED` 层级限制 |
| 序列化向后兼容 | 增量字段加旧字段映射；`chains.json`、SARIF、MCP、Web 有 golden 测试 |
| 文档镜像一致 | 同一次变更内更新中英镜像；`make docs-guard` |
| 上下文保真度 | extractor/对齐变更需运行未修改上游回归并公布修复前后计数 |
| 技术债触碰即偿还 | 修改 [TECHDEBT.md](TECHDEBT.md) 所列热点时（如 `cli/mcp_server.py:_dispatch_tool`、`cli/commands/run.py:handle_pipeline`、`workspace/runs.py:_build_run_record`、`deduction/engine_p3.py:evaluate_p3_gates`、`closure/planner.py:plan_remediations`、`cli/render.py:_render_report`、`service/onboarding.py:check_workspace_readiness`），在能提升可读性时做局部拆分（不发起全局重构运动） |

---

## 7. 冻结与放弃清单

| 项目 | 范围 | 状态 | 理由 |
| --- | --- | --- | --- |
| 重型靶场扩展 | 新增 KVM/容器模板、扩展 `lab/builder.py` / `target.py` | ❄️ Frozen | 基础设施编排不得挤占核心推演 |
| 图数据库扩展 | 为单项目分析扩展重量级 Neo4j Cypher 查询（接口与 CI 基线不变） | ❄️ Frozen | stdlib `SecurityGraph` 已覆盖单项目遍历 |
| 非核心平台基础设施 | 跨 run 记忆存储、Web SSE/OpenAPI/UI 美化、worker 并发重写、独立 ADR、新增运行时依赖 | ❌ Dropped | 保持零依赖确定性内核与最短产品路径 |
| 沙箱形态扩展 | 原始 SB-1..SB-6、新靶场模板、独立探针契约 | ❄️ Converged-Superseded | 通过 [SANDBOX_PLAN.md](SANDBOX_PLAN.md) 的 L0/L1/L2/L3 执行；L2 `compose-lite` 执行器保持冻结 |

---

## 8. 决策记录

| 日期 | 决策 | 理由 |
| --- | --- | --- |
| v0.9 重写 | PRD 与系统架构按多层上下文平台重写；代码分析只是其中一层 | 契合产品真正的差异化与真实攻击链评估结论 |
| v0.9 重写 | 已交付 M1–M16-A 看板迁至 [DELIVERED_MILESTONES.md](DELIVERED_MILESTONES.md) | 让实时看板聚焦当前阶段 |
| v0.9 重写 | N1–N4 版本号暂定（`v0.9.0` / `v0.10.0` / `v0.10.x` / `v0.11.0`） | 个人项目；排期标签不是承诺 |
| v0.9 评审修正 | 纯 `configured` 姿态绝不能剪枝、缓解或闭合；经适用性/绕过分析并记录 `scope` 的 `effective` 可剪枝或映射为旧 `MITIGATED`，但不闭合也不产出 `SANDBOX_CONFIRMED`；只有 `verified` 可闭合或经验确认 | 消除对乐观静态姿态的顾虑与保持 `wallfacer-core-eval-v1` 20/20 不变之间的冲突 |
| v0.9 评审修正 | 将“分发与产品化”提前为 N2（位于 N3 证据与状态连续性之前），并将原 `N1-5`（阶段词汇）并入 `N4-2` | 让免 Docker 路径（含代码仓库与 IaC/K8s/Trivy 目录）在 N1 后立即到达用户手中，并避免在 `ChainStep` 落地前改动 `KillChainStage` |
| v0.9 评审修正 | `no_route` 链不计入 Choke Point 风险权重；N1-5（离线真实产品夹具）在 N1-3 后以无 Docker 方式在 CI 中必跑 | 保持可达性与可利用性正交，并让真实产品精度回归成为每次 PR 的必跑门禁 |

---

## 9. 已交付基线

M1–M16-A、Sprint 1–4 规划期、Gogs D1–D4 修复记录与已完成任务归档保留在 [DELIVERED_MILESTONES.md](DELIVERED_MILESTONES.md)。当前产品契约见 [PRD.md](PRD.md) §6 与 [ARCHITECTURE.md](ARCHITECTURE.md) §4–§6。
