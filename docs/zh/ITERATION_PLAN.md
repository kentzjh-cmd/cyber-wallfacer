# 下一步迭代规划（N1–N7 路线图 — 开放标准漏斗与蓝队运营版）

> **基线**：@ `d84d666` / `v0.13.0`（N1–N6、Phase 4、ExplorationFSM、FindingCritic 与 4 轴增量引擎 `PR #204–#212` 已交付；Live-LLM Teedy 回归与增量矩阵已验证）。
> **文档状态**：v0.13.0——在已交付 N1–N6 与增量验证引擎之上的 N7 实施规划。已交付里程碑 M1–M16-A 归档于 [DELIVERED_MILESTONES.md](DELIVERED_MILESTONES.md)。
> **配套文档**：[PRD](PRD.md) · [系统架构](ARCHITECTURE.md) · [实时任务看板](TASKS.md) · [已交付里程碑](DELIVERED_MILESTONES.md) · [技术债登记](TECHDEBT.md) · [沙箱计划](SANDBOX_PLAN.md) · [仓库约定](../../AGENTS.md)

---

## 0. 文档职责与基线

| 文档 | 负责内容 | 不负责内容 |
| --- | --- | --- |
| [PRD](PRD.md) | 产品定位、规范性产品语义（§6）、验收标准 | Sprint 排序、文件级计划 |
| [系统架构](ARCHITECTURE.md) | 系统设计、数据模型、已知限制 L1–L13 | 发布排期 |
| [ITERATION_PLAN.md](ITERATION_PLAN.md) | 阶段顺序、权衡、风险、冻结清单 | 实时任务状态 |
| [TASKS.md](TASKS.md) | 实时任务看板、依赖、目标文件、验收标准 | 战略理由 |
| [DELIVERED_MILESTONES.md](DELIVERED_MILESTONES.md) | 历史 M1–M16-A 看板与 v0.9 之前规划 | 当前工作 |

本计划用四个阶段（N1–N4）交付 PRD §6 的目标契约。发布版本号暂定：N1 为 `v0.9.0`，N2 为 `v0.10.0`，N3 为 `v0.10.x`，N4 为 `v0.11.0`。

---

## 1. 现状判断

Cyber Wallfacer 拥有强健的**推理内核**与尚未完成的**产品外壳**。图模型、对齐、确定性推演、证据门控、沙箱分层、MCP 接口与真实产品靶场均已可用。缺失的是面向真实攻击链的语义模型保真度，以及从真实仓库或纯 IaC/K8s 快照目录到真实决策的最短路径。

| 维度 | 实测状态（`v0.8.1` + D1–D4） | 驱动 N1–N4 的缺口 |
| --- | --- | --- |
| 多层图与对齐 | 17 种节点类型、16 种关系类型、6 个控制平面；Gogs 210 条路由 → 210 个端点节点；RuoYi 1001 节点 / 1433 边 / 0 未对齐；memos 208 节点 / 0 未对齐 | 默认推演仍只从代码 sink 起步（L7） |
| 控制评估 | `GateVerdict`（4）、`GateApplicability`（2）、`DetectionCoverage`（3）、`requires_all`、证据门控 | 判定混淆 configured/effective/verified；缺少环境作用域（L2、L3） |
| 链语义 | `wallfacer-core-eval-v1` 20/20，Recall 1.0，FPR 0.0，零 LLM 调用；APT/Crown-Jewel/Choke-Point/twin/M13/M16 套件 | `no_route` 链仍可能被标为 exploitable；爆炸半径遍历所有边；阶段词汇不完整（L4、L5、L6） |
| 证据与闭合 | 带逐字引用的 receipt、M15 状态化会话、M16-A 代码锚定、带良性对照的闭合规划器 | 无攻击者状态/能力传递；缺分层锚定；`compose` 之上的经验层级冻结（L1、L8、L10） |
| 产品化 | CLI 18 命令（`onboard`、`gate`、`export`，已移除 `serve`）、MCP 10 个标准正交工具（`cli/mcp/` + `_state` 游标信封）、SARIF 2.1.0 + OpenVEX、有文档的守卫套件 | N1–N7 已交付（已移除 `web/` 与 `legacy/`）；N8 效率与 Stage 6 验证进行中（据 [TECHDEBT.md](TECHDEBT.md) 共 72,579 行源码 / 188 模块） |

### 1.1 带入本计划的已知限制

权威限制登记见 [ARCHITECTURE.md](ARCHITECTURE.md) §9.2。编号 `L1–L13` 与该表严格一一对应：

| ID | 限制（`ARCHITECTURE.md` §9.2） | 由何处解决 |
| --- | --- | --- |
| L1 | 链缺少攻击者状态/能力传递 | N3-2、N3-3、N3-5、N4-3 |
| L2 | 静态姿态可产生乐观的 `blocked` | N1-2 |
| L3 | 环境边界与控制有效性混为一谈 | N1-2 |
| L4 | 可达性与可利用性混用 | N1-3 |
| L5 | 混合边语义上的通用 DFS | N1-4 |
| L6 | 阶段模型是控制检查抽象 | N4-2 |
| L7 | 默认路径以代码为先（`deduce_all_sinks`） | N1-1a、N1-1b |
| L8 | 证据锚定仅限代码 | N3-1、N3-4 |
| L9 | 采集/对齐保真度决定链有效性上限 | N1-5 |
| L10 | 经验确认难以自动化 | N3-5、N4-4 |
| L11 | 锚点角色由节点类型推断并回退为 `code_sink` | N1-1a、N1-3 |
| L12 | Choke Point 排序在候选集合与成本模型上不健全 | N1-4、N2-1、N2-3、N3-6 |
| L13 | 缺少按层上下文新鲜度 | N4-0（随 N4-1） |

*（注：免 Docker 上手、PR 门禁、决策优先报告、层优先 Web 矩阵与 MCP 层查询等产品化事项，由 N2-1..N2-6 直接承接产品外壳缺口，不另列 `L#` 编号。）*

---

## 2. N1–N4 战略原则

1. **层间对等优先于代码深度。** 任意层都可以发起链；代码分析只是一种证据来源，而非入口。
2. **可靠结论优先于好看的数量。** 无法说明可达性、控制作用域与结论强度的链就是噪声。
3. **上下文保真度是功能。** 提取与对齐错误是产品缺陷，必须附带回归 harness。
4. **一个确定性内核，多种 Agent 原生界面。** 每项能力都能在零 LLM 调用下离线运行，并通过 CLI、MCP、SARIF 与 runs 暴露。
5. **守卫在重写中保留。** 确定性评测保持绿色，核心保持纯 stdlib，采集器保持只读，冻结清单继续生效。
6. **交付通向真实决策的最短路径。** 先完成语义纠偏（N1），随即把免 Docker 产品路径（N2）交付到真实仓库与 IaC/K8s 工作区，再带着真实反馈深化多步状态连续性（N3）。

---

## 3. 阶段总览

| 阶段 | 优先级 | 主题 | 版本（暂定） | 主要产出 | 退出标准 |
| --- | --- | --- | --- | --- | --- |
| **N1** | P0 | 面向真实攻击链的语义纠偏 | `v0.9.0` | 锚点角色与走廊-攻击链合流（`N1-1a`）、带限量与 `unconsumed_signals` 的层优先信号（`N1-1b`）、证据分级的带作用域三态门控与 run 级剪枝失效（`N1-2`）、正交可达性/可利用性（`N1-3`）、带类型转移与健全的 Choke Point 候选集合（`N1-4`）、含非代码夹具的离线真实产品保真度基线（`N1-5`） | PRD §7.2 第 1–4 条与第 8–11 条 + 20/20 评测零回归 |
| **N2** | P1 | MCP 优先的易用性与产品化 | `v0.10.0` | 优先交付 MCP 层信号与走廊工具（`N2-5`）、面向未修改仓库及纯 IaC/K8s/Trivy 目录的免 Docker 上手、PR 门禁与 Action、决策优先报告、层优先 Web 矩阵 | N1 后第一时间通过 MCP 暴露跨层信号与走廊，且新用户无需 Docker 即可在未修改仓库或 IaC/K8s 目录上得出排序风险决策 |
| **N3** | P1 | 证据与状态连续性 | `v0.10.x` | 分层锚定、链步骤能力模型、M15 receipt 挂接步骤、锚定策略阈值、动作实例截断成本、K8s 建议性动作类型与 AND/OR 截断杠杆建模 | PRD §7.2 第 5–6 条 + 状态化闭合重放 |
| **N4** | P2 | 层间对等与阶段深度 | `v0.11.0` | 按层上下文新鲜度（`N4-0`）、在线只读云/K8s 连接器（`N4-1`）、ATT&CK 对齐阶段、组合式多漏洞级联、按层精确率指标 | PRD §7.2 第 12 条；在真实产品上度量按层召回/精确率；无需离线转储即可接入云/K8s 层 |
| **N5** | P0 | Agent 优先的有机融合、防幻觉与防模型偷懒 | `v0.12.0` | 双源持久化图（`collector` 预热 + `agent_anchored` 发现/边）、带强制 `LayeredAnchor` 闸门的技术栈无关 MCP 写入/排除、持久化 `review_queue`、`cli/mcp/` 模块化与框架型 Playbook | ✅ 已交付 |
| **N6** | P0 | 对抗性最小阻力贪心探索与双栈实弹基线 | `v0.12.x` | 单 Agent `WallbreakerAgentEngine` + `deduction/frontier.py`、三层角色预言机、`sandbox_diff_request`、PHP + Java 双栈基线 | ✅ 已交付 |
| **N7** | P0 | 开放标准漏斗与交互面收敛 | `v0.13.0` | `collectors/standards/`（`sarif`、`cyclonedx`、`ocsf`、`iac_ir`、`gateway_ir`）、`wallfacer.collectors` 插件、`wallfacer export --format sarif|openvex`、`wallfacer-pr-gate.yml`、10 个标准正交 MCP 工具、移除 `legacy/` 与 `web/` | ✅ 已交付 |
| **N8** | P0 | Token 效率、证据包与 Stage 6 验证 | `v0.13.x` | 工具出口蒸馏与 Token 账本（N8-1）、`UncertaintyItem` 前沿、已路由等价类折叠、第 0 轮证据包与 `deduce_subgraph`（N8-2）；无状态短 Episode 经 Stage 6 A/B 证伪剪枝（N8-3，PR #225） | 🔄 进行中 |

---

## 4. 阶段明细

### 4.1 N1 — 面向真实攻击链的语义纠偏（P0）

N1 修正语义模型，使平台的推理方式与 PRD 承诺一致。它杠杆最高，因为 N2–N4 都建立在其契约之上。阶段词汇重命名有意移出 N1，并入 N4-2（待 `ChainStep` 在 N3-2 落地后进行）。

- **锚点角色、Crown Jewel 与走廊-攻击链合流（N1-1a）。** 引入显式**锚点角色**（PRD §6.1）、Crown Jewel 一等输入（发现提出候选 + 高价值目标分级）以及**走廊与攻击链合流规则**：从高价值目标出发的逆向推演产出**潜在暴露走廊**（Assume Breach 上下文，不替业务判断 IAM 合规性），只有当走廊与暴露/缺陷原语合流时才实例化为 `AttackChain`。用零 token 测试关闭全部四项锚点角色缺陷：(a) 未识别锚点类型不得回退为 `code_sink`；(b) 无反向路径不生成单节点链；(c) 暴露类与控制类锚点保留在 Choke Point 可控集合中；(d) 控制缺口信号不单独成链，无缺陷走廊保持为走廊（ARCH §4.3、L11）。
- **全层 `RiskSignal` 枚举、限量与默认切换（N1-1b）。** 在五层上投影 `RiskSignal`（ARCH §4.2），按到高价值目标的可达性与影响等级排序并以按层限量作为体积保护手段，在 `gaps`/`coverage` 暴露 `unconsumed_signals`，在真实产品夹具验证限量后再将 `deduce_all_signals()` 切为默认（保留 `deduce_all_sinks()` 兼容）。
- **认识论门控状态、作用域与失效（N1-2）。** 为控制门控加入 `configured` / `effective` / `verified` 与环境 `scope`：
  - `configured`（仅姿态声明，未经适用性/绕过/作用域验证）绝不能单独剪枝、报告 `MITIGATED` 或闭合。
  - `effective`（适用性 + 静态/规则绕过分析并记录 `scope`）可剪枝低影响分支或为向后兼容映射为旧 `ChainStatus.MITIGATED`（保持 `wallfacer-core-eval-v1` 20/20 不变），但绝不宣称 `verified`、`CLOSED` 或 `SANDBOX_CONFIRMED`。
  - `verified`（`compose`/`lab` 经验证据）是唯一可驱动 `CLOSED`（同时保持良性对照通过）或经验确认缓解的状态。
  - 每个剪枝决策记录门控、证据与 `scope`，并在对齐或输入快照变化时失效（N1 与 run/resume 指纹联动；按层时间戳失效 `L13` 后移至 `N4-0` 随在线连接器前置落地）。
  - 认识论状态是证据分级的，而不是字段断言的：`effective` 判定必须携带支撑它的适用性/绕过分析证据，因为 `enforce_verdict_evidence` 只检查判定是否带有证据。
- **正交链状态（N1-3）。** 将 `reachability`（`unknown`/`no_route`/`reachable`）与 `exploitability`（`candidate`/`partial`/`confirmed`/`closed`）拆开；`no_route` 链不参与 Choke Point 风险权重；且在没有反向路径时不再实例化单节点 `[anchor]` 链——路径缺失是覆盖缺口，不是链。
- **带类型转移（N1-4）。** 用显式攻击转移允许表替代否定表路径过滤，覆盖正向路径、反向路径与爆炸半径，并采用确定性权重（`ARCH §4.4, §9.2 L5`）。Choke Point 可控节点候选集合只来自带类型的转移路径，使爆炸半径过近似不再抬高 `cut_ratio` / `cumulative_cut_ratio`（L12）。
- **离线真实产品精度基线（N1-5）。** 将 Gogs（及/或 SearXNG）的离线五层快照与标注夹具固化到纯 stdlib `SecurityGraph`，无需 Docker 即可在每次 PR 的 CI 中运行（实时 Docker/Neo4j 靶场 harness 保留为可选）。依赖 `N1-3`，使噪声削减指标同时反映三态门控与 `no_route` 剔除。夹具集还必须包含一个**非代码** Workspace（Terraform/K8s/IAM 快照），因为 PRD §7.2 第 1 条"无代码层的 Workspace 能产出排序链"否则无法验证：Gogs 与 SearXNG 都是代码仓库。
- **评测与文档刷新（N1-6）。** 为新契约增加零 token 用例，保持既有 20/20 套件不动，并保持中英镜像同步。

**退出标准：** PRD §7.2 第 1–4 条与第 8–11 条由测试证明；`wallfacer-core-eval-v1` 保持 20/20；离线真实产品夹具（含非代码 Workspace）在无 Docker CI 中通过；`make check` 与 `make docs-guard` 通过；不重新打开任何冻结边界。

**不做：** 在线云 API、阶段词汇重命名 / ATT&CK STIX 摄入（移至 N4-2）、新靶场模板、Neo4j 查询扩展，以及 `compose`/`lab` 之外的经验层级。

### 4.2 N2 — MCP 优先的易用性与产品化（P1）

提前到“证据与状态连续性”之前，且以 **MCP 优先** 保障易用性，同时以风险收敛（决策优先报告与建议性 Choke Point）提升价值，并把真实仓库使用反馈带回 N3 状态模型。

- **MCP 层信号与走廊工具（N2-5，P0 / N2 第一顺位）：** 在 `N1-1b` 落地后立即启动，通过 stdio JSON-RPC 暴露层信号、潜在暴露走廊、`unconsumed_signals` 与上下文查询。
- **免 Docker 上手（N2-1）：** 使用静态与离线快照层，一条引导命令路径从未修改仓库**或纯 IaC/K8s/Trivy 快照目录**直达带显式覆盖缺口的排序风险报告。在非代码 Workspace 上，规划器已产出 `sg_tighten` / `iam_least_privilege` / `baseline_harden` / `edr_policy_harden`，而良性对照验证在所有沙箱层级都是仅 HTTP 的——因此这些修复必须被标注为**建议性 / 在当前验证契约下不可闭合**，而不是作为有效果保证或可闭合选项呈现（ARCH §6.6、L12）。
- **PR 门禁与 GitHub Action（N2-2）：** diff 感知门禁、SARIF 上传、基线抑制与确定性判定。
- **决策优先报告（N2-3）：** 首屏在原始链列表之前展示噪声削减、已确认链、锚定率、闭合证明与 **Top Choke Points**。Choke Point 已由默认流水线计算并渲染在链之上，因此该任务是契约固化——用 golden 测试把五个决策视图钉进报告与 Web 契约——而不是新的渲染工作。
- **层优先 Web 上下文矩阵（N2-4）：** 本地工作台展示按层覆盖度、信号来源、控制姿态与缺口。
- **打包与文档（N2-6）：** 分发产物、快速开始与镜像更新。

**退出标准：** 新用户在未修改仓库或纯 IaC/K8s/Trivy 目录上无需 Docker 完成引导路径，在 CI 上传 SARIF，并看到决策优先报告。

### 4.3 N3 — 证据与状态连续性（P1）

结合 N2 的真实仓库反馈，N3 把证据从仅代码、run 级产物，变成按层分型并挂接链步骤的契约。

- **分层锚定验证（N3-1）：** 配置引用（文件 + 哈希 + 行范围）、云/K8s 只读 receipt、运行时观测窗口，与代码引用并列。
- **链步骤能力模型（N3-2）：** `ChainStep` 含前置条件、原语、适用控制、后置条件/能力增量（凭证、token、执行、身份、文件写入）。
- **receipt 挂接（N3-3）：** M15 状态化 receipt 作为后置条件证据挂接到具体步骤。
- **锚定策略（N3-4）：** M16-B 分层锚定率与运行时观测的阈值与门控策略。
- **状态化多步评测（N3-5）：** 端到端评估多步链（例如泄露 → 凭证 → 特权操作），包括闭合重放。
- **动作实例截断成本、K8s 建议性动作类型与 AND/OR 截断杠杆（N3-6）：** 用动作实例成本（规则条数、受影响工作负载、爆炸面）替换节点类型成本表，使"边缘加 N 条规则"与"在共享控制处一刀截断"可比；补齐 Kubernetes `NetworkPolicy` / RBAC 建议性动作类型；并在 `ChainStep` 前置/后置条件（N3-2）落地后修正跨层 AND/OR 截断杠杆。非 HTTP 修复保持显式建议性（不构建重型非 HTTP 离线策略模拟器来承诺生产闭合）（ARCH §6.6、L12）。

**退出标准：** PRD §7.2 第 5–6 条得到证明；多步链可表示为一条链，经 receipt 验证，并在保持良性对照下闭合；建议性截断杠杆基于动作实例成本与 K8s 动作类型计算。

### 4.4 N4 — 层间对等与阶段深度（P2）

N4 关闭那些在 N1–N3 中有意搁置的层与因果模型缺口。

- **按层上下文新鲜度与时间漂移守卫（N4-0，N4-1 前置）：** 记录按层快照时间戳与采集模式（离线 vs 在线），跨度超阈值时发出跨层时间漂移缺口、降级跨偏斜层的 `effective` 声称，并将剪枝失效绑定到按层时间戳（PRD §6.10、ARCH §3.4、L13）。
- **在线只读云/K8s 连接器（N4-1）：** 仅使用 `Describe*`/`Get*`/`List*` 权限，凭证只以环境变量名引用。
- **ATT&CK 对齐阶段词汇与前置条件（N4-2）：** 吸收原计划为 N1-5 的阶段命名工作；补齐执行、凭证访问、发现、命令与控制、收集/外泄与影响阶段及可选前置条件元数据，不破坏 P1→P2→P3 顺序与旧阶段加载。
- **组合式多漏洞级联（N4-3）：** 跨漏洞、跨层的能力传递，使用 N3 步骤模型与 receipt。
- **按层精确率评估（N4-4）：** 在真实产品上度量按层召回/精确率与可选经验层级。

**退出标准：** 至少一个在线云/K8s 层以只读方式接入，多步组合得到评测，按层指标记录于 [BENCHMARK.md](BENCHMARK.md)。

### 4.5 N5 — Agent 优先的有机融合、防幻觉与防模型偷懒（P0）

N5 将架构全面对齐到核心哲学：**由大模型/Agent 决定发现能力上限，代码框架负责持久化有机融合、防幻觉与防模型偷懒**，彻底终结“今天 `nginx.py`、明天 `httpd.py`/`caddy.py`/`code_php.py`”的硬编码规则扩张泥潭。

- **双源持久化图契约（N5-1）：** 为图节点与边补充 `provenance`（`collector` / `agent_anchored`，与现有 `EdgeOrigin` 及 `AttrLayer`/`attr_owners` 对齐而非另起平行来源模型）、`review_status`（`unreviewed` / `confirmed` / `refuted`）与 `layered_anchors`，确保 stdlib JSON 图快照持久化（或 N5-1 显式引入的零依赖 `sqlite3` 工作区存储）与 Neo4j 全字段往返，并结合内容哈希实现过期失效（引用文件变更时 `confirmed`/`refuted` 自动回退为 `unreviewed`），由 `deduction/` 原生消费。
- **防幻觉 MCP 注图与附证据排除闸门（N5-2）：** 新增技术栈无关的 `wallfacer_assert_finding`、`wallfacer_assert_link` 与 `wallfacer_refute_item`；落库前机械校验 `verify_layered_anchor()`，拒绝无证据或原文不匹配的写入。
- **防模型偷懒的持久化待审查队列（N5-3）：** 新增 `wallfacer_get_review_queue`，按高价值暴露面输出未审查 Web 代理配置文件（仅通过轻量文件名/路径模式枚举，如 `httpd.conf`、`apache2.conf`、`Caddyfile`、`envoy.yaml`，不做指令语义正则解析）、公网入口路由、`unconsumed_signals` 与过期层，并接入覆盖率与报告完成度门禁。
- **MCP 界面模块化与框架型指引（N5-4）：** 将 `cli/mcp_server.py`（2,490 行）拆分为 `cli/mcp/`（Orient / Inspect / Assert-Refute / Converge 四个工作流族），并与 N5-2/N5-3 协同推进使新工具直接落入对应子包；重写 `skills/wallfacer/SKILL.md` 与 `playbooks/` 为技术栈无关的外部侵入面排查框架。
- **零新解析器端到端验收（N5-5）：** 在使用未内置解析器的 Web 代理（如 Apache `httpd.conf` 或 Caddy）+ 应用代码的真实仓库上跑通端到端闭环，验证篡改行号/引用锚点 100% 拦截、文件变更后 `refuted` 自动回退为 `unreviewed`、待审查队列闭环与跨层精确率提升。

**退出标准：** 不新增任何单品类/单语言硬编码正则解析器；伪造锚点在落库前 100% 拦截；Agent 锚定发现与云/IAM/基线层无缝融合，产出排序攻击链与建议性 Choke Point。

---

## 5. 排序、依赖与并行

关键路径为 N1 → N2 → N3 → N4（N1-6 冻结核心语义契约后 N2 与 N3 可重叠推进；N2-5 在 N1-1 后即可开始）。

| 依赖 | 消费 | 解锁 | 说明 |
| --- | --- | --- | --- |
| N1-1a → N1-1b → N1-2 → N1-3 → N1-4 | N1 内部顺序 | N1-5、N2-5、N3-2、N3-5、N3-6、N4-3 | 先锚点角色与走廊合流（`N1-1a`），再全层限量（`N1-1b`）、门控、状态、转移 |
| N1-5 | N1-3 之后 | N1-6、N4-4 | 噪声削减指标依赖 N1-2 门控与 N1-3 `no_route` 剔除；离线快照在无 Docker CI 中运行 |
| N1-6 | N1-1a..N1-5 之后 | 阶段门 | 评测与文档冻结点 |
| N2-5（优先），随后 N2-1..N2-4、N2-6 | N2-5 紧跟 N1-1b；其余在 N1-6 后 | 真实仓库反馈输入 N3 | MCP 易用性优先；产品化提前到 N3 之前 |
| N3-2 + N3-3 | N1-4（及 N1-2/N1-3） | N3-5、N3-6、N4-2、N4-3 | 能力模型与 receipt 挂接 |
| N3-6 | N3-2、N1-4 | 准确的建议性截断杠杆与 K8s 动作类型 | 动作实例成本与 AND/OR 截断建模需要步骤前置条件；非 HTTP 截断保持建议性 |
| N4-0 → N4-1 | N1-6 之后 | 安全混跑在线与离线层 | 按层新鲜度（`L13`）紧邻在线云/K8s 连接器前置落地 |
| N5-1 → (N5-2, N5-3) ∥ N5-4 → N5-5 | N1–N4 基线（`4e011e2`+）之后 | 技术栈无关的 Agent 发现 + 持久化融合 | 先双源持久化契约（`N5-1`）；`cli/mcp/` 路由（`N5-4`）与防幻觉闸门（`N5-2`）、防偷懒队列（`N5-3`）协同推进，再执行零新解析器验收（`N5-5`） |

---

## 6. 指标与阶段门

| 指标 | 当前（`v0.8.1` + D1–D4） | N1 目标 | N2 目标 | N3 / N4 目标 |
| --- | --- | --- | --- | --- |
| 默认锚点覆盖 | 仅代码 sink | 五层全覆盖，信号排序限量并输出 `unconsumed_signals` | 暴露于 MCP、报告与 Web 矩阵 | N3：步骤前置条件；N4：在线云/K8s 信号 |
| 门控认识论状态 | 4 值 verdict，无认识论状态 | `configured`/`effective`/`verified` + `scope` + 剪枝失效 | 呈现在决策优先报告与 PR 门禁 | N3：分层锚点验证；N4：扩展前置条件 |
| 链状态模型 | 单一 `ChainStatus` | 正交可达性 × 可利用性；排除 `no_route` | 在 PR 门禁与 Choke Point UI 过滤 | N3：跨步骤能力传递；N4：组合式多漏洞链 |
| 确定性评测（`wallfacer-core-eval-v1`） | 20/20，Recall 1.0，FPR 0.0 | 20/20 不变（`effective` 旧语义兼容映射）+ 新 N1 零 token 套件 | PR 门禁确定性检查绿色 | N3：多步状态化套件；N4：全套件绿色 |
| 真实产品保真度 | 已记录 Gogs D1–D4 计数 | 离线五层夹具在无 Docker CI 运行；按层召回/精确率与噪声削减 | 在未修改仓库与纯 IaC/K8s 目录验证 | N3：同一夹具上的锚点覆盖；N4：≥2 个真实产品 |
| 质量与文档守卫 | `make check`、`make docs-guard`、Gogs harness 绿色 | 全部绿色；每项契约都有新测试 | 全部绿色；干净 wheel 快速开始 | 全部绿色 |

---

## 7. 风险与对策

| 风险 | 影响 | 对策 |
| --- | --- | --- |
| 层优先信号让低价值链淹没报告 | 用户失去信任；噪声削减倒退 | 显式按层限量与去重；切换默认前先在 Gogs/评测上验证限量；保持 `unconsumed_signals` 可见；`no_route` 排除出 Choke Point 权重 |
| 序列化变更破坏 `chains.json`、SARIF、MCP 或 Web 消费方 | 既有工作流与 agent 损坏 | 增量字段加旧字段映射（`effective` → 旧 `MITIGATED` 且不闭合）；每个界面有 golden 测试 |
| 提取或对齐回归悄悄返回 | 结论建立在错误上下文上（Gogs D1–D4 教训） | 离线未修改上游夹具作为必跑无 Docker CI 门禁；公布修复前后计数；实时靶场 harness 可选 |
| 范围蔓延进冻结基础设施 | 交付被 Neo4j、新靶场或沙箱重写拖住 | 在评审与 PR 检查表中执行冻结清单 |
| 证据过度声称 | 静态姿态被误认为已验证闭合 | 区分 `configured`/`effective`/`verified`；只有 `verified` 可闭合或产出 `SANDBOX_CONFIRMED`；`enforce_verdict_evidence` |
| 叠加 N1–N3 功能导致热点复杂度继续膨胀 | CC≥50 函数难以维护 | 按 [TECHDEBT.md](TECHDEBT.md) 执行触碰即偿还（如将 `cli/mcp_server.py:_dispatch_tool` 拆为分发表） |

---

## 8. 非目标与冻结清单

| 项目 | 范围 | 状态 | 理由 |
| --- | --- | --- | --- |
| 单品类/单语言硬编码正则解析器 | 在 `collectors/` 中新增 `httpd.py`、`caddy.py`、`code_php.py`、`code_rust.py` 等硬编码解析器 | Frozen | 由模型决定发现能力上限；现有解析器仅作零 token 预热层，新栈统一走 Agent 检视 + 锚定 MCP 注图 |
| 重型靶场扩展 | 新增 KVM/容器模板、扩展 `lab/builder.py`/`target.py` | Frozen | 基础设施编排不得挤占核心推演 |
| 图数据库扩展 | 为单项目分析扩展重量级 Neo4j Cypher 查询 | Frozen | stdlib `SecurityGraph` 已覆盖单项目遍历；接口与 CI 基线保持不变 |
| 非核心平台基础设施 | 跨 run 记忆存储、Web SSE/OpenAPI/UI 美化、worker 并发重写、独立 ADR、新增运行时依赖 | Dropped | 保持零依赖确定性内核与最短产品路径 |
| 沙箱形态扩展 | 原始 SB-1..SB-6（纸面 compose + 全量 CRS 规则集 + CI 内 Trivy）、新靶场模板、独立探针契约 | Converged-Superseded | 通过 [SANDBOX_PLAN.md](SANDBOX_PLAN.md) 的 L0/L1/L2/L3 执行；L2 `compose-lite` 执行器保持冻结 |
| 商业安全产品专有在线 API 连接器 | 在 `collectors/live/` 中为 Microsoft Defender、Qualys、CrowdStrike、Tenable、Wiz 等编写厂商专属在线拉取器 | Frozen | 个人维护缺乏商业租户与测试环境且不可持续；商业工具统一通过开放标准导出（SARIF、CycloneDX/VEX、OCSF）或社区维护的 `wallfacer.collectors` 插件接入 |
| 原始 IaC 与模板求值引擎 | 自研 HCL 表达式求值器、Terraform 远程状态/模块解析器、Helm/Kustomize Go 模板渲染器 | Frozen | 直接消费上游求值后的机读产物（`terraform show -json`、`terraform.tfstate`、渲染后的 K8s YAML），并将代理/网关归一到通用 Gateway/Policy IR，不重复造上游编译器 |

其余长期边界：只读采集器、防御性 worker 不含攻击性二进制、Phase 0 沿用 Semgrep OSS 规则集、只有 `compose`/`lab` 沙箱层级可产出 `SANDBOX_CONFIRMED`。

---

## 9. 已交付基线

M1–M16-A、Sprint 1–4 规划期与 Gogs D1–D4 修复记录保留在 [DELIVERED_MILESTONES.md](DELIVERED_MILESTONES.md)。当前产品契约见 [PRD.md](PRD.md) §6 与 [ARCHITECTURE.md](ARCHITECTURE.md) §4–§6。

---

## 10. 已交付与当前阶段摘要

**N1–N7** 全部阶段均已在 `main` 交付并完成验证（合并看板见 [TASKS.md](TASKS.md)，N8 Stage 6 A/B 复盘见 [N7_LIVEFIRE_REPORT.md](N7_LIVEFIRE_REPORT.md) §9）。原 N1 起始可执行队列已退役。

---

## 11. N6 — 对抗红队的最小阻力贪心探索与多步串链（P0）

在 N5 持久化单 Agent 架构（`main@2f2394b`，PR #145）之上，N6 将探索算力彻底对齐红队真实攻击思路——**优先打穿阻力最小路径**——同时保持 100% 领域无关内核：

- **N6-1 动态贪心前沿调度器（`deduction/frontier.py`）**：严格基于通用图谱元数据（`provenance`、`ControlLayer`、`GateVerdict`、`auth_profiles`、`exploit_hypothesis`）按 `(Impact * Evidence) / Resistance` 排序，支持根因多样性配额、撞墙同源分支剪枝（阻力 `x5`）与立足点解锁提权（阻力 `/2`）。
- **N6-2 动态前沿刷新与源码回查闭环（`get_priority_frontier`）**：向 Stage 3 暴露实时重排工具，并引导 `WallbreakerAgentEngine` 在运行时探测遇到意外响应或拦截提示时回查只读源码（`read_code_context` / `search_code`）修正下一跳假设。
- **N6-3 多身份差分验证（`sandbox_diff_request`）与响应字段提取**：单次调用跨 2–5 个 `auth_profiles` 执行同一请求模板，各自签发独立可验证的 `HttpReceipt` 并返回状态码/长度/JSON 键差异矩阵，同时为 `sandbox_http_request` 提供 `extract_fields`（`json:` / `regex:`）支撑多步串链。
- **N6-4 横向一致性代码审计（`code_audit.py`）**：引导 `CodeAuditAgent` 先从目标代码归纳本项目自身的安全约定，优先按 `shared_state` / `resource_key` 聚合兄弟入口，专门排查缺失或短路防线的例外路径。


---

## 12. N7 — 开放标准漏斗、GitHub 原生 CI 与蓝队运营（P0 — ✅ 已交付）

### 12.1 已交付 v0.13 收口基线（`PR #204–#212`，`main@d84d666`）

在 N7 启动前，核心推理、防幻觉与增量验证引擎已在 `main@d84d666` 完成收口并经实测验证：

- **结构化探索状态机（`PR #204`）**：`ExplorationFSM` 配合结构化 `update_plan`（`active_id`、`intent_type`、强制 `evidence_ref`），在 Live-LLM Teedy 回归中将步数压降 `-42%`（`535 -> 309`）、Token 压降 `-46%`（`35.68M -> 19.25M`），同时对齐边数提升（`70 -> 73`）、HTTP 实证回执提升（`15 -> 22`）。
- **客观发现评审器与证据分层（`PR #206`）**：`FindingCritic` 强制执行客观 `EvidenceTier` 分级（`runtime_proven` `0.95` / `code_confirmed` `0.85` / `hardening_hypothesis` `0.65|0.50` / `refuted` `0.00`）与 `canonical_finding_key` 去重。
- **4 轴增量推演引擎（`PR #207–#212`）**：交付 `AssetManifest`（`code` / `config` / `rules` / `vulnerabilities`）、`ImpactRouter`、`RiskDelta`、`preserved_cve_chains`、`_RULE_SEMANTIC_ATTRS`、Stage-3 增量隔离，并将 `harness.py` 瘦身至 `907 LOC`。
- **Live-LLM Teedy 增量矩阵实测（`docs/zh/BLIND_LAB_REPORT.md` §7–§8）**：
  - 统一基线（`20261229T044353Z-0ef536`）：`6/6` 批次 `fsm_converged`，`370` 步，`23,244,737` tokens。
  - **Exp-A（空变更）**：`4.979 s`（`>820x`），`0` tokens（`-100%`），`is_empty=True`。
  - **Exp-B（单条 WAF 规则 `deny -> pass`）**：`40.645 s`（`>100x`），`0` tokens（`-100%`），`revived_chains=79`，`0` 条 CVE 误消除。
  - **Exp-C（注入 2 条 CVE）**：`42.918 s`（`>95x`），`0` tokens（`-100%`），`CVE-2026-99001` 进入 `newly_reachable_cves`，`CVE-2026-99002` 判为 `mitigated`。
  - **Exp-D（修改 1 个 Java Controller，Live LLM）**：`682.964 s`（`6.0x`），`2,454,440` tokens（总计 `-89.44%`），`62/62` 条 CVE 攻击链完整保留。

### 12.2 沙漏架构 — 开放标准漏斗

N7 将生态集成策略从“逐个厂商写连接器”转向围绕已收口内核构建的**开放标准漏斗（Open-Standards Funnel）**：

- **宽入口（5 大开放标准输入）**：**SARIF 2.1.0**（SAST/DAST/CodeQL/Semgrep/Defender）、**CycloneDX 1.5+ SBOM 与 VEX**（Trivy/Syft/Grype/Qualys/GitHub Dependency Graph）、**OCSF `2002`/`2003`**（AWS Security Hub/Wazuh/EDR/CSPM 发现）、**求值后 IaC IR**（`terraform show -json`、`terraform.tfstate`、渲染后的 K8s YAML），以及 **Gateway/Policy IR**（`IngressRoute` / `PolicyRule`，统一覆盖 Nginx、Envoy、Traefik、Caddy、K8s Ingress/Gateway API 与 WAF 规则导出）。
- **窄腰（核心引擎）**：`SecurityGraph` + `AssetManifest` + `ImpactRouter` + `ExplorationFSM` + `FindingCritic` + L0–L3 沙箱实证。
- **宽出口（3 大标准输出）**：**SARIF 2.1.0**（`report.sarif.json` 直连 GitHub Code Scanning）、**OpenVEX**（`vex.openvex.json`，输出带实证依据的 `not_affected` / `affected` 结论），以及 **`risk_delta.json`** + Markdown PR 差异门禁。

### 12.3 N7 阶段里程碑（`N7-0`..`N7-4`）

- **N7-0 架构卫生与模块化门禁**：将 `impact_router.py` 从 `667` 行瘦身至 `<= 500 LOC`，抽出 `chain_codec.py`，统一 CLI/MCP 增量推演入口，并将 `_package_import_patterns` 提升为公共工具函数。
- **N7-1 开放标准漏洞与 SBOM 接入**：基于 stdlib 实现 **SARIF 2.1.0**、**CycloneDX 1.5+（SBOM/VEX）** 与 **OCSF（`2002`/`2003`）** 适配器，并配套厂商无关的零 Token 夹具（详见 [INPUT_SPEC.md](INPUT_SPEC.md) §6）。
- **N7-2 通用求值 IaC 与网关/策略 IR**：将 `terraform show -json` / `terraform.tfstate` 及渲染后的 K8s 清单解析为 `CloudResource` / `Exposure` / `PolicyRule`，并将反向代理/网关配置归一为 `IngressRoute` / `PolicyRule`。
- **N7-3 标准输出契约与 GitHub 原生 CI 闭环**：交付 `wallfacer export --format sarif|openvex`、`RiskDelta` PR 评论渲染器，以及可复用的 GitHub Action 工作流以打通 PR 安全反馈闭环。
- **N7-4 社区采集器插件边界**：定义 `wallfacer.collectors` Python `entry_points` 契约与 1 个标准离线导出适配器模板，允许商业工具用户在不膨胀核心仓库的前提下贡献连接器。

### 12.4 长期工程纪律

- 每次 PR 强制执行 `scripts/budget_report.py` 预算检查（`SOFT_FILE_LOC = 500`、`TOTAL_LOC_BUDGET = 72603`；当前 `main` 实测：**`72,579 / 72,603 LOC` / `188` 源码模块**，测试：`61,360 LOC` / `151` 文件）；严禁为核心引擎引入重型运行时依赖。
- 任何契约或路线图变更须在同一 PR 内保持中英文文档 1:1 同步（通过 `make docs-guard`）。
- 每个新增开放标准适配器必须附带脱敏零 Token CI 夹具，断言节点/边对齐精度与增量 `RiskDelta` 稳定性。
