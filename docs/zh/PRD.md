# Cyber Wallfacer（面壁者）产品需求文档（PRD）

> **文档状态**：v0.13+——多层上下文与开放标准入图漏斗版
> **基线**：`v0.13+`（`N1–N7` 已交付，`N8` 进行中）；已交付里程碑 M1–M16-A 归档于 [DELIVERED_MILESTONES.md](DELIVERED_MILESTONES.md)。
> **配套文档**：[系统架构设计](ARCHITECTURE.md) · [输入契约](INPUT_SPEC.md) · [Gogs 靶场报告](GOGS_LAB_REPORT.md) · [沙箱计划](SANDBOX_PLAN.md) · [迭代计划](ITERATION_PLAN.md) · [实时任务看板](TASKS.md) · [技术债登记](TECHDEBT.md) · [已交付里程碑归档](DELIVERED_MILESTONES.md) · [仓库约定](../../AGENTS.md)

---

## 1. 产品定位

**Cyber Wallfacer 聚焦于对漏洞与风险的有效跨层整合发现能力，通过把多层防御上下文组合成一张有证据支撑的风险图景来发现并收敛真实风险。**

代码分析只是其中一层、一种证据来源，不是系统中心。项目不强行绑定单一僵硬的用户角色标签，而是以 **MCP 优先作为易用性保证**、以**风险收敛（噪声削减与建议性 Choke Point 截断）作为价值提升**，回答防御方与 Agent 真正会问的问题：

1. 从某个暴露资产、身份、工作负载或代码缺陷出发，**攻击者能到达什么**——跨过哪些层？
2. 这条路径上**哪些控制适用**（WAF、鉴权、主机/容器基线、EDR、安全组 / NetworkPolicy、IAM / RBAC），它们只是*已配置*，还是真正*有效*？
3. **爆炸半径是什么**——能到哪些 Crown Jewel、身份与云资源——移动有多静默？
4. **高杠杆的截断建议是什么**——哪个控制点能以更低成本一次打断最多攻击路径（Choke Point）？
5. **能否证明闭合**：攻击已经失效，同时良性对照请求仍然正常？

本产品与两类错位思路的区别：

| 思路 | 局限 | Cyber Wallfacer 的回答 |
| --- | --- | --- |
| 纯代码 SAST / ASPM | 把"某一层没有告警"当成安全；无法判断 WAF、EDR、基线或 IAM 控制是否使一个发现可被利用或已经失效 | 在一个 Project Workspace 中组合五层数据，并只在控制的适用范围内评估它 |
| 黑盒红队 agent | 缺少防御方上下文就探测；成本高；可能影响生产 | 基于资产图的白盒推演，只在隔离沙箱中做经验性重放 |
| 扫描器孤岛 | 各工具只报自己的告警；没人把"已被拦截"与"可静默到达"关联起来 | 单一项目隔离图、携带来源的跨层对齐，以及跨链 Choke Point 排序 |

### 1.1 产品支柱

1. **统一的多层上下文工作区**——代码/路由、云/网络/IAM、主机/容器基线、EDR 与 WAF 快照位于同一个项目目录与同一个按 `project_id` 隔离的图中。
2. **组合上下文的风险推演**——每一层都是一等上下文来源。任意一层都可以提出风险信号；其余层提供可达性、前置条件、控制有效性、影响或观测证据。P1 → P2 → P3 是计算调度顺序，而不是攻击发生的时间顺序。
3. **证据分级的验证与闭合证明**——没有可验证证据就没有 verdict、`EXPLOITABLE` 或 `CLOSED` 状态；沙箱分层明确说明各自能证明什么；闭合同时要求攻击被中和且良性对照保持通过。
4. **模型决定发现上限，框架守住护栏底线**——零 LLM 确定性内核始终保障基础预热、图推演与风险收敛；当外部 Agent 通过 MCP 接入时，由模型提供发现能力上限（尤其是代码侧漏洞与任意 Web 代理/服务器配置缺陷），框架只做**持久化有机融合**、**防幻觉**（强制证据锚定）与**防模型偷懒**（持久化待审查队列与覆盖率问责）。

### 1.2 本产品不是什么

- 不是自动化生产攻击工具，也不是攻击性扫描工具集。
- 不是 SAST 规则库、单语言代码审计器，也不是不断堆砌单品类硬编码正则解析器（`nginx.py` → `httpd.py` → `caddy.py` ...）的工具箱。
- 不是仅聚合扫描器告警的被动仪表盘。
- 不是多租户 SaaS，也不是图数据库产品。

### 1.3 推理范围与非声称

Cyber Wallfacer 把攻击链建模为**控制姿态加权的资产可达性 + 证据闭合**，而不是完整的因果攻击图或 TTP 模拟器。

- 一条链是带类型的图路径加控制门控、证据与前置条件；它不声称枚举了现实世界中的全部攻击路径。
- 每个结论都受采集保真度与跨层对齐质量约束；错误的提取或对齐（例如路由前缀或端点身份错误）会使建立在其上的结论失效，这正是上下文保真度属于产品门禁的原因（§6.9）。
- 经验确认只存在于 `compose` 与 `lab` 沙箱层级；静态分析、LLM 推演以及本地规则/twin 层级都明确标注为更弱的结论强度（§6.8）。
- 带能力传递的状态化多步级联是下一阶段契约（§6.4），不是当前行为。
- 产品不声称完整覆盖 ATT&CK；十三个阶段是带有 ATT&CK tactic 提示的控制检查关卡，而不是完整 TTP 目录（§6.5）。

---

## 2. 目标用户与待办任务

| 用户 | 主要任务 | 自然入口 | 成功的表现 |
| --- | --- | --- | --- |
| **蓝队 AppSec / 产品安全工程师** | 在真实 WAF、鉴权、EDR、基线与 IAM 上下文下，判断 SAST/CVE/基线发现是否真的可被利用，以及先修什么 | CLI / MCP | 噪声收敛为少量有证据的可达路径；每个修复都对应到某个控制 |
| **云原生安全 / DevSecOps 工程师** | 梳理暴露 → 身份 → 云资源 → Crown Jewel；理解 IAM 爆炸半径与网络路径 | Workspace + CLI / MCP | 跨层路径、身份切换与一次切断多条路径的 Choke Point |
| **Coding Agent / CI 流水线** | 获取结构化修复简报、修补代码、重放攻击与良性对照、产出 PR 证明块 | MCP + SKILL + SARIF | 修复-验证闭环以机器可读证明闭合链路 |
| **验证控制态势的安全工程师** | 理解哪些控制只是被配置、是否有效、哪些检测是静默的 | CLI / MCP / gaps API | 按层的上下文覆盖、未被消费的信号与明确的覆盖缺口，而不是虚假的安心感 |

---

## 3. 五层防御上下文模型

Workspace 声明**五类数据源**（`code`、`cloud`、`baseline`、`edr`、`waf`）。引擎建模**六个控制平面**（`code`、`waf`、`host`、`edr`、`cloud`、`identity`），因为云配置被拆分为网络/边缘控制与身份分支。

| 数据源层 | 控制平面 | 代表性图实体 | 在上下文组合中的主要角色 |
| --- | --- | --- | --- |
| **1. 代码与路由** | `code` | `CODE_ENDPOINT`、`CODE_SINK`、`AUTH_MIDDLEWARE`、`VULNERABILITY`、`RUNTIME_OBSERVATION` | 能力产生者（缺陷）、请求契约（路由/方法/参数载体）、鉴权边界 |
| **2. 云与 IaC** | `cloud` | `NETWORK_ENTRY`、`INGRESS_ROUTE`、`CLOUD_RESOURCE`、`CROWN_JEWEL` | 暴露拓扑、可达性、出站/持久化约束、影响目标 |
| **3. 身份**（位于云配置中） | `identity` | `IAM_ROLE` | 并行的身份扩展分支、身份切换、爆炸半径、权限边界 |
| **4. 主机与容器基线** | `host` | `HOST`、`CONTAINER`、`BASELINE_CONTROL`、`VULNERABILITY`（CVE） | 运行时上下文、加固控制、组件 CVE 能力产生者 |
| **5. EDR** | `edr` | `EDR_AGENT`、`EDR_POLICY` | 阻断态势与正交的检测可见性（`alerting` / `silent` / `unknown`）、运行时观测 |
| **6. WAF** | `waf` | `WAF_POLICY`、`WAF_RULE` | 边缘范围过滤控制；规则匹配与沙箱确认的拦截 |

### 3.1 组合原则（规范性）

1. **每一层都是对等的上下文来源。** 蓝队结论是多层事实的组合，而不是单一层的输出。当前默认推演仍从 `CODE_SINK` 起步；改为层无关的信号锚点是下一阶段的 P0 要求（§6）。
2. **控制只管辖其适用范围。** WAF 规则只管辖经过该 WAF 的路由，且看不到对象归属/逻辑缺陷；主机加固与 EDR 只管辖主机/进程执行分支；安全组 / NetworkPolicy 管辖网络边；IAM/RBAC 只管辖身份分支。
3. **上下文缺失是覆盖缺口，不是缓解。** 未配置或缺失的层必须产生明确缺口，绝不能静默变成 `BLOCKED`。
4. **多路径 OR 语义。** 指向同一缺陷/影响的每条独立入口路径都是独立链；单条路径只有在某个有效控制实际阻断它时才收敛；全部路径都收敛，风险才算收敛。
5. **观测边界属于结论的一部分。** 靶场 loopback 隔离不等于"生产边界拦住了攻击者"；结论必须写明环境作用域。
6. **每一层同时承担四种角色。** 一层可以提供风险信号、控制上下文、影响目标或观测证据——常常同时承担多个角色。上下文组合指的是跨层组合这些角色，而不是把扫描器输出并排相加。

---

## 4. 端到端产品旅程

```text
workspace/                     # 一个项目，一个 project_id 命名空间
├── wallfacer.yaml             # manifest：sources、bindings、crown jewels、可选 llm providers（不含密钥）
├── .env.local                 # 密钥值，在 manifest 中只以环境变量名引用
├── repos/                     # 本地源码仓库
├── sources/{code,cloud,baseline,edr,waf}/
├── sandbox/                   # 声明沙箱时生成的编排产物
└── runs/<run_id>/             # summary.json、chains.json、audit_log.json、report.md、report.sarif.json、exploration.jsonl、receipts/
```

1. **创建 / 打开 Workspace**（`wallfacer workspace init`、`wallfacer discover --dry-run|--write`、MCP onboarding 工具）。
2. **只读接入数据源**——在线只读拉取（SafeLine、Wazuh、本地仓库）或离线快照（SARIF、Trivy/Defender/Qualys、Terraform/K8s/IAM/CI 快照、CRS 规则）。凭证只允许环境变量名。
3. **同步与对齐**——归一化进五层图；确定性对齐加可选 `ConfigReconAgent`；来源为 `deterministic` / `llm_inferred` / `manual_override` 并带置信度。
4. **查看上下文**——按层覆盖度、未对齐孤岛、缺口、未被消费的信号、Choke Point。
5. **推演**——从锚点评估 P1 → P2 → P3 反向推演链；当前锚点包括代码 sink、工作负载、身份、Crown Jewel、Assume Breach 与组件 CVE。
6. **验证**——在分层沙箱中重放探针，记录 receipt；静态结论与经验结论严格分开。
7. **闭合 / 修复**——跨层排序最小成本修复，重放攻击与良性对照，输出 SARIF/PR 证明块。

---

## 5. 交互界面

- **CLI**——`wallfacer {workspace,graph,source,binding,align,audit,deduce,verify,close,run,lab,gaps,discover,onboard,gate,export,mcp,skill}`。
- **MCP**——`wallfacer mcp` 通过 stdio JSON-RPC 2.0 提供 **10 个标准正交工具**（`wallfacer_workspace`、`wallfacer_orient`、`wallfacer_graph_query`、`wallfacer_verify_anchor`、`wallfacer_graph_write`、`wallfacer_run_pipeline`、`wallfacer_plan_choke_points`、`wallfacer_sandbox_http`、`wallfacer_sandbox_probe`、`wallfacer_closure`），配套 `_state` 游标信封。打包的技能通过 `wallfacer skill install` 安装。
- **格式与产物包**——Markdown、JSON、**SARIF 2.1.0**、**OpenVEX**（`wallfacer export --format sarif|openvex`），以及脱敏的 `runs/<run_id>/` 产物包（含 receipts 与 exploration 谱系）。
- **证据 API**——`wallfacer gaps --json`（`wallfacer.gaps.v1`）、覆盖率、观测锚定指标。

---

## 6. 产品语义（规范性要求）

本节是在按真实攻击链评估设计之后达成的产品级契约。状态标签区分 `v0.8.1` 已交付内容与下一阶段的目标契约。

### 6.1 锚点：层无关的风险信号

- **[目标，P0]** 任意层都可以提出风险锚点（信号）：公网 `NETWORK_ENTRY` / `INGRESS_ROUTE`、明确存在信任通配缺陷的 `IAM_ROLE`、`BASELINE_CONTROL` 缺口或特权运行时、组件 CVE、`EDR_POLICY` `detect_only`/离线/规则缺口、`WAF_POLICY` `detection_only`/规则缺口、缺失鉴权中间件，以及 `CODE_SINK`。
- **[目标，P0]** 每个锚点都必须声明**锚点角色**，并由角色决定它产出的是**潜在暴露走廊**还是**攻击链**：
  - **终局 / 高价值锚点**——Crown Jewel、特权 `IAM_ROLE`/RBAC 主体、核心工作负载与数据存储。它们是逆向推演默认的一等主干：引擎从已声明目标出发，反向推理到能够到达它的入口，形成**潜在暴露走廊（Potential Exposure Corridor）**（Assume Breach / 爆炸半径上下文）。因为项目无法判断 IAM 配置是否符合业务诉求，一条没有漏洞或明确姿态缺陷的纯拓扑走廊**不会**被实例化为 `EXPLOITABLE` 攻击链，也不参与 Choke Point 风险权重。
  - **暴露 / 缺陷信号**——代码 sink、可达 CVE、缺失鉴权、明确的安全姿态缺陷（如无条件通配信任策略）。只有当暴露/缺陷原语与通往终局锚点或已建模影响的走廊合流时，才实例化为 `AttackChain`。
  - **控制上下文修饰器**——`WAF_POLICY` `detection_only`、`EDR_POLICY` `detect_only`/离线、基线缺口。它们**不是**链的起点，只修饰一条已经到达终局锚点的路径的风险。背后没有可达受保护工作负载的控制缺口是覆盖缺口，不是链。
- **[目标，P0]** 排序由**到高价值目标的可达性与影响等级**驱动，而不是仅由按层配额决定。按层限量仍作为该排序之上的体积保护手段存在，绝不是主排序依据，`unconsumed_signals` 继续在 coverage/gaps 输出中可见。
- **[目标，P0]** 默认推演路径枚举所有层的信号，并执行显式去重、排序与按层限量（在真实产品夹具验证限量后切换默认）。没有代码层的项目也必须能从其云、基线、EDR 与 WAF 上下文产出有意义的链。
- **[目标，P0]** 锚点角色正确性是被断言的，而不是被假设的：
  1. 节点类型不属于已识别锚点角色的锚点，绝不能静默回退为 `code_sink`；
  2. 没有反向路径的锚点绝不能被实例化为单节点链——它应报告为 `reachability = no_route`（§6.3）；
  3. 暴露类或控制类锚点绝不能被排除在喂给 Choke Point 排序的可控节点集合之外（§6.11）；
  4. 控制缺口信号绝不能单独成链。
- **[目标，P0]** Crown Jewel 是一等输入，而不是一个 opt-in 开关：workspace 发现负责提出 crown jewel 候选供人工确认，影响评估对高价值目标做分级而不是二值判断"是否包含 `CROWN_JEWEL`"，并且从已声明高价值目标出发的逆向推演参与默认路径。
- **[已实现——N1-1b]** [signals.py](../../src/wallfacer/deduction/signals.py) 的 `enumerate_risk_signals()` 为暴露（`public_exposure`）、身份（`iam_privileged_role`/`iam_missing_mfa`/`iam_wildcard_trust`）、基线（`baseline_control_failed`/`privileged_runtime`/`open_egress`/`writable_rootfs`）、CVE（`cve_*`）、EDR（`edr_detect_only`/`edr_agent_offline`/`edr_disabled`）、WAF（`waf_detection_only`/`waf_unprotected`）、鉴权（`missing_auth`）与代码 sink（`active_code_sink`）投影 `RiskSignal`；信号按 `dedupe_key` 去重，按到高价值目标的可达性与影响等级排序，并由按层 `DEFAULT_SIGNAL_CAPS` 作为体积保护手段限量（无可达高价值目标的信号影响等级上限为 `medium`）。`PipelineService.deduce()` 现在默认走 `deduce_all_signals()`（`detect_mode="signals"`）；`detect_mode="sinks"` 与 `deduce_all_sinks()` 保持可用，评测脚本仍显式调用 `deduce_all_sinks()`。无代码层的 Workspace 现在能产出排序链，`analyze_workspace_gaps()` 报告 `unconsumed_signals`（触达限量时产出 `gap-signal-caps` 缺口）。由 [tests/test_n1_signals.py](../../tests/test_n1_signals.py) 的零 token 测试覆盖。
- **[已实现——N1-1a]** 锚点声明显式 `AnchorRole`（终局/高价值、暴露/缺陷、控制上下文修饰器）；未识别节点类型不回退为 `code_sink`，控制上下文修饰器绝不发起链，从终局/高价值目标出发的逆向推演构建 `ExposureCorridor` 对象，且仅当暴露/缺陷原语与走廊合流时才实例化 `AttackChain`（无缺陷走廊保持为走廊）。暴露/控制类锚点保留在 Choke Point 可控节点集合中。`assess_impact` 对高价值目标分级而不是二值检查 `CROWN_JEWEL`，workspace 发现提出 `crown_jewel_candidates` 供人工确认。下文正确性第 1、3、4 条由 [tests/test_n1_anchor_roles.py](../../tests/test_n1_anchor_roles.py) 的零 token 测试覆盖；第 2 条（`no_route`）仍排期在 N1-3，默认路径切换仍属于 N1-1b。
- **[已实现——`v0.8.1`]** 推演支持显式 `--target`（代码 sink、工作负载、身份、Crown Jewel）、`--assume-breach`、`--include-crown-jewels`、`--include-cves`；默认仍然只有 `deduce_all_sinks`。

### 6.2 门控判定：configured / effective / verified

- **[目标，P0]** 控制门控报告认识论状态：`configured`（姿态仅声明了控制，未经适用性/绕过/作用域验证）、`effective`（确定性适用性与静态/规则绕过分析并记录 `scope` 后表明其仍约束该路径原语），或 `verified`（`compose`/`lab` 沙箱/运行时经验证据）。纯 `configured` 绝不能单独剪枝链、报告 `MITIGATED` 或 `CLOSED`。`effective` 门控可剪枝低影响分支或为向后兼容映射为旧 `ChainStatus.MITIGATED`，但保持 `epistemic_state = "effective"`（绝不宣称 `"verified"`、`CLOSED` 或 `SANDBOX_CONFIRMED`）。只有 `verified` 可以驱动 `CLOSED`（同时保持良性对照通过）或经验确认的缓解。
- **[目标，P0]** 认识论状态是**证据分级的，而不是字段断言的**：一个 `effective` 判定必须携带支撑它的适用性/绕过分析证据条目。只设置 `epistemic_state = "effective"` 而没有绕过分析证据的门控是缺陷，因为 `enforce_verdict_evidence` 只检查判定是否带有证据，而不检查该证据是否达到所声称的认识论层级。
- **[目标，P0]** 每个 verdict 都携带其环境作用域（作用域内可达性边界）；"从观测点不可达"绝不能报成"控制拦住了攻击者"。
- **[已实现——N1-2]** `ControlGate` 现携带证据分级的 `epistemic_state`（`configured`/`effective`/`verified`）与环境 `scope`，由 `resolved_epistemic_state` 从门控判定证据推导（[models.py](../../src/wallfacer/models/__init__.py)）：经验性 `SANDBOX_CONFIRMED` 门控为 `verified`，带证据且控制适用的确定性 `blocked`/`bypassed` 门控为 `effective`，裸的姿态声明保持 `configured`。`AttackChain.is_blocked`/`blocking_gate` 只接受认识论状态 `allows_prune` 的门控，因此纯 `configured` 门控绝不剪枝、缓解或闭合；只有 `verified` 允许闭合。`enforce_epistemic_grading()` 拒绝没有支撑证据的字段断言式 `effective`/`verified` 声明。剪枝决策记录门控、证据、`scope` 与对齐/快照指纹（`PruningDecision`、`build_pruning_decision()`），序列化进 `chains.json`，`invalidate_stale_pruning_decisions()` 在对齐或快照指纹变化时报告其失效。由 [tests/test_n1_gates.py](../../tests/test_n1_gates.py) 的零 token 测试覆盖。
- **[已实现——`v0.8.1`]** `ControlGate` 携带 `verdict`（`blocked`/`bypassed`/`partial`/`unknown`）、`applicability`（`applicable`/`blind`）、`detection_coverage`、`requires_all` 前置条件、`verification_level` 与证据。沙箱分层禁止非 `compose`/`live` 层级产出 `SANDBOX_CONFIRMED`。

- **[目标，P0]** 预防与检测正交：`detection_coverage` 与拦截判定分开报告。可达且静默无监控的路径是监控缺口，而不是已阻断的链；已确认被阻断但没有告警的路径仍然是检测缺口。
- **[已实现——`v0.8.1`]** `GateVerdict` 与 `DetectionCoverage`（`alerting`/`silent`/`unknown`）是独立字段，`silent` 可达性会作为 EDR 检测缺口暴露。

### 6.3 链状态：可达性与可利用性正交

- **[目标，P0]** 链分别报告 `reachability`（`unknown` / `no_route` / `reachable`）与 `exploitability`（`candidate` / `partial` / `confirmed` / `closed`）。没有已知入口路径的发现是覆盖缺口或候选，不是 `exploitable` 链，也不参与 Choke Point 风险权重。
- **[目标，P0]** 没有反向路径的锚点绝不被实例化为单节点链。路径缺失应报告为 `reachability = no_route` 加覆盖缺口；伪造 `path = [anchor]` 的链是缺陷，因为它制造了图中并不存在的攻击路径。
- **[已实现——N1-3]** `AttackChain` 现报告正交的 `reachability`（`unknown`/`no_route`/`reachable`）与 `exploitability`（`candidate`/`partial`/`confirmed`/`closed`）对；没有反向路径的锚点产出空路径的 `no_route` 标记链（绝不伪造单节点 `[anchor]` 链）加 `gap-no-route-*` 覆盖缺口，`refresh_status()` 绝不把 `no_route` 链报告为 `exploitable`，`rank_choke_points()` 将 `no_route` 链排除出风险权重。旧 `ChainStatus` 通过 `Exploitability.from_chain_status()` 映射到可利用性轴；`deduce_chains(allow_single_node_fallback=True)` 为 `deduce_all_sinks()` 与 `wallfacer-core-eval-v1` 基线保留旧单节点路径。由 [tests/test_n1_reachability.py](../../tests/test_n1_reachability.py) 的零 token 测试覆盖。
- **[已实现——`v0.8.1`]** 单一 `ChainStatus`（`exploitable` / `mitigated` / `needs_sandbox_check` / `closed`）；无入口发现只在报告中加注，并且在没有反向路径时引擎仍会实例化单节点 `[anchor]` 链。

### 6.4 链步骤：状态与能力传递

- **[目标，P1]** 链步骤建模为：前置条件 → 原语 → 适用控制 → 后置条件/能力增量（凭证、token、执行、身份、文件写入）。多漏洞级联通过能力传递组合步骤；M15 的状态化探针 receipt 提供后置条件。
- **[已实现——N3-2]** `CapabilityKind`（`credential`/`token`/`execution`/`identity`/`file_write`）与 `ChainStep`（[models.py](../../src/wallfacer/models/__init__.py)）携带 `step_id`、`node_id`、`stage`、`primitive`、`precondition`、`controls`、`postcondition`、`capability_delta`；[deduction/chain_steps.py](../../src/wallfacer/deduction/chain_steps.py) 由链路径 + 门控确定性派生步骤（`derive_chain_steps()`），引擎为每条链挂接（`AttackChain.steps`），`step_capability_handoff()` 汇总能力交接。无步骤的旧链仍可加载与渲染。
- **[已实现——N4-3]** [deduction/composition.py](../../src/wallfacer/deduction/composition.py) 通过能力传递跨层组合链（`compose_chains()`，schema `wallfacer.chain_composition.v1`）：含未满足前置条件的链是后缀，任何产出该能力的可达链是前缀，每条边产出一个 `ChainComposition`，含合并路径、门控、重新编号的步骤（`ChainStep.composed_from`）与收集到的 receipt。[closure/composed.py](../../src/wallfacer/closure/composed.py) 的 `evaluate_composed_closure()` 仅在每个组合步骤都被阻断时判定闭合（部分阻断报 `composition_partially_blocked`）；`build_decision_report()` 以 `composed_chains` 呈现组合；由 [`tests/test_n4_composition.py`](../../tests/test_n4_composition.py) 覆盖。
- **[已实现——`v0.8.1`]** 链是带类型图路径 + 门控 + 单点 `ExploitHypothesis`；M15 提供状态化 HTTP 会话、共享 receipt 与闭合重放。

### 6.5 阶段模型

- **[目标，P2]** 将 `KillChainStage` 与真实攻击进程对齐，补齐执行、凭证访问、发现、命令与控制、收集/外泄与影响，同时保留防御方评估顺序 P1 → P2 → P3（排期在 N4，待 `ChainStep` 模型落地后进行）。
- **[已实现——N4-2]** `KillChainStage` 现有十三个取值：原有的八个加上 `execution`、`credential_access`、`discovery`、`command_and_control` 与 `collection_exfiltration`（[models.py](../../src/wallfacer/models/__init__.py)）。`ATTACK_STAGE_MAPPING` 把每个阶段映射到 ATT&CK `tactic`、提示性的 `technique_hints` 与可选的 `precondition`；`stage_attack_metadata()` 序列化该上下文（门控载荷上以 `stage_attack` 输出），`stage_precondition_satisfied(stage, available=…)` 在不改变 P1→P2→P3 防御方顺序的前提下评估前置条件。旧阶段值仍原样加载（`tests/test_n4_attack_stages.py`）。
- **[已实现——`v0.8.1`]** 八个控制检查阶段（影响、横向移动、EDR 规避、持久化、提权、初始访问、WAF 绕过、边界暴露）。

### 6.6 分层证据锚定

- **[目标，P1]** "已验证锚点"是按层分型的：代码引用（文件 + 行范围 + 内容指纹）、配置/策略引用（文件 + 哈希/行范围）、云/K8s 只读 API receipt、运行时观测窗口。代码锚定只是其中一种子类型，而不是验证的定义本身。
- **[已实现——`v0.8.1`]** `EvidenceGrade`（`observed`/`code_anchored`/`refuted`）、`verify_code_anchor`、`wallfacer_anchor_runtime_observation` / `wallfacer_refute_runtime_observation`、`white_box_anchoring_rate` 与 `unanchored_runtime_observation` 缺口。
- **[已实现——N3-4]** [service/anchoring_policy.py](../../src/wallfacer/service/anchoring_policy.py) 把锚定率变成可配置策略门控（`wallfacer.anchoring_policy.v1`）：`min_anchoring_rate`（默认 `0.5`）、`layers` 与 `require_layered_anchor` 阈值读取自 `verification.options.anchoring_policy`；`analyze_workspace_gaps()` 报告 `anchoring_policy` 结果并在违规时产出 `gap-anchoring-<rule>` 缺口（`tests/test_n3_anchoring_policy.py`）。
- **[已实现——N3-1]** [agentcore/layered_anchors.py](../../src/wallfacer/guardrails/layered_anchors.py) 的 `verify_layered_anchor(s)` 机械校验四种按层分型锚点并输出 `wallfacer.layered_anchor.v1`（每锚点带 `fingerprint`）：`code_quote`/`config_quote`（受限文件行号区间 + 逐字引用 + 内容指纹）、`cloud_receipt`（只读调用 + 摘要）、`runtime_window`（有序 ISO-8601 时间戳）；`layered_anchor_summary()` 按层/按类型汇总；MCP 工具 `wallfacer_verify_layered_anchor`；`tests/test_n3_layered_anchors.py`。

### 6.7 带类型的攻击转移

- **[目标，P1]** 路径搜索按关系类型使用显式的攻击转移允许表（不再对混合上下文/控制边做通用 DFS），并对路径加权排序。
- **[已实现——N1-4]** [graph/transitions.py](../../src/wallfacer/graph/transitions.py) 定义按关系显式允许表（`Transition(forward, backward, weight)`）：遍历使用该允许表，控制/上下文边（`MONITORED_BY`、`HAS_BASELINE`、`PROTECTED_BY`、`HAS_RULE`、`GUARDED_BY_AUTH`、`OBSERVED_AS` 等）在任何方向都不可穿越，`find_forward_paths` 与 `collect_typed_blast_radius` 使用该允许表，路径按转移权重之和确定性排序（`rank_paths_by_transition_weight`）。
- **[已实现——`v0.8.1`]** 正向遍历过滤非横向关系；反向遍历与爆炸半径范围更宽（已知限制记录于 [ARCHITECTURE.md](ARCHITECTURE.md) §9）。
- **[目标，P1]** 爆炸半径按攻击转移语义计算：只有攻击者实际可穿越的边才计入可达影响，并按转移权重对路径排序。
- **[目标，P1]** 喂给 Choke Point 排序（§6.11）的可控节点候选集合只来自带类型的攻击转移路径。只出现在过近似爆炸半径中的节点，绝不能被计为切断了一条链。
- **[已实现——N1-4]** Choke Point 可控节点候选集合（`_collect_chain_choke_candidates`）现只来自带类型攻击转移路径（`typed_path_node_ids` + `typed_blast_radius_nodes`）；只出现在过近似爆炸半径中的节点不再被计入切割链。
- **[已实现——`v0.8.1`]** `find_blast_radius` 遍历所有边类型，因此属于过近似（记录于 [ARCHITECTURE.md](ARCHITECTURE.md) §9）。

### 6.8 剪枝健全性与经验结论强度

- **[目标，P0]** 纯 `configured` 姿态绝不能剪枝链、报告 `MITIGATED` 或闭合。剪枝或旧 `MITIGATED` 映射至少需要经适用性/绕过分析且记录环境 `scope` 的 `effective` 门控判定（绝不报告为 `verified` 或 `SANDBOX_CONFIRMED`）；`CLOSED` 与经验确认的缓解需要 `verified` 证据（`compose`/`lab` 层级）且良性对照保持通过。
- **[已实现——`v0.8.1`]** `enforce_verdict_evidence` 与 `AttackChain.mark_closed` 是硬门控；本地规则与 twin 层级不得产出 `SANDBOX_CONFIRMED`；闭合会记录闭合 receipt。
- **[目标，P1]** 每个剪枝决策都记录支撑它的门控、证据与环境作用域，并在对齐或输入快照变化时失效（N1 与 run/resume 指纹联动，待 N4 在线连接器落地后按 §6.10 扩展至按层采集时间戳）。
- **[目标，P1]** M15 状态化 receipt 挂接到链步骤作为后置条件证据，而不是停留在 run 级产物。
- **[已实现——N3-3]** `derive_chain_steps()` 从节点的状态化会话 `receipt_ids` 填充 `ChainStep.receipt_ids`，仅非空时序列化，在 `summary.json` 中以 `step_receipt_ids` 暴露，并在 CLI Markdown/文本报告中渲染带绑定 receipt 的 Steps 表；run 产物保持向后兼容（`tests/test_n3_step_receipts.py`）。

### 6.9 上下文保真度作为产品门禁

- **[目标，P0]** 采集、提取与对齐错误是产品缺陷，不是可接受的噪声。路由组前缀传播、冲突端点身份、产物身份与 handler 内鉴权守卫都是正确性要求。
- **[已实现——`v0.8.1`]** Gogs D1–D4 修复及其回归 harness 已存在；修复前后计数记录于 [GOGS_LAB_REPORT.md](GOGS_LAB_REPORT.md)。
- **[已实现——N1-5]** 离线真实产品精确率基线（[benchmarks/real/fixtures.json](../../benchmarks/real/fixtures.json)、[scripts/run_real_product_baseline.py](../../scripts/run_real_product_baseline.py)、[service/real_baseline.py](../../src/wallfacer/service/real_baseline.py)）每次 PR 以**免 Docker、免 LLM** 运行离线 Gogs v0.14.4 与 SearXNG 快照，外加一个**非代码** K8s RBAC/NetworkPolicy + AWS IAM + CI runner 夹具；它报告按层召回/精确率与噪声削减（反映 N1-2 门控与 N1-3 `no_route` 剔除），任何标注的预期发现未匹配即失败。实时 Docker/Neo4j 靶场 harness 保持为可选。由 [tests/test_n1_real_baseline.py](../../tests/test_n1_real_baseline.py) 覆盖。
- **[目标，P0]** 每层的 extractor/collector 变更都由未修改上游回归 harness 把关，并公布修复前后计数与可复现命令；真实产品回归不得仅被合成评测套件掩盖。

### 6.10 跨层上下文新鲜度（随 N4 在线连接器排期）

- **[目标，P2]** 每一层都携带采集时间元数据（按来源的快照时间戳与采集模式，离线快照还是在线只读拉取）。由不同时间采集的层拼装出的图是一张显式时间偏斜的图，而不是单一时点的图景。
- **[目标，P2]** 当各层采集时间戳的跨度超过可配置阈值时，运行报告**跨层时间漂移缺口**并降低受影响结论的强度：控制层与可达性层的采集时间落在阈值之外的路径上，门控不得报告为 `effective`，建立在该路径上的剪枝决策随之失效。
- **[目标，P2]** 剪枝失效（§6.8）以按层采集时间戳为键，因此重新采集某一层只会使依赖该层的结论失效。N1–N3 基于同批次离线快照与 run 级指纹运行；一旦在线云/K8s 连接器（N4-1）将在线层与离线层混入同一张图，按层新鲜度成为必选门禁。
- **[已实现——`v0.8.1`]** `SecurityNode` 不携带采集时间戳；唯一的时间元数据位于各个证据载荷内部，run/resume 指纹是 run 级的。
- **[已实现——N4-0]** `sync_sources()` 给每个节点打上 `collected_at` + `collection_mode`（`online_readonly` vs `offline_snapshot`）；`agentcore/layer_freshness.py` 输出 `wallfacer.layer_freshness.v1` 报告，并当各层跨度超过 `verification.options.freshness.max_time_drift_seconds`（默认 3600）时由 `analyze_workspace_gaps()` 报告 `gap-cross-layer-time-drift`；`degrade_gates_on_skewed_layers()` 把偏斜层上的 `effective` 门控声称降级为 `configured`；`PruningDecision.layers`/`layer_timestamps` + `invalidate_stale_pruning_decisions(layer_timestamps=…)` 只失效时间真的移动了的层上的决策。

### 6.11 截断关键攻击途径：建议性 Choke Point 与闭合边界

- **[目标，P0]** 跨层 Choke Point 截断是**建议性决策支持（Advisory）**，而不是拍胸脯保证生产效果的自动化执行承诺。Cyber Wallfacer 基于图杠杆与成本给出截断建议，但不承诺生产变更一定不影响未建模的业务依赖。
- **[目标，P0]** 可控节点候选集合只来自**带类型的攻击转移路径**（§6.7）。只出现在过近似爆炸半径中的节点绝不能被计为切断了一条链；`cut_ratio` 与 `cumulative_cut_ratio` 不得乐观。不含缺陷原语的潜在暴露走廊不参与 Choke Point 风险权重。
- **[目标，P0]** 暴露类与控制类锚点（`NETWORK_ENTRY`、`INGRESS_ROUTE`、`WAF_POLICY`、`EDR_POLICY`、`BASELINE_CONTROL`、`IAM_ROLE`）**绝不**被排除在可控节点集合之外。因锚点角色误分类而把首选截断点移出候选集合，是缺陷。
- **[目标，P1]** 修复成本是**动作实例**成本，而不是节点类型查表：向一个 `WAF_POLICY` 增加 N 条规则的边际成本，不同于收紧一个共享 `IAM_ROLE` 或安全组。排序必须在可比成本口径上比较"边缘加 N 条规则"与"在共享控制处一刀截断"。
- **[已实现——N3-6]** 修复成本按动作实例推导：`_action_instance_cost()` 保留 `_CHOKE_POINT_SPEC` 基线，并叠加 WAF 策略的 `rule_count`（封顶 +2.0）与选中全部 Pod 的 Kubernetes NetworkPolicy（`pod_selector_selects_all`，+1.0）。跨层集合覆盖通过 `_chain_step_cut_eligible()` 遵守 `ChainStep` 前置条件，把位于未满足 AND 前置条件之后的节点移出候选集合，使单点杠杆不再被过近似。
- **[目标，P1]** 跨层最小割 / 集合覆盖建模（AND/OR 路径语义）排在 `ChainStep` 前置/后置条件模型（§6.4）落地之后。在此之前，出现在路径上的节点被视为切断该路径，这会在 `requires_all` 前置条件或带类型转移使截断成为有条件动作的地方，过近似单点杠杆。
- **[目标，P0]** 验证路径不存在的修复必须如实报告：非 HTTP 层的修复（安全组、IAM 最小权限、K8s RBAC/NetworkPolicy、基线加固）作为**截断建议**呈现（最多报告为 `effective`），并显式标注**在当前仅 HTTP 验证契约下不可闭合**，绝不能被静默呈现为有效果保证或可闭合的选项。刻意不做重型非 HTTP 离线策略模拟器。
- **[目标，P1]** Kubernetes 控制维度（`NetworkPolicy`、RBAC 绑定）拥有自己的建议性修复动作类型，而不是退化为通用网络收紧动作。
- **[已实现——N3-6]** Kubernetes `NetworkPolicy` / `RoleBinding` / `ClusterRoleBinding`（以及被绑定的 `Role` / `ClusterRole`）映射到建议性动作类型 `k8s_network_policy_deny` 与 `k8s_rbac_least_privilege`；两者都在 `ADVISORY_ACTION_TYPES` 中，在仅 HTTP 良性对照契约下永不可闭合。`ChokePointRecommendation.advisory` 在 JSON、MCP、Web、决策报告与 Markdown 输出中呈现。
- **[已实现——`v0.8.1`]** `rank_choke_points` 执行跨链贪心加权集合覆盖（加权切断风险 / 节点类型成本），默认流水线会计算 Choke Point 并渲染在原始链列表之上，`plan_remediations` 已产出 `sg_tighten` / `iam_least_privilege` / `baseline_harden` / `edr_policy_harden`。良性对照验证在所有沙箱层级都是基于 HTTP 探针的，因此非 HTTP 修复无法达到 `verified`。

### 6.12 Agent 优先的有机融合、防幻觉与防模型偷懒护栏（N5 已交付）

- **[已实现 — N5]** 外部侵入主攻坚点（应用代码侧漏洞与 Nginx、Apache httpd、Caddy、Envoy 等任意 Web 服务/代理配置）主要由外部 Agent 在技术栈无关的框架指引下发现，而不再通过无限扩展单品类硬编码正则解析器来实现。
- **[已实现 — N5]** 持久化 `SecurityGraph` 支持双源融合（`provenance = collector | agent_anchored`）与显式审查问责（`review_status = unreviewed | confirmed | refuted`），并在全部存储后端间完整往返持久化。
- **[已实现 — N5 — 防幻觉]** Agent 通过 MCP 提交的任何发现、跨层路由/控制边或排除结论（refute）必须附带可验证的 `LayeredAnchor` 证据（受限文件路径 + 行号区间 + 逐字摘录/哈希，或只读云/HTTP receipt）；校验失败或原文不匹配的写入在落库前被机械拒绝。
- **[已实现 — N5 — 防模型偷懒]** 框架基于持久化图暴露按高价值暴露面排序的 `review_queue`（未审查的 Web 代理配置文件、公网入口路由、未锚定运行时观测、`unconsumed_signals`、过期层快照）。只要高优外部侵入面仍处于 `unreviewed` 状态，报告与覆盖率门禁就如实标明审查未闭环。

---

### 6.13 最小阻力贪心探索与开放标准漏斗（N6–N7 已交付）

- **[已实现 — N6]** `WallbreakerAgentEngine` + `deduction/frontier.py` 基于领域无关的 `Impact * Evidence / Resistance` 动态排序候选链，支持根因多样性、三层角色预言机、立足点解锁提权与 `sandbox_diff_request`。
- **[已实现 — N7]** `collectors/standards/` 下交付 5 个开放标准适配器（`sarif`、`cyclonedx`、`ocsf`、`iac_ir`、`gateway_ir`），外部插件通过 `wallfacer.collectors` 入口点注册，标准输出导出 SARIF 2.1.0 与 OpenVEX（`wallfacer export --format sarif|openvex`），`.github/workflows/wallfacer-pr-gate.yml` 闭环 PR diff 门禁。

---

## 7. 验收场景与指标

### 7.1 已测基线（`v0.8.1` + Gogs D1–D4 修复）

| 检查项 | 实测结果 |
| --- | --- |
| 确定性链评测 `wallfacer-core-eval-v1` | 20/20，Recall 1.0，FPR 0.0，零 LLM 调用（[benchmarks/eval/cases.json](../../benchmarks/eval/cases.json)） |
| 其他确定性套件 | APT/门控适用性、Crown Jewel 反向推演、Choke Point 收敛、twin 沙箱、M13 编排、M16 证据分级 |
| 真实上游 Gogs `v0.14.4`（未修改发布包） | 255 条 SAST 发现；报告基线：1384 节点 / 2298 边、236 条链（8 条带 source-to-sink 路径）、91 个 CVE、706 条 CRS 规则（4.31.0）。D1–D4 修复后：210 条 Go 路由记录 → **210** 个不同端点节点（端点节点共 217 个）；6 个 `AUTH_MIDDLEWARE` 节点与 187 条 `GUARDED_BY_AUTH` 边；Trivy 产物身份为 `wallfacer-gogs-target:0.14.4` |
| Gogs 实战验证 | 探针经 CRS 代理取得 `sandbox_confirmed` WAF 拦截证据；8 条 source-to-sink 候选链为静态资源误报，未确认可利用链——如实记录于 [GOGS_LAB_REPORT.md](GOGS_LAB_REPORT.md) §5 |
| 真实上游 SearXNG | 182 条发现 → 152 条链 → 20 条 source-to-sink 路径 → 实战确认 SSRF → 5 条排序修复 |
| 真实云试点（memos） | 62 条路由 / 48 条受保护，208 节点 / 315 边 / 0 未对齐，SSRF 经虚拟补丁 200 → 403，良性对照通过 |
| Java / Spring Boot 靶场（RuoYi） | 1001 节点 / 1433 边 / 0 未对齐 / 18 条链，多角色 IDOR/auth-bypass 与运行时 EDR 静默 |
| 闭合纪律 | `CLOSED` 需要闭合证据且良性对照保持通过；本地规则/twin 层级不得产出 `SANDBOX_CONFIRMED` |
| 文档治理 | 中英镜像一致性、英文文档无 CJK、相对链接可解析，均由 CI 强制检查 |

### 7.2 下一阶段验收标准（目标）

1. **层优先推演**：无代码层的 Workspace 能从暴露/身份/基线/EDR/WAF 信号产出排序链；纯代码 Workspace 仍可用且 20/20 基线零回归。
2. **三态门控**：纯 `configured` 姿态不能单独剪枝、缓解或闭合；经适用性/绕过分析且记录 `scope` 的 `effective` 可剪枝或映射为旧 `MITIGATED`（保持 `wallfacer-core-eval-v1` 20/20 不变）但不闭合；只有 `verified` 可闭合或经验确认；测试覆盖 `configured`/`effective`/`verified` 转移与剪枝失效。
3. **正交链状态**：`no_route` 链不参与风险权重与 Choke Point 贡献；`reachable` 与 `exploitability` 分别报告。
4. **真实产品精度基线**：至少一个未修改上游产品的按层信号召回/精确率与噪声削减指标，由无 Docker 可运行的离线五层快照夹具与可选实时靶场 harness 共同支撑。
5. **状态化级联**：多步能力传递（例如泄露 → 凭证 → 特权操作）可表示为一条链，并可在状态化沙箱中重放。**[已实现——N3-5]** [closure/stateful.py](../../src/wallfacer/closure/stateful.py) 的 `evaluate_stateful_closure()` 规范化步骤级闭合判定（`wallfacer.stateful_closure.v1`），MCP `wallfacer_replay_stateful_closure(chain_id=...)` 返回它，零 token 套件 [n3_stateful_closure_cases.json](../../benchmarks/eval/n3_stateful_closure_cases.json) 覆盖该链 — 闭合要求每一步被中和且良性对照保持。
6. **分层证据锚定**：非代码发现具有与机器验证代码引用同等严谨度的可验证锚点。

7. **上下文保真度门禁**：extractor 与对齐缺陷（路由分组、端点身份、产物身份、handler 内鉴权守卫）必须在公布修复前后计数并运行未修改上游回归后关闭。
8. **锚点角色正确性与走廊合流**：未识别的锚点类型不回退为 `code_sink`；没有反向路径的锚点产出 `reachability = no_route` 而不是伪造的单节点链；控制缺口信号绝不单独成链；不含缺陷原语的纯拓扑路径报告为潜在暴露走廊而非 `EXPLOITABLE` 攻击链；暴露类与控制类锚点保留在 Choke Point 可控节点集合中。每条断言都有零 token 测试。
9. **Crown Jewel 作为一等输入**：发现提出 crown jewel 候选，影响评估对高价值目标分级而不是二值 `CROWN_JEWEL` 判断，从已声明高价值目标出发的逆向推演构成默认走廊主干。
10. **无代码 Workspace 夹具**：第 1 条在**非代码**离线夹具（Terraform/K8s/IAM 快照）上得到证明，而不仅在 Gogs/SearXNG 这类代码仓库上。
11. **Choke Point 健全性（建议性）**：候选节点只来自带类型的攻击转移路径，`cut_ratio` / `cumulative_cut_ratio` 不被爆炸半径过近似或无缺陷走廊抬高，修复成本基于动作实例，非 HTTP 修复标注为建议性且在当前仅 HTTP 验证契约下不可闭合。
12. **跨层新鲜度（N4）**：在在线连接器与离线快照混跑前建立按层采集时间戳，跨度超过阈值时报告跨层时间漂移缺口，`effective` 声称与剪枝决策随之降级或失效。

---

## 8. 非功能要求与安全红线

1. **只读采集器。** 生产采集器绝不修改远端控制平面（只有一次登录握手与 GET 请求；唯一例外是 `lab/waf.py` 对项目自己声明的靶场 WAF 防护应用的操作）。不向生产发送攻击流量；主动重放只发生在隔离沙箱或已声明的授权目标中。
2. **证据支撑的结论。** `enforce_verdict_evidence` 与 `AttackChain.mark_closed` 是硬门控，而非文档约定。
3. **密钥卫生。** Manifest 只引用环境变量名；`.env.local` 隔离且不被 agent 读取；所有 prompt、遥测与 runs 都经过脱敏器。
4. **核心零三方运行时依赖。** 核心包保持纯 stdlib；LLM 与 Neo4j 驱动是可选适配器；`make check` 与 `wallfacer-core-eval-v1` 必须在零 LLM 调用下运行。
5. **冻结边界。** Neo4j 增量开发保持冻结（stdlib `SecurityGraph` 为一等公民）；L2 `compose-lite` 执行器保持冻结；不新增靶场模板；Phase 0 沿用 Semgrep OSS 规则集；防御性 worker 不包含攻击性二进制；`collectors/live/` 商业专有在线 API 连接器与原始 HCL/Helm/Kustomize 求值引擎保持冻结（开放标准适配器统一收口至 `collectors/standards/`）；原本地 `127.0.0.1` Web 工作台（`web/`）与旧双 Agent 黑板（`legacy/`）均已移除。
6. **质量门禁。** Ruff（含安全规则）、`mypy --strict`、核心包覆盖率棘轮、架构守卫、文档守卫、SARIF/链接检查，以及 Gogs 回归 harness。

---

## 9. 路线图与交付边界

### 9.1 已交付基线（M1–M15、M16-A、Gogs 修复）

- **M1–M3**：质量门禁与遥测、确定性评测基线、静态审计 ↔ 运行时上下文对齐、沙箱分层。
- **M4–M10**：轻量 Agent 入口（CLI/MCP/SKILL）、真实产品靶场（SearXNG、云端 memos、Java RuoYi）、运行时 EDR 归因、带良性对照守卫的修复闭环、多语言 extractor、onboarding、IDOR/BOLA/auth-bypass、CVE 可达性与动态运行时验证。
- **M11–M14**：确定性 APT 推演核心、正交 `HOST`/`CLOUD` 适用性、检测覆盖、Crown Jewel 反向推演 / Assume Breach、跨链 Choke Point、双图 exploration 谱系、可验证 receipt、`ModelPool`、带只读 worker 与技能契约的意图驱动循环、K8s/IAM/CI 快照、高级流程的 MCP 暴露、轻量 Web 面板。
- **M15 与 M16-A**：Agent 原生的状态化 HTTP 会话验证与闭合、证据分级与机器验证代码锚定；干净客户端 wheel、`wallfacer skill` CLI、本地良性对照验证。
- **Gogs 靶场与 D1–D4 修复**：真实未修改上游回归；Macaron 路由组前缀、冲突端点 id 消歧（`@{file}:{line}`）、Trivy 基线产物身份、handler 内鉴权守卫。

### 9.2 已交付与进行中阶段（产品产出；实时任务见 [TASKS.md](TASKS.md)）

| 阶段 | 主题 | 退出标准 |
| --- | --- | --- |
| **N1（P0）— ✅ 已交付** | 面向真实攻击链的语义纠偏 | 带限量与 `unconsumed_signals` 的层优先信号；带剪枝失效的三态门控；正交可达性/可利用性；证据携带环境作用域；带类型转移规则；离线真实产品精度基线；20/20 评测零回归 |
| **N2（P1）— ✅ 已交付** | MCP 优先的易用性与产品化 | 优先交付 MCP 层信号、走廊与上下文查询工具；面向未修改仓库及纯 IaC/K8s/Trivy 目录的免 Docker 上手路径；PR 门禁 / diff-aware SARIF + GitHub Action；报告首屏在原始链列表之前展示噪声削减、确认链数、锚定率、闭合证明数与 **Top Choke Points**（§6.11）；非 HTTP 修复标注为建议性且在当前验证契约下不可闭合 |
| **N3（P1）— ✅ 已交付** | 证据与状态连续性 | 分层锚定验证；链步骤前置/后置条件/能力模型；M15 receipt 挂接链步骤；M16-B 锚定策略阈值；动作实例截断成本、K8s 建议性动作类型与 AND/OR 截断杠杆建模 |
| **N4（P2）— ✅ 已交付** | 层间对等与阶段深度 | 按层上下文新鲜度与跨层时间漂移守卫（§6.10）；云/K8s 在线只读连接器；ATT&CK 对齐阶段模型；组合式多漏洞级联；真实产品按层精确率/召回率指标 |
| **N5（P0）— ✅ 已交付** | Agent 优先有机融合、防幻觉与防偷懒 | 双源持久化图谱（`collector` + `agent_anchored` + `review_status` + 哈希陈旧失效）、MCP 断言/证伪闸门、持久化 `review_queue`、模块化 `cli/mcp/` |
| **N6（P0）— ✅ 已交付** | 最小阻力贪心探索与双栈实弹基线 | 单 Agent `WallbreakerAgentEngine` + `deduction/frontier.py`、三层角色预言机、`sandbox_diff_request`、PHP + Java 双栈基线 |
| **N7（P0）— ✅ 已交付** | 开放标准漏斗与交互面收敛 | `collectors/standards/`（`sarif`、`cyclonedx`、`ocsf`、`iac_ir`、`gateway_ir`）、`wallfacer.collectors` 插件、`wallfacer export --format sarif|openvex`、`wallfacer-pr-gate.yml`、10 个标准正交 MCP 工具、移除 `legacy/` 与 `web/` |
| **N8（P0）— 🔄 进行中** | Token 效率、证据包与 Stage 6 验证 | 工具出口蒸馏与 Token 账本（N8-1）、`UncertaintyItem` 前沿、已路由等价类折叠、第 0 轮证据包与 `deduce_subgraph`（N8-2）；无状态短 Episode 经 Stage 6 A/B 剪枝（N8-3，PR #225） |

战略权衡见 [ITERATION_PLAN.md](ITERATION_PLAN.md)，实时任务看板与依赖跟踪见 [TASKS.md](TASKS.md)。
