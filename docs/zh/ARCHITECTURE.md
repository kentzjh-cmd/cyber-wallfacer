# Cyber Wallfacer（面壁者）架构设计文档

> **架构基线**：v0.3（对接 [PRD.md](PRD.md) 与 [AGENTS.md](../../AGENTS.md)）

---

## 1. 设计目标与核心问题反转

Cyber Wallfacer 站在**甲方/蓝队全知透明视角**，解决传统安全运营的两大顽疾：
1. **消除信息割裂**：通过 **Project Workspace** 聚合本地源码、云/IAM、主机基线（Defender / Qualys / Trivy）、EDR 与 WAF 控制面 5 类数据，并沉淀到按 `project_id` 隔离的 **Neo4j 持久化知识图谱**。
2. **反转攻防推理方向（Cyber Kill Chain 局部逆推）**：不同于红队黑盒从外网边界向上盲打，Wallbreaker 以代码侧缺陷/暴露工作负载为锚点，**优先验证 P1（横向移动与爆炸半径 + EDR 静默/盲区）→ 再倒推 P2（持久化与宿主提权）→ 最后对未断链高危路径在 P3 投入多步 Agent 与全栈双容器沙箱做 WAF 绕过与代码突破实证**。

---

## 2. 总体架构图

```mermaid
flowchart TD
    UI["双入口交互层: 本地 Web 工作台 (127.0.0.1) & 模块化 CLI"] --> WS["Workspace 服务层 (workspace/)"]
    WS --> CFG["本地清单与隔离凭据: wallfacer.yaml + .env.local"]

    WS --> COL["只读双模式采集层 (collectors/)"]
    COL --> C1["Code / SAST / Routes"]
    COL --> C2["Cloud / IaC / IAM 只读"]
    COL --> C3["Baseline (Defender / Qualys / Trivy)"]
    COL --> C4["EDR 探针与策略"]
    COL --> C5["WAF 控制面与 SecRule"]

    C1 --> SNAP["统一快照目录 (sources/layer/)"]
    C2 --> SNAP
    C3 --> SNAP
    C4 --> SNAP
    C5 --> SNAP

    SNAP --> GRAPH["统一安全图谱层 (graph/: Neo4j 与 InMemory 黑板)"]
    CODE_AGENT["源码审查代理 (CodeAuditAgent: 多轮 AST/调用链审计)"] --> GRAPH
    CONFIG_AGENT["配置摸排与对齐代理 (ConfigReconAgent + 确定性锚点)"] --> GRAPH
    GRAPH --> CODE_AGENT
    GRAPH --> CONFIG_AGENT

    GRAPH --> AGENT["破壁核验代理 (WallbreakerAgentEngine: P1->P2->P3 逆推)"]
    AGENT --> GUARD["ARTEX 风格守卫 (agentcore/: Redactor + Budget + Evidence Gate)"]
    CODE_AGENT --> GUARD
    CONFIG_AGENT --> GUARD
    AGENT --> SBX["全栈双容器隔离沙箱 (sandbox/: WAF + Target App + Canary)"]
    SBX --> GUARD
    AGENT --> CLOSE["闭环规划与回归 (closure/)"]
    CLOSE --> SBX
    CLOSE --> GRAPH
```

---

## 3. 正交控制点模型与 Cyber Kill Chain 局部逆推

### 3.0 六大控制点正交角色与并行分支语义

**评估优先级（`P1 -> P2 -> P3`）是算力调度顺序，而不是必经的串行攻击路径。**
一个漏洞并不需要依次穿透 WAF、主机加固基线、EDR 和 IAM 提权才能造成危害。Cyber Wallfacer 在架构上严格区分**可达拓扑**、**能力产生型漏洞**、**按边/原语挂载的防御控制面**以及**彼此独立的后渗透并行分支**，对应六大相互正交的控制点：

| # | 控制点 | 架构角色 | 作用边界（何时生效 / 何时旁路或无关） |
| :--- | :--- | :--- | :--- |
| **1** | **Web 入口路由路径** | 应用层可达拓扑与 HTTP 请求契约 | 指向同一处理函数的多条入口（公网 WAF、内网旁路、直连服务）构成彼此独立的**并行 OR 入口分支**；决定路径重写、HTTP Method、参数载体与鉴权中间件。 |
| **2** | **WAF 外部入口防护规则** | 挂载在入口边上的过滤控制面 | **仅**对经过该 WAF 的入口边及特征/解析可检测漏洞（SQLi、SSRF、目录穿越等）生效；对旁路入口无关，对对象归属/业务逻辑漏洞（`IDOR`、`AUTH_BYPASS`）天然**盲区（Blind）**。 |
| **3** | **代码侧逻辑与注入漏洞** | 能力/状态产生器（攻击节点，而非防御控制点） | 产出利用原语或状态（越权读写数据、伪造身份、SSRF、RCE）。它既可以直接造成业务危害，也可以把状态/凭据传递给下一个漏洞形成**多漏洞级联**。 |
| **4** | **主机/容器层基线** | (a) OS/组件/镜像 **CVE** = 能力产生器（与代码漏洞平行）<br>(b) **加固控制项**（`non-root`、`readonly_rootfs`、`privileged=false`、`CapEff`、`NoNewPrivs`）= 执行面防御控制面 | (a) 组件 CVE 可独立成链或作为本地提权原语。<br>(b) 主机/容器加固基线**仅**约束主机/容器执行面分支（提权、逃逸、持久化），**无法**阻断纯应用/数据层漏洞（`IDOR`、`AUTH_BYPASS`、`DATA_QUERY`）。 |
| **5** | **EDR 运行时防护** | 主机/进程执行面的阻断与检测控制面 | **仅**对触及 OS/进程/容器执行面的原语（`CODE_EXEC`、`SUPPLY_CHAIN`、`NETWORK_PIVOT`）生效，且**阻断（`GateVerdict`）与检测可见性（`detection_coverage`）正交**；对纯应用/数据/身份滥用天然**盲区**。 |
| **6** | **云配置基线（安全组、IAM、RBAC）** | 明确拆分为两类角色：<br>(a) **安全组 / NetworkPolicy** = 网络边连通性约束<br>(b) **IAM Role / K8s RBAC** = 并行身份扩展分支及其权限边界 | (a) 安全组 / NetworkPolicy 只约束入向、出向与横向网络边。<br>(b) **IAM 提权是并行分支而非必经节点**：最小权限 IAM 仅阻断云身份分支，绝不能把应用层直接越权拖库判为已缓解。 |

```mermaid
flowchart LR
    CALLER["调用者 (外部 / 内部)"] --> ENT_A["入口 A (入向安全组 + 挂 WAF 规则控制)"]
    CALLER --> ENT_B["入口 B (内网 / 旁路路由, 无 WAF)"]
    ENT_A --> ROUTE["Web 路由路径与鉴权契约"]
    ENT_B --> ROUTE
    ROUTE --> CODE["代码侧逻辑 / 注入漏洞 (能力产生器)"]
    CVE["主机 / 组件 CVE (平行能力产生器)"] --> B_HOST

    CODE --> B_APP["分支 1: 直接业务影响 (数据/逻辑滥用; 主机基线/EDR/IAM 不适用)"]
    CODE --> B_CHAIN["分支 2: 多漏洞级联 (状态/凭据传递给下一个漏洞)"]
    CODE --> B_HOST["分支 3: 主机/容器执行面 (受主机加固基线 + EDR 阻断/检测约束)"]
    CODE --> B_IAM["分支 4: 云身份/IAM 扩展 (并行分支; 受 IAM/RBAC + 出向安全组约束)"]
    B_HOST --> B_IAM
```

> **当前代码实现对齐说明（`M14` 已完成，`v0.8.0`）**：
> - **已对齐**：并行入口多路径 OR 实例化；[`src/wallfacer/deduction/policies.py`](../../src/wallfacer/deduction/policies.py) 与 [`src/wallfacer/deduction/engine_gates.py`](../../src/wallfacer/deduction/engine_gates.py) 中的 `PrimitiveType` 适用性矩阵已覆盖 `EDR`、`WAF`、`HOST`（主机/容器加固基线）与 `CLOUD`（P2 出向/持久化控制），确保纯应用/数据层漏洞（`IDOR`、`AUTH_BYPASS`、`DATA_QUERY`）在加固容器上绝不被误判为 `MITIGATED`；正交 `detection_coverage`；`disabled_layers`；多锚点推演（`CodeSink`、`Workload`、`Identity`、`CrownJewel`、`Assume Breach`）；Identity Pivot（`CAN_ASSUME_ROLE`）门控；局部 Gate/Edge 级 `requires_all` AND 前置条件；K8s RBAC/`NetworkPolicy`、原生 AWS IAM `Roles` 与 CI Runner 离线快照采集和跨层对齐（`examples/k8s-iam-ci-lab/`）；MCP 暴露（`assume_breach_node_id`、`include_crown_jewels`、`save_run`/`resume_run_id`、`wallfacer_plan_choke_points`、`wallfacer_get_coverage`）；以及轻量 SVG/Mermaid 工作台覆盖率、探索谱系与咽喉点面板。作用范围边界说明：在 `deduce_from_sink` 中，`path_edges` 来自 `backward_paths`（`入口 -> sink`），因此 Identity Pivot 与 `requires_all` 仅作用于入口路径，不会评估 sink 之后的前向爆炸半径边（`assume_breach` 与 `deduce_from_crown_jewels` 则完整覆盖整条路径）。
> - **M14 之后候选方向（`M15`，暂未排期）**：面向基于有状态 `ProbeStep[]` 沙箱探针的应用层多漏洞级联，以及受证据门控的业务逻辑漏洞动态发现。

### 3.1 算力调度流程（P1 -> P2 -> P3 逆向剪枝）

在某控制层**确实适用**的具体分支上，引擎依然采用尾优先（`P1 -> P2 -> P3`）的调度顺序，避免在已确定性阻断的分支上浪费沙箱与 LLM 算力：

```mermaid
flowchart TD
    ANCHOR["锚点: 代码侧 Sink、CVE 或暴露工作负载 (anchor_node_id)"] --> P1_LAT["P1-A: 查询横向移动与并行 IAM / Crown Jewel 爆炸半径"]
    P1_LAT --> P1_EDR["P1-B: 评估适用 EDR 探针覆盖与阻断策略 (EDR_EVASION; Blind 原语绝不剪枝)"]
    P1_EDR --> P1_DEC{"P1 是否已确定性阻断 (LOW 影响且适用 EDR 处于 block 模式)?"}

    P1_DEC -- "是 (剪枝降噪)" --> DONE_P1["标记 MITIGATED (跳过 P3 沙箱, 节省算力)"]
    P1_DEC -- "否 (存在适用风险或盲区控制面)" --> P2["P2: 评估适用的主机/容器加固基线 (PRIVILEGE_ESCALATION) 与出向/持久化控制 (PERSISTENCE)"]

    P2 --> P2_DEC{"当前分支上是否存在适用的 P2 门控被确定性 BLOCKED?"}
    P2_DEC -- "是" --> DONE_P2["标记 MITIGATED (附 P2 证据)"]
    P2_DEC -- "否" --> P3_INIT["P3-A: Wallbreaker 分析路由鉴权与提取 ExploitHypothesis"]

    P3_INIT --> P3_WAF["P3-B: 静态 SecRule 初筛 + 含 WAF 入口边的沙箱重放 (WAF_BYPASS & Sink 触发)"]
    P3_WAF --> P3_NET["P3-C: 核验 ALB / Ingress / 入向安全组暴露面 (PERIMETER_EXPOSURE)"]
    P3_NET --> VERIFY{"是否存在任意并行入口/影响分支达到 BYPASSED?"}

    VERIFY -- "任一分支全通" --> EXP["标记 EXPLOITABLE -> 进入 closure/"]
    VERIFY -- "全部分支被阻断" --> MIT["标记 MITIGATED (附沙箱规则命中证据)"]

    EXP --> PATCH["按成本与 Choke Point 排序修复方案: WAF 虚拟补丁 / 代码补丁 / SG·IAM·基线·EDR 收敛"]
    PATCH --> REPLAY["沙箱加载补丁重放 PoC + 良性对照请求"]
    REPLAY --> CLOSED["验证 waf_blocked 或 sink_not_triggered -> 标记 CLOSED 并回写 GraphStore"]
```

---

## 4. 统一知识图谱与 Neo4j Schema 规范 (`graph/`)

代码层通过 [`GraphStore`](../../src/wallfacer/graph/__init__.py) 抽象持久化边界：
- **生产/开发持久化后端**：`Neo4jGraphStore`（Docker Compose 启动 Neo4j，支持 Cypher 多跳路径检索与 Neo4j Browser 可视化）。
- **测试与轻量沙箱后端**：[`SecurityGraph`](../../src/wallfacer/graph/__init__.py)（零外部依赖的内存 `GraphStore` 实现，提供完全一致的 `project_id` 隔离、防环路反向查询与爆炸半径遍历）。

### 4.1 节点与主键规范
所有节点以 `(project_id, node_id)` 作为唯一幂等 `MERGE` 复合主键，Neo4j Label 与 [`NodeType`](../../src/wallfacer/models.py) 枚举一一对应：

| 层级 (`ControlLayer`) | 节点类型 (`NodeType`) | 关键属性示例 |
| :--- | :--- | :--- |
| `code` | `CODE_ENDPOINT`, `AUTH_MIDDLEWARE`, `CODE_SINK`, `VULNERABILITY` | `method`, `path`, `file`, `line`, `sink_type`, `cwe`, `sarif_rule` |
| `waf` | `WAF_POLICY`, `WAF_RULE` | `mode` (`block`/`detection_only`), `rule_id`, `scope_path`, `secrule_expr` |
| `host` | `HOST`, `CONTAINER`, `BASELINE_CONTROL`, `VULNERABILITY` | `image_digest`, `os`, `privileged`, `cve_id`, `scanner` (`defender`/`qualys`/`trivy`) |
| `edr` | `EDR_AGENT`, `EDR_POLICY` | `agent_status`, `version`, `policy_mode` (`block`/`detect_only`/`disabled`) |
| `cloud` / `identity` | `NETWORK_ENTRY`, `INGRESS_ROUTE`, `CLOUD_RESOURCE`, `IAM_ROLE`, `CROWN_JEWEL` | `cidr`, `port`, `public_exposed`, `deployment_kind` (`managed_lb`/`self_hosted_proxy`/`k8s_ingress`), `network_scope`, `upstream_targets`, `role_arn`, `permissions`, `sensitivity` |

### 4.1.1 Phase 0 规范源码坐标（`paths.py`）

Phase 0 的两块审查（确定性静态审查 / LLM 分析审查）会把**不同来源**的结论写回同一张图：SARIF 结果、AST 命中、Agent 复核。因此所有指向源码文件的引用必须落在**同一个坐标系**内，否则同一个缺陷会被重复计数、或完全对不上。

规范形式（[`src/wallfacer/paths.py`](../../src/wallfacer/paths.py)）：

```text
{repo_id}/{rel_path}          # repo_id = 仓库根目录名；rel_path = 相对该根的 POSIX 路径
```

| 原语 | 职责 |
| :--- | :--- |
| `normalize_rel_path` | 剥离 `file://` / `./` 前缀、统一 `\\` → `/` |
| `canonical_path` | 由 `repo_id` + 相对路径拼装规范坐标 |
| `canonicalize_uri` | 把扫描器 artifact URI 映射进规范空间（已规范则保留；单仓库则加前缀；多仓库时以 `repo_id` 路径段锚定，**绝不猜测**） |
| `files_match` | **严格相等**比较（旧实现是后缀匹配，会让 `a/app.py` 命中 `app.py`，导致跨仓库串扰） |
| `finding_fingerprint` | 位置指纹 `sha1(canonical_file|start_line|end_line)[:16]`，与来源无关 |
| `sink_node_id` | `sink:{finding_key}:{vuln_type}`，使 SARIF / AST / Agent 三条线的同一位置收敛为同一节点 |

配套约束：
- **Agent 工具与采集器必须用同一套坐标**：`agentcore/code_tools.py` 的 `_display_path` 恒定输出规范坐标；`_iter_confined_files` 按**最具体的根**遍历，因此嵌套在 workspace 下的仓库文件归属于仓库根而非 workspace 根。
- **属性写入方向不对称**：采集器写节点属性是全量替换，Agent 工具写节点属性是增量合并（`{**base_attrs, ...}`）。二者的差异由 Issue `#18` 的 L4 层（属性分层写入）收口。

### 4.1.2 Phase 0 漏洞词表与规则集版本（`vulns.py`）

Phase 0 要回答的问题只有一个：**这条结论属于哪一类弱点？** 自由格式标签（`python.lang.security.audit.templates-injection`、`RCE`、`"path traversal"`）无法度量，也无法让 WAF 规则匹配与沙箱载荷选择对齐。因此所有代码类结论都归一到受控词表 [`src/wallfacer/vulns.py`](../../src/wallfacer/vulns.py) / `models.VulnType`：

```text
SQLi | CMD_INJECTION | PATH_TRAVERSAL | CODE_EXEC | SSRF | XSS | SSTI | XXE
DESERIALIZATION | OPEN_REDIRECT | IDOR | AUTH_BYPASS | UNKNOWN
```

| 原语 | 职责 |
| :--- | :--- |
| `extract_cwes` | 从 `properties.cwe`（`[95]` 或 `["CWE-95"]`）、`properties.tags`（`"CWE-95: ..."`）等形态中提取 `CWE-<n>` |
| `vuln_type_from_cwes` | **CWE → 类**权威映射（`CWE-95` → `CODE_EXEC`，`CWE-1336` → `SSTI`） |
| `normalize_vuln_type` | 任意标签 → 词表；无法识别时返回 `UNKNOWN`（**绝不冒充**某个真实类别） |
| `classify_vuln_type` | 分层分类：**CWE → 显式标签 → rule_id / message 词序列**，返回 `(category, original label)` |

配套约束：
- **双字段、不丢信息**：节点属性 `vuln_type` 恒为词表类别，原始标签保留在 `vuln_type_raw`；`UNKNOWN` 意味着“当前词表不覆盖该类”，而不是“没有漏洞”。
- **文本启发式必须按词序列匹配**，不得用裸子串：`rce` 会命中 `source`（硬编码凭据 → 误判为代码执行）。真实 Semgrep 规则集上验证过这一点。
- **规则集必须版本化**：每个结论都带 `ruleset` / `ruleset_version`（SARIF 取 `tool.driver.name` + `semanticVersion`，如 `Semgrep OSS / 1.188.0`；Agent 取 `wallfacer-code-audit` / `v1`），指标才能归因到具体规则集版本。
- **检测外包给开源引擎**：sink 检测由外部 SAST（Semgrep / CodeQL，任何 SARIF 生产者）承担，wallfacer 自身只做 SARIF 归一化 + 路由/鉴权/调用图结构分析——自研检测规则在单一语料上必然过拟合，已被移除。
- **词表覆盖率是 Phase 0 指标**：`scripts/eval_phase0.py` 报告 `vocabulary_coverage` 并纳入基线棘轮，分类能力的退化会被 CI 拦住。

---

### 4.1.3 Phase 0 分层属性写入与节点级证据（`graph/attributes.py`）

Phase 0 的两块审查写回同一张图：**确定性扫描**会反复重跑，而 **Agent 复核**与**人工裁定**是稀疏事件。如果扫描器的写回是“整块替换”，一次 `source sync` 就会抹掉复核结论（`review_status` / `false_positive` / `exploit_hypothesis`），反之如果完全不替换，过期事实又会永远残留。因此属性写入按**归属层**划分（[`src/wallfacer/graph/attributes.py`](../../src/wallfacer/graph/attributes.py)）：

| 层 | 写入方 | 语义 |
| :--- | :--- | :--- |
| `deterministic` | 采集器（SARIF / AST） | 扫描事实，可被下一次扫描刷新 |
| `agent` | `agentcore/code_tools.py` | 复核结论、假设、摘要、证据 |
| `manual` | 人工裁定 | 人工优先结论 |

| 原语 | 职责 |
| :--- | :--- |
| `merge_attributes` | **归属感知**合并：写入方只能改写自己拥有的键；他人拥有的键原样保留 |
| `merge_evidence` | 证据**累加**（按 source/location/summary 去重），同一 sink 可同时展示 SARIF / AST / Agent 三类证据 |
| `is_suppressed` | 显式抑制信号（`suppressed`，兼容旧 `false_positive`），被抑制的 sink 不进入攻击链 |
| `resolve_owners` | 为未显式声明归属的键补齐默认归属 |

配套约束：
- **节点也带证据**：`SecurityNode.evidence` 与 `attr_owners` 一并持久化（Neo4j 为 `evidence_json` / `attr_owners_json`），图写入前先读回旧值再合并。
- **Agent 不覆盖扫描器的话**：`record_code_finding` 把自己的结论写进 `agent_summary`，而 `message` / `vuln_type` 等扫描器字段保持原样。
- **快照指纹**：每次 `source sync` 计算一个 `snapshot_id` 并盖在被写入的节点上；同层中不再被新快照报告的节点会被标记 `stale_snapshot`（**标记而非删除**，避免误删人工节点）。
- **判定词表与属性层正交**：`vuln_type` 是**类别**，`vuln_type_raw` 是**原始标签**，两者都随节点持久化。

---

### 4.2 多云/混合环境连接器架构与用户声明式串联（`collectors/` + `workspace/`）

为应对生产环境中**多云并发接入、云托管 LB 与云主机自建 Nginx 混部**的异构场景，系统采用“**双维路由注册表 + 规范连接键 + 四阶渐进串联**”（字段级输入契约与最小可用样例见 [Phase 1 输入契约规范](INPUT_SPEC.md)）：

1. **双维 `(layer, provider)` 注册表与目录契约（`CollectorRegistry` + `ConnectorSpec`）**：
   - 支持同层多厂商同时接入（例如同一 Workspace 内并发配置 `cloud/aws`、`cloud/k8s` 与自建代理 `cloud/nginx`），未精确命中 `provider` 时回退至 `(layer, "*")` 默认规范化解析器。
   - 用户可通过 `wallfacer source catalog` 或 `GET /api/connectors/catalog` 查看每个连接器声明的 `expected_inputs`、`required_permissions`、`recommended_options` 与产出节点类型。
2. **托管 LB 与自建 Nginx/代理拓扑解耦**：
   - **云托管 LB（`deployment_kind="managed_lb"`）**：仅作 P3 流量分发入口（`NETWORK_ENTRY -> WAF_POLICY -> INGRESS_ROUTE -[ALLOWS_TRAFFIC/EXPOSES]-> backend`），无 `DEPLOYED_ON -> HOST` 边。
   - **云主机自建 Nginx（`NginxProxyCollector`，`deployment_kind="self_hosted_proxy"`）**：除解析 `upstream`/`location`/`proxy_pass`/`rewrite` 生成 P3 转发边外，还绑定 `INGRESS_ROUTE -[DEPLOYED_ON]-> HOST`，从而把代理主机自身的基线漏洞、EDR 静默状态与宿主 IAM 爆炸半径纳入 P1/P2 逆推。
3. **跨云规范连接键（Canonical Join Keys）**：
   - `network_scope`（VPC/账号/机房隔离域）、`private_ips` / `public_ips`、`upstream_targets`、`service`、`image`、`cluster`、`namespace`。
   - `DeterministicEntityAligner` 对 `upstream_targets` 中的内网 IP 进行严格 `network_scope` 一致性校验，防止不同 VPC/云账号间同网段私网 IP 误连。
4. **用户四阶渐进串联入口**：
   - **Stage 1 自动对齐**：采集快照中附带一致的 `service` / `host` / `image` / `network_scope` / `upstream_targets`，同步后自动连通；
   - **Stage 2 声明式绑定（`deployment_bindings`）**：当应用代码与云上载体命名不一致或存在外部代理时，用户直接在 `wallfacer.yaml` 或通过 `wallfacer binding add` / `POST /api/workspaces/{project_id}/bindings` 声明 `DeploymentBinding`（指定 `service` / `repo_path` -> `ingress_ids` / `proxy_host` / `container_ids` / `host_ids` / `iam_role_id`），以 `MANUAL_OVERRIDE (1.0)` 持久化串联；
   - **Stage 3 多轮自主摸排**：启用 `ConfigReconAgent`（`wallfacer align --use-llm`）阅读工作空间配置与注解，补齐带 `file:line` 证据的 `LLM_INFERRED` 边；
   - **Stage 4 工作台人工覆写**：对低置信度边通过 Web UI 或 `POST .../edges/override` 一键确权。

### 4.3 关系与溯源规范
所有有向边与 [`RelationType`](../../src/wallfacer/models.py) 一一对应，并强制携带以下元数据属性：
- `project_id`: 工作空间命名空间隔离键
- `origin`: `deterministic` | `llm_inferred` | `manual_override`
- `confidence`: `[0.0, 1.0]`（确定性边默认为 `1.0`；`llm_inferred` 边在推导阶段默认受阈值如 `>= 0.75` 约束，低于阈值标记为待人工审核）
- `evidence_json`: 序列化的 [`Evidence`](../../src/wallfacer/models.py) 列表

核心关系链条示例：
- **P3 入口链**：`NETWORK_ENTRY -[ALLOWS_TRAFFIC]-> INGRESS_ROUTE -[PROTECTED_BY]-> WAF_POLICY -[HAS_RULE]-> WAF_RULE`；`INGRESS_ROUTE -[EXPOSES]-> CODE_ENDPOINT -[GUARDED_BY_AUTH]-> AUTH_MIDDLEWARE`；`CODE_ENDPOINT -[CALLS]-> CODE_SINK -[HAS_VULNERABILITY]-> VULNERABILITY`
- **P2 宿主/基线链**：`CODE_ENDPOINT -[DEPLOYED_ON]-> CONTAINER -[DEPLOYED_ON]-> HOST -[HAS_BASELINE]-> BASELINE_CONTROL`
- **P1 EDR 与横向链**：`HOST|CONTAINER -[MONITORED_BY]-> EDR_AGENT -[DETECTED_BY]-> EDR_POLICY`；`CONTAINER|HOST -[ASSUMES_ROLE]-> IAM_ROLE -[CAN_ACCESS]-> CLOUD_RESOURCE|CROWN_JEWEL`

### 4.4 核心 Cypher 查询模板（供 Neo4j 适配器实现）

```cypher
// P1: 从工作负载/锚点查询可触达的 Crown Jewels 与横向半径
MATCH p = (anchor {project_id: $project_id, node_id: $anchor_id})
          -[r:DEPLOYED_ON|ASSUMES_ROLE|CAN_ACCESS|ALLOWS_TRAFFIC*1..6]->(target)
WHERE ALL(rel IN r WHERE rel.confidence >= $min_confidence)
  AND (target:CROWN_JEWEL OR target:IAM_ROLE)
RETURN p

// P1: 检查承载工作负载的 Host/Container 的 EDR 监控状态
MATCH (anchor {project_id: $project_id, node_id: $anchor_id})
      -[:DEPLOYED_ON*0..3]->(runtime)
      -[:MONITORED_BY]->(agent:EDR_AGENT)-[:DETECTED_BY]->(policy:EDR_POLICY)
WHERE anchor.project_id = $project_id
RETURN runtime.node_id, agent.agent_status, policy.policy_mode

// P3: 从代码 Sink 反向检索所有入口到达路径
MATCH p = (entry:NETWORK_ENTRY {project_id: $project_id})
          -[r*1..8]->(sink:CODE_SINK {project_id: $project_id, node_id: $sink_id})
WHERE ALL(rel IN r WHERE rel.confidence >= $min_confidence)
RETURN [n IN nodes(p) | n.node_id] AS path_node_ids
```

---

## 5. 双轨局部自主审查、多阶段协同与轻量内核 (`agentcore/` + `deduction/` + `graph/`)

### 5.1 双轨对等的局部自主审查代理（`CodeAuditAgent` ↔ `ConfigReconAgent`）

Cyber Wallfacer 将“源码纵深审计”与“运行环境配置摸排 + 跨层图谱整合”置于**完全对等的能力等级**：二者共享同一套 `AgentHarness` 多轮工具调用循环、工作空间文件隔离（禁止越界与读取 `.env*` 密钥）、`RegexRedactor` 自动脱敏、资源熔断与磁盘证据写入护栏。

| 能力维度 | 源码审查代理 (`CodeAuditAgent`) | 配置摸排与整合代理 (`ConfigReconAgent`) |
| :--- | :--- | :--- |
| **执行内核与熔断** | `AgentHarness` + `AgentBudget` + `RegexRedactor` | 完全一致：`AgentHarness` + `AgentBudget` + `RegexRedactor` |
| **确定性基线底座** | `CodeCollector`（SARIF 摄入 + 零依赖 Python AST Sink 扫描 + 路由/Router 鉴权 + 跨文件 BFS 调用链） | 4 类环境采集器（Cloud/Baseline/EDR/WAF）+ `DeterministicEntityAligner`（6 类确定性跨层边） |
| **多轮自主摸排范围** | 隐式/自定义 Sink、跨函数/跨文件数据流、装饰器或局部鉴权绕过、业务逻辑隐患 | Nginx/Envoy/Ingress `rewrite-target`、Helm/Compose/Dockerfile 镜像与服务绑定、Terraform 变量解析、IAM 条件/通配符、K8s NetworkPolicy/RBAC、EDR 排除目录与 WAF 作用域缺口 |
| **只读探索工具集** | `list_workspace_files`、`search_code`、`read_code_context`、`find_callers`、`query_graph`、`get_backward_paths` | `list_workspace_files`、`search_code`、`read_code_context`、`query_graph`、`get_blast_radius`、`inspect_waf_rules` + 专项工具 `inspect_config_section`、`find_config_references` |
| **图谱写工具与护栏** | `record_code_finding`：落盘前校验工作空间路径、真实文件与行号范围及端点存在性，**并要求 `evidence_refs` 机器可验**（引用必须落在工作空间内、指向真实且在范围内的行、且由 `read_code_context` 实际读过并覆盖待写区间；`search_code` 命中不算读过），写入 `CODE_SINK`/`VULNERABILITY`/`CALLS`（`origin=llm_inferred`） | `record_alignment_edge` & `record_config_finding`：落盘前校验跨层节点存在性与磁盘 `file:start-end` 证据，写入跨层边及配置缺陷（`origin=llm_inferred` + `confidence` 门控，支持 `manual_override`） |
| **轻量快速退化路径** | `llm_client=None` 时退化为确定性 SARIF + AST/调用链汇总（0 Token） | 保留单轮 `LLMEntityAligner` 作为无多轮探查需求的快速对齐路径，深度整合默认由多轮 `ConfigReconAgent` 承担 |

### 5.2 多阶段子 Agent 协同形态（Graph-as-Blackboard 与最小权限分权）

各阶段局部子 Agent **不采用自由群聊或对话上下文接力**，而是以按 `project_id` 隔离的 `GraphStore` 作为唯一共享黑板（Blackboard），通过“短生命周期独立 `AgentHarness` + 最小写权限分权 + 溯源置信度传递（`origin` / `confidence`）”实现零串扰接力：

```mermaid
flowchart LR
    COL["Stage 0: 五类只读 Collector (deterministic / 1.0)"] -->|"写入基础实体"| BB["共享黑板 GraphStore (project_id 隔离)"]
    BB -->|"读端点与已有 Sink"| CA["Stage 1: CodeAuditAgent (仅写 CODE_SINK / CALLS)"]
    CA -->|"file:line 实证写入"| BB
    BB -->|"读未对齐孤岛与候选资产"| CR["Stage 2: ConfigReconAgent (仅写跨层对齐边与配置发现)"]
    CR -->|"file:line 实证写入"| BB
    BB -->|"过滤 confidence >= 0.75"| DET["Stage 3: Wallbreaker P1->P2->P3 确定性剪枝"]
    DET -->|"P1 剪枝 -> MITIGATED (0 LLM)"| BB
    DET -->|"待核验链 NEEDS_SANDBOX_CHECK"| WA["Stage 3: WallbreakerAgentEngine (仅写 ControlGate 结论)"]
    WA -->|"enforce_verdict_evidence + 沙箱重放"| BB
    BB -->|"EXPLOITABLE"| CL["Stage 4: ClosurePlanner + Sandbox (Proof-of-Closure -> CLOSED)"]
```

* **上下文零串扰**：下游 Agent 不继承上游模型的长对话历史，仅接收图谱当前状态摘要；所有阶段产出的 `AgentRunResult` 经 CLI 聚合后通过 `save_run_audit` 统一脱敏落盘至 `runs/`。
* **越权写保护**：`CodeAuditAgent` 无法篡改 `AttackChain` 或闭环状态；`ConfigReconAgent` 仅能整合跨层拓扑与配置发现，不能跳过逆推直接下结论；`WallbreakerAgentEngine` 无法篡改底层图谱拓扑，且任何 Agent 均无法绕过沙箱证据直接标记 `CLOSED`。

### 5.3 借鉴 ARTEX 的轻量 `agentcore/` 内核

不引入 LangChain/LangGraph 等重型黑盒编排框架，借鉴 ARTEX 的 `agentcore / tool / permission / harness` 模式实现约 200~300 行可完全审计的内核（定义在 [`src/wallfacer/agentcore/__init__.py`](../../src/wallfacer/agentcore/__init__.py)）：

| 组件 | 核心职责 | 安全与防幻觉护栏 |
| :--- | :--- | :--- |
| **`LLMClient`** | 统一对话/Tool-Calling 适配协议 | 支持 OpenAI 兼容 / Anthropic / Ollama / Mock，不绑定单一模型厂商 |
| **`ModelPool`** | 多供应商优先级池：角色路由、冷却与自动故障转移（定义在 [`src/wallfacer/agentcore/llm.py`](../../src/wallfacer/agentcore/llm.py)） | 供应商列表在工作空间清单 `llm.providers` 中声明，且**仅**声明凭据环境变量名；无需凭据的供应商（本地 vLLM / Ollama 端点）直接省略 `api_key_env`。供应商失败分为三类：请求错误（`400`/`422`）直接上抛而不重试，瞬时失败（`408`/`429`/`5xx`/超时）自动切换到下一个供应商并将故障供应商置入冷却，供应商故障（`401`/`402`/`403`/`404`，如 Key 被吊销或模型下线）同样切换，但该供应商会被置入 10 倍长的熔断冷却。冷却截止时间取自失败发生的时刻（而非请求发起时刻），且共享的冷却状态由锁保护，单次运行的并发 Worker 无法破坏它；所有已解析的供应商凭据按字面值脱敏。角色路由让 Planner（`ThreatStrategistAgent`）走强推理档，检索/提取 Worker（`CodeAuditAgent`、`ConfigReconAgent`、`LLMEntityAligner`）走低成本或本地档。同一角色的候选供应商按全局优先级顺序尝试（无角色限定的供应商与角色专属供应商按同一顺序参与，而绑定到其他角色的供应商永不使用）；凭据环境变量未设置的供应商会被跳过并上报，而不是让整个池失败，只有当没有任何可用供应商时池才会被拒绝 |
| **`RegexRedactor` (`Redactor`)** | 入模前自动脱敏中间件 | 拦截 AWS `AKIA*`、Aliyun `LTAI*`、Bearer JWT、私钥块与 `password/secret/token=` 字段，并强制拦截敏感 `.env*` 文件读取 |
| **`AgentBudget`** | 资源熔断边界 | 强制 `max_steps`、`max_tool_calls`、`max_tokens` 上限，超限抛出 `AgentGuardrailError` |
| **`enforce_verdict_evidence`** | 结论证据门禁 | 无 `Evidence` 禁止将控制门标记为 `BLOCKED`/`BYPASSED`；WAF 层禁止纯 `LLM_DEDUCED` 结论 |
| **受控工具集（分阶段授权）** | 1. **破壁核验（11 工具）**：`query_graph` / `get_backward_paths` / `get_blast_radius` / `list_workspace_files` / `get_file_outline` / `search_code` / `read_code_context` / `find_callers` / `inspect_waf_rules` / `replay_in_sandbox` / `record_gate_verdict`<br>2. **源码审查（9 工具）**：`list_workspace_files` / `get_file_outline` / `search_code` / `read_code_context` / `find_callers` / `query_graph` / `get_backward_paths` / `record_code_finding` / `review_ast_finding`<br>3. **配置摸排**：共用文件检索/图谱只读工具 + `inspect_config_section` / `find_config_references` / `record_alignment_edge` / `record_config_finding`<br>4. **异步威胁规划（13 工具，`ThreatStrategistAgent`）**：9 个只读白盒检查工具 + `dispatch_verification_task` / `cancel_chain_tasks` / `record_verified_gate_verdict` / `expand_chain_anchor`（严格禁用 `replay_in_sandbox`） | 所有工具入参/出参均经 `ToolCallRecord` 审计落盘，写入型工具均强制磁盘位置与图谱/回执实证双校验 |

### 5.4 共享黑板 + 双 Agent 异步协作推演（`ThreatStrategistAgent` ↔ `VerificationExecutorAgent`）

为解决单向管道（分析完再一次性验证）在真实攻防中的失真与延迟瓶颈，[`src/wallfacer/deduction/collaboration.py`](../../src/wallfacer/deduction/collaboration.py) 在保留单向权限隔离的前提下，引入了基于 `asyncio` 与线程安全 **`CollaborationBlackboard`**（底层 [`SecurityGraph`](../../src/wallfacer/graph/__init__.py) 与链快照均受 `RLock` 保护）的双向异步协作机制，并将 Stage 3 验真与 Stage 4 闭环回归收编为统一流式异步流水线（兼容 `--collaborate` / `--close` CLI 与 `/collaborate` / `/runs` Web 接口）：

1. **职责与权限严格隔离**：
   - **`ThreatStrategistAgent`**（威胁分析与规划 Agent）：拥有全量白盒只读视角（图谱、源码、WAF/IaC 配置），**无任何沙箱或网络执行工具**；初始规划支持按门控优先级分批（`max_chains_per_batch`）并发重叠推演，消费运行时回执并修正后续轮次假设（确认 `TRIGGERED` 绕过后自动将绕过 `ExploitHypothesis` 写回攻击链与持久化图谱），以及在发现横向/跳板信号时调用 `expand_chain_anchor` 动态扩链。
   - **`VerificationExecutorAgent`**（沙箱执行与验证 Agent）：**零 LLM、零工作空间文件或图谱写权限**，仅持有隔离沙箱 `VerificationSandbox`；校验沙箱支持阶段（`supported_stages`，`LocalRuleSandbox` 仅裁决 WAF/代码入口层，非支持层返回 `INCONCLUSIVE`），消费 `probe_overrides`（编码/请求头/载荷覆盖）与无状态任务级补丁（`CLOSURE_REGRESSION`），支持基于 `threading.Event` 取消令牌（`cancel_event`）的协作式提前中止与瞬态错误本地重试。
2. **异步契约、实时协调与 Stage 4 事件驱动流式闭环**：
   - 基于 [`VerificationTask`](../../src/wallfacer/models.py) ↔ [`ExecutionObservation`](../../src/wallfacer/models.py) 强类型契约与 `asyncio.wait(..., FIRST_COMPLETED)` 驱动；多链并发执行期间即可异步唤醒 `ThreatStrategistAgent` 消化早期回执。
   - **链级流式闭环（`auto_close=True`）**：任一链一旦确认为 `EXPLOITABLE`，无需等待其他慢链收敛，立即调用 `MinimalCostClosurePlanner` 生成成本排序补丁，按 `priority=4` 派发 `VerificationTaskKind.CLOSURE_REGRESSION` 任务；Stage 3 高优任务（P1–P3）天然抢占闭环回归，若 `options[0]` 回归未阻断则自动按成本顺序回退验证下一候选方案直至 `CLOSED`。
3. **P1→P2→P3 异步早剪枝取消**：
   - 任务队列按 `KillChainStage.default_priority`（P1 → P2 → P3）调度；一旦某条链任一门控被确认为 `BLOCKED`，黑板自动取消该链同级及更低优先级（`min_priority=broken_pri`）的待执行/飞行中任务并置位 `cancel_event`，同时丢弃迟到回执。
4. **防乒乓硬预算、版本门禁与非阻塞 Web 异步作业**：
   - [`CollaborationBudget`](../../src/wallfacer/models.py) 强制 `max_rounds_per_gate`、`max_total_tasks`、`max_concurrent_verifications`、`max_consecutive_inconclusive` 与 `max_wall_clock_seconds`。
   - `has_matching_sandbox_observation` 与门控版本号机制严禁过时 `BLOCKED` 回执反向覆写最新 `TRIGGERED` 绕过实证、无结论 `UNKNOWN` 终态或 Strategist 显式改判结论，并强制 `enforce_verdict_evidence` 持久化至 `GraphStore`。
   - Web 工作台 `POST /api/workspaces/{project_id}/collaborate` 已解除长耗时全局锁占用，支持 `async=true` 立即返回 `202 Accepted` 并通过 `GET /api/workspaces/{project_id}/runs/{run_id}` 轮询实时进度。

### 5.5 单次运行探索谱系图（`graph/exploration.py`）

资产拓扑图回答“存在什么”，并跨运行保持稳定；**探索谱系图**回答“这一次运行试了什么、为什么试、试出了什么”。它被刻意设计为独立且可丢弃的产物：

1. **纯 stdlib，Neo4j 不变**：[`src/wallfacer/graph/exploration.py`](../../src/wallfacer/graph/exploration.py) 实现 [`ExplorationGraph`](../../src/wallfacer/graph/exploration.py)，包含 5 类谱系节点 `Goal` / `Intent` / `Fact` / `Hint` / `Finding` 以及 `TRACE_REF`、5 类谱系边 `spawns` / `derived_from` / `yields` / `proves` / `invalidates`，以及回指资产拓扑图的 `AuditAnchor(exploration_node_id, asset_node_id)` 绑定。既无 Schema 迁移，也不引入第二套资产模型。
2. **追加写落盘**：[`src/wallfacer/workspace/runs.py`](../../src/wallfacer/workspace/runs.py) 将谱系写入 `runs/<run_id>/exploration.jsonl`（`append_exploration_records` / `load_exploration_records`），落盘前先完成脱敏。该日志是本次运行的取证材料，因此从不被改写。
3. **双图黑板**：[`src/wallfacer/deduction/blackboard.py`](../../src/wallfacer/deduction/blackboard.py) 将共享的探索谱系图与资产拓扑图并置——派发验证任务记为 `Intent`，沙箱观测记为 `Fact` 并附带其 Worker `TRACE_REF`，有证据支撑的门控裁决记为由该事实 `proves` 的 `Finding`。`CodeAuditAgent` 与 `ConfigReconAgent` 共享同一实例，这正是某一个 Worker 产出的未闭环 `Hint` 能够接力给另一个 Worker 的通道。
4. **轨迹互查**：[`src/wallfacer/agentcore/exploration_tools.py`](../../src/wallfacer/agentcore/exploration_tools.py) 基于 `TRACE_REF` 节点暴露 `search_worker_traces` / `get_worker_trace`；数据源以结构化协议消费，因此 `agentcore` 在导入期不依赖 graph 包。
5. **默认可丢弃、按需可续跑**：探索状态绝不会被隐式带入下一次运行。`wallfacer run --resume-run <run_id>`（[`src/wallfacer/service/pipeline.py`](../../src/wallfacer/service/pipeline.py)）重新载入某条谱系并续跑其未闭环的 `Hint`；已证伪的 `Intent` **仅在**其依据的规范资产/文件内容指纹未变更时才被跳过（[`content_fingerprint()` / `asset_fingerprint()`](../../src/wallfacer/paths.py)），因此文件一旦被修改，先前的证伪结论必然失效。


### 5.6 续跑闭环、边界收敛与收据可核验不变量

M12 质量收口把首轮 M12 交付留下的边界全部封死。以下每条规则都由机制强制，并有对应的负向回归单测：

1. **探索谱系图在续跑后仍然保持身份唯一**：`from_records()` 会依据落盘的节点 ID 恢复自动发号计数器，`_next_node_id()` 也不会再发出已存在的 ID，因此续跑不再可能覆盖历史节点。边与锚点写入是幂等的，重放同一条谱系不会产生重复。
2. **续跑真正改变本次运行**：失效的 `Intent` 会被复位为 `OPEN` 并标注 `invalidated_by_fingerprint_change`；而证伪仍然成立的 `Intent` 会以可复用的 `(chain_id, gate_id)` 对上报，黑板拒绝再次验证它（`enqueue_task()` 直接拒绝，`DeterministicStrategist` 跳过，该链也不再进入待验证工作集）。 复用判定作用于协同循环；确定性的 `--verify` 重放路径始终在沙箱内重新验证，这是保守方向——它绝不信任过期的证伪结论。
3. **非文件资产按语义指纹比对**：WAF 规则、EDR 策略、IAM 角色或云安全组没有文件内容，其指纹取自类型、层级与属性的规范化快照（[`semantic_asset_fingerprint()`](../../src/wallfacer/paths.py)）。因此策略从 `block` 漂移到 `detect_only` 时，其既有证伪必然失效，而不会被未变的 node id 掩盖。
4. **谱系日志去重并脱敏字面量密钥**：`persist_exploration()` 只追加尚未落盘的记录，工作空间密钥环境按字面量掩码（[`LiteralSecretRedactor`](../../src/wallfacer/agentcore/__init__.py)），因为动态获取的登录令牌无法被凭据正则识别。
5. **引用收据的证据必须可核验**：只要提供了收据解析器，每条指向 `receipt:` 的证据都必须解析到已知收据，并携带至少一条逐字 `quote="..."` 且该引用必须出现在收据语料中，收据再也无法被无凭据地引用。
6. **MCP 面收敛到工作空间声明范围**：CVE 运行时工具的 `container` 参数必须指向 `verification.options.sandbox_container` / `target_container` 中声明的容器（[`src/wallfacer/sandbox/factory.py`](../../src/wallfacer/sandbox/factory.py)、[`src/wallfacer/cli/mcp_server.py`](../../src/wallfacer/cli/mcp_server.py)），`repo_paths` 与离线快照 `location` 必须留在工作空间根目录内（[`src/wallfacer/service/onboarding.py`](../../src/wallfacer/service/onboarding.py)）。
7. **探针故障绝不等同于阻断**：Docker daemon 故障一律判为 `UNKNOWN` 并附上 daemon 错误原文，`UNKNOWN` 裁决绝不会被标记为 `SANDBOX_CONFIRMED`，工作台同时限制 SSE 并发流数量，避免泄漏的事件流耗尽服务线程。

---

## 6. 全栈双容器隔离沙箱与闭环回归 (`sandbox/` + `closure/`)

### 6.0 沙箱分层与结论强度

沙箱按**最小真实度**分层，层与层共用同一套引擎语义与同一份探针契约（`LiveProbeProfile`），区别只在「证据由谁产生」以及**允许声明的结论强度**：

| 层 (`SandboxTier`) | 形态 | `Evidence.source` 前缀 | 成本 | 可证明 | **不可**证明 |
| --- | --- | --- | --- | --- | --- |
| **L0 `rule`** | 纯进程内确定性规则模拟（`LocalRuleSandbox`） | `rule:local-rule-sandbox` | 0 容器 / 0 依赖 | 我方判定逻辑、overlay 语义、状态机与证据管道正确 | 真实 WAF 是否拦截、真实 sink 是否触发 |
| **L1 `twin`** | 进程内 loopback 契约靶标 + 规则快照 WAF 垫片（规划中） | `twin-*` | 0 容器 / 0 依赖 | 探针合成 / Pre-flight / 上下文编译 / 编排 FSM 与契约一致；回归确定性 | 同上（契约由人声明，非被测系统实测） |
| **L2 `compose`** | 真实 `waf` + `target` + `canary`（≤3 容器，`internal` 网络） | `compose-*` | 3 容器 / 0 依赖 | 真实 WAF 拦截、真实 sink 触发、真实路由改写与漂移、canary 凭证可达 | 生产等价性 |
| **L3 `lab`** | `LiveHttpSandbox` 对接 KVM / SafeLine CE / Wazuh / Neo4j 全栈靶场（§6.5、§6.6） | `live-target-probe*` | 重 | 人工验收与全栈联调 | — |

#### 遥测与机器可判读标签

- `SandboxTier`（`src/wallfacer/models.py`）定义 `rule` / `twin` / `compose` / `lab` 四个枚举值，并写入 `SandboxReplayResult.sandbox_tier` 与 `ExecutionObservation.runtime_artifacts["sandbox_tier"]`。
- `resolve_sandbox_backend()`（`src/wallfacer/sandbox/factory.py`）将活跃后端归一化为 `sandbox_backend`（`rule` / `live` / `downgraded`），由 `CollaborationTelemetry` 与 `save_run_audit()` 写入 `runs/<run_id>/summary.json` 的 `telemetry.sandbox_backend`。
- 结论强度收紧采用**两步落地**：**S0** 仅写入 `SandboxTier` 与 `sandbox_backend` 标签而不改变 `LocalRuleSandbox.verify_gate()` 的 `SANDBOX_CONFIRMED` 判定，确保已有基线零回退；**S5-3** 再启用「非 `compose`/`live` 层禁止声明 `SANDBOX_CONFIRMED`」护栏并同步刷新评测基线。

#### 验证需求 × 最小真实度覆盖矩阵（V1–V10）

| # | 验证需求 | 判定对象 | 最小真实度 | 轻量载体 |
| --- | --- | --- | --- | --- |
| V1 | WAF 门（P3 `gate-p3-waf`）真实拦截有效性 | 真实 WAF 引擎 | **L2 `compose`** | 单 `waf` 容器 + 真实 audit log |
| V2 | 解析器差异 / 编码绕过（unicode、url、double-url） | 真实 WAF transforms | **L2 `compose`** | 同上（L0 仅规则模拟） |
| V3 | Sink 是否真实触发 | 真实 target | **L2 `compose`** | 单 `target` 容器 |
| V4 | 路由改写 / Method / 参数位 / 鉴权 / 配置漂移 | 运行时快照 | **L2 `compose`** | `runtime-config.json` → `collectors/nginx.py` |
| V5 | 系统漏洞基线（P2 baseline 门） | 镜像/包清单 | **L0 fixture**（CI）+ 手动 trivy | 预计算 `baseline.json` |
| V6 | EDR 静默（P1 `EDR_EVASION`） | 控制面策略 + 告警窗口 | **L1-Mock**（设计验证）+ 手动 wazuh | 纯 stdlib `MockEdrControlPlane` |
| V7 | 横向移动 / 影响可达性（P1） | canary 凭证可达 | **L2 `compose`** | 真 `169.254` 语义 canary + 图谱爆炸半径 |
| V8 | 闭环证明（proof-of-closure） | 同层重放 | 与原判定**同层** | L0 overlay / L1 契约补丁 / L2 虚拟补丁挂载 |
| V9 | 回归评测（eval 硬指标） | 确定性 + 速度 | **L0 + L1** | 进程内 loopback |
| V10 | 探针合成 / Pre-flight 拦截（S3-4、S3-5） | 契约一致性 | **L1 `twin`** | 声明式 target 契约 |

分层预算、任务拆分与真实实验对接见 [docs/SANDBOX_PLAN.md](SANDBOX_PLAN.md)。

> 现状说明：§6.1 描述的是 **L2 目标态**；当前 `generate_sandbox_compose()` 只渲染编排 YAML、**尚无执行器**，canary 亦无 `169.254` 语义。落地计划见 [docs/SANDBOX_PLAN.md](SANDBOX_PLAN.md) §5（`S2-1`..`S2-5`）。

### 6.1 隔离网络拓扑
每个 Workspace 在 `sandbox/` 下生成受控 Docker Compose 编排文件，所有容器运行在 `internal: true`（零外网路由）的桥接网络中：
1. **WAF 代理容器**：Coraza / ModSecurity + Nginx，加载当前 Workspace 同步下来的 `SecRule` 与策略模式。
2. **目标应用容器**：运行待测项目代码或最小复现路由服务，挂载测试数据库/SQLite 桩。
3. **Canary / Mock IMDS 桩容器**：提供模拟内网元数据服务（`169.254.169.254` 等价桩）与 SSRF/SQLi 触发探针标记，捕获“后端 Sink 是否真实执行”的确定性证据。

### 6.2 闭环排序与 Proof-of-Closure
[`ClosurePlanner`](../../src/wallfacer/closure/__init__.py) 对所有确认 `EXPLOITABLE` 的攻击链生成候选修复方案，按 `(estimated_cost, time_to_apply)` 排序：
- **低成本即时止血**：`waf_virtual_patch`（精确针对目标 Path/参数的 Coraza `SecRule`）或 `sg_tighten`（收敛入站/出站 CIDR）
- **中/高成本根因消除**：`code_patch`（补齐鉴权中间件或参数化查询）、`iam_least_privilege`（收敛 Role 权限）、`edr_policy_harden`（将 EDR 切换为拦截态）

当用户选择某项方案执行 `close` 时，沙箱把该补丁挂载/热加载到对应的 WAF 规则目录或应用配置中，**重放同一条攻击链的最小验证载荷**，仅当确认 `waf_blocked == True` 或 `sink_triggered == False` 且生成新 `Evidence` 时，[`AttackChain.mark_closed()`](../../src/wallfacer/models.py) 才允许把状态流转为 `CLOSED`。

---

## 6.5 真实靶场白盒闭环 (`dev/` + `collectors/live/` + `sandbox/live.py`)

第 6 节的隔离沙箱回答「补丁在受控环境里是否成立」；**真实靶场**回答「在真实部署里，
这条链到底成不成立」。两者共用同一套引擎语义，区别只在于证据来自真实组件。
本节即 §6.0 分层中的 **L3 `lab`** 层；它与 L1/L2 共用同一份探针契约（`LiveProbeProfile`），
因此轻量层的预演结论可以外推到实弹（对接约束见 [docs/SANDBOX_PLAN.md](SANDBOX_PLAN.md) §11）。

实靶场沙箱的实现拆分在 `sandbox/live*.py` 同级模块中：`live.py` 保留 `LiveHttpSandbox` 门面与
`VerificationSandbox` 契约，而 `live_transport.py`（受控 HTTP）、`live_verdict.py`（WAF 判据）、
`live_probe.py`（静态探针解析）、`live_evidence.py`（证据与回执）、`live_execution.py`（探针执行器）
与 `live_observation.py`（观测构造器）承载具体实现。

### 6.5.1 拓扑

```text
SAST (semgrep)  ──► SARIF ──► CODE_SINK / CODE_ENDPOINT
                                  │
SafeLine CE ─┐                   ▼
Wazuh OSS ───┴─► 快照 JSON ──► 采集器 ──► 图谱对齐 ──► Wallbreaker P1→P2→P3
                                                          │
                                    LiveHttpSandbox ◄─────┘
                                          │
                              ┌───────────┴───────────┐
                              ▼                       ▼
                    WAF 入口（真实拦截）        直连靶机（真实 Sink）
```

### 6.5.2 三条关键设计

1. **只读适配器落盘为既有快照契约**。`collectors/live/` 只发 `GET`（外加一次登录），
   把在线控制面导出成 `collectors/` 已经理解的 JSON。引擎语义因此**不变**：
   同步、判定、闭环仍走同一条代码路径。
2. **保护面必须按真实语义建模**。SafeLine 的内置防护由全局语义表（`m_sqli` 等）驱动，
   而非 skynet 规则库；只导规则库会让每个站点都显示“未防护”，尽管引擎确实在拦截。
   采集器据此为每个防护应用派生「生效规则集」，
   并与官方攻击日志（`rule_id=m_sqli`）交叉验证。
3. **证据来自对照实验**。同一条载荷打两次：WAF 入口得到「控制是否生效」，
   直连靶机得到「Sink 是否真的执行」。二者组合才能把 `gate-p3-waf` 从
   `PARTIAL`（静态命中候选规则）升级为 `BLOCKED / SANDBOX_CONFIRMED`。

### 6.5.3 边界

- 探针载荷**预先定义**在 `probes/*.json`，沙箱不接受任意载荷；
- 修复动作由操作者在靶机执行，沙箱只**复现观测**，从不改变外部状态；
- 采集器、探针与图谱写入均只落在本地与被测靶机之间。

---

## 6.6 可模板化的沙箱验证环境 (`lab/` + `templates/`)

真实靶场是**逐项目**的：靶机形态、WAF/EDR 组合、网络拓扑各不相同。若每个项目都手写
一套构建脚本，「造一个能验的环境」本身就会变成项目成本。因此验证环境被建模成一份
**声明式文档**，工具链负责把它变成可运行、可观测的靶场。

### 6.6.1 文档模型与解析顺序

```yaml
apiVersion: wallfacer.dev/v1
kind: VerificationEnvironment
metadata: { name: juice-shop-container }
spec:
  network:    { name: lab-shared, subnet: 172.21.0.0/16, gateway: 172.21.0.1 }
  components: [ { id: neo4j, kind: graph, compose: {...} },
                { id: wazuh, kind: edr,  compose: {...}, secret_env_keys: [...] },
                { id: safeline, kind: waf, external: true, site: { upstream: ... } } ]
  target:     { kind: kvm | container, image: {...}, runtime: {...}, app: {...}, health: {...} }
```

解析固定为三步（[`lab/template.py`](../../src/wallfacer/lab/template.py)）：

1. **定位**：`template:` → 仓库根 `templates/` 共享库 → 包内置 `assets/templates/`；
   或 `file:` → 项目自带的 `environment.yaml`。
2. **覆盖**：点号路径深合并，列表按 `id` 寻址（`components.wazuh.env.X`），
   因此项目可以复用模板而无需改写模板本身。
3. **校验**：在**任何构建动作之前**完成结构校验——组件必须自洽、靶机必备字段齐全、
   端口在合法区间、**宿主发布地址只能是 `127.0.0.1` 或实验网网关**。

### 6.6.2 两种靶机运行时

| | `kind: kvm` | `kind: container` |
|---|---|---|
| 载体 | QEMU guest（Ubuntu cloud image） | 一个 Ubuntu 镜像的 docker 容器 |
| 交付 | cloud-init seed + 源码 CD（ISO 9660 + Rock Ridge） | 只读挂载源码包 + 生成的 provisioning 脚本 |
| 供给 | cloud-init → systemd unit | apt + runtime 安装 → 后台工作负载 |
| 成本 | 磁盘构建分钟级，首次引导数分钟 | 构建秒级，依赖装完即可用 |
| 适用 | 需要真实 OS 语义（EDR agent、内核、systemd） | 只需要业务负载与控制面联动 |

两者对上层暴露**同一套生命周期**（`build / start / stop / status`），
[`lab/target.py`](../../src/wallfacer/lab/target.py) 持有各自实现，builder 与 CLI 与运行时无关。

### 6.6.3 边界

- 模板值**从不经过 shell 求值**：`subprocess` 一律使用显式参数列表；
- 明文密钥**永不进模板**：组件只声明 `secret_env_keys`，值由工作空间 `.env.local`
  解析后注入 `0600` 权限的 env 文件；
- 采集器依旧只读；**唯一**允许改动控制面的位置是 [`lab/waf.py`](../../src/wallfacer/lab/waf.py)，
  且只改项目自己声明的那条保护应用（上游地址与监听名）；
- 沙箱不复现修复动作，修复始终由操作者执行。

## 6.7 访问控制审计与系统/组件 CVE 验证（`deduction/` + `sandbox/` + `closure/`）

除注入类 Sink 外，引擎还把攻击链锚定到另外两类证据。两者遵循同一规则：**先静态可达性，再运行时确认，只有确定性重放证据才能闭环**。

### 6.7.1 IDOR/BOLA 与鉴权绕过（`VulnType.IDOR` / `VulnType.AUTH_BYPASS`）

- [`code_audit.py`](../../src/wallfacer/deduction/code_audit.py) 优先处理带对象 ID 的端点，并附带归属/鉴权审计提示。
- `LiveProbe.baseline_auth_profile` 让 [`LiveHttpSandbox`](../../src/wallfacer/sandbox/live.py) 以属主/基线角色和未授权/攻击者角色重放同一请求（证据 `live-target-probe:role-diff`）。若基线角色自身失败，则不产生结论，从而避免误报。
- 登录态由声明式 [`AuthSessionProvider`](../../src/wallfacer/sandbox/auth_session.py) 提供（`${ENV_VAR}` 密钥插值、Cookie/JWT/CSRF、有上限的 `401` 刷新、多角色 `auth_profiles`、对已获取令牌的字面量脱敏）。
- [`ClosurePlanner`](../../src/wallfacer/closure/__init__.py) 优先输出代码级归属/鉴权补丁，并对这两类漏洞**跳过 WAF 虚拟补丁**，因为 WAF 无法表达对象归属。

### 6.7.2 系统/组件 CVE 攻击链

- [`baseline.py`](../../src/wallfacer/collectors/baseline.py) 保留 Trivy 的 `InstalledVersion` / `FixedVersion` / `Class` / `Type` / `Title`，以及 Defender/Qualys 的 `vulnerabilities[]`。
- [`cve_verifier.py`](../../src/wallfacer/deduction/cve_verifier.py)（`assess_cve_node`、`check_package_code_reachability`、`deduce_cve_chains`）依据白盒源码导入判断 `reachable_in_code` 与 `unused_in_code`，依据暴露面、权限与 EDR 前置条件判断 `runtime_precondition_met` 与 `mitigated_by_runtime`。通过 `WorkspacePipelineService.deduce()` 的 `include_cves` 选择启用。
- [`runtime_cve.py`](../../src/wallfacer/sandbox/runtime_cve.py)（`RuntimeCommandRunner`、`DockerExecRunner`、`CveRuntimeVerifier`）**仅在已声明的沙箱容器内**执行严格非破坏性检查：P1 为惰性 shell canary 加 `EdrObserver` 告警窗口，P2 为 `Uid` / `CapEff` / `NoNewPrivs` 与自清理的只读根文件系统检查，P3 为在线查询包版本并与 `fixed_version` 对比。确认后的攻击链升级为 `VerificationLevel.SANDBOX_CONFIRMED`。
- 闭环输出带具体目标版本的 `dependency_upgrade` / `package_upgrade` 修复项，并可在线复验。工具 `verify_cve_runtime`（`build_wallbreaker_tools()`）与 `wallfacer_verify_cve_runtime`（MCP）把这一闭环暴露给 Agent。

---

---

## 7. 本地低资源开发与完整运行时分层

为兼顾本地轻量开发与生产级完整部署，系统采用**双运行档案（Runtime Profiles）**：
- **Core / Tabletop Profile（零容器、纯 Python 3.12 stdlib）**：使用 `SecurityGraph` 内存图谱 + Mock 沙箱 + Mock LLM，在毫瓦级资源下完成规则引擎、Kill Chain 逆推算法、脱敏守卫与闭环状态机的全部逻辑验证（见 [TABLETOP_SIMULATION.md](TABLETOP_SIMULATION.md)）。
- **Full Stack Profile（Docker Compose）**：按需拉起 Neo4j + Coraza/Target App 双容器沙箱，接入真实 LLM API 完成端到端验证。

---

## 8. 演进路线图 (Roadmap)

### 已交付基线（v0.1.0 ~ v0.3.0-dev）
- **Workspace 与统一图谱层**：完成 `LocalWorkspaceManager`（`.env.local` 凭据隔离）、`(layer, provider)` 多厂商 `CollectorRegistry` + `ConnectorSpec` 目录、自建代理 `NginxProxyCollector`、声明式 `DeploymentBinding` 串联、5 类只读离线采集器、`Neo4jGraphStore`（Neo4j 5 Community CI 验证）与跨云作用域隔离的 `DeterministicEntityAligner`。
- **双轨自主代理底座（`CodeAuditAgent` + `ConfigReconAgent`）**：交付 Python AST 主动 Sink 扫描与多轮 `CodeAuditAgent`、结构化配置段解析与多轮 `ConfigReconAgent`（共享 `AgentHarness`、Read-before-Write 与权威边保护门禁），以及 CLI `audit`/`align`/`source catalog`/`binding` 与 Web 工作台集成。
- **Kill Chain 逆推与闭环工程化**：交付 P1→P2→P3 确定性剪枝、`WallbreakerAgentEngine`、**共享黑板 + 异步双 Agent 协作引擎（`AsyncCollaborationCoordinator` / `ThreatStrategistAgent` ↔ `VerificationExecutorAgent`）**、`LocalRuleSandbox`、`MinimalCostClosurePlanner`、SARIF 2.1.0 导出及 `runs/` 全量脱敏审计包。

### 下一阶段核心演进（v0.3.0 收尾）
- **Neo4j 一等证据图谱化模型**：将 `AttackChain -> TARGETS -> SecurityNode`、`AttackChain -> HAS_GATE -> ControlGate -> SUPPORTED_BY -> Evidence` 物化为一等图节点与关系，支持原生 Cypher 证据反查。
- **全栈双容器真实隔离沙箱**：落地 Coraza/ModSecurity + Target App + Canary 的 `internal: true` 容器执行器。

### 后续迭代演进（v0.4+）
- **受控在线按需只读补采（Online On-Demand Read-Only Connector Probing）**：为 `AgentHarness` 增加厂商无关的语义化只读探针工具（`resolve_network_endpoint`、`fetch_proxy_or_waf_config`、`describe_iam_policy`），在 Agent 发现未知内网 upstream IP 或跨账号 Role 时由 `CollectorRegistry` 按 `network_scope` 路由至对应云/SSM/只读 API 增量拉取配置落盘并过 `RegexRedactor` 脱敏，再经 `record_alignment_edge` 带快照证据入图；并扩展 AWS/阿里云、Defender/Qualys、主流 EDR 与多语言（Go/Java/TS）AST 提取器。
- **Agent-Native 外部 Coding Agent 调度形态（Coding-Agent-First Orchestration）**：将 Cyber Wallfacer 作为“白盒安全内核 + 确定性护栏引擎”直接暴露给外部 Coding Agent（Claude Code / Codex / Cursor / Antigravity 等）调度，消除人工填写 YAML/Web 表单的配置摩擦；规划交付 `wallfacer discover`（零配置目录自动嗅探与候选 `DeploymentBinding` 生成）、`wallfacer gaps`（面向 Agent 的结构化缺口清单与下一步行动建议）、基于 Python stdlib 零依赖的 `wallfacer mcp`（stdio MCP Server，把 `agentcore/` 带证据/权限护栏的图谱与沙箱工具直接开放给外脑）以及内置 `skills/wallfacer/SKILL.md` 剧本，形成“日常由外部 Coding Agent 调度并直接改代码/配置闭环 + CI/CD 由内置 Agent 无人值守运行”的双脑协同模式。
- **已随 `v0.7.0` 交付（`M9`–`M13`）**：MCP 引导式接入（`wallfacer_init_workspace`、`wallfacer_check_readiness`、`disabled_layers`）、IDOR/BOLA 与鉴权绕过差分验证（§6.7.1）、系统/组件 CVE 可达性与动态运行时验证（§6.7.2）、确定性 APT 逆推核心与 Choke Point 收敛（`M11`）、双图 `ExplorationGraph` + 可验证 `HttpReceipt` + `ModelPool`（`M12`），以及带只读 Trivy/Semgrep Worker、机检技能契约与 Coverage Delta 停滞刹车的意图驱动 `AuditIntent`/`WorkerReceipt` 闭环（`M13`）。
- **已随 `v0.8.0` 交付（`M14`）与候选方向（`M15`）**：正交 `HOST`/`CLOUD` P2 适用性门控、Identity Pivot（`CAN_ASSUME_ROLE`）+ 局部 `requires_all` AND 前置条件（`M14-1`）、ControlPlane/CI 与 K8s RBAC/NetworkPolicy/IAM 快照采集器与夹具（`M14-2`）、MCP 暴露 `Assume Breach` / Choke Point / 增量恢复（`M14-3`）与轻量 SVG/Mermaid 工作台面板（`M14-4`）；`M15`（候选）面向应用层多漏洞级联（`ProbeStep[]`）与受证据门控的业务逻辑漏洞动态发现。实时里程碑看板见 [docs/TASKS.md](TASKS.md) 与 [docs/ITERATION_PLAN.md](ITERATION_PLAN.md)。
- **企业级治理**：自动化修复 PR 创建、云 WAF 策略审批流下发与周期性回归监控；维持核心图谱 Schema、采集器协议与 Kill Chain 逆推引擎 MIT 开源。
