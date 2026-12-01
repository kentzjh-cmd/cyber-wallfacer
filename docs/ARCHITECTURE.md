# Cyber Wallfacer（面壁者）架构设计文档

> **架构基线**：v0.2（对接 [PRD.md](./PRD.md) 与 [AGENTS.md](../AGENTS.md)）

---

## 1. 设计目标与核心问题反转

Cyber Wallfacer 站在**甲方/蓝队全知透明视角**，解决传统安全运营的两大顽疾：
1. **消除信息割裂**：通过 **Project Workspace** 聚合本地源码、云/IAM、主机基线（Defender / Qualys / Trivy）、EDR 与 WAF 控制面 5 类数据，并沉淀到按 `project_id` 隔离的 **Neo4j 持久化知识图谱**。
2. **反转攻防推理方向（Cyber Kill Chain 局部逆推）**：不同于红队黑盒从外网边界向上盲打，Wallbreaker 以代码侧缺陷/暴露工作负载为锚点，**优先验证 P1（横向移动与影响半径 + EDR 静默/盲区）→ 再倒推 P2（持久化与宿主提权）→ 最后对未断链高危路径在 P3 投入多步 Agent 与全栈双容器沙箱做 WAF 绕过与代码突破实证**。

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

    SNAP --> GRAPH["统一安全图谱层 (graph/ -> Neo4j + InMemory)"]
    ALIGN["跨层实体对齐 (确定性锚点 + LLM 辅助)"] --> GRAPH

    GRAPH --> AGENT["Wallbreaker 逆推引擎 (deduction/ + agentcore/)"]
    AGENT --> GUARD["ARTEX 风格守卫: Redactor 脱敏 + Budget + Evidence Gate"]
    AGENT --> SBX["全栈双容器隔离沙箱 (sandbox/: WAF + Target App + Canary)"]
    SBX --> GUARD
    AGENT --> CLOSE["闭环规划与回归 (closure/)"]
    CLOSE --> SBX
    CLOSE --> GRAPH
```

---

## 3. Cyber Kill Chain 局部逆推与剪枝流程

```mermaid
flowchart TD
    ANCHOR["锚点: 代码侧 Sink 或暴露工作负载 (anchor_node_id)"] --> P1_LAT["P1-A: 查询 Neo4j 横向移动与 IAM 爆炸半径"]
    P1_LAT --> P1_EDR["P1-B: 评估 EDR 探针覆盖与阻断策略 (EDR_EVASION)"]
    P1_EDR --> P1_DEC{"P1 是否已确定性阻断 (无横向/无 Crown Jewel 且 EDR 强阻断)?"}

    P1_DEC -- "是 (剪枝降噪)" --> DONE_P1["标记 MITIGATED (跳过 P3 沙箱, 节省算力)"]
    P1_DEC -- "否 (存在静默/扩散威胁)" --> P2["P2: 倒推持久化通道 (PERSISTENCE) 与基线/提权缺口 (PRIVILEGE_ESCALATION)"]

    P2 --> P2_DEC{"P2 是否已确定性阻断?"}
    P2_DEC -- "是" --> DONE_P2["标记 MITIGATED (附 P2 证据)"]
    P2_DEC -- "否" --> P3_INIT["P3-A: Wallbreaker 分析路由鉴权与提取 ExploitHypothesis"]

    P3_INIT --> P3_WAF["P3-B: 静态 SecRule 初筛 + 全栈双容器沙箱重放 (WAF_BYPASS & Sink 触发)"]
    P3_WAF --> P3_NET["P3-C: 核验 ALB / Ingress / 安全组外网暴露 (PERIMETER_EXPOSURE)"]
    P3_NET --> VERIFY{"是否存在任意全路径 BYPASSED?"}

    VERIFY -- "任一路径全通" --> EXP["标记 EXPLOITABLE -> 进入 closure/"]
    VERIFY -- "全部路径被阻断" --> MIT["标记 MITIGATED (附沙箱规则命中证据)"]

    EXP --> PATCH["按成本排序修复方案: WAF 虚拟补丁 / 代码补丁 / SG·IAM·EDR 收敛"]
    PATCH --> REPLAY["沙箱加载补丁重放同一 PoC"]
    REPLAY --> CLOSED["验证 waf_blocked 或 sink_not_triggered -> 标记 CLOSED 并回写 Neo4j"]
```

---

## 4. 统一知识图谱与 Neo4j Schema 规范 (`graph/`)

代码层通过 [`GraphStore`](../src/wallfacer/graph/__init__.py) 抽象持久化边界：
- **生产/开发持久化后端**：`Neo4jGraphStore`（Docker Compose 启动 Neo4j，支持 Cypher 多跳路径检索与 Neo4j Browser 可视化）。
- **测试与轻量沙盘后端**：[`SecurityGraph`](../src/wallfacer/graph/__init__.py)（零外部依赖的内存 `GraphStore` 实现，提供完全一致的 `project_id` 隔离、防环路反向查询与爆炸半径遍历）。

### 4.1 节点与主键规范
所有节点以 `(project_id, node_id)` 作为唯一幂等 `MERGE` 复合主键，Neo4j Label 与 [`NodeType`](../src/wallfacer/models.py) 枚举一一对应：

| 层级 (`ControlLayer`) | 节点类型 (`NodeType`) | 关键属性示例 |
| :--- | :--- | :--- |
| `code` | `CODE_ENDPOINT`, `AUTH_MIDDLEWARE`, `CODE_SINK`, `VULNERABILITY` | `method`, `path`, `file`, `line`, `sink_type`, `cwe`, `sarif_rule` |
| `waf` | `WAF_POLICY`, `WAF_RULE` | `mode` (`block`/`detection_only`), `rule_id`, `scope_path`, `secrule_expr` |
| `host` | `HOST`, `CONTAINER`, `BASELINE_CONTROL`, `VULNERABILITY` | `image_digest`, `os`, `privileged`, `cve_id`, `scanner` (`defender`/`qualys`/`trivy`) |
| `edr` | `EDR_AGENT`, `EDR_POLICY` | `agent_status`, `version`, `policy_mode` (`block`/`detect_only`/`disabled`) |
| `cloud` / `identity` | `NETWORK_ENTRY`, `INGRESS_ROUTE`, `CLOUD_RESOURCE`, `IAM_ROLE`, `CROWN_JEWEL` | `cidr`, `port`, `public_exposed`, `role_arn`, `permissions`, `sensitivity` |

### 4.2 关系与溯源规范
所有有向边与 [`RelationType`](../src/wallfacer/models.py) 一一对应，并强制携带以下元数据属性：
- `project_id`: 工作空间命名空间隔离键
- `origin`: `deterministic` | `llm_inferred` | `manual_override`
- `confidence`: `[0.0, 1.0]`（确定性边默认为 `1.0`；`llm_inferred` 边在推导阶段默认受阈值如 `>= 0.75` 约束，低于阈值标记为待人工审核）
- `evidence_json`: 序列化的 [`Evidence`](../src/wallfacer/models.py) 列表

核心关系链条示例：
- **P3 入口链**：`NETWORK_ENTRY -[ALLOWS_TRAFFIC]-> INGRESS_ROUTE -[PROTECTED_BY]-> WAF_POLICY -[HAS_RULE]-> WAF_RULE`；`INGRESS_ROUTE -[EXPOSES]-> CODE_ENDPOINT -[GUARDED_BY_AUTH]-> AUTH_MIDDLEWARE`；`CODE_ENDPOINT -[CALLS]-> CODE_SINK -[HAS_VULNERABILITY]-> VULNERABILITY`
- **P2 宿主/基线链**：`CODE_ENDPOINT -[DEPLOYED_ON]-> CONTAINER -[DEPLOYED_ON]-> HOST -[HAS_BASELINE]-> BASELINE_CONTROL`
- **P1 EDR 与横向链**：`HOST|CONTAINER -[MONITORED_BY]-> EDR_AGENT -[DETECTED_BY]-> EDR_POLICY`；`CONTAINER|HOST -[ASSUMES_ROLE]-> IAM_ROLE -[CAN_ACCESS]-> CLOUD_RESOURCE|CROWN_JEWEL`

### 4.3 核心 Cypher 查询模板（供 Neo4j 适配器实现）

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

## 5. 跨层实体对齐与 Wallbreaker Agent 内核 (`agentcore/` + `deduction/`)

### 5.1 两段式跨层实体对齐（Entity Resolution）
1. **确定性锚点阶段**：依据镜像 Digest、Git Commit SHA、K8s Service / Ingress Path、Terraform ARN/标签自动建立 `origin = deterministic, confidence = 1.0` 边。
2. **模型（LLM）判断阶段**：针对尚未对齐的孤立节点（如代码路由前缀与 Ingress Rewrite 规则名称不一致、或 Trivy 容器名与云上任务定义命名差异），由 LLM 结合脱敏后的文件片段与配置摘要提出跨层映射，写入 `origin = llm_inferred, confidence = <score>` 的边并附理由 `Evidence`；支持用户通过工作台/CLI 转为 `manual_override`（`confidence = 1.0`）。

### 5.2 借鉴 ARTEX 的轻量 `agentcore/` 架构
不引入 LangChain/LangGraph 等重型黑盒编排框架，借鉴 ARTEX 的 `agentcore / tool / permission / harness` 模式实现约 200~300 行可完全审计的内核（定义在 [`src/wallfacer/agentcore/__init__.py`](../src/wallfacer/agentcore/__init__.py)）：

| 组件 | 核心职责 | 安全与防幻觉护栏 |
| :--- | :--- | :--- |
| **`LLMClient`** | 统一对话/Tool-Calling 适配协议 | 支持 OpenAI 兼容 / Anthropic / Ollama / Mock，不绑定单一模型厂商 |
| **`RegexRedactor` (`Redactor`)** | 入模前自动脱敏中间件 | 拦截 AWS `AKIA*`、Aliyun `LTAI*`、Bearer JWT、私钥块与 `password/secret/token=` 字段 |
| **`AgentBudget`** | 资源熔断边界 | 强制 `max_steps`、`max_tool_calls`、`max_tokens` 上限，超限抛出 `AgentGuardrailError` |
| **`enforce_verdict_evidence`** | 结论证据门禁 | 无 `Evidence` 禁止将控制门标记为 `BLOCKED`/`BYPASSED`；WAF 层禁止纯 `LLM_DEDUCED` 结论 |
| **Wallbreaker 受控工具集** | `query_graph` / `get_backward_paths` / `get_blast_radius` / `read_code_context` / `inspect_waf_rules` / `replay_in_sandbox` / `record_gate_verdict` | 所有工具入参/出参均经 `ToolCallRecord` 审计落盘，且预留 MCP Tool 扩展位 |

---

## 6. 全栈双容器隔离沙箱与闭环回归 (`sandbox/` + `closure/`)

### 6.1 隔离网络拓扑
每个 Workspace 在 `sandbox/` 下生成受控 Docker Compose 编排文件，所有容器运行在 `internal: true`（零外网路由）的桥接网络中：
1. **WAF 代理容器**：Coraza / ModSecurity + Nginx，加载当前 Workspace 同步下来的 `SecRule` 与策略模式。
2. **目标应用容器**：运行待测项目代码或最小复现路由服务，挂载测试数据库/SQLite 桩。
3. **Canary / Mock IMDS 桩容器**：提供模拟内网元数据服务（`169.254.169.254` 等价桩）与 SSRF/SQLi 触发探针标记，捕获“后端 Sink 是否真实执行”的确定性证据。

### 6.2 闭环排序与 Proof-of-Closure
[`ClosurePlanner`](../src/wallfacer/closure/__init__.py) 对所有确认 `EXPLOITABLE` 的攻击链生成候选修复方案，按 `(estimated_cost, time_to_apply)` 排序：
- **低成本即时止血**：`waf_virtual_patch`（精确针对目标 Path/参数的 Coraza `SecRule`）或 `sg_tighten`（收敛入站/出站 CIDR）
- **中/高成本根因消除**：`code_patch`（补齐鉴权中间件或参数化查询）、`iam_least_privilege`（收敛 Role 权限）、`edr_policy_harden`（将 EDR 切换为拦截态）

当用户选择某项方案执行 `close` 时，沙箱把该补丁挂载/热加载到对应的 WAF 规则目录或应用配置中，**重放同一条攻击链的最小验证载荷**，仅当确认 `waf_blocked == True` 或 `sink_triggered == False` 且生成新 `Evidence` 时，[`AttackChain.mark_closed()`](../src/wallfacer/models.py) 才允许把状态流转为 `CLOSED`。

---

## 7. 本地低资源开发与完整运行时分层

为兼顾本地轻量开发与生产级完整部署，系统采用**双运行档案（Runtime Profiles）**：
- **Core / Tabletop Profile（零容器、纯 Python 3.12 stdlib）**：使用 `SecurityGraph` 内存图谱 + Mock 沙箱 + Mock LLM，在毫瓦级资源下完成规则引擎、Kill Chain 逆推算法、脱敏守卫与闭环状态机的全部逻辑验证（见 [TABLETOP_SIMULATION.md](./TABLETOP_SIMULATION.md)）。
- **Full Stack Profile（Docker Compose）**：按需拉起 Neo4j + Coraza/Target App 双容器沙箱，接入真实 LLM API 完成端到端验证。

---

## 8. 演进路线图 (Roadmap)

### Phase 1 — 项目空间 + 五层薄切片 + Kill Chain 局部逆推闭环（M0~M4）
- **M0（当前基线）**：完成 `PRD.md` / `ARCHITECTURE.md` / `TABLETOP_SIMULATION.md`、核心领域模型与接口契约、纯 Python 沙盘推演测试集。
- **M1**：实现 `WorkspaceManager`、`Neo4jGraphStore`（Docker Compose）与 5 类离线快照采集器（Code/SARIF、Terraform/K8s、Defender/Qualys/Trivy、EDR、Coraza/ModSecurity）。
- **M2**：实现 `agentcore/` 内核、LLM 辅助实体对齐、Wallbreaker P1→P2→P3 逆推引擎，以及首批云只读（AWS/阿里云）+ WAF 控制面在线连接器。
- **M3**：实现全栈双容器隔离沙箱（WAF + Target App + Canary）与 `closure/` 补丁排序 + 沙箱 Proof-of-Closure。
- **M4**：交付模块化 CLI 与本地 Web 工作台（`127.0.0.1`），通过内置五层靶场全部验收场景。

### Phase 2 — SaaS 在线连接器扩展与多生态适配
- 补齐 Microsoft Defender、Qualys、主流 EDR 与多云（GCP）的在线只读 API 连接器。
- 扩展多语言 Web 框架路由/鉴权 AST 提取器（Python / Go / Java / Node.js）与 MCP 外部安全工具桥接。

### Phase 3 — 企业级协同与 Open Core 治理
- 支持自动化 Git PR 创建、云 WAF 策略下发审批流与周期性回归监控。
- 维持核心图谱 Schema、采集器协议与 Kill Chain 逆推引擎 Apache-2.0 开源；企业多租户权限、商业 WAF 适配器与合规审计大盘作为上层扩展。
