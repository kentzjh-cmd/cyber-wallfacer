# Cyber Wallfacer（面壁者）产品需求文档（PRD）

> **文档状态**：演进设计基线（v0.3）  
> **核心定位**：站在甲方/蓝队全知视角，围绕 **项目工作空间（Project Workspace）** 承载多维防御上下文，以 **Cyber Kill Chain 尾部优先局部逆推** 为核心引擎的 AI 安全治理与风险闭环平台。

---

## 1. 产品愿景与核心差异化

传统安全工具面临两重割裂：
1. **红队/黑盒盲测视角**：在缺乏代码逻辑、内网拓扑与防护策略的情况下反复试错，高成本、低覆盖且存在生产破坏风险。
2. **多源扫描孤岛**：SAST、主机/镜像基线（Defender / Qualys / Trivy）、EDR 监控、云 IAM 与 WAF 控制面各自产生大量孤立告警，既无法识别“已拦截误报”，也难以发现“多点串联的 APT 静默击穿路径”。

**Cyber Wallfacer（面壁者）** 通过以下 3 个核心支柱解决这一问题：
1. **统一项目工作空间（Project Workspace）**：消除多源配置与 CLI 割裂感，以一个业务评估空间承载本地源码、5 类异构安全数据源、持久化 Neo4j 图谱、隔离沙箱与历史证据链。
2. **Cyber Kill Chain 尾部优先局部逆推（Tail-First Local Reverse Deduction）**：
   * 虽然锚定在**代码侧潜在缺陷或暴露工作负载**，但验证顺序反过来从 **APT 成立条件与静默扩张态** 出发：
   * **P1（最高优先级）**：横向移动与影响半径（`OBJECTIVE_IMPACT` / `LATERAL_MOVEMENT`）+ **EDR 静默与检测盲区**（`EDR_EVASION`）
   * **P2（中优先级）**：持久化与外联通道（`PERSISTENCE`）+ 提权与宿主基线缺口（`PRIVILEGE_ESCALATION`）
   * **P3（按需深度实证）**：代码鉴权与初始突破（`INITIAL_ACCESS`）→ WAF 绕过沙箱实测（`WAF_BYPASS`）→ 外网暴露面（`PERIMETER_EXPOSURE`）
3. **证据闭环与最小代价修复（Proof of Closure）**：所有穿透/阻断结论必须附带可验证证据（禁止纯 LLM 幻觉下结论）；针对未断链的高危路径给出按成本排序的跨层修复方案，并在隔离沙箱内加载补丁重放同一 PoC 完成断链回归。

---

## 2. 目标用户与端到端使用旅程

### 2.1 目标用户画像
* **蓝队 AppSec / 产品安全工程师**：需要判断 SAST 告警在当前 WAF、容器基线、EDR 与云权限下是否构成真实可利用风险，并输出最小代价修复方案。
* **云原生安全 / DevSecOps 工程师**：需要评估微服务与云资产联动后的横向移动路径、IAM 爆炸半径及虚拟补丁回归效果。

### 2.2 基于项目工作空间的端到端体验

```text
my-app-workspace/                   # 每个项目对应独立 Workspace 目录与 Neo4j project_id 命名空间
├── wallfacer.yaml                  # 项目清单：源码路径、5类数据源元信息、Crown Jewels（零明文密钥）
├── .env.local                      # (.gitignore) 本地隔离密钥：云只读 Key、WAF/EDR/LLM Token
├── repos/                          # 本地 git clone 的业务源码仓库（或路径引用）
├── sources/                        # 双模式统一快照目录（在线只读拉取 & 离线导入共用此边界）
│   ├── code/                       # Semgrep SARIF、Web 路由与鉴权中间件提取产物
│   ├── cloud/                      # AWS/阿里云只读拓扑与 IAM 快照，或 Terraform/K8s YAML
│   ├── baseline/                   # Microsoft Defender / Qualys / Trivy 主机与容器基线数据
│   ├── edr/                        # EDR 探针覆盖率、拦截/观察策略与运行态告警快照
│   └── waf/                        # WAF 管理控制面策略与 Coraza/ModSecurity SecRule 快照
├── sandbox/                        # 该项目专属的全栈双容器沙箱编排（WAF + Target App + Canary/Mock IMDS）
└── runs/                           # 历次推导轨迹、脱敏审计日志、沙箱重放包与闭环报告
```

**用户核心操作流**：
1. **建空间**：在本地 Web 工作台或 CLI 创建项目空间，挂载本地 `git clone` 源码目录并标注核心资产（Crown Jewels）。
2. **接数据源**：通过工作台表单或 CLI 配置 5 类数据源（支持只读 API 在线拉取或离线快照导入），本地敏感凭据仅写入 `.env.local`，并通过一键连通性检测验证最小只读权限。
3. **双轨深度审计、同步建图与对齐**：把 5 类数据标准化写入 `sources/<layer>/` 存入 Neo4j（按 `project_id` 隔离）；由确定性 AST/调用链与局部源码代理 `CodeAuditAgent` 补齐代码侧 Sink 与调用链，由确定性锚点与多轮自主配置摸排代理 `ConfigReconAgent`（对等能力级别，通过翻阅 Terraform/K8s/Ingress/Compose/Nginx/WAF 配置并附带 `file:line` 证据）完成跨层图谱缝合与配置缺陷识别，并支持工作台/CLI 人工覆写确认（`manual_override`）。
4. **Kill Chain 局部逆推（Wallbreaker）**：从代码锚点出发，按 **P1 → P2 → P3** 优先级评估控制门；若 P1/P2 已确认不存在横向空间且 EDR 处于强阻断状态，可直接剪枝降噪，避免把昂贵的 Agent/沙箱算力浪费在低价值噪音上。
5. **全栈双容器沙箱验证**：对 P1/P2 未断链的高价值路径，在无外网隔离的 **WAF + Target App + Canary** 沙箱中重放最小验证载荷，实证 WAF 是否绕过以及后端 Sink 是否被触发。
6. **最小代价闭环与回归**：按成本排序输出修复选项（WAF 虚拟补丁 / 代码修复 / SG·IAM·基线·EDR 策略收敛），支持在沙箱内加载补丁重放同一 PoC 证明链条已 `CLOSED`。

---

## 3. 交互入口设计：本地 Web 工作台 + 模块化 CLI

本地 Web 工作台（`127.0.0.1`）与模块化 CLI 共享同一套 `WorkspaceManager` 服务层与 Neo4j 图谱状态，保证桌面交互与 CI/CD 无头执行行为一致。

### 3.1 模块化 CLI 命令契约

| 命令 | 子命令 / 参数 | 职责与产出 |
| :--- | :--- | :--- |
| `wallfacer workspace` | `init` / `status` / `reset` | 初始化项目空间目录与 `wallfacer.yaml`、查看数据源健康/图谱覆盖率/风险统计、清空已持久化的图谱节点与链条 |
| `wallfacer graph` | `check` | 校验 Neo4j Bolt 连通性与持久化图谱存储的 schema 约束 |
| `wallfacer source` | `add` / `check` / `sync` / `pull` / `catalog` | 注册 5 类异构数据源、查看支持的多厂商连接器目录与最小输入要求、执行只读连通性校验、从实时控制面（SafeLine / Wazuh）只读拉取最新快照并同步入图 |
| `wallfacer binding` | `add` / `list` | 在 `wallfacer.yaml` 中声明应用代码（`service`/`repo_path`）与云/自建代理/容器/主机/IAM 实体的显式部署绑定（`DeploymentBinding`） |
| `wallfacer audit` | `--target-file ... --use-llm` | 运行 Python AST/调用链扫描与受控多轮源码审计代理 `CodeAuditAgent`，将带证据 Sink 写入图谱 |
| `wallfacer align` | `--use-llm` / `--store neo4j` | 执行确定性跨层锚点对齐，并在 `--use-llm` 下启用多轮自主配置摸排代理 `ConfigReconAgent`（及单轮快筛回退）写入带 `origin`/`confidence`/文件证据的跨层边 |
| `wallfacer deduce` | `--target <node_id> --use-llm` | 启动 Wallbreaker 引擎执行 P1 → P2 → P3 Kill Chain 局部逆推；仅对未剪枝的不确定链唤醒多轮核验 Agent |
| `wallfacer verify` | `--chain <chain_id>` | 拉起全栈双容器隔离沙箱，重放验证载荷并写回 `SANDBOX_CONFIRMED` 证据 |
| `wallfacer close` | `--chain <id> --apply-sandbox` | 生成跨层最小代价修复建议，并在沙箱加载补丁验证 Proof-of-Closure（`CLOSED`） |
| `wallfacer run` | `--audit-code --use-llm --save-run --format sarif` | 一键串联 `sync → audit → align → deduce → verify → close` 并导出文本/Markdown/JSON/SARIF 2.1.0 及脱敏 `runs/` 审计包 |
| `wallfacer lab` | `init` / `render` / `build` / `up` / `down` / `status` / `destroy` | 操作模板化的沙箱验证环境：把声明式文档渲染为制品、构建并启动靶机及其控制面、并拆除该环境 |
| `wallfacer gaps` | `--json` / `--store` | 输出稳定、带版本号（`wallfacer.gaps.v1`）的蓝队可见性/验证/闭环缺口结构化列表 |
| `wallfacer discover` | `--dry-run` / `--write` | 自动发现工作空间数据源与端点；默认仅预览，只有带 `--write` 才落盘到 `wallfacer.yaml` |
| `wallfacer mcp` | `--allow-root <dir>` | 对外提供零依赖的 stdio JSON-RPC 2.0 MCP 服务，供外部 Coding Agent 编排 |
| `wallfacer serve` | `--port 8765` / `--allow-mutations` | 启动本地 `localhost` Web 工作台（仅绑定 `127.0.0.1`）；除非显式传入 `--allow-mutations`，否则会拒绝会改写状态的 `POST` 端点 |

### 3.2 本地 Web 工作台核心视图（`wallfacer serve`）
1. **工作空间总览（Workspace Overview）**：5 类数据源连通状态卡片（`unconfigured` / `connected` / `synced` / `error`）、图谱覆盖率与未对齐孤岛提醒。
2. **数据源接入表单（Connector Hub）**：支持为每个源切换 `online_readonly` / `offline_snapshot` 模式、填写只读凭据环境变量引用（仅写入 `.env.local`）及执行一键只读测试。
3. **双轨审计与跨层对齐审核（Code Audit, Config Recon & Alignment）**：支持在工作台触发 `Audit Code`（源码 AST/调用链与 `CodeAuditAgent`）及配置摸排与实体对齐，展示 `Code ↔ Host/Baseline ↔ EDR ↔ Cloud/IAM ↔ WAF` 链路并突出 `LLM_INFERRED` 边及其 `file:line` 证据，支持人工一键覆写为 `manual_override`。
4. **Kill Chain 逆推与沙箱面板（Wallbreaker & Sandbox）**：按 **P1 → P2 → P3** 优先序展示每条攻击链的控制门状态、断链阶段（`broken_stage`）、IAM 爆炸半径与沙箱审计日志。
5. **修复与断链证明中心（Closure Center）**：对比 Code / WAF / Host·EDR / Cloud·IAM 修复成本与生效时间，触发沙箱补丁重放并导出 Proof-of-Closure 报告。

---

## 4. 五类数据源双模式接入规范（Phase 1）

所有连接器均采用 **「多厂商 `(layer, provider)` 路由 + 统一离线快照/规范连接键边界（`online_readonly` 按需补采列为 v0.4+ 后续迭代）」**：

> 用户默认通过 `wallfacer.yaml` 的 `sources`（声明 `layer`/`provider`/`location`/`options` 规范连接键如 `network_scope`/`host_id`）与可选 `deployment_bindings`（显式声明代码仓与云主机/自建 Nginx/K8s/IAM 绑定关系）完成配置串联，也可通过 `wallfacer source catalog` 或 `GET /api/connectors/catalog` 自查每个连接器所需输入文件与可选参数；面向 Agent / LLM 的逐字段输入 Schema 与最小示例见 [docs/INPUT_SPEC.md](INPUT_SPEC.md)。

| 数据源层级 | `ControlLayer` | Phase 1 离线快照（Offline） | Phase 1 在线只读优先级（Online Read-Only） | 最小提取实体与控制门属性 |
| :--- | :--- | :--- | :--- | :--- |
| **1. 代码与路由** | `code` | 本地源码 + Semgrep SARIF + 路由/鉴权导出 | **Phase 1 核心**：直接扫描本地 `git clone` 仓库 | `CODE_ENDPOINT`、`AUTH_MIDDLEWARE`、`CODE_SINK`、`VULNERABILITY` |
| **2. 云配置与 IAM** | `cloud` / `identity` | Terraform State / Plan JSON、K8s Ingress/RBAC YAML | **Phase 1 首批**：AWS / 阿里云只读 API（`SecurityAudit` / `Describe*` / `Get*`） | `INGRESS_ROUTE`、`NETWORK_ENTRY`、`CLOUD_RESOURCE`、`IAM_ROLE`、`CROWN_JEWEL` |
| **3. 主机与基线** | `host` | Defender / Qualys / Trivy 导出的 JSON 报告 | **Phase 1 标准导入适配器**；SaaS API 在线直连归入 Phase 2 | `HOST`、`CONTAINER`、`BASELINE_CONTROL`（硬化/配置状态）、`VULNERABILITY` |
| **4. EDR 运行态** | `edr` | EDR 探针覆盖清单、检测/拦截策略快照、告警 JSON | **Phase 1 标准导入适配器**；EDR API 在线直连归入 Phase 2 | `EDR_AGENT`（探针版本/在线状态）、`EDR_POLICY`（`block` vs `detect_only` vs `disabled`） |
| **5. WAF 控制面** | `waf` | Coraza / ModSecurity `SecRule` 文件、云 WAF 策略 JSON | **Phase 1 首批**：WAF 管理控制面只读策略同步（域名/Path/动作模式） | `WAF_POLICY`（`block` / `detection_only`）、`WAF_RULE`（Rule ID/解码链/作用域） |

---

## 5. Cyber Kill Chain 局部逆推逻辑与剪枝规则

从代码侧锚点（`anchor_node_id`，如带高危 Sink 的微服务接口）出发，引擎按以下三档优先级顺序评估：

1. **P1（Priority 1）— APT 横向与静默态势筛查（先图谱、后沙箱）**
   * **目标影响（`OBJECTIVE_IMPACT`）与横向移动（`LATERAL_MOVEMENT`）**：沿 `DEPLOYED_ON → ASSUMES_ROLE → CAN_ACCESS` 与 VPC 连通边计算爆炸半径，确认是否可触达 `CROWN_JEWEL`。
   * **EDR 静默与盲区（`EDR_EVASION`）**：检查目标宿主机/容器是否存在 `MONITORED_BY` 关联的 `EDR_AGENT`；若探针缺失、离线或 `EDR_POLICY` 仅处于观察态/容器逃逸规则缺失，则该门判定为 `BYPASSED`（APT 具备静默立足与横向条件）。
   * **P1 剪枝策略**：若既无可达的 `CROWN_JEWEL`/横向路径 **且** EDR 处于强拦截阻断态（`BLOCKED`），立即将链条标记为 `MITIGATED`（`broken_stage = EDR_EVASION` 或 `LATERAL_MOVEMENT`），**跳过昂贵的 P3 多轮 Agent 与双容器沙箱重放**。
2. **P2（Priority 2）— 持久化与提权条件**
   * **持久化通道（`PERSISTENCE`）**：检查出站安全组/NAT 策略、容器可写挂载及外部回连条件。
   * **提权与基线缺口（`PRIVILEGE_ESCALATION`）**：结合 Defender/Qualys/Trivy 基线数据，判断是否存在容器特权模式、高危内核 CVE 或 IMDSv1 凭据窃取窗口。
3. **P3（Priority 3）— 初始突破与边界穿透实证（投入 Wallbreaker Agent + 全栈沙箱）**
   * **代码初始突破（`INITIAL_ACCESS`）**：分析路由是否绕过 `AUTH_MIDDLEWARE`，提取最小利用原语（`ExploitHypothesis`）。
   * **WAF 绕过实证（`WAF_BYPASS`）**：先对 `WAF_RULE` 做静态规则匹配初筛；对疑似存在解析器差异或策略仅观察的链路，在全栈双容器隔离沙箱中重放最小载荷，确认 `waf_blocked` 与 `sink_triggered`。
   * **外网暴露面（`PERIMETER_EXPOSURE`）**：核验 `NETWORK_ENTRY` / `INGRESS_ROUTE` 是否允许不可信来源流量到达工作负载。

> **正交控制点与并行分支语义（非串行约束）**：
> - **P1 → P2 → P3 是评估调度顺序，而非必经的串行攻击路径。** IAM 提权、主机/容器执行面、多漏洞级联与直接业务数据危害均属于**并行分支**；代码侧逻辑漏洞（如 `IDOR` / `AUTH_BYPASS`）无需经过主机加固、EDR 或 IAM 即可直接造成业务数据泄露。
> - **各控制面仅约束其适用的边或原语**：WAF 规则仅约束经过该 WAF 的入口路径（且对对象归属/业务逻辑漏洞天然盲区）；主机/容器加固基线与 EDR 仅约束主机/进程执行面分支（绝不阻断纯应用/数据层滥用）；云安全组 / NetworkPolicy 约束网络边，而 IAM/RBAC 仅界定并行的云身份扩展分支。
> - **多路径 OR 语义约束**：同一代码 Sink 或漏洞若存在多条独立入口路径（如 Path A 被 WAF 拦截，但 Path B 走内网旁路 Ingress 未挂 WAF），每条候选路径独立实例化为 `AttackChain`；仅当**所有**候选路径均被各自链上的至少一个适用 `ControlGate(BLOCKED)` 阻断时，该风险才视为彻底收敛。

---

## 6. 内置五层靶场验收标准（Hero Benchmark）

Phase 1 交付必须通过仓库内置靶场的 4 类标准化端到端验证：

1. **Case 1 — APT 静默横向击穿到 Proof-of-Closure 断链（`EXPLOITABLE → CLOSED`）**
   * 场景：公网暴露的订单接口存在未鉴权 SQLi/SSRF Sink；WAF 存在规则盲区/解析器差异；容器未覆写特权基线且 EDR 处于仅观察模式（`detect_only`）；实例绑定高权 IAM Role 可读核心库 `CROWN_JEWEL`。
   * 预期：P1 检出高爆炸半径 + EDR 静默 `BYPASSED` → P2 检出基线缺口 → P3 双容器沙箱实证 `waf_blocked=False, sink_triggered=True` → 链状态 `EXPLOITABLE` → 生成按成本排序的修复补丁 → 在沙箱加载最低成本补丁重放同一 PoC 证明 `waf_blocked=True, sink_triggered=False` → 状态变为 `CLOSED` 并附完整证据。
2. **Case 2 — P1 早剪枝省算力（`MITIGATED`，沙箱调用次数 = 0）**
   * 场景：SAST 报出内部代码缺陷，但运行环境具备强阻断模式 EDR + 零横向/无敏感资产可达路径。
   * 预期：引擎在 P1 阶段确认断链（`MITIGATED`），不触发 P3 全栈沙箱重放。
3. **Case 3 — P3 WAF 沙箱实证误报降噪（`MITIGATED`）**
   * 场景：P1/P2 风险成立，进入 P3 验证，但前端 Coraza 拦截规则确定性阻断该漏洞利用载荷。
   * 预期：沙箱重放返回 `waf_blocked=True, sink_triggered=False` + 命中规则 ID 证据，链状态置为 `MITIGATED`（`broken_stage = WAF_BYPASS`）。
4. **Case 4 — 对抗性与安全护栏验证**
   * 包括：多路径 OR 语义不误消警、低置信度 LLM 推断边过滤、双工作空间 `project_id` 零串扰、入模前自动脱敏拦截明文密钥、以及无证据时禁止写回 `BLOCKED`/`BYPASSED`/`CLOSED`。

---

## 7. 非功能要求与安全红线

1. **只读采集**：所有外部采集器（云/K8s/WAF/主机/EDR）仅使用最小只读权限；禁止任何修改生产配置的写操作。
2. **凭证本地隔离**：云 AK/SK、API Token 严禁进入 `wallfacer.yaml`、Neo4j 节点属性、运行日志或 LLM 上下文；必须经 `Redactor` 脱敏后再送入模型。
3. **隔离沙箱零外网**：沙箱容器网络必须配置 `internal: true`，仅允许访问沙箱内 Mock IMDS / Canary 桩服务。
4. **预算与熔断**：Wallbreaker Agent 强制受 `AgentBudget`（步数、工具调用数、Token 上限）约束，防止死循环。

---

## 8. Phase 1 分里程碑研发排期

| 里程碑 | 核心交付物 | 验收方式 |
| :--- | :--- | :--- |
| **M0（本次）** | 文档基线（`PRD` / `ARCHITECTURE` / `TABLETOP_SIMULATION`）+ 核心领域模型与模块契约 + 可执行逻辑沙盘推演 | `unittest` 全通过（含沙盘 4 大场景） |
| **M1** | `WorkspaceManager` + `Neo4jGraphStore`（Docker Compose）+ 5 类离线快照采集器 | CLI 创建空间并导入靶场 5 类快照，Neo4j 查询验证多跳关系 |
| **M2** | `agentcore/` 轻量内核（脱敏/预算/证据守卫）+ LLM 辅助对齐 + Wallbreaker P1→P2→P3 推导引擎 + 首批云/WAF 在线只读连接器 | 跑通 P1 早剪枝、多路径推导与低置信度过滤测试 |
| **M3** | 全栈双容器隔离沙箱（Coraza/ModSecurity + Target App + Canary）+ `closure/` 补丁排序与沙箱 Proof-of-Closure | 靶场 Case 1~3 全自动从 `EXPLOITABLE` 验证至 `CLOSED` |
| **M4** | 完整模块化 CLI + 本地 Web 工作台（`127.0.0.1`）+ 报告导出（MD/JSON/SARIF） | 通过工作台与 CLI 无头模式完整复现 Hero Benchmark |

---

## 9. 远期产品演进设想（v0.4+）

1. **受控在线按需只读补采（Online On-Demand Read-Only Probing）**：在 Agent 发现未知内网 upstream 或跨账号 IAM Role 时，经最小只读权限与 `Redactor` 脱敏增量拉取对应云/WAF/K8s 配置快照补全图谱。
2. **Coding-Agent-First 零手工填表调度体验**：支持外部 Coding Agent 通过 `wallfacer discover` + `wallfacer gaps` + 零依赖 `wallfacer mcp` + 内置 `SKILL.md` 全自动完成资产发现、缺口追问、路径推演、沙箱验证与代码/配置修复闭环，避免大量人工前置配置操作。
