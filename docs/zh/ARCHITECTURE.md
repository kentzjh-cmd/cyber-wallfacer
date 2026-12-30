# Cyber Wallfacer（面壁者）架构设计文档

> **架构基线**：v0.13+——多层上下文与开放标准入图漏斗版（对接 [PRD.md](PRD.md)、[INPUT_SPEC.md](INPUT_SPEC.md) 与 [AGENTS.md](../../AGENTS.md)）
> **代码基线**：`v0.13+`（`N1–N7` 已交付，`N8` 进行中；含 M15 状态化验证、M16-A 证据分级、N5 持久化融合、N6 贪心前沿与 N7 开放标准入图漏斗）。
> **配套文档**：[PRD](PRD.md) · [输入契约](INPUT_SPEC.md) · [沙箱计划](SANDBOX_PLAN.md) · [迭代计划](ITERATION_PLAN.md) · [实时任务看板](TASKS.md) · [已交付里程碑](DELIVERED_MILESTONES.md) · [技术债登记](TECHDEBT.md) · [N7 实弹报告](N7_LIVEFIRE_REPORT.md) · [Gogs 靶场报告](GOGS_LAB_REPORT.md)

本文中 **[已实现]** 表示该行为已存在于 `main`（`N1–N7` 已交付）；**[目标]** 表示后续阶段的剩余设计契约（如 `N8` 效率与合成工作；见 [PRD.md](PRD.md) §6 与 §9）。目标契约不得被当作已实现行为引用。

---

## 1. 设计目标、不变量与范围

Cyber Wallfacer 站在完全知情的防御方 / 蓝队视角。它的目标是**组合多层防御上下文**——代码与路由、云与网络拓扑、身份/IAM、主机/容器基线、EDR 与 WAF——汇入一张按项目隔离的图，再用证据推理风险与闭合。

### 1.1 不可妥协的不变量

1. **蓝队上下文，而非黑盒探测。** 系统先基于已声明的防御上下文进行推理；主动重放只发生在隔离沙箱或明确声明的授权靶场目标中。
2. **生产采集只读。** 采集器只做只读读取，必要时加一次登录握手。唯一允许修改控制平面的模块是 lab/waf.py，且范围限于项目自己声明的防护应用。
3. **无证据不下结论。** `enforce_verdict_evidence` 与 `AttackChain.mark_closed` 是代码路径上的硬门控。gate verdict、`EXPLOITABLE` 与 `CLOSED` 状态都需要可验证证据。
4. **确定性核心、零三方运行时依赖。** 确定性路径（同步、对齐、P1→P3 推演、本地验证、闭合规划、20/20 评测）在零 LLM 调用、纯 stdlib 下运行。LLM 与 Neo4j 驱动是可选适配器。
5. **项目隔离。** 所有图读写、runs、exploration 谱系与 receipt 都按 `project_id` 隔离。
6. **冻结边界。** Neo4j 增量开发冻结；stdlib `SecurityGraph` 为一等路径。`collectors/` 下的单品类/单语言硬编码正则解析器扩张冻结（现有解析器保留为零 token 预热层；新栈覆盖统一走 Agent 检视 + 锚定 MCP 注图）。L2 `compose-lite` 执行器保持冻结；不新增靶场模板；Phase 0 沿用 Semgrep OSS 规则集；防御性 worker 不包含攻击性二进制。

### 1.2 层优先的定位约束

产品的重心是**多层的组合**，而不是代码层。因此架构必须保持以下对等承诺：任意一层都可以贡献风险信号（提出问题），其余层贡献可达性、前置条件、控制有效性、影响或运行时证据（回答问题）。信号优先的默认推演（`deduce_all_signals()`，已于 N1-1b 交付）现允许任意层作为攻击链锚点，而不再局限于 `CODE_SINK`。

---

## 2. 系统总览

```mermaid
flowchart TD
    UI["交互面：CLI / MCP stdio（10 个正交工具）/ SARIF / OpenVEX"] --> SVC["共享服务层（service/: pipeline, onboarding, gaps, impact_router）"]
    SVC --> WS["Workspace（workspace/: manifest、.env.local、sources/、runs/）"]
    WS --> COL["只读采集器"]
    COL --> C1["code / 路由 / SARIF / AST"]
    COL --> C2["cloud / IaC / IAM / K8s / CI"]
    COL --> C3["主机与容器基线"]
    COL --> C4["EDR 快照与告警"]
    COL --> C5["WAF 策略与 SecRule"]
    C1 --> SNAP["sources/<layer>/ 快照"]
    C2 --> SNAP
    C3 --> SNAP
    C4 --> SNAP
    C5 --> SNAP
    SNAP --> GRAPH["GraphStore（内存 SecurityGraph / 可选 Neo4j）"]
    ALIGN["确定性对齐器 + 可选 ConfigReconAgent"] --> GRAPH
    GRAPH --> SIG["风险信号与上下文编译（默认信号优先）"]
    SIG --> DED["Wallbreaker 推演：P1 -> P2 -> P3"]
    DED --> VER["分层沙箱验证 + receipt"]
    VER --> CLOSE["闭合规划：Choke Point + 修复"]
    CLOSE --> GRAPH
    DED --> OUT["链、缺口、报告、SARIF、runs/<run_id>/"]
    VER --> OUT
    CLOSE --> OUT
```

| 子系统 | 职责 | 主要模块 |
| --- | --- | --- |
| `workspace/` | Manifest 校验、密钥隔离、发现、源同步、脱敏 runs 产物包 | `manager.py`、`schema.py`、`runs.py`、`discovery.py` |
| `collectors/` | 把在线/离线产物归一化为节点与边；不做推演 | registry + 各层采集器 + `standards/`（`sarif`、`cyclonedx`、`ocsf`、`iac_ir`、`gateway_ir`）+ `_io.py` + `live/` 只读适配器 |
| `graph/` | 持久化、对齐、属性归属、exploration 谱系 | `__init__.py`、`aligner.py`、`attributes.py`、`exploration.py`、`neo4j_store.py` |
| `guardrails/` | 纯一层路径约束、脱敏、框定、分层锚定、层新鲜度与认识论校验 | `confinement.py`、`redactor.py`、`framing.py`、`layered_anchors.py`、`layer_freshness.py`、`epistemic.py`、`finding_confidence.py`、`workspace_map.py` |
| `deduction/` | 上下文编译、P1→P3 门控推演、贪心前沿、代码审计、CVE 验证 | `engine*.py`、`policies.py`、`frontier.py`、`agent_engine.py`、`context_compiler.py`、`code_audit.py`、`cve_verifier.py` |
| `sandbox/` | 分层验证、实战探针、状态化会话、异步调度器、receipt、运行时 CVE 检查 | `factory.py`、`live*.py`、`http_session.py`、`probe_dispatcher.py`、`receipt.py`、`local.py`、`twin/`、`runtime_cve.py` |
| `closure/` | 最小成本修复排序、Choke Point、闭合证明 | `planner.py`、`brief.py`、`stateful.py`、`composed.py` |
| `agentcore/` | Harness、预算、工具组合、LLM 池、会话工具 | `harness.py`、`__init__.py`、`tools.py`、`code_tools.py`、`code_write_tools.py`、`probe_tools.py`、`llm.py` |
| `service/` | CLI/MCP 共享工作流与增量路由 | `pipeline.py`、`impact_router.py`、`onboarding.py`、`gaps.py`、`diff_gate.py`、`anchoring_policy.py` |
| `cli/` | 轻量交互面与 stdio MCP 服务 | `cli/app.py`、`cli/mcp/`（10 个标准正交工具）、`cli/render.py`、`cli/sarif.py`、`cli/openvex.py`、`cli/commands/export.py` |
| `playbooks/` | 机器校验防御剧本与随包技能契约 | `playbooks/contracts.py`、`playbooks/agent_playbooks.py`、`playbooks/SKILL.md` |

---

## 3. 多层数据模型与采集接入

### 3.1 层、节点与关系

Workspace 声明**五类数据源**——`code`、`cloud`、`baseline`、`edr`、`waf`——而领域模型提供**六个控制平面**（[models/](../../src/wallfacer/models/__init__.py)）：

- `ControlLayer`：`code`、`waf`、`host`、`edr`、`cloud`、`identity`。
- `NodeType`（17 种）：`CODE_ENDPOINT`、`CODE_SINK`、`RUNTIME_OBSERVATION`、`AUTH_MIDDLEWARE`、`INGRESS_ROUTE`、`NETWORK_ENTRY`、`VULNERABILITY`、`HOST`、`CONTAINER`、`BASELINE_CONTROL`、`EDR_AGENT`、`EDR_POLICY`、`CLOUD_RESOURCE`、`IAM_ROLE`、`WAF_POLICY`、`WAF_RULE`、`CROWN_JEWEL`。
- `RelationType`（16 种）：`EXPOSES`、`CALLS`、`GUARDED_BY_AUTH`、`DEPLOYED_ON`、`PROTECTED_BY`、`ALLOWS_TRAFFIC`、`EXPOSED_TO`、`ASSUMES_ROLE`、`CAN_ASSUME_ROLE`、`CAN_ACCESS`、`HAS_VULNERABILITY`、`HAS_RULE`、`HAS_BASELINE`、`MONITORED_BY`、`DETECTED_BY`、`OBSERVED_AS`。

典型跨层链：

- **入口 / P3**：`NETWORK_ENTRY -[ALLOWS_TRAFFIC]-> INGRESS_ROUTE -[PROTECTED_BY]-> WAF_POLICY -[HAS_RULE]-> WAF_RULE`；`INGRESS_ROUTE -[EXPOSES]-> CODE_ENDPOINT -[GUARDED_BY_AUTH]-> AUTH_MIDDLEWARE`；`CODE_ENDPOINT -[CALLS]-> CODE_SINK`。
- **主机 / P2**：`CODE_ENDPOINT -[DEPLOYED_ON]-> CONTAINER -[DEPLOYED_ON]-> HOST -[HAS_BASELINE]-> BASELINE_CONTROL`。
- **EDR / P1**：`HOST|CONTAINER -[MONITORED_BY]-> EDR_AGENT -[DETECTED_BY]-> EDR_POLICY`。
- **身份 / P1**：`CONTAINER|HOST -[ASSUMES_ROLE]-> IAM_ROLE -[CAN_ACCESS]-> CLOUD_RESOURCE|CROWN_JEWEL`；角色到角色的 `CAN_ASSUME_ROLE` 标记身份切换。
- **证据**：`RUNTIME_OBSERVATION -[OBSERVED_AS]-> CODE_SINK`（机器验证锚定，M16-A）。

节点属性按层归属解析（[attributes.py](../../src/wallfacer/graph/attributes.py)）；节点级证据在多个写入方之间累积。

### 3.2 工作区与密钥隔离

`workspace/schema.py` 用零依赖 schema 解析器校验 `wallfacer.yaml`：sources、deployment bindings、Crown Jewel、可选 `disabled_layers` 与 LLM providers。只接受密钥**名称**；纯文本凭证会被拒绝。密钥值位于 `.env.local`（git 忽略、建议 `0600`），workspace 路径约束让 agent 无法读取 `.env*`。`workspace/manager.py` 负责生命周期与源同步；`workspace/runs.py` 写入脱敏产物包：

- `summary.json`、`chains.json`、`audit_log.json`、`report.md`、`report.sarif.json`；
- `exploration.jsonl`（仅追加谱系）、`receipts/` 下的 receipt，以及用于实时进度的 `progress.json`。

### 3.3 采集器与注册表

[registry.py](../../src/wallfacer/collectors/registry.py) 按 `(layer, provider)` 路由，并以 `(layer, "*")` 兜底：

| 层 | Provider / 采集器 | 模式 **[已实现]** |
| --- | --- | --- |
| Code | `CodeCollector` + Python AST、SARIF、TS/Express、Go（`net/http`、Gin、Echo、Chi、Macaron）、Java Spring extractor | 本地仓库扫描；离线 SARIF 导入 |
| Cloud / IaC | `CloudCollector`（归一化云、Terraform、K8s RBAC/NetworkPolicy/Ingress、AWS IAM 角色/策略、CI runner 快照）、`NginxProxyCollector`；在线只读 `collectors/live/k8s.py`（K8s API）与 `collectors/live/aws_iam.py`（AWS IAM） | 离线快照与 git 本地配置；只读的 K8s API `get`/`list` 与 AWS IAM `List*`/`Get*` 拉取 |
| Host / baseline | `BaselineCollector`（Trivy、Defender、Qualys JSON） | 离线报告导入；产物身份归一化为声明的负载 |
| EDR | `EdrCollector`；只读在线 `collectors/live/wazuh.py` | 离线快照与只读 Wazuh manager 查询 |
| WAF | `WafCollector`（Coraza/ModSecurity/CRS、SafeLine）；只读在线 `collectors/live/safeline.py` | 离线规则导出与只读 SafeLine CE 同步 |

采集保真度是一等架构关切：图拓扑错误会一对一传导到链路径与门控判定。离线真实产品基线（`scripts/run_real_product_baseline.py` 驱动 `benchmarks/real/fixtures.json`，覆盖 `examples/dolibarr-benchmark`、`examples/java-lab`、`examples/juice-shop-lab` 与 `examples/k8s-iam-ci-lab`）作为现行 CI 端到端保真门禁。历史 Gogs 缺陷 D1–D4——Macaron 路由组前缀丢失、端点 id 冲突、Trivy 临时目录产物身份、Go handler 内鉴权守卫——已在 `9443d76` 修复，归档复验记录于 [GOGS_LAB_REPORT.md](GOGS_LAB_REPORT.md)（其旧版 `examples/gogs-lab/` 目录已于 PR #120 归档移除）。

**[已实现——N7 开放标准适配器与插件入口]** `src/wallfacer/collectors/standards/` 下包含 5 个开放标准适配器——`sarif.py`（SARIF 2.1.0）、`cyclonedx.py`（CycloneDX SBOM/VEX）、`ocsf.py`（OCSF 发现/事件）、`iac_ir.py`（IaC IR）与 `gateway_ir.py`（网关/代理 IR）——统一通过共享受限 I/O（`collectors/_io.py`）摄入厂商中立导出物。外部只读采集器可通过 `wallfacer.collectors` Python 入口点注册（参考插件 `examples/plugins/sample-offline-adapter/`）。

**[已实现——N4-1]** [collectors/live/k8s.py](../../src/wallfacer/collectors/live/k8s.py)（`K8sApiClient`、`K8sSnapshotExporter`）对 Kubernetes API server **仅发 GET**（列 namespaces、deployments、pods、service accounts、RBAC roles/bindings、NetworkPolicies、Ingresses），写出一个 JSON 的 Kubernetes 对象列表；bearer token 从 `options.token_env`（默认 `K8S_TOKEN`）指定的环境变量读取，永不落盘。[collectors/live/aws_iam.py](../../src/wallfacer/collectors/live/aws_iam.py)（`AwsIamApiClient`、`AwsIamSnapshotExporter`）只允许 `Get*`/`List*`/`Describe*` 动词，凭证以环境变量名引用，签名器可注入。两种快照都由同一个 `CloudCollector` 消费，因此在线与离线产出完全一致的图节点；registry 的 `k8s` 与 `aws-iam` provider 声明 `online_readonly`，`wallfacer source pull` 会分发它们。由 [tests/test_n4_live_connectors.py](../../tests/test_n4_live_connectors.py)（离线 mock）覆盖。

### 3.4 对齐与来源

[aligner.py](../../src/wallfacer/graph/aligner.py) 是由九条确定性规则组成的表，基于规范连接键（`service`、`host`、`image`、`network_scope`、`private_ips`、`upstream_targets`、`cluster`、`namespace`）。每条边携带 `origin`（`deterministic`、`llm_inferred`、`manual_override`）、`[0.0, 1.0]` 内的 `confidence` 与序列化的 `evidence_json`。默认对齐阈值为 `0.75`。用户可以声明 `deployment_bindings`（持久化为 `manual_override`）、启用 `ConfigReconAgent` 生成 `llm_inferred` 边，或在 Web 工作台覆盖边。跨账号/VPC 的连接要求 `network_scope` 一致，避免把不同网络内的私网 IP 误合并。

**[已实现]** `SecurityNode` 不携带采集时间戳，因此图没有"每一层是何时被观测到的"这一按层概念。时间元数据只存在于各个证据载荷内部（例如查询窗口中使用的 Wazuh `@timestamp`），run/resume 指纹（[exploration.py](../../src/wallfacer/graph/exploration.py)）是 run 级的。

**[已实现——N4-0]** [guardrails/layer_freshness.py](../../src/wallfacer/guardrails/layer_freshness.py) 实现了按层新鲜度契约（`wallfacer.layer_freshness.v1`）：`LayerSnapshot` / `collect_layer_snapshots()` / `evaluate_layer_freshness()` 读取由 `sync_sources()` 打上的 `collected_at` 与 `collection_mode`（`online_readonly` vs `offline_snapshot`），来源也可以自行声明 `options.collected_at`。当各层时间戳的跨度超过 `verification.options.freshness.max_time_drift_seconds`（默认 3600）时，运行报告**跨层时间漂移缺口**（`analyze_workspace_gaps()` 中的 `gap-cross-layer-time-drift`，同时返回 `layer_freshness` 报告）。`degrade_gates_on_skewed_layers()` 把偏斜层上的 `effective` 门控声称降级为 `configured`，使其不再能剪枝、缓解或闭合；`PruningDecision.layers`/`layer_timestamps` + `invalidate_stale_pruning_decisions(layer_timestamps=…)` 只失效时间真的移动了的层上的决策。由 [tests/test_n4_layer_freshness.py](../../tests/test_n4_layer_freshness.py) 覆盖。

**[目标——N4]——按层新鲜度。** 排期在 N4 作为在线云/K8s 连接器（N4-1）的前置条件，因为只有在线层与离线层混跑时时间偏斜才会成为实际痛点（N1–N3 基于同批次离线快照与 run 级指纹运行）。每个来源记录快照时间戳与其采集模式（离线快照还是在线只读拉取）。由不同时间采集的层拼装出的图是显式时间偏斜的图。当各层时间戳的跨度超过可配置阈值时，运行发出**跨层时间漂移缺口**，跨越偏斜层的结论随之降级：控制层与可达性层采集时间落在阈值之外的路径上，门控不得报告为 `effective`，建立在该路径上的剪枝决策随之失效。剪枝失效（§5.7）以按层时间戳为键，使重新采集某一层只失效依赖它的结论。

---

## 4. 多层上下文与风险信号

### 4.1 各层的上下文角色 **[目标模型]**

每一层可以同时扮演四种角色：

| 角色 | 含义 | 典型例子 |
| --- | --- | --- |
| **风险信号** | 提出值得推演的问题 | 公网 `NETWORK_ENTRY`、通配 `IAM_ROLE`、特权容器、可达 CVE、`detect_only` EDR 策略、`detection_only` WAF 策略、路由缺失鉴权、`CODE_SINK` |
| **控制上下文** | 对适用的原语收窄或否决路径 | WAF 规则、鉴权中间件、基线加固、EDR 阻断 + 检测覆盖、SG/NetworkPolicy、IAM 边界 |
| **影响目标** | 定义攻击者获得什么 | `CROWN_JEWEL`、`CLOUD_RESOURCE`、特权 `IAM_ROLE`、主机/容器 |
| **观测证据** | 在运行时确认或反驳 | `RUNTIME_OBSERVATION`、告警窗口、`HttpReceipt`、探针记录 |

**[已实现]** 各层目前主要是代码 sink 链的*控制上下文*与*影响*。**[目标]** 任意层还必须能充当*风险信号*锚点，这样没有代码层的 Workspace 也能产出排序链。

### 4.2 RiskSignal 契约 **[目标]**

一个位于图之上的显式信号投影：

```text
RiskSignal {
  signal_id, layer, subject_node_id,
  condition / control_gap,          # 什么出错或缺失
  produced_by: collector/provider,
  preconditions: [node/attribute predicates],
  evidence: [Evidence],
  confidence, scope                 # 环境 / 可达性边界
}
```

需要从现有层数据投影的信号族：

| 层 | 信号示例 |
| --- | --- |
| Cloud / network | 公网 `NETWORK_ENTRY`、开放 ingress、`0.0.0.0/0` 安全组、暴露路由 |
| Identity | 无 external-id/MFA 条件的开放信任（明确姿态缺陷信号）；管理员/通配 `IAM_ROLE` 与 cluster-admin RBAC（走廊高价值/爆炸半径上下文，不判断是否符合业务诉求） |
| Baseline | 特权运行时、可写 rootfs、开放出站、加固控制失败、可达 HIGH/CRITICAL CVE |
| EDR | 策略 `detect_only`/禁用、agent 离线、适用原语检测缺口 |
| WAF | 策略 `detection_only`、未保护路径、sink 类别规则缺口 |
| Code / auth | 缺失鉴权中间件、注入/逻辑 sink、auth-bypass/IDOR 候选、弱路由暴露 |

### 4.3 锚点：当前与目标

**[已实现——N1-1a]** `AnchorRole`（`terminal_high_value`、`exposure_defect`、`control_context_modifier`）由 `resolve_anchor_role()` 显式解析（[engine.py](../../src/wallfacer/deduction/engine.py)）；未识别节点类型返回 `None`，不再回退为 `code_sink`，控制上下文修饰器绝不发起链。`deduce_exposure_corridors()` 从终局/高价值目标反向枚举路径并形成 `ExposureCorridor` 对象；`deduce_from_crown_jewels()` 仅当走廊包含暴露/缺陷原语（活跃 `CODE_SINK`、`VULNERABILITY`、公网 `NETWORK_ENTRY`/`INGRESS_ROUTE`、特权运行时或明确 IAM 姿态缺陷）时才实例化 `AttackChain`；无缺陷走廊保持为走廊。`AnchorMode` 有六个值——`code_sink`、`exposure`、`workload`、`identity`、`crown_jewel`、`assume_breach`——另加以 `VULNERABILITY` 为锚点的 CVE 链（暴露/缺陷锚点使用显式 `exposure` 模式）。`PipelineService.deduce()` 默认调用 `deduce_all_sinks()`；`--target`、`--assume-breach`、`--include-crown-jewels`、`--include-cves` 均为显式开启（[pipeline.py](../../src/wallfacer/service/pipeline.py)）。

**[已实现——N1-1b]** 暴露、身份、基线、CVE、EDR 姿态、WAF 姿态与鉴权缺口的显式信号锚点由 [signals.py](../../src/wallfacer/deduction/signals.py) 的 `enumerate_risk_signals()` 投影为 `RiskSignal`，按 `dedupe_key` 去重，按到高价值目标的可达性与影响等级排序，并以按层 `DEFAULT_SIGNAL_CAPS` 作为体积保护手段限量。`deduce_all_signals()` 为默认流水线路径（`PipelineService.deduce(detect_mode=None)`），同时保留 `detect_mode="sinks"` 与 `deduce_all_sinks()`；`unconsumed_signal_summary()` 在 `gaps` 输出中报告。`wallfacer-core-eval-v1` 的零回归契约保持不变（评测脚本仍显式调用 `deduce_all_sinks()`）。

**[目标]——锚点角色与走廊-攻击链合流。** 决定锚点行为的不是节点类型，而是**锚点角色**——它决定产出的是**潜在暴露走廊**还是**攻击链**（PRD §6.1）：

| 锚点角色 | 成员 | 产出语义 |
| --- | --- | --- |
| 终局 / 高价值 | `CROWN_JEWEL`、特权 `IAM_ROLE`/RBAC 主体、核心工作负载或数据存储 | 逆向推演默认的一等主干：从目标出发反向追踪到入口，形成**潜在暴露走廊（Potential Exposure Corridor）**（Assume Breach / 爆炸半径上下文）。因系统无法判断 IAM 配置是否符合业务诉求，无缺陷走廊不成为 `EXPLOITABLE` `AttackChain`，也不参与 Choke Point 权重 |
| 暴露 / 缺陷 | `CODE_SINK`、可达 `VULNERABILITY`、缺失鉴权、明确信任通配姿态缺陷 | 与走廊合流（因 `CODE_SINK` 与 `VULNERABILITY` 是挂在端点/工作负载上的出边叶子节点，而非走廊中间跳），实例化为通往终局锚点或已建模影响的 `AttackChain` |
| 控制上下文修饰器 | `WAF_POLICY` `detection_only`、`EDR_POLICY` `detect_only`/离线、`BASELINE_CONTROL` 缺口 | 绝不作为链的起点；只修饰已经到达终局锚点的路径的风险 |

排序由到高价值目标的可达性与影响等级驱动；按层限量是该排序之上的体积保护手段，而不是主排序依据。

四条后果由测试断言，而不是留给评审（N1-1a 零 token 测试见 [tests/test_n1_anchor_roles.py](../../tests/test_n1_anchor_roles.py)）：

1. **[已实现——N1-1a]** 未识别的锚点节点类型绝不静默回退为 `code_sink`；
2. **[目标——N1-3]** 没有反向路径的锚点绝不能被实例化为单节点链——当前的 `backward_paths = [[anchor_node_id]]` 回退（[engine.py](../../src/wallfacer/deduction/engine.py)）制造了图中并不存在的路径，必须改为 `reachability = no_route` 加覆盖缺口；
3. **[已实现——N1-1a]** 暴露类或控制类锚点绝不被排除在喂给 Choke Point 排序的可控节点集合之外（[closure/planner.py](../../src/wallfacer/closure/planner.py) 现解析节点类型，并保持 `NETWORK_ENTRY`/`INGRESS_ROUTE`/`WAF_POLICY`/`EDR_POLICY`/`BASELINE_CONTROL`/`IAM_ROLE` 锚点可控）；
4. **[已实现——N1-1a]** 控制缺口信号绝不单独成链，不含缺陷原语的纯拓扑走廊保持为潜在暴露走廊而非 `EXPLOITABLE` `AttackChain`。

**[已实现——N1-1a] / [目标——N1-1b]——Crown Jewel 作为一等输入。** `assess_impact`（[engine_impact.py](../../src/wallfacer/deduction/engine_impact.py)）现对高价值目标分级（Crown Jewel、`sensitivity`/`high_value` 属性、云资源、特权 IAM 角色与特权运行时），而不是二值检查 `CROWN_JEWEL`；`discover_workspace`（[discovery.py](../../src/wallfacer/workspace/discovery.py)）从显式云快照元数据提出 `crown_jewel_candidates` 供人工确认，但不自动声明。让从已声明高价值目标出发的逆向推演取代 `--include-crown-jewels` 成为默认路径，仍属于 N1-1b 目标。

### 4.4 带类型的攻击转移

**[已实现]** 从失守节点出发的正向遍历排除非横向关系（`MONITORED_BY`、`DETECTED_BY`、`HAS_BASELINE`、`PROTECTED_BY`、`HAS_RULE`、`GUARDED_BY_AUTH`，见 [engine_paths.py](../../src/wallfacer/deduction/engine_paths.py)），而反向路径搜索与爆炸半径 BFS 使用更宽的图遍历（见 §9 已知限制）。

**[目标]** 定义显式的按关系类型攻击转移允许表（含方向与前置条件），并让反向、正向与爆炸半径遍历对称使用；按可行性/代价对路径排序，而非无权 DFS。

**[目标]** 喂给 Choke Point 排序（§6.6）的可控节点候选集合只来自带类型的攻击转移路径。只能通过过近似爆炸半径到达的节点，绝不能被计为切断了一条链。

---

## 5. 攻击链推演

### 5.1 链表示

**[已实现]** `AttackChain`（[models/](../../src/wallfacer/models/__init__.py)）包含 `chain_id`、`target_node_id`、`anchor_node_id`、`anchor_mode`、`path_node_ids`、`gates`、`blast_radius_node_ids`、`crown_jewel_ids`、`impact_level`、`exploit_hypothesis`（单个 `vuln_type`、`vector`、`entry_point`、`minimal_payload`、`expected_indicator`）、`verification_level`、`remediations` 与闭合证据。没有攻击者状态字段。

**[已实现——N3-2]** `CapabilityKind`（`credential`/`token`/`execution`/`identity`/`file_write`）与 `ChainStep`（[models/](../../src/wallfacer/models/__init__.py)）建模有序步骤：`step_id`、`node_id`、`stage`、`primitive`、`precondition`、`controls`、`postcondition`、`capability_delta`。[deduction/chain_steps.py](../../src/wallfacer/deduction/chain_steps.py) 由链路径 + 门控确定性派生步骤（`derive_chain_steps()`），推演引擎为每条链挂接（`AttackChain.steps`，增量式），`step_capability_handoff()` 汇总能力交接。`AttackChain.steps` 默认空列表，序列化器只在有步骤时输出 `steps`，因此无步骤的旧链仍可加载与渲染。

**[目标]** 将每条链建模为有序步骤：

```text
ChainStep {
  precondition   # 攻击者能力 / 图状态
  primitive      # PrimitiveType + 利用向量
  controls       # 适用门控，带 configured/effective/verified 状态
  postcondition  # 能力增量：凭证、token、执行、身份、写入
  evidence       # 代码/配置/API/运行时锚点与 receipt
}
```

**[已实现——N4-3]** [deduction/composition.py](../../src/wallfacer/deduction/composition.py) 通过能力传递组合链（`compose_chains()`，schema `wallfacer.chain_composition.v1`）：`step_capability_handoff()` 报出未满足前置条件的链是*后缀*，任何产出该能力且可达的链都是*前缀*。每条边产出一个 `ChainComposition`，携带合并后的路径、门控与重新编号的步骤（`ChainStep.composed_from` 记录来源链与步骤）、收集到的 receipt 与交接能力。被阻断或 `no_route` 的链永不交接能力；组合不修改输入，无交接时返回空。[closure/composed.py](../../src/wallfacer/closure/composed.py) 的 `evaluate_composed_closure()` 只有在每个组合步骤都被阻断且良性对照仍通过时才判定闭合（部分阻断报 `composition_partially_blocked`）；`build_decision_report()` 以 `composed_chains` 呈现组合；引擎与 pipeline 以增量方式暴露 `compose_multi_vulnerability_chains()` / `compose_chains()`（`tests/test_n4_composition.py`）。

这是支持组合式多漏洞级联（例如信息泄露 → 凭证 → 特权操作）的基础，也让 M15 状态化会话 receipt 提供后置条件。

### 5.2 正交控制点与评估顺序

六个正交控制点：Web 入口/路由、WAF 边缘、代码侧逻辑/注入、主机/容器基线（CVE 产生者 + 加固控制）、EDR 运行时阻断/检测，以及云配置拆分为安全组/NetworkPolicy 网络控制与 IAM/RBAC 身份分支。**P1 → P2 → P3 是计算调度顺序，不是必须串行的攻击路径。** `PrimitiveType`（`code_exec`、`data_query`、`identity_abuse`、`network_pivot`、`supply_chain`）驱动门控适用性矩阵，使纯应用/数据/身份滥用不会被主机、EDR 或 WAF 控制错误缓解（[policies.py](../../src/wallfacer/deduction/policies.py)、[engine_gates.py](../../src/wallfacer/deduction/engine_gates.py)）。

### 5.3 门控语义与认识论状态

**[已实现]** `ControlGate` 字段：`gate_id`、`layer`、`stage`、`node_id`、`description`、`verdict`（`blocked` / `bypassed` / `partial` / `unknown`）、`evidences`、`priority`、`verification_level`（`static_analysis` / `llm_deduced` / `sandbox_confirmed`）、`confidence`、`applicability`（`applicable` / `blind`）、`detection_coverage`（`alerting` / `silent` / `unknown`）、`requires_all`。

当前评估的具体门控：

- **P1**：`gate-p1-lateral`（爆炸半径到达 Crown Jewel/高影响资源）、`gate-p1-edr`（按运行时限定范围的 EDR 姿态；盲区原语为 `bypassed` 且 applicability 为 `blind`）。
- **P2**：`gate-p2-persistence`（出站受限 + 只读 rootfs）、`gate-p2-priv-esc`（基线通过 + 非特权运行时）、`gate-p2-iam`（MFA + 最小权限 vs 过度授权角色）。
- **路径局部**：身份切换门控（`CAN_ASSUME_ROLE` / 角色到角色）、边级 `requires_all` 前置条件。
- **P3**：`gate-p3-auth`（中间件存在；`IDOR`/`AUTH_BYPASS` 为 `partial`）、`gate-p3-waf`（静态规则命中 = `partial`，缺失/非阻断 = `bypassed`，沙箱确认拦截 = `blocked`）、`gate-p3-perimeter`（暴露）。
- **Assume Breach**：`gate-p3-assumed-breach` 记录被假设的初始失守点。

**[目标]——三态门控契约**
- `configured`：姿态仅声明了控制（未经适用性/绕过/作用域验证）；绝不能单独剪枝链、报告 `MITIGATED` 或闭合。
- `effective`：确定性适用性与静态/规则绕过分析并记录 `scope` 后表明控制仍约束该路径原语；可剪枝低影响分支或为向后兼容映射为旧 `ChainStatus.MITIGATED`，但不得报告为 `verified`、`CLOSED` 或 `SANDBOX_CONFIRMED`。
- 认识论状态是**证据分级的，而不是字段断言的**：`effective` 判定必须携带支撑它的适用性/绕过分析证据条目。`enforce_verdict_evidence` 只检查判定是否带有*某些*证据，而不检查该证据是否达到所声称的认识论层级，因此裸的 `epistemic_state = "effective"` 字段会成为进入 `MITIGATED` 的新逃生口。
- `verified`：`compose`/`lab` 层级的沙箱/运行时经验证据（§6）。
- 每个 verdict 携带 `scope`（作用域内可达性边界）；"从观测点不可达"是覆盖/环境属性，而不是控制有效性。
- 只有 `verified` 可以驱动 `CLOSED`（同时保持良性对照通过）或经验确认的缓解（`SANDBOX_CONFIRMED`）。

这一加固是必要的，因为当前静态 `BLOCKED` 语义可能偏乐观（例如已有账号的攻击者面对鉴权中间件、EDR `block` 策略但无运行时覆盖，或靶场 loopback 网络被当作边界拦截）。

### 5.4 链状态：可达性与可利用性

**[已实现]** `ChainStatus`（`exploitable`、`mitigated`、`needs_sandbox_check`、`closed`）由 `refresh_status()` 推导：

1. `closed` 只在有闭合证据时保留；
2. 任意门控 `blocked` → `mitigated`；
3. 全部门控 `bypassed` → `exploitable`；
4. 否则 `needs_sandbox_check`。

当不存在反向路径时，引擎仍会实例化单节点链 `[anchor]`；报告会加注 `candidate: no route reaches the sink`，但状态仍独立计算。该回退制造了图中并不存在的攻击路径，因此在目标契约下是缺陷，而不仅仅是报告缺口。

**[目标]** 拆分为分别报告的两个维度：
- `reachability`：`unknown` | `no_route` | `reachable`；
- `exploitability`：`candidate` | `partial` | `confirmed` | `closed`。

`no_route` 链必须被排除在 Choke Point 风险权重与修复优先级之外，并作为覆盖缺口呈现。没有反向路径的锚点根本不应被实例化为单节点链。

### 5.5 阶段模型

**[已实现]** `KillChainStage` 共十三个取值：原有的八个（`objective_impact`、`lateral_movement`、`edr_evasion`、`persistence`、`privilege_escalation`、`initial_access`、`waf_bypass`、`perimeter_exposure`）加上 ATT&CK 对齐的攻击者推进阶段 `execution`、`credential_access`、`discovery`、`command_and_control` 与 `collection_exfiltration`（N4-2）。P1 覆盖 `objective_impact`、`lateral_movement`、`edr_evasion`、`collection_exfiltration`、`command_and_control`；P2 覆盖 `persistence`、`privilege_escalation`、`execution`、`credential_access`；P3 覆盖 `initial_access`、`waf_bypass`、`perimeter_exposure`、`discovery`。`ATTACK_STAGE_MAPPING` 为每个阶段给出 `tactic`、`technique_hints` 与可选的 `precondition`；`stage_attack_metadata()` 负责序列化（门控载荷上以 `stage_attack` 输出），`stage_precondition_satisfied(stage, available=…)` 在**不改变** P1→P2→P3 防御者调度顺序的前提下评估前置条件。旧阶段值仍原样加载。

### 5.6 多路径 OR 与纵深防御语义

通往锚点的每条反向路径都会成为独立的 `AttackChain`（多路径 OR），对应攻击者在入口路由之间的选择。在同一条路径上，控制是串联的：路径上某个有效阻断门控即缓解该路径。整体风险只有在**全部**候选路径都被缓解时才收敛。该模型只有在以下前提成立时才健全：(a) 门控 `blocked` 判定真正有效；(b) 路径枚举完备——这正是 §5.3 与 §4.4 的必要性所在。

### 5.7 剪枝与健全性

**[已实现]** P1 提前剪枝仅在 `impact_level == LOW` **且** EDR 适用并 `blocked` 时触发，返回单条剪枝链。`ImpactLevel` 与"没有 Crown Jewel"解耦（低影响意味着没有建模的 Crown Jewel/高影响资源/特权运行时），盲区原语永不剪枝。

**[目标]** 纯 `configured` 姿态不能单独剪枝；剪枝至少需要记录 `scope` 的 `effective` 门控（经验确认需要 `verified`），记录支撑剪枝的门控/证据/作用域，并在对齐或输入快照变化时失效。

### 5.8 推演模块与流程

- [engine.py](../../src/wallfacer/deduction/engine.py)：门面 `deduce_chains`、`deduce_all_sinks`、`deduce_component_cves`、`deduce_from_crown_jewels`、`assume_breach`。
- [engine_paths.py](../../src/wallfacer/deduction/engine_paths.py)：反向/正向路径遍历、路径边/控制节点、身份切换。
- [engine_impact.py](../../src/wallfacer/deduction/engine_impact.py)：爆炸半径、特权 IAM 检测、`ImpactLevel`。
- [engine_gates.py](../../src/wallfacer/deduction/engine_gates.py)：P1 EDR/横向、P2 非 sink 门控、边前置条件、身份切换门控。
- [engine_p3.py](../../src/wallfacer/deduction/engine_p3.py)：P3 鉴权、WAF、边界门控与 `ExploitHypothesis`。
- [policies.py](../../src/wallfacer/deduction/policies.py)：原语适用性矩阵、WAF 策略收集、EDR 姿态。
- [context_compiler.py](../../src/wallfacer/deduction/context_compiler.py)：面向 agent/探针的确定性 `VerificationContext` 编译。
- [agent_engine.py](../../src/wallfacer/deduction/agent_engine.py) + [frontier.py](../../src/wallfacer/deduction/frontier.py) + [sandbox/probe_dispatcher.py](../../src/wallfacer/sandbox/probe_dispatcher.py)：单 Agent Stage 3/4 推演、最小阻力贪心前沿与无状态异步探针调度（取代已移除的 `legacy/` 双 Agent 黑板）。
- [code_audit.py](../../src/wallfacer/deduction/code_audit.py)、[cve_verifier.py](../../src/wallfacer/deduction/cve_verifier.py)：有界代码审计与 CVE 可达性/运行时前置条件检查。

默认流程 **[已实现]**：同步 → 对齐 → `deduce_all_sinks` → 验证不确定门控 → 闭合。可选流程：显式 `--target` 锚点、`assume_breach`（从失守节点正向推演）、`deduce_from_crown_jewels`（无 sink 的配置/身份路径）、`--include-cves`（组件 CVE 链）。

---

## 6. 证据、验证与沙箱架构

### 6.1 证据契约与强制执行

`Evidence` 记录 `source`、`location`、`summary` 与来源指针。`enforce_verdict_evidence()` 拒绝没有证据的 `blocked`/`bypassed` verdict；`AttackChain.mark_closed()` 拒绝没有闭合证据的 `closed`。良性对照守卫阻止过宽的修复在破坏正常请求时闭合链；闭合要求攻击被中和且良性对照通过。

### 6.2 证据分级与分层锚定

**[已实现——M16-A]**
- `EvidenceGrade`：`observed` / `code_anchored` / `refuted`。
- 只有在 `verify_code_anchor` 校验逐字代码引用或内部读取状态（拒绝路径逃逸与非代码文件）之后，`NodeType.RUNTIME_OBSERVATION` + `RelationType.OBSERVED_AS` 才把运行时观测提升为代码锚定发现。
- `AnchorRuntimeObservationTool` / `RefuteRuntimeObservationTool`（MCP：`wallfacer_anchor_runtime_observation`、`wallfacer_refute_runtime_observation`）把观测链接到 `CODE_SINK` 节点与匹配的端点 `CALLS` 边。
- `compute_observation_anchoring_metrics()` 报告 `white_box_anchoring_rate` 与 `observations_by_grade`；`unanchored_runtime_observation` 作为缺口暴露在 render/SARIF/run summary 中。
- 仅含 receipt 的发现不再直接提升为 `CODE_SINK`；未锚定观测在锚定之前不进入推演、Choke Point 排序与 `CLOSED` 资格。

**[已实现——N3-1]** [guardrails/layered_anchors.py](../../src/wallfacer/guardrails/layered_anchors.py) 的 `AnchorLayer`（`code`/`config`/`cloud_k8s`/`runtime`）、`AnchorKind`（`code_quote`/`config_quote`/`cloud_receipt`/`runtime_window`）与 `verify_layered_anchor(s)` 机械校验按层分型锚点并输出 `wallfacer.layered_anchor.v1`（含每锚点 `fingerprint`）：`code_quote`/`config_quote` 校验受限文件行号区间 + 逐字引用 + 内容指纹，`cloud_receipt` 要求只读调用加摘要，`runtime_window` 要求有序 ISO-8601 时间戳；`layered_anchor_summary()` 按层/按类型汇总；MCP 工具 `wallfacer_verify_layered_anchor` 暴露该能力；`tests/test_n3_layered_anchors.py`。

**[已实现——N3-4]** [service/anchoring_policy.py](../../src/wallfacer/service/anchoring_policy.py) 把锚定率变成可配置策略门控（`wallfacer.anchoring_policy.v1`）：`min_anchoring_rate`（默认 `0.5`）、`layers` 与 `require_layered_anchor` 阈值读取自 `verification.options.anchoring_policy`；`analyze_workspace_gaps()` 报告 `anchoring_policy` 结果，并在阈值违规时产出 `gap-anchoring-<rule>` 缺口。

**[目标]** 把"已验证锚点"泛化为按层分型：代码引用（文件 + 行范围 + 内容指纹）、配置/策略引用（文件 + 哈希/行范围）、云/K8s 只读 API receipt、运行时观测窗口。保持代码锚定作为其中一种子类型，并为未锚定观测定义阈值/阻断策略（M16-B）。

### 6.3 Receipt 与逐字校验

[sandbox/receipt.py](../../src/wallfacer/sandbox/receipt.py) 实现内容寻址的 `HttpReceipt` 记录，保存在 `runs/<run_id>/receipts/`，在 `chains.json` 中保留 `raw_ref`，并对证据引用的响应逐字引用做机器校验。闭合重放优先使用记录的原始请求。

### 6.4 沙箱分层与结论强度

| 层级（`SandboxTier`） | 形态 | 成本 | 能证明 | 不能证明 |
| --- | --- | --- | --- | --- |
| **L0 `rule`** | 进程内确定性规则模拟（`LocalRuleSandbox`） | 零依赖 | 决策逻辑、覆盖层、状态机、证据流水线 | 真实 WAF 拦截、真实 sink 触发 |
| **L1 `twin`** | 进程内回环孪生目标 + 规则快照 WAF shim | 零依赖 | 探针合成/预检/上下文/编排与声明契约一致 | 同 L0（契约由人声明，而非对被测系统测量） |
| **L2 `compose`** | 真实 WAF + target + canary 容器（≤3，`internal` 网络） | 容器 | 真实拦截/sink/重写/canary 可达性 | 生产等价；**执行器已冻结** |
| **L3 `lab`** | 对全栈靶场（SafeLine CE、Wazuh、CRS、KVM/容器）运行 `LiveHttpSandbox` | 重，需人工 | 全栈集成与经验性重放 | — |

`SandboxTier.confirms_empirically` 仅对 `compose` 与 `lab` 为真；非经验层级禁止产出 `SANDBOX_CONFIRMED`。`resolve_sandbox_backend()` 将 `sandbox_backend`（`rule`/`live`/`downgraded`）归一化写入遥测与 `summary.json`。

验证需求覆盖（V1–V10）：真实 WAF 拦截与解析器差异（V1–V2）、sink 触发（V3）、路由重写/方法/鉴权/漂移（V4）、基线夹具 + 手动 Trivy（V5）、经 mock 控制平面的 EDR 静默 + 手动 Wazuh（V6）、canary 可达性（V7）、同层闭合证明（V8）、L0+L1 确定性评测（V9）、L1 探针合成/预检（V10）。详见 [SANDBOX_PLAN.md](SANDBOX_PLAN.md)。

### 6.5 实战靶场与状态化验证

实战靶场（`sandbox/live*.py`）对真实 WAF 入口与直连目标重放预定义/合成的非破坏性探针，提取 WAF 判定、规则 ID、receipt 与 EDR 告警窗口；`auth_session.py` 执行声明式多角色登录/刷新；`runtime_cve.py` 在声明的容器中执行非破坏性 P1–P3 CVE 检查。在线采集器保持只读；探针受 `probe_profile.py` 与 `probe_synthesis.py` 约束（安全方法、仅 canary、预算熔断）。

**[已实现——M15]** `sandbox/http_session.py` 提供 `SandboxHttpSession`：多步状态化 HTTP 工作流、按 `(session_id, auth_profile)` 的 cookie 隔离、主机/SSRF 约束、非破坏性守卫、脱敏、内容寻址 receipt 与 `SessionBudgetError`；`session_tools.py` 暴露 `sandbox_http_request`、`sandbox_session_reset`、`record_stateful_finding`、`replay_stateful_closure`（存在对应 MCP 工具）。每个引用的 `receipt_id` 与 `verbatim_quotes` 都会被机械校验；闭合同时要求攻击被中和且良性对照通过。

**[已实现——N3-3]** `derive_chain_steps()` 从节点的状态化会话 `receipt_ids` 属性填充 `ChainStep.receipt_ids`，因此 `record_stateful_finding` 产生的 sink 在到达它的步骤上携带 M15 receipt；`receipt_ids` 仅非空时序列化，run `summary.json` 携带 `step_receipt_ids`，CLI Markdown/文本报告渲染带绑定 receipt 的 Steps 表。run 产物保持向后兼容（无步骤的旧链仍可加载）。由 `tests/test_n3_step_receipts.py` 覆盖。

**[目标]** 把状态化会话 receipt 挂接到 `ChainStep` 后置条件，并自动回流到推演/锚定，而不是只通过 agent 驱动的 finding 调用使用。

### 6.6 闭合规划与证明

[closure/planner.py](../../src/wallfacer/closure/planner.py) 按成本/时间排序跨层修复方案（WAF 虚拟补丁、SG 收紧、代码补丁、IAM 最小权限、基线/EDR 加固），按加权切断风险/修复成本计算跨链 Choke Point，并对逻辑/IDOR 类跳过无效的 WAF 虚拟补丁。[closure/brief.py](../../src/wallfacer/closure/brief.py) 构建结构化修复简报，包含脱敏片段、攻击探针、良性对照探针与可入 PR 的证明块。闭合只在沙箱/声明靶场中执行；生产变更始终由操作者完成。

**[已实现——N3-5]** [closure/stateful.py](../../src/wallfacer/closure/stateful.py)（`evaluate_stateful_closure()`、`step_receipt_map()`，schema `wallfacer.stateful_closure.v1`）以步骤粒度评估多步链：闭合要求 M15 重放报告 `attack_blocked` 与 `control_passed`，且每个携带 receipt 的 `ChainStep` 都被中和；MCP `wallfacer_replay_stateful_closure` 接受可选 `chain_id` 并返回步骤级 `stateful_closure` 结果。新增零 token 套件（[benchmarks/eval/n3_stateful_closure_cases.json](../../benchmarks/eval/n3_stateful_closure_cases.json)、[tests/test_n3_stateful_closure.py](../../tests/test_n3_stateful_closure.py)）覆盖泄露 → 凭证 → 特权操作。

**[已实现]** `rank_choke_points` 是跨链贪心加权集合覆盖（`weighted_cut_risk / cost`，每轮挑选新增覆盖最大者）——而不是逐链排序。默认流水线会计算 Choke Point，[render.py](../../src/wallfacer/cli/render.py) 把它们打印在原始链列表之上。`plan_remediations` 已产出 `sg_tighten`、`iam_least_privilege`、`baseline_harden` 与 `edr_policy_harden`。良性对照验证在所有沙箱层级都是基于 HTTP 探针的（[live.py](../../src/wallfacer/sandbox/live.py)、[local.py](../../src/wallfacer/sandbox/local.py)、twin/sandbox.py），修复简报的 `regression_contract` 也是围绕 HTTP 重放写的。

**[目标]——Choke Point 健全性。** 当前排序与可信的"最小成本截断"结论之间存在三个正确性问题：

1. **候选集合污染。** `_collect_chain_choke_candidates` 同时从 `path_node_ids` **与** `blast_radius_node_ids` 收集节点，而 `find_blast_radius` 遍历所有边类型（§4.4、L5）。因此某个节点可能被计为切断了一条它实际无法打断的链，使 `cut_ratio` 与 `cumulative_cut_ratio` 偏乐观。候选集合必须只来自带类型的攻击转移路径。
2. **锚点角色排除。** 同一辅助函数在 `anchor_mode == CODE_SINK` 时把锚点节点加入不可控集合。叠加 `_infer_anchor_mode` 的回退（§4.3），`NETWORK_ENTRY` 或 `INGRESS_ROUTE` 这类暴露锚点会被归类为代码 sink 并从候选集合中剔除——恰好移除了首选截断点。
3. **类型级成本。** `_CHOKE_POINT_SPEC` 为每种节点类型分配静态成本，因此"给一个 WAF 策略加 N 条规则"与"收紧一个共享 IAM 角色"是在节点类型常量上比较，而不是在动作实例成本上比较。排序必须比较动作实例（规则条数、爆炸面、受影响工作负载）。Kubernetes `NetworkPolicy` 与 RBAC 绑定也需要自己的动作类型，而不是退化为通用网络收紧。

**[目标]——AND/OR 截断建模。** 集合覆盖假设出现在路径上的节点切断该路径。边级 `requires_all` 前置条件已经使某些截断成为有条件动作，带类型转移（§4.4）会引入更多，因此在截断依赖同时成立的条件之处，单点杠杆被过近似。跨层最小割 / 集合覆盖建模（AND/OR 语义）排在 `ChainStep` 前置/后置条件落地之后（N3-2），因为正是步骤模型说明了哪些条件必须被一并满足。

**[已实现——N3-6]** [closure/planner.py](../../src/wallfacer/closure/planner.py) 中的 `_action_instance_cost()` 取代了裸节点类型常量：基线仍为 `_CHOKE_POINT_SPEC`（经 `_ACTION_INSTANCE_BASE_COST` 映射），动作实例按 WAF 策略的 `rule_count`（封顶 +2.0）与选中全部 Pod 的 Kubernetes NetworkPolicy（`pod_selector_selects_all`，+1.0）叠加成本，使"边缘加 N 条规则"与"在共享控制处一刀截断"在可比成本上排序。Kubernetes `NetworkPolicy` / `RoleBinding` / `ClusterRoleBinding`（以及被绑定的 `Role` / `ClusterRole`）拥有自己的建议性动作类型——`k8s_network_policy_deny` 与 `k8s_rbac_least_privilege`——它们加入 `ADVISORY_ACTION_TYPES`，由 `_k8s_action_type()` 同时映射到 Choke Point 的 `recommended_action` 与 `plan_remediations()` 选项；`ChokePointRecommendation.advisory` 在 JSON/MCP/Web/决策报告/Markdown 中渲染。跨层集合覆盖遵守 `ChainStep` 前置条件：`_chain_step_cut_eligible()` 把位于未满足 AND 前置条件之后的节点（以及其后的所有步骤）移出候选集合，因为切断一个不可达步骤不是单点杠杆。由 [tests/test_n3_action_cost.py](../../tests/test_n3_action_cost.py) 覆盖；20/20 的 `wallfacer-core-eval-v1` 基线保持不变。

**[目标]——建议性截断与非 HTTP 闭合诚实性。** 跨层 Choke Point 截断定位于**建议性决策支持（Advisory）**，而非拍胸脯保证生产效果的自动化执行。由于良性对照验证仅支持 HTTP，非 HTTP 修复（`sg_tighten`、`iam_least_privilege`、`baseline_harden`、`edr_policy_harden` 及 K8s `NetworkPolicy`/RBAC 建议性动作）最多报告为 `effective`，并显式标注**建议性 / 在当前仅 HTTP 验证契约下不可闭合**——绝不能被静默呈现为有效果保证或可闭合选项。刻意不构建重型非 HTTP 离线策略模拟器。

**[已实现——N2-1]** `RemediationOption` 带有由 `ADVISORY_ACTION_TYPES`（`sg_tighten`、`iam_least_privilege`、`baseline_harden`、`edr_policy_harden`）推导出的 `advisory` / `closable` / `closure_note`。所有沙箱层级（rule/twin/live）都拒绝对建议性修复报告闭合，流式自动闭合循环从不为建议性选项排程，`select_remediation_option` 优先选择可闭合选项。`wallfacer onboard` / `run_guided_onboarding()` 在 JSON、Markdown、文本、runs 产物包与修复简报中呈现该标注。

---

## 7. Agent 内核、工具与编排

### 7.1 `agentcore` 护栏

`AgentHarness` 强制脱敏（`Redactor`）、token/探针预算（`AgentBudget`）、工具调用审计、workspace 路径约束、密钥文件过滤与证据引用校验（[confinement.py](../../src/wallfacer/guardrails/confinement.py)）。`llm.py` 提供零依赖 OpenAI 兼容客户端、脚本化 mock，以及带优先级故障转移、冷却与角色路由的 `ModelPool`。运行输出在持久化前脱敏。

### 7.2 工具与 MCP 界面

工具组：图查询、WAF 检查、沙箱重放/判定、代码导航/写入、配置 recon/对齐、exploration 轨迹查询与状态化会话工具。`wallfacer mcp`（[cli/mcp/](../../src/wallfacer/cli/mcp/__init__.py)）暴露 **10 个标准正交原语**并配备 `_state` 游标信封（`state_envelope.py`），取代历史平铺的 24/33 工具面（`cli/mcp_server.py` 仅作为轻量兼容垫片保留）：

1. **Orient & Workspace（定位与工作区）**：`wallfacer_workspace`（`discover` | `init` | `configure_source` | `readiness` | `status`）、`wallfacer_orient`（`review_queue` | `gaps` | `coverage`）。
2. **Inspect（检视）**：`wallfacer_graph_query`（`context` | `layer_signals` | `exposure_corridors` | `unconsumed_signals` | `priority_frontier`）。
3. **Assert / Refute & Verify（锚定断言、证伪与验证）**：`wallfacer_verify_anchor`（机械化 `LayeredAnchor` 校验）、`wallfacer_graph_write`（`assert_finding` | `assert_link` | `refute_item` | `record_stateful_finding` | `anchor_observation` | `refute_observation`）、`wallfacer_sandbox_http`（`request` | `diff` | `reset`）、`wallfacer_sandbox_probe`（`verify_gate` | `verify_cve_runtime` | `submit` | `poll` | `cancel`）。
4. **Converge & Close（收敛与闭环）**：`wallfacer_run_pipeline`、`wallfacer_plan_choke_points`、`wallfacer_closure`（`brief` | `close_chain` | `replay_stateful`）。

技能随包打包，通过 `wallfacer skill install --target agy|agents` 安装。

### 7.3 Exploration 谱系、恢复与终止

[exploration.py](../../src/wallfacer/graph/exploration.py) 持久化仅追加的 `exploration.jsonl`（Goal/Intent/Fact/Hint/Finding 节点、`TRACE_REF`、`audit_anchors`）。`--resume-run` 校验规范资产/指纹：未变且已反驳的 intent 可跳过，变化的资产会使其失效。`TerminationReason` 区分正常完成与预算/墙钟截断及错误。生命周期 intent 携带租约；覆盖增量停滞刹车会在无新事实/锚点时终止运行。

### 7.4 Worker 与 Playbook

[guardrails/framing.py](../../src/wallfacer/guardrails/framing.py) 为非受信外部扫描输出提供 nonce 分隔的 prompt-injection 框定。[playbooks/](../../src/wallfacer/playbooks/contracts.py) 提供打包的防御性剧本与机器校验技能契约，由 `tests/test_skill_contract.py` 强制。

### 7.5 第一性编排模型（分析处理流 vs 人类组织架构）

Cyber Wallfacer 模拟的是**蓝队消解不确定性的分析处理流程**，而非人类团队的岗位分工（运维岗 / 审计岗 / 渗透岗）。所有编排与重构决策受以下四条不变量约束：

1. **压缩随机步长（$p^k$）与强化机械验证器**：确定性入图、对齐、等价类折叠与最小闭环规划保持 0 LLM Token。每次 LLM 写图或门控裁决必须经过确定性验证器（`LayeredAnchor` / `raw_ref` / `enforce_verdict_evidence`），将误差拦截在单步内而非跨轮次指数放大。
2. **信念状态驱动的 POMDP 循环（信息价值准则）**：`SecurityGraph` 与门控认知状态构成唯一信念状态。引擎按 $\Delta H / C(a)$ 调度观测动作——在发探针前仅将共享已知控制边界（路由前缀、鉴权中间件、WAF 策略）的**已路由**等价链折叠为单个代表链（未路由 Sink 保持独立），拿到实测回执后再确定性广播结论。
3. **工作寄存器纪律（经 Stage 6 A/B 实证修正）**：工具输出在出口即完成结构化蒸馏（状态差分、有界 Oracle 摘要、`raw_ref` 句柄与按需 `expand_receipt`），避免原始大载荷污染历史；同时**保留共享全局工作记忆**（配合 L1/L2 压缩）以延续路由表、鉴权中间件、会话与数据库特征——无状态跨目标清空对话已在 PR #225 实弹证伪并剪枝（`sandbox_confirmed` 从 `6` 跌至 `1`）。
4. **遵循 Bitter Lesson 的演进目标**：优先投资随模型变强而复利增值的资产——开放标准入图（N7）、不可伪造验证器、`deduce_subgraph` 局部增量重算、第 0 轮预装证据包与精简工具出口，同时完整保持跨目标推理连续性。

---

## 8. 交互面与运行

- **CLI**：`workspace`、`graph`、`source`、`binding`、`align`、`audit`、`deduce`、`verify`、`close`、`run`、`lab`、`gaps`、`discover`、`onboard`、`gate`、`export`、`mcp`、`skill`。`wallfacer onboard <dir>` 是 N2-1 的免 Docker 引导路径：一条命令即可从未修改仓库或纯 IaC/K8s/Trivy 目录生成带显式覆盖缺口的排序报告。`wallfacer gate` 是 N2-2 的 diff 感知 PR 门禁：只有新引入的可达风险才让门禁失败（通过 `.wallfacer/baseline.json` 做基线抑制、`--diff-paths` 做 diff 感知收窄、`--format sarif` 用于 GitHub 代码扫描）。`wallfacer export --format sarif|openvex`（[cli/commands/export.py](../../src/wallfacer/cli/commands/export.py)、[cli/openvex.py](../../src/wallfacer/cli/openvex.py)）将推演与实证发现导出为 SARIF 2.1.0 或 OpenVEX。
- **共享服务**：[service/pipeline.py](../../src/wallfacer/service/pipeline.py) 与 [service/impact_router.py](../../src/wallfacer/service/impact_router.py) 统一 CLI/MCP 工作流；[service/gaps.py](../../src/wallfacer/service/gaps.py) 输出 `wallfacer.gaps.v1`；[service/onboarding.py](../../src/wallfacer/service/onboarding.py) 负责引导式就绪检查。（原本地 `127.0.0.1` Web 工作台 / `serve` 入口已移除。）
- **报告与格式**：Markdown、JSON、SARIF 2.1.0（[cli/sarif.py](../../src/wallfacer/cli/sarif.py)）、OpenVEX（[cli/openvex.py](../../src/wallfacer/cli/openvex.py)）、含 receipt/谱系的脱敏 runs 产物包；经纯 stdlib `observability` 提供结构化日志。**决策优先报告（N2-3）**：[service/decision_report.py](../../src/wallfacer/service/decision_report.py) 在 CLI JSON/Markdown/文本载荷中，于原始链列表之前输出五个决策视图（噪声削减、已确认链、锚定率、闭合证明、含切断占比的 Top Choke Points）。
- **PR 门禁**：[service/diff_gate.py](../../src/wallfacer/service/diff_gate.py)（`evaluate_pr_gate`/`build_baseline`）只有新引入的可达风险才让门禁失败（`no_route`/`mitigated`/`closed` 被排除，基线键被抑制，可选 diff 路径收窄）；[.github/workflows/wallfacer-pr-gate.yml](../../.github/workflows/wallfacer-pr-gate.yml) 在 `pull_request` 上运行 `scripts/run_pr_gate.py`，把失败发现作为 SARIF 上传到 GitHub 代码扫描，并在门禁失败时让 job 失败。
- **评测**：`scripts/run_eval.py` 汇总 Recall/FPR/Gate/WAF/Token/延迟；确定性套件位于 `benchmarks/eval/`（`cases.json`、`apt_m11_cases.json`、`twin_cases.json`、`m13_orchestration_cases.json`、`m16_evidence_grade_cases.json`）。

---

## 9. 面向真实攻击链的设计评估

本设计是一个**控制姿态加权、带证据闭合的资产可达性模型**，而不是带攻击者状态的完整因果攻击图模拟器。这种抽象适合蓝队优先级排序与低成本确定性推理；下表记录已知缺口及其目标解决方案。

### 9.1 优势

| 优势 | 对真实攻击链的意义 |
| --- | --- |
| 从影响反向推演并采用 P1→P2→P3 调度 | 契合防御方的排序方式：先问"如果这里被到达，能否扩散、是否静默、影响多大"，再决定是否花验证成本 |
| 正交控制适用性（`PrimitiveType` 矩阵） | 避免类别错误，例如让 EDR 或主机加固"缓解"纯应用/身份缺陷 |
| 多路径 OR 实例化 | 对应攻击者在入口路由之间的选择以及单路径上的纵深防御 |
| 跨层边带来源与置信度 | 让图拼接可审计，而不是隐含假设 |
| 硬证据门控、receipt、逐字引用、良性对照 | 防止攻击链工具最常见的失败：凭直觉宣布路径被阻断 |
| 带明确结论强度的分层沙箱 | 防止静态、仿真与经验结论互相混淆 |
| 状态化多步 HTTP 会话（M15） | 为验证真实多步链提供了正确原语 |

### 9.2 局限与目标解决方案

| # | 局限 | 代码证据 | 对真实攻击链的后果 | 目标解决方案 |
| --- | --- | --- | --- | --- |
| L1 | 链缺少攻击者状态/能力传递 | `AttackChain` = 路径 + 门控 + 单个 `ExploitHypothesis`（[models/](../../src/wallfacer/models/__init__.py)）；M15 会话在验证侧 | 不手工建模传递边就无法组合多漏洞级联 | **[已实现——N3-2/N3-3/N3-5/N4-3]** `ChainStep` 前置/后置条件 + `CapabilityKind`；M15 receipt 绑定到步骤；状态化步骤级闭合；`compose_chains()` 通过能力传递组合链（被阻断或 `no_route` 的前缀永不交接），`evaluate_composed_closure()` 仅在每个组合步骤都被阻断时判定闭合 |
| L2 | 静态姿态可产生乐观的 `blocked` | 鉴权中间件对非 IDOR 为 `blocked`（[engine_p3.py](../../src/wallfacer/deduction/engine_p3.py)）；EDR 快照 block 为 `blocked` 且可剪枝（[engine_gates.py](../../src/wallfacer/deduction/engine_gates.py)、[engine.py](../../src/wallfacer/deduction/engine.py)） | 单个乐观静态门控即可把链标成 `mitigated`；WAF 比鉴权/EDR 更严格（`partial`） | 三态 `configured`/`effective`/`verified`；纯 `configured` 不能缓解/剪枝；带记录 `scope` 的 `effective` 可剪枝或映射为旧 `MITIGATED`；只有 `verified` 可闭合或经验确认（**[已实现——N1-2]** `EpistemicState`、`ControlGate.epistemic_state`/`scope`/`resolved_epistemic_state`、`AttackChain.is_blocked`/`blocking_gate`、`enforce_epistemic_grading()`；纯 `configured` 门控不再剪枝） |
| L3 | 环境边界与控制有效性混为一谈 | 靶场 loopback 使所有链的边界门控为 `blocked`（[GOGS_LAB_REPORT.md](GOGS_LAB_REPORT.md) §5） | 隔离靶场系统性地把结论推向 mitigated | **[已实现——N1-2]** verdict/证据携带显式 `scope`（`ControlGate.scope`，持久化进 `chains.json`，在 JSON/SARIF 中渲染）；把不可达与已阻断分开 |
| L4 | 可达性与可利用性混用 | 无反向路径仍生成 `path=[anchor]` 链（[engine.py](../../src/wallfacer/deduction/engine.py)）；仅报告加注（[render.py](../../src/wallfacer/cli/render.py)） | 不可达静态发现可能计为 `exploitable` 并进入 Choke Point 权重 | **[已实现——N1-3]** 正交 `reachability` × `exploitability` 轴（`Reachability`、`Exploitability`、`AttackChain.reachability`/`exploitability`）；无路径锚点产出空路径的 `no_route` 标记链加 `gap-no-route-*` 覆盖缺口；`rank_choke_points` 排除 `no_route`；`deduce_chains(allow_single_node_fallback)` 仅为 `deduce_all_sinks()`（评测）保留旧单节点路径 |
| L5 | 混合边语义上的通用 DFS | 正向过滤非横向关系，但反向只排除 `OBSERVED_AS`（[graph/__init__.py](../../src/wallfacer/graph/__init__.py)）；爆炸半径遍历所有边 | 类别错误路径与过度近似的爆炸半径；深度/路径上限无排序 | **[已实现——N1-4]** 按关系转移允许表 + 权重在 [graph/transitions.py](../../src/wallfacer/graph/transitions.py)（`find_forward_paths` / `collect_typed_blast_radius` 使用之）；`rank_paths_by_transition_weight` 提供确定性排序 |
| L6 | 阶段模型是控制检查抽象 | 8 个 `KillChainStage`；缺少执行/凭证/发现/C2/外泄/影响 | "Kill Chain"高估保真度；没有阶段前置条件检查 | **[已实现 — N4-2]** ATT&CK 对齐阶段词汇：13 个 `KillChainStage` 取值（新增 `execution`、`credential_access`、`discovery`、`command_and_control`、`collection_exfiltration`）、`ATTACK_STAGE_MAPPING` 的 tactic/technique 提示、`stage_attack_metadata()` 序列化与 `stage_precondition_satisfied()` 可选前置条件检查；P1→P2→P3 顺序与旧阶段值不变 |
| L7 | 默认路径以代码为先 | `deduce()` 默认 `deduce_all_sinks()`；Crown Jewel/CVE 开关为 opt-in；`_infer_anchor_mode` 回退 `code_sink` | 无代码层的 Workspace 默认产出 0 条链，与多层定位冲突 | **[已实现——N1-1b]** 信号优先默认（`deduce_all_signals`）+ 全层信号锚点 + `unconsumed_signals` |
| L8 | 证据锚定仅限代码 | `code_anchored`、`verify_code_anchor`、`white_box_anchoring_rate` | 非代码结论缺少同等严谨度；锚定率只是展示指标而非策略门禁 | **[已实现——N3-1/N3-4]** 分层锚点验证（`guardrails/layered_anchors.py`）与可配置锚定策略门禁（`service/anchoring_policy.py`） |
| L9 | 采集/对齐保真度决定链有效性上限 | Gogs D1–D4 证明拓扑错误会传导到 verdict | 假阴性（错误路由）、错绑（端点塌缩）、错误归因（临时产物） | 已在 `9443d76` 修复；Gogs harness 作为回归门禁；保持 extractor 精度测试；**[已实现——N1-5]** 离线真实产品精确率基线（`benchmarks/real/fixtures.json` + `scripts/run_real_product_baseline.py`）每次 PR 免 Docker 运行，覆盖 Gogs/SearXNG 与非代码 K8s/IAM/CI 夹具 |
| L10 | 经验确认难以自动化 | 只有 `compose`/`lab` 可经验确认；`compose` 冻结；CI 默认 L0/L1 | 大量链停留在静态候选；真实证明依赖人工靶场或 agent 驱动会话 | 保留 M15 状态化路径；在有明确需求时规划可扩展经验层级。**[已实现——N4-4]** 真实产品的按层精确率/召回率已发布（`benchmarks/real/per_layer_metrics.json`），并以 `EMPIRICAL_TIER_ORDER`（`rule < twin < compose < lab`）让可选经验层级始终标注在 `compose`/`lab` 之下 |
| L11 | 锚点角色由节点类型推断并回退为 `code_sink` | `_infer_anchor_mode`（[engine.py](../../src/wallfacer/deduction/engine.py)）只映射 `HOST`/`CONTAINER`/`IAM_ROLE`/`CROWN_JEWEL`；`backward_paths = [[anchor]]` 回退；`_collect_chain_choke_candidates`（[planner.py](../../src/wallfacer/closure/planner.py)）在 `anchor_mode == CODE_SINK` 时排除锚点；`assess_impact` 对 `CROWN_JEWEL` 是二值的；`discover_workspace` 输出空 `crown_jewel_ids` | 暴露/控制类锚点被误分类为代码 sink、伪造单节点链，并被移出 Choke Point 候选集合；高价值目标既不被提出也不被分级 | 显式锚点角色（§4.3）（**[已实现——N1-1a]**）；无路径则不生成单节点链（**[已实现——N1-3]**）；锚点绝不被排除在可控集合之外（**[已实现——N1-1a]**）；分级的高价值目标与发现提出的候选（**[已实现——N1-1a]**） |
| L12 | Choke Point 排序在候选集合与成本模型上不健全 | 候选包含 `blast_radius_node_ids`（过近似，L5）；`_CHOKE_POINT_SPEC` 是节点类型成本表；缺 K8s `NetworkPolicy`/RBAC 动作类型；良性对照在所有层级都是仅 HTTP | `cut_ratio` / `cumulative_cut_ratio` 偏乐观；"N 条 WAF 规则 vs 一刀 IAM"在类型常量上比较；非 HTTP 修复永远无法达到 `verified` | **[已实现——N1-4]** 候选只来自带类型转移路径（`_collect_chain_choke_candidates` → `typed_path_node_ids`/`typed_blast_radius_nodes`）；**[已实现——N3-6]** 动作实例成本（`_action_instance_cost`）、K8s 建议性动作类型（`k8s_network_policy_deny`/`k8s_rbac_least_privilege`）以及基于 `ChainStep` 前置条件的 AND/OR 截断杠杆门控（`_chain_step_cut_eligible`）；**[已实现——N2-1]** 非 HTTP 修复标注为建议性且在仅 HTTP 验证下不可闭合（§6.6） |
| L13 | 缺少按层上下文新鲜度 | `SecurityNode` 无采集时间戳；时间元数据位于证据载荷内部；run/resume 指纹是 run 级的 | 在线层与离线层在同一张图内无法区分；`effective` 判定可能建立在过期的控制层上；剪枝失效无法定位到变化的层 | **[已实现——N4-0]** `sync_sources()` 打上的按层 `collected_at` + `collection_mode`；`wallfacer.layer_freshness.v1` 报告；`gap-cross-layer-time-drift` 缺口；`degrade_gates_on_skewed_layers()` 降级偏斜层的 `effective` 声称；`invalidate_stale_pruning_decisions(layer_timestamps=…)` 只失效时间移动的层（§3.4、`guardrails/layer_freshness.py`、`tests/test_n4_layer_freshness.py`） |

---

## 10. 验证、质量门禁与指标

- **`make check`**：`lint`、`security-lint`（Ruff S）、`typecheck`（`mypy --strict`）、`arch-guard`、`docs-guard`、`test`、`coverage`（核心包棘轮）、`eval`、`phase0-eval`、`smoke`。
- **架构守卫**：核心契约保持纯 stdlib；依赖分层由测试强制。
- **文档守卫**：英文规范文档集不含 CJK；中文镜像存在且已翻译；所有相对链接可解析。
- **确定性评测**：`wallfacer-core-eval-v1` 20/20，Recall 1.0，FPR 0.0，零 LLM 调用，固定 baseline 差异门禁；其他套件覆盖 APT 适用性、Crown Jewel 反向推演、Choke Point 收敛、twin 沙箱、M13 编排、M16 证据分级。
- **CI**：lint/typecheck、Python 3.10–3.12 矩阵、实时 Neo4j 集成、干净客户端 wheel MCP E2E；安全工作流覆盖 CodeQL、Ruff 安全规则与 Gitleaks。
- **打包与快速开始（N2-6）**：`pyproject.toml` 保持 `dependencies = []`（零第三方运行时依赖），随包分发 `py.typed`、`wallfacer.playbooks` 下的 `SKILL.md` 与剧本载荷，以及 `wallfacer.lab` 下的靶场 compose/模板资产；`scripts/verify_blank_client_wheel.py` 在干净 wheel 安装后验证 `wallfacer skill install`、stdio MCP 五步闭环、`wallfacer onboard` 与 `wallfacer gate` 均无需额外依赖即可运行；`tests/test_n2_packaging_quickstart.py` 将 wheel 内容与 README 快速开始命令绑定到真实 CLI 解析器。
- **真实产品按层指标（N4-4）**：`benchmarks/real/per_layer_metrics.json` 发布 gogs 与 searxng 的按层召回率/精确率（`wallfacer.per_layer_metrics.v1`），由 `scripts/run_per_layer_metrics.py` 产出并在 [BENCHMARK.md](BENCHMARK.md) R1–R4 呈现；`EMPIRICAL_TIER_ORDER` 使可选经验层级始终排在 `compose`/`lab` 之下。
- **端到端靶场**：SearXNG、memos 云试点、Java RuoYi、Gogs 未修改上游回归 harness。
- **零回归规则**：每次变更都保持 `wallfacer-core-eval-v1` 20/20 且指标零差异，绝不削弱 `enforce_verdict_evidence`。

---

## 11. 演进路线与冻结边界

**[已实现——N1 至 N7]**：在 M1–M16-A（归档于 [DELIVERED_MILESTONES.md](DELIVERED_MILESTONES.md)）之上，以下阶段均已在 `main` 交付并通过验证：
1. **N1 语义纠偏**：带限量与 `unconsumed_signals` 的信号优先机制；带剪枝失效的三态门控；正交可达性/可利用性；环境作用域；带类型转移允许表；离线真实产品精度基线。
2. **N2 MCP 优先的易用性与产品化**：MCP 层信号/走廊工具；面向未修改仓库及纯 IaC/K8s/Trivy 目录的免 Docker 上手；PR 门禁 / diff-aware SARIF + GitHub Action；决策优先报告。
3. **N3 证据与状态**：分层锚定验证；`ChainStep` 模型；M15 receipt 写入链步骤；锚定策略门禁；动作实例截断成本、K8s 建议性动作类型与 AND/OR 截断杠杆建模。
4. **N4 层间对等与深度**：按层上下文新鲜度（`L13`）+ 在线只读云/K8s 连接器；ATT&CK 对齐阶段与前置条件；组合式多漏洞级联；真实产品按层精确率/召回率发布。
5. **N5 有机融合、防幻觉与防偷懒**：双源持久化图谱（`collector` + `agent_anchored` + `review_status` + 哈希陈旧失效）、待审队列、SSE 流式与压缩、Dolibarr 24.0.4 三节点基准。
6. **N6 对抗红队的最小阻力贪心探索（`deduction/frontier.py`）**：单 Agent `WallbreakerAgentEngine` + `AsyncProbeDispatcher`、领域无关的 `Impact * Evidence / Resistance` 前沿排序（含根因多样性去重）、三层角色预言机、立足点解锁提权、`sandbox_diff_request` 与 PHP+Java 双栈实弹基线。
7. **N7 开放标准入图漏斗与交互面收敛**：`collectors/standards/`（`sarif`、`cyclonedx`、`ocsf`、`iac_ir`、`gateway_ir`）、`wallfacer.collectors` 插件入口、`wallfacer export --format sarif|openvex`、`.github/workflows/wallfacer-pr-gate.yml`、`cli/mcp/` 10 个标准正交原语 + `_state` 游标信封，以及移除 `legacy/` 与 `web/`。

**[进行中——N8 Token 效率与 Stage 6 验证]**：
- **N8-1** ✅ 工具出口蒸馏与 Token 效率账本（PR #223）。
- **N8-2** ✅ `UncertaintyItem` 前沿、已路由链等价类折叠、第 0 轮预装证据包与 `deduce_subgraph`（PR #224）。
- **N8-3** 🗑️ 无状态隔离短 Episode 经 Stage 6 A/B 证伪剪枝（PR #225；详见 [N7_LIVEFIRE_REPORT.md](N7_LIVEFIRE_REPORT.md) §9）。

**冻结项**：Neo4j 增量开发、L2 `compose` 执行器、新增靶场模板、Phase 0 Semgrep OSS 规则集（CI Py 3.12 棘轮）、worker 中的攻击性二进制、生产主动测试、`collectors/live/` 商业专有在线 API 连接器与原始 HCL/Helm/Kustomize 求值引擎（N7 开放标准适配器统一收口至 `collectors/standards/`）。
