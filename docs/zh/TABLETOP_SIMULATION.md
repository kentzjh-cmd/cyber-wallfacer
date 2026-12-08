# Cyber Wallfacer（面壁者）逻辑沙盘推演与可行性验证报告

> **目的**：在引入 Neo4j 容器、Docker 双容器沙箱与外部 LLM API 之前，用严格的状态机推演和纯 Python 可执行沙盘验证以下核心设计在逻辑上无漏洞、无矛盾、可落地。

---

## 1. 推演范围与关键待验证假设

本轮沙盘重点检验 6 个最容易在工程落地时暴露缺陷的架构假设：

1. **Kill Chain 尾部优先逆推（P1 → P2 → P3）是否自洽？** 能否在 P1（横向移动 + EDR 静默）阶段实现安全剪枝，既不漏报真实 APT 风险，又显著节省 P3 沙箱与 Agent 算力？
2. **5 类数据源（Code / Cloud·IAM / Defender·Qualys·Trivy / EDR / WAF）如何真正各司其职？** 是否存在某一类源只做装饰、没有进入核心决策门的情况？
3. **多路径 OR 语义 vs. 单链 AND 语义是否严谨？** 当同一代码 Sink 有两条入口（一条被 WAF 拦住，另一条走内网旁路未过 WAF）时，会不会误把整个漏洞消警？
4. **模型（LLM）参与跨层对齐与 Agent 推理时，幻觉风险如何被机制锁死？**
5. **全栈沙箱 Proof-of-Closure 能否防止“纸面修复/假关闭”？**
6. **在本地资源受限条件下，研发与测试如何做到高频迭代而无需常驻重型基础设施？**

---

## 2. 四大核心沙盘推演场景

### 场景一：APT 静默横向击穿至 Proof-of-Closure 完整闭环

* **初始环境（某电商订单服务 `proj-orders`）**：
  * **Code**：`/api/v1/orders/export` 未绑定 `AUTH_MIDDLEWARE`，存在 SQLi Sink（`sink-sqli-orders`）。
  * **Cloud / IaC**：`net-internet` → `ingress-orders`（公网暴露 `/api/v1/orders/*`）→ `container-orders` → `iam-orders-admin` → `crown-rds-prod`（生产订单主库）。
  * **Host / Baseline**：Trivy/Defender 基线报告容器运行在特权配置且存在高危提权基线缺口（`baseline-priv-esc`）。
  * **EDR**：宿主机虽安装 `edr-agent-1`，但策略 `edr-policy-1` 处于 `detect_only`（静默风险，无法阻断运行时利用与横向）。
  * **WAF**：挂载 `waf-policy-orders`（`block` 模式），规则 `942100` 拦截常规 `' OR 1=1--`，但未开启 JSON/Unicode 归一化解析，存在解析器差异绕过。
* **逐步推演**：
  1. **锚定与 P1 筛查**：以 `sink-sqli-orders` 为锚点，查图谱发现 `blast_radius` 触达 `crown-rds-prod`（`LATERAL_MOVEMENT / OBJECTIVE_IMPACT = BYPASSED`），且 `edr-policy-1` 为 `detect_only`（`EDR_EVASION = BYPASSED`）。P1 未能阻断 → **继续倒推**。
  2. **P2 评估**：`baseline-priv-esc` 未收敛（`PRIVILEGE_ESCALATION = BYPASSED`）；出站安全组允许外联（`PERSISTENCE = BYPASSED`）。
  3. **P3 深度实证**：路由无鉴权（`INITIAL_ACCESS = BYPASSED`）；Wallbreaker 构造最小载荷提交双容器沙箱重放，返回 `waf_blocked=False, sink_triggered=True`（`WAF_BYPASS = BYPASSED`，附沙箱审计证据）；入口公网可达（`PERIMETER_EXPOSURE = BYPASSED`）。
  4. **状态判定**：所有控制门均为 `BYPASSED` → 攻击链状态判定为 **`EXPLOITABLE`**。
  5. **闭环与回归**：`ClosurePlanner` 输出按成本排序的方案：
     - 方案 1（`low` / `minutes`）：`waf_virtual_patch`（增加规范化解码与针对 `/api/v1/orders/export` 的严格参数校验规则）；
     - 方案 2（`medium` / `hours`）：`code_patch`（参数化查询 + 挂载鉴权中间件）；
     - 方案 3（`medium` / `hours`）：`iam_least_privilege` + `edr_policy_harden`。
     沙箱加载方案 1 虚拟补丁后重放同一 PoC → 返回 `waf_blocked=True, sink_triggered=False` + 命中规则证据 → `mark_closed()` 成功将链状态升级为 **`CLOSED`**。

---

### 场景二：P1 早剪枝（无横向空间 + EDR 强阻断 → 零沙箱消耗）

* **初始环境（内部配置诊断接口 `proj-internal-diag`）**：
  * **Code**：SAST 检出一个内部路由 `sink-diag-cmd` 存在潜在命令拼接告警。
  * **Cloud / IAM**：容器无公网入口，绑定的 `iam-diag-readonly` 无任何 `CAN_ACCESS` 指向 `CROWN_JEWEL`（`blast_radius` 为空）。
  * **EDR**：宿主机 `edr-policy-strict` 处于 `block` 模式且进程行为拦截规则覆盖完整（`EDR_EVASION = BLOCKED`）。
* **逐步推演**：
  1. **P1 筛查**：图谱计算 `blast_radius` 不含任何核心资产，且 `EDR_EVASION` 门被确定性策略标记为 **`BLOCKED`**（附 EDR 策略快照证据）。
  2. **早剪枝动作**：`AttackChain.is_blocked` 已为 `True`，`broken_stage == KillChainStage.EDR_EVASION`，状态直接确定为 **`MITIGATED`**。
  3. **算力收益**：本次推演调用全栈双容器沙箱次数 = **`0`**，跳过 P3 多轮 Agent 探索与容器编排开销。

---

### 场景三：P3 全栈沙箱确认 WAF 拦截（误报降噪 `MITIGATED`）

* **初始环境（用户评论接口 `proj-comments`）**：
  * **P1 / P2**：容器连接核心数据库且 EDR 处于 `detect_only`，即 P1/P2 **存在扩散风险**，不可早剪枝，必须进入 P3 验证。
  * **P3**：接口虽未加严格参数化校验，但前置 WAF 策略开启 `block` 且规则 `942100` 完整覆盖该载荷编码方式。
* **逐步推演**：
  1. P1 → P2 全部放行（`BYPASSED`），引擎正常进入 P3。
  2. 全栈双容器沙箱重放最小载荷，返回 `waf_blocked=True, sink_triggered=False, matched_rule_ids=("942100",)`。
  3. `WAF_BYPASS` 门标记为 **`BLOCKED`**（`SANDBOX_CONFIRMED`），整条攻击链状态自动收敛为 **`MITIGATED`**，`broken_stage == KillChainStage.WAF_BYPASS`。

---

### 场景四：对抗性边界条件与安全护栏压力测试

1. **多路径 OR 语义验证**：同一 `sink-ssrf` 同时拥有两条路径——`Path A` 经 WAF 被阻断（`MITIGATED`），`Path B` 经同 VPC 内网未挂 WAF 的直连入口进入且 P1/P2 未断链（`EXPLOITABLE`）。推演确认：`Path A` 的阻断**不会**覆盖 `Path B` 的可利用状态，全局风险判定仍以存在 `EXPLOITABLE` 链为准。
2. **LLM 对齐幻觉与置信度过滤**：当模型推断了一条置信度仅 `0.45` 的 `LLM_INFERRED` 跨层边时，设定 `min_confidence = 0.75` 的推导查询不会把该边纳入自动攻击链；仅当人工确认为 `MANUAL_OVERRIDE`（`confidence = 1.0`）或模型高置信度且附充分证据时才参与推导。
3. **无证据禁写与禁闭环护栏**：
   - 调用 `enforce_verdict_evidence()` 检查一个没有 `Evidence` 的 `BLOCKED`/`BYPASSED` 控制门，或一个仅靠 `LLM_DEDUCED` 就宣称 WAF `BYPASSED`/`BLOCKED` 的控制门 → 必须立刻抛出 `AgentGuardrailError`。
   - 调用 `AttackChain.mark_closed([])` 传入空证据列表 → 必须抛出 `ValueError`。
4. **入模前强制脱敏**：包含 AWS Key（`AKIA...`）、Aliyun Key（`LTAI...`）、`Authorization: Bearer ...`、私钥块或 `password=...` 的配置片段经过 `RegexRedactor` 后，所有敏感字面量全部替换为 `[REDACTED_*]` 占位符。
5. **多工作空间命名空间隔离**：同一个内存/Neo4j 图谱实例内同时加载 `proj-a` 与 `proj-b`（即使节点 ID 相同），`find_backward_paths`、`find_blast_radius` 与 `list_chains` 必须零串扰。

---

## 3. 可行性评估结论矩阵

| 架构假设 / 风险点 | 推演结论 | 机制级保障措施 | 对应自动化验证用例 |
| :--- | :--- | :--- | :--- |
| P1 优先逆推能否安全省算力 | **可行** | 仅当 P1 确定性阻断（如 EDR `block` 且无核心资产扩散/其他未覆写路径）才早剪枝；P1/P2 存疑或放行则必进 P3 | [test_scenario_2_p1_early_pruning_skips_expensive_p3](../../tests/test_tabletop_simulation.py) |
| 5 类源是否形成真实联动 | **可行** | Code 锚点 + Cloud 横向 + EDR 静默 + Baseline 提权 + WAF 实证 1:1 映射到 8 个 `KillChainStage` | [test_scenario_1_apt_silent_lateral_to_proof_of_closure](../../tests/test_tabletop_simulation.py) |
| 多路径环境下是否误消警 | **可行** | 单条路径内部采用门与逻辑（任一门 `BLOCKED` 即阻断该路径）；同一 Sink 的多条路径采用或逻辑（任一路径 `EXPLOITABLE` 即告警） | [test_scenario_4_adversarial_guardrails_and_multipath_or](../../tests/test_tabletop_simulation.py) |
| LLM 幻觉导致误判 WAF/闭环 | **已锁死** | `enforce_verdict_evidence()` + `AttackChain.mark_closed()` 在运行时代码层强制校验证据与 `VerificationLevel` | [test_scenario_4_adversarial_guardrails_and_multipath_or](../../tests/test_tabletop_simulation.py) |
| 低资源本地开发是否跑得动 | **可行** | `GraphStore` 与 `VerificationSandbox` 面向接口编程，日常单测与算法迭代 100% 跑在零依赖 stdlib 内存替身上 | `PYTHONPATH=src python3 -m unittest discover -s tests -v` |
