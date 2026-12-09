# 端到端实弹 LLM 验证日志

本文记录了破壁人流水线针对一个**真实** OpenAI 兼容 LLM 端点的完整端到端运行、
暴露出的缺陷，以及在分支 `test/e2e-live-llm-validation` 上应用的修复。

这是一份*验证日志*而非设计文档：下述每一项论断都由可复现的命令和源码级证据锚点支撑。

---

## 1. 范围与环境

| 项 | 值 |
| --- | --- |
| 端点 | 通过 `WALLFACER_LLM_BASE_URL` 配置的 OpenAI 兼容 `/v1` 端点 |
| 模型 | `glm-5.3-flash`（启用工具调用 + 推理，1M 上下文窗口） |
| 凭据 | `WALLFACER_LLM_API_KEY`，**仅**存放于本地、被 git 忽略的 `.env.local`（`0600`） |
| 工作空间 | `examples/orders-benchmark`（5 层、零密钥的内置基准） |
| 分支 | `test/e2e-live-llm-validation`（从 `main` @ `cd2f3d6` 切出） |

凭据卫生：密钥绝不出现在命令行、日志、提交或本文档中。CLI 从
`examples/orders-benchmark/.env.local`（一个指向仓库根目录 `.env.local` 的符号链接）
解析该密钥，而该文件受 `.gitignore` 的 `.env.*` 规则覆盖（已用 `git check-ignore -v` 验证）。

在流水线运行之前已对端点做过探测：`GET /v1/models` 列出了该模型且 `tools=true`，
`POST /v1/chat/completions` 返回 HTTP 200 且补全内容非空，因此 LLM 路径确实被真实执行 — 而非打桩模拟。

---

## 2. 命令

确定性基线：

```bash
PYTHONPATH=src python3 -m wallfacer.cli run --workspace examples/orders-benchmark --verify --close --format json
```

实弹 LLM 流水线：

```bash
PYTHONPATH=src python3 -m wallfacer.cli run --workspace examples/orders-benchmark --use-llm --verify --close --format json
```

包含代码审计智能体的实弹 LLM 流水线：

```bash
PYTHONPATH=src python3 -m wallfacer.cli run --workspace examples/orders-benchmark --use-llm --audit-code --verify --close --format json
```

---

## 3. 结果矩阵

| 场景 | 链条数 | 链条状态 | `gate-p3-waf` 判定 / 级别 | 遥测 |
| --- | --- | --- | --- | --- |
| 确定性基线（修复前） | 3 | `mitigated: 1`, `closed: 2` | `bypassed / sandbox_confirmed` | - |
| 确定性基线（修复后） | 3 | `mitigated: 1`, `closed: 2` | `bypassed / sandbox_confirmed` | - |
| 实弹 LLM（修复前） | 3 | `mitigated: 2`, `closed: 1` | `blocked / sandbox_confirmed`（回归） | `wasted_probes: 1` |
| 实弹 LLM（修复前，带 `--audit-code`） | 5 | +2 条重复链条 | - | `wasted_probes: 1` |
| **实弹 LLM（修复后）** | **3** | **`mitigated: 1`, `closed: 2`** | **`bypassed / sandbox_confirmed`** | **`wasted_probes: 0`** |
| **实弹 LLM + 审计（修复后）** | **3** | **`mitigated: 1`, `closed: 2`** | **`bypassed / sandbox_confirmed`** | **`wasted_probes: 0`** |

修复之后，实弹 LLM 运行与确定性基线**判定完全一致**，审计运行也不再产生重复链条。

---

## 4. 发现的缺陷

### D1 (P0) - 被改写的探针载荷把一个 WAF 门控从 *bypassed* 翻转为 *blocked*

**症状。** `orders-benchmark:sink-sqli-orders:2` 从 `closed` 退化为
`mitigated`（`broken_stage=waf_bypass`），证据为
*"WAF 规则 942100 确定性地拦截了 /api/v1/orders/export 上的 SQLi 探针"*。

**根因。** 该链条的规范利用载荷是 Unicode 转义变体，而 Coraza 规则 `942100`
（`@detectSQLi`，变换为 `[none, lowercase]`，不做 Unicode 规范化）*不*匹配该变体 —
`src/wallfacer/deduction/engine.py:653`：

```python
default_payload = "{\"id\":\"1\\u0027 OR 1=1--\"}" if "sql" in vuln_type.lower() else ""
```

LLM 策略智能体被允许精化假设，而 `_merge_hypothesis()`
（`src/wallfacer/agentcore/strategist_tools.py`）允许智能体把 `minimal_payload`
替换为一个裸引号载荷（`{"id": "1' OR 1=1--"}`）。沙箱随后回放*该*载荷，WAF 匹配上了它，
`finalize_blocked_observation()`（`src/wallfacer/deduction/collaboration.py`）
于是把门控判定为 `BLOCKED / SANDBOX_CONFIRMED`。此前已有的"绝不覆盖
SANDBOX_CONFIRMED BYPASSED 门控"守卫并未触发，因为那一刻门控上仅带有
`STATIC_ANALYSIS` 判定。

换句话说：**一次被拒绝的改写被报告为"该利用已被阻断"**，
这是对攻击链的错误结论。

**修复。** 探针载荷现在被显式归属到其所测试的利用。

- 新模块 `src/wallfacer/sandbox/payload.py`：`apply_payload_encoding()`
  与 `canonical_payload_match()` 是探针编码变换与规范载荷等价性的唯一事实来源。
- `LocalRuleSandbox.replay_task()`（`src/wallfacer/sandbox/local.py:271,332,400`）
  在观测产物中打上 `canonical_payload_match` 标记。
- `CollaborationBlackboard.has_matching_sandbox_observation()`
  （`src/wallfacer/deduction/collaboration.py:523,565`）只有在 `BLOCKED`
  观测可归属于规范利用载荷时，才接受它作为"已阻断"判定的证据。
- `finalize_blocked_observation()`（`src/wallfacer/deduction/collaboration.py:1574`）
  对被改写的探针保持门控判定不变，并在协作错误轨迹中记录一条明确的诊断信息。

成功的改写仍会被采纳：`TRIGGERED` 观测会把被改写的载荷提升为该链条的规范利用假设
（`_resolve_triggered_hypothesis`），因此智能体仍可改进利用 — 只是无法用不属于该链条的载荷翻转门控判定。

### D2 (P1) - `run --use-llm --verify --close` 静默跳过了验证与闭环

**根因。** `src/wallfacer/cli/commands/run.py` 计算出

```python
use_unified_stage3 = use_collaborate or (llm_client is not None and args.command in ("deduce", "run"))
```

随后又用 `elif args.command == "run" and not use_unified_stage3:` 守卫确定性阶段。在 LLM 模式下该分支不可达，
因此 `service.verify_chains()` / `service.close_chains()` 从未运行：协作阶段成了门控证据与闭环的唯一来源。

**症状。** 在修复前的实弹运行中，`orders-benchmark:sink-sqli-orders:1` 被报告为
`closed`，而它的 `gate-p3-waf` 判定仍是 `bypassed / static_analysis` — 该链条在 WAF 门控
从未于沙箱中回放的情况下就被闭环了。只产出了一条闭环证明，而基线产出两条。

**修复。** 现在 `run --verify/--close` 始终会运行确定性阶段
（`src/wallfacer/cli/commands/run.py:232`），在 LLM 模式与协作模式下皆然：

- 每个尚未达到 `SANDBOX_CONFIRMED` 的门控都会用该链条的**规范**利用载荷回放，
  因此协作阶段再也无法仅凭静态推理就放行门控；
- 闭环仍然由确定性规划器加沙箱证据共同完成；
- `WorkspacePipelineService.verify_chains()` 新增了 `include_closed`
  （`src/wallfacer/service/pipeline.py:292`）：已被协作闭环的链条会保留其闭环证明，
  但其余门控仍会用沙箱证据加以升级。

### D3 (P2) - 审计产物丢失了规范利用载荷

`src/wallfacer/cli/render.py` 与 `src/wallfacer/workspace/runs.py` 中的 `_serialize_chain()`
序列化了门控与补救方案，却没有序列化 `exploit_hypothesis`。因此 CLI JSON 与
`runs/<run_id>/chains.json` 显示为 `minimal_payload: null`，这使 D1 在产物层面不可见：
决定 WAF 判定的载荷并不在证据轨迹之中。

**修复。** 两个序列化器现在都会输出完整的假设
（`vuln_type`、`vector`、`entry_point`、`minimal_payload`、
`expected_indicator`）。运行产物写出器仍保留其全局脱敏流程，因此若该载荷看起来像密钥，仍会被掩码。

### D4 (P2) - 代码审计智能体把同一个汇聚点登记了两次

**根因。** `RecordCodeFindingTool` 按*文件 + 精确起始行*
（`src/wallfacer/agentcore/code_tools.py`）把审计出的发现与既有 `CODE_SINK` 节点去重。
审计智能体把 SARIF 汇聚点 `orders-api/app.py:28` 报告为更宽的区间 `25-28`
（`app.py:41` 报告为 `39-41`），于是去重未命中，生成了第二个汇聚点节点
（`sink:5a3abf5a2d001f23:sqli`、`sink:228ece89c56a124f:cmd_injection`）。
逆推随后多产出了两条部分无意义的链条。

**修复。** 去重现在在同一文件上使用**行区间重叠**
（`_line_ranges_overlap()`，`src/wallfacer/agentcore/code_tools.py:231`），
因此重新报告一个已知汇聚点会复用既有节点 id 而不是分叉出一条新链条，
而落在不相交区间上的发现仍会创建自己的汇聚点。

---

## 5. 修复后的验证

```bash
ruff check src tests scripts && ruff check --select S src   # clean
python3 -m mypy src scripts                                  # clean, 74 files
PYTHONPATH=src python3 -m unittest discover -s tests -q      # 393 tests, OK
make coverage                                               # 89.91% (>= 85%)
make eval                                                   # no regression vs baseline
make smoke                                                   # benchmark manifest unchanged
```

新增的回归测试：

- `tests/test_probe_payload_provenance.py` — 编码变换、规范载荷等价性、被阻断改写的归属（黑板层、协调器层、沙箱层）。
- `tests/test_cli_llm_run.py` — 即使智能体完全没有提出任何探针（一个什么都不做的 LLM 替身），
  `run --use-llm --verify --close` 仍会验证并闭环链条，以及假设的序列化。
- `tests/test_code_audit_agent.py` — 区间重叠时复用汇聚点，与真正不同的汇聚点之间的区别。

---

## 6. 已知的后续项（此处有意不修复）

1. ~~**实弹沙箱的载荷来源标记。**~~ **已解决。** 实弹路径现在会打上
   `canonical_payload_match` 标记：`src/wallfacer/sandbox/payload.py` 拥有共享的
   `apply_payload_encoding()` / `canonical_payload_match()` 辅助函数，而
   `src/wallfacer/sandbox/live.py` 则在回放产物中记录该标记
   （`live.py:1325` 处的 `canonical_payload_match`）。实弹观测不再是"默认可归属"。
2. **轮次预算与规范探针之间的取舍。** D1 的一种廉价替代方案是始终额外派发一个规范载荷探针，
   但 `enqueue_task()` 每个门控计费一轮，而 LLM 模式以 `max_rounds_per_gate=1` 运行。
   之所以选择归属规则，是因为它无需抬高探针预算就能让判定保持可证。
3. **LLM 驱动的配置侦察。** `run --use-llm` 以 `run_deterministic=False` 执行配置侦察，
   因此 WAF 规则关联可能与确定性基线不同（某条链条的 WAF 门控会静态地成为 `bypassed` 而不是 `partial`）。
   确定性验证阶段现在弥补了这一差距，但侦察策略本身不在本文范围内。

---

## 7. 第 2 部分：全栈 L3 实弹实验室验证 (`examples/juice-shop-lab`)

在 Phase S0 沙箱档位铺开（`SandboxTier` + `sandbox_backend`）之后，
第二轮实弹验证在本地的全栈 L3 容器实验室上运行：

- **靶标应用**：OWASP Juice Shop（`wallfacer-target-agent:4.14.11`，`127.0.0.1:18080`）
- **WAF**：OWASP ModSecurity CRS（`owasp/modsecurity-crs:nginx`，`127.0.0.1:8080`，`Host: juice.lab.local`）
- **EDR**：Wazuh 4.14.11（`https://127.0.0.1:55000`，实弹智能体 `000` + `004 wallfacer-target.lab.local` 为 active，只读 API）
- **图存储**：内存 `SecurityGraph` 与实弹 Neo4j 5.26.2（`127.0.0.1:7688`，2,455 个节点 / 2,892 条边）
- **LLM 端点**：真实的 OpenAI 兼容 `/v1`（`glm-5.3-flash`，凭据仅保留在被 git 忽略的 `.env.local` 中）

### 演练过的 L3 命令

```bash
# 1. Deterministic + Neo4j + live CRS WAF/Juice Shop
PYTHONPATH=src python3 -m wallfacer.cli run --workspace examples/juice-shop-lab --store neo4j --verify --close --sandbox live --target sink:57ce07bada23affd:sqli --format json

# 2. Live-LLM full pipeline with --save-run
PYTHONPATH=src python3 -m wallfacer.cli run --workspace examples/juice-shop-lab --store memory --use-llm --verify --close --sandbox live --target sink:57ce07bada23affd:sqli --save-run --format json

# 3. Single-chain LLM collaborate verify against live CRS WAF + Juice Shop
PYTHONPATH=src python3 -m wallfacer.cli verify --workspace examples/juice-shop-lab --store memory --use-llm --collaborate --sandbox live --chain juice-shop-lab:sink:57ce07bada23affd:sqli:1 --format json
```

### L3 结果矩阵

| 场景 | 修复前 | 修复后 |
| --- | --- | --- |
| 实弹 Neo4j + CRS WAF（`run --store neo4j --verify --close --sandbox live`） | 2,455 个节点 / 2,892 条边；`gate-p3-waf` = `blocked / sandbox_confirmed` | **2,455 个节点 / 2,892 条边；`gate-p3-waf` = `blocked / sandbox_confirmed`** |
| 实弹 LLM 流水线（`run --use-llm --verify --close --sandbox live --save-run`） | — | **`gate-p3-waf` = `blocked / sandbox_confirmed`；`summary.json` 的 `telemetry.sandbox_backend = "live"`** |
| 单链条 `verify --use-llm --collaborate --chain ...` | 0 个任务（`MITIGATED` 被跳过）；启用后提示词溢出 `121,317 > 64,000` | **`prompt_tokens = 25,247`、`completion_tokens = 2,509`、`probes_sent = 2`、`waf_triggered = 2`、`wasted_probes = 0`、`sandbox_backend = "live"`** |
| Open-P1 实弹 LLM 协作（`allow_synthesis=True`，`gate-p1-edr` 与 `gate-p3-perimeter` 被绕过） | `strategist:initial: Agent token budget exceeded: 122,122 > 64,000` | **0 个错误；`prompt_tokens = 21,636`、`completion_tokens = 1,756`、`probes_sent = 1`、`waf_triggered = 1`、`sandbox_tier = "lab"`、`canonical_payload_match = True`、`gate-p3-waf` = `blocked / sandbox_confirmed`** |

### L3 发现的缺陷及修复

- **L3-1 (P0) — `VerificationContext.to_dict()` 在完整 CRS 规则集上撑爆了策略体提示预算（73 条规则共 `58,775` 字符）。**
  新增 `VerificationContext.to_prompt_dict()`（`src/wallfacer/models.py`），优先保留 `covers_target_vuln=True` 的规则，
  并限制规则数量（`12`）、操作符/消息长度（`120` 字符）与 `source_node_ids`（`24`），同时保持 `to_dict()` 无损。
  上下文 JSON 从 `58,775` 字符缩减到 `8,650` 字符。
- **L3-6 (P0) — `ThreatStrategistAgent._summarize_chain()` 把 2,180 个 Trivy CVE 节点 id（`116,520` 字符）倾倒进了 Step 1。**
  优先排列非 `vuln:` 的基础设施/身份节点，并在 `src/wallfacer/deduction/collaboration.py` 中把
  `blast_radius_node_ids` 限制为 `25`（`blast_radius_count` / `omitted_blast_radius_count`）。
- **L3-4 (P0) — 在 2,455 节点的图上，`QueryGraphTool` 与 `InspectWafRulesTool` 的输出无界。**
  在 `src/wallfacer/agentcore/graph_tools.py` 中新增了有界 `limit` 默认值（`50` / `25`，最大 `100`）、
  `_compact_attributes()`（200 字符上限）与截断元数据，并在 `AgentHarness.run()`
  （`src/wallfacer/agentcore/harness.py`）中加入了 `16,000` 字符的工具消息上限。
- **L3-2 与 L3-5 (P1) — `LiveHttpSandbox.replay_task()` 缺少 `canonical_payload_match` 来源标记。**
  将 `canonical_payload_match` 接入 `src/wallfacer/sandbox/live.py`：未修改的静态探针，以及在 WAF
  与真实直连汇聚点两侧均被阻断且经验证确实触发的实弹双路探针（`waf_blocked and sink_triggered`）
  会打上 `canonical_payload_match=True`；未触发汇聚点的智能体改写仍会打上 `False`，
  从而使 D1 的守卫机制能够保护门控判定。
- **L3-3 (P1) — `verify --collaborate --chain <id>` 静默跳过了 `MITIGATED` 链条上仍处于开放状态的 `PARTIAL`/`UNKNOWN` 门控。**
  在 `AsyncCollaborationCoordinator`、`CollaborationBlackboard`、`WorkspacePipelineService.collaborate()`
  与 CLI `verify --collaborate --chain` 中新增了可选开启的 `include_mitigated=False`，
  既保留了默认的 P1 剪枝，又允许显式的单链条验证。

L3-1 至 L3-6 的回归测试位于 `tests/test_l3_live_iteration.py`。

---

## 8. 第 3 部分 — 白盒抽取、零模板动态合成、运行时 EDR 与蓝队闭环 (2026-12-07)

在 L3-1..L3-6 之上，第二轮全栈 L3 迭代打通了端到端的蓝队闭环（**白盒 AST/路由/参数分析 -> 动态探针合成 -> 运行时 EDR 窗口观测 -> 上下文感知的补救与闭环证明 -> 可执行的 Markdown 报告**）：

### 能力与实测结果

| 能力 / 场景 | 已验证范围与观测输出 |
| --- | --- |
| 白盒 Express/TS 抽取 (`collectors/code_ts.py`) | 解析出 ES/CJS `module_hint`（修复了 `2fa.verify` 与 `fileServer.verify` 的冲突）、`app.use(...)` 挂载点、同文件 1 跳辅助函数，以及 HTTP 参数（`body:email, password`；`query:to`；`query:q`；`path:file`）。`juice-shop-lab` 中与路由关联的汇聚点从 **11 -> 16** 增长（136 个 `CODE_ENDPOINT` 节点）。 |
| 无需探针的 SQLi 登录绕过（`POST /rest/user/login`、`--sandbox live --allow-synthesis`、**`probes.json` 中没有静态探针**） | 自动抽取 `body_params=['email', 'password']`，填充同名字段并加上 `' OR '1'='1'--`，验证 `live-target-probe:waf` -> `403`、`live-target-probe:direct` -> `200`（通过 JWT token 正则判定 `sink_triggered=True`），`gate-p3-waf` -> **`blocked / sandbox_confirmed`**。 |
| 实弹栈上真实的 `OPEN -> CLOSED` 闭环证明 | 从一条 `EXPLOITABLE`（`OPEN`）的 `/rest/user/login` 链条出发，`MinimalCostClosurePlanner.plan_remediations(..., store=store)` 选出了 `waf_virtual_patch`，且 `close_chain()` 验证了 `ProofOfClosureResult.closed == True`（`sandbox_tier=SandboxTier.LAB`、`5` 条闭环证据、`status=closed`）。 |
| 实弹 LLM + Neo4j `--save-run` Markdown 产物包（`GET /rest/products/search`） | `2,478` 个节点 / `2,991` 条边；`gate-p3-waf = blocked / sandbox_confirmed`；`save_run_audit()` 持久化了 `summary.json`、`chains.json`、`audit_log.json`、`report.sarif.json` 以及紧凑且已脱敏的 `report.md`（Executive Summary 表格、精简的 CVE 计数、Gate Matrix 表格、带围栏的代码补丁）。 |
| 运行时 EDR 验证（`S4-1`–`S4-4`：`sandbox/edr_plane.py`、`WazuhIndexerClient`、`LiveHttpSandbox.observe_edr`） | `MockEdrControlPlane.export_snapshot()` 逐字段匹配了 `examples/juice-shop-lab/sources/edr/wazuh/wazuh-edr.json`；针对 `https://127.0.0.1:9200` 的实弹只读查询在 `.env.local` 未配置 `WAZUH_INDEXER_URL` / `WAZUH_INDEXER_USER` / `WAZUH_INDEXER_PASSWORD` 时优雅地返回了 `query_error`（`HTTP 401`）。 |
| 上下文感知的闭环 + `wallfacer workspace init --auto` | 定制 WAF（`coraza`/`safeline`/`nginx`）、Express/TS 文件:行级代码补丁、Wazuh XML `<active-response>` 以及容器范围内的边界规则（`tests/test_context_aware_closure.py`、`tests/test_workspace_discovery.py`）。 |
| Open-P1 `/redirect` LLM 协作上的诚实实弹局限 | 第 1 轮探针 `?to=http://127.0.0.1/` 在 WAF 上命中 CRS 规则 `920350`（`403`），在直连靶标上返回 `406`（`sink_triggered=False`）；第 2 轮 LLM ReAct（`strategist:react:1`）在发出允许列表绕行重试之前就超出了其 `64,000` token 上限（`68,766`）。 |
