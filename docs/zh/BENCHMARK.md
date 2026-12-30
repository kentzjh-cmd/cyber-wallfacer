# 量化评测基准 (`wallfacer-core-eval-v1`)

> 基线提交目标：Sprint 2（`S2-1`–`S2-3`，Issue `#9`）  
> 套件定义：[`benchmarks/eval/cases.json`](../../benchmarks/eval/cases.json)  
> 机器可读基线：[`benchmarks/eval/baseline.json`](../../benchmarks/eval/baseline.json)  
> 运行器：[`scripts/run_eval.py`](../../scripts/run_eval.py)

---

## 1. 目的与方法论

单靶标实弹实验室（例如置于雷池 CE 之后的 OWASP Juice Shop）可以验证端到端的管线连通性，但容易对固定的探针画像过拟合，并且需要沉重的容器/虚拟机编排。

`wallfacer-core-eval-v1` 提供一个**零依赖、亚秒级的量化回归基准**，构建于 `SecurityGraph` + `DeterministicEntityAligner` + `WallbreakerDeductionEngine` + `AsyncCollaborationCoordinator` 之上，在四个必备场景中同时驱动 `LocalRuleSandbox` 与进程内回环 HTTP 桩（`LiveHttpSandbox`）：

1. **真阳性（`tp`，6 个用例）** — 缺失 WAF、`detection_only` 型 WAF、解析器差异绕过（缺少 `urldecode` 变换）、未覆盖的 SSRF 规则、未标注的低影响 CMDi（用于验证 P0 `ImpactLevel` 解耦），以及带触发汇聚点的实弹 HTTP WAF 透传。
2. **负例 / 抗误报（`tn`，6 个用例）** — 参数化的 `false_positive=True` 汇聚点、已强制的 `AUTH_MIDDLEWARE`、隔离的内部 `NETWORK_ENTRY`、在线阻断的 `EDR_AGENT` + `EDR_POLICY` 剪枝、孤立的未挂载汇聚点，以及实弹 HTTP 的良性未触发响应。
3. **WAF 阻断（`waf_block`，4 个用例）** — Coraza 的 SQLi/CMDi 阻断规则，以及雷池风格的 HTTP `403` + `event_id` 单轮收敛。
4. **配置漂移与路由重写（`drift`，4 个用例）** — Nginx/Ingress 的 `rewrite_target` 对齐、基于 IP 的 EDR↔Host 身份对齐、WAF `block -> detection_only` 漂移，以及路由不匹配导致的无效探针追踪（`drift-04-live-http-route-mismatch-wasted`，作为 Sprint 3 上下文对齐的显式基线锚点保留）。

---

## 2. 确定性基线 (`benchmarks/eval/baseline.json`)

| 指标 | 基线值 |
| --- | --- |
| 通过用例数 | **20 / 20 (100.0%)** |
| TP / FP / TN / FN | **7 / 0 / 13 / 0** |
| 召回率 | **1.0000** |
| 精确率 | **1.0000** |
| 误报率 (FPR) | **0.0000** |
| 门控判定准确率 | **19 / 19 (1.0000)** |
| 发出探针数 / WAF 触发数 | **8 / 5 (62.5%)** |
| 无效探针数 | **0 (0.0%)** |
| 未执行的探针数 | **1** (`no_probe_match` / `probe_executed=False`) |
| Token (`prompt` / `completion` / `total`) | **0 / 0 / 0**（确定性的零 LLM 基线） |
| 延迟 (`total` / `P50` / `P95` ms) | **52.73 / 1.17 / 6.79**（冻结基线；延迟与机器相关，因此本地重跑的结果会有差异） |
| S5-3 结论强度违规 | **0**（全部 L0 `local_rule` 与 L1 `twin` 用例严格为 `static_analysis`；`scripts/run_eval.py` 在出现违规时**直接报错**，而不是把它作为一项指标报告出来） |

### 分类明细

| 类别 | 通过 | 发出探针数 | WAF 触发数 | 无效探针数 | 未执行的探针数 | P50 (ms) |
| --- | --- | --- | --- | --- | --- | --- |
| `tp` | 6 / 6 | 2 | 0 | 0 | 0 | 0.76 |
| `tn` | 6 / 6 | 1 | 0 | 0 | 0 | 0.65 |
| `waf_block` | 4 / 4 | 4 | 4 | 0 | 0 | 3.65 |
| `drift` | 4 / 4 | 1 | 1 | 0 | 1 | 1.17 |

### 2.1 多模型 LLM 评测 (`S3-6`，M3-A 闭环)

> **历史基线归档**：下表记录历史双 Agent `ThreatStrategistAgent` 的归档评测基线（`2026-12-07`）；该 Agent 已在 N6/N7 移除，历史实测数据原样保留。

2026-12-07，`wallfacer-core-eval-v1` 搭配 `ThreatStrategistAgent`（`VerificationContextCompiler` + 预检派发守卫 + 紧凑的观测序列化），针对两个不同的真实 OpenAI 兼容 LLM 模型执行：

| 运行器 / 模型 | 通过用例数 | 召回率 | 精确率 | FPR | 门控准确率 | 发出探针数 | WAF 触发数 | 无效探针数 | 智能体轮次 | 总 Token (`avg/turn`) | 延迟 (`total` / `P95`) |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 确定性（零 LLM） | **20 / 20 (100.0%)** | **1.0000** | **1.0000** | **0.0000** | **19 / 19 (1.0000)** | 8 | 5 | 0 (0.0%) | 0 | 0 (`0`) | 52.7 ms / 6.8 ms |
| `glm-5.3-flash` | **18 / 20 (90.0%)** | **1.0000** | **1.0000** | **0.0000** | **17 / 19 (0.8947)** | 10 | 6 | 1 (10.0%) | 36 | 137,533 (`~3,820`) | 557.9 s / 79.7 s |
| `deepseek-v4.1-flash` | **13 / 20 (65.0%)** | **0.8571** | **1.0000** | **0.0000** | **12 / 19 (0.6316)** | 2 | 1 | 0 (0.0%) | 14 | 77,868 (`~5,562`) | 821.0 s / 131.9 s |

关键观察：
- **所有模型均为零误报（`FPR = 0.0000`、`Precision = 1.0000`）且零 `S5-3` 违规**：证据支撑的守卫（`enforce_verdict_evidence`、`SandboxTier.confirms_empirically` 与 `canonical_payload_match`）即使在模型拒绝调用工具时，也能阻止幻觉出的 `BLOCKED`/`BYPASSED` 或被抬高的 `sandbox_confirmed` 论断。
- **Token 预算纪律已验证**：紧凑的 `react_to_observations()` 上下文序列化将平均 Token 用量控制在 `glm-5.3-flash` 的 `~3,820` tokens/轮（`122,402` prompt + `15,131` completion），以及 `deepseek-v4.1-flash` 的 `~5,562` tokens/轮（`72,828` prompt + `5,040` completion）。
- **失效模式分析**：
  - `glm-5.3-flash` 取得了 `1.0000` 的召回率，仅在两个 `drift` 边界用例上出现分歧：`drift-01-nginx-rewrite-prefix`（被改写的载荷触发 `canonical_payload_match=False` 的失效保护）与 `drift-04-live-http-route-mismatch-wasted`（从 `VerificationContext` 识别出路由不匹配，拒绝派发一个不会执行的探针，使 `gate-p3-waf` 停留在 `partial`）。
  - `deepseek-v4.1-flash` 经常以纯文本作答而不发出 `dispatch_verification_task` 工具调用（20 个用例中只发出了 2 个探针），从而安全地把 7 个 `PARTIAL` 门控留在 `needs_sandbox_check`，而不是伪造判定结论。

复现多模型 LLM 评测（凭据从 `.env.local` 或环境变量读取）：

```bash
PYTHONPATH=src python3 scripts/run_eval.py \
  --use-llm --llm-model glm-5.3-flash \
  --baseline benchmarks/eval/baseline.json \
  --format json --output /tmp/eval-glm.json
```

---

## 3. 复现与回归差异命令

运行基准，并在任何用例或指标相对基线发生回归时失败：

```bash
PYTHONPATH=src python3 scripts/run_eval.py \
  --baseline benchmarks/eval/baseline.json \
  --fail-on-regression
```

输出完整 JSON 以进行模型/提示词的 A/B 对比（例如 Sprint 2 重构前后，或 Sprint 3 集成 `VerificationContextCompiler` 前后）：

```bash
PYTHONPATH=src python3 scripts/run_eval.py \
  --format json \
  --baseline benchmarks/eval/baseline.json \
  --output /tmp/eval-candidate.json
```

---

# Phase 0 静态审计基准 (`phase0-sast-v2-semgrep`)

> 跟踪 issue：[#18](https://github.com/kentzjh-cmd/cyber-wallfacer/issues/18)、[#20](https://github.com/kentzjh-cmd/cyber-wallfacer/issues/20)  
> 语料库：**OWASP Benchmark for Python v0.1**（GPL-3.0，**未内置** — 在固定提交上克隆）  
> 引擎：**Semgrep OSS `1.188.0`**（`--config p/default`，SARIF 2.1.0 由 `CodeCollector` 采集）  
> 机器可读基线：[`benchmarks/phase0/baseline.json`](../../benchmarks/phase0/baseline.json)  
> 物化脚本：[`scripts/fetch_owasp_benchmark.py`](../../scripts/fetch_owasp_benchmark.py)  
> 运行器：[`scripts/eval_phase0.py`](../../scripts/eval_phase0.py)

## P1. 目的与方法论

`wallfacer-core-eval-v1` 度量的是**链级**引擎。它无法度量 **Phase 0**
（外部 SAST 采集 + 结构化的路由/鉴权/调用图分析以及 LLM 分析审计），因为该阶段此前从未
针对真实源码运行过：唯一的固定装置是合成的 `examples/orders-benchmark` 工作空间
（3 个端点、2 条 SARIF 规则）。

`phase0-sast-v2-semgrep` 用 OWASP Benchmark 填补了这一空白，它自带官方真值
（`expectedresults-0.1.csv`：类别、CWE，以及每个测试用例是否包含*真实*漏洞）。
汇聚点检测外包给 Semgrep OSS（`p/default`），而面壁者则通过 CWE 优先的分类把 SARIF
检出规范化为 `VulnType`、规范化源坐标，并抽取 Python 路由、鉴权守卫以及
`CODE_ENDPOINT -[:CALLS]-> CODE_SINK` 边。

* **语料库** — 1 230 个 Flask 测试用例（452 个真阳性 / 778 个标注为误报）。
* **计分子集** — 五类在范围内的漏洞类别：
  `sqli`（CWE-89）、`cmdi`（CWE-78）、`pathtraver`（CWE-22）、`codeinj`（CWE-94/95）以及
  `deserialization`（CWE-502）→ **311 个在范围用例**。
* **范围外文件** — `xss`、`xxe`、`ldapi`、`xpathi`、`weakrand`、`hash`、
  `securecookie`、`trustbound`、`redirect`（919 个文件）。这些文件上的检出结果会
  单独报告，且**不**参与计分。
* **粒度** — 文件级（真值是按测试用例标注的）：当采集器在某个文件中至少输出一条
  `vuln_type == C` 的 `CODE_SINK` 时，该文件即视为在类别 `C` 上被检出。无关的
  `UNKNOWN` 检出（例如 Flask 的 `CWE-614` `secure-set-cookie` 告警）不计入类别 `C`
  的误报。
* **指标** — 分类别与整体的精确率 / 召回率 / F1，外加运行时长、节点数与边数、
  **路由到汇聚点的连通性**（`calls_edge_count` 与 `linked_sink_count`）、
  **结构化解析器无法解析的文件数**（`unparsed_file_count`）、
  **词表覆盖率**（`vocabulary_coverage`，即落入已知漏洞类别的检出占比），以及
  **幂等性**检查（连续两次运行必须产生完全相同的节点集与边集）。

> **边唯一性。** `calls_edge_count` 统计的是**唯一**的 `(endpoint, sink)` 对，`edge_count` 统计的是**互不相同**的 `(source, target, relation)` 边，二者衡量的都是图的连通性而非采集器的边发射次数。同一文件内同一规则的重复发现会聚类为单个汇聚点节点，并且采集器对每个 `(source, target, relation)` 至多输出一条 `CALLS` 边；`tests/test_collectors.py` 与 `tests/test_phase0_eval.py` 中的回归测试锁定了该不变式，避免任何指标再次被重复边虚增。

> **解释器要求。** 语料库面向 **Python 3.12+**：1 230 个文件中有 472 个使用了
> PEP 701 f-string（同类引号嵌套），在 3.12 之前会触发 `SyntaxError`。在
> Python 3.10 / 3.11 上，结构化的路由/调用图解析器会静默丢失 38 % 的语料。
> 因此该门控在 CI 中**仅**在 3.12 上运行，并且 `unparsed_file_count` 被纳入
> 基线，从而确保盲区不会再悄无声息。
>
> 在较旧解释器上的运行结果与基线**不可比**：它分析的是更小的语料，
> 因此由其推导出的每个计数也更小。`scripts/eval_phase0.py` 现在会通过
> 重新检查每个未解析文件的原因（`SyntaxError` = 解释器无法读取该文件，
> 其他情况 = 本次运行的缺陷）把这一情形与真实回归区分开来：解释器差距会
> 报告为**"在该解释器上无法进行基线比较"**并返回退出码 **3**，
> 而真实回归仍保持退出码 **1**。
> `make phase0-eval` 会把退出码 3 转成一行明确的 `[phase0] SKIPPED`，
> 而不是一次误导性的失败；棘轮本身仍由 CI 在 3.12 上强制执行。

## P2. 确定性基线 (`Semgrep OSS 1.188.0`，`p/default`)

| 指标 | 基线值 |
| --- | --- |
| 在范围用例 | **311**（共 1 230 个语料文件） |
| 整体精确率 | **0.4906** |
| 整体召回率 | **0.4298** |
| 整体 F1 | **0.4581** |
| TP / FP / FN | **52 / 54 / 69**（`wrong_type_detections = 0`） |
| 检出 | 442 个汇聚点（388 个已关联、691 条 `CALLS` 边）、2 460 个端点、3 344 个节点、1 079 条边 |
| 运行时长 | ≈ 5 s（SARIF 采集 + AST 路由/调用图扫描，1 230 个文件） |
| 幂等 | **true** |
| 不可解析文件 | **0**（盲区计数器，必须保持为 0） |
| 词表覆盖率 | **0.724**（`CMD_INJECTION` 18 / `CODE_EXEC` 53 / `DESERIALIZATION` 66 / `OPEN_REDIRECT` 2 / `PATH_TRAVERSAL` 4 / `SQLi` 12 / `WEAK_CRYPTO` 37 / `XSS` 71 / `XXE` 57 / `UNKNOWN` 122） |
| 范围外检出 | 214（不计分） |

### 分类别明细

| 类别 | TP | FP | FN | 精确率 | 召回率 | F1 |
| --- | --- | --- | --- | --- | --- | --- |
| `SQLi` | 5 | 0 | 0 | 1.0000 | 1.0000 | 1.0000 |
| `CMD_INJECTION` | 7 | 7 | 6 | 0.5000 | 0.5385 | 0.5185 |
| `PATH_TRAVERSAL` | 2 | 2 | 63 | 0.5000 | 0.0308 | 0.0580 |
| `CODE_EXEC` | 20 | 33 | 0 | 0.3774 | 1.0000 | 0.5479 |
| `DESERIALIZATION` | 18 | 12 | 0 | 0.6000 | 1.0000 | 0.7500 |

### 已知基线缺口（后续各层的改进目标）

| # | 缺口 | 证据 |
| --- | --- | --- |
| 1 | `p/default` 下 `PATH_TRAVERSAL` 的召回率为 **0.0308**（63 个 FN）：`p/default` 很少标记动态的 `open()` / `codecs.open()` 路径 | `benchmarks/phase0/baseline.json`；面向自定义 Semgrep 规则包（`dev/sast/lab.rules.yaml`）与 LLM 审计的改进目标 |
| 2 | `CODE_EXEC`（P=0.3774）与 `DESERIALIZATION`（P=0.6000）仍包含过程内已净化的/常量用例 | 面向 L5 LLM 裁决（`CodeAuditAgent` + `ReviewAstFindingTool`）的改进目标 |
| 3 | `UNKNOWN` 占 442 个汇聚点中的 122 个（`CWE-614` `secure-set-cookie` x120、`CWE-93` `request-data-write` x2） | 超出当前 `VulnType` 范围；通过 `vocabulary_coverage` 跟踪 |
| 4 | Semgrep 在该语料上已输出 `XSS`（71）、`XXE`（57）与 `OPEN_REDIRECT`（2） | 在 Phase 0 计分范围扩展之前，当前计入 `out_of_scope_detections` |
| 5 | 在 `P0-4b` 之前，无法解析的文件会被**静默跳过** | 已修复：`CodeCollector.unparsed_files` + `unparsed_file_count` 棘轮 |
| 6 | 绝对路径 SARIF URI 此前会破坏 `CODE_ENDPOINT -[:CALLS]-> CODE_SINK` 的绑定（`0` 条 `CALLS` 边） | 在 `#20` 中修复：`canonicalize_uri(..., repo_roots=...)` + `calls_edge_count`/`linked_sink_count` 棘轮 |
| 7 | 采集器会为同一条重复发现重复输出同一条 `CALLS` 边，导致 `calls_edge_count` 计入冗余副本（输出 745 条 vs. 691 条唯一边） | 在 `#196` 中修复（汇聚点聚类 + 边去重）：基线现记录**唯一**边，并由 `tests/test_collectors.py` 锁定“每个 `(source, target, relation)` 至多一条边”的不变式 |

## P2.1 L2 词表 — 在真实 Semgrep 规则集上的分类质量

为了在非 Python 规则上同样验证分类层（L2），采集器被指向了 Juice Shop 实验室随附的
**真实 Semgrep OSS 1.186.0 规则集**
（`examples/juice-shop-lab/sources/code/semgrep.sarif.json`，46 个汇聚点）：

| 类别 | 数量 | 规则（CWE） |
| --- | --- | --- |
| `PATH_TRAVERSAL` | 21 | `path-join-resolve-traversal`（CWE-22）、`fs-read-concatenated-path`（CWE-22）、`express-res-sendfile`（CWE-73） |
| `UNKNOWN` | 13 | `hardcoded-hmac-key`（CWE-798）、`jwt-hardcode`（CWE-798）、`directory-listing`（CWE-548）、`remote-property-injection`（CWE-522）、`detect-non-literal-regexp`（CWE-1333）、`unsafe-formatstring`（CWE-134） |
| `CMD_INJECTION` | 3 | `child-process-non-literal`（CWE-78） |
| `CODE_EXEC` | 3 | `eval-detected`（CWE-95）、`code-string-concat`（CWE-95） |
| `SQLi` | 3 | `sequelize-injection-express`（CWE-89）、`sequelize-raw-query-interpolation`（CWE-89） |
| `XSS` | 2 | `xss.pug.explicit-unescape`、`unknown-value-with-script-tag`（CWE-79） |
| `OPEN_REDIRECT` | 1 | `express-open-redirect`（CWE-601） |

两条经验已固化到实现之中：

1. **CWE 必须优先。** `python.lang.security.audit.templates-injection`（CWE-1336）此前
   被按字面规则 id 分类，而 `dynamic-eval-detected`（CWE-95）则完全未被识别为代码执行。
2. **子串匹配不可接受。** 文本回退的首版实现匹配的是裸词元 `rce`，而它同样出现在
   `source` 内部——于是每一条硬编码凭据规则都被归类为 `CODE_EXEC`。现在回退逻辑
   匹配的是**词序列**（`("rce",)`、`("eval", "detected")`、`("child", "process")`）。

`UNKNOWN` 是诚实的答案，而非缺陷：它标记的是词表尚未覆盖的弱点类别所对应的检出
（Cookie 属性、弱哈希、硬编码密钥、ReDoS）。`vocabulary_coverage` 指标跟踪这一缺口，
并属于基线棘轮的一部分。

## P3. 复现与回归差异命令

物化语料库（需要网络；结果缓存在 `.cache/` 中），然后执行评测（要求 `PATH` 中或
`SEMGREP_BIN` 指向 `semgrep` 1.188.0）：

```bash
make phase0-fetch
make phase0-eval          # fails on any metric or CALLS-edge regression against the baseline
```

手动调用并输出完整 JSON 报告，或强制 Semgrep 重新扫描：

```bash
SEMGREP_BIN=/path/to/semgrep PYTHONPATH=src python3 scripts/eval_phase0.py \
  --cache-dir .cache/owasp-benchmark \
  --baseline benchmarks/phase0/baseline.json \
  --fail-on-regression \
  --rescan \
  --json /tmp/phase0-report.json
```

刷新基线（仅在跟踪 issue 中有明确理由时才可执行——该门控是棘轮，因此任何有意为之的
"精确率优先"取舍都必须记录在其中）：

```bash
PYTHONPATH=src python3 scripts/eval_phase0.py \
  --cache-dir .cache/owasp-benchmark \
  --write-baseline benchmarks/phase0/baseline.json
```

---

# 实弹实验室闭环指标 (`searxng-lab`，真实上游靶标)

> 含证据表与复现命令的完整报告：[`docs/SEARXNG_LAB_REPORT.md`](SEARXNG_LAB_REPORT.md)  
> 靶标：SearXNG（真实上游项目），提交 `41017942909eb759cf3f0ed820d7b8001582ef0a`  
> 工作空间：`examples/searxng-lab/`（已归档移除）

## L1. 目的

`wallfacer-core-eval-v1` 在合成用例上度量**引擎**；Phase 0 棘轮在真实语料上度量**静态审计器**。
两者都无法证明在生产项目上的完整白盒闭环。本节记录该闭环在真实上游靶标上的实测数字，
使平台的论断始终绑定到观测数据而非架构图。

## L2. 实测数字

| 阶段 | 指标 | 数值 |
| --- | --- | --- |
| SAST | 检出（Semgrep 1.188.0，`p/default` + 4 条平台规则） | **182** |
| SAST | 语料规模 | 3.06 MB SARIF（`sources/code/semgrep.sarif.json`） |
| 同步 | 节点数 / 边数 / 已同步层数 | **2 557 / 2 931 / 5 of 5** |
| 对齐 | 跨层边（`a.layer <> b.layer`） | **528** |
| 对齐 | 未对齐节点 | **0** |
| 逆推 | Kill Chain | **152** |
| 逆推 | 具备源点到汇聚点路径的链条 | **20** |
| 逆推 | 被标记为 `candidate: no route reaches the sink` 的链条 | 132 |
| 验证 | 已验证链条 | `searxng-lab:sink:0ebe529a95adf6c7:ssrf:1`（CWE-918） |
| 验证 | `verification_level` | **sandbox_confirmed**（实弹容器 + 实弹 CRS） |
| 验证 | 被绕过的门控 | `initial_access`、`waf_bypass`、`edr_evasion`（运行时确认） |
| 验证 | 被阻断的门控 | `perimeter_exposure` |
| 验证 | 运行时 EDR 观测 | 在探针窗口内查询 Wazuh Indexer：工作负载智能体（`wazuh-agent-005`）在汇聚点触发时为 **0 条告警** -> `edr_silent_observed` |
| 验证 | EDR 智能体归因 | 通过图关系 `DEPLOYED_ON -> MONITORED_BY` 解析（而非取爆炸半径中的第一个智能体） |
| 闭环 | 跨 5 层的排序补救方案 | **6**（含 `edr_policy_harden`，仅在运行时观测推翻了快照结论后才输出） |
| 基线 | 运行时 Trivy CVE | **2 248**（CRITICAL 30 / HIGH 378 / MEDIUM 1 060 / LOW 779） |

## L3. 实弹回放对照

SSRF 判定建立在回放加对照之上，而不是单凭一次 200 响应：

| 变体 | 响应 | 含义 |
| --- | --- | --- |
| WAF 入口，已签名，`https` 目标 | **200** + `<svg` 响应体 | WAF **未**阻断；服务端抓取确已发生 |
| 直连目标，已签名，`https` 目标 | **200** + `<svg` 响应体（98 B） | 与 WAF 路径完全一致 -> 缺口在 WAF 而非应用 |
| 未签名请求 | **400** | HMAC 门控有效（探针有效性对照） |
| 明文 `http://` 目标 | **400**（`Protocol "http" is disabled`） | 出站协议允许列表有效 |
| 在宿主机侧抓取内部金丝雀 | **000** | 金丝雀**仅**在容器网络内可达，因此 200 响应体只可能来自服务端 |
| 探针窗口内的 EDR 告警查询 | `wazuh-agent-005` 为 **0 条告警**（921 条历史告警证明查询链路可用） | EDR 并未观测到该活动：静态的 `policy_mode=block` 姿态并未反映运行时覆盖 |

## L4. 合并时的回归门控状态

| 门控 | 结果 |
| --- | --- |
| `wallfacer-core-eval-v1` | **20 / 20 (100%)**，各项差值均为 `0.0` |
| Phase 0 静态审计（Python 3.12，基线解释器） | **无回归** — P=0.4906 R=0.4298 F1=0.4581 (TP=52 FP=54 FN=69) |
| Phase 0 静态审计（Python 3.10，较旧解释器） | `[phase0] SKIPPED`（exit 0）—— 固定版本的语料需要 PEP 701 f-string（>= 3.12）；解释器差距**不**算回归，但采集器缺陷仍然是回归 |
| 单元测试 / 覆盖率 | **471 OK** / **88.94%**（>= 85% 棘轮） |
| `make check` | **exit 0** |

---

# 真实产品按层精确率/召回率（N4-4）

> 发布文档：[`benchmarks/real/per_layer_metrics.json`](../../benchmarks/real/per_layer_metrics.json)  
> 夹具清单：[`benchmarks/real/fixtures.json`](../../benchmarks/real/fixtures.json)  
> 发布脚本：[`scripts/run_per_layer_metrics.py`](../../scripts/run_per_layer_metrics.py)

## R1. 目的

N1-5 基线（[`benchmarks/real/README.md`](../../benchmarks/real/README.md)）证明离线真实产品运行器可用。本节**发布**它产出的按层数字，让读者看到真实、未修改上游产品上每一层的召回率与精确率，而不是单个聚合值。

## R2. 已发布的按层指标（`wallfacer.per_layer_metrics.v1`）

| 产品 | 夹具 | 层 | 期望 | 发现 | TP | 召回率 | 精确率 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| gogs | gogs-v0.14.4-offline | cloud | 2 | 464 | 2 | 1.00 | 0.0043 |
| gogs | gogs-v0.14.4-offline | code | 1 | 200 | 1 | 1.00 | 0.0050 |
| searxng | searxng-offline | cloud | 1 | 139 | 1 | 1.00 | 0.0072 |
| searxng | searxng-offline | code | 1 | 139 | 1 | 1.00 | 0.0072 |

按夹具汇总：gogs 在 664 条链上 `noise_reduction=0.6988`，searxng 在 278 条链上 `noise_reduction=0.5000`。两者 `all_expected_matched=true`，即每个标注期望都被找到（召回率 = 1.00）；按层精确率仍然很低，因为同一层还承载着数百条未标注的候选链——夹具标注刻意很小，所以这里的精确率是下限而非上限。

## R3. 可选经验层级

经验验证仍排在 `compose`/`lab` 之下：`EMPIRICAL_TIER_ORDER` 为 `rule < twin < compose < lab`，声称经验层级的发布会记录其等级（`empirical_tier_rank`），让读者看出它不是等价的结论强度。上面的发布文档是确定性离线快照运行（`empirical=false`）。

## R4. 复现

```bash
PYTHONPATH=src python3 scripts/run_per_layer_metrics.py \
    --fixtures benchmarks/real/fixtures.json
```

脚本会重写 [`benchmarks/real/per_layer_metrics.json`](../../benchmarks/real/per_layer_metrics.json)、打印上表，并在任一标注期望未命中时以非零退出。

---

# LLM 增量发现与统一实弹基线

## D1. 核心成功准则

除了融合蓝队全知视角之外，Cyber Wallfacer 的另一项核心设计目标是**借助 LLM/Agent 实现超越传统确定性扫描器与固定探针画像的深层次风险与漏洞发现**。如果仅以总链数或总回执数衡量进展，就会掩盖某次架构改动究竟是否真正提升了 Agent 的发现上限。

## D2. 强制双层归因口径

仓库中记录的每一轮实弹验证都必须明确拆分以下两层指标：

| 层级 | 覆盖范围 | 度量目标 |
| --- | --- | --- |
| 确定性基线层（0 Token） | 静态收集器（`Semgrep`、`Trivy`、IaC/代理预热）、确定性实体对齐、预设 `probes.json` 回放 | 零 LLM 基线下限；确保框架重构不会引起确定性覆盖回归 |
| LLM 增量发现层（`llm_incremental_discovery`） | `ConfigReconAgent` 产出的 `AGENT_ANCHORED` 跨层对齐边、`CodeAuditAgent` 挖出的代码/业务逻辑缺陷、`WallbreakerAgentEngine` 跳出预设 `probes.json` 自主执行的多角色有状态 HTTP 探测，以及附带已验证 `HttpReceipt` 落盘的 `obs:stateful:*` / `sink:stateful:*` 实证发现 | 衡量 LLM 实际贡献的增量发现深度，同时追踪“探索线索 → 持久化实证发现”转化率以及任何阻碍写回的框架缺陷 |

## D3. 统一纵向追踪规范

1. **按靶场维护单一连续基线序列**：每轮实弹回归结果统一追加至脱敏 JSON 基线台账（例如 [`examples/dolibarr-benchmark/results/single-agent-20261224.json`](../../examples/dolibarr-benchmark/results/single-agent-20261224.json)）及对应双语实验报告（[`docs/DOLIBARR_LAB_REPORT.md`](../DOLIBARR_LAB_REPORT.md) / [`docs/zh/DOLIBARR_LAB_REPORT.md`](DOLIBARR_LAB_REPORT.md)），同时保持历史里程碑基线（如 `regression-summary.json`）不可变。
2. **深度优先预算纪律**：不得对内部发现 Agent（`ConfigReconAgent`、`CodeAuditAgent`、`WallbreakerAgentEngine`）施加过小预算导致其在 `record_*` 写回前被截断；每轮同时追踪探索广度与最终落盘的 `AGENT_ANCHORED` / 有状态实证发现数。
3. **严格脱敏**：提交任何实弹基线产物前，必须剥离所有主机名、非回环 IP、本地文件路径、凭据、Cookie、用户名及 LLM API 端点。

## D4. Phase 4 双栈回归汇总（排除模型变量的受控评估，`main@2ce8b94`）

在 Phase 4（`P4-A`..`P4-D`，PR #150）与评审加固（PR #151）合并后，我们对 **PHP（Dolibarr 24.0.4）** 与 **Java（RuoYi-Vue v3.9.3）** 执行了并行实弹回归，并严格剥离模型风格差异（`MiniMax-M3.1-Flash` 深度展开 vs `glm-5.3-flash` 快速收敛），按同模型对照给出真实框架收益：

| 靶场与对照组 | 基线（P4 前 / N6 前） | P4 后（`main@2ce8b94`） | 排除模型变量后的框架结论 |
| --- | --- | --- | --- |
| **Dolibarr 24.0.4 · 同模型 GLM 对照**（`20261224T171709Z-80c0df` vs `20261225T053625Z-daf8e4`） | `20` 步 / `760,799` tok；`138` 条含 `sandbox_confirmed` 门禁；`0` 条 `sandbox_confirmed exploitable`；`6` 个有状态节点 | `28` 步 / `1,398,456` tok（`3m40s`）；**`171` 条含 `sandbox_confirmed` 门禁（`+24%`）**；**`3` 条 `sandbox_confirmed exploitable`**（命中全部 3 类核心目标）；**`8` 个有状态节点**（新增 `/public/recruitment/view.php`、`/viewimage.php`） | 在同一快收敛模型下，N6+P4 实质抬高了真实沙箱可利用转化率；`P4-C` 传播 `+1` 条兄弟链，PR #151 WAF 护栏实弹拦截 `2` 次跨路由非同源传播 |
| **Dolibarr 24.0.4 · 确定性 P4-A 咽喉点**（323 链图谱，模型无关） | #1 `proxy:43-backend:nginx`、#2 `authm:dolibarr:api_key`、#3 `proxy:caddy:/admin` | **#1 `/install/inc.php`**（`frontier_risk_reduction=1009.7–1039.5`，`top_cut=36`）、#2 `proxy:43-backend:nginx`（`647.9–659.5`，`top_cut=34–35`）、**#3 `/admin/tools/ui/components/test_buttons.php`**（`132.0`，`top_cut=3`） | 在 MiniMax（`20261225T051612Z-395406`，第 52 步因配额中断）与 GLM 完整轮次中完全一致复现 |
| **RuoYi-Vue v3.9.3 · Stage 3 同模型 GLM 对照**（`20261225T040441Z-601e1f` vs `20261225T052857Z-3a69a7`） | `138` 条链；`12` 次 `record_gate_verdict` -> `12` 条链（`1.00` 条/次）；`75` 条 `mitigated` | **`230` 条链（`+67%`）**；**`9` 次 `record_gate_verdict` -> `22` 条链**（`+13` 条兄弟链传播；**`2.44` 条/次**，单链调用降 `59%`）；`155` 条 `mitigated`；`7` 个有状态节点 | 验证了 `P4-C` 在不放松 `enforce_verdict_evidence` 下的真实降本提效；详见 [`docs/zh/JAVA_LAB_REPORT.md`](JAVA_LAB_REPORT.md) 第 11 节 |

**诚实记录的待跟进项**：
1. Dolibarr 上 **MiniMax 对 MiniMax 满跑**的 `P4-C` 整轮 Token 降幅仍有待补测（本轮 MiniMax 在第 52 步触发配额 HTTP 429 前，7 次有效 `record_gate_verdict` 已额外传播 `+6` 条同源链，达 `1.86` 条/次；PR #151 收紧 `ControlLayer.WAF` 同源范围以零跨路由误传播为优先）。
2. 当主模型长程上下文积累到 `~191K` tokens 后切换至中小窗口备模型代理时，需配置 `context_window` 或 `WALLFACER_LLM_CONTEXT_WINDOW`（显式设置为 `128000` 后，Dolibarr GLM 完整轮次在 `3m40s` 内零异常完赛）。


