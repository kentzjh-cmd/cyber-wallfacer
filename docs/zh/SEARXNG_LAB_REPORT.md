# SearXNG 真实生产项目靶场闭环验证报告

> 报告版本：`v1.0`（2026-12-08）  
> 对应代码基线：`main` @ `9c2fb6d`（PR [#43](https://github.com/kentzjh-cmd/cyber-wallfacer/pull/43) 已合入）  
> 靶标：**SearXNG**（真实上游开源项目，commit `41017942909eb759cf3f0ed820d7b8001582ef0a`）  
> 工作区：[examples/searxng-lab/](../../examples/searxng-lab) · 探针契约：[probes/searxng-crs.probes.json](../../examples/searxng-lab/probes/searxng-crs.probes.json)

---

## 0. 结论摘要

**在真实生产级项目上，白盒蓝队闭环成立。** 本次验证不复用任何靶场特例：靶标是未经改造的真实上游代码（仅把既有 `SEARXNG_SECRET` 环境变量接入运行时，这本身也是本轮新增的平台能力），所有判定均由确定性引擎 + 真实容器实弹回放产生，无一条结论来自 LLM 直觉。

| 阶段 | 输入 | 输出 | 判定依据 |
| --- | --- | --- | --- |
| SAST 静态审计 | SearXNG `/srv/app` 全量源码 | **182 findings** | Semgrep 1.188.0（`p/default` + 4 条平台通用规则），SARIF 落盘 `sources/code/semgrep.sarif.json` |
| 五层采集同步 | code / waf / edr / baseline / cloud | **2 557 节点 / 2 931 边**，5/5 `synced` | `source sync --store neo4j` |
| 跨层对齐 | 五层实体 | **528 条跨层边** | `align`（Join Key 命中，`unaligned_node_ids=[]`） |
| Wallbreaker 演绎 | 对齐图谱 | **152 条 Kill Chain**，其中 **20 条有 source-to-sink 路径** | `deduce`（P1→P2→P3 门控） |
| 实弹验证 | 1 条 `LiveProbeProfile` + 运行时 EDR 观测 | `verification_level=sandbox_confirmed`（含 `gate-p1-edr` 实弹复核） | 真实容器 + 真实 CRS + 真实 Wazuh Indexer |
| Proof-of-Closure | 绕过门控 | **5 条排序补救方案**（跨 5 个层） | `close --apply-sandbox`（证据强制） |

**核心发现（真实漏洞，非靶场构造）**：SearXNG 的 `/image` 图片代理存在 **SSRF（CWE-918）**。WAF 未拦截、鉴权 HMAC 未阻断、请求由服务端发起抓取内网资源 —— 该链条被判定为 `initial_access` 与 `waf_bypass` 双 **bypassed**，且结论由实弹回放证据锁定。

**第二个真实发现（同样是运行时证据）**：实弹复核推翻了 EDR 的**快照结论**。静态快照显示 Wazuh 智能体 online 且策略为 `block`，于是 `edr_evasion` 门控被静态判为 blocked；接入运行时告警观测后，探针触发 sink 的窗口内该智能体**0 条告警**（`edr_silent_observed`），门控被翻转为 **bypassed**（`sandbox_confirmed`），链条 `broken_stage` 由 `edr_evasion` 前移到 `perimeter_exposure`，补救方案随之多出一条 EDR 主动响应加固项。快照不能替代运行时证据，这条结论有实测支撑。

**同时修复了 4 项平台通用缺陷**（目标运行时 secret 注入 / 探针 secret 插值 / 闭环资格判定 / 报告可读性）+ 1 项评测基建缺陷（Phase-0 基线可比性判定），全部为通用契约，未写入任何 SearXNG 专属分支逻辑。

---

## 1. 靶标与拓扑

### 1.1 靶标身份

| 项 | 值 |
| --- | --- |
| 上游项目 | SearXNG metasearch（`searxng/searxng`） |
| Commit | `41017942909eb759cf3f0ed820d7b8001582ef0a` |
| 提交时间 | 2026-12-06T17:14:00+01:00（`[upd] web-client (simple): Bump the minor group (#7014)`） |
| 容器内源码路径 | `/srv/app`（只读 source tar 解包） |
| Web 框架 | Flask（`@app.route`），与平台 Python 路由提取器原生匹配 |
| 关键出口 | `searx/webapp.py:1015` `@app.route('/image', methods=['GET'])` |
| 关键 sink | `searx/webapp.py:1036-1043` `http_stream(method="GET", url=url, ...)` |

### 1.2 运行时拓扑（全部监听绑定 `127.0.0.1` 或 docker bridge 网关）

```text
                          lab-shared network (172.21.0.0/16)
                                     │
   client ──127.0.0.1:8081──▶ wallfacer-waf-searxng (CRS / Coraza)
                                     │  Host: searx.lab.local
                                     ▼
                        wallfacer-searxng  (target, :8888)
                        host bind: 127.0.0.1:18081
                        ├─ canary TLS endpoint  :8443  ← 仅容器网内可解析
                        └─ Wazuh agent (wallfacer-searxng.lab.local)

   control plane: wallfacer-neo4j (7475/7688) · wallfacer-wazuh-manager (55000) · indexer (9200)
```

| 组件 | 容器名 | 宿主绑定 | 角色 |
| --- | --- | --- | --- |
| WAF（OWASP CRS / Coraza） | `wallfacer-waf-searxng` | `127.0.0.1:8081` | L3 perimeter + WAF 层，规则 `REQUEST-942-APPLICATION-ATTACK-SQLI.conf` |
| 靶标（SearXNG） | `wallfacer-searxng` | `127.0.0.1:18081` / `172.21.0.1:18081` | 代码层 + 运行时基线 + 内网 canary |
| 图存储 | `wallfacer-neo4j` | `127.0.0.1:7475 / 7688` | `project_id=searxng-lab` |
| EDR | `wallfacer-wazuh-manager` / `-indexer` | `127.0.0.1:55000 / 9200` | 只读快照采集（manager）+ 只读运行时告警查询（indexer） |

> **不新增靶场模板**：遵守 `docs/TASKS.md` §6「靶场模板不新增」冻结边界，本靶标走「项目自带 `environment.yaml` + 既有模板 overrides」，与 `examples/juice-shop-lab/` 并存、互不冲突。

---

## 2. 五层数据源与采集

| 层 | 来源 | 采集方式 | 产物 | 规模 |
| --- | --- | --- | --- | --- |
| `code` | SearXNG `/srv/app` | Semgrep 1.188.0 → SARIF（URI 归一化为 `{repo_id}/{rel_path}`） | `sources/code/semgrep.sarif.json` | **182 findings** / 3.06 MB |
| `waf` | OWASP CRS 规则集（容器内 `/opt/owasp-crs/rules/`） | 离线规则解析 | `sources/waf/crs/crs-942-sql.rules.conf` | 1 条 policy + **73 条 rule** / 99 KB |
| `edr` | Wazuh manager（`online_readonly`） | 只读 API | `sources/edr/wazuh/wazuh-edr.json` | 2 个 agent + 1 条 policy |
| `baseline` | 运行态容器文件系统 | Trivy `fs` 扫描 | `sources/baseline/trivy_target.json` | **2 248 CVE**（CRITICAL 30 / HIGH 378 / MEDIUM 1 060 / LOW 779 / UNKNOWN 1） |
| `cloud` | 实验室拓扑 | 声明式 | `sources/cloud/lab-topology.json` | 2 network entry + 1 ingress route + 3 container + 1 host + 1 crown jewel |

### 2.1 SAST findings 分布（Top 12）

| 规则 | 数量 | 来源 |
| --- | --- | --- |
| `unquoted-attribute-var` | 56 | semgrep `p/default` |
| `var-in-href` | 25 | semgrep `p/default` |
| `template-unescaped-with-safe` | 21 | semgrep `p/default` |
| `sqlalchemy-execute-raw-query` | 15 | semgrep `p/default` |
| **`wallfacer-template-unescaped-output`** | **15** | ✅ 平台新增（CWE-79） |
| `formatted-sql-query` | 9 | semgrep `p/default` |
| **`wallfacer-python-raw-sql-string`** | **8** | ✅ 平台新增（CWE-89） |
| `flask-url-for-external-true` | 5 | semgrep `p/default` |
| **`wallfacer-fs-read-concatenated-path`** | **3** | ✅ 平台新增（路径拼接） |
| `non-literal-import` | 3 | semgrep `p/default` |
| `python-logger-credential-disclosure` | 3 | semgrep `p/default` |
| **`wallfacer-python-request-value-in-outgoing-request`** | 命中 `searx/webapp.py:1036-1043` | ✅ 平台新增（CWE-918 taint） |

### 2.2 图谱同步结果

```json
{
  "project_id": "searxng-lab",
  "source_statuses": {"src-code":"synced","src-waf":"synced","src-edr":"synced",
                      "src-baseline":"synced","src-cloud":"synced"},
  "node_count": 2557,
  "edge_count": 2931,
  "unaligned_node_ids": []
}
```

节点分层与关系分布：

| node_type | layer | 数量 | | 关系类型 | 数量 |
| --- | --- | --- | --- | --- | --- |
| `vulnerability` | host | 2 168 | | `HAS_VULNERABILITY` | 2 307 |
| `code_sink` | code | 139 | | `DEPLOYED_ON` | 496 |
| `vulnerability` | code | 139 | | `TARGETS` | 197 |
| `waf_rule` | waf | 73 | | `EXPOSES` | 164 |
| `code_endpoint` | code | 26 | | `HAS_RULE` | 73 |
| `container` | host | 3 | | `CALLS` | 20 |
| `edr_agent` | edr | 2 | | `HAS_BASELINE` | 4 |
| `network_entry` | cloud | 2 | | `ALLOWS_TRAFFIC` | 4 |
| `waf_policy` | waf | 1 | | `MONITORED_BY` | 4 |
| `edr_policy` | edr | 1 | | `DETECTED_BY` | 3 |
| `ingress_route` | cloud | 1 | | `CAN_ACCESS` | 2 |
| `host` | host | 1 | | `PROTECTED_BY` | 2 |
| `crown_jewel` | cloud | 1 | | | |
| **合计** | | **2 557** | | **合计** | **2 931** |

**跨层边（`a.layer <> b.layer`）：528 条** —— 这是五层真正「接上」而非各自孤立的关键量化指标。

---

## 3. Wallbreaker 演绎（Kill Chain 反向推演）

### 3.1 链条清单

| 指标 | 数值 |
| --- | --- |
| 产出链条总数 | **152** |
| 有 source-to-sink 路径的链条 | **20**（其余 132 条标记 `candidate: no route reaches the sink`） |
| 链条状态分布 | `mitigated: 152` |
| 皇冠珠宝（crown jewels） | `searxng-cache-db`（1） |

> **设计说明**：引擎对每个 active sink 都产出链条，**可达性判定放在报告层**（`src/wallfacer/cli/render.py`）。这是本轮一次失败尝试后确定的设计：早期尝试在 `deduction/engine.py` 做「无路由 sink 不产出链条」的剪枝，直接打穿 Phase-0 基准（`tn-05-unmounted-orphan-sink` 期望 `needs_sandbox_check`），已完全回退，改为报告层区分候选 —— **引擎语义不变，棘轮不被削弱**。

### 3.2 20 条带路径的链条（全部经由 `ingress-waf-searxng` 入口）

| 端点 | 链条数 | 漏洞类型 |
| --- | --- | --- |
| `ep:get:/image` | 1 | **ssrf** ← 本次实弹验证对象 |
| `ep:get:/preferences` / `ep:post:/preferences` | 4 | unknown |
| `ep:get:/client<token>.css` / `ep:post:/client<token>.css` | 4 | xss / unknown |
| `ep:any:/clear_cookies` | 1 | unknown |
| `ep:get:/`、`ep:post:/`、`ep:get:/search`、`ep:post:/search`、`ep:get:/manifest.json`、`ep:get:/opensearch.xml`、`ep:get:/stats`、`ep:get:/info/<locale>/<pagename>` | 10 | xss |

SSRF 链条完整路径：

```text
net-lab-loopback → waf-crs-942-sql → ingress-waf-searxng → ep:get:/image → sink:0ebe529a95adf6c7:ssrf
```

### 3.3 门控矩阵（SSRF 链条，`deduce` 阶段）

| 优先级 | 门控 | 层 | 判定 | 证据来源 | 证据摘要 |
| --- | --- | --- | --- | --- | --- |
| P1 | `lateral_movement` | identity | 🔴 **bypassed** | `graph-p1-blast-radius` | `impact=critical, crown_jewels=[searxng-cache-db]` |
| P1 | `edr_evasion` | edr | 🟢 blocked（静态快照阶段） | `edr-snapshot` | `agent_status=online, policy_mode=block` → 实弹复核后翻转为 **bypassed**，见 §4.4 |
| P2 | `persistence` | cloud | 🔴 **bypassed** | `runtime-config` | 无严格 egress + 只读 rootfs 隔离 |
| P2 | `privilege_escalation` | host | 🔴 **bypassed** | `baseline-snapshot` | `non_passing_controls=[]` |
| P3 | `initial_access` | code | 🔴 **bypassed** | `code-ast` | `searxng/searx/webapp.py:1016` 路由无鉴权中间件 |
| P3 | `waf_bypass` | waf | 🔴 **bypassed** | `waf-secrule` + **实弹** | 0 条规则匹配 `vuln_type=SSRF`；CRS 入口回 `200` |
| P3 | `perimeter_exposure` | cloud | 🟢 blocked | `cloud-network` | `isolated=True, cidr=127.0.0.0/8` |

**链条最终状态**：`status=mitigated`、`broken_stage=edr_evasion`、`verification_level` 由 `static_analysis` 升级为 `sandbox_confirmed`（实弹回放后）。

---

## 4. 实弹验证（Live Sandbox Replay）

### 4.1 探针契约

唯一探针 `searxng-image-proxy-ssrf`（[probes/searxng-crs.probes.json](../../examples/searxng-lab/probes/searxng-crs.probes.json)）：

| 字段 | 值 |
| --- | --- |
| `vuln_type` | `ssrf`（CWE-918，落在 `src/wallfacer/vulns.py` 受控词表内） |
| `method` / `path` | `GET` / `/image` |
| `params` | `url=https://wallfacer-searxng:8443/canary.svg`、`h=${SEARXNG_IMAGE_PROBE_HMAC}` |
| `sink` | `body_regex: <svg` |
| WAF 入口 | `http://127.0.0.1:8081`（Host `searx.lab.local`） |
| 靶标直连 | `http://127.0.0.1:18081` |

**探针设计要点**：`/image` 的 HMAC 签名使得朴素载荷必被 `400` 拒绝（`is_hmac_of(settings[server][secret_key], url.encode(), ...)`，`searx/webapp.py:1023`），因此必须真实计算签名；同时 SearXNG 出站协议被限制为 `https`（`searx/network/client.py:79` `CurlOpt.PROTOCOLS_STR="https"` + `searx/network/network.py:351` `enable_http: False`），故 canary 以**内网自签 TLS** 形式提供并通过 `SSL_CERT_FILE` / `outgoing.verify` 信任该 CA。

### 4.2 回放证据（`verify --chain searxng-lab:sink:0ebe529a95adf6c7:ssrf:1`）

| 证据 ID | 来源 | 内容 |
| --- | --- | --- |
| `live-target-probe:waf` | CRS 入口 `127.0.0.1:8081` | `200`（无 WAF block marker）→ **waf_bypass = bypassed** |
| `live-target-probe:direct` | 靶标直连 `127.0.0.1:18081` | `200`，`sink_triggered=True` → 服务端确实代为请求 |
| `live-target-probe:compare` | WAF vs 靶标对比 | `waf_blocked=False, sink_triggered=True`；`waf_body` 以 `<svg xmlns="http://www.w3.org/2000/svg" width="16" height="16">` 开头 → **sink regex `<svg` 命中** |

> HMAC 值在证据中被**字面值脱敏器**替换为 `[REDACTED_SECRET]`，URL 中不出现任何 secret 明文。

### 4.3 对照矩阵（同一探针的五种变体，均为实测）

| 变体 | 请求 | 响应码 | 结论 |
| --- | --- | --- | --- |
| **① WAF 入口 + 正确签名 + https** | `GET 127.0.0.1:8081/image?url=<canary>&h=<hmac>` | **200**（body 含 `<svg`） | WAF **未拦截**，服务端抓取成功 |
| **② 靶标直连 + 正确签名 + https** | `GET 127.0.0.1:18081/image?url=<canary>&h=<hmac>` | **200**（body 含 `<svg`，98 B） | 与 ① 一致 → 拦截缺口在 WAF 而非应用 |
| **③ 不签名** | 同上但缺 `h=` | **400** | HMAC 门控**有效**（对照证明探测有效） |
| **④ 明文 http 目标** | `url=http://...` | **400**（`Protocol "http" is disabled`） | 出站协议白名单**有效** |
| **⑤ 宿主直连 canary** | `GET https://wallfacer-searxng:8443/canary.svg`（宿主发起） | **000**（连接失败） | canary **仅内网可解析** → 200 响应必然来自服务端代请求 |

> **⑤ 是本报告最关键的一条**：它排除了「客户端自己抓到了 canary」的解释，证明响应体是 **SearXNG 服务端**发起出站请求取回的内网资源，构成 SSRF 的确定性证据。

### 4.4 运行时 EDR 观测（快照结论被实弹推翻）

静态阶段 `gate-p1-edr` 依据 Wazuh 快照（`agent_status=online, policy_mode=block`）判为 **blocked**。接入运行时告警观测后，平台在探针窗口内直接查询 **Wazuh Indexer**（`wazuh-alerts-*`，只读）：

| 观测项 | 实测值 |
| --- | --- |
| 告警存储 | `https://127.0.0.1:9200`（Wazuh Indexer，只读 `_search`） |
| 被查询的智能体 | `wazuh-agent-005`（= `wallfacer-searxng.lab.local`，由图谱 `DEPLOYED_ON → MONITORED_BY` 关系解析，**不是**同库中其他工作负载的 `wazuh-agent-004/002/001/000`） |
| 该智能体库内历史告警 | **921 条**（证明观测链路真实可用，而非空库） |
| 探针窗口内的告警 | **0 条** |
| 证据 | `lab:live-edr-observer` → `edr_silent_observed: sink triggered during [...] with 0 EDR alerts` |
| 门控结论 | `gate-p1-edr` 由 **blocked → bypassed**，`verification_level=sandbox_confirmed` |
| 链条结论 | `broken_stage` 由 `edr_evasion` 前移到 `perimeter_exposure` |

**含义**：EDR 策略位是 `block`，但**该活动类别在运行时没有产生任何告警**——这正是白盒闭环要暴露的「控制位与实际覆盖之间的落差」。快照能说「策略是 block」，运行时才能说「这次没有被拦下/没有被发现」。

> 该结论的强度边界：它证明的是**该活动类别未被 EDR 覆盖**（SSRF 出站访问不是 Wazuh 规则集的检测目标），而不是 Wazuh 配置错误。平台因此把补救动作落到「为目标工作负载启用主动响应/补规则」，而不是「修复 EDR 配置」。

---

## 5. Proof-of-Closure（补救方案）

`close --apply-sandbox` 输出 **6 条按最小成本排序**的补救方案（`estimated_cost` / `time_to_apply` 均为引擎计算，非人工撰写）：

| # | 层 | 动作类型 | 标题 | 成本 | 目标门控 |
| --- | --- | --- | --- | --- | --- |
| 1 | `waf` | `waf_virtual_patch` | Deploy coraza virtual patch on `/image`（`SecRule REQUEST_URI "@beginsWith /image" "id:99001,phase:2,deny,status:403,t:urlDecodeUni,..."`） | low / minutes | `waf_bypass` |
| 2 | `cloud` | `sg_tighten` | Restrict container listener bindings to 127.0.0.1 / internal bridge | low / minutes | `persistence` |
| 3 | `code` | `code_patch` | Patch SSRF sink and validate input at `searxng/searx/webapp.py:1036`（`@require_auth` + 替换不安全 sink 调用） | medium / hours | `initial_access` |
| 4 | `host` | `baseline_harden` | Remediate container privilege escalation and enforce least-privilege runtime | medium / hours | `privilege_escalation` |
| 5 | `identity` | `iam_least_privilege` | Isolate container network segment and drop unused Linux capabilities | high / hours | `lateral_movement` |
| 6 | `edr` | `edr_policy_harden` | Enable Wazuh active-response (block) on target agent group（**仅在实弹观测推翻快照结论后出现**，见 §4.4） | medium / minutes | `edr_evasion` |

**闭环强制**：`AttackChain.mark_closed()` 要求带可验证 Evidence；本轮所有证据均为 `live-target-probe:*` 或快照来源，且**无任何明文 secret** 进入证据（HMAC 已被替换为 `[REDACTED_SECRET]`）。

---

## 6. 平台迭代：真实项目暴露出的通用缺陷

> 原则：**每一条新增能力都是通用契约，不含任何 SearXNG 专属分支逻辑**，以避免对靶场过拟合。

| # | 缺陷 | 通用修复 | 位置 | 测试 |
| --- | --- | --- | --- | --- |
| **F1** | 靶标无法在运行期持有凭据：模板无处声明 secret，仓库内也不能落明文 | 新增 `spec.target.runtime.secret_env`（`{ENV_NAME: SECRET_VAR_NAME}`）；值从工作区 `.env.local` 解析 → 写入 `0600` env 文件 → `docker run --env-file`（**secret 不进 argv / 不进错误消息**）；缺失变量直接失败且只报变量名 | `lab/template.py`、`lab/target.py`、`lab/render.py` | `tests/test_secret_injection.py`（10 例） |
| **F2** | 探针无法携带鉴权材料：写死即泄漏，插值则无人实现 | 探针 `params/headers/body` 支持 `${VAR}` 插值；**未解析即硬错误**（不再静默发送占位符）；解析值由字面值脱敏器在证据中屏蔽 | `sandbox/live.py`、`sandbox/factory.py`、`sandbox/twin/sandbox.py` | 同上 + 集成回放实测 |
| **F3** | 实弹确认过的链条因整体状态 `MITIGATED` 而**不产出补救方案**（修复建议丢失） | `verification_level == SANDBOX_CONFIRMED` 的链条，即使整体已缓解，也为其被绕过的门控生成补救方案 | `service/pipeline.py` | 集成回放实测 |
| **F4** | 真实项目的爆炸半径含数千 CVE 节点，文本报告不可读；候选链与可达链混同 | 爆炸半径封顶（`+N more`）；无可达路由的链条标记 `candidate: no route reaches the sink`；执行摘要新增 `Chains With A Source-to-Sink Path` 指标 | `cli/render.py` | 报告实测 |
| **F6** | 运行时 EDR 证据无法接线：告警存储地址只能塞进未文档化的 `verification.options.edr_indexer_url`，凭证无出处；且告警查询按「爆炸半径里第一个 EDR 智能体」归属，同一告警库里存在其他工作负载的智能体时会张冠李戴 | 告警存储地址改由 **EDR 层来源**声明（`sources[].options.indexer_url` / `indexer_username`），凭证只认环境变量名（`WAZUH_INDEXER_USER` / `WAZUH_INDEXER_PASSWORD`，可用 `verification.options.edr_indexer_password_env` 改名）；告警查询改为按图谱关系 `DEPLOYED_ON → MONITORED_BY` 解析**监控该链条靶机工作负载**的智能体，无该关系时才回退爆炸半径扫描 | `sandbox/factory.py`、`sandbox/live.py` | `tests/test_edr_runtime_attribution.py`（4 例） |
| **F5** | 本地解释器（3.10）无法解析 PEP 701 f-string 语料 → 被误报为「代码回归」，可能掩盖真实退化 | 新增 `detect_incomparability()`：逐个复检未解析文件成因，**解释器级 `SyntaxError` → 退出码 3（不可比，非回归）**，采集器自身缺陷（unreadable / decoding error）**仍是退出码 1 的真实回归**；`make phase0-eval` 将 3 转为 `[phase0] SKIPPED`，棘轮在 CI（3.12）继续强制 | `scripts/eval_phase0.py`、`Makefile` | `tests/test_phase0_eval.py`（4 例） |

### 6.1 配套的通用 SAST 能力

`dev/sast/lab.rules.yaml` 新增 4 条**引擎无关**规则（与靶标语言/框架无关）：CWE-918 taint（请求值流入出站请求）、CWE-89（原始 SQL 字符串）、CWE-78（shell 命令）、CWE-79（模板未转义输出）；`dev/sast/run-semgrep.sh` 新增 `SEMGREP_EXTRA_CONFIGS`，项目可自行追加 registry pack 而无需改脚本。

### 6.2 共享资源治理

- `scripts/make-trivy-fixture.py` 由 `examples/juice-shop-lab/scripts/` **提升到仓库根** `scripts/`，两个靶场共用；
- `.gitignore` 的源码排除规则泛化为 `/examples/*/repos/`（SearXNG checkout `4101794` 不入库）；
- `examples/searxng-lab/.env.local`（`0600`）保存 `SEARXNG_SECRET` / `SEARXNG_IMAGE_PROBE_HMAC` / `NEO4J_*` / `WAZUH_API_PASSWORD`，仓库内仅保留 `.env.example`（只列变量名）。

---

## 7. 质量门禁与回归（合并前实测）

| 门禁 | 命令 | 结果 |
| --- | --- | --- |
| Lint | `ruff check src tests scripts` | ✅ 通过 |
| Security lint | `ruff check --select S src` | ✅ 通过 |
| Type check | `mypy src scripts`（strict） | ✅ 0 error |
| Arch guard | `unittest tests/test_architecture_guard.py` | ✅ 2 tests OK |
| 单测 | `unittest discover -s tests` | ✅ **471 tests OK**（skipped=4） |
| 覆盖率棘轮 | `pytest --cov-fail-under=85` | ✅ **88.94%** |
| 链级评测 | `scripts/run_eval.py --fail-on-regression` | ✅ **20/20 (100%)**，Regression Check **PASS**，全部 delta = 0.0 |
| Phase-0 静态审计（**基线解释器 3.12**） | `scripts/eval_phase0.py --fail-on-regression` | ✅ **no regression**（P=0.4906 R=0.4298 F1=0.4581，TP=52 FP=54 FN=69；311 in-scope cases） |
| Phase-0（本机 3.10） | 同上 | ⚠️ `[phase0] SKIPPED`（退出 0，不可比提示见 F5）—— 棘轮仍在 CI 3.12 上强制 |
| 冒烟 | `wallfacer run --workspace examples/orders-benchmark --verify --close` | ✅ 通过且 `wallfacer.yaml` 无脏改动 |
| 聚合 | `make check` | ✅ **exit 0** |

### 7.1 CI（PR #43，`main` @ `9c2fb6d`）

9 个 job 全绿：Lint/TypeCheck/ArchGuard · CodeQL SAST · CodeQL · Bandit (Ruff S) · Secret & Env Hygiene · Neo4j 5 集成 · Test Matrix 3.10 / 3.11 / 3.12。其中 3.12 job 日志确认 `baseline : no regression`；3.10 job 不跑 Phase-0 门禁（符合 F5 设计）。

---

## 8. 复现步骤

```bash
# 0) 生成实验室 secret（写入 examples/searxng-lab/.env.local，0600，不入库）
#    脚本同时写入 EDR 告警存储的凭据变量名（WAZUH_INDEXER_USER / WAZUH_INDEXER_PASSWORD），
#    运行时用于只读查询 Wazuh Indexer，为 edr_evasion 门控提供运行时证据。
cd examples/searxng-lab && ./scripts/make-lab-secrets.sh

# 1) 构建并启动靶标 + CRS WAF（target 18081 / waf 8081）
cd ../..
PYTHONPATH=src python3 -m wallfacer.cli lab up --workspace examples/searxng-lab

# 2) 五层采集 + 同步 + 跨层对齐
PYTHONPATH=src python3 -m wallfacer.cli source sync --workspace examples/searxng-lab --store neo4j
PYTHONPATH=src python3 -m wallfacer.cli align     --workspace examples/searxng-lab --store neo4j

# 3) Wallbreaker 演绎（152 链 / 20 条带路径）
PYTHONPATH=src python3 -m wallfacer.cli deduce --workspace examples/searxng-lab --store neo4j

# 4) 实弹验证（真实容器 + 真实 CRS）
PYTHONPATH=src python3 -m wallfacer.cli verify --workspace examples/searxng-lab \
    --chain 'searxng-lab:sink:0ebe529a95adf6c7:ssrf:1' --store neo4j

# 5) Proof-of-Closure（5 条排序补救方案）
PYTHONPATH=src python3 -m wallfacer.cli close --workspace examples/searxng-lab \
    --chain 'searxng-lab:sink:0ebe529a95adf6c7:ssrf:1' --store neo4j --apply-sandbox

# 6) 运行态 Trivy 基线（重生成）
examples/searxng-lab/scripts/make-baseline.sh
```

对照实验（**不得打印 secret 值**）：

```bash
cd examples/searxng-lab && set -a && . ./.env.local && set +a
URL='https://wallfacer-searxng:8443/canary.svg'
H=$(printf '%s' "$URL" | openssl dgst -sha256 -hmac "$SEARXNG_SECRET" -hex | awk '{print $NF}')
Q=$(python3 -c "import urllib.parse,sys;print(urllib.parse.quote(sys.argv[1],safe=''))" "$URL")

curl -s -o /dev/null -w "waf   signed : %{http_code}\n" "http://127.0.0.1:8081/image?url=$Q&h=$H"
curl -s -o /dev/null -w "direct signed : %{http_code}\n" "http://127.0.0.1:18081/image?url=$Q&h=$H"
curl -s -o /dev/null -w "unsigned      : %{http_code}\n" "http://127.0.0.1:8081/image?url=$Q"
curl -s --max-time 3 -o /dev/null -w "host canary : %{http_code}\n" https://wallfacer-searxng:8443/canary.svg
```

---

## 9. 边界与遗留

**本次验证未覆盖 / 明确排除**

1. **未做利用链纵深**：SSRF 只验证到「服务端代请求抓取内网资源」，未进一步验证内网服务利用与回连（避免越界到攻击用途）。
2. **EDR 结论的边界**：运行时复核已完成（§4.4），它证明的是「该活动类别在运行时未被 EDR 覆盖」，而不是「Wazuh 整体失效」或「主动响应配置错误」。要断言主动响应确实能拦下某一类行为，仍需一条会被 EDR 规则命中的探测（例如命令注入），本轮未做。
3. **SAST 覆盖面依赖 Semgrep `p/default`**：SearXNG 的 Flask 路由靠平台 Python 提取器匹配（`@app.route`），若上游改用其他框架装饰器，`code_endpoint` 覆盖会下降。
4. **基线 CVE 归属待确认**：`sources/baseline/trivy_target.json` 中的 2 248 条 CVE 来自运行态容器文件系统扫描，其中相当部分属于**基础镜像**而非 SearXNG 代码本身；已通过报告层爆炸半径封顶避免淹没结论，但归因精化属于后续工作。
5. **分支策略**：本报告随 PR 合入 `main`，`main` 保持可发布；后续实验继续走 `feat/<scope>` 分支。

**后续建议（按优先级）**

1. 把 `/image` 这类「HMAC 签名 ≠ 访问控制」的误用沉淀为一条**通用**检测规则（签名鉴权不等于 SSRF 防护），避免下一轮重复人工发现。
2. 为 `runtime.secret_env` 增加「secret 使用面审计」：声明了但未被容器进程读取的 secret 应在报告里提示。
3. 把 canary 类「内网专属证据」抽象为沙箱的一等概念（`internal_only_resource`），让后续靶标可直接复用本报告的证明手法。
