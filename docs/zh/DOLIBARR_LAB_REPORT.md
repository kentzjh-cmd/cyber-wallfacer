# Dolibarr 24.0.4 阶段性标杆与回归报告

> 里程碑基线：**N5 Agent-First 三节点真实 2B 业务演练** · 靶标：未修改上游 **Dolibarr 24.0.4**（PHP 8.5.4-FPM + Nginx + MariaDB 11.8.6）
> 脱敏工作区夹具：[`examples/dolibarr-benchmark/`](../../examples/dolibarr-benchmark/) · 回归数据：[`results/regression-summary.json`](../../examples/dolibarr-benchmark/results/regression-summary.json)

本报告归档了 Cyber Wallfacer 对未修改真实 2B 企业级 ERP/CRM 应用（**Dolibarr 24.0.4**）端到端实测的脱敏、零凭据结果，作为新阶段的标杆与回归基线，覆盖五项核心能力：

1. **多层图谱融合与 SARIF 聚簇降噪**
2. **无损在线 CVE 前置条件核查**
3. **长会话自主 `CodeAuditAgent` 审计（SSE 流式、400K/70% 上下文压缩）**
4. **离线主机姿态静态分析（P1/P2 上下文）**
5. **多角色认证态 RBAC/IDOR 矩阵校验**

> 所有真实主机名、公网/内网 IP、密码、会话 Cookie 与 API Key 均已脱敏或替换为占位符（`node-edge-proxy`、`node-workload`、`${DOLIBARR_*_USER}`）。

---

## 1. 环境拓扑（脱敏）

| 节点 ID | 角色 | 技术栈 | 监听 |
| --- | --- | --- | --- |
| `node-edge-proxy` | 可插拔边界代理（当前激活 `caddy`；预置 `apache`/`nginx`） | Ubuntu 24.04.4 LTS | `127.0.0.1:18080` |
| `node-workload` | 业务应用与后端代理 | Ubuntu 26.04.1 LTS · Dolibarr 24.0.4 · PHP 8.5.4-FPM · Nginx | `127.0.0.1:18081` |
| `cj-dolibarr-mariadb` | 核心资产数据库 | MariaDB 11.8.6（`customers`、`invoices`、`contracts`、`accounting`、`users`） | `127.0.0.1:3306` |

静态扫描输入（未提交原始大文件）：
- **Semgrep 1.188.0**（`p/php` + `p/owasp-top-ten`）：3,554 个文件（2,469 个 PHP），95 条规则，102 条 blocking 告警（耗时 `3m06s`）。
- **Trivy 0.77.0**（`trivy fs`）：2 个 Composer lockfile（0 个 lockfile CVE）；另有 4 条真实 Dolibarr 24.0.4 CVE 的 Trivy v2 快照收归 [`dolibarr-cves-trivy.json`](../../examples/dolibarr-benchmark/sources/host/dolibarr-cves-trivy.json)。

---

## 2. 流水线演进与回归基线

| 阶段 / 运行 | 节点数 | 边数 | 攻击链状态分布 | 关键结果 |
| --- | ---: | ---: | --- | --- |
| `baseline-cve-live`（无 SARIF） | 25 | 13 | `needs_sandbox_check: 3`、`mitigated: 5` | 4 条 CVE + install lock 全部实弹核查（`sandbox=live`） |
| `sarif-unclustered`（原始 PHP SARIF） | 229 | 115 | `needs_sandbox_check: 202`、`mitigated: 5` | 聚簇前大量重复路径噪声 |
| `sarif-clustered`（聚簇后 SARIF） | 117 | 59 | `needs_sandbox_check: 95`、`mitigated: 5` | **噪声下降 53.0%**（`202 -> 95`） |
| `code-audit-pre-sse`（非流式 30s 超时） | 117 | 59 | — | 第 31 步读超时（`term=error`） |
| `code-audit-sse-completed`（SSE + 180s） | 121 | 63 | — | **79 步 / 133 次工具调用完整收官，`Batch Errors: 0`** |

最终 `code-audit-sse-completed` 遥测：
- Prompt tokens：`7,791,457` · Completion tokens：`254,926` · Total tokens：`8,046,383`
- 总耗时：`2,004,327 ms`（`33m24s`）
- 图写工具调用：`1` 次 `review_ast_finding`、`5` 次 `record_code_finding`
- 终止状态：`completed`

---

## 3. 实弹核查 CVE 与风险发现

### 3.1 真实 Dolibarr 24.0.4 CVE（无损探针）

探针契约见 [`probes/dolibarr.probes.json`](../../examples/dolibarr-benchmark/probes/dolibarr.probes.json)（每条探针均绑定 `/index.php` 良性对照请求）。

| CVE | 严重级别 | 判定 | 验证等级 | 实测防线 / 备注 |
| --- | --- | --- | --- | --- |
| `CVE-2026-142691` | CRITICAL | `mitigated` | `sandbox_confirmed` | WebDAV 模块关闭（`HTTP 200` 响应体含 `disabled`） |
| `CVE-2026-156009` | HIGH | `mitigated` | `sandbox_confirmed` | WebDAV 模块关闭（`HTTP 200` 响应体含 `disabled`） |
| `CVE-2026-156008` | HIGH | `mitigated` | `sandbox_confirmed` | Website 模块关闭 / 登录门禁生效 |
| `CVE-2026-156326` | HIGH | `mitigated` | `sandbox_confirmed` | 被后端 Nginx 缺失 `fastcgi_split_path_info` 暂时遮蔽（**修复 Nginx 前必须先升级到 24.0.5**） |

### 3.2 已确认暴露面与有效防线

- **已确认未授权暴露**：`/admin/tools/ui/components/test_buttons.php`（`NOLOGIN=1`、`NOCSRFCHECK=1`，缺少 `empty($dolibarr_main_test)` 校验）经边界代理未登录直接返回 `HTTP 200`（`8,724B`）。
- **已验证防线**：`/install/index.php` 虽返回 `HTTP 200`，但被 `/var/lib/dolibarr/documents/install.lock` 阻断。

### 3.3 `CodeAuditAgent` 自主发现（Semgrep 漏报）

| ID | 类型 | 置信度 | 位置 | 摘要 |
| --- | --- | ---: | --- | --- |
| `sink:964ab83bb92ccc13:idor` | `IDOR` | `0.82` | `dolibarr/htdocs/takepos/invoice.php:1068-1080` | `CommonObject::update_note()` 对 `Facture::fetch($rowid)` 加载的任意发票写入 `note_public`，缺少 entity 租户过滤（`facture.class.php:2339-2342`）。 |
| `sink:c29c84995c3f8ec1:idor` | `IDOR` | `0.85` | `dolibarr/htdocs/takepos/invoice.php:1176-1201` | `Facture::updateline()` 仅校验 `isLineOfObject($rowid)`，可跨租户篡改草稿发票明细（需 `takepos->editlines` 权限）。 |
| `sink:1c4b780955922973:sqli` | `SQLi` | `0.93` | `dolibarr/htdocs/takepos/invoice.php:1101` | **已判定 `false_positive`**：`$placeid` 拼接 SQL 前已强制 `(int)` 转换。 |

---

## 4. 离线主机姿态（静态分析，`configured`）

快照见 [`sources/host/host-posture.json`](../../examples/dolibarr-benchmark/sources/host/host-posture.json)，严格标记为 `epistemic_grade=configured` / `verification_level=static_analysis`：

- `php8.5-fpm` systemd 沙箱未开启：`no_new_privileges=false`、`private_tmp=false`、`protect_system=no`、`protect_home=false`。
- PHP 运行时加固缺口：`disable_functions` 为空、`open_basedir` 为空。
- `/opt/dolibarr/htdocs/conf/conf.php` 对 `www-data` 同时可读可写。
- `sudo_granted=false`、`suid_custom=[]`、`edr_mode=none`（纵深侦测缺口已记录）。

---

## 5. 本轮暴露并修复的平台缺口

全部缺口已在 PR #119 中修复合并：
- `agentcore/llm.py` 引入 **SSE 流式读取 + 180s 超时**（消除第 31 步读超时，79 步零错误收官）。
- `agentcore/harness.py` 实现 **400K 单轮窗口 / 70% 上下文压缩**，并将 `CodeAuditAgent` 改为自适应单会话（`batch_size=None`）。
- `collectors/code.py` 增加 **SARIF `(uri, rule_id)` 聚簇** 与 `route_hint` 提取（链噪声下降 `53.0%`）。
- `deduction/cve_verifier.py` 与 `sandbox/probe_profile.py` 补齐 **第一方 CVE 可达性与 HTTP 入口推导**。
- 新增 **离线主机姿态分析器**（`collectors/host_posture.py`）、**多角色 CSRF 感知认证矩阵**（`sandbox/auth_matrix.py`）与 `workspace/runs.py` 的 **`recon`（Config Recon）阶段**。

---

## 6. 单 Agent 实弹演练与加固（2026-12-24，PR #123–#127）

脱敏数据集：[`results/single-agent-20261224.json`](../../examples/dolibarr-benchmark/results/single-agent-20261224.json)

在将 Stage 3/4 推演迁移到单 Agent `WallbreakerAgentEngine` 与 stdio MCP 异步探针工具（PR #123–#125）后，我们针对同一未修改 Dolibarr 24.0.4 三节点环境执行了 4 轮实弹对照（`127` 节点、`68` 基础边、`chains.json` 导出 `52` 条链：`6` 条信号 / `46` 条 `:no-route`、`5` 条 `sandbox_confirmed` 缓解链，Top 咽喉点 `proxy:caddy:/admin`，`leverage_score=2.6667`）：

| 标签 | 模式 | 对齐边（未对齐节点） | Wallbreaker Agent 遥测 | 进度事件 | 结论 |
| --- | --- | --- | --- | ---: | --- |
| `deterministic-baseline` | 无 LLM | `1`（`10`） | — | 10 | `completed`（`9.7s`，12 条回执） |
| `agent-recon-pre-fix` | `--use-llm --recon-config`（修复前） | `1`（`10`） | 静默丢失（`tool-call budget exceeded: 25 > 24`） | 13 | 暴露 `12/24` 预算过紧与心跳缺失 |
| `agent-fast-align-partial-fix` | `--use-llm --fast-align`（`12/24` 上限） | `14`（`0`） | 12 步 / 24 次调用 / `119,857` tokens（`106.8s`） | 13 | `truncated_budget`（遥测完整落盘） |
| `agent-recon-uncapped-budget` | `--use-llm --recon-config`（`200/400` 上限） | `8`（`5`） | 26 步 / 48 次调用 / `742,405` tokens（`304.8s`） | 200 | `error`（第 26 步瞬时 DNS `Errno -3`） |

`agent-recon-uncapped-budget` 实测亮点：
- `ConfigReconAgent` 运行 `2,188.3s`（`36m28s`），持续写出步级心跳（`progress.json` 共 `200` 条事件），新增 `8` 条跨层边（未对齐节点 `10 -> 5`）。
- `WallbreakerAgentEngine` 并发提交 `3` 个异步探针（`submit_sandbox_probe`）、轮询完成（`poll_sandbox_probes`），并回放 `corridor:cj-dolibarr-mariadb:1:chain`（`gate-p3-waf`，`HTTP 200`，`waf_blocked=false`，`5` 条证据）；第 26 步遭遇瞬时 DNS 解析失败后，完整保留 `termination_reason="error"` 与全部遥测，随后确定性 `verify` 正常完成（`5` 条缓解链、`14` 条 HTTP 回执）。

### 6.1 PR #127 修复后 MCP 实弹校验（`205709b`）

- **流水线 → 异步探针链缓存**：`wallfacer_run_pipeline` → `wallfacer_submit_sandbox_probe` → `wallfacer_poll_sandbox_probes` → `wallfacer_cancel_chain_probes` 全链路通过（`CVE-2026-142691`：`blocked`；`cj-dolibarr-mariadb:1:chain`：`inconclusive`）。
- **扁平 `auth_profiles` + CSRF 预检**：`wallfacer_check_readiness(test_auth_profiles=true)` 在未修改靶场 `wallfacer.yaml` 上返回 `ready: true`，`admin`、`sales`、`viewer` 三角色均 `ok: true` 且 `has_cookies: true`。

### 6.2 PR #127 已修复项与遗留 P2 观察

PR #127（`205709b`）已合并修复：
- 默认 `AgentBudget` 放宽至 `max_steps=200`、`max_tool_calls=400`（`max_tokens=None`、`max_wall_clock_seconds=None`），`WallbreakerAgentEngine` 使用 `raise_on_budget=False` 保留部分遥测。
- `audit`、`recon`、`deduce` 全部接入步级 `on_progress` 心跳。
- MCP `wallfacer_run_pipeline` 缓存推演图并在磁盘快照变化时失效，确保异步探针工具可查询全部推演链。
- `OpenAICompatibleClient` 瞬时重试提升至 `max_retries=6`、退避上限 `30s`（兼容 `Retry-After`）。
- `sandbox/auth_session.py` 兼容扁平 `auth_profiles` 并支持通用 HTML 隐藏 CSRF 字段预检提取。

遗留 P2 观察（待后续跟进）：
- **[已在 PR #139 修复]** `summary.json` 报告 `100` 条链（`needs_sandbox_check: 95`、`mitigated: 5`），而 `chains.json` 导出 `52` 条链（`6` 条信号 / `46` 条 `:no-route`），在确定性与 LLM 运行中均稳定复现。Round 12e 已实测严格一致（`325 == 325`）。
- `ConfigReconAgent` 为保持批次隔离仍使用 `raise_on_budget=True`，失败批次的部分 `AgentRunResult` 尚未落盘至 `audit_log.json`。
- 本地 `graph_snapshot.json` 中 3 条 `Caddyfile` 边锚点哈希发生漂移，在 MCP 审查队列加载时自动回退为 `unreviewed`。

---

## 7. Round 11–12e 实弹迭代、断点续跑与完整收官（2026-12-25，PR #135–#143）

脱敏序列已追加至 [`results/single-agent-20261224.json`](../../examples/dolibarr-benchmark/results/single-agent-20261224.json)（`round11_12_series`；冻结历史基线 `regression-summary.json` 保持不可变）。

针对未修改的 Dolibarr 24.0.4 三节点基线（`127` 节点、`69` 边、`1` 条对齐边、`52` 条导出链、`12` 条回执、`0` 条有状态发现），我们启用 MiniMax 主备故障转移执行全量实弹测试，并通过 5 个 CI 全绿 PR（#139–#143）完成现场问题闭环，后续验证直接从 `recon` + `audit` 检查点续跑（每次节省 `37m16s`）：

| 运行标签 | 提交 | 节点 / 边 | 攻击链（`summary == chains`） | Stage 3 `WallbreakerAgentEngine` | 回执 | 结论 |
| --- | --- | --- | --- | --- | ---: | --- |
| `deterministic-baseline` | — | `127` / `69` | `52`（导出 `47`/`5`；旧 `summary` 为 `100`） | — | 12 | `completed`（`9.7s`） |
| `round12-full-recon-audit-checkpoint` | `69b01af` | `177` / `210` | `7,098`（PR #140 修复前爆炸） | 第 7 步中止（`'mitigated'` 非法枚举；首步 `556.8K` tokens） | 155 | 检查点落盘 `recon`（`20m23s`）+ `audit`（`16m53s`），`0` 次压缩 |
| `round12b-resume-pr139-pr140` | `be42519` | `177` / `210` | `323 == 323`（`185` 缓解 / `138` 待查） | 第 4 步守卫报错（遥测丢失）；首步 prompt `28.2K` | 117 | `recon` `1.3s` / `audit` `0.8s` 续跑；`verify` `17.8s` |
| `round12c-resume-pr141` | `f8d71b3` | `178` / `210` | `323 == 323` | `11` 步 / `19` 调用 / `363.7K` tokens（`67.4s`，已保留） | 116 | 暴露 WAF 门禁改层裸 `AgentGuardrailError` |
| `round12d-resume-pr142` | `64d3276` | `179` / `210` | `324 == 324`（`187` / `137`） | `15` 步 / `35` 调用 / `560.9K` tokens（`117.0s`，已保留） | 117 | 暴露 `probe_executed=false` WAF 判定死锁 |
| `round12e-resume-pr143-completed` | `d1bdc2f` | **`180` / `211`** | **`325 == 325`**（`185` / `140`） | **`20` 步 / `46` 调用 / `760.8K` tokens（`121.1s`）** | **133** | **`completed`**（完整 `final_answer`，零死锁） |

### 7.1 LLM 增量发现与确定性基线对比（`round12e`）

- **跨层拓扑（`ConfigReconAgent`，`3/3` 批次，`0` 次压缩）**：新增 **`111` 条跨层边**（图谱累计 `121` 条 `llm_inferred` + `8` 条 `agent_anchored` 边，对比确定性基线 `1` 条对齐边）及 `16` 条 `request_code_audit` 移交记录。
- **白盒代码审计（`CodeAuditAgent`，`3/3` 批次，`0` 次压缩）**：在 Semgrep 之外新增发现 **`12` 个 `CODE_SINK` 条目**（包括 `dav/fileserver.php` 的 `UNAUTHENTICATED_FILE_WRITE` / `IP_ALLOWLIST_BYPASS`、`install/step1.php:write_conf_file()` 的 `CODE_EXEC`、`test_buttons.php` 的 `AUTH_BYPASS`、`/api/index.php` 的 `CORS_MISCONFIGURATION`、`install/inc.php` 的 `INSTALLER_EXPOSURE`，以及 6 条防线核查记录）。
- **自主多角色有状态核验（`WallbreakerAgentEngine`）**：持久化 **`6` 个回执锚定的有状态/运行时节点**（PR #140 后 **`3` 个为 `agent_anchored` / `confirmed`**），将 `/admin/tools/ui/components/test_buttons.php` 未授权暴露直接锚定至 `Caddyfile:12-17`，并基于真实 HTTP 响应体标记精准分类 18+ 条路由（未启用模块、`MissingOrBadSecureKey`、输入过滤 `403`、`install.lock` 阻断页），未出现任何虚标 `sandbox_confirmed`。

### 7.2 PR #139–#143 修复的实弹缺陷

- **PR #139（`69b01af`）**：推演时从 `GraphStore` 清理被替代的重复叶子/走廊链，消除 `summary.json` 与 `chains.json` 数量不一致。
- **PR #140（`be42519`）**：为 `record_gate_verdict` 补齐 `enum` 约束；在 `record_code_finding`、`record_stateful_finding`、`anchor_runtime_observation` 上写入 `AGENT_ANCHORED` / `CONFIRMED` 溯源（`review_ast_finding` 同步更新节点 `review_status`）；在 `record_code_finding` 描述中明确禁止将干净防线录为缺陷；`SecurityGraph` 与 `Neo4jGraphStore` 的 `find_backward_paths()` 改为最短路径优先有界 BFS（`max_paths=64`，排除 `HAS_BASELINE` 等非路径上下文边并保留 `PROTECTED_BY`），将 Dolibarr 链数量从 **`7,098 -> 323`（下降 95.4%）**；Stage 3 首步 prompt 截断至 Top 40 优先链（`556.8K -> 28.2K` tokens）；新增 `[batch-N]` 前缀并将进度事件上限从 `200` 提至 `1000`。
- **PR #141（`f8d71b3`）**：将 `RecordGateVerdictTool` 缺少会话回放证据的拒绝改为可恢复 `ToolInputError`；`AgentHarness` 在 `raise_on_budget=False` 时保留守卫中止遥测；为 `submit_sandbox_probe` 补齐 `KillChainStage` 枚举。
- **PR #142（`64d3276`）**：将 `graph_tools.py` 中其余 3 处校验异常统一改为可恢复 `ToolInputError`。
- **PR #143（`d1bdc2f`）**：在 `ReplayInSandboxTool` 输出中暴露 `probe_executed` 与无探针逃生提示，同步更新 `RecordGateVerdictTool` 报错提示与 `_WALLBREAKER_STAGE3_SYSTEM_PROMPT`。

---

## 8. Round 13a–13b N6 最小阻力贪心实弹演练与加固（2026-12-25）

脱敏序列已追加至 [`results/single-agent-20261224.json`](../../examples/dolibarr-benchmark/results/single-agent-20261224.json)（`round13_n6_series`）。

在合入 PR #145（续跑快照隔离、有界 BFS、审查账本）与 PR #146（**N6** 最小阻力贪心前沿 `deduction/frontier.py`、`get_priority_frontier`、`sandbox_diff_request`、`extract_fields`）后，我们复用 Round 12 的 `recon` + `audit` 检查点，针对未修改的 Dolibarr 24.0.4 三节点靶场执行了两轮实弹演练：

| 运行标签 | 代码状态 | 攻击链（`mitigated` / `exploitable` / `check`） | `sandbox_confirmed` 链数 | Stage 3 步数 / 调用 / Tokens | 回执 | 核心结果 |
| --- | --- | --- | ---: | --- | ---: | --- |
| `round12e-resume-pr143-completed` | N6 前（`d1bdc2f`） | `325`（`185` / `0` / `140`） | — | `20` / `46` / `760.8K`（`2m01s`） | 133 | 单 Agent 基线收官 |
| `round13a-n6-raw-resume` | N6 原版（`f808115`） | `323`（`192` / `0` / `131`） | `137` | `75` / `173` / `8.23M`（`27m31s`） | 140 | 实战触发前沿重排（`4`）、差分（`3`）、早停（`7`）；暴露 7 项缺陷 |
| `round13b-n6-post-fix-resume` | N6 + Round 13 修复 | **`323`（`231` / `15` / `77`）** | **`166`** | **`159` / `355` / `27.98M`（`30m25s`）** | **182** | **自主发现并实弹实证 `/install/step1.php` 绕过 `install.lock`**；第 133 步平滑触发 L1–L3 压缩（`320.6K -> 159.2K`） |

### 8.1 突破性 LLM 增量发现（`round13b`）

- **未授权安装器绕过 `install.lock`（`/install/step1.php`）**——此前 Semgrep、Trivy、静态探针及 Round 1–13a 全部轮次均漏报：
  - **根因链条**：`htdocs/install/step1.php:31` 定义了 `DONOTLOADCONF`，导致 `htdocs/install/inc.php:204` 跳过加载 `conf.php`、`DOL_DATA_ROOT` 保持为空；随后 `inc.php:323-328` 回退检查相对路径 `'../../documents/install.lock'`（实际锁文件位于 `/var/lib/dolibarr/documents/install.lock`，该相对路径不存在），使 `$islocked` 始终为 `false`。
  - **实弹证明**：经边缘代理匿名请求 `GET /install/step1.php` 返回 `HTTP 200`（`2,549B`，完整渲染 Dolibarr 安装配置页，`anonymous`/`admin`/`sales`/`viewer` 四角色 `length_spread=0`），而同目录其余 6 个安装器入口（`index.php`、`check.php`、`step2.php`、`repair.php`、`phpinfo.php`、`inc.php`）均返回 `453B` 的 `install.lock` 拦截页。
  - **跨层皇冠明珠影响**：结合离线主机基线（`htdocs/conf/conf.php` 对 `www-data` 可写），`is_writable($conffile)`（`step1.php:219-223`）条件满足，进而触达 `write_conf_file()`（`step1.php:571,892-949`）实现未授权覆写应用数据库配置。
- **边界/鉴权确认与多角色差分实证**：
  - `/admin/tools/ui/components/test_buttons.php`（`AUTH_BYPASS`、`NOLOGIN`）：四角色响应完全一致 `8,739B`（`length_spread=0`），将 `15` 条 `/admin/*` 链翻转确认至 `status=exploitable`（`verification_level=sandbox_confirmed`）。
  - `/api/index.php`（`CORS_MISCONFIGURATION`）：携带恶意 `Origin` 实证实测返回通配 `ACAO: *` 并放行 `Authorization, DOLAPIKEY`。
  - 多角色差分矩阵在 HTTP 200 陷阱下精准区分受保护企业 HTML 路由：`/commande/card.php`（`anonymous=7,832B` 对比 `admin=24,647B`，`length_spread=16,815`，`body_diverged=true`）与 `/takepos/invoice.php`（`anonymous=7,834B` 对比已登录 `4,787B`，`length_spread=3,047`）。
  - 静态跨层风险提示（Round 13a）：`Caddyfile:14` 原样透传客户端 `X-Forwarded-For`，被 `functions.lib.php:5247`（`getUserRemoteIP(0)`）直接信任并用于 IP 白名单与防爆破计数。

### 8.2 Round 13a→13b 修复的实弹缺陷与后续微调

- **有状态 HTTP 会话预算**：将 `sandbox/http_session.py` 中 `DEFAULT_SESSION_MAX_STEPS` 从 `24` 提升至 `200`（消除 6 次预算锁死报错与 3 次无效重置；Round 13b 共执行 48 次 `sandbox_http_request` + 5 次 `sandbox_diff_request`，零预算错误）。
- **完整响应长度与哈希差分**：在 `SessionStepRecord` 记录完整脱敏后的 `response_length` 与 `body_sha256`，在 `SandboxDiffRequestTool` 输出真实 `length_spread`、`body_diverged`、`first_diff_offset` 与 `diff_excerpts`（消除 >4KB HTML 页面 `4096 == 4096` / `length_spread=0` 的假阴性）。
- **`body_regex` `"pattern"` 别名兼容**：在 `sandbox/probe_profile.py`（`_validate_sink_spec` 与 `evaluate_sink`）同时支持 `"value"` 与 `"pattern"`，修复 Dolibarr 探针 `invalid sink predicate` 失效，使 `15` 条链首次达到 `sandbox_confirmed` `exploitable`。
- **工具 Schema 与上下文效率**：为 `RecordGateVerdictTool` 补齐 `evidences.items` Schema（含 `receipt:` 必须携带 `quote="..."` 提示）及摘要字段别名；为 `QueryGraphTool` 增加可选 `provenance` / `node_id_prefix` 过滤；为 `SubmitSandboxProbeTool` 补全实时沙箱支持阶段提示；为 `PollSandboxProbesTool` 增加默认终态去重（`include_delivered=false`）；在 `RecordStatefulFindingTool` / `AnchorRuntimeObservationTool` 明确已读上下文时省略 `code_quotes`（畸形 JSON 报错 `3 -> 0`）。
- **立足点解锁契约对齐**：在 `session_tools.py` 为锚定有状态节点持久化 `endpoint_node_id`，并在 `deduction/frontier.py` 同时识别 `verified_by_stateful_session` 与入向 `CALLS`/`OBSERVED_AS` 边。
- **备用模型切换实测**：实测验证 `glm-5.3-flash-backup` 原生工具调用正常（`5.26s`）、主模型硬配额 HTTP 429 零退避快速失败切换（`primary_hits=1`，`2.88s` 切至备模型），以及冷却期内粘性直连备模型（`primary_hits=1`，`1.63s`）。

---

## 9. `v0.14.0` 全新冷启动实弹验证与问题修复（2026-12-30）

> 基线：`main` @ `2498b85`（`v0.14.0`，含 N7 开放标准、N8 工具蒸馏、`deduce_subgraph`、`WIND_DOWN` 只写守卫）｜靶场：未修改 **Dolibarr 24.0.4** 三节点环境（`node-edge-proxy` + `node-workload` + `cj-dolibarr-mariadb`，`auth_profiles` `3/3 ok`）｜模式：全新冷启动（移除旧 `graph_snapshot.json`），模型 `MiniMax-M3.1-Flash`

### 9.1 运行汇总与历史基线对比

| 运行 | 模式 / 参数 | 节点 / 边（对齐 / 未对齐） | 攻击链（`mitigated / exploitable / check`） | `sandbox_confirmed`（回执） | Tokens（Prompt / 缓存命中） | 墙钟耗时 | 结果 |
| --- | --- | --- | --- | ---: | --- | ---: | --- |
| 确定性基线（`20261230T155416Z-c3180f`） | `--verify --include-crown-jewels --include-cves` | `108 / 60`（`1 / 1`） | `50`（`4 / 0 / 46`） | `4`（`8`） | `0` | `13s` | `completed`（`exit 0`） |
| **Live-LLM（`20261230T155451Z-d17918`）** | `--recon-config --audit-code --verify --use-llm --include-crown-jewels --include-cves` | **`143 / 130`（`57 / 0`）** | **`59`（`5 / 2 / 52`）** | **`2`（`17`）** | **`19,138,764`**（`18.68M` / **`94.2%`**） | **`60m14s`**（`3,614s`） | `error`\*（`exit 0`，空 `stderr`） |
| 空操作增量（`20261230T165529Z-3d7e19`，修复前） | `--incremental --base-run 20261230T155451Z-d17918` | `139 / 110`（`7 / 13`） | `77`（`8 / 7 / 62`） | `6` | `0` | `14s` | 暴露 **BUG-1**（`is_empty=False`、`pruned_nodes=4`、`revived_chains=15`） |
| 重建清单差分（BUG-1 修复后） | 基于保存快照执行 `build_asset_manifest` + `diff_manifests` | — | — | — | `0` | — | **`is_empty=True`**（`rules`：`['waf-43-backend-nginx']` == `['waf-43-backend-nginx']`） |

*\*`5/6` 个批次自然 `fsm_converged`；`code-audit:batch-1` 在第 `64` 步因下文 **BUG-2** 触发 `termination_reason="error"`。*

### 9.2 分批次指标与缓存命中率

| 批次 | 终止原因 | 步数 / 调用 | 总 Tokens | 缓存命中率 | 耗时 |
| --- | --- | ---: | ---: | ---: | ---: |
| `config-recon:batch-1` | `fsm_converged` | `19 / 46` | `370,956` | `83.2%` | `211s` |
| `config-recon:batch-2` | `fsm_converged` | `78 / 163` | `5,042,454` | **`97.7%`** | `675s` |
| `code-audit:batch-1` | `error`（**BUG-2**） | `64 / 180` | `7,427,151` | `94.0%` | `1,658s` |
| `code-audit:batch-2` | `fsm_converged` | `31 / 62` | `1,676,629` | `88.8%` | `544s` |
| `code-audit:batch-3` | `fsm_converged` | `35 / 65` | `1,548,654` | `91.5%` | `478s` |
| `wallbreaker:stage3` | `fsm_converged` | `52 / 100` | `3,072,920` | `94.5%` | `785s` |

### 9.3 标准导出与 LLM 增量发现

- **SARIF 2.1.0（`wallfacer export --format sarif`）**：
  - 确定性基线：`50` 条结果（`4` 条 `codeFlows`）。
  - Live-LLM：`59` 条结果（`7` 条 `codeFlows`：`7` `runtime_proven`、`52` `hardening_hypothesis`），`version: "2.1.0"`。
- **OpenVEX（`wallfacer export --format openvex`）**：
  - 确定性基线：`46` `under_investigation`、`4` `not_affected`（全部 4 条真实 Dolibarr CVE 均附带 `inline_mitigations_already_exist`）。
  - Live-LLM：`52` `under_investigation`、`5` `not_affected`（`inline_mitigations_already_exist`）、`2` `affected`（见下文 **BUG-3**）。
- **LLM 增量发现（超出 4 条 Trivy CVE 与 Semgrep 基线）**：
  - 新增 `60` 条 Agent 锚定/推断跨层边（未对齐节点从确定性 `1` 降至 **`0`**）。
  - `code_confirmed`：`Sabre\DAV\FS\Directory::getChild()` 路径穿越（`Directory.php:74`）、`Sabre\DAV\Server` 根集合挂载 IDOR（`fileserver.php:198`）。
  - `hardening_hypothesis`：`install/phpinfo.php:26` 无鉴权 `phpinfo()`、`public/members/public_list.php:203` 未转义数据库输出 XSS、`admin/tools/ui/components/test_buttons.php:27` 仅依赖配置开关的鉴权门槛。
  - `refuted`：驳回 `fileserver.php:246` `Auth\Plugin` 误报与 `api/index.php:66` `DOLENTITY` 误报。
  - 实弹运行时证明（`17` 份回执）：确认 WebDAV 模块禁用（`CVE-2026-142691`/`156009` 与 `fileserver.php:198` 运行时不可达）以及后端 Nginx 缺少 `fastcgi_split_path_info` 遮蔽 `/api/index.php/<object>`。

### 9.4 捕获并修复的平台缺陷

1. **BUG-1 — 非采集器规则节点污染 `AssetManifest.rules`（`src/wallfacer/workspace/manifest.py`）**：`ConfigReconAgent` 新建的 `edr:*`、`iam:*`、`waf-*` 节点混入 `rules` 轴（`base=5` 对比 `inc=1`），导致空操作 `--incremental` 报 `pruned_nodes=4` / `is_empty=False`。修复：排除 `provenance != COLLECTOR` 且缺乏采集器来源元数据（`collected_at`、`collection_mode` 或 `detector="deterministic-collector"`）的节点，同时保留被 Agent 富化后的采集器节点（如 `waf-43-backend-nginx`）。
2. **BUG-2 — 并行畸形 `review_ast_finding` 调用提前中断 `code-audit:batch-1`（`src/wallfacer/agentcore/harness.py`、`src/wallfacer/service/actions/graph_write_actions.py`）**：第 `64` 步并发发起 7 次 `start_line=None` 的 `review_ast_finding` 调用，按单次调用累计直接撞上 `consecutive_tool_errors=8` 上限并终止了 `7.43M`-token 批次。修复：改为按 LLM 步（step）累计连续可恢复错误（本步任一成功即清零），并在 `start_line` 为 `None` 时回退至 `sink_node.attributes["line"]`。
3. **BUG-3 — 运行时不可达/已禁用结论被默认标为 `exploitable` / OpenVEX `affected`（`src/wallfacer/guardrails/finding_confidence.py`、`src/wallfacer/service/actions/session_finding_actions.py`、`src/wallfacer/agentcore/session_tools.py`）**：`obs:stateful:rcpt-8555e258b3f4d413` 与 `obs:stateful:rcpt-e8a0b9015bb19d3f` 的摘要明确说明模块禁用或外网不可达，却因默认 `verdict="confirmed"` 生成了 2 条误报 `exploitable` 链。修复：扩展 `is_refuted_text()` 识别无歧义的运行时缓解/不可达表述与后缀（并加负例确保 `"auth disabled"` / `"WAF disabled"` 仍为 `confirmed`），在 `action_record_stateful_finding` 中一并传入 `summary`，并强化 `verdict` Schema 提示。
4. **BUG-4 — 单仓 `local_repo` 工作区泄露 `home/<user>/...` 路径前缀（`src/wallfacer/workspace/manager.py`、`src/wallfacer/guardrails/finding_confidence.py`）**：当 `repo_paths: []` 时，同级 `ControlLayer.CODE` 目录源未作为 `repo_paths` 传给 `semgrep`/`sarif` 采集器。修复 `_resolve_source_config()` 并在 `normalize_finding_path()` 中剥离 `/sources/code/`。复测 Dolibarr `sync_sources`：**`0` 条 `home/` 路径**（规范输出 `dolibarr/htdocs/...`）。
