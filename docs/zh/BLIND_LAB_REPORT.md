# 盲测靶场报告：Java Teedy（`sismics/docs v1.12`）与 PHP Kanboard（`v1.2.60`）

> 验证时间：2026-12-25 至 2026-12-28 | 代码基线：`main` @ `3ef6137`（`v0.9.0`，修复前）→ `62c8fd8`（PR #153）→ `efdb572`（PR #154）→ 单轨闭环（`20261226T150835Z-4ef1d2`）→ `refactor/shared-domain-and-guardrails-core` @ `81e4318`（PR #203）  
> 靶场目标：未修改上游 [`sismics/docs`](https://github.com/sismics/docs) `v1.12`（Java JAX-RS / Jersey + Jetty 12 + H2，**非 Spring MVC**）与 [`kanboard/kanboard`](https://github.com/kanboard/kanboard) `v1.2.60`（PHP 8.5.4-FPM + Nginx + MariaDB）  
> 测试协议：**纯盲测**——零预设 `probes/*.probes.json`、零硬编码 JAX-RS 或 PHP 路由解析器，所有凭据仅存于本地 `.env.local`（`chmod 0600`），清单只写 `${ENV_VAR}` 占位符。  
> 脱敏说明：主机别名、本地家目录与凭据均已使用占位符（`<range-host>`、`<workspace>`），仓库不提交任何明文凭据或实时靶场快照。

---

## 1. 测试目标

在 `v0.9.0` 发布后，我们在两个完全陌生、未修改的真实企业开源应用上走了一轮严格**盲测**，直接回答一个核心问题：

> *当传统 SAST/SCA 几乎没有信号、也没有定制框架解析器和预设探针时，Cyber Wallfacer 能否仍然挖出真实、可独立复现的安全风险？途中又有哪些缺陷在误导使用者或拖垮流程？*

| 目标 | 技术栈 | 防御层 | SAST (Semgrep) | SCA (Trivy 离线库) | 登录态 (`check_readiness`) |
| --- | --- | --- | --- | --- | --- |
| **Java Teedy `v1.12`** | JAX-RS / Jersey + Jetty 12 + H2 (Docker) | `code`、`waf` (ModSecurity CRS v4)、`host`、`cloud`（`edr` 关闭） | **4** 条（3 条 `ProcessBuilder`、1 条 bcrypt 常量） | **217** 条 CVE（`41` CRITICAL） | `admin` / `alice` / `bob`（**3/3 OK**） |
| **PHP Kanboard `v1.2.60`** | PHP 8.5.4-FPM + Nginx + MariaDB（`<range-host>` SSH 转发） | `code`、`waf` (CRS v4 + Nginx vhost)、`host`、`cloud`（`edr` 关闭） | **1** 条（`curl-ssl-verifypeer-off`） | **0** 条锁文件 CVE | `admin` / `manager` / `user1` 含 CSRF（**3/3 OK**） |

---

## 2. 确定性基线 vs 修复前 vs 修复后 N6 结果

### 2.1 Java Teedy（`sismics/docs v1.12`，JAX-RS）

| 运行 | 代码状态 | 结果 | 攻击链（`mitigated / exploitable / check`） | `noise_reduction` | `confirmed_chains` | `Agent-Anchored` 发现 | Token / 耗时 |
| --- | --- | --- | --- | ---: | ---: | --- | --- |
| 确定性基线 | `v0.9.0` (`3ef6137`) | 完成（`0` LLM） | `65`（`41 / 21 / 3`） | **`0.9538`（反转）** | **`21`（静态 CVE）** | `0` | `0` / ~25 s |
| 修复前冷启动 (`20261225T153619Z-7bf1f1`) | `v0.9.0` (`3ef6137`) | **`verify` 崩溃（`exit 1`）**（`InvalidURL`） | `66`（丢失 `summary.json` / `audit_log.json`） | — | — | `0` 新 API sink；驳回 2/3 Semgrep 误报 | ~3M+ / `10m12s` |
| 修复后确定性基线 | PR #153 (`62c8fd8`) | 完成（`0` LLM） | `65`（`41 / 0 / 24`） | **`0.0462`**（`signal=0.9538`） | **`0`** | `0` | `0` / ~25 s |
| `recon` 失控中止 (`20261226T020617Z-f31d12`) | PR #153 (`62c8fd8`) | 中止于 `recon`（`batch-1` 跑到 Step `164` / `12.4M` tok） | 已 checkpoint `batch-2` & `batch-3` | — | — | 拦截 `wallfacer.yaml` 节点（`1` 次）；发现 `web.xml` `TokenBasedSecurityFilter` | ~20M / `23m` |
| 修复后续跑 (`20261226T023033Z-336416`) | PR #153 + PR #154 | 完整结束（`exit 0`，10 个产物齐全） | `185`（`134 / 9 / 42`） | `0.0216`（`4/185` 噪声） | `0`（`9` 静态候选） | `5 confirmed`、`0 refuted` | `17.70M` / `29m19s` |
| **二轮增量实弹（继承持久化图谱，`20261226T150835Z-4ef1d2`）** | 单轨闭环 | 完整结束（`exit 0`，`completed`，10 个产物齐全） | `164`（`41 / 58 / 65`） | `0.0366`（`6/164` 噪声） | `6` 条 `SANDBOX_CONFIRMED`（`52` 静态候选） | `6 confirmed`、`3 refuted/corrected`；`Anchoring Rate: 100.0%` | `3.66M` / `10m19s` |
| 确定性 + 实时沙箱验证（`20261228T150738Z-5df770`，非 CVE） | PR #203 (`81e4318`) | 完整结束（`exit 0`，`0` LLM，7 个产物） | `13`（`0 / 4 / 9`） | `0.6923`（`9/13` 噪声） | `4` 条 `SANDBOX_CONFIRMED` | `3 confirmed`、`5 refuted/corrected`；`Anchoring Rate: 100.0%` | `0` / `3.0 s` |
| **LLM 实弹回归（`20261228T151147Z-8972fa`，全参数）** | **PR #203 (`81e4318`)** | **完整结束（`exit 0`，`completed`，10 个产物 + `15` 回执，stderr 为空）** | **`507`（`221 / 132 / 154`）** | **`0.0296`**（`15/507` 噪声） | **`132` 条 `SANDBOX_CONFIRMED`**（`316` 条源到汇） | **`13 confirmed`、`5 refuted/corrected`**；`Anchoring Rate: 100.0%` | **`35.68M`** / `45m51s` |

### 2.2 PHP Kanboard（`v1.2.60`）

| 运行 | 代码状态 | 结果 | 攻击链（`mitigated / exploitable / check`） | `report.md` 首屏 | HTTP 回执 | Token / 耗时 |
| --- | --- | --- | --- | --- | ---: | --- |
| 确定性基线 | `v0.9.0` (`3ef6137`) | 完成（`0` LLM） | `1`（`0 / 0 / 1`，`:no-route`） | `1` 条 `unknown` 链，`0` 个 Choke Point | `0` | `0` / ~5 s |
| 修复前冷启动 (`20261225T153619Z-c85b16`) | `v0.9.0` (`3ef6137`) | 完成（`truncated_budget`，`200` 步） | `7`（`2 / 2 / 3`） | 埋没全部真实发现（`Sandbox-Confirmed: 0/7`） | **`116`** | `17.10M` / `22m28s` |
| 重渲染 `report.md` | PR #153 (`62c8fd8`) | 重渲染已存图谱 | — | **首屏置顶 `7 confirmed, 3 refuted/corrected`** | `116` | `0` |
| **二轮增量实弹（继承持久化图谱，`20261226T150835Z-c0a591`）** | **本 PR** | **完整结束（`exit 0`，`completed`，10 个产物齐全）** | **`29`（`9 / 11 / 9`）** | **`Confirmed Chains: 6`、`Anchoring Rate: 100.0%`、Top Choke Points `#1 GET /plugins/foo.php` + `#3 kanboard.conf`** | `6` 新增（含持久化回执） | **`3.84M`** / `8m42s` |

---

## 3. 独立复现验证的 LLM 增量发现

严格区分确定性输入（Teedy `4` 条 Semgrep + `217` 条 Trivy；Kanboard `1` 条 Semgrep + `0` 条 Trivy）与 **LLM 增量发现**：

### 3.1 Java Teedy（`sismics/docs v1.12`）
- **未认证默认管理员密码 Oracle（`GET /api/user`）**：`UserResource.java:585-586` 未登录即可探测 `is_default_password`（实时 WAF 回执 `rcpt-0080c1bff69619c2` → `HTTP 200`；独立复现返回 `{"anonymous":true,"is_default_password":false}`）。
- **会话与代理加固问题（源码锚定）**：
  - `UserResource.java:349`：`auth_token_cookie_secure_false`（认证 Cookie 缺少 `Secure` 标记）。
  - `UserResource.java:336`：`long_lived_token_no_revocation_on_password_change`（改密不吊销长期 token）。
  - `UserResource.java:330`：`x_forwarded_for_trusted_without_allowlist`（无白名单信任 `X-Forwarded-For`）。
- **跨层认证中间件发现**：无 JAX-RS/Spring 解析器的情况下，`ConfigReconAgent` 自主定位 `WEB-INF/web.xml:40` 的 `TokenBasedSecurityFilter`，让 Choke Point 准确排名 `iam-role-teedy-admin`（`iam_least_privilege`，切断 `68.1%` 活跃链）。
- **Semgrep 精准裁决**：准确驳回固定 argv `ProcessBuilder(List)` 命令注入误报（`VideoFormatHandler.java:36/54` 及 `FileUtil.java:73` `tesseract -l <lang>`），并将默认引导 bcrypt 常量（`Constants.java:21`）与未认证 `is_default_password` oracle（`UserResource.java:585-586`）关联确认为默认凭据风险。

### 3.2 PHP Kanboard（`v1.2.60`）
- **Nginx 正则优先级绕过**：对比运行 vhost 与上游 `docker/etc/nginx/nginx.conf`，证实 `location ~ \.php$` 位于 `location ~ ^/data/ { deny all; }` 之前，导致 `/data/*.php` 直达 FastCGI（`GET /data/foo.php` → `404` PHP-FPM vs `GET /data/foo.txt` → `403` Nginx deny）。
- **未认证清单泄露与内部 PHP 直达执行**：独立复现 `GET /vendor/composer/installed.json` → **`200 33,706B`**、`GET /app/functions.php` → **`200 0B`**、`GET /app/check_setup.php` → **`500 0B`**。
- **插件安装器 SSRF（`app/Core/Plugin/Installer.php:99`）**：定位未做内网校验的 `HttpClient::get($archiveUrl)`，同时核实默认配置下未启用。
- **三角色 RBAC 证伪与自我修正**：`admin` / `manager` / `user1` 差分矩阵证实应用层横向/纵向权限边界生效，并自动修正了自己早先关于 `/jsonrpc.php` 的 CRS 误判。

---

## 4. 盲测暴露并已修复的 15 个缺陷

| # | 盲测暴露的缺陷 | 修复方案 | 位置 |
| --- | --- | --- | --- |
| 1 | `noise_reduction` 算成了 `signal / total`（Teedy 仅过滤 `3/65=4.6%` 却报 `95.38%` 降噪） | 改为真实 `noise / total`，另保留 `signal_ratio` | PR #153（`decision_report.py`、`render.py`） |
| 2 | 静态 Maven/npm CVE（`lodash`、`minimist`、未使用的 `log4j 1.2.17 SocketServer`）被计入 `confirmed_chains` 与 `exploitable` | 静态正则 CVE 的 `gate-cve-precondition` 保持 `UNKNOWN`；从 `confirmed_chains` 剔除 `STATIC_ANALYSIS` 链（单列 `static_analysis_candidates`） | PR #153（`cve_verifier.py`、`decision_report.py`、`test_cve_reachability.py`） |
| 3 | `report.md` 藏起了全部 `agent_anchored` / `sink:stateful:*` 发现（Kanboard 首屏显示 `Sandbox-Confirmed: 0/7`） | 向 `save_run_audit()` / `_render_report()` 透传 `nodes`，在首屏渲染 `## Agent-Anchored & Stateful Findings` 表 | PR #153（`runs.py`、`run.py`、`render.py`） |
| 4 | 证伪/修正类有状态记录被存成 `ReviewStatus.CONFIRMED` 的 `code_sink` 节点 | `RecordStatefulFindingTool` 增加 `verdict`（`confirmed` / `refuted`）并自动识别 `Refuted:` / `Corrected:` 标题前缀 | PR #153（`session_tools.py`） |
| 5 | Semgrep 规则名含空格触发未捕获 `http.client.InvalidURL`，导致 `verify` 打挂整轮任务并丢失 `summary.json` | 在 `perform_request()` 捕获 `http.client.HTTPException`，在 `_validate_entry_path()` 拒绝空白与控制字符 | PR #153（`live_transport.py`、`probe_profile.py`） |
| 6 | Agent 读取自身 `runs/.../exploration.jsonl`（烧掉 `918K` tok），并将 `wallfacer.yaml` 建成 `edr_policy` 节点 | `_SKIP_DIRS` 加入 `"runs"`；`RecordConfigFindingTool` 拒绝 `wallfacer.yaml`/`wallfacer.yml`/`.env*`/顶层 `runs/` | PR #153（`confinement.py`、`config_tools.py`） |
| 7 | `ListWorkspaceFilesTool` 按根目录而非 `subdir` 计算 `max_depth`（返回 `count: 0, total_matching_files: 21`） | 改为相对请求 `subdir` 计算 `max_depth` | PR #153（`code_tools.py`） |
| 8 | `RecordAlignmentEdgeTool` 漏掉了 `is_workspace_control_file()` 校验 | 在 `RecordAlignmentEdgeTool.execute()` 中补齐同款校验 | PR #154（`config_tools.py`） |
| 9 | `ConfigReconAgent` 每个并发 batch 默认继承无上限 `AgentBudget(max_steps=200, max_tool_calls=400, max_tokens=None)`（Teedy `batch-1` 失控到 `164` 步 / `12.4M` tok） | 增加 `DEFAULT_CONFIG_RECON_BUDGET`（`40/80`）与 `DEFAULT_CODE_AUDIT_BUDGET`（`100/200, max_tokens=None`），并在 `AgentHarness` 撞线前 20 轮注入递进式收敛提醒 | PR #154 + **本 PR**（`config_recon.py`、`code_audit.py`、`harness.py`） |
| 10 | 已证实的有状态/Agent 发现游离于 `AttackChain` 和 `Global Choke Points` 之外（双靶场均显示 `Sandbox-Confirmed: 0`），且 `sources/proxy/*.conf` 被 `verify_code_anchor` 误拒 | 新增框架无关的 `wire_stateful_finding_topology()`，在 `WallbreakerDeductionEngine` / `WallbreakerAgentEngine` 自动合成 `SANDBOX_CONFIRMED` 链，并放行 `sources/` 下 Web 代理配置作为锚点 | **本 PR**（`topology.py`、`confinement.py`、`session_tools.py`、`engine.py`、`engine_p3.py`、`agent_engine.py`） |
| 11 | `find_backward_paths()` 未过滤 `is_suppressed`/`REFUTED` 节点，且把其他 `CODE_SINK` 当作 `CODE_SINK` 目标的起点（产生 `sink:cmd_injection [refuted] -> ctr -> sink:hardcoded_secret`） | 始终跳过 suppressed 节点，并在目标为 `CODE_SINK` 时跳过上游 `CODE_SINK`（同时完整保留 `CROWN_JEWEL` 走廊） | **本 PR**（`graph/__init__.py`、`neo4j_store.py`） |
| 12 | `RegexRedactor` 误伤 Markdown 标题中含 `hardcoded_secret:` 的冒号分隔链 ID（`[REDACTED_SECRET]` 吞掉闭合反引号） | 在通用键值脱敏正则中增加非冒号边界 `(?<![a-z0-9_:])` | **本 PR**（`agentcore/__init__.py`） |
| 13 | `build_decision_report()` 提前将 `nodes` 过滤为 `RUNTIME_OBSERVATION`，导致直接锚定的 `sink:stateful:*` 在 `Anchoring Rate` 行显示 `n/a` | 透传完整 `nodes` 给 `compute_observation_anchoring_metrics()`，并计入有状态 `CODE_SINK` 的 `refuted` 计数 | **本 PR**（`decision_report.py`、`gaps.py`） |
| 14 | `checkpoint.json` 续跑时因新增对齐边重排剩余目标导致已完成 `recon` batch 重跑 | 在已完成目标节点上记录 `config_recon_batch_fp` + `config_recon_file_fp`，续跑时跳过未变更目标并在文件修改后自动失效 | **本 PR**（`config_recon.py`） |
| 15 | `_blind_layers_for_chain()` 因 P2 `cloud` 持久化盲区连带屏蔽 P3 `cloud` 层的 `INGRESS_ROUTE`，且 `rank_choke_points()` 从爆炸半径环借用无关 `CODE_ENDPOINT` 与 `isolated=True` 回环网段 | 仅当某层无任何 `APPLICABLE` 门禁时才判为整层盲区；实证绕过 WAF 时优先推荐根因 `INGRESS_ROUTE`/`CODE_ENDPOINT`，并排除非入站端点与孤立回环网段 | **本 PR**（`closure/planner.py`） |

---

## 5. 仍待跟进的诚实清单

1. **陌生非 Spring / vendor PHP 栈上的纯确定性基线价值有限**：缺乏 SAST/SCA 覆盖时，纯确定性输出非常稀薄（Kanboard 仅 `1` 条 `no_route` 链）；Cyber Wallfacer 在陌生栈上的核心壁垒是**跨层 Agent 推理 + 实时 HTTP 回执验证**，而非独立静态扫描器。
2. **历史 `real_baseline.py` 指标命名**：`benchmarks/real/per_layer_metrics.json` 为保持冻结基线兼容仍沿用旧 `signal / chain_count` 定义，`decision_report.py` 已全面报告真实 `noise / total` 与 `signal_ratio`。

---

## 6. 重构后回归：护栏抽离、统一 Action 层与 MCP `_state` 信封（PR #203，2026-12-28）

在完成确定性护栏抽离（`guardrails/`）、CLI/MCP/Agent 统一 Action 层（`service/actions/`）以及服务端驱动的 MCP `_state` 信封（`81e4318`）后，我们在实时 **Java Teedy（`sismics/docs v1.12`）** 靶场上完成了三段式回归验证：

### 6.1 确定性 vs LLM 实弹基线对比（`20261226T150835Z-4ef1d2` → `20261228T151147Z-8972fa`）

| 指标 | 前序实弹基线（`20261226T150835Z-4ef1d2`） | 确定性非 CVE（`20261228T150738Z-5df770`） | PR #203 实弹回归（`20261228T151147Z-8972fa`） |
| --- | ---: | ---: | ---: |
| 图谱节点 / 边数 | `850 / 892` | `948 / 940` | **`987 / 1016`** |
| 跨层对齐边数 | `36`（未对齐 `1`） | `8`（未对齐 `11`） | **`70`**（未对齐 `1`） |
| `ConfigRecon` 新增边 | `36`（`288.9 s`） | 跳过 | **`59`**（`1397.1 s`） |
| `CodeAudit` 新增 sink / 边 | `0 / 0`（`183.1 s`） | 跳过 | **`9 / 11`**（`1030.5 s`） |
| 攻击链总数（`mitigated / exploitable / check`） | `164`（`41 / 58 / 65`） | `13`（`0 / 4 / 9`） | **`507`**（`221 / 132 / 154`） |
| `SANDBOX_CONFIRMED` 链数 | `6` | `4` | **`132`** |
| 可达皇冠资产 | `teedy-h2-db` | `none` | **`teedy-h2-db`** |
| `Agent-Anchored`（`confirmed / refuted`） | `6 / 3`（`Anchoring: 100%`） | `3 / 5`（`Anchoring: 100%`） | **`13 / 5`**（`Anchoring: 100%`） |
| 持久化 HTTP 回执数 | `9` | `0` | **`15`** |
| Top Choke Points（累计切断） | `net-teedy-public`（`65.0%`）、`web.xml:40`（`90.6%`）、`iam-role-teedy-admin`（`100%`） | `ep:agent:get:9f5ab1631572`（`100%`） | `ep:agent:get:9f5ab1631572`（`62.4%`）、`ingress-waf-teedy`（`79.7%`）、`ctr:<workspace>/repos/docs`（`100%`） |
| Token 消耗 / 总耗时 | `3.66M` / `10m19s` | `0` / `3.0 s` | `35.68M` / `45m51s` |

- **LLM 白盒代码审计增量发现**（独立于确定性 `4` 条 Semgrep + `217` 条 Trivy 输入）：
  - `AuthenticationTokenDao.java:36`：直接返回数据库主键作为 bearer token。
  - `UserDao.java:148`：`updatePassword()` 未吊销活跃 `T_AUTHENTICATION_TOKEN` 记录。
  - `UserResource.java:352`：`NewCookie auth_token` 签发时 `secure=false`。
  - `UserResource.java:283`：`login()` 缺少暴力破解与速率限制控制。
  - `EMF.java:99`：内嵌 H2 无密码 `sa` 数据源配置。
  - `AppContext.java:119`：管理员密码轮换原样写入路径。
  - `UserResource.java:585`：再次通过 `4` 条实时 HTTP 回执复验未认证 `GET /api/user` 的 `is_default_password` oracle（`sink:stateful:rcpt-9e43f7e91aee5b71`）。
- **并发批次重叠度实测（`exploration.jsonl`）**：
  - `config-recon`（`batch-1` vs `batch-2`）：文件重叠 `7/45`（`15.6%`，仅公共入口配置），搜索词重叠 `2/164`（`1.2%`）。
  - `code-audit`（`batch-1/2/3`）：搜索词重叠 `0.9%–6.5%`，文件重叠 `15.7%–33.3%`（公共基类与资源入口）。

### 6.2 Stdio MCP（10 规范工具）与 `_state` 信封回归

通过 `wallfacer mcp --allow-root <workspace>` 对 `<workspace>` 执行端到端 JSON-RPC 2.0 回归：
- `initialize` + `tools/list`：精确返回 **10** 个规范工具。
- `wallfacer_workspace`（`status`、`readiness`）、`wallfacer_orient`（`review_queue`、`gaps`、`coverage`）、`wallfacer_graph_query`（`context`、`priority_frontier`、`exposure_corridors`、`unconsumed_signals`、`layer_signals`）、`wallfacer_plan_choke_points`：全部成功、零凭据泄露且 `_state` 信封结构完整。
- `wallfacer_verify_anchor`：`UserResource.java:585-596` 真实引用校验通过（`total=1`）；伪造引用被机械拒绝（`anchor quote mismatch`）。
- `wallfacer_sandbox_http`：`request`（经 WAF 访问 `GET /api/user` → `200`，回执 `rcpt-9c2d75d988ac4f15`，命中 `is_default_password`）与三角色 `diff`（`admin`、`alice`、`bob`）均成功且无凭据泄露。
- `wallfacer_closure`：`brief` 返回结构化修复简报；`replay_stateful` 实时回放命中（`attack_blocked=False`），`_state` 准确推进 `missing_for_closure: ["attack_blocked"]` 与 `next_tool: "wallfacer_sandbox_http"`。
- `wallfacer_graph_write`：伪造无锚点 `assert_finding` 被机械拦截，未污染持久化图谱。

### 6.3 后续迭代待优化观察

1. **`_state.pending_review_count` 回退口径对齐**：`orient.review_queue` 返回 `pending_review_count: 3`，而其他工具走 `_snapshot_hints()` 回退时返回 `1863`（计入了非审核队列的快照节点）。
2. **`record_code_finding` 尾缀 `(REFUTED)` 分类**：两条带尾缀 `(REFUTED)` 的证伪记录（`VideoFormatHandler.java:32`、`FileUtil.java:67`）被归入 `confirmed` 而非 `refuted/corrected`。
3. **`recon` 预算与耗时平衡**：`DEFAULT_CONFIG_RECON_BUDGET`（`max_steps=200`）使 `batch-2` 跑到 `174` 步（`12.25M` tokens），拉高整体耗时至 `45m51s`；后续可在不截断深层代码审计发现的前提下优化单批次 recon 收敛阈值。

---

## 7. 探索状态机（Exploration FSM）实弹回归（PR #204，2026-12-29）

为在相同的实时 **Java Teedy（`sismics/docs v1.12`）** 靶场上验证确定性 `ExplorationFSM` 与升级版 `update_plan` 协议（`active_id`、`intent_type`、终态必填 `evidence_ref`），我们执行了两轮完整盲测回归（`--recon-config --audit-code --verify --use-llm --include-crown-jewels --include-cves --save-run`），并与 PR #203 基线进行三方对比：

| 指标 | PR #203（无 FSM，`20261228T151147Z-8972fa`） | PR #204 v1（严格 FSM，`20261229T010405Z-d897f3`） | PR #204 v2（精调 FSM，`20261229T012243Z-b5a326`） |
| --- | ---: | ---: | ---: |
| 总步数 / 工具调用 | `535 / 990` | `137 / 300` | **`309 / 608`**（步数 `-42%`） |
| 总 Token / 总耗时 | `35.68M` / `45m51s` | `4.99M` / `18m09s` | **`19.25M`（`-46%`）** / `46m18s` |
| 图谱节点 / 边数 | `987 / 1016` | `994 / 1032` | **`999 / 1082`** |
| 跨层对齐边数 | `70` | `29` | **`73`** |
| `CodeAudit` 写回（`record_code_finding` / `review_ast_finding`） | `9` sinks | `3 / 2` | **`12 / 2`** |
| `Agent-Anchored`（`confirmed / refuted`） | `13 / 5`（`100%`） | `14 / 7`（`100%`） | **`15 / 7`**（`100%`） |
| `SANDBOX_CONFIRMED` / 攻击链总数 | `132 / 507` | `192 / 678` | **`201 / 751`** |
| 持久化 HTTP 回执数 | `15` | `11` | **`22`** |
| 自然 `all_terminal` 收敛 | `—` | `0 / 7` 批次 | **`4 / 6` 批次** |

- **v1 教训（单向不可逆 `WIND_DOWN` 过于激进）**：固定 `15` 步空闲红线叠加单向 `WIND_DOWN` 虽将 Token 压降 `86%`（`4.99M`），但使 `6/7` 个批次齐刷刷卡死在第 `18` 步，跨层对齐边数腰斩（`70 -> 29`）。
- **v2 精调实弹验证（`1167e25`）**：引入非阻塞 `[FSM:CHECKPOINT]`、可凭真实写回解除的 `WIND_DOWN`、信息增益空转检测（`no_new_info`）、`STALLED -> FORCE_SWITCH` 缓冲步数、分阶段预设与增量落盘提示词节奏后，发现深度全面反超 PR #203（对齐边 `73` vs `70`、确认发现 `15` vs `13`、HTTP 回执 `22` vs `15`），同时总步数下降 `42%`、Token 消耗下降 `46%`。
- **关键实弹状态机轨迹**：`config-recon:batch-1` 在第 `22` 步触发 `WIND_DOWN@22(idle_limit)`，于第 `23` 步凭真实写回恢复探索（`wind_down_recovered_via_write`）并在第 `34` 步自然收敛（`all_terminal`）；`config-recon:batch-2` 将 PR #203 的 `175` 步失控压缩至 `91` 步并产出 `31` 条对齐边后自然收敛；v1 与 v2 均以 `exit 0` 结束且 `stderr` 为空。

---

## 8. 增量扫描与风险漂移（Risk-Delta）回归矩阵（PR-1 / PR-2 / PR-3，2026-12-29）

以已完成的 PR #204 实时 Teedy 全量扫描（`20261229T012243Z-b5a326`，`fsm_converged`，`19.25M` tokens，`3,731.3 s`）作为 `baseline_run`（四轴 `asset_manifest.json` 同步自当前源码：`code=433`、`config=28`、`rules=707`、`vulnerabilities=109`），我们执行了 4 组受控增量实验（`--incremental --base-run 20261229T012243Z-b5a326`）。所有被修改的 Teedy 工作区文件均在 `try/finally` 中备份并逐字节还原。

| 实验 | 注入变更 | Run ID | 跳过阶段（`skipped_summary`） | 关键结果（`risk_delta.json`） | 耗时 / LLM Token |
| --- | --- | --- | --- | --- | ---: |
| **Exp-A** | 无任何变更（0 变更） | `20261229T032130Z-c3fe49` | `config_recon=1, code_audit=1, deduce=1` | **`is_empty=True`**（新增/复活/发现/升级/CVE/已修复均为 `0`） | **`4.318 s`**（`< 5 s` 红线，`>860x` 提速）/ **`0` tokens** |
| **Exp-B** | 1 条 WAF 规则（`waf-rule:901001`：`deny` -> `pass`） | `20261229T032203Z-5f6c47` | `config_recon=0*, code_audit=1, deduce=0` | `revived_chains=42`，`new_chains=0`，`new_findings=0`，`newly_reachable_cves=1` | `76.075 s` / **`0` tokens**（`0` 次 `code_audit`） |
| **Exp-C** | 注入 1 条已用包 CVE（`CVE-2026-99001`，`org.jsoup:jsoup`）+ 1 条未用包 CVE（`CVE-2026-99002`，`com.example:nonexistent-unused-lib`） | `20261229T032449Z-fed42d` | `config_recon=1, code_audit=1, deduce=0` | 仅验证新增 2 条 CVE；**`CVE-2026-99001` 落入 `newly_reachable_cves`**（`needs_sandbox_check`），**`CVE-2026-99002` 判为 `mitigated`**（`unused_in_code`） | `23.173 s`（`161x` 提速）/ **`0` tokens** |
| **Exp-D** | 修改 1 个 Java Controller（`CommentResource.java`，无害注释） | `20261229T032543Z-f596ef` | `config_recon=1, code_audit=0, deduce=0` | `audit_target_files` 精确收敛至 **`1 / 12` 审计目标（降幅 `91.7%`）**与 **`1 / 433` 源文件（`99.77%`）**；正常产出 `risk_delta.json` | `82.245 s` / 确定性模式** |

*\*说明：*
- *Exp-B*：由于被修改的 CRS `.conf` 位于 `src-waf` 源目录下，此前同时触发了 `rules.modified` 与 `config.modified`（导致 `config_recon_skipped=0`）；确定性对齐期间未产生 LLM 调用/Token。已在 PR #210 中将 WAF/EDR 规则源移出 `config` 轴。
- *Exp-D*：非交互执行 shell 未导出 `WALLFACER_LLM_API_KEY` / `GLM_API_KEY`，因此该轮先以确定性模式验证了单文件目标裁剪（`12 -> 1` 目标，范围缩减 `91.7%`；`config_recon` 100% 跳过）。
- *基线口径说明*：Exp-B/C/D 将确定性 deduce 结果与 PR #204 Live-LLM 基线 `20261229T012243Z-b5a326` 比对，因此仅 Live-LLM 基线存在的链会落入 `resolved_items`（`106`）。

### Teedy 实弹验证中捕获并修复的缺陷

1. **`--incremental` 误预加载陈旧全局 `runs/graph_snapshot.json`**（`cli/commands/run.py`）：传入 `--base-run` 但未传 `--resume-run` 时，`run.py` 会在 `prepare_incremental_context()` 之前预加载更早的工作区全局快照，注入陈旧的 `cfg:edr_policy` 节点，导致 Exp-A 误触发 `deduce`。已修复为在 `--incremental`/`--base-run` 下跳过全局快照预加载。
2. **Agent 创建的 `cfg:*` 规则与采集器富化漂移**（`workspace/manifest.py`）：将 `AGENT_ANCHORED` 来源的 `cfg:*` 节点排除出 `rules` 轴（已由 `config` 文件 SHA-256 追踪），同时保留采集器源头的 WAF 策略（如 `waf-crs-teedy`）。
3. **漏洞报告文件泄漏进 `config` 轴及 Trivy `pkg` 字段名对齐**（`workspace/manifest.py`）：将报告型 provider（`trivy`、`grype`、`qualys`、`defender`、`sarif`、`semgrep-sarif`）排除出 `cfg_list`，避免更新 `teedy-trivy.json` 误触发 `config_recon`；同时优先读取 `attrs.get("pkg")` 再回退 `package`/`package_name`，保留精确的 Maven/npm 包坐标。
