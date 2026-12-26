# 盲测靶场报告：Java Teedy（`sismics/docs v1.12`）与 PHP Kanboard（`v1.2.60`）

> 验证时间：2026-12-25 至 2026-12-26 | 代码基线：`main` @ `3ef6137`（`v0.9.0`，修复前）→ `62c8fd8`（PR #153）→ 本 PR 分支  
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
| **修复后续跑 (`20261226T023033Z-336416`)** | **PR #153 + 本 PR** | **完整结束（`exit 0`，10 个产物齐全）** | **`185`（`134 / 9 / 42`）** | **`0.0216`**（`4/185` 噪声） | **`0`（`9` 静态候选）** | **`5 confirmed`、`0 refuted`** + **3/3 Semgrep 误报全部驳回** | **`17.70M`** / `29m19s`（`recon` 限制在 `2.05M` / `1.99M`） |

### 2.2 PHP Kanboard（`v1.2.60`）

| 运行 | 代码状态 | 结果 | 攻击链（`mitigated / exploitable / check`） | `report.md` 首屏 | HTTP 回执 | Token / 耗时 |
| --- | --- | --- | --- | --- | ---: | --- |
| 确定性基线 | `v0.9.0` (`3ef6137`) | 完成（`0` LLM） | `1`（`0 / 0 / 1`，`:no-route`） | `1` 条 `unknown` 链，`0` 个 Choke Point | `0` | `0` / ~5 s |
| 修复前冷启动 (`20261225T153619Z-c85b16`) | `v0.9.0` (`3ef6137`) | 完成（`truncated_budget`，`200` 步） | `7`（`2 / 2 / 3`） | 埋没全部真实发现（`Sandbox-Confirmed: 0/7`） | **`116`** | `17.10M` / `22m28s` |
| 重渲染 `report.md` | PR #153 (`62c8fd8`) | 重渲染已存图谱 | — | **首屏置顶 `7 confirmed, 3 refuted/corrected`** | `116` | `0` |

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
- **3/3 Semgrep 误报全部驳回**：准确排除默认引导 bcrypt 常量、`VideoFormatHandler.java:36` 固定 argv `ProcessBuilder(List)` 及 `FileUtil.java:73` `tesseract -l <lang>` 固定 argv `ProcessBuilder(List)`。

### 3.2 PHP Kanboard（`v1.2.60`）
- **Nginx 正则优先级绕过**：对比运行 vhost 与上游 `docker/etc/nginx/nginx.conf`，证实 `location ~ \.php$` 位于 `location ~ ^/data/ { deny all; }` 之前，导致 `/data/*.php` 直达 FastCGI（`GET /data/foo.php` → `404` PHP-FPM vs `GET /data/foo.txt` → `403` Nginx deny）。
- **未认证清单泄露与内部 PHP 直达执行**：独立复现 `GET /vendor/composer/installed.json` → **`200 33,706B`**、`GET /app/functions.php` → **`200 0B`**、`GET /app/check_setup.php` → **`500 0B`**。
- **插件安装器 SSRF（`app/Core/Plugin/Installer.php:99`）**：定位未做内网校验的 `HttpClient::get($archiveUrl)`，同时核实默认配置下未启用。
- **三角色 RBAC 证伪与自我修正**：`admin` / `manager` / `user1` 差分矩阵证实应用层横向/纵向权限边界生效，并自动修正了自己早先关于 `/jsonrpc.php` 的 CRS 误判。

---

## 4. 盲测暴露并已修复的 9 个缺陷

| # | 盲测暴露的缺陷 | 修复方案 | 位置 |
| --- | --- | --- | --- |
| 1 | `noise_reduction` 算成了 `signal / total`（Teedy 仅过滤 `3/65=4.6%` 却报 `95.38%` 降噪） | 改为真实 `noise / total`，另保留 `signal_ratio` | PR #153（`decision_report.py`、`render.py`） |
| 2 | 静态 Maven/npm CVE（`lodash`、`minimist`、未使用的 `log4j 1.2.17 SocketServer`）被计入 `confirmed_chains` 与 `exploitable` | 静态正则 CVE 的 `gate-cve-precondition` 保持 `UNKNOWN`；从 `confirmed_chains` 剔除 `STATIC_ANALYSIS` 链（单列 `static_analysis_candidates`） | PR #153（`cve_verifier.py`、`decision_report.py`、`test_cve_reachability.py`） |
| 3 | `report.md` 藏起了全部 `agent_anchored` / `sink:stateful:*` 发现（Kanboard 首屏显示 `Sandbox-Confirmed: 0/7`） | 向 `save_run_audit()` / `_render_report()` 透传 `nodes`，在首屏渲染 `## Agent-Anchored & Stateful Findings` 表 | PR #153（`runs.py`、`run.py`、`render.py`） |
| 4 | 证伪/修正类有状态记录被存成 `ReviewStatus.CONFIRMED` 的 `code_sink` 节点 | `RecordStatefulFindingTool` 增加 `verdict`（`confirmed` / `refuted`）并自动识别 `Refuted:` / `Corrected:` 标题前缀 | PR #153（`session_tools.py`） |
| 5 | Semgrep 规则名含空格触发未捕获 `http.client.InvalidURL`，导致 `verify` 打挂整轮任务并丢失 `summary.json` | 在 `perform_request()` 捕获 `http.client.HTTPException`，在 `_validate_entry_path()` 拒绝空白与控制字符 | PR #153（`live_transport.py`、`probe_profile.py`） |
| 6 | Agent 读取自身 `runs/.../exploration.jsonl`（烧掉 `918K` tok），并将 `wallfacer.yaml` 建成 `edr_policy` 节点 | `_SKIP_DIRS` 加入 `"runs"`；`RecordConfigFindingTool` 拒绝 `wallfacer.yaml`/`wallfacer.yml`/`.env*`/顶层 `runs/` | PR #153（`confinement.py`、`config_tools.py`） |
| 7 | `ListWorkspaceFilesTool` 按根目录而非 `subdir` 计算 `max_depth`（返回 `count: 0, total_matching_files: 21`） | 改为相对请求 `subdir` 计算 `max_depth` | PR #153（`code_tools.py`） |
| 8 | `RecordAlignmentEdgeTool` 漏掉了 `is_workspace_control_file()` 校验 | 在 `RecordAlignmentEdgeTool.execute()` 中补齐同款校验 | **本 PR**（`config_tools.py`） |
| 9 | `ConfigReconAgent` 每个并发 batch 默认继承无上限 `AgentBudget(max_steps=200, max_tool_calls=400, max_tokens=None)`（Teedy `batch-1` 失控到 `164` 步 / `12.4M` tok） | 未显式传 `budget` 时采用 `DEFAULT_CONFIG_RECON_BUDGET`（`max_steps=40, max_tool_calls=80, max_tokens=2_000_000`） | **本 PR**（`config_recon.py`） |

---

## 5. 仍待跟进的诚实清单

1. **`checkpoint.json` batch 跳过漏洞**：`20261226T023033Z-336416` 续跑时重复执行了已在 `20261226T020617Z-f31d12` `completed_batches` 中的 `recon:batch-2`。
2. **`CodeAuditAgent` 成本收敛**：Teedy `audit:batch-3` 消耗 `72` 步 / `4.81M` tokens（`max_tokens=None`）；后续需在不截断证据写回的前提下引入更好的压缩或收益递减收敛策略。
3. **`report.md` 的 `Anchoring Rate` 口径**：当前仍仅统计 `NodeType.RUNTIME_OBSERVATION`，导致直接锚定到 `file:line` 的 `sink:stateful:*` 虽已出现在 `Agent-Anchored Findings` 表中，但 `Anchoring Rate` 行仍显示 `n/a`。
4. **陌生非 Spring / vendor PHP 栈上的纯确定性基线价值有限**：缺乏 SAST/SCA 覆盖时，纯确定性输出非常稀薄（Kanboard 仅 `1` 条 `no_route` 链）；Cyber Wallfacer 在陌生栈上的核心壁垒是**跨层 Agent 推理 + 实时 HTTP 回执验证**，而非独立静态扫描器。
