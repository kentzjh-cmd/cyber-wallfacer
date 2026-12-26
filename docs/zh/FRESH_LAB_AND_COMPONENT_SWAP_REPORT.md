# 全新开源靶场与 WAF 组件替换验收报告

> 验证时间：2026-12-26 至 2026-12-27 | 代码基线：`main` @ `5907e56` → PR #156（`2f3ba4c`）→ PR #157（`b2b7095`）→ PR #158（`98fd90b`）→ 本 PR  
> 靶场目标：未修改上游 [`dgtlmoon/changedetection.io`](https://github.com/dgtlmoon/changedetection.io) `0.71.4`（Python / Flask）与 [`filebrowser/filebrowser`](https://github.com/filebrowser/filebrowser) `v2.9.0`（Go + Vue）  
> 运行环境：**干净零依赖 Python 3.12 wheel 虚拟环境**（零第三方运行时依赖、无 PyYAML、无 Docker Neo4j）+ 本地隔离 Docker 靶场及真实反代/WAF 替换（`owasp/modsecurity-crs:nginx` → `caddy:2.8-alpine`）。  
> 脱敏说明：本地目录与凭据均使用占位符（`<workspace>`、`${ENV_VAR}`），仓库不提交任何明文凭据或实时快照。

---

## 1. 验收目标

1. **在未验证的真实开源项目上深度识别真实漏洞**（`changedetection.io:0.71.4`，零预设探针、零历史快照）。
2. **干净环境端到端可用性**（以 `--no-deps` 安装 wheel 至全新 Python 3.12 venv，实跑 `discover`、`workspace init --auto`、`onboard`、`doctor`、`run`、`mcp`）。
3. **组件替换与 Coding Agent 引导接入体验**（将 `filebrowser:v2.9.0` 前置 **Nginx + ModSecurity CRS v4** 实时替换为 **Caddy 2.8 `Caddyfile`**，零硬编码 Caddy 解析器，跨独立 stdio MCP 子进程验收闭环）。

---

## 2. 全新盲测靶场：`changedetection.io` `0.71.4`（Python / Flask）

| 层级 | 输入来源 | 规模 |
| --- | --- | --- |
| `code` | Semgrep OSS `p/python` + Python AST | `29` 条静态告警 |
| `waf` | `owasp/modsecurity-crs:nginx` v4 规则 + 运行 vhost | 实时 HTTPS（正常 `200` / SQLi `403`） |
| `host` | Trivy 离线镜像扫描 | `598` 条 CVE（`1` CRITICAL、`108` HIGH） |
| `cloud` | 真实 Docker 拓扑快照（`perimeter.json`） | 皇冠资产 `cd-datastore` |
| `edr` | 关闭（`disabled_layers: ["edr"]`） | 干净抑制 `missing_layer` 噪音 |

### 2.1 确定性基线 vs 零历史冷启动 LLM 实弹

| 运行 | 模式 | 节点 / 边 / 跨层对齐边 | 未对齐节点 | 攻击链（降噪比） | `SANDBOX_CONFIRMED` | `Agent-Anchored` 发现 |
| --- | --- | --- | ---: | --- | ---: | --- |
| 确定性基线 | `0` LLM token | `1,277 / 1,291 / 206` | `1` | `24`（`14/24 = 58.3%`） | `0` | `0` |
| **冷启动 LLM 实弹（`20261226T155628Z-100a5b`）** | 干净 wheel + `ModelPool` | **`1,290 / 1,691 / 600`** | `3` | `70`（`23/70 = 32.9%`） | **`6`**（CRS XSS 拦截） | **`4 confirmed`、`0 refuted`** |

> **诚实说明**：两家外部 LLM 提供商（`minimax-primary` 与 `glm-fallback`）在 `code-audit` 后段同时触发 HTTP 429 配额上限（`batch-1` 止于 Step `95/100`，`batch-3` 止于 Step `79/100`，`batch-2` 在 Step `78/100` 完整收官），导致 `wallbreaker:stage3` 在 Step 1 中止（`termination_reason: error`）。即便受外部配额打断，`ConfigReconAgent`（`batch-1`/`batch-2`）仍完整收官并对齐 `592` 条跨层边，`CodeAuditAgent` 持久化了 `4` 条经独立核实的真实漏洞，且实现了 **`0` 次 `Workspace path not found` 裸根名报错**与 **`0` 次 `wallfacer.yaml` 误引**（显著消除了此前 Teedy/Kanboard 盲测中的高频报错）。

### 2.2 独立核实的 LLM 增量发现（Semgrep 与 Trivy 均未检出）

1. **`X-Forwarded-Prefix` 污染全局会话 Cookie Path（`changedetectionio/flask_app.py:1516-1522`）**：启用 `USE_X_SETTINGS` 时，`before_request_handle_cookie_x_settings()` 直接将不可信请求头 `X-Forwarded-Prefix` 写入进程全局 `app.config['REMEMBER_COOKIE_PATH']` 与 `app.config['SESSION_COOKIE_PATH']`，可跨请求/跨用户污染登录态 Cookie 作用域。
2. **无代理白名单信任 `X-Forwarded-*`（`changedetectionio/forwarded_headers.py:62-74`）**：启用 `USE_X_SETTINGS` 且未配置 `TRUSTED_PROXIES` 与 `guard_on` 时，`restrict_proxy_fix_trust()` 直接返回原始 `ProxyFix`，任意客户端可伪造 `request.remote_addr`（波及登录限流、MCP 匿名限流与 MCP OAuth 注册限流）。
3. **反向代理场景下登录防爆破完全失效（`changedetectionio/login_throttle.py:73-84`）**：当来自回环/内网代理的请求携带 `X-Forwarded-For` 且缺失 `werkzeug.proxy_fix.orig` 时，`client_key()` 直接返回 `None`，静默关闭暴力破解限流（`seconds_left(None) == 0`）。
4. **产生状态变更的 `GET` 路由（`changedetectionio/blueprint/ui/diff.py:482-506`）**：`GET /diff/<uuid>/llm-summary` 调用 `_mark_viewed(uuid)` 并通过 `summary_jobs.take_error(...)` 执行破坏性弹出。

---

## 3. 零依赖 MCP 实时 WAF 组件替换验收（`filebrowser` `v2.9.0`）

在全新 Python 3.12 wheel 上跨 **3 个独立 stdio MCP 子进程**完整验证（零硬编码 Caddy 解析器、零手写 YAML）：

1. **阶段一（Nginx + ModSecurity CRS v4）**：
   - `wallfacer_discover_workspace` 准确识别 Go 仓库为 `('code', 'go-ast')`、活跃反代为 `('waf', 'nginx')`。
   - `wallfacer_assert_finding` 锚定活跃 `sources/waf/proxy/default.conf:3-3`。
   - `wallfacer_run_pipeline(save_run=true)` 将发现的 Go 端点持久化到 `runs/graph_snapshot.json`，同时完整保留 `agent_anchored` 发现。
   - 新子进程调用 `wallfacer_get_review_queue` 返回 **`[]`** 条未审代理配置（非活跃 `proxy-profiles/caddy/Caddyfile` 被干净忽略）。
2. **实时组件替换（Nginx + CRS → Caddy 2.8）**：
   - 在 `15100` 端口将 `wf-fb-waf`（正常 `200` / SQLi `403`）实时替换为 `caddy:2.8-alpine`（正常 `200` / SQLi `200`）。
   - 将 `default.conf` 移出 `sources/waf/proxy/`，并放入活跃的 `sources/waf/proxy/Caddyfile`。
3. **阶段二（MCP 引导接入新组件）**：
   - `wallfacer_get_review_queue` 自动将 `ingress-nginx-fb` 从 `confirmed` 回退至 `unreviewed`（`reverted_node_count: 1`），且**仅**将 `proxy_config:sources/waf/proxy/Caddyfile` 列入待审队列。
   - 伪造引用 `FABRICATED_DIRECTIVE` 被防幻觉门禁 **100% 拒绝**。
   - 真实原文锚点 `Caddyfile:5-8`（`reverse_proxy wf-fb-app:80`）被接纳为 `agent_anchored` / `confirmed`，`wallfacer_assert_link` 直接将 `ingress-caddy-fb` 通过 `ROUTES_TO` 连接到已持久化的 Go 端点 `ep:any:/api/users`。
   - 复查 `wallfacer_get_review_queue` 与 `wallfacer doctor` 均报告 `unreviewed_proxies: none`。

---

## 4. 本轮定位并修复的缺陷

| PR | 提交 | 修复内容 |
| --- | --- | --- |
| **#156** | `2f3ba4c` | 新增跨 L2 压缩自动重注入的轻量 `AgentScratchpad`（`update_plan`）；修复 `resolve_confined_path()` 裸根名与 `<workspace>/<repo>/<rel>` 嵌套路径；`build_workspace_map()` 排除控制文件；新增自愈 `format_read_ranges_hint()`；修正 `suppressed`/FP 的 Agent sink 被误标为 `confirmed`；Choke-Point Markdown 拆分 `Marginal Cut` 与 `Total Cut %`。 |
| **#157** | `b2b7095` | 新增零泄露 `wallfacer doctor`（`wallfacer.doctor.v1`）；抑制第三方 `SyntaxWarning`；过滤 `unittest.mock.patch` 假路由并保留 Flask 相对路由；`discover_proxy_config_files()` 按绝对路径去重并在 MCP `orient.py`/`assert_refute.py` 复用 `ws.repo_paths`；提示误放的 `nodes`/`edges` 云快照；刷新陈旧 Phase 0 OWASP 基线（`vocabulary_coverage` `0.6472 -> 0.724`，P/R/F1 与 `2460` 端点不变）。 |
| **#158** | `98fd90b` | 在 `graph/snapshot.py` 新增 `load_graph_snapshot(..., agent_overlay_only=True)`，消除 `sync_and_align()` 与 `overlay_stateful_findings()` 用旧快照覆盖实时 collector 与 `RUNTIME_OBSERVATION` 分级的系统性缺陷；`wallfacer_run_pipeline(save_run=true)` 持久化 `runs/graph_snapshot.json`；`review_queue` 排除非活跃 `proxy-profiles/` 与 `templates/`；`discover_workspace()` 如实输出 `go-ast` / `java-ast` / `ts-ast` / `python-ast`。 |
| **本 PR** | — | 根据 `changedetection.io` 实弹日志为 `update_plan` 增加 `completed`/`done`/`resolved` 别名与按 `id` 更新时继承已有 `title`；清理 `pipeline_tools.py` 冗余 `load_graph_snapshot`；归档本中英文对照验收报告。 |
