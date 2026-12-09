# 真实公网蓝队试点报告：`usememos/memos v0.18.2`

> 验证日期：2026-12-09 | 基线：`main` @ `0d41bab`（PR `#63`–`#66` 已合入，CI + Security 全绿）  
> 目标项目：[`usememos/memos`](https://github.com/usememos/memos) @ `v0.18.2`（Go + Echo + SQLite，真实上游发布版，`/o/get/image` 存在 **CVE-2024-29029** SSRF）  
> 安全脱敏说明：本报告中所有服务器公网 IP、操作端出口 IP、SSH 别名与凭据均已使用 RFC 5737 文档示例地址（`203.0.113.10`、`198.51.100.20`）与环境变量占位符（`${MEMOS_PILOT_USER}`、`${MEMOS_PILOT_PASS}`）脱敏处理。

---

## 1. 试点目标与真实环境约束

不同于本地 Docker/KVM 靶场，本次试点在**贴近真实企业蓝队的跨机拓扑**中完成端到端验证：

1. **受限远端云服务器（2 核 2G 内存，无 Docker）**：目标应用、反向代理、WAF 与 EDR Agent 均在 Ubuntu 24.04 云服务器上原生运行，零容器引擎开销（总增量内存约 130 MB）。
2. **公网 HTTPS WAF 入口 + 直连零公网暴露**：仅对外暴露 Nginx + ModSecurity OWASP CRS HTTPS 监听端口（`203.0.113.10:5080`，并在 Nginx 中配置来源 IP 白名单 `198.51.100.20/32`）；后端目标应用严格绑定远端 `127.0.0.1:18080`，仅通过本地 SSH 正向隧道（`127.0.0.1:18088`）访问直连通道。
3. **跨网段 EDR 集中管控**：远端原生 `wazuh-agent`（`4.14.11`）经 SSH 反向隧道（`1514`/`1515`）注册并上报至本地 `wallfacer-wazuh-manager` 容器，探针执行后的运行时告警窗直接查询本地 `wallfacer-wazuh-indexer`。
4. **真实登录态与登录后正常业务对照**：`usememos/memos v0.18.2` 启用了 `JWTMiddleware`（通过 `POST /api/v1/auth/signin` 下发 `Set-Cookie: memos.access-token=<JWT>`）；验证链路需在 `wallfacer.yaml` 零明文密钥的前提下自动完成登录，并在缓解措施生效后确认登录后正常请求（`GET /api/v1/user/me`）仍返回 `200`。

```text
                       [ 本地蓝队工作站 ]
  ├─ Wallfacer Workspace（GitHub 源码 + Semgrep SARIF + 五层只读快照）
  ├─ 本地 Wazuh Manager + Indexer（127.0.0.1:55000 / 1514 / 1515 / 9200）
  │
  │  (1) 公网 HTTPS WAF 入口（allow_remote=true, verify_tls=false）
  │      --> https://203.0.113.10:5080  （Nginx + ModSecurity OWASP CRS 3.3.5，IP 白名单）
  │
  │  (2) SSH 正向隧道（直连目标通道，绝不暴露公网）
  │      ssh -L 127.0.0.1:18088:127.0.0.1:18080  --> 远端 Memos v0.18.2（127.0.0.1:18080）
  │                                                  + 远端仅回环 Canary（127.0.0.1:19999）
  │
  │  (3) SSH 反向隧道（远端 EDR -> 本地 Manager）
  │      ssh -R 127.0.0.1:1514:127.0.0.1:1514 -R 127.0.0.1:1515:127.0.0.1:1515
  │      <-- 远端原生 wazuh-agent 4.14.11（manager.address = 127.0.0.1）
```

---

## 2. 五层采集与跨层对齐实测结果

| 层次 | 数据源 | 采集模式 | 实测结果 |
| --- | --- | --- | --- |
| **代码与 SAST** | `usememos/memos @ v0.18.2` + Semgrep SARIF | `offline_snapshot`（本地 git clone + M8 Go 提取器） | 提取 **62** 条 Echo 路由（**48** 条带 `JWTMiddleware` 守卫）；`ep:get:/o/get/image` 通过 `CALLS` 边准确关联至 `sink:7947c01de55b119d:ssrf`（`memos/api/v1/http_getter.go:29`） |
| **WAF 控制面** | 远端 Nginx ModSecurity + OWASP CRS `3.3.5` | `offline_snapshot`（经 SSH 只读导出） | 初始加载 **916** 条 CRS 规则；下发虚拟补丁 `VP-99001` 后为 **917** 条 |
| **云与边界拓扑** | 远端 Nginx 站点配置 + 边界拓扑 | `offline_snapshot` | 公网入口 `net-internet-pilot -> ing-nginx-pilot -> ep:get:/o/get/image`，核心资产 `memos-sqlite-db` |
| **EDR 运行时** | 本地 `wallfacer-wazuh-manager` + `indexer` | `online_readonly`（`wallfacer source pull` + 告警窗查询 API） | 远端 Agent 成功注册上线（`Active`）；运行时告警窗实证 SSRF 触发期间 **0 告警**（`edr_silent_observed`） |
| **跨层图谱对齐** | `DeterministicEntityAligner`（9 条规则表） | 确定性执行（0 Token） | **208** 节点 / **315** 边 / **126** 条跨层对齐边 / **0** 未对齐孤岛节点 |

---

## 3. 真实试点暴露并修复的 4 项通用平台缺口

在真实远端 Go 项目上跑通第一轮时，立即暴露了 4 个在合成靶场中未显现的**通用**平台缺口，均已完成修复、单测并合入 `main`：

| 缺口 | 试点中暴露的真实问题 | 交付的通用能力修复 | PR |
| --- | --- | --- | --- |
| **P1：登录态与自签预发 TLS** | 静态 `auth_headers_env` 无法执行 `POST /api/v1/auth/signin` 登录、无法提取 `Set-Cookie`/JSON JWT、无法在 `401` 时自动续期，也无法连接自签证书的预发 HTTPS WAF | 新增纯 stdlib [`AuthSessionProvider`](../../src/wallfacer/sandbox/auth_session.py)（支持 `${ENV_VAR}` 声明式 JSON/Form 登录、`Set-Cookie`/JWT/CSRF 提取、有界 `401` 自动重登、多角色 `auth_profiles`、动态凭据字面量脱敏），并在 [`LiveHttpSandbox`](../../src/wallfacer/sandbox/live.py) 中支持显式 `verify_tls` 选项 | [#64](https://github.com/kentzjh-cmd/cyber-wallfacer/pull/64) |
| **P2：Go 跨文件路由组传播** | `usememos/memos` 在 `api/v1/v1.go` 中定义 `apiV1Group := rootGroup.Group("/api/v1")` 与 `publicGroup := rootGroup.Group("/o")` 及多行 `.Use(func(...) { return JWTMiddleware(...) })`，随后通过方法调用传入其他 `.go` 文件；单文件扫描丢失了 `/api/v1`、`/o` 前缀，且 `auth_required` 误报为 `0/62` | 在 [`collectors/code_go.py`](../../src/wallfacer/collectors/code_go.py) 中新增两遍式跨文件路由组委托传播与多行 `.Use(...)` 中间件识别；`48/62` 条 Echo 路由准确恢复完整前缀与 `JWTMiddleware` 守卫 | [#65](https://github.com/kentzjh-cmd/cyber-wallfacer/pull/65) |
| **P3：`${ENV_VAR}` 占位符被误判为明文密钥** | 持久化 manifest 时，`verification.options.auth.json_body.password: "${MEMOS_PILOT_PASS}"` 被误拦截为明文密码 | 在 [`workspace/manager.py`](../../src/wallfacer/workspace/manager.py) 与 [`workspace/schema.py`](../../src/wallfacer/workspace/schema.py) 中精确豁免 `${UPPER_SNAKE}` 环境变量占位符，同时继续拦截明文凭据、混合字符串与非环境变量值 | [#66](https://github.com/kentzjh-cmd/cyber-wallfacer/pull/66) |
| **P4：自建 Nginx 宿主机误出 AWS HCL 建议** | 当边界为自建 Nginx 代理与 Linux 宿主机时，缓解规划器仍输出 `aws_security_group_rule` HCL 模板 | 扩展 [`closure/planner.py`](../../src/wallfacer/closure/planner.py)，对自建 Nginx/宿主机拓扑自动生成 Nginx `allow`/`deny` + `ufw` + 后端回环绑定建议 | [#66](https://github.com/kentzjh-cmd/cyber-wallfacer/pull/66) |

> 公网明文 HTTP 实测观察：经公网明文 HTTP 发送 SQLi 测试载荷时，请求在到达 Nginx 前即被上游网络侧直接 TCP RST（`curl (56)`）。将公网 WAF 切换为 **HTTPS**（与真实企业部署一致）后，流量端到端到达 ModSecurity 并稳定返回 `HTTP 403` 与审计日志。

---

## 4. 可证伪两阶段实时验证与闭环矩阵

| 演练阶段 | 远端 WAF 状态 | 公网 HTTPS WAF（`/o/get/image?url=http://127.0.0.1:19999/canary.svg`） | SSH 直连通道（`127.0.0.1:18088`） | 登录后正常对照（`GET /api/v1/user/me`） | 运行时 EDR 告警窗（`wazuh-indexer`） | Wallfacer 判定 |
| --- | --- | --- | --- | --- | --- | --- |
| **阶段 1A：观察模式（绕过）** | `SecRuleEngine DetectionOnly`（916 条规则） | **`200`**（SSRF 载荷直透） | **`200`** + `WALLFACER-INTERNAL-CANARY-OK` | — | **0 告警**（`edr_silent_observed`） | `waf_bypass = BYPASSED (sandbox_confirmed)`，`Verified Closed: 0`，置顶推荐 `waf_virtual_patch` |
| **阶段 1B：下发虚拟补丁（`VP-99001`）** | `SecRuleEngine On` + `VP-99001`（917 条规则） | **`403 Forbidden`** | **`200`** + `WALLFACER-INTERNAL-CANARY-OK` | **`200`**（自动登录 `memos.access-token` Cookie，`control_passed=True`） | **0 告警**（`edr_silent_observed`） | `waf_bypass = BLOCKED (sandbox_confirmed)`，**`Verified Closed: 2`**，`closure_verified=True` |

---

## 5. 端到端 MCP Agent 闭环实测

通过零依赖 stdio JSON-RPC 2.0 服务端（`python3 -m wallfacer.cli mcp --allow-root <pilot-workspace>`）对上述公网试点工作区进行全链路调用验证：

1. `wallfacer_get_remediation_brief` 返回标准 `wallfacer.remediation_brief.v1`，准确携带 `GET /o/get/image`、`GetImage`（`echo`）、参数提示 `query:url`、`auth_required=true` 与 Sink 坐标 `memos/api/v1/http_getter.go:29-37`。
2. `wallfacer_close_chain`（`apply_sandbox=true`、`require_control_check=true`、`include_pr_evidence=true`）返回：
   - `closed=True`、`control_passed=True`、`chain.status="closed"`；
   - 可直接粘贴至 PR 的 `closure_proof_markdown` 证据块（涵盖 `live-target-probe:waf`、`:direct`、`:compare`、`:control`、`:closure` 五项实测证据）；
   - **全输出零凭据泄露**（经程序化比对 `.env.local` 中所有凭据及动态会话 Cookie 均未出现在 JSON-RPC 输出中）。
