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
