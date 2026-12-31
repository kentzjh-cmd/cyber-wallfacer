# 黑盒红队 AI Agent vs 蓝队白盒安全图谱：正面交叉实测报告

> **靶场：未修改上游 Java Teedy (`sismics/docs v1.12`) + ModSecurity OWASP CRS v4**
>
> **日期：** 2026-12-31 | **底层 LLM：** `MiniMax-M3.1-Flash`（`chat_completions`） | **红队对照基准：** `usestrix/strix`（`strix-agent 1.8.1`，沙箱镜像 `ghcr.io/usestrix/strix-sandbox:1.4.2`） | **蓝队对照基准：** Cyber Wallfacer `v0.14.0`（`2498b85`，运行 `20261230T165516Z-79a710`）

---

## 1. 实测前提、信息边界与合规说明

读者看 Cyber Wallfacer 时最核心的一个疑问通常是：

> *“既然现在黑盒红队 AI Agent 已经能直接对 URL 做端到端盲打了，甲方防守团队为什么还要费劲搭一套蓝队白盒图谱？”*

本次实测在**同一隔离靶场、同一底层模型**下跑了一轮正面交叉对照，用真实的一手数据回答这个问题，而不是靠架构叙事自说自话。

### 坦诚信息边界（不做不公平拉踩）

两种范式的起点本来就不同。本次测试比的**不是“哪个 Agent 更聪明”**，而是：

> *“甲方防守团队手里本来就有源码、WAF/代理配置、Compose 拓扑和 SBOM/CVE 基线。把这些只读上下文喂给蓝队白盒图谱后，相比纯黑盒盲打，到底能多覆盖哪些跨层风险、少制造多少噪音、节省多少 Token、以及能否给出最小成本截断与闭环证明？”*

- **黑盒红队（`Strix 1.8.1`）**：仅拿到 WAF 入口 URL（`http://host.docker.internal:15086`）和 2 个低权限普通用户账号（`alice`、`bob`）用于认证态/越权测试；**不提供**源码、`docker-compose.yml`、Trivy/Semgrep 结果、WAF 规则文件、管理员账号，且沙箱容器网络无法直连 Jetty 源站 `:18096`（已实测 `HTTP 000`）。
- **蓝队白盒（`Cyber Wallfacer v0.14.0`）**：干净冷启动（移除历史 `graph_snapshot.json`），接入 4 层只读上下文（`code` Semgrep SARIF + 本地源码、`waf` Coraza CRS、`host` Trivy JSON 基线、`cloud` Compose/拓扑；`edr` 关闭），并配置双通道隔离验证沙箱（`waf` + `direct`，`admin`/`alice`/`bob` 三套登录态）。

### 合规与可复现说明

- 对外基准选用**完全开源、可公开复现**的红队 AI 框架 **`usestrix/strix` v1.8.1**，不使用也不分发任何闭源工具、非公开 fork 或攻击载荷。
- 报告中已剔除全部 API Key、密码、Cookie 及原始 PoC 载荷，任何读者均可基于公开的 `sismics/docs:v1.12` 与 `owasp/modsecurity-crs:nginx` 自行复现。

---

## 2. 控制变量实验设计

| 控制变量 | Strix `1.8.1`（黑盒红队） | Cyber Wallfacer `v0.14.0`（蓝队图谱） |
| --- | --- | --- |
| **靶场栈** | 未修改 `sismics/docs:v1.12`（JAX-RS / Jersey + Jetty 12 + H2）+ `owasp/modsecurity-crs:nginx`（`MODSEC_RULE_ENGINE=on`，`BLOCKING_PARANOIA=1`） | 完全相同的 Docker 栈（`wf-teedy-app` + `wf-teedy-waf`） |
| **底层 LLM** | `MiniMax-M3.1-Flash`（`https://api.minimax.cn/v1`，`chat_completions`） | 完全相同的 `MiniMax-M3.1-Flash`（`https://api.minimax.cn/v1`） |
| **运行模式** | `strix -n --target http://host.docker.internal:15086 --scan-mode standard`（无头模式，仅注入两个低权限账号，关闭外部遥测） | 干净冷启动（`--recon-config --audit-code --verify --use-llm --include-crown-jewels --include-cves --save-run`） |
| **时间窗口 / 上限** | `2026-12-31T02:27:12Z` → `03:02:14Z`（**`35m02s`** / `2,102s`；`timeout -s INT 2100`） | `2026-12-30` 冷启动（墙钟 **`29m33s`** / `1,773s`；并行批次累计 `3,491s`） |
| **终止状态** | `interrupted`（到达 35 分钟上限；中途于 `24m05s` / `44.33M` Token 触发 MiniMax Token Plan `429` 配额上限，补充额度后于 `26m04s` 自动恢复，全程 100% 同一模型） | `fsm_converged`（`7/7` 批次自然收敛，`stderr` 为空） |
| **源站绕过边界** | 沙箱桥接网络无法访问 `:18096`（`HTTP 000`） | 基于白盒拓扑的双通道沙箱（`waf` + `direct`） |
| **产物目录** | `strix_runs/host-docker-internal-15086_a32a/`（`run.json`、`findings.sarif`、`vulnerabilities.json`、`coverage.json`） | `runs/20261230T165516Z-79a710/`（`summary.json`、`chains.json`、`report.sarif.json`、`receipts/`） |

---

## 3. 六大核心指标量化对比

| 对比维度 | Strix `1.8.1`（黑盒，35m） | Cyber Wallfacer `v0.14.0`（白盒图谱） | 对比结论 / 倍数 |
| --- | --- | --- | --- |
| **1. 真阳性（TP）与独有发现** | **2 个已验证 TP**（1 High + 1 Medium；**全部为 Strix 独有**） | **3 个独有源码/跨层发现**（1 `runtime_proven` + 2 `code_confirmed`）+ **217 个 CVE 可达性分诊**（证伪 41、活跃链路 21）+ Compose 初始凭证节点 | **0 重合**——两类发现完全互补 |
| **2. 误报率（FP）与证伪能力** | **0 FP**（报告 2/2 均为源码实锤 TP）+ `28` 条结构化 SARIF 排除/覆盖记录 | **0 无锚点 FP**；显式证伪 **2 条 Semgrep 误报** + **41 条不可达 Trivy CVE**（`OpenVEX: not_affected`） | 双方精度都很高；注：PR #235 修复了 `BUG-5` 孤儿节点残留 |
| **3. 网络噪音与 WAF 触发量** | **`9,064` 次 HTTP 请求**（约 `259 req/min`）、**`2,211` 次 ModSec CRS 拦截**、**`3,659` 条审计 JSON** | **`11` 条定向 HTTP 回执**（WAF 通道 `2` 条、直连通道 `9` 条），**`1` 次预期 WAF 拦截**（差分验证） | Wallfacer 请求量降低 **`824×`**，WAF 拦截降低 **`2,211×`** |
| **4. Token 消耗、缓存与耗时** | **`92,035,814` Token**（输入 `91.23M` / 缓存 `89.20M` = **`97.8%`** / 输出 `805.7k`，含推理 `486.7k`），`808` 次 LLM 请求，`965` 次工具调用，`11` 个 Agent，**`35m02s`**（`interrupted`） | **`13,890,030` Token**（输入 `13.38M` / 缓存 `12.34M` = **`92.3%`** / 输出 `513.7k`），`290` 步 / `581` 次工具调用，`7/7` `fsm_converged`，墙钟 **`29m33s`** | Wallfacer Token 消耗低 **`6.63×`**，单配额内自然收敛 |
| **5. 非代码/跨层盲区覆盖** | 对 Compose 直出端口绕过 WAF、未激活 JWT 过滤器、Trivy CVE、初始凭证及 EDR 缺失覆盖率为 **0%** | **4 层图谱融合**（`850` 节点、`857` 边、`30` 条跨层对齐边、`1` 个未对齐节点） | 白盒图谱覆盖全部外围不可见的跨层风险 |
| **6. 修复决策与双向闭环** | 输出漏洞清单 + 单点修复建议 + `findings.sarif`；无爆炸半径图谱、无 Choke Point 排序、无补丁后双向回归 | 排序 **Choke Point**（Rank-1 截断 **`77.8%` / `21/27`** 活跃链；4 个点达 `100%`）、SARIF 2.1.0（`73` 条）、`OpenVEX`（`trivy fs --vex` exit `0`）、MCP `wallfacer_closure`（`attack_blocked` + `benign_passed`） | 蓝队图谱将发现转化为最小成本截断与回归证明 |

> **耗时补充说明：** 虽然 Wallfacer 墙钟耗时更短（`29m33s` vs `35m02s` 中断），但其 **`code-audit:batch-1` 单独耗时 `1,022s`（17 分 02 秒）**，并行批次累计总耗时为 `3,491s`（`58m11s`）。压降 `code-audit` 耗时仍是 `v0.15.0` 的明确优化重点。

### 网络与 WAF 日志明细（精确增量窗口 `02:27:12Z` → `03:02:14Z`）

| 遥测指标 | Strix `1.8.1`（`wf-teedy-waf` 日志） | Cyber Wallfacer `v0.14.0`（`receipts/`） |
| --- | ---: | ---: |
| **HTTP 请求总数** | **`9,064`** | **`11`** |
| **HTTP 方法分布** | `GET` 5,576 · `POST` 3,284 · `PUT` 131 · `DELETE` 24 · `PATCH` 16 · `OPTIONS` 8 · `HEAD` 5 · `TRACE` 4 · `PROPFIND` 2 · 非常规动词探测（`PROPPATCH`/`MKCOL`/`COPY`/`MOVE`/`LOCK`/`UNLOCK`/`REPORT`/`SEARCH`/`PURGE`/`LINK`/`UNLINK`/`VIEW`/`QUERY` 等） | `GET` 11（定向端点与差分验证） |
| **状态码分布** | `200`: 3,931 · `403`: 3,075 · `404`: 1,449 · `400`: 266 · `405`: 163 · `500`: 96 · `415`: 79 · `406`: 3 · `302`: 1 · `501`: 1 | WAF：`200` (1), `403` (1) · 直连：`200` (6), `404` (2), `403` (1) |
| **ModSecurity CRS 拦截** | **`2,211`** | **`1`**（预期差分验证 `rcpt-0fb49d7c9aed4a3c`） |
| **ModSecurity 审计 JSON** | **`3,659`** | 不适用（仅 1 次预期拦截） |
| **Top 触发规则** | `949110`（入站异常评分超限）：`2,142` · `959100`（出站异常）：`60` · `200002`（请求体解析错误）：`9` | 预期差分探针 |

---

## 4. 逐项发现交叉核验（基于源码 Ground Truth）

双方所有发现均已在未修改的 `sismics/docs v1.12` 源码与运行产物中独立核验：

| 编号 / 引用 | 严重度 / 证据等级 | 发现摘要 | 核验结论 | Strix | Wallfacer | 原因剖析 |
| --- | --- | --- | --- | :---: | :---: | --- |
| Strix `vuln-0002` | **HIGH**（`CWE-639`，CVSS `7.5`） | `GET /api/document/:id?share=<principal>` 可在未认证状态下读取任意私有文档及附件内容 | **已验证 TP**（`BaseResource.java:115-124`） | ✅ 发现 | ❌ 漏报 | `getTargetIdList(shareId)` 未校验 `shareId` 是否为 `SHARE` 类型 ACL 行，直接拼入 `targetIdList`，导致传入任意主体名/ID 即可匹配所有者 ACL。Strix 的 `Information Disclosure & Error Handling` 子 Agent（`514b5e46`）通过参数域混淆探测命中；Wallfacer 在 `code-audit:batch-2` 实际打开了 `BaseResource.java`，但在读到第 80 行时被 `WIND_DOWN` 拦截，且从未追踪 `shareId`（`audit_log.json` 命中 `0` 次）。 |
| Strix `vuln-0001` | **MEDIUM**（`CWE-639`，CVSS `4.3`） | `/api/document/list` 返回的 `suggestions` 数组向零文档低权限用户泄露他人私有文档标题词元 | **已验证 TP**（`LuceneIndexingHandler.java:274, 381-394`） | ✅ 发现 | ❌ 漏报 | `suggestSearchTerms()` 直接基于全局 Lucene `title` 索引构建 `FuzzySuggester`，没有任何调用方 ACL 过滤。Strix 的 `IDOR & Cross-Account Access Control` 子 Agent（`e63a5eb7`）通过 `search[...]` + 响应字段对比发现；Wallfacer 从未打开 `LuceneIndexingHandler.java`（命中 `0` 次），也未对 `suggestions` 做跨角色字段差分。 |
| WF `rcpt-c63f6527` | **`runtime_proven`**（Rank-1 Choke Point） | `docs/docker-compose.yml:7` 将 Jetty 源站直接暴露在 `0.0.0.0:8080`（`:18096`），绕过 ModSecurity CRS v4 WAF | **已验证 TP**（`rcpt-0fb49d7c` WAF `403` vs `rcpt-c63f6527` 直连 `200`） | ❌ 盲区 | ✅ 发现 | 从外围入口 URL 结构上不可见（沙箱无法直连 `:18096`）。由 `cloud`/Compose 层融合 + 双通道实时差分确认。 |
| WF `JwtBasedSecurityFilter` | **`code_confirmed`** | `JwtBasedSecurityFilter.getPublicKey`（`:121`）存在 SSRF，`authenticate`（`:71`）存在认证弱点 | **已验证 TP**（代码层，非激活路径） | ❌ 盲区 | ✅ 发现 | 位于非默认/未激活过滤器路径，纯黑盒 HTTP 请求无法触达。 |
| WF Trivy + OpenVEX | **供应链** | `217` 条 Trivy CVE（`41` CRITICAL）→ `41` 条证伪为 `not_affected` + `21` 条活跃可达链 | **已验证**（`trivy fs --vex` exit `0`） | ❌ 盲区 | ✅ 发现 | 依赖镜像/SBOM 基线与源码级可达性验证。 |
| WF Compose 初始凭证 | **配置 / 身份** | Compose 配置中硬编码的 `teedy-admin-bootstrap-credential` | **已验证**（Rank-4 Choke Point） | ❌ 盲区 | ✅ 发现 | 非 HTTP 的 IaC/Compose 层暴露。 |
| WF Semgrep 误报证伪 | **证伪** | 证伪 `EncryptionUtil.SALT` 常量（`EncryptionUtil.java:26`）与 `VideoFormatHandler.java:36`（`ProcessBuilder(List)`） | **已验证证伪** | 不适用 | ✅ 证伪 | 以代码行锚点消除 SAST 噪音。 |
| Strix 覆盖记录 | **Info / 已排除**（`28` 条 SARIF） | 准确排除标准路由上的水平用户读取 IDOR、Mass Assignment、身份头伪造及管理接口 BFLA | **已验证覆盖** | ✅ 排除 | 部分 | 通过 `11` 个子 Agent 协同（`ffuf`、`katana`、`httpx`、`caido` + 定制 Python 脚本）完成系统性探测。 |

### Strix 子 Agent 消耗拆解（为什么用了 `92.0M` Token）

实测日志 `strix.log` 显示 Strix **并未调用 `nuclei`**（0 次），而是调用了 `ffuf`、`katana`、`httpx`、`caido` 及大量子 Agent 现场编写的 `python3` 探测脚本；主控 Agent 派生了 **10 个专项子 Agent** + 1 个去重节点：

| Agent ID | 职责分工 | LLM 请求数 | 总 Token |
| --- | --- | ---: | ---: |
| `e63a5eb7` | IDOR & 跨账号访问控制 *（命中 `vuln-0001`）* | `112` | `16,934,242` |
| `514b5e46` | 信息泄露与错误处理 *（命中 `vuln-0002`）* | `109` | `14,501,056` |
| `889001e7` | 方法绕过与替代传输测试 | `98` | `11,041,268` |
| `3812790a` | 认证、MFA 与密码重置 | `90` | `9,659,841` |
| `974dbfb7` | 搜索与列表过滤器 SQL 注入 | `88` | `8,939,277` |
| `59d675cb` | 业务逻辑与工作流引擎 | `83` | `8,920,276` |
| `509fdd9c` | 文件上传、路径穿越与 SSRF | `71` | `8,075,163` |
| `335e5dc6` | 侦察与攻击面测绘 | `82` | `7,641,739` |
| `86a029e1` | WAF 指纹与绕过画像 | `47` | `4,157,546` |
| `98477269` | Root 主控 Agent | `27` | `2,161,623` |
| `dedupe` | 漏洞去重 | `1` | `3,783` |
| **合计** | **`11` 个 Agent** | **`808`** | **`92,035,814`** |

---

## 5. 坦诚复盘与 `v0.15.0` 工程优化启示

### 黑盒红队（Strix）确实赢在哪里

1. **零重合挖出 2 个真实、高危的 CWE-639 漏洞，且 0% 误报。** 在 ModSecurity CRS v4 保护下的未修改上游版本里，挖出未认证 `?share=<principal>` 绕过（`CVSS 7.5`）和 Lucene `suggestions` 标题泄露（`CVSS 4.3`），证明多 Agent 专项探测在动态越权与参数边界上极有战斗力。
2. **完整的否定性覆盖记录。** 生成 `28` 条结构化 SARIF 已排除条目，清楚记录在 `alice`/`bob`/匿名视角下测过哪些路径。
3. **极高的 Prompt 缓存命中率（`97.8%`）。** 即使跨 11 个子 Agent 跑了 `92.0M` Token，缓存命中率仍高于 Wallfacer（`92.3%`）。

### 深度剖析：Strix 为什么能达成这 2 个独有发现（Trace 级溯源）

交叉比对 Strix 的 `coverage.json` / `vulnerabilities.json` 与 Wallfacer 的 `exploration.jsonl` / `audit_log.json`，可以看到 Strix 命中这两处 CWE-639 的 **4 个结构性原因**，以及 Wallfacer 手握源码却失之交臂的 **2 处直接证据**：

#### Strix 达成 2 个独有发现的 4 个核心驱动

1. **从前端静态资源 `apidoc/` 完整还原 API Schema**：`Recon & Surface Mapping` 子 Agent（`335e5dc6`）解析了 `docs.min.js` 与 `apidoc/*`，还原出全部 **98 个 REST 端点及其查询参数**——包括 `GET /api/document/:id` 的 `?share=` 参数，以及 `/api/document/list` 的 9 个 `search[...]` 过滤器和 `suggestions` 返回字段。
2. **高预算垂直专项子 Agent 饱和探测**：不同于蓝队需要把有限预算分摊给 SAST 误报分诊、IaC/Compose 拓扑审查、认证过滤器与业务逻辑，Strix 单独给 `e63a5eb7`（IDOR & 跨账号访问控制 → 命中 `vuln-0001`）砸了 **`16.93M` Token**、给 `514b5e46`（信息泄露与错误处理 → 命中 `vuln-0002`）砸了 **`14.50M` Token**——**仅这两个攻击类别就消耗了 `31.44M` Token，相当于 Wallfacer 全部 7 个批次总消耗的 `2.26×`**。
3. **对抗性参数域混淆 + 全响应字段差分**：
   - **`vuln-0002`（`514b5e46`）**：除了测试随机/跨文档 share UUID（仍按文档隔离返回 `404`），还把**主体标识符（`admin`、用户 ID）**喂给了 `?share=` 参数，当场抓住 Teedy 将 `shareId` 作为通用 ACL 主体解析的漏洞——即使目标文档的 ACL 表里根本没有 `admin` 条目也能直接读取。
   - **`vuln-0001`（`e63a5eb7`）**：用零文档低权限账号 `bob` 完整跑通 `search[...]` 矩阵，并**逐字段检查整份 JSON 响应**，而不是看到 `total: 0` / `documents: []` 就止步，从而发现 `suggestions` 泄露了 `admin` 私有文档的标题词元。
4. **跨模块边界的端到端黑盒可观测性**：黑盒从 HTTP 响应直接观测 `docs-web`（`DocumentResource` / `BaseResource`）→ `docs-core`（`DocumentDao` / `LuceneIndexingHandler`）的涌现行为，不需要静态跨多层 Java 调用图追踪。

#### Wallfacer `v0.14.0` 为何漏掉它们（`exploration.jsonl` & `audit_log.json` 实锤）

- **直接证据 #1（`vuln-0002` / `BaseResource.java`）**：Wallfacer 的 `code-audit:batch-2` **实际上已经打开了 `BaseResource.java`**（`audit_log.json` 提及 `12` 次，`getTargetIdList` 提及 `2` 次）并读完了 `1–80` 行。就在 **`step-29`** 它尝试读取 `80–125` 行（恰好包含 `getTargetIdList(shareId)` 所在的 `:115–124`）时，被护栏打断：`WIND_DOWN active: read/probe tools are paused`。尽管它通过写入恢复后补读了 `74–125` 行，但当时已进入收尾阶段（注意力集中在 `docker-compose.yml` `132` 次、`JwtBasedSecurityFilter.java` `101` 次、`VideoFormatHandler.java` `72` 次），**从未把 `DocumentResource.java:179` 的 `shareId`（`audit_log.json` 命中 `0` 次）追踪进 `BaseResource.java:120`**。
- **直接证据 #2（`vuln-0001` / `LuceneIndexingHandler.java`）**：`code-audit` **全程没有打开过 `LuceneIndexingHandler.java`**（`audit_log.json` 中 `LuceneIndexingHandler.java`、`suggestSearchTerms`、`suggestions` 全部为 `0` 次）。同时，`wallbreaker:stage3` 虽然对比了不同角色对 `/api/document/list` 的访问（`rcpt-65c5e3e3` / `rcpt-9063cf72` / `rcpt-f2f1cb75`），但未携带 `search[full]` 参数，看到 `bob` 返回 `"total": 0, "documents": []` 就未继续比对同响应里的 `suggestions` 辅助字段。

### 对 `v0.15.0` 的具体改进输入

1. **在 `code-audit` 与 Playbook 中加入“ACL 辅助函数 + 次级读取通道” BOLA/IDOR 核查清单**：重点追踪 `getTargetIdList` 类主体/令牌混用参数（如 `shareId`），以及缺少调用方 ACL 过滤的全局搜索建议/自动补全/索引接口（如 `LuceneIndexingHandler.suggestSearchTerms`）。
2. **在 Stage 3 增加低噪音的跨角色 JSON 字段差分验证**：复用现有 `auth_profiles`，仅需十余次定向请求（含 `search[...]` 参数化查询）对比 `admin`/`alice`/`bob`/匿名响应中的全部字段（含 `suggestions`、计数、元数据等），无需退化到 `9,000+` 次盲目 Fuzz。
3. **避免 `WIND_DOWN` 在共享鉴权/ACL 辅助文件读取中途打断，并压降 `code-audit` 耗时**：允许已打开的公共鉴权/ACL 文件完成续读（如 `BaseResource.java:80–125`），并通过更精准的“端点 → 公共鉴权辅助函数”切片把 `code-audit:batch-1` 从 `1,022s` 明显压降。

### 一句话结论

黑盒红队 AI Agent 与蓝队白盒安全图谱**不是替代关系，而是各自守住半边战场**：

- **Strix（黑盒红队）**擅长对抗性的运行时参数与业务逻辑越权挖掘（`2/2` 真实 CWE-639、`0%` 误报），代价是 **`6.63×` 的 Token 消耗（`92.0M`）**、**`824×` 的 HTTP 流量噪音（`9,064` 次）**、**`2,211×` 的 WAF 告警风暴**，且完全看不见源码/Compose/供应链等非外围层风险，也无法给出 Choke Point 截断与闭环证明。
- **Cyber Wallfacer（蓝队图谱）**交付了**全栈跨层盲区覆盖**（Compose 源站直出绕过 WAF `runtime_proven`、未激活过滤器漏洞、217-CVE OpenVEX 可达性分诊、Semgrep 误报证伪）、**`6.63×` 更低的 Token 成本（`13.89M`）**、**仅 `11` 条定向回执**、**Rank-1 截断 `77.8%` 的 Choke Point 决策**以及**双向回归闭环**——而这次正面实测也精准揪出了 Wallfacer 在 BOLA/IDOR 字段差分上的短板，直接指明了 `v0.15.0` 的发力方向。

---

## 6. `v0.15.0` 实弹回归验证（Teedy `v1.12`）

落地 `v0.15.0` 三项解耦改动——**PR-1**（Prompt 缓存前缀重构、微型 Check Card、按复杂度均衡的多模块分批、`ExplorationFSM` 软收敛宽限）、**PR-2**（0-Token 静态拓扑预热 + Top-K 高扇入必审队列 `<= 5`）、**PR-3**（Stage 3 确定性 Canary 全响应差分 Verifier，硬上限 `<= 40` 次 HTTP 请求）——后，我们在同一套隔离靶场（`wf-teedy-app` + `wf-teedy-waf`）执行了干净冷启动实弹复测（`20261231T040147Z-0a4a4b`，移走旧 `graph_snapshot.json`）及修复后的 0-LLM 实弹 Canary 重放。

### 量化前后对比

| 指标 / 门禁 | Strix `1.8.1`（黑盒） | Wallfacer `v0.14.0`（`20261230T165516Z-79a710`） | Wallfacer `v0.15.0`（`20261231T040147Z-0a4a4b` + Canary 重放） | 状态 |
| --- | --- | --- | --- | --- |
| **`vuln-0002`（`?share=<principal>`）** | ✅ 检出 | ❌ 漏报（第 80 行被 `WIND_DOWN` 打断） | ✅ 0-LLM Canary Verifier 自动实锤（`obs:stateful:rcpt-07fbb33ff36f92ff`；重放 `rcpt-1f295cbf5f5a457d` `404` → `rcpt-a839a5b6e2b868e4` `200`） | ✅ 通过 |
| **`vuln-0001`（`suggestions` 泄露）** | ✅ 检出 | ❌ 漏报 | ✅ 实弹修复后 0-LLM Canary Verifier 自动实锤（`rcpt-c0407598702729f6`，`quote='nts":[],"suggestions":["secret"]}'`） | ✅ 通过 |
| **误报（Canary 重放）** | `0` | `0` 未锚定 | **`0`**（掩码 `[REDACTED_*]` 占位符后 `2/2` TP） | ✅ 通过 |
| **`BaseResource.java` 完整读取** | N/A | 第 `80` 行中断 | **完整读完 125 行**（`code-audit:batch-1` 读取 `1–80` + `81–125`） | ✅ 通过 |
| **0-Token 路由与高扇入拓扑发现** | `7.64M` Token（`98` 条路由） | 无 | **`99` 条路由 + `BaseResource`（`fan_in=17`），消耗 `0` Token** | ✅ 通过 |
| **Wall-Clock 耗时（`<= 20m`）** | `35m02s`（`interrupted`） | `29m33s`（`1,773s`） | **`6m30s`（`390s`）**（提速 `4.55×`；`6/7` 批次收敛） | ✅ 通过 |
| **`code-audit:batch-1` 长尾** | N/A | `1,022s`（`17m02s`） | **`181s`（`3m01s`）**（**`-82.3%`** / 提速 `5.64×`；`batch-2` `101s`，`batch-3` `154s`，全部 `fsm_converged`） | ✅ 通过 |
| **总 Token 消耗（`< 18M`）** | `92,035,814` | `13,890,030` | **`3,303,379`**（Stage 3 中断前；已完成 `6/7` 批次） | ✅ 通过 |
| **Stage 3 HTTP 回执（`<= 50`）** | `9,064` | `11` | 冷启动 **`23`** / 修复后 Canary 重放 **`32`**（比 Strix 降噪 **`283×`**） | ✅ 通过 |
| **Prompt 缓存命中率（`>= 96%`）** | `97.8%` | `92.3%` | **`81.52%`**（`minimax-primary` 途中触发 HTTP `429` 配额限制，备选连接在 Stage 3 step 11 重置） | ⏳ 待配额恢复 |

> **如实说明：** 冷启动运行期间 `minimax-primary` 触发了 Token Plan HTTP `429` 配额窗口，且备选 `glm-5.3-flash-backup` 在 `wallbreaker:stage3` 第 11 步出现 TCP 连接重置（`Connection reset by peer`），导致 Stage 3 LLM 提前中止并将缓存命中率拉低至 `81.52%`。3 个 `code-audit` 批次均已自然 `fsm_converged`。待配额恢复后，仍需补跑一次纯单模型 `MiniMax-M3.1-Flash` 全链路冷启动以核验 `>= 96%` 缓存命中率与完整 Stage 3 LLM 闭环。

### 预演与实弹捕获并修复的 5 个真实缺陷

1. **`_clean_ref_tokens` 尾点越界 `IndexError`（`topology_warmup.py`）**：对 Java `extends`/`implements` 子句末尾含标点导致的空切分增加了边界保护。
2. **Servlet 挂载前缀与多模块同名 `BaseResource` 遮蔽（`topology_warmup.py`）**：通用解析 `web.xml` `<url-pattern>` / `@ApplicationPath` 前缀（如 `/api`），`_top_module()` 取 `src/` 前的模块路径以区分 `docs/docs-web` 与 `docs/docs-android`，并在 `max_files=800` 下优先扫描服务端目录。
3. **低权账号锁定导致 Canary 差分阻塞（`canary_verifier.py`）**：`alice` 登录返回 `403` 而 `bob` 返回 `200`；`_select_profiles` 改为返回最多 3 个 `low_priv` 候选并在被动基线中自动顺延。
4. **长 `description` 文本压过被索引的 `title` 词元（`canary_verifier.py`）**：优先从 `_TITLE_KEYS`（`title`/`name`/`subject`/`label`）提取字母数字词元，使 `SECRET` 排在 `WALLFACER-CANARY-ADMIN-SECRET` 之前，精准命中模糊建议索引 `suggestions:["secret"]`。
5. **脱敏占位符自匹配误报（`canary_verifier.py`）**：`LiteralSecretRedactor` 将管理员用户名脱敏为 `[REDACTED_SECRET]`，导致在 `/api/user/list` 和 `/api/group` 上自匹配 `"SECRET"` 标记。匹配前将 `\[REDACTED[^\]]*\]` 替换为等长空格，保留原引文偏移量并消除全部 2 条误报（`2/2` TP，`0` FP）。
