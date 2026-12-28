# Java 靶场报告：`yangzongzhuan/RuoYi-Vue v3.9.3`

> 验证日期：2026-12-14 | 基线：`main` @ `07f8f84`，工作区中同时存在尚未合入的 M14 提交 `45d4e26`  
> 目标项目：[`yangzongzhuan/RuoYi-Vue`](https://github.com/yangzongzhuan/RuoYi-Vue) @ `v3.9.3`（提交 `e7e1550`，Java 17、Spring Boot `4.1.2`、MyBatis `4.1.0`、springdoc、阿里 Druid 控制台、Quartz）  
> 工作区：[`examples/java-lab`](../../examples/java-lab) | 探针契约：[`examples/java-lab/probes/java-lab.probes.json`](../../examples/java-lab/probes/java-lab.probes.json)  
> 运维安全说明：本报告中的靶场主机别名、操作者来源 IP、EDR agent 名称与探针账号名均使用占位符做匿名化处理（`<range-host>`、`198.51.100.20`、`range-host-java`、`<probe-user>`）；本仓库不存储任何凭据，已入库的 Semgrep 快照经过脱敏（见第 6 节）。已入库的外围拓扑快照按原样保留了靶场主机名，因为 EDR 层要按机器身份把运行中负载匹配到 agent；仓库中没有提交任何地址、别名或凭据。

---

## 1. 目标与靶场拓扑

Wallfacer 靶场此前已覆盖 Node.js 目标（Juice Shop）、Python 目标（SearXNG）以及 Go 目标（`usememos/memos` 云上试点）。本次演练在**第二个腾讯云靶场节点**上，用一个未经修改的真实上游企业级产品补齐 **Java / Spring Boot** 维度，拓扑与 `115` 试点保持一致，并把闭环跑通：五层采集、跨层对齐、逆向推导、对运行中目标的实弹验证、由运维手工施加修复，以及闭环证明。

这些约束刻意针对「省事的答案」设置：

1. **共享远程主机，不是可随时重建的靶场。** 靶场节点在 2 vCPU / 3.7 GB RAM 上原生运行目标、WAF、数据库、缓存与 EDR agent，与节点上既有服务共存。没有安装任何容器化组件，整个应用常驻内存控制在约 1 GB 以内。
2. **只有一条公网路径。** 目标在节点上绑定 `127.0.0.1:18080`。唯一公网入口是 `5080` 上的 Nginx + ModSecurity TLS 监听，按 IP 白名单放行操作者地址。直连通道只以操作者工作站上的 SSH 端口转发形式存在。
3. **真实的认证状态。** RuoYi 通过 `POST /login` 下发 JWT，并用 `@PreAuthorize` 强制执行接口级权限。验证必须登录、维持会话，并在「特权基线」与「低权限攻击者」之间做对比，而不是简单重放一个匿名请求。
4. **修复始终由运维完成。** 沙箱只负责重放探针并记录证据，绝不修改目标。第 4 节中的修复由运维在本地源码树中手工完成、重新构建并重新部署。

```text
                       [ 本地蓝队工作站 ]
  ├─ Wallfacer 工作区（examples/java-lab：Semgrep SARIF + 五层只读快照）
  ├─ Neo4j 5.26.2（bolt://127.0.0.1:7688）   ├─ Wazuh Manager 55000 / Indexer 9200
  │
  │  (1) 公网 HTTPS WAF 入口（verify_tls=false，靶场自签证书）
  │      --> https://127.0.0.1:15085  （Nginx + ModSecurity OWASP CRS 3.3.8，按 IP 白名单放行）
  │
  │  (2) SSH 正向隧道（直连目标通道，从不公网暴露）
  │      ssh -L 127.0.0.1:15085:127.0.0.1:5080 -L 127.0.0.1:18095:127.0.0.1:18080
  │      --> 远端 RuoYi-Vue v3.9.3（127.0.0.1:18080） + 远端回环 canary（127.0.0.1:19999）
  │
  │  (3) SSH 反向隧道（远端 EDR -> 本地 Manager）
  │      ssh -R 127.0.0.1:1514:127.0.0.1:1514
  │      <-- 远端原生 wazuh-agent 4.14.11（manager.address = 127.0.0.1）
```

| 通道 | 本地端点 | 靶场侧端点 | 用途 |
| --- | --- | --- | --- |
| WAF 入口 | `https://127.0.0.1:15085` | `https://0.0.0.0:5080` | Nginx + ModSecurity CRS 3.3.8，TLS，IP 白名单 |
| 直连目标 | `http://127.0.0.1:18095` | `http://127.0.0.1:18080` | 绕过 WAF 即可触达的 RuoYi-Vue |
| Canary | - | `http://127.0.0.1:19999` | 仅回环可达的服务标记，从不公网暴露 |
| EDR 控制面 | `https://127.0.0.1:55000` / `https://127.0.0.1:9200` | - | Wazuh manager + indexer，只读 |
| 图谱 | `bolt://127.0.0.1:7688` | - | Neo4j 5.26.2 |

| 靶场组件 | 实现 |
| --- | --- |
| 目标 | `yangzongzhuan/RuoYi-Vue v3.9.3`，JDK 17 + Maven 构建，以 `wallfacer-java-ruoyi.service` 部署在 `127.0.0.1:18080`（`-Xmx640m`，`EnvironmentFile=/opt/wallfacer-java/ruoyi.env`，权限 `0600`） |
| 数据库 | MySQL 8.4.13，库 `ry_vue`（31 张表），由上游 `sql/ry_20261117.sql` + `sql/quartz.sql` 导入；应用账号仅绑定 `127.0.0.1` |
| 缓存 | Redis 8.0.5，已设置 `requirepass` |
| WAF | Nginx 1.28.3 + `libnginx-mod-http-modsecurity`，ModSecurity v1.0.3 + OWASP CRS 3.3.8，`SecRuleEngine On`，`5080` 上启用 TLS，审计日志 `/var/log/nginx/modsec_java_audit.log` |
| EDR | `wazuh-agent` 4.14.11，注册为 agent `007`（`range-host-java`），强制策略为 `block` |

> 构建在操作者工作站上完成，而不是在靶场节点上：91 MB 的 Spring Boot fat jar 若用 `-Xmx2g` 在 3.7 GB 的共享主机上编译，可能触发 OOM 并牵连该主机上的其他服务。构建产物被复制到节点上，节点上只运行这一份产物。

---

## 2. 五层采集与对齐结果

| 层 | 来源 | 采集模式 | 实测结果 |
| --- | --- | --- | --- |
| **代码与 SAST** | `RuoYi-Vue v3.9.3` 克隆 + Semgrep SARIF | `offline_snapshot`（`p/default` + `p/java` + `p/security-audit`，规则集 `1.187.0`） | **12** 条 Semgrep 结果，覆盖 8 条规则；Java 抽取器解析出 **147** 个 Spring MVC 路由、**1** 个鉴权中间件（`@PreAuthorize`）与 **17** 个代码汇；LLM 代码审计轮次为 5 个汇定级（3 个 `IDOR`、1 个 `AUTH_BYPASS`、1 个 `PATH_TRAVERSAL`），并新增 **6** 条 `CALLS` 边 |
| **WAF** | 靶场 Nginx + ModSecurity + CRS 3.3.8 | `offline_snapshot`（经 SSH 只读导出） | 35 个 `SecRule` 文件共 **796** 个 WAF 规则节点（**630** 条规则带显式 CRS id，**166** 条是 CRS 未定义 id 的嵌套链式规则，因此按文件与行号标识）；策略 `waf-crs-java-range`，`SecRuleEngine On` |
| **主机基线** | 目标源码树的 Trivy SCA | `offline_snapshot` | 7 个扫描目标、**16** 个漏洞：**1 个 CRITICAL**（`CVE-2023-49371`）、**2 个 HIGH**（`CVE-2023-27025`、`CVE-2024-57436`）、**11 个 MEDIUM**、**2 个 LOW** |
| **云与边界** | 靶场外围拓扑 | `offline_snapshot` | 2 个网络入口（公网 + 回环）、1 条 ingress 路由、1 台主机、2 个皇冠珠宝（`ry-vue-db`、`ruoyi-session-store`） |
| **EDR** | Wazuh manager 快照 + indexer 告警窗口 | `online_readonly`（`wallfacer source pull`） | manager 作用域内 4 个 agent；靶场 agent 按**机器身份**匹配到靶场主机，策略为 `block`；演练窗口内 674 条告警 |
| **图谱对齐** | `DeterministicEntityAligner` | 确定性（0 token） | **1001** 节点 / **1433** 边 / **481** 条跨层对齐边 / **0** 个未对齐节点 |

| 节点类型 | 数量 | | 边关系 | 数量 |
| --- | --- | --- | --- | --- |
| `code_endpoint` | 147 | | `HAS_RULE` | 796 |
| `code_sink` | 17 | | `DEPLOYED_ON` | 330 |
| `vulnerability` | 26 | | `GUARDED_BY_AUTH` | 116 |
| `waf_rule` | 796 | | `EXPOSES` | 148 |
| `edr_agent` / `edr_policy` | 4 / 2 | | `HAS_VULNERABILITY` | 26 |
| `network_entry` / `ingress_route` / `host` / `container` | 2 / 1 / 1 / 1 | | `CALLS` / `DETECTED_BY` / `MONITORED_BY` | 6 / 4 / 2 |
| `crown_jewel` | 2 | | `PROTECTED_BY` / `ALLOWS_TRAFFIC` / `CAN_ACCESS` | 1 / 2 / 2 |

在对齐后的图谱上做逆向推导，共得到 **18 条攻击链**：**14 条 mitigated**、**2 条 exploitable**，以及 **2 条在演练前可利用、演练后已闭环**的链（第 4 节）。

---

## 3. 暴露并修复的三个通用平台缺陷

对接真实 Java 应用时暴露了三个**通用**平台缺陷，这些问题在合成靶场中被掩盖。三者均已修复、补齐单元测试，并包含在本次改动中。

| 缺陷 | 在靶场上观察到的现象 | 交付的通用修复 | 回归测试 |
| --- | --- | --- | --- |
| **G1：经 SSH 反向隧道上报的 EDR agent 被归属到错误的机器** | 所有经隧道上报的 agent 都把 `127.0.0.1` 报告为 host。采集器把该地址当作机器身份，于是*另一个*试点节点的 agent `006` 被匹配为 Java 靶场主机的 EDR 覆盖 - 门控证据引用了错误的 agent | [`collectors/edr.py`](../../src/wallfacer/collectors/edr.py)：回环上报地址现在只标识**传输通道**而非机器；改用 manager 中注册的 agent 名作为机器身份，原上报地址保留为 `reported_host` 属性 | `tests/test_collectors.py::test_edr_collector_tunneled_agent_uses_machine_identity` |
| **G2：REST 路由模板被原样发送，导致所有带路径参数的路由都出现假阴性** | Java 抽取器输出的是路由模板（`/system/notice/{noticeId}`）。实时传输层把路径参数当成查询串追加，目标因此对 `GET /system/notice/{noticeId}?noticeId=1` 返回 `HTTP 400`，探针判定为「未命中汇」。EDR 在靶场访问日志中独立记录了该缺陷（`GET /system/notice/{noticeId}?noticeId=1 400`，User-Agent `wallfacer-live-sandbox/1.0`） | [`sandbox/live_transport.py`](../../src/wallfacer/sandbox/live_transport.py)：命名了路径占位符的参数会被 URL 转义后替换进路径，并从查询串中移除 | `tests/test_live_transport_path_params.py` |
| **G3：重复验证链时保留了上一轮的实时证据** | 同一链第二次验证时，证据被追加到旧的实时证据之后，而旧证据的 receipt 属于已结束的运行。护栏随后以 `references unknown receipt` 拒绝了判定，导致「修复后再验」无法闭环 | [`sandbox/live.py`](../../src/wallfacer/sandbox/live.py)：门的实时探针证据改为被**本轮**证据**替换**，而不是追加 | `tests/test_live_reverification.py` |

> G2 最有说明力：它不表现为引擎报错，而是一次**静默的错误结论**，唯一痕迹是靶场自己的访问日志。这正是真实靶场应当暴露出来的那一类缺陷。

---

## 4. 实弹验证、运维修复与闭环证明

本轮闭环演练选中两条 IDOR 链，二者都由 LLM 代码审计轮次发现，且所在路由**没有**任何 `@PreAuthorize` 权限校验：

| 链 | 汇 | 路由 | 控制器 |
| --- | --- | --- | --- |
| `java-lab:sink:f119c6975bc2e1a5:idor:1` | `sink:f119c6975bc2e1a5:idor` | `GET /system/notice/{noticeId}` | `SysNoticeController.getInfo`（`SysNoticeController.java:44-60`） |
| `java-lab:sink:d3e8ecb58bc8cf4f:idor:1` | `sink:d3e8ecb58bc8cf4f:idor` | `GET /system/menu/roleMenuTreeselect/{roleId}` | `SysMenuController.roleMenuTreeselect`（`SysMenuController.java:71-79`） |

攻击者角色是一个种子账号 `<probe-user>`，其角色**不携带任何管理权限**。因此探针测量的是**角色差异**而不是断言角色差异：同一对象分别以管理员（基线）与零权限账号（攻击者）读取。

| 演练阶段 | 目标构建 | 攻击者（`<probe-user>`）访问 `GET /system/notice/{noticeId}` | WAF 侧 | 直连侧 | 良性对照（`GET /system/notice/list`） | Wallfacer 判定 |
| --- | --- | --- | --- | --- | --- | --- |
| **阶段 1A：修复前** | 上游 `v3.9.3` | **HTTP 200**，响应体中带有管理员的 `noticeContent` | **200**（CRS 未拦截；该请求只是一次普通对象读取） | **200** + `noticeContent` | 不适用 | `gate-p3-auth = BYPASSED (sandbox_confirmed)`，`bypass_confirmed=True`（基线 `admin-console` 200 对比攻击者 `operator-console` 200） |
| **阶段 1B：修复后** | 运维补丁（为 `system:notice:query` 增加 `@PreAuthorize`） | **HTTP 200**，但响应体是框架的拒绝信封 `{"code":403,"msg":"没有权限，请联系管理员授权"}` - 对象内容已消失 | **200**（仍不属于 WAF 的职责范围） | **200**，不再命中汇 | **200**，`control_passed=True` | `gate-p3-auth = BLOCKED (sandbox_confirmed)`，`closure_verified=True`，链 **closed** |

角色菜单树端点执行了同样的演练，结果一致（`system:menu:query`）。两条链各带 **6** 条闭环证据（`live-target-probe:waf`、`:direct`、`:compare`、`:role-diff`、`:control`、`:closure`），`wallfacer close --apply-sandbox` 将两条都报告为 **[CLOSED]**。

> **一个对 Java 技术栈很关键的协议细节：** RuoYi 在鉴权失败时返回的是 **HTTP 200** 加 JSON 体 `{"code":403,...}`，而不是 HTTP 403 状态码。只看状态码的验证配置会把已修复的端点判成*可达*。因此本靶场的实时探针配置以**响应体汇**（是否出现 `noticeContent` / `menus`）与**基线会话和攻击者会话之间的角色差异**作为判定依据，这是该技术栈上唯一正确的判据；配置中的 `blocked_status` 列表在此只是次要信号。

> **修复由运维施加，沙箱从未修改目标。** 两个控制器在运维的源码树中被修补，项目重新构建（`mvn -o package`），新 jar 部署到靶场。沙箱只重放探针并记录判定。

---

## 5. 靶场级实测

以下四项行为直接在靶场上测量。它们作为**靶场事实**记录，**不是**攻击链：图谱中没有对应假设，因此不由此派生任何链、门控或闭环结论。

| 实测项 | 方法 | 结果 |
| --- | --- | --- |
| **Druid SQL 控制台使用上游默认控制台口令** | 用随包发布的默认口令执行 `POST /druid/submitLogin`，再执行 `GET /druid/sql.json?sql=SELECT 1` | 登录 **200**；控制台以语句统计信息回应这条只读语句（`ExecuteAndResultSetHoldTime`），证明该控制台确实能在应用数据库上执行 SQL |
| **springdoc OpenAPI 文档公开可读** | 无会话执行 `GET /v3/api-docs` | **200**，返回描述整个 API 面的 OpenAPI `3.1.0` 文档 |
| **通用下载端点的路径穿越** | 对 WAF 侧与直连侧分别执行 `GET /common/download?fileName=../../../../etc/passwd` | WAF 侧：**403**，命中 CRS `930100` / `930110` / `930120` / `932160`，并由 `949110` 拦截（入站异常分 **33**，阈值为 5）。直连侧：**200** 且**响应体为空** - 应用没有返回任何文件内容 |
| **探测窗口内的 EDR 可见性** | 对靶场 agent 在 Wazuh indexer 上执行只读 `_search` | 窗口内 **674** 条告警。与攻击相关的有：Druid 控制台请求上的 `31103`（L7，SQL 注入尝试）与 `31106`（L6，Web 攻击返回 200）、路径穿越请求上的 `31333`（L7，ModSecurity 拒绝了查询）与 `31104`（L6，常见 Web 攻击），以及平台自身修复前探针触发的 `31101`（L5，Web 服务器 400 错误，即缺陷 G2）。**成功的 IDOR 读取没有触发任何规则** |

还有一项在线行为值得明确记录，因为它解释了两条链为何仍未闭环：

| 路由 | 在已部署产物上的实际行为 |
| --- | --- |
| `GET /test/user/{userId}` | **确实在线** - 该处理器位于 `ruoyi-admin/src/main/java`，因此随部署产物一起发布。未认证访问被框架的拒绝信封 `{"code":401,...}` 拒绝；**任意**已认证账号（包括零权限的探针账号）都能读到种子用户记录，其 JSON 中包含**明文密码字段** |
| `DELETE /test/user/{userId}` | 同一处理器的破坏性分支：既无 `@PreAuthorize` 注解，也无归属校验，并且没有审计注解。沙箱**没有**重放它，因为破坏性探针超出非破坏性契约 |

这两条路由正是演练后仍为 `exploitable` 的两条链（`java-lab:sink:3fe6ad9e309bc689:idor:1` 与 `java-lab:sink:3d1b07ff8899866f:auth_bypass:1`）。它们在首次演练中被有意留开：平台不应在真实企业目标上破坏状态，而其中的 IDOR 需要一条专门的非破坏性探针才能闭环。*（报告后补充：PR `#100` 的 `JAVA-7` 已在 [`examples/java-lab/probes/java-lab.probes.json`](../../examples/java-lab/probes/java-lab.probes.json) 中补充非破坏性只读 `GET /test/user/{userId}` 探针 `ruoyi-test-user-idor` 与 `ruoyi-test-user-auth-bypass-readonly`。）*

---

## 6. 本靶场没有证明什么

以下边界本身就是结果的一部分，每一条都经过核实，而不是假设。

1. **12 条 Semgrep 发现全是候选，不是已确认漏洞。** 它们全部位于工具类（HTTP 工具、MD5 与 UUID 工具、MyBatis 配置、代码生成器、Quartz 调用器）或 SQL 种子文件中，**没有任何请求可达的路由能到达它们**。Java 抽取器只解析一跳调用链，因此平台无法为其中任何一条构造出 source-to-sink 路径；它们被记为 `UNKNOWN` 汇，并被裁剪为 `mitigated` 链。
2. **多数汇的类型只有在 LLM 轮次之后才确定。** 12 条 Semgrep 发现以 12 个 `vuln_type = UNKNOWN` 的汇进入图谱，因为 Semgrep 的规则 id 并不是漏洞类别。代码审计 agent 为它贡献的 5 个汇定了级（3 个 `IDOR`、1 个 `AUTH_BYPASS`、1 个 `PATH_TRAVERSAL`），并产出了那 6 条 `CALLS` 边。若没有这一轮，第 4 节的两条 IDOR 链根本不会存在。
3. **首次演练时，Java 抽取器只解析一跳调用链，且不做污点传播。** 它能把路由连到看得见的处理器、把处理器连到看得见的服务方法，但不会跨层传播被污染的值。*（报告后补充：PR `#100` 的 `JAVA-8` 已扩展 [`src/wallfacer/collectors/code_java.py`](../../src/wallfacer/collectors/code_java.py)，支持有界多跳 BFS 调用解析 `Controller -> IService/ServiceImpl -> Helper/StaticUtil` 与 `permission_annotations` 保留；跨层数据流污点传播仍不在零依赖静态抽取器范围内。）*
4. **首次演练中，推荐的修复与实际施加的修复不符。** 闭环证明把修复标注为 `sg_tighten`（「将容器监听绑定限制到 127.0.0.1」），而实际施加的修复是 `@PreAuthorize` 权限注解。根因在 [`closure/planner.py`](../../src/wallfacer/closure/planner.py)：修复选项是**按 gate 阶段**（`WAF_BYPASS`、`PERIMETER_EXPOSURE`）生成的，而动作排序把网络层的 `sg_tighten` 排在 `code_patch` 之前，因此应用层授权缺陷会被呈现为「网络层收紧」这一条修复建议。本次演练正好量化了它的危害：真实修复前后，WAF 侧都是 `200`，也就是说收紧网络对这条链完全没有作用。闭环*证据*本身是正确的 - 它包含重放的探针、角色差异与良性对照 - 而首条推荐排序缺陷已在看板上以 `JAVA-6` 跟踪并随后在 PR `#100` 中修复（对 `IDOR` / `AUTH_BYPASS` 将 `code_patch` 排在 `sg_tighten` 之前）。
5. **闭环只在运维打补丁的那段时间内成立。** 演练之后靶场已恢复到上游构建（见第 7 节），两条 IDOR 路由在运行中的目标上重新可利用。
6. **Trivy 基线携带的是 RuoYi 产品自身 CVE，而非第三方依赖 CVE。** 16 条发现全部是针对 `com.ruoyi:ruoyi` 与 `com.ruoyi:ruoyi-common` 本身的公告。对本项目做 pom 级 SCA 扫描并不能产出 Maven 依赖 CVE 覆盖，因此本靶场的主机层度量的是产品本身，而不是它的依赖树。
7. **入库的 Semgrep 快照已脱敏。** 上游在 `sql/ry_20261117.sql` 中自带默认管理员口令的 bcrypt 哈希，而 SAST 发现原文引用了它。入库快照把该字面量替换为占位符，发现本身（规则、路径、行号）保持不变。
8. **本次首次 CLI 演练未做 MCP 端到端 agent 演练。** 与 `memos` 试点不同，本次演练驱动的是 CLI 流水线（`source pull` -> `sync` -> `align` -> `audit` -> `deduce` -> `verify` -> `close`），而不是 stdio MCP 服务。*（报告后补充：针对 `examples/java-lab` 的端到端 Antigravity `agy` stdio MCP 验证已随后完成并归档于 [docs/AGY_RANGE_E2E_REPORT.md](AGY_RANGE_E2E_REPORT.md)。）*
9. **EDR 层看到的是噪声，不是滥用。** EDR 对 WAF 拦截、SQL 控制台探针和平台自身的 400 报出了 6/7 级告警，但对成功的跨角色对象读取**没有任何**告警。以 WAF 为中心的检测态势覆盖不到业务逻辑滥用 - 两条已闭环链的 EDR 规避门之所以是 `bypassed`，原因正在于此。

---

## 7. 演练结束后靶场的状态

| 项目 | 状态 |
| --- | --- |
| 目标应用 | **已恢复**为上游构建：被打补丁的 jar 被原件替换（两份产物的 `sha256sum` 完全一致），`wallfacer-java-ruoyi.service` 已重启并确认为 `active` |
| 靶场的漏洞状态 | 两条 IDOR 路由重新可利用，与上游 `v3.9.3` 交付时完全一致 |
| WAF | 未改动：`SecRuleEngine On`、CRS 3.3.8、`5080` 上启用 TLS、IP 白名单保持、`nginx -t` 通过 |
| 数据库与缓存 | 除种子探针账号外未被演练改动；应用账号仍仅绑定 `127.0.0.1` |
| 探针账号 | `sys_user` 中保留一个额外的低权限账号 `<probe-user>`（无任何管理权限）；其口令只存在于工作区的本地 `.env.local`（权限 `0600`） |
| 运维临时文件 | 为实测拷贝到节点上的临时凭据文件已删除；节点上仅剩服务环境文件 `/opt/wallfacer-java/ruoyi.env`（权限 `0600`） |
| 已执行的探针 | 所有请求都发往靶场节点自身，且在两侧通道（WAF 入口与直连目标）都各执行一次。没有向任何第三方主机发送载荷；唯一执行过的 SQL 是通过 Druid 控制台的只读 `SELECT 1` |
| 保持运行的服务 | 两个靶场服务（`wallfacer-java-ruoyi.service`、`wallfacer-java-canary.service`）与 Wazuh agent 保留在运行状态，以保证靶场可复现；共享主机上的其他一切保持原样 |

---

## 8. 复现步骤

```bash
# 1) 密钥（明文只写入 .env.local，权限 0600，永不提交）
#    RUOYI_DB_PASSWORD、REDIS_PASSWORD、RUOYI_ADMIN_PASSWORD、RUOYI_DRUID_*、
#    RUOYI_OPERATOR_*、WAZUH_API_PASSWORD、WAZUH_INDEXER_*、NEO4J_*

# 2) 初始化靶场节点（基础包、目标、数据库、缓存、WAF、EDR agent）
examples/java-lab/scripts/setup-range-node.sh

# 3) 保持隧道存活（WAF 入口 15085、直连目标 18095、EDR 反向 1514）
examples/java-lab/scripts/make-tunnel.sh

# 4) 五层采集、对齐与逆向推导
PYTHONPATH=src python3 -m wallfacer.cli source pull --workspace examples/java-lab --source src-edr
PYTHONPATH=src python3 -m wallfacer.cli source sync --workspace examples/java-lab --store neo4j
PYTHONPATH=src python3 -m wallfacer.cli align   --workspace examples/java-lab --store neo4j
PYTHONPATH=src python3 -m wallfacer.cli audit   --workspace examples/java-lab --use-llm --store neo4j
PYTHONPATH=src python3 -m wallfacer.cli deduce  --workspace examples/java-lab --store neo4j

# 5) 实弹验证与闭环证明
PYTHONPATH=src python3 -m wallfacer.cli verify --workspace examples/java-lab --store neo4j
PYTHONPATH=src python3 -m wallfacer.cli close  --workspace examples/java-lab --apply-sandbox --store neo4j

# 6) 刷新已入库的快照
examples/java-lab/scripts/export-waf-snapshot.sh
examples/java-lab/scripts/make-baseline.sh
PYTHONPATH=src python3 -m wallfacer.cli source pull --workspace examples/java-lab --source src-edr
```

> `verify_chains` 会跳过已经是 `sandbox_confirmed` 的链。要在修复之后重放同一条链，需先重新执行 `deduce` 重置门控，再执行 `verify` 与 `close`。

---

## 9. 结论

靶场的 Java 维度是真实且闭环的：一个真实的企业级 Spring Boot 产品，部署在第二个云靶场节点上，跨五层采集，无需人工缝合即可对齐，推导出 18 条链，在带真实登录态的运行中目标上实弹开火，由运维修复，并以留痕证据闭环。

本次演练在覆盖范围之外还产出了三样东西：

1. **三个通用平台缺陷**（G1-G3），只有真实 Java 目标才能暴露，每个都配了回归测试。G2 最重要：所有带参数 REST 路由上的静默假阴性，而唯一痕迹是靶场自己的访问日志。
2. **一句关于 WAF、EDR 与业务逻辑的实测结论。** WAF 会拦截 CRS 能识别的攻击，对普通对象读取保持沉默；EDR 对噪声请求报 6/7 级告警，对成功的跨角色读取毫无反应。授权缺陷两层都覆盖不到 - 只有应用侧的权限注解能覆盖。
3. **一条诚实的边界。** 剩余未闭环的链之所以未闭环，是因为平台拒绝重放破坏性探针；SAST 发现之所以只是候选，是因为没有任何东西能到达它们。两者都如实记录，而不是为了好看而强行闭环。

---

## 10. N6 跨技术栈实弹验证、角色分层前沿与 PHP+Java 双栈基线（2026-12-25，PR #148）

> 验证日期：2026-12-25 | 基线：`main` @ `0187e83`（修复前）-> `e5da3e9`（PR #148，修复后）  
> 验证环境：本地隔离全栈目标（`RuoYi-Vue v3.9.3` 监听 `127.0.0.1:18095`，MySQL 8.0，Redis 7.4，OWASP ModSecurity CRS v4 Nginx TLS 监听 `https://127.0.0.1:15085`，Wazuh Manager/Indexer `online_readonly`），单 Agent N6 内核（`--store memory --sandbox live --use-llm --recon-config --audit-code --verify --include-cves --save-run`），模型 `glm-5.3-flash`

为验证 **N6** 最小阻力贪心内核（`deduction/frontier.py`、`CodeAuditAgent` 对称性违背审计、`sandbox_diff_request`、`read_code_context`、异步 `AsyncProbeDispatcher`）在 PHP（Dolibarr）之外对强类型 **Java / Spring Boot + JWT + OWASP CRS + Wazuh** 技术栈的跨栈泛化能力，并同步实测领域无关的**角色分层贪心前沿**（Tier 0 `anonymous` -> Tier 1 `low_priv` 立足点 -> Tier 2 `privileged` 对照 Oracle），我们对 `examples/java-lab` 执行了三轮完整实弹演练。

| 轮次 | 代码状态与目标构建 | `AuthMatrix` 预检 | `CodeAuditAgent`（汇 / 边） | 图谱（`节点 / 边`） | 攻击链（`mitigated / exploitable / check`） | `sandbox_confirmed` 门控 | Stage 3（`步数 / 调用 / 错误 / Receipt`） | 持久化 `code_anchored` 发现 |
| --- | --- | --- | --- | --- | --- | ---: | --- | ---: |
| `20261225T033636Z-a88d74`（Run 1，修复前冷启动） | `main@0187e83`（本地缓存的 12-14 jar） | 降级跳过（`No target base URL`） | `4` 汇 / `1` 边（`endpoint_node_id=null` 断链） | `999` / `1,561` | `136`（`89` / `8` / `39`） | `8` | `21` / `43` / `11` / `21`（总 `2.39M` tok） | `1`（`/test/user/{userId}`；Druid 被 `.yml` 规则误拒） |
| `20261225T035410Z-258bfa`（Run 2，修复后热图谱） | PR #148 + 纯净上游 `v3.9.3` jar | **通过（3/3 角色，JSON 401/403）** | 新增 `1` 汇 / `1` 边（`SecurityConfig.java:106`） | `1,004` / `1,568` | `135`（`89` / **`11`** / `35`） | **`12`** | `28` / `46` / **`4`** / `19`（总 `3.01M` tok） | **`2`**（`/test/user/{userId}` + `/druid/*` 经 `.yml` 锚定） |
| `20261225T040441Z-601e1f`（Run 3，修复后冷启动） | PR #148 + 纯净上游 `v3.9.3` jar（零快照复用） | **通过（3/3 角色，JSON 401/403）** | **`8` 汇 / `7` 边**（自动回挂路由） | `1,007` / `1,576` | `138`（`75` / `8` / `55`） | **`11`** | `15` / `34` / `8` / `17`（总 `2.99M` tok） | **`3`**（`/system/notice/{id}`、`/roleMenuTreeselect/{id}`、`/test/user/list`） |

### 10.1 超越确定性采集器与静态探针的 LLM 增量发现

将确定性基线信号（`12` 条 Semgrep 候选、`147` 条 Spring MVC 路由、`796` 条 CRS 规则、`16` 条 Trivy 产品 CVE、`7` 条静态探针）与 **LLM 增量发现**显式分离：

- **端到端实弹证实的代码攻击链（Run 2 与 Run 3）**：
  - `GET /system/notice/{noticeId}`（`java-lab:sink:3c44822c54042fc3:idor:1`，Run 3）：`CodeAuditAgent` 通过对称性违背定位缺失 `@PreAuthorize`，`RecordCodeFindingTool` 自动回挂 `ep:get:/system/notice/{noticeId}`，Stage 3 实弹证实为 `exploitable` 且拿到 **3 个 `sandbox_confirmed` 门控**（`gate-p3-auth`、`gate-p3-waf`、`gate-p1-edr`），联动解锁下游 **10** 条皇冠资产链（`unlocked_by_foothold`，score `24.6`）。
  - `GET /test/user/{userId}`（`java-lab:sink:stateful:rcpt-76173391f4c33a67:1`，Run 2）：公网->WAF->Ingress->端点的完整路径转为 `exploitable` 且拿到 **3 个 `sandbox_confirmed` 门控**，同时自主枚举静态探针（`userId=1`）之外的 `/test/user/2`（泄露次要用户凭据）。
  - **Druid 控制台跨层链路**（`sink:stateful:rcpt-68335aaa019b378b`，Run 2）：`CodeAuditAgent` 独立发现 `SecurityConfig.java:106`（`/druid/**` `permitAll`）并与 `application-druid.yml:44-51` 串联；Stage 3 越过 `probes.json` 自主探测 **`GET /druid/basic.json`**（泄露 Druid `1.2.28`、JDBC 驱动与 JVM/Classpath 内部信息），结合 `/druid/sql.json` 证实指向 `ry-vue-db` 与 `ruoyi-session-store` 的暴露走廊 `:21/:22/:23`。
- **超出 `java-lab.probes.json` 与 12 月 14 日初版报告的新增自主发现（Run 3）**：
  - **`GET /test/user/list`**（`TestController.java:32-44`）：无权限注解接口向任意低权已认证会话返回硬编码明文凭据（`operator-console` HTTP 200 对比匿名 JSON `401`），持久化为 `sink:stateful:rcpt-7471399f6e916ea1`（`code_anchored`）。
  - **`CacheController.clearCacheKey` / `clearCacheAll`**（`CacheController.java:106-121`）：破坏性 `redisTemplate.delete()` 仅受只读权限 `monitor:cache:list` 保护；非破坏性沙箱护栏正确拦截了 `DELETE` 请求。
  - **揪出 `/system/menu/roleMenuTreeselect/{roleId}` 静态探针盲区**：静态探针查询 `roleId=1`（超级管理员角色返回空的 `checkedKeys`/`menus`），Agent 独立对 `roleId=2` 发起 `sandbox_diff_request` 拿到低权 `operator-console` 越权实证，同时严格遵守证据护栏未篡改静态探针门控结论。
  - **源码与部署包漂移运行时纠偏（Run 1）**：面对缓存的 12-14 已打补丁 jar，Stage 3 对 `/system/notice/1` 发起 `sandbox_diff_request` 实测出 `operator-console` 返回 `34B`（`{"code":403}`）对比 `admin-console` `302B`（`noticeContent`），在运行时直接证伪纯静态 IDOR 假说（随后在 Run 2–3 重建纯净上游 jar 还原未修复态）。

### 10.2 PR #148（`e5da3e9`）修复的四个跨技术栈通用缺陷

| 缺陷 | 在 `java-lab` 上观察到的跨栈现象 | 交付的领域无关修复 | 回归测试 |
| --- | --- | --- | --- |
| **C1：`record_code_finding` 未自动回挂包围的 `CODE_ENDPOINT`** | 当 `CodeAuditAgent` 省略 `endpoint_node_id` 时，4 个已确认的 IDOR/鉴权缺陷全部退化为 `:no-route`（`path=[]`、`gates=[]`），导致 Stage 3 缺乏可执行 HTTP 链 | [`agentcore/code_write_tools.py`](../../src/wallfacer/agentcore/code_write_tools.py)：按 `(file_path, start_line..end_line)` 自动解析最窄包围 `CODE_ENDPOINT`（`handler_start_line`/`line` .. `handler_end_line`/`end_line`），建立 `CALLS` 边并继承 `service`（冷启动边数 `1 -> 7`） | `tests/test_cross_stack_n6_fixes.py::TestCrossStackN6Fixes::test_record_code_finding_auto_links_enclosing_endpoint` |
| **C2：`auth_matrix` 预检缺少 `probe_profile` URL 回退与声明式 JWT/JSON 支持** | 将 `direct.base_url` 写在 `probes/*.probes.json` 的工作区触发 `No target base URL` 静默降级；纯表单登录逻辑无法登录 JSON JWT 角色或识别 HTTP-200 JSON `{"code":401\|403}` 信封 | [`sandbox/http_session.py`](../../src/wallfacer/sandbox/http_session.py)、[`cli/commands/run.py`](../../src/wallfacer/cli/commands/run.py)、[`sandbox/auth_matrix.py`](../../src/wallfacer/sandbox/auth_matrix.py)：复用 `SandboxHttpSession.direct_base_url`/`waf_base_url`，将嵌套 `login:` / `auth_headers_env` 角色委托给 `AuthSessionProvider`，并识别 JSON `code`/`status` `401`/`403` 信封 | `tests/test_cross_stack_n6_fixes.py::TestCrossStackN6Fixes::test_auth_matrix_supports_declarative_jwt_and_json_200_envelopes` |
| **C3：`verify_code_anchor` 误拒仓库内应用配置文件** | 将实弹验证通过的 Druid 控制台缺陷锚定到 `ruoyi-admin/src/main/resources/application-druid.yml:44-51` 时被 `not a source code file` 拒绝 | [`agentcore/confinement.py`](../../src/wallfacer/guardrails/confinement.py)：允许受限根目录下的仓库应用配置文件作为锚点，同时继续严格拒绝 `wallfacer.yaml`、文档以及 `sources/`/`probes/`/`runs/` 快照 | `tests/test_cross_stack_n6_fixes.py::TestCrossStackN6Fixes::test_verify_code_anchor_allows_repo_app_config_but_rejects_workspace_artifacts` |
| **C4：角色分层贪心前沿与 `"operator"` 分层一致性** | 高权限配置应作为 Tier 2 差分对照 Oracle 而非假设的外部起点立足点，且 `operator-console` 需稳定归类为 `low_priv` | [`deduction/context_brief.py`](../../src/wallfacer/deduction/context_brief.py)、[`deduction/frontier.py`](../../src/wallfacer/deduction/frontier.py)、[`deduction/agent_engine.py`](../../src/wallfacer/deduction/agent_engine.py)：新增 `classify_auth_profile_tier()`（Tier 0 `anonymous` < Tier 1 `low_priv` < Tier 2 `privileged` Oracle）并对齐 `_PRIVILEGED_NAME_HINTS` 与 `_PRIVILEGED_ROLE_TOKENS` | `tests/test_phase2_greedy_frontier.py::TestPhase2ToolsAndWiring::test_role_tier_classification_and_frontier_ordering`、`tests/test_cross_stack_n6_fixes.py::TestCrossStackN6Fixes::test_operator_console_classified_consistently_as_low_priv` |

### 10.3 PHP + Java 双技术栈 N6 基线对照

结合 [docs/zh/DOLIBARR_LAB_REPORT.md](DOLIBARR_LAB_REPORT.md) 第 8 节，N6 单 Agent 内核现已在两套迥异的企业级技术栈与两款独立大模型上形成可复现的双栈实弹基线：

| 维度 | PHP 栈基线（`Dolibarr 24.0.4`，Round 13b） | Java 栈基线（`RuoYi-Vue v3.9.3`，PR #148 Run 2–3） |
| --- | --- | --- |
| **应用与防护栈** | PHP 8.5-FPM + Nginx + MariaDB + Caddy 边界代理（`4` 层；EDR 关闭） | Java 17 + Spring Boot 4.1.2 + MySQL 8 + Redis 7.4 + OWASP ModSecurity CRS v4 + Wazuh EDR（`5` 层全开） |
| **认证与拒绝协议** | 表单 POST + CSRF token + PHP 会话 Cookie；HTTP 200 HTML 拒绝横幅 | JSON `POST /login` JWT `Bearer` + Druid Servlet `JSESSIONID`；HTTP 200 JSON `{"code":401\|403}` 信封 |
| **实测模型** | `MiniMax-M3.1-Flash`（并验证 `glm-5.3-flash` 故障切换） | `glm-5.3-flash`（零改动跨模型直跑） |
| **规模与收敛** | `180` 节点 / `211` 边 / `323` 条链（`166` 条 `sandbox_confirmed`、`15` 条 `exploitable`、`182` 份 Receipt） | `1,007` 节点 / `1,576` 边 / `135–138` 条链（`11–12` 个 `sandbox_confirmed` 门控、`8–11` 条 `exploitable`、`17–19` 份 Receipt） |
| **代表性 LLM 增量发现** | 未认证 `/install/step1.php` 逃逸 `install.lock` -> `write_conf_file()`、`/admin/tools/ui/components/test_buttons.php` `NOLOGIN`、`/api/index.php` 泛域名 CORS | `/system/notice/{id}` 与 `/test/user/{id}` 三门控 `sandbox_confirmed` IDOR、`/test/user/list` 明文凭据泄露、`CacheController` 读权限清空 Redis、`SecurityConfig.java:106` + `/druid/basic.json` 内部信息泄露 |
| **基线出处** | [DOLIBARR_LAB_REPORT.md](DOLIBARR_LAB_REPORT.md) 第 8 节 | 本报告第 10 节（`PR #148`，`main@e5da3e9`） |

---

## 11. Phase 4 实弹回归与同模型对照（2026-12-25，`main@2ce8b94`）

> 基线：`main` @ `2ce8b94`（`P4-A`..`P4-D` + PR #151 合并后）| 模型池：主 `MiniMax-M3.1-Flash` -> 备 `glm-5.3-flash`（自动切换后 Stage 3 全程由 `glm-5.3-flash` 执行）| Run ID：`20261225T051612Z-9973f5`（`recon` + `audit` 检查点）-> `20261225T052857Z-3a69a7`（Stage 3 断点续跑）

在严格控制 **Stage 3 同模型变量（`glm-5.3-flash`）** 的前提下，验证 **P4-A**（最小阻力前沿加权咽喉点）与 **P4-C**（受控同源门禁批量传播 + PR #151 WAF 防过传播护栏）的实际收益：

| 指标 | P4 前基线（`20261225T040441Z-601e1f`，Stage 3 GLM） | P4 后回归（`20261225T052857Z-3a69a7`，Stage 3 GLM） | 受控解读 |
| --- | --- | --- | --- |
| **图谱与攻击链规模** | `1,007` 节点 / `1,576` 边（对齐 `478`） / `138` 条链 | `1,021` 节点 / `1,747` 边（对齐 `632`） / **`230` 条链**（`+67%`） | Stage 1 深度侦察（切备前 MiniMax 执行 `55` 步）扩大了跨层对齐面 |
| **Stage 3（`步数 / 调用 / Token / 耗时`）** | `15` / `34` / `697,975` / `2m58s` | `21` / `40` / `939,435` / `3m33s` | 在链规模扩大 `67%` 下 Stage 3 收敛耗时保持稳定 |
| **`record_gate_verdict` 调用 -> 落盘门禁数** | `12` 次 -> `12` 条链（`+0` 传播；`1.00` 条/次） | **`9` 次 -> `22` 条链**（`+13` 条兄弟链传播；**`2.44` 条/次**） | **单链敲章调用数下降 59%**，并收敛 `155` 条链为 `mitigated` |
| **可利用链与有状态增量发现** | `8` 条可利用（`1` 条 `sandbox_confirmed`），`3` 项 `code_anchored` 发现 | `9` 条可利用（`1` 条 `sandbox_confirmed`），**`7` 个持久化有状态节点**（`4` 类超出静态探针实证） | 新增带 HTTP Receipt 实证：`/system/config/configKey` 越权、`/test/user/list` 明文密码演示账号泄露、`/v3/api-docs` 匿名 OpenAPI 全量泄露、Druid `permitAll` + 空 IP 白名单 + 仓库硬编码凭据 |
| **P4-A Top 咽喉点（`frontier_risk_reduction` / `top_cut`）** | 旧版仅按覆盖数排序 | `ep:any:/`（`247.97` / `4`）、`ep:get:/tool/gen/batchGenCode`（`196.60` / `7`）、`ep:get:/tool/gen/download/{tableName}`（`185.98` / `7`）、`waf-crs-java-range`（`247.97` / `4`） | 量化前沿权重落地；同时暴露真实改进点：未显式绑定到具体路由端点的 `obs:stateful:*` / `sink:stateful:*` 节点可能让共享根入口（`ep:any:/`）在汇聚度上压过具体新实证路由 |

