# Gogs 靶场报告 —— 在不改动代码的前提下验证一个真实上游版本

> **范围。** Cyber Wallfacer 在一个自己并不拥有的真实产品上的阶段性回归：
> [Gogs](https://github.com/gogs/gogs) `v0.14.4`，按上游服务器指南的方式部署，
> 前置实时运行的 OWASP CRS 代理，由内置于目标镜像的 Wazuh agent 观测。
> **测量日期：** 2026-12-22。**靶场：** `examples/gogs-lab`。

---

## 1. 被测场景

该场景是 **「不改动代码」** 场景：应用代码从不被打补丁、不被插桩、也不被代理，
因此平台的每一条结论都必须在未经改动的上游产品上成立。

| 属性 | 实现方式 | 如何证明 |
| --- | --- | --- |
| 应用未被改动 | 官方发布归档 `gogs_v0.14.4_linux_amd64.tar.gz` 被解压后按原样执行 | 归档 `sha256 9ee864cb...b258d0` 在 `target/Dockerfile` 中按上游校验文件固定；运行中的二进制由回归脚本做哈希校验（`sha256 0eab3a38...901b`） |
| 只有部署态 | `app.ini`、SQLite 数据库、仓库目录与服务器密钥都是部署产物 | 配置由 `target/app.ini.template` 渲染；密钥在容器内生成并保存在工作目录卷中 |
| 负载自带 EDR 覆盖 | Wazuh agent 属于目标镜像的一部分 | agent `wallfacer-gogs.lab.local` 已在实验室 manager 注册，并随负载一同启动 |
| WAF 在前 | CRS 代理是进入应用的唯一公开路径 | 目标只绑定 `127.0.0.1:18082`；代理发布 `127.0.0.1:8082` |

**边界。** 这是一个建立在回环网桥上的隔离实验室。它衡量的是平台，而不是产品：
这里没有任何一条结论是在陈述 Gogs 自身的安全状况。

---

## 2. 实测结果

| 指标 | 取值 |
| --- | --- |
| 该发布版源码的 SAST 发现 | **255** 条（semgrep `p/default` + `p/security-audit` + `p/golang` + 实验室规则） |
| 对齐后的图 | **1384** 个节点 / **2298** 条边，0 个未对齐节点 |
| 提取出的 HTTP 端点 | **147** 个端点节点，来自 **210** 条路由记录 |
| 推演出的攻击链 | **236** 条（`228` 条 `needs_sandbox_check`，`8` 条 `mitigated`） |
| 携带 source-to-sink 路径的链路 | **8** 条（`CALLS` 边：8） |
| 链路类别 | 168 `unknown`、29 `xss`、14 `cmd_injection`、9 `weak_crypto`、9 `code_exec`、7 `sqli` |
| 运行中容器的基线 | **91** 个 CVE（4 HIGH、82 MEDIUM、5 LOW） |
| 从实时代理读到的 WAF 规则 | **706** 个 `WAF_RULE` 节点（OWASP CRS 4.31.0） |
| EDR 层 | 5 个 agent、2 条策略（`block` 与 `detect_only`），目标 agent 已注册 |
| 实弹验证 | `sandbox_confirmed`，WAF 门禁带有运行时证据 |
| 修复排序 | 覆盖 5 个层：`cloud`、`code`、`edr`、`host`、`identity` |

流水线在未经改动的产品上端到端跑通：

```
source pull → source sync → align → deduce → verify → close
```

---

## 3. 实弹测量

探针 `gogs-home-root-query` 把一个攻击者可控的查询参数对落地路由回放一次，
一次经 WAF 入口，一次直连目标：

| 通道 | 响应 | 含义 |
| --- | --- | --- |
| WAF 入口 `http://127.0.0.1:8082/` | **403** | CRS 拦截了该载荷（XSS 规则族 `941xxx`） |
| 直连目标 `http://127.0.0.1:18082/` | **200** | 请求到达了应用，而应用并未回显该参数 |

引擎据此给出带运行时引证的门禁结论：

```
gate-p3-waf  blocked
  evidence  waf-secrule          Matched candidate rules ['913100', '941010', ...] for XSS
  evidence  live-target-probe:waf  WAF entry answered 403 (http status 403 is a WAF block status);
                                    probe=gogs-home-root-query quote="HTTP 403"
```

链路最终为 `mitigated`，且 `broken_stage = waf_bypass`：边界守住了，
而应用本身也从未回显该载荷。随后闭环给出 `cloud`、`edr`、`code` 三层的
修复排序（把监听绑定到回环、硬化 EDR 策略、修补 sink）。

**这不能证明什么。** 该测量只表明*这一类载荷*在边界被拦截。它并不能说明
WAF 覆盖了应用真正可能脆弱的载荷形态；同时由于没有对目标跑任何恶意负载，
EDR 的运行时窗口始终为空。

### 该发布版的声明式登录在平台上可用

该发布版用 CSRF 令牌保护表单，令牌以 cookie 下发、并通过 `X-Csrf-Token` 头接收。
工作区声明的正是这一契约，平台自带的认证提供器对运行中的目标完成了登录：
它返回会话 cookie 与 CSRF 头，认证后的落地页返回 `200` 且页面内含已登录用户。
manifest 中不写入任何凭据——提供器在运行时从工作区 `.env.local` 解析
`${GOGS_ADMIN_USER}` 与 `${GOGS_ADMIN_PASSWORD}`。

---

## 4. 本靶场暴露出的平台缺陷

回归脚本（`examples/gogs-lab/scripts/run-zero-probe-regression.sh`）把下面每一项
都固化为一个 **KNOWN 标记**：标记消失即意味着缺陷被修复。

### D1 —— 路由组前缀丢失，实弹探针会打到产品并不提供的路由

该发布版把 API 注册在 `m.Group("/api/v1", ...)` 之下。Go 提取器建模了 Gin、Echo、
Chi 的组前缀，但没有建模 Macaron 的，于是 markdown API 被提取成
`ep:post:/markdown` 而不是 `ep:post:/api/v1/markdown`。

在运行中的目标上实测：

| 请求 | 响应 |
| --- | --- |
| `POST /markdown` | **500** —— `template: base/footer:15:47: executing "base/footer" at <.PageStartTime>: invalid value`（该发布版没有这条路由，且错误页自身渲染失败） |
| `POST /api/v1/markdown` | **200** —— `<p>probe</p>`（真实路由） |

**影响。** 绑定到被提取端点的探针会被回放到产品并不服务的路径上，sink 判定
永远不可能命中，验证以假阴性收场——而真实 sink 从未被测试。因此本靶场的探针
契约只能写真实路由（`/api/v1/markdown`），而它随即又与图中的端点对不上。

**修复位置。** `src/wallfacer/collectors/code_go.py`：
`_extract_go_route_records` / `_collect_group_delegate_bindings` 的组前缀传播
需要认识 Macaron 的 `m.Group("/prefix", func(){...})` 形态。

### D2 —— 端点 id 没有命名空间，互不相关的路由坍缩为一个节点

端点 id 形如 `ep:{method}:{path}`。该发布版注册了 **210** 条路由记录，
但只存在 **145** 个不同的 `(method, path)` 组合，最终只创建了 **147** 个端点节点。
仅 `GET /` 就在 28 个不同的路由组里注册了 **28** 次，它们全部坍缩进同一个节点
`ep:get:/`。

**影响。** 攻击面被低估；而且因为 sink 绑定是跟着端点节点走的，不相关 handler
的 sink 会被挂到同一个端点上。链路 `gogs-lab:sink:ba56c361a797c980:xss:1` 正是
这种情况：它的 sink 是随发行版附带的 CodeMirror 插件静态资源，它之所以能连到
网络入口，只是因为根路由被坍缩了。

**修复位置。** `src/wallfacer/collectors/code_go.py`（以及同类提取器）：
端点 id 需要把路由组作为命名空间。

### D3 —— Trivy 基线把临时导出目录当成了制品身份

基线的构建方式是把运行中容器的文件系统导出到临时目录再扫描。因此报告里带着
`ArtifactName: /tmp/tmp.0qzvKkVpzk`，基线采集器又据此推导负载身份：图里长出了
一个容器节点 `ctr:/tmp/tmp.0qzvKkVpzk`，Ubuntu 底座镜像的 **91** 个 CVE 节点
全部挂在它身上，而不是挂在已声明的负载 `host-wallfacer-gogs` /
`ctr-wallfacer-gogs` 上。

**影响。** P2 基线门禁无法归属到它本应归属的负载，并且每条链路的爆炸半径里
都混进了一个部署中并不存在的容器。

**修复位置。** `scripts/make-trivy-fixture.py`（fixture 必须记录被扫描负载的身份）
以及读取它的基线采集器。

### D4 —— 该发布版写在 handler 内的登录守卫没有被识别为认证中间件

Gogs 用写在 handler 内的守卫（`reqSignIn`、`reqAdmin`）保护路由，而不是用
路由器中间件。提取器只认中间件，因此对于一个多数路由都在 handler 里带守卫的
产品，图里只有 **2** 个认证中间件节点和 **7** 条 `GUARDED_BY_AUTH` 边。

**影响。** `gate-p3-auth` 会对其实要求登录会话的路由报出
*"Endpoint / lacks authentication middleware"*，即该门禁高估了无需认证的攻击面。

**修复位置。** `src/wallfacer/collectors/code_go.py`：Go 提取器的守卫调用识别
需要覆盖写在 handler 内的守卫写法。

### 修复后复测汇总（D1–D4）

以上四项缺陷均已修复，并在运行中的 Gogs 靶场上完成复测
（`examples/gogs-lab/scripts/run-zero-probe-regression.sh`）：

| 缺陷 | 状态 | 修复后实测 |
| --- | --- | --- |
| **D1** | 已修复 | 提取出完整带 `/api/v1` 前缀的 `ep:post:/api/v1/markdown`（不再出现裸 `ep:post:/markdown`）；跨包委托（`apiv1.RegisterRoutes` 与 `lfs.RegisterRoutes`）按包限定解析 |
| **D2** | 已修复 | 全部 **210** 条 Go 路由记录产出 **210** 个独立端点节点（图中共 **217** 个端点节点；0 次静默覆盖） |
| **D3** | 已修复 | `ArtifactName` 固定为 `wallfacer-gogs-target:0.14.4`（不再产生 `ctr:/tmp/...` 节点）；`BaselineCollector` 亦会将临时 `/tmp/...` 路径替换为已声明的工作负载选项 |
| **D4** | 已修复 | `AUTH_MIDDLEWARE` 节点由 **2** 个增至 **6** 个（`reqSignIn`、`reqAdmin`、`reqToken`、`reqRepoAdmin`、`reqRepoWriter`、`reqRepoOwner`），`GUARDED_BY_AUTH` 边由 **7** 条增至 **187** 条（Go 175 条 + 其余 12 条） |

---

## 5. 本靶场 **不能** 证明的事

- **没有确认任何可利用链路。** 该发布版上的 255 条发现以假阳性为主
  （已转义的 `template.HTML` 用法、测试固件、随包的静态资源）；确实携带
  source-to-sink 路径的 8 条链路都是静态资源类假阳性。平台正确地把它们保留为
  候选项而不是报成可利用——但这也意味着本靶场更多是在压「候选」路径，
  而不是「已确认」路径。
- **EDR 运行时窗口始终为空。** 没有对目标跑任何恶意负载，探针窗口内没有产生
  告警，因此 `gate-p1-edr` 结论停留在快照姿态（agent 所在组
  `policy_mode=detect_only`）上，而不是运行时证据上。
- **实验室隔离把风险画面压平了。** `gate-p3-perimeter` 对每条链路都是
  `blocked`，因为网络入口是回环网桥。凡是走到边界的链路最终都是
  `mitigated`，这掩盖了 228 条候选链路与真实风险之间的差别。
- **只压了 CRS 后端。** SafeLine 后端、L2 `compose` 层级与 KVM 实验室
  都不在本次测量范围内。

---

## 6. 复现

整次测量可以这样复现：

```bash
examples/gogs-lab/scripts/make-lab-secrets.sh
docker build -t wallfacer-gogs-target:0.14.4 -f examples/gogs-lab/target/Dockerfile examples/gogs-lab
examples/gogs-lab/scripts/up.sh
examples/gogs-lab/scripts/run-zero-probe-regression.sh
```

该脚本会打印硬性不变量（未改动的二进制、五层已同步、链路已产出、实时证据存在、
修复已排序）以及 §4 的已知缺陷标记。硬性失败时脚本以非零码退出，这正是它
能作为 CI 阶段闸门的原因。
