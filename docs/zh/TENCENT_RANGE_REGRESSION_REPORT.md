# 腾讯云靶场回归测试报告

> 验证日期：2026-12-14 | 代码基线：`main` @ `2fbd1cf`（M13-1 意图驱动内核） | 靶场：腾讯云主机 `<range-host>`（Ubuntu 24.04 LTS，2 vCPU / 2 GB RAM） | 目标应用：`usememos/memos` `v0.18.2`

> 安全脱敏说明：本报告中的靶场主机别名、操作端出口 IP、本地工作区路径、EDR agent 名、工作区 project id 与探针账号名均已使用占位符（`<range-host>`、`198.51.100.20`、`<pilot-workspace>`、`range-host-memos`、`range-pilot`、`<probe-user>`）脱敏；本仓库不保存任何凭据。

---

## 1. 目标

在当前代码线上重新执行 **M9 真实云蓝队试点**，并与试点归档在
[docs/MEMOS_CLOUD_PILOT_REPORT.md](./MEMOS_CLOUD_PILOT_REPORT.md) 中的可证伪矩阵逐项比对：

| 演练阶段 | 靶场 WAF 状态 | 预期结论 |
| --- | --- | --- |
| **阶段 1A** | `SecRuleEngine DetectionOnly` | SSRF **绕过** WAF，无法完成闭环，首选修复是 WAF 虚拟补丁 |
| **阶段 1B** | `SecRuleEngine On` + 虚拟补丁 `VP-99001` | SSRF 在 WAF 入口被 **拦截**，攻击链以闭环证明收口，EDR 全程静默 |

本次回归需要回答三个问题：

1. 当前代码是否仍能摄取靶场暴露的四层数据（主机层与 M9 试点一致被显式禁用），
   并推导出旗舰 `/o/get/image` SSRF 攻击链？
2. 实时沙箱是否仍能区分 **被拦截** 的请求与 **可达的 sink**，闭环证明是否仍能通过良性对照？
3. 试点中哪些部分 **无法用仓库现有工具复现**？

---

## 2. 靶场与工作区拓扑

靶场主机保持试点部署形态：原生 `memos` 二进制监听 `127.0.0.1:18080`，
回环 canary 监听 `127.0.0.1:19999`，Nginx + ModSecurity（OWASP CRS `3.3.5`）
TLS 入口监听 `0.0.0.0:5080`，以及一台向本地管理器上报的 `wazuh-agent` `4.14.11`。

| 访问路径 | 机制 | 用途 |
| --- | --- | --- |
| WAF 入口 | SSH 转发 `127.0.0.1:15080 -> 127.0.0.1:5080` | 公网 TLS 监听，由操作端主机访问 |
| 直连目标 | SSH 转发 `127.0.0.1:18088 -> 127.0.0.1:18080` | 仅回环可达的目标，直连链路不经过公网入口 |
| EDR | SSH 反向隧道 `1514/1515` | 远端 agent 注册到本地 `wallfacer-wazuh-manager` 并上报本地 indexer |

> 本工作站的操作端出口 IP（`198.51.100.20`）不在靶场的 `allow` 白名单内，
> 因此 WAF 链路通过回环隧道访问。这意味着 **边界白名单本身不在本次回归覆盖范围内**，
> 被覆盖的是 ModSecurity 的判定链路。

Project Workspace 在 `<pilot-workspace>`（本地，位于仓库之外）按靶场暴露的四层重新构建：

| 层 | 来源 | 模式 | 实测 |
| --- | --- | --- | --- |
| 代码 | `usememos/memos` @ `v0.18.2` + Semgrep SARIF | `offline_snapshot` | 62 个 Echo 端点、1 个认证中间件、**85 个 sink**（62 SQLi、8 SSRF、2 XSS、13 UNKNOWN） |
| WAF | 经 SSH 只读导出的 ModSecurity + CRS `3.3.5` 快照 | `offline_snapshot` | 策略 `waf-crs-pilot` 内 **795** 条规则，模式 `block` |
| 云 / 边界 | Nginx 站点配置 + 边界拓扑 | `offline_snapshot` | 2 个网络条目、1 条入口路由、1 台主机、1 个核心资产 |
| EDR | `wazuh-manager` `4.14.11` API | `online_readonly` | agent `range-host-memos` **在线**，策略模式 `block`，共 4 个 agent，indexer 可达 |

**主机**层被显式禁用（`disabled_layers: [host]`）：靶场未暴露 Trivy / Defender / Qualys 快照，
且 M9 试点同样是四层拓扑。

摄取后的图谱：**1039 节点 / 941 边**，其中 **210** 条为跨层对齐边。

---

## 3. 回归结果：阶段 1B（拦截态）

`SecRuleEngine On` + `VP-99001`，ModSecurity 报告加载 **917 条规则**
（试点记录为加虚拟补丁前 916、加补丁后 917）。

| 观测项 | 实测 | M9 基线 |
| --- | --- | --- |
| 公网 WAF 入口，`GET /o/get/image?url=http://127.0.0.1:19999/canary.svg` | `403 Forbidden`（CRS `949110` 异常分值，phase 2） | `403` |
| 直连目标，同一请求 | `200` + `WALLFACER-INTERNAL-CANARY-OK` | `200` + canary |
| 带认证的良性对照，`GET /api/v1/user/me` | `200`，`control_passed=True` | `200`，`control_passed=True` |
| 运行时 EDR 窗口（Wazuh indexer） | 0 条告警，`edr_silent_observed` | 0 条告警 |
| `waf_bypass` 门结论 | **`blocked`（`sandbox_confirmed`）**，覆盖 151 条攻击链 | `BLOCKED (sandbox_confirmed)` |
| 以闭环证明收口的攻击链 | **151** 条，每条带 5 条实时证据记录 | `Verified Closed: 2` |

推导出 **1121** 条攻击链；旗舰攻击链
`range-pilot:sink:2d18701804e64a3b:ssrf:1` 复现了试点拓扑
`net-internet-public -> ingress-nginx-pilot -> ep:get:/o/get/image -> sink`，
其闭环证据与试点完全一致，正是那五条记录：

```text
live-target-probe:waf      WAF entry answered 403 (http status 403 is a WAF block status)
live-target-probe:direct   Direct target answered 200; sink_triggered=True
live-target-probe:compare  waf_blocked=True, sink_triggered=True
live-target-probe:control  Benign control GET /api/v1/user/me returned status=200 -> control_passed=True
live-target-probe:closure  waf_blocked=True, sink_triggered=True, control_check=passed
```

攻击链数量与试点不同，是因为重建后的工作区摄入了完整规则集，得到 8 个 SSRF sink 而非 1 个；
**结论完全一致**。

---

## 4. 回归结果：阶段 1A（仅检测态）

该演练把靶场 WAF 切换为 `SecRuleEngine DetectionOnly`，重新导出 WAF 快照后重跑流水线。

| 观测项 | 实测 | M9 基线 |
| --- | --- | --- |
| WAF 入口，同一请求 | `200` + `WALLFACER-INTERNAL-CANARY-OK`（**绕过**） | `200`（SSRF 穿透） |
| 直连目标，同一请求 | `200` + canary | `200` + canary |
| `waf_bypass` 门结论 | **`bypassed`（`sandbox_confirmed`）**，覆盖 151 条攻击链 | `BYPASSED (sandbox_confirmed)` |
| 收口的攻击链 | **0** | `Verified Closed: 0` |
| 首选修复 | `waf_virtual_patch` | `waf_virtual_patch` |

演练结束后靶场已恢复到原始拦截态（见第 8 节）。

---

## 5. 发现的缺陷与修复

回归在首次执行时 **失败**：流水线产出 915 条攻击链，却 **没有任何一条** 指向
`/o/get/image`，实时沙箱根本没有被触发。根因有三个缺陷。

### D1 - 位于其他包中的 helper 内的 sink 从未被关联（产品缺陷）

`GoEndpointExtractor` 只在 **调用方所在包内** 解析一跳 helper。
`usememos/memos` 在 `v1` 包中调用 `getter.GetImage(urlStr)`，而 helper 位于
同一项目的另一个包 `getter`（`plugin/http-getter/image.go`）。
于是该 sink 无法从端点抵达，旗舰攻击链根本不存在。

* **影响**：假阴性。可达的 SSRF sink 被报告为“没有攻击链”，WAF 门与闭环均无从看到它。
* **修复**：调用的 import 限定符现在会被解析到它真正指向的包（包括别名场景——别名的包名
  常常与路径末段不同：`getter "github.com/.../plugin/http-getter"` 声明的是
  `package getter`）。无法解析到本地包的限定符绝不建立关联，避免同名函数被错误连边。
* **涉及文件**：[src/wallfacer/collectors/code_go.py](../../src/wallfacer/collectors/code_go.py)、
  [tests/test_code_go.py](../../tests/test_code_go.py)（新增 3 个测试）。

### D2 - WAF 策略节点由任意一个文件决定（产品缺陷）

`WafCollector` 为 **每个规则文件** 生成一个策略节点，而它们的 node id 相同，
最终由图谱合并决定归属。合并后的节点因此携带的是“胜出文件”的属性：

* `mode` 来自字母序最靠前的文件，于是在主配置声明 `SecRuleEngine DetectionOnly`
  的快照中，只要另一个文件先被解析，模式依旧报成 `block`；
* `rule_count` 为 `0`，而不是真实规则数；
* 没有显式 `id` 的规则（规则的链式续行）仅以行号为键，跨文件标识冲突，
  `795` 条规则被压成 `778` 个节点。

* **影响**：工具中最具安全意义的结论出现假阴性。在阶段 1A 中，即使靶场处于仅检测模式，
  工具也会报告 WAF 处于“拦截”状态，从而漏掉绕过。
* **修复**：同一来源的 SecRule 文件被聚合为 **一个** 策略节点。生效模式取自
  **包含**其他规则文件的那份配置（即 WAF 实际加载的文件）中的 `SecRuleEngine` 指令，
  规则计数为真实总数，无 `id` 规则按文件区分键，保证快照内标识唯一。
* **涉及文件**：[src/wallfacer/collectors/waf.py](../../src/wallfacer/collectors/waf.py)、
  [tests/test_collectors.py](../../tests/test_collectors.py)（新增 3 个测试）。

### D3 - 仓库随附的 SAST 配置缺少 Go SSRF 规则（实验室工具链缺陷）

实验室规则集带有 Python 的 CWE-918 污点规则，注册表规则包覆盖 Java、C# 与 JavaScript，
但没有任何规则标记 Go 标准库 HTTP 客户端。由于 sink 检测已被有意外包给 SAST 引擎
（提交 `5ee12b9`），即使修好 D1，试点中的 SSRF 攻击链 **仍无法用仓库内容复现**。

* **影响**：M9 试点的旗舰场景从回归中静默消失。
* **修复**：实验室规则集新增 `wallfacer-go-outgoing-http-request-with-variable-url`，
  一条通用规则，匹配 URL 非字面量的标准库 HTTP 客户端调用并映射到 `CWE-918`。
* **涉及文件**：[dev/sast/lab.rules.yaml](../../dev/sast/lab.rules.yaml)。

### 修复之后

```text
sinks: 85 (62 SQLi, 8 SSRF, 2 XSS, 13 UNKNOWN)
ep:get:/o/get/image -> CALLS -> sink:2d18701804e64a3b:ssrf  (plugin/http-getter/image.go:23)
waf policy waf-crs-pilot: mode=block, rule_count=795
```

WAF 策略模式现在跟随靶场真实状态：阶段 1B 为 `block`，阶段 1A 为 `detection_only`，
这正是绕过能够被检出、而不是被过期的“拦截”属性掩盖的原因。

---

## 6. 已执行的验证

| 检查项 | 结果 |
| --- | --- |
| `python3 -m unittest discover -s tests -q` | 721 个测试（717 通过、4 跳过），**通过**（新增 6 个回归测试） |
| `ruff check src tests scripts` 与 `ruff check --select S src` | **全部通过** |
| `python3 -m mypy src scripts` | **成功**，119 个源文件 |
| `scripts/run_eval.py --baseline benchmarks/eval/baseline.json --fail-on-regression` | **通过**，全部指标增量为 0 |
| `wallfacer run --workspace examples/orders-benchmark --verify --close` | **通过**，基准清单未发生变化 |
| `make phase0-eval` | 本地 **SKIPPED** —— 固定的 OWASP Benchmark 语料需要 Python >= 3.12，而本工作站为 3.10，本地运行不可比；该棘轮在 CI 的 3.12 上执行，对本次改动的结论为 `baseline: no regression`（新增的实验室规则只覆盖 Go） |
| 阶段 1B 与阶段 1A 实弹演练 | 结论与 M9 基线完全一致 |

---

## 7. 复现步骤

```bash
# 1. EDR 控制平面（本地 manager + indexer，靶场 agent 反向隧道接入）
export LAB_NETWORK_GATEWAY=172.21.0.1 WAZUH_API_PASSWORD='<lab api password>'
docker compose -f src/wallfacer/lab/assets/compose/wazuh.compose.yml -p wallfacer-wazuh up -d

# 2. 通往靶场的访问路径
ssh -f -N -L 127.0.0.1:15080:127.0.0.1:5080 \
       -L 127.0.0.1:18088:127.0.0.1:18080 \
       -R 127.0.0.1:1514:127.0.0.1:1514 \
       -R 127.0.0.1:1515:127.0.0.1:1515 <range-host>

# 3. 目标的 SAST 快照
dev/sast/run-semgrep.sh <workspace>/repos/memos <workspace>/sources/code/semgrep.sarif.json

# 4. 回归本体
PYTHONPATH=src python3 -m wallfacer.cli run --workspace <workspace> --verify --close --format json
```

阶段 1A 演练会改动靶场控制平面，因此 **必须** 在演练后恢复：

```bash
ssh <range-host> "sudo sed -i 's/^SecRuleEngine .*/SecRuleEngine DetectionOnly/' \
  /etc/nginx/modsec-pilot/modsecurity.conf && sudo systemctl reload nginx"
# ... 重跑回归后恢复：
ssh <range-host> "sudo cp /etc/nginx/modsec-pilot/modsecurity.conf.wallfacer-bak \
  /etc/nginx/modsec-pilot/modsecurity.conf && sudo systemctl reload nginx"
```

---

## 8. 回归结束后靶场状态

| 项目 | 状态 |
| --- | --- |
| WAF 引擎模式 | `SecRuleEngine On`（**已恢复**，由 WAF 链路返回 `403` 验证） |
| 虚拟补丁 | `VP-99001` 在位并已加载（917 条规则） |
| Nginx 配置 | `nginx -t` 通过，服务已重载 |
| 备份文件 | 已删除 |
| 目标应用 | `memos` 未被改动：未修改任何应用文件或配置，目标侧唯一的数据变更是下方的探针账号 |
| 探针账号 | 通过公开注册 API 新增一个账号 `<probe-user>`（用户 id 2，角色 `USER`）用于带认证的良性对照；其口令仅保存在试点工作区的本地 `.env.local`（`0600`）中 |
| 已执行探针 | 对沙箱确认的每条攻击链（每个阶段 151 条）在 WAF 链路与直连链路各回放一次探针，收口的每条链额外回放探针与良性对照；全部请求均发往靶场主机自身——未向任何第三方主机发送载荷 |

---

## 9. 结论

当前代码线在腾讯云靶场上完整复现了 M9 试点：旗舰 SSRF 攻击链被推导出来，
实时沙箱能区分被拦截的请求与可达的 sink，良性对照通过，EDR 静默被运行时证据观测到。
拦截阶段以闭环证明收口；仅检测阶段则证明同一探针可以触达 sink、无法收口，
其修复方案以 WAF 虚拟补丁为首。

本次回归还暴露了合成实验室无法看到的三个缺陷：其中两个（D1、D2）属于会造成假阴性的
产品缺陷，一个（D3）属于随附实验室工具链的可复现性缺口。三者均已修复并配有回归测试。
