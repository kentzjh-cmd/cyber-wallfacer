# Cyber Wallfacer — 本地开发环境与靶场

本目录提供一套**可真实运行**的白盒安全实验室：真实 WAF（SafeLine CE 雷池）、
真实 EDR（Wazuh OSS）、真实应用靶机（KVM 虚拟机里的 OWASP Juice Shop 源码）、
真实图谱（Neo4j 5），以及把它们串起来的 Wallfacer 引擎。

所有监听端口只绑定 `127.0.0.1` 或 docker bridge 网关，**不对局域网暴露**。

---

## 1. 拓扑

```text
                        ┌──────────────────────────────────────────┐
   攻击者 (本机) ──────▶│ SafeLine tengine  127.0.0.1:8080         │
        │               │   Host: juice.lab.local                  │
        │               │   上游 http://172.21.0.1:18080           │
        │               └───────────────┬──────────────────────────┘
        │                               │ hostfwd (docker bridge)
        │               ┌───────────────▼──────────────────────────┐
        │               │ KVM 靶机  192.168.56.10 (Ubuntu 24.04)   │
        │               │   Juice Shop (git 源码 + npm ci)         │
        │               │   127.0.0.1:3000  (hostfwd → 18080)      │
        │               │   Wazuh agent 4.14.11                    │
        │               └───────────────┬──────────────────────────┘
        │                               │ agent 注册/事件
        │               ┌───────────────▼──────────────────────────┐
        │               │ Wazuh manager  127.0.0.1:55000 (API)     │
        │               │ Wazuh indexer  127.0.0.1:9200            │
        │               └──────────────────────────────────────────┘
        │
        └──▶ Wallfacer 引擎 ──▶ Neo4j 5  127.0.0.1:7475 / 7688
```

| 组件 | 版本 | 端口 | 说明 |
| --- | --- | --- | --- |
| SafeLine CE | 7.x（`swr.cn-east-3.myhuaweicloud.com/chaitin-safeline/*`） | 控制台 9444、tengine 8080/8444 | WAF，复用 `/home/volvo/target/safeline` |
| KVM 靶机 | Ubuntu 24.04 (noble cloud image) | SSH 18022、应用 18080 | QEMU user-mode NAT + cloud-init |
| Juice Shop | git `bbcf269`（master） | 靶机内 3000 | 真实 `npm ci` 构建，systemd 托管 |
| Wazuh | 4.14.11（manager / indexer / agent） | API 55000、indexer 9200、agent 1514/1515 | OSS EDR，AR 强制 → `policy_mode=block` |
| Neo4j | 5.26.2 | 7475 / 7688 | Wallfacer 专用实例（7474/7687 已被其他栈占用） |
| semgrep | 容器 `semgrep/semgrep:latest` | — | SAST，产出 SARIF |

---

## 2. 目录结构

```text
dev/
├── env.sh                     # 所有变量（端口/路径/镜像）的唯一来源
├── Makefile                   # 统一编排入口
├── vm/
│   ├── build-vm.sh            # 下载 cloud image、建 overlay、cloud-init seed、源码 CD
│   ├── bootstrap-vm.sh        # 靶机内：Node v22、npm ci、systemd juice-shop
│   └── vmctl.sh               # build / start / stop / status / ssh / snapshot
├── sast/
│   ├── lab.rules.yaml         # 靶场专用规则（4 条）
│   └── run-semgrep.sh         # semgrep 扫描 + SARIF URI 归一化
└── .lab/                      # 运行期状态（磁盘镜像、SSH 密钥、快照），不入库

src/wallfacer/lab/assets/compose/   # 控制面 compose 栈（随 wheel 一起发布）
├── neo4j.compose.yml          # Wallfacer 专用 Neo4j
├── wazuh.compose.yml          # Wazuh manager + indexer（端口绑 127.0.0.1）
└── wazuh/                     # indexer 证书生成 + vendor 配置
```

> compose 栈随包发布在 `src/wallfacer/lab/assets/compose/`，`wallfacer lab` 与
> `dev/Makefile` 都从这里取；装好 wheel 也能直接把控制面拉起来。

---

## 3. 快速开始

```bash
cd dev

# 1) 一键启动（Neo4j + Wazuh + KVM 靶机）
make up

# 2) 查看各组件状态 + WAF/直连对比
make status

# 3) 完整白盒闭环：SAST → 图谱 → 真实靶机直连探针
make verify        # 报告写入 examples/juice-shop-lab/reports/wallfacer-report.json

# 4) 关闭并记录 proof-of-closure
make close
```

首次运行需要先构建靶机镜像（会下载 ~600MB cloud image）：

```bash
make vm-build      # 等价于 dev/vm/build-vm.sh
```

---

## 4. 白盒闭环是怎么跑通的

```text
SAST (semgrep)                     → sources/code/semgrep.sarif.json
   │  46 findings，路径归一化到仓库根
   ▼
代码采集器                          → CODE_SINK / CODE_ENDPOINT 节点
   │  零依赖 Express 路由提取：app.get('/rest/products/search',
   │  utils.asyncHandler(searchProducts())) → handler body → sink 绑定
   ▼
在线只读适配器                      → sources/waf/safeline/*.json
   │  SafeLine：站点策略 + 生效规则 + 攻击事件
   │  Wazuh：agent / policy / 强制模式
   ▼
图谱对齐                            → NET → WAF → INGRESS → ENDPOINT → SINK
   │  719 节点 / 927 边
   ▼
Wallbreaker 逆推 (P1→P2→P3)        → 46 条攻击链
   │  gate-p3-waf 静态判定 = PARTIAL（命中候选规则，待复现）
   ▼
LiveHttpSandbox                    → gate-p3-waf = BLOCKED (sandbox_confirmed)
      WAF 入口 403 + 真实 event_id
      直连靶机 200 且 sink 成立
```

实测证据（`examples/juice-shop-lab`）：

| 探针 | WAF 入口 | 直连靶机 | 结论 |
| --- | --- | --- | --- |
| `q=' OR '1'='1` | **403**（雷池拦截页，`event_id=d8b427eb…`） | **200**，`data` 46 条 ≥ 阈值 5 | 注入成立，WAF 有效拦截 |
| `q=';` | **403** | **500** `SQLITE_ERROR` | 报错注入直达数据库 |

判定结果（`make verify`）：

| 门 | 判定 | 说明 |
| --- | --- | --- |
| `gate-p3-waf` | 3 条 `BLOCKED / sandbox_confirmed`，43 条 `UNKNOWN` | 只有**探针覆盖到的**链才被实证；其余诚实留白，不拿别的探针冒充 |
| `gate-p1-edr` | 12 条 `BLOCKED` | Wazuh agent 在线且 AR 强制（`policy_mode=block`） |
| `gate-p1-lateral` | 12 条 `BYPASSED` | 爆炸半径可达皇冠珠宝 `juice-shop-db` |
| `gate-p3-perimeter` | 12 条 `BLOCKED` | 网络入口 `net-lab-host` 仅 loopback，隔离 |

> 这 43 条链之所以是 `UNKNOWN`，是因为它们对应的是 `express-res-sendfile`、
> `eval-detected` 等**非 SQLi** 的 sink，而探针档案目前只定义了 SQLi 载荷。
> 引擎不会为了凑满结论而借用不相干的探针——要覆盖它们，只需在
> `probes/juice-shop.probes.json` 里补充对应载荷。

---

## 5. 关键设计说明

### 5.1 为什么 WAF 门需要「语义开关派生的规则」

SafeLine 的**内置防护**（SQLi / XSS / SSRF …）不由 skynet 规则库实现——规则库里
只有框架漏洞签名。实测：规则库中 `attack_type=1`（SQL 注入）只有 1 条且 `mode=disable`，
但引擎确实拦截了 SQLi。真正的开关是全局语义表里的 `m_sqli`。

因此采集器为每个防护应用生成「生效规则集」：

- 每条**未禁用**的语义开关 → 一条 `safeline-global-m_*` 规则（`action=deny`）；
- 规则库中**自身启用**且所属类别未被禁用的规则；
- 站点自定义规则。

该建模已被官方攻击日志证实：`GET /api/open/records` 返回
`rule_id=m_sqli, module=m_sqli, action=1, event_id=…`，即拦截确实由 `m_sqli` 驱动。

### 5.2 为什么同名 handler 会毁掉路由绑定

OWASP Juice Shop 在 `data/static/codefixes/` 下附带挑战代码，其中重新定义了
`searchProducts`、`login` 等函数。早期实现用 `setdefault()` 取**第一个**同名实现，
于是路由被绑定到挑战桩文件上，真实 sink 全部丢失。

现在的实现按「**实际承载 sink 数量**」择优：候选实现中包住 sink 最多的那个才是
路由真正派发的实现。`routes/search.ts:23` 因此正确绑定到
`ep:get:/rest/products/search`。

### 5.3 主机身份按 IP 对齐

EDR agent 以 IP 上报被监控主机（`host: 192.168.56.10`），而拓扑快照把同一地址放在
`ip` 属性里。`_match_host` 早期只比对 `host` 属性，导致 agent 无法与自己的靶机对齐，
`gate-p1-edr` 恒为 BYPASSED。现在主机身份取 `host / hostname / ip / private_ip / address`
的并集。

---

## 6. 常用命令

```bash
# 靶机
dev/vm/vmctl.sh status              # 状态 + API 健康检查
dev/vm/vmctl.sh ssh 'systemctl status juice-shop'
dev/vm/vmctl.sh snapshot pre-fix    # qcow2 快照，便于修复前留档
dev/vm/vmctl.sh console             # 串口控制台

# SafeLine（复用既有实例）
docker exec safeline-mgt resetadmin  # 重置管理员密码

# Wazuh
docker compose -f src/wallfacer/lab/assets/compose/wazuh.compose.yml logs -f wazuh.manager
curl -k -u wazuh-wui:$WAZUH_API_PASSWORD https://127.0.0.1:55000/agents

# 引擎
PYTHONPATH=src python3 -m wallfacer.cli source pull  --workspace examples/juice-shop-lab
PYTHONPATH=src python3 -m wallfacer.cli source sync  --workspace examples/juice-shop-lab
PYTHONPATH=src python3 -m wallfacer.cli run --workspace examples/juice-shop-lab \
    --verify --sandbox live --format json
```

---

## 7. 换一种靶机形态：容器靶机

`dev/` 里的 KVM 靶机适合「EDR agent 需要观察真实操作系统」的场景；如果只是要把业务
负载与 WAF/EDR 控制面联动起来，用**容器靶机**更快也更可复现——不需要磁盘镜像，
不需要引导等待，依赖装完即可用。

> 容器靶机在真实机器上的完整复现步骤、踩坑记录与根因分析见
> [`docs/LAB_ENV_REPRODUCTION.md`](../docs/LAB_ENV_REPRODUCTION.md)。

```bash
# 用容器模板建一份环境文档（或直接改 verification.environment.template）
PYTHONPATH=src python3 -m wallfacer.cli lab render --workspace examples/juice-shop-lab
PYTHONPATH=src python3 -m wallfacer.cli lab build  --workspace examples/juice-shop-lab
PYTHONPATH=src python3 -m wallfacer.cli lab up     --workspace examples/juice-shop-lab
```

要点：

- 靶机是一个 `ubuntu:24.04` 容器，源码通过**只读挂载**投送，生成的 provisioning 脚本
  负责装运行时 → 解包源码 → `npm ci` → 拉起业务，容器主进程即业务进程；
- 宿主端口只发布到 `127.0.0.1` 与实验网网关（`172.21.0.1`），与 KVM 靶机语义一致，
  因此 WAF 上游地址、探针直连地址、探针 profile 都不用改；
- 容器靶机默认**不装 SSH**（模板里不声明 `target.ssh` 即可）；需要 SSH 时再声明，
  builder 会生成密钥、装 `openssh-server` 并发布端口；
- KVM 靶机与容器靶机**共用同一组端口**，同一时间只能跑一个；
- `dev/` 里的脚本（`vmctl.sh` 等）只认 KVM 靶机；容器靶机请用 `wallfacer lab` 系列命令。

---

## 8. 安全边界

- 采集器 **只读**：SafeLine / Wazuh 只发 `GET` + 一次登录；
- 探针只发**已定义**的载荷（`probes/juice-shop.probes.json`），不修改目标；
- 修复动作由操作者在靶机上手工执行，沙箱只负责**复现观测**；
- 凭据只以环境变量名出现在 `wallfacer.yaml`（`secret_env_keys`），
  明文值只落在 `.env.local`（已被 `.gitignore` 排除）；
- 所有端口绑 `127.0.0.1` 或 docker bridge 网关；
- 模板里不出现明文密钥；`wallfacer lab` 只改**项目自己声明**的那条 WAF 保护应用。

### 本地演示凭据（非生产）

| 服务 | 用户 | 口令 | 说明 |
| --- | --- | --- | --- |
| SafeLine 控制台 | `admin` | `SAFELINE_PASSWORD` | 存于 `.env.local`，`docker exec safeline-mgt resetadmin` 可重置 |
| Wazuh API | `wazuh-wui` | `WAZUH_API_PASSWORD` | 存于 `.env.local` |
| Wazuh indexer | `admin` | `SecretPassword` | **上游 wazuh/wazuh-docker 公开演示默认值**，仅限本机 |
| Neo4j | `neo4j` | `wallfacer_dev_only` | `dev/env.sh` 中 `NEO4J_AUTH`，仅限本机 |

> Wazuh indexer 的演示哈希是上游仓库原样 vendored 的公开值（`internal_users.yml`），
> 已在 `.gitleaks.toml` 白名单中说明来源。**任何非本机环境都必须先改掉它。**

详见仓库根目录 `SECURITY.md` 与 `AGENTS.md`。
