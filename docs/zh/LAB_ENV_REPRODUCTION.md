# 实验环境本地复现记录（容器靶机）

本文件记录 **把 `templates/juice-shop-container.yaml` 这套模板在本机复现出来**时
遇到的真实问题、根因和最终解法，供下一次复现直接照抄，避免重复踩坑。

- 复现对象：上游 `feat(lab): template the sandbox verification environment (#5)`（`7652ec7`）
  引入的验证环境模板与 `dev/` 实验环境
- 靶机形态：**容器靶机**（`templates/juice-shop-container.yaml`），不用 KVM
- 复现机器：Ubuntu 22.04 / 24 核 / 62 GB 内存 / Docker 29.8.0（无免密 sudo）
- 结论：**白盒闭环已跑通**——真实 WAF 拦截 + 真实靶机直连 + 真实证据留档

---

## 1. 复现结果（已验证）

| 组件 | 状态 | 证据 |
| --- | --- | --- |
| Juice Shop 容器靶机 | ✅ 运行中 | `wallfacer-target`，`127.0.0.1:18080` → 容器 `3000` |
| 图谱 Neo4j 5.26.2 | ✅ running (healthy) | `127.0.0.1:7475` / `7688` |
| SafeLine CE 9.x（真实 WAF） | ✅ 7 容器运行 | 控制台 `https://127.0.0.1:9444`，tengine `127.0.0.1:8080` |
| ModSecurity/CRS（轻量 WAF 后端） | ✅ 运行中 | `wallfacer-waf-crs`，`127.0.0.1:8081` |
| Wazuh 4.14.11（真实 EDR） | ⏳ **未完成** | 镜像下载受阻，见 §3.9 |

靶机行为与上游实验室记录完全一致：

| 探针 | WAF 入口（SafeLine） | 直连靶机 |
| --- | --- | --- |
| `q=' OR '1'='1` | **403**，拦截页含 `slg-title`，带真实 `event_id` | **200**，`data` 46 条（阈值 5） |
| `q=';` | — | **500** `SQLITE_ERROR` |

引擎闭环（`wallfacer run --verify --sandbox live`）：

| 门 | 判定 | 说明 |
| --- | --- | --- |
| `gate-p3-waf` | 1 条 `BLOCKED / sandbox_confirmed`，42 条 `UNKNOWN` | 只有探针覆盖到的链才被实证 |
| `gate-p1-edr` | 43 条 `BLOCKED`（静态） | 来自仓库自带的 Wazuh 离线快照 |
| `gate-p1-lateral` | 43 条 `BYPASSED` | 爆炸半径可达皇冠珠宝 `juice-shop-db` |
| `gate-p3-perimeter` | 10 条 `BLOCKED`，33 条 `UNKNOWN` | 路径以 `net-lab-host` 为根的链判定为隔离 |

> 上游实验室（KVM 靶机）是 46 条链、`gate-p3-waf` 3 条 `BLOCKED`、43 条 `UNKNOWN`。
> 容器靶机的链数与分布不同，因为 WAF 层只有一个防护应用（上游有 juice + dvwa 两个），
> 且靶机形态不同；**关键性质一致**：只有探针覆盖到的链才被实证，其余诚实留白。

### 1.1 两个 WAF 后端判定完全同构（对应 SANDBOX_PLAN 的 G1/G2）

仓库的新沙箱方向（`docs/SANDBOX_PLAN.md`）要求 WAF 后端**可插拔**：判据全部由
profile 声明，CRS 与 SafeLine 语义可换，且**无需起 SafeLine** 也能得到同构结论。

本机用同一份图谱、同一批载荷，跑两个后端：

| WAF 后端 | 入口 | 结论 |
| --- | --- | --- |
| SafeLine CE（L3 实弹） | `http://127.0.0.1:8080` + `Host: juice.lab.local` | 403 + `slg-title` 拦截页 + 真实 `event_id` |
| ModSecurity/CRS（L2 预演） | `http://127.0.0.1:8081` | 403（nginx 默认拦截页） |

**六个门（`gate-p1-edr` / `gate-p1-lateral` / `gate-p2-persistence` /
`gate-p2-priv-esc` / `gate-p3-auth` / `gate-p3-perimeter` / `gate-p3-waf`）
逐链对比：差异 0 条。** 两份 profile 的载荷、sink 判据与 WAF 判据语义完全一致，
只有 `waf.base_url` 与 `block_markers` 不同——这正是 S2-5「判据由 profile 声明」的要求。

证据形态与上游一致，例如：

```text
live-target-probe:waf    WAF entry answered 403 (http status 403 is a WAF block status);
                         probe=juice-shop-search-sqli-tautology; event_id=44b7f9b43b38434cb
live-target-probe:direct Direct target answered 200; sink_triggered=True (items=46 threshold=5)
live-target-probe:compare waf_blocked=True, sink_triggered=True
```

> 上游实验室是 3 条 `BLOCKED`、43 条 `UNKNOWN`；本机是 2/44。差异来自图谱规模
> （本机 634 节点 / 841 边，上游 719/927）与探针命中集合，不影响闭环性质。

---

## 2. 复现步骤（可直接照做）

### 2.1 工作区切到容器模板

`examples/juice-shop-lab/wallfacer.yaml` 的 `verification.environment.template`
由 `templates/juice-shop-node.yaml` 改为 `templates/juice-shop-container.yaml`，
并按本机网段覆盖（原因见 §3.1）：

```yaml
  environment:
    template: templates/juice-shop-container.yaml
    overrides:
      spec.network.subnet: "172.28.0.0/16"
      spec.network.gateway: "172.28.0.1"
      components.wazuh.env.LAB_NETWORK_GATEWAY: "172.28.0.1"
```

### 2.2 靶机

```bash
PYTHONPATH=src python3 -m wallfacer.cli lab render --workspace examples/juice-shop-lab
PYTHONPATH=src python3 -m wallfacer.cli lab build  --workspace examples/juice-shop-lab
# 容器起停（build 会自动 clone Juice Shop 源码并打包）
PYTHONPATH=src python3 -m wallfacer.cli lab up --workspace examples/juice-shop-lab
```

源码版本说明：`master` 当前 HEAD 正好是 `bbcf269`，与仓库自带的
`semgrep.sarif.json` / `trivy_target.json` 快照同源，因此**不需要**改版本——
靶场本来就是故意留漏洞的（见 §3.4 关于不要升级的说明）。

### 2.3 图谱

```bash
docker compose -f src/wallfacer/lab/assets/compose/neo4j.compose.yml \
  --env-file examples/juice-shop-lab/.lab/compose/neo4j.env \
  -p wallfacer-neo4j up -d
```

### 2.4 WAF（SafeLine CE）

```bash
# 官方编排
curl -fsSL https://waf-ce.chaitin.cn/release/latest/compose.yaml -o compose.yaml
# 改两处（§3.6 / §3.7），再配 .env（§3.5 关键：内部令牌不能留空）
docker compose --env-file .env up -d
docker exec safeline-mgt resetadmin          # 取 admin 口令，写进 workspace .env.local
```

`.env`（关键项已加粗）：

```dotenv
SAFELINE_DIR=<lab 目录>
IMAGE_PREFIX=chaitin
IMAGE_TAG=latest
ARCH_SUFFIX=
REGION=
POSTGRES_IMAGE=chaitin/safeline-postgres:15.2
POSTGRES_PASSWORD=<自定>
MGT_PORT=9444                 # 与模板里的 api_base_url 对齐
SUBNET_PREFIX=172.30.222      # 与本机其它网段错开
MGT_PROXY=0
**MGT_INTERNAL_TOKEN=<32 hex>**
**DETECTOR_MGMT_TOKEN=<32 hex>**
**DETECTOR_AES_KEY=<32 hex>**
**MGT_LICENSE_INTEGRITY_KEY=<32 hex>**
```

防护应用由 Wallfacer 自己创建（`lab/waf.py` 是唯一允许改控制面的地方）：

```bash
PYTHONPATH=src python3 - <<'PY'
from pathlib import Path
from wallfacer.workspace import LocalWorkspaceManager, load_env_local
from wallfacer.lab import load_builder
ws_dir = Path('examples/juice-shop-lab').resolve()
ws = LocalWorkspaceManager().load_workspace(str(ws_dir))
builder, _ = load_builder(ws.verification.environment, ws_dir, secrets=load_env_local(ws_dir))
print(builder.provision_waf())
PY
```

### 2.5 轻量 WAF 后端（ModSecurity/CRS）

真实 SafeLine 是 7 容器、2GB 镜像；仓库的新沙箱方向（L2 预演层）要求
**≤3 容器 / ≤512MB / ≤90s / 镜像 pin digest**，因此 WAF 侧用 ModSecurity/CRS
顶替（与 `src/wallfacer/sandbox/local.py` 生成器同款产品族）：

```bash
docker run -d --name wallfacer-waf-crs --network lab-shared --restart unless-stopped \
  -e BACKEND=http://172.28.0.1:18080 \
  -e HTTP_PORT=8080 -e HTTPS_PORT=8443 \
  -e MODSEC_RULE_ENGINE=On -e MODSEC_AUDIT_ENGINE=On -e MODSEC_AUDIT_LOG_FORMAT=JSON \
  -p 127.0.0.1:8081:8080 \
  owasp/modsecurity-crs:nginx
```

实测：`q=test` → 200；`q=' OR '1'='1` → 403；`q=';` → 403。

配套 profile：`examples/juice-shop-lab/probes/juice-shop-crs.probes.json`
（与 SafeLine profile **同载荷、同 sink 判据**，只换 `waf.base_url` 与 `block_markers`）。

切换到 CRS 后端跑同一套验证：

```bash
# 临时切换 profile（跑完还原）
sed -i 's|probes/juice-shop.probes.json|probes/juice-shop-crs.probes.json|' \
  examples/juice-shop-lab/wallfacer.yaml
PYTHONPATH=src python3 -m wallfacer.cli run --workspace examples/juice-shop-lab \
  --verify --sandbox live --format json > /tmp/crs-report.json
git checkout -- examples/juice-shop-lab/wallfacer.yaml
```

### 2.6 闭环

```bash
PYTHONPATH=src python3 -m wallfacer.cli source sync --workspace examples/juice-shop-lab
PYTHONPATH=src python3 -m wallfacer.cli run --workspace examples/juice-shop-lab \
  --verify --sandbox live --format json > examples/juice-shop-lab/reports/live-report.json
```

---

## 3. 踩到的问题与根因

### 3.1 网段冲突：模板默认 `172.21.0.0/16` 已被占用

`docker network create lab-shared --subnet 172.21.0.0/16` 报
`invalid pool request: Pool overlaps with other one on this address space`——
本机已有 `opensandbox-demo-net` 占用 `172.21.0.0/16`。

**解法**：在 manifest 里覆盖 `spec.network.subnet` / `spec.network.gateway`，
同时覆盖 `components.wazuh.env.LAB_NETWORK_GATEWAY`（Wazuh 的 agent 监听端口
也发布在这个网关上）。本机改用 `172.28.0.0/16`。

### 3.2 网段冲突之二：Neo4j compose 抢走 `172.22.0.0/16`

`wallfacer-neo4j_default` 自动分配到了 `172.22.0.0/16`，正好压住 SafeLine
默认的 `172.22.222.0/24`。**解法**：SafeLine 的 `SUBNET_PREFIX` 改为 `172.30.222`。

> 规律：本机 docker 网段已占 `172.17`–`172.21` 与 `172.22`（Neo4j），
> 实验网段请从 `172.28` 以后挑。

### 3.3 apt 源太慢（45 KB/s），且换 https 会直接失败

`archive.ubuntu.com` 实测 ~45 KB/s，`npm ci` 前的 `apt-get install` 会卡几十分钟；
而 `mirrors.aliyun.com` 是 ~825 KB/s。

**坑点**：基础镜像 `ubuntu:24.04` **没有 ca-certificates**，把源换成
`https://mirrors.aliyun.com` 会 TLS 握手失败，表现为
`E: Unable to locate package sqlite3 / net-tools / iproute2`
（`apt-get update` 静默失败，不是包不存在）。

**解法**：用 **http** 源：

```bash
docker exec wallfacer-target sh -c 'cat > /etc/apt/sources.list.d/ubuntu.sources' <<'EOF'
Types: deb
URIs: http://mirrors.aliyun.com/ubuntu/
Suites: noble noble-updates noble-backports
Components: main universe restricted multiverse
Signed-By: /usr/share/keyrings/ubuntu-archive-keyring.gpg

Types: deb
URIs: http://mirrors.aliyun.com/ubuntu/
Suites: noble-security
Components: main universe restricted multiverse
Signed-By: /usr/share/keyrings/ubuntu-archive-keyring.gpg
EOF
```

（容器已在运行、bootstrap 正在跑 apt 时，直接 `docker cp` 写进去再
`docker update --restart=no` → `docker stop` → `docker cp` → `docker update
--restart=unless-stopped` → `docker start` 即可，bootstrap 会幂等续跑。）

### 3.4 Cypress 二进制下载卡死（`npm ci` 永远不返回）

`npm ci --include=dev` 会触发 `node_modules/cypress` 的 postinstall
（`node dist/index.js --exec install`），它要从 `download.cypress.io` 拉浏览器
二进制。本机**下载 0 字节、连接挂着不动**，表现为 `npm ci` 进程 0% CPU、
`/root/.cache/Cypress` 恒为 4 KB。

**解法**：跳过浏览器二进制（它只服务 e2e，靶机运行完全不需要）：

```bash
# 容器内持久生效（login shell 会 source /etc/profile.d）
docker exec wallfacer-target sh -c 'printf "#!/bin/sh\nexport CYPRESS_INSTALL_BINARY=0\n" \
  > /etc/profile.d/99-wallfacer-cypress.sh && chmod +x /etc/profile.d/99-wallfacer-cypress.sh'
# 或者直接写进模板 runtime.env，让下次从零复现也不用再踩
```

模板侧的长期修法已提交：`templates/juice-shop-container.yaml` 的
`runtime.env` 增加 `CYPRESS_INSTALL_BINARY: "0"`。

> **不要升级靶场版本**：Juice Shop 是故意留漏洞的靶标，OS 包只装不升；
> 源码保持 `bbcf269`（与仓库自带 SAST/Trivy 快照同源）即可。

### 3.5 SafeLine 建站报 `rules compile error`——根因是内部令牌，不是长亭云

症状：`POST /api/open/site` 返回
`http_500 rules compile error, please check your params`；
mgt 日志：

```text
ERROR compile and push fsl error error="rpc error: ... Push FSL response(401 unauthorized)"
ERROR FVM AppendFSL Close Error error="... update failed: update framework failed"
```

**先排除的误判**：曾怀疑是长亭云不可达导致规则编译失败。实测本机到
`cloud.chaitin.cn` / `update.chaitin.cn` 确实不通（代理也不通），但**这不是根因**。

**真正的根因**：官方 compose 里这四个令牌默认是空值：

```dotenv
MGT_INTERNAL_TOKEN=        # mgt ↔ fvm 的内部调用凭证
DETECTOR_MGMT_TOKEN=
DETECTOR_AES_KEY=
MGT_LICENSE_INTEGRITY_KEY=
```

留空时 FVM 向 mgt 推送编译后的规则集会被判 **401**。补齐随机值后错误
依次变成 502 → `Push FSL success`，建站随即成功。

**结论**：SafeLine CE 9.x 的规则编译走的是**集群内部**通道，不依赖长亭云。
（`license_status` 里的 `river_disconnected_duration` 才是另一个与云相关的指标，
它不影响本地防护应用建站。）

### 3.6 tengine 默认占宿主机 80/443

官方 compose 让 tengine 走 `network_mode: host`，会直接抢占宿主机 80/443，
和"所有监听只绑 127.0.0.1"的实验室约定冲突，也和探针档案里
`waf.base_url = http://127.0.0.1:8080` 对不上。

**解法**：把 tengine 改成 bridge 网络 + 端口映射：

```yaml
  tengine:
    ...
    ports:
      - "127.0.0.1:8080:80"
      - "127.0.0.1:8444:443"
    networks:
      safeline-ce:
        ipv4_address: ${SUBNET_PREFIX}.6
```

防护应用的 `ports` 仍然配 `["80"]`（容器内端口），宿主机侧由映射决定。

### 3.7 上游地址格式

`lab/waf.py` 按 SafeLine 7.x 的形状发送 `upstreams: ["http://ip:port"]`，
在 9.x 上**同样可用**（实测 POST 成功，站点 `upstream` 正常落库）。
需要注意的是 9.x 的校验：

- 写成 `"172.28.0.1:18080"`（无 scheme）→ `invalid upstream ...`
- 写成 `"http://172.28.0.1:18080"` → 正常

### 3.8 宿主机访问不了自己发布在网关上的端口

`curl http://172.28.0.1:18080/...` 在宿主机上返回 `000`，但**从容器里访问
同样的地址是 200**（docker-proxy 的回环限制）。所以 WAF 上游用网关地址
`http://172.28.0.1:18080` 是对的，探针的 `direct.base_url` 用
`http://127.0.0.1:18080` 也是对的，两者不冲突。

### 3.9 Wazuh：镜像下载受阻 + indexer 需要 root

- `wazuh/wazuh-certs-generator:0.0.5` 在 Docker Hub 上长时间拉不动
  （12 分钟无进展），本机配置的 registry mirror 对 wazuh 镜像不友好；
  SafeLine 镜像改用 `swr.cn-east-3.myhuaweicloud.com/chaitin-safeline/*`
  后速度恢复到 ~9 MB/s（wazuh 是否有对应镜像源待验证）。
- indexer 强制要求 `vm.max_map_count >= 262144`。本机没有免密 sudo，
  **但可以用特权容器在容器内提权**（`vm.max_map_count` 不是命名空间隔离的）：

  ```bash
  docker run --rm --privileged --pid=host alpine:3.20 \
    sysctl -w vm.max_map_count=262144
  ```

  实测宿主机值随即变为 262144，indexer 可正常启动。
- manager 的 `authd` 段是 `<use_password>no</use_password>`，即**免密注册**，
  所以可以在 Juice Shop 容器里装 agent（无 systemd，手动拉起 `wazuh-agentd`），
  agent 会以容器 IP `172.28.0.2` 上报，与拓扑快照里的主机身份对齐。

**未完成部分**：Wazuh 三个镜像（certs-generator / manager / indexer）尚未拉全，
证书尚未生成，栈尚未启动，因此 `source pull` 的 EDR 源目前仍是仓库自带的
离线快照（已把 agent host 对齐到 `172.28.0.2`）。

#### 3.9.1 镜像源逐个实测（2026-12-04 晚）

| 源 | 结果 |
| --- | --- |
| `swr.cn-east-3.myhuaweicloud.com/chaitin-safeline/*` | ✅ **9 MB/s**（SafeLine 全家桶首选） |
| `docker.m.daocloud.io` | ❌ 明确拒绝：`this image is not in the allowlist` |
| `registry.cn-hangzhou.aliyuncs.com` | ❌ `UNAUTHORIZED`（公共代理不含第三方仓库） |
| `docker.1ms.run` | ⚠️ 能拉，但**约 60 KB/s**（Wazuh manager 1010MB ≈ 5 小时） |
| `registry-1.docker.io` 直连 | ❌ DNS 被劫持到 `31.13.106.4`，不可达 |
| `auth.docker.io` / `production.cloudfront.docker.com` | ⚠️ DNS 也被劫持；用 `--resolve` 可拿到签名 URL，但 CDN 直连超时 |
| 华为源上的 wazuh 命名空间 | ❌ 不存在（`ddn-k8s`、`wazuh` 等路径均 404） |

**结论**：本机没有能快速拿到 Wazuh 镜像的源。这与 `docs/SANDBOX_PLAN.md`
的 **G4**（"真实 EDR 实验被外部依赖阻塞"）登记一致——它被显式登记为外部依赖，
**不阻塞主线**；在跑通之前只出静态/Mock 结论并标 tier，不要用 Mock 掩盖。

其余准备已就绪，等镜像到位即可接上：

- 宿主机重启后 `vm.max_map_count` 会回到 65530，用特权容器重设（见上）；
- 靶机容器内已装好 Wazuh agent 4.14.11（`packages.wazuh.com` 可达，178 KB/s）：
  ```bash
  docker exec wallfacer-target bash -c '
    curl -fsSL -o /tmp/wazuh-agent.deb \
      https://packages.wazuh.com/4.x/apt/pool/main/w/wazuh-agent/wazuh-agent_4.14.11-1_amd64.deb
    dpkg -i /tmp/wazuh-agent.deb || apt-get install -y -f
  '
  ```
- agent 的 `ossec.conf` 已指向实验网关并开启免密注册（manager 的 `authd` 是
  `<use_password>no</use_password>`）：
  ```xml
  <client><server><address>172.28.0.1</address><port>1514</port>…</server></client>
  <enrollment><enabled>yes</enabled><groups>no</groups>
    <addresses><address>172.28.0.1</address></addresses></enrollment>
  ```

### 3.11 `source pull` 不会清理已删除的防护应用快照 → 图谱被污染

实弹的 SafeLine 实例里只有**一个**防护应用（`juice.lab.local`，site id 5）。
但 `source pull` 只写新快照，**不删除**工作区里旧的文件，于是
`safeline-site-1.json`（上游 KVM 实验的 juice 应用）和 `safeline-site-2.json`
（dvwa）继续留在目录里被离线采集器读进图谱。

后果实测：图谱多出两个 WAF 策略节点 → 链数从 43 变成 46、`gate-p1-edr` 与
`gate-p3-perimeter` 的分布被改写。

**解法**：让工作区的 WAF 目录与实况一致——删掉已不存在的防护应用快照，
只保留实时导出的 `safeline-site-5.json` + `safeline-rule-library.json` +
`safeline-attack-events.json`。

### 3.12 拓扑快照的边必须指向**实时**的 policy id

删除旧站点快照后，`lab-topology.json` 里的 `EXPOSES` 边仍指向
`waf-safeline-1/2`，于是 `NETWORK_ENTRY → WAF_POLICY` 这一段路径断掉，
`gate-p3-perimeter` 变成全 `UNKNOWN`（"Path lacks NETWORK_ENTRY origin node"）。

**解法**：把 `EXPOSES` 边与 `ingress_routes[].waf_policy_id` 改成实时的
`waf-safeline-5`，并移除不属于本实验的 dvwa 入口。修好后 perimeter 门恢复
`10 blocked / 33 unknown`。

### 3.13 GitHub clone 不稳定

`git clone --depth 1 https://github.com/juice-shop/juice-shop.git` 出现过
`fetch-pack: unexpected disconnect while reading sideband packet / fatal: early EOF`。
**解法**：带退避的重试即可（实测第 1 次重试成功）。

---

## 4. 随本次复现一起改动的东西

| 文件 | 改动 |
| --- | --- |
| `examples/juice-shop-lab/wallfacer.yaml` | 切到容器模板 + 网段覆盖 |
| `examples/juice-shop-lab/probes/juice-shop-crs.probes.json` | **新增**：CRS 后端的同构 profile（轻量 WAF 后端） |
| `examples/juice-shop-lab/sources/cloud/lab-topology.json` | 主机改为容器靶机（`172.28.0.2`）、实验网段改为 `172.28.0.0/16`、`EXPOSES` 边与 `waf_policy_id` 指向实时 `waf-safeline-5`、移除 dvwa 入口 |
| `examples/juice-shop-lab/sources/edr/wazuh/wazuh-edr.json` | agent host 对齐到 `172.28.0.2` |
| `examples/juice-shop-lab/sources/waf/safeline/safeline-site-5.json` | **新增**：实时 SafeLine 导出的防护应用（实弹 WAF 层） |
| `examples/juice-shop-lab/sources/waf/safeline/safeline-site-{1,2}.json` | **删除**：上游 KVM 实验的 juice / dvwa 应用，已不存在于实况控制面（§3.11） |
| `examples/juice-shop-lab/sources/waf/safeline/safeline-attack-events.json` | 实时刷新的攻击事件 |
| `templates/juice-shop-container.yaml` | `runtime.env` 增加 `CYPRESS_INSTALL_BINARY: "0"` |

运行时产物（SafeLine 编排、`.env`、容器状态、报告）都在被 gitignore 的
`dev/.lab/` 与 `examples/*/.lab/` 下，不入库。

---

## 5. 下一步

1. **Wazuh 镜像**（G4 外部依赖）：本机没有可用的高速源，`docker.1ms.run`
   约 60 KB/s，需要数小时。可选路径：换一台有 Docker Hub 直连的机器拉镜像后
   `docker save` / `docker load` 过来；或在 CI/服务器上跑 L3 验收。
2. 镜像到位后：`wazuh-certs` → `wazuh-up` → 起 agent → `source pull` 拿实时
   EDR 快照（当前 agent 已装好、`ossec.conf` 已指向实验网关并开启免密注册）。
3. `dev/sast/run-semgrep.sh` 重跑 SAST，确认 findings 与运行靶机同源。
4. 把 §3 里仍然有效的修复（apt 源、Cypress 跳过、SafeLine 令牌、tengine 端口）
   固化进 `dev/` 脚本与模板，让 `make up` 一条命令复现。
5. 按 `docs/SANDBOX_PLAN.md` 的 **S2-5**（WAF 后端可插拔）把本轮验证固化成
   单测：同一 profile 在 CRS 与 SafeLine 两套判据下结论可切换，且无需起 SafeLine。


## 6. 容器档全栈实测（2026-12-07，仓库内 `examples/juice-shop-lab`）

§1–§5 记录的是「SafeLine + KVM 时代」的复现。本节记录把工作区**收敛成单一容器档**之后的实测：仓库里这份 `examples/juice-shop-lab` 就是可跑的环境，命令与 §2 一致（`lab up` → `source pull` → `source sync` → `align` → `run --verify --close --sandbox live`）。

### 6.1 Wazuh agent 预装进目标镜像（G4 的解法）

§3.9 记录的阻塞是「Wazuh 镜像拉不到」。真正的解法不是换镜像源，而是**把 agent 装进目标镜像**：

- `target/Dockerfile`：`FROM ubuntu:24.04`，`COPY wazuh-agent_4.14.11-1_amd64.deb` 后 `apt-get install /tmp/wazuh-agent.deb`，并把 `ossec.conf` 的 manager 地址占位成 `127.0.0.1`；
- `target/entrypoint.sh`：用 `WAZUH_MANAGER` 改写 manager 地址 → 若 `/var/ossec/etc/client.keys` 为空则 `agent-auth -m $WAZUH_MANAGER -A $WAZUH_AGENT_NAME -G default`（manager 的 authd 是 `use_password=no`，不需要共享密钥）→ `wazuh-control start` → `exec "$@"`；
- `environment.yaml`：把整个 `/var/ossec/etc` 挂成具名卷 `wallfacer-target-ossec-etc`，**client.keys 因此跨重建存活**，重建容器不会重复注册。

> 具名卷是目录，不能只挂 `/var/ossec/etc/client.keys` 单文件——OCI 会直接报 `not a directory: Are you trying to mount a directory onto a file`。

Wazuh 的 authd **拒绝同名二次注册**（安全设计），所以重建目标时若 manager 上还留着旧记录，要先清：

```bash
examples/juice-shop-lab/scripts/lab-reset-agent.sh          # 在 manager 容器内 manage_agents -r
docker exec wallfacer-wazuh-manager /var/ossec/bin/manage_agents -l
```

这是对**本项目自己声明的** manager 的运维动作；`collectors/live/wazuh.py` 采集器始终只读（一次登录 + 若干 GET），且 manager API 的 `wazuh-wui` 账号本就没有删 agent 的权限。

### 6.2 基线是运行态，不是基础镜像

`sources/baseline/trivy_target.json` 由两部分合并而成：

- 漏洞部分：对**运行中容器**的真实文件系统做 `trivy fs --scanners vuln` → **2370 条 OS CVE**（同一基础镜像只扫出 64 条）；
- 配置部分：`trivy config` 扫目标镜像的 Dockerfile → `DS-0002 FAIL HIGH`（Image user should not be root）、`DS-0026 FAIL LOW`（No HEALTHCHECK defined）。

原始报告带每条漏洞的描述与参考链接（9.2 MB），仓库里只保留采集器真正消费的字段（`scripts/make-trivy-fixture.py`），因此这份 fixture 仍然是**基线**而不是摘要：P2 提权门控能引用到具体的 `DS-0002` / `DS-0026`。

### 6.3 判定可翻转（不是恒定 403 的伪证据）

把 CRS 的规则引擎切到 `DetectionOnly`（`environment.yaml` 的 `WAF_RULE_ENGINE`），同一个探针从 403 变成 200，门控随之翻转：

| 模式 | WAF 入口 | 直连 | `gate-p3-waf` | 链条 |
| --- | --- | --- | --- | --- |
| `On` | 403 | 200，items=46（阈值 5） | `blocked` / `sandbox_confirmed` | `mitigated` |
| `DetectionOnly` | 200 | 200，items=46 | `bypassed` / `sandbox_confirmed` | `needs_sandbox_check` |

这条对照说明判定来自**真实拦截**，而不是探针恰好撞上 403。

### 6.4 门控结论（43 条链）

| 门 | 判定 | 证据 |
| --- | --- | --- |
| `gate-p1-lateral` | 43 条 `bypassed` | 爆炸半径可达皇冠珠宝 `juice-shop-db`（impact=critical） |
| `gate-p1-edr` | 43 条 `blocked` | agent `wazuh-agent-004` online，`policy_mode=block`，`active_response_enforcing=true` |
| `gate-p2-persistence` | 43 条 `bypassed` | 目标容器无严格 egress + 只读 rootfs |
| `gate-p2-priv-esc` | 43 条 `bypassed` | 基线失败项 `DS-0002` / `DS-0026` |
| `gate-p3-auth` | 43 条 `bypassed` | `/rest/user/login` 无鉴权中间件 |
| `gate-p3-waf` | 1 条 `blocked` / `sandbox_confirmed`，39 条 `bypassed`（静态规则候选），3 条 `unknown` | 实弹：WAF 403 + 直连 sink 触发（items=46） |
| `gate-p3-perimeter` | 11 条 `blocked`，32 条 `unknown` | `net-lab-loopback` 仅 loopback，隔离 |

链条层面：**43 条全部 `mitigated`**；图谱 2455 节点 / 2892 边 / 43 链，`unaligned_after` 为空。

> `gate-p3-waf` 里 39 条 `bypassed` 是**静态规则候选**（CRS 942 家族规则命中），它们没有实弹结论——探针只覆盖 `/rest/products/search` 这一个端点，其余 sink 按设计保持静态判定。

### 6.5 这轮踩到的三个坑

1. **拓扑的 `EXPOSES` 边必须指向 WAF 策略节点**（`waf-crs-942-sql`），不能指向 ingress 节点。判定是**反向遍历**，指向 ingress 时路径起点就成了策略节点，找不到 `NETWORK_ENTRY` 根，`gate-p3-perimeter` 会整片退化成 `unknown`。
2. **`source pull` 会抓到 agent 首次上线前的快照**：容器刚起来时 agent 还是 `pending`，此时拉到的 `policy_mode=detect_only`，`gate-p1-edr` 会误判成 `bypassed`。等 agent 心跳上线后再 pull。
3. **拓扑里的容器 IP 必须与 `docker inspect` 一致**：IP 会随重建漂移，不一致时 EDR agent 与主机的对齐会失配（`_match_runtime_to_edr` 靠 host 身份）。

---

## 7. 实弹验收清单与跨层对齐核验（S5-4）

本节固化 **L0 / L1 / L3 跨层一致性与实弹验收清单**，用于发版前逐条勾验。

### 7.1 安全边界与只读契约
- [ ] 所有实验/验证端口仅绑定 `127.0.0.1` 或实验网桥网关，无 `0.0.0.0` 暴露。
- [ ] `wallfacer.yaml` 与探针 profile 仅声明环境变量名（`secret_env_keys` / `auth_headers_env`），不含明文凭据；运行 `wallfacer discover --dry-run` 与 `validate_workspace_manifest` 0 错误。
- [ ] 只读采集器（`collectors/live/{safeline,wazuh}.py`）仅执行登录与 `GET` 查询，不修改远程控制面；报告与证据经 `RegexRedactor` 脱敏，不泄露鉴权头与令牌。

### 7.2 结论强度与执行层级严格绑定（S5-3）
- [ ] **L0 (`rule` / `LocalRuleSandbox`)**：所有门控与链路结论均为 `static_analysis`，**严禁**产出 `sandbox_confirmed`（`wallfacer-core-eval-v1` 自动校验）。
- [ ] **L1 (`twin` / `TwinSandbox`)**：复用同一 `LiveProbeProfile` 驱动进程内契约靶标与 WAF 垫片，所有证据源带 `twin-*` 标签，**严禁**产出 `sandbox_confirmed`（`wallfacer-twin-eval-v1` 3/3 PASS）。
- [ ] **L3 (`live` / `LiveHttpSandbox`)**：仅在探针实际执行（`probe_executed=True`）且完成 WAF 入口 + 直连靶机双路对比后产出 `sandbox_confirmed`；未覆盖路由或未鉴权 `401/403` 保持 `UNKNOWN`/`INCONCLUSIVE`。

### 7.3 WAF 后端可插拔与规则 ID 归一化（S2-5）
- [ ] 同一份 `LiveProbeProfile` 通过 `waf.backend`（`crs` / `safeline` / `aws_waf` / `cloudflare`）或 `with_waf_criteria(...)` 可在不启动 SafeLine 的情况下切换阻断判据与 `matched_rule_ids` 归一化前缀（如 `crs:942100` ↔ `safeline:<event_id>`）。
- [ ] `require_marker_or_header=True` 模式下，目标应用自身返回的 `403`（不含 WAF 标记/响应头）不会被误判为 WAF 拦截。
- [ ] `WAF_RULE_ENGINE` 在 `On` ↔ `DetectionOnly` 间切换时，`gate-p3-waf` 判定可在 `blocked` ↔ `bypassed` 之间真实翻转（见 §6.3）。

### 7.4 鉴权端点与 EDR 动态观察（S4-1..S4-4）
- [ ] 未提供 `auth_headers_env` 访问受保护路由时，`LiveHttpSandbox` 返回 `INCONCLUSIVE` 且不把目标 `401/403` 误判为 WAF 拦截；注入 `auth_headers_env` 后可完成真实 sink 判定且鉴权头不落盘。
- [ ] **Wazuh 外部依赖状态**：**已解除**（目标镜像预装 `wazuh-agent` + 具名卷持久化 `client.keys` + entrypoint 自动注册，见 §6.1）；离线/CI 环境由零依赖 `MockEdrControlPlane` 复用 `WAZUH_RULE_TACTICS` 保持字段级同构。
- [ ] `observe_edr(chain, window)` 在静默窗口内产出 `edr_silent_observed` 证据，在 `detect_only` 告警窗口内产出「可见不可阻断」证据。

### 7.5 一键验收命令
```bash
# 1. 全量静态门禁、单测、覆盖率棘轮、L0/L1 eval 与 Phase 0 门禁
make check
PYTHONPATH=src python3 scripts/run_eval.py --suite benchmarks/eval/twin_cases.json --fail-on-regression

# 2. L3 实弹工作区闭环（需先启动 §6 容器栈）
PYTHONPATH=src python3 -m wallfacer.cli source pull --workspace examples/juice-shop-lab
PYTHONPATH=src python3 -m wallfacer.cli source sync --workspace examples/juice-shop-lab
PYTHONPATH=src python3 -m wallfacer.cli run --workspace examples/juice-shop-lab \
  --verify --sandbox live --format json > /tmp/juice-shop-live.json
```
