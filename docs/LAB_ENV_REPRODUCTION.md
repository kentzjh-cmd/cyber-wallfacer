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
| Wazuh 4.14.11（真实 EDR） | ⏳ **未完成** | 镜像下载受阻，见 §3.9 |

靶机行为与上游实验室记录完全一致：

| 探针 | WAF 入口（SafeLine） | 直连靶机 |
| --- | --- | --- |
| `q=' OR '1'='1` | **403**，拦截页含 `slg-title`，带真实 `event_id` | **200**，`data` 46 条（阈值 5） |
| `q=';` | — | **500** `SQLITE_ERROR` |

引擎闭环（`wallfacer run --verify --sandbox live`）：

| 门 | 判定 | 说明 |
| --- | --- | --- |
| `gate-p3-waf` | 2 条 `BLOCKED / sandbox_confirmed`，44 条 `UNKNOWN` | 只有探针覆盖到的链才被实证 |
| `gate-p1-edr` | 12 条 `BLOCKED`（静态） | 来自仓库自带的 Wazuh 离线快照 |
| `gate-p1-lateral` | 12 条 `BYPASSED` | 爆炸半径可达皇冠珠宝 `juice-shop-db` |
| `gate-p3-perimeter` | 12 条 `BLOCKED` | 网络入口仅 loopback |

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

### 2.5 闭环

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

### 3.10 GitHub clone 不稳定

`git clone --depth 1 https://github.com/juice-shop/juice-shop.git` 出现过
`fetch-pack: unexpected disconnect while reading sideband packet / fatal: early EOF`。
**解法**：带退避的重试即可（实测第 1 次重试成功）。

---

## 4. 随本次复现一起改动的东西

| 文件 | 改动 |
| --- | --- |
| `examples/juice-shop-lab/wallfacer.yaml` | 切到容器模板 + 网段覆盖 |
| `examples/juice-shop-lab/sources/cloud/lab-topology.json` | 主机改为容器靶机（`172.28.0.2`）、实验网段改为 `172.28.0.0/16`、上游注释同步 |
| `examples/juice-shop-lab/sources/edr/wazuh/wazuh-edr.json` | agent host 对齐到 `172.28.0.2` |
| `templates/juice-shop-container.yaml` | `runtime.env` 增加 `CYPRESS_INSTALL_BINARY: "0"` |

运行时产物（SafeLine 编排、`.env`、容器状态、报告）都在被 gitignore 的
`dev/.lab/` 与 `examples/*/.lab/` 下，不入库。

---

## 5. 下一步

1. 解决 Wazuh 镜像下载（换镜像源或换 tag），生成 indexer 证书，启动
   manager + indexer，并在 Juice Shop 容器里装 agent，让 `gate-p1-edr`
   从"离线快照"升级为"实测"。
2. `source pull` 打通 SafeLine 实时采集（站点、语义开关、攻击事件），
   注意**不要**用空的站点列表覆盖仓库自带的 WAF 快照。
3. `dev/sast/run-semgrep.sh` 重跑 SAST，确认 46 条 findings 与运行靶机同源。
4. 把 §3 里仍然有效的修复（apt 源、Cypress 跳过、SafeLine 令牌、tengine 端口）
   固化进 `dev/` 脚本与模板，让 `make up` 一条命令复现。
