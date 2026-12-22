# Gogs 靶场（一个未经改动的真实上游版本的验证）

本工作区把一个 **真实上游产品** 引入 Wallfacer 靶场：
[Gogs](https://github.com/gogs/gogs) `v0.14.4`，即自托管的 Git 服务。

它与另外三个靶场的不同之处：

| 属性 | 本靶场 |
| --- | --- |
| 被测负载 | Gogs `v0.14.4` 的 **官方发布二进制**，安装在纯净的 Ubuntu 24.04 底座上，安装形态与上游的服务器部署指南完全一致 |
| 应用代码 | **从未被修改。** 没有补丁、没有插桩、没有注入端点；发布包归档固定为上游 `sha256`，运行中的二进制由回归脚本做哈希校验 |
| EDR | Wazuh agent **内置于目标镜像**，因此负载自带 EDR 覆盖 |
| WAF | 目标前方架设实时运行的 OWASP CRS（ModSecurity）代理，规则快照只读导出自运行中的容器 |
| 用途 | 在一个**我们没有编写、以自己的方式部署、且不允许打补丁**的真实产品上，对平台本身做**阶段性回归** |

本靶场回答的问题是：*当我们不能改动被测产品时，白盒闭环是否依然成立？*

## 拓扑（所有监听只绑定 127.0.0.1 或 docker 网桥）

| 组件 | 地址 | 说明 |
| --- | --- | --- |
| WAF 入口 | `http://127.0.0.1:8082`（Host：`gogs.lab.local`） | OWASP CRS 4.31.0（ModSecurity）反向代理 |
| 直连目标 | `http://127.0.0.1:18082` | 容器内的 Gogs 发布版，容器内端口 3000 |
| Git over SSH | `127.0.0.1:18022` | 该发布版内置的 SSH 服务器，容器内端口 2222 |
| EDR | `https://127.0.0.1:55000` | Wazuh manager，agent `wallfacer-gogs.lab.local` |
| EDR 运行时告警库 | `https://127.0.0.1:9200` | Wazuh Indexer（只读 `_search`） |
| 图 | `bolt://127.0.0.1:7688` | Neo4j 5.26.2 |

```
lab-shared (172.21.0.0/16)
  ├── wallfacer-waf-gogs   127.0.0.1:8082  ->  172.21.0.1:18082
  └── wallfacer-gogs       127.0.0.1:18082 ->  :3000 (Gogs v0.14.4 release)
                           127.0.0.1:18022 ->  :2222 (built-in SSH server)
```

## 目标

| 属性 | 取值 |
| --- | --- |
| 项目 | [gogs/gogs](https://github.com/gogs/gogs) `v0.14.4`（构建 commit `ee8f68306c6b8631fb9c3bb9753331affb8b8af4`） |
| 制品 | `https://dl.gogs.io/0.14.4/gogs_v0.14.4_linux_amd64.tar.gz`，归档 `sha256 9ee864cb...b258d0`（上游校验文件），二进制 `sha256 0eab3a38...901b` |
| 运行时 | 纯净 Ubuntu 24.04 底座上的 `gogs web`，SQLite 数据库，工作目录 `/data/gogs` |
| 部署形态 | 服务器式：发布二进制 + 渲染出的 `app.ini` + 工作目录使用命名卷 |
| EDR | `wazuh-agent 4.14.11` 内置于镜像，首次启动时向实验室 manager 注册 |
| 路由器 | Macaron（`gopkg.in/macaron.v1`）——Go 提取器并未原生建模的路由器家族 |

## 五层

| 层 | 来源 | 产物 |
| --- | --- | --- |
| code | `sources/code/semgrep.sarif.json` | 255 条发现（semgrep `p/default` + `p/security-audit` + `p/golang` + `dev/sast/lab.rules.yaml`） |
| waf | `sources/waf/crs/` + `sources/waf/modsecurity.conf` | 从**运行中**代理只读导出的 OWASP CRS 4.31.0 规则 |
| edr | `sources/edr/wazuh/wazuh-edr.json` | 只读的 Wazuh manager 快照，用 `wallfacer source pull` 刷新 |
| host | `sources/baseline/trivy_target.json` | 对运行中容器做的运行时 Trivy fs 扫描（91 个 CVE） |
| cloud | `sources/cloud/lab-topology.json` | 网络入口 / ingress / 容器 / 主机 / crown jewels |

## 复现

```bash
# 1) 密钥（明文只写入 .env.local，0600，绝不入库）
examples/gogs-lab/scripts/make-lab-secrets.sh

# 2) 构建目标镜像（Ubuntu 底座 + 官方发布包 + 内置 agent）
docker build -t wallfacer-gogs-target:0.14.4 -f examples/gogs-lab/target/Dockerfile examples/gogs-lab

# 3) 启动 WAF 入口与目标
examples/gogs-lab/scripts/up.sh

# 4) 采集五层并对齐进图
PYTHONPATH=src python3 -m wallfacer.cli source pull --workspace examples/gogs-lab --source src-edr
PYTHONPATH=src python3 -m wallfacer.cli source sync --workspace examples/gogs-lab --store neo4j
PYTHONPATH=src python3 -m wallfacer.cli align   --workspace examples/gogs-lab --store neo4j

# 5) 推演、实弹验证与闭环
PYTHONPATH=src python3 -m wallfacer.cli deduce --workspace examples/gogs-lab --store neo4j
PYTHONPATH=src python3 -m wallfacer.cli verify --workspace examples/gogs-lab --store neo4j \
    --chain 'gogs-lab:sink:ba56c361a797c980:xss:1'
PYTHONPATH=src python3 -m wallfacer.cli close  --workspace examples/gogs-lab --store neo4j \
    --chain 'gogs-lab:sink:ba56c361a797c980:xss:1'

# 6) 阶段性回归脚本（硬性不变量 + 已知缺陷标记）
examples/gogs-lab/scripts/run-zero-probe-regression.sh
```

## 探针

探针契约（`probes/gogs-crs.probes.json`）只使用**未经改动**的该发布版本已开放的路由。
每个探针都会同时对 WAF 入口与直连目标回放，因此引擎可以区分「被拦截的请求」
与「到达了应用的请求」。

| 探针 | 路由 | sink 判定 | 实测 |
| --- | --- | --- | --- |
| `gogs-home-root-query` | `GET /` | 参数被原样回显 | WAF `403`，直连 `200`（未回显） |
| `gogs-markdown-api-script-tag` | `POST /api/v1/markdown` | 渲染结果包含 script 元素 | WAF `403`，直连 `200`（已净化） |
| `gogs-markdown-api-img-onerror` | `POST /api/v1/markdown` | 渲染结果包含事件处理属性 | WAF `403`，直连 `200`（已净化） |

每个探针都带有 **benign control**，因此 sink 未命中是应用自身的属性，
而不是连通性假象。

## 密钥处理

- `wallfacer.yaml` 只声明变量名：`${GOGS_ADMIN_USER}`、`${GOGS_ADMIN_PASSWORD}` 等，绝不写入凭据；
- 目标的管理员口令由脚本生成进 `.env.local`（`0600`，已被 git 忽略）；
- Wazuh API 与 indexer 凭据同样留在 `.env.local`，manifest 只记录只读端点；
- 该发布版的服务器密钥在容器首次启动时生成，保存在工作目录卷中。

## 目录

```
examples/gogs-lab/
├── wallfacer.yaml                     # 五层来源 / 部署绑定 / 验证选项
├── target/Dockerfile                  # Ubuntu 底座 + 官方发布包（固定 sha256）+ 内置 Wazuh agent
├── target/entrypoint.sh               # 注册、渲染配置、启动该发布版
├── target/app.ini.template            # 该发布版的部署配置
├── compose/gogs-target.compose.yml    # 目标容器
├── compose/crs-proxy.compose.yml      # WAF 入口
├── probes/gogs-crs.probes.json        # 本靶场的实弹探针契约
├── scripts/                           # 启停、密钥、基线、WAF 快照、回归脚本
└── sources/{code,waf,edr,baseline,cloud}/
```

本靶场的实测结果归档在
[docs/GOGS_LAB_REPORT.md](../../GOGS_LAB_REPORT.md)。
