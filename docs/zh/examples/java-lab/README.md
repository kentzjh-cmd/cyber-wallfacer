# Java 靶场（真实企业级 Java 应用部署在腾讯云远程节点上）

本工作区为 Wallfacer 靶场补齐了 **Java 维度**。现有靶场覆盖 Node.js 目标（Juice Shop）、
Python 目标（SearXNG）以及 Go 目标（`usememos/memos` 云上试点）。本靶场覆盖
**Java / Spring Boot**，使用的是真实上游产品，部署在**第二个腾讯云靶场节点**上，
拓扑与「115」试点保持一致：

| 组件 | 地址 | 说明 |
| --- | --- | --- |
| WAF 入口 | `https://127.0.0.1:15085` | Nginx + ModSecurity（OWASP CRS 3.3.8），TLS，按 IP 白名单放行 |
| 直连目标 | `http://127.0.0.1:18095` | 靶场节点上 `127.0.0.1:18080` 的 RuoYi-Vue v3.9.3 |
| 内网 canary | `http://127.0.0.1:19999` | 仅监听回环地址的 canary |
| EDR | `https://127.0.0.1:55000` | Wazuh manager，agent `wazuh-agent-007`（靶场节点） |
| EDR 运行时告警库 | `https://127.0.0.1:9200` | Wazuh Indexer（只读 `_search`） |
| 图谱 | `bolt://127.0.0.1:7688` | Neo4j 5.26.2 |

两个回环端口都是到靶场节点的 **SSH 端口转发**
（`examples/java-lab/scripts/make-tunnel.sh`）；目标本身在节点上绑定 `127.0.0.1`，
从不对公网暴露，因此 WAF 入口是进入该应用的唯一公网路径。

## 目标应用

| 属性 | 值 |
| --- | --- |
| 项目 | [yangzongzhuan/RuoYi-Vue](https://github.com/yangzongzhuan/RuoYi-Vue) `v3.9.3` |
| 技术栈 | Spring Boot 4.1.2、MyBatis、springdoc、Druid 控制台、Quartz、MySQL 8.4、Redis 8 |
| 运行方式 | 原生 systemd 服务（`wallfacer-java-ruoyi.service`），监听 `127.0.0.1:18080` |
| 构建 | 在 `repos/ruoyi-vue` 中执行 `mvn -DskipTests clean package`（JDK 17、Maven 3.9） |
| 登录 | `POST /login` 返回 JWT（`{"code":200,"token":"..."}`） |

## 五层数据源

| 层 | 来源 | 产物 |
| --- | --- | --- |
| code | `sources/code/semgrep.sarif.json` | Semgrep `p/default` + `p/java` + `p/security-audit` 扫描目标源码 |
| waf | `sources/waf/crs/` | 从运行中的靶场节点只读导出的 ModSecurity 配置与 CRS 规则文件 |
| host | `sources/baseline/trivy_target.json` | 目标源码树的 Trivy SCA（Maven 依赖 CVE，`lang-pkgs / pom`） |
| cloud | `sources/cloud/perimeter.json` | 靶场节点的外围拓扑（公网 WAF 入口、回环目标、皇冠珠宝） |
| edr | `sources/edr/wazuh/wazuh-edr.json` | 只读的 Wazuh manager 快照，用 `wallfacer source pull` 刷新 |

## 复现步骤

```bash
# 1) 密钥（明文只写入 .env.local，权限 0600，永不提交）
#    RUOYI_DB_PASSWORD、REDIS_PASSWORD、RUOYI_ADMIN_PASSWORD、RUOYI_DRUID_*、
#    WAZUH_API_PASSWORD、WAZUH_INDEXER_*、NEO4J_*

# 2) 初始化靶场节点（基础包、目标、数据库、缓存、WAF、agent）
examples/java-lab/scripts/setup-range-node.sh

# 3) 保持隧道存活（WAF 入口、直连目标、EDR 反向通道）
examples/java-lab/scripts/make-tunnel.sh

# 4) 五层采集 + 图谱同步 + 推导
PYTHONPATH=src python3 -m wallfacer.cli source sync --workspace examples/java-lab --store neo4j
PYTHONPATH=src python3 -m wallfacer.cli align   --workspace examples/java-lab --store neo4j
PYTHONPATH=src python3 -m wallfacer.cli deduce  --workspace examples/java-lab --store neo4j

# 5) 对靶场进行实弹验证并闭环
PYTHONPATH=src python3 -m wallfacer.cli verify --workspace examples/java-lab --store neo4j
PYTHONPATH=src python3 -m wallfacer.cli close  --workspace examples/java-lab --store neo4j

# 6) 刷新已入库的快照
examples/java-lab/scripts/export-waf-snapshot.sh
examples/java-lab/scripts/make-baseline.sh
PYTHONPATH=src python3 -m wallfacer.cli source pull --workspace examples/java-lab --source src-edr
```

本靶场的实测结论归档在
[docs/JAVA_LAB_REPORT.md](../../JAVA_LAB_REPORT.md)。

## 密钥处理

- `wallfacer.yaml` 只声明变量名：`${RUOYI_DRUID_USER}`、`${RUOYI_ADMIN_PASSWORD}` 等，
  绝不写入凭据本身；
- 数据库与 Redis 密码保存在靶场节点上权限为 0600 的环境文件
  `/opt/wallfacer-java/ruoyi.env` 中，从不进入 argv；
- `.env.local` 已被 git 忽略（`.gitignore` 覆盖 `.env.*`），保存采集器与沙箱在运行期解析的明文值；
- Wazuh manager 与 indexer 凭据同样只放在 `.env.local`，manifest 仅记录只读端点地址。

## 目录结构

```
examples/java-lab/
├── wallfacer.yaml                     # 五层数据源 / 部署绑定 / 验证选项
├── probes/java-lab.probes.json        # 靶场的实弹探针契约
├── scripts/setup-range-node.sh        # 靶场节点幂等初始化
├── scripts/make-tunnel.sh             # 靶场的 SSH 正向 / 反向隧道
├── scripts/export-waf-snapshot.sh     # WAF 快照只读导出
├── scripts/make-baseline.sh           # 目标 Trivy SCA 基线
├── scripts/canary.py                  # 仅回环可达的 canary 服务
└── sources/{code,waf,baseline,cloud,edr}/
```
