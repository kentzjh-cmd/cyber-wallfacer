# Juice Shop Lab (container target + CRS WAF + Wazuh EDR + Neo4j)

这是 Cyber Wallfacer 的**实弹验证工作区**：一个真实可运行的靶场，用来把「代码 → WAF → 基线 → 云拓扑 → EDR」五层来源喂进图谱，再由 Wallbreaker 做 Kill Chain 反向推演并用实弹请求闭环。

它属于 [docs/SANDBOX_PLAN.md](../../../docs/SANDBOX_PLAN.md) 分层里的 **L2 compose 预演档 + L3 实弹要素**：

- **L2 预演部分**（可复现、无 SafeLine 依赖）：CRS WAF 代理 + Juice Shop 目标容器，两个容器就能跑完整条链路。
- **L3 实弹部分**（可选）：Wazuh manager/indexer 与 Neo4j 是完整栈，**由项目自己的 builder 纳管**，不进入 CI。

## 五层来源

| 来源 | 层 | 采集方式 | 落盘位置 |
| --- | --- | --- | --- |
| `src-code` | code | 离线快照（semgrep SARIF，46 findings，含 `routes/search.ts:23` 的 SQLi sink） | `sources/code/semgrep.sarif.json` |
| `src-waf` | waf | 离线快照（从运行中的 CRS 容器导出的真实 `SecRule` 文本） | `sources/waf/crs/crs-942-sql.rules.conf` |
| `src-baseline` | host | 离线快照（trivy：运行态文件系统漏洞 + 镜像 Dockerfile misconfig） | `sources/baseline/trivy_target.json` |
| `src-cloud` | cloud | 离线快照（容器档拓扑：入口、容器、主机、皇冠珠宝与边） | `sources/cloud/lab-topology.json` |
| `src-edr` | edr | **在线只读**（Wazuh API，agent 状态 / 策略模式 / tactics 覆盖） | `sources/edr/wazuh/wazuh-edr.json` |

## WAF 后端的两档

| profile | 后端 | 何时用 |
| --- | --- | --- |
| `probes/juice-shop-crs.probes.json` | OWASP CRS（ModSecurity）代理 `127.0.0.1:8080` | **本工作区的默认档**，无需 SafeLine |
| `probes/juice-shop.probes.json` | SafeLine CE tengine `127.0.0.1:8080` | L3 实弹档案，需要真的部署了 SafeLine |

两份 profile **同载荷、同 sink 判据、同 verdict 语义**，只有 `waf.base_url` 与 `block_markers` 不同——这正是 `SANDBOX_PLAN` 的 S2-5 / G2 要求的「判据由 profile 声明」。SafeLine 控制面的实况快照在 `archive/safeline-live/`，**不参与采集**（否则会像陈旧防护应用快照那样污染图谱）。

## 复现

```bash
cd cyber-wallfacer && export PYTHONPATH=src

# 0. 凭据：只写变量名，明文只进 .env.local（0600）
cp examples/juice-shop-lab/.env.example examples/juice-shop-lab/.env.local
chmod 600 examples/juice-shop-lab/.env.local

# 1. 靶机镜像（Wazuh agent 预装进镜像，见 target/Dockerfile）
cd examples/juice-shop-lab/target
curl -fsSL -o wazuh-agent_4.14.11-1_amd64.deb \
  https://packages.wazuh.com/4.x/apt/pool/main/w/wazuh-agent/wazuh-agent_4.14.11-1_amd64.deb
docker build -t wallfacer-target-agent:4.14.11 .
cd -

# 2. Wazuh indexer 证书（全新 clone 必须先跑一次）
#    证书不入库（.pem/.key 是秘密文件），compose 却绑定挂载它们，
#    所以没有这一步，Wazuh 栈起不来。
examples/juice-shop-lab/scripts/lab-wazuh-certs.sh

# 3. 起环境：Neo4j + Wazuh + CRS WAF + Juice Shop 目标
python3 -m wallfacer.cli lab up     --workspace examples/juice-shop-lab
python3 -m wallfacer.cli lab status --workspace examples/juice-shop-lab

# 4. 采集 → 图谱 → 跨层对齐 → 演绎 → 实弹验证 → 闭环
python3 -m wallfacer.cli source pull --workspace examples/juice-shop-lab
python3 -m wallfacer.cli source sync --workspace examples/juice-shop-lab --store neo4j
python3 -m wallfacer.cli align       --workspace examples/juice-shop-lab --store neo4j
python3 -m wallfacer.cli run --workspace examples/juice-shop-lab --store neo4j \
    --verify --close --sandbox live --format json
```

> `align` 是**独立步骤**：`source sync` 只把各来源的快照落成节点与同层边，跨层对齐（EDR agent ↔ 主机、拓扑 ↔ WAF 策略）要单独跑 `align`，否则 `gate-p1-edr` / `gate-p3-perimeter` 会停在 `UNKNOWN`。

## Wazuh agent：装在镜像里，不在运行时手工装

`target/Dockerfile` 把 agent 预装进目标镜像，`target/entrypoint.sh` 在首次启动时：

1. 用 `WAZUH_MANAGER` 改写 `ossec.conf` 的 manager 地址（占位符是 `MANAGER_IP`）；
2. 若 `/var/ossec/etc/client.keys` 为空，则 `agent-auth` 注册（manager 的 authd 是 `use_password=no`，不需要共享密钥）；
3. `wazuh-control start` 后 `exec "$@"` 交给靶场自己的启动脚本。

`environment.yaml` 把整个 `/var/ossec/etc` 挂成具名卷 `wallfacer-target-ossec-etc`，**client.keys 因此能跨重建存活**，重建容器不会重复注册。

如果 manager 上残留了同名 agent 记录（Wazuh authd 拒绝同名二次注册，这是安全设计），在宿主机上清掉：

```bash
examples/juice-shop-lab/scripts/lab-reset-agent.sh          # 默认 wallfacer-target.lab.local
docker exec wallfacer-wazuh-manager /var/ossec/bin/manage_agents -l
```

该动作是对**本项目自己声明的** manager 的运维操作；`collectors/live/wazuh.py` 采集器始终只读（一次登录 + 若干 GET）。

## 基线证据

`sources/baseline/trivy_target.json` 是**运行态**基线，不是基础镜像基线：

- 漏洞部分：对运行中容器真实文件系统做 `trivy fs --scanners vuln`，2370 条 OS CVE（基础镜像只有 64 条）；
- 配置部分：`trivy config` 扫目标镜像的 Dockerfile，`DS-0002 FAIL HIGH`（Image user should not be root）、`DS-0026 FAIL LOW`（No HEALTHCHECK defined）。

原始 trivy 报告带每条漏洞的描述与参考链接，太大，仓库里只保留采集器真正消费的字段；重新生成：

```bash
python3 examples/juice-shop-lab/scripts/make-trivy-fixture.py /tmp/trivy-merged.json \
    examples/juice-shop-lab/sources/baseline/trivy_target.json
```

## 判定可翻转（不是恒定 blocked 的伪证据）

把 CRS 的规则引擎切到 `DetectionOnly`（`environment.yaml` 里 `WAF_RULE_ENGINE`），同一个探针会从 403 变成 200：

| 模式 | WAF 入口 | 直连 | 门控结论 | 链条状态 |
| --- | --- | --- | --- | --- |
| `On` | 403 | 200 + sink 触发 | `blocked` / `sandbox_confirmed` | `mitigated` |
| `DetectionOnly` | 200 | 200 + sink 触发 | `bypassed` / `sandbox_confirmed` | `needs_sandbox_check` |

这条对照说明判定来自**真实拦截**，而不是 WAF 探针恒返回 403 的巧合。

## 当前实测结论（2026-12-07）

- **43 条链全部 `mitigated`**；图谱 2455 节点 / 2892 边 / 43 链，`align` 后 `unaligned_after` 为空。
- `gate-p1-edr` 43 条 `blocked`：agent `wazuh-agent-004` online、`policy_mode=block`、`active_response_enforcing=true`。
- `gate-p3-waf` 1 条 `blocked` / `sandbox_confirmed`（实弹：WAF 403 + 直连 sink 触发，items=46 ≥ 阈值 5），39 条 `bypassed` 为**静态规则候选**（CRS 942 家族命中），3 条 `unknown`。
- `gate-p3-perimeter` 11 条 `blocked`（`net-lab-loopback` 仅 loopback、隔离），32 条 `unknown`。
- `gate-p2-priv-esc` 43 条 `bypassed`，失败项是基线里的 `DS-0002` / `DS-0026`。

完整记录见 [docs/LAB_ENV_REPRODUCTION.md](../../../docs/LAB_ENV_REPRODUCTION.md) §6。

## 已知约束

- SafeLine CE 未部署：`environment.yaml` 里它是 `external: true` 且**没有 `site`**，builder 因此只报告 `external`，不会去改任何外部控制面。
- 探针只覆盖 SQLi（`/rest/products/search`）；其余 sink（path traversal / code exec / XSS）按设计保持静态判定。
- EDR 快照只反映 agent 覆盖、策略模式与 tactics 覆盖，不含具体告警事件（尚未做 indexer 事件检索）。
- 容器 IP 会随重建变化，`sources/cloud/lab-topology.json` 里的 `172.21.0.3` 必须与 `docker inspect` 一致，否则 EDR 对齐会失配。
