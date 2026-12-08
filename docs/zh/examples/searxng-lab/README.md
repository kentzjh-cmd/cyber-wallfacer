# SearXNG Lab（真实开源项目作为本地验证靶标）

这个工作区把 **真实生产级开源项目** [SearXNG](https://github.com/searxng/searxng)（metasearch，commit `4101794`）接进 Wallfacer 的本地实验室，跑通
**SAST → 代码采集 → 五层图谱对齐 → Wallbreaker 演绎 → 实弹探针验证 → 补救方案与闭环** 全链路。

它与 `examples/juice-shop-lab` 的区别：Juice Shop 是**刻意留漏洞**的靶场应用，SearXNG 是上游真实项目——
SAST 在它上面产出 182 条 finding，其中只有 20 条存在「路由 → sink」的 source-to-sink 路径，其余 132 条是**没有任何路由可达的候选**。
这正是白盒闭环的价值：把静态噪声和真实攻击面分开。

## 拓扑（全部只绑 127.0.0.1 或 docker bridge）

| 组件 | 地址 | 说明 |
| --- | --- | --- |
| WAF 入口 | `http://127.0.0.1:8081`（Host: `searx.lab.local`） | OWASP CRS 4.31.0 (ModSecurity) 反代 |
| 直连靶标 | `http://127.0.0.1:18081` | SearXNG 容器（内网 8888） |
| 内网 canary | `https://wallfacer-searxng:8443/canary.svg` | 只在容器网络内可解析的自签 TLS 资源 |
| EDR | `https://127.0.0.1:55000` | Wazuh manager，智能体 `wallfacer-searxng.lab.local` |
| EDR 运行时告警库 | `https://127.0.0.1:9200` | Wazuh Indexer（只读 `_search`），实弹验证时在探针窗口内查询 |
| 图谱 | `bolt://127.0.0.1:7688` | Neo4j 5.26.2 |

```
lab-shared (172.21.0.0/16)
  ├── wallfacer-waf-searxng   127.0.0.1:8081  ->  172.21.0.1:18081
  └── wallfacer-searxng       127.0.0.1:18081 ->  :8888 (SearXNG)
                                └── :8443 canary (TLS, 仅内网可达)
```

## 五层来源

| 层 | 来源 | 产物 |
| --- | --- | --- |
| code | `sources/code/semgrep.sarif.json` | 182 findings（semgrep `p/default` + `p/security-audit` + `p/owasp-top-ten` + `dev/sast/lab.rules.yaml`） |
| waf | `sources/waf/crs/crs-942-sql.rules.conf` | 从**运行中的** CRS 容器导出的 942 规则快照 |
| edr | `sources/edr/wazuh/wazuh-edr.json` | Wazuh manager 只读快照（智能体 005 online / block） |
| host | `sources/baseline/trivy_target.json` | **运行态** Trivy fs 扫描（2248 条 CVE，含 venv 里的 Python 依赖） |
| cloud | `sources/cloud/lab-topology.json` | 网络入口 / ingress / 容器 / 主机 / 皇冠珠宝 |

## 真实发现（带证据）

### 1. SSRF：`/image` 图片代理（CWE-918）——**实弹确认可达，WAF 无覆盖**

- 源码：`searxng/searx/webapp.py:1015-1043`（`@app.route('/image')` → `http_stream(url=url, ...)`）；
- SAST：由**通用** taint 规则 `wallfacer-python-request-value-in-outgoing-request` 命中（CWE-918）；
- 路由绑定：`ep:get:/image` → `sink:...:ssrf`（同文件函数体包含 sink，平台确定性绑定）；
- 实弹：直连靶标返回 `200 image/svg+xml` 且响应体是**只有内网可解析**的 canary 内容（`body_regex='<svg'` 命中）
  → 服务端确实替攻击者发起了请求；宿主自己 `curl https://wallfacer-searxng:8443/...` 是 `000`（DNS 不可达），构成不可从外部直接复现的内网抓取证据；
- 边界：`waf_bypass` 门控 **bypassed**——CRS 942（SQLi 规则集）对 SSRF **0 条规则**，`initial_access` 也 bypassed（`/image` 没有认证中间件）。

### 2. 两道控制被实测有效（同样是证据，不是口头结论）

| 对照 | 结果 | 含义 |
| --- | --- | --- |
| 签名正确 + `https://` 内网地址 | `200` + canary 正文 | sink 可达 |
| **不签名**（`h` 缺失/错误） | `400` | HMAC 门控有效 |
| 签名正确但 `http://` 明文地址 | `400`（日志 `Protocol "http" is disabled`） | 上游 `outgoing.enable_http=false` 只允许 https 出站 |

### 3. EDR 快照结论被运行时证据推翻

- 静态阶段 `gate-p1-edr` 依据 Wazuh 快照（智能体 005 `online`、策略 `block`）判为 **blocked**；
- 实弹阶段平台在探针窗口内**只读**查询 Wazuh Indexer（`wazuh-alerts-*`），智能体由图谱关系 `DEPLOYED_ON → MONITORED_BY` 精确解析为 `wazuh-agent-005`（该库同时服务另外 4 个智能体，按「爆炸半径第一个」归属会张冠李戴）；
- 该智能体库内有 **921 条**历史告警（证明观测链路真实可用），但**探针窗口内 0 条** → 证据 `edr_silent_observed`；
- 门控由 **blocked 翻转为 bypassed**（`sandbox_confirmed`），链条 `broken_stage` 由 `edr_evasion` 前移到 `perimeter_exposure`，补救方案新增 `edr_policy_harden`。

> 结论边界：这证明的是**该活动类别未被 EDR 覆盖**，不是 Wazuh 配置错误。

### 4. SAST 噪声与真实攻击面的分离

- 182 findings → 152 条 Kill Chain，其中 **20 条带 source-to-sink 路径**，132 条是「没有任何路由可达的 sink」；
- 平台保持 Phase-0 基准语义不变（orphan sink 仍然产出链条），但在报告层把后者标记为 `candidate: no route reaches the sink`，
  并在执行摘要里给出 `Chains With A Source-to-Sink Path` 指标；
- 模板级 XSS（`result.content|safe` 等 15 条）属于引擎内容面，**不是请求可达**，同样落在候选区。

## 复现

```bash
# 1) 密钥环境（明文只进 .env.local，0600，不入库）
examples/searxng-lab/scripts/make-lab-secrets.sh

# 2) 构建并启动靶标 + WAF（源码 clone 到 examples/searxng-lab/repos/searxng，不入库）
PYTHONPATH=src python3 -m wallfacer.cli lab up --workspace examples/searxng-lab

# 3) 五层采集 + 图谱同步
PYTHONPATH=src python3 -m wallfacer.cli source sync --workspace examples/searxng-lab --store neo4j
PYTHONPATH=src python3 -m wallfacer.cli align   --workspace examples/searxng-lab --store neo4j

# 4) 演绎 → 实弹验证 → 闭环
PYTHONPATH=src python3 -m wallfacer.cli deduce --workspace examples/searxng-lab --store neo4j
PYTHONPATH=src python3 -m wallfacer.cli verify  --workspace examples/searxng-lab \
    --chain 'searxng-lab:sink:0ebe529a95adf6c7:ssrf:1' --store neo4j
PYTHONPATH=src python3 -m wallfacer.cli close   --workspace examples/searxng-lab \
    --chain 'searxng-lab:sink:0ebe529a95adf6c7:ssrf:1' --store neo4j

# 5) 重新生成基线（运行态 Trivy fs）
examples/searxng-lab/scripts/make-baseline.sh
```

## Secret 处理

- `environment.yaml` 只写变量名：`runtime.secret_env: {SEARXNG_SECRET: SEARXNG_SECRET}`；
- 平台把值解析后写进 `0600` 的 env 文件并用 `docker run --env-file` 注入——**secret 不进入 argv、不进入日志**；
- 探针文件里写 `${SEARXNG_IMAGE_PROBE_HMAC}`，运行时从 `.env.local` 解析，解析出的值在证据里被脱敏；
- `.env.local` 不入库（`.gitignore` 的 `.env.*`），`.env.example` 只列变量名；
- Wazuh Indexer 的只读凭据（`WAZUH_INDEXER_USER` / `WAZUH_INDEXER_PASSWORD`）同样只进 `.env.local`，manifest 里只写告警库地址（`indexer_url`）。

## 目录

```
examples/searxng-lab/
├── environment.yaml           # 项目自带的验证环境描述（container target + CRS WAF）
├── wallfacer.yaml             # 五层来源 / 部署绑定 / 探针契约
├── compose/crs-proxy.compose.yml
├── probes/searxng-crs.probes.json
├── scripts/make-lab-secrets.sh
├── scripts/make-baseline.sh
└── sources/{code,waf,edr,baseline,cloud}/
```
