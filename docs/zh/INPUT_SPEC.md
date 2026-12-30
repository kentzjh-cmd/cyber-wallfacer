# Phase 1 输入契约与数据接入规范（面向 Agent / LLM）

> 本文档是 **Cyber Wallfacer Phase 1（数据采集、Workspace 同步与跨层图谱对齐）的字段级权威输入契约**，面向需要自动盘点目标环境并生成输入文件的 Coding Agent、安全编排代理或人类工程师。  
> 相关文档：[系统架构设计](ARCHITECTURE.md) · [产品需求文档](PRD.md) · [安全规范与仓库约定](../../AGENTS.md) · 最小完整样例：[`examples/orders-benchmark/`](../../examples/orders-benchmark/wallfacer.yaml)

---

## 1. Agent 快速接入决策与工作空间布局

### 1.1 标准目录结构

一个项目工作空间（Workspace）是一个独立目录，标准布局如下：

```text
<workspace>/
├── wallfacer.yaml            # [必填] 总入口清单（禁止写入任何明文密钥/密码/Token）
├── .env.local                # [仅本地在线拉取时可选] 只读凭据 KEY=VALUE，已列入 .gitignore
├── .env.local.example        # 自动生成的凭据环境变量模板
├── repos/                    # 待分析应用源码目录（对应 wallfacer.yaml 的 repo_paths）
├── sources/
│   ├── code/                 # SARIF 2.1.0 报告（*sarif*.json 或 *.sarif）
│   ├── baseline/             # Trivy JSON 或规范化主机/容器基线 JSON
│   ├── cloud/                # Terraform JSON / K8s YAML / Nginx *.conf / 规范化云拓扑 JSON
│   ├── waf/                  # Coraza/ModSecurity *.conf 或规范化 WAF 策略 JSON（或 safeline 导出目录）
│   └── edr/                  # 规范化 EDR JSON（或 wazuh 导出目录）
└── probes/                   # [可选] Phase 2/3 live 探针 profile（如 juice-shop.probes.json）
```

### 1.2 Agent 选型与生成优先级规则

为同一层准备数据时，**优先直接投放原生标准工具产物，仅当上游没有原生解析器时才生成规范化 JSON**：

1. **代码与漏洞（`layer: code`）**：放本地源码仓库进 `repo_paths` + 放 Semgrep/CodeQL 等 **SARIF 2.1.0** 文件到 `sources/code/`。
2. **主机配置与镜像/系统漏洞（`layer: host`）**：优先导出 **`trivy image/fs -f json`**；若为 Defender/Qualys/自研基线脚本，转为规范化基线 JSON（§3.2）。
3. **云拓扑、IAM 与自建代理（`layer: cloud`）**：优先使用 **`terraform show -json`**、**Kubernetes `Ingress`/`Deployment` YAML** 或原始 **`nginx.conf` / `conf.d/*.conf`**（`provider: nginx`）；无原生格式或混合拓扑时生成规范化云拓扑 JSON（§3.3）。
4. **WAF 规则与策略（`layer: waf`）**：优先使用原生 **Coraza/ModSecurity `.conf`** 或配置 **`provider: safeline` + `mode: online_readonly`** 由 `wallfacer source pull` 拉取；云 WAF/其他网关转为规范化 WAF JSON（§3.4）。
5. **EDR 运行态与策略（`layer: edr`）**：若为 Wazuh，配置 **`provider: wazuh` + `mode: online_readonly`** 拉取；其他 EDR（CrowdStrike/Defender EDR/阿里云安骑士/Falco 等）转为规范化 EDR JSON（§3.5）。
6. **非标准配置文件兜底**：Terraform/K8s/Nginx/Coraza 之外的配置（如 `docker-compose.yml`、Helm values、`Dockerfile`、Envoy 配置），将文件放进工作空间后通过 `wallfacer align --use-llm` 由 `ConfigReconAgent` 自主阅读盘内文件并写入带 `file:line` 证据的跨层边。

### 1.3 凭证隔离硬规则（`manager.py` 强制校验）

- `wallfacer.yaml` 中的任何 `source.options` 键名若匹配 `api_key|secret|password|passwd|token|private_key|access_key`（不区分大小写，允许下划线或连字符）且包含非空字符串，`LocalWorkspaceManager` 会**直接拒绝加载/保存**并抛出 `ValueError`。
- `secret_env_keys` 中的每一项**必须**是合法环境变量名（严格匹配正则 `^[A-Za-z_][A-Za-z0-9_]*$`，例如 `SAFELINE_PASSWORD`、`WAZUH_API_PASSWORD`），严禁填明文密码。
- 明文凭据只能写入工作空间根目录下的 `.env.local`（`KEY=VALUE`）或运行期环境变量。

---

## 2. 总入口清单契约：`wallfacer.yaml`

由 [`LocalWorkspaceManager`](../../src/wallfacer/workspace/manager.py) 解析（支持标准 YAML，并在无 PyYAML 时支持 JSON 子集回退）。

### 2.1 顶层字段

| 字段 | 类型 | 必填 | 说明 |
| --- | --- | :---: | --- |
| `project_id` | `string` | ✅ | 工作空间隔离键（图谱所有节点/边/攻击链均按此 ID 隔离） |
| `name` | `string` | ✅ | 工作空间显示名称 |
| `repo_paths` | `list[string]` | 可选 | 应用源码根目录列表（相对工作空间路径或绝对路径）。同步时若 `source.options` 未显式覆盖，会自动注入各数据源 `options.repo_paths` |
| `crown_jewel_ids` | `list[string]` | 可选 | 关键资产（Crown Jewel）`node_id` 列表。会自动注入各数据源 `options.crown_jewel_ids`，使云采集器将对应资产提升为 `NodeType.CROWN_JEWEL` |
| `crown_jewel_candidates` | `list[string]` | 可选（由发现写入） | `discover_workspace` 从显式云快照元数据（`crown_jewels`，或标记 `crown_jewel`/关键敏感度的 `resources`）提出的 Crown Jewel 候选，供人工确认；在提升为 `crown_jewel_ids` 之前，候选不是已声明的 Crown Jewel |
| `sources` | `list[DataSourceConfig]` | ✅（可为空列表） | 接入的数据源清单 |
| `deployment_bindings` | `list[DeploymentBinding]` | 可选 | 显式声明“源码服务 ↔ Ingress/自建代理/容器/主机/IAM Role”的绑定关系（当各层命名不一致时用于确定性强制缝合） |
| `verification` | `VerificationConfig` | 可选 | Phase 2/3 验证器配置：`sandbox`（默认 `"local_rule"`）、`probe_profile`、`options`、`environment`（`template`/`file`/`overrides`/`state_dir`） |
| `llm` | `LLMPoolConfig` | 可选 | 多供应商模型池：`default_role`（`planner` \| `worker`）与 `providers[]`（`provider_id`、`base_url`、`model`、`api_key_env`、`priority`、`roles`、`cooldown_seconds`、`timeout_seconds`、`max_retries`）。仅允许声明凭据**环境变量名**，且无需凭据的供应商（本地 vLLM / Ollama 端点）可省略 `api_key_env`；Planner 走强推理档，检索/提取 Worker 走低成本或本地档，请求错误（`400`/`422`）快速失败，而瞬时失败（`408`/`429`/`5xx`/超时）或供应商故障（`401`/`402`/`403`/`404`）会自动切换到下一个供应商。同一角色的候选供应商按全局 `priority` 顺序尝试（绑定到其他角色的供应商永不使用，无角色限定的供应商按同一顺序参与），凭据环境变量未设置的供应商会被跳过并上报而不是让整个池失败，只有当没有任何可用供应商时池才会被拒绝，`max_retries` 默认值为 `2`，与单 Provider 客户端一致（这些客户端内重试会先消耗退避时间，池才有机会切换供应商，因此需要立即切换的清单应声明 `max_retries: 0`） |

### 2.2 `sources[]`（`DataSourceConfig`）字段与 `(layer, provider)` 路由表

| 字段 | 类型 | 必填 | 默认值 / 枚举约束 | 说明 |
| --- | --- | :---: | --- | --- |
| `source_id` | `string` | ✅ | — | 工作空间内唯一数据源标识，如 `src-code` |
| `layer` | `string` | ✅ | `code` \| `waf` \| `host` \| `edr` \| `cloud` \| `identity` | 控制平面层级（`ControlLayer`） |
| `provider` | `string` | ✅ | 见下表 | 大小写不敏感；精确匹配失败时回退至同层 `(layer, "*")` 默认规范化解析器 |
| `mode` | `string` | 可选 | `offline_snapshot` \| `online_readonly`（默认 `offline_snapshot`） | 离线文件/目录消费或在线控制面只读拉取 |
| `location` | `string` | 建议必填 | `""` | 本地文件或目录路径（相对 `<workspace>` 或绝对路径）；对于 `online_readonly`（SafeLine/Wazuh），为 `wallfacer source pull` 导出快照的落盘目录 |
| `secret_env_keys` | `list[string]` | 可选 | `[]` | 在线数据源所需的只读凭据**环境变量名**列表 |
| `status` | `string` | 可选 | `unconfigured` \| `connected` \| `synced` \| `error`（默认 `unconfigured`） | 仅由 `source check` / `source sync` 更新 |
| `options` | `map` | 可选 | `{}` | 传给对应采集器的配置项（禁止放明文凭证） |

**内置 `(layer, provider)` 路由与别名清单（对应 `collectors/registry.py`）：**

| `layer` | 注册主 `provider` | 支持别名（不区分大小写） | 支持 `mode` | 推荐 `options` |
| --- | --- | --- | --- | --- |
| `code` | `*` | `semgrep`, `python-ast`, `codeql`, 任意回退 | `offline_snapshot` | `service`, `repo_paths` |
| `host` | `*` | `trivy`, `defender`, `qualys`, 任意回退 | `offline_snapshot` | `service`, `host`, `image`, `network_scope` |
| `cloud` | `*` | `json`, `terraform`, `aliyun`, `gcp`, 任意回退 | `offline_snapshot` | `network_scope`, `cluster`, `crown_jewel_ids` |
| `cloud` | `k8s` | `kubernetes` | `online_readonly`, `offline_snapshot` | `api_base_url`, `token_env`, `cluster`, `network_scope`, `verify_tls`, `ca_bundle`, `timeout` |
| `cloud` | `aws-iam` | `aws_iam`, `aws` | `online_readonly`, `offline_snapshot` | `api_base_url`, `network_scope`, `verify_tls`, `ca_bundle`, `timeout` |
| `cloud` | `nginx` | `nginx-proxy` | `offline_snapshot` | `host_id`, `host`, `service`, `network_scope`, `waf_policy_id`, `network_entry_id`, `public`, `waf_enabled` |
| `waf` | `*` | `coraza`, `modsecurity`, `aws-waf`, `aliyun-waf`, 任意回退 | `offline_snapshot` | `policy_id`, `service`, `scope_path` |
| `code` | `sarif` | `sarif-2.1.0` | `offline_snapshot` | `service`, `repo_paths`（N7 `collectors/standards/sarif.py`） |
| `host` | `cyclonedx` | `cdx`, `sbom`, `vex` | `offline_snapshot` | `service`, `image`, `network_scope`（N7 `collectors/standards/cyclonedx.py`） |
| `host\|cloud\|edr` | `ocsf` | `ocsf-2002`, `ocsf-2003` | `offline_snapshot` | `network_scope`, `service`（N7 `collectors/standards/ocsf.py`） |
| `cloud` | `iac_ir` | `iac-ir`, `terraform-show`, `k8s-rendered` | `offline_snapshot` | `network_scope`, `cluster`, `crown_jewel_ids`（N7 `collectors/standards/iac_ir.py`） |
| `cloud\|waf` | `gateway_ir` | `gateway-ir`, `proxy-ir`, `policy-ir` | `offline_snapshot` | `service`, `network_scope`, `policy_id`（N7 `collectors/standards/gateway_ir.py`） |
| `waf` | `safeline` | `safeline-ce`, `chaitin` | `online_readonly`, `offline_snapshot` | `api_base_url`, `username`, `policy_id`, `service`, `verify_tls`, `ca_bundle`, `timeout` |
| `edr` | `*` | `crowdstrike`, `defender-edr`, `aliyun-sas`, `falco`, 任意回退 | `offline_snapshot` | `host`, `service`, `cluster` |
| `edr` | `wazuh` | `wazuh-manager`, `oss-edr` | `online_readonly`, `offline_snapshot` | `api_base_url`, `username`, `policy_id`, `verify_tls`, `ca_bundle`, `timeout`, `indexer_url`, `indexer_username` |

### 2.3 `deployment_bindings[]`（`DeploymentBinding`）字段

当源码服务名与容器/主机/代理命名不一致时，通过 `deployment_bindings` 显式缝合跨层边（生成的边带 `origin: "manual_override"`）：

| 字段 | 类型 | 必填 | 作用 |
| --- | --- | :---: | --- |
| `binding_id` | `string` | ✅ | 绑定条目唯一 ID |
| `service` | `string` | 可选 | 匹配 `CODE_ENDPOINT` / `CODE_SINK` / `CONTAINER` 的 `service`（或 `app`）标签 |
| `repo_path` | `string` | 可选 | 按源码文件路径前缀过滤 `CODE_ENDPOINT` / `CODE_SINK`（如 `repos/orders-api`） |
| `network_scope` | `string` | 可选 | 隔离域过滤键，非空时仅匹配同 `network_scope` 的主机/代理 |
| `deployment_kind` | `string` | 可选 | 描述部署形态（如 `self_hosted_proxy`、`kvm-vm`、`k8s`） |
| `ingress_ids` | `list[string]` | 可选 | 显式关联的 `INGRESS_ROUTE` 节点 `node_id` 列表，连 `INGRESS_ROUTE -[EXPOSES]-> CODE_ENDPOINT` |
| `proxy_host` | `string` | 可选 | 代理所在宿主标识（匹配 `HOST` 的 `node_id`、`name` 或 IP），连 `INGRESS_ROUTE -[DEPLOYED_ON]-> HOST` 与 `ALLOWS_TRAFFIC` |
| `container_ids` | `list[string]` | 可选 | 显式匹配的 `CONTAINER` 节点 `node_id` 列表 |
| `host_ids` | `list[string]` | 可选 | 显式匹配的 `HOST` 节点 `node_id`、`name` 或 IP 列表 |
| `image` | `string` | 可选 | 按 `image` 精确匹配 `CONTAINER` |
| `cluster` / `namespace` | `string` | 可选 | 按 `cluster` / `namespace` 匹配 K8s `CONTAINER`（需与 `service` 配合） |
| `iam_role_id` | `string` | 可选 | 目标 `IAM_ROLE` 节点 `node_id`，为匹配的容器与主机建立 `ASSUMES_ROLE` 边 |
| `notes` | `string` | 可选 | 人类/Agent 备注 |

### 2.4 最小完整 `wallfacer.yaml` 示例（5 层全量）

```yaml
project_id: demo-service
name: Demo 5-Layer Workspace
repo_paths:
  - repos/orders-api
crown_jewel_ids:
  - rds-orders-prod
sources:
  - source_id: src-code
    layer: code
    provider: semgrep
    mode: offline_snapshot
    location: sources/code/semgrep.sarif.json
    options:
      service: orders-api
  - source_id: src-baseline
    layer: host
    provider: trivy
    mode: offline_snapshot
    location: sources/baseline
    options:
      service: orders-api
  - source_id: src-cloud
    layer: cloud
    provider: json
    mode: offline_snapshot
    location: sources/cloud/infra.json
  - source_id: src-waf
    layer: waf
    provider: coraza
    mode: offline_snapshot
    location: sources/waf/coraza.conf
    options:
      policy_id: waf-orders
      service: orders-api
      scope_path: /api/v1/orders
  - source_id: src-edr
    layer: edr
    provider: crowdstrike
    mode: offline_snapshot
    location: sources/edr/edr_snapshot.json
```

---

## 3. 五层数据源字段级输入契约

### 3.1 代码与代码漏洞（`layer: code` · [`CodeCollector`](../../src/wallfacer/collectors/code.py)）

- **文件发现规则**：
  - `location` 为文件时直接解析该 SARIF；为目录时扫描 `**/*.sarif` 与文件名包含 `sarif` 的 `**/*.json`。
  - 同时扫描 `options.repo_paths`（若未设置且 `location` 为目录，则回退扫描 `location`）下的全部 `*.py`、`*.ts`、`*.js`，自动提取 Flask/FastAPI/Express 路由（`CODE_ENDPOINT`）、鉴权装饰器/依赖/中间件（`AUTH_MIDDLEWARE`，`enforced: true`）与跨文件调用链（`CODE_ENDPOINT -[CALLS]-> CODE_SINK`，Python 最大跨函数调用深度 6）。
- **SARIF 关键字段与扩展属性**：
  - 标准 SARIF 2.1.0：`runs[].tool.driver.{name,semanticVersion,rules[].{id,properties.cwe,properties.tags}}`、`runs[].results[].{ruleId,message.text,locations[0].physicalLocation.{artifactLocation.uri,region.{startLine,endLine}}}`。
  - `results[].properties` 支持的 Wallfacer 扩展字段：
    - `cwe`：如 `["CWE-89"]`（与 `driver.rules[].properties.cwe` / `tags` 一同用于 CWE 优先归一）
    - `vuln_type`：显式漏洞标签（当无 CWE 时使用）
    - `node_id`：可选，固定 Sink 节点 ID；缺省按规范路径+行号+类型确定性生成
    - `sink_name`：可选，节点展示名（如 `"cursor.execute"`）
    - `service`：可选，所属服务名（缺省回退 `source.options.service`）
- **受控漏洞词表（`VulnType`，必须保持精确拼写）**：
  - 全部 17 个枚举值：`SQLi`、`CMD_INJECTION`、`PATH_TRAVERSAL`、`CODE_EXEC`、`SSRF`、`XSS`、`SSTI`、`XXE`、`DESERIALIZATION`、`OPEN_REDIRECT`、`IDOR`、`AUTH_BYPASS`、`CSRF`、`WEAK_CRYPTO`、`MISCONFIG`、`HARDCODED_SECRET`、`UNKNOWN`。
  - 分类优先级：**CWE ID（`CWE-89/564→SQLi`、`CWE-77/78→CMD_INJECTION`、`CWE-22/23/36/73→PATH_TRAVERSAL`、`CWE-94/95/470→CODE_EXEC`、`CWE-284/639/862/863→IDOR`、`CWE-287/306→AUTH_BYPASS`、`CWE-352→CSRF`、`CWE-295/326/327/328/330/338→WEAK_CRYPTO`、`CWE-16/183/942→MISCONFIG`、`CWE-259/321/798→HARDCODED_SECRET`、`CWE-502→DESERIALIZATION`、`CWE-601→OPEN_REDIRECT`、`CWE-611→XXE`、`CWE-918→SSRF`、`CWE-1336→SSTI`、`CWE-79/80→XSS`） > `properties.vuln_type` 别名 > `ruleId`/`message` 整词启发式**；原始字符串始终保留在 `vuln_type_raw`。
- **逆推引擎消费的关键门控属性**：
  - `CODE_SINK.attributes.false_positive`（`bool`）或 `suppressed`（`bool`）或 `stale_snapshot`（`bool`）：为 `True` 时该 Sink 不进入攻击链逆推。
  - `AUTH_MIDDLEWARE.attributes.enforced`（默认 `True`）：连在 `CODE_ENDPOINT -[GUARDED_BY_AUTH]-> AUTH_MIDDLEWARE` 上且为 `True` 时，`gate-p3-auth = blocked`。

### 3.2 主机配置、容器基线与主机漏洞（`layer: host` · [`BaselineCollector`](../../src/wallfacer/collectors/baseline.py)）

`location` 为单个 `.json` 或目录（递归 `*.json`）。解析器按顶层字段自动分派：

1. **分支 A：Trivy 原生 JSON**（**条件：JSON 顶层同时包含 `"Results"` 和 `"ArtifactName"`**）
   - 顶层：`ArtifactName`（映射为 `CONTAINER` 节点 `ctr:<ArtifactName>`）与 `Results[]`。
   - `Results[].Vulnerabilities[]`：`VulnerabilityID`（`VULNERABILITY`）、`PkgName`、`Severity` → 生成 `HAS_VULNERABILITY` 边。
   - `Results[].Misconfigurations[]`：`ID`、`Title`、`Severity`、`Status`（`"PASS"` → `"passed"`，其余映射为 `"failed"`）→ 生成 `BASELINE_CONTROL` 节点与 `HAS_BASELINE` 边。
2. **分支 B：规范化基线 JSON**（Defender / Qualys / 自研基线通用格式）
   - 顶层字段：`provider`（可选，默认 `"defender"`）、`hosts[]`（可选）、`controls[]`（可选）。
   - `hosts[]` 每项字段：`node_id`（**必填**）、`name`（可选）、其余任意主机属性（如 `hostname`、`private_ip`、`network_scope`、`service`）原样保留。
   - `controls[]` 每项字段：

| 字段 | 必填 | 允许值 / 类型 | 说明 |
| --- | :---: | --- | --- |
| `control_id` | ✅ | `string` | 基线控制项编号（如 `DEF-PRIV-001`） |
| `node_id` | 可选 | `string` | 节点 ID，缺省为 `baseline:<control_id>` |
| `title` | 可选 | `string` | 展示名称，缺省为 `control_id` |
| `status` | 建议必填 | `"passed"` \| `"failed"` \| `"fail"` \| `"open"` | **注意**：`gate-p2-priv-esc` 将 `failed`/`fail`/`open` 判为 `BYPASSED` |
| `severity` | 可选 | `"CRITICAL"` \| `"HIGH"` \| `"MEDIUM"` \| `"LOW"` | 严重级别 |
| `service` / `image` / `host` | 建议至少填一项 | `string` | **跨层自动对齐键**：用于自动连到 `CONTAINER` / `HOST` |
| `target_node_id` | 可选 | `string` | 若已知宿主机/容器 `node_id`，可直接显式生成 `target_node_id -[HAS_BASELINE]-> baseline_node` |

**最小规范化基线 JSON 示例：**

```json
{
  "provider": "defender",
  "controls": [
    {
      "control_id": "DEF-PRIV-001",
      "node_id": "baseline-orders-priv",
      "title": "Disallow privileged container security context",
      "status": "failed",
      "severity": "HIGH",
      "service": "orders-api",
      "image": "orders-api:1.4"
    }
  ]
}
```

### 3.3 云环境配置、自建代理与 IAM 拓扑（`layer: cloud` · [`CloudCollector`](../../src/wallfacer/collectors/cloud.py) / [`NginxProxyCollector`](../../src/wallfacer/collectors/nginx.py)）

#### 分支 1：原生或规范化云/K8s 文件（`provider: json | terraform | aliyun | gcp | *`；在线只读：`k8s | kubernetes | aws-iam | aws_iam | aws`）

`CloudCollector` 消费 `.json` / `.yaml` / `.yml`（YAML 支持多文档 `---`），按文档内容自动判定格式：

1. **Terraform Plan/State JSON**（**条件：包含 `"planned_values"` 或 `"values"`**）
   - 读取 `*.root_module.resources[]`，确定性支持以下 10 类资源：
     - 网络入口：`aws_security_group`（检查 `ingress[].cidr_blocks` / `egress[].cidr_blocks` 是否含 `"0.0.0.0/0"`，生成 `NETWORK_ENTRY` 的 `public_exposed`、`egress_open`、`cidr`）
     - 入口网关：`aws_lb`、`aws_alb`、`alicloud_slb_load_balancer`（`INGRESS_ROUTE`，`deployment_kind="managed_lb"`）
     - IAM 身份：`aws_iam_role`（`IAM_ROLE`）
     - 数据与存储：`aws_rds_cluster`、`aws_db_instance`、`aws_s3_bucket`（若 `address in crown_jewel_ids` 或 `values.crown_jewel` 为真，提升为 `CROWN_JEWEL`，否则 `CLOUD_RESOURCE`）
     - 计算载体：`aws_ecs_service`（`CONTAINER`）、`aws_instance`（`HOST`，提取 `private_ip` / `private_ips` 与 `iam_role` → 自动生成 `ASSUMES_ROLE` 边）
   - 通用提取：`vpc_id` / `network_scope` 优先写入节点 `network_scope`，缺省回退 `source.options.network_scope`。
2. **Kubernetes YAML**（**条件：同时包含 `"apiVersion"` 和 `"kind"`**）
   - `kind: Ingress`：读取 `metadata.annotations["wallfacer.io/waf-policy"]` 与 `spec.rules[].http.paths[]`，生成 `INGRESS_ROUTE`（`deployment_kind="k8s_ingress"`、`path_prefix`、`service`、`waf_policy_id`、`waf_enabled`）。
   - `kind: Deployment`：读取 `spec.template.spec.containers[]` 的 `image`、`securityContext.privileged`、`securityContext.readOnlyRootFilesystem` 生成 `CONTAINER`，若声明 `serviceAccountName` 则生成 `ASSUMES_ROLE` 边。
3. **规范化云拓扑 JSON / YAML**（兜底通用契约）
   - 支持 7 个顶层节点数组（**每个元素必填 `node_id`**，可选 `name`，其余键值直接进入 `node.attributes`）与 1 个显式边数组：

| 顶层数组键 | 生成 `NodeType` | 影响逆推或自动对齐的关键属性 |
| --- | --- | --- |
| `network_entries` | `NETWORK_ENTRY` | `public_exposed` (`bool`), `isolated` (`bool`), `cidr` (`"0.0.0.0/0"` 等), `network_scope` |
| `ingress_routes` | `INGRESS_ROUTE` | `path_prefix`, `rewrite_target`, `service`, `waf_policy_id`, `waf_enabled` (`bool`), `upstream_targets` (`list[str]`), `deployment_kind` (`"managed_lb"` \| `"self_hosted_proxy"` \| `"k8s_ingress"`), `host` / `host_id` |
| `containers` | `CONTAINER` | `service`, `image`, `host` / `host_id`, `private_ips`, `listen_ports`/`port`, `cluster`, `namespace`, `network_scope`, **`egress_open` (`bool`)**, **`readonly_rootfs` (`bool`)**, **`privileged` (`bool`)** |
| `hosts` | `HOST` | `hostname`, `host`, `ip` / `private_ip` / `private_ips`, `listen_ports`/`port`, `network_scope`, `egress_open`, `readonly_rootfs`, `privileged` |
| `cloud_resources` | `CLOUD_RESOURCE`（若 `node_id` 在 `crown_jewel_ids` 则升级 `CROWN_JEWEL`） | `service`, `network_scope` |
| `iam_roles` | `IAM_ROLE` | `permissions` (`list[str]`) 等 |
| `crown_jewels` | `CROWN_JEWEL` | `sensitivity`, `network_scope` |
| `edges` | `SecurityEdge` | 每项需含 `source_id`, `target_id`, `relation`（全部 16 个 `RelationType`：`EXPOSES` / `CALLS` / `GUARDED_BY_AUTH` / `DEPLOYED_ON` / `PROTECTED_BY` / `ALLOWS_TRAFFIC` / `EXPOSED_TO` / `ASSUMES_ROLE` / `CAN_ASSUME_ROLE` / `CAN_ACCESS` / `HAS_VULNERABILITY` / `HAS_RULE` / `HAS_BASELINE` / `MONITORED_BY` / `DETECTED_BY` / `OBSERVED_AS`）, 可选 `summary`、`requires_all` |

> **关键行为**：当 `egress_open=False` **且** `readonly_rootfs=True` 时，`gate-p2-persistence = BLOCKED`；否则 `BYPASSED`。当 `NETWORK_ENTRY.isolated=True` 且 `public_exposed=False` 时，`gate-p3-perimeter = BLOCKED`。当 `INGRESS_ROUTE.waf_enabled` 显式设为 `False` 时，不会绑定 WAF 策略。

**最小规范化云拓扑 JSON 示例：**

```json
{
  "network_entries": [
    {"node_id": "net-internet", "name": "Public ALB", "public_exposed": true, "cidr": "0.0.0.0/0"}
  ],
  "ingress_routes": [
    {"node_id": "ing-orders", "name": "Orders Ingress", "path_prefix": "/api/v1/orders", "service": "orders-api", "waf_policy_id": "waf-orders"}
  ],
  "containers": [
    {"node_id": "ctr-orders", "name": "orders-api:1.4", "service": "orders-api", "image": "orders-api:1.4", "egress_open": true, "readonly_rootfs": false, "privileged": true}
  ],
  "iam_roles": [
    {"node_id": "OrdersAdminRole", "name": "OrdersAdminRole", "permissions": ["rds-data:*"]}
  ],
  "crown_jewels": [
    {"node_id": "rds-orders-prod", "name": "Orders Prod DB", "sensitivity": "critical"}
  ],
  "edges": [
    {"source_id": "net-internet", "target_id": "waf-orders", "relation": "ALLOWS_TRAFFIC"},
    {"source_id": "ctr-orders", "target_id": "OrdersAdminRole", "relation": "ASSUMES_ROLE"},
    {"source_id": "OrdersAdminRole", "target_id": "rds-orders-prod", "relation": "CAN_ACCESS"}
  ]
}
```

#### 在线只读拉取（N4-1 · `provider: k8s | kubernetes | aws-iam | aws_iam | aws`，`mode: online_readonly`）

- **Kubernetes**（`provider: k8s | kubernetes`）：`options.api_base_url`（必填，如 `https://k8s.example.internal:6443`）、`options.token_env`（默认 `K8S_TOKEN`——**环境变量名**；值写入 `.env.local`）、`cluster`、`network_scope`、`verify_tls`、`ca_bundle`、`timeout`。适配器**仅发 GET**（namespaces、deployments、pods、service accounts、RBAC roles/bindings、NetworkPolicies、Ingresses），经 `wallfacer source pull` 把 `k8s-live-snapshot.json` 写入 `location`。
- **AWS IAM**（`provider: aws-iam | aws_iam | aws`）：`options.api_base_url`（默认 `https://iam.amazonaws.com`）、`network_scope`、`verify_tls`、`ca_bundle`、`timeout`；`secret_env_keys` 保存凭证**环境变量名**（`AWS_ACCESS_KEY_ID`、`AWS_SECRET_ACCESS_KEY`）。只允许 `Get*`/`List*`/`Describe*` 动词；导出为 `aws-iam-live-snapshot.json`。
- 两种快照都由同一个 `CloudCollector` 归一化，与离线清单产出完全一致的图节点。

#### 分支 2：自建 Nginx 反向代理配置（`provider: nginx | nginx-proxy` · `NginxProxyCollector`）

- 直接读取原生 `nginx.conf` / `conf.d/*.conf` / `*.nginx`，自动解析 `upstream`、`server`（`listen`、`server_name`）、`location <prefix>`（`proxy_pass`、`rewrite`），生成 `deployment_kind: "self_hosted_proxy"` 的 `INGRESS_ROUTE` 节点（含 `path_prefix`、`rewrite_target`、`upstream_targets`）。
- 常用 `source.options`：`host_id`（非空时自动生成 `INGRESS_ROUTE -[DEPLOYED_ON]-> host_id`）、`host`、`service`、`network_scope`、`waf_policy_id`、`network_entry_id`（非空时生成 `EXPOSED_TO` 边）、`public`（可选布尔）、`waf_enabled`（可选布尔）。

### 3.4 WAF 规则与策略（`layer: waf` · [`WafCollector`](../../src/wallfacer/collectors/waf.py) / [`SafeLineSnapshotExporter`](../../src/wallfacer/collectors/live/safeline.py)）

`WafCollector` 根据文件后缀分发：

1. **原生 Coraza / ModSecurity `.conf`**：
   - 解析 `SecRuleEngine On|DetectionOnly|Off`（分别映射为策略 `mode`: `"block"` / `"detection_only"` / `"off"`；未声明时默认 `"block"`）与 `SecRule <vars> "<op>" "<actions>"`（提取 `id:<n>`、`msg:'...'`、`tag:'...'`、`t:<transform>` 与动作 `deny|drop|block|pass|allow`）。
   - `source.options` 支持 `policy_id`（缺省 `waf-<stem>`）、`service`、`scope_path`（缺省 `"/"`）。
2. **规范化 WAF 策略 `.json`**：

| 字段 | 所属层级 | 必填 | 允许值 / 说明 |
| --- | --- | :---: | --- |
| `policy_id` | 策略顶层 | 建议必填 | 策略 ID（缺省取 `options.policy_id` 或 `waf-<stem>`） |
| `name` | 策略顶层 | 可选 | 策略名称 |
| `mode` | 策略顶层 | 建议必填 | **`"block"` \| `"detection_only"` \| `"off"`**（默认 `"block"`；注意是 **`detection_only`**，不是 `detect_only`） |
| `service` | 策略顶层 | 建议必填 | 关联应用服务名（缺省取 `options.service`） |
| `scope_path` | 策略顶层 | 可选 | 生效路径前缀，默认 `"/"` |
| `rules[]` | 策略顶层 | 可选 | 规则列表，每项建议含 `rule_id`、`variables`、`operator`、`action`（`"deny"`/`"log"` 等）、`transforms`（`list[str]`，如 `["urldecode"]`）、`tags`（`list[str]`，如 `["attack-sqli"]`）、`msg` |

3. **在线只读拉取（`provider: safeline | safeline-ce | chaitin`，`mode: online_readonly`）**：
   - `options`：`api_base_url`（必填，如 `https://127.0.0.1:9444`）、`username`（默认 `"admin"`）、`service`、`policy_id`、`verify_tls`（默认 `bool(ca_bundle)`）、`ca_bundle`、`timeout`（默认 `30`）。
   - `secret_env_keys`：`["SAFELINE_PASSWORD"]`（值放 `.env.local`）。
   - 通过 `wallfacer source pull --workspace <dir>` 只读导出到 `location` 目录后再 `source sync`。

**最小规范化 WAF JSON 示例：**

```json
{
  "policy_id": "waf-orders",
  "name": "Orders Coraza WAF",
  "mode": "block",
  "service": "orders-api",
  "scope_path": "/api/v1/orders",
  "rules": [
    {
      "rule_id": "942100",
      "variables": "ARGS",
      "operator": "@detectSQLi",
      "action": "deny",
      "transforms": ["lowercase", "urldecode"],
      "tags": ["attack-sqli"],
      "msg": "SQL Injection Attack Detected"
    }
  ]
}
```

### 3.5 EDR 运行态与策略（`layer: edr` · [`EdrCollector`](../../src/wallfacer/collectors/edr.py) / [`WazuhSnapshotExporter`](../../src/wallfacer/collectors/live/wazuh.py)）

1. **规范化 EDR JSON**（`location` 为 `.json` 或包含 `*.json` 的目录）：

| 字段 | 所属层级 | 必填 | 允许值 / 说明 |
| --- | --- | :---: | --- |
| `provider` | 顶层 | 可选 | 如 `"crowdstrike-falcon"` / `"defender-edr"` / `"wazuh"` |
| `policies[].policy_id` | `policies[]` | ✅ | 策略唯一 ID |
| `policies[].name` | `policies[]` | 可选 | 策略名称 |
| `policies[].policy_mode` | `policies[]` | 建议必填 | **`"block"` \| `"detect_only"` \| `"off"`**（默认 `"detect_only"`；注意是 **`detect_only`**，不是 `detection_only`） |
| `policies[].covered_tactics` | `policies[]` | 可选 | 覆盖的战术列表，如 `["execution", "lateral_movement"]`（额外属性均原样保留） |
| `agents[].agent_id` | `agents[]` | ✅ | 探针实例 ID |
| `agents[].name` | `agents[]` | 可选 | 探针名称 |
| `agents[].agent_status` | `agents[]` | 建议必填 | **`"online"` \| `"offline"`**（默认 `"online"`；仅 `"online"` + 关联 `"block"` 策略可阻断 `gate-p1-edr`） |
| `agents[].host` / `ip` / `private_ip` | `agents[]` | 建议填主机识别或 `service` | 与 `HOST`/`CONTAINER` 对齐（`EdrCollector` 原样保留 `ip`/`private_ip`/`address` 等扩展键） |
| `agents[].service` / `cluster` | `agents[]` | 建议填至少一项 | 与 `CONTAINER`/`HOST` 按 `service` 或 `cluster` 对齐 |
| `agents[].version` | `agents[]` | 可选 | 探针版本号 |
| `agents[].policy_id` | `agents[]` | 建议必填 | 绑定的策略 ID，自动生成 `agent -[DETECTED_BY]-> policy` 边（若策略未在 `policies[]` 中声明且 agent 上附带了 `policy_mode`，会自动创建隐式 `EDR_POLICY`） |

2. **在线只读拉取（`provider: wazuh | wazuh-manager | oss-edr`，`mode: online_readonly`）**：
   - `options`：`api_base_url`（必填，如 `https://127.0.0.1:55000`）、`username`（默认 `"wazuh-wui"`）、`service`、`policy_id`、`verify_tls`、`ca_bundle`、`timeout`。
   - `secret_env_keys`：`["WAZUH_API_PASSWORD"]`（值放 `.env.local`）。
   - **运行时告警存储（可选，实弹验证用）**：`options.indexer_url`（如 `https://127.0.0.1:9200`）+ `options.indexer_username`（默认 `"admin"`）。声明后，`verification.sandbox: live` 会在探针窗口内**只读**查询该告警存储（`wazuh-alerts-*`），为 `gate-p1-edr` 提供**运行时证据**（`edr_silent_observed` / `edr_detect_only_observed` / `edr_block_observed`）而不是只有姿态快照。
     - 告警查询归属到**监控该链条靶机工作负载**的智能体：按图谱关系 `DEPLOYED_ON → MONITORED_BY` 解析（无该关系时回退爆炸半径扫描），避免同库多智能体时张冠李戴。
     - **凭证只认环境变量名**：`WAZUH_INDEXER_USER` / `WAZUH_INDEXER_PASSWORD`（值放 `.env.local`）；也可用 `verification.options.edr_indexer_password_env` 指定别的变量名；`verification.options.edr_indexer_url` 可覆盖来源声明的地址。**manifest 内不得出现明文口令。**

**最小规范化 EDR JSON 示例：**

```json
{
  "provider": "crowdstrike-falcon",
  "policies": [
    {
      "policy_id": "edr-policy-orders",
      "name": "Orders Detect Only Policy",
      "policy_mode": "detect_only",
      "covered_tactics": ["execution", "discovery"]
    }
  ],
  "agents": [
    {
      "agent_id": "edr-agent-orders",
      "service": "orders-api",
      "host": "orders-node-01",
      "agent_status": "online",
      "policy_id": "edr-policy-orders",
      "version": "7.14.0"
    }
  ]
}
```

---

## 4. 跨层自动对齐连接键速查表（[`DEFAULT_ALIGNMENT_RULES`](../../src/wallfacer/graph/aligner.py)）

`DeterministicEntityAligner.align()` 按固定 9 条规则在各层节点之间自动缝合有向边。**隔离域硬约束**：若两个节点均设置了非空的 `network_scope` 且值不相等（大小写不敏感），确定性规则**拒绝跨隔离域对齐**。

| 顺序 | 规则 ID | 源节点 → 目标节点 | 生成边 | 自动匹配条件（连接键） |
| :---: | --- | --- | --- | --- |
| 1 | `ingress_exposes_endpoint` | `INGRESS_ROUTE → CODE_ENDPOINT` | `EXPOSES` | 若双方均有 `service` 需相等；满足其一：① `ep.path` 以 `ing.path_prefix`（或 `path`）段匹配；② `ing.rewrite_target` 归一化前缀匹配 `ep.path`；③ 无前缀/改写配置时 `service`（或 `app`）相等 |
| 2 | `waf_protects_ingress` | `WAF_POLICY → INGRESS_ROUTE` | `PROTECTED_BY` | 若 `ing.waf_enabled is False` 则跳过；否则 `ing.waf_policy_id` 命中 `waf.node_id` / `waf.policy_id`，或 `service` 相等且 `ing.path_prefix` 以 `waf.scope_path` 开头 |
| 3 | `code_deployed_on_container` | `CODE_SINK / CODE_ENDPOINT → CONTAINER` | `DEPLOYED_ON` | 双方 `service`（或 `app`）非空且相等 |
| 4 | `container_deployed_on_host` | `CONTAINER → HOST` | `DEPLOYED_ON` | `host` / `hostname` / `ip` / `private_ip` / `address`（含 `HOST.name`）集合存在交集 |
| 5 | `runtime_has_baseline` | `CONTAINER / HOST → BASELINE_CONTROL` | `HAS_BASELINE` | `image` 相等，或 `service` 相等，或主机身份键有交集 |
| 6 | `runtime_monitored_by_edr` | `CONTAINER / HOST → EDR_AGENT` | `MONITORED_BY` | 主机身份键有交集，或 `service` 相等，或 `cluster` 非空且相等 |
| 7 | `proxy_ingress_deployed_on_host` | `INGRESS_ROUTE → HOST` | `DEPLOYED_ON` | `ing` 具有 `deployment_kind="self_hosted_proxy"` 或非空 `host_id` / `host`，且匹配 `HOST.node_id` 或主机身份键 |
| 8 | `deployment_binding_stitching` | `DeploymentBinding` 指定节点 | `DEPLOYED_ON` / `EXPOSES` / `ASSUMES_ROLE` / `ALLOWS_TRAFFIC` | 消费 `wallfacer.yaml` 的 `deployment_bindings[]`（优先于第 9 条执行以便同宿主查找可见） |
| 9 | `ingress_upstream_traffic` | `INGRESS_ROUTE → HOST / CONTAINER / INGRESS_ROUTE` | `ALLOWS_TRAFFIC` | 解析 `ing.upstream_targets[]`：`127.0.0.1`/`localhost`/`::1` 解析同宿主容器/主机（按端口过滤）；IP 字面量匹配目标 `private_ips`/`public_ips`/`private_ip`/`public_ip`/`ip`；主机名匹配 `service`/`host`/`name`/`node_id` |

### Agent 最易踩坑点对照

1. **枚举名细微差异**：
   - WAF 观察模式是 **`detection_only`**（`WAF_POLICY.attributes.mode`）；
   - EDR 观察模式是 **`detect_only`**（`EDR_POLICY.attributes.policy_mode`）；
   - 基线通过/失败状态是 **`passed` / `failed`**（而非 `true` / `false`）。
2. **`network_scope` 不一致导致零对齐**：若仅部分层写了 `network_scope: prod-vpc`，另一层未写（为空），两者可以兼容对齐；但若分别写成 `vpc-a` 与 `vpc-b`，则必然断链。
3. **自建 Nginx 回环上游（`proxy_pass http://127.0.0.1:8080`）**：必须通过 `options.host_id` / `options.host`（或 `deployment_bindings`）标明 Nginx 与目标容器处于同一 `HOST`，规则 #9 才能把 `127.0.0.1` 落回正确的同宿工作负载。
4. **`CODE_ENDPOINT` 与 `CODE_SINK` 断链**：SARIF 文件中的 `artifactLocation.uri` 若为扫描器容器内绝对路径，务必在 `wallfacer.yaml` 的 `repo_paths` 中配置正确的本地仓库目录名，使 `CodeCollector` 能将其归一化为 `{repo_id}/{rel_path}` 并补出 `CALLS` 边。

---

## 5. Agent 准备输入后的端到端自检流程

生成完 `<workspace>` 下的 `wallfacer.yaml` 与 `sources/` 后，按顺序执行以下命令验证接入质量（全部可输出结构化 JSON）：

```bash
# 1. 自省所有可用连接器规格与推荐参数
PYTHONPATH=src python3 -m wallfacer.cli source catalog

# 2. 若配置了 online_readonly 数据源（safeline / wazuh），先校验凭据环境变量再只读拉取
PYTHONPATH=src python3 -m wallfacer.cli source check --workspace <workspace>
PYTHONPATH=src python3 -m wallfacer.cli source pull --workspace <workspace>

# 3. 同步所有 5 层数据源入图谱
PYTHONPATH=src python3 -m wallfacer.cli source sync --workspace <workspace> --format json

# 4. 执行跨层对齐（若含非标准 Compose/Helm/Dockerfile，可追加 --use-llm 启用 ConfigReconAgent）
PYTHONPATH=src python3 -m wallfacer.cli align --workspace <workspace> --format json

# 5. 检查 status：确认无 source ERROR 且 unaligned_node_ids 为空或仅余预期孤立节点
PYTHONPATH=src python3 -m wallfacer.cli status --workspace <workspace> --format json

# 6. 触发逆推推导与沙箱/闭环评估（默认本地安全沙箱，不碰生产）
PYTHONPATH=src python3 -m wallfacer.cli run --workspace <workspace> --verify --close --format json
```


---

## 6. 开放标准漏斗与通用抽象契约（现行正式契约 — N7 已交付）

### 6.1 设计原则：沙漏式接入（拒绝厂商专有在线 API 蔓延）

商业蓝队产品（Microsoft Defender、Qualys、CrowdStrike、Tenable、Wiz、Snyk、GitHub Advanced Security、AWS Security Hub）**不通过**核心仓库维护的专有在线 API 拉取器接入。Cyber Wallfacer 采用**开放标准漏斗（Open-Standards Funnel）**：

- **输入侧**收敛为 **5 个开放标准 / 求值后 IR 契约**，直接映射至 5 个数据层（`code`、`host`、`cloud`、`waf`、`edr`）与增量引擎的 4 轴 `AssetManifest`（`code`、`config`、`rules`、`vulnerabilities`）。
- **输出侧**固化为 **3 个标准蓝队产物**（`report.sarif.json`、`vex.openvex.json`、`risk_delta.json`），直接接入 GitHub Code Scanning、VEX 消费管线与 PR CI 门禁。

### 6.2 五大开放标准输入契约（`N7-1` / `N7-2`）

| 标准 / 通用 IR | 目标 `(layer, provider)` | `AssetManifest` 轴 | 典型上游产出方 | 核心图谱映射 |
| --- | --- | --- | --- | --- |
| **SARIF 2.1.0** | `(code, sarif)` | `vulnerabilities` | CodeQL、Semgrep、Snyk Code、Checkmarx、Defender DevOps | `runs[].results[]`（`ruleId`、`locations[].physicalLocation`、`partialFingerprints`）→ `CodeVuln` / 缺陷锚点 |
| **CycloneDX 1.5+（SBOM 与 VEX）** | `(host, cyclonedx)` 或 `(code, cyclonedx)` | `vulnerabilities` | Trivy、Syft/Grype、Dependency-Track、Qualys、GitHub SBOM | `components[].purl` + `vulnerabilities[].{id, affects, analysis}` → `SoftwarePackage`、`CVE` 及既有 VEX 声明 |
| **OCSF（`2002` 漏洞 / `2003` 合规）** | `(host\|cloud\|edr, ocsf)` | `vulnerabilities` / `config` | AWS Security Hub、Wazuh OCSF 导出、CrowdStrike/Defender SIEM 导出 | `finding_info`、`vulnerabilities[]`、`resources[]`、`cloud` → `HostVuln` / `CloudMisconfig` / 运行时告警上下文 |
| **求值后 IaC IR**（`terraform show -json`、`terraform.tfstate`、渲染后的 K8s YAML） | `(cloud, iac_ir)` | `config` | `terraform plan` + `terraform show -json`、`helm template`、`kustomize build` | `planned_values` / `resources[]` / 渲染后 K8s 对象 → `CloudResource`、`Exposure`、`IAMRole`、`PolicyRule`（不做原始 HCL/Helm 求值） |
| **网关与策略 IR**（`IngressRoute` / `PolicyRule`） | `(cloud\|waf, gateway_ir)` | `config` / `rules` | Nginx、Envoy、Traefik、Caddy、K8s Ingress/Gateway API、WAF 规则导出 | 归一化 `{match_host, match_path, upstream_target, action, semantic_attrs}` → 兼容 `_RULE_SEMANTIC_ATTRS` 差分的 `ProxyRoute` / `WafRule` |

### 6.3 三大标准输出契约（`N7-3`）

| 输出产物 | CLI / CI 入口 | 下游消费方 | 必备语义 |
| --- | --- | --- | --- |
| **`report.sarif.json`**（SARIF 2.1.0） | `wallfacer export --format sarif` | GitHub Code Scanning / Security 面板 | 将实证攻击链映射为 `results[]`，附带 `codeFlows`（入口 → 跳板 → 汇点）及 `properties.evidence_tier`（`runtime_proven`、`code_confirmed`、`hardening_hypothesis`） |
| **`vex.openvex.json`**（OpenVEX） | `wallfacer export --format openvex` | SBOM/VEX 分诊与合规管线 | 输出引用 `HttpReceipt` / `FindingCritic` 实证依据的 `not_affected`（`vulnerable_code_not_in_execute_path` / `inline_mitigations_already_exist`）或 `affected` 声明 |
| **`risk_delta.json` + Markdown** | `wallfacer run --incremental` / GitHub Action | PR 差异门禁与蓝队分诊 | 报告 `newly_reachable_cves`、`revived_chains`、`resolved_chains` 与 `preserved_cve_chains`，不重审未受影响资产 |

> **实现说明（`N7-3`）：** 仓库已内置 [`src/wallfacer/cli/sarif.py`](../../src/wallfacer/cli/sarif.py)（支撑 `wallfacer run --format sarif`）。`wallfacer export --format sarif|openvex` 在复用并增强该序列化器（补齐 `EvidenceTier` 与 `codeFlows`）的基础上统一出口，不重复编写第二套 SARIF 写入器。

### 6.4 商业工具与社区插件接入策略（`N7-4`）

1. **标准离线导出优先**：任何支持导出 SARIF 2.1.0、CycloneDX 1.5+ 或 OCSF `2002`/`2003` 的商业扫描器、CSPM 或 EDR 均可零定制代码开箱接入。
2. **先求值再入图**：CI 流水线应在调用 Wallfacer 前先执行 `terraform show -json` 或 `helm template` / `kustomize build`，确保 Wallfacer 消费确定性的求值结果。
3. **通过 `entry_points` 挂载外部插件**：专有在线 API 拉取器应作为独立外部包通过 `wallfacer.collectors` Python `entry_points` 组注册（返回 `(collector, ConnectorSpec)`）。`default_connector_registry()` 在加载时强制执行两道安全校验：
   - 只读 `ConnectorSpec` 与凭证卫生校验（`secret_env_keys` 必须为大写环境变量名，且规格元数据不得包含明文令牌或凭据）。
   - 内置保护：禁止注册通配 `(layer, "*")` 或覆盖既有内置 provider 名称与别名。
   - 最小离线插件模板见 [`examples/plugins/sample-offline-adapter/`](../../examples/plugins/sample-offline-adapter/)。
