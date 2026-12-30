# Phase 1 Input Contract and Data Ingestion Specification (for Agent / LLM)

> This document is the **field-level authoritative input contract of Cyber Wallfacer Phase 1 (data collection, Workspace sync and cross-layer graph alignment)**, written for Coding Agents, security orchestration agents or human engineers who need to automatically inventory a target environment and generate the input files.  
> Related documents: [System Architecture Design](ARCHITECTURE.md) · [Product Requirements Document](PRD.md) · [Security Specification and Repository Conventions](../AGENTS.md) · Minimal complete example: [`examples/orders-benchmark/`](../examples/orders-benchmark/wallfacer.yaml)

---

## 1. Agent Onboarding Decisions and Workspace Layout

### 1.1 Standard Directory Structure

A project Workspace is an independent directory with the following standard layout:

```text
<workspace>/
├── wallfacer.yaml            # [Required] Master entry manifest (never write any plaintext secret/password/Token)
├── .env.local                # [Optional, local online pull only] Read-only credentials KEY=VALUE, already listed in .gitignore
├── .env.local.example        # Auto-generated credential environment variable template
├── repos/                    # Application source directory to analyze (corresponds to wallfacer.yaml repo_paths)
├── sources/
│   ├── code/                 # SARIF 2.1.0 reports (*sarif*.json or *.sarif)
│   ├── baseline/             # Trivy JSON or normalized host/container baseline JSON
│   ├── cloud/                # Terraform JSON / K8s YAML / Nginx *.conf / normalized cloud topology JSON
│   ├── waf/                  # Coraza/ModSecurity *.conf or normalized WAF policy JSON (or safeline export directory)
│   └── edr/                  # Normalized EDR JSON (or wazuh export directory)
└── probes/                   # [Optional] Phase 2/3 live probe profile (e.g. juice-shop.probes.json)
```

### 1.2 Agent Selection and Generation Priority Rules

When preparing data for the same layer, **prefer placing the native output of standard tools directly, and only generate normalized JSON when upstream has no native parser**:

1. **Code and vulnerabilities (`layer: code`)**: place the local source repository into `repo_paths` + place **SARIF 2.1.0** files such as Semgrep/CodeQL into `sources/code/`.
2. **Host configuration and image/system vulnerabilities (`layer: host`)**: prefer exporting **`trivy image/fs -f json`**; for Defender/Qualys/in-house baseline scripts, convert to normalized baseline JSON (§3.2).
3. **Cloud topology, IAM and self-hosted proxies (`layer: cloud`)**: prefer **`terraform show -json`**, **Kubernetes `Ingress`/`Deployment` YAML** or the raw **`nginx.conf` / `conf.d/*.conf`** (`provider: nginx`); when there is no native format or the topology is mixed, generate normalized cloud topology JSON (§3.3).
4. **WAF rules and policies (`layer: waf`)**: prefer the native **Coraza/ModSecurity `.conf`** or configure **`provider: safeline` + `mode: online_readonly`** and pull via `wallfacer source pull`; convert cloud WAF/other gateways to normalized WAF JSON (§3.4).
5. **EDR runtime state and policies (`layer: edr`)**: for Wazuh, configure **`provider: wazuh` + `mode: online_readonly`** and pull; convert other EDRs (CrowdStrike/Defender EDR/Aliyun Security Center/Falco etc.) to normalized EDR JSON (§3.5).
6. **Fallback for non-standard configuration files**: for configuration outside Terraform/K8s/Nginx/Coraza (such as `docker-compose.yml`, Helm values, `Dockerfile`, Envoy configuration), drop the files into the workspace and then let `ConfigReconAgent` autonomously read the on-disk files via `wallfacer align --use-llm` and write cross-layer edges carrying `file:line` evidence.

### 1.3 Credential Isolation Hard Rules (enforced by `manager.py`)

- If any `source.options` key name in `wallfacer.yaml` matches `api_key|secret|password|passwd|token|private_key|access_key` (case-insensitive, underscores or hyphens allowed) and holds a non-empty string, `LocalWorkspaceManager` will **refuse to load/save outright** and raise `ValueError`.
- Every entry in `secret_env_keys` **must** be a valid environment variable name (strictly matching the regex `^[A-Za-z_][A-Za-z0-9_]*$`, e.g. `SAFELINE_PASSWORD`, `WAZUH_API_PASSWORD`); plaintext passwords are strictly forbidden.
- Plaintext credentials may only be written to `.env.local` at the workspace root (`KEY=VALUE`) or to runtime environment variables.

---

## 2. Master Entry Manifest Contract: `wallfacer.yaml`

Parsed by [`LocalWorkspaceManager`](../src/wallfacer/workspace/manager.py) (supports standard YAML, and falls back to a JSON subset when PyYAML is unavailable).

### 2.1 Top-Level Fields

| Field | Type | Required | Description |
| --- | --- | :---: | --- |
| `project_id` | `string` | ✅ | Workspace isolation key (all graph nodes/edges/attack chains are isolated by this ID) |
| `name` | `string` | ✅ | Workspace display name |
| `repo_paths` | `list[string]` | Optional | List of application source roots (relative to the workspace path or absolute paths). During sync, if `source.options` does not explicitly override it, each data source's `options.repo_paths` is injected automatically |
| `crown_jewel_ids` | `list[string]` | Optional | List of `node_id` values for critical assets (Crown Jewels). Automatically injected into each data source's `options.crown_jewel_ids`, so that the cloud collector promotes the corresponding assets to `NodeType.CROWN_JEWEL` |
| `crown_jewel_candidates` | `list[string]` | Optional (written by discovery) | Crown Jewel candidates proposed by `discover_workspace` from explicit cloud snapshot metadata (`crown_jewels`, or `resources` marked `crown_jewel` / critical sensitivity) for human confirmation; candidates are not declared Crown Jewels until promoted into `crown_jewel_ids` |
| `sources` | `list[DataSourceConfig]` | ✅ (may be an empty list) | Manifest of the connected data sources |
| `deployment_bindings` | `list[DeploymentBinding]` | Optional | Explicitly declares the binding between "source service ↔ Ingress/self-hosted proxy/container/host/IAM Role" (used for deterministic forced stitching when naming differs across layers) |
| `verification` | `VerificationConfig` | Optional | Phase 2/3 verifier configuration: `sandbox` (default `"local_rule"`), `probe_profile`, `options`, `environment` (`template`/`file`/`overrides`/`state_dir`) |
| `llm` | `LLMPoolConfig` | Optional | Multi-provider model pool: `default_role` (`planner` \| `worker`) and `providers[]` (`provider_id`, `base_url`, `model`, `api_key_env`, `priority`, `roles`, `cooldown_seconds`, `timeout_seconds`, `max_retries`). Only credential **environment variable names** are allowed, and `api_key_env` may be omitted for a provider that needs no credential (a local vLLM or Ollama endpoint); the Planner reaches the strong reasoning tier while the retrieval/extraction workers reach the cheap or local tier, a request error (`400`/`422`) fails fast, and a transient failure (`408`/`429`/`5xx`/timeout) or a provider fault (`401`/`402`/`403`/`404`) fails over to the next provider. The candidates of a role are tried in the global `priority` order (a provider bound to another role is never used, an unscoped provider is tried in the same sequence), a provider whose credential environment variable is not set is skipped and reported instead of aborting the pool, the pool is only rejected when no provider remains usable, and `max_retries` defaults to `2`, the same as the single-provider client (those in-client retries cost the client backoff before the pool can fail over, so a manifest that wants an immediate failover declares `max_retries: 0`) |

### 2.2 `sources[]` (`DataSourceConfig`) Fields and the `(layer, provider)` Routing Table

| Field | Type | Required | Default / Enum Constraint | Description |
| --- | --- | :---: | --- | --- |
| `source_id` | `string` | ✅ | — | Unique data source identifier within the workspace, e.g. `src-code` |
| `layer` | `string` | ✅ | `code` | `waf` | `host` | `edr` | `cloud` | `identity` | Control plane layer (`ControlLayer`) |
| `provider` | `string` | ✅ | See the table below | Case-insensitive; on exact-match failure it falls back to the same-layer `(layer, "*")` default normalization parser |
| `mode` | `string` | Optional | `offline_snapshot` | `online_readonly` (default `offline_snapshot`) | Offline file/directory consumption or read-only pull from the online control plane |
| `location` | `string` | Recommended | `""` | Local file or directory path (relative to `<workspace>` or absolute); for `online_readonly` (SafeLine/Wazuh), the directory where `wallfacer source pull` writes the exported snapshots |
| `secret_env_keys` | `list[string]` | Optional | `[]` | List of **environment variable names** for the read-only credentials required by online data sources |
| `status` | `string` | Optional | `unconfigured` | `connected` | `synced` | `error` (default `unconfigured`) | Updated only by `source check` / `source sync` |
| `options` | `map` | Optional | `{}` | Configuration items passed to the corresponding collector (plaintext credentials forbidden) |

**Built-in `(layer, provider)` routing and alias list (corresponding to `collectors/registry.py`):**

| `layer` | Registered primary `provider` | Supported aliases (case-insensitive) | Supported `mode` | Recommended `options` |
| --- | --- | --- | --- | --- |
| `code` | `*` | `semgrep`, `python-ast`, `codeql`, any fallback | `offline_snapshot` | `service`, `repo_paths` |
| `host` | `*` | `trivy`, `defender`, `qualys`, any fallback | `offline_snapshot` | `service`, `host`, `image`, `network_scope` |
| `cloud` | `*` | `json`, `terraform`, `aliyun`, `gcp`, any fallback | `offline_snapshot` | `network_scope`, `cluster`, `crown_jewel_ids` |
| `cloud` | `k8s` | `kubernetes` | `online_readonly`, `offline_snapshot` | `api_base_url`, `token_env`, `cluster`, `network_scope`, `verify_tls`, `ca_bundle`, `timeout` |
| `cloud` | `aws-iam` | `aws_iam`, `aws` | `online_readonly`, `offline_snapshot` | `api_base_url`, `network_scope`, `verify_tls`, `ca_bundle`, `timeout` |
| `cloud` | `nginx` | `nginx-proxy` | `offline_snapshot` | `host_id`, `host`, `service`, `network_scope`, `waf_policy_id`, `network_entry_id`, `public`, `waf_enabled` |
| `waf` | `*` | `coraza`, `modsecurity`, `aws-waf`, `aliyun-waf`, any fallback | `offline_snapshot` | `policy_id`, `service`, `scope_path` |
| `code` | `sarif` | `sarif-2.1.0` | `offline_snapshot` | `service`, `repo_paths` (N7 `collectors/standards/sarif.py`) |
| `host` | `cyclonedx` | `cdx`, `sbom`, `vex` | `offline_snapshot` | `service`, `image`, `network_scope` (N7 `collectors/standards/cyclonedx.py`) |
| `host\|cloud\|edr` | `ocsf` | `ocsf-2002`, `ocsf-2003` | `offline_snapshot` | `network_scope`, `service` (N7 `collectors/standards/ocsf.py`) |
| `cloud` | `iac_ir` | `iac-ir`, `terraform-show`, `k8s-rendered` | `offline_snapshot` | `network_scope`, `cluster`, `crown_jewel_ids` (N7 `collectors/standards/iac_ir.py`) |
| `cloud\|waf` | `gateway_ir` | `gateway-ir`, `proxy-ir`, `policy-ir` | `offline_snapshot` | `service`, `network_scope`, `policy_id` (N7 `collectors/standards/gateway_ir.py`) |
| `waf` | `safeline` | `safeline-ce`, `chaitin` | `online_readonly`, `offline_snapshot` | `api_base_url`, `username`, `policy_id`, `service`, `verify_tls`, `ca_bundle`, `timeout` |
| `edr` | `*` | `crowdstrike`, `defender-edr`, `aliyun-sas`, `falco`, any fallback | `offline_snapshot` | `host`, `service`, `cluster` |
| `edr` | `wazuh` | `wazuh-manager`, `oss-edr` | `online_readonly`, `offline_snapshot` | `api_base_url`, `username`, `policy_id`, `verify_tls`, `ca_bundle`, `timeout`, `indexer_url`, `indexer_username` |

### 2.3 `deployment_bindings[]` (`DeploymentBinding`) Fields

When the source service name differs from the container/host/proxy naming, use `deployment_bindings` to explicitly stitch the cross-layer edges (the generated edges carry `origin: "manual_override"`):

| Field | Type | Required | Purpose |
| --- | --- | :---: | --- |
| `binding_id` | `string` | ✅ | Unique ID of the binding entry |
| `service` | `string` | Optional | The `service` (or `app`) label matched against `CODE_ENDPOINT` / `CODE_SINK` / `CONTAINER` |
| `repo_path` | `string` | Optional | Filters `CODE_ENDPOINT` / `CODE_SINK` by source file path prefix (e.g. `repos/orders-api`) |
| `network_scope` | `string` | Optional | Isolation domain filter key; when non-empty only hosts/proxies with the same `network_scope` match |
| `deployment_kind` | `string` | Optional | Describes the deployment form (e.g. `self_hosted_proxy`, `kvm-vm`, `k8s`) |
| `ingress_ids` | `list[string]` | Optional | List of `node_id` values of explicitly associated `INGRESS_ROUTE` nodes, linking `INGRESS_ROUTE -[EXPOSES]-> CODE_ENDPOINT` |
| `proxy_host` | `string` | Optional | Host identifier where the proxy runs (matching the `node_id`, `name` or IP of `HOST`), linking `INGRESS_ROUTE -[DEPLOYED_ON]-> HOST` and `ALLOWS_TRAFFIC` |
| `container_ids` | `list[string]` | Optional | List of `node_id` values of explicitly matched `CONTAINER` nodes |
| `host_ids` | `list[string]` | Optional | List of `node_id`, `name` or IP values of explicitly matched `HOST` nodes |
| `image` | `string` | Optional | Matches `CONTAINER` by exact `image` |
| `cluster` / `namespace` | `string` | Optional | Matches K8s `CONTAINER` by `cluster` / `namespace` (must be combined with `service`) |
| `iam_role_id` | `string` | Optional | `node_id` of the target `IAM_ROLE` node, establishing `ASSUMES_ROLE` edges for the matched containers and hosts |
| `notes` | `string` | Optional | Human/Agent notes |

### 2.4 Minimal Complete `wallfacer.yaml` Example (all 5 layers)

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

## 3. Field-Level Input Contract for the Five Data Source Layers

### 3.1 Code and Code Vulnerabilities (`layer: code` · [`CodeCollector`](../src/wallfacer/collectors/code.py))

- **File discovery rules**:
  - When `location` is a file, parse that SARIF directly; when it is a directory, scan `**/*.sarif` and `**/*.json` whose file name contains `sarif`.
  - Also scan all `*.py`, `*.ts`, `*.js` under `options.repo_paths` (if it is unset and `location` is a directory, fall back to scanning `location`), automatically extracting Flask/FastAPI/Express routes (`CODE_ENDPOINT`), auth decorators/dependencies/middleware (`AUTH_MIDDLEWARE`, `enforced: true`) and cross-file call chains (`CODE_ENDPOINT -[CALLS]-> CODE_SINK`, maximum Python cross-function call depth 6).
- **Key SARIF fields and extension attributes**:
  - Standard SARIF 2.1.0: `runs[].tool.driver.{name,semanticVersion,rules[].{id,properties.cwe,properties.tags}}`, `runs[].results[].{ruleId,message.text,locations[0].physicalLocation.{artifactLocation.uri,region.{startLine,endLine}}}`.
  - Wallfacer extension fields supported in `results[].properties`:
    - `cwe`: e.g. `["CWE-89"]` (used together with `driver.rules[].properties.cwe` / `tags` for CWE-first normalization)
    - `vuln_type`: explicit vulnerability label (used when no CWE is present)
    - `node_id`: optional, fixed Sink node ID; by default deterministically generated from canonical path + line number + type
    - `sink_name`: optional, node display name (e.g. `"cursor.execute"`)
    - `service`: optional, owning service name (defaults to `source.options.service`)
- **Controlled vulnerability vocabulary (`VulnType`, the exact spelling must be preserved)**:
  - All 17 enum values: `SQLi`, `CMD_INJECTION`, `PATH_TRAVERSAL`, `CODE_EXEC`, `SSRF`, `XSS`, `SSTI`, `XXE`, `DESERIALIZATION`, `OPEN_REDIRECT`, `IDOR`, `AUTH_BYPASS`, `CSRF`, `WEAK_CRYPTO`, `MISCONFIG`, `HARDCODED_SECRET`, `UNKNOWN`.
  - Classification priority: **CWE ID (`CWE-89/564→SQLi`, `CWE-77/78→CMD_INJECTION`, `CWE-22/23/36/73→PATH_TRAVERSAL`, `CWE-94/95/470→CODE_EXEC`, `CWE-284/639/862/863→IDOR`, `CWE-287/306→AUTH_BYPASS`, `CWE-352→CSRF`, `CWE-295/326/327/328/330/338→WEAK_CRYPTO`, `CWE-16/183/942→MISCONFIG`, `CWE-259/321/798→HARDCODED_SECRET`, `CWE-502→DESERIALIZATION`, `CWE-601→OPEN_REDIRECT`, `CWE-611→XXE`, `CWE-918→SSRF`, `CWE-1336→SSTI`, `CWE-79/80→XSS`) > `properties.vuln_type` alias > whole-word heuristic on `ruleId`/`message`**; the original string is always preserved in `vuln_type_raw`.
- **Key gate attributes consumed by the reverse deduction engine**:
  - `CODE_SINK.attributes.false_positive` (`bool`) or `suppressed` (`bool`) or `stale_snapshot` (`bool`): when `True`, that Sink does not enter attack chain reverse deduction.
  - `AUTH_MIDDLEWARE.attributes.enforced` (default `True`): when it is attached to `CODE_ENDPOINT -[GUARDED_BY_AUTH]-> AUTH_MIDDLEWARE` and is `True`, `gate-p3-auth = blocked`.

### 3.2 Host Configuration, Container Baseline and Host Vulnerabilities (`layer: host` · [`BaselineCollector`](../src/wallfacer/collectors/baseline.py))

`location` is a single `.json` or a directory (recursive `*.json`). The parser dispatches automatically by top-level field:

1. **Branch A: native Trivy JSON** (**condition: the JSON top level contains both `"Results"` and `"ArtifactName"`**)
   - Top level: `ArtifactName` (mapped to the `CONTAINER` node `ctr:<ArtifactName>`) and `Results[]`.
   - `Results[].Vulnerabilities[]`: `VulnerabilityID` (`VULNERABILITY`), `PkgName`, `Severity` → generate `HAS_VULNERABILITY` edges.
   - `Results[].Misconfigurations[]`: `ID`, `Title`, `Severity`, `Status` (`"PASS"` → `"passed"`, everything else maps to `"failed"`) → generate `BASELINE_CONTROL` nodes and `HAS_BASELINE` edges.
2. **Branch B: normalized baseline JSON** (common format for Defender / Qualys / in-house baselines)
   - Top-level fields: `provider` (optional, default `"defender"`), `hosts[]` (optional), `controls[]` (optional).
   - `hosts[]` entry fields: `node_id` (**required**), `name` (optional), and any other host attribute (e.g. `hostname`, `private_ip`, `network_scope`, `service`) preserved as-is.
   - `controls[]` entry fields:

| Field | Required | Allowed values / Type | Description |
| --- | :---: | --- | --- |
| `control_id` | ✅ | `string` | Baseline control identifier (e.g. `DEF-PRIV-001`) |
| `node_id` | Optional | `string` | Node ID, defaults to `baseline:<control_id>` |
| `title` | Optional | `string` | Display name, defaults to `control_id` |
| `status` | Recommended | `"passed"` | `"failed"` | `"fail"` | `"open"` | **Note**: `gate-p2-priv-esc` judges `failed`/`fail`/`open` as `BYPASSED` |
| `severity` | Optional | `"CRITICAL"` | `"HIGH"` | `"MEDIUM"` | `"LOW"` | Severity level |
| `service` / `image` / `host` | At least one recommended | `string` | **Cross-layer auto-alignment key**: used to connect automatically to `CONTAINER` / `HOST` |
| `target_node_id` | Optional | `string` | When the host/container `node_id` is known, `target_node_id -[HAS_BASELINE]-> baseline_node` can be generated explicitly |

**Minimal normalized baseline JSON example:**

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

### 3.3 Cloud Environment Configuration, Self-Hosted Proxies and IAM Topology (`layer: cloud` · [`CloudCollector`](../src/wallfacer/collectors/cloud.py) / [`NginxProxyCollector`](../src/wallfacer/collectors/nginx.py))

#### Branch 1: native or normalized cloud/K8s files (`provider: json | terraform | aliyun | gcp | *`; online read-only: `k8s | kubernetes | aws-iam | aws_iam | aws`)

`CloudCollector` consumes `.json` / `.yaml` / `.yml` (YAML supports multi-document `---`) and determines the format automatically from the document content:

1. **Terraform Plan/State JSON** (**condition: contains `"planned_values"` or `"values"`**)
   - Reads `*.root_module.resources[]`, deterministically supporting the following 10 resource classes:
     - Network entry: `aws_security_group` (checks whether `ingress[].cidr_blocks` / `egress[].cidr_blocks` contain `"0.0.0.0/0"`, generating `public_exposed`, `egress_open`, `cidr` for `NETWORK_ENTRY`)
     - Ingress gateway: `aws_lb`, `aws_alb`, `alicloud_slb_load_balancer` (`INGRESS_ROUTE`, `deployment_kind="managed_lb"`)
     - IAM identity: `aws_iam_role` (`IAM_ROLE`)
     - Data and storage: `aws_rds_cluster`, `aws_db_instance`, `aws_s3_bucket` (if `address in crown_jewel_ids` or `values.crown_jewel` is true, promote to `CROWN_JEWEL`, otherwise `CLOUD_RESOURCE`)
     - Compute carriers: `aws_ecs_service` (`CONTAINER`), `aws_instance` (`HOST`, extracting `private_ip` / `private_ips` and `iam_role` → automatically generating `ASSUMES_ROLE` edges)
   - Generic extraction: `vpc_id` / `network_scope` take priority when writing the node's `network_scope`, falling back to `source.options.network_scope` by default.
2. **Kubernetes YAML** (**condition: contains both `"apiVersion"` and `"kind"`**)
   - `kind: Ingress`: reads `metadata.annotations["wallfacer.io/waf-policy"]` and `spec.rules[].http.paths[]`, generating `INGRESS_ROUTE` (`deployment_kind="k8s_ingress"`, `path_prefix`, `service`, `waf_policy_id`, `waf_enabled`).
   - `kind: Deployment`: reads `image`, `securityContext.privileged` and `securityContext.readOnlyRootFilesystem` from `spec.template.spec.containers[]` to generate `CONTAINER`, and generates an `ASSUMES_ROLE` edge when `serviceAccountName` is declared.
3. **Normalized cloud topology JSON / YAML** (fallback generic contract)
   - Supports 7 top-level node arrays (**every element requires `node_id`**, `name` optional, the remaining key/values go straight into `node.attributes`) and 1 explicit edge array:

| Top-level array key | Generated `NodeType` | Key attributes affecting reverse deduction or auto-alignment |
| --- | --- | --- |
| `network_entries` | `NETWORK_ENTRY` | `public_exposed` (`bool`), `isolated` (`bool`), `cidr` (`"0.0.0.0/0"` etc.), `network_scope` |
| `ingress_routes` | `INGRESS_ROUTE` | `path_prefix`, `rewrite_target`, `service`, `waf_policy_id`, `waf_enabled` (`bool`), `upstream_targets` (`list[str]`), `deployment_kind` (`"managed_lb"` | `"self_hosted_proxy"` | `"k8s_ingress"`), `host` / `host_id` |
| `containers` | `CONTAINER` | `service`, `image`, `host` / `host_id`, `private_ips`, `listen_ports`/`port`, `cluster`, `namespace`, `network_scope`, **`egress_open` (`bool`)**, **`readonly_rootfs` (`bool`)**, **`privileged` (`bool`)** |
| `hosts` | `HOST` | `hostname`, `host`, `ip` / `private_ip` / `private_ips`, `listen_ports`/`port`, `network_scope`, `egress_open`, `readonly_rootfs`, `privileged` |
| `cloud_resources` | `CLOUD_RESOURCE` (upgraded to `CROWN_JEWEL` if `node_id` is in `crown_jewel_ids`) | `service`, `network_scope` |
| `iam_roles` | `IAM_ROLE` | `permissions` (`list[str]`) etc. |
| `crown_jewels` | `CROWN_JEWEL` | `sensitivity`, `network_scope` |
| `edges` | `SecurityEdge` | Each item must contain `source_id`, `target_id`, `relation` (all 16 `RelationType` values: `EXPOSES` / `CALLS` / `GUARDED_BY_AUTH` / `DEPLOYED_ON` / `PROTECTED_BY` / `ALLOWS_TRAFFIC` / `EXPOSED_TO` / `ASSUMES_ROLE` / `CAN_ASSUME_ROLE` / `CAN_ACCESS` / `HAS_VULNERABILITY` / `HAS_RULE` / `HAS_BASELINE` / `MONITORED_BY` / `DETECTED_BY` / `OBSERVED_AS`), optional `summary`, `requires_all` |

> **Key behaviour**: when `egress_open=False` **and** `readonly_rootfs=True`, `gate-p2-persistence = BLOCKED`; otherwise `BYPASSED`. When `NETWORK_ENTRY.isolated=True` and `public_exposed=False`, `gate-p3-perimeter = BLOCKED`. When `INGRESS_ROUTE.waf_enabled` is explicitly set to `False`, no WAF policy is bound.

**Minimal normalized cloud topology JSON example:**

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

#### Online read-only pull (N4-1 · `provider: k8s | kubernetes | aws-iam | aws_iam | aws`, `mode: online_readonly`)

- **Kubernetes** (`provider: k8s | kubernetes`): `options.api_base_url` (required, e.g. `https://k8s.example.internal:6443`), `options.token_env` (default `K8S_TOKEN` — an **env-var name**; the value goes in `.env.local`), `cluster`, `network_scope`, `verify_tls`, `ca_bundle`, `timeout`. The adapter issues **GET only** (namespaces, deployments, pods, service accounts, RBAC roles/bindings, NetworkPolicies, Ingresses) and writes `k8s-live-snapshot.json` into `location` via `wallfacer source pull`.
- **AWS IAM** (`provider: aws-iam | aws_iam | aws`): `options.api_base_url` (default `https://iam.amazonaws.com`), `network_scope`, `verify_tls`, `ca_bundle`, `timeout`; `secret_env_keys` holds the credential **env-var names** (`AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`). Only `Get*`/`List*`/`Describe*` verbs are permitted; the export is `aws-iam-live-snapshot.json`.
- Both snapshots are normalized by the same `CloudCollector` as an offline manifest, so online and offline produce identical graph nodes.

#### Branch 2: self-hosted Nginx reverse proxy configuration (`provider: nginx | nginx-proxy` · `NginxProxyCollector`)

- Reads the native `nginx.conf` / `conf.d/*.conf` / `*.nginx` directly, automatically parsing `upstream`, `server` (`listen`, `server_name`) and `location <prefix>` (`proxy_pass`, `rewrite`), and generating `INGRESS_ROUTE` nodes with `deployment_kind: "self_hosted_proxy"` (including `path_prefix`, `rewrite_target`, `upstream_targets`).
- Common `source.options`: `host_id` (when non-empty, automatically generates `INGRESS_ROUTE -[DEPLOYED_ON]-> host_id`), `host`, `service`, `network_scope`, `waf_policy_id`, `network_entry_id` (when non-empty, generates `EXPOSED_TO` edges), `public` (optional boolean), `waf_enabled` (optional boolean).

### 3.4 WAF Rules and Policies (`layer: waf` · [`WafCollector`](../src/wallfacer/collectors/waf.py) / [`SafeLineSnapshotExporter`](../src/wallfacer/collectors/live/safeline.py))

`WafCollector` dispatches by file suffix:

1. **Native Coraza / ModSecurity `.conf`**:
   - Parses `SecRuleEngine On|DetectionOnly|Off` (mapped respectively to the policy `mode`: `"block"` / `"detection_only"` / `"off"`; default `"block"` when not declared) and `SecRule <vars> "<op>" "<actions>"` (extracting `id:<n>`, `msg:'...'`, `tag:'...'`, `t:<transform>` and the actions `deny|drop|block|pass|allow`).
   - `source.options` supports `policy_id` (default `waf-<stem>`), `service`, `scope_path` (default `"/"`).
2. **Normalized WAF policy `.json`**:

| Field | Owning level | Required | Allowed values / Description |
| --- | --- | :---: | --- |
| `policy_id` | Policy top level | Recommended | Policy ID (defaults to `options.policy_id` or `waf-<stem>`) |
| `name` | Policy top level | Optional | Policy name |
| `mode` | Policy top level | Recommended | **`"block"` | `"detection_only"` | `"off"`** (default `"block"`; note it is **`detection_only`**, not `detect_only`) |
| `service` | Policy top level | Recommended | Associated application service name (defaults to `options.service`) |
| `scope_path` | Policy top level | Optional | Effective path prefix, default `"/"` |
| `rules[]` | Policy top level | Optional | Rule list; each item should contain `rule_id`, `variables`, `operator`, `action` (`"deny"`/`"log"` etc.), `transforms` (`list[str]`, e.g. `["urldecode"]`), `tags` (`list[str]`, e.g. `["attack-sqli"]`), `msg` |

3. **Online read-only pull (`provider: safeline | safeline-ce | chaitin`, `mode: online_readonly`)**:
   - `options`: `api_base_url` (required, e.g. `https://127.0.0.1:9444`), `username` (default `"admin"`), `service`, `policy_id`, `verify_tls` (default `bool(ca_bundle)`), `ca_bundle`, `timeout` (default `30`).
   - `secret_env_keys`: `["SAFELINE_PASSWORD"]` (put the value in `.env.local`).
   - Export read-only into the `location` directory via `wallfacer source pull --workspace <dir>`, then run `source sync`.

**Minimal normalized WAF JSON example:**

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

### 3.5 EDR Runtime State and Policies (`layer: edr` · [`EdrCollector`](../src/wallfacer/collectors/edr.py) / [`WazuhSnapshotExporter`](../src/wallfacer/collectors/live/wazuh.py))

1. **Normalized EDR JSON** (`location` is a `.json` or a directory containing `*.json`):

| Field | Owning level | Required | Allowed values / Description |
| --- | --- | :---: | --- |
| `provider` | Top level | Optional | e.g. `"crowdstrike-falcon"` / `"defender-edr"` / `"wazuh"` |
| `policies[].policy_id` | `policies[]` | ✅ | Unique policy ID |
| `policies[].name` | `policies[]` | Optional | Policy name |
| `policies[].policy_mode` | `policies[]` | Recommended | **`"block"` | `"detect_only"` | `"off"`** (default `"detect_only"`; note it is **`detect_only`**, not `detection_only`) |
| `policies[].covered_tactics` | `policies[]` | Optional | List of covered tactics, e.g. `["execution", "lateral_movement"]` (extra attributes are preserved as-is) |
| `agents[].agent_id` | `agents[]` | ✅ | Probe instance ID |
| `agents[].name` | `agents[]` | Optional | Probe name |
| `agents[].agent_status` | `agents[]` | Recommended | **`"online"` | `"offline"`** (default `"online"`; only `"online"` + an associated `"block"` policy can block `gate-p1-edr`) |
| `agents[].host` / `ip` / `private_ip` | `agents[]` | Recommended: host identity or `service` | Aligns with `HOST`/`CONTAINER` (`EdrCollector` preserves extension keys such as `ip`/`private_ip`/`address` as-is) |
| `agents[].service` / `cluster` | `agents[]` | Recommended: fill at least one | Aligns with `CONTAINER`/`HOST` by `service` or `cluster` |
| `agents[].version` | `agents[]` | Optional | Probe version number |
| `agents[].policy_id` | `agents[]` | Recommended | Bound policy ID; automatically generates an `agent -[DETECTED_BY]-> policy` edge (if the policy is not declared in `policies[]` and the agent carries `policy_mode`, an implicit `EDR_POLICY` is created automatically) |

2. **Online read-only pull (`provider: wazuh | wazuh-manager | oss-edr`, `mode: online_readonly`)**:
   - `options`: `api_base_url` (required, e.g. `https://127.0.0.1:55000`), `username` (default `"wazuh-wui"`), `service`, `policy_id`, `verify_tls`, `ca_bundle`, `timeout`.
   - `secret_env_keys`: `["WAZUH_API_PASSWORD"]` (put the value in `.env.local`).
   - **Runtime alert store (optional, used for live-fire verification)**: `options.indexer_url` (e.g. `https://127.0.0.1:9200`) + `options.indexer_username` (default `"admin"`). Once declared, `verification.sandbox: live` **read-only** queries that alert store (`wazuh-alerts-*`) within the probe window, providing **runtime evidence** for `gate-p1-edr` (`edr_silent_observed` / `edr_detect_only_observed` / `edr_block_observed`) rather than only a posture snapshot.
     - Alert queries are attributed to **the agent monitoring that chain's target workload**: resolved via the graph relation `DEPLOYED_ON → MONITORED_BY` (falling back to blast-radius scanning when that relation is absent), avoiding misattribution when multiple agents share the same store.
     - **Credentials are recognised only by environment variable name**: `WAZUH_INDEXER_USER` / `WAZUH_INDEXER_PASSWORD` (put the values in `.env.local`); `verification.options.edr_indexer_password_env` may specify a different variable name; `verification.options.edr_indexer_url` may override the address declared by the source. **No plaintext password may appear in the manifest.**

**Minimal normalized EDR JSON example:**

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

## 4. Cross-Layer Auto-Alignment Join Key Quick Reference ([`DEFAULT_ALIGNMENT_RULES`](../src/wallfacer/graph/aligner.py))

`DeterministicEntityAligner.align()` automatically stitches directed edges between nodes of different layers by a fixed set of 9 rules. **Isolation domain hard constraint**: if both nodes set a non-empty `network_scope` and the values differ (case-insensitive), the deterministic rules **refuse to align across isolation domains**.

| Order | Rule ID | Source node → Target node | Generated edge | Auto-match conditions (join keys) |
| :---: | --- | --- | --- | --- |
| 1 | `ingress_exposes_endpoint` | `INGRESS_ROUTE → CODE_ENDPOINT` | `EXPOSES` | If both sides have `service`, they must be equal; any one of: ① `ep.path` matches as a segment of `ing.path_prefix` (or `path`); ② the normalized prefix of `ing.rewrite_target` matches `ep.path`; ③ with no prefix/rewrite configuration, `service` (or `app`) is equal |
| 2 | `waf_protects_ingress` | `WAF_POLICY → INGRESS_ROUTE` | `PROTECTED_BY` | Skipped if `ing.waf_enabled is False`; otherwise `ing.waf_policy_id` hits `waf.node_id` / `waf.policy_id`, or `service` is equal and `ing.path_prefix` starts with `waf.scope_path` |
| 3 | `code_deployed_on_container` | `CODE_SINK / CODE_ENDPOINT → CONTAINER` | `DEPLOYED_ON` | Both `service` (or `app`) values are non-empty and equal |
| 4 | `container_deployed_on_host` | `CONTAINER → HOST` | `DEPLOYED_ON` | The sets of `host` / `hostname` / `ip` / `private_ip` / `address` (including `HOST.name`) intersect |
| 5 | `runtime_has_baseline` | `CONTAINER / HOST → BASELINE_CONTROL` | `HAS_BASELINE` | `image` is equal, or `service` is equal, or the host identity keys intersect |
| 6 | `runtime_monitored_by_edr` | `CONTAINER / HOST → EDR_AGENT` | `MONITORED_BY` | The host identity keys intersect, or `service` is equal, or `cluster` is non-empty and equal |
| 7 | `proxy_ingress_deployed_on_host` | `INGRESS_ROUTE → HOST` | `DEPLOYED_ON` | `ing` has `deployment_kind="self_hosted_proxy"` or a non-empty `host_id` / `host`, and matches `HOST.node_id` or the host identity keys |
| 8 | `deployment_binding_stitching` | Nodes specified by `DeploymentBinding` | `DEPLOYED_ON` / `EXPOSES` / `ASSUMES_ROLE` / `ALLOWS_TRAFFIC` | Consumes the `deployment_bindings[]` of `wallfacer.yaml` (executed before rule 9 so that the same-host lookup can see it) |
| 9 | `ingress_upstream_traffic` | `INGRESS_ROUTE → HOST / CONTAINER / INGRESS_ROUTE` | `ALLOWS_TRAFFIC` | Resolves `ing.upstream_targets[]`: `127.0.0.1`/`localhost`/`::1` resolve to same-host containers/hosts (filtered by port); IP literals match the target's `private_ips`/`public_ips`/`private_ip`/`public_ip`/`ip`; hostnames match `service`/`host`/`name`/`node_id` |

### Common Pitfalls for Agents

1. **Subtle differences in enum names**:
   - The WAF observation mode is **`detection_only`** (`WAF_POLICY.attributes.mode`);
   - The EDR observation mode is **`detect_only`** (`EDR_POLICY.attributes.policy_mode`);
   - The baseline pass/fail status is **`passed` / `failed`** (not `true` / `false`).
2. **Inconsistent `network_scope` causes zero alignment**: if only some layers set `network_scope: prod-vpc` while another layer leaves it unset (empty), the two can still align compatibly; but if they are written as `vpc-a` and `vpc-b` respectively, the chain is necessarily broken.
3. **Self-hosted Nginx loopback upstream (`proxy_pass http://127.0.0.1:8080`)**: you must declare via `options.host_id` / `options.host` (or `deployment_bindings`) that Nginx and the target container sit on the same `HOST`, otherwise rule #9 cannot resolve `127.0.0.1` back to the correct same-host workload.
4. **Broken link between `CODE_ENDPOINT` and `CODE_SINK`**: if `artifactLocation.uri` in the SARIF file is an absolute path inside the scanner container, be sure to configure the correct local repository directory name in the `repo_paths` of `wallfacer.yaml`, so that `CodeCollector` can normalize it into `{repo_id}/{rel_path}` and fill in the `CALLS` edge.

---

## 5. End-to-End Self-Check Flow After the Agent Prepares the Inputs

After generating `wallfacer.yaml` and `sources/` under `<workspace>`, run the following commands in order to verify the onboarding quality (all of them can emit structured JSON):

```bash
# 1. Introspect all available connector specs and recommended parameters
PYTHONPATH=src python3 -m wallfacer.cli source catalog

# 2. If an online_readonly data source is configured (safeline / wazuh), validate the credential environment variables first, then pull read-only
PYTHONPATH=src python3 -m wallfacer.cli source check --workspace <workspace>
PYTHONPATH=src python3 -m wallfacer.cli source pull --workspace <workspace>

# 3. Sync all 5 data source layers into the graph
PYTHONPATH=src python3 -m wallfacer.cli source sync --workspace <workspace> --format json

# 4. Run cross-layer alignment (if it contains non-standard Compose/Helm/Dockerfile, add --use-llm to enable ConfigReconAgent)
PYTHONPATH=src python3 -m wallfacer.cli align --workspace <workspace> --format json

# 5. Check status: confirm there is no source ERROR and that unaligned_node_ids is empty or contains only the expected isolated nodes
PYTHONPATH=src python3 -m wallfacer.cli status --workspace <workspace> --format json

# 6. Trigger reverse deduction and sandbox/closure evaluation (local safe sandbox by default, never touches production)
PYTHONPATH=src python3 -m wallfacer.cli run --workspace <workspace> --verify --close --format json
```


---

## 6. Open-Standards Funnel & Universal Abstraction Contracts (Active Contract — N7 Delivered)

### 6.1 Design Principle: Hourglass Ingestion (No Vendor-Specific Live API Sprawl)

Commercial blue-team products (Microsoft Defender, Qualys, CrowdStrike, Tenable, Wiz, Snyk, GitHub Advanced Security, AWS Security Hub) are **not** integrated through core-maintained proprietary live API pullers. Instead, Cyber Wallfacer adopts an **Open-Standards Funnel**:

- **Inputs** normalize into **5 open-standard / evaluated-IR contracts** mapped directly onto the 5 layers (`code`, `host`, `cloud`, `waf`, `edr`) and the 4 incremental `AssetManifest` axes (`code`, `config`, `rules`, `vulnerabilities`).
- **Outputs** emit **3 standard blue-team artifacts** (`report.sarif.json`, `vex.openvex.json`, `risk_delta.json`) that plug directly into GitHub Code Scanning, VEX consumers, and PR CI gates.

### 6.2 Five Open-Standard Input Contracts (`N7-1` / `N7-2`)

| Standard / IR | Target `(layer, provider)` | `AssetManifest` Axis | Canonical Upstream Producers | Core Graph Mapping |
| --- | --- | --- | --- | --- |
| **SARIF 2.1.0** | `(code, sarif)` | `vulnerabilities` | CodeQL, Semgrep, Snyk Code, Checkmarx, Defender DevOps | `runs[].results[]` (`ruleId`, `locations[].physicalLocation`, `partialFingerprints`) → `CodeVuln` / defect anchors |
| **CycloneDX 1.5+ (SBOM & VEX)** | `(host, cyclonedx)` or `(code, cyclonedx)` | `vulnerabilities` | Trivy, Syft/Grype, Dependency-Track, Qualys, GitHub SBOM | `components[].purl` + `vulnerabilities[].{id, affects, analysis}` → `SoftwarePackage`, `CVE`, and prior VEX assertions |
| **OCSF (`2002` Vulnerability / `2003` Compliance)** | `(host\|cloud\|edr, ocsf)` | `vulnerabilities` / `config` | AWS Security Hub, Wazuh OCSF export, CrowdStrike/Defender SIEM exports | `finding_info`, `vulnerabilities[]`, `resources[]`, `cloud` → `HostVuln` / `CloudMisconfig` / runtime alert context |
| **Evaluated IaC IR** (`terraform show -json`, `terraform.tfstate`, rendered K8s YAML) | `(cloud, iac_ir)` | `config` | `terraform plan` + `terraform show -json`, `helm template`, `kustomize build` | `planned_values` / `resources[]` / rendered K8s objects → `CloudResource`, `Exposure`, `IAMRole`, `PolicyRule` (no raw HCL/Helm evaluation) |
| **Gateway & Policy IR** (`IngressRoute` / `PolicyRule`) | `(cloud\|waf, gateway_ir)` | `config` / `rules` | Nginx, Envoy, Traefik, Caddy, K8s Ingress/Gateway API, WAF rule exports | Normalized `{match_host, match_path, upstream_target, action, semantic_attrs}` → `ProxyRoute` / `WafRule` compatible with `_RULE_SEMANTIC_ATTRS` diffing |

### 6.3 Three Standard Output Contracts (`N7-3`)

| Output Artifact | CLI / CI Entry | Consumer | Required Semantics |
| --- | --- | --- | --- |
| **`report.sarif.json`** (SARIF 2.1.0) | `wallfacer export --format sarif` | GitHub Code Scanning / Security tab | Maps verified attack chains to `results[]` with `codeFlows` (entry → pivot → sink) and `properties.evidence_tier` (`runtime_proven`, `code_confirmed`, `hardening_hypothesis`) |
| **`vex.openvex.json`** (OpenVEX) | `wallfacer export --format openvex` | SBOM/VEX triage & compliance pipelines | Emits `not_affected` (`vulnerable_code_not_in_execute_path` / `inline_mitigations_already_exist`) or `affected` statements citing `HttpReceipt` / `FindingCritic` evidence |
| **`risk_delta.json` + Markdown** | `wallfacer run --incremental` / GitHub Action | PR diff gate & blue-team triage | Reports `newly_reachable_cves`, `revived_chains`, `resolved_chains`, and `preserved_cve_chains` without re-auditing unaffected assets |

> **Implementation note (`N7-3`):** The repository already includes [`src/wallfacer/cli/sarif.py`](../src/wallfacer/cli/sarif.py) (backing `wallfacer run --format sarif`). `wallfacer export --format sarif|openvex` reuses and extends that existing serializer with `EvidenceTier` and `codeFlows` rather than introducing a duplicate SARIF writer.

### 6.4 Commercial Tool & Community Plugin Onboarding Policy (`N7-4`)

1. **Standard offline export first**: Any commercial scanner, CSPM, or EDR that exports SARIF 2.1.0, CycloneDX 1.5+, or OCSF `2002`/`2003` works out of the box with zero custom code.
2. **Evaluated IaC before ingestion**: CI pipelines must run `terraform show -json` or `helm template` / `kustomize build` prior to invoking Wallfacer so Wallfacer consumes deterministic evaluated state.
3. **External plugins via `entry_points`**: Proprietary API pullers belong in external packages registering under the `wallfacer.collectors` Python `entry_points` group (returning `(collector, ConnectorSpec)`). At load time `default_connector_registry()` enforces two mandatory guardrails:
   - Read-only `ConnectorSpec` and credential hygiene validation (`secret_env_keys` must be uppercase environment-variable names and spec metadata must contain no plaintext tokens/credentials).
   - Built-in protection: plugins may not register wildcard `(layer, "*")` providers or override existing built-in provider names/aliases.
   - See the minimal template at [`examples/plugins/sample-offline-adapter/`](../examples/plugins/sample-offline-adapter/).
