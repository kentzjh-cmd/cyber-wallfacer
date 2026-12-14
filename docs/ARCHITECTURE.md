# Cyber Wallfacer (Wallfacer) Architecture Design Document

> **Architecture baseline**: v0.3 (aligned with [PRD.md](./PRD.md) and [AGENTS.md](../AGENTS.md))

---

## 1. Design Goals and Core Problem Inversion

Cyber Wallfacer stands on the **fully transparent defender-side / blue-team perspective**, addressing the two chronic problems of traditional security operations:
1. **Eliminating information fragmentation**: through the **Project Workspace** it aggregates 5 categories of data — local source code, cloud/IAM, host baselines (Defender / Qualys / Trivy), EDR and WAF control planes — and settles them into a **Neo4j persistent knowledge graph** isolated by `project_id`.
2. **Reversing the direction of attack/defense reasoning (Cyber Kill Chain local reverse deduction)**: unlike red-team black-box blind probing from the outer network boundary, Wallbreaker anchors on code-side defects/exposed workloads, **prioritizing verification of P1 (lateral movement and blast radius + EDR silence/blind spots) → then working backward to P2 (persistence and host privilege escalation) → finally investing multi-step Agent and full-stack dual-container sandbox effort at P3 on unbroken high-risk paths, to empirically prove WAF bypass and code initial access**.

---

## 2. Overall Architecture Diagram

```mermaid
flowchart TD
    UI["Dual-entry interaction layer: local Web workbench (127.0.0.1) & modular CLI"] --> WS["Workspace service layer (workspace/)"]
    WS --> CFG["Local manifest and isolated credentials: wallfacer.yaml + .env.local"]

    WS --> COL["Read-only dual-mode collection layer (collectors/)"]
    COL --> C1["Code / SAST / Routes"]
    COL --> C2["Cloud / IaC / IAM read-only"]
    COL --> C3["Baseline (Defender / Qualys / Trivy)"]
    COL --> C4["EDR probes and policies"]
    COL --> C5["WAF control plane and SecRule"]

    C1 --> SNAP["Unified snapshot directory (sources/layer/)"]
    C2 --> SNAP
    C3 --> SNAP
    C4 --> SNAP
    C5 --> SNAP

    SNAP --> GRAPH["Unified security graph layer (graph/: Neo4j and InMemory blackboard)"]
    CODE_AGENT["Source code audit agent (CodeAuditAgent: multi-round AST/call-chain audit)"] --> GRAPH
    CONFIG_AGENT["Config recon and alignment agent (ConfigReconAgent + deterministic anchors)"] --> GRAPH
    GRAPH --> CODE_AGENT
    GRAPH --> CONFIG_AGENT

    GRAPH --> AGENT["Wallbreaker verification agent (WallbreakerAgentEngine: P1->P2->P3 reverse deduction)"]
    AGENT --> GUARD["ARTEX-style guardrails (agentcore/: Redactor + Budget + Evidence Gate)"]
    CODE_AGENT --> GUARD
    CONFIG_AGENT --> GUARD
    AGENT --> SBX["Full-stack dual-container isolated sandbox (sandbox/: WAF + Target App + Canary)"]
    SBX --> GUARD
    AGENT --> CLOSE["Closure planning and regression (closure/)"]
    CLOSE --> SBX
    CLOSE --> GRAPH
```

---

## 3. Orthogonal Control-Point Model and Cyber Kill Chain Reverse Deduction

### 3.0 Six Orthogonal Control Points and Parallel-Branch Semantics

**Evaluation priority (`P1 -> P2 -> P3`) is a compute-scheduling order, NOT a mandatory serial attack path.**
A vulnerability does not have to pass through WAF, host hardening, EDR, and IAM privilege escalation in sequence to cause impact. Instead, Cyber Wallfacer separates **reachability topology**, **capability-producing vulnerabilities**, **edge/primitive-scoped defense controls**, and **independent post-exploitation parallel branches** across six orthogonal control points:

| # | Control point | Architectural role | Enforcement boundary (when applicable vs. bypassed/irrelevant) |
| :--- | :--- | :--- | :--- |
| **1** | **Web ingress & route path** | Application reachability topology & HTTP request contract | Multiple routes to the same handler (public WAF ingress, internal bypass, direct service) are independent **parallel OR entry branches**; determines rewrites, HTTP methods, parameter carriers, and auth middlewares. |
| **2** | **WAF perimeter rules** | Edge-scoped filtering control plane | Applies **only** to entry edges routed through that WAF and to signature/parser-detectable classes (SQLi, SSRF, traversal, etc.); irrelevant to bypass routes and **blind** to object-ownership / business-logic flaws (`IDOR`, `AUTH_BYPASS`). |
| **3** | **Code-side logic & injection flaws** | Capability / state producer (attack node, not a defense control) | Produces an exploitation primitive or state (unauthorized data read/write, forged identity, SSRF, RCE). It can cause direct business impact on its own **or** feed state/credentials into a downstream vulnerability (**multi-vulnerability chaining**). |
| **4** | **Host / container baseline** | (a) OS/package/image **CVEs** = capability producer (parallel to code flaws)<br>(b) **Hardening controls** (`non-root`, `readonly_rootfs`, `privileged=false`, `CapEff`, `NoNewPrivs`) = execution-plane defense control | (a) Component CVEs can open independent chains or act as local escalation primitives.<br>(b) Host/container hardening constrains **only** host/container execution branches (privilege escalation, escape, persistence); it **cannot** block pure application/data-layer flaws (`IDOR`, `AUTH_BYPASS`, `DATA_QUERY`). |
| **5** | **EDR runtime protection** | Host/process execution-plane prevention & detection control | Applies **only** to primitives that touch OS/process/container execution (`CODE_EXEC`, `SUPPLY_CHAIN`, `NETWORK_PIVOT`), with **prevention (`GateVerdict`) orthogonal to detection visibility (`detection_coverage`)**; **blind** to pure app/data/identity abuse. |
| **6** | **Cloud configuration baseline (SG, IAM, RBAC)** | Explicitly split into two roles:<br>(a) **Security Groups / NetworkPolicy** = network edge connectivity constraint<br>(b) **IAM Roles / K8s RBAC** = parallel identity-expansion branch & permission boundary | (a) SG / NetworkPolicy constrains inbound, outbound, and lateral network edges only.<br>(b) **IAM privilege escalation is a parallel branch, not a mandatory hop**: least-privilege IAM blocks the cloud-identity branch but never mitigates a direct app-layer data breach. |

```mermaid
flowchart LR
    CALLER["Caller (External / Internal)"] --> ENT_A["Entry A (Inbound SG + WAF Rule Control)"]
    CALLER --> ENT_B["Entry B (Internal / Bypass Route, No WAF)"]
    ENT_A --> ROUTE["Web Route Path & Auth Contract"]
    ENT_B --> ROUTE
    ROUTE --> CODE["Code-Side Logic / Injection Flaw (Capability Producer)"]
    CVE["Host / Component CVE (Parallel Capability Producer)"] --> B_HOST

    CODE --> B_APP["Branch 1: Direct Business Impact (Data / Logic Abuse; Host Baseline, EDR & IAM Not Applicable)"]
    CODE --> B_CHAIN["Branch 2: Multi-Vulnerability Chaining (State / Credential Handoff to Next Flaw)"]
    CODE --> B_HOST["Branch 3: Host / Container Execution (Scoped by Host Hardening Baseline + EDR Prevention/Detection)"]
    CODE --> B_IAM["Branch 4: Cloud Identity / IAM Expansion (Parallel Branch; Scoped by IAM / RBAC + Egress SG)"]
    B_HOST --> B_IAM
```

> **Current-implementation alignment note (`M14` complete, `v0.8.0`)**:
> - **Aligned**: Multi-path OR instantiation for parallel entry routes; `PrimitiveType` applicability matrix covering `EDR`, `WAF`, `HOST` (host/container hardening), and `CLOUD` (egress/persistence P2 controls) in [`src/wallfacer/deduction/policies.py`](../src/wallfacer/deduction/policies.py) and [`src/wallfacer/deduction/engine_gates.py`](../src/wallfacer/deduction/engine_gates.py) so pure app/data-layer flaws (`IDOR`, `AUTH_BYPASS`, `DATA_QUERY`) are never falsely mitigated on hardened containers; orthogonal `detection_coverage`; `disabled_layers`; multi-anchor deduction (`CodeSink`, `Workload`, `Identity`, `CrownJewel`, `Assume Breach`); Identity Pivot (`CAN_ASSUME_ROLE`) gating; local Gate/Edge `requires_all` AND preconditions; offline snapshot collection + cross-layer alignment for K8s RBAC/`NetworkPolicy`, native AWS IAM `Roles`, and CI runners (`examples/k8s-iam-ci-lab/`); MCP exposure (`assume_breach_node_id`, `include_crown_jewels`, `save_run`/`resume_run_id`, `wallfacer_plan_choke_points`, `wallfacer_get_coverage`); and lightweight SVG/Mermaid workbench coverage, lineage, and Choke-Point panels. Note on scope boundary: in `deduce_from_sink`, `path_edges` come from `backward_paths` (`entry -> sink`), so Identity Pivot and `requires_all` evaluate the entry path only and do not evaluate post-sink forward blast-radius edges (`assume_breach` and `deduce_from_crown_jewels` cover the full path).
> - **Post-M14 candidate (`M15`, unscheduled)**: multi-vulnerability application chaining with stateful `ProbeStep[]` sandbox probes and evidence-gated dynamic discovery of business-logic flaws.

### 3.1 Compute-Scheduling Flow (P1 -> P2 -> P3 Reverse Pruning)

Within any branch where a control layer is **applicable**, the engine still schedules verification tail-first (`P1 -> P2 -> P3`) to avoid burning sandbox/LLM compute on deterministically blocked branches:

```mermaid
flowchart TD
    ANCHOR["Anchor: code-side Sink, CVE, or exposed workload (anchor_node_id)"] --> P1_LAT["P1-A: query lateral movement and parallel IAM / Crown Jewel blast radius"]
    P1_LAT --> P1_EDR["P1-B: assess applicable EDR coverage and blocking policy (EDR_EVASION; Blind primitives never prune)"]
    P1_EDR --> P1_DEC{"Is P1 deterministically blocked (LOW impact AND applicable EDR in block mode)?"}

    P1_DEC -- "Yes (prune to reduce noise)" --> DONE_P1["Mark MITIGATED (skip P3 sandbox, save compute)"]
    P1_DEC -- "No (applicable risk or blind control)" --> P2["P2: evaluate applicable host/container hardening (PRIVILEGE_ESCALATION) and egress/persistence controls (PERSISTENCE)"]

    P2 --> P2_DEC{"Is an applicable P2 gate deterministically BLOCKED on this branch?"}
    P2_DEC -- "Yes" --> DONE_P2["Mark MITIGATED (with P2 evidence)"]
    P2_DEC -- "No" --> P3_INIT["P3-A: Wallbreaker analyses route auth and extracts ExploitHypothesis"]

    P3_INIT --> P3_WAF["P3-B: static SecRule pre-filter + sandbox replay on WAF-bearing entry edges (WAF_BYPASS & Sink trigger)"]
    P3_WAF --> P3_NET["P3-C: verify ALB / Ingress / inbound security group exposure (PERIMETER_EXPOSURE)"]
    P3_NET --> VERIFY{"Does any parallel entry/impact branch reach BYPASSED?"}

    VERIFY -- "Any branch fully open" --> EXP["Mark EXPLOITABLE -> enter closure/"]
    VERIFY -- "All branches blocked" --> MIT["Mark MITIGATED (with sandbox rule-hit evidence)"]

    EXP --> PATCH["Cost-ordered remediation & Choke Point ranking: WAF virtual patch / code patch / SG·IAM·Baseline·EDR convergence"]
    PATCH --> REPLAY["Sandbox loads the patch and replays PoC + benign control"]
    REPLAY --> CLOSED["Verify waf_blocked or sink_not_triggered -> mark CLOSED and write back to GraphStore"]
```

---

## 4. Unified Knowledge Graph and Neo4j Schema Specification (`graph/`)

The code layer abstracts the persistence boundary through [`GraphStore`](../src/wallfacer/graph/__init__.py):
- **Production/development persistence backend**: `Neo4jGraphStore` (Neo4j started via Docker Compose, supporting Cypher multi-hop path retrieval and Neo4j Browser visualization).
- **Test and lightweight sandbox backend**: [`SecurityGraph`](../src/wallfacer/graph/__init__.py) (a zero-external-dependency in-memory `GraphStore` implementation providing fully consistent `project_id` isolation, loop-safe backward queries and blast-radius traversal).

### 4.1 Node and Primary Key Specification
All nodes use `(project_id, node_id)` as the unique idempotent `MERGE` composite primary key, and Neo4j Labels map one-to-one onto the [`NodeType`](../src/wallfacer/models.py) enum:

| Layer (`ControlLayer`) | Node type (`NodeType`) | Key attribute examples |
| :--- | :--- | :--- |
| `code` | `CODE_ENDPOINT`, `AUTH_MIDDLEWARE`, `CODE_SINK`, `VULNERABILITY` | `method`, `path`, `file`, `line`, `sink_type`, `cwe`, `sarif_rule` |
| `waf` | `WAF_POLICY`, `WAF_RULE` | `mode` (`block`/`detection_only`), `rule_id`, `scope_path`, `secrule_expr` |
| `host` | `HOST`, `CONTAINER`, `BASELINE_CONTROL`, `VULNERABILITY` | `image_digest`, `os`, `privileged`, `cve_id`, `scanner` (`defender`/`qualys`/`trivy`) |
| `edr` | `EDR_AGENT`, `EDR_POLICY` | `agent_status`, `version`, `policy_mode` (`block`/`detect_only`/`disabled`) |
| `cloud` / `identity` | `NETWORK_ENTRY`, `INGRESS_ROUTE`, `CLOUD_RESOURCE`, `IAM_ROLE`, `CROWN_JEWEL` | `cidr`, `port`, `public_exposed`, `deployment_kind` (`managed_lb`/`self_hosted_proxy`/`k8s_ingress`), `network_scope`, `upstream_targets`, `role_arn`, `permissions`, `sensitivity` |

### 4.1.1 Phase 0 Canonical Source Coordinates (`paths.py`)

Phase 0's two reviews (deterministic static review / LLM analysis review) write conclusions from **different sources** back into the same graph: SARIF results, AST hits, Agent re-reviews. Therefore all references pointing to source files must land inside the **same coordinate system**, otherwise the same defect would be counted repeatedly or fail to line up at all.

Canonical form ([`src/wallfacer/paths.py`](../src/wallfacer/paths.py)):

```text
{repo_id}/{rel_path}          # repo_id = repository root directory name; rel_path = POSIX path relative to that root
```

| Primitive | Responsibility |
| :--- | :--- |
| `normalize_rel_path` | Strips `file://` / `./` prefixes and unifies `\\` → `/` |
| `canonical_path` | Assembles the canonical coordinate from `repo_id` + relative path |
| `canonicalize_uri` | Maps scanner artifact URIs into the canonical space (keeps already-canonical ones; adds a prefix for a single repository; anchors on the `repo_id` path segment for multiple repositories, **never guessing**) |
| `files_match` | **Strict equality** comparison (the old implementation used suffix matching, which let `a/app.py` match `app.py` and caused cross-repository crosstalk) |
| `finding_fingerprint` | Location fingerprint `sha1(canonical_file|start_line|end_line)[:16]`, independent of source |
| `sink_node_id` | `sink:{finding_key}:{vuln_type}`, making the same location across the SARIF / AST / Agent lines converge on a single node |

Companion constraints:
- **Agent tools and collectors must use the same coordinate system**: `_display_path` in `agentcore/code_tools.py` always outputs canonical coordinates; `_iter_confined_files` traverses by the **most specific root**, so repository files nested under the workspace belong to the repository root rather than the workspace root.
- **Attribute writes are asymmetric**: collectors write node attributes as a full replacement, while Agent tools write node attributes as an incremental merge (`{**base_attrs, ...}`). The difference between the two is settled by the L4 layer (layered attribute writes) of Issue `#18`.

### 4.1.2 Phase 0 Vulnerability Vocabulary and Rule-Set Versioning (`vulns.py`)

Phase 0 answers only one question: **which class of weakness does this conclusion belong to?** Free-form labels (`python.lang.security.audit.templates-injection`, `RCE`, `"path traversal"`) cannot be measured, nor can they align WAF rule matching with sandbox payload selection. Therefore all code-class conclusions are normalized onto the controlled vocabulary [`src/wallfacer/vulns.py`](../src/wallfacer/vulns.py) / `models.VulnType`:

```text
SQLi | CMD_INJECTION | PATH_TRAVERSAL | CODE_EXEC | SSRF | XSS | SSTI | XXE
DESERIALIZATION | OPEN_REDIRECT | IDOR | AUTH_BYPASS | UNKNOWN
```

| Primitive | Responsibility |
| :--- | :--- |
| `extract_cwes` | Extracts `CWE-<n>` from shapes such as `properties.cwe` (`[95]` or `["CWE-95"]`), `properties.tags` (`"CWE-95: ..."`) |
| `vuln_type_from_cwes` | **Authoritative CWE → class** mapping (`CWE-95` → `CODE_EXEC`, `CWE-1336` → `SSTI`) |
| `normalize_vuln_type` | Arbitrary label → vocabulary; returns `UNKNOWN` when unrecognized (**never impersonating** a real class) |
| `classify_vuln_type` | Layered classification: **CWE → explicit label → rule_id / message word sequence**, returns `(category, original label)` |

Companion constraints:
- **Two fields, no information loss**: the node attribute `vuln_type` is always the vocabulary class, while the original label is kept in `vuln_type_raw`; `UNKNOWN` means "the current vocabulary does not cover this class", not "there is no vulnerability".
- **Text heuristics must match by word sequences**, not by bare substrings: `rce` matches `source` (hardcoded credentials → misjudged as code execution). This was verified against a real Semgrep rule set.
- **Rule sets must be versioned**: every conclusion carries `ruleset` / `ruleset_version` (SARIF takes `tool.driver.name` + `semanticVersion`, e.g. `Semgrep OSS / 1.188.0`; Agent takes `wallfacer-code-audit` / `v1`), so metrics can be attributed to a specific rule-set version.
- **Detection is outsourced to open-source engines**: sink detection is handled by external SAST (Semgrep / CodeQL, any SARIF producer); wallfacer itself only performs SARIF normalization + route/auth/call-graph structural analysis — in-house detection rules inevitably overfit on a single corpus and have been removed.
- **Vocabulary coverage is a Phase 0 metric**: `scripts/eval_phase0.py` reports `vocabulary_coverage` and folds it into the baseline ratchet, so a regression in classification capability is caught by CI.

---

### 4.1.3 Phase 0 Layered Attribute Writes and Node-Level Evidence (`graph/attributes.py`)

Phase 0's two reviews write back into the same graph: the **deterministic scan** is re-run repeatedly, while **Agent re-review** and **manual adjudication** are sparse events. If the scanner's write-back were a "whole-block replacement", a single `source sync` would erase the review conclusions (`review_status` / `false_positive` / `exploit_hypothesis`); conversely, if it never replaced anything, stale facts would linger forever. Therefore attribute writes are partitioned by **ownership layer** ([`src/wallfacer/graph/attributes.py`](../src/wallfacer/graph/attributes.py)):

| Layer | Writer | Semantics |
| :--- | :--- | :--- |
| `deterministic` | Collector (SARIF / AST) | Scan facts, refreshable by the next scan |
| `agent` | `agentcore/code_tools.py` | Review conclusions, hypotheses, summaries, evidence |
| `manual` | Manual adjudication | Human-priority conclusions |

| Primitive | Responsibility |
| :--- | :--- |
| `merge_attributes` | **Ownership-aware** merge: a writer may only overwrite the keys it owns; keys owned by others are kept as-is |
| `merge_evidence` | Evidence **accumulates** (deduplicated by source/location/summary), so the same sink can show SARIF / AST / Agent evidence types at once |
| `is_suppressed` | Explicit suppression signal (`suppressed`, compatible with the legacy `false_positive`); suppressed sinks do not enter the attack chain |
| `resolve_owners` | Fills in default ownership for keys that do not explicitly declare an owner |

Companion constraints:
- **Nodes also carry evidence**: `SecurityNode.evidence` and `attr_owners` are persisted together (in Neo4j as `evidence_json` / `attr_owners_json`); old values are read back before merging on graph writes.
- **The Agent does not overwrite what the scanner said**: `record_code_finding` writes its own conclusion into `agent_summary`, while scanner fields such as `message` / `vuln_type` stay unchanged.
- **Snapshot fingerprint**: every `source sync` computes a `snapshot_id` and stamps it on the written nodes; nodes in the same layer that are no longer reported by the new snapshot are marked `stale_snapshot` (**marked, not deleted**, to avoid wrongly deleting manual nodes).
- **Verdict vocabulary and attribute layers are orthogonal**: `vuln_type` is the **class**, `vuln_type_raw` is the **original label**, and both are persisted with the node.

---

### 4.2 Multi-Cloud / Hybrid Environment Connector Architecture and User-Declared Stitching (`collectors/` + `workspace/`)

To address the heterogeneous production scenarios of **concurrent multi-cloud onboarding and mixed deployment of cloud-managed LBs with self-hosted Nginx on cloud hosts**, the system adopts a "**two-dimensional routing registry + canonical join keys + four-stage progressive stitching**" model (for the field-level input contract and a minimal working example see [Phase 1 Input Contract Specification](INPUT_SPEC.md)):

1. **Two-dimensional `(layer, provider)` registry and catalog contract (`CollectorRegistry` + `ConnectorSpec`)**:
   - Supports concurrent onboarding of multiple vendors within the same layer (for example configuring `cloud/aws`, `cloud/k8s` and the self-hosted proxy `cloud/nginx` in the same Workspace); when `provider` does not match exactly it falls back to the `(layer, "*")` default normalization parser.
   - Users can inspect each connector's declared `expected_inputs`, `required_permissions`, `recommended_options` and produced node types via `wallfacer source catalog` or `GET /api/connectors/catalog`.
2. **Decoupling managed LBs from self-hosted Nginx/proxy topologies**:
   - **Cloud-managed LB (`deployment_kind="managed_lb"`)**: serves only as the P3 traffic distribution entry point (`NETWORK_ENTRY -> WAF_POLICY -> INGRESS_ROUTE -[ALLOWS_TRAFFIC/EXPOSES]-> backend`), with no `DEPLOYED_ON -> HOST` edge.
   - **Self-hosted Nginx on a cloud host (`NginxProxyCollector`, `deployment_kind="self_hosted_proxy"`)**: besides parsing `upstream`/`location`/`proxy_pass`/`rewrite` to produce P3 forwarding edges, it also binds `INGRESS_ROUTE -[DEPLOYED_ON]-> HOST`, thereby pulling the proxy host's own baseline vulnerabilities, EDR silence status and host IAM blast radius into P1/P2 reverse deduction.
3. **Cross-cloud canonical join keys (Canonical Join Keys)**:
   - `network_scope` (VPC/account/datacenter isolation domain), `private_ips` / `public_ips`, `upstream_targets`, `service`, `image`, `cluster`, `namespace`.
   - `DeterministicEntityAligner` strictly validates `network_scope` consistency for the internal IPs in `upstream_targets`, preventing same-subnet private IPs from being wrongly connected across different VPCs/cloud accounts.
4. **User four-stage progressive stitching entry points**:
   - **Stage 1 automatic alignment**: collected snapshots carry consistent `service` / `host` / `image` / `network_scope` / `upstream_targets`, so they connect automatically after sync;
   - **Stage 2 declarative binding (`deployment_bindings`)**: when application code and the cloud carrier use inconsistent naming, or an external proxy exists, the user directly declares a `DeploymentBinding` in `wallfacer.yaml` or via `wallfacer binding add` / `POST /api/workspaces/{project_id}/bindings` (specifying `service` / `repo_path` -> `ingress_ids` / `proxy_host` / `container_ids` / `host_ids` / `iam_role_id`), persisted as stitching with `MANUAL_OVERRIDE (1.0)`;
   - **Stage 3 multi-round autonomous recon**: with `ConfigReconAgent` enabled (`wallfacer align --use-llm`), it reads workspace configuration and annotations and fills in `LLM_INFERRED` edges carrying `file:line` evidence;
   - **Stage 4 workbench manual override**: low-confidence edges can be confirmed with one click via the Web UI or `POST .../edges/override`.

### 4.3 Relationship and Provenance Specification
All directed edges map one-to-one onto [`RelationType`](../src/wallfacer/models.py) and are required to carry the following metadata attributes:
- `project_id`: workspace namespace isolation key
- `origin`: `deterministic` | `llm_inferred` | `manual_override`
- `confidence`: `[0.0, 1.0]` (deterministic edges default to `1.0`; `llm_inferred` edges are by default constrained by a threshold such as `>= 0.75` during the derivation stage, and edges below the threshold are marked as pending manual review)
- `evidence_json`: serialized list of [`Evidence`](../src/wallfacer/models.py)

Core relationship chain examples:
- **P3 entry chain**: `NETWORK_ENTRY -[ALLOWS_TRAFFIC]-> INGRESS_ROUTE -[PROTECTED_BY]-> WAF_POLICY -[HAS_RULE]-> WAF_RULE`; `INGRESS_ROUTE -[EXPOSES]-> CODE_ENDPOINT -[GUARDED_BY_AUTH]-> AUTH_MIDDLEWARE`; `CODE_ENDPOINT -[CALLS]-> CODE_SINK -[HAS_VULNERABILITY]-> VULNERABILITY`
- **P2 host/baseline chain**: `CODE_ENDPOINT -[DEPLOYED_ON]-> CONTAINER -[DEPLOYED_ON]-> HOST -[HAS_BASELINE]-> BASELINE_CONTROL`
- **P1 EDR and lateral chain**: `HOST|CONTAINER -[MONITORED_BY]-> EDR_AGENT -[DETECTED_BY]-> EDR_POLICY`; `CONTAINER|HOST -[ASSUMES_ROLE]-> IAM_ROLE -[CAN_ACCESS]-> CLOUD_RESOURCE|CROWN_JEWEL`

### 4.4 Core Cypher Query Templates (for the Neo4j adapter to implement)

```cypher
// P1: query reachable Crown Jewels and the lateral radius from the workload/anchor
MATCH p = (anchor {project_id: $project_id, node_id: $anchor_id})
          -[r:DEPLOYED_ON|ASSUMES_ROLE|CAN_ACCESS|ALLOWS_TRAFFIC*1..6]->(target)
WHERE ALL(rel IN r WHERE rel.confidence >= $min_confidence)
  AND (target:CROWN_JEWEL OR target:IAM_ROLE)
RETURN p

// P1: check the EDR monitoring status of the Host/Container hosting the workload
MATCH (anchor {project_id: $project_id, node_id: $anchor_id})
      -[:DEPLOYED_ON*0..3]->(runtime)
      -[:MONITORED_BY]->(agent:EDR_AGENT)-[:DETECTED_BY]->(policy:EDR_POLICY)
WHERE anchor.project_id = $project_id
RETURN runtime.node_id, agent.agent_status, policy.policy_mode

// P3: reverse-search all entry reachability paths to the code Sink
MATCH p = (entry:NETWORK_ENTRY {project_id: $project_id})
          -[r*1..8]->(sink:CODE_SINK {project_id: $project_id, node_id: $sink_id})
WHERE ALL(rel IN r WHERE rel.confidence >= $min_confidence)
RETURN [n IN nodes(p) | n.node_id] AS path_node_ids
```

---

## 5. Dual-Track Local Autonomous Review, Multi-Stage Collaboration and a Lightweight Kernel (`agentcore/` + `deduction/` + `graph/`)

### 5.1 Dual-Track Peer Local Autonomous Review Agents (`CodeAuditAgent` ↔ `ConfigReconAgent`)

Cyber Wallfacer places "in-depth source code audit" and "runtime environment configuration recon + cross-layer graph integration" at **exactly equal capability levels**: both share the same `AgentHarness` multi-round tool-call loop, workspace file confinement (no out-of-bounds access and no reading of `.env*` secrets), `RegexRedactor` automatic redaction, resource circuit-breaking and on-disk evidence write guardrails.

| Capability dimension | Source code review agent (`CodeAuditAgent`) | Config recon and integration agent (`ConfigReconAgent`) |
| :--- | :--- | :--- |
| **Execution kernel and circuit breaking** | `AgentHarness` + `AgentBudget` + `RegexRedactor` | Exactly identical: `AgentHarness` + `AgentBudget` + `RegexRedactor` |
| **Deterministic baseline foundation** | `CodeCollector` (SARIF ingestion + zero-dependency Python AST Sink scanning + route/Router auth + cross-file BFS call chains) | 4 classes of environment collectors (Cloud/Baseline/EDR/WAF) + `DeterministicEntityAligner` (6 classes of deterministic cross-layer edges) |
| **Multi-round autonomous recon scope** | Implicit/custom Sinks, cross-function/cross-file data flow, decorator or local auth bypass, business logic flaws | Nginx/Envoy/Ingress `rewrite-target`, Helm/Compose/Dockerfile image and service bindings, Terraform variable parsing, IAM conditions/wildcards, K8s NetworkPolicy/RBAC, EDR exclusion directories and WAF scope gaps |
| **Read-only exploration toolset** | `list_workspace_files`, `search_code`, `read_code_context`, `find_callers`, `query_graph`, `get_backward_paths` | `list_workspace_files`, `search_code`, `read_code_context`, `query_graph`, `get_blast_radius`, `inspect_waf_rules` + dedicated tools `inspect_config_section`, `find_config_references` |
| **Graph write tools and guardrails** | `record_code_finding`: before persisting it validates the workspace path, the real file and line-number range and endpoint existence, **and requires `evidence_refs` to be machine-verifiable** (references must fall inside the workspace, point to real in-range lines, and have actually been read by `read_code_context` covering the range to be written; a `search_code` hit does not count as read), writing `CODE_SINK`/`VULNERABILITY`/`CALLS` (`origin=llm_inferred`) | `record_alignment_edge` & `record_config_finding`: before persisting they validate cross-layer node existence and on-disk `file:start-end` evidence, writing cross-layer edges and configuration findings (`origin=llm_inferred` + `confidence` gating, supporting `manual_override`) |
| **Lightweight fast degradation path** | With `llm_client=None` it degrades to deterministic SARIF + AST/call-chain aggregation (0 Tokens) | Retains a single-round `LLMEntityAligner` as the fast alignment path when no multi-round probing is needed; deep integration is by default handled by the multi-round `ConfigReconAgent` |

### 5.2 Multi-Stage Sub-Agent Collaboration Form (Graph-as-Blackboard and Least-Privilege Write Separation)

Per-stage local sub-agents **do not use free-form group chat or conversational context relay**; instead they take the `project_id`-isolated `GraphStore` as the sole shared blackboard (Blackboard), achieving zero-crosstalk relay through "short-lived standalone `AgentHarness` + least-privilege write separation + provenance confidence propagation (`origin` / `confidence`)":

```mermaid
flowchart LR
    COL["Stage 0: five read-only Collectors (deterministic / 1.0)"] -->|"write base entities"| BB["Shared blackboard GraphStore (project_id isolated)"]
    BB -->|"read endpoints and existing Sinks"| CA["Stage 1: CodeAuditAgent (writes only CODE_SINK / CALLS)"]
    CA -->|"file:line evidence write"| BB
    BB -->|"read unaligned islands and candidate assets"| CR["Stage 2: ConfigReconAgent (writes only cross-layer alignment edges and config findings)"]
    CR -->|"file:line evidence write"| BB
    BB -->|"filter confidence >= 0.75"| DET["Stage 3: Wallbreaker P1->P2->P3 deterministic pruning"]
    DET -->|"P1 pruned -> MITIGATED (0 LLM)"| BB
    DET -->|"chains pending verification NEEDS_SANDBOX_CHECK"| WA["Stage 3: WallbreakerAgentEngine (writes only ControlGate conclusions)"]
    WA -->|"enforce_verdict_evidence + sandbox replay"| BB
    BB -->|"EXPLOITABLE"| CL["Stage 4: ClosurePlanner + Sandbox (Proof-of-Closure -> CLOSED)"]
```

* **Zero context crosstalk**: downstream Agents do not inherit the upstream model's long conversation history and only receive a summary of the current graph state; the `AgentRunResult` produced by every stage is aggregated by the CLI and then uniformly redacted and written to `runs/` via `save_run_audit`.
* **Unauthorized write protection**: `CodeAuditAgent` cannot tamper with `AttackChain` or closure state; `ConfigReconAgent` may only integrate cross-layer topology and configuration findings and cannot skip reverse deduction to draw conclusions directly; `WallbreakerAgentEngine` cannot tamper with the underlying graph topology, and no Agent can bypass sandbox evidence to directly mark `CLOSED`.

### 5.3 A Lightweight `agentcore/` Kernel Inspired by ARTEX

Without introducing heavy black-box orchestration frameworks such as LangChain/LangGraph, it borrows ARTEX's `agentcore / tool / permission / harness` pattern to implement a fully auditable kernel of roughly 200~300 lines (defined in [`src/wallfacer/agentcore/__init__.py`](../src/wallfacer/agentcore/__init__.py)):

| Component | Core responsibility | Security and anti-hallucination guardrails |
| :--- | :--- | :--- |
| **`LLMClient`** | Unified conversation/Tool-Calling adapter protocol | Supports OpenAI-compatible / Anthropic / Ollama / Mock, without binding to a single model vendor |
| **`ModelPool`** | Multi-provider priority pool with role routing, cooldown and automatic failover (defined in [`src/wallfacer/agentcore/llm.py`](../src/wallfacer/agentcore/llm.py)) | A provider list is declared in the workspace manifest (`llm.providers`) with credential **environment variable names** only; a provider that needs no credential (a local vLLM or Ollama endpoint) simply omits `api_key_env`. Provider failures are classified into three kinds: a request error (`400`/`422`) is raised instead of repeated, a transient failure (`408`/`429`/`5xx`/timeout) fails over to the next provider and parks the failing one in cooldown, and a provider fault (`401`/`402`/`403`/`404`, e.g. a revoked key or a withdrawn model) fails over as well but parks the provider for a 10x longer circuit-breaker cooldown. The cooldown deadline is taken when the failure happens (not when the request started) and the shared cooldown state is guarded by a lock, so the concurrent workers of a run cannot corrupt it; every resolved provider credential is masked literally. Role routing keeps the Planner (`ThreatStrategistAgent`) on the strong reasoning tier and the retrieval/extraction workers (`CodeAuditAgent`, `ConfigReconAgent`, `LLMEntityAligner`) on the cheap or local tier. The candidates of a role are tried in the global priority order (an unscoped provider is tried in the same sequence as a role-specific one, while a provider bound to another role is never used); a provider whose credential environment variable is not set is skipped and reported instead of aborting the whole pool, and the pool is only rejected when no provider remains usable |
| **`RegexRedactor` (`Redactor`)** | Automatic pre-model redaction middleware | Blocks AWS `AKIA*`, Aliyun `LTAI*`, Bearer JWT, private key blocks and `password/secret/token=` fields, and forcibly blocks reads of sensitive `.env*` files |
| **`AgentBudget`** | Resource circuit-breaking boundary | Enforces `max_steps`, `max_tool_calls`, `max_tokens` limits and raises `AgentGuardrailError` when exceeded |
| **`enforce_verdict_evidence`** | Verdict evidence gate | Without `Evidence` a control gate must not be marked `BLOCKED`/`BYPASSED`; the WAF layer forbids pure `LLM_DEDUCED` conclusions |
| **Controlled toolset (stage-scoped authorization)** | 1. **Wallbreaker verification (11 tools)**: `query_graph` / `get_backward_paths` / `get_blast_radius` / `list_workspace_files` / `get_file_outline` / `search_code` / `read_code_context` / `find_callers` / `inspect_waf_rules` / `replay_in_sandbox` / `record_gate_verdict`<br>2. **Source code review (9 tools)**: `list_workspace_files` / `get_file_outline` / `search_code` / `read_code_context` / `find_callers` / `query_graph` / `get_backward_paths` / `record_code_finding` / `review_ast_finding`<br>3. **Config recon**: shared file-retrieval / graph read-only tools + `inspect_config_section` / `find_config_references` / `record_alignment_edge` / `record_config_finding`<br>4. **Async threat planning (13 tools, `ThreatStrategistAgent`)**: 9 read-only white-box inspection tools + `dispatch_verification_task` / `cancel_chain_tasks` / `record_verified_gate_verdict` / `expand_chain_anchor` (`replay_in_sandbox` strictly forbidden) | All tool inputs/outputs are audited and written to disk via `ToolCallRecord`; write-type tools enforce dual verification of on-disk location and graph/receipt evidence |

### 5.4 Shared Blackboard + Dual-Agent Async Collaborative Deduction (`ThreatStrategistAgent` ↔ `VerificationExecutorAgent`)

To solve the distortion and latency bottlenecks of a unidirectional pipeline (analyze everything, then verify once) in real attack-and-defense, [`src/wallfacer/deduction/collaboration.py`](../src/wallfacer/deduction/collaboration.py) introduces, while preserving unidirectional permission isolation, a bidirectional asynchronous collaboration mechanism based on `asyncio` and a thread-safe **`CollaborationBlackboard`** (the underlying [`SecurityGraph`](../src/wallfacer/graph/__init__.py) and chain snapshots are both protected by an `RLock`), and folds Stage 3 verification and Stage 4 closure regression into a unified streaming asynchronous pipeline (compatible with the `--collaborate` / `--close` CLI and the `/collaborate` / `/runs` Web interfaces):

1. **Strict separation of duties and permissions**:
   - **`ThreatStrategistAgent`** (threat analysis and planning Agent): owns the full white-box read-only view (graph, source code, WAF/IaC configuration) and **has no sandbox or network execution tools at all**; its initial planning supports batched concurrent overlapping deduction by gate priority (`max_chains_per_batch`), consumes runtime receipts and revises the hypotheses of later rounds (once a `TRIGGERED` bypass is confirmed it automatically writes the bypass `ExploitHypothesis` back to the attack chain and the persisted graph), and calls `expand_chain_anchor` to dynamically extend chains when lateral/pivot signals are found.
   - **`VerificationExecutorAgent`** (sandbox execution and verification Agent): **zero LLM, zero workspace file or graph write permission**, holding only the isolated sandbox `VerificationSandbox`; the verification sandbox supports stages (`supported_stages`, with `LocalRuleSandbox` adjudicating only the WAF/code entry layer and returning `INCONCLUSIVE` for unsupported layers), consumes `probe_overrides` (encoding/header/payload overrides) and stateless task-level patches (`CLOSURE_REGRESSION`), and supports cooperative early abort based on a `threading.Event` cancellation token (`cancel_event`) plus local retry of transient errors.
2. **Async contract, real-time coordination and Stage 4 event-driven streaming closure**:
   - Driven by the strongly typed [`VerificationTask`](../src/wallfacer/models.py) ↔ [`ExecutionObservation`](../src/wallfacer/models.py) contract and `asyncio.wait(..., FIRST_COMPLETED)`; while multiple chains execute concurrently, `ThreatStrategistAgent` can already be woken asynchronously to consume early receipts.
   - **Chain-level streaming closure (`auto_close=True`)**: once any chain is confirmed as `EXPLOITABLE`, without waiting for other slow chains to converge, it immediately calls `MinimalCostClosurePlanner` to produce a cost-ordered patch and dispatches a `VerificationTaskKind.CLOSURE_REGRESSION` task at `priority=4`; Stage 3 high-priority tasks (P1–P3) naturally preempt closure regression, and if the `options[0]` regression is not blocked it automatically falls back, in cost order, to verifying the next candidate solution until `CLOSED`.
3. **P1→P2→P3 async early pruning and cancellation**:
   - The task queue is scheduled by `KillChainStage.default_priority` (P1 → P2 → P3); once any gate of a chain is confirmed as `BLOCKED`, the blackboard automatically cancels that chain's pending and in-flight tasks at the same and lower priority (`min_priority=broken_pri`) and sets `cancel_event`, while discarding late receipts.
4. **Anti-ping-pong hard budget, version gating and non-blocking Web async jobs**:
   - [`CollaborationBudget`](../src/wallfacer/models.py) enforces `max_rounds_per_gate`, `max_total_tasks`, `max_concurrent_verifications`, `max_consecutive_inconclusive` and `max_wall_clock_seconds`.
   - `has_matching_sandbox_observation` and the gate version-number mechanism strictly forbid stale `BLOCKED` receipts from overwriting the latest `TRIGGERED` bypass evidence, the inconclusive `UNKNOWN` terminal state or a Strategist's explicit re-adjudication, and enforce persistence of `enforce_verdict_evidence` to the `GraphStore`.
   - The Web workbench `POST /api/workspaces/{project_id}/collaborate` no longer holds a long-running global lock, supports `async=true` to return `202 Accepted` immediately, and polls real-time progress via `GET /api/workspaces/{project_id}/runs/{run_id}`.

### 5.5 Run-Scoped Exploration Lineage Graph (`graph/exploration.py`)

The asset graph answers *what exists* and stays stable across runs; the **exploration lineage graph** answers *what was tried, why, and what came out of it* for one run. It is deliberately a separate, disposable artefact:

1. **Pure stdlib, Neo4j untouched**: [`src/wallfacer/graph/exploration.py`](../src/wallfacer/graph/exploration.py) implements [`ExplorationGraph`](../src/wallfacer/graph/exploration.py) with the 5 lineage node types `Goal` / `Intent` / `Fact` / `Hint` / `Finding` plus `TRACE_REF`, the 5 lineage edges `spawns` / `derived_from` / `yields` / `proves` / `invalidates`, and `AuditAnchor(exploration_node_id, asset_node_id)` bindings back onto the asset graph. There is no schema migration and no second asset model.
2. **Append-only persistence**: [`src/wallfacer/workspace/runs.py`](../src/wallfacer/workspace/runs.py) writes the lineage to `runs/<run_id>/exploration.jsonl` (`append_exploration_records` / `load_exploration_records`), with redaction applied before anything reaches disk. The log is the forensic record of the run, so it is never rewritten.
3. **Dual-graph blackboard**: [`src/wallfacer/deduction/blackboard.py`](../src/wallfacer/deduction/blackboard.py) holds the shared exploration graph next to the asset graph — enqueuing a verification task records an `Intent`, a sandbox observation records a `Fact` together with its worker `TRACE_REF`, and an evidence-backed gate verdict records a `Finding` that the fact `proves`. `CodeAuditAgent` and `ConfigReconAgent` share the same instance, which is how an open `Hint` produced by one worker is handed to the other.
4. **Worker-trace lookup**: [`src/wallfacer/agentcore/exploration_tools.py`](../src/wallfacer/agentcore/exploration_tools.py) exposes `search_worker_traces` / `get_worker_trace` over the `TRACE_REF` nodes; the provider is consumed structurally, so `agentcore` keeps no import-time dependency on the graph package.
5. **Disposable by default, resumable on demand**: exploration state is never carried into the next run implicitly. `wallfacer run --resume-run <run_id>` ([`src/wallfacer/service/pipeline.py`](../src/wallfacer/service/pipeline.py)) reloads one lineage and continues its open `Hint`s; a refuted `Intent` is skipped **only** while the canonical asset / file content fingerprints it was based on are unchanged ([`content_fingerprint()` / `asset_fingerprint()`](../src/wallfacer/paths.py)), so an edited file always invalidates the previous refutation.


### 5.6 Resume Closure, Containment and Receipt Verification Invariants

The M12 quality-closure pass locks down the boundaries the first M12 delivery left open. Every rule below is enforced mechanically and covered by a negative regression test:

1. **The exploration graph keeps its identity across a resume**: `from_records()` restores the auto-id counter from the persisted ids and `_next_node_id()` never re-issues an id that already exists, so a resumed run can no longer overwrite a historical node. Edges and anchors are idempotent, so replaying a lineage never duplicates it.
2. **A resume actually changes the run**: an invalidated `Intent` is reset to `OPEN` (annotated with `invalidated_by_fingerprint_change`), while a `Intent` whose refutation still holds is reported as a reusable `(chain_id, gate_id)` pair that the blackboard refuses to re-verify (`enqueue_task()` rejects it, `DeterministicStrategist` skips it, and the chain leaves the uncertain work set). The reuse decision applies to the collaboration loop; the deterministic `--verify` replay path always re-verifies inside the sandbox, which is the conservative direction because it never trusts a stale refutation.
3. **Non-file assets are fingerprinted semantically**: a WAF rule, EDR policy, IAM role or cloud security group carries no file content, so its fingerprint is the canonical snapshot of its type, layer and attributes ([`semantic_asset_fingerprint()`](../src/wallfacer/paths.py)). A policy drifting from `block` to `detect_only` therefore invalidates the refutation that was based on it, instead of hiding behind an unchanged node id.
4. **The lineage log is de-duplicated and masks literal secrets**: `persist_exploration()` appends only the records that are not on disk yet, and the workspace secret environment is masked literally ([`LiteralSecretRedactor`](../src/wallfacer/agentcore/__init__.py)), because a dynamically acquired login token is not recognisable as a credential pattern.
5. **Receipt-referencing evidence must be verifiable**: when a receipt resolver is available, every evidence that points at a `receipt:` reference must resolve to a known receipt and must carry at least one verbatim `quote="..."` that appears in the receipt corpus. A receipt can no longer be cited without a checkable quote.
6. **The MCP surface is confined to what the workspace declares**: the `container` argument of the CVE runtime tools must name a container declared in `verification.options.sandbox_container` / `target_container` ([`src/wallfacer/sandbox/factory.py`](../src/wallfacer/sandbox/factory.py), [`src/wallfacer/cli/mcp_server.py`](../src/wallfacer/cli/mcp_server.py)), and `repo_paths` / offline snapshot `location` values must stay inside the workspace root ([`src/wallfacer/service/onboarding.py`](../src/wallfacer/service/onboarding.py)).
7. **A broken probe is never a block**: a Docker daemon failure is reported as `UNKNOWN` with the daemon error attached, an `UNKNOWN` verdict is never stamped `SANDBOX_CONFIRMED`, and the workbench caps concurrent SSE streams so a leaked event stream cannot exhaust the server threads.

---

## 6. Full-Stack Dual-Container Isolated Sandbox and Closure Regression (`sandbox/` + `closure/`)

### 6.0 Sandbox Tiering and Verdict Strength

The sandbox is tiered by **minimum fidelity**; all tiers share the same engine semantics and the same probe contract (`LiveProbeProfile`), differing only in "who produces the evidence" and the **strength of verdict that may be declared**:

| Tier (`SandboxTier`) | Form | `Evidence.source` prefix | Cost | Can prove | **Cannot** prove |
| --- | --- | --- | --- | --- | --- |
| **L0 `rule`** | Pure in-process deterministic rule simulation (`LocalRuleSandbox`) | `rule:local-rule-sandbox` | 0 containers / 0 dependencies | Our own decision logic, overlay semantics, the state machine and the evidence pipeline are correct | Whether a real WAF blocks, whether a real sink triggers |
| **L1 `twin`** | In-process loopback contract target + rule-snapshot WAF shim (planned) | `twin-*` | 0 containers / 0 dependencies | Probe synthesis / Pre-flight / context compilation / orchestration FSM agree with the contract; deterministic regression | Same as above (the contract is declared by a human, not measured on the system under test) |
| **L2 `compose`** | Real `waf` + `target` + `canary` (≤3 containers, `internal` network) | `compose-*` | 3 containers / 0 dependencies | Real WAF blocking, real sink triggering, real route rewriting and drift, canary credential reachability | Production equivalence |
| **L3 `lab`** | `LiveHttpSandbox` against a full-stack KVM / SafeLine CE / Wazuh / Neo4j range (§6.5, §6.6) | `live-target-probe*` | Heavy | Manual acceptance and full-stack integration testing | — |

#### Telemetry and Machine-Readable Labels

- `SandboxTier` (`src/wallfacer/models.py`) defines four enum values — `rule` / `twin` / `compose` / `lab` — and writes them into `SandboxReplayResult.sandbox_tier` and `ExecutionObservation.runtime_artifacts["sandbox_tier"]`.
- `resolve_sandbox_backend()` (`src/wallfacer/sandbox/factory.py`) normalizes the active backend into `sandbox_backend` (`rule` / `live` / `downgraded`), which `CollaborationTelemetry` and `save_run_audit()` write into `telemetry.sandbox_backend` of `runs/<run_id>/summary.json`.
- Tightening the verdict strength is **done in two steps**: **S0** only writes the `SandboxTier` and `sandbox_backend` labels without changing the `LocalRuleSandbox.verify_gate()` `SANDBOX_CONFIRMED` verdict, ensuring zero regression on the existing baseline; **S5-3** then enables the guardrail "declaring `SANDBOX_CONFIRMED` is forbidden on non-`compose`/`live` tiers" and refreshes the evaluation baseline in sync.

#### Verification Requirement × Minimum Fidelity Coverage Matrix (V1–V10)

| # | Verification requirement | Adjudicated object | Minimum fidelity | Lightweight carrier |
| --- | --- | --- | --- | --- |
| V1 | Real blocking effectiveness of the WAF gate (P3 `gate-p3-waf`) | Real WAF engine | **L2 `compose`** | Single `waf` container + real audit log |
| V2 | Parser differences / encoding bypass (unicode, url, double-url) | Real WAF transforms | **L2 `compose`** | Same as above (L0 is rule simulation only) |
| V3 | Whether the Sink really triggers | Real target | **L2 `compose`** | Single `target` container |
| V4 | Route rewriting / Method / parameter position / auth / config drift | Runtime snapshot | **L2 `compose`** | `runtime-config.json` → `collectors/nginx.py` |
| V5 | System vulnerability baseline (P2 baseline gate) | Image/package inventory | **L0 fixture** (CI) + manual trivy | Precomputed `baseline.json` |
| V6 | EDR silence (P1 `EDR_EVASION`) | Control plane policy + alert window | **L1-Mock** (design validation) + manual wazuh | Pure stdlib `MockEdrControlPlane` |
| V7 | Lateral movement / impact reachability (P1) | Canary credential reachability | **L2 `compose`** | True `169.254` semantics canary + graph blast radius |
| V8 | Closure proof (proof-of-closure) | Same-tier replay | **Same tier** as the original verdict | L0 overlay / L1 contract patch / L2 virtual patch mount |
| V9 | Regression evaluation (eval hard metric) | Determinism + speed | **L0 + L1** | In-process loopback |
| V10 | Probe synthesis / Pre-flight interception (S3-4, S3-5) | Contract consistency | **L1 `twin`** | Declarative target contract |

For tiered budgets, task decomposition and real-experiment integration see [docs/SANDBOX_PLAN.md](SANDBOX_PLAN.md).

> Current state: §6.1 describes the **L2 target state**; today `generate_sandbox_compose()` only renders the orchestration YAML and **has no executor yet**, and the canary has no `169.254` semantics either. The delivery plan is in [docs/SANDBOX_PLAN.md](SANDBOX_PLAN.md) §5 (`S2-1`..`S2-5`).

### 6.1 Isolated Network Topology
Every Workspace generates a controlled Docker Compose orchestration file under `sandbox/`, and all containers run on a bridged network with `internal: true` (zero external routing):
1. **WAF proxy container**: Coraza / ModSecurity + Nginx, loading the `SecRule` and policy mode synced down from the current Workspace.
2. **Target application container**: runs the project code under test or a minimal reproduction route service, with a mounted test database / SQLite stub.
3. **Canary / Mock IMDS stub container**: provides a simulated internal metadata service (an equivalent of `169.254.169.254`) and SSRF/SQLi trigger probe markers, capturing deterministic evidence of "whether the backend Sink really executes".

### 6.2 Closure Ordering and Proof-of-Closure
[`ClosurePlanner`](../src/wallfacer/closure/__init__.py) generates candidate remediation plans for all attack chains confirmed as `EXPLOITABLE`, sorted by `(estimated_cost, time_to_apply)`:
- **Low-cost immediate containment**: `waf_virtual_patch` (a Coraza `SecRule` precisely targeting the target Path/parameter) or `sg_tighten` (tightening inbound/outbound CIDR)
- **Medium/high-cost root-cause elimination**: `code_patch` (completing the auth middleware or parameterizing queries), `iam_least_privilege` (tightening Role permissions), `edr_policy_harden` (switching EDR to blocking mode)

When the user selects a plan and runs `close`, the sandbox mounts/hot-loads that patch into the corresponding WAF rule directory or application configuration and **replays the minimal verification payload of the same attack chain**; only when `waf_blocked == True` or `sink_triggered == False` is confirmed and a new `Evidence` is generated does [`AttackChain.mark_closed()`](../src/wallfacer/models.py) allow the state to transition to `CLOSED`.

---

## 6.5 Real-Range White-Box Closure (`dev/` + `collectors/live/` + `sandbox/live.py`)

The isolated sandbox of Section 6 answers "does the patch hold in a controlled environment"; the **real range** answers "in a real deployment,
does this chain actually hold". Both share the same engine semantics; the only difference is that the evidence comes from real components.
This section is exactly the **L3 `lab`** tier of the §6.0 tiering; it shares the same probe contract (`LiveProbeProfile`) with L1/L2,
so the dry-run conclusions of the lightweight tiers can be extrapolated to live-fire (integration constraints see [docs/SANDBOX_PLAN.md](SANDBOX_PLAN.md) §11).

The live-range implementation is split across the `sandbox/live*.py` sibling modules: `live.py` keeps the
`LiveHttpSandbox` facade and the `VerificationSandbox` contract, while `live_transport.py` (guarded HTTP),
`live_verdict.py` (WAF criteria), `live_probe.py` (static probe resolution), `live_evidence.py` (evidence
and receipts), `live_execution.py` (the probe executor) and `live_observation.py` (observation builders)
hold the implementation.

### 6.5.1 Topology

```text
SAST (semgrep)  ──► SARIF ──► CODE_SINK / CODE_ENDPOINT
                                   │
SafeLine CE ─┐                     ▼
Wazuh OSS ───┴─► snapshot JSON ──► collectors ──► graph alignment ──► Wallbreaker P1→P2→P3
                                                                         │
                                                   LiveHttpSandbox ◄─────┘
                                                         │
                                             ┌───────────┴───────────┐
                                             ▼                       ▼
                                   WAF entry (real blocking)   Direct target (real Sink)
```

### 6.5.2 Three Key Design Decisions

1. **Read-only adapters persist as the existing snapshot contract**. `collectors/live/` issues only `GET` (plus one login),
   exporting the online control plane into JSON that `collectors/` already understands. Engine semantics therefore stay **unchanged**:
   sync, adjudication and closure still follow the same code path.
2. **The protection surface must be modelled with real semantics**. SafeLine's built-in protection is driven by a global semantics table (`m_sqli` etc.),
   not by the skynet rule library; exporting only the rule library would make every site show "unprotected" even though the engine really is blocking.
   The collector therefore derives the "effective rule set" for each protection application and
   cross-validates it against the official attack logs (`rule_id=m_sqli`).
3. **Evidence comes from controlled comparison**. The same payload is fired twice: the WAF entry yields "whether the control takes effect",
   while the direct target connection yields "whether the Sink really executes". Only the combination can lift `gate-p3-waf` from
   `PARTIAL` (statically matched candidate rule) to `BLOCKED / SANDBOX_CONFIRMED`.

### 6.5.3 Boundaries

- Probe payloads are **predefined** in `probes/*.json`; the sandbox does not accept arbitrary payloads;
- Remediation actions are performed by the operator on the target machine; the sandbox only **reproduces observations** and never changes external state;
- Collectors, probes and graph writes all stay between the local side and the machine under test.

---

## 6.6 Templatable Sandbox Verification Environment (`lab/` + `templates/`)

The real range is **per-project**: target shapes, WAF/EDR combinations and network topologies all differ. If every project had to hand-write
a build script, "building an environment that can verify" would itself become a project cost. The verification environment is therefore modelled as a
**declarative document**, and the toolchain is responsible for turning it into a runnable, observable range.

### 6.6.1 Document Model and Resolution Order

```yaml
apiVersion: wallfacer.dev/v1
kind: VerificationEnvironment
metadata: { name: juice-shop-container }
spec:
  network:    { name: lab-shared, subnet: 172.21.0.0/16, gateway: 172.21.0.1 }
  components: [ { id: neo4j, kind: graph, compose: {...} },
                { id: wazuh, kind: edr,  compose: {...}, secret_env_keys: [...] },
                { id: safeline, kind: waf, external: true, site: { upstream: ... } } ]
  target:     { kind: kvm | container, image: {...}, runtime: {...}, app: {...}, health: {...} }
```

Resolution is fixed at three steps ([`lab/template.py`](../src/wallfacer/lab/template.py)):

1. **Locate**: `template:` → the shared `templates/` library at the repository root → the packaged `assets/templates/`;
   or `file:` → the project's own `environment.yaml`.
2. **Override**: deep merge along dotted paths, lists addressed by `id` (`components.wazuh.env.X`),
   so a project can reuse a template without rewriting the template itself.
3. **Validate**: structural validation is completed **before any build action** — components must be self-consistent, the target's required fields present,
   ports within the legal range, and **the host published address may only be `127.0.0.1` or the lab gateway**.

### 6.6.2 Two Target Runtimes

| | `kind: kvm` | `kind: container` |
|---|---|---|
| Carrier | QEMU guest (Ubuntu cloud image) | A docker container of an Ubuntu image |
| Delivery | cloud-init seed + source CD (ISO 9660 + Rock Ridge) | Read-only mounted source package + generated provisioning script |
| Provisioning | cloud-init → systemd unit | apt + runtime installation → background workload |
| Cost | Minutes for the disk build, minutes for the first boot | Seconds to build, usable as soon as dependencies are installed |
| Applicable when | Real OS semantics are needed (EDR agent, kernel, systemd) | Only the business workload and control-plane interplay is needed |

Both expose the **same lifecycle** (`build / start / stop / status`) to the upper layers;
[`lab/target.py`](../src/wallfacer/lab/target.py) holds their respective implementations, keeping the builder and the CLI runtime-agnostic.

### 6.6.3 Boundaries

- Template values **never undergo shell evaluation**: `subprocess` always uses an explicit argument list;
- Plaintext secrets **never enter templates**: components only declare `secret_env_keys`, and the values are resolved from the workspace `.env.local`
  and injected into a `0600` env file;
- Collectors remain read-only; the **only** place allowed to change the control plane is [`lab/waf.py`](../src/wallfacer/lab/waf.py),
  and it only changes the protection application the project itself declared (upstream address and listener name);
- The sandbox does not reproduce remediation actions; remediation is always performed by the operator.

## 6.7 Access-Control Audit and System/Component CVE Verification (`deduction/` + `sandbox/` + `closure/`)

Besides injection sinks, the engine anchors attack chains at two further classes of evidence. Both follow the same rule: **static reachability first, runtime confirmation second, closure only with deterministic replay evidence**.

### 6.7.1 IDOR/BOLA and Auth-Bypass (`VulnType.IDOR` / `VulnType.AUTH_BYPASS`)

- [`code_audit.py`](../src/wallfacer/deduction/code_audit.py) prioritizes object-ID endpoints and attaches ownership/authentication audit hints.
- `LiveProbe.baseline_auth_profile` makes [`LiveHttpSandbox`](../src/wallfacer/sandbox/live.py) replay the same request as an owner/baseline role and as an unauthorized/attacker role (`live-target-probe:role-diff` evidence). If the baseline role itself fails, no finding is declared, which prevents false positives.
- Login state comes from the declarative [`AuthSessionProvider`](../src/wallfacer/sandbox/auth_session.py) (`${ENV_VAR}` secret interpolation, Cookie/JWT/CSRF, bounded `401` refresh, multi-role `auth_profiles`, literal redaction of acquired tokens).
- [`ClosurePlanner`](../src/wallfacer/closure/__init__.py) emits code-level ownership/authentication patches first and **skips WAF virtual patches** for these classes, because a WAF cannot express object ownership.

### 6.7.2 System/Component CVE Chains

- [`baseline.py`](../src/wallfacer/collectors/baseline.py) retains Trivy `InstalledVersion` / `FixedVersion` / `Class` / `Type` / `Title` and Defender/Qualys `vulnerabilities[]`.
- [`cve_verifier.py`](../src/wallfacer/deduction/cve_verifier.py) (`assess_cve_node`, `check_package_code_reachability`, `deduce_cve_chains`) decides `reachable_in_code` vs `unused_in_code` from white-box source imports, and `runtime_precondition_met` vs `mitigated_by_runtime` from exposure, privilege and EDR preconditions. It is opt-in through `include_cves` on `WorkspacePipelineService.deduce()`.
- [`runtime_cve.py`](../src/wallfacer/sandbox/runtime_cve.py) (`RuntimeCommandRunner`, `DockerExecRunner`, `CveRuntimeVerifier`) runs strictly non-destructive checks **only inside declared sandbox containers**: P1 an inert shell canary plus the `EdrObserver` alert window, P2 `Uid` / `CapEff` / `NoNewPrivs` and a self-cleaning read-only rootfs check, P3 a live package version query against `fixed_version`. Confirmed chains are upgraded to `VerificationLevel.SANDBOX_CONFIRMED`.
- Closure emits `dependency_upgrade` / `package_upgrade` remediations with concrete target versions and can be re-verified live. The tools `verify_cve_runtime` (`build_wallbreaker_tools()`) and `wallfacer_verify_cve_runtime` (MCP) expose this loop to agents.

---

---

## 7. Local Low-Resource Development and Full Runtime Tiering

To balance lightweight local development with production-grade full deployment, the system adopts **two runtime profiles (Runtime Profiles)**:
- **Core / Tabletop Profile (zero containers, pure Python 3.12 stdlib)**: uses the in-memory `SecurityGraph` + Mock sandbox + Mock LLM to fully validate the rule engine, the Kill Chain reverse deduction algorithm, the redaction guardrails and the closure state machine at milliwatt-level resources (see [TABLETOP_SIMULATION.md](./TABLETOP_SIMULATION.md)).
- **Full Stack Profile (Docker Compose)**: brings up Neo4j + the Coraza/Target App dual-container sandbox on demand, connecting a real LLM API to complete end-to-end verification.

---

## 8. Evolution Roadmap (Roadmap)

### Delivered Baseline (v0.1.0 ~ v0.3.0-dev)
- **Workspace and unified graph layer**: completed `LocalWorkspaceManager` (`.env.local` credential isolation), the `(layer, provider)` multi-vendor `CollectorRegistry` + `ConnectorSpec` catalog, the self-hosted proxy `NginxProxyCollector`, declarative `DeploymentBinding` stitching, 5 classes of read-only offline collectors, `Neo4jGraphStore` (validated in CI against Neo4j 5 Community) and the cross-cloud scope-isolated `DeterministicEntityAligner`.
- **Dual-track autonomous agent foundation (`CodeAuditAgent` + `ConfigReconAgent`)**: delivered proactive Python AST Sink scanning and the multi-round `CodeAuditAgent`, structured config section parsing and the multi-round `ConfigReconAgent` (sharing `AgentHarness`, Read-before-Write and authoritative-edge protection gates), plus the CLI `audit`/`align`/`source catalog`/`binding` and the Web workbench integration.
- **Kill Chain reverse deduction and closure engineering**: delivered deterministic P1→P2→P3 pruning, `WallbreakerAgentEngine`, the **shared blackboard + async dual-Agent collaboration engine (`AsyncCollaborationCoordinator` / `ThreatStrategistAgent` ↔ `VerificationExecutorAgent`)**, `LocalRuleSandbox`, `MinimalCostClosurePlanner`, SARIF 2.1.0 export and the fully redacted `runs/` audit bundle.

### Core Evolution of the Next Stage (v0.3.0 wrap-up)
- **Neo4j first-class evidence graph model**: materialize `AttackChain -> TARGETS -> SecurityNode` and `AttackChain -> HAS_GATE -> ControlGate -> SUPPORTED_BY -> Evidence` as first-class graph nodes and relationships, supporting native Cypher evidence reverse lookup.
- **Full-stack dual-container real isolated sandbox**: land the `internal: true` container executor for Coraza/ModSecurity + Target App + Canary.

### Evolution in Later Iterations (v0.4+)
- **Controlled on-demand read-only online collection (Online On-Demand Read-Only Connector Probing)**: add vendor-agnostic semantic read-only probe tools to `AgentHarness` (`resolve_network_endpoint`, `fetch_proxy_or_waf_config`, `describe_iam_policy`); when an Agent discovers an unknown internal upstream IP or a cross-account Role, `CollectorRegistry` routes by `network_scope` to the corresponding cloud/SSM/read-only API to incrementally pull configuration to disk and redact it through `RegexRedactor`, then enter the graph via `record_alignment_edge` with snapshot evidence; and extend AWS/Alibaba Cloud, Defender/Qualys, mainstream EDR and multi-language (Go/Java/TS) AST extractors.
- **Agent-Native external Coding Agent orchestration form (Coding-Agent-First Orchestration)**: expose Cyber Wallfacer directly to external Coding Agents (Claude Code / Codex / Cursor / Antigravity etc.) as a "white-box security kernel + deterministic guardrail engine", eliminating the configuration friction of manually filling YAML/Web forms; planned delivery of `wallfacer discover` (zero-config directory auto-sniffing and candidate `DeploymentBinding` generation), `wallfacer gaps` (a structured gap list and next-step action advice oriented to Agents), a zero-dependency Python-stdlib `wallfacer mcp` (stdio MCP Server that opens the evidence- and permission-guarded graph and sandbox tools of `agentcore/` directly to the external brain) and the built-in `skills/wallfacer/SKILL.md` playbook, forming a dual-brain collaboration model of "daily orchestration by an external Coding Agent that directly changes code/configuration and closes the loop + CI/CD run unattended by the built-in Agent".
- **Delivered in `v0.7.0` (`M9`–`M13`)**: guided MCP onboarding (`wallfacer_init_workspace`, `wallfacer_check_readiness`, `disabled_layers`), IDOR/BOLA and auth-bypass differential verification (§6.7.1), system/component CVE reachability plus dynamic runtime verification (§6.7.2), deterministic APT deduction core with Choke-Point convergence (`M11`), dual-graph `ExplorationGraph` + verifiable `HttpReceipt` + `ModelPool` (`M12`), and the intent-driven `AuditIntent`/`WorkerReceipt` loop with read-only Trivy/Semgrep workers, machine-checked skill contracts, and Coverage Delta stall brake (`M13`).
- **Delivered in `v0.8.0` (`M14`) & candidate (`M15`)**: orthogonal `HOST`/`CLOUD` P2 applicability gating, Identity Pivot (`CAN_ASSUME_ROLE`) + local `requires_all` AND preconditions (`M14-1`), ControlPlane/CI & K8s RBAC/NetworkPolicy/IAM snapshot collectors & fixture (`M14-2`), MCP exposure of `Assume Breach` / Choke Points / incremental resume (`M14-3`), and lightweight SVG/Mermaid workbench panels (`M14-4`); `M15` (candidate) covers multi-vulnerability application chaining (`ProbeStep[]`) and evidence-gated dynamic business-logic flaw discovery. For the live milestone board see [docs/TASKS.md](TASKS.md) and [docs/ITERATION_PLAN.md](ITERATION_PLAN.md).
- **Enterprise-grade governance**: automated remediation PR creation, cloud WAF policy approval-flow distribution and periodic regression monitoring; keeping the core graph Schema, collector protocols and the Kill Chain reverse deduction engine MIT open source.
