# Cyber Wallfacer (Wallfacer) Product Requirements Document (PRD)

> **Document status**: Evolving design baseline (v0.3)  
> **Core positioning**: An AI security governance and risk closure platform that stands in the fully-informed client / blue team perspective, carries multi-dimensional defense context around the **Project Workspace**, and uses **Cyber Kill Chain tail-first local reverse deduction** as its core engine.

---

## 1. Product Vision and Core Differentiation

Traditional security tooling suffers from two dislocations:
1. **Red team / black-box blind testing perspective**: repeated trial and error without code logic, internal network topology and defense policy — high cost, low coverage, and a risk of breaking production.
2. **Islands of multi-source scanning**: SAST, host/image baselines (Defender / Qualys / Trivy), EDR monitoring, cloud IAM and the WAF control plane each produce large numbers of isolated alerts, and can neither recognize "already-intercepted false positives" nor discover "APT silent breach paths chained across multiple points".

**Cyber Wallfacer (Wallfacer)** solves this problem through the following 3 core pillars:
1. **Unified Project Workspace**: eliminates the fragmentation between multi-source configuration and CLI usage, hosting local source code, 5 categories of heterogeneous security data sources, a persistent Neo4j graph, an isolated sandbox and historical evidence chains inside one business assessment space.
2. **Cyber Kill Chain Tail-First Local Reverse Deduction**:
   * Although anchored on **potential code-side defects or exposed workloads**, the verification order runs the other way round, starting from **APT preconditions and silent expansion state**:
   * **P1 (highest priority)**: lateral movement and blast radius (`OBJECTIVE_IMPACT` / `LATERAL_MOVEMENT`) + **EDR silence and detection blind spots** (`EDR_EVASION`)
   * **P2 (medium priority)**: persistence and egress channels (`PERSISTENCE`) + privilege escalation and host baseline gaps (`PRIVILEGE_ESCALATION`)
   * **P3 (deep empirical verification on demand)**: code authorization and initial breach (`INITIAL_ACCESS`) → WAF bypass measured in the sandbox (`WAF_BYPASS`) → external perimeter exposure (`PERIMETER_EXPOSURE`)
3. **Evidence closure and minimal-cost remediation (Proof of Closure)**: every penetration/blocking conclusion must carry verifiable evidence (drawing conclusions from pure LLM hallucination is forbidden); for high-risk paths whose chain is not broken, produce cost-ranked cross-layer remediation options and load the patch inside the isolated sandbox to replay the same PoC and complete the chain-break regression.

---

## 2. Target Users and the End-to-End Usage Journey

### 2.1 Target User Profiles
* **Blue team AppSec / product security engineers**: need to judge whether SAST alerts constitute genuinely exploitable risk under the current WAF, container baseline, EDR and cloud permissions, and to output minimal-cost remediation options.
* **Cloud-native security / DevSecOps engineers**: need to assess lateral movement paths once microservices and cloud assets are linked together, the IAM blast radius, and the regression effect of virtual patches.

### 2.2 The Project Workspace End-to-End Experience

```text
my-app-workspace/                   # Each project has its own Workspace directory and Neo4j project_id namespace
├── wallfacer.yaml                  # Project manifest: source paths, metadata for the 5 data source categories, Crown Jewels (no plaintext secrets)
├── .env.local                      # (.gitignore) Locally isolated secrets: cloud read-only keys, WAF/EDR/LLM tokens
├── repos/                          # Business source repositories cloned locally with git (or path references)
├── sources/                        # Dual-mode unified snapshot directory (shared boundary for online read-only pulls and offline imports)
│   ├── code/                       # Semgrep SARIF, web route and auth middleware extraction artifacts
│   ├── cloud/                      # AWS/Aliyun read-only topology and IAM snapshots, or Terraform/K8s YAML
│   ├── baseline/                   # Microsoft Defender / Qualys / Trivy host and container baseline data
│   ├── edr/                        # EDR probe coverage, block/observe policies and runtime alert snapshots
│   └── waf/                        # WAF management control plane policies and Coraza/ModSecurity SecRule snapshots
├── sandbox/                        # Project-specific full-stack dual-container sandbox orchestration (WAF + Target App + Canary/Mock IMDS)
└── runs/                           # Historical deduction traces, redacted audit logs, sandbox replay bundles and closure reports
```

**Core user operation flow**:
1. **Create the space**: create the project space in the local web workbench or CLI, mount the locally `git clone`d source directory and tag core assets (Crown Jewels).
2. **Connect data sources**: configure the 5 data source categories through the workbench form or CLI (both read-only API online pulls and offline snapshot imports are supported); locally sensitive credentials are written only into `.env.local`, and a one-click connectivity check verifies the minimal read-only permissions.
3. **Dual-track deep audit, synchronous graph building and alignment**: normalize the 5 data categories into `sources/<layer>/` and store them in Neo4j (isolated by `project_id`); deterministic AST/call-chain analysis plus the local source agent `CodeAuditAgent` complete the code-side Sinks and call chains, while deterministic anchors plus the multi-round autonomous config recon agent `ConfigReconAgent` (parity capability level, working through Terraform/K8s/Ingress/Compose/Nginx/WAF configuration while attaching `file:line` evidence) perform cross-layer graph stitching and configuration defect identification, with workbench/CLI manual override confirmation supported (`manual_override`).
4. **Kill Chain local reverse deduction (Wallbreaker)**: starting from the code anchor, evaluate control gates in **P1 → P2 → P3** priority order; if P1/P2 already confirm that no lateral movement space exists and EDR is in a strong blocking state, the chain can be pruned directly to reduce noise and avoid wasting expensive Agent/sandbox compute on low-value noise.
5. **Full-stack dual-container sandbox verification**: for high-value paths that are not broken at P1/P2, replay the minimal verification payload in an air-gapped **WAF + Target App + Canary** sandbox to empirically determine whether the WAF is bypassed and whether the backend Sink is triggered.
6. **Minimal-cost closure and regression**: output remediation options ranked by cost (WAF virtual patch / code fix / SG·IAM·baseline·EDR policy convergence), supporting loading the patch inside the sandbox and replaying the same PoC to prove the chain is `CLOSED`.

---

## 3. Interaction Entry Points: Local Web Workbench + Modular CLI

The local web workbench (`127.0.0.1`) and the modular CLI share the same `WorkspaceManager` service layer and Neo4j graph state, guaranteeing that desktop interaction and CI/CD headless execution behave consistently.

### 3.1 Modular CLI Command Contract

| Command | Sub-command / arguments | Responsibility and output |
| :--- | :--- | :--- |
| `wallfacer workspace` | `init` / `status` / `reset` | Initialize the project workspace directory and `wallfacer.yaml`; view data source health / graph coverage / risk statistics; clear persisted graph nodes and chains |
| `wallfacer graph` | `check` | Verify Neo4j Bolt connectivity and the schema constraints of the persistent graph store |
| `wallfacer source` | `add` / `check` / `sync` / `pull` / `catalog` | Register the 5 categories of heterogeneous data sources, view the supported multi-vendor connector catalog and minimal input requirements, run read-only connectivity validation, pull fresh read-only snapshots from live control planes (SafeLine / Wazuh), and sync into the graph |
| `wallfacer binding` | `add` / `list` | In `wallfacer.yaml`, declare explicit deployment bindings between application code (`service`/`repo_path`) and cloud / self-hosted proxy / container / host / IAM entities (`DeploymentBinding`) |
| `wallfacer audit` | `--target-file ... --use-llm` | Run Python AST/call-chain scanning and the controlled multi-round source audit agent `CodeAuditAgent`, writing evidence-bearing Sinks into the graph |
| `wallfacer align` | `--use-llm` / `--store neo4j` | Perform deterministic cross-layer anchor alignment and, under `--use-llm`, enable the multi-round autonomous config recon agent `ConfigReconAgent` (plus a single-round fast-screening fallback) to write cross-layer edges carrying `origin`/`confidence`/file evidence |
| `wallfacer deduce` | `--target <node_id> --use-llm` | Start the Wallbreaker engine to run P1 → P2 → P3 Kill Chain local reverse deduction; multi-round verification Agents are woken only for uncertain chains that were not pruned |
| `wallfacer verify` | `--chain <chain_id>` | Bring up the full-stack dual-container isolated sandbox, replay the verification payload and write back `SANDBOX_CONFIRMED` evidence |
| `wallfacer close` | `--chain <id> --apply-sandbox` | Generate cross-layer minimal-cost remediation recommendations and verify the Proof-of-Closure (`CLOSED`) by loading the patch in the sandbox |
| `wallfacer run` | `--audit-code --use-llm --save-run --format sarif` | Chain `sync → audit → align → deduce → verify → close` in one command and export text/Markdown/JSON/SARIF 2.1.0 plus a redacted `runs/` audit bundle |
| `wallfacer lab` | `init` / `render` / `build` / `up` / `down` / `status` / `destroy` | Operate the templated sandbox verification environment: render the declarative document into artifacts, build and start the target plus its control planes, and tear the environment down |
| `wallfacer gaps` | `--json` / `--store` | Emit a stable, versioned (`wallfacer.gaps.v1`) structured list of blue-team visibility, verification, and closure gaps |
| `wallfacer discover` | `--dry-run` / `--write` | Auto-discover workspace sources and endpoints; previews only by default and persists to `wallfacer.yaml` only with `--write` |
| `wallfacer mcp` | `--allow-root <dir>` | Serve the zero-dependency stdio JSON-RPC 2.0 MCP surface for external Coding Agents |
| `wallfacer serve` | `--port 8765` / `--allow-mutations` | Start the local `localhost` web workbench (bound to `127.0.0.1` only); mutating `POST` endpoints are rejected unless `--allow-mutations` is passed |

### 3.2 Core Views of the Local Web Workbench (`wallfacer serve`)
1. **Workspace Overview**: connectivity status cards for the 5 data source categories (`unconfigured` / `connected` / `synced` / `error`), graph coverage and reminders about unaligned islands.
2. **Connector Hub**: supports switching each source between `online_readonly` / `offline_snapshot` modes, filling in read-only credential environment variable references (written only into `.env.local`) and running a one-click read-only test.
3. **Code Audit, Config Recon & Alignment**: supports triggering `Audit Code` (source AST/call chain and `CodeAuditAgent`) plus config recon and entity alignment from the workbench, displaying the `Code ↔ Host/Baseline ↔ EDR ↔ Cloud/IAM ↔ WAF` chains and highlighting `LLM_INFERRED` edges with their `file:line` evidence, with one-click manual override to `manual_override`.
4. **Wallbreaker & Sandbox**: displays each attack chain's control gate states, chain-break stage (`broken_stage`), IAM blast radius and sandbox audit logs in **P1 → P2 → P3** priority order.
5. **Closure Center**: compares remediation cost and time-to-effect across Code / WAF / Host·EDR / Cloud·IAM, triggers sandbox patch replay and exports the Proof-of-Closure report.

---

## 4. Dual-Mode Ingestion Specification for the Five Data Source Categories (Phase 1)

All connectors adopt the **"multi-vendor `(layer, provider)` routing + unified offline snapshot / canonical connection key boundary (on-demand `online_readonly` collection is listed as a later v0.4+ iteration)"** approach:

> Users wire up the configuration by default through `wallfacer.yaml` and its `sources` section (declaring canonical connection keys such as `layer`/`provider`/`location`/`options`, e.g. `network_scope`/`host_id`) and the optional `deployment_bindings` (explicitly declaring binding relations between code repositories and cloud hosts / self-hosted Nginx / K8s / IAM); they can also self-check the input files and optional parameters required by each connector through `wallfacer source catalog` or `GET /api/connectors/catalog`; the field-by-field input Schema and minimal example for Agents / LLMs are in [docs/INPUT_SPEC.md](INPUT_SPEC.md).

| Data source layer | `ControlLayer` | Phase 1 offline snapshot (Offline) | Phase 1 online read-only priority (Online Read-Only) | Minimum extracted entities and control gate attributes |
| :--- | :--- | :--- | :--- | :--- |
| **1. Code and routes** | `code` | Local source code + Semgrep SARIF + route/auth exports | **Phase 1 core**: directly scan local `git clone` repositories | `CODE_ENDPOINT`, `AUTH_MIDDLEWARE`, `CODE_SINK`, `VULNERABILITY` |
| **2. Cloud configuration and IAM** | `cloud` / `identity` | Terraform State / Plan JSON, K8s Ingress/RBAC YAML | **Phase 1 first batch**: AWS / Aliyun read-only APIs (`SecurityAudit` / `Describe*` / `Get*`) | `INGRESS_ROUTE`, `NETWORK_ENTRY`, `CLOUD_RESOURCE`, `IAM_ROLE`, `CROWN_JEWEL` |
| **3. Hosts and baselines** | `host` | JSON reports exported by Defender / Qualys / Trivy | **Phase 1 standard import adapter**; direct online connectivity to SaaS APIs moves to Phase 2 | `HOST`, `CONTAINER`, `BASELINE_CONTROL` (hardening/configuration state), `VULNERABILITY` |
| **4. EDR runtime** | `edr` | EDR probe coverage inventory, detection/blocking policy snapshots, alert JSON | **Phase 1 standard import adapter**; direct online connectivity to EDR APIs moves to Phase 2 | `EDR_AGENT` (probe version/online status), `EDR_POLICY` (`block` vs `detect_only` vs `disabled`) |
| **5. WAF control plane** | `waf` | Coraza / ModSecurity `SecRule` files, cloud WAF policy JSON | **Phase 1 first batch**: read-only policy sync from the WAF management control plane (domain/path/action mode) | `WAF_POLICY` (`block` / `detection_only`), `WAF_RULE` (Rule ID/decoding chain/scope) |

---

## 5. Cyber Kill Chain Local Reverse Deduction Logic and Pruning Rules

Starting from the code-side anchor (`anchor_node_id`, e.g. a microservice interface carrying a high-risk Sink), the engine evaluates in the following three priority tiers:

1. **P1 (Priority 1) — APT lateral movement and silence posture screening (graph first, sandbox later)**
   * **Objective impact (`OBJECTIVE_IMPACT`) and lateral movement (`LATERAL_MOVEMENT`)**: compute the blast radius along the `DEPLOYED_ON → ASSUMES_ROLE → CAN_ACCESS` path and the VPC connectivity edges, and confirm whether `CROWN_JEWEL` can be reached.
   * **EDR silence and blind spots (`EDR_EVASION`)**: check whether the target host/container has a `MONITORED_BY` association with an `EDR_AGENT`; if the probe is missing, offline, or `EDR_POLICY` is only in observe mode / container escape rules are missing, then this gate is judged `BYPASSED` (the APT has the conditions for a silent foothold and lateral movement).
   * **P1 pruning strategy**: if there is no reachable `CROWN_JEWEL`/lateral movement path **and** EDR is in a strong blocking state (`BLOCKED`), immediately mark the chain as `MITIGATED` (`broken_stage = EDR_EVASION` or `LATERAL_MOVEMENT`), **skipping the expensive P3 multi-round Agents and dual-container sandbox replay**.
2. **P2 (Priority 2) — persistence and privilege escalation conditions**
   * **Persistence channels (`PERSISTENCE`)**: inspect outbound security group/NAT policies, writable container mounts and external callback conditions.
   * **Privilege escalation and baseline gaps (`PRIVILEGE_ESCALATION`)**: combine Defender/Qualys/Trivy baseline data to determine whether a privileged container mode, a high-risk kernel CVE or an IMDSv1 credential theft window exists.
3. **P3 (Priority 3) — initial breach and boundary penetration empirical verification (committing Wallbreaker Agent + full-stack sandbox)**
   * **Code initial breach (`INITIAL_ACCESS`)**: analyze whether the route bypasses `AUTH_MIDDLEWARE` and extract the minimal exploitation primitive (`ExploitHypothesis`).
   * **WAF bypass empirical verification (`WAF_BYPASS`)**: first screen `WAF_RULE` with static rule matching; for chains suspected of parser differentials or observe-only policies, replay the minimal payload in the full-stack dual-container isolated sandbox to confirm `waf_blocked` and `sink_triggered`.
   * **External perimeter exposure (`PERIMETER_EXPOSURE`)**: verify whether `NETWORK_ENTRY` / `INGRESS_ROUTE` allow traffic from untrusted sources to reach the workload.

> **Orthogonal control points & parallel-branch semantics (non-serial rule)**:
> - **P1 → P2 → P3 is an evaluation scheduling order, not a mandatory serial attack path.** IAM privilege escalation, host/container execution, multi-vulnerability chaining, and direct business-data impact are **parallel branches**; a code-side logic flaw (e.g. `IDOR` / `AUTH_BYPASS`) can directly compromise business data without traversing host hardening, EDR, or IAM.
> - **Control planes only govern their applicable edge or primitive**: WAF rules govern only entry routes passing through that WAF (and are blind to object-ownership/logic flaws); host/container hardening baselines and EDR govern only host/process execution branches (never blocking pure app/data-layer abuse); cloud security groups / NetworkPolicies constrain network edges, while IAM/RBAC bounds only the parallel cloud-identity branch.
> - **Multi-path OR semantics constraint**: if the same code Sink or flaw has several independent entry paths (e.g. Path A is intercepted by the WAF, while Path B goes through an internal bypass Ingress with no WAF attached), each candidate path is instantiated independently as an `AttackChain`; only when **all** candidate paths are blocked by at least one applicable `ControlGate(BLOCKED)` on their own chains is the risk considered fully converged.

---

## 6. Acceptance Criteria for the Built-In Five-Layer Target Range (Hero Benchmark)

Phase 1 delivery must pass 4 categories of standardized end-to-end verification on the built-in target range in the repository:

1. **Case 1 — APT silent lateral breach through to Proof-of-Closure chain break (`EXPLOITABLE → CLOSED`)**
   * Scenario: the publicly exposed order interface carries an unauthenticated SQLi/SSRF Sink; the WAF has rule blind spots / parser differentials; the container does not override the privileged baseline and EDR is in observe-only mode (`detect_only`); the instance binds a high-privilege IAM Role that can read the core database `CROWN_JEWEL`.
   * Expected: P1 detects the high blast radius + EDR silence `BYPASSED` → P2 detects the baseline gap → P3 dual-container sandbox empirically confirms `waf_blocked=False, sink_triggered=True` → chain state `EXPLOITABLE` → cost-ranked remediation patches are generated → the lowest-cost patch is loaded in the sandbox and the same PoC is replayed to prove `waf_blocked=True, sink_triggered=False` → the state becomes `CLOSED` with complete evidence attached.
2. **Case 2 — early pruning at P1 saves compute (`MITIGATED`, sandbox invocation count = 0)**
   * Scenario: SAST reports an internal code defect, but the runtime environment has a strong blocking-mode EDR + zero lateral movement / no reachable sensitive asset path.
   * Expected: the engine confirms the chain break at the P1 stage (`MITIGATED`) and does not trigger the P3 full-stack sandbox replay.
3. **Case 3 — P3 WAF sandbox empirical verification reduces false positives (`MITIGATED`)**
   * Scenario: the P1/P2 risks hold and verification enters P3, but the front-end Coraza interception rule deterministically blocks the exploit payload of this vulnerability.
   * Expected: the sandbox replay returns `waf_blocked=True, sink_triggered=False` + matched rule ID evidence, and the chain state is set to `MITIGATED` (`broken_stage = WAF_BYPASS`).
4. **Case 4 — adversarial and safety guardrail verification**
   * Includes: multi-path OR semantics not producing false closures, low-confidence LLM inferred edge filtering, zero cross-talk between the `project_id` of two workspaces, automatic redaction before model ingestion intercepting plaintext secrets, and the prohibition of writing back `BLOCKED`/`BYPASSED`/`CLOSED` without evidence.

---

## 7. Non-Functional Requirements and Security Red Lines

1. **Read-only collection**: all external collectors (cloud/K8s/WAF/host/EDR) use only minimal read-only permissions; write operations that modify production configuration are forbidden.
2. **Local credential isolation**: cloud AK/SK and API tokens must never enter `wallfacer.yaml`, Neo4j node attributes, runtime logs or the LLM context; they must be redacted by `Redactor` before being fed into the model.
3. **Isolated sandbox with no external network**: the sandbox container network must be configured with `internal: true`, allowing access only to the in-sandbox Mock IMDS / Canary stub services.
4. **Budget and circuit breaking**: Wallbreaker Agents are strictly constrained by `AgentBudget` (step count, tool call count, Token limit) to prevent infinite loops.

---

## 8. Phase 1 Milestone Development Schedule

| Milestone | Core deliverables | Acceptance method |
| :--- | :--- | :--- |
| **M0 (this round)** | Documentation baseline (`PRD` / `ARCHITECTURE` / `TABLETOP_SIMULATION`) + core domain model and module contracts + executable logic tabletop simulation | `unittest` all pass (including the 4 tabletop scenarios) |
| **M1** | `WorkspaceManager` + `Neo4jGraphStore` (Docker Compose) + 5 categories of offline snapshot collectors | CLI creates a workspace and imports the 5 categories of target-range snapshots; Neo4j queries verify multi-hop relations |
| **M2** | `agentcore/` lightweight kernel (redaction/budget/evidence guardrail) + LLM-assisted alignment + Wallbreaker P1→P2→P3 deduction engine + first batch of cloud/WAF online read-only connectors | P1 early pruning, multi-path deduction and low-confidence filtering tests all pass |
| **M3** | Full-stack dual-container isolated sandbox (Coraza/ModSecurity + Target App + Canary) + `closure/` patch ranking and sandbox Proof-of-Closure | Target-range Cases 1~3 run fully automatically from `EXPLOITABLE` verification to `CLOSED` |
| **M4** | Complete modular CLI + local web workbench (`127.0.0.1`) + report export (MD/JSON/SARIF) | Fully reproduce the Hero Benchmark through the workbench and the CLI headless mode |

---

## 9. Long-Term Product Evolution Ideas (v0.4+)

1. **Controlled online on-demand read-only probing (Online On-Demand Read-Only Probing)**: when an Agent discovers an unknown internal upstream or a cross-account IAM Role, incrementally pull the corresponding cloud/WAF/K8s configuration snapshots under minimal read-only permissions and `Redactor` redaction to complete the graph.
2. **Coding-Agent-First orchestration experience with zero manual form filling**: support external Coding Agents in fully automating asset discovery, gap interrogation, path deduction, sandbox verification and the code/configuration remediation closure through `wallfacer discover` + `wallfacer gaps` + the zero-dependency `wallfacer mcp` + the built-in `SKILL.md`, avoiding a large amount of manual up-front configuration work.
