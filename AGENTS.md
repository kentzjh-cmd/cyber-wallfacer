# AGENTS.md — Cyber Wallfacer (面壁者)

This file defines the project conventions, architecture boundaries, safety rules, and version-control / CI governance for AI coding agents and human contributors working on **Cyber Wallfacer**.

---

## 1. Project Mission & Perspective

**Cyber Wallfacer（面壁者）** is a **blue-team-first, multi-layer security context fusion and Agent-driven risk discovery platform**.

Unlike black-box red-team tools or rigid single-language rule scanners, Cyber Wallfacer organically fuses defender context into one persistent, `project_id`-scoped **SecurityGraph** inside a unified **Project Workspace** across:
- **Code & API Routes** (local repos, SAST SARIF findings, route/auth topology, and Agent-anchored code flaws)
- **Web Proxy & Perimeter Configs** (Nginx, Apache httpd, Caddy, Envoy, Ingress, WAF `SecRule` / control-plane policies)
- **Cloud & IaC** (read-only AWS/K8s/Terraform/IAM snapshots, security groups, RBAC, NetworkPolicies)
- **Hosts & Baselines** (Microsoft Defender / Qualys / Trivy host & container baselines, OS/package CVEs via open-standard exports (CycloneDX/OCSF/SARIF))
- **EDR & Runtime Telemetry** (agent coverage, enforcement mode `block` vs. `detect_only`, behavioral detection gaps)

### Core Design Philosophy (Model Ceiling + Framework Guardrails)
- **The LLM / Agent defines the discovery capability ceiling**: Do **not** build an endless catalog of hardcoded per-server or per-language regex rule parsers (e.g., `nginx.py` → `httpd.py` → `caddy.py` → `code_php.py`). External intrusion beachheads—especially application code flaws and web server/proxy configurations—are discovered and interpreted by the Agent using framework-level guidance (`SKILL.md`, `playbooks/`).
- **The codebase provides persistent organic fusion, anti-hallucination, and anti-laziness**:
  1. **Organic Persistent Fusion**: Fuse collector warmups and Agent-anchored findings/links into one persistent `SecurityGraph` with `provenance`, `review_status`, and `layered_anchors`.
  2. **Anti-Hallucination Guardrails**: Every finding, edge, verdict, or refutation admitted into the graph MUST carry verifiable `LayeredAnchor` evidence (confined file path + line range + verbatim quote/hash, or read-only cloud/HTTP receipt). Three-state epistemic grading (`configured` / `effective` / `verified`) prevents bare claims from pruning or closing chains.
  3. **Anti-Laziness Guardrails**: Expose structured persistent review queues (`unreviewed` web configs, public entrypoints, `unconsumed_signals`, coverage gaps) and require explicit anchored confirmation or refutation so the model cannot skim and stop early.
  4. **Adversarial Least-Resistance Greedy Exploration**: The blue team's global white-box view serves to compute and verify the **red team's path of least resistance** first. Rank candidate chains dynamically by domain-agnostic `Impact * Evidence / Resistance` (`deduction/frontier.py`) with root-key diversity, prune dead-end sibling branches in real time, boost downstream chains unlocked by confirmed footholds, and allow runtime-to-source read-only pivots (`get_priority_frontier`, `sandbox_diff_request`, `read_code_context`)—never hardcoding domain or business-specific rules.
- **Corridor vs. Attack Chain & Advisory Convergence**: Reverse deduction (**Wallbreaker / 破壁人**) from high-value targets produces **Potential Exposure Corridors** (Assume Breach context without guessing IAM business intent); an `AttackChain` is instantiated only when a corridor confluences with an exposure/defect primitive. Cross-layer Choke-Point cutting is **advisory** decision support, with **MCP** as the primary usability surface.
- **LLM Incremental Discovery as a First-Class Success Metric**: Beyond the blue-team omniscient view, Cyber Wallfacer's core value depends on **deep risk & vulnerability discovery achieved by the LLM/Agent beyond deterministic collectors and preset probe profiles**. Do NOT impose artificial micro-budgets that truncate Agent exploration before evidence write-back; every live benchmark and regression round MUST be tracked in a unified sanitized baseline record that explicitly separates **deterministic baseline findings** from **LLM incremental discoveries** (`AGENT_ANCHORED` cross-layer edges, Agent-discovered code/business-logic flaws, autonomous multi-role/stateful probes beyond preset `probes.json`, persisted `obs:stateful:*` / `sink:stateful:*` findings backed by real `HttpReceipt`s, and exploration-to-persistence conversion rate).

### First-Principles Architectural Invariants (Stage 6 Aligned)
1. **Compounding Error & Verifier Dominance ($p^k$)**: An unverified $k$-step stochastic trajectory decays exponentially in reliability ($p^k$). Deterministic ingestion, alignment, equivalence folding, and closure planning stay at 0 LLM tokens to compress $k$, while mechanical verifiers (`LayeredAnchor`, `HttpReceipt`, `enforce_verdict_evidence`) convert open-loop decay into bounded closed-loop convergence.
2. **POMDP & Value of Information (VoI)**: Blue-team investigation is a Partially Observable Markov Decision Process over a shared belief state (`SecurityGraph`). Optimal actions maximize risk-uncertainty reduction per unit cost ($\Delta H / C(a)$) — modeling the **analytical workflow**, not human org-chart silos.
3. **Context as a Scarce Working Register (Stage 6 A/B Verified)**: Tool outputs are distilled at ingress (with `expand_receipt` on demand), **shared global working memory is retained** (with L1/L2 compaction) rather than wiped via stateless resets, and equivalence-class folding applies **strictly to routed chains** with known control boundaries (stateless short episodes were pruned in PR #225 after Stage 6 recall and latency regressions).
4. **The Bitter Lesson Filter**: Hard-coded multi-agent roleplay scripts depreciate with every frontier model generation. Invest only in assets that **compound as models improve**: open-standard deterministic ingestion (N7), unforgeable verifiers, and high-signal graph pruning structures.

---

## 2. Non-Negotiable Safety & Security Rules

When designing, implementing, or running agents in this repository:

1. **Never Attack Production Directly**
   - Production collectors (code, cloud, baseline, EDR, WAF) MUST remain **read-only**.
   - Active PoC / payload replay MUST run strictly inside isolated sandboxes (`src/wallfacer/sandbox/`, `internal: true` network) against cloned configs or staging replicas.
2. **Evidence-Backed Conclusions Only**
   - Every claimed vulnerability, bypass, gate verdict, or closure claim MUST attach verifiable `Evidence`: file path + line range, config/IAM/EDR policy snapshot, WAF rule ID, or sandbox execution trace.
   - Never rely purely on LLM intuition to declare a WAF rule bypassed/blocked or close an attack chain without deterministic rule matching or sandbox replay (`enforce_verdict_evidence` and `AttackChain.mark_closed` enforce this mechanically).
3. **Secret & Credential Hygiene**
   - Never hardcode, commit, or log API keys, AK/SK, `.env.local` secrets, or internal target tokens.
   - Workspace manifests (`wallfacer.yaml`) may reference secret environment variable names (`secret_env_keys`) ONLY—never plaintext credentials.
   - All telemetry, source snippets, and configs MUST pass through `agentcore.Redactor` before entering LLM prompts.
4. **Minimal-Privilege Collectors**
   - Cloud, baseline, EDR, and WAF connectors must document exact read-only permissions required (e.g., `SecurityAudit` / `Describe*` / `Get*`).
5. **Anti-Hallucination & Anti-Laziness Framework Discipline**
   - **Freeze non-standard collector sprawl; allow `collectors/standards/`**: Do NOT add new hardcoded per-product/per-language regex parsers (`httpd.py`, `caddy.py`, `code_php.py`, etc.), proprietary commercial live API pullers in `collectors/live/`, or raw HCL/Helm/Kustomize evaluation engines. Existing parsers remain as zero-token warmup/baseline layers; N7 open-standard ingestion adapters live strictly under `src/wallfacer/collectors/standards/` (`sarif.py`, `cyclonedx.py`, `ocsf.py`, `iac_ir.py`, `gateway_ir.py`) and route file reads through `collectors/_io.py`.
   - **Legacy dual-agent blackboard & local Web workbench removed**: `wallfacer.legacy` (and its former `blackboard.py`, `collaboration.py`, `collab_agents.py`, `strategist_tools.py` modules) has been deleted and is mechanically locked absent by `tests/test_architecture_guard.py::test_legacy_package_does_not_exist`. `wallfacer.web` (the former local `127.0.0.1` Web workbench) has also been deleted from the codebase. Stage 3/4 async verification builds solely on persistent `SecurityGraph` + `sandbox/probe_dispatcher.py` (`AsyncProbeDispatcher`).
   - **No unanchored Agent writes or silent skips**: Any Agent-submitted finding, cross-layer link, or refutation MUST pass mechanical anchor verification (`verify_layered_anchor` or sandbox receipt) before entering persistent storage, and unreviewed external attack-surface items MUST remain visible in coverage/review queues until explicitly confirmed or refuted with evidence.

---

## 3. Repository Structure

```text
.
├── AGENTS.md                       # AI Agent collaboration guide, guardrails, & CI workflow
├── README.md                       # Project overview, badges, & quickstart
├── LICENSE                         # MIT License
├── SECURITY.md                     # Vulnerability disclosure & safety boundaries
├── CONTRIBUTING.md                 # Branching, Conventional Commits, & PR checklist
├── CODE_OF_CONDUCT.md             # Contributor Covenant, dual-use research conduct & enforcement ladder
├── CHANGELOG.md                    # Keep-a-Changelog release history
├── Makefile                        # Local unified check & eval targets (`make check`)
├── pyproject.toml                  # Package metadata, Ruff, & Mypy configuration
├── docker-compose.yml              # Optional local Neo4j 5 Community service
├── .gitleaks.toml                  # Secret scanner allowlist for synthetic test fixtures
├── .github/
│   ├── dependabot.yml              # Weekly GitHub Actions & pip dependency updates
│   ├── PULL_REQUEST_TEMPLATE.md    # Standardized PR review & safety checklist
│   ├── ISSUE_TEMPLATE/             # Structured bug report & feature request forms
│   └── workflows/
│       ├── ci.yml                  # Ruff, Mypy, Py 3.10-3.12 matrix, & live Neo4j 5 CI
│       ├── security.yml            # CodeQL SAST, Ruff S security rules, & Gitleaks
│       ├── wallfacer-pr-gate.yml   # Diff-aware PR gate & SARIF upload workflow
│       └── release.yml             # Tag-triggered wheel/sdist build & GitHub Release
├── docs/
│   ├── PRD.md                      # Product requirements, workspace UX, & milestones
│   ├── ARCHITECTURE.md             # System design, Neo4j schema, & Kill Chain reverse flow
│   ├── INPUT_SPEC.md               # Agent/LLM-ready Phase 1 manifest, 5-layer schemas, & join keys
│   ├── TABLETOP_SIMULATION.md      # Logic tabletop scenarios & feasibility verification
│   ├── TENCENT_RANGE_REGRESSION_REPORT.md # Tencent Cloud range regression report & fixed defects
│   ├── ITERATION_PLAN.md           # Authoritative N7 open-standards funnel roadmap & freeze boundaries
│   ├── TASKS.md                    # Live milestone & sprint execution task board
│   ├── BENCHMARK.md                # Quantitative regression benchmark report & commands
│   ├── SANDBOX_PLAN.md             # Sandbox tier ladder, coverage matrix & claim strength
│   ├── RETROSPECTIVE.md            # Stage retrospective & strategic evaluations
│   ├── LAB_ENV_REPRODUCTION.md     # Live-lab environment reproduction guide
│   ├── SEARXNG_LAB_REPORT.md       # Real-upstream-project lab closure verification report
│   ├── JAVA_LAB_REPORT.md          # Java / Spring Boot range lab report, remediation drill & closure proof
│   ├── GOGS_LAB_REPORT.md          # Real upstream Gogs release lab report (unmodified code) & platform defects
│   ├── AGY_RANGE_E2E_REPORT.md # Antigravity (`agy`) MCP/skill integration, live range E2E & ablation report
│   ├── BLIND_LAB_REPORT.md         # Blind live-lab evaluation & verification report
│   ├── FRESH_LAB_AND_COMPONENT_SWAP_REPORT.md # Fresh lab validation & component-swap regression report
│   ├── MEMOS_CLOUD_PILOT_REPORT.md # Real cloud blue-team pilot & login-state closure report
│   ├── E2E_LIVE_LLM_VALIDATION.md  # End-to-end live-LLM validation log
│   ├── DELIVERED_MILESTONES.md     # Archive of delivered M1–M16-A boards & pre-v0.9 planning
│   ├── DOLIBARR_LAB_REPORT.md      # Dolibarr 24.0.4 sanitized benchmark & N6 report
│   ├── N7_LIVEFIRE_REPORT.md       # N7 open-standards live-fire series & N8 Stage 6 A/B report
│   ├── TECHDEBT.md                 # Measured technical-debt register & repayment rules
│   └── zh/                         # Parallel Chinese mirror of the documentation set
├── examples/
│   ├── orders-benchmark/           # Built-in 5-layer zero-secret benchmark workspace
│   ├── juice-shop-lab/             # Live target workspace (KVM Juice Shop + SafeLine CE + Wazuh)
│   ├── dolibarr-benchmark/         # Sanitized Dolibarr 24.0.4 3-node 2B benchmark & regression results
│   ├── java-lab/                   # Real upstream RuoYi-Vue (Spring Boot) target workspace on a Tencent Cloud range node
│   ├── k8s-iam-ci-lab/             # Zero-secret offline K8s RBAC/NetworkPolicy, AWS IAM & CI runner fixture (M14-2)
│   └── plugins/
│       └── sample-offline-adapter/ # Reference `wallfacer.collectors` entry-point plugin example
├── templates/                      # Shared verification environment templates (repository library)
│   ├── juice-shop-node.yaml        # Full-stack KVM target + SafeLine CE + Wazuh + Neo4j
│   └── juice-shop-container.yaml   # Full-stack container target + SafeLine CE + Wazuh + Neo4j
├── skills/
│   ├── wallfacer/SKILL.md          # Agent playbook for driving the MCP fix-and-verify loop
│   └── wallfacer-collect/SKILL.md  # Read-only artifact export & open-standard ingestion playbook
├── dev/                            # Local dev lab (never shipped in the wheel)
│   ├── env.sh                      # Single source of truth for ports, paths & images
│   ├── Makefile                    # Orchestration: up/down/status/scan/pull/sync/verify/close
│   ├── vm/                         # QEMU/cloud-init KVM target builder & lifecycle control
│   ├── sast/                       # semgrep runner + lab rules, SARIF URI normalisation
│   └── target/                     # Target source checkout helper
├── src/wallfacer/
│   ├── __init__.py
│   ├── models/                     # Zero-dependency core domain models & enums (`enums`, `graph`, `chain`, `runtime`)
│   ├── paths.py                    # Canonical `{repo_id}/{rel_path}` source coordinates & finding fingerprints
│   ├── vulns.py                    # Controlled vulnerability vocabulary, CWE-first classification & rule-set versioning
│   ├── observability.py            # Pure-stdlib structured logging & context propagation
│   ├── _yaml_fallback.py           # Zero-dependency YAML subset parser used when PyYAML is absent
│   ├── guardrails/                 # Pure layer-1 confinement, redaction, framing, anchoring & epistemic checks
│   ├── workspace/                  # Project workspace manifest, credential isolation, discovery, & run history
│   │   ├── manager.py              # Local workspace lifecycle, secret isolation, & source synchronization
│   │   ├── discovery.py            # Dynamic workspace source & endpoint auto-discovery
│   │   ├── schema.py               # Pure-stdlib `wallfacer.yaml` schema & secret-hygiene validator
│   │   ├── manifest.py             # 4-axis `AssetManifest`, fingerprinting & incremental `ChangeSet` diffing
│   │   ├── chain_codec.py          # Shared `AttackChain` JSON serialization & run-bundle loader
│   │   └── runs.py                 # Redacted audit bundle & live progress persistence under `runs/<run_id>/`
│   ├── collectors/                 # Dual-mode read-only collectors (code, host/baseline, EDR, cloud, WAF)
│   │   ├── _io.py                  # Shared bounded file-read & directory-traversal primitives
│   │   ├── registry.py             # Multi-provider `(layer, provider)` → collector routing table
│   │   ├── standards/              # N7 open-standard ingestion adapters (`sarif`, `cyclonedx`, `ocsf`, `iac_ir`, `gateway_ir`)
│   │   │   ├── sarif.py            # SARIF 2.1.0 adapter
│   │   │   ├── cyclonedx.py        # CycloneDX SBOM & VEX adapter
│   │   │   ├── ocsf.py             # OCSF finding & event adapter
│   │   │   ├── iac_ir.py           # Normalized IaC intermediate-representation adapter
│   │   │   └── gateway_ir.py       # Normalized web-gateway / proxy IR adapter
│   │   ├── code.py                 # Python code, SARIF, and web-route/auth AST collector
│   │   ├── code_extractors.py      # Shared zero-dependency endpoint-extractor protocol & helpers
│   │   ├── code_ts.py              # Zero-dependency Express/TypeScript route & handler extraction
│   │   ├── code_go.py              # Zero-dependency Go (net/http, Gin, Echo, Chi) route & auth extraction
│   │   ├── code_java.py            # Zero-dependency Java Spring Boot / Spring MVC route & auth extraction
│   │   ├── baseline.py             # Host & container baseline collector (Trivy, Defender, Qualys JSON)
│   │   ├── cloud.py                # Read-only Cloud, IAM, Terraform, and Kubernetes IaC collector
│   │   ├── nginx.py                # Self-hosted Nginx / reverse-proxy collector
│   │   ├── edr.py                  # EDR coverage, policy mode (block vs detect_only), and alert collector
│   │   ├── waf.py                  # WAF control-plane & Coraza/ModSecurity SecRule collector
│   │   └── live/                   # Read-only SafeLine CE & Wazuh control-plane adapters
│   │       ├── safeline.py         # SafeLine CE (雷池) console adapter producing WAF layer snapshots
│   │       └── wazuh.py            # Wazuh manager adapter producing EDR layer snapshots
│   ├── graph/                      # GraphStore protocol, Neo4j adapter, InMemory SecurityGraph, & alignment
│   │   ├── aligner.py              # Deterministic cross-layer entity resolution & unaligned-node detection
│   │   ├── attributes.py           # Layer-aware attribute ownership & node-level evidence merge policy
│   │   ├── exploration.py          # Pure-stdlib ExplorationGraph lineage (`exploration.jsonl` + `TRACE_REF`)
│   │   ├── neo4j_store.py          # Neo4j GraphStore adapter with parameterized Cypher & lazy driver loading
│   │   ├── config_recon.py         # Multi-turn autonomous configuration reconnaissance
│   │   └── llm_aligner.py          # LLM-assisted alignment with confidence gating & manual override
│   ├── agentcore/                  # ARTEX-inspired lightweight kernel (Redactor, budget, evidence guardrails)
│   │   ├── harness.py              # Auditable tool-calling harness with redaction & budget enforcement
│   │   ├── llm.py                  # Zero-dependency OpenAI-compatible HTTP client, ModelPool & scripted mock
│   │   ├── tools.py                # Controlled Wallbreaker & CodeAudit tool composition
│   │   ├── code_tools.py           # Confined workspace file helpers & read-only code navigation
│   │   ├── code_write_tools.py     # Graph-mutating code audit tools (record_code_finding, review_ast_finding)
│   │   ├── config_tools.py         # Controlled configuration reconnaissance & alignment tools
│   │   ├── exploration_tools.py    # ExplorationGraph worker-trace lookup tools (`search_worker_traces`, `get_worker_trace`)
│   │   ├── graph_tools.py          # Graph query, WAF inspection, and sandbox replay/verdict tools
│   │   ├── probe_tools.py          # Stateless async sandbox probe tools (submit/poll/cancel) for AgentHarness & MCP
│   │   └── exploration_fsm.py      # Finite-state exploration controller & termination invariants
│   ├── deduction/                  # Wallbreaker P1->P2->P3 Cyber Kill Chain reverse-deduction engine
│   │   ├── engine.py               # WallbreakerDeductionEngine facade: deterministic P1→P2→P3 reverse deduction
│   │   ├── engine_graph.py         # Shared graph relation-name primitive
│   │   ├── engine_paths.py         # Node resolution, path control nodes & forward path search
│   │   ├── engine_impact.py        # Blast radius, privileged IAM detection & impact level
│   │   ├── engine_gates.py         # Lateral, EDR, P2 & non-sink P2 control gates
│   │   ├── engine_p3.py            # P3 initial-access gates & exploit hypothesis
│   │   ├── agent_engine.py         # Single-agent Stage 3/4 deduction & async verification engine (AgentHarness + AsyncProbeDispatcher)
│   │   ├── frontier.py             # Domain-agnostic `Impact * Evidence / Resistance` greedy priority frontier
│   │   ├── finding_critic.py       # Epistemic evidence critic & false-positive suppression gate
│   │   ├── policies.py             # Shared deterministic WAF, EDR, and baseline policy evaluation
│   │   ├── collab_telemetry.py     # Telemetry, report models, & observation→gate projections
│   │   ├── context_compiler.py     # Deterministic SecurityGraph + AttackChain → VerificationContext compiler
│   │   ├── code_audit.py           # Bounded local source-code audit agent prioritized by graph risk (incl. IDOR/BOLA hints)
│   │   └── cve_verifier.py         # System/component CVE source reachability & runtime-precondition verification
│   ├── sandbox/                    # Isolated dual-container verification sandbox (WAF + Target App + Canary)
│   │   ├── factory.py              # Instantiate the verification sandbox declared by a workspace
│   │   ├── live.py                 # LiveHttpSandbox facade: real WAF entry vs. direct target probe
│   │   ├── live_transport.py       # Guarded HTTP request & auth header resolution for the live sandbox
│   │   ├── live_verdict.py         # WAF criteria, response classification & rule-ID extraction
│   │   ├── live_probe.py           # Static probe override validation & payload summary
│   │   ├── live_evidence.py        # Evidence assembly & HTTP receipt recording
│   │   ├── live_execution.py       # Probe executor: WAF entry + direct target replay
│   │   ├── live_observation.py     # Execution observation builders & their sandbox context
│   │   ├── local.py                # Deterministic local rule sandbox & dual-container Compose generator
│   │   ├── probe_dispatcher.py     # Stateless async sandbox probe executor & cooperative cancellation
│   │   ├── payload.py              # Probe payload provenance helpers shared by the sandbox adapters
│   │   ├── probe_profile.py        # Live probe profile contracts, URL/secret validation, sink predicates
│   │   ├── probe_synthesis.py      # Controlled, non-destructive live probe synthesis & payload guardrails
│   │   ├── receipt.py              # Content-addressed HTTP receipts & deterministic verbatim quote verification
│   │   ├── auth_session.py         # Declarative HTTP login, session refresh & multi-role `auth_profiles` for live verification
│   │   ├── runtime_cve.py          # Non-destructive dynamic P1-P3 CVE runtime verifier (`DockerExecRunner`, `CveRuntimeVerifier`)
│   │   ├── waf_criteria.py         # Pluggable WAF backend block & rule-ID extraction criteria
│   │   ├── edr_observer.py         # Runtime EDR agent attribution & alert-window observation
│   │   ├── edr_plane.py            # Pure-stdlib runtime EDR control-plane simulator & alert-window contracts
│   │   └── twin/                   # L1 in-process declarative contract twin sandbox (zero Docker)
│   │       ├── contract.py         # Declarative target contract schema for the L1 twin sandbox
│   │       ├── sandbox.py          # L1 TwinSandbox implementing the VerificationSandbox contract
│   │       ├── server.py           # In-process loopback HTTP twin server for L1 verification
│   │       └── waf_shim.py         # Rule-snapshot-driven WAF shim for the L1 twin sandbox
│   ├── closure/                    # Minimal-cost remediation ranking & proof-of-closure regression
│   │   ├── planner.py              # Minimal-cost remediation planner & proof-of-closure orchestrator
│   │   └── brief.py                # Structured RemediationBrief & PR proof-of-closure renderer
│   ├── lab/                        # Templated verification environments (schema, render, target drivers, WAF)
│   │   ├── template.py             # Locate / override / validate a VerificationEnvironment document
│   │   ├── render.py               # Render cloud-init, bootstrap, container run & env artifacts
│   │   ├── target.py               # Target drivers: KVM guest & docker container lifecycles
│   │   ├── builder.py              # Orchestrate build / up / down / status / destroy
│   │   ├── waf.py                  # The single place that may mutate the declared WAF protection app
│   │   ├── errors.py               # Exceptions shared across verification environment builders & drivers
│   │   └── assets/                 # Compose files & built-in templates shipped with the wheel
│   ├── service/                    # Shared application services used by CLI and MCP action layers
│   │   ├── pipeline.py             # Workspace pipeline service unifying CLI and MCP workflows
│   │   ├── impact_router.py        # Deterministic 4-axis incremental ImpactRouter & deduce entrypoint
│   │   ├── risk_delta.py           # Cross-run RiskDelta drift classification & persistence
│   │   ├── diff_gate.py            # PR diff gate & touched-file overlap evaluation
│   │   ├── onboarding.py           # Guided Coding-Agent onboarding, optional layers & readiness checks
│   │   ├── gaps.py                 # Structured blue-team gap analyzer (`wallfacer gaps --json` & MCP)
│   │   └── actions/                # Transport-agnostic action handlers shared by CLI & MCP
│   ├── cli/                        # Modular CLI commands & stdio MCP server sharing the service layer
│   │   ├── app.py                  # Argparse entrypoint dispatching to domain command handlers
│   │   ├── mcp/                    # Zero-dependency stdio JSON-RPC 2.0 MCP server (10 canonical orthogonal primitives)
│   │   ├── mcp_server.py           # Thin compatibility shim delegating to `cli/mcp/`
│   │   ├── render.py               # CLI serialization & report rendering helpers
│   │   ├── sarif.py                # SARIF 2.1.0 serializer for deduced attack chains
│   │   ├── openvex.py              # OpenVEX serializer for deduced & verified findings
│   │   └── commands/               # Domain-grouped command handlers
│   │       ├── run.py              # align / audit / deduce / verify / close / run handlers
│   │       ├── source.py           # wallfacer source handlers & live pull helpers
│   │       ├── workspace.py        # graph / workspace / binding handlers
│   │       ├── export.py           # wallfacer export (--format sarif|openvex) handler
│   │       ├── agent.py            # gaps / discover / mcp agent-surface handlers
│   │       ├── lab.py              # wallfacer lab verification environment lifecycle
│   │       └── common.py           # Shared store, LLM client, sandbox, and verify/close helpers
│   └── playbooks/                  # Internal defensive playbooks & machine-checked skill contracts (M13-3)
│       ├── contracts.py            # PlaybookContract schema, Markdown parser & domain/MCP/tier validator
│       ├── agent_playbooks.py      # On-demand inner-agent playbook loader & WALLFACER_PLAYBOOKS ablation selector
│       ├── cve_playbook.py         # Packaged CVE defensive playbook loader & CveVerificationIntent builders
│       ├── cve_defensive_verification.json # Packaged declarative CVE verification contract
│       └── strategist_waf_differential.json # Ablation-verified WAF parser-differential playbook
├── scripts/                         # Developer tooling (eval runners, corpus materialisers, doc mirror tooling)
│   ├── run_eval.py                 # Chain-level quantitative regression runner (wallfacer-core-eval-v1)
│   ├── eval_phase0.py              # Phase 0 static-audit evaluator (phase0-sast-v2-semgrep)
│   ├── fetch_owasp_benchmark.py    # Materialise the pinned OWASP Benchmark corpus (no vendored source)
│   ├── make-trivy-fixture.py       # Build the shared Trivy baseline fixture used by both labs
│   ├── budget_report.py            # LOC budget ratchet report & ceiling check
│   ├── run_pr_gate.py              # Diff-aware PR gate runner used by GitHub Actions
│   ├── run_real_product_baseline.py # Offline zero-Docker real-product precision baseline runner
│   └── mirror_links.py             # Rewrite and check relative links in `docs/zh/` mirrors
├── benchmarks/
│   ├── eval/                       # Chain-level suite + baseline (wallfacer-core-eval-v1)
│   └── phase0/                     # Phase 0 baseline on OWASP Benchmark (phase0-sast-v2-semgrep)
└── tests/                          # Unit, architecture guard, tabletop, CLI, live-lab, & Neo4j CI tests
```

---

## 3.1 Documentation Language & Navigation

**Every canonical document is maintained in English, and every canonical document
has a Chinese counterpart under `docs/zh/` that is maintained in parallel.** Both
invariants are enforced mechanically by `tests/test_documentation_language.py`:

1. no untranslated CJK in a canonical (English) document;
2. every canonical document has a mirrored Chinese translation under `docs/zh/`;
3. every relative Markdown link in either language resolves.

**English is the primary language**: it is the language the code, the code comments, and
the commit messages are written in, and it is the version that is read first when the
two diverge. The Chinese translation is a **peer translation, not a frozen archive**: it
is expected to be updated in the same PR that changes the English document. When the two
versions disagree, the English document is authoritative and the Chinese translation is
the defect.

Translation discipline for the Chinese set:

- **Mirror, do not diverge.** `docs/zh/<name>.md` translates `docs/<name>.md` 1:1.
  The heading, table, fence, and list structure is preserved, and code blocks, inline
  code spans, file paths, identifiers, enum values, every measured number, commit SHA,
  issue/PR number, and CVE/CWE identifier are carried over **verbatim**.
- **Relative links are rewritten** so they resolve from the deeper `docs/zh/` location
  (for example `../src/...` becomes `../../src/...`).
- **New English documents get a Chinese translation** in the same PR, and
  `tests/test_documentation_language.py` fails until the mirror list is updated.
- **The historical Chinese original is preserved** in
  `docs/zh/ARCHIVE/` when a translation is rewritten wholesale, so the pre-translation
  wording remains readable.

| Document | Purpose | Chinese counterpart |
| --- | --- | --- |
| [docs/PRD.md](docs/PRD.md) | Product requirements, multi-layer context model, & normative semantics | [docs/zh/PRD.md](docs/zh/PRD.md) |
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | System design, multi-layer data model, & attack-chain deduction | [docs/zh/ARCHITECTURE.md](docs/zh/ARCHITECTURE.md) |
| [docs/INPUT_SPEC.md](docs/INPUT_SPEC.md) | Agent/LLM-ready Phase 1 manifest, 5-layer schemas, & join keys | [docs/zh/INPUT_SPEC.md](docs/zh/INPUT_SPEC.md) |
| [docs/ITERATION_PLAN.md](docs/ITERATION_PLAN.md) | Authoritative N7 open-standards funnel roadmap, trade-offs, & freeze boundaries | [docs/zh/ITERATION_PLAN.md](docs/zh/ITERATION_PLAN.md) |
| [docs/TASKS.md](docs/TASKS.md) | Live stage & task execution board | [docs/zh/TASKS.md](docs/zh/TASKS.md) |
| [docs/DELIVERED_MILESTONES.md](docs/DELIVERED_MILESTONES.md) | Archive of delivered M1-M16-A boards & pre-v0.9 planning | [docs/zh/DELIVERED_MILESTONES.md](docs/zh/DELIVERED_MILESTONES.md) |
| [docs/BENCHMARK.md](docs/BENCHMARK.md) | Quantitative regression benchmark report & commands | [docs/zh/BENCHMARK.md](docs/zh/BENCHMARK.md) |
| [docs/SANDBOX_PLAN.md](docs/SANDBOX_PLAN.md) | Sandbox tier ladder, coverage matrix & claim strength | [docs/zh/SANDBOX_PLAN.md](docs/zh/SANDBOX_PLAN.md) |
| [docs/TABLETOP_SIMULATION.md](docs/TABLETOP_SIMULATION.md) | Logic tabletop scenarios & feasibility verification | [docs/zh/TABLETOP_SIMULATION.md](docs/zh/TABLETOP_SIMULATION.md) |
| [docs/TENCENT_RANGE_REGRESSION_REPORT.md](docs/TENCENT_RANGE_REGRESSION_REPORT.md) | Tencent Cloud range regression report, M9 pilot re-run & fixed defects | [docs/zh/TENCENT_RANGE_REGRESSION_REPORT.md](docs/zh/TENCENT_RANGE_REGRESSION_REPORT.md) |
| [docs/RETROSPECTIVE.md](docs/RETROSPECTIVE.md) | Stage retrospective & strategic evaluations | [docs/zh/RETROSPECTIVE.md](docs/zh/RETROSPECTIVE.md) |
| [docs/LAB_ENV_REPRODUCTION.md](docs/LAB_ENV_REPRODUCTION.md) | Live-lab environment reproduction guide | [docs/zh/LAB_ENV_REPRODUCTION.md](docs/zh/LAB_ENV_REPRODUCTION.md) |
| [docs/SEARXNG_LAB_REPORT.md](docs/SEARXNG_LAB_REPORT.md) | Real-upstream-project lab closure verification report | [docs/zh/SEARXNG_LAB_REPORT.md](docs/zh/SEARXNG_LAB_REPORT.md) |
| [docs/JAVA_LAB_REPORT.md](docs/JAVA_LAB_REPORT.md) | Java / Spring Boot range lab report, remediation drill & closure proof | [docs/zh/JAVA_LAB_REPORT.md](docs/zh/JAVA_LAB_REPORT.md) |
| [docs/AGY_RANGE_E2E_REPORT.md](docs/AGY_RANGE_E2E_REPORT.md) | Antigravity (`agy`) MCP/skill integration, live range verification & workflow gaps | [docs/zh/AGY_RANGE_E2E_REPORT.md](docs/zh/AGY_RANGE_E2E_REPORT.md) |
| [docs/BLIND_LAB_REPORT.md](docs/BLIND_LAB_REPORT.md) | Blind live-lab evaluation & verification report | [docs/zh/BLIND_LAB_REPORT.md](docs/zh/BLIND_LAB_REPORT.md) |
| [docs/FRESH_LAB_AND_COMPONENT_SWAP_REPORT.md](docs/FRESH_LAB_AND_COMPONENT_SWAP_REPORT.md) | Fresh lab validation & component-swap regression report | [docs/zh/FRESH_LAB_AND_COMPONENT_SWAP_REPORT.md](docs/zh/FRESH_LAB_AND_COMPONENT_SWAP_REPORT.md) |
| [docs/MEMOS_CLOUD_PILOT_REPORT.md](docs/MEMOS_CLOUD_PILOT_REPORT.md) | Real cloud blue-team pilot & login-state closure report | [docs/zh/MEMOS_CLOUD_PILOT_REPORT.md](docs/zh/MEMOS_CLOUD_PILOT_REPORT.md) |
| [docs/E2E_LIVE_LLM_VALIDATION.md](docs/E2E_LIVE_LLM_VALIDATION.md) | End-to-end live-LLM validation log | [docs/zh/E2E_LIVE_LLM_VALIDATION.md](docs/zh/E2E_LIVE_LLM_VALIDATION.md) |
| [docs/GOGS_LAB_REPORT.md](docs/GOGS_LAB_REPORT.md) | Real upstream Gogs release lab report (unmodified code) & platform defects | [docs/zh/GOGS_LAB_REPORT.md](docs/zh/GOGS_LAB_REPORT.md) |
| [docs/TECHDEBT.md](docs/TECHDEBT.md) | Measured technical-debt register & repayment rules | [docs/zh/TECHDEBT.md](docs/zh/TECHDEBT.md) |
| [README.md](README.md) | Project overview, quickstart, & feature tour | [docs/zh/README.md](docs/zh/README.md) |
| [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) | Community code of conduct, dual-use research duties & enforcement ladder | [docs/zh/CODE_OF_CONDUCT.md](docs/zh/CODE_OF_CONDUCT.md) |
| [dev/README.md](dev/README.md) | Local dev lab topology & operations | [docs/zh/dev/README.md](docs/zh/dev/README.md) |
| [docs/DOLIBARR_LAB_REPORT.md](docs/DOLIBARR_LAB_REPORT.md) | Dolibarr 24.0.4 sanitized benchmark & regression report | [docs/zh/DOLIBARR_LAB_REPORT.md](docs/zh/DOLIBARR_LAB_REPORT.md) |
| [docs/N7_LIVEFIRE_REPORT.md](docs/N7_LIVEFIRE_REPORT.md) | N7 open-standards live-fire series & N8 Stage 6 A/B report | [docs/zh/N7_LIVEFIRE_REPORT.md](docs/zh/N7_LIVEFIRE_REPORT.md) |
| [skills/wallfacer-collect/SKILL.md](skills/wallfacer-collect/SKILL.md) | Read-only artifact export & open-standard ingestion playbook | — |
| [examples/java-lab/README.md](examples/java-lab/README.md) | Java lab workspace guide | [docs/zh/examples/java-lab/README.md](docs/zh/examples/java-lab/README.md) |
| [examples/juice-shop-lab/README.md](examples/juice-shop-lab/README.md) | Juice Shop lab workspace guide | [docs/zh/examples/juice-shop-lab/README.md](docs/zh/examples/juice-shop-lab/README.md) |
| [docs/zh/](docs/zh/) | Chinese mirror of the whole documentation set | — |

## 4. Engineering & Code Quality Standards

- **Language & Style**: Python 3.10+, strict type hints (`from __future__ import annotations`), concise docstrings on every public class/function, Ruff (`E`, `F`, `I`, `B`, `UP` across `src/` and `tests/`, plus `S` security rules enforced on `src/` in `.github/workflows/security.yml`) and Mypy (`strict = true`) compliant.
- **Dependency Layering**:
  - `models/` (`enums`, `graph`, `chain`, `runtime`) and core subpackage `__init__.py` contracts MUST remain pure Python stdlib (`dataclasses` / `enum` / `typing`) with zero third-party top-level imports (`tests/test_architecture_guard.py` enforces this mechanically).
  - External drivers/SDKs (`neo4j`, HTTP LLM clients, Docker control) MUST stay isolated behind their respective adapter modules (`graph/`, `agentcore/`, `sandbox/`), with in-memory/mock substitutes available for fast offline unit testing.
- **Separation of Concerns**:
  - `workspace/` owns project workspace lifecycle, `.env.local` isolation, source registration, and unified sync state.
  - `collectors/` normalizes online/offline artifacts into snapshots and `SecurityNode`/`SecurityEdge` observations—never perform cross-layer deduction inside a collector. Existing per-server/per-language regex parsers stay frozen as zero-token warmups, proprietary commercial live API pullers and raw HCL/Helm/Kustomize evaluators stay frozen, while N7 open-standard ingestion adapters are developed under `collectors/standards/` (`sarif.py`, `cyclonedx.py`, `ocsf.py`, `iac_ir.py`, `gateway_ir.py`) using `collectors/_io.py`.
  - `collectors/live/` holds **read-only** control-plane adapters (Kubernetes API, AWS IAM, SafeLine CE, Wazuh). They may issue read-only `GET`/`List*`/`Describe*` requests plus the single login call required to obtain a token; they MUST NOT mutate the remote control plane.
  - `graph/` owns `project_id`-scoped persistence (`Neo4jGraphStore` / `SecurityGraph`), entity alignment (`origin` & `confidence`), and backward/blast-radius traversal.
  - `agentcore/` enforces execution budgets (`AgentBudget`), tool auditing, and LLM orchestration; pure layer-1 confinement, secret redaction (`Redactor`), untrusted-output framing, layered anchor verification, layer freshness, and `enforce_verdict_evidence` live in `guardrails/`.
  - `deduction/` evaluates P1 → P2 → P3 Kill Chain control gates and decides pruning vs. sandbox verification.
  - `sandbox/` executes isolated checks; it never alters external state. `sandbox/live.py` replays **predefined** probe payloads against a real WAF entry point and the real target; remediation is always applied by the operator, never by the sandbox.
  - `closure/` ranks minimal-cost fixes across layers and requires sandbox proof before calling `AttackChain.mark_closed()`.
  - `cli/` (including `cli/mcp/`) is a thin UX/protocol layer delegating all business operations to the shared workspace and service action layers (`service/actions/`).
- **Verification Environments (`lab/`, `templates/`)**: A *verification environment* is a declarative document (`apiVersion: wallfacer.dev/v1`, `kind: VerificationEnvironment`) that describes the target workload plus the control-plane components (graph, WAF, EDR) and the network they share.
  - `lab/template.py` locates the document (shared template in `templates/`, project-owned `environment.yaml`, or a built-in asset), applies dotted-path overrides (lists are addressed by `id`, never by index) and validates it **before** anything is built. Published host ports may only bind `127.0.0.1` or the lab gateway.
  - `lab/render.py` renders every artifact from the resolved document; no template value is ever evaluated by a shell.
  - `lab/target.py` owns the target runtimes: a **KVM guest** (`qemu-system-x86_64` + cloud-init seed + source CD) and a **container target** (`docker run` with a generated provisioning script and a read-only source mount). Both expose the same lifecycle, so the builder and the CLI stay runtime agnostic.
  - `lab/waf.py` is the ONLY place that may mutate a control plane, and only the protection app the project itself declared.
  - Secrets never appear in a template: a component declares `secret_env_keys` and the builder resolves the values from the workspace `.env.local` into a `0600` env file.
- **Live Lab (`dev/`)**: The `dev/` directory is a local-only lab (KVM target, SafeLine CE, Wazuh, dedicated Neo4j). It is excluded from the wheel, every listener binds to `127.0.0.1` or the docker bridge gateway, and runtime state (`dev/.lab/`) plus vendored target checkouts MUST stay out of version control.
- **Testing**: Every parser, graph alignment rule, guardrail, and Kill Chain pruning rule must have unit tests in `tests/`. Tests must assert observable behaviour through public entry points; they must not import or patch module-private (`_`-prefixed) helpers of `src/wallfacer/`. When a behaviour needs a controllable input (for example forcing a search backend), expose it as a documented public parameter or seam rather than promoting an internal helper to a public name. The single documented exception is the shared collectors primitive module `wallfacer.collectors._io`, whose unit test lives in `tests/test_collectors_io_and_builder.py`.
- **Phase 0 measurement discipline**: The deterministic static audit MUST be measured against a real corpus with ground truth (OWASP Benchmark, pinned commit, **never vendored** because it is GPL-3.0) before any detection rule changes land. `make phase0-eval` is a **ratchet**: a metric may improve silently, but a regression fails CI and must be justified in Issue `#18` before the baseline is refreshed.
- **Unified Live-Range Baseline & LLM Attribution Discipline**: Every live range verification round MUST be appended to the unified sanitized benchmark series (e.g. `examples/dolibarr-benchmark/results/single-agent-*.json` and its bilingual `docs/[zh/]DOLIBARR_LAB_REPORT.md` mirror, while keeping frozen historical baselines such as `regression-summary.json` immutable). Each entry MUST report deterministic baseline counts separately from `llm_incremental_discovery` (Agent-anchored topology edges, Agent-anchored code/logic sinks, autonomous stateful/multi-role HTTP receipts outside preset probes, persisted stateful findings, and any framework error that blocked persistence).

---

## 5. Version Control, Branching, & CI/CD Governance

To maintain clean history and leverage GitHub Actions on resource-constrained local environments:

1. **Branching & PR Discipline**
   - Keep `main` always green and releasable.
   - Major features, refactors, or infrastructure changes MUST be developed on scoped branches (`feat/<scope>`, `fix/<scope>`, `refactor/<scope>`, `docs/<scope>`, `ci/<scope>`) and merged via Pull Request.
2. **Conventional Commits & Releases**
   - Commit messages MUST follow Conventional Commits (`feat(...)`, `fix(...)`, `docs(...)`, `ci(...)`, `chore(...)`, `refactor(...)`, `test(...)`).
   - Update `CHANGELOG.md` under `[Unreleased]` for user-visible changes; tag releases using SemVer (`vX.Y.Z`) to trigger `.github/workflows/release.yml`.
3. **GitHub Actions CI & Security Gates**
   - **`ci.yml`**: Runs `ruff`, `mypy`, `tests/test_architecture_guard.py`, Python `3.10`/`3.11`/`3.12` unit/coverage matrix, benchmark CLI smoke test, and **live `neo4j:5-community` container integration** (`tests/test_neo4j_integration.py`).
   - **`security.yml`**: Runs CodeQL Python SAST, Ruff `S` security rules on `src/`, `.env.local` tracking check, and Gitleaks secret scanning.
   - Always monitor CI status after pushing (`gh run list` / `gh run watch`) before considering a milestone complete.
4. **Pre-Commit / Pre-Push Local Checklist**
   - Run `make check` (or manually run `PYTHONPATH=src python3 -m unittest discover -s tests -v`, `ruff`, `mypy`, core coverage, `scripts/run_eval.py`, and the benchmark CLI smoke test).
   - Run `python3 scripts/budget_report.py --strict` (`make budget`) and `make docs-guard`.
   - Run `PYTHONPATH=src python3 -m wallfacer.cli run --workspace examples/orders-benchmark --verify --close --format json > /dev/null`.
   - Keep `docs/TASKS.md` and `docs/zh/TASKS.md` synchronized when completing tasks.
   - Confirm `git status -s` shows no `.env.local`, `.db`, or unintended diffs on `examples/orders-benchmark/wallfacer.yaml`.

---

## Engineering Workflow & Anti-Bloat Rules

### 1. Live-Fire Validation Gate (Before Hardening)
- Do **not** start speculative hardening or multi-round static audits until a real target (fresh lab or real open-source repository) has been run end-to-end on the current `main`.
- Every PR that claims to improve detection accuracy, reliability, or convergence must cite one of: (a) a concrete live-fire/E2E failure, (b) a real user-reported bug, or (c) a reproducible regression against the latest baseline report (e.g., `docs/FRESH_LAB_AND_COMPONENT_SWAP_REPORT.md`).
- Compare key indicators before merging after significant changes: confirmed findings vs. false positives, completion/convergence rate, token/wall-clock cost, and whether any new `fail-closed` check broke a previously working path.

### 2. Subtraction & Refactoring Rules
- **Fix invariants at the boundary, not at call sites**: consolidate cross-cutting logic (path confinement, bounded HTTP/I/O, secret redaction, verdict/receipt checks) into shared primitives instead of duplicating defensive branches across modules.
- **No round-named or audit-batch test files**: do **not** create `test_round*.py` or `test_*_batch*.py` files. Add regression cases directly into the corresponding module's test file (and delete redundant tests when consolidating). Both patterns are enforced mechanically by `tests/test_architecture_guard.py` (`test_no_new_round_named_tests`, `test_no_new_batch_named_tests`).
- **Keep test files decomposed by capability**: a test file that already exceeds ~1,000 LOC must not grow further — split new cases into the module-domain file that owns the behaviour instead of appending to the largest file.
- **Net-negative or neutral bias during cleanup**: when touching a file over 800 lines, prefer extracting cohesive helpers or deleting dead branches over appending logic. Never keep unreferenced modules (`legacy/`) or unreachable branches alive for compatibility without an explicit caller.
- **PR hygiene**: every hardening PR must state in its description (1) the real failure or invariant violated, (2) lines added vs. deleted, and (3) why existing shared helpers could not cover it.
