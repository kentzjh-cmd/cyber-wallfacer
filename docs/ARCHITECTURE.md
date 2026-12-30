# Cyber Wallfacer (Wallfacer) Architecture Design Document

> **Architecture baseline**: v0.13+ — multi-layer context & open-standards funnel edition (aligned with [PRD.md](PRD.md), [INPUT_SPEC.md](INPUT_SPEC.md), and [AGENTS.md](../AGENTS.md))
> **Code baseline**: `v0.13+` (`N1–N7` delivered, `N8` in progress; includes M15 stateful verification, M16-A evidence grading, N5 persistent fusion, N6 greedy frontier, and N7 open-standards funnel).
> **Companion documents**: [PRD](PRD.md) · [Input contract](INPUT_SPEC.md) · [Sandbox plan](SANDBOX_PLAN.md) · [Iteration plan](ITERATION_PLAN.md) · [Live task board](TASKS.md) · [Delivered milestones](DELIVERED_MILESTONES.md) · [Technical-debt register](TECHDEBT.md) · [N7 Live-Fire Report](N7_LIVEFIRE_REPORT.md) · [Gogs lab report](GOGS_LAB_REPORT.md)

Throughout this document, **[Implemented]** means the behavior exists on `main` (`N1–N7` delivered); **[Target]** denotes remaining design contracts for upcoming stages (such as `N8` efficiency & synthesis work; see [PRD.md](PRD.md) §6 and §9). Target contracts must not be cited as implemented behavior.

---

## 1. Design Goals, Invariants and Scope

Cyber Wallfacer stands on the fully informed defender / blue-team perspective. Its purpose is to **combine multiple layers of defense context** — code and routes, cloud and network topology, identity/IAM, host/container baselines, EDR, and WAF — into one project-scoped graph, then reason about risk and closure with evidence.

### 1.1 Non-negotiable invariants

1. **Blue-team context, not black-box probing.** The system reasons over declared defender context first; active replay happens only in isolated sandboxes or explicitly declared authorized lab targets.
2. **Read-only production collection.** Collectors issue read-only reads plus one login handshake where required. The only module allowed to mutate a control plane is lab/waf.py, scoped to the protection application the project itself declares.
3. **No conclusion without evidence.** `enforce_verdict_evidence` and `AttackChain.mark_closed` are hard gates on the code path. A gate verdict, `EXPLOITABLE` state, or `CLOSED` state requires verifiable evidence.
4. **Deterministic core, zero third-party runtime dependencies.** The deterministic path (sync, align, P1→P3 deduction, local verification, closure planning, 20/20 evaluation) runs with zero LLM calls and stdlib only. LLM and Neo4j drivers are optional adapters.
5. **Project isolation.** All graph reads/writes, runs, exploration lineage, and receipts are scoped by `project_id`.
6. **Frozen boundaries.** Incremental Neo4j development is frozen; the stdlib `SecurityGraph` is the first-class path. Per-server/per-language hardcoded regex parser expansion in `collectors/` is frozen (existing parsers remain as zero-token warmup layers; new stack coverage flows through Agent inspection + anchored MCP graph ingestion). The L2 `compose-lite` executor stays frozen; no new lab templates; Phase 0 keeps Semgrep OSS rules; defensive workers exclude offensive binaries.

### 1.2 Layer-first positioning constraint

The product's center of gravity is the **combination of layers**, not the code layer. The architecture must therefore keep the following symmetry promise: any layer can contribute a risk signal (question), while the other layers contribute reachability, preconditions, control effectiveness, impact, or runtime evidence (answers). Signal-first default deduction (`deduce_all_signals()`, delivered in N1-1b) now allows any layer to anchor a chain, not only `CODE_SINK`.

---

## 2. System Overview

```mermaid
flowchart TD
    UI["Surfaces: CLI / MCP stdio (10 canonical tools) / SARIF / OpenVEX"] --> SVC["Shared service layer (service/: pipeline, onboarding, gaps, impact_router)"]
    SVC --> WS["Workspace (workspace/: manifest, .env.local, sources/, runs/)"]
    WS --> COL["Read-only collectors"]
    COL --> C1["code / routes / SARIF / AST"]
    COL --> C2["cloud / IaC / IAM / K8s / CI"]
    COL --> C3["host & container baseline"]
    COL --> C4["EDR snapshots & alerts"]
    COL --> C5["WAF policy & SecRule"]
    C1 --> SNAP["sources/<layer>/ snapshots"]
    C2 --> SNAP
    C3 --> SNAP
    C4 --> SNAP
    C5 --> SNAP
    SNAP --> GRAPH["GraphStore (SecurityGraph in-memory / optional Neo4j)"]
    ALIGN["Deterministic aligner + optional ConfigReconAgent"] --> GRAPH
    GRAPH --> SIG["Risk signals & context compiler (signal-first default)"]
    SIG --> DED["Wallbreaker deduction: P1 -> P2 -> P3"]
    DED --> VER["Tiered sandbox verification + receipts"]
    VER --> CLOSE["Closure planner: Choke Points + remediation"]
    CLOSE --> GRAPH
    DED --> OUT["Chains, gaps, reports, SARIF, runs/<run_id>/"]
    VER --> OUT
    CLOSE --> OUT
```

| Subsystem | Responsibility | Primary modules |
| --- | --- | --- |
| `workspace/` | Manifest schema, secret isolation, discovery, source sync, redacted run bundles | `manager.py`, `schema.py`, `runs.py`, `discovery.py` |
| `collectors/` | Normalize online/offline artifacts into nodes and edges; never deduce | registry + per-layer collectors + `standards/` (`sarif`, `cyclonedx`, `ocsf`, `iac_ir`, `gateway_ir`) + `_io.py` + `live/` read-only adapters |
| `graph/` | Persistence, alignment, attribute ownership, exploration lineage | `__init__.py`, `aligner.py`, `attributes.py`, `exploration.py`, `neo4j_store.py` |
| `guardrails/` | Pure layer-1 confinement, redaction, framing, layered anchors, layer freshness & epistemic checks | `confinement.py`, `redactor.py`, `framing.py`, `layered_anchors.py`, `layer_freshness.py`, `epistemic.py`, `finding_confidence.py`, `workspace_map.py` |
| `deduction/` | Context compilation, P1→P3 gate deduction, greedy frontier, code audit, CVE verification | `engine*.py`, `policies.py`, `frontier.py`, `agent_engine.py`, `context_compiler.py`, `code_audit.py`, `cve_verifier.py` |
| `sandbox/` | Tiered verification, live probes, stateful sessions, async dispatcher, receipts, runtime CVE checks | `factory.py`, `live*.py`, `http_session.py`, `probe_dispatcher.py`, `receipt.py`, `local.py`, `twin/`, `runtime_cve.py` |
| `closure/` | Minimal-cost remediation ranking, Choke Points, proof-of-closure | `planner.py`, `brief.py`, `stateful.py`, `composed.py` |
| `agentcore/` | Harness, budgets, tool composition, LLM pool, session tools | `harness.py`, `__init__.py`, `tools.py`, `code_tools.py`, `code_write_tools.py`, `probe_tools.py`, `llm.py` |
| `service/` | Shared workflows for CLI/MCP and incremental routing | `pipeline.py`, `impact_router.py`, `onboarding.py`, `gaps.py`, `diff_gate.py`, `anchoring_policy.py` |
| `cli/` | Thin UX surfaces & stdio MCP server | `cli/app.py`, `cli/mcp/` (10 canonical tools), `cli/render.py`, `cli/sarif.py`, `cli/openvex.py`, `cli/commands/export.py` |
| `playbooks/` | Machine-checked defensive playbooks & packaged skill contracts | `playbooks/contracts.py`, `playbooks/agent_playbooks.py`, `playbooks/SKILL.md` |

---

## 3. Multi-Layer Data Model and Ingestion

### 3.1 Layers, nodes, and relations

The workspace declares **five data-source categories** — `code`, `cloud`, `baseline`, `edr`, `waf` — while the domain model exposes **six control planes** ([models/](../src/wallfacer/models/__init__.py)):

- `ControlLayer`: `code`, `waf`, `host`, `edr`, `cloud`, `identity`.
- `NodeType` (17): `CODE_ENDPOINT`, `CODE_SINK`, `RUNTIME_OBSERVATION`, `AUTH_MIDDLEWARE`, `INGRESS_ROUTE`, `NETWORK_ENTRY`, `VULNERABILITY`, `HOST`, `CONTAINER`, `BASELINE_CONTROL`, `EDR_AGENT`, `EDR_POLICY`, `CLOUD_RESOURCE`, `IAM_ROLE`, `WAF_POLICY`, `WAF_RULE`, `CROWN_JEWEL`.
- `RelationType` (16): `EXPOSES`, `CALLS`, `GUARDED_BY_AUTH`, `DEPLOYED_ON`, `PROTECTED_BY`, `ALLOWS_TRAFFIC`, `EXPOSED_TO`, `ASSUMES_ROLE`, `CAN_ASSUME_ROLE`, `CAN_ACCESS`, `HAS_VULNERABILITY`, `HAS_RULE`, `HAS_BASELINE`, `MONITORED_BY`, `DETECTED_BY`, `OBSERVED_AS`.

Canonical cross-layer chains:

- **Entry / P3**: `NETWORK_ENTRY -[ALLOWS_TRAFFIC]-> INGRESS_ROUTE -[PROTECTED_BY]-> WAF_POLICY -[HAS_RULE]-> WAF_RULE`; `INGRESS_ROUTE -[EXPOSES]-> CODE_ENDPOINT -[GUARDED_BY_AUTH]-> AUTH_MIDDLEWARE`; `CODE_ENDPOINT -[CALLS]-> CODE_SINK`.
- **Host / P2**: `CODE_ENDPOINT -[DEPLOYED_ON]-> CONTAINER -[DEPLOYED_ON]-> HOST -[HAS_BASELINE]-> BASELINE_CONTROL`.
- **EDR / P1**: `HOST|CONTAINER -[MONITORED_BY]-> EDR_AGENT -[DETECTED_BY]-> EDR_POLICY`.
- **Identity / P1**: `CONTAINER|HOST -[ASSUMES_ROLE]-> IAM_ROLE -[CAN_ACCESS]-> CLOUD_RESOURCE|CROWN_JEWEL`; role-to-role `CAN_ASSUME_ROLE` marks identity pivots.
- **Evidence**: `RUNTIME_OBSERVATION -[OBSERVED_AS]-> CODE_SINK` (machine-verified anchoring, M16-A).

Node attributes are written layer-aware with ownership resolution ([attributes.py](../src/wallfacer/graph/attributes.py)); node-level evidence accumulates across writers.

### 3.2 Workspace and secret isolation

`workspace/schema.py` validates `wallfacer.yaml` with a zero-dependency schema parser: sources, deployment bindings, Crown Jewels, optional `disabled_layers`, and LLM providers. Secret **names** only are accepted; plaintext credentials are rejected. Values live in `.env.local` (git-ignored, `0600` guidance), and workspace confinement keeps agents away from `.env*`. `workspace/manager.py` owns lifecycle and source synchronization; `workspace/runs.py` writes the redacted bundle:

- `summary.json`, `chains.json`, `audit_log.json`, `report.md`, `report.sarif.json`;
- `exploration.jsonl` (append-only lineage), receipts under `receipts/`, and `progress.json` for live progress.

### 3.3 Collectors and registry

[registry.py](../src/wallfacer/collectors/registry.py) routes by `(layer, provider)` with a `(layer, "*")` fallback:

| Layer | Providers / collectors | Mode **[Implemented]** |
| --- | --- | --- |
| Code | `CodeCollector` + Python AST, SARIF, TS/Express, Go (`net/http`, Gin, Echo, Chi, Macaron), Java Spring extractors | Local repository scan; offline SARIF import |
| Cloud / IaC | `CloudCollector` (normalized cloud, Terraform, K8s RBAC/NetworkPolicy/Ingress, AWS IAM roles/policies, CI runner snapshots), `NginxProxyCollector`; live read-only `collectors/live/k8s.py` (K8s API) and `collectors/live/aws_iam.py` (AWS IAM) | Offline snapshots and git-local configs; read-only K8s API `get`/`list` and AWS IAM `List*`/`Get*` pulls |
| Host / baseline | `BaselineCollector` (Trivy, Defender, Qualys JSON) | Offline report import; artifact identity normalized to the declared workload |
| EDR | `EdrCollector`; live read-only `collectors/live/wazuh.py` | Offline snapshots and read-only Wazuh manager queries |
| WAF | `WafCollector` (Coraza/ModSecurity/CRS, SafeLine); live read-only `collectors/live/safeline.py` | Offline rule export and read-only SafeLine CE sync |

Collector fidelity is a first-class architecture concern: graph topology errors propagate one-to-one into chain paths and gate verdicts. The offline real-product baseline (`scripts/run_real_product_baseline.py` over `benchmarks/real/fixtures.json`, including `examples/dolibarr-benchmark`, `examples/java-lab`, `examples/juice-shop-lab`, and `examples/k8s-iam-ci-lab`) acts as the active CI end-to-end fidelity gate. Historical Gogs defects D1–D4 — Macaron route-group prefix loss, colliding endpoint IDs, temporary-directory Trivy artifact identity, and in-handler Go auth guards — were fixed in `9443d76` with archived re-verification recorded in [GOGS_LAB_REPORT.md](GOGS_LAB_REPORT.md) (its legacy `examples/gogs-lab/` directory was archived in PR #120).

**[Implemented — N7 Open-Standard Adapters & Plugin Entry Points]** Under `src/wallfacer/collectors/standards/`, five open-standard adapters — `sarif.py` (SARIF 2.1.0), `cyclonedx.py` (CycloneDX SBOM/VEX), `ocsf.py` (OCSF findings/events), `iac_ir.py` (IaC IR), and `gateway_ir.py` (gateway/proxy IR) — ingest vendor-neutral exports using shared bounded I/O (`collectors/_io.py`). External read-only collectors can register via the `wallfacer.collectors` Python entry-point group (see reference plugin `examples/plugins/sample-offline-adapter/`).

**[Implemented — N4-1]** [collectors/live/k8s.py](../src/wallfacer/collectors/live/k8s.py) (`K8sApiClient`, `K8sSnapshotExporter`) issues **GET only** against the Kubernetes API server (listing namespaces, deployments, pods, service accounts, RBAC roles/bindings, NetworkPolicies, Ingresses) and writes one JSON list of Kubernetes objects; the bearer token is read from the env var named by `options.token_env` (default `K8S_TOKEN`) and never persisted. [collectors/live/aws_iam.py](../src/wallfacer/collectors/live/aws_iam.py) (`AwsIamApiClient`, `AwsIamSnapshotExporter`) permits only `Get*`/`List*`/`Describe*` verbs, references credentials by env-var name, and accepts an injectable signer. Both snapshots are consumed by the same `CloudCollector`, so online and offline produce identical graph nodes; registry providers `k8s` and `aws-iam` declare `online_readonly`, and `wallfacer source pull` dispatches them. Covered by [tests/test_n4_live_connectors.py](../tests/test_n4_live_connectors.py) (offline mocks).

### 3.4 Alignment and provenance

[aligner.py](../src/wallfacer/graph/aligner.py) is a table of nine deterministic rules over canonical join keys (`service`, `host`, `image`, `network_scope`, `private_ips`, `upstream_targets`, `cluster`, `namespace`). Every edge carries `origin` (`deterministic`, `llm_inferred`, `manual_override`), `confidence` in `[0.0, 1.0]`, and serialized `evidence_json`. Alignment threshold is `0.75` by default. Users can declare `deployment_bindings` (persisted as `manual_override`), enable `ConfigReconAgent` for `llm_inferred` edges, or override edges from the workbench. Cross-account/VPC joins require consistent `network_scope` so private IPs in different networks are not merged.

**[Implemented]** `SecurityNode` carries no collection timestamp, so the graph has no per-layer notion of *when* each layer was observed. Time metadata exists only inside individual evidence payloads (for example the Wazuh `@timestamp` used in query windows), and run/resume fingerprints ([exploration.py](../src/wallfacer/graph/exploration.py)) are run-level.

**[Implemented — N4-0]** [guardrails/layer_freshness.py](../src/wallfacer/guardrails/layer_freshness.py) implements the per-layer freshness contract (`wallfacer.layer_freshness.v1`): `LayerSnapshot` / `collect_layer_snapshots()` / `evaluate_layer_freshness()` read each node's `collected_at` + `collection_mode` stamped by `sync_sources()` (`online_readonly` vs `offline_snapshot`), and a source may declare its own `options.collected_at`. When the spread between layer timestamps exceeds `verification.options.freshness.max_time_drift_seconds` (default 3600) the run reports a **cross-layer time-drift gap** (`gap-cross-layer-time-drift` in `analyze_workspace_gaps()`, which also returns the `layer_freshness` report). `degrade_gates_on_skewed_layers()` downgrades `effective` gate claims on skewed layers to `configured` so they can no longer prune, mitigate or close, and `PruningDecision.layers`/`layer_timestamps` + `invalidate_stale_pruning_decisions(layer_timestamps=…)` invalidate only the decisions whose layers actually moved. Covered by [tests/test_n4_layer_freshness.py](../tests/test_n4_layer_freshness.py).

**[Target — N4] — per-layer freshness.** Scheduled as a prerequisite right alongside online cloud/K8s connectors (N4-1), where mixing live and offline layers makes time skew material (N1–N3 operate on synchronized offline snapshots with run-level fingerprints). Each source records a snapshot timestamp and its collection mode (offline snapshot vs. live read-only pull). A graph assembled from layers collected at different times is an explicitly time-skewed graph. When the spread between layer timestamps exceeds a configurable threshold, the run emits a **cross-layer time-drift gap**, and conclusions that span the skewed layers degrade: a gate may not be reported `effective` on a path whose control layer and reachability layer were collected outside the threshold, and pruning decisions built on that path are invalidated. Pruning invalidation (§5.7) is keyed on per-layer timestamps so that re-collecting one layer invalidates only the conclusions depending on it.

---

## 4. Multi-Layer Context and Risk Signals

### 4.1 Context roles of each layer **[Target model]**

Each layer can play four roles simultaneously:

| Role | Meaning | Typical examples |
| --- | --- | --- |
| **Risk signal** | Raises a question worth reasoning about | public `NETWORK_ENTRY`, wildcard `IAM_ROLE`, privileged container, reachable CVE, `detect_only` EDR policy, `detection_only` WAF policy, missing auth on a route, `CODE_SINK` |
| **Control context** | Narrows or invalidates a path for an applicable primitive | WAF rule, auth middleware, baseline hardening, EDR block + detection coverage, SG/NetworkPolicy, IAM boundary |
| **Impact target** | Defines what the attacker gains | `CROWN_JEWEL`, `CLOUD_RESOURCE`, privileged `IAM_ROLE`, host/container |
| **Observation evidence** | Confirms or refutes at runtime | `RUNTIME_OBSERVATION`, alert window, `HttpReceipt`, probe transcript |

**[Implemented]** Layers currently serve mainly as *control context* and *impact* for code-sink chains. **[Target]** Any layer must also be able to act as a *risk signal* anchor, so a workspace without a code layer still produces ranked chains.

### 4.2 RiskSignal contract **[Target]**

A dedicated signal projection over the graph:

```text
RiskSignal {
  signal_id, layer, subject_node_id,
  condition / control_gap,          # what is wrong or missing
  produced_by: collector/provider,
  preconditions: [node/attribute predicates],
  evidence: [Evidence],
  confidence, scope                 # environment / reachability boundary
}
```

Signal families to project from existing layer data:

| Layer | Signal examples |
| --- | --- |
| Cloud / network | Public `NETWORK_ENTRY`, open ingress, `0.0.0.0/0` security group, exposed route |
| Identity | Open trust with no external-id/MFA condition (defect signal); admin/wildcard `IAM_ROLE` & cluster-admin RBAC (corridor high-value / blast-radius context, not judged against business intent) |
| Baseline | Privileged runtime, writable rootfs, open egress, failing hardening control, reachable HIGH/CRITICAL CVE |
| EDR | Policy `detect_only`/disabled, agent offline, detection gap for applicable primitive |
| WAF | Policy `detection_only`, unprotected path, rule gap for the sink class |
| Code / auth | Missing auth middleware, injection/logic sink, auth-bypass/IDOR candidate, weak route exposure |

### 4.3 Anchors: current and target

**[Implemented — N1-1a]** `AnchorRole` (`terminal_high_value`, `exposure_defect`, `control_context_modifier`) is resolved explicitly by `resolve_anchor_role()` ([engine.py](../src/wallfacer/deduction/engine.py)); unrecognized node types return `None` instead of falling back to `code_sink`, and control-context modifiers never originate a chain. `deduce_exposure_corridors()` enumerates backward paths from terminal/high-value targets as `ExposureCorridor` objects, and `deduce_from_crown_jewels()` instantiates an `AttackChain` only when a corridor contains an exposure/defect primitive (active `CODE_SINK`, `VULNERABILITY`, public `NETWORK_ENTRY`/`INGRESS_ROUTE`, privileged runtime, or an explicit IAM posture defect); defect-free corridors stay corridors. `AnchorMode` has six values — `code_sink`, `exposure`, `workload`, `identity`, `crown_jewel`, `assume_breach` — plus CVE chains anchored at `VULNERABILITY` (exposure/defect anchors use the explicit `exposure` mode). `PipelineService.deduce()` defaults to `deduce_all_sinks()`; `--target`, `--assume-breach`, `--include-crown-jewels`, and `--include-cves` are opt-in ([pipeline.py](../src/wallfacer/service/pipeline.py)).

**[Implemented — N1-1b]** Explicit signal anchors for exposure, identity, baseline, CVE, EDR posture, WAF posture, and auth gaps are projected by `enumerate_risk_signals()` in [signals.py](../src/wallfacer/deduction/signals.py) as `RiskSignal` objects, deduplicated by `dedupe_key`, ranked by reachability to a high-value target plus impact level, and bounded by per-layer `DEFAULT_SIGNAL_CAPS` as a volume safeguard. `deduce_all_signals()` is the default pipeline path (`PipelineService.deduce(detect_mode=None)`), while `deduce_mode="sinks"` and `deduce_all_sinks()` stay available; `unconsumed_signal_summary()` is reported in `gaps` output. The zero-regression contract on `wallfacer-core-eval-v1` is preserved (the eval harness still calls `deduce_all_sinks()`).

**[Target] — anchor roles and corridor-to-chain confluence.** The node type alone does not decide how an anchor behaves; the **anchor role** decides whether it produces a **potential exposure corridor** or an **attack chain** (PRD §6.1):

| Anchor role | Members | Output semantics |
| --- | --- | --- |
| Terminal / high-value | `CROWN_JEWEL`, privileged `IAM_ROLE`/RBAC subject, core workload or data store | Default first-class trunk of reverse deduction: start at the target and trace backwards to entries to form **potential exposure corridors** (Assume Breach / blast-radius context). Because Cyber Wallfacer cannot judge whether an IAM config matches legitimate business intent, a defect-free corridor does not become an `EXPLOITABLE` `AttackChain` or enter Choke-Point weights |
| Exposure / defect | `CODE_SINK`, reachable `VULNERABILITY`, missing auth, explicit trust-wildcard posture flaw | Confluences with a corridor (because `CODE_SINK` and `VULNERABILITY` hang off endpoints/workloads as leaf edges, not mid-corridor hops) to instantiate an `AttackChain` reaching a terminal anchor or modelled impact |
| Control-context modifier | `WAF_POLICY` `detection_only`, `EDR_POLICY` `detect_only`/offline, `BASELINE_CONTROL` gap | Never a chain origin; modifies the risk of a path that already reaches a terminal anchor |

Ranking is driven by reachability to a high-value target and impact level; per-layer caps stay a volume safeguard on top of that ranking rather than the primary ordering.

Four consequences are asserted by tests rather than left to review (N1-1a zero-token tests in [tests/test_n1_anchor_roles.py](../tests/test_n1_anchor_roles.py)):

1. **[Implemented — N1-1a]** an unrecognized anchor node type never silently falls back to `code_sink`;
2. **[Target — N1-3]** an anchor with no backward path must not be instantiated as a single-node chain — the current `backward_paths = [[anchor_node_id]]` fallback ([engine.py](../src/wallfacer/deduction/engine.py)) manufactures a path the graph does not contain, and must become `reachability = no_route` plus a coverage gap;
3. **[Implemented — N1-1a]** an exposure or control anchor is never excluded from the controllable-node set that feeds Choke-Point ranking ([closure/planner.py](../src/wallfacer/closure/planner.py) now resolves node types and keeps `NETWORK_ENTRY`/`INGRESS_ROUTE`/`WAF_POLICY`/`EDR_POLICY`/`BASELINE_CONTROL`/`IAM_ROLE` anchors controllable);
4. **[Implemented — N1-1a]** a control-gap signal never forms a chain on its own, and a pure topological corridor with no defect primitive remains a potential exposure corridor rather than an `EXPLOITABLE` `AttackChain`.

**[Implemented — N1-1a] / [Target — N1-1b] — Crown Jewels as a first-class input.** `assess_impact` ([engine_impact.py](../src/wallfacer/deduction/engine_impact.py)) now grades high-value targets (Crown Jewels, sensitivity/`high_value` attributes, cloud resources, privileged IAM roles and privileged runtimes) instead of a binary `CROWN_JEWEL` check, and `discover_workspace` ([discovery.py](../src/wallfacer/workspace/discovery.py)) proposes `crown_jewel_candidates` from explicit cloud snapshot metadata for human confirmation without auto-declaring them. Making reverse deduction from declared high-value targets the default path instead of `--include-crown-jewels` remains the N1-1b target.

### 4.4 Typed attack transitions

**[Implemented]** Forward traversal from a breached node excludes non-lateral relations (`MONITORED_BY`, `DETECTED_BY`, `HAS_BASELINE`, `PROTECTED_BY`, `HAS_RULE`, `GUARDED_BY_AUTH`) in [engine_paths.py](../src/wallfacer/deduction/engine_paths.py), while backward path search and blast-radius BFS use broader graph traversal (see §9 limitations).

**[Target]** Define an explicit per-relation attacker-transition allowlist (with direction and preconditions) used symmetrically by backward, forward, and blast-radius traversal; rank paths by feasibility/cost rather than unweighted DFS.

**[Target]** The controllable-node candidate set that feeds Choke-Point ranking (§6.6) is derived from typed attack-transition paths only. Nodes reachable only through an over-approximated blast radius must not be counted as cutting a chain.

---

## 5. Attack-Chain Deduction

### 5.1 Chain representation

**[Implemented]** `AttackChain` ([models/](../src/wallfacer/models/__init__.py)) holds `chain_id`, `target_node_id`, `anchor_node_id`, `anchor_mode`, `path_node_ids`, `gates`, `blast_radius_node_ids`, `crown_jewel_ids`, `impact_level`, `exploit_hypothesis` (a single `vuln_type`, `vector`, `entry_point`, `minimal_payload`, `expected_indicator`), `verification_level`, `remediations`, and closure evidence. There is no attacker-state field.

**[Implemented — N3-2]** `CapabilityKind` (`credential`/`token`/`execution`/`identity`/`file_write`) and `ChainStep` ([models/](../src/wallfacer/models/__init__.py)) model an ordered step: `step_id`, `node_id`, `stage`, `primitive`, `precondition`, `controls`, `postcondition`, `capability_delta`. [deduction/chain_steps.py](../src/wallfacer/deduction/chain_steps.py) derives deterministic steps from a chain path plus gates (`derive_chain_steps()`), the deduction engine attaches them to every chain it builds (`AttackChain.steps`, additive), and `step_capability_handoff()` summarizes the capability handoff. `AttackChain.steps` defaults to an empty list and serializers only emit `steps` when populated, so legacy chains without steps still load and render.

**[Target]** Model each chain as ordered steps:

```text
ChainStep {
  precondition   # attacker capability / graph state
  primitive      # PrimitiveType + exploitation vector
  controls       # applicable gates with configured/effective/verified state
  postcondition  # capability delta: credential, token, execution, identity, write
  evidence       # code/config/API/runtime anchors and receipts
}
```

**[Implemented — N4-3]** [deduction/composition.py](../src/wallfacer/deduction/composition.py) composes chains through capability handoff (`compose_chains()`, schema `wallfacer.chain_composition.v1`): a chain whose `step_capability_handoff()` reports an unresolved precondition is a *suffix*, and every reachable chain that produces that capability becomes a *prefix*. Each edge yields one `ChainComposition` carrying the merged path, gates and re-keyed steps (`ChainStep.composed_from` records the source chain and step), the collected receipts, and the handoff capability. A blocked or `no_route` chain never hands a capability over; composition never mutates its inputs and yields nothing when no handoff exists. [closure/composed.py](../src/wallfacer/closure/composed.py) `evaluate_composed_closure()` closes a composition only when every composed step is blocked and the benign control still passes (a partially blocked composition is reported as `composition_partially_blocked`); `build_decision_report()` surfaces the compositions as `composed_chains`; the engine and pipeline expose `compose_multi_vulnerability_chains()` / `compose_chains()` additively (`tests/test_n4_composition.py`).

This is what enables composed multi-vulnerability chaining (for example, information leak → credential → privileged action) and lets M15 stateful session receipts supply postconditions.

### 5.2 Orthogonal control points and evaluation order

Six orthogonal control points: web ingress/route, WAF perimeter, code-side logic/injection, host/container baseline (CVE producer + hardening control), EDR runtime prevention/detection, and cloud configuration split into security-group/NetworkPolicy network controls and IAM/RBAC identity branch. **P1 → P2 → P3 is a compute-scheduling order, not a mandatory serial attack path.** `PrimitiveType` (`code_exec`, `data_query`, `identity_abuse`, `network_pivot`, `supply_chain`) drives a gate applicability matrix so pure application/data/identity abuse is never falsely mitigated by host, EDR, or WAF controls ([policies.py](../src/wallfacer/deduction/policies.py), [engine_gates.py](../src/wallfacer/deduction/engine_gates.py)).

### 5.3 Gate semantics and epistemic state

**[Implemented]** `ControlGate` fields: `gate_id`, `layer`, `stage`, `node_id`, `description`, `verdict` (`blocked` / `bypassed` / `partial` / `unknown`), `evidences`, `priority`, `verification_level` (`static_analysis` / `llm_deduced` / `sandbox_confirmed`), `confidence`, `applicability` (`applicable` / `blind`), `detection_coverage` (`alerting` / `silent` / `unknown`), `requires_all`.

Concrete gates currently evaluated:

- **P1**: `gate-p1-lateral` (blast radius reaches Crown Jewel/high-impact resource), `gate-p1-edr` (runtime-scoped EDR posture; blind primitives are `bypassed` with applicability `blind`).
- **P2**: `gate-p2-persistence` (egress blocked + read-only rootfs), `gate-p2-priv-esc` (baseline passing + non-privileged runtime), `gate-p2-iam` (MFA + least privilege vs over-privileged role).
- **Path-local**: identity-pivot gate (`CAN_ASSUME_ROLE` / role-to-role), edge `requires_all` preconditions.
- **P3**: `gate-p3-auth` (middleware presence; `partial` for `IDOR`/`AUTH_BYPASS`), `gate-p3-waf` (static rule match = `partial`, absent/non-blocking = `bypassed`, sandbox-confirmed block = `blocked`), `gate-p3-perimeter` (exposure).
- **Assume Breach**: `gate-p3-assumed-breach` records the assumed initial compromise.

**[Target] — three-state gate contract**
- `configured`: posture only declares the control (without applicability/bypass/scope verification); MUST NEVER alone prune a chain, report `MITIGATED`, or close it.
- `effective`: deterministic applicability and static/rule bypass analysis with recorded `scope` shows the control still governs the primitive on this path; may prune a low-impact branch or map to legacy `ChainStatus.MITIGATED` for backward compatibility, without reporting `verified`, `CLOSED`, or `SANDBOX_CONFIRMED`.
- The epistemic state is **evidence-graded, not field-asserted**: an `effective` verdict must carry the applicability/bypass-analysis evidence entries that justify it. `enforce_verdict_evidence` checks that a verdict has *some* evidence, not that the evidence reaches the claimed epistemic level, so a bare `epistemic_state = "effective"` field would become a new escape hatch into `MITIGATED`.
- `verified`: empirical sandbox/runtime evidence (`compose`/`lab` tier, §6).
- Every verdict carries `scope` (in-scope reachability boundary); "unreachable from the observation point" is a coverage/environment property, not control effectiveness.
- Only `verified` may drive `CLOSED` (with benign-control preservation) or empirically confirmed mitigation (`SANDBOX_CONFIRMED`).

This hardening is required because the current static `BLOCKED` semantics can be optimistic (for example auth middleware for an authenticated attacker, EDR `block` policy without runtime coverage, or a lab loopback network reported as a perimeter block).

### 5.4 Chain status: reachability and exploitability

**[Implemented]** `ChainStatus` (`exploitable`, `mitigated`, `needs_sandbox_check`, `closed`) is derived by `refresh_status()`:

1. `closed` survives only with closure evidence;
2. any gate `blocked` → `mitigated`;
3. all gates `bypassed` → `exploitable`;
4. otherwise `needs_sandbox_check`.

When no backward path exists, the engine still instantiates a single-node chain `[anchor]`; reports annotate `candidate: no route reaches the sink`, but the status is computed independently. This fallback fabricates an attack path the graph does not contain, so it is a defect under the target contract, not merely a reporting gap.

**[Target]** Split into two axes reported separately:
- `reachability`: `unknown` | `no_route` | `reachable`;
- `exploitability`: `candidate` | `partial` | `confirmed` | `closed`.

`no_route` chains must be excluded from Choke-Point risk weighting and remediation priority, and surfaced as a coverage gap instead. An anchor with no backward path must not be instantiated as a single-node chain at all.

### 5.5 Stage model

**[Implemented]** `KillChainStage` has thirteen values: the original eight (`objective_impact`, `lateral_movement`, `edr_evasion`, `persistence`, `privilege_escalation`, `initial_access`, `waf_bypass`, `perimeter_exposure`) plus the ATT&CK-aligned attacker-progression stages `execution`, `credential_access`, `discovery`, `command_and_control` and `collection_exfiltration` (N4-2). P1 covers `objective_impact`, `lateral_movement`, `edr_evasion`, `collection_exfiltration`, `command_and_control`; P2 covers `persistence`, `privilege_escalation`, `execution`, `credential_access`; P3 covers `initial_access`, `waf_bypass`, `perimeter_exposure`, `discovery`. `ATTACK_STAGE_MAPPING` gives each stage a `tactic`, `technique_hints` and an optional `precondition`; `stage_attack_metadata()` serializes it (emitted as `stage_attack` on gate payloads) and `stage_precondition_satisfied(stage, available=…)` evaluates preconditions **without** changing the P1→P2→P3 defender scheduling order. Legacy stage values still load unchanged.

### 5.6 Multi-path OR and defense-in-depth semantics

Each backward path to an anchor becomes an independent `AttackChain` (multi-path OR), matching the attacker's choice among entry routes. Along one path, controls are in series: an effective blocking gate on that path mitigates that path. The overall risk is converged only when **all** candidate paths are mitigated. This model is sound only to the extent that (a) gate `blocked` verdicts are truly effective and (b) path enumeration is complete — which is why §5.3 and §4.4 are required.

### 5.7 Pruning and soundness

**[Implemented]** P1 early pruning triggers only when `impact_level == LOW` **and** EDR is applicable and `blocked`, returning a single pruned chain. `ImpactLevel` is decoupled from "no Crown Jewel" (low impact means no modelled Crown Jewel/high-impact resource/privileged runtime), and blind primitives never prune.

**[Target]** Pure `configured` posture cannot prune on its own; pruning requires at least an `effective` gate with recorded `scope` (or `verified` for empirical confirmation), records the justifying gate/evidence/scope, and becomes invalid when alignment or input snapshots change.

### 5.8 Deduction modules and flows

- [engine.py](../src/wallfacer/deduction/engine.py): facade `deduce_chains`, `deduce_all_sinks`, `deduce_component_cves`, `deduce_from_crown_jewels`, `assume_breach`.
- [engine_paths.py](../src/wallfacer/deduction/engine_paths.py): backward/forward path traversal, path edges/control nodes, identity pivots.
- [engine_impact.py](../src/wallfacer/deduction/engine_impact.py): blast radius, privileged IAM detection, `ImpactLevel`.
- [engine_gates.py](../src/wallfacer/deduction/engine_gates.py): P1 EDR/lateral, P2 non-sink gates, edge preconditions, identity pivot gates.
- [engine_p3.py](../src/wallfacer/deduction/engine_p3.py): P3 auth, WAF, perimeter gates and `ExploitHypothesis`.
- [policies.py](../src/wallfacer/deduction/policies.py): primitive applicability matrix, WAF policy collection, EDR posture.
- [context_compiler.py](../src/wallfacer/deduction/context_compiler.py): deterministic `VerificationContext` compilation for agents/probes.
- [agent_engine.py](../src/wallfacer/deduction/agent_engine.py) + [frontier.py](../src/wallfacer/deduction/frontier.py) + [sandbox/probe_dispatcher.py](../src/wallfacer/sandbox/probe_dispatcher.py): single-agent Stage 3/4 deduction, least-resistance greedy frontier, and stateless async probe dispatching (replacing the removed `legacy/` dual-agent blackboard).
- [code_audit.py](../src/wallfacer/deduction/code_audit.py), [cve_verifier.py](../src/wallfacer/deduction/cve_verifier.py): bounded code audit and CVE reachability / runtime precondition checks.

Default flow **[Implemented]**: sync → align → `deduce_all_sinks` → verify uncertain gates → closure. Alternative flows: explicit `--target` anchor, `assume_breach` (forward paths from a compromised node), `deduce_from_crown_jewels` (sinkless config/identity paths), `--include-cves` (component CVE chains).

---

## 6. Evidence, Verification and Sandbox Architecture

### 6.1 Evidence contract and enforcement

`Evidence` records `source`, `location`, `summary`, and provenance pointers. `enforce_verdict_evidence()` rejects a `blocked`/`bypassed` verdict without evidence; `AttackChain.mark_closed()` rejects `closed` without closure evidence. The benign-control guard prevents an over-broad fix from closing a chain if benign requests also break; closure requires both attack neutralization and benign-control pass.

### 6.2 Evidence grading and layered anchoring

**[Implemented — M16-A]**
- `EvidenceGrade`: `observed` / `code_anchored` / `refuted`.
- `NodeType.RUNTIME_OBSERVATION` + `RelationType.OBSERVED_AS` promote a runtime observation into a code-anchored finding only after `verify_code_anchor` validates verbatim code quotes or internal read state, rejecting path escapes and non-code files.
- `AnchorRuntimeObservationTool` / `RefuteRuntimeObservationTool` (MCP: `wallfacer_anchor_runtime_observation`, `wallfacer_refute_runtime_observation`) link observations to `CODE_SINK` nodes and matched endpoint `CALLS` edges.
- `compute_observation_anchoring_metrics()` reports `white_box_anchoring_rate` and `observations_by_grade`; `unanchored_runtime_observation` is exposed as a gap and in render/SARIF/run summaries.
- Receipt-only findings no longer promote directly to `CODE_SINK`; unanchored observations stay out of deduction, Choke-Point ranking, and `CLOSED` eligibility until anchored.

**[Implemented — N3-1]** [guardrails/layered_anchors.py](../src/wallfacer/guardrails/layered_anchors.py) adds `AnchorLayer` (`code`/`config`/`cloud_k8s`/`runtime`), `AnchorKind` (`code_quote`/`config_quote`/`cloud_receipt`/`runtime_window`) and `verify_layered_anchor(s)`, which mechanically verify layer-typed anchors and emit `wallfacer.layered_anchor.v1` (each anchor carries a `fingerprint`): `code_quote`/`config_quote` check a confined file line range + verbatim quote + content fingerprint, `cloud_receipt` requires a read-only call plus digest, and `runtime_window` requires ordered ISO-8601 timestamps; `layered_anchor_summary()` aggregates by layer and kind; MCP exposes `wallfacer_verify_layered_anchor`; `tests/test_n3_layered_anchors.py`.

**[Implemented — N3-4]** [service/anchoring_policy.py](../src/wallfacer/service/anchoring_policy.py) turns the anchoring rate into a configurable policy gate (`wallfacer.anchoring_policy.v1`): `min_anchoring_rate` (default `0.5`), `layers`, and `require_layered_anchor` thresholds are read from `verification.options.anchoring_policy`; `analyze_workspace_gaps()` reports the `anchoring_policy` result and emits a `gap-anchoring-<rule>` gap when a threshold is violated.

**[Target]** Generalize "verified anchor" to be layer-typed: code quote (file + lines + content fingerprint), config/policy quote (file + hash/lines), read-only cloud/K8s API receipt, runtime observation window. Keep code anchoring as one subtype and define threshold/blocking policy for unanchored observations (M16-B).

### 6.3 Receipts and verbatim verification

[sandbox/receipt.py](../src/wallfacer/sandbox/receipt.py) implements content-addressed `HttpReceipt` records under `runs/<run_id>/receipts/`, preserving `raw_ref` in `chains.json` and machine-checking verbatim response quotes referenced by evidence. Closure replay prefers the recorded original request.

### 6.4 Sandbox tiers and claim strength

| Tier (`SandboxTier`) | Form | Cost | Can prove | Cannot prove |
| --- | --- | --- | --- | --- |
| **L0 `rule`** | In-process deterministic rule simulation (`LocalRuleSandbox`) | Zero dependencies | Decision logic, overlays, state machine, evidence pipeline | Real WAF blocking, real sink trigger |
| **L1 `twin`** | In-process loopback twin target + rule-snapshot WAF shim | Zero dependencies | Probe synthesis/preflight/context/orchestration agree with the declared contract | Same as L0 (contract is declared, not measured) |
| **L2 `compose`** | Real WAF + target + canary containers (≤3, `internal` network) | Containers | Real blocking/sink/rewrite/canary reachability | Production equivalence; **executor is frozen** |
| **L3 `lab`** | `LiveHttpSandbox` against full-stack lab (SafeLine CE, Wazuh, CRS, KVM/container) | Heavy, manual | Full-stack integration and empirical replay | — |

`SandboxTier.confirms_empirically` is true only for `compose` and `lab`; non-empirical tiers are forbidden from emitting `SANDBOX_CONFIRMED`. `resolve_sandbox_backend()` normalizes `sandbox_backend` (`rule`/`live`/`downgraded`) into telemetry and `summary.json`.

Verification requirement coverage (V1–V10): real WAF blocking and parser differentials (V1–V2), sink trigger (V3), route rewrite/method/auth/drift (V4), baseline fixture + manual Trivy (V5), EDR silence via mock control plane + manual Wazuh (V6), canary reachability (V7), closure proof at same tier (V8), deterministic eval at L0+L1 (V9), probe synthesis/preflight at L1 (V10). See [SANDBOX_PLAN.md](SANDBOX_PLAN.md).

### 6.5 Live range and stateful verification

The live range (`sandbox/live*.py`) replays predefined/synthesized non-destructive probes against a real WAF entry and direct target, extracting WAF verdicts, rule IDs, receipts, and EDR alert windows; `auth_session.py` performs declarative multi-role login/refresh; `runtime_cve.py` runs non-destructive P1–P3 CVE checks in declared containers. Live collectors remain read-only; probes are bounded by `probe_profile.py` and `probe_synthesis.py` (safe methods, canary-only, budget circuit breaker).

**[Implemented — M15]** `sandbox/http_session.py` provides `SandboxHttpSession` with multi-step stateful HTTP workflows, per-`(session_id, auth_profile)` cookie isolation, host/SSRF confinement, non-destructive guardrails, redaction, content-addressed receipts, and `SessionBudgetError`; `session_tools.py` exposes `sandbox_http_request`, `sandbox_session_reset`, `record_stateful_finding`, `replay_stateful_closure` (MCP equivalents exist). Every cited `receipt_id` and `verbatim_quotes` is mechanically verified; closure requires both attack neutralization and benign-control pass.

**[Implemented — N3-3]** `derive_chain_steps()` populates `ChainStep.receipt_ids` from a node's stateful-session `receipt_ids` attribute, so a `record_stateful_finding` sink carries its M15 receipts on the step that reaches it; `receipt_ids` is serialized only when non-empty, run `summary.json` carries `step_receipt_ids`, and the CLI Markdown/text report renders a Steps table with the bound receipts. Run artifacts stay backward-compatible (legacy chains without steps still load). Covered by `tests/test_n3_step_receipts.py`.

**[Target]** Attach stateful session receipts to `ChainStep` postconditions and feed them back into deduction/anchoring automatically, rather than only through agent-driven finding calls.

### 6.6 Closure planner and proof

[closure/planner.py](../src/wallfacer/closure/planner.py) ranks cross-layer remediation options by cost/time (WAF virtual patch, SG tighten, code patch, IAM least privilege, baseline/EDR hardening), computes cross-chain Choke Points by weighted cut risk / remediation cost, and skips ineffective WAF virtual patches for logic/IDOR classes. [closure/brief.py](../src/wallfacer/closure/brief.py) builds the structured remediation brief with redacted snippets, attack probes, benign control probes, and the PR-ready proof block. Closure is applied only in the sandbox/declared lab; the operator performs production changes.

**[Implemented — N3-5]** [closure/stateful.py](../src/wallfacer/closure/stateful.py) (`evaluate_stateful_closure()`, `step_receipt_map()`, schema `wallfacer.stateful_closure.v1`) evaluates a multi-step chain at step granularity: closure requires the M15 replay to report `attack_blocked` and `control_passed`, and every receipt-bearing `ChainStep` to be neutralised; MCP `wallfacer_replay_stateful_closure` accepts an optional `chain_id` and returns the step-level `stateful_closure` result. A new zero-token suite ([benchmarks/eval/n3_stateful_closure_cases.json](../benchmarks/eval/n3_stateful_closure_cases.json), [tests/test_n3_stateful_closure.py](../tests/test_n3_stateful_closure.py)) covers leak → credential → privileged action.

**[Implemented]** `rank_choke_points` is a cross-chain greedy weighted set cover (`weighted_cut_risk / cost`, picking the largest newly covered set each round) — not a per-chain ranking. The default pipeline computes Choke Points and [render.py](../src/wallfacer/cli/render.py) prints them above the raw chain list. `plan_remediations` already emits `sg_tighten`, `iam_least_privilege`, `baseline_harden`, and `edr_policy_harden`. Benign-control verification is HTTP-probe based in every sandbox tier ([live.py](../src/wallfacer/sandbox/live.py), [local.py](../src/wallfacer/sandbox/local.py), twin/sandbox.py), and the remediation brief's `regression_contract` is written around HTTP replay.

**[Target] — Choke-Point soundness.** Three correctness problems stand between the current ranking and a trustworthy "minimal-cost cut" claim:

1. **Candidate-set pollution.** `_collect_chain_choke_candidates` collects nodes from `path_node_ids` *and* `blast_radius_node_ids`, while `find_blast_radius` traverses every edge type (§4.4, L5). A node may therefore be counted as cutting a chain it cannot actually interrupt, making `cut_ratio` and `cumulative_cut_ratio` optimistic. The candidate set must come from typed attack-transition paths only.
2. **Anchor-role exclusion.** The same helper adds the anchor node to a non-controllable set whenever `anchor_mode == CODE_SINK`. Combined with the `_infer_anchor_mode` fallback (§4.3), an exposure anchor such as `NETWORK_ENTRY` or `INGRESS_ROUTE` is classified as a code sink and dropped from the candidate set — removing precisely the nodes that are preferred cut points.
3. **Type-level cost.** `_CHOKE_POINT_SPEC` assigns a static cost per node type, so "add N rules to one WAF policy" and "tighten one shared IAM role" are compared on node-type constants rather than on action-instance cost. Ranking must compare action instances (rule count, blast surface, affected workloads). Kubernetes `NetworkPolicy` and RBAC bindings also need their own action types instead of degrading to generic network tightening.

**[Target] — AND/OR cut modelling.** Set cover assumes that a node appearing on a path cuts that path. Edge-level `requires_all` preconditions already make some cuts conditional, and typed transitions (§4.4) will add more, so single-point leverage is over-approximated wherever a cut depends on co-occurring conditions. Cross-layer minimum-cut / set-cover modelling over AND/OR semantics is scheduled after `ChainStep` preconditions/postconditions exist (N3-2), because the step model is what states which conditions a cut must satisfy together.

**[Implemented — N3-6]** `_action_instance_cost()` in [closure/planner.py](../src/wallfacer/closure/planner.py) replaces the bare node-type constant: the baseline stays `_CHOKE_POINT_SPEC` (mapped through `_ACTION_INSTANCE_BASE_COST`) and the action instance adds cost for a WAF policy's `rule_count` (capped at +2.0) and for a Kubernetes NetworkPolicy that selects all pods (`pod_selector_selects_all`, +1.0), so "N rules at the edge" and "one cut at a shared control" are compared on comparable cost. Kubernetes `NetworkPolicy` / `RoleBinding` / `ClusterRoleBinding` (and the bound `Role` / `ClusterRole`) get their own advisory action types — `k8s_network_policy_deny` and `k8s_rbac_least_privilege` — added to `ADVISORY_ACTION_TYPES`, mapped by `_k8s_action_type()` onto both the Choke-Point `recommended_action` and `plan_remediations()` options; `ChokePointRecommendation.advisory` is rendered in JSON/MCP/Web/decision-report/Markdown. Cross-layer set cover honours `ChainStep` preconditions: `_chain_step_cut_eligible()` drops a node behind an unmet AND precondition (and every later step) from the candidate set, because cutting an unreachable step is not single-point leverage. Covered by [tests/test_n3_action_cost.py](../tests/test_n3_action_cost.py); the 20/20 `wallfacer-core-eval-v1` baseline is unchanged.

**[Target] — advisory cutting and non-HTTP closure honesty.** Cross-layer Choke-Point cutting is designed as **advisory decision support**, not a guaranteed-effect enforcement promise. Because benign-control verification is HTTP-only, non-HTTP remediations (`sg_tighten`, `iam_least_privilege`, `baseline_harden`, `edr_policy_harden`, and K8s `NetworkPolicy`/RBAC advisory actions) remain `effective` at best and are explicitly labelled **advisory / not closable under the current HTTP-only verification contract** — never silently presented as guaranteed or closable options. Building a heavy offline non-HTTP policy simulator is intentionally out of scope.

**[Implemented — N2-1]** `RemediationOption` carries `advisory` / `closable` / `closure_note` derived from the `ADVISORY_ACTION_TYPES` set (`sg_tighten`, `iam_least_privilege`, `baseline_harden`, `edr_policy_harden`). Every sandbox tier (rule/twin/live) refuses to report closure for an advisory remediation, the streaming auto-close loop never schedules an advisory option, and `select_remediation_option` prefers a closable option. `wallfacer onboard` / `run_guided_onboarding()` renders the label in JSON, Markdown, text, run bundles and remediation briefs.

---

## 7. Agent Kernel, Tools and Orchestration

### 7.1 `agentcore` guardrails

`AgentHarness` enforces redaction (`Redactor`), token/probe budgets (`AgentBudget`), tool-call auditing, workspace path confinement, secret-file filtering, and evidence-reference verification ([confinement.py](../src/wallfacer/guardrails/confinement.py)). `llm.py` provides a zero-dependency OpenAI-compatible client, scripted mock, and `ModelPool` with priority failover, cooldown, and role routing. Run outputs are redacted before persistence.

### 7.2 Tools and MCP surface

Tool groups: graph queries, WAF inspection, sandbox replay/verdicts, code navigation/write, config recon/alignment, exploration trace lookup, and stateful session tools. `wallfacer mcp` ([cli/mcp/](../src/wallfacer/cli/mcp/__init__.py)) exposes **10 canonical orthogonal primitives** backed by a `_state` cursor envelope (`state_envelope.py`), replacing the legacy flat 24/33-tool surface (`cli/mcp_server.py` remains only as a thin compatibility shim):

1. **Orient & Workspace**: `wallfacer_workspace` (`discover` | `init` | `configure_source` | `readiness` | `status`), `wallfacer_orient` (`review_queue` | `gaps` | `coverage`).
2. **Inspect**: `wallfacer_graph_query` (`context` | `layer_signals` | `exposure_corridors` | `unconsumed_signals` | `priority_frontier`).
3. **Assert / Refute & Verify**: `wallfacer_verify_anchor` (mechanical `LayeredAnchor` verification), `wallfacer_graph_write` (`assert_finding` | `assert_link` | `refute_item` | `record_stateful_finding` | `anchor_observation` | `refute_observation`), `wallfacer_sandbox_http` (`request` | `diff` | `reset`), `wallfacer_sandbox_probe` (`verify_gate` | `verify_cve_runtime` | `submit` | `poll` | `cancel`).
4. **Converge & Close**: `wallfacer_run_pipeline`, `wallfacer_plan_choke_points`, `wallfacer_closure` (`brief` | `close_chain` | `replay_stateful`).

The agent workflow skill is packaged and installed with `wallfacer skill install --target agy|agents`.

### 7.3 Exploration lineage, resume and termination

[exploration.py](../src/wallfacer/graph/exploration.py) persists an append-only `exploration.jsonl` (Goal/Intent/Fact/Hint/Finding nodes, `TRACE_REF`, `audit_anchors`). `--resume-run` validates canonical asset/fingerprints: unchanged refuted intents may be skipped, while changed assets invalidate them. `TerminationReason` distinguishes completion from budget/wall-clock truncation and error. Lifecycle intents carry leases; a Coverage Delta stall brake terminates runs without new facts/anchors.

### 7.4 Workers and playbooks

[guardrails/framing.py](../src/wallfacer/guardrails/framing.py) provides nonce-delimited prompt-injection framing for untrusted external scanner output. [playbooks/](../src/wallfacer/playbooks/contracts.py) provides packaged defensive playbooks and machine-checked skill contracts enforced by `tests/test_skill_contract.py`.

### 7.5 First-principles orchestration model (Analytical Flow vs. Human Org Chart)

Cyber Wallfacer models **blue-team analytical uncertainty reduction**, not human team silos (ops vs. code-audit vs. pentest). All orchestration decisions are governed by four invariants:

1. **Minimize stochastic horizon ($p^k$) & enforce mechanical verifiers**: Deterministic ingestion, alignment, equivalence-class collapsing, and closure planning stay at 0 LLM tokens. Every LLM write or verdict passes a deterministic verifier (`LayeredAnchor` / `raw_ref` / `enforce_verdict_evidence`) so errors are caught per step rather than compounded across turns.
2. **Belief-state-driven POMDP loop (Value of Information)**: `SecurityGraph` + epistemic gate states form the single belief state. The engine prioritizes actions by $\Delta H / C(a)$—collapsing equivalent **routed** chains sharing a known control boundary (route prefix, auth middleware, WAF policy) to one representative before probing while keeping unrouted sinks independent, and broadcasting verified receipts deterministically.
3. **Working-register discipline (validated by Stage 6 A/B)**: Tool outputs are distilled at ingress (status diff, bounded oracle snippet, `raw_ref` handle with on-demand `expand_receipt`) rather than dumping raw bodies into conversation history. **Shared global working memory is retained** (bounded by L1/L2 compaction) so route tables, auth middleware, sessions, and DB insights persist across targets—stateless per-target episode resets were tested and pruned in PR #225 after causing severe recall and latency regressions (`sandbox_confirmed` dropped `6 -> 1`).
4. **Bitter Lesson evolution target**: Prioritize assets that compound with stronger models—open-standard ingestion (N7), unforgeable verifiers, `deduce_subgraph` incremental recomputation, Round-0 evidence packets, and compact tool outputs—while keeping cross-target reasoning continuity intact.

---

## 8. Surfaces and Operations

- **CLI**: `workspace`, `graph`, `source`, `binding`, `align`, `audit`, `deduce`, `verify`, `close`, `run`, `lab`, `gaps`, `discover`, `onboard`, `gate`, `export`, `mcp`, `skill`. `wallfacer onboard <dir>` is the N2-1 no-Docker guided path: one command from an unmodified repo or a non-code IaC/K8s/Trivy directory to a ranked report with explicit coverage gaps. `wallfacer gate` is the N2-2 diff-aware PR gate: only newly introduced reachable risks fail (baseline suppression via `.wallfacer/baseline.json`, `--diff-paths` for diff-aware narrowing, `--format sarif` for GitHub code scanning). `wallfacer export --format sarif|openvex` ([cli/commands/export.py](../src/wallfacer/cli/commands/export.py), [cli/openvex.py](../src/wallfacer/cli/openvex.py)) exports deduced and verified findings as SARIF 2.1.0 or OpenVEX.
- **Shared services**: [service/pipeline.py](../src/wallfacer/service/pipeline.py) and [service/impact_router.py](../src/wallfacer/service/impact_router.py) unify CLI/MCP workflows; [service/gaps.py](../src/wallfacer/service/gaps.py) emits `wallfacer.gaps.v1`; [service/onboarding.py](../src/wallfacer/service/onboarding.py) handles guided readiness. (The former local `127.0.0.1` Web workbench / `serve` surface has been removed.)
- **Reports and formats**: Markdown, JSON, SARIF 2.1.0 ([cli/sarif.py](../src/wallfacer/cli/sarif.py)), OpenVEX ([cli/openvex.py](../src/wallfacer/cli/openvex.py)), redacted runs bundle with receipts/lineage; structured logging via pure-stdlib `observability`. **Decision-first report (N2-3)**: [service/decision_report.py](../src/wallfacer/service/decision_report.py) emits the five decision views (noise reduction, confirmed chains, anchoring rate, closure proofs, Top Choke Points with cut share) before the raw chain list in CLI JSON/Markdown/text.
- **PR gate**: [service/diff_gate.py](../src/wallfacer/service/diff_gate.py) (`evaluate_pr_gate`/`build_baseline`) fails only newly introduced reachable risks (`no_route`/`mitigated`/`closed` excluded, baseline keys suppressed, optional diff-path narrowing); [.github/workflows/wallfacer-pr-gate.yml](../.github/workflows/wallfacer-pr-gate.yml) runs `scripts/run_pr_gate.py` on `pull_request`, uploads the failing findings as SARIF to GitHub code scanning, and fails the job when the gate fails.
- **Evaluation**: `scripts/run_eval.py` aggregates Recall/FPR/Gate/WAF/Token/latency; deterministic suites live in `benchmarks/eval/` (`cases.json`, `apt_m11_cases.json`, `twin_cases.json`, `m13_orchestration_cases.json`, `m16_evidence_grade_cases.json`).

---

## 9. Design Evaluation Against Real Attack Chains

The design is a **control-posture-weighted asset-reachability model with evidence closure**, not a full causal attack-graph simulator with attacker state. That abstraction is appropriate for blue-team prioritization and cheap deterministic reasoning; the table below records the known gaps and their target resolutions.

### 9.1 Strengths

| Strength | Why it matters for real attack chains |
| --- | --- |
| Reverse reasoning from impact with P1→P2→P3 scheduling | Matches how defenders prioritize: ask "what if this is reached, can it spread silently, is there impact" before spending verification effort |
| Orthogonal control applicability (`PrimitiveType` matrix) | Prevents category errors such as letting EDR or host hardening "mitigate" a pure application/identity flaw |
| Multi-path OR instantiation | Matches attacker choice among entry routes and defense-in-depth on a single path |
| Provenance and confidence on cross-layer edges | Makes graph stitching auditable instead of implicit |
| Hard evidence gates, receipts, verbatim quotes, benign control | Prevents the most common failure of attack-chain tooling: declaring a path blocked on intuition |
| Tiered sandbox with explicit claim strength | Keeps static, simulated, and empirical conclusions from being conflated |
| Stateful multi-step HTTP session (M15) | Provides the right primitive for verifying real multi-step chains |

### 9.2 Limitations and target resolutions

| # | Limitation | Evidence in code | Consequence for real attack chains | Target resolution |
| --- | --- | --- | --- | --- |
| L1 | Chain has no attacker state / capability handoff | `AttackChain` = path + gates + single `ExploitHypothesis` ([models/](../src/wallfacer/models/__init__.py)); M15 session is verification-side | Cannot compose multi-vulnerability chains without manually modelling handoff edges | **[Implemented — N3-2/N3-3/N3-5/N4-3]** `ChainStep` precondition/postcondition + `CapabilityKind`; M15 receipts bound to steps; stateful step-level closure; `compose_chains()` composes chains through capability handoff (default block/`no_route` prefixes never hand over) and `evaluate_composed_closure()` closes the composition only when every composed step is blocked |
| L2 | Static posture can produce optimistic `blocked` | auth middleware → `blocked` for non-IDOR ([engine_p3.py](../src/wallfacer/deduction/engine_p3.py)); EDR snapshot block → `blocked` and can prune ([engine_gates.py](../src/wallfacer/deduction/engine_gates.py), [engine.py](../src/wallfacer/deduction/engine.py)) | Single optimistic static gate can mark a chain `mitigated`; WAF is stricter (`partial`) than auth/EDR | Three-state `configured`/`effective`/`verified`; pure `configured` cannot mitigate/prune; `effective` with recorded `scope` may prune or map to legacy `MITIGATED`; only `verified` closes or confirms empirically (**[Implemented — N1-2]** `EpistemicState`, `ControlGate.epistemic_state`/`scope`/`resolved_epistemic_state`, `AttackChain.is_blocked`/`blocking_gate`, `enforce_epistemic_grading()`; a pure `configured` gate no longer prunes) |
| L3 | Environment boundary conflated with control effectiveness | lab loopback makes perimeter `blocked` for every chain ([GOGS_LAB_REPORT.md](GOGS_LAB_REPORT.md) §5) | Isolated labs systematically bias conclusions toward mitigated | **[Implemented — N1-2]** carry explicit `scope` on verdicts/evidence (`ControlGate.scope`, persisted in `chains.json`, rendered in JSON/SARIF); separate unreachable from blocked |
| L4 | Reachability and exploitability conflated | no backward path still yields `path=[anchor]` chain ([engine.py](../src/wallfacer/deduction/engine.py)); report annotation only ([render.py](../src/wallfacer/cli/render.py)) | Unreachable static findings can count as `exploitable` and enter Choke-Point weights | **[Implemented — N1-3]** orthogonal `reachability` × `exploitability` axes (`Reachability`, `Exploitability`, `AttackChain.reachability`/`exploitability`); a no-path anchor yields a `no_route` marker chain with an empty path plus a `gap-no-route-*` coverage gap; `rank_choke_points` excludes `no_route`; `deduce_chains(allow_single_node_fallback)` keeps the legacy single-node path only for `deduce_all_sinks()` (eval) |
| L5 | Generic DFS over mixed edge semantics | forward filters non-lateral relations but backward excludes only `OBSERVED_AS` ([graph/__init__.py](../src/wallfacer/graph/__init__.py)); blast radius traverses all edges | Category-error paths and over-approximated blast radius; depth/path caps without ranking | **[Implemented — N1-4]** per-relation transition allowlist + weight in [graph/transitions.py](../src/wallfacer/graph/transitions.py) (`find_forward_paths` / `collect_typed_blast_radius` use it); `rank_paths_by_transition_weight` gives deterministic ranking |
| L6 | Stage model is a control-check abstraction | 8 `KillChainStage` values; missing execution/credential/discovery/C2/exfil/impact | "Kill Chain" overstates fidelity; no stage precondition checks | **[Implemented — N4-2]** ATT&CK-aligned stage vocabulary: 13 `KillChainStage` values (`execution`, `credential_access`, `discovery`, `command_and_control`, `collection_exfiltration` added), `ATTACK_STAGE_MAPPING` tactic/technique hints, `stage_attack_metadata()` serialization and `stage_precondition_satisfied()` optional precondition checks; P1→P2→P3 order and legacy stage values unchanged |
| L7 | Default path is code-first | `deduce()` defaulted to `deduce_all_sinks()`; crown-jewel/CVE flags opt-in; `_infer_anchor_mode` fell back to `code_sink` | A code-less workspace yields no chains by default; contradicts multi-layer positioning | **[Implemented — N1-1b]** signal-first default (`deduce_all_signals`) + signal anchors for all layers + `unconsumed_signals` |
| L8 | Evidence anchoring is code-only | `code_anchored`, `verify_code_anchor`, `white_box_anchoring_rate` | Non-code conclusions lack equal rigor; anchoring rate is a display metric, not a policy gate | **[Implemented — N3-1/N3-4]** Layer-typed anchor verification (`guardrails/layered_anchors.py`) and configurable anchoring policy gate (`service/anchoring_policy.py`) |
| L9 | Collector/alignment fidelity bounds chain validity | Gogs D1–D4 showed topology errors propagate to verdicts | False negatives (wrong route), mis-binding (collapsed endpoints), wrong attribution (temp artifact) | Fixed in `9443d76`; Gogs harness as regression gate; keep extractor precision tests; **[Implemented — N1-5]** offline real-product precision baseline (`benchmarks/real/fixtures.json` + `scripts/run_real_product_baseline.py`) runs per-PR with no Docker over Gogs/SearXNG + a non-code K8s/IAM/CI fixture |
| L10 | Empirical confirmation is hard to automate | Only `compose`/`lab` confirm empirically; `compose` frozen; L0/L1 are default in CI | Many chains remain static candidates; real proof needs manual labs or agent-driven sessions | Keep M15 stateful path; plan scalable empirical tier when justified. **[Implemented — N4-4]** per-layer precision/recall published for real products (`benchmarks/real/per_layer_metrics.json`) with `EMPIRICAL_TIER_ORDER` (`rule < twin < compose < lab`) so an optional empirical tier is always labelled below `compose`/`lab` |
| L11 | Anchor role is inferred from node type with a `code_sink` fallback | `_infer_anchor_mode` ([engine.py](../src/wallfacer/deduction/engine.py)) maps only `HOST`/`CONTAINER`/`IAM_ROLE`/`CROWN_JEWEL`; `backward_paths = [[anchor]]` fallback; `_collect_chain_choke_candidates` ([planner.py](../src/wallfacer/closure/planner.py)) excludes the anchor when `anchor_mode == CODE_SINK`; `assess_impact` is binary on `CROWN_JEWEL`; `discover_workspace` emits empty `crown_jewel_ids` | Exposure/control anchors are misclassified as code sinks, fabricate single-node chains, and are dropped from the Choke-Point candidate set; high-value targets are neither proposed nor graded | Explicit anchor roles (§4.3) (**[Implemented — N1-1a]**); no single-node chain without a route (**[Implemented — N1-3]**); anchors never excluded from the controllable set (**[Implemented — N1-1a]**); graded high-value targets with discovery-proposed candidates (**[Implemented — N1-1a]**) |
| L12 | Choke-Point ranking is unsound in candidate set and cost model | candidates include `blast_radius_node_ids` (over-approximated, L5); `_CHOKE_POINT_SPEC` is a node-type cost table; no K8s `NetworkPolicy`/RBAC action types; benign control is HTTP-only in every tier | `cut_ratio` / `cumulative_cut_ratio` are optimistic; "N WAF rules vs one IAM cut" is compared on type constants; non-HTTP remediations can never reach `verified` | **[Implemented — N1-4]** candidates from typed transition paths only (`_collect_chain_choke_candidates` → `typed_path_node_ids`/`typed_blast_radius_nodes`); **[Implemented — N3-6]** action-instance cost (`_action_instance_cost`), K8s advisory action types (`k8s_network_policy_deny`/`k8s_rbac_least_privilege`), and AND/OR cut-leverage gating on `ChainStep` preconditions (`_chain_step_cut_eligible`); **[Implemented — N2-1]** non-HTTP fixes labelled advisory and not closable under HTTP-only verification (§6.6) |
| L13 | No per-layer context freshness | `SecurityNode` has no collection timestamp; time metadata lives inside evidence payloads; run/resume fingerprints are run-level | Live and offline layers are indistinguishable in one graph; an `effective` verdict can rest on a stale control layer; pruning invalidation cannot target the layer that changed | **[Implemented — N4-0]** per-layer `collected_at` + `collection_mode` stamped by `sync_sources()`; `wallfacer.layer_freshness.v1` report; `gap-cross-layer-time-drift` gap; `degrade_gates_on_skewed_layers()` downgrades skewed `effective` claims; `invalidate_stale_pruning_decisions(layer_timestamps=…)` invalidates only the layers that moved (§3.4, `guardrails/layer_freshness.py`, `tests/test_n4_layer_freshness.py`) |

---

## 10. Verification, Quality Gates and Metrics

- **`make check`**: `lint`, `security-lint` (Ruff S), `typecheck` (`mypy --strict`), `arch-guard`, `docs-guard`, `test`, `coverage` (core-package ratchet), `eval`, `phase0-eval`, `smoke`.
- **Architecture guard**: core contracts stay stdlib-only; dependency layering enforced by test.
- **Documentation guard**: English canonical set has no CJK; Chinese mirrors exist and are populated; all relative links resolve.
- **Deterministic evaluation**: `wallfacer-core-eval-v1` 20/20 with Recall 1.0, FPR 0.0, zero LLM calls, fixed baseline diff gate; additional suites cover APT applicability, Crown-Jewel reverse deduction, Choke-Point convergence, twin sandbox, M13 orchestration, M16 evidence grading.
- **CI**: lint/typecheck, Python 3.10–3.12 matrix, live Neo4j integration, blank-client wheel MCP E2E; security workflow covers CodeQL, Ruff security rules, and Gitleaks.
- **Packaging and quickstart (N2-6)**: `pyproject.toml` keeps `dependencies = []` (zero third-party runtime deps), ships `py.typed`, the packaged `SKILL.md` plus playbook payloads under `wallfacer.playbooks`, and the lab compose/template assets under `wallfacer.lab`; `scripts/verify_blank_client_wheel.py` verifies a clean wheel install (`wallfacer skill install`, the stdio MCP 5-step loop, `wallfacer onboard`, and `wallfacer gate`) with no extra dependencies; `tests/test_n2_packaging_quickstart.py` pins the wheel contents and the README quickstart commands against the real CLI parser.
- **Per-layer metrics on real products (N4-4)**: `benchmarks/real/per_layer_metrics.json` publishes per-layer recall/precision for gogs and searxng (`wallfacer.per_layer_metrics.v1`), produced by `scripts/run_per_layer_metrics.py` and rendered in [BENCHMARK.md](BENCHMARK.md) R1–R4; `EMPIRICAL_TIER_ORDER` keeps optional empirical tiers ranked below `compose`/`lab`.
- **End-to-end labs**: SearXNG, memos cloud pilot, Java RuoYi, Gogs unmodified upstream regression harness.
- **No-regression rule**: every change keeps `wallfacer-core-eval-v1` at 20/20 with zero metric delta and never weakens `enforce_verdict_evidence`.

---

## 11. Evolution Roadmap and Frozen Boundaries

**[Implemented — N1 through N7]**: Building on M1–M16-A (archived in [DELIVERED_MILESTONES.md](DELIVERED_MILESTONES.md)), the following stages are delivered and verified on `main`:
1. **N1 semantic correction**: signal-first signals with caps and `unconsumed_signals`; three-state gates with pruning invalidation; orthogonal reachability/exploitability; environment scope; typed transition allowlist; offline real-product precision baseline.
2. **N2 MCP-first usability and productization**: MCP layer-signal/corridor tools; no-Docker onboarding for unmodified repos and non-code IaC/K8s/Trivy directories; PR gate / diff-aware SARIF + GitHub Action; decision-first report.
3. **N3 evidence and state**: layer-typed anchor verification; `ChainStep` model; M15 receipts into chain steps; anchoring policy gate; action-instance cut cost, K8s advisory action types, and AND/OR cut-leverage modelling.
4. **N4 layer parity and depth**: per-layer context freshness (`L13`) + online read-only cloud/K8s connectors; ATT&CK-aligned stages and preconditions; composed multi-vulnerability chaining; per-layer precision/recall published for real products.
5. **N5 organic fusion, anti-hallucination & anti-laziness**: dual-source persistent graph (`collector` + `agent_anchored` + `review_status` + staleness), review queue, SSE streaming & compaction, Dolibarr 24.0.4 3-node benchmark.
6. **N6 adversarial least-resistance greedy exploration (`deduction/frontier.py`)**: single-agent `WallbreakerAgentEngine` + `AsyncProbeDispatcher`, domain-agnostic `Impact * Evidence / Resistance` frontier with root-key diversity, 3-tier role oracle, foothold-unlock boosting, `sandbox_diff_request`, and PHP+Java dual-stack live-fire baseline.
7. **N7 open-standards ingestion funnel & surface consolidation**: `collectors/standards/` (`sarif`, `cyclonedx`, `ocsf`, `iac_ir`, `gateway_ir`), `wallfacer.collectors` plugin entry points, `wallfacer export --format sarif|openvex`, `.github/workflows/wallfacer-pr-gate.yml`, `cli/mcp/` 10 canonical orthogonal primitives + `_state` cursor envelope, and removal of `legacy/` and `web/`.

**[In Progress — N8 Token Efficiency & Stage 6 Validation]**:
- **N8-1** ✅ Tool-output distillation & token efficiency ledger (PR #223).
- **N8-2** ✅ `UncertaintyItem` frontier, equivalence folding for routed chains, round-0 evidence packet, and `deduce_subgraph` (PR #224).
- **N8-3** 🗑️ Stateless isolated short episodes pruned after Stage 6 A/B falsification (PR #225; see [N7_LIVEFIRE_REPORT.md](N7_LIVEFIRE_REPORT.md) §9).

**Frozen**: Neo4j incremental development, L2 `compose` executor, new lab templates, Phase 0 Semgrep OSS rule set (CI Py 3.12 ratchet), offensive binaries in workers, production active testing, proprietary commercial live API connectors in `collectors/live/`, and raw HCL/Helm/Kustomize evaluation engines (N7 open-standard ingestion adapters live under `collectors/standards/`).
