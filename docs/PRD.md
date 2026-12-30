# Cyber Wallfacer (Wallfacer) Product Requirements Document (PRD)

> **Document status**: v0.13+ — multi-layer context & open-standards funnel edition
> **Baseline**: `v0.13+` (`N1–N7` delivered, `N8` in progress); delivered milestones M1–M16-A archived in [DELIVERED_MILESTONES.md](DELIVERED_MILESTONES.md).
> **Companion documents**: [Architecture design](ARCHITECTURE.md) · [Input contract](INPUT_SPEC.md) · [Gogs lab report](GOGS_LAB_REPORT.md) · [Sandbox plan](SANDBOX_PLAN.md) · [Iteration plan](ITERATION_PLAN.md) · [Live task board](TASKS.md) · [Technical-debt register](TECHDEBT.md) · [Delivered milestones archive](DELIVERED_MILESTONES.md) · [Repository conventions](../AGENTS.md)

---

## 1. Product Positioning

**Cyber Wallfacer focuses on effective cross-layer integrated discovery of vulnerabilities and risks by combining multiple layers of defender context into one evidence-backed risk picture.**

Code analysis is one layer and one evidence source, not the center of the system. Rather than locking into a single rigid user persona, the design prioritizes **MCP as the primary usability surface** and treats **risk convergence** (noise reduction and advisory Choke-Point cutting) as the value-elevation layer. It exists to answer the questions defenders and agents actually ask:

1. **What can an attacker reach** from a given exposed asset, identity, workload, or code flaw — and through which layers?
2. **Which controls apply** to that path (WAF, auth, host/container baseline, EDR, security group / NetworkPolicy, IAM / RBAC), and are they merely *configured* or actually *effective*?
3. **What is the blast radius** — which Crown Jewels, identities, and cloud resources — and how silent would the movement be?
4. **What are the highest-leverage advisory cuts** that interrupt the most paths at once (Choke Points)?
5. **Can we prove closure**: the attack no longer works AND a benign control request still does?

The product separates itself from two dislocated approaches:

| Approach | Limitation | Cyber Wallfacer's answer |
| --- | --- | --- |
| Code-only SAST / ASPM | Treats "no finding in one layer" as safety; cannot tell whether a WAF, EDR, baseline, or IAM control makes a finding exploitable or moot | Combines five layers in one Project Workspace and evaluates controls only in their applicable scope |
| Black-box red-team agents | Probe without defender context; expensive; risk to production | White-box reasoning from an asset graph, empirical replay only in isolated sandboxes |
| Islands of scanners | Each tool reports its own alerts; nobody correlates "already blocked" with "silently reachable" | One project-scoped graph, provenance-carrying cross-layer alignment, and cross-chain Choke-Point ranking |

### 1.1 Product pillars

1. **Unified multi-layer context workspace** — code/routes, cloud/network/IAM, host/container baselines, EDR, and WAF snapshots live in one project directory and one `project_id`-isolated graph.
2. **Context-combining risk reasoning** — every layer is a first-class context source. Any layer can raise a risk signal; the other layers provide reachability, preconditions, control effectiveness, impact, or observation evidence. The evaluation order P1 → P2 → P3 is a compute-scheduling order, not a chronological attack path.
3. **Evidence-graded verification and proof of closure** — no verdict, `EXPLOITABLE`, or `CLOSED` state without verifiable evidence; sandbox tiers state exactly what they can prove; closure requires both attack neutralization and benign-control preservation.
4. **Model-driven discovery ceiling, framework-enforced guardrails** — the zero-LLM deterministic core always works for baseline warmup, graph deduction, and risk convergence; when an LLM/Agent is attached via MCP, the model provides the discovery ceiling (especially for code-side flaws and arbitrary web server/proxy configs) while the framework enforces **persistent organic fusion**, **anti-hallucination** (mandatory evidence anchoring), and **anti-laziness** (persistent review queues and coverage accountability).

### 1.2 What the product is not

- Not an automated production attack tool or an offensive scanning toolkit.
- Not a SAST rule library, single-language code auditor, or an ever-growing catalog of hardcoded per-server/per-language regex parsers (`nginx.py` → `httpd.py` → `caddy.py` ...).
- Not a passive dashboard that merely aggregates scanner alerts.
- Not a multi-tenant SaaS or a graph-database product.

### 1.3 Reasoning scope and non-claims

Cyber Wallfacer models attack chains as **control-posture-weighted asset reachability with evidence closure**, not as a complete causal attack-graph or TTP simulator.

- A chain is a typed graph path plus control gates, evidence, and preconditions; it is not a claim that every real-world attack path is enumerated.
- Every conclusion is conditional on collector fidelity and cross-layer alignment; a wrong extraction or alignment (for example a route prefix or endpoint identity error) invalidates conclusions built on it, which is why context fidelity is a product gate (§6.9).
- Empirical confirmation exists only in the `compose` and `lab` sandbox tiers; static analysis, LLM deduction, and the local rule/twin tiers are explicitly labelled weaker claims (§6.8).
- Stateful multi-step chaining with capability handoff is a next-stage contract (§6.4), not current behavior.
- The product does not claim complete ATT&CK coverage; its thirteen stages are control-check checkpoints with ATT&CK tactic hints, not a full TTP catalog (§6.5).

---

## 2. Target Users and Jobs To Be Done

| User | Primary job | Natural entry point | Success looks like |
| --- | --- | --- | --- |
| **Blue-team AppSec / product security engineer** | Decide whether SAST/CVE/baseline findings are actually exploitable given the real WAF, auth, EDR, baseline, and IAM context, and what to fix first | CLI / MCP | Noise is collapsed into a small ranked set of reachable paths with evidence; each fix is tied to a control |
| **Cloud-native security / DevSecOps engineer** | Map exposure → identity → cloud resources → Crown Jewels; understand IAM blast radius and network paths | Workspace + CLI / MCP | Cross-layer paths, identity pivots, and Choke Points that cut multiple paths at once |
| **Coding agent / CI pipeline** | Pull a structured remediation brief, patch code, replay the attack and a benign control, emit a PR proof block | MCP + SKILL + SARIF | Fix-and-verify loop closes the chain with a machine-readable proof |
| **Security engineer validating control posture** | Understand where a control is only configured, whether it is effective, and where detection is silent | CLI / MCP / gaps API | Per-layer context coverage, unconsumed signals, and explicit coverage gaps instead of false comfort |

---

## 3. The Five-Layer Defense Context Model

The Workspace declares **five data-source categories** (`code`, `cloud`, `baseline`, `edr`, `waf`). The engine models **six control planes** (`code`, `waf`, `host`, `edr`, `cloud`, `identity`), because cloud configuration is split into network/edge control and the identity branch.

| Data-source layer | Control planes | Representative graph entities | Primary role in context combination |
| --- | --- | --- | --- |
| **1. Code & routes** | `code` | `CODE_ENDPOINT`, `CODE_SINK`, `AUTH_MIDDLEWARE`, `VULNERABILITY`, `RUNTIME_OBSERVATION` | Capability producer (flaws), request contract (routes/methods/carriers), auth boundary |
| **2. Cloud & IaC** | `cloud` | `NETWORK_ENTRY`, `INGRESS_ROUTE`, `CLOUD_RESOURCE`, `CROWN_JEWEL` | Exposure topology, reachability, egress/persistence constraints, impact targets |
| **3. Identity** (inside cloud config) | `identity` | `IAM_ROLE` | Parallel identity-expansion branch, identity pivot, blast radius, permission boundary |
| **4. Host & container baseline** | `host` | `HOST`, `CONTAINER`, `BASELINE_CONTROL`, `VULNERABILITY` (CVE) | Runtime context, hardening control, component-CVE capability producer |
| **5. EDR** | `edr` | `EDR_AGENT`, `EDR_POLICY` | Prevention posture and orthogonal detection visibility (`alerting` / `silent` / `unknown`), runtime observations |
| **6. WAF** | `waf` | `WAF_POLICY`, `WAF_RULE` | Edge-scoped filtering control; rule matching and sandbox-confirmed blocking |

### 3.1 Composition principles (normative)

1. **Every layer is a peer context source.** A blue-team conclusion is a combination of layer facts, not the output of one layer alone. The current default deduction still starts at `CODE_SINK`; moving to layer-agnostic signals is a P0 requirement of the next stage (§6).
2. **Controls govern only their applicable scope.** WAF rules govern only routes through that WAF and cannot see object-ownership/logic flaws; host hardening and EDR govern host/process execution branches only; security groups / NetworkPolicy govern network edges; IAM/RBAC governs only the identity branch.
3. **Missing context is a coverage gap, not a mitigation.** An unconfigured or absent layer must produce an explicit gap, never a silent `BLOCKED`.
4. **Multi-path OR semantics.** Every independent entry path to the same flaw/impact is its own chain; a single path is converged only when an effective control blocks that path; the risk is converged only when all paths are converged.
5. **Observation boundary is part of the conclusion.** A lab loopback isolation is not the same as "the production perimeter blocks the attacker"; conclusions must state environment scope.
6. **Every layer plays four roles at once.** A layer can supply a risk signal, control context, an impact target, or observation evidence — often several at the same time. Combining context means composing these roles across layers, not adding scanner outputs side by side.

---

## 4. End-to-End Product Journey

```text
workspace/                     # one project, one project_id namespace
├── wallfacer.yaml             # manifest: sources, bindings, crown jewels, optional llm providers (no secrets)
├── .env.local                 # secret values, only referenced by env-var name in the manifest
├── repos/                     # local source repositories
├── sources/{code,cloud,baseline,edr,waf}/
├── sandbox/                   # orchestration artifacts when a sandbox is declared
└── runs/<run_id>/             # summary.json, chains.json, audit_log.json, report.md, report.sarif.json, exploration.jsonl, receipts/
```

1. **Create / open a Workspace** (`wallfacer workspace init`, `wallfacer discover --dry-run|--write`, MCP onboarding tools).
2. **Connect sources read-only** — online read-only pulls (SafeLine, Wazuh, local repositories) or offline snapshots (SARIF, Trivy/Defender/Qualys, Terraform/K8s/IAM/CI snapshots, CRS rules). Credentials are env-var names only.
3. **Sync and align** — normalize into the five-layer graph; deterministic alignment plus optional `ConfigReconAgent`; provenance is `deterministic` / `llm_inferred` / `manual_override` with confidence.
4. **Inspect context** — per-layer coverage, unaligned islands, gaps, unconsumed signals, Choke Points.
5. **Deduce** — evaluate P1 → P2 → P3 reverse-deduction chains from anchors; today anchors include code sinks, workloads, identities, Crown Jewels, Assume Breach, and component CVEs.
6. **Verify** — replay probes in a tiered sandbox; record receipts; keep static and empirical conclusions separate.
7. **Close / remediate** — rank minimal-cost fixes across layers, replay the attack and benign control, emit SARIF/PR proof block.

---

## 5. Interaction Surfaces

- **CLI** — `wallfacer {workspace,graph,source,binding,align,audit,deduce,verify,close,run,lab,gaps,discover,onboard,gate,export,mcp,skill}`.
- **MCP** — `wallfacer mcp` serves **10 canonical orthogonal tools** over stdio JSON-RPC 2.0 (`wallfacer_workspace`, `wallfacer_orient`, `wallfacer_graph_query`, `wallfacer_verify_anchor`, `wallfacer_graph_write`, `wallfacer_run_pipeline`, `wallfacer_plan_choke_points`, `wallfacer_sandbox_http`, `wallfacer_sandbox_probe`, `wallfacer_closure`) backed by a `_state` cursor envelope. A packaged skill is installed with `wallfacer skill install`.
- **Formats and bundles** — Markdown, JSON, **SARIF 2.1.0**, **OpenVEX** (`wallfacer export --format sarif|openvex`), and the redacted `runs/<run_id>/` bundle including receipts and exploration lineage.
- **Evidence APIs** — `wallfacer gaps --json` (`wallfacer.gaps.v1`), coverage, observation-anchoring metrics.

---

## 6. Product Semantics (Normative Requirements)

This section is the product-level contract agreed after the design evaluation against real attack chains. Status labels distinguish what ships in `v0.8.1` from the target contracts of the next stage.

### 6.1 Anchors: layer-agnostic risk signals

- **[Target, P0]** Any layer can raise a risk anchor (signal): public `NETWORK_ENTRY` / `INGRESS_ROUTE`, explicit trust-wildcard `IAM_ROLE` posture flaw, `BASELINE_CONTROL` gap or privileged runtime, component CVE, `EDR_POLICY` `detect_only`/offline/rule gap, `WAF_POLICY` `detection_only`/rule gap, missing auth middleware, and `CODE_SINK`.
- **[Target, P0]** Every anchor declares an **anchor role**, and the role decides how it produces a **potential exposure corridor** versus an **attack chain**:
  - **Terminal / high-value anchors** — Crown Jewels, privileged `IAM_ROLE`/RBAC subjects, core workloads and data stores. These are the default first-class trunk of reverse deduction: the engine starts from the declared target and reasons backwards to the entries that can reach it, forming **potential exposure corridors** (Assume Breach / blast-radius context). Because Cyber Wallfacer cannot judge whether an IAM configuration matches legitimate business intent, a pure topological corridor with no vulnerability or explicit posture defect is **not** instantiated as an `EXPLOITABLE` attack chain and does not compete for Choke-Point risk weights.
  - **Exposure / defect signals** — code sinks, reachable CVEs, missing auth, explicit posture flaws (such as unconditional wildcard trust policies). An `AttackChain` is instantiated when an exposure/defect primitive confluences with a corridor leading to a terminal anchor or a modelled impact.
  - **Control-context modifiers** — `WAF_POLICY` `detection_only`, `EDR_POLICY` `detect_only`/offline, baseline gaps. These are *not* chain origins; they modify the risk of a path that already reaches a terminal anchor. A control gap with no reachable protected workload behind it is a coverage gap, not a chain.
- **[Target, P0]** Ranking is driven by **reachability to a high-value target and impact level**, not by per-layer quota alone. Per-layer caps remain a volume safeguard on top of that ranking, never the primary ordering, and `unconsumed_signals` stays visible in coverage/gaps output.
- **[Target, P0]** The default deduction path enumerates all-layer signals with explicit deduplication, ranking, and per-layer caps (validated on real-product fixtures before switching the default). A project with no code layer must still produce meaningful chains from its cloud, baseline, EDR, and WAF context.
- **[Target, P0]** Anchor-role correctness is asserted, not assumed:
  1. an anchor whose node type is not a recognized anchor role must not silently fall back to `code_sink`;
  2. an anchor with no backward path must not be instantiated as a single-node chain — it is reported as `reachability = no_route` (§6.3);
  3. an exposure or control anchor must never be excluded from the controllable-node set that feeds Choke-Point ranking (§6.11);
  4. a control-gap signal must not form a chain on its own.
- **[Target, P0]** Crown Jewels are a first-class input, not an opt-in flag: workspace discovery proposes crown-jewel candidates for human confirmation, impact assessment grades high-value targets instead of a binary "contains a `CROWN_JEWEL`", and reverse deduction from declared high-value targets participates in the default path.
- **[Implemented — N1-1b]** `enumerate_risk_signals()` in [signals.py](../src/wallfacer/deduction/signals.py) projects a `RiskSignal` for exposure (`public_exposure`), identity (`iam_privileged_role`/`iam_missing_mfa`/`iam_wildcard_trust`), baseline (`baseline_control_failed`/`privileged_runtime`/`open_egress`/`writable_rootfs`), CVE (`cve_*`), EDR (`edr_detect_only`/`edr_agent_offline`/`edr_disabled`), WAF (`waf_detection_only`/`waf_unprotected`), auth (`missing_auth`) and code sink (`active_code_sink`); signals are deduplicated by `dedupe_key`, ranked by reachability to a high-value target plus impact level, and bounded by per-layer `DEFAULT_SIGNAL_CAPS` as a volume safeguard (a signal with no reachable high-value target is capped at `medium`). `PipelineService.deduce()` now defaults to `deduce_all_signals()` (`detect_mode="signals"`); `detect_mode="sinks"` and `deduce_all_sinks()` stay available, and the eval harness still calls `deduce_all_sinks()`. Workspaces with no code layer now yield ranked chains, and `analyze_workspace_gaps()` reports `unconsumed_signals` (with a `gap-signal-caps` gap when caps are hit). Covered by zero-token tests in [tests/test_n1_signals.py](../tests/test_n1_signals.py).
- **[Implemented — N1-1a]** Anchors declare an explicit `AnchorRole` (terminal/high-value, exposure/defect, control-context modifier); unrecognized node types do not fall back to `code_sink`, control-context modifiers never originate chains, reverse deduction from terminal/high-value targets builds `ExposureCorridor` objects, and an `AttackChain` is instantiated only when an exposure/defect primitive confluences with a corridor (defect-free corridors stay corridors). Exposure/control anchors stay in the Choke-Point controllable-node set. `assess_impact` grades high-value targets instead of checking `CROWN_JEWEL` binary, and workspace discovery proposes `crown_jewel_candidates` for human confirmation. Correctness items 1, 3, and 4 below are covered by zero-token tests in [tests/test_n1_anchor_roles.py](../tests/test_n1_anchor_roles.py); item 2 (`no_route`) remains scheduled under N1-3, and default-path cutover remains under N1-1b.
- **[Implemented — `v0.8.1`]** Deduction supports explicit `--target` (code sink, workload, identity, Crown Jewel), `--assume-breach`, `--include-crown-jewels`, `--include-cves`; default is still `deduce_all_sinks` only.

### 6.2 Gate verdicts: configured vs effective vs verified

- **[Target, P0]** A control gate reports an epistemic state: `configured` (posture merely declares the control, without applicability/bypass/scope verification), `effective` (deterministic applicability and static/rule bypass analysis with recorded `scope` shows it still governs the primitive on this path), or `verified` (empirical sandbox/runtime evidence on `compose`/`lab`). Pure `configured` MUST NEVER alone prune a chain, report `MITIGATED`, or report `CLOSED`. An `effective` gate may prune a low-impact branch or map to legacy `ChainStatus.MITIGATED` for backward compatibility, while keeping `epistemic_state = "effective"` (never `"verified"`, `CLOSED`, or `SANDBOX_CONFIRMED`). Only `verified` may drive `CLOSED` (with benign-control preservation) or empirically confirmed mitigation.
- **[Target, P0]** The epistemic state is **evidence-graded, not field-asserted**: an `effective` verdict must carry the applicability/bypass-analysis evidence entries that justify it. A gate that sets `epistemic_state = "effective"` with no bypass-analysis evidence is a defect, because `enforce_verdict_evidence` checks that a verdict has evidence, not that the evidence reaches the claimed epistemic level.
- **[Target, P0]** Every verdict carries its environment scope (in-scope reachability boundary); "unreachable from the observation point" must not be reported as "the control blocked the attacker".
- **[Implemented — N1-2]** `ControlGate` now carries an evidence-graded `epistemic_state` (`configured`/`effective`/`verified`) and an environment `scope`, derived from the gate's verdict evidence by `resolved_epistemic_state` ([models.py](../src/wallfacer/models/__init__.py)): an empirical `SANDBOX_CONFIRMED` gate is `verified`, a deterministic `blocked`/`bypassed` gate with evidence on an `applicable` control is `effective`, and a bare posture claim stays `configured`. `AttackChain.is_blocked`/`blocking_gate` only accept gates whose epistemic state `allows_prune`, so a pure `configured` gate never prunes, mitigates, or closes; only `verified` allows closure. `enforce_epistemic_grading()` rejects a field-asserted `effective`/`verified` claim without supporting evidence. Pruning decisions record gate, evidence, `scope`, and alignment/snapshot fingerprints (`PruningDecision`, `build_pruning_decision()`), are serialized in `chains.json`, and `invalidate_stale_pruning_decisions()` reports them stale when the alignment or snapshot fingerprint changes. Covered by zero-token tests in [tests/test_n1_gates.py](../tests/test_n1_gates.py).
- **[Implemented — `v0.8.1`]** `ControlGate` carries `verdict` (`blocked`/`bypassed`/`partial`/`unknown`), `applicability` (`applicable`/`blind`), `detection_coverage`, `requires_all` preconditions, `verification_level`, and evidence. Sandbox tiers forbid `SANDBOX_CONFIRMED` on non-`compose`/`live` tiers.

- **[Target, P0]** Prevention and detection are orthogonal: `detection_coverage` is reported separately from the block verdict. A path that is reachable and silently unmonitored is a monitoring gap, not a blocked chain; a path confirmed blocked with no alert is still a detection gap.
- **[Implemented — `v0.8.1`]** `GateVerdict` and `DetectionCoverage` (`alerting`/`silent`/`unknown`) are separate fields, and `silent` reachability is surfaced as an EDR detection gap.

### 6.3 Chain status: reachability and exploitability are orthogonal

- **[Target, P0]** A chain reports `reachability` (`unknown` / `no_route` / `reachable`) separately from `exploitability` (`candidate` / `partial` / `confirmed` / `closed`). A finding with no known entry route is a coverage gap or candidate, not an `exploitable` chain, and does not participate in Choke-Point risk weights.
- **[Target, P0]** An anchor with no backward path is never instantiated as a single-node chain. The absence of a route is reported as `reachability = no_route` plus a coverage gap; a fabricated `path = [anchor]` chain is a defect, because it manufactures an attack path that the graph does not contain.
- **[Implemented — N1-3]** `AttackChain` now reports an orthogonal `reachability` (`unknown`/`no_route`/`reachable`) and `exploitability` (`candidate`/`partial`/`confirmed`/`closed`) pair; an anchor with no backward path yields a `no_route` marker chain with an empty path (never a fabricated single-node `[anchor]` chain) plus a `gap-no-route-*` coverage gap, `refresh_status()` never reports a `no_route` chain `exploitable`, and `rank_choke_points()` excludes `no_route` chains from risk weights. Legacy `ChainStatus` maps onto the exploitability axis via `Exploitability.from_chain_status()`; `deduce_chains(allow_single_node_fallback=True)` preserves the legacy single-node path for `deduce_all_sinks()` and the `wallfacer-core-eval-v1` baseline. Covered by zero-token tests in [tests/test_n1_reachability.py](../tests/test_n1_reachability.py).
- **[Implemented — `v0.8.1`]** A single `ChainStatus` (`exploitable` / `mitigated` / `needs_sandbox_check` / `closed`); no-route findings are annotated in reports only, and the engine still instantiates a single-node `[anchor]` chain when no backward path exists.

### 6.4 Chain steps: state and capability handoff

- **[Target, P1]** A chain step is modelled as precondition → primitive → applicable controls → postcondition/capability delta (credential, token, execution, identity, file write). Multi-vulnerability chaining composes steps through capability handoff; stateful probe receipts from M15 supply postconditions.
- **[Implemented — N3-2]** `CapabilityKind` (`credential`/`token`/`execution`/`identity`/`file_write`) and `ChainStep` ([models.py](../src/wallfacer/models/__init__.py)) carry `step_id`, `node_id`, `stage`, `primitive`, `precondition`, `controls`, `postcondition`, `capability_delta`; [deduction/chain_steps.py](../src/wallfacer/deduction/chain_steps.py) derives deterministic steps from a chain path plus gates (`derive_chain_steps()`), the engine attaches them to every chain (`AttackChain.steps`), and `step_capability_handoff()` summarizes the capability handoff. Legacy chains without steps still load and render.
- **[Implemented — N4-3]** [deduction/composition.py](../src/wallfacer/deduction/composition.py) composes chains across layers through capability handoff (`compose_chains()`, schema `wallfacer.chain_composition.v1`): a chain with an unresolved precondition is a suffix, any reachable chain producing that capability is a prefix, and each edge yields a `ChainComposition` with the merged path, gates, re-keyed steps (`ChainStep.composed_from`) and the collected receipts. [closure/composed.py](../src/wallfacer/closure/composed.py) `evaluate_composed_closure()` closes the composition only when every composed step is blocked (a partially blocked composition reports `composition_partially_blocked`); `build_decision_report()` surfaces the compositions as `composed_chains`; covered by [`tests/test_n4_composition.py`](../tests/test_n4_composition.py).
- **[Implemented — `v0.8.1`]** A chain is a typed graph path plus gates and a single-point `ExploitHypothesis`; M15 provides stateful HTTP sessions, shared receipts, and closure replay.

### 6.5 Stage model

- **[Target, P2]** Align `KillChainStage` with attacker progression including execution, credential access, discovery, command-and-control, collection/exfiltration, and impact, while keeping the defender evaluation order P1 → P2 → P3 (scheduled in N4 after the `ChainStep` model exists).
- **[Implemented — N4-2]** `KillChainStage` now has thirteen values: the original eight plus `execution`, `credential_access`, `discovery`, `command_and_control` and `collection_exfiltration` ([models.py](../src/wallfacer/models/__init__.py)). `ATTACK_STAGE_MAPPING` maps every stage to an ATT&CK `tactic`, advisory `technique_hints` and an optional `precondition`; `stage_attack_metadata()` serializes that context (gate payloads carry `stage_attack`) and `stage_precondition_satisfied(stage, available=…)` evaluates preconditions without changing the P1→P2→P3 defender order. Legacy stage values still load unchanged (`tests/test_n4_attack_stages.py`).
- **[Implemented — `v0.8.1`]** Eight control-check stages (impact, lateral movement, EDR evasion, persistence, privilege escalation, initial access, WAF bypass, perimeter exposure).

### 6.6 Layered evidence anchoring

- **[Target, P1]** "Verified anchor" is layer-typed: code quote (file + line range + content fingerprint), config/policy quote (file + hash/line range), cloud/K8s read-only API receipt, runtime observation window. Code anchoring is one subtype, not the definition of verification.
- **[Implemented — `v0.8.1`]** `EvidenceGrade` (`observed`/`code_anchored`/`refuted`), `verify_code_anchor`, `wallfacer_anchor_runtime_observation` / `wallfacer_refute_runtime_observation`, `white_box_anchoring_rate`, and the `unanchored_runtime_observation` gap.
- **[Implemented — N3-4]** [service/anchoring_policy.py](../src/wallfacer/service/anchoring_policy.py) turns the anchoring rate into a configurable policy gate (`wallfacer.anchoring_policy.v1`): `min_anchoring_rate` (default `0.5`), `layers`, and `require_layered_anchor` thresholds are read from `verification.options.anchoring_policy`; `analyze_workspace_gaps()` reports the `anchoring_policy` result and emits a `gap-anchoring-<rule>` gap on violation (`tests/test_n3_anchoring_policy.py`).
- **[Implemented — N3-1]** [agentcore/layered_anchors.py](../src/wallfacer/guardrails/layered_anchors.py) `verify_layered_anchor(s)` mechanically verifies the four layer-typed anchors and emits `wallfacer.layered_anchor.v1` (each anchor carries a `fingerprint`): `code_quote`/`config_quote` (confined file line range + verbatim quote + content fingerprint), `cloud_receipt` (read-only call + digest), `runtime_window` (ordered ISO-8601 timestamps); `layered_anchor_summary()` aggregates by layer/kind; MCP tool `wallfacer_verify_layered_anchor`; `tests/test_n3_layered_anchors.py`.

### 6.7 Typed attack transitions

- **[Target, P1]** Path search traverses an explicit attack-transition allowlist per relation type (no generic DFS over mixed context/control edges), with weighted/ranked paths.
- **[Implemented — N1-4]** [graph/transitions.py](../src/wallfacer/graph/transitions.py) defines an explicit per-relation allowlist (`Transition(forward, backward, weight)`): traversal uses the allowlist, control/context edges (`MONITORED_BY`, `HAS_BASELINE`, `PROTECTED_BY`, `HAS_RULE`, `GUARDED_BY_AUTH`, `OBSERVED_AS`, …) are never traversed in either direction, `find_forward_paths` and `collect_typed_blast_radius` use the allowlist, and paths are deterministically ranked by summed transition weight (`rank_paths_by_transition_weight`).
- **[Implemented — `v0.8.1`]** Forward traversal filters non-lateral relations; backward traversal and blast radius are broader (known limitation documented in [ARCHITECTURE.md](ARCHITECTURE.md) §9).
- **[Target, P1]** Blast radius is computed under attack-transition semantics: only edges an attacker can actually traverse contribute to reachable impact, and paths are ranked by transition weight.
- **[Target, P1]** The controllable-node candidate set that feeds Choke-Point ranking (§6.11) is derived from typed attack-transition paths only. A node that appears only in an over-approximated blast radius must not be counted as cutting a chain.
- **[Implemented — N1-4]** the Choke-Point controllable-node candidate set (`_collect_chain_choke_candidates`) is now derived from typed attack-transition paths only (`typed_path_node_ids` + `typed_blast_radius_nodes`); a node that appears only in the over-approximated blast radius is no longer counted as cutting a chain.
- **[Implemented — `v0.8.1`]** `find_blast_radius` traverses all edge types and is therefore an over-approximation (documented in [ARCHITECTURE.md](ARCHITECTURE.md) §9).

### 6.8 Pruning soundness and empirical claim strength

- **[Target, P0]** Pure `configured` posture MUST NOT prune a chain, report `MITIGATED`, or close it. Pruning or legacy `MITIGATED` mapping requires at least an `effective` gate verdict with applicability/bypass analysis and recorded environment `scope` (never reported as `verified` or `SANDBOX_CONFIRMED`); `CLOSED` and empirically confirmed mitigation require `verified` evidence (`compose`/`lab` tier) and benign-control preservation.
- **[Implemented — `v0.8.1`]** `enforce_verdict_evidence` and `AttackChain.mark_closed` are hard gates; local rule and twin tiers cannot emit `SANDBOX_CONFIRMED`; closure is recorded with a closure receipt.
- **[Target, P1]** Every pruning decision records the gate, evidence, and environment scope that justified it, and becomes invalid when alignment or input snapshots change (tied to run/resume fingerprints in N1, and extended to per-layer collection timestamps in §6.10 when live connectors land in N4).
- **[Target, P1]** Stateful M15 receipts attach to chain steps as postcondition evidence rather than remaining run-level artifacts.
- **[Implemented — N3-3]** `ChainStep.receipt_ids` is populated from the node's stateful-session `receipt_ids` by `derive_chain_steps()`, serialized only when non-empty, surfaced in `summary.json` as `step_receipt_ids`, and rendered as a Steps table with the bound receipts in CLI Markdown/text reports; run artifacts stay backward-compatible (`tests/test_n3_step_receipts.py`).

### 6.9 Context fidelity as a product gate

- **[Target, P0]** Collection, extraction, and alignment errors are product defects, not acceptable noise. Route-group prefix propagation, colliding endpoint identity, artifact identity, and in-handler auth guards are correctness requirements.
- **[Implemented — `v0.8.1`]** The Gogs D1–D4 fixes and its regression harness exist; before/after counts are recorded in [GOGS_LAB_REPORT.md](GOGS_LAB_REPORT.md).
- **[Implemented — N1-5]** an offline real-product precision baseline ([benchmarks/real/fixtures.json](../benchmarks/real/fixtures.json), [scripts/run_real_product_baseline.py](../scripts/run_real_product_baseline.py), [service/real_baseline.py](../src/wallfacer/service/real_baseline.py)) runs per-PR with **no Docker and no LLM** over offline Gogs v0.14.4 and SearXNG snapshots plus a **non-code** K8s RBAC/NetworkPolicy + AWS IAM + CI-runner fixture; it reports per-layer recall/precision and noise reduction (reflecting the N1-2 gates and the N1-3 `no_route` exclusion) and fails when any annotated expected finding is unmatched. Live Docker/Neo4j lab harness stays optional. Covered by [tests/test_n1_real_baseline.py](../tests/test_n1_real_baseline.py).
- **[Target, P0]** Each layer's extractor or collector change is gated by an unmodified upstream regression harness with published before/after counts and a reproducible command; no real-product regression may be masked by synthetic eval suites alone.

### 6.10 Cross-layer context freshness (scheduled in N4 with live connectors)

- **[Target, P2]** Every layer carries collection-time metadata (per-source snapshot timestamp and collection mode, offline snapshot vs. live read-only pull). A graph assembled from layers collected at different times is an explicitly time-skewed graph, not a single point-in-time picture.
- **[Target, P2]** When the spread between layer collection timestamps exceeds a configurable threshold, the run reports a **cross-layer time-drift gap** and degrades the claim strength of the affected conclusions: a gate may not be reported `effective` on a path whose control layer and reachability layer were collected outside the threshold, and pruning decisions built on such a path are invalidated.
- **[Target, P2]** Pruning invalidation (§6.8) is keyed on per-layer collection timestamps, so re-collecting one layer invalidates only the conclusions that depend on it. While N1–N3 operate on synchronized offline snapshots with run-level fingerprints, per-layer freshness becomes mandatory once online cloud/K8s connectors (N4-1) mix live and offline layers in one graph.
- **[Implemented — `v0.8.1`]** `SecurityNode` carries no collection timestamp; the only time metadata is inside individual evidence payloads, and run/resume fingerprints are run-level.
- **[Implemented — N4-0]** `sync_sources()` stamps every node with `collected_at` + `collection_mode` (`online_readonly` vs `offline_snapshot`); `agentcore/layer_freshness.py` emits the `wallfacer.layer_freshness.v1` report and, when the per-layer spread exceeds `verification.options.freshness.max_time_drift_seconds` (default 3600), `analyze_workspace_gaps()` reports `gap-cross-layer-time-drift`; `degrade_gates_on_skewed_layers()` downgrades `effective` gate claims on skewed layers to `configured`; `PruningDecision.layers`/`layer_timestamps` + `invalidate_stale_pruning_decisions(layer_timestamps=…)` invalidate only the decisions whose layers actually moved.

### 6.11 Cutting critical attack paths: advisory Choke Points and closure boundaries

- **[Target, P0]** Cross-layer Choke-Point cutting is **advisory decision support**, not a guaranteed-effect production enforcement claim. Cyber Wallfacer ranks where to cut based on graph leverage and cost without promising that a production change will preserve every unmodelled business dependency.
- **[Target, P0]** The controllable-node candidate set is derived from **typed attack-transition paths only** (§6.7). Nodes that appear only in an over-approximated blast radius must not be counted as cutting a chain; `cut_ratio` and `cumulative_cut_ratio` must not be optimistic. Potential exposure corridors without a defect primitive do not enter Choke-Point risk weights.
- **[Target, P0]** Exposure and control anchors (`NETWORK_ENTRY`, `INGRESS_ROUTE`, `WAF_POLICY`, `EDR_POLICY`, `BASELINE_CONTROL`, `IAM_ROLE`) are **never** excluded from the controllable-node set. An anchor-role misclassification that removes a preferred cut point from the candidate set is a defect.
- **[Target, P1]** Remediation cost is an **action-instance** cost, not a node-type lookup: the marginal cost of adding N rules to one `WAF_POLICY` differs from tightening one shared `IAM_ROLE` or security group. Ranking compares "N rules at the edge" against "one cut at a shared control" on comparable cost terms.
- **[Implemented — N3-6]** Remediation cost is derived per action instance: `_action_instance_cost()` keeps the `_CHOKE_POINT_SPEC` baseline and adds cost for a WAF policy's `rule_count` (capped at +2.0) and for a Kubernetes NetworkPolicy that selects all pods (`pod_selector_selects_all`, +1.0). Cross-layer set cover honours `ChainStep` preconditions via `_chain_step_cut_eligible()`, dropping a node behind an unmet AND precondition from the candidate set so single-point leverage is no longer over-approximated.
- **[Target, P1]** Cross-layer minimum-cut / set-cover modelling over AND/OR path semantics is scheduled after the `ChainStep` precondition/postcondition model (§6.4) exists. Until then, a node appearing on a path is treated as cutting that path, which over-approximates single-point leverage wherever `requires_all` preconditions or typed transitions make a cut conditional.
- **[Target, P0]** A remediation whose verification path does not exist must be reported honestly: a non-HTTP-layer fix (security group, IAM least privilege, K8s RBAC/NetworkPolicy, baseline hardening) is presented as an **advisory recommendation** (`effective` at best) and explicitly labelled **not closable with the current HTTP-only verification contract**, never silently presented as a guaranteed or closable fix. Building a heavy offline non-HTTP policy simulator is intentionally out of scope.
- **[Target, P1]** Kubernetes control dimensions (`NetworkPolicy`, RBAC bindings) have their own advisory remediation action types instead of degrading to generic network-tightening actions.
- **[Implemented — N3-6]** Kubernetes `NetworkPolicy` / `RoleBinding` / `ClusterRoleBinding` (and the bound `Role` / `ClusterRole`) map to the advisory action types `k8s_network_policy_deny` and `k8s_rbac_least_privilege`; both are in `ADVISORY_ACTION_TYPES` and are never closable under the HTTP-only benign-control contract. `ChokePointRecommendation.advisory` surfaces in JSON, MCP, Web, decision-report and Markdown output.
- **[Implemented — `v0.8.1`]** `rank_choke_points` performs cross-chain greedy weighted set cover (weighted cut risk / node-type cost), the default pipeline computes Choke Points and renders them above the raw chain list, and `plan_remediations` already emits `sg_tighten` / `iam_least_privilege` / `baseline_harden` / `edr_policy_harden`. Benign-control verification is HTTP-probe based in every sandbox tier, so non-HTTP remediations cannot reach `verified`.

### 6.12 Agent-first organic fusion, anti-hallucination, and anti-laziness guardrails (N5 delivered)

- **[Implemented — N5]** External intrusion beachheads (application code flaws and web server/proxy configurations such as Nginx, Apache httpd, Caddy, Envoy) are discovered primarily by the Agent guided by stack-agnostic framework playbooks rather than by expanding hardcoded per-server or per-language regex parsers.
- **[Implemented — N5]** The persistent `SecurityGraph` supports dual-source fusion (`provenance = collector | agent_anchored`) and explicit review accountability (`review_status = unreviewed | confirmed | refuted`) with full serialization round-trip across storage backends.
- **[Implemented — N5 — Anti-Hallucination]** Any Agent-submitted finding, cross-layer route/control link, or refutation admitted via MCP MUST carry verifiable `LayeredAnchor` evidence (confined file path + line range + verbatim excerpt/hash, or read-only cloud/HTTP receipt). Unverified or mismatched anchors are rejected mechanically before persistence.
- **[Implemented — N5 — Anti-Laziness]** The framework exposes a persistent, priority-ordered `review_queue` over high-value exposed surfaces (unreviewed web proxy configs, public entrypoints, unanchored runtime observations, `unconsumed_signals`, skewed layers). An audit is not reported complete while high-priority external breach surfaces remain `unreviewed`.

### 6.13 Least-resistance greedy exploration & open-standards funnel (N6–N7 delivered)

- **[Implemented — N6]** `WallbreakerAgentEngine` + `deduction/frontier.py` ranks candidate chains dynamically by domain-agnostic `Impact * Evidence / Resistance` with root-key diversity, 3-tier role oracle, foothold-unlock boosting, and `sandbox_diff_request`.
- **[Implemented — N7]** Five open-standard ingestion adapters live under `collectors/standards/` (`sarif`, `cyclonedx`, `ocsf`, `iac_ir`, `gateway_ir`), external plugins register via `wallfacer.collectors` entry points, standard outputs emit SARIF 2.1.0 and OpenVEX (`wallfacer export --format sarif|openvex`), and `.github/workflows/wallfacer-pr-gate.yml` closes the PR diff-gate loop.

---

## 7. Acceptance Scenarios and Metrics

### 7.1 Measured baseline (`v0.8.1` + Gogs D1–D4 fixes)

| Check | Measured result |
| --- | --- |
| Deterministic chain eval `wallfacer-core-eval-v1` | 20/20, Recall 1.0, FPR 0.0, zero LLM calls ([benchmarks/eval/cases.json](../benchmarks/eval/cases.json)) |
| Additional deterministic suites | APT/gate applicability, Crown-Jewel reverse, Choke-Point convergence, twin sandbox, M13 orchestration, M16 evidence grading |
| Real upstream Gogs `v0.14.4` (unmodified release) | 255 SAST findings; reported baseline: 1384 nodes / 2298 edges, 236 chains (8 with source-to-sink paths), 91 CVEs, 706 CRS rules (4.31.0). After D1–D4 fixes: 210 Go route records → **210** distinct endpoint nodes (217 endpoint nodes total); 6 `AUTH_MIDDLEWARE` nodes and 187 `GUARDED_BY_AUTH` edges; Trivy artifact identity `wallfacer-gogs-target:0.14.4` |
| Gogs live verification | Probe reached `sandbox_confirmed` WAF-block evidence through the CRS proxy; the 8 source-to-sink candidate chains are static-asset false positives and no exploitable chain was confirmed — recorded honestly in [GOGS_LAB_REPORT.md](GOGS_LAB_REPORT.md) §5 |
| Real upstream SearXNG | 182 findings → 152 chains → 20 source-to-sink paths → live SSRF confirmed → 5 ranked remediations |
| Real cloud pilot (memos) | 62 routes / 48 guarded, 208 nodes / 315 edges / 0 unaligned, SSRF 200 → 403 via virtual patch, benign control passed |
| Java / Spring Boot lab (RuoYi) | 1001 nodes / 1433 edges / 0 unaligned / 18 chains, multi-role IDOR/auth-bypass and runtime EDR silence |
| Closure discipline | `CLOSED` requires closure evidence and benign-control preservation; local rule/twin tiers cannot emit `SANDBOX_CONFIRMED` |
| Documentation governance | English + Chinese mirror parity, CJK absence in English docs, and relative-link resolution enforced by CI |

### 7.2 Next-stage acceptance criteria (target)

1. **Layer-first deduction**: a workspace with no code layer yields ranked chains from exposure/identity/baseline/EDR/WAF signals; a code-only workspace still works with zero regression on the 20/20 baseline.
2. **Three-state gates**: pure `configured` posture cannot alone prune, mitigate, or close; `effective` with applicability/bypass analysis and recorded `scope` may prune or map to legacy `MITIGATED` (preserving `wallfacer-core-eval-v1` 20/20 unchanged) without closing; only `verified` closes or empirically confirms; tests cover `configured`/`effective`/`verified` transitions and pruning invalidation.
3. **Orthogonal chain status**: `no_route` chains are excluded from risk weighting and Choke-Point contribution; `reachable` and `exploitability` are reported separately.
4. **Real-product precision baseline**: per-layer signal recall/precision and noise-reduction metrics on at least one unmodified upstream product, backed by offline five-layer snapshot fixtures runnable without Docker alongside live lab harnesses.
5. **Stateful chaining**: a multi-step capability handoff (for example, leak → credential → privileged action) is representable as one chain and replayable in the stateful sandbox. **[Implemented — N3-5]** [closure/stateful.py](../src/wallfacer/closure/stateful.py) `evaluate_stateful_closure()` normalizes the step-level closure verdict (`wallfacer.stateful_closure.v1`), MCP `wallfacer_replay_stateful_closure(chain_id=...)` returns it, and the zero-token suite [n3_stateful_closure_cases.json](../benchmarks/eval/n3_stateful_closure_cases.json) covers the chain — closure requires each step neutralised with the benign control preserved.
6. **Layered evidence anchors**: non-code findings have verifiable anchors with the same rigor as machine-verified code quotes.
7. **Context fidelity gate**: extractor and alignment defects (route grouping, endpoint identity, artifact identity, in-handler auth guards) are fixed with published before/after counts and an unmodified-upstream regression run.
8. **Anchor-role correctness and corridor confluence**: an unrecognized anchor type does not fall back to `code_sink`; an anchor with no backward path yields `reachability = no_route` instead of a fabricated single-node chain; a control-gap signal never forms a chain alone; a pure topological path to a high-value target without a defect primitive is reported as a potential exposure corridor rather than an `EXPLOITABLE` chain; exposure and control anchors stay in the Choke-Point controllable-node set. Each assertion has a zero-token test.
9. **Crown Jewels as a first-class input**: discovery proposes crown-jewel candidates, impact assessment grades high-value targets instead of a binary `CROWN_JEWEL` check, and reverse deduction from declared high-value targets builds the default corridor trunk.
10. **Code-less workspace fixture**: criterion 1 is demonstrated on a **non-code** offline fixture (Terraform/K8s/IAM snapshots), not only on code repositories such as Gogs/SearXNG.
11. **Choke-Point soundness (advisory)**: candidate nodes come from typed attack-transition paths only, `cut_ratio` / `cumulative_cut_ratio` are not inflated by blast-radius over-approximation or defect-free corridors, remediation cost is action-instance based, and non-HTTP remediations are labelled as advisory and not closable under the current HTTP-only verification contract.
12. **Cross-layer freshness (N4)**: per-layer collection timestamps exist before live connectors mix with offline snapshots, a cross-layer time-drift gap is reported when the spread exceeds the threshold, and `effective` claims plus pruning decisions degrade or invalidate accordingly.

---

## 8. Non-Functional Requirements and Safety Red Lines

1. **Read-only collectors.** Production collectors never mutate remote control planes (one login handshake and GET requests only, except the declared lab WAF protection app through `lab/waf.py`). No production attack traffic; active replay happens only in isolated sandboxes or declared authorized targets.
2. **Evidence-backed conclusions.** `enforce_verdict_evidence` and `AttackChain.mark_closed` are hard gates, not documentation conventions.
3. **Secret hygiene.** Manifest references env-var names only; `.env.local` is isolated and never read by agents; all prompts, telemetry, and runs pass through the redactor.
4. **Zero third-party runtime dependencies for the core.** Core packages stay pure stdlib; LLM and Neo4j drivers are optional adapters; `make check` and `wallfacer-core-eval-v1` must run with zero LLM calls.
5. **Frozen boundaries.** Neo4j incremental development stays frozen (the stdlib `SecurityGraph` is first-class); the L2 `compose-lite` executor stays frozen; no new lab templates; Phase 0 keeps the Semgrep OSS rule set; no offensive binaries in defensive workers; the local `127.0.0.1` Web workbench (`web/`) and legacy dual-agent blackboard (`legacy/`) have been removed; proprietary commercial live API connectors in `collectors/live/` and raw HCL/Helm/Kustomize evaluation engines stay frozen (open-standard ingestion adapters live under `collectors/standards/`).
6. **Quality gates.** Ruff (including security rules), `mypy --strict`, core-package coverage ratchet, architecture guard, documentation guard, SARIF/link checks, and Gogs regression harness.

---

## 9. Roadmap and Delivery Boundaries

### 9.1 Delivered baseline (M1–M15, M16-A, Gogs fixes)

- **M1–M3**: quality gates and telemetry, deterministic evaluation baseline, static-audit ↔ runtime-context alignment, sandbox tiering.
- **M4–M10**: lightweight agent entry (CLI/MCP/SKILL), real product labs (SearXNG, cloud memos, Java RuoYi), runtime EDR attribution, remediation loop with benign-control guard, multi-language extractors, onboarding, IDOR/BOLA/auth-bypass, CVE reachability and dynamic runtime verification.
- **M11–M14**: deterministic APT deduction core, orthogonal `HOST`/`CLOUD` applicability, detection coverage, Crown-Jewel reverse deduction / Assume Breach, cross-chain Choke Points, dual-graph exploration lineage, verifiable receipts, `ModelPool`, intent-driven loop with read-only workers and skill contracts, K8s/IAM/CI snapshots, MCP exposure of advanced flows, lightweight Web panels.
- **M15 & M16-A**: agent-native stateful HTTP session verification and closure, evidence grading and machine-verified code anchoring; blank-client wheel, `wallfacer skill` CLI, local benign-control verification.
- **Gogs lab and D1–D4 fixes**: real unmodified upstream regression; Macaron route-group prefix, colliding endpoint-ID disambiguation (`@{file}:{line}`), Trivy baseline artifact identity, in-handler auth guards.

### 9.2 Delivered & active stages (product outcomes; live tasks in [TASKS.md](TASKS.md))

| Stage | Theme | Exit criteria |
| --- | --- | --- |
| **N1 (P0) — ✅ Delivered** | Semantic correction for real attack chains | Layer-first signals with caps and `unconsumed_signals`; three-state gates with pruning invalidation; orthogonal reachability/exploitability; environment scope in evidence; typed transition rules; offline real-product precision baseline; no regression on 20/20 eval |
| **N2 (P1) — ✅ Delivered** | MCP-first usability and productization | MCP layer-signal, corridor, and context-query tools prioritized first; no-Docker onboarding path for unmodified repositories and non-code IaC/K8s/Trivy directories; PR gate / diff-aware SARIF + GitHub Action; report first screen shows noise reduction, confirmed chains, anchoring rate, closure proofs, and **Top Choke Points** (§6.11) ahead of the raw chain list; non-HTTP remediations labelled as advisory and not closable under the current verification contract |
| **N3 (P1) — ✅ Delivered** | Evidence and state continuity | Layered anchor verification; chain step precondition/postcondition/capability model; M15 receipts attach to chain steps; M16-B anchoring policy thresholds; action-instance cut cost, K8s advisory action types, and AND/OR cut-leverage modelling |
| **N4 (P2) — ✅ Delivered** | Layer parity and stage depth | Per-layer context freshness & cross-layer time-drift guard (§6.10); online read-only cloud/K8s connectors; ATT&CK-aligned stage model; composed multi-vulnerability chaining; per-layer precision/recall metrics on real products |
| **N5 (P0) — ✅ Delivered** | Agent-first organic fusion, anti-hallucination & anti-laziness | Dual-source persistent graph (`collector` + `agent_anchored` + `review_status` + stale-hash invalidation), MCP assertion/refutation gate, persistent `review_queue`, modular `cli/mcp/` |
| **N6 (P0) — ✅ Delivered** | Least-resistance greedy exploration & dual-stack live fire | Single-agent `WallbreakerAgentEngine` + `deduction/frontier.py`, 3-tier role oracle, `sandbox_diff_request`, PHP + Java dual-stack baseline |
| **N7 (P0) — ✅ Delivered** | Open-standards funnel & surface consolidation | `collectors/standards/` (`sarif`, `cyclonedx`, `ocsf`, `iac_ir`, `gateway_ir`), `wallfacer.collectors` plugins, `wallfacer export --format sarif|openvex`, `wallfacer-pr-gate.yml`, 10 canonical MCP tools, removal of `legacy/` & `web/` |
| **N8 (P0) — 🔄 In Progress** | Token efficiency, evidence packets & Stage 6 validation | Tool-output distillation & token ledger (N8-1), `UncertaintyItem` frontier, routed equivalence folding, round-0 packet & `deduce_subgraph` (N8-2); stateless short episodes pruned after Stage 6 A/B (N8-3, PR #225) |

See [ITERATION_PLAN.md](ITERATION_PLAN.md) for strategic trade-offs and [TASKS.md](TASKS.md) for the live task board and dependency tracking.
