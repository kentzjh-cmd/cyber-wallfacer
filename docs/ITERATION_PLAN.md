# Next Iteration Plan (N1–N7 Roadmap — Open-Standards Funnel & Blue-Team Operations Edition)

> **Baseline**: @ `d84d666` / `v0.13.0` (N1–N6, Phase 4, ExplorationFSM, FindingCritic, and the 4-axis incremental pipeline `PR #204–#212` delivered; live-LLM Teedy regression & incremental matrix verified).
> **Document status**: v0.13.0 — live plan for N7 on top of delivered N1–N6 and the incremental verification engine. Delivered milestones M1–M16-A are archived in [DELIVERED_MILESTONES.md](DELIVERED_MILESTONES.md).
> **Companion documents**: [PRD](PRD.md) · [Architecture](ARCHITECTURE.md) · [Live task board](TASKS.md) · [Delivered milestones](DELIVERED_MILESTONES.md) · [Technical-debt register](TECHDEBT.md) · [Sandbox plan](SANDBOX_PLAN.md) · [Repository conventions](../AGENTS.md)

---

## 0. Document Roles and Baseline

| Document | Owns | Does not own |
| --- | --- | --- |
| [PRD](PRD.md) | Product positioning, normative semantics (§6), acceptance criteria | Sprint sequencing, file-level plans |
| [Architecture](ARCHITECTURE.md) | System design, data model, known limitations L1–L13 | Release scheduling |
| [ITERATION_PLAN.md](ITERATION_PLAN.md) | Stage sequencing, trade-offs, risks, freeze list | Live task status |
| [TASKS.md](TASKS.md) | Live task board, dependencies, target files, acceptance | Strategic rationale |
| [DELIVERED_MILESTONES.md](DELIVERED_MILESTONES.md) | Historical M1–M16-A boards and pre-v0.9 planning | Current work |

This plan delivers the target contracts of PRD §6 in four stages (N1–N4). Release version numbers are tentative: `v0.9.0` for N1, `v0.10.0` for N2, `v0.10.x` for N3, `v0.11.0` for N4.

---

## 1. Where the Product Stands

Cyber Wallfacer has a strong **reasoning kernel** and an incomplete **product shell**. The graph, alignment, deterministic deduction, evidence gates, sandbox tiers, MCP surface, and real-product labs already work. What is missing is fidelity of the semantic model for real attack chains and a shortest path from a real repository or non-code IaC/K8s snapshot directory to a real decision.

| Dimension | Measured state (`v0.8.1` + D1–D4) | Gap that drives N1–N4 |
| --- | --- | --- |
| Multi-layer graph and alignment | 17 node types, 16 relation types, 6 control layers; Gogs 210 routes → 210 endpoint nodes; RuoYi 1001 nodes / 1433 edges / 0 unaligned; memos 208 nodes / 0 unaligned | Default deduction still starts from code sinks only (L7) |
| Control evaluation | `GateVerdict` (4), `GateApplicability` (2), `DetectionCoverage` (3), `requires_all`, evidence guards | Verdicts conflate configured, effective, and verified; no environment scope (L2, L3) |
| Chain semantics | `wallfacer-core-eval-v1` 20/20, Recall 1.0, FPR 0.0, zero LLM calls; APT/Crown-Jewel/Choke-Point/twin/M13/M16 suites | `no_route` chains can still be exploitable; blast radius traverses all edges; stage vocabulary incomplete (L4, L5, L6) |
| Evidence and closure | Receipts with verbatim quotes, M15 stateful sessions, M16-A code anchoring, closure planner with benign control | No attacker state / capability handoff; layered anchoring absent; empirical tier above `compose` frozen (L1, L8, L10) |
| Productization | CLI 18 commands (`onboard`, `gate`, `export`, no `serve`), MCP 10 canonical orthogonal tools (`cli/mcp/` + `_state` cursor envelope), SARIF 2.1.0 + OpenVEX, documented guard suites | N1–N7 delivered (`web/` & `legacy/` removed); N8 efficiency & Stage 6 validation in progress (72,579 LOC / 188 modules per [TECHDEBT.md](TECHDEBT.md)) |

### 1.1 Known Limitations Carried into This Plan

The authoritative limitation register is [ARCHITECTURE.md](ARCHITECTURE.md) §9.2. Identifiers `L1–L13` match that table 1-to-1:

| ID | Limitation (`ARCHITECTURE.md` §9.2) | Addressed by |
| --- | --- | --- |
| L1 | Chain has no attacker state / capability handoff | N3-2, N3-3, N3-5, N4-3 |
| L2 | Static posture can produce optimistic `blocked` | N1-2 |
| L3 | Environment boundary conflated with control effectiveness | N1-2 |
| L4 | Reachability and exploitability conflated | N1-3 |
| L5 | Generic DFS over mixed edge semantics | N1-4 |
| L6 | Stage model is a control-check abstraction | N4-2 |
| L7 | Default path is code-first (`deduce_all_sinks`) | N1-1a, N1-1b |
| L8 | Evidence anchoring is code-only | N3-1, N3-4 |
| L9 | Collector/alignment fidelity bounds chain validity | N1-5 |
| L10 | Empirical confirmation is hard to automate | N3-5, N4-4 |
| L11 | Anchor role is inferred from node type with a `code_sink` fallback | N1-1a, N1-3 |
| L12 | Choke-Point ranking is unsound in candidate set and cost model | N1-4, N2-1, N2-3, N3-6 |
| L13 | No per-layer context freshness | N4-0 (with N4-1) |

*(Note: productization items — no-Docker onboarding, PR gate, decision-first report, layer-first Web matrix, and MCP layer queries — are driven by the product-shell gap tracked directly in N2-1..N2-6 rather than a separate `L#` row.)*

---

## 2. Strategic Principles for N1–N4

1. **Layer parity before code depth.** Any layer can originate a chain; code analysis is one evidence source, not the entry point.
2. **Sound claims over impressive counts.** A chain that cannot state reachability, control scope, and claim strength is noise.
3. **Context fidelity is a feature.** Extraction and alignment errors are product defects with regression harnesses attached.
4. **One deterministic core, agent-native surfaces.** Every capability works offline with zero LLM calls and is exposed through CLI, MCP, SARIF, and runs.
5. **Guardrails survive the rewrite.** Deterministic eval stays green, the core stays stdlib-only, collectors stay read-only, and the freeze list holds.
6. **Ship the shortest path to a real decision.** Deliver semantic correctness (N1) and immediately put a no-Docker product path (N2) in front of real repositories and IaC/K8s workspaces before deepening multi-step state continuity (N3).

---

## 3. Stage Overview

| Stage | Priority | Theme | Release (tentative) | Primary outcome | Exit gate |
| --- | --- | --- | --- | --- | --- |
| **N1** | P0 | Semantic correction for real attack chains | `v0.9.0` | Anchor roles with corridor-vs-chain confluence (`N1-1a`), layer-first signals with caps and `unconsumed_signals` (`N1-1b`), evidence-graded three-state gates with scope and run-level pruning invalidation (`N1-2`), orthogonal reachability/exploitability (`N1-3`), typed transitions with a sound Choke-Point candidate set (`N1-4`), offline real-product fidelity baseline including a non-code fixture (`N1-5`) | PRD §7.2 items 1–4 and 8–11 plus zero regression on 20/20 eval |
| **N2** | P1 | MCP-first usability and productization | `v0.10.0` | MCP layer-signal & corridor tools first (`N2-5`), no-Docker onboarding for unmodified repos and non-code IaC/K8s/Trivy directories, PR gate and Action, decision-first report, layer-first Web matrix | MCP exposes cross-layer signals/corridors right after N1, and a new user reaches a ranked risk decision on an unmodified repo or IaC/K8s directory without Docker |
| **N3** | P1 | Evidence and state continuity | `v0.10.x` | Layered anchors, chain-step capability model, M15 receipts attached to steps, anchoring policy thresholds, action-instance cut cost, K8s advisory action types, and AND/OR cut-leverage modelling | PRD §7.2 items 5–6 plus stateful closed-loop replay |
| **N4** | P2 | Layer parity and stage depth | `v0.11.0` | Per-layer context freshness (`N4-0`), online read-only cloud/K8s connectors (`N4-1`), ATT&CK-aligned stages, composed multi-vulnerability chaining, per-layer precision metrics | PRD §7.2 item 12; per-layer recall/precision measured on real products; cloud/K8s layers reachable without offline dumps |
| **N5** | P0 | Agent-first organic fusion, anti-hallucination & anti-laziness | `v0.12.0` | Dual-source persistent graph (`collector` warmup + `agent_anchored` findings/links), stack-agnostic MCP assertion/refutation with mandatory `LayeredAnchor` gate, persistent `review_queue`, modular `cli/mcp/` + framework playbooks | ✅ Delivered |
| **N6** | P0 | Adversarial least-resistance greedy exploration & dual-stack live fire | `v0.12.x` | Single-agent `WallbreakerAgentEngine` + `deduction/frontier.py`, 3-tier role oracle, `sandbox_diff_request`, PHP + Java dual-stack baseline | ✅ Delivered |
| **N7** | P0 | Open-standards funnel & surface consolidation | `v0.13.0` | `collectors/standards/` (`sarif`, `cyclonedx`, `ocsf`, `iac_ir`, `gateway_ir`), `wallfacer.collectors` plugins, `wallfacer export --format sarif|openvex`, `wallfacer-pr-gate.yml`, 10 canonical MCP tools, removal of `legacy/` & `web/` | ✅ Delivered |
| **N8** | P0 | Token efficiency, evidence packets & Stage 6 validation | `v0.13.x` | Tool-output distillation & token ledger (N8-1), `UncertaintyItem` frontier, routed equivalence folding, round-0 packet & `deduce_subgraph` (N8-2); stateless short episodes pruned after Stage 6 A/B falsification (N8-3, PR #225) | 🔄 In Progress |

---

## 4. Stage Details

### 4.1 N1 — Semantic Correction for Real Attack Chains (P0)

N1 fixes the semantic model so the platform reasons the way the PRD promises. It is the highest-leverage stage because N2–N4 build on its contracts. Stage vocabulary renaming is intentionally deferred out of N1 and consolidated into N4-2 (after `ChainStep` lands in N3-2).

- **Anchor roles, Crown Jewels, and corridor-to-chain confluence (N1-1a).** Introduce explicit **anchor roles** (PRD §6.1), Crown Jewels as a first-class input (discovery-proposed candidates + graded high-value impact), and the **corridor vs. attack-chain confluence rule**: reverse deduction from high-value targets produces **potential exposure corridors** (Assume Breach context, without guessing IAM business intent), and an `AttackChain` is instantiated only when a corridor confluences with an exposure/defect primitive. Close all four anchor-role correctness defects with zero-token tests: (a) unrecognized anchor type must not fall back to `code_sink`; (b) no single-node chain without a backward path; (c) exposure and control anchors stay in the Choke-Point controllable-node set; (d) control-gap signals never form a chain alone, and defect-free corridors stay corridors (ARCH §4.3, L11).
- **All-layer `RiskSignal` enumeration, caps, and default switch (N1-1b).** Project `RiskSignal` across all five layers (ARCH §4.2), rank by reachability to high-value targets and impact level with per-layer caps as a volume safeguard, expose `unconsumed_signals` in `gaps`/`coverage`, and switch to `deduce_all_signals()` as default only after validating caps on real-product fixtures (keeping `deduce_all_sinks()` compatible).
- **Epistemic gate states, scope, and invalidation (N1-2).** Add `configured` / `effective` / `verified` and environment `scope` to control gates:
  - `configured` (posture only, without applicability/bypass/scope verification) MUST NEVER alone prune, report `MITIGATED`, or close.
  - `effective` (applicability + static/rule bypass analysis with recorded `scope`) may prune a low-impact branch or map to legacy `ChainStatus.MITIGATED` for backward compatibility (preserving `wallfacer-core-eval-v1` 20/20 unchanged), while never claiming `verified`, `CLOSED`, or `SANDBOX_CONFIRMED`.
  - `verified` (`compose`/`lab` empirical evidence) is the only state that may drive `CLOSED` (with benign-control preservation) or empirically confirmed mitigation.
  - Every pruning decision records gate, evidence, and `scope`, and is invalidated when alignment or input snapshots change (tied to run/resume fingerprints in N1; per-layer timestamp invalidation `L13` is deferred to `N4-0` ahead of live connectors).
  - The epistemic state is evidence-graded, not field-asserted: an `effective` verdict must carry the applicability/bypass-analysis evidence that justifies it, because `enforce_verdict_evidence` only checks that a verdict has evidence.
- **Orthogonal chain state (N1-3).** Split `reachability` (`unknown`/`no_route`/`reachable`) from `exploitability` (`candidate`/`partial`/`confirmed`/`closed`); exclude `no_route` chains from Choke-Point risk weighting, and stop instantiating a single-node `[anchor]` chain when no backward path exists — the absence of a route is a coverage gap, not a chain.
- **Typed transitions (N1-4).** Replace denylist path filtering with an explicit attack-transition allowlist for forward paths, backward paths, and blast radius, with deterministic weights (`ARCH §4.4, §9.2 L5`). The Choke-Point controllable-node candidate set is derived from typed transition paths only, so blast-radius over-approximation no longer inflates `cut_ratio` / `cumulative_cut_ratio` (L12).
- **Offline real-product precision baseline (N1-5).** Freeze offline five-layer snapshots and annotated fixtures for Gogs (and/or SearXNG) runnable on pure stdlib `SecurityGraph` with zero Docker so CI executes it on every PR (keeping the live Docker/Neo4j lab harness optional). Depends on `N1-3` so noise-reduction metrics reflect both three-state gates and `no_route` exclusion. The fixture set must also include a **non-code** workspace (Terraform/K8s/IAM snapshots), because PRD §7.2 criterion 1 — "a workspace with no code layer yields ranked chains" — is otherwise unverifiable: Gogs and SearXNG are both code repositories.
- **Eval and documentation refresh (N1-6).** Add zero-token cases for the new contracts, keep the existing 20/20 suite untouched, and keep English/Chinese mirrors in sync.

**Exit criteria:** PRD §7.2 criteria 1–4 and 8–11 are demonstrated by tests; `wallfacer-core-eval-v1` remains 20/20; offline real-product fixtures (including a non-code workspace) run in CI without Docker; `make check` and `make docs-guard` pass; no frozen boundary is reopened.

**Out of scope:** online cloud APIs, stage vocabulary renaming / ATT&CK STIX ingestion (deferred to N4-2), new lab templates, Neo4j query expansion, and empirical tiers beyond `compose`/`lab`.

### 4.2 N2 — MCP-First Usability and Productization (P1)

Promoted ahead of Evidence & State Continuity with **MCP prioritized first** for usability, while risk convergence (decision-first reports and advisory Choke Points) elevates value and feeds real-world usage back into the N3 state model.

- **MCP layer & corridor tools (N2-5, P0 / first in N2):** starts immediately after `N1-1b` to expose layer signals, potential exposure corridors, `unconsumed_signals`, and context queries over stdio JSON-RPC.
- **No-Docker onboarding (N2-1):** one guided command path from an unmodified repository **or a non-code IaC/K8s/Trivy snapshot directory** to a ranked risk report using static and offline snapshot layers, with explicit coverage gaps. On a non-code workspace the planner already emits `sg_tighten` / `iam_least_privilege` / `baseline_harden` / `edr_policy_harden`, while benign-control verification is HTTP-only in every sandbox tier — so those remediations must be labelled **advisory / not closable under the current verification contract** rather than presented as guaranteed or closable options (ARCH §6.6, L12).
- **PR gate and GitHub Action (N2-2):** diff-aware gating with SARIF upload, baseline suppression, and deterministic verdicts.
- **Decision-first report (N2-3):** first screen shows noise reduction, confirmed chains, anchoring rate, closure proofs, and **Top Choke Points** ahead of the raw chain list. Choke Points are already computed by the default pipeline and rendered above the chains, so this task is contract hardening — pinning the five decision views into the report and Web contracts with golden tests — rather than new rendering work.
- **Layer-first Web context matrix (N2-4):** per-layer coverage, signal sources, control posture, and gaps in the local workbench.
- **Packaging and docs (N2-6):** distribution artifacts, quickstart, and mirror updates.

**Exit criteria:** a fresh user completes the guided path on an unmodified repository or non-code IaC/K8s/Trivy directory without Docker, uploads SARIF in CI, and sees the decision-first report.

### 4.3 N3 — Evidence and State Continuity (P1)

Informed by real-repository feedback from N2, N3 turns evidence from a code-only, run-level artifact into a layer-typed, chain-attached contract.

- **Layered anchor verification (N3-1):** config quote (file + hash + line range), cloud/K8s read-only receipt, runtime observation window alongside code quotes.
- **Chain-step capability model (N3-2):** `ChainStep` with precondition, primitive, applicable controls, postcondition/capability delta (credential, token, execution, identity, file write).
- **Receipt attachment (N3-3):** M15 stateful receipts attach to specific steps as postcondition evidence.
- **Anchoring policy (N3-4):** M16-B thresholds and gating policy for layered anchoring rates and runtime observations.
- **Stateful multi-step eval (N3-5):** evaluate a multi-step chain (for example leak → credential → privileged action) end to end, including closure replay.
- **Action-instance cut cost, K8s advisory action types, and AND/OR cut leverage (N3-6):** replace the node-type cost table with action-instance cost (rule count, affected workloads, blast surface) so "N rules at the edge" and "one cut at a shared control" are comparable; add Kubernetes `NetworkPolicy` / RBAC advisory action types; and refine cross-layer minimum-cut / set-cover leverage over AND/OR path semantics once `ChainStep` preconditions/postconditions (N3-2) exist. Non-HTTP remediations remain explicitly advisory (no heavy offline non-HTTP policy simulator is built to promise production closure) (ARCH §6.6, L12).

**Exit criteria:** PRD §7.2 criteria 5–6 demonstrated; a multi-step chain is represented as one chain, verified with receipts, and closed with benign-control preservation; advisory cut leverage is computed on action-instance cost with K8s action types.

### 4.4 N4 — Layer Parity and Stage Depth (P2)

N4 closes the layer and causal-model gaps intentionally left out of N1–N3.

- **Per-layer context freshness and time-drift guard (N4-0, prerequisite for N4-1):** record per-layer snapshot timestamps and collection mode (offline vs. live), emit a cross-layer time-drift gap when spread exceeds threshold, degrade `effective` claims across skewed layers, and key pruning invalidation on per-layer timestamps (PRD §6.10, ARCH §3.4, L13).
- **Online read-only cloud/K8s connectors (N4-1):** `Describe*`/`Get*`/`List*` permissions only, with credential references by environment-variable name.
- **ATT&CK-aligned stage vocabulary and preconditions (N4-2):** absorbs the stage-naming work previously planned as N1-5; adds execution, credential access, discovery, command-and-control, collection/exfiltration, and impact stages plus optional precondition metadata without breaking P1→P2→P3 order or legacy stage loading.
- **Composed multi-vulnerability chaining (N4-3):** capability handoff across vulnerabilities and layers, using the N3 step model and receipts.
- **Per-layer precision evaluation (N4-4):** per-layer recall/precision on real products and optional empirical tiers.

**Exit criteria:** at least one online cloud/K8s layer is live read-only, multi-step composition is evaluated, and per-layer metrics are reported in [BENCHMARK.md](BENCHMARK.md).

### 4.5 N5 — Agent-First Organic Fusion, Anti-Hallucination & Anti-Laziness (P0)

N5 realigns the architecture around the principle that **the LLM/Agent defines the discovery capability ceiling while the codebase enforces persistent organic fusion, anti-hallucination, and anti-laziness**, eliminating the need to write endless per-server (`httpd.py`, `caddy.py`) or per-language (`code_php.py`, `code_rust.py`) regex parsers.

- **Dual-source persistent graph contract (N5-1):** add `provenance` (`collector` vs. `agent_anchored`, reconciled with existing `EdgeOrigin` and `AttrLayer`/`attr_owners` rather than creating parallel provenance models), `review_status` (`unreviewed` / `confirmed` / `refuted`), and `layered_anchors` to persistent graph nodes/edges with full round-trip across stdlib JSON snapshot persistence (or a zero-dependency `sqlite3` workspace store if introduced in N5-1) and Neo4j, plus content-hash staleness invalidation (`confirmed`/`refuted` → `unreviewed` when referenced files change) and native consumption by `deduction/`.
- **Anti-hallucination MCP assertion & refutation gate (N5-2):** add stack-agnostic `wallfacer_assert_finding`, `wallfacer_assert_link`, and `wallfacer_refute_item`; mechanically run `verify_layered_anchor()` before persistence and reject unverified or mismatched references.
- **Anti-laziness persistent review queue (N5-3):** add `wallfacer_get_review_queue` surfacing prioritized `unreviewed` web proxy configs (discovered via lightweight filename/path patterns only—e.g. `httpd.conf`, `apache2.conf`, `Caddyfile`, `envoy.yaml`—without semantic directive regex parsers), public entrypoints, `unconsumed_signals`, and stale layers, wired into coverage/report completeness gates.
- **MCP surface modularization & framework playbooks (N5-4):** split `cli/mcp_server.py` (2,490 lines) into `cli/mcp/` across four Agent workflow families (Orient / Inspect / Assert-Refute / Converge) in tandem with N5-2/N5-3 so new tools land directly in their subpackages, and rewrite `skills/wallfacer/SKILL.md` + `playbooks/` into stack-agnostic external breach-point guidance (code + arbitrary web proxy configs).
- **Zero-new-collector E2E validation (N5-5):** validate end-to-end on a real project using an unsupported web proxy (e.g., Apache `httpd.conf` or Caddy) + application code without writing a dedicated collector, verifying 100% rejection of tampered line/quote anchors, automatic stale reversion (`refuted` → `unreviewed`) on file edits, review-queue completion, and cross-layer precision.

**Exit criteria:** zero new per-server/per-language regex collectors written; fabricated anchors 100% rejected before persistence; Agent-anchored findings fuse seamlessly with cloud/IAM/baseline layers to produce ranked attack chains and advisory Choke Points.

---

## 5. Ordering, Dependencies, and Sequencing

The critical path runs N1 → N2 → N3 → N4 (with N2 and N3 able to overlap once N1-6 freezes the core semantic contracts; N2-5 can start right after N1-1).

| Dependency | Consumes | Unblocks | Note |
| --- | --- | --- | --- |
| N1-1a → N1-1b → N1-2 → N1-3 → N1-4 | Sequential within N1 | N1-5, N2-5, N3-2, N3-5, N3-6, N4-3 | Anchor roles & corridor confluence first (`N1-1a`), then all-layer caps (`N1-1b`), gates, status, transitions |
| N1-5 | After N1-3 | N1-6, N4-4 | Noise-reduction metrics need N1-2 gates and N1-3 `no_route` exclusion; offline snapshot runs in CI without Docker |
| N1-6 | After N1-1a..N1-5 | Stage gate | Eval and documentation freeze point |
| N2-5 (first), then N2-1..N2-4, N2-6 | N2-5 right after N1-1b; rest after N1-6 | Real-repo feedback into N3 | MCP usability prioritized first; productization ahead of N3 |
| N3-2 + N3-3 | N1-4 (and N1-2/N1-3) | N3-5, N3-6, N4-2, N4-3 | Capability model and receipt attachment |
| N3-6 | N3-2, N1-4 | Accurate advisory cut leverage & K8s action types | Action-instance cost and AND/OR cut modelling need step preconditions; non-HTTP cuts stay advisory |
| N4-0 → N4-1 | After N1-6 | Safe mixing of live and offline layers | Per-layer freshness (`L13`) lands right before online cloud/K8s connectors |
| N5-1 → (N5-2, N5-3) ∥ N5-4 → N5-5 | After N1–N4 baseline (`4e011e2`+) | Stack-agnostic Agent discovery + persistent fusion | Persistent dual-source schema first (`N5-1`); stand up `cli/mcp/` routing (`N5-4`) in tandem with anti-hallucination gate (`N5-2`) and anti-laziness queue (`N5-3`), then zero-new-collector E2E (`N5-5`) |

---

## 6. Metrics and Stage Gates

| Metric | Current (`v0.8.1` + D1–D4) | N1 target | N2 target | N3 / N4 target |
| --- | --- | --- | --- | --- |
| Default anchor coverage | Code sink only | All five layers with ranked/capped signals and `unconsumed_signals` | Exposed in MCP, report, and Web matrix | N3: step preconditions; N4: online cloud/K8s signals |
| Gate epistemic state | 4-value verdict, no epistemic state | `configured`/`effective`/`verified` + `scope` + pruning invalidation | Surfaced in decision-first report and PR gate | N3: layered anchors verified; N4: extended preconditions |
| Chain state model | Single `ChainStatus` | Orthogonal reachability × exploitability; `no_route` excluded | Filtered in PR gate and Choke-Point UI | N3: capability handoff across steps; N4: composed multi-vuln chains |
| Deterministic eval (`wallfacer-core-eval-v1`) | 20/20, Recall 1.0, FPR 0.0 | 20/20 unchanged (`effective` legacy mapping) + new N1 zero-token suite | PR gate deterministic checks green | N3: multi-step stateful suite; N4: full suites green |
| Real-product fidelity | Gogs D1–D4 counts recorded | Offline five-layer fixture runs in CI without Docker; per-layer recall/precision & noise reduction | Verified on unmodified repo and non-code IaC/K8s dir | N3: anchor coverage on same fixture; N4: ≥2 real products |
| Quality and doc guards | `make check`, `make docs-guard`, Gogs harness green | All green; new tests for each contract | All green; clean wheel quickstart | All green |

---

## 7. Risks and Countermeasures

| Risk | Impact | Countermeasure |
| --- | --- | --- |
| Layer-first signals flood the report with low-signal chains | Users lose trust; noise reduction reverses | Explicit per-layer caps and deduplication; validate caps on Gogs/eval before switching default; keep `unconsumed_signals` visible; exclude `no_route` from Choke-Point weights |
| Serialization changes break `chains.json`, SARIF, MCP, or Web consumers | Existing workflows and agents break | Additive fields with legacy mapping (`effective` → legacy `MITIGATED` without `CLOSED`); golden tests for each surface |
| Extractor or alignment regressions return silently | Conclusions built on wrong context (the Gogs D1–D4 lesson) | Offline unmodified-upstream fixture as a required no-Docker CI gate; publish before/after counts; live lab harness optional |
| Scope creep into frozen infrastructure | Delivery stalls on Neo4j, new labs, or sandbox rewrites | Freeze list enforced in review and PR checklist |
| Evidence overclaiming | Static posture mistaken for verified closure | Separate `configured`/`effective`/`verified`; only `verified` closes or emits `SANDBOX_CONFIRMED`; `enforce_verdict_evidence` |
| Growing hotspot complexity while adding N1–N3 features | Maintenance slows in CC≥50 functions | Repay on contact per [TECHDEBT.md](TECHDEBT.md) (e.g., dispatch-table split for `cli/mcp_server.py:_dispatch_tool`) |

---

## 8. Non-Goals and Freeze List

| Item | Scope | Status | Rationale |
| --- | --- | --- | --- |
| Per-server / per-language regex parsers | New hardcoded parsers in `collectors/` (`httpd.py`, `caddy.py`, `code_php.py`, `code_rust.py`) | Frozen | The model provides the discovery ceiling; existing collectors stay as zero-token warmups while new stacks use Agent inspection + anchored MCP ingestion |
| Heavyweight lab expansion | New KVM/container templates, `lab/builder.py`/`target.py` expansion | Frozen | Infrastructure orchestration must not displace core reasoning |
| Graph database expansion | Extending heavyweight Neo4j Cypher queries for single-project analysis | Frozen | stdlib `SecurityGraph` covers single-project traversal; interface and CI baseline stay unchanged |
| Non-core platform infrastructure | Cross-run memory store, Web SSE/OpenAPI/UI beautification, worker concurrency rewrite, standalone ADR, new runtime dependencies | Dropped | Keeps the zero-dependency deterministic core and the shortest product path |
| Sandbox form expansion | Original SB-1..SB-6 (paper compose + full CRS rule set + Trivy in CI), new lab templates, separate probe contract | Converged-Superseded | Executed through L0/L1/L2/L3 of [SANDBOX_PLAN.md](SANDBOX_PLAN.md); the L2 `compose-lite` executor stays frozen |
| Proprietary commercial live API connectors | Vendor-specific live pullers in `collectors/live/` for Microsoft Defender, Qualys, CrowdStrike, Tenable, Wiz, etc. | Frozen | Solo maintenance without commercial lab tenants is unsustainable; ingest commercial products via open-standard exports (SARIF, CycloneDX/VEX, OCSF) or community-contributed `wallfacer.collectors` plugins |
| Raw IaC & template evaluation engines | Custom HCL expression evaluator, Terraform remote-state/module resolver, Helm/Kustomize Go-template renderer | Frozen | Consume evaluated machine-readable artifacts (`terraform show -json`, `terraform.tfstate`, rendered K8s YAML) and normalize proxies/gateways into a universal Gateway/Policy IR instead of reimplementing upstream compilers |

Additional standing boundaries: read-only collectors, no offensive binaries in defensive workers, Phase 0 keeps the Semgrep OSS rule set, and only `compose`/`lab` sandbox tiers can emit `SANDBOX_CONFIRMED`.

---

## 9. Delivered Baseline

M1–M16-A, the Sprint 1–4 planning era, and the Gogs D1–D4 fix records are preserved in [DELIVERED_MILESTONES.md](DELIVERED_MILESTONES.md). The current product contracts live in [PRD.md](PRD.md) §6 and [ARCHITECTURE.md](ARCHITECTURE.md) §4–§6.

---

## 10. Delivered & Active Stage Summary

All stages **N1–N7** are delivered and verified on `main` (see [TASKS.md](TASKS.md) for the consolidated board and [N7_LIVEFIRE_REPORT.md](N7_LIVEFIRE_REPORT.md) §9 for the N8 Stage 6 A/B retrospective). The obsolete N1 starting queue has been retired.

---

## 11. N6 — Adversarial Least-Resistance Greedy Exploration & Multi-Step Chaining (P0)

Building on N5's persistent single-agent architecture (`main@2f2394b`, PR #145), N6 aligns exploration effort with how red teams actually operate—**attacking the path of least resistance first**—while remaining 100% domain-agnostic:

- **N6-1 Dynamic Greedy Frontier (`deduction/frontier.py`)**: Rank candidate `AttackChain`s by `(Impact * Evidence) / Resistance` using universal graph metadata (`provenance`, `ControlLayer`, `GateVerdict`, `auth_profiles`, `exploit_hypothesis`) with root-key diversity caps, dead-end sibling pruning (`x5` resistance), and foothold-unlock boosting (`/2` resistance).
- **N6-2 Dynamic Frontier Refresh & Source-Pivot Loop (`get_priority_frontier`)**: Expose live re-ranking to Stage 3 and guide `WallbreakerAgentEngine` to inspect read-only source context (`read_code_context` / `search_code`) whenever runtime probes reveal unexpected responses or guard errors.
- **N6-3 Multi-Profile Differential Verification (`sandbox_diff_request`) & Field Extraction**: Execute one request template across 2–5 `auth_profiles` with independent verifiable `HttpReceipt`s and structured status/length/JSON-key diffs, plus optional `extract_fields` (`json:` / `regex:`) for multi-step stateful chaining.
- **N6-4 Symmetry-Violation Code Audit (`code_audit.py`)**: Guide `CodeAuditAgent` to infer each target's own security conventions first, group targets sharing the same `shared_state` / `resource_key`, and audit sibling entrypoints for missing or short-circuited guards.


---

## 12. N7 — Open-Standards Funnel, GitHub Native CI & Blue-Team Operations (P0 — ✅ Delivered)

### 12.1 Delivered v0.13 Convergence Baseline (`PR #204–#212`, `main@d84d666`)

Before N7 begins, the core reasoning, anti-hallucination, and incremental verification engine has converged on `main@d84d666`:

- **Structured Exploration FSM (`PR #204`)**: `ExplorationFSM` with structured `update_plan` (`active_id`, `intent_type`, mandatory `evidence_ref`) cut live-LLM Teedy exploration steps by `-42%` (`535 -> 309`) and tokens by `-46%` (`35.68M -> 19.25M`) while increasing aligned edges (`70 -> 73`) and HTTP receipts (`15 -> 22`).
- **Objective Finding Critic & Evidence Tiers (`PR #206`)**: `FindingCritic` enforces objective `EvidenceTier` grading (`runtime_proven` `0.95` / `code_confirmed` `0.85` / `hardening_hypothesis` `0.65|0.50` / `refuted` `0.00`) and `canonical_finding_key` deduplication.
- **4-Axis Incremental Engine (`PR #207–#212`)**: `AssetManifest` (`code` / `config` / `rules` / `vulnerabilities`), `ImpactRouter`, `RiskDelta`, `preserved_cve_chains`, `_RULE_SEMANTIC_ATTRS`, Stage-3 incremental isolation, and `harness.py` slimming (`907 LOC`).
- **Verified Live-LLM Teedy Incremental Matrix (`docs/BLIND_LAB_REPORT.md` §7–§8)**:
  - Unified baseline (`20261229T044353Z-0ef536`): `6/6` batches `fsm_converged`, `370` steps, `23,244,737` tokens.
  - **Exp-A (no-op)**: `4.979 s` (`>820x`), `0` tokens (`-100%`), `is_empty=True`.
  - **Exp-B (1 WAF rule `deny -> pass`)**: `40.645 s` (`>100x`), `0` tokens (`-100%`), `revived_chains=79`, `0` false CVE resolutions.
  - **Exp-C (2 injected CVEs)**: `42.918 s` (`>95x`), `0` tokens (`-100%`), `CVE-2026-99001` in `newly_reachable_cves`, `CVE-2026-99002` `mitigated`.
  - **Exp-D (1 Java Controller edit, live LLM)**: `682.964 s` (`6.0x`), `2,454,440` tokens (`-89.44%` total), `62/62` CVE chains preserved.

### 12.2 Hourglass Architecture — Open-Standards Funnel

N7 shifts integration strategy from per-vendor connectors to an **Open-Standards Funnel** around the converged deterministic/Agent waist:

- **Wide Top (5 Open-Standard Inputs)**: **SARIF 2.1.0** (SAST/DAST/CodeQL/Semgrep/Defender), **CycloneDX 1.5+ SBOM & VEX** (Trivy/Syft/Grype/Qualys/GitHub Dependency Graph), **OCSF `2002`/`2003`** (AWS Security Hub/Wazuh/EDR/CSPM findings), **Evaluated IaC IR** (`terraform show -json`, `terraform.tfstate`, rendered K8s YAML), and **Gateway/Policy IR** (`IngressRoute` / `PolicyRule` covering Nginx, Envoy, Traefik, Caddy, K8s Ingress/Gateway API, and WAF rule exports).
- **Narrow Waist (Core Engine)**: `SecurityGraph` + `AssetManifest` + `ImpactRouter` + `ExplorationFSM` + `FindingCritic` + L0–L3 sandbox verification.
- **Wide Bottom (3 Standard Outputs)**: **SARIF 2.1.0** (`report.sarif.json` for GitHub Code Scanning), **OpenVEX** (`vex.openvex.json` with evidence-backed `not_affected` / `affected` verdicts), and **`risk_delta.json`** + Markdown PR diff gate.

### 12.3 N7 Stage Milestones (`N7-0`..`N7-4`)

- **N7-0 Hygiene & Modularity Gate**: Slim `impact_router.py` (`667 -> <= 500 LOC`), extract `chain_codec.py`, unify CLI/MCP incremental deduce entrypoints, and promote `_package_import_patterns` to a shared utility.
- **N7-1 Open-Standard Finding & SBOM Ingestion**: Implement stdlib adapters for **SARIF 2.1.0**, **CycloneDX 1.5+ (SBOM/VEX)**, and **OCSF (`2002`/`2003`)** with vendor-neutral zero-token fixtures (see [INPUT_SPEC.md](INPUT_SPEC.md) §6).
- **N7-2 Universal Evaluated IaC & Gateway/Policy IR**: Parse `terraform show -json` / `terraform.tfstate` and rendered K8s manifests into `CloudResource` / `Exposure` / `PolicyRule`, and normalize reverse-proxy/gateway configs into `IngressRoute` / `PolicyRule`.
- **N7-3 Standard Outputs & GitHub Native CI Loop**: Ship `wallfacer export --format sarif|openvex`, `RiskDelta` PR comment renderer, and a reusable GitHub Action workflow closing the PR security feedback loop.
- **N7-4 Community Collector Plugin Boundary**: Define the `wallfacer.collectors` Python `entry_points` contract and one reference offline-export adapter template so commercial tool users can contribute connectors without bloating core.

### 12.4 Standing Engineering Discipline

- Enforce `scripts/budget_report.py` on every PR (`SOFT_FILE_LOC = 500`, `TOTAL_LOC_BUDGET = 72603`; current `main`: **`72,579 / 72,603 LOC` across `188` source modules**, tests: `61,360 LOC` across `151` files); never re-introduce heavyweight core runtime dependencies.
- Maintain 1:1 EN/ZH documentation parity (`make docs-guard`) in the same PR as any contract or roadmap change.
- Every new open-standard adapter must ship with an anonymized zero-token CI fixture asserting exact node/edge alignment and incremental `RiskDelta` stability.
