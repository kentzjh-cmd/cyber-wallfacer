# Execution Task Board (Live Task Board)

> **Baseline**: @ `e107cf4` / `v0.8.1` (after Gogs lab defect fixes D1–D4).
> **Document status**: v0.9 — live board for stages N1–N4. Delivered milestones M1–M16-A are archived in [DELIVERED_MILESTONES.md](DELIVERED_MILESTONES.md).
> **Companion documents**: [PRD](PRD.md) · [Architecture](ARCHITECTURE.md) · [Iteration plan](ITERATION_PLAN.md) · [Delivered milestones](DELIVERED_MILESTONES.md) · [Technical-debt register](TECHDEBT.md) · [Repository conventions](../AGENTS.md)

---

## 0. Board Conventions

- **Task IDs** are `N<stage>-<n>`. Stage scope and rationale live in [ITERATION_PLAN.md](ITERATION_PLAN.md); normative requirements live in [PRD.md](PRD.md) §6.
- **Status labels**: `🔜 Next` (ready to start), `🚧 In progress`, `📋 Planned`, `✅ Done`, `❄️ Frozen`, `❌ Dropped`.
- **One task in progress at a time** unless the tasks are explicitly marked parallel-safe.
- **A task is done only when** its acceptance criteria pass, tests cover the new contract, English and Chinese documents stay in mirror parity, and `CHANGELOG.md` records user-visible changes.
- **Target contracts are not delivered facts.** A task that introduces a target contract must keep legacy fields readable and label new behavior as target until tests prove it.

---

## 1. Stage Overview

| Stage | Priority | Theme | Release (tentative) | Board section | Exit gate |
| --- | --- | --- | --- | --- | --- |
| **N1** | P0 | Semantic correction for real attack chains — **✅ complete (`N1-1a`..`N1-6`)** | `v0.9.0` | §2 Current stage board | PRD §7.2 items 1–4 and 8–11; 20/20 eval unchanged; offline fixture (including a non-code workspace) green in CI — all met |
| **N2** | P1 | MCP-first usability and productization | `v0.10.0` | §3 N2 planned board | MCP layer-signal & corridor tools first (`N2-5`); no-Docker guided path on an unmodified repo or non-code IaC/K8s/Trivy directory |
| **N3** | P1 | Evidence and state continuity | `v0.10.x` | §4 N3 planned board | PRD §7.2 items 5–6; stateful closure replay; action-instance cut cost and K8s advisory action types |
| **N4** | P2 | Layer parity and stage depth | `v0.11.0` | §5 N4 planned board | PRD §7.2 item 12 (`L13`); per-layer metrics on real products; online read-only cloud/K8s layer |

---

## 2. Current Stage Board — N1 (Semantic Correction)

| ID | Status | Priority | Task | PRD / ARCH ref | Depends on | Target files | Acceptance | Delivery record |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| **N1-1a** | ✅ Done | P0 | Explicit anchor roles (terminal/high-value, exposure/defect, control-context modifier), Crown Jewels as a first-class input, corridor-vs-attack-chain confluence rule, and 4 zero-token defect assertions | PRD §6.1, §6.11, §3.1; ARCH §4.3, §9.2 L7, L11 | — | `src/wallfacer/models.py`, `src/wallfacer/deduction/engine.py`, `src/wallfacer/deduction/engine_impact.py`, `src/wallfacer/workspace/discovery.py`, `src/wallfacer/closure/planner.py` | Every anchor declares a role: reverse deduction from terminal/high-value targets builds **potential exposure corridors** (Assume Breach context without judging IAM business intent); an `AttackChain` is instantiated only when a corridor confluences with an exposure/defect primitive; control-context modifiers never originate a chain; discovery proposes crown-jewel candidates and impact assessment grades high-value targets; zero-token tests assert no `code_sink` fallback for unrecognized anchor types, exposure/control anchors stay in the Choke-Point controllable-node set, control-gap signals form no chain alone, and defect-free corridors stay corridors; 20/20 eval unchanged | Implemented (`AnchorRole`, `ExposureCorridor`, `deduce_exposure_corridors()`, graded `assess_impact()`, discovery `crown_jewel_candidates`, planner controllable-set fix); tested by `tests/test_n1_anchor_roles.py`; 20/20 eval unchanged |
| **N1-1b** | ✅ Done | P0 | All-layer `RiskSignal` contract and enumeration ranked by reachability to a high-value target plus per-layer caps, `unconsumed_signals` exposure, and staged switch to `deduce_all_signals()` default | PRD §6.1, §3.1; ARCH §4.2–§4.3, §9.2 L7 | N1-1a | `src/wallfacer/deduction/signals.py` (new), `src/wallfacer/deduction/engine.py`, `src/wallfacer/service/pipeline.py`, `src/wallfacer/service/gaps.py`, `src/wallfacer/cli/app.py`, `src/wallfacer/cli/commands/run.py` | Signals from exposure/identity/baseline/CVE/EDR/WAF/code sink are enumerated, deduplicated, ranked by reachability to high-value targets and impact level, and capped per layer as a volume safeguard; `unconsumed_signals` is reported in `gaps`/`coverage`; a workspace with no code layer yields ranked chains; caps are validated on Gogs/eval before switching default; `deduce_all_sinks()` stays available; 20/20 eval unchanged | Implemented (`signals.py` `RiskSignal`/`DEFAULT_SIGNAL_CAPS`/`SignalRanking`/`enumerate_risk_signals`/`rank_signals`/`unconsumed_signal_summary`; `engine.deduce_all_signals()`; `pipeline.deduce(detect_mode='signals'|'sinks', signal_caps=...)`; gaps `unconsumed_signals`); tested by `tests/test_n1_signals.py`; 20/20 eval unchanged |
| **N1-2** | ✅ Done | P0 | Three-state gate epistemic model (`configured`/`effective`/`verified`) + environment `scope` + evidence-graded epistemic state + run-level pruning invalidation | PRD §6.2, §6.8; ARCH §5.3, §5.7, §9.2 L2–L3 | N1-1b | `src/wallfacer/models.py`, `src/wallfacer/deduction/engine_gates.py`, `src/wallfacer/deduction/engine_p3.py`, `src/wallfacer/deduction/engine.py`, `src/wallfacer/deduction/policies.py`, `src/wallfacer/workspace/runs.py`, `src/wallfacer/service/gaps.py`, `src/wallfacer/cli/render.py`, `src/wallfacer/cli/sarif.py` | `ControlGate` reports epistemic state and `scope`; pure `configured` never prunes, mitigates, or closes; `effective` with applicability/bypass analysis and recorded `scope` may prune or map to legacy `MITIGATED` without closing or emitting `SANDBOX_CONFIRMED` (keeping 20/20 eval green); only `verified` closes or empirically confirms; the epistemic state is evidence-graded, so an `effective` verdict must carry the applicability/bypass-analysis evidence that justifies it (a bare `epistemic_state` field is a defect, because `enforce_verdict_evidence` only checks that a verdict has evidence); pruning decisions record gate/evidence/`scope` and invalidate on alignment or snapshot fingerprint change (`L13` per-layer timestamp invalidation deferred to `N4-0`); tests cover all transitions | Implemented (`EpistemicState`, `ControlGate.epistemic_state`/`scope`/`resolved_epistemic_state`, `AttackChain.is_blocked`/`blocking_gate` gate on `allows_prune`, `PruningDecision` + `build_pruning_decision()`, `enforce_epistemic_grading()`, `invalidate_stale_pruning_decisions()`); tested by `tests/test_n1_gates.py`; 20/20 eval unchanged |
| **N1-3** | ✅ Done | P0 | Orthogonal `reachability` × `exploitability` chain state; no single-node chain without a backward path; exclude `no_route` chains from risk weights | PRD §6.3; ARCH §5.4, §9.2 L4, L11 | N1-2 | `src/wallfacer/models.py`, `src/wallfacer/deduction/engine.py`, `src/wallfacer/closure/planner.py`, `src/wallfacer/cli/render.py`, `src/wallfacer/cli/sarif.py`, `src/wallfacer/service/gaps.py` | `no_route` chains are never reported `exploitable` and do not contribute to Choke-Point ranking; an anchor with no backward path yields `reachability = no_route` plus a coverage gap instead of a fabricated single-node `[anchor]` chain; both axes appear in JSON/SARIF/report; legacy `ChainStatus` maps cleanly | Implemented (`Reachability`/`Exploitability`, `AttackChain.reachability`/`exploitability`, no-path anchors become `no_route` marker chains, `deduce_chains(allow_single_node_fallback=False)` retains the legacy fallback for `deduce_all_sinks`/eval, `gap-no-route-*` coverage gap, `rank_choke_points` excludes `no_route`); tested by `tests/test_n1_reachability.py`; 20/20 eval unchanged |
| **N1-4** | ✅ Done | P1 | Typed attack-transition table for forward, backward, and blast-radius traversal with deterministic path weights, and a Choke-Point candidate set derived from typed transition paths only | PRD §6.7, §6.11; ARCH §4.4, §9.2 L5, L12 | N1-3 | `src/wallfacer/graph/__init__.py`, `src/wallfacer/deduction/engine_paths.py`, `src/wallfacer/deduction/engine_impact.py`, `src/wallfacer/closure/planner.py` | Traversal uses an explicit allowlist per relation type; non-traversable context edges no longer inflate blast radius; paths are deterministically ranked; the Choke-Point controllable-node candidate set comes from typed attack-transition paths only, so blast-radius over-approximation no longer inflates `cut_ratio` / `cumulative_cut_ratio` | Implemented (`graph/transitions.py` typed allowlist + weights + `typed_blast_radius_nodes`/`typed_path_node_ids`/`rank_paths_by_transition_weight`; `deduction/transitions.py` compatibility shim; `engine_paths.find_forward_paths` and `engine_impact.collect_typed_blast_radius` use the allowlist; `planner._collect_chain_choke_candidates` draws from typed transition paths only; `tests/test_n1_transitions.py`); 20/20 eval unchanged |
| **N1-5** | ✅ Done | P0 | Real-product precision baseline: offline five-layer snapshots and annotated Gogs/SearXNG fixtures plus a non-code workspace fixture, runnable on stdlib `SecurityGraph` with zero Docker in CI | PRD §6.9, §7.2 items 4 and 10; ARCH §10, §9.2 L9 | N1-3 | `benchmarks/real/` (new), Gogs regression harness, `.github/workflows/` | Offline snapshot fixture runs on every PR without Docker and reports per-layer recall/precision and noise reduction (reflecting N1-2 gates and N1-3 `no_route` exclusion) with a reproducible command; the fixture set includes a non-code workspace (Terraform/K8s/IAM snapshots) so PRD §7.2 criterion 1 is verifiable outside code repositories; live Docker/Neo4j lab harness remains optional | Implemented (`benchmarks/real/fixtures.json` + `README.md`, `src/wallfacer/service/real_baseline.py` `run_fixture_suite()`/`evaluate_fixture()`, `scripts/run_real_product_baseline.py`, CI step "Run offline real-product precision baseline (no Docker)", `tests/test_n1_real_baseline.py`); fixtures: Gogs v0.14.4, SearXNG, and the non-code K8s/IAM/CI workspace; 20/20 eval unchanged |
| **N1-6** | ✅ Done | P0 | Eval refresh, documentation and mirror sync, and CHANGELOG entry for N1 contracts | PRD §7.2; ARCH §10 | N1-1a..N1-5 | `benchmarks/eval/*` (new suite file), `docs/*`, `docs/zh/*`, `CHANGELOG.md` | New zero-token cases cover signals, caps, `unconsumed_signals`, anchor-role correctness and corridor confluence, three-state gates, evidence grading, run-level pruning invalidation, orthogonal state, transitions, and Choke-Point candidate-set soundness; the existing 20/20 suite is untouched; `make docs-guard` passes | Implemented (`benchmarks/eval/n1_contract_cases.json` + `tests/test_n1_contract_eval.py` covering 19 N1 contract cases; docs/mirror sync for N1-1a..N1-5; CHANGELOG N1 entries; `make docs-guard` passes); 20/20 untouched |

---

## 3. Planned Board — N2 (MCP-First Usability and Productization)

| ID | Status | Priority | Task | PRD / ARCH ref | Depends on | Target files | Acceptance |
| --- | --- | --- | --- | --- | --- | --- | --- |
| **N2-5** | 📋 Planned | P0 | **(First in N2 — MCP-first usability)** MCP tools for layer signals, potential exposure corridors, `unconsumed_signals`, and context queries | PRD §1, §5; ARCH §7.2 | N1-1b | `src/wallfacer/cli/mcp_server.py` | External agents can query layer signals, potential exposure corridors, `unconsumed_signals`, coverage, and gaps over stdio JSON-RPC immediately after N1-1b |
| **N2-1** | 📋 Planned | P1 | No-Docker onboarding path from an unmodified repository **or non-code IaC/K8s/Trivy snapshot directory** to a ranked risk report, with non-HTTP remediations labelled advisory / not closable | PRD §4, §6.1, §6.11; ARCH §8, §6.6, §9.2 L12 | N1-6 | `src/wallfacer/cli/`, `src/wallfacer/service/onboarding.py`, `src/wallfacer/closure/planner.py`, docs | One guided command path works on a fresh machine without Docker for both code repos and non-code IaC/K8s/Trivy directories, producing a ranked report with explicit coverage gaps; non-HTTP remediations (`sg_tighten` / `iam_least_privilege` / `baseline_harden` / `edr_policy_harden`) are labelled advisory and not closable under the current HTTP-only verification contract instead of being presented as guaranteed or closable options |
| **N2-2** | 📋 Planned | P1 | PR gate and GitHub Action: diff-aware gating, baseline suppression, SARIF upload | PRD §5; ARCH §8 | N2-1 | `.github/workflows/`, `src/wallfacer/cli/sarif.py`, new diff gate module | Only newly introduced reachable risks fail the gate; SARIF uploads cleanly; existing findings can be baselined |
| **N2-3** | 📋 Planned | P1 | Decision-first report: noise reduction, confirmed chains, anchoring rate, closure proofs, and Top Choke Points | PRD §5, §6.11, §7; ARCH §8, §6.6, §9.2 L12 | N1-6 | `src/wallfacer/cli/render.py`, `src/wallfacer/web/` | The report first screen shows the five decision views before raw findings, including Top Choke Points with the share of high-risk paths each one cuts; Choke Points are already computed by the default pipeline and rendered above the chains, so this is contract pinning with golden tests for CLI and Web rather than new rendering work |
| **N2-4** | 📋 Planned | P1 | Layer-first Web context matrix | PRD §3, §5; ARCH §8 | N1-6 | `src/wallfacer/web/` | The workbench shows per-layer coverage, signal sources, control posture, and gaps in one view |
| **N2-6** | 📋 Planned | P1 | Packaging, quickstart, and documentation mirror updates | PRD §5; ARCH §8 | N2-1..N2-5 | `pyproject.toml`, `README.md`, `docs/*`, `docs/zh/*` | A clean wheel install follows the quickstart without extra dependencies; mirrors stay in parity |

---

## 4. Planned Board — N3 (Evidence and State Continuity)

| ID | Status | Priority | Task | PRD / ARCH ref | Depends on | Target files | Acceptance |
| --- | --- | --- | --- | --- | --- | --- | --- |
| **N3-1** | 📋 Planned | P1 | Layered anchor verification: config quote, cloud/K8s read-only receipt, runtime observation window | PRD §6.6; ARCH §6.2, §9.2 L8 | N1-6 | `src/wallfacer/agentcore/confinement.py`, `src/wallfacer/models.py`, new anchor verifiers | Each layer produces a verifiable anchor with hash/line range or receipt window; non-code anchors are graded and reported like code anchors |
| **N3-2** | 📋 Planned | P1 | `ChainStep` capability model: precondition, primitive, controls, postcondition/capability delta | PRD §6.4; ARCH §5.1, §9.2 L1 | N1-4 | `src/wallfacer/models.py`, `src/wallfacer/deduction/engine.py`, `src/wallfacer/cli/render.py`, `src/wallfacer/cli/sarif.py` | Chain steps carry typed capabilities; legacy chains without steps still load and render |
| **N3-3** | 📋 Planned | P1 | Attach M15 stateful receipts to chain steps as postcondition evidence | PRD §6.4, §6.8; ARCH §6.3, §6.5, §9.2 L1 | N3-2 | `src/wallfacer/agentcore/session_tools.py`, `src/wallfacer/sandbox/http_session.py`, `src/wallfacer/workspace/runs.py` | Receipts bind to step IDs; run artifacts remain backward-compatible; step-level evidence appears in reports |
| **N3-4** | 📋 Planned | P1 | M16-B anchoring policy: thresholds and gating rules for layered anchoring and runtime observations | PRD §6.6; ARCH §6.2, §9.2 L8 | N3-1 | `src/wallfacer/agentcore/`, `src/wallfacer/service/gaps.py` | Anchoring rate and unanchored-observation gaps use layered rules; thresholds are configurable and tested |
| **N3-5** | 📋 Planned | P1 | Stateful multi-step closure evaluation (for example leak → credential → privileged action) | PRD §7.2 item 5; ARCH §6.5–§6.6, §9.2 L1/L10 | N3-2, N3-3 | `benchmarks/eval/` (new stateful suite), `src/wallfacer/closure/planner.py` | A multi-step chain is represented as one chain, verified with receipts, and closed with benign-control preservation |
| **N3-6** | 📋 Planned | P1 | Action-instance cut cost, Kubernetes advisory action types, and cross-layer AND/OR cut-leverage modelling after `ChainStep` | PRD §6.11; ARCH §6.6, §9.2 L12 | N3-2, N1-4 | `src/wallfacer/closure/planner.py`, `src/wallfacer/closure/brief.py`, `src/wallfacer/models.py` | `_CHOKE_POINT_SPEC` node-type constants are replaced by action-instance cost (rule count, affected workloads, blast surface) so "N rules at the edge" and "one cut at a shared control" are comparable; Kubernetes `NetworkPolicy` and RBAC bindings get their own advisory remediation action types; cross-layer minimum-cut / set-cover modelling honours `ChainStep` preconditions so `requires_all` conditions no longer over-approximate single-point leverage; non-HTTP remediations stay explicitly advisory (no heavy offline policy simulator) |

---

## 5. Planned Board — N4 (Layer Parity and Stage Depth)

| ID | Status | Priority | Task | PRD / ARCH ref | Depends on | Target files | Acceptance |
| --- | --- | --- | --- | --- | --- | --- | --- |
| **N4-0** | 📋 Planned | P2 | Per-layer context freshness, cross-layer time-drift gap, and pruning invalidation keyed on per-layer timestamps (prerequisite for live connectors) | PRD §6.10, §6.8; ARCH §3.4, §9.2 L13 | N1-6 | `src/wallfacer/models.py`, `src/wallfacer/workspace/runs.py`, `src/wallfacer/service/gaps.py`, `src/wallfacer/deduction/engine.py` | Each layer records a snapshot timestamp and collection mode (offline vs. live); a cross-layer time-drift gap is reported when the spread exceeds threshold; `effective` claims and pruning decisions on time-skewed paths degrade or invalidate; pruning invalidation is keyed on per-layer timestamps |
| **N4-1** | 📋 Planned | P2 | Online read-only cloud/K8s connectors (`Describe*`/`Get*`/`List*` only) | PRD §4; ARCH §3.3 | N4-0 | `src/wallfacer/collectors/live/` | Connectors perform read-only calls only, reference credentials by env-var name, and are covered by offline mock tests |
| **N4-2** | 📋 Planned | P2 | ATT&CK-aligned stage vocabulary and precondition metadata (absorbs former N1-5) | PRD §6.5; ARCH §5.5, §9.2 L6 | N3-2 | `src/wallfacer/models.py`, [ARCHITECTURE.md](ARCHITECTURE.md) §5.5 | Stage names cover execution, credential access, discovery, command-and-control, collection/exfiltration, and impact; optional preconditions evaluate without breaking P1→P2→P3 order; legacy stage values still load |
| **N4-3** | 📋 Planned | P2 | Composed multi-vulnerability chaining across layers | PRD §6.4; ARCH §5.1, §9.2 L1 | N3-5 | `src/wallfacer/deduction/`, `src/wallfacer/closure/` | Two or more vulnerabilities compose through capability handoff into one chain with receipts |
| **N4-4** | 📋 Planned | P2 | Per-layer precision/recall evaluation on real products and optional empirical tiers | PRD §7.2; ARCH §10, §9.2 L10 | N1-5, N3-5 | `benchmarks/`, `docs/BENCHMARK.md` | Per-layer metrics are published for at least two real products; optional empirical tiers stay labelled below `compose`/`lab` |

---

## 6. Cross-Task Guardrails

| Guardrail | Enforcement |
| --- | --- |
| Deterministic core, zero LLM calls | `make check` and `wallfacer-core-eval-v1` run offline; LLM remains optional BYOK |
| Pure stdlib core packages | `tests/test_architecture_guard.py` and dependency-layering rules |
| Read-only production collectors | One login handshake plus GET requests; only `lab/waf.py` may mutate a declared lab WAF |
| Evidence-backed verdicts | `enforce_verdict_evidence`, `AttackChain.mark_closed`, tier limits on `SANDBOX_CONFIRMED` |
| Backward-compatible serialization | Additive fields with legacy mapping; golden tests for `chains.json`, SARIF, MCP, Web |
| Documentation parity | English and Chinese mirrors updated in the same change; `make docs-guard` |
| Context fidelity | Extractor/alignment changes require an unmodified-upstream regression run with before/after counts |
| Technical-debt repayment on contact | When touching a hotspot listed in [TECHDEBT.md](TECHDEBT.md) (e.g., `cli/mcp_server.py:_dispatch_tool`, `cli/commands/run.py:handle_pipeline`, `workspace/runs.py:_build_run_record`, `deduction/engine_p3.py:evaluate_p3_gates`, `closure/planner.py:plan_remediations`, `cli/render.py:_render_report`, `service/onboarding.py:check_workspace_readiness`), split narrowly where reviewability improves (no blanket campaign) |

---

## 7. Frozen and Dropped List

| Item | Scope | Status | Rationale |
| --- | --- | --- | --- |
| Heavyweight lab expansion | New KVM/container templates, `lab/builder.py` / `target.py` expansion | ❄️ Frozen | Infrastructure orchestration must not displace core reasoning |
| Graph database expansion | Extending heavyweight Neo4j Cypher queries for single-project analysis (interface and CI baseline unchanged) | ❄️ Frozen | stdlib `SecurityGraph` covers single-project traversal |
| Non-core platform infrastructure | Cross-run memory store, Web SSE/OpenAPI/UI beautification, worker concurrency rewrite, standalone ADR, new runtime dependencies | ❌ Dropped | Keeps the zero-dependency deterministic core and the shortest product path |
| Sandbox form expansion | Original SB-1..SB-6, new lab templates, separate probe contract | ❄️ Converged-Superseded | Executed through L0/L1/L2/L3 of [SANDBOX_PLAN.md](SANDBOX_PLAN.md); the L2 `compose-lite` executor stays frozen |

---

## 8. Decision Log

| Date | Decision | Rationale |
| --- | --- | --- |
| v0.9 rewrite | PRD and Architecture rewritten as a multi-layer context platform; code analysis is one layer | Matches the product's actual differentiator and the real-attack-chain evaluation |
| v0.9 rewrite | Delivered M1–M16-A boards moved to [DELIVERED_MILESTONES.md](DELIVERED_MILESTONES.md) | Keeps the live board focused on current stages |
| v0.9 rewrite | Release numbers for N1–N4 are tentative (`v0.9.0` / `v0.10.0` / `v0.10.x` / `v0.11.0`) | Personal project; schedule labels are not commitments |
| v0.9 review fix | Pure `configured` posture cannot prune, mitigate, or close; `effective` (with applicability/bypass analysis and recorded `scope`) may prune or map to legacy `MITIGATED` without closing or emitting `SANDBOX_CONFIRMED`; only `verified` closes or empirically confirms | Resolves the conflict between optimistic static posture and preserving `wallfacer-core-eval-v1` 20/20 unchanged |
| v0.9 review fix | Promoted Distribution & Productization to N2 ahead of Evidence & State Continuity (N3), and consolidated former `N1-5` (stage vocabulary) into `N4-2` | Puts the no-Docker path (for code repos and IaC/K8s/Trivy dirs) in front of users immediately after N1 and avoids changing `KillChainStage` before `ChainStep` exists |
| v0.9 review fix | `no_route` chains are excluded from Choke-Point risk weights; N1-5 (offline real-product fixture) runs in CI without Docker after N1-3 | Keeps reachability and exploitability separate and makes real-product precision regression mandatory on every PR |
| v0.9 review fix | Anchors declare a role (terminal/high-value, exposure/defect, control-context modifier); ranking is driven by reachability to a high-value target and impact level, with per-layer caps as a volume safeguard; Crown Jewels become a first-class input | The product differentiator is reverse deduction from important attack chains, so signal flattening across layers must not replace the high-value reverse trunk |
| v0.9 review fix | Anchor-role correctness is asserted by zero-token tests (no `code_sink` fallback, no single-node chain without a route, anchors never excluded from the controllable set, no control-gap chain); N1-5 adds a non-code fixture | These are current code defects, not review prose; criterion 1 is otherwise unverifiable outside code repositories |
| v0.9 review fix | Choke-Point soundness is split: candidate set and action-instance cost in N1-4/N3-6, cross-layer AND/OR min-cut after `ChainStep` (N3-2); non-HTTP remediations are labelled not closable from N2-1 | Cut leverage depends on step preconditions, and a pure IaC/K8s workspace must not be offered closures that HTTP-only verification can never reach |
| v0.9 review fix | Epistemic state is evidence-graded in N1-2; per-layer collection timestamps, cross-layer time-drift gap, and per-layer invalidation (`L13`) are deferred to `N4-0` ahead of live connectors (`N4-1`) | Keeps N1 focused on core semantic correction while ensuring per-layer freshness lands before live and offline layers are mixed |
| v0.9 alignment | Split `N1-1` into `N1-1a` (anchor roles + corridor-vs-chain confluence) and `N1-1b` (all-layer caps + default cutover); pure topological paths to high-value targets without a defect primitive stay **potential exposure corridors** rather than `EXPLOITABLE` chains; cross-layer cutting is explicitly advisory (no heavy non-HTTP simulator in `N3-6`); promote `N2-5` MCP tools to first in N2 | The tool cannot judge whether an IAM configuration matches legitimate business intent, cutting recommendations do not promise production guarantees, and MCP usability is prioritized alongside cross-layer risk discovery without rigid persona lock-in |

---

## 9. Delivered Baseline

M1–M16-A, the Sprint 1–4 planning era, the Gogs D1–D4 fix records, and the completed task archive are preserved in [DELIVERED_MILESTONES.md](DELIVERED_MILESTONES.md). Current product contracts live in [PRD.md](PRD.md) §6 and [ARCHITECTURE.md](ARCHITECTURE.md) §4–§6.
