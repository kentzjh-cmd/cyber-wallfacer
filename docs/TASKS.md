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
| **N1** | P0 | Semantic correction for real attack chains | `v0.9.0` | §2 Current stage board | PRD §7.2 items 1–4 and 8–12; 20/20 eval unchanged; offline fixture (including a non-code workspace) green in CI |
| **N2** | P1 | Distribution and productization | `v0.10.0` | §3 N2 planned board | No-Docker guided path on an unmodified repo or non-code IaC/K8s/Trivy directory |
| **N3** | P1 | Evidence and state continuity | `v0.10.x` | §4 N3 planned board | PRD §7.2 items 5–6; stateful closure replay; action-instance cut cost and a declared non-HTTP closure contract |
| **N4** | P2 | Layer parity and stage depth | `v0.11.0` | §5 N4 planned board | Per-layer metrics on real products; online read-only cloud/K8s layer |

---

## 2. Current Stage Board — N1 (Semantic Correction)

| ID | Status | Priority | Task | PRD / ARCH ref | Depends on | Target files | Acceptance | Delivery record |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| **N1-1** | 🔜 Next | P0 | `RiskSignal` contract with explicit anchor roles (terminal/high-value, exposure/defect, control-context modifier), all-layer signal enumeration ranked by reachability to a high-value target plus per-layer caps, `unconsumed_signals` exposure, Crown Jewels as a first-class input, and staged switch to `deduce_all_signals()` default | PRD §6.1, §6.11, §3.1; ARCH §4.2–§4.3, §9.2 L7, L11 | — | `src/wallfacer/models.py`, `src/wallfacer/deduction/signals.py` (new), `src/wallfacer/deduction/engine.py`, `src/wallfacer/deduction/engine_impact.py`, `src/wallfacer/workspace/discovery.py`, `src/wallfacer/closure/planner.py`, `src/wallfacer/service/pipeline.py`, `src/wallfacer/service/gaps.py`, `src/wallfacer/cli/app.py`, `src/wallfacer/cli/commands/run.py`, `src/wallfacer/cli/mcp_server.py` | Every anchor declares a role: terminal/high-value anchors are the default reverse-deduction trunk, exposure/defect signals start a chain only when they connect to a terminal anchor or a modelled impact, and control-context modifiers never originate a chain; ranking is driven by reachability to a high-value target and impact level, with per-layer caps as a volume safeguard on top; signals from exposure/identity/baseline/CVE/EDR/WAF/code sink are enumerated, deduplicated, and capped; `unconsumed_signals` is reported in `gaps`/`coverage`; discovery proposes crown-jewel candidates for confirmation, impact assessment grades high-value targets instead of a binary `CROWN_JEWEL` check, and reverse deduction from declared targets joins the default path; zero-token tests assert that an unrecognized anchor type does not fall back to `code_sink`, that exposure/control anchors stay in the Choke-Point controllable-node set, and that a control-gap signal forms no chain alone; a workspace with no code layer yields ranked chains; caps are validated on Gogs/eval before switching default; `deduce_all_sinks()` stays available; 20/20 eval unchanged | — |
| **N1-2** | 📋 Planned | P0 | Three-state gate epistemic model (`configured`/`effective`/`verified`) + environment `scope` + evidence-graded epistemic state + per-layer freshness with a cross-layer time-drift gap + pruning invalidation keyed on per-layer timestamps | PRD §6.2, §6.8, §6.10; ARCH §3.4, §5.3, §5.7, §9.2 L2–L3, L13 | N1-1 | `src/wallfacer/models.py`, `src/wallfacer/deduction/engine_gates.py`, `src/wallfacer/deduction/engine_p3.py`, `src/wallfacer/deduction/engine.py`, `src/wallfacer/deduction/policies.py`, `src/wallfacer/workspace/runs.py`, `src/wallfacer/service/gaps.py`, `src/wallfacer/cli/render.py`, `src/wallfacer/cli/sarif.py` | `ControlGate` reports epistemic state and `scope`; pure `configured` never prunes, mitigates, or closes; `effective` with applicability/bypass analysis and recorded `scope` may prune or map to legacy `MITIGATED` without closing or emitting `SANDBOX_CONFIRMED` (keeping 20/20 eval green); only `verified` closes or empirically confirms; the epistemic state is evidence-graded, so an `effective` verdict must carry the applicability/bypass-analysis evidence that justifies it (a bare `epistemic_state` field is a defect, because `enforce_verdict_evidence` only checks that a verdict has evidence); each layer records a collection timestamp and mode, a cross-layer time-drift gap is reported when the spread exceeds the threshold, and `effective` claims plus pruning decisions on time-skewed paths degrade or invalidate; pruning invalidation is keyed on per-layer timestamps rather than a run-level fingerprint alone; tests cover all transitions | — |
| **N1-3** | 📋 Planned | P0 | Orthogonal `reachability` × `exploitability` chain state; no single-node chain without a backward path; exclude `no_route` chains from risk weights | PRD §6.3; ARCH §5.4, §9.2 L4, L11 | N1-2 | `src/wallfacer/models.py`, `src/wallfacer/deduction/engine.py`, `src/wallfacer/closure/planner.py`, `src/wallfacer/cli/render.py`, `src/wallfacer/cli/sarif.py`, `src/wallfacer/service/gaps.py` | `no_route` chains are never reported `exploitable` and do not contribute to Choke-Point ranking; an anchor with no backward path yields `reachability = no_route` plus a coverage gap instead of a fabricated single-node `[anchor]` chain; both axes appear in JSON/SARIF/report; legacy `ChainStatus` maps cleanly | — |
| **N1-4** | 📋 Planned | P1 | Typed attack-transition table for forward, backward, and blast-radius traversal with deterministic path weights, and a Choke-Point candidate set derived from typed transition paths only | PRD §6.7, §6.11; ARCH §4.4, §9.2 L5, L12 | N1-3 | `src/wallfacer/graph/__init__.py`, `src/wallfacer/deduction/engine_paths.py`, `src/wallfacer/deduction/engine_impact.py`, `src/wallfacer/closure/planner.py` | Traversal uses an explicit allowlist per relation type; non-traversable context edges no longer inflate blast radius; paths are deterministically ranked; the Choke-Point controllable-node candidate set comes from typed attack-transition paths only, so blast-radius over-approximation no longer inflates `cut_ratio` / `cumulative_cut_ratio` | — |
| **N1-5** | 📋 Planned | P0 | Real-product precision baseline: offline five-layer snapshots and annotated Gogs/SearXNG fixtures plus a non-code workspace fixture, runnable on stdlib `SecurityGraph` with zero Docker in CI | PRD §6.9, §7.2 items 4 and 10; ARCH §10, §9.2 L9 | N1-3 | `benchmarks/real/` (new), Gogs regression harness, `.github/workflows/` | Offline snapshot fixture runs on every PR without Docker and reports per-layer recall/precision and noise reduction (reflecting N1-2 gates and N1-3 `no_route` exclusion) with a reproducible command; the fixture set includes a non-code workspace (Terraform/K8s/IAM snapshots) so PRD §7.2 criterion 1 is verifiable outside code repositories; live Docker/Neo4j lab harness remains optional | — |
| **N1-6** | 📋 Planned | P0 | Eval refresh, documentation and mirror sync, and CHANGELOG entry for N1 contracts | PRD §7.2; ARCH §10 | N1-1..N1-5 | `benchmarks/eval/*` (new suite file), `docs/*`, `docs/zh/*`, `CHANGELOG.md` | New zero-token cases cover signals, caps, `unconsumed_signals`, anchor-role correctness, three-state gates, evidence grading, per-layer freshness, pruning invalidation, orthogonal state, transitions, and Choke-Point candidate-set soundness; the existing 20/20 suite is untouched; `make docs-guard` passes | — |

---

## 3. Planned Board — N2 (Distribution and Productization)

| ID | Status | Priority | Task | PRD / ARCH ref | Depends on | Target files | Acceptance |
| --- | --- | --- | --- | --- | --- | --- | --- |
| **N2-1** | 📋 Planned | P1 | No-Docker onboarding path from an unmodified repository **or non-code IaC/K8s/Trivy snapshot directory** to a ranked risk report, with non-HTTP remediations labelled as not closable | PRD §4, §6.1, §6.11; ARCH §8, §6.6, §9.2 L12 | N1-6 | `src/wallfacer/cli/`, `src/wallfacer/service/onboarding.py`, `src/wallfacer/closure/planner.py`, docs | One guided command path works on a fresh machine without Docker for both code repos and non-code IaC/K8s/Trivy directories, producing a ranked report with explicit coverage gaps; non-HTTP remediations (`sg_tighten` / `iam_least_privilege` / `baseline_harden` / `edr_policy_harden`) are labelled not closable under the current HTTP-only verification contract instead of being presented as closable options |
| **N2-2** | 📋 Planned | P1 | PR gate and GitHub Action: diff-aware gating, baseline suppression, SARIF upload | PRD §5; ARCH §8 | N2-1 | `.github/workflows/`, `src/wallfacer/cli/sarif.py`, new diff gate module | Only newly introduced reachable risks fail the gate; SARIF uploads cleanly; existing findings can be baselined |
| **N2-3** | 📋 Planned | P1 | Decision-first report: noise reduction, confirmed chains, anchoring rate, closure proofs, and Top Choke Points | PRD §5, §6.11, §7; ARCH §8, §6.6, §9.2 L12 | N1-6 | `src/wallfacer/cli/render.py`, `src/wallfacer/web/` | The report first screen shows the five decision views before raw findings, including Top Choke Points with the share of high-risk paths each one cuts; Choke Points are already computed by the default pipeline and rendered above the chains, so this is contract pinning with golden tests for CLI and Web rather than new rendering work |
| **N2-4** | 📋 Planned | P1 | Layer-first Web context matrix | PRD §3, §5; ARCH §8 | N1-6 | `src/wallfacer/web/` | The workbench shows per-layer coverage, signal sources, control posture, and gaps in one view |
| **N2-5** | 📋 Planned | P1 | MCP tools for layer signals, `unconsumed_signals`, and context queries | PRD §5; ARCH §7.2 | N1-1 | `src/wallfacer/cli/mcp_server.py` | External coding agents can query layer signals, `unconsumed_signals`, coverage, and gaps over stdio JSON-RPC |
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
| **N3-6** | 📋 Planned | P1 | Action-instance cut cost, Kubernetes action types, non-HTTP closure contract, and cross-layer AND/OR cut modelling after `ChainStep` | PRD §6.11; ARCH §6.6, §9.2 L12 | N3-2, N1-4 (the non-HTTP closure contract can start after N1-6) | `src/wallfacer/closure/planner.py`, `src/wallfacer/closure/brief.py`, `src/wallfacer/models.py`, new non-HTTP closure verifier | `_CHOKE_POINT_SPEC` node-type constants are replaced by action-instance cost (rule count, affected workloads, blast surface) so "N rules at the edge" and "one cut at a shared control" are comparable; Kubernetes `NetworkPolicy` and RBAC bindings get their own remediation action types; a non-HTTP remediation has a declared closure contract (declarative policy diff or offline policy simulation with a business-connectivity benign control); cross-layer minimum-cut / set-cover modelling honours `ChainStep` preconditions so `requires_all` conditions no longer over-approximate single-point leverage |

---

## 5. Planned Board — N4 (Layer Parity and Stage Depth)

| ID | Status | Priority | Task | PRD / ARCH ref | Depends on | Target files | Acceptance |
| --- | --- | --- | --- | --- | --- | --- | --- |
| **N4-1** | 📋 Planned | P2 | Online read-only cloud/K8s connectors (`Describe*`/`Get*`/`List*` only) | PRD §4; ARCH §3.3 | N1-6 | `src/wallfacer/collectors/live/` | Connectors perform read-only calls only, reference credentials by env-var name, and are covered by offline mock tests |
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
| v0.9 review fix | Per-layer collection timestamps, a cross-layer time-drift gap, and invalidation keyed on per-layer timestamps are N1-2 prerequisites; epistemic state is evidence-graded | Pruning invalidation must target the layer that changed, and `enforce_verdict_evidence` does not check that evidence reaches the claimed epistemic level |

---

## 9. Delivered Baseline

M1–M16-A, the Sprint 1–4 planning era, the Gogs D1–D4 fix records, and the completed task archive are preserved in [DELIVERED_MILESTONES.md](DELIVERED_MILESTONES.md). Current product contracts live in [PRD.md](PRD.md) §6 and [ARCHITECTURE.md](ARCHITECTURE.md) §4–§6.
