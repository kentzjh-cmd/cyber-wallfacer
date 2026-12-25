# Technical Debt Register

> This register lists the **measured** structural hotspots of `src/wallfacer/` that are
> known to be large or complex. It is a **register, not a task board**: entries are
> repaid **on demand**, when a change touches that function or when a defect is traced
> into it. There is deliberately **no campaign** to reduce every number below.
>
> The line numbers and complexity scores below were measured on `kentzjh-cmd/cyber-wallfacer`
> `v0.8.1` + Phase 4 (`P4-A`..`P4-D` + PR #151, post-`2ce8b94`), with `radon cc src/wallfacer -s -j`. Re-measure with:
>
> ```bash
> python3 -m radon cc src/wallfacer -s -j
> ```
>
> **Gate policy** (from [AGENTS.md](../AGENTS.md) section 4 and the Sprint 2 decision in
> [docs/ITERATION_PLAN.md](ITERATION_PLAN.md)): only the two rank-F hotspots
> `aligner.align` and `collaboration.run` were cleared as a targeted campaign, and
> Phase 4 (`P4-B` / `P4-D`) decomposed the former `cli/mcp_server.py` monolith
> (`2,525` LOC -> `<700` LOC modules under `cli/mcp/`) and quarantined the frozen
> dual-agent blackboard into `legacy/`. Every remaining entry is repaid opportunistically.

## 1. Complexity Hotspots (the 20 highest of the 325 functions with CC >= 15)

| Location | Function | Cyclomatic complexity | Lines |
| --- | --- | --- | --- |
| `cli/commands/run.py:260` | `handle_pipeline` | 165 | 980 |
| `collectors/cloud.py:348` | `_parse_k8s` | 111 | 276 |
| `cli/render.py:374` | `_render_report` | 87 | 341 |
| `deduction/code_audit.py:441` | `audit` | 82 | 405 |
| `workspace/runs.py:861` | `_build_run_record` | 82 | 114 |
| `agentcore/harness.py:515` | `run` | 80 | 402 |
| `agentcore/graph_tools.py:523` | `execute` | 80 | 281 |
| `agentcore/code_write_tools.py:193` | `execute` | 76 | 280 |
| `lab/template.py:515` | `validate_document` | 73 | 197 |
| `workspace/discovery.py:239` | `discover_workspace` | 72 | 290 |
| `deduction/engine_p3.py:38` | `evaluate_p3_gates` | 67 | 322 |
| `service/onboarding.py:478` | `check_workspace_readiness` | 66 | 247 |
| `agentcore/config_tools.py:1079` | `execute` | 63 | 241 |
| `sandbox/probe_profile.py:570` | `load_probe_profile` | 63 | 165 |
| `closure/brief.py:90` | `build_remediation_brief` | 57 | 163 |
| `service/gaps.py:126` | `analyze_workspace_gaps` | 56 | 365 |
| `cli/mcp/pipeline_tools.py:213` | `handle_run_pipeline` | 55 | 229 |
| `agentcore/llm.py:389` | `complete` | 54 | 211 |
| `agentcore/session_tools.py:637` | `execute` | 54 | 182 |
| `collectors/cloud.py:201` | `_parse_terraform` | 54 | 146 |

**Total functions with CC >= 15:** 325 across `src/wallfacer/`.

> The table above lists the 20 highest-complexity functions of those 325. Several
> functions share the same complexity score (ties at 82, 80, 63, and 54 — including
> `closure/planner.py:572` `_extract_chain_context` also at CC 54), so a
> re-measurement may swap entries at a tie or cut-off without invalidating the table:
> every row's location, function name, complexity value, and line count is a direct
> `radon` measurement. Notably, the former #1 hotspot `cli/mcp_server.py:_dispatch_tool`
> (CC 132) was retired by `P4-B`.

## 2. Largest Modules by Line Count (850 lines and above)

| Module | Lines | Note |
| --- | --- | --- |
| `models.py` | 1758 | Core domain models (`N1`–`N6`, `P4-A` frontier choke-point fields) |
| `web/server.py` | 1648 | Loopback workbench (`M14-4` coverage/lineage/choke-point API); read-only dashboard extracted (`#54`) |
| `agentcore/config_tools.py` | 1562 | Controlled config recon; decomposition candidate |
| `agentcore/code_tools.py` | 1480 | Confined workspace code navigation, search & context-window slicing |
| `legacy/blackboard.py` | 1410 | **Frozen / Quarantined (`P4-D`)** — opt-in `--collaborate` blackboard only; locked against new mainstream imports |
| `web/dashboard.py` | 1409 | Read-only progress, coverage, Choke-Point & SVG/Mermaid lineage dashboard (`M14-4`) |
| `collectors/code_go.py` | 1373 | Go extractor (`M8`, cross-package call resolution, Macaron groups & in-handler guards) |
| `agentcore/session_tools.py` | 1350 | Interactive stateful sandbox, multi-role diff & runtime observation anchoring tools (`M15`, `M16-A`, `N6`) |
| `legacy/collaboration.py` | 1320 | **Frozen / Quarantined (`P4-D`)** — opt-in `--collaborate` dual-agent engine only; single lazy entrypoint in `service/pipeline.py` |
| `deduction/code_audit.py` | 1315 | Bounded local source-code audit agent prioritized by graph risk (`N6` symmetry-violation hints) |
| `cli/commands/run.py` | 1272 | CLI `run` entrypoint wiring pipeline, frontier choke-points, verification & audit bundles |
| `closure/planner.py` | 1271 | Minimal-cost remediation & frontier-weighted Choke-Point planner (`P4-A`) |
| `service/pipeline.py` | 1233 | Shared workspace pipeline service (`M14-3` lineage & resume; single lazy entrypoint to `legacy/`) |
| `graph/aligner.py` | 1189 | Deterministic alignment rule table (`S2-4`, `M14-2`) |
| `workspace/runs.py` | 1137 | Redacted audit bundle, checkpoint & live progress persistence under `runs/<run_id>/` |
| `deduction/engine.py` | 1104 | `WallbreakerDeductionEngine` facade for deterministic P1->P2->P3 reverse deduction |
| `graph/neo4j_store.py` | 1092 | Neo4j `GraphStore` adapter with provenance-aware attribute ownership |
| `sandbox/live.py` | 1075 | Live HTTP sandbox facade; helpers split across `live_transport` / `live_verdict` / `live_probe` / `live_evidence` / `live_execution` / `live_observation` |
| `agentcore/llm.py` | 1039 | Pure-stdlib OpenAI-compatible HTTP client, SSE streaming, `ModelPool` & failover |
| `collectors/code_java.py` | 1035 | Java Spring extractor (`M8`, `JAVA-8` multi-hop BFS & permission annotations) |
| `collectors/code.py` | 1001 | Python / SARIF collector |
| `legacy/strategist_tools.py` | 987 | **Frozen / Quarantined (`P4-D`)** — legacy blackboard strategist tools only |
| `lab/builder.py` | 963 | Lab lifecycle; deliberately frozen for test expansion |
| `agentcore/graph_tools.py` | 940 | Graph query, WAF inspection, sandbox replay & controlled sibling-gate propagation (`P4-C`) |
| `collectors/cloud.py` | 939 | Read-only Cloud, IAM, Terraform & K8s IaC collector (`M14-2`) |
| `graph/config_recon.py` | 932 | Multi-turn autonomous configuration reconnaissance |
| `service/onboarding.py` | 926 | Guided Coding-Agent onboarding, readiness & optional layers |
| `agentcore/harness.py` | 919 | Auditable tool-calling harness with redaction, budget & context compaction |
| `sandbox/probe_profile.py` | 912 | Live probe profile contracts & bounded candidate selection (`M13-4`) |
| `workspace/manager.py` | 898 | Local workspace lifecycle, secret isolation & source synchronization |
| `sandbox/probe_synthesis.py` | 897 | Controlled probe synthesis; `synthesize_live_probe` split from CC 103 to CC 39 (`M13-4`) |
| `deduction/engine_gates.py` | 894 | Lateral, EDR, P2 & non-sink P2 control gate evaluation |
| `lab/render.py` | 866 | Verification environment rendering |
| `agentcore/confinement.py` | 855 | Workspace path confinement, secret filtering & code-anchor verification |
| `collectors/live/wazuh.py` | 853 | Read-only Wazuh manager adapter & paginated alert queries |
| `sandbox/runtime_cve.py` | 852 | Non-destructive dynamic P1–P3 CVE runtime verifier (`M10`) |

> Retired in `P4-B`: `cli/mcp_server.py` (previously 2,525 lines) is now a 28-line compatibility shim delegating to `cli/mcp/` modules, every one of which stays under 700 lines (enforced by `tests/test_p4b_mcp_modular_n6.py`).

Total `src/wallfacer/` size: **80 152 lines** (excluding `__pycache__`; `4 185` lines live inside the quarantined `legacy/` package).

## 3. Repayment Rules

1. **No blanket campaign.** Do not open a refactor whose only goal is lowering a number
   on this table.
2. **Repay on contact.** When a change modifies a listed function, keep the change
   focused; split only if the change is easier to review after the split.
3. **Do not regress the evaluation baseline.** Every repayment must keep `make eval` at
   20/20 with zero metric delta, and must not weaken `enforce_verdict_evidence`.
4. **Frozen scope stays frozen.** `lab/builder.py`, `lab/target.py`, and `legacy/` are
   explicitly frozen (see [docs/TASKS.md](TASKS.md) section 8); they appear here for
   visibility only, and `tests/test_architecture_guard.py` enforces zero new imports of
   `wallfacer.legacy` outside `service/pipeline.py::collaborate()`.
5. **Update the measurement, not the policy.** When a function is split, re-run the
   `radon` command above and refresh the table so the register keeps describing the
   current tree.

## 4. Related Documents

- [docs/ITERATION_PLAN.md](ITERATION_PLAN.md) — the strategic roadmap and the freeze boundaries
- [docs/TASKS.md](TASKS.md) — the live task board and the frozen / dropped list
- [docs/RETROSPECTIVE.md](RETROSPECTIVE.md) — the stage retrospective that introduced this register
- [AGENTS.md](../AGENTS.md) — engineering and code quality standards
