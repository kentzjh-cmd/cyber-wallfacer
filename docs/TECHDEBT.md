# Technical Debt Register

> This register lists the **measured** structural hotspots of `src/wallfacer/` that are
> known to be large or complex. It is a **register, not a task board**: entries are
> repaid **on demand**, when a change touches that function or when a defect is traced
> into it. There is deliberately **no campaign** to reduce every number below.
>
> The line numbers and complexity scores below were measured on `main` @ `v0.6.5`
> (`e58fdec`) plus the live-sandbox decomposition, at commit `1129f2d`, with
> `radon cc src/wallfacer -s -j`. Re-measure with:
>
> ```bash
> python3 -m radon cc src/wallfacer -s -j
> ```
>
> **Gate policy** (from [AGENTS.md](../AGENTS.md) section 4 and the Sprint 2 decision in
> [docs/ITERATION_PLAN.md](ITERATION_PLAN.md)): only the two rank-F hotspots
> `aligner.align` and `collaboration.run` were cleared as a targeted campaign; every
> other entry is repaid opportunistically. The M3/M4/M5-M8 milestones delivered after
> that decision introduced new functions, so the register is larger than the
> original 10-entry snapshot.

## 1. Complexity Hotspots (the 20 highest of the 181 functions with CC >= 15)

| Location | Function | Cyclomatic complexity | Lines |
| --- | --- | --- | --- |
| `cli/mcp_server.py:466` | `call_tool` | 125 | 396 |
| `sandbox/probe_synthesis.py:440` | `synthesize_live_probe` | 103 | 290 |
| `cli/commands/run.py:58` | `handle_pipeline` | 84 | 452 |
| `lab/template.py:499` | `validate_document` | 67 | 186 |
| `collectors/code.py:340` | `collect` | 66 | 308 |
| `sandbox/probe_profile.py:454` | `load_probe_profile` | 63 | 165 |
| `deduction/engine.py:905` | `_evaluate_p3_gates` | 62 | 298 |
| `agentcore/config_tools.py:969` | `execute` | 60 | 218 |
| `workspace/runs.py:592` | `_build_run_record` | 60 | 91 |
| `agentcore/code_write_tools.py:132` | `execute` | 59 | 222 |
| `closure/brief.py:78` | `build_remediation_brief` | 56 | 162 |
| `service/onboarding.py:410` | `check_workspace_readiness` | 56 | 229 |
| `workspace/discovery.py:74` | `discover_workspace` | 56 | 237 |
| `closure/planner.py:231` | `_extract_chain_context` | 54 | 92 |
| `collectors/cloud.py:185` | `_parse_terraform` | 54 | 146 |
| `deduction/code_audit.py:176` | `audit` | 53 | 199 |
| `closure/planner.py:424` | `plan_remediations` | 51 | 284 |
| `agentcore/strategist_tools.py:284` | `validate_dispatch_preflight` | 50 | 166 |
| `cli/render.py:327` | `_render_report` | 49 | 218 |
| `workspace/schema.py:324` | `validate_workspace_manifest` | 49 | 245 |

**Total functions with CC >= 15:** 181 across `src/wallfacer/`.

> The table above lists the 20 highest-complexity functions of those 181. Several
> functions share the same complexity score (the two entries at the cut-off both
> score 49), so a re-measurement may swap the entries at the cut-off without
> invalidating the table: every row's location, function name, complexity value, and
> line count is a direct `radon` measurement.

## 2. Largest Modules by Line Count (850 lines and above)

| Module | Lines | Note |
| --- | --- | --- |
| `web/server.py` | 1422 | Loopback workbench; read-only dashboard already extracted (`#54`) |
| `agentcore/config_tools.py` | 1274 | Controlled config recon; the next decomposition candidate |
| `deduction/engine.py` | 1222 | Wallbreaker P1-P3 reverse-deduction engine; the next decomposition candidate |
| `collectors/code_go.py` | 1072 | Go extractor (`M8`) |
| `deduction/blackboard.py` | 1013 | Shared exploration blackboard (`M12`) |
| `models.py` | 1008 | Core domain models |
| `deduction/collaboration.py` | 996 | Blackboard + async dual-agent engine |
| `cli/mcp_server.py` | 971 | Stdlib JSON-RPC MCP server for external Coding Agents |
| `sandbox/live.py` | 956 | Live HTTP sandbox; split into `live_transport` / `live_verdict` / `live_probe` / `live_evidence` / `live_execution` / `live_observation` (`#82`) |
| `agentcore/strategist_tools.py` | 949 | Pre-flight validation lives here (`S3-4`) |
| `lab/builder.py` | 931 | Lab lifecycle; deliberately frozen for test expansion |
| `graph/aligner.py` | 911 | Deterministic alignment rule table (`S2-4`) |
| `collectors/code.py` | 903 | Python / SARIF collector |
| `graph/neo4j_store.py` | 871 | Neo4j adapter |
| `web/dashboard.py` | 865 | Read-only progress dashboard |
| `lab/render.py` | 860 | Verification environment rendering |

Total `src/wallfacer/` size: **49 556 lines** (excluding `__pycache__`).

## 3. Repayment Rules

1. **No blanket campaign.** Do not open a refactor whose only goal is lowering a number
   on this table.
2. **Repay on contact.** When a change modifies a listed function, keep the change
   focused; split only if the change is easier to review after the split.
3. **Do not regress the evaluation baseline.** Every repayment must keep `make eval` at
   20/20 with zero metric delta, and must not weaken `enforce_verdict_evidence`.
4. **Frozen scope stays frozen.** `lab/builder.py` and `lab/target.py` are explicitly
   frozen for supplementary test expansion (see [docs/TASKS.md](TASKS.md) section 6);
   they appear here for visibility only.
5. **Update the measurement, not the policy.** When a function is split, re-run the
   `radon` command above and refresh the table so the register keeps describing the
   current tree.

## 4. Related Documents

- [docs/ITERATION_PLAN.md](ITERATION_PLAN.md) — the strategic roadmap and the freeze boundaries
- [docs/TASKS.md](TASKS.md) — the live task board and the frozen / dropped list
- [docs/RETROSPECTIVE.md](RETROSPECTIVE.md) — the stage retrospective that introduced this register
- [AGENTS.md](../AGENTS.md) — engineering and code quality standards
