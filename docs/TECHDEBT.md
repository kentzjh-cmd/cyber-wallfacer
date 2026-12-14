# Technical Debt Register

> This register lists the **measured** structural hotspots of `src/wallfacer/` that are
> known to be large or complex. It is a **register, not a task board**: entries are
> repaid **on demand**, when a change touches that function or when a defect is traced
> into it. There is deliberately **no campaign** to reduce every number below.
>
> The line numbers and complexity scores below were measured on `kentzjh-cmd/cyber-wallfacer`
> `main` @ `0bdd92d` (`v0.8.0`, M14-1..M14-4 + Java Lab + PRs `#101`–`#102`), with `radon cc src/wallfacer -s -j`. Re-measure with:
>
> ```bash
> python3 -m radon cc src/wallfacer -s -j
> ```
>
> **Gate policy** (from [AGENTS.md](../AGENTS.md) section 4 and the Sprint 2 decision in
> [docs/ITERATION_PLAN.md](ITERATION_PLAN.md)): only the two rank-F hotspots
> `aligner.align` and `collaboration.run` were cleared as a targeted campaign; every
> other entry is repaid opportunistically. The M3/M4/M5-M14 milestones delivered after
> that decision introduced new functions, so the register is larger than the
> original 10-entry snapshot.

## 1. Complexity Hotspots (the 20 highest of the 204 functions with CC >= 15)

| Location | Function | Cyclomatic complexity | Lines |
| --- | --- | --- | --- |
| `cli/mcp_server.py:686` | `call_tool` | 125 | 390 |
| `collectors/cloud.py:345` | `_parse_k8s` | 111 | 268 |
| `cli/commands/run.py:58` | `handle_pipeline` | 85 | 455 |
| `lab/template.py:499` | `validate_document` | 67 | 186 |
| `service/onboarding.py:440` | `check_workspace_readiness` | 66 | 247 |
| `sandbox/probe_profile.py:499` | `load_probe_profile` | 63 | 165 |
| `deduction/engine_p3.py:37` | `evaluate_p3_gates` | 62 | 298 |
| `agentcore/config_tools.py:969` | `execute` | 60 | 218 |
| `workspace/runs.py:597` | `_build_run_record` | 60 | 91 |
| `agentcore/code_write_tools.py:132` | `execute` | 59 | 222 |
| `workspace/discovery.py:74` | `discover_workspace` | 56 | 237 |
| `deduction/code_audit.py:235` | `audit` | 56 | 211 |
| `closure/brief.py:78` | `build_remediation_brief` | 56 | 162 |
| `collectors/cloud.py:198` | `_parse_terraform` | 54 | 146 |
| `closure/planner.py:231` | `_extract_chain_context` | 54 | 92 |
| `closure/planner.py:443` | `plan_remediations` | 53 | 302 |
| `cli/render.py:329` | `_render_report` | 53 | 224 |
| `agentcore/strategist_tools.py:284` | `validate_dispatch_preflight` | 50 | 166 |
| `workspace/schema.py:324` | `validate_workspace_manifest` | 49 | 245 |
| `sandbox/live_execution.py:56` | `execute_probe` | 46 | 286 |

**Total functions with CC >= 15:** 204 across `src/wallfacer/`.

> The table above lists the 20 highest-complexity functions of those 204. Several
> functions share the same complexity score (ties at 60, 56, 54, and 53), so a
> re-measurement may swap entries at a tie or cut-off without invalidating the table:
> every row's location, function name, complexity value, and line count is a direct
> `radon` measurement.

## 2. Largest Modules by Line Count (850 lines and above)

| Module | Lines | Note |
| --- | --- | --- |
| `web/server.py` | 1564 | Loopback workbench (`M14-4` coverage/lineage/choke-point API); read-only dashboard already extracted (`#54`) |
| `cli/mcp_server.py` | 1458 | Stdlib JSON-RPC MCP server for external Coding Agents (`M14-3`) |
| `web/dashboard.py` | 1311 | Read-only progress, coverage, Choke-Point & SVG/Mermaid lineage dashboard (`M14-4`) |
| `deduction/blackboard.py` | 1303 | Shared exploration blackboard and intent registry (`M12`, `M13-1`, `M13-5`) |
| `agentcore/config_tools.py` | 1274 | Controlled config recon; the next decomposition candidate |
| `deduction/collaboration.py` | 1246 | Blackboard + async dual-agent engine + intent loop (`M13-1`, `M13-5`) |
| `collectors/code_go.py` | 1236 | Go extractor (`M8`, cross-package call resolution) |
| `models.py` | 1098 | Core domain models |
| `sandbox/live.py` | 1069 | Live HTTP sandbox; split into `live_transport` / `live_verdict` / `live_probe` / `live_evidence` / `live_execution` / `live_observation` (`#82`, `M13-4`) |
| `graph/aligner.py` | 1051 | Deterministic alignment rule table (`S2-4`, `M14-2`) |
| `agentcore/strategist_tools.py` | 946 | Pre-flight validation lives here (`S3-4`) |
| `collectors/code.py` | 934 | Python / SARIF collector |
| `collectors/code_java.py` | 934 | Java Spring extractor (`M8`, `JAVA-8` multi-hop BFS & permission annotations) |
| `service/pipeline.py` | 932 | Shared workspace pipeline service (`M14-3` lineage & resume) |
| `lab/builder.py` | 931 | Lab lifecycle; deliberately frozen for test expansion |
| `graph/neo4j_store.py` | 893 | Neo4j adapter |
| `sandbox/probe_synthesis.py` | 883 | Controlled probe synthesis; `synthesize_live_probe` split from CC 103 to CC 39 (`M13-4`) |
| `lab/render.py` | 860 | Verification environment rendering |

Total `src/wallfacer/` size: **56 089 lines** (excluding `__pycache__`).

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
