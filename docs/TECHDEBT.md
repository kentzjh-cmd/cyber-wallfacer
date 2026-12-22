# Technical Debt Register

> This register lists the **measured** structural hotspots of `src/wallfacer/` that are
> known to be large or complex. It is a **register, not a task board**: entries are
> repaid **on demand**, when a change touches that function or when a defect is traced
> into it. There is deliberately **no campaign** to reduce every number below.
>
> The line numbers and complexity scores below were measured on `kentzjh-cmd/cyber-wallfacer`
> `v0.8.1` + Gogs lab defect fixes (post-`779a22f`), with `radon cc src/wallfacer -s -j`. Re-measure with:
>
> ```bash
> python3 -m radon cc src/wallfacer -s -j
> ```
>
> **Gate policy** (from [AGENTS.md](../AGENTS.md) section 4 and the Sprint 2 decision in
> [docs/ITERATION_PLAN.md](ITERATION_PLAN.md)): only the two rank-F hotspots
> `aligner.align` and `collaboration.run` were cleared as a targeted campaign; every
> other entry is repaid opportunistically. The M3/M4/M5–M16-A milestones delivered after
> that decision introduced new functions, so the register is larger than the
> original 10-entry snapshot.

## 1. Complexity Hotspots (the 20 highest of the 228 functions with CC >= 15)

| Location | Function | Cyclomatic complexity | Lines |
| --- | --- | --- | --- |
| `cli/mcp_server.py:1192` | `_dispatch_tool` | 132 | 420 |
| `collectors/cloud.py:348` | `_parse_k8s` | 111 | 276 |
| `cli/commands/run.py:58` | `handle_pipeline` | 90 | 482 |
| `workspace/runs.py:636` | `_build_run_record` | 75 | 99 |
| `lab/template.py:515` | `validate_document` | 73 | 197 |
| `agentcore/code_write_tools.py:132` | `execute` | 68 | 244 |
| `service/onboarding.py:476` | `check_workspace_readiness` | 66 | 247 |
| `cli/render.py:343` | `_render_report` | 64 | 261 |
| `deduction/engine_p3.py:38` | `evaluate_p3_gates` | 63 | 316 |
| `sandbox/probe_profile.py:534` | `load_probe_profile` | 63 | 165 |
| `agentcore/config_tools.py:969` | `execute` | 62 | 221 |
| `closure/planner.py:454` | `plan_remediations` | 59 | 318 |
| `closure/brief.py:78` | `build_remediation_brief` | 57 | 163 |
| `workspace/discovery.py:104` | `discover_workspace` | 56 | 237 |
| `deduction/code_audit.py:283` | `audit` | 55 | 214 |
| `cli/mcp_server.py:1791` | `_handle_run_pipeline` | 54 | 216 |
| `collectors/cloud.py:201` | `_parse_terraform` | 54 | 146 |
| `closure/planner.py:242` | `_extract_chain_context` | 54 | 92 |
| `workspace/schema.py:341` | `validate_workspace_manifest` | 52 | 251 |
| `agentcore/session_tools.py:367` | `execute` | 52 | 178 |

**Total functions with CC >= 15:** 228 across `src/wallfacer/`.

> The table above lists the 20 highest-complexity functions of those 228. Several
> functions share the same complexity score (ties at 63, 54, and 52), so a
> re-measurement may swap entries at a tie or cut-off without invalidating the table:
> every row's location, function name, complexity value, and line count is a direct
> `radon` measurement.

## 2. Largest Modules by Line Count (850 lines and above)

| Module | Lines | Note |
| --- | --- | --- |
| `cli/mcp_server.py` | 2203 | Stdlib JSON-RPC MCP server for external Coding Agents (`M14-3`, `M15`, `M16-A`); next dispatch-registry split candidate |
| `web/server.py` | 1588 | Loopback workbench (`M14-4` coverage/lineage/choke-point API); read-only dashboard already extracted (`#54`) |
| `deduction/blackboard.py` | 1407 | Shared exploration blackboard and intent registry (`M12`, `M13-1`, `M13-5`) |
| `collectors/code_go.py` | 1373 | Go extractor (`M8`, cross-package call resolution, Macaron groups & in-handler guards) |
| `web/dashboard.py` | 1316 | Read-only progress, coverage, Choke-Point & SVG/Mermaid lineage dashboard (`M14-4`) |
| `deduction/collaboration.py` | 1307 | Blackboard + async dual-agent engine + intent loop (`M13-1`, `M13-5`) |
| `agentcore/config_tools.py` | 1277 | Controlled config recon; decomposition candidate |
| `graph/aligner.py` | 1189 | Deterministic alignment rule table (`S2-4`, `M14-2`) |
| `models.py` | 1136 | Core domain models (`M15`, `M16-A`) |
| `sandbox/live.py` | 1073 | Live HTTP sandbox; split into `live_transport` / `live_verdict` / `live_probe` / `live_evidence` / `live_execution` / `live_observation` (`#82`, `M13-4`) |
| `agentcore/session_tools.py` | 1060 | Interactive stateful sandbox & runtime observation anchoring tools (`M15`, `M16-A`) |
| `collectors/code_java.py` | 1035 | Java Spring extractor (`M8`, `JAVA-8` multi-hop BFS & permission annotations) |
| `agentcore/strategist_tools.py` | 987 | Pre-flight validation lives here (`S3-4`) |
| `lab/builder.py` | 963 | Lab lifecycle; deliberately frozen for test expansion |
| `service/pipeline.py` | 951 | Shared workspace pipeline service (`M14-3` lineage & resume) |
| `collectors/code.py` | 946 | Python / SARIF collector |
| `collectors/cloud.py` | 939 | Read-only Cloud, IAM, Terraform & K8s IaC collector (`M14-2`) |
| `deduction/code_audit.py` | 931 | Bounded local source-code audit agent prioritized by graph risk |
| `graph/neo4j_store.py` | 910 | Neo4j adapter |
| `sandbox/probe_synthesis.py` | 897 | Controlled probe synthesis; `synthesize_live_probe` split from CC 103 to CC 39 (`M13-4`) |
| `sandbox/probe_profile.py` | 875 | Live probe profile contracts & bounded candidate selection (`M13-4`) |
| `lab/render.py` | 866 | Verification environment rendering |
| `workspace/manager.py` | 854 | Local workspace lifecycle, secret isolation & source synchronization |
| `collectors/live/wazuh.py` | 853 | Read-only Wazuh manager adapter & paginated alert queries |
| `sandbox/runtime_cve.py` | 852 | Non-destructive dynamic P1–P3 CVE runtime verifier (`M10`) |

Total `src/wallfacer/` size: **61 699 lines** (excluding `__pycache__`).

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
