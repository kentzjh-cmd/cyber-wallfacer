# Technical Debt Register

> This register lists the **measured** structural hotspots of `src/wallfacer/` that are
> known to be large or complex. It is a **register, not a task board**: entries are
> repaid **on demand**, when a change touches that function or when a defect is traced
> into it. There is deliberately **no campaign** to reduce every number below.
>
> The line numbers and complexity scores below were measured on `main` @ `v0.5.0`
> (`a9c3767`) with `radon cc src/wallfacer -s -j`. Re-measure with:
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

## 1. Complexity Hotspots (the 20 highest of the 76 functions with CC >= 15)

| Location | Function | Cyclomatic complexity | Lines |
| --- | --- | --- | --- |
| `sandbox/probe_synthesis.py:440` | `synthesize_live_probe` | 103 | 290 |
| `cli/commands/run.py:54` | `handle_pipeline` | 79 | 382 |
| `lab/template.py:499` | `validate_document` | 67 | 186 |
| `workspace/runs.py:482` | `_build_run_record` | 60 | 91 |
| `sandbox/probe_profile.py:447` | `load_probe_profile` | 60 | 162 |
| `closure/brief.py:77` | `build_remediation_brief` | 56 | 162 |
| `workspace/discovery.py:74` | `discover_workspace` | 56 | 237 |
| `agentcore/strategist_tools.py:280` | `validate_dispatch_preflight` | 50 | 166 |
| `closure/planner.py:49` | `_extract_chain_context` | 47 | 84 |
| `agentcore/config_tools.py:190` | `_parse_yaml_sections` | 46 | 131 |
| `workspace/schema.py:111` | `validate_workspace_manifest` | 42 | 206 |
| `cli/render.py:287` | `_render_report` | 39 | 182 |
| `sandbox/factory.py:182` | `build_workspace_sandbox` | 39 | 137 |
| `lab/waf.py:115` | `ensure_protection_app` | 35 | 101 |
| `deduction/policies.py:210` | `evaluate_edr_posture` | 34 | 108 |
| `collectors/code_ts.py:592` | `collect_express_endpoints` | 31 | 126 |
| `collectors/code_extractors.py:107` | `find_brace_block_end` | 31 | 83 |
| `cli/commands/lab.py:28` | `handle_lab` | 30 | 143 |
| `collectors/code_java.py:362` | `_extract_spring_route_records` | 29 | 120 |
| `sandbox/probe_profile.py:701` | `evaluate_sink` | 26 | 61 |

**Total functions with CC >= 15:** 76 across `src/wallfacer/`.

> The table above lists the 20 highest-complexity functions of those 76. Several
> functions share the same complexity score (six of them score 26), so a
> re-measurement may swap the entries at the cut-off without invalidating the
> table: every row's location, function name, complexity value, and line count is
> a direct `radon` measurement.

## 2. Largest Modules by Line Count

| Module | Lines | Note |
| --- | --- | --- |
| `sandbox/live.py` | 1587 | Live HTTP sandbox; `replay_task` / `_resolve_probe` already extracted (`#50`) |
| `web/server.py` | 1319 | Loopback workbench; read-only dashboard already extracted (`#54`) |
| `agentcore/config_tools.py` | 1262 | Controlled config recon; the next decomposition candidate |
| `agentcore/strategist_tools.py` | 936 | Pre-flight validation lives here (`S3-4`) |
| `lab/builder.py` | 931 | Lab lifecycle; deliberately frozen for test expansion |
| `deduction/collaboration.py` | 925 | Blackboard + async dual-agent engine |
| `graph/aligner.py` | 911 | Deterministic alignment rule table (`S2-4`) |
| `collectors/code.py` | 903 | Python / SARIF collector |
| `collectors/code_go.py` | 884 | Go extractor (`M8`) |
| `graph/neo4j_store.py` | 871 | Neo4j adapter |
| `web/dashboard.py` | 865 | Read-only progress dashboard |
| `lab/render.py` | 860 | Verification environment rendering |
| `models.py` | 849 | Core domain models |

Total `src/wallfacer/` size: **40 281 lines** (excluding `__pycache__`).

## 3. Repayment Rules

1. **No blanket campaign.** Do not open a refactor whose only goal is lowering a number
   on this table.
2. **Repay on contact.** When a change modifies a listed function, keep the change
   focused; split only if the change is easier to review after the split.
3. **Do not regress the evaluation baseline.** Every repayment must keep
   `make eval` at 20/20 with zero metric delta, and must not weaken
   `enforce_verdict_evidence`.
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
