# Technical-Debt Register (Measured Ground Truth)

> **Baseline**: @ `650154e` / `v0.13.0` (`main`, 2026-12-30; post-N7 & Stage 6 cleanup).
> **Measured scope**: `src/wallfacer/` **`72,579 / 72,603 LOC`** across **`188` modules** (`>500 LOC`: `51` files); `tests/` **`61,360 LOC`** across `151` files.
> **Companion documents**: [PRD](PRD.md) · [Architecture](ARCHITECTURE.md) · [Iteration plan](ITERATION_PLAN.md) · [Live task board](TASKS.md) · [Delivered milestones](DELIVERED_MILESTONES.md)

This register replaces the superseded `v0.8.1` snapshot (which listed already-split `models.py` (1,758 LOC), slimmed `config_tools.py` (1,562 LOC) / `session_tools.py` (1,350 LOC), migrated `agentcore/confinement.py` (855 LOC), and contradicted itself on `legacy/`). Both `src/wallfacer/legacy/` and `src/wallfacer/web/` have been **removed** from the codebase.

---

## 1. Codebase Totals & Ratchet Summary (`scripts/budget_report.py`)

| Metric | Current (`main` @ `650154e`) | Budget / Status |
| --- | --- | --- |
| `src/wallfacer` total LOC | `72,579` | Ceiling `72,603` (`-24`, OK) |
| `src/wallfacer` modules | `188` | `51` files `>500 LOC` |
| `tests/` total LOC | `61,360` | `151` test files |
| Functions with CC `>= 15` | `307` | Measured via AST |
| Functions with CC `>= 30` | `94` | Measured via AST |
| Functions with CC `>= 50` | `26` | Measured via AST |
| Compressed single lines `>= 160` chars | `109` | `107` in `160–490` chars; `2` `>490` chars (max `621`) |

Subpackage warnings (within the `+150` bugfix buffer): `service` (`10,329 / 10,322`, `+7`), `deduction` (`9,098 / 9,060`, `+38`), `workspace` (`3,980 / 3,960`, `+20`). Subpackages with ratchet-tightening headroom: `collectors` (`-10`), `sandbox` (`-24`), `agentcore` (`-5`), `cli` (`-21`), `guardrails` (`-14`), `(root)` (`-8`).

---

## 2. Largest Source Modules (`>1,000 LOC` on `main`)

| Rank | Module | LOC | Primary Debt / Action |
| --- | --- | --- | --- |
| 1 | `src/wallfacer/deduction/code_audit.py` | `1,325` | Extract prompt/parse helpers when next touched |
| 2 | `src/wallfacer/closure/planner.py` | `1,317` | Split cost/ranking helpers from remediation option builders |
| 3 | `src/wallfacer/collectors/code_go.py` | `1,296` | Frozen warmup extractor; keep bugfix-only |
| 4 | `src/wallfacer/graph/aligner.py` | `1,189` | Split rule helpers if new alignment rules are needed |
| 5 | `src/wallfacer/deduction/engine.py` | `1,188` | Facade module; continue delegating to cohesive helpers |
| 6 | `src/wallfacer/service/pipeline.py` | `1,162` | Extract incremental/deduce orchestration helpers |
| 7 | `src/wallfacer/cli/commands/run.py` | `1,139` | Split `handle_pipeline` (`847` lines, CC `216`) |
| 8 | `src/wallfacer/graph/neo4j_store.py` | `1,095` | Frozen incremental path; keep parity fixes minimal |
| 9 | `src/wallfacer/workspace/runs.py` | `1,071` | Split artifact writers from summary builders |
| 10 | `src/wallfacer/agentcore/llm.py` | `1,034` | Separate HTTP transport/SSE parsing from `ModelPool` |
| 11 | `src/wallfacer/graph/config_recon.py` | `1,033` | Split recon prompt/tool wiring from main loop |
| 12 | `src/wallfacer/sandbox/live.py` | `1,019` | Keep delegating to `live_*.py` collaborators |

---

## 3. Measured Function Hotspots (Top 25 by Cyclomatic Complexity)

| Location | Function | CC | Lines |
| --- | --- | --- | --- |
| `cli/commands/run.py:260` | `handle_pipeline` | 216 | 847 |
| `cli/render.py:268` | `render_report` | 130 | 422 |
| `service/actions/session_finding_actions.py:110` | `action_record_stateful_finding` | 110 | 281 |
| `collectors/cloud.py:343` | `_parse_k8s` | 109 | 276 |
| `deduction/code_audit.py:443` | `audit` | 102 | 421 |
| `graph/config_recon.py:303` | `recon` | 88 | 433 |
| `service/actions/graph_write_actions.py:324` | `action_record_code_finding` | 84 | 186 |
| `service/actions/verify_actions.py:155` | `action_record_gate_verdict` | 84 | 161 |
| `agentcore/harness.py:516` | `run` | 81 | 400 |
| `workspace/runs.py:794` | `_build_run_record` | 81 | 114 |
| `service/actions/verify_actions.py:333` | `action_run_pipeline` | 77 | 177 |
| `workspace/discovery.py:259` | `discover_workspace` | 67 | 291 |
| `deduction/engine_p3.py:50` | `evaluate_p3_gates` | 65 | 347 |
| `agentcore/exploration_fsm.py:227` | `observe_step` | 65 | 253 |
| `service/onboarding.py:478` | `check_workspace_readiness` | 64 | 248 |
| `sandbox/probe_profile.py:572` | `load_probe_profile` | 62 | 166 |
| `collectors/standards/iac_ir.py:201` | `_handle_k8s_doc` | 57 | 63 |
| `agentcore/llm.py:383` | `complete` | 55 | 213 |
| `closure/brief.py:90` | `build_remediation_brief` | 55 | 163 |
| `service/actions/config_write_actions.py:238` | `action_record_config_finding` | 55 | 160 |
| `service/gaps.py:130` | `analyze_workspace_gaps` | 54 | 366 |
| `closure/planner.py:618` | `_extract_chain_context` | 54 | 92 |
| `workspace/manifest.py:319` | `build_asset_manifest` | 52 | 61 |
| `collectors/cloud.py:196` | `_parse_terraform` | 51 | 146 |
| `workspace/schema.py:354` | `validate_workspace_manifest` | 50 | 251 |

---

## 4. New Readability Debt: Compressed Single-Line Statements

To satisfy the `budget_report.py` 500-LOC per-file soft cap during recent feature/fix rounds, multiple statements and expressions were compressed onto single ultra-long lines (`160–490` chars, plus two outliers above `490` chars):

- **Count**: **`109` lines `>= 160` chars** (`107` in `160–490` chars, `2` `>490` chars; max **`621` chars**).
- **Top offenders**:
  - `src/wallfacer/service/actions/graph_write_actions.py:504` (`621` chars), `:495` (`570` chars), `:487` (`338` chars)
  - `src/wallfacer/collectors/standards/iac_ir.py:241` (`324` chars)
  - `src/wallfacer/service/pipeline.py:912` (`316` chars)
  - `src/wallfacer/deduction/code_audit.py:616` (`313` chars)
- **Repayment rule**: Do **not** compress multi-argument calls or conditionals onto one line solely to clear the 500-LOC soft limit. When touching any of these files, expand compressed lines and extract cohesive helpers instead (keeping total subpackage LOC within budget).

---

## 5. Retired / Resolved Historical Debt

- `models.py` (1,758 LOC) → split into pure-stdlib `src/wallfacer/models/{enums,graph,chain,runtime}.py`.
- `agentcore/confinement.py` (855 LOC), `framing.py`, `layered_anchors.py`, `layer_freshness.py` → consolidated under pure layer-1 `src/wallfacer/guardrails/`.
- `cli/mcp_server.py` (2,525 LOC) → decomposed into `src/wallfacer/cli/mcp/` with 10 canonical orthogonal primitives (`cli/mcp_server.py` is now a thin shim).
- `agentcore/config_tools.py` & `session_tools.py` → slimmed behind `service/actions/`.
- `src/wallfacer/legacy/` (dual-agent blackboard) → **deleted** and locked absent by `tests/test_architecture_guard.py::test_legacy_package_does_not_exist`.
- `src/wallfacer/web/` (local `127.0.0.1` Web workbench & `serve` command) → **deleted** during N7 surface consolidation.

---

## 6. Repayment Discipline

1. **Repay on contact** — no blanket refactoring campaign; split a listed hotspot only when a task already touches it.
2. **Preserve behavior and guardrails** — `wallfacer-core-eval-v1` (20/20), `make docs-guard`, and `tests/test_architecture_guard.py` must stay green.
3. **Budget honesty** — enforce `python3 scripts/budget_report.py --strict` without hiding complexity inside compressed single lines.
