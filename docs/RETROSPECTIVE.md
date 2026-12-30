# Stage Retrospective Report (v0.2 → v0.3 transition period)

> **Historical baseline archive**: This report is preserved as an immutable `v0.2 → v0.3` retrospective baseline; metrics and surfaces reflect that period (`main` @ `7652ec7`), not current `main`.
> Retrospective baseline: `main` @ `7652ec7` (2026-12-02), PR #6 / #7 unmerged branches, CI all green.
> Statistical scope: `src/wallfacer` 21,920 LOC / 55 modules; `tests/` 9,017 LOC / 19 files / 176 cases (4 skipped).

---

## 0. One-sentence conclusion

The engineering foundation (layering, guardrails, evidence closure, zero-dependency portability) is already **solid and, unusually, mature**;
the real shortcoming is not code style but two points: **① the main branch currently carries one P0 verdict-logic defect (the fix is not merged); ② the product entry point is still "human-authored YAML", leaving a clear gap with the Coding-Agent-First orchestration planned for v0.4.**
The next phase should switch from "keep adding capabilities" to a three-stage convergence of "**merge the fix → quality gates → zero-friction entry**".

---

## 1. Baseline facts

| Dimension | Data | Assessment |
| --- | --- | --- |
| Commits | 45 commits / 2 calendar days / 1 human author + Dependabot | Aggressive pace, with little time for settling |
| Code size | src 21,920 LOC, tests 9,017 LOC (test/src ≈ 0.41) | Healthy unit-test ratio |
| Cases | 176 passed / 4 skipped (5.1s, pure stdlib) | Excellent fast-feedback loop |
| CI | `ci.yml` (lint + mypy + architecture guard + py3.10–3.12 matrix + live Neo4j 5) + `security.yml` (CodeQL / Ruff S / Gitleaks / `.env.local` tracking) | **Currently all green, the quality gates are complete** |
| Architecture guard | `tests/test_architecture_guard.py` mechanically enforces zero third-party top-level imports in `models.py` and every `__init__.py` | Dependency layering is enforced by CI, not just by verbal convention ✅ |
| Documentation | PRD / ARCHITECTURE / TABLETOP / AGENTS / dev-README / CHANGELOG (Keep-a-Changelog) | Documentation density higher than comparable open-source projects |
| CLI surface | 12 command families (workspace / graph / source / binding / align / audit / deduce / verify / close / run / lab / serve) | Feature surface is complete |
| Web surface | `127.0.0.1` workbench, 28 JSON response endpoints + embedded SPA | Usable, but both scale and security need strengthening |
| Delivery formats | Markdown / JSON / **SARIF 2.1.0** / redacted run audit bundle | Already able to plug into enterprise pipelines |
| Branches | main is behind **2 unmerged PRs**, sharing the same base commit `587bd61` | **The single highest process risk** |

---

## 2. Code quality retrospective

### 2.1 What went well (should be frozen as non-reversible assets)

1. **The evidence-enforcement mechanism is genuinely effective**. `enforce_verdict_evidence()` (`agentcore/__init__.py:141`) mechanically forbids "a pure-LLM verdict on WAF bypass/blocking", and `AttackChain.mark_closed()` requires an `Evidence` to be attached before it can enter `CLOSED`. This is not a documentation convention but a **hard interception on the code path** — the most valuable engineering decision of this project, and it belongs on the first screen of the README.
2. **Zero-dependency portability**. The core path (`models` / `graph` / `collectors` / `agentcore` / `deduction` / `sandbox` / `closure`) uses only the stdlib, `neo4j` and `pyyaml` are optional extras, and `_yaml_fallback.py` provides the fallback. Deploying on restricted intranets / security appliances meets almost no resistance.
3. **Layering is mechanically verifiable**. `collectors` only normalises, `graph` only persists and aligns, `deduction` only decides, `sandbox` only replays, `closure` only ranks and regresses, `cli`/`web` only provide UX — and all of this is held by the architecture guard test.
4. **The read-only security boundary is enforced throughout**. Collectors do GET plus one login handshake only; the single component allowed to mutate a control plane, `lab/waf.py`, is confined to "the protection application the project itself declares"; `sandbox/live.py` allows only loopback/RFC1918 targets by default (`allow_remote` explicitly opens the gate).
5. **The regression contract is solid**. CI asserts `chain_counts_by_status == {'mitigated': 1, 'closed': 2}`, and asserts `git diff --exit-code examples/orders-benchmark/wallfacer.yaml` ("a run must not pollute the manifest") — this kind of "behavioural-snapshot assertion" is far stronger than merely asserting a function's return value.
6. **Observability has real handles**: the `--save-run` audit bundle, the `ToolCallRecord` tool-call trace, `CollaborationBlackboard` observation records, and the Neo4j `AttackChain-[:TARGETS]->SecurityNode` visualisation links.

### 2.2 Problems that must be fixed (by severity)

| Severity | Problem | Location | Impact |
| --- | --- | --- | --- |
| **P0** | `gate-p1-lateral` is judged **BLOCKED** when there is "no crown jewel", and P1 early pruning is performed on that basis | `src/wallfacer/deduction/engine.py:100-124` (main) | **Semantic error**: "no high-value target" is treated as "the control has blocked it". It both manufactures false `mitigated` chains and can wrongly prune genuinely low-impact-but-needing-verification chains. The fix is in PR #6/#7 (`ImpactLevel` decoupling impact from gate) |
| **P0** | The Web workbench has a **DOM XSS + CSRF/DNS-Rebinding** surface: `innerHTML` concatenates backend data directly, with no `Host`/`Origin`/`Sec-Fetch-Site` validation and no security response headers | `src/wallfacer/web/server.py:842-1054` (main) | Simply opening a malicious page in a browser is enough to issue cross-site write operations against the `127.0.0.1` workbench (`/collaborate`, `/close`). The fix is in PR #6/#7 (`textContent` DOM construction + request-origin validation + security headers) |
| **P1** | **Branch divergence**: main is missing ~4.8k lines of already-written P0 fixes; PR #6 and #7 share the base `587bd61`, #7 = #6 + 1 commit | git history | The fix sits in a "written but not merged" state and can be overwritten by any later change; merging the two PRs in parallel is bound to conflict |
| **P1** | **`lab/waf.py` has zero test coverage** (29 stmts, coverage **0%**) — and this module is the **only code in the whole repo allowed to mutate a control plane** | `src/wallfacer/lab/waf.py:12-84` | The single write path is completely untested; the risk level is higher than previously judged |
| **P1** | Insufficient coverage of the lab execution chain: `lab/builder.py` 31% (303 lines uncovered), `lab/target.py` 33%, `cli/commands/workspace.py` 31%, `cli/commands/lab.py` 39% | `src/wallfacer/lab/*` | The lab lifecycle (build/up/down/destroy) is almost untested |
| **P1** | **Complexity hotspots** (radon measured CC): `aligner.align` **CC 191** (449 lines / 40 ifs / 72 compound booleans), `collaboration.run` **CC 78**, `code._detect_call_vuln` **CC 61**, `config_tools.execute` **CC 59**, `engine._evaluate_p3_gates` **CC 48** | `graph/aligner.py:176`, `deduction/collaboration.py:1144` | The concentrated regression-risk area; the CC 191 of `aligner.align` means the "alignment rules" have already become a de-facto DSL, yet exist as hardcoded conditions — **they should be turned into a rule table** |
| **P1** | **CI has no coverage gate**: `pytest --cov` runs but does not fail | `.github/workflows/ci.yml` | Coverage can silently slide down; the wholesale loss of `lab/render.py` is exactly a product of this missing gate |
| **P1** | **mypy is not in strict mode**: only `disallow_untyped_defs` + `check_untyped_defs` are enabled, without `strict`/`warn_return_any`/`disallow_any_generics`; the repo currently carries 13 `# type: ignore` | `pyproject.toml:60-66` | `Any` flows freely through `dict[str, Any]` payloads; the type system currently only constrains the signature layer |
| **P2** | Inconsistent governance statement: `AGENTS.md` claims the Ruff rule set is `E,F,I,B,UP,S`, but `pyproject.toml` only selects `E,F,I,B,UP` (S is run separately by `security.yml`) | `pyproject.toml:49` | Documentation drifts from configuration; new contributors running `ruff check` locally get no S results |
| **P2** | Docstring gap: 28 of 479 public definitions are missing one (concentrated in the tool class `execute` and HTTP handler overrides) | `agentcore/tools.py`, `config_tools.py`, `web/server.py` | The tool contract is an externally visible surface; missing docstrings directly raise the probability of LLM misuse |
| **P2** | Duplicated orchestration logic: the CLI `main()` and the Web `WorkbenchState` each implement sync→align→deduce→verify→close, with a risk of behavioural drift | `cli/app.py:1011`, `web/server.py:319` | PR #6/#7 already introduced `service/pipeline.py` to converge them; it must be verified as the single source of truth |
| **P2** | The "deferred import + `noqa: E402`" pattern at the tail of `src/wallfacer/agentcore/__init__.py` | `agentcore/__init__.py:163-193` | A stopgap for circular dependencies that will, over the long term, encourage further growth of `__init__` responsibilities |

### 2.3 Static metrics summary

| Metric | Value | Reading |
| --- | --- | --- |
| Test/source LOC ratio | 0.41 | Healthy |
| **Line coverage (measured with pytest --cov=wallfacer)** | **81%** (9497 stmts / 1844 miss); 185 passed + 4 skipped + 15 subtests | Good; the gate can be set to `--cov-fail-under=80` |
| **mypy --strict error count** | **19 errors / 10 files** | Extremely low; strictness can be converged within 1 PR |
| **Cyclomatic complexity (radon, 785 blocks)** | average CC 6.36; CC≥11 totals **115**, CC≥16 totals **66**, CC≥21 totals **40**; only 10 rank F | A threshold gate plus a debt list is needed |
| Docstring coverage of public functions | 451/479 = **94.2%** | Good; the gap is concentrated in the tool contract layer |
| Longest single function / cyclomatic complexity | `aligner.align` 449 lines / **CC 191** (of the 785 blocks in the repo only 10 are rank F, and this one alone takes one of them) | Far beyond the maintainability threshold; it should become a rule table |
| `# type: ignore` count | 13 | Acceptable, but it must be registered on the "to be converged" list |
| Bare `except:` | **0** | Excellent ✅ |
| Third-party top-level import violations (architecture guard) | **0** | Excellent ✅ |

> **Baseline reproduction commands** (this machine's default pip points at a broken Tencent Cloud mirror, so the index must be switched explicitly; and `ensurepip` is missing, so a venv cannot be created):
> ```bash
> python3 -m pip install --user --break-system-packages \
>   --index-url https://pypi.org/simple pytest pytest-cov ruff mypy radon
> pytest -q --cov=wallfacer --cov-report=term-missing   # 81%
> python3 -m mypy --strict src                          # 19 errors / 10 files
> python3 -m radon cc src/wallfacer -s                  # 785 blocks, avg CC 6.36
> ```

---

## 3. Product and architecture retrospective

### 3.1 Value-chain closure

```
Collection(5 layers) → Entity alignment(cross-layer) → Tail-first reverse deduction(P1→P3) → Sandbox evidence → Minimal-cost remediation → Closure regression
          ✅                          ✅                                  ✅                            ✅                      ✅                       ✅
```

**This is the strongest part of the project today**: it is not "yet another scanner", but a mechanism that stitches the five-layer snapshots into a single graph, then derives paths in reverse from the "blast radius", and finally uses sandbox replay to produce **a regressable proof of remediation**. The end-to-end result of `orders-benchmark` (1 mitigated + 2 closed, with proof-of-closure) is already a demonstrable product loop.

### 3.2 Architectural health

| Layer | Assessment | Notes |
| --- | --- | --- |
| Layering and dependency direction | **Excellent** | The architecture guard turns it from "convention" into a "CI invariant" |
| Domain model | **Excellent** | `models.py` is pure stdlib + frozen dataclass + `slots` + `__post_init__` invariant validation (confidence range, priority ≥1, round_index ≥1) |
| Engine determinism | **Excellent** | `WallbreakerDeductionEngine` involves no LLM at all; the LLM serves only as a **constrained supplementary alignment/audit role**, and is bound by the evidence guard and the budget circuit breaker |
| Dual-agent collaboration | **Good but complex** | `CollaborationBlackboard` + `AsyncCollaborationCoordinator` + budget/concurrency/cancellation semantics are complete, but `collaboration.run` at 502 lines / 123 branches is already a state machine that needs splitting; the many CHANGELOG entries are fixes for concurrency edges such as "a stale observation overwriting a newer one" and "a sibling task of the same priority being wrongly cancelled" — showing that the **invariants of this state machine have not yet been modelled explicitly** |
| Storage abstraction | **Excellent** | `GraphStore` Protocol + `SecurityGraph` (in-memory) + `Neo4jGraphStore` (Cypher), with the semantic alignment between the two guarded by `test_neo4j_store.py` |
| Sandbox layering | **Excellent** | `LocalRuleSandbox` (deterministic, CI-runnable) + `LiveHttpSandbox` (real HTTP dual-probe comparison of the WAF entry vs the direct connection), and `probe_executed` clearly distinguishes "no probe was sent" from "a probe was sent and nothing was found" — **a detail that is very easy to get wrong and is got right here** |
| Configuration experience | **Weak (the largest product shortcoming)** | Users still have to hand-write `wallfacer.yaml` (manifest → sources[] → per-source layer/provider/mode/location/options). The keys of `options` vary per provider and there is no schema validation, and beyond `wallfacer source add` there is no guidance |
| Entry-point shape | **Behind its own plan** | PRD section 9 already specifies `wallfacer discover` / `wallfacer gaps` / `wallfacer mcp` / `SKILL.md`, **none of which are currently implemented**; the "AI Agent platform" is still mainly operated as a human-driven CLI/Web |
| Multi-tenant / enterprise governance | **Not started** | `project_id` isolation is ready, but what is missing is: approval flow, periodic regression monitoring, automatic PR generation, audit export (`save_run` exists, but it is not a compliance report) |

### 3.3 Gap to the v0.4 plan (Roadmap Reality Check)

| Planned item (PRD §9 / ARCHITECTURE evolution) | Status | Gap |
| --- | --- | --- |
| Controlled on-demand read-only online collection (semantic probes such as `resolve_network_endpoint`) | **Not implemented** | `CollectorRegistry` needs on-demand routing semantics first; today there are only offline snapshots + 2 fixed live adapters |
| `wallfacer discover` (zero-config directory sniffing + candidate `DeploymentBinding` generation) | **Not implemented** | The `DeploymentBinding` data model and `wallfacer binding add` already exist; the "generate candidates automatically" step is missing |
| `wallfacer gaps` (structured gap list for agents) | **Not implemented** | The existing `unaligned_node_ids` is raw output and has not yet formed a "gap → next action" recommendation structure |
| `wallfacer mcp` (stdio MCP Server) | **Not implemented** | The `agentcore` tools already have the shape with evidence/permission guardrails, and are the most natural exposure surface |
| `skills/wallfacer/SKILL.md` | **Not implemented** | — |
| Multi-language AST (Go/Java/TS) | Partial (TS already has `code_ts.py`) | Go / Java are missing |
| Cloud / EDR / baseline online read-only connectors | Only SafeLine CE + Wazuh | AWS/Alibaba Cloud, Defender/Qualys are not connected |

---

## 4. Process and governance retrospective

**What was done right**:
- Conventional Commits + Keep-a-Changelog + SemVer tag-triggered releases; the governance standard is complete.
- PR template / Issue template / Dependabot / CodeQL / Gitleaks are all in place.
- AGENTS.md writes "must not attack production", "read-only collection" and "evidence enforcement" as hard rules, and most of them are actually delivered by code mechanisms.

**What needs improving**:
1. **Branch policy enforcement has failed**: AGENTS.md requires "features go on a `feat/<scope>` branch + PR merge", yet today there are two long-lived branches sharing a base and exceeding `main` by thousands of lines, and PR #6/#7 overlap in content. **Root cause**: a single commit (`587bd61`) simultaneously carried three kinds of change — P0 fixes + architecture refactoring + module splitting — and was too large in scope. **Countermeasure**: ≤ 400 changed lines per PR, single responsibility.
2. **No coverage gate / no complexity gate / no strict typing gate**, which leaves "quality resting on individual diligence".
3. **Documentation and configuration drift** (the Ruff rule set, the version number `pyproject=0.2.0` vs a CHANGELOG that already contains v0.3-level content).
4. **A solo project lacks a "second pair of eyes"**: it is recommended to require at least 1 external reviewer for the core verdict engines (`deduction/`, `agentcore/`, `closure/`), or at minimum to enforce `CODEOWNERS` + extend the architecture guard cases.

---

## 5. Follow-up iteration plan

> **Note (plan revision)**: the follow-up iterations have been re-sequenced after four strategic assessments — lab cost, the ROI boundary of Neo4j, front-loading the quantitative evaluation benchmark, and static/runtime context alignment; the latest execution route is defined by [docs/ITERATION_PLAN.md](ITERATION_PLAN.md).

### 5.1 Three-stage route

```
Stage A｜Merge the fix (1–2 days)  ──►  Stage B｜Quality gates (1–2 weeks)  ──►  Stage C｜Zero-friction entry (3–6 weeks)
   P0 correctness & safety             coverage/complexity/strict types        discover · gaps · mcp · SKILL
```

### 5.2 Stage A: merge the fix (P0, must be done first)

| # | Task | Acceptance criteria |
| --- | --- | --- |
| A1 | Take `feat/lab-container-env` (= PR #6 base + `f7b648c`) as the reference, **close PR #6**, and rebase PR #7 onto the latest main before merging | main contains the `ImpactLevel` decoupling; `grep -n "ImpactLevel" src/wallfacer/models.py` matches |
| A2 | Review the verdict matrix after the impact/gate decoupling: a missing crown jewel **must not** produce a `BLOCKED` gate | new unit test: `test_no_crown_jewel_is_not_a_blocked_gate`, and P1 early pruning triggers only when `impact=LOW and EDR=blocked` |
| A3 | Accept the Web workbench security baseline | Host/Origin/Sec-Fetch-Site validation and security response headers exist; page rendering contains no `innerHTML` concatenation of backend data (only static constants) |
| A4 | Re-anchor CI's behavioural-snapshot assertions | the expected value of `chain_counts_by_status` is updated with the semantic correction (**and the reason for the change written down**, preventing "change the assertion to go green") |
| A5 | Add a `[0.3.0]` section to the CHANGELOG and bump the `pyproject` version to `0.3.0` | `wallfacer --version` agrees with the CHANGELOG |

> ⚠️ **A2 is the most important action of this round**. It thoroughly separates the two semantics of "missing configuration" and "blocked by control" — this directly determines whether the report is trustworthy, and whether this product can be trusted by a real client.

### 5.3 Stage B: quality gates (paying down engineering debt)

| # | Task | Acceptance criteria |
| --- | --- | --- |
| B1 | Add a coverage gate to CI | `pytest --cov=wallfacer --cov-fail-under=<current measured value>`, and publish the current value in the README; from then on it may only rise, never fall |
| B2 | Add tests for `lab/render.py` | golden samples covering the four rendering kinds: cloud-init seed / in-guest bootstrap / container provisioning / env file; assert that the artefacts contain **no plaintext secrets** and that ports bind only to `127.0.0.1`/the gateway |
| B3 | Introduce a complexity gate | a custom ruff plugin or `radon` thresholds: functions ≤80 lines, branches ≤25; files over the limit enter the `docs/TECHDEBT.md` list and must be repaid by a deadline |
| B4 | Progressively strict mypy | enable `disallow_any_generics` → `warn_return_any` → `no_implicit_reexport` in order; start with `models/` `agentcore/` `deduction/`, then roll out repo-wide; run CI once per switch enabled |
| B5 | Unify the Ruff statement | add `S` to `pyproject.toml` (or explicitly document that "S is executed independently by security.yml"), so that `AGENTS.md` and the configuration agree |
| B6 | Split the three major hotspots | `aligner.align` → rule table (`AlignmentRule` dataclass + registry); `collaboration.run` → explicit state machine (phase enum + transition table + invariant assertions); `cli.app.main` → already split by PR #7 into `cli/commands/*`, verify that after the split there is **no behavioural regression** |
| B7 | Document the tool contracts | fill in the 28 missing docstrings (prioritising `execute` in `agentcore/*`), and add a "tool schema and docstring consistency" guard test in `agentcore` |
| B8 | Make concurrency invariants explicit | write an "invariant list" document for `CollaborationBlackboard` + property tests (driven by the state transition table), replacing the current pattern of fixing bugs one CHANGELOG entry at a time |

### 5.4 Stage C: zero-friction entry (the productisation main line)

This is the key step for this project to go from "an excellent engineering example" to "something a real team can use daily" — **80% of today's user friction sits in "configuration", not in "analysis"**.

| # | Task | Acceptance criteria |
| --- | --- | --- |
| C1 | **`wallfacer discover`** | scan the working directory (source repos + IaC + agent config + compose/k8s), auto-generate a candidate `wallfacer.yaml` (sources + bindings + crown jewel candidates) and print a diff for human confirmation; **it does not write to disk automatically**, which requires `--write` |
| C2 | **Manifest schematisation** | define a JSON Schema for `wallfacer.yaml` (a lightweight stdlib implementation is enough), validate unknown keys of `options` per provider → explicit error; `wallfacer source add` goes through the same schema |
| C3 | **`wallfacer gaps`** | output a structured gap list: each entry contains {gap type, evidence, which chain it affects, recommended next action}; supports `--json` for consumption by external agents; this is the data substrate for `mcp` and `SKILL.md` |
| C4 | **`wallfacer mcp` (stdio MCP Server)** | zero-dependency implementation; exposes tools with evidence and permission guardrails such as `record_gate_verdict` / `query_graph` / `replay_in_sandbox` / `read_code_context`; external agents cannot bypass `enforce_verdict_evidence` |
| C5 | **`skills/wallfacer/SKILL.md`** | a playbook for Claude Code / Codex and the like: the standard action sequence of discovery → gap filling → reverse deduction → sandbox → raising a PR |
| C6 | **Unattended Agent inside CI** | wire `wallfacer run --format sarif` into the project's own repository to produce SARIF → upload to a code-scanning platform; periodic regression monitoring (re-run the same workspace and diff the chain status changes) |
| C7 | **Productise the Web workbench** | full navigation: chain list → chain detail → evidence panel → remediation suggestions; visualisation of job history; SARIF/audit bundle download; **security baseline enabled by default (no degradation switch, only explicit declarations of the same kind such as `--allow-remote`)** |
| C8 | **Multi-language AST** | Go / Java extractors, isomorphic to `code_ts.py` (route → handler → sink + line ranges) |

### 5.5 Stage D: differentiation and enterprise-isation (P2, to be started once C is done)

- **Cloud connectors**: AWS / Alibaba Cloud read-only (`SecurityAudit` / `Describe*` / `Get*`), completing the online side of "Cloud & IaC".
- **EDR / baseline online connectors**: Defender for Cloud / Qualys / CrowdStrike (read-only inventory + policy).
- **Automated remediation PRs**: `closure/planner`'s `patch_preview` is already an executable fragment; upgrade it into a closed loop of "generate diff → open PR → CI regression → write the graph state back".
- **Compliance mapping**: three mapping tables — MITRE ATT&CK / NIST CSF / Classified Protection 2.0 (MLPS) — as the second projection of the report.
- **Multi-workspace orchestration**: an asset-level view and risk aggregation for one team with N projects.

---

## 6. Risk register

| Risk | Probability | Impact | Countermeasure |
| --- | --- | --- | --- |
| PR #6/#7 merge conflict or lost fixes | Medium | High | Stage A1 converges immediately into a single branch |
| Baseline assertions change after the semantic fix and are misread as "regression" | Medium | Medium | A4 requires assertion changes to carry a semantic explanation |
| The `CollaborationBlackboard` state machine keeps producing concurrency defects | Medium | Medium | B6 explicit state machine + B8 invariant property tests |
| A solo project "stalls the moment the author takes leave" | Medium | Medium | CODEOWNERS + external review required for key modules |
| Configuration friction causes users to churn | High | High | Stage C prioritises C1/C2/C3 (the highest return on investment) |
| An external agent bypasses the evidence guard and concludes directly | Low | High | The MCP tool layer must reuse the existing `agentcore` guardrails instead of writing a second set |

---

## 7. 10 immediately actionable things (this week)

1. `git checkout feat/lab-container-env && git rebase main`, close PR #6, and merge PR #7.
2. Add `test_no_crown_jewel_is_not_a_blocked_gate`, locking down the A2 semantics.
3. Review and update the expected value of CI's `chain_counts_by_status` (with a semantic explanation attached).
4. Add golden-sample tests for `lab/render.py` (the B2 minimum set: 4 rendering entry points + a secret-leak assertion).
5. Add `--cov-fail-under` to CI (take the measured value; it is suggested to start at 60% and publish it).
6. Write the `wallfacer.yaml` JSON Schema + unknown-key validation for `options` (the C2 minimum set).
7. Implement `wallfacer discover --dry-run`: print the candidate manifest diff without writing to disk (the C1 minimum set).
8. Wire a `radon`/in-house threshold script into CI, producing the `docs/TECHDEBT.md` list.
9. Add `S` to the ruff configuration and fix the wording in `AGENTS.md` in step (B5).
10. Bump the version to `0.3.0`, write the `[0.3.0]` CHANGELOG section, and tag it to trigger the release pipeline.
