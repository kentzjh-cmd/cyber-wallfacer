# Next Iteration Plan (Sprint Roadmap — Strategic Restructuring Edition)

> Current baseline: `main` @ `2b1c422` (**v0.5.0** + M11–M13 delivered in PRs `#73`, `#76`–`#87`, including the on-demand live-sandbox / deduction-engine decompositions in PRs `#82`–`#83`, 2026-12-14). Milestones **M1–M13 are delivered**: M1–M3-B in `v0.3.0`–`v0.4.0`, M4 (agent entry point) and M5/M6 (real-upstream lab closure + runtime EDR evidence) in `v0.4.0`, M7 (automated remediation loop) + M8 (Go / Java Spring extractors) in `v0.5.0`, M9 (real cloud blue-team pilot + declarative login-state closure, see [docs/MEMOS_CLOUD_PILOT_REPORT.md](MEMOS_CLOUD_PILOT_REPORT.md)), M10 (guided MCP onboarding, IDOR/BOLA audit, CVE reachability + runtime verification), and M11 (deterministic APT deduction core + cross-chain choke-point convergence, PR `#73`) targeting `v0.6.0`, M12 (dual-graph exploration lineage, verifiable receipts and `ModelPool` role routing, PRs `#76`–`#81`) targeting `v0.6.5`, and **M13 is delivered** (`7/7`, targeting `v0.7.0`: `AuditIntent`/`WorkerReceipt` scheduler with leases and 0-intent completion, read-only Trivy & Semgrep workers with argv allowlist and nonce framing, internal `playbooks/` + `test_skill_contract.py`, bounded `select_many` probes, Coverage Delta stall brake, and on-demand decompositions M13-6/M13-7). **M14 is in progress** (`v0.8.0`: the first slice of M14-1 — orthogonal `HOST`/`CLOUD` P2 applicability gating — has landed; Identity Pivot, local `requires_all` preconditions, and M14-2..M14-4 follow). The M3-B L2 `compose-lite` item remains **frozen**; Phase 0 keeps the Semgrep OSS open-source rule set with the CI Py 3.12 ratchet. The current mainline follows the **post-M10 defensive evolution roadmap** (M11–M14, with `M15` as a post-M14 candidate) tracked in [docs/TASKS.md](TASKS.md); for the sandbox direction see [docs/SANDBOX_PLAN.md](SANDBOX_PLAN.md) — §4.2 of this document has been superseded by it.
> Upstream basis: [docs/RETROSPECTIVE.md](RETROSPECTIVE.md) (stage retrospective) and four strategic assessments: lab cost / Neo4j ROI / quantitative evaluation / context alignment
> Division of the source of truth: this document is the source of truth for the roadmap and the architectural trade-offs; for day-to-day live progress and the task status board see [docs/TASKS.md](TASKS.md) (aligned with GitHub Issue `#8`–`#11`).

---

## 0. Strategic Correction and Completed Convergence (Stage A)

### 0.1 Four Strategic Principles (the core additions and subtractions)

1. **Freeze the basic lab form so that maintenance cost does not overtake the main objective**:
   - Keep the **container-only mode** (`templates/juice-shop-container.yaml`) and a lightweight local HTTP target stub as the reproducible baseline;
   - Mark the KVM mode (`templates/juice-shop-node.yaml`, `dev/vm/`) as `frozen / manual-only`, and **stop expanding new lab templates horizontally**;
   - Only add security-boundary unit tests for the control plane's single write path [src/wallfacer/lab/waf.py](../src/wallfacer/lab/waf.py) and for config rendering [src/wallfacer/lab/render.py](../src/wallfacer/lab/render.py); **drop the originally planned low-ROI lifecycle tests for `lab/builder.py` / `lab/target.py`**.
2. **Clarify the return-on-investment (ROI) boundary of Neo4j 5**:
   - Keep the existing `GraphStore` Protocol isolation and the CI baseline, and **make no incremental feature investment**;
   - For day-to-day development, evaluation benchmarks and single-project runs, always treat the pure-stdlib `SecurityGraph` (+ lightweight JSON snapshot) as the first-class path;
   - Until there is a clear "attack-chain decision that can only be made by relying on multi-repo / 10k-node / cross-account IAM trust-chain multi-hop graph traversal", **stop requiring every model fine-tune to extend Cypher queries in lockstep**.
3. **Bring the quantitative evaluation baseline forward (shift from "making a single target work" to "hard-metric regression")**:
   - Without depending on a heavy KVM/SafeLine stack, build a regression evaluation set covering four scenario classes — **true positives (TP), negative samples (TN to prevent false positives), effective WAF blocking, configuration drift / route rewriting** — on top of a lightweight controllable HTTP target stub + `LocalRuleSandbox` + real rule snapshots;
   - Every Prompt adjustment, model switch or core engine refactor must produce a Recall / FPR / Gate accuracy / WAF trigger rate / wasted probe rate / Token (`prompt` + `completion`) / elapsed-time P50/P95 comparison.
4. **Deepen the core moat: precise alignment of static audit with runtime context**:
   - Use the deterministic `VerificationContextCompiler` to compile the real routes, Nginx/Ingress rewrites, HTTP Method, parameter carriers, authentication requirements and WAF policies collected by `ConfigReconAgent` and the read-only live collectors directly into strongly constrained inputs for Stage 3/4;
   - Combined with the Pre-flight validation of `dispatch_verification_task` and parameterized controlled probe synthesis, eliminate wasted probes and noisy alerts before a packet is sent.

### 0.2 Completed Convergence (Stage A)

| Action | Result |
| --- | --- |
| PR #6 `fix/p0-impact-gate-and-web-security` | CLOSED (superseded by #7) |
| PR #7 `feat/lab-container-env` | MERGED → squash `4c54ca9` |
| Remote feature branches | Both deleted; `origin/` retains only `main` |
| P0 semantics | `ImpactLevel` decoupled from the gate; `gate-p1-lateral` is no longer judged `BLOCKED` for having "no crown jewel" |
| Web hardening | Zero `innerHTML` residue; `Origin`/`Sec-Fetch-Site` validation + CSP/X-Frame-Options/X-Content-Type-Options |
| Regression | 189 unit tests passed; `chain_counts_by_status == {'mitigated':1,'closed':2}` unchanged |

---

## 1. Measured Baselines and Structural Diagnosis

### 1.1 Measured Engineering Metrics Comparison (convergence starting point `4c54ca9` → Sprint 2 convergence `50b7048`)

| Metric | Starting value (`4c54ca9`) | Sprint 2 convergence (`50b7048`) | Collection command |
| --- | --- | --- | --- |
| Line coverage of the 7 core packages | — (81% repo-wide) | **89.96%** (gate `--cov-fail-under=85`) | `make coverage` |
| Unit tests passing | 185 passed / 4 skipped | **205 tests OK** (skipped=4) | `make test` |
| Ruff (`src/tests/scripts` + `S`) | All checks passed | **0 issue** (including `--select S`) | `make lint && make security-lint` |
| `mypy --strict` | **19 errors / 10 files** | **0 errors (65 files, `strict = true`)** | `make typecheck` |
| Quantitative evaluation (`wallfacer-core-eval-v1`) | Not yet established (depends on a heavy single-target smoke test) | **20/20 (100.0%)**; Recall `1.0000` / FPR `0.0000` / Gate `19/19` / `probes_sent=8` / `waf_triggered=5 (62.5%)` / `wasted_probes=0` / `unexecuted_probes=1` | `make eval` |
| **radon cyclomatic complexity** | 785 blocks, average CC 6.36; `align` CC 191 / `run` CC 78 | **`align` CC 4 / `run` CC 4** (both hotspots cleared from rank F; module/session both `< 25`) | `radon cc src/wallfacer -s` |

> This table is a **frozen Sprint 1 → Sprint 2 convergence record**: both columns are measurements taken at the named commits. The live baseline is the one declared in the header above (`main` @ `a9c3767`, v0.5.0); §1.3 is the complexity ranking frozen at that convergence point, and the **current** measured register is [docs/TECHDEBT.md](TECHDEBT.md).

### 1.2 Measured Structural Cost and Discontinuity Table

| Dimension | Measured fact | File location | Planning decision |
| --- | --- | --- | --- |
| Lab code share | `src/wallfacer/lab/` totals ~2,400 LOC (>11% of the source code, excluding `dev/` and the templates), of which `builder.py` is 856 lines, `render.py` 759 lines, `template.py` 421 lines, `target.py` 271 lines | `src/wallfacer/lab/*` | **Freeze the form**, test only the safe write path |
| Graph backend complexity | `Neo4jGraphStore` 700 LOC; the core engine only calls `find_backward_paths` and `find_blast_radius`, which the pure-stdlib `SecurityGraph` (329 LOC) already fully covers | `src/wallfacer/graph/neo4j_store.py`, `graph/__init__.py` | **Freeze incremental Neo4j development**, default to `SecurityGraph` |
| Telemetry gap | Only the merged `tokens_used` (`total_tokens`) is recorded; the `prompt`/`completion` split, the per-stage `elapsed_ms` and the probe/WAF/wasted-probe counters are missing | `src/wallfacer/agentcore/harness.py:29,98-118`, `agentcore/llm.py:64-96` | **Fill in during Sprint 1**, to serve the Sprint 2 evaluation |
| Collaboration config-root discontinuity | `collaborate()` only passes `resolve_workspace_code_roots(ws)` and omits `resolve_workspace_config_roots(ws)` | `src/wallfacer/service/pipeline.py:181-215` (L205) | **First fix item of Sprint 3** |
| Missing first-round context | `plan_initial()` only serializes a minimal `chain` summary and injects no Nginx rewrite / Method / authentication or WAF rule summary | `src/wallfacer/deduction/collaboration.py:903-980` | **Introduce `VerificationContextCompiler` in Sprint 3** |
| Static probe coupling | `replay_task()` requires a hit on the static `probe.json` before sending anything, otherwise it returns `INCONCLUSIVE / no_probe_match` | `src/wallfacer/sandbox/live.py:863-900` | **Switch to controlled parameterized probe synthesis in Sprint 3** |

### 1.3 Top 10 by Complexity (radon, measured on `main` @ `v0.5.0` / `a9c3767`)

| CC | File:line | Function | Handling strategy |
| --- | --- | --- | --- |
| **192/191 → 3/4** | `graph/aligner.py` | `DeterministicEntityAligner` / `.align` (`S2-4` already split into a 9-rule registry) | `✅ Done` (PR `#16` / `16a8d7c`) |
| **78 → 4** | `deduction/collaboration.py` | `AsyncCollaborationCoordinator.run` (`S2-5` already split into a `CollaborationPhase` FSM) | `✅ Done` (`S2-5`) |
| 103 | `sandbox/probe_synthesis.py:440` | `synthesize_live_probe` | Register in [docs/TECHDEBT.md](TECHDEBT.md), split on demand |
| 79 | `cli/commands/run.py:54` | `handle_pipeline` | Register in [docs/TECHDEBT.md](TECHDEBT.md), split on demand |
| 67 | `lab/template.py:499` | `validate_document` | Register in [docs/TECHDEBT.md](TECHDEBT.md), split on demand |
| 60 | `workspace/runs.py:482` | `_build_run_record` | Register in [docs/TECHDEBT.md](TECHDEBT.md), split on demand |
| 60 | `sandbox/probe_profile.py:447` | `load_probe_profile` | Register in [docs/TECHDEBT.md](TECHDEBT.md), split on demand |
| 56 | `closure/brief.py:77` | `build_remediation_brief` | Register in [docs/TECHDEBT.md](TECHDEBT.md), split on demand |
| 56 | `workspace/discovery.py:74` | `discover_workspace` | Register in [docs/TECHDEBT.md](TECHDEBT.md), split on demand |
| 50 | `agentcore/strategist_tools.py:280` | `validate_dispatch_preflight` | Register in [docs/TECHDEBT.md](TECHDEBT.md), split on demand |
| 47 | `closure/planner.py:49` | `_extract_chain_context` | Register in [docs/TECHDEBT.md](TECHDEBT.md), split on demand |
| 46 | `agentcore/config_tools.py:190` | `_parse_yaml_sections` | Register in [docs/TECHDEBT.md](TECHDEBT.md), split on demand |

### 1.4 Coverage Valleys and Handling Strategy

| Module | Coverage | Uncovered | Handling strategy |
| --- | --- | --- | --- |
| `lab/waf.py` | **0%** | 29 | **Must be tested in Sprint 1** (the only write path in the whole repo allowed to change the control plane) |
| `lab/builder.py` / `lab/target.py` | 31% / 33% | 303 / 93 | **Frozen; do not chase test coverage** (keep `lab/` out of the core-package gate) |
| `cli/commands/{workspace,lab,common,source}.py` | 31%~60% | 174 | Add tests on demand alongside the entry points and the evaluation; do not list as a separate high-priority Sprint |
| `agentcore/llm.py` | 48% | 26 | **Tested in Sprint 1 together with the telemetry split** |
| `collectors/live/{wazuh,safeline}.py` | 53% / 67% | 97 / 73 | **Read-only contract tests added in Sprint 3 along with the context alignment** |

### 1.5 Local Environment Notes (affect reproduction)

- pip defaults to `http://mirrors.tencentyun.com/pypi/simple`, whose mirror proxy has been reset → **you must switch to an explicit index**;
- The system has no `ensurepip` → **a venv with pip cannot be created**, so only `--user --break-system-packages` can be used;
- pypi.org and files.pythonhosted.org are directly reachable.

```bash
python3 -m pip install --user --break-system-packages \
  --index-url https://pypi.org/simple pytest pytest-cov ruff mypy radon
```

---

## 2. Sprint 1 — Quality Gate Consolidation and Telemetry Foundation (Issue `#8`, completed)

> Goal: with heavy infrastructure frozen, lock down the engineering gates and complete the fine-grained cost and behaviour telemetry required by the Sprint 2 quantitative evaluation.

| ID | Status | Task | Files | Acceptance criteria | Effort |
| --- | --- | --- | --- | --- | --- |
| **S1-1** | `✅ Done` | Core-package coverage gate and ratchet | `.github/workflows/ci.yml`, `pyproject.toml` | For the core engine packages (`models/graph/deduction/agentcore/sandbox/closure/service`), CI applies `--cov-fail-under=85`, so that the frozen `lab/` does not drag the number down (PR `#12` / `a090d6a`) | 0.5d |
| **S1-2** | `✅ Done` | Convergence of the 19 `mypy --strict` errors and enabling the switch | `pyproject.toml`, `deduction/collaboration.py` and 10 files in total | `strict = true` reaches **0 errors**, with no blanket ignore (PR `#12` / `a090d6a`) | 1d |
| **S1-3** | `✅ Done` | Unifying the Ruff rule scope | `pyproject.toml:49`, `AGENTS.md` §4 | Define the scope of the `S` security rules and keep local and CI consistent (PR `#12` / `a090d6a`) | 0.2d |
| **S1-4** | `✅ Done` | Security unit tests for the only control-plane write path `lab/waf.py` | `tests/test_lab_waf.py` | Cover the rejection of undeclared apps / out-of-scope targets and the zero write operations; `lab/waf.py` reaches **100%** coverage (PR `#12` / `a090d6a`) | 0.5d |
| **S1-5** | `✅ Done` | Fine-grained cost and behaviour telemetry instrumentation | `agentcore/llm.py`, `agentcore/harness.py`, `deduction/collaboration.py`, `workspace/runs.py` | Split `prompt_tokens` / `completion_tokens`, record `elapsed_ms`, `probes_sent` / `waf_triggered` / `wasted_probes`, and persist them via `--save-run` (PR `#12` / `a090d6a`) | 1d |
| **S1-6** | `✅ Done` | Version alignment and declaration of the frozen boundary | `pyproject.toml`, `CHANGELOG.md`, `AGENTS.md` | `0.3.0` aligned with the `[0.3.0]` CHANGELOG (`815c787`) | 0.2d |

**Sprint 1 exit criteria**: the CI core-package coverage gate and `mypy --strict src` (0 errors) are all green; `tests/test_lab_waf.py` passes; the telemetry JSON can be written to disk (Issue `#8` is closed).

---

## 3. Sprint 2 — Quantitative Evaluation Baseline + Precise Hotspot Refactoring (Issue `#9`, completed)

> Goal: build a quantitative evaluation system that does not depend on heavy container/KVM stacks, providing hard-metric anchors for the subsequent Prompt tuning, model switching and context alignment; and under that guardrail, split only the 2 core complexity hotspots that directly affect audit precision.
> Note: **explicitly drop the originally planned `S2-7` (lifecycle tests for `lab/builder.py` / `lab/target.py`) as well as the batch CC clearance unrelated to core reasoning.**

| ID | Status | Task | Files / carrier | Acceptance criteria | Effort |
| --- | --- | --- | --- | --- | --- |
| **S2-1** | `✅ Done` | Lightweight evaluation runner and metrics panel | `benchmarks/eval/`, `scripts/run_eval.py` | Pure stdlib + local lightweight HTTP target stub + `LocalRuleSandbox`, zero Docker/KVM dependency, aggregating Recall / FPR / Gate / WAF / Token / P50 & P95 (PR `#13` / `e9abfe8`) | 3d |
| **S2-2** | `✅ Done` | 20-case regression evaluation sample set | `benchmarks/eval/cases.json` | Covers **TP(6) / TN(6) / WAF blocking(4) / configuration drift and route rewriting(4)**, 20/20 PASS (PR `#13` / `e9abfe8`) | 4d |
| **S2-3** | `✅ Done` | Freezing the evaluation baseline and the CI regression | `docs/BENCHMARK.md`, `benchmarks/eval/baseline.json`, `.github/workflows/ci.yml` | Produce a baseline and wire it into the `--baseline` diff and the `--fail-on-regression` CI check (PR `#13` / `e9abfe8`) | 1d |
| **S2-3b** | `✅ Done` | Telemetry semantics fix, pure-stdlib structured logging and release engineering convergence | `deduction/collaboration.py`, `observability.py`, `py.typed`, `Makefile`, `.github/workflows/release.yml` | 1) By `probe_executed`, clearly split `probes_sent` / `wasted_probes` / `unexecuted_probes`, and fix the `waf_triggered` criterion and the evaluation denominator, then recompute `baseline.json`; 2) Add the pure-stdlib `wallfacer.observability` (`contextvars` + JSON line) and hook it into the execution chain; 3) Add `src/wallfacer/py.typed`, the top-level `Makefile` (`make check`) and the `release.yml` `SHA256SUMS` + provenance attestation (PR `#14` / `50b7048`) | 0.5d |
| **S2-4** | `✅ Done` | Precise refactor #1: turning `aligner.align` into a rule table | `src/wallfacer/graph/aligner.py`, `tests/test_aligner_rules.py` | Extract `AlignmentRule` / `AlignmentContext` / `AlignmentMatch` and a 9-rule `DEFAULT_ALIGNMENT_RULES` table, bringing `align` down from CC 191 to **CC 4** (the highest CC in the whole module is 18); add boundary tests for every rule, fixed-seed invariants and a golden regression over the 12 `orders-benchmark` alignment edges, with zero regression on the evaluation baseline (PR `#16` / `16a8d7c`) | 3d |
| **S2-5** | `✅ Done` | Precise refactor #2: making the `collaboration.run` state machine explicit | `src/wallfacer/deduction/collaboration.py`, `tests/test_collaboration_fsm.py` | Extract the `CollaborationPhase` enum + `COLLABORATION_TRANSITIONS` transition table + `_CoordinatorSession`, bringing `run` down from CC 78 to **CC 4** (the highest CC among the new methods is 11); add table-driven state machine / version / priority-pruning and concurrency-interleaving invariant tests, with **zero regression on the evaluation baseline** | 3d |

**Sprint 2 exit criteria**: a single command completes the full evaluation and generates the `docs/BENCHMARK.md` baseline; both rank F hotspots `aligner.align` and `collaboration.run` are cleared with no regression in the evaluation score; and the iron rule is established: "before changing the Prompt / switching the model / changing the engine, run an eval diff first".

---

## 4. Sprint 3 — Core Deep-Water Zone (Issue `#10`, two-stage delivery)

> To prevent 12 tasks from running in parallel within the same iteration cycle and blurring the mainline, Sprint 3 is explicitly split into two consecutive delivery stages:
> - **M3-A (mainline context alignment · `v0.4.0-rc1`)**: `S3-1`..`S3-6` close the loop first, not blocked by the container emulation infrastructure;
> - **M3-B (runtime emulation sandbox · `v0.4.0`)**: `SB-1`..`SB-5` are delivered afterwards, once the M3-A mainline metrics are validated (`SB-6` stays deferred at P3).

### 4.1 M3-A — Precise Alignment of Static Audit and Runtime Context (`S3-1..S3-6`)

> Goal: close the data discontinuity between `ConfigReconAgent` / the read-only live collectors and the Stage 3/4 payload verification, drive the probes with precise static + runtime constraints, and significantly reduce the false positive rate, the wasted probe rate and the Token consumption.

| ID | Status | Task | Files | Acceptance criteria | Effort |
| --- | --- | --- | --- | --- | --- |
| **S3-1** | `✅ Done` | Fixing the collaboration-stage config-root discontinuity | `src/wallfacer/service/pipeline.py` (`resolve_workspace_collaboration_roots`) | `collaborate()` passes to `AsyncCollaborationCoordinator` the merged `resolve_workspace_code_roots(ws) + resolve_workspace_config_roots(ws)`, so that Stage 3/4 can read the Nginx/Compose/WAF configuration files | 0.5d |
| **S3-2** | `✅ Done` | Deterministic `VerificationContextCompiler` | `src/wallfacer/models.py`, `src/wallfacer/deduction/context_compiler.py` | Zero LLM Token cost; along the `AttackChain`, compiles a strongly typed `VerificationContext`: 1) **Entry contract** (the real external path after applying the Nginx/Ingress `location`/`rewrite`, the HTTP Method, the parameter carrier, the authentication prerequisites); 2) **Defence profile** (WAF `block`/`detect_only`, the effective rule families / regex summaries, the EDR policies); 3) **Sink criteria** (the vulnerability type and the harmless trigger characteristics) | 4d |
| **S3-3** | `✅ Done` | First-round constraint injection in `ThreatStrategistAgent` | `src/wallfacer/deduction/collaboration.py`, `agentcore/strategist_tools.py` | `plan_initial()`, `react_to_observations()` and `expand_chain_anchor` automatically carry the redacted compiled `VerificationContext` (PR [#29](https://github.com/kentzjh-cmd/cyber-wallfacer/pull/29) / `3d50692`) | 2d |
| **S3-4** | `✅ Done` | `dispatch_verification_task` Pre-flight constraint validation | `src/wallfacer/agentcore/strategist_tools.py`, `deduction/collaboration.py` | Deterministically intercept the probe requests before they are enqueued (route deviation / Method mismatch / repeatedly hitting a payload already blocked by a rule) and return a structured reason; they are not counted as sent packets and the `preflight_rejections` telemetry is recorded (PR [#29](https://github.com/kentzjh-cmd/cyber-wallfacer/pull/29) / `3d50692`) | 3d |
| **S3-5** | `✅ Done` | Parameterized controlled probe synthesis in `LiveHttpSandbox` | `src/wallfacer/sandbox/live.py`, `tests/test_live_{probe_synthesis,collectors_contract}.py` | While strictly honouring the loopback/RFC1918, the non-destructive canary and the budget circuit-breaker boundaries, support the automatic instantiation of requests from `VerificationContext` + `ExploitHypothesis`, escaping the hard binding to the static hand-written `probe.json`; add read-only contract unit tests for `collectors/live/{safeline,wazuh}.py` (`feat/m3a-live-probe-synthesis`) | 4d |
| **S3-6** | `✅ Done` | Multi-model evaluation comparison and regression acceptance | `docs/BENCHMARK.md` | On the same Sprint 2 evaluation set (covering at least **2 different LLM models**), produce a before/after comparison that verifies **a drop in FPR, a drop in the wasted probe rate, a rise in the WAF blocking accuracy rate, and a drop in the per-audit Token cost and the average number of rounds** | 2d |

**M3-A exit criteria**: prove on `docs/BENCHMARK.md` that the alignment-enhanced version is significantly better than the Sprint 2 baseline on 2 different models (three positive improvements: FPR, wasted probe rate, Token cost), and that the `juice-shop-container` live-fire smoke test covers the target path without any hand-written dedicated new probe.

### 4.2 M3-B — Runtime Emulation Sandbox (`SB-1..SB-6`)

> **⚠️ Superseded by the convergence of [docs/SANDBOX_PLAN.md](SANDBOX_PLAN.md) (2026-12-04)**: the `SB-1`..`SB-6` of this section are retained as the historical basis of the proposal,
> while the actual execution follows the `S0`..`S5` of SANDBOX_PLAN (milestones `SB-A`/`SB-B`/`SB-C`). Differences: added **L1 contract target (zero Docker)**
> and **conclusion-strength tiering**, **trivy moved out of CI**, plus new **real-experiment integration constraints** (SANDBOX_PLAN §11). The item-by-item mapping is in SANDBOX_PLAN §9.

> Goal: turn the current "paper" full-stack dual-container orchestration (`generate_sandbox_compose` only renders a YAML string, with no executor) into a **self-contained, deterministic runtime emulation environment that can enter CI**, empirically proving three classes of gates: **runtime environment configuration inspection**, **system vulnerability analysis** and **WAF rule analysis**, and for the first time upgrade **EDR silence (`EDR_EVASION`) from static snapshot inference to sandbox-measured evidence**.
> Positioning: complementary to `S3-5` (parameterized probe synthesis) — S3-5 answers "where do the probes come from", this section answers "where do the probes hit and what to look at afterwards". It does not touch the frozen `lab/` template system.

#### Topology (single compose, `internal: true`, published ports bound only to `127.0.0.1`)

```text
sandbox-net (internal)
├─ waf-nginx        nginx + modsecurity (CRS), audit log exposed for event_id parsing
│    └─→ target      Ubuntu container: web app + SQLite (DB merged inside the target container, zero extra containers)
│                     ├─ provisioning → runtime-config.json (real routes/nginx rewrites/auth/env snapshot)
│                     └─ trivy scan → baseline.json (system vulnerability baseline snapshot)
├─ edr-manager      EDR control plane (CI tier: pure stdlib MockEdrControlPlane)
│    └─← edr-agent   agent stub inside the target container (heartbeat + policy-driven alert reporting)
└─ canary-imds      Real Mock IMDS (169.254.169.254 path + fixed credential response)
```

Key trade-off: **the DB uses SQLite merged inside the target container** (consistent with the `orders-benchmark` semantics, one container fewer); the `wazuh-manager` single-container acceptance tier (reusing the read-only `collectors/live/wazuh.py` adapter) is deferred as an optional profile and does not enter CI.

| ID | Status | Priority | Task | Files | Acceptance criteria | Effort |
| --- | --- | --- | --- | --- | --- | --- |
| **SB-1** | `✅ Done` | P1 | Hardening the compose topology: Real Mock IMDS (169.254 path + canary credential), coraza audit log mounting, healthcheck, image pinning, resource limits and read-only mounts | `src/wallfacer/sandbox/local.py` (`generate_sandbox_compose`), `templates/` | The rendered compose has a meaningful canary response; the audit log can be parsed by `event_id_pattern`; all images pin a tag, with no `latest`; the template unit tests cover the new semantics | 1d |
| **SB-2** | `✅ Done` | P1 | `MockEdrControlPlane` (a pure stdlib HTTP control plane): agent registration / heartbeat (`agent_status: online/offline`), policy distribution (`policy_mode: block/detect_only`), an alert query API + an agent stub inside the target container (heartbeat + policy-rule-driven alert reporting) | new `src/wallfacer/sandbox/edr_plane.py` | Exposes the same read-only snapshot contract as `EdrCollector` to the upper layers; zero third-party dependencies; a `policy_mode` switch takes effect immediately; the unit tests cover all three faces: heartbeat / policy / alerts | 2d |
| **SB-3** | `✅ Done` | P1 | In-sandbox snapshot producers: provisioning produces `runtime-config.json` (real routes/nginx rewrites/Method/auth/env) + trivy produces `baseline.json` → mounted into `sandbox/artifacts/` and fed as-is into the existing `collectors/{nginx,baseline}.py` offline pipeline and then into the graph | `sandbox/` provisioning script, `src/wallfacer/sandbox/` | The configuration drift detection (static audit vs runtime snapshot) and the P2 gate decisions consume the sandbox-measured snapshots; zero new decision code, snapshot generation only | 1.5d |
| **SB-4** | `✅ Done` | P1 | EDR silence live measurement: extend the sandbox `SUPPORTED_STAGES` with `EDR_EVASION`, add the `observe_edr(chain, window)` protocol method; after the probe replay, query the control plane for alerts within the relevance window (reusing the `WAZUH_RULE_TACTICS` tactics mapping) | `src/wallfacer/sandbox/{__init__,local,live}.py`, `src/wallfacer/deduction/engine.py` | sink triggered + no alert within the window → `edr_silent_observed` evidence + `BYPASSED`; sink triggered + only a detect_only alert → “visible but not blockable” evidence; `gate-p1-edr` may optionally consume the measured evidence (the static snapshot inference is retained as the degraded path) | 2d |
| **SB-5** | `❄️ Frozen` | P2 | Third factory tier `kind: compose` executor (`up → health → replay → down`, with an explicit subprocess argument list) + graceful degradation to L0 when docker is unavailable or times out, recording the `sandbox_backend=downgraded` telemetry; add an L1 smoke case to `benchmarks/eval` (skipped in CI when there is no docker) | `src/wallfacer/sandbox/factory.py`, `benchmarks/` | The degraded path concludes `INCONCLUSIVE` rather than a false success; the eval smoke case is skipped without going red in a docker-less environment | 2d |
| **SB-6** | `❄️ Deferred` | P3 | `wazuh-manager` single-container acceptance tier (only 55000/1514/1515, without pulling indexer/dashboard) wired to a `collectors/live/wazuh.py` smoke test | `templates/`, `docs/` | manual-only optional profile; the `EdrCollector` snapshot contract matches the Mock tier, switched by a factory flag | deferred |

**SB exit criteria**: E2E starts one set with memory ≤ 512MB (the wazuh acceptance tier counted separately); CI runs only the Mock tier; the EDR silence scenario produces persistable `Evidence` (the guardrail forbidding a conclusion without evidence is unchanged); no new Python third-party dependency is added.

---

## 5. Sprint 4 — Lightweight Agent Entry-Point Exposure (Issue `#11`, completed)

> Goal: once the audit core and the evaluation metrics are solid, expose the capabilities to external Coding Agents and CI pipelines with minimal friction. The deep cosmetic work on the Web workbench and the complex connectors are deferred.

| ID | Status | Task | Acceptance criteria | Effort |
| --- | --- | --- | --- | --- |
| **S4-1** | `✅ Done` | `wallfacer gaps --json` | Outputs a stable, versioned structured gap list (`{gap_type, evidence, impacted_chains, suggested_action}`), with the actions mapping one-to-one onto the `agentcore` tools | 3d |
| **S4-2** | `✅ Done` | Lightweight manifest Schema validation + `wallfacer discover --dry-run` | A stdlib implementation of the `wallfacer.yaml` and `options` validation (with precise error paths); `discover` auto-sniffs the source / IaC / proxy configuration to produce a candidate manifest diff, **does not write to disk by default** and requires `--write` | 5d |
| **S4-3** | `✅ Done` | Zero-dependency `wallfacer mcp` (stdio MCP Server) + out-of-scope tests | Exposes `record_gate_verdict` / `query_graph` / `replay_in_sandbox` / `read_code_context`, **all reusing the `agentcore` evidence and permission guardrails**; must include a negative unit test in which an external Agent tries to write `CLOSED` without evidence and is blocked | 5d |
| **S4-4** | `✅ Done` | `skills/wallfacer/SKILL.md` + unattended CI in this repo | Provides a standard playbook for Claude Code / Codex; this repository's CI wires in `wallfacer run --format sarif` to produce SARIF scan results | 2d |

**Sprint 4 exit criteria**: an external Coding Agent can complete the end-to-end verification and fix loop via `discover` → `gaps --json` → `mcp`, and it is structurally impossible to bypass `enforce_verdict_evidence`.

---

## 6. Milestones and Releases

| Milestone | Covered Sprint | Issue | Version | Current progress | Release criteria |
| --- | --- | --- | --- | --- | --- |
| **M1 Gates and telemetry** | S1 | `#8` | `v0.3.0` | `✅ 6/6 (100%)` | The core-package coverage and `mypy --strict` gates take effect; `lab/waf.py` gets its supplementary tests; the fine-grained Token / elapsed-time / probe telemetry goes live; the version number is aligned |
| **M2 Evaluation and precise clearance** | S2 | `#9` | `v0.3.1` | `✅ 6/6 (100%)` | The 20-case evaluation set, the orthogonal telemetry semantics, the stdlib logging, `docs/BENCHMARK.md` and the rank F clearance of `aligner.align` / `collaboration.run` are all complete, with zero evaluation regression |
| **M3-A Precise context alignment** | S3 (mainline) | `#10` | `v0.4.0-rc1` | `✅ 6/6 (100%)` | `VerificationContextCompiler` + Pre-flight validation + parameterized probes go live; beats the M2 baseline metrics on ≥2 LLM models (dual real LLMs `glm-5.3-flash` / `deepseek-v4.1-flash`, 0.0000 FPR, ~3.8k–5.6k tokens/turn) |
| **M3-B Runtime emulation sandbox** | S3 (supplementary) | `#10` | `v0.4.0` | `✅ 18/28 (64%, L2 Frozen)` | Delivered per the `SB-A`/`SB-B`/`SB-C` milestones of [docs/SANDBOX_PLAN.md](SANDBOX_PLAN.md): `S0`, `S1` (L1 contract target, zero Docker), `S2-5` (pluggable WAF criteria), `S4` (EDR dynamic observation) and `S5-3`/`S5-4` are delivered; the remaining L2 `compose-lite` item is **frozen** in favour of the local L3 live-fire lab + L1 Twin combination |
| **M4 Agent entry-point closed loop** | S4 | `#11` | `v0.4.0` | `✅ 4/4 (100%)` | `gaps --json` + `discover` + `mcp` + `SKILL.md` are all in place, and the external Agent closed loop plus the negative evidence-guardrail tests pass |
| **M5 Real upstream lab closure** | S5 | — | `v0.4.0` | `✅ 6/6 (100%)` | A real upstream open-source project (SearXNG, commit `4101794`) is driven through the full white-box loop: 182 findings → 152 chains → 20 with source-to-sink paths → live-fire SSRF confirmed → 5 ranked remediation items; 4 **general** platform defects are fixed along the way |
| **M6 Runtime EDR evidence closure** | S6 | — | `v0.4.0` | `✅ 3/3 (100%)` | The `edr_evasion` gate is upgraded from a static posture snapshot to runtime evidence, attributed precisely to the EDR agent monitoring the chain's target workload; the live measurement overturned the snapshot conclusion (`policy_mode=block` → `edr_silent_observed`, gate flipped to bypassed) |
| **M7 Automated remediation loop** | S7 | — | `v0.5.0` | `✅ 4/4 (100%)` | The MCP `wallfacer_get_remediation_brief` tool, the benign-control closure regression guard (which catches over-broad fixes that break benign requests), and the PR-ready `pr_proof_block` are all delivered |
| **M8 Multi-language static extractors** | S8 | — | `v0.5.0` | `✅ 4/4 (100%)` | Zero-dependency route, auth-middleware, and call-graph extraction for **Go** (`net/http`, Gin, Echo, Chi) and **Java Spring** (Spring Boot / Spring MVC) alongside Python and TypeScript/Express, behind the shared `CodeStructureExtractor` protocol |
| **M9 Real cloud blue-team pilot & login-state closure** | S9 | — | `v0.6.0` | `✅ 4/4 (100%)` | End-to-end blue-team pilot on a remote cloud host (`usememos/memos v0.18.2` + public HTTPS ModSecurity OWASP CRS + SSH direct tunnel + remote `wazuh-agent` → local manager), delivering `AuthSessionProvider` + `verify_tls`, Go cross-file route-group propagation, `${ENV_VAR}` placeholder hygiene, and self-hosted Nginx/host remediations ([docs/MEMOS_CLOUD_PILOT_REPORT.md](MEMOS_CLOUD_PILOT_REPORT.md)) |
| **M10 Coding-agent onboarding, access-control audit & CVE verification** | S10 | — | `v0.6.0` | `✅ 4/4 (100%)` | Guided MCP cold-start onboarding with `disabled_layers`, multi-role IDOR/BOLA & auth-bypass audit with differential probes, system/component CVE reachability with upgrade closure, and non-destructive dynamic P1–P3 CVE runtime verification (PRs `#68`–`#71`, see [docs/TASKS.md](TASKS.md) §4.7) |
| **M11 Deterministic APT deduction & global choke-point convergence** | S11 | — | `v0.6.0` | `✅ 5/5 (100%)` | `PrimitiveType` + Gate Applicability Matrix (no P1 early pruning on blind controls), orthogonal `detection_coverage`, `deduce_from_crown_jewels()` + `Assume Breach`, cross-chain greedy Choke Point ranking, and 0-Token regression cases in `benchmarks/eval/` |
| **M12 Dual-graph exploration lineage, verifiable receipts & ModelPool** | S12 | — | `v0.6.5` | `✅ 7/7 (100%)` | Stdlib `ExplorationGraph` (append-only `exploration.jsonl` + `TRACE_REF` + `audit_anchors`, Neo4j stays frozen), fingerprint-invalidated `--resume-run`, `CodeAuditAgent` ↔ `ConfigReconAgent` hint handoff + `agent_engine.py` budget passthrough, `TerminationReason`, `HttpReceipt` + verbatim quote verification (`raw_ref` preserved), and `ModelPool` routing (priority list, 429/500/timeout failover with cooldown, Planner/worker role routing) |
| **M13 Intent-driven loop, defensive workers, skill contracts & brake** | S13 | [#84](https://github.com/kentzjh-cmd/cyber-wallfacer/issues/84) | `v0.7.0` | `✅ 7/7 (100%)` | `AuditIntent` / `WorkerReceipt` + intent leases & 0-intent completion, first-wave read-only Trivy & Semgrep workers (argv prefix allowlist + nonce framing; offensive binaries excluded), internal `playbooks/` + machine-verified skill contracts (`test_skill_contract.py`), bounded `select_many` non-destructive probes, Coverage Delta stall brake, and on-demand live-sandbox / deduction-engine decompositions |
| **M14 Advanced APT planes, MCP expansion & lightweight workbench views** | S14 | — | `v0.8.0` | `🔜 1/4 (25%)` | M14-1 delivered (orthogonal `HOST`/`CLOUD` P2 applicability + Identity Pivot + local Gate/Edge `requires_all` AND preconditions); remaining: ControlPlane/CI & K8s RBAC/NetworkPolicy/IAM offline snapshot fixtures, MCP exposure of Assume Breach / Choke Point / incremental resume, and lightweight SVG/Mermaid coverage & lineage panels in `web/` |

---

## 7. Risks and Countermeasures

| Risk | Probability/Impact | Countermeasure |
| --- | --- | --- |
| The evaluation set samples are themselves biased or overfit to the target stub | Medium/Medium | The samples must include negative samples and rewritten samples taken from real code / configuration / WAF rule snapshots; run the comparison on at least 2 different LLMs |
| The `VerificationContext` compilation loses edge cases and wrongly blocks legitimate probes | Medium/High | Pre-flight validation only intercepts "deterministic conflicts" (such as a non-existent route / an absolute Method mismatch); when uncertain it lets the probe through and tracks the Recall change in the evaluation set |
| Splitting `aligner.align` and `collaboration.run` introduces subtle regressions | Medium/High | Land the S2-1~S2-3 evaluation baseline first, then refactor; keep a single PR ≤ 400 lines, using the 12 `orders-benchmark` alignment edges + the evaluation set as double insurance |
| After the coverage gate goes live, fluctuations in the frozen directories turn CI red | Medium/Medium | The gate scope is explicitly limited to the core engine packages (`models/graph/deduction/agentcore/sandbox/closure/service`) and is not bound to `lab/` |
| An external Agent bypasses the evidence guardrail through MCP | Low/High | The MCP server forcibly reuses `agentcore.enforce_verdict_evidence` and the red-line validation, backed by negative regression tests |
| Re-using refuted `Intent` records across `run_id` hides newly introduced vulnerabilities after code/config edits | Medium/High | Bind every exploration-graph refutation cache key to canonical asset/file content fingerprints (`paths.py` / `attributes.py` staleness) so any changed target invalidates prior refutations |
| Wrapping too many external security CLIs in M13 bloats subprocess security boundaries and CI matrices | High/Medium | Converge M13 first wave to **Trivy** (SCA/SBOM + IaC) and **Semgrep** (scoped SAST) behind the unified `WorkerReceipt` protocol; keep Grype/OSV-Scanner/Checkov/OPA as protocol extension points |
| Generic AND-OR hypergraph traversal explodes path counts and breaks `AttackChain` / SARIF / MCP consumers | Medium/High | Restrict M14 conjunctions to local Gate/Edge-level `requires_all` preconditions rather than full hypergraph path enumeration, keeping `AttackChain` wire compatibility intact |
| Autonomous Planner loops burn tokens or stall without producing new coverage | High/Medium | `ModelPool` role-based routing/cooldown landed in M12 (the Planner reaches the strong tier, the extraction workers the cheap/local tier); enforce a Coverage Delta stall brake inside `CollaborationBudget` in M13 |

---

## 8. Explicit Non-Goals and Frozen List (this round)

- ❄️ **Freeze the expansion of the lab form**: the KVM mode (`templates/juice-shop-node.yaml`, `dev/vm/`) is marked for read-only maintenance, **no new lab templates are added**, and no low-ROI coverage tests for `lab/builder.py` / `lab/target.py` are written;
- ❄️ **Freeze the development of new Neo4j features**: keep the `GraphStore` interface compatible and the existing CI integration, add no more heavy Cypher logic for single-machine analysis, and default to `SecurityGraph`;
- ❌ **Do not introduce new runtime third-party dependencies**: keep `models.py` and the core paths purely portable Python stdlib;
- ❌ **Do not run a broad CC-reduction campaign**: apart from `aligner.align` and `collaboration.run`, the remaining high-CC functions are only registered in [docs/TECHDEBT.md](TECHDEBT.md) for on-demand refactoring;
- ❌ **Defer the low-leverage features**: the deep cosmetic work on the Web workbench UI, the AWS/Alibaba Cloud/Defender online connectors, multi-tenancy and the approval flow. (The Go/Java AST extractors and the Web SSE live-update channel were originally listed here; both have since been delivered as **M8** and as part of the `#54` read-only dashboard work, and are no longer deferred.)
- ❌ **Explicitly abandon the heavy platform infrastructure outside the core flow (ARTEX benchmark convergence)**: the cross-run persistent memory store / general Agent Memory DB, the OpenAPI contract, the process-level worker concurrency rewrite, the standalone ADR directory and the contributor extension handbook are all excluded from this round's Sprint, keeping the single-person iteration focused on the M2 refactor and the M3 static-runtime context alignment. (The Web SSE live-update channel was originally listed here; it has since been delivered as part of the `#54` read-only dashboard work and is no longer abandoned.)

---

## 9. Post-M10 Defensive Evolution Roadmap (`M11–M14`, `v0.6.0` ~ `v0.8.0`)

> **Positioning**: Strictly preserves Cyber Wallfacer's blue-team white-box defense and **Non-Exploitative Verification** posture — no active exploit payloads or automated offensive execution. Upgrades two mainlines: (1) **Agent orchestration & dual-graph data exchange** (`ExplorationGraph` + `AuditIntent` + read-only defensive workers + `ModelPool`) and (2) **APT-grade reverse attack-chain deduction** (`PrimitiveType` applicability matrix + Crown-Jewel reverse traversal + Identity Pivot / local AND preconditions + cross-chain Choke Point convergence).
> **Sequencing rationale**: Prioritizes zero-token deterministic engine fixes and global choke-point ranking first (`M11`), then dual-graph lineage and multi-model resilience (`M12`), before opening autonomous `AuditIntent` loops with a stall brake (`M13`) and advanced APT plane collectors/MCP/UI (`M14`).

### 9.1 Non-Negotiable Guardrails for `M11–M14`

1. **0-Token deterministic fast path must never degrade**: source sync, cross-layer alignment, deterministic P1–P3 pruning, `cve_verifier.py` static pre-screening, and the `wallfacer-core-eval-v1` (20/20) regression suite must remain runnable with zero LLM calls.
2. **Evidence binding & prompt-injection isolation**: every conclusion keeps `evidence_refs` / line-range verification and `enforce_verdict_evidence`; external scanner output and code comments undergo schema normalization and Prompt-Injection Framing before entering the Planner.
3. **Lightweight stdlib kernel & frozen boundaries**: continue evolving `src/wallfacer/agentcore/` with zero new runtime third-party Python dependencies; **Neo4j remains frozen** (persist `ExplorationGraph` and `audit_anchors` purely via stdlib under `runs/<run_id>/`).

### 9.2 Phase Overview

| Milestone | Target Version | Theme | Primary Pain Point Addressed | Key Deliverables |
| --- | --- | --- | --- | --- |
| **M11** | `v0.6.0` | Deterministic APT Deduction Core & Choke-Point Convergence | Blind P1 EDR pruning on app-layer flaws (`IDOR`/`AUTH_BYPASS`), single `CODE_SINK` anchor limit, low-leverage per-chain fixes | `PrimitiveType` Gate Applicability Matrix, orthogonal `detection_coverage`, `deduce_from_crown_jewels()` + `Assume Breach`, greedy cross-chain Choke Point ranking, 0-Token eval cases |
| **M12** | `v0.6.5` | Dual-Graph Lineage, Verifiable Receipts & `ModelPool` | Stages drop intermediate hints; budget exhaustion looks like completion; `chains.json` drops `raw_ref`; single-model 429/500 stalls runs | Stdlib `ExplorationGraph` (`exploration.jsonl` + `TRACE_REF`) + `audit_anchors`, fingerprint-keyed `--resume-run`, `agent_engine.py` budget passthrough, `TerminationReason`, `HttpReceipt` + verbatim quote check, `ModelPool` cooldown & role routing |
| **M13** | `v0.7.0` | Intent-Driven Loop, Read-Only Workers, Skill Contracts & Brake | Rigid waterfall; lack of reusable SCA/SAST/IaC workers & deep CVE playbooks; unverified skill-to-model drift; single-probe limit | `AuditIntent` / `WorkerReceipt` + leases & 0-intent completion, Trivy & Semgrep workers (argv allowlist + nonce framing; no offensive binaries), internal `playbooks/` + `test_skill_contract.py`, bounded `select_many` non-destructive probes, Coverage Delta stall brake |
| **M14** | `v0.8.0` | Advanced APT Planes, MCP Exposure & Lightweight Views | Unscoped P2 host/egress gating on app-layer flaws, missing identity-pivot / multi-precondition chains, thin CI/K8s/IAM snapshot coverage, limited workbench visibility | Orthogonal P2 applicability (`HOST`/`CLOUD`) + Identity Pivot + local Gate/Edge `requires_all` preconditions, ControlPlane/CI & K8s RBAC/NetworkPolicy/IAM snapshot fixtures, MCP exposure (`Assume Breach` / Choke Points / resume), lightweight SVG/Mermaid workbench panels |

---

## 10. Current Executable Queue (post-v0.5.0)

1. **`S3-1` + `S3-2` (`✅ Done`)**: the `collaborate()` config-root discontinuity has been fixed and the pure-stdlib deterministic `VerificationContextCompiler` has landed (PR `#28`);
2. **`S3-3` + `S3-4` (`✅ Done`)**: in `ThreatStrategistAgent` the redacted `VerificationContext` has been injected, and in `dispatch_verification_task` the deterministic Pre-flight constraint validation plus the `preflight_rejections` telemetry has landed;
3. **`S3-5` (`✅ Done`)**: the controlled parameterized probe synthesis has landed in `LiveHttpSandbox` (including the non-destructive canary, the safe Method and the synthesis budget circuit-breaker guardrails), and the HTTP-level read-only contract unit tests for `collectors/live/{safeline,wazuh}.py` have been added (`feat/m3a-live-probe-synthesis`);
4. **`S3-6` (`✅ Done`)**: the `≥2` model comparison acceptance has been wired in and the **M3-A** exit is met (dual real LLMs `glm-5.3-flash` / `deepseek-v4.1-flash`, 0.0000 FPR, ~3.8k–5.6k tokens/turn);
5. **M3-B (`✅ Done (L2 Frozen)`)**: the `S0`–`S5` convergence of [docs/SANDBOX_PLAN.md](SANDBOX_PLAN.md) is delivered; the L2 `compose-lite` executor stays frozen in favour of the local L3 live-fire lab + L1 Twin combination;
6. **M4 (`✅ Done`)**: `wallfacer gaps --json`, `wallfacer discover --dry-run`, the zero-dependency `wallfacer mcp` server, and `skills/wallfacer/SKILL.md` are all in place;
7. **M5 + M6 (`✅ Done`)**: the real upstream SearXNG closure and the runtime EDR evidence attribution are archived in [docs/SEARXNG_LAB_REPORT.md](SEARXNG_LAB_REPORT.md);
8. **M7 + M8 (`✅ Done`, `v0.5.0`)**: the MCP remediation brief with the benign-control closure guard and the Go / Java Spring static extractors have landed;
9. **M9 (`✅ Done`, `v0.6.0`)**: the real cloud blue-team pilot (`usememos/memos v0.18.2` + public HTTPS OWASP CRS + remote Wazuh + declarative login-state closure) is archived in [docs/MEMOS_CLOUD_PILOT_REPORT.md](MEMOS_CLOUD_PILOT_REPORT.md) (PRs `#63`–`#66`);
10. **M10 (`✅ Done`, unreleased, targeting `v0.6.0`)**: guided MCP onboarding, the IDOR/BOLA and auth-bypass audit, CVE reachability and dynamic CVE runtime verification are merged (PRs `#68`–`#71`);
11. **M11 (`✅ Done`, targeting `v0.6.0`)**: deterministic APT deduction core (`PrimitiveType` Gate Applicability Matrix, orthogonal `detection_coverage`, `deduce_from_crown_jewels()` / `Assume Breach`), cross-chain greedy Choke Point convergence, and 0-Token regression cases (`benchmarks/eval/apt_m11_cases.json`);
12. **M12–M13 (`✅ Done`, `v0.6.5` ~ `v0.7.0`) & M14 (`📋 Planned`, `v0.8.0`)**: dual-graph `ExplorationGraph` (`exploration.jsonl`) + `TerminationReason` + `HttpReceipt` verbatim verification + `ModelPool` role routing / cooldown (`M12`), `AuditIntent` loop with leases + Trivy/Semgrep workers (nonce framing, no offensive binaries) + internal playbooks & `test_skill_contract.py` + bounded `select_many` probes + Coverage Delta brake (`M13`), and orthogonal P2 applicability (`HOST`/`CLOUD`) + Identity Pivot / local AND preconditions + new plane snapshots + MCP & lightweight workbench views (`M14`), plus on-demand decomposition of touched complexity hotspots per [docs/TECHDEBT.md](TECHDEBT.md). Post-M14 (`M15`, candidate): multi-vulnerability application chaining with stateful multi-step sandbox probes and evidence-gated dynamic discovery of business-logic flaws.

> For the complete live status and the item-by-item dependency tracking, see [docs/TASKS.md](TASKS.md) at any time.
