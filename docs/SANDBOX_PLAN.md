# Sandbox Environment Iteration Plan (lightweight-first · coverage and verification needs)

> **Historical baseline archive**: This document preserves the `v0.5.0` sandbox planning baseline (2026-12-04); historical inventory figures are kept verbatim.
> Goal: with **the fewest containers and zero new third-party dependencies**, provide Cyber Wallfacer with a reproducible, CI-capable sandbox system for "design verification" and "runtime verification" whose conclusion strength is machine-readable.
> Positioning: this document is a **dedicated iteration plan** for the sandbox direction; it is in a **convergence-and-replacement relation** with [docs/ITERATION_PLAN.md](ITERATION_PLAN.md) §4.2 (M3-B `SB-1`..`SB-6`) (mapping in §9), and does not re-open a separate work item.
> **Live-experiment integration**: the lightweight tier is not a "parallel world"; §11 lists, item by item, the requirements and gaps for the live-fire acceptance (Juice Shop + SafeLine CE + Wazuh) once the project is done, and places them in S1/S2/S4/S5.
> Factual baseline: measured on the current `main` tree (2026-12-04); this machine has `docker 29.10.1` available, no QEMU, 8C / 31GB.

---

## 1. Lightweight budget (hard constraints, ahead of any design)

| Budget item | Upper bound | Notes |
| --- | --- | --- |
| New Python third-party dependencies | **0** | Keep the core path pure stdlib (mechanically checked by `tests/test_architecture_guard.py`) |
| CI mandatory tiers | **L0 + L1** | CI must not depend on Docker; L2 is only an optional smoke test, and without docker it must skip rather than fail |
| L2 container count | **≤ 3** (waf / target / canary) | DB is merged into the target (SQLite); no separate db service |
| L2 resources | memory **≤ 512MB**, `up → healthy` **≤ 90s** | Exceeding this counts as a design failure: reduce components instead of adding machines |
| Images | all **pin tag + digest**, `latest` forbidden | Reuse the existing `owasp/modsecurity-crs:nginx` / `python:3.12-alpine` conventions |
| Network | `internal: true`, published ports only on `127.0.0.1` | Keep the existing generator semantics; do not relax them |
| Single PR size | **≤ 400 lines** | Follow the M2 precise-refactoring discipline |
| Lab templates | **none added** | `lab/` is frozen; the sandbox only **consumes** the existing templates and rendering capability |
| Probe contract | **single**: `LiveProbeProfile` | L1/L2/L3 all reuse the existing profile semantics (`blocked_status` / `block_markers` / `event_id_pattern` / `sink` / `waf_host_header`); **setting up a second contract is forbidden** |

---

## 2. Inventory of the current state (measured facts)

> This table is the **starting inventory of the plan** (measured before the `S0`–`S5`
> convergence). The rows are kept verbatim so the plan's motivation stays auditable;
> the **current** state is recorded in §2.1.

| Fact | Location | Impact |
| --- | --- | --- |
| `LocalRuleSandbox` supports only `WAF_BYPASS` / `INITIAL_ACCESS`; every other stage returns `INCONCLUSIVE` | `src/wallfacer/sandbox/local.py:189-191`, `local.py:322-347` | The P1/P2 gates (lateral movement, EDR, baseline, persistence) have **no sandbox evidence path at all** |
| `LocalRuleSandbox` performs **string/transform-set matching** on `WAF_POLICY/WAF_RULE` attributes from the graph, with no real HTTP | `local.py:394-556` | The conclusion is a "rule semantics simulation"; real WAF effectiveness cannot be claimed |
| `verify_gate()` unconditionally writes `VerificationLevel.SANDBOX_CONFIRMED` | `local.py:204-216` | Simulated conclusions and real replays are **indistinguishable in evidence strength** (the largest statement-consistency risk today) |
| `generate_sandbox_compose()` **only returns a YAML string, with no executor** | `local.py:143-183` | The "dual-container isolated sandbox" is currently a paper capability |
| The canary container is `python -m http.server`, **with no 169.254 semantics and no canary credential** | `local.py:173-179` | SSRF→credential reachability cannot be empirically shown, only statically inferred |
| The generator has no healthcheck / no resource limits / images are not pinned by digest / the target uses `build: ../repos` | `local.py:150-172` | Not reproducible, readiness not decidable, resources uncontrolled |
| `factory` only knows `local_rule` and `live`, everything else raises `ValueError`; **no `sandbox_backend` telemetry, no degradation path** | `sandbox/factory.py:29-53` (repo-wide grep for `sandbox_backend` = 0 hits) | Without the environment there is no graceful degradation, only failure |
| `LiveHttpSandbox` hard-depends on a static `probe.json`; on a miss it returns `INCONCLUSIVE / no_probe_match` | `sandbox/live.py:765-880` | Directly conflicts with S3-5 "parameterised probe synthesis" |
| eval already has an **in-process loopback target stub** (`/waf/*` + `/direct/*`) driving `live_http` cases | `scripts/run_eval.py:33-120` | The ready-made paradigm for L1, **no new invention needed** |
| Code volume: `sandbox/` 1,731 LOC vs `lab/` 2,478 LOC | `wc -l` measurement | The sandbox should converge toward `sandbox/` and stop adding weight to `lab/` |
| Sandbox-related tests cover only 7 files with 33 references, with no compose/executor test | `tests/` grep | Tests must be added in step when L2 lands |

### 2.1 Current state after the `S0`–`S5` convergence

Measured on `main` @ `v0.5.0` (`a9c3767`):

| Row above | Current state | Evidence |
| --- | --- | --- |
| `verify_gate()` writes `SANDBOX_CONFIRMED` | **Fixed.** Non-empirical tiers (L0 `rule`, L1 `twin`) are **forbidden** from emitting `SANDBOX_CONFIRMED`; the gate is downgraded to `STATIC_ANALYSIS` | `sandbox/local.py:225-227`, `SandboxTier.confirms_empirically` in `models.py:162` |
| `factory` knows only `local_rule` / `live` | **Fixed.** The factory now resolves `local_rule`, `live` **and `twin`** (L1 in-process contract target) | `sandbox/factory.py:198-315` |
| No `sandbox_backend` telemetry | **Fixed.** `sandbox_backend` is recorded in the telemetry and rendered by the CLI | `cli/render.py:220`, `cli/commands/run.py:94` |
| `LiveHttpSandbox` hard-depends on a static `probe.json` | **Fixed.** Controlled, non-destructive probe synthesis (`synthesize_live_probe`) instantiates requests from the `VerificationContext` + `ExploitHypothesis`, and the replay records `probe_synthesized` | `sandbox/probe_synthesis.py:440`, `sandbox/live.py:1191` |
| No payload provenance in the live path | **Fixed.** The live path stamps `canonical_payload_match` through the shared `sandbox/payload.py` helpers | `sandbox/live.py:1313-1325` |
| `LocalRuleSandbox` supports only 2 stages | **Still true for L0 by design.** The P1/P2 gate evidence now comes from the runtime EDR observation path (`sandbox/edr_observer.py`) and the live lab, not from the local rule matcher | `sandbox/local.py:197-199` |
| `generate_sandbox_compose()` has no executor | **Still true.** The L2 `compose-lite` executor remains **frozen**; the local L3 live-fire lab + the L1 Twin sandbox take priority | [docs/TASKS.md](TASKS.md) §1 (M3-B `L2 Frozen`) |
| `sandbox/` vs `lab/` code volume | **Inverted.** `sandbox/` is now **6 499 LOC** vs `lab/` **3 142 LOC** | `wc -l` measurement |
| Sandbox test coverage | **Extended.** The L1 twin sandbox, the EDR plane, and the probe-synthesis paths each have dedicated suites | `tests/test_sandbox_twin.py`, `tests/test_sandbox_tier_telemetry.py`, `tests/test_dynamic_probe_synthesis.py` |

---

## 3. Verification needs × minimum realism (coverage matrix)

"Minimum realism" = the lowest tier needed to reach a **conclusion that can be written into the evidence chain**; below that tier the result must stay `UNKNOWN` / `INCONCLUSIVE`, and **passing simulated results off as real ones is forbidden**.

| # | Verification need | Object of the verdict | Minimum realism | Lightweight carrier | Current state |
| --- | --- | --- | --- | --- | --- |
| V1 | **Real** blocking effectiveness of the WAF gate (P3 `gate-p3-waf`) | real WAF engine | **L2** | single `waf` container + real audit log | ❌ L0 simulation only |
| V2 | Parser differences / encoding bypass (unicode, url, double-url) | real WAF transforms | **L2** | same as above | ⚠️ L0 approximation (`local.py:504-535`), the conclusion must be downgraded |
| V3 | Whether the sink is **really** triggered | real target | **L2** | single `target` container | ❌ none |
| V4 | Route rewriting / Method / parameter position / auth / configuration drift | runtime snapshot | **L2** (produced by provisioning) | `runtime-config.json` → existing `collectors/nginx.py` offline pipeline | ❌ offline snapshot only |
| V5 | System vulnerability baseline (P2 baseline gate) | image/package inventory | **L0 fixture** (CI) + manual trivy (not in CI) | precomputed `baseline.json` | ⚠️ offline snapshot, no live measurement |
| V6 | EDR silence (P1 `EDR_EVASION`) | control-plane policy + alert window | **L1-Mock** (design verification) + manual wazuh (acceptance) | pure stdlib `MockEdrControlPlane` | ❌ static snapshot inference only |
| V7 | Lateral movement / impact reachability (P1) | canary credential reachability | **L2** canary + graph blast radius | real 169.254-semantics canary | ❌ the canary has no semantics |
| V8 | Proof-of-closure | replay at the same tier | **the same tier** as the original verdict | L0 overlay / L1 contract patch / L2 virtual patch mount | ⚠️ L0 overlay only |
| V9 | Regression evaluation (eval hard metrics) | determinism + speed | **L0 + L1** | in-process loopback | ✅ already present (20/20) |
| V10 | Probe synthesis / Pre-flight interception (S3-4, S3-5) | contract consistency | **L1** | declarative target contract | ❌ no carrier |

**Conclusion**: what genuinely needs "real" is only V1–V4 and V7 (all of them landing on the P3 entry layer plus the P1 canary), while **the design verification of P1/P2 (V6, V10) and all regressions (V9) can be done with zero containers** — this is the basis for the "small and light" split.

**Isomorphism premise**: every "lightweight carrier" in the table above must consume **one and the same probe contract**. The existing `LiveProbeProfile` (`sandbox/live.py:187-250`, loading at `live.py:309-352`) is already a backend-agnostic declarative structure — `blocked_status` / `block_markers` / `event_id_pattern` / `sink{type,path,value}` / `waf_host_header` are all declared by the profile, and the live-fire profile is at `examples/juice-shop-lab/probes/juice-shop.probes.json`. The L1 twin and the L2 compose therefore **directly reuse that profile**, replacing only "who implements the WAF and the target", never the verdict semantics. This is the **only mechanism** by which lightweight-tier conclusions can be extrapolated to the live experiment, and it is where S1-7 / S2-5 come from.

---

## 4. Tiered architecture (three tiers + one frozen tier)

```text
L0  rule    pure in-process deterministic rule simulation (current LocalRuleSandbox)     0 containers  0 deps  CI mandatory
L1  twin    in-process loopback "contract target" + rule-snapshot WAF shim              0 containers  0 deps  CI mandatory   ← new, main effort
L2  compose real waf + target + canary (≤3 containers, internal network)                3 containers  0 deps  optional smoke   ← new executor
L3  lab     KVM / SafeLine / Wazuh / Neo4j full-stack lab                             heavy        —       manual, frozen (current)
```

The **conclusion strength allowed** per tier (written into `Evidence.source` and `runtime_artifacts.sandbox_tier`, machine-readable):

| Tier | Can prove | **Cannot** prove |
| --- | --- | --- |
| L0 `rule` | our verdict logic, overlay semantics, the state machine and the evidence pipeline are correct | whether a real WAF blocks, whether a real sink triggers |
| L1 `twin` | probe synthesis / Pre-flight / context compilation / orchestration FSM match the real contract; regression determinism | same as above (the contract is declared by a human, not measured from the system under test) |
| L2 `compose` | real WAF blocking, real sink triggering, real route rewriting and drift, canary credential reachability | production equivalence (still a clone/copy environment) |
| L3 `lab` | manual acceptance and full-stack joint debugging | - |

**Key design judgement**: the value of L1 is **not** "simulating a target machine", but providing S3-2 / S3-4 / S3-5 (context compilation, Pre-flight, parameterised probes) with a **zero-Docker, deterministic, assertable** object under test, and becoming the new eval baseline. At the same time it demotes "running a real container once" from a daily development action to a **pre-release smoke test**.

---

## 5. Iteration plan (S0 → S5, total ≈ 12.5 person-days)

> Universal gates (every PR): `make check` fully green; chain-level eval with **zero regression**; `mypy --strict` 0 errors; Ruff including `S` clean; the core-package coverage ratchet must not drop; no new third-party dependencies; `git status` shows no `.env.local`; **the existing behaviour of `LiveHttpSandbox` and the `tests/test_live_collectors_and_sandbox.py` contract must not change** (zero regression on the live-experiment path).

### S0 — Unify the statement convention and freeze the boundary (1d, do this first, zero new infrastructure) — `✅ Done`

| ID | Task | Files | Acceptance |
| --- | --- | --- | --- |
| S0-1 | Sandbox tier labels: add `SandboxTier` (`rule`/`twin`/`compose`/`lab`), written into the `Evidence.source` prefix and `ExecutionObservation.runtime_artifacts["sandbox_tier"]` | `models.py`, `sandbox/{local,live}.py` | the existing 20-case eval has **zero delta**; every sandbox output carries a readable tier |
| S0-2 | Persist `sandbox_backend` telemetry (`rule`/`live`/`downgraded`) | `sandbox/factory.py`, `workspace/runs.py` | the `--save-run` JSON contains this field |
| S0-3 | The conclusion-strength guardrail lands **in two steps**: S0 only adds labels and does not change verdicts; the semantic tightening (when tier ≠ `compose`/`live`, `SANDBOX_CONFIRMED` is forbidden) is deferred to S5, and the eval baseline is refreshed in step | `sandbox/local.py:204-216`, `docs/BENCHMARK.md` | zero eval regression during S0; the tightening plan does not land before S5 |
| S0-4 | Document the sandbox contract: write the §3 coverage matrix and the §4 conclusion-strength table into `docs/ARCHITECTURE.md` §6 | `docs/ARCHITECTURE.md` | documentation and code labels agree |

> Why S0 comes first: `LocalRuleSandbox` currently writes `SANDBOX_CONFIRMED` (`local.py:204-216`); before adding tiers, first make clear "who said it", otherwise the more tiers there are, the muddier the statement convention.

### S1 — L1 contract target (twin, 3d, the main effort of this plan) — `✅ Done`

| ID | Task | Files | Acceptance |
| --- | --- | --- | --- |
| S1-1 | Declarative target contract schema (routes / method / parameter carrier / auth preconditions / sink criteria / rewrite rules), pure stdlib validation, precise error paths | new `src/wallfacer/sandbox/twin/contract.py` | contract errors are localised to the field path; an illegal contract refuses to start |
| S1-2 | In-process loopback twin server (reusing the `scripts/run_eval.py:33-120` paradigm): answers according to the contract, and sink criteria use a **harmless canary marker** rather than a real exploit | `sandbox/twin/server.py` | single process, random port, `127.0.0.1` only, deterministic answers |
| S1-3 | WAF shim: consumes a **real rule snapshot** (graph `WAF_RULE` or `SecRule` text), emits `matched_rule_ids` + a pseudo `event_id`; the evidence source is forced to `twin-*` | `sandbox/twin/waf_shim.py` | changing the rule snapshot changes the twin verdict (testable); it **must not** emit `SANDBOX_CONFIRMED` |
| S1-4 | `TwinSandbox` implements the `VerificationSandbox` protocol (`verify_gate` / `replay_chain` / `replay_task` / `verify_closure`), with `SUPPORTED_STAGES` declared per contract | `sandbox/twin/sandbox.py`, `sandbox/factory.py` | same contract as L0/L2; an undeclared stage returns `INCONCLUSIVE` |
| S1-5 | eval integration: add a family of twin cases (probe synthesis, Pre-flight interception, drift/rewrite), keeping the 20 old cases at zero regression | `benchmarks/eval/`, `scripts/run_eval.py` | `make eval` fully green; 100% runnable in an environment without docker |
| S1-6 | Unit tests: contract validation, twin answers, shim rule hits, tier labels, rejection of over-privileged / non-loopback access | `tests/test_sandbox_twin.py` | the new unit tests cover every L1 branch |
| **S1-7** | **Single probe contract**: the twin directly consumes the existing `LiveProbeProfile` and adds no second schema; the twin's target contract only fills in what the profile does not express (route table / auth preconditions / rewriting), and keeps the shape of the `sink` criteria consistent | `sandbox/twin/*`, `sandbox/live.py:187-250` | `examples/juice-shop-lab/probes/juice-shop.probes.json` drives the twin **as is**; the same profile yields consistent verdict semantics under `twin` and `live`, differing only in `sandbox_tier` and the evidence source |

**S1 exit**: with zero Docker, "contract → probe → verdict → evidence → closure" runs end to end; S3-4/S3-5 gain an assertable object under test.

### S2 — L2 compose-lite executor (3d) — `❄️ Frozen` (only the pluggable WAF criteria `S2-5` landed; the compose-lite executor is frozen in favour of the local L3 live-fire lab + the L1 Twin)

| ID | Task | Files | Acceptance |
| --- | --- | --- | --- |
| S2-1 | Harden the generator: pin image digests, healthcheck, `mem_limit` / `cpus`, read-only mounts, change the target to a **prebuilt image or fixed context** (dropping the bare `build: ../repos`), and replace the canary with real 169.254 semantics + a fixed canary credential | `sandbox/local.py:143-183` | unit tests cover the rendered output: `latest` forbidden, external network forbidden, writable mounts forbidden, canary response contains the credential field |
| S2-2 | factory adds `kind: compose`: an `up → health → replay → down` lifecycle, `subprocess` with an **explicit argument list** (shell concatenation forbidden), timeouts and failure cleanup | `sandbox/factory.py`, new `sandbox/compose.py` | after a failure/timeout there are no leftover containers or networks (once by unit test, once manually) |
| S2-3 | Graceful degradation: docker unavailable / timeout / healthcheck failure → degrade to L0 and record `sandbox_backend=downgraded`, with the conclusion **`INCONCLUSIVE`** (false success forbidden) | `sandbox/factory.py` | negative unit test: with docker mocked as missing, it must not emit `BLOCKED`/`TRIGGERED` |
| S2-4 | Thin `wallfacer sandbox up/down/status` CLI (lifecycle only, no business logic) | `cli/commands/` | ports only on `127.0.0.1`; `status` outputs health and tier |
| **S2-5** | **Pluggable WAF backend**: the L2 blocking criteria are driven entirely by the profile (`blocked_status` / `block_markers` / `event_id_pattern`), with no hardcoded CRS; `matched_rule_ids` is normalised to a backend-agnostic semantic (the CRS `rule_id` and the SafeLine-derived ids `safeline-global-*` / `safeline-event-*` go through the same field) | `sandbox/compose.py`, `sandbox/live.py:534-556`, `collectors/live/safeline.py:124-157,526-545` | unit test: with the same profile, the conclusion can be switched between the "CRS criteria" and the "SafeLine criteria" parameter sets, and **without starting SafeLine**; L2 conclusions can be tagged with their backend source |

**S2 exit**: one command starts and stops ≤3 containers / ≤512MB / ≤90s; without docker it degrades automatically and produces no false conclusion.

### S3 — Snapshot producers inside the sandbox (2d) — `❄️ Frozen` (superseded by the runtime EDR observation path and the live-lab measurement)

| ID | Task | Files | Acceptance |
| --- | --- | --- | --- |
| S3-1 | provisioning produces `runtime-config.json` (real routes / nginx rewriting / Method / auth / env snapshot), mounted into `sandbox/artifacts/` | `sandbox/` provisioning | **zero new verdict code**: feed it as is into the existing `collectors/nginx.py` offline pipeline and then into the graph |
| S3-2 | Baseline snapshot: CI uses a **precomputed fixture**; the manual profile may optionally run trivy to produce `baseline.json` (not in CI, no new dependency) | `sandbox/`, `templates/` | consumed by `collectors/baseline.py` without modification |
| S3-3 | The configuration-drift gate consumes the sandbox-measured snapshot (static audit vs runtime) | `deduction/engine.py` | drift cases are reproducible in eval; the existing degradation path is kept when the snapshot is missing |

### S4 — EDR silence measurement (2d, pure stdlib) — `✅ Done`

| ID | Task | Files | Acceptance |
| --- | --- | --- | --- |
| S4-1 | `MockEdrControlPlane`: agent registration / heartbeat (`online`/`offline`) / policy distribution (`block`/`detect_only`) / alert queries, **zero third-party dependencies** | new `sandbox/edr_plane.py` | the **same read-only snapshot contract** as `EdrCollector`; a policy switch takes effect immediately |
| S4-2 | Target-side agent stub (heartbeat + reporting alerts per policy) | `sandbox/` provisioning | unit tests for the three surfaces: heartbeat / policy / alert |
| S4-3 | Extend `SUPPORTED_STAGES` with `EDR_EVASION` + `observe_edr(chain, window)`; sink triggered + no alert within the window → `edr_silent_observed` evidence; only `detect_only` alerts → "visible but not blockable" evidence | `sandbox/{__init__,local,live}.py`, `deduction/engine.py` | `gate-p1-edr` may optionally consume measured evidence, **keeping static snapshot inference as the degradation path**; no conclusion may be written without evidence (`enforce_verdict_evidence` unchanged) |
| **S4-4** | **Mock ↔ Wazuh field-level alignment**: the Mock plane snapshot must produce every field `collectors/edr.py` understands (`policy_id` / `name` / `policy_mode` / `covered_tactics` / `agent_id` / `agent_status` / `host` / `service`), and must reuse `WAZUH_RULE_TACTICS` | `sandbox/edr_plane.py`, `collectors/edr.py:30-160`, `collectors/live/wazuh.py:336-414` | with `examples/juice-shop-lab/sources/edr/wazuh/wazuh-edr.json` as the **contract fixture**: the Mock snapshot fed to `EdrCollector` and a real Wazuh snapshot produce isomorphic nodes (field-level unit test); the `policy_mode` semantics agree with Wazuh's "does active-response enforce" |

### S5 — Closure evidence and statement tightening (1.5d) — `✅ Done` (`S5-3` / `S5-4`); `S5-1` / `S5-2` remain frozen with the L2 executor

| ID | Task | Files | Acceptance |
| --- | --- | --- | --- |
| S5-1 | L2 closure: the virtual patch is injected as a read-only mount into the **sandbox's own** WAF container and then replayed (the sandbox changes no external state) | `sandbox/compose.py`, `closure/planner.py` | `verify_closure` produces a persistable `ProofOfClosureResult` at L2 |
| S5-2 | eval adds L2 smoke cases: without docker they **skip rather than fail** | `benchmarks/eval/` | CI stays green on a runner without docker |
| S5-3 | Tighten the conclusion strength (carrying on from S0-3): when tier ≠ `compose`/`live`, `SANDBOX_CONFIRMED` is forbidden; refresh `baseline.json` and `docs/BENCHMARK.md` in step | `sandbox/local.py`, `docs/BENCHMARK.md` | every eval diff before and after the tightening is explainable; the old baseline migration is described in the CHANGELOG |
| **S5-4** | **Freeze the live-fire acceptance checklist**: turn the measured criteria of `docs/LAB_ENV_REPRODUCTION.md` into L3 acceptance cases (WAF entry `403` + `slg-title` + `event_id`; direct connection `200` with `data` items above the threshold; `q=';` → `500 SQLITE_ERROR`; gate distribution `gate-p3-waf` with a few `BLOCKED` + many `UNKNOWN`), and require the L1/L2 cases to be **isomorphic** to them | `docs/LAB_ENV_REPRODUCTION.md`, `benchmarks/eval/` | the checklist can be verified item by item; the lightweight-tier cases share the same profile semantics as the live-fire cases; **the real EDR (Wazuh) has not run through yet** is explicitly registered as an external dependency (see §11 R2/G4) and must not be substituted by Mock results |

---

## 6. Milestones and exit criteria

| Milestone | Coverage | Version recommendation | Exit criteria | Effort |
| --- | --- | --- | --- | --- |
| **SB-A statement convention and twin** | S0 + S1 | `v0.4.0-rc1` addendum | contract→probe→verdict→evidence→closure runs with zero Docker; zero eval regression; tier labels fully readable; **ready for the live experiment**: the live-fire profile can drive the twin as is | 4d |
| **SB-B real minimal closure** | S2 + S3 | `v0.4.0` | ≤3 containers / ≤512MB / ≤90s to start and stop; graceful degradation to `INCONCLUSIVE` when docker is missing; the drift gate consumes measured snapshots; **ready for the live experiment**: the WAF criteria backend is pluggable (CRS ↔ SafeLine) and L2 conclusions can be tagged with their backend | 5d |
| **SB-C EDR measurement and tightening** | S4 + S5 | `v0.4.1` | `EDR_EVASION` produces persistable evidence; L2 closure evidence; the conclusion strength is tightened and the baseline migration is explainable; **ready for the live experiment**: Mock EDR and Wazuh snapshots are field-level isomorphic + the live-fire acceptance checklist is frozen | 3.5d |

Ordering principle: **L1 before L2**. L1 has zero containers, zero dependencies and directly serves S3-4/S3-5 and eval; L2 introduces real components and an operations surface, so it must only start once L1 can already cover daily regression, avoiding that "running one real container once" crowds out the iteration bandwidth of the core audit reasoning.

---

## 7. Explicitly not done / frozen

- ❄️ **No new lab templates**, no expansion of `lab/builder.py` / `lab/target.py` (following the frozen conclusion in ITERATION_PLAN §8);
- ❄️ **The KVM / SafeLine / Wazuh full stack does not enter CI**; L3 stays a manual acceptance tier (the `wazuh-manager` single-container tier is still deferred to P3);
- ❌ **CI does not run trivy**; the baseline goes through precomputed fixtures;
- ❌ **No new runtime third-party dependencies**, no general platform infrastructure such as Agent Memory / Web SSE;
- ❌ **No "sandboxing every stage"**: P1 lateral movement/impact still relies mainly on the graph blast radius + canary reachability; no container is built for every stage;
- ❌ **The sandbox must not change external state**: the L2 virtual patch only affects the sandbox's own containers; production-side remediation is always performed by the operator.
- ❌ **The semantics of the live-experiment path are not changed**: `LiveHttpSandbox`, the live-fire profile and the `tests/test_live_collectors_and_sandbox.py` contract stay unchanged; the S3-5 parameterised probes remain bound by the loopback / RFC1918 and predefined-payload boundaries;
- ❌ **The lightweight tier must not stand in for live-fire conclusions**: until the real EDR (Wazuh) has run through, `gate-p1-edr` may only emit static / Mock conclusions with an explicit tier tag, and must not claim live-fire verification.

---

## 8. Risks and countermeasures

| Risk | Probability/impact | Countermeasure |
| --- | --- | --- |
| The L1 twin is mistaken for "real evidence" | Medium / **High** | the evidence source is forced to `twin-*` + a `sandbox_tier` tag + the S5 conclusion-strength tightening; the coverage matrix is written into ARCHITECTURE |
| The twin contract drifts from the real system and hides real problems | Medium / High | the L2 smoke cases specifically validate the difference between "declared contract" and "runtime snapshot"; drift fails instead of passing silently |
| L2 start/stop is slow or over budget, degenerating into a "heavy lab" | Medium / Medium | the budget is written into the acceptance criteria (≤3 containers / ≤512MB / ≤90s); over budget means fewer components, not more machines |
| A missing docker turns CI red or produces a false success | Medium / High | the S2-3 degradation path + negative unit test; L2 cases must skip without docker |
| The S0/S5 statement tightening shifts the eval baseline | Medium / Medium | two steps: labels first, tightening later; when tightening, refresh `baseline.json` in step and explain the migration in the CHANGELOG |
| Bandwidth contention with the M3-A main line (context alignment) | Medium / High | SB-A and M3-A can run in parallel (L1 is the object under test of M3-A); SB-B/SB-C are scheduled after the M3-A exit |
| The lightweight tier is inconsistent with real WAF/EDR semantics, so conclusions cannot be extrapolated | Medium / **High** | S1-7 single contract + S2-5 pluggable backend + S4-4 field-level fixture; the live-fire acceptance checklist (S5-4) acts as the final gate |
| The real EDR experiment is blocked by an external dependency (image unreachable) | **High** / Medium | registered as an external dependency (§11 R2/G4) and does not block the main line; the Mock tier only does design verification and carries a tier tag; real EDR is scheduled separately |

---

## 9. Mapping to the existing M3-B (`SB-1`..`SB-6`)

| Existing item | Disposition in this plan |
| --- | --- |
| `SB-1` topology hardening | **converged into S2-1** (add canary semantics, pin digest, healthcheck, resource limits; drop the demand to expand the full CRS rule set) |
| `SB-2` `MockEdrControlPlane` | **retained as S4-1/S4-2** (pure stdlib, zero dependency, consistent with the lightweight budget) |
| `SB-3` snapshot producers | **retained as S3-1/S3-2**, but **trivy is moved out of CI** (precomputed fixture) |
| `SB-4` EDR silence measurement | **retained as S4-3** |
| `SB-5` `kind: compose` executor + degradation | **retained as S2-2/S2-3/S2-4** |
| `SB-6` wazuh single-container acceptance tier | **still deferred to P3** (L3 manual tier) |
| (new, no counterpart) | **S0 tier labels and conclusion strength**, **S1 L1 contract target**, **S5-3 statement tightening** |

> Net change: on top of the existing M3-B, **add L1 (≈3d) and the statement guardrail (≈1d)**, and **cut** trivy in CI and the lab expansion; total effort moves from ≈9.5d to ≈12.5d, in exchange for "zero Docker for daily regression" and "a readable conclusion strength".

---

## 10. Suggested execution order (relation to the main line)

1. **S0** (1d): labels first, verdicts unchanged — providing a readable statement convention for every later tier;
2. **S1** (3d): L1 twin — **parallel and complementary** to the M3-A `S3-2`/`S3-4`/`S3-5` (L1 is exactly their object under test);
3. **After the M3-A exit is reached**, start **S2 → S3** (real minimal closure);
4. **S4 → S5** close out the EDR measurement and the conclusion-strength tightening, then move into M4.
5. **Live-fire acceptance**: after SB-C is done, run one L3 live-fire (Juice Shop + SafeLine CE) following R1–R8 in §11.2 and the S5-4 checklist; the EDR part is scheduled separately depending on Wazuh image reachability.

---

## 11. Coverage of and integration with the live-experiment requirements (live-fire acceptance after the project is done)

> This section answers: "once the project is done we have to run a real experiment — is this lightweight sandbox enough?" — the conclusion is **yes, but the six integration constraints G1–G6 must be met**, otherwise the lightweight tier's conclusions cannot be extrapolated to the live fire.

### 11.1 The real composition of a live-fire experiment (measured facts)

| Component | Real form | Evidence location |
| --- | --- | --- |
| Target machine | Juice Shop container, source pinned to commit `bbcf269`, `127.0.0.1:18080`; container-tier image `wallfacer-target-agent:4.14.11` (Wazuh agent preinstalled in the image) | `docs/LAB_ENV_REPRODUCTION.md` §1–§2, `examples/juice-shop-lab/wallfacer.yaml` |
| WAF | **SafeLine CE** (7 containers, L3 live-fire profile): console `https://127.0.0.1:9444`, tengine entry `127.0.0.1:8080`; semantic rule families (`m_sqli` etc.) + attack events `event_id`. **CRS tier (L2 rehearsal)**: `owasp/modsecurity-crs:nginx`, entry `127.0.0.1:8080`, the rule snapshot is exported from the running container | `collectors/live/safeline.py:124-157,526-545`, reproduction record §2.4 / §2.5, `examples/juice-shop-lab/sources/waf/crs/` |
| EDR | **Wazuh 4.14.11** (`https://127.0.0.1:55000`): agent status, whether active-response enforces determines `policy_mode`, rule→tactics coverage. **The live fire has already run through**: agent online, `policy_mode=block`, tactics coverage 5 | `collectors/live/wazuh.py:336-414`, `collectors/edr.py:30-160`, `examples/juice-shop-lab/sources/edr/wazuh/wazuh-edr.json` |
| Baseline | trivy offline snapshot: **runtime** filesystem vulnerabilities (2370 OS CVE entries) + image Dockerfile misconfigurations (DS-0002 / DS-0026) | `examples/juice-shop-lab/sources/baseline/trivy_target.json` |
| Graph | Neo4j 5.26.2 (optional; `SecurityGraph` by default) | reproduction record §2.3 |
| Probes | declarative profile: dual path WAF entry + direct connection, `blocked_status`, `block_markers`, `event_id_pattern`, `sink`; two isomorphic tiers (SafeLine / CRS) | `examples/juice-shop-lab/probes/juice-shop.probes.json`, `examples/juice-shop-lab/probes/juice-shop-crs.probes.json` |
| Closure | the operator changes the target machine / WAF policy and then replays; the sandbox only observes and changes no external state | `sandbox/live.py` module documentation, reproduction record §2.5 |

### 11.2 Live-fire requirements R1–R8 and coverage verdicts

| # | Live-experiment requirement | Covering tier | Verdict |
| --- | --- | --- | --- |
| **R1** | Real WAF control plane: cross-validation of the semantic rule families and the attack log `event_id`, dual-path comparison of the WAF entry vs the direct connection | L3 live fire (`live`) + **L2 rehearsal** (S2-5) | ✅ the existing `LiveHttpSandbox` already has it; L2 must guarantee isomorphic criteria |
| **R2** | Real EDR: agent coverage / `policy_mode` / tactics coverage / alert window | L3 live fire + **L1-Mock rehearsal** (S4-1/S4-4) | ✅ **the live fire has already run through** (agent preinstalled in the target image, agent online / `policy_mode=block` / tactics coverage 5); what is still missing is the alert-window retrieval on the indexer side |
| **R3** | Real target machine: real routes / real sink (SQLite) / real auth | L3 + **L2 target container** (S2-1/S3-1) | ✅ L2 must support real application images rather than only a minimal reproduction service |
| **R4** | Real baseline: image/package vulnerabilities | L3 manual trivy + CI fixture (S3-2) | ✅ covered (CI does not run trivy) |
| **R5** | Real graph backend: Neo4j 5 | L3 (frozen) | ✅ staying compatible with `GraphStore` is enough, no new Cypher |
| **R6** | Real closure: fix it and attack again, proof-of-closure | L3 (performed by the operator) + L2 virtual patch self-proof (S5-1) | ✅ the principle that the sandbox changes no external state is unchanged |
| **R7** | Reproducibility discipline: source commit, image digest, subnet avoidance (`172.28+`), SafeLine internal token, profile versioning | jointly followed by L2/L3 | ✅ L2 inherits the same discipline (S2-1 pin digest) |
| **R8** | Freeze the live-fire acceptance criteria: `403` + `slg-title` + `event_id`; direct connection `200` with items above the threshold; `q=';` → `500 SQLITE_ERROR` | L3 acceptance (S5-4) | ✅ frozen by S5-4 as a checkable checklist |

### 11.3 Gaps G1–G6 and where they land

| Gap | Risk | Placement |
| --- | --- | --- |
| **G1** if the lightweight tier sets up its own probe contract, conclusions cannot be extrapolated | **High** | **S1-7**: L1/L2 always reuse `LiveProbeProfile` |
| **G2** if the WAF criteria hardcode CRS, the live fire (SafeLine) semantics are inconsistent | **High** | **S2-5**: all criteria are declared by the profile; `matched_rule_ids` normalised |
| **G3** the Mock EDR and Wazuh snapshots differ in fields, so `gate-p1-edr` conclusions are not comparable | High | **S4-4**: field-level alignment using `wazuh-edr.json` as the fixture |
| **G4** the real EDR experiment is blocked by an external dependency (image unreachable) | Medium | ✅ **resolved (2026-12-07)**: bypass the image source, preinstall the agent into the target image + persist `client.keys` in a named volume + auto-register via the entrypoint; the resulting `wazuh-edr.json` becomes the real field-level fixture for S4-4 |
| **G5** the tier-expansion changes break the existing live-experiment path | Medium | **universal gates**: zero regression in the `LiveHttpSandbox` behaviour and the `tests/test_live_collectors_and_sandbox.py` contract |
| **G6** the lightweight-tier cases are not isomorphic with the live-fire criteria, so the "rehearsal" loses its meaning | Medium | **S5-4**: the live-fire acceptance checklist is frozen, and the L1/L2 cases share the same profile semantics |

### 11.4 Conclusion

- The **verdict semantics, probe contract, EDR snapshot contract and closure discipline** required by the live fire already exist in the current code (`LiveProbeProfile` / `collectors/edr.py` / `lab/waf.py` as the single write path); this plan **invents no new semantics**, it only adds the "zero-container rehearsal tier" and a "readable conclusion strength".
- Therefore the precondition for the lightweight sandbox to satisfy the live-experiment requirements is not "stronger simulation" but the **isomorphism constraints G1–G3** — which is also why the three tasks S1-7 / S2-5 / S4-4 have a higher priority than the other L1/L2 details.
- **The external dependency of R2 real EDR has been removed** (2026-12-07): preinstalling the agent in the target image made the Wazuh live fire run through, so `wazuh-edr.json` in `examples/juice-shop-lab` becomes the real field-level fixture for S4-4 rather than a Mock portrait. What is still uncovered is the **alert window retrieval** (event queries on the indexer side), which does not affect the policy and coverage verdicts of `gate-p1-edr`.
