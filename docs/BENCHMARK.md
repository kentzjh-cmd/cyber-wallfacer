# Quantitative Evaluation Benchmark (`wallfacer-core-eval-v1`)

> Baseline commit target: Sprint 2 (`S2-1`–`S2-3`, Issue `#9`)  
> Suite definition: [`benchmarks/eval/cases.json`](../benchmarks/eval/cases.json)  
> Machine-readable baseline: [`benchmarks/eval/baseline.json`](../benchmarks/eval/baseline.json)  
> Runner: [`scripts/run_eval.py`](../scripts/run_eval.py)

---

## 1. Purpose & Methodology

Single-target live labs (such as OWASP Juice Shop behind SafeLine CE) validate end-to-end plumbing, but easily overfit to fixed probe profiles and require heavy container/VM orchestration.

`wallfacer-core-eval-v1` provides a **zero-dependency, sub-second quantitative regression benchmark** built on `SecurityGraph` + `DeterministicEntityAligner` + `WallbreakerDeductionEngine` + `AsyncCollaborationCoordinator`, exercising both `LocalRuleSandbox` and an in-process loopback HTTP stub (`LiveHttpSandbox`) across four mandatory scenarios:

1. **True Positives (`tp`, 6 cases)** — Missing WAF, `detection_only` WAF, parser-differential bypass (missing `urldecode` transform), uncovered SSRF rule, unannotated low-impact CMDi (verifying P0 `ImpactLevel` decoupling), and live HTTP WAF pass-through with firing sink.
2. **Negative / False-Positive Resistance (`tn`, 6 cases)** — Parameterized `false_positive=True` sinks, enforced `AUTH_MIDDLEWARE`, isolated internal `NETWORK_ENTRY`, online blocking `EDR_AGENT` + `EDR_POLICY` pruning, orphan unmounted sinks, and live HTTP benign non-firing responses.
3. **WAF Blocking (`waf_block`, 4 cases)** — Coraza SQLi/CMDi blocking rules and SafeLine-style HTTP `403` + `event_id` single-round convergence.
4. **Config Drift & Route Rewrite (`drift`, 4 cases)** — Nginx/Ingress `rewrite_target` alignment, IP-based EDR↔Host identity alignment, WAF `block -> detection_only` drift, and route-mismatch wasted-probe tracking (`drift-04-live-http-route-mismatch-wasted`, reserved as an explicit baseline anchor for Sprint 3 context alignment).

---

## 2. Deterministic Baseline (`benchmarks/eval/baseline.json`)

| Metric | Baseline Value |
| --- | --- |
| Cases Passed | **20 / 20 (100.0%)** |
| TP / FP / TN / FN | **7 / 0 / 13 / 0** |
| Recall | **1.0000** |
| Precision | **1.0000** |
| False Positive Rate (FPR) | **0.0000** |
| Gate Verdict Accuracy | **19 / 19 (1.0000)** |
| Probes Sent / WAF Triggered | **8 / 5 (62.5%)** |
| Wasted Probes | **0 (0.0%)** |
| Unexecuted Probes | **1** (`no_probe_match` / `probe_executed=False`) |
| Tokens (`prompt` / `completion` / `total`) | **0 / 0 / 0** (deterministic zero-LLM baseline) |
| Latency (`total` / `P50` / `P95` ms) | **52.73 / 1.17 / 6.79** (frozen baseline; latency is machine-dependent, so a local re-run differs) |
| S5-3 Conclusion-Strength Violations | **0** (all L0 `local_rule` & L1 `twin` cases strictly `static_analysis`; `scripts/run_eval.py` **raises** on a violation rather than reporting it as a metric) |

### Category Breakdown

| Category | Passed | Probes Sent | WAF Triggered | Wasted Probes | Unexecuted Probes | P50 (ms) |
| --- | --- | --- | --- | --- | --- | --- |
| `tp` | 6 / 6 | 2 | 0 | 0 | 0 | 0.76 |
| `tn` | 6 / 6 | 1 | 0 | 0 | 0 | 0.65 |
| `waf_block` | 4 / 4 | 4 | 4 | 0 | 0 | 3.65 |
| `drift` | 4 / 4 | 1 | 1 | 0 | 1 | 1.17 |

### 2.1 Multi-Model LLM Evaluation (`S3-6`, M3-A Closure)

> **Historical baseline archive**: The figures below record the archived historical dual-agent `ThreatStrategistAgent` evaluation (`2026-12-07`); that agent was removed in N6/N7 and historical numbers are preserved verbatim.

Executed `wallfacer-core-eval-v1` with `ThreatStrategistAgent` (`VerificationContextCompiler` + Pre-flight dispatch guard + compact observation serialization) against two distinct real OpenAI-compatible LLM models on 2026-12-07:

| Runner / Model | Cases Passed | Recall | Precision | FPR | Gate Accuracy | Probes Sent | WAF Triggered | Wasted Probes | Agent Turns | Total Tokens (`avg/turn`) | Latency (`total` / `P95`) |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Deterministic (Zero-LLM) | **20 / 20 (100.0%)** | **1.0000** | **1.0000** | **0.0000** | **19 / 19 (1.0000)** | 8 | 5 | 0 (0.0%) | 0 | 0 (`0`) | 52.7 ms / 6.8 ms |
| `glm-5.3-flash` | **18 / 20 (90.0%)** | **1.0000** | **1.0000** | **0.0000** | **17 / 19 (0.8947)** | 10 | 6 | 1 (10.0%) | 36 | 137,533 (`~3,820`) | 557.9 s / 79.7 s |
| `deepseek-v4.1-flash` | **13 / 20 (65.0%)** | **0.8571** | **1.0000** | **0.0000** | **12 / 19 (0.6316)** | 2 | 1 | 0 (0.0%) | 14 | 77,868 (`~5,562`) | 821.0 s / 131.9 s |

Key observations:
- **Zero false positives (`FPR = 0.0000`, `Precision = 1.0000`) and zero `S5-3` violations across every model**: evidence-backed guardrails (`enforce_verdict_evidence`, `SandboxTier.confirms_empirically`, and `canonical_payload_match`) prevent hallucinated `BLOCKED`/`BYPASSED` or inflated `sandbox_confirmed` claims even when a model declines to call tools.
- **Token-budget discipline verified**: compact `react_to_observations()` context serialization kept average token usage to `~3,820` tokens/turn on `glm-5.3-flash` (`122,402` prompt + `15,131` completion) and `~5,562` tokens/turn on `deepseek-v4.1-flash` (`72,828` prompt + `5,040` completion).
- **Failure-mode analysis**:
  - `glm-5.3-flash` achieved `1.0000` recall and only diverged on two `drift` edge cases: `drift-01-nginx-rewrite-prefix` (mutated payload triggered `canonical_payload_match=False` fail-safe) and `drift-04-live-http-route-mismatch-wasted` (recognized route mismatch from `VerificationContext` and declined to dispatch an unexecuted probe, leaving `gate-p3-waf` as `partial`).
  - `deepseek-v4.1-flash` frequently responded in plain text without issuing `dispatch_verification_task` tool calls (sending only 2 probes across 20 cases), safely leaving 7 `PARTIAL` gates in `needs_sandbox_check` rather than fabricating verdicts.

Reproduce multi-model LLM evaluation (credentials read from `.env.local` or environment variables):

```bash
PYTHONPATH=src python3 scripts/run_eval.py \
  --use-llm --llm-model glm-5.3-flash \
  --baseline benchmarks/eval/baseline.json \
  --format json --output /tmp/eval-glm.json
```

---

## 3. Reproduction & Regression Diff Commands

Run the benchmark and fail on any case or metric regression against the baseline:

```bash
PYTHONPATH=src python3 scripts/run_eval.py \
  --baseline benchmarks/eval/baseline.json \
  --fail-on-regression
```

Emit full JSON output for model/prompt A/B comparison (e.g., before and after Sprint 2 refactoring or Sprint 3 `VerificationContextCompiler` integration):

```bash
PYTHONPATH=src python3 scripts/run_eval.py \
  --format json \
  --baseline benchmarks/eval/baseline.json \
  --output /tmp/eval-candidate.json
```

---

# Phase 0 Static Audit Benchmark (`phase0-sast-v2-semgrep`)

> Tracking issues: [#18](https://github.com/kentzjh-cmd/cyber-wallfacer/issues/18), [#20](https://github.com/kentzjh-cmd/cyber-wallfacer/issues/20)  
> Corpus: **OWASP Benchmark for Python v0.1** (GPL-3.0, **not vendored** — cloned at a pinned commit)  
> Engine: **Semgrep OSS `1.188.0`** (`--config p/default`, SARIF 2.1.0 ingested by `CodeCollector`)  
> Machine-readable baseline: [`benchmarks/phase0/baseline.json`](../benchmarks/phase0/baseline.json)  
> Materialiser: [`scripts/fetch_owasp_benchmark.py`](../scripts/fetch_owasp_benchmark.py)  
> Runner: [`scripts/eval_phase0.py`](../scripts/eval_phase0.py)

## P1. Purpose & Methodology

`wallfacer-core-eval-v1` measures the **chain-level** engine. It cannot measure **Phase 0**
(external SAST ingestion + structural route/auth/call-graph analysis and the LLM analysis
audit), because that stage had never been exercised against real source code: the only
fixture was the synthetic `examples/orders-benchmark` workspace (3 endpoints, 2 SARIF rules).

`phase0-sast-v2-semgrep` closes that gap with the OWASP Benchmark, which ships an
official ground truth (`expectedresults-0.1.csv`: category, CWE, and whether each test
case contains a *real* vulnerability). Sink detection is outsourced to Semgrep OSS
(`p/default`), while Wallfacer normalises SARIF findings into `VulnType` via CWE-first
classification, canonicalises source coordinates, and extracts Python routes, auth guards,
and `CODE_ENDPOINT -[:CALLS]-> CODE_SINK` edges.

* **Corpus** — 1 230 Flask test cases (452 true-positive / 778 false-positive-labelled).
* **Scored subset** — the five in-scope vulnerability classes:
  `sqli` (CWE-89), `cmdi` (CWE-78), `pathtraver` (CWE-22), `codeinj` (CWE-94/95) and
  `deserialization` (CWE-502) → **311 in-scope cases**.
* **Out-of-scope files** — `xss`, `xxe`, `ldapi`, `xpathi`, `weakrand`, `hash`,
  `securecookie`, `trustbound`, `redirect` (919 files). Detections there are reported
  separately and are **not** scored.
* **Granularity** — file level (the ground truth is per test case): a file counts as
  detected for class `C` when the collector emits at least one `CODE_SINK` with
  `vuln_type == C` in that file. Unrelated `UNKNOWN` findings (such as Flask
  `CWE-614` `secure-set-cookie` alerts) do not count as false positives for `C`.
* **Metrics** — per-class and overall precision / recall / F1, plus runtime, node and edge
  counts, **route-to-sink wiring** (`calls_edge_count` and `linked_sink_count`), the
  number of **files the structural parser could not parse** (`unparsed_file_count`), the
  **vocabulary coverage** (`vocabulary_coverage`, i.e. the share of findings that landed in a
  known vulnerability class), and an **idempotency** check (two consecutive runs must yield
  identical node and edge sets).

> **Edge uniqueness.** `calls_edge_count` counts **unique** `(endpoint, sink)` pairs and
> `edge_count` counts **distinct** `(source, target, relation)` edges, so both metrics measure
> graph connectivity rather than how many times the collector emitted an edge. Repeated
> findings of the same rule inside one file cluster into a single sink node, and the collector
> emits at most one `CALLS` edge per `(source, target, relation)`; regression tests in
> `tests/test_collectors.py` and `tests/test_phase0_eval.py` lock that invariant, so no metric
> can be inflated by duplicate edges again.

> **Interpreter requirement.** The corpus targets **Python 3.12+**: 472 of the 1 230 files use
> PEP 701 f-strings (nested same-type quotes), which are a `SyntaxError` before 3.12. On
> Python 3.10 / 3.11 the structural route/call-graph parser silently lost 38 % of the corpus.
> The gate therefore runs on **3.12 only** in CI, and `unparsed_file_count` is part of the
> baseline so a blind spot can never be silent again.
>
> A run on an older interpreter is **not comparable** to the baseline: it analysed a smaller
> corpus, so every count derived from it is smaller as well. `scripts/eval_phase0.py` now
> separates that case from a real regression by re-checking the cause of every unparsed file
> (`SyntaxError` = the interpreter cannot read the file, anything else = a defect of the run):
> an interpreter gap is reported as **"baseline comparison is not possible on this
> interpreter"** with exit code **3**, while a genuine regression keeps exit code **1**.
> `make phase0-eval` turns exit code 3 into an explicit `[phase0] SKIPPED` line instead of a
> misleading failure; the ratchet itself stays enforced in CI on 3.12.

## P2. Deterministic Baseline (`Semgrep OSS 1.188.0`, `p/default`)

| Metric | Baseline Value |
| --- | --- |
| In-scope cases | **311** (of 1 230 corpus files) |
| Overall Precision | **0.4906** |
| Overall Recall | **0.4298** |
| Overall F1 | **0.4581** |
| TP / FP / FN | **52 / 54 / 69** (`wrong_type_detections = 0`) |
| Detections | 442 sinks (388 linked, 691 `CALLS` edges), 2 460 endpoints, 3 344 nodes, 1 079 edges |
| Runtime | ≈ 5 s (SARIF ingestion + AST route/call-graph pass, 1 230 files) |
| Idempotent | **true** |
| Unparsable files | **0** (blind-spot counter, must stay 0) |
| Vocabulary coverage | **0.724** (`CMD_INJECTION` 18 / `CODE_EXEC` 53 / `DESERIALIZATION` 66 / `OPEN_REDIRECT` 2 / `PATH_TRAVERSAL` 4 / `SQLi` 12 / `WEAK_CRYPTO` 37 / `XSS` 71 / `XXE` 57 / `UNKNOWN` 122) |
| Out-of-scope detections | 214 (not scored) |

### Per-class Breakdown

| Class | TP | FP | FN | Precision | Recall | F1 |
| --- | --- | --- | --- | --- | --- | --- |
| `SQLi` | 5 | 0 | 0 | 1.0000 | 1.0000 | 1.0000 |
| `CMD_INJECTION` | 7 | 7 | 6 | 0.5000 | 0.5385 | 0.5185 |
| `PATH_TRAVERSAL` | 2 | 2 | 63 | 0.5000 | 0.0308 | 0.0580 |
| `CODE_EXEC` | 20 | 33 | 0 | 0.3774 | 1.0000 | 0.5479 |
| `DESERIALIZATION` | 18 | 12 | 0 | 0.6000 | 1.0000 | 0.7500 |

### Known Baseline Gaps (targets for the follow-up layers)

| # | Gap | Evidence |
| --- | --- | --- |
| 1 | `PATH_TRAVERSAL` recall under `p/default` is **0.0308** (63 FN): `p/default` rarely flags dynamic `open()` / `codecs.open()` paths | `benchmarks/phase0/baseline.json`; target for custom Semgrep packs (`dev/sast/lab.rules.yaml`) & LLM audit |
| 2 | `CODE_EXEC` (P=0.3774) and `DESERIALIZATION` (P=0.6000) still include intra-procedural sanitised/constant cases | Target for L5 LLM adjudication (`CodeAuditAgent` + `ReviewAstFindingTool`) |
| 3 | `UNKNOWN` accounts for 122 / 442 sinks (`CWE-614` `secure-set-cookie` x120, `CWE-93` `request-data-write` x2) | Outside current `VulnType` scope; tracked via `vocabulary_coverage` |
| 4 | Semgrep already emits `XSS` (71), `XXE` (57), and `OPEN_REDIRECT` (2) on the corpus | Currently counted under `out_of_scope_detections` until Phase 0 scoring expands |
| 5 | Files that cannot be parsed were **silently skipped** before `P0-4b` | Fixed: `CodeCollector.unparsed_files` + `unparsed_file_count` ratchet |
| 6 | Absolute SARIF URIs previously broke `CODE_ENDPOINT -[:CALLS]-> CODE_SINK` binding (`0` `CALLS` edges) | Fixed in `#20`: `canonicalize_uri(..., repo_roots=...)` + `calls_edge_count`/`linked_sink_count` ratchet |
| 7 | The collector emitted one `CALLS` edge per duplicate finding, so `calls_edge_count` counted redundant copies (745 emitted vs. 691 unique edges) | Fixed in `#196` (sink clustering + edge de-duplication): the baseline now records **unique** edges, and `tests/test_collectors.py` locks the one-edge-per-`(source, target, relation)` invariant |

## P2.1 L2 Vocabulary — Classification Quality on a Real Semgrep Rule Set

To validate the classification layer (L2) on non-Python rules as well, the collector was
pointed at the **real Semgrep OSS 1.186.0 rule set** shipped with the Juice Shop lab
(`examples/juice-shop-lab/sources/code/semgrep.sarif.json`, 46 sinks):

| Class | Count | Rules (CWE) |
| --- | --- | --- |
| `PATH_TRAVERSAL` | 21 | `path-join-resolve-traversal` (CWE-22), `fs-read-concatenated-path` (CWE-22), `express-res-sendfile` (CWE-73) |
| `UNKNOWN` | 13 | `hardcoded-hmac-key` (CWE-798), `jwt-hardcode` (CWE-798), `directory-listing` (CWE-548), `remote-property-injection` (CWE-522), `detect-non-literal-regexp` (CWE-1333), `unsafe-formatstring` (CWE-134) |
| `CMD_INJECTION` | 3 | `child-process-non-literal` (CWE-78) |
| `CODE_EXEC` | 3 | `eval-detected` (CWE-95), `code-string-concat` (CWE-95) |
| `SQLi` | 3 | `sequelize-injection-express` (CWE-89), `sequelize-raw-query-interpolation` (CWE-89) |
| `XSS` | 2 | `xss.pug.explicit-unescape`, `unknown-value-with-script-tag` (CWE-79) |
| `OPEN_REDIRECT` | 1 | `express-open-redirect` (CWE-601) |

Two lessons are baked into the implementation:

1. **CWE must win.** `python.lang.security.audit.templates-injection` (CWE-1336) was
   previously classified as the literal rule id, and `dynamic-eval-detected` (CWE-95) was
   not recognised as code execution at all.
2. **Substring matching is not acceptable.** The first implementation of the text
   fallback matched the bare token `rce`, which also occurs inside `source` — every
   hardcoded-credential rule was therefore classified as `CODE_EXEC`. The fallback now
   matches **word sequences** (`("rce",)`, `("eval", "detected")`, `("child", "process")`).

`UNKNOWN` is an honest answer, not a bug: it marks findings whose weakness class the
vocabulary does not cover yet (cookie flags, weak hashes, hardcoded secrets, ReDoS). The
`vocabulary_coverage` metric tracks that gap and is part of the baseline ratchet.

## P3. Reproduction & Regression Diff Commands

Materialise the corpus (network required; results are cached in `.cache/`), then evaluate
(requires `semgrep` 1.188.0 in `PATH` or `SEMGREP_BIN`):

```bash
make phase0-fetch
make phase0-eval          # fails on any metric or CALLS-edge regression against the baseline
```

Manual invocation with a full JSON report or forced Semgrep re-scan:

```bash
SEMGREP_BIN=/path/to/semgrep PYTHONPATH=src python3 scripts/eval_phase0.py \
  --cache-dir .cache/owasp-benchmark \
  --baseline benchmarks/phase0/baseline.json \
  --fail-on-regression \
  --rescan \
  --json /tmp/phase0-report.json
```

Refresh the baseline (only with an explicit justification in the tracking issue — the
gate is a ratchet, so a deliberate precision-first trade-off must be recorded there):

```bash
PYTHONPATH=src python3 scripts/eval_phase0.py \
  --cache-dir .cache/owasp-benchmark \
  --write-baseline benchmarks/phase0/baseline.json
```

---

# Live Lab Closure Metrics (`searxng-lab`, Real Upstream Target)

> Full report with evidence tables and reproduction commands: [`docs/SEARXNG_LAB_REPORT.md`](SEARXNG_LAB_REPORT.md)  
> Target: SearXNG (real upstream project), commit `41017942909eb759cf3f0ed820d7b8001582ef0a`  
> Workspace: `examples/searxng-lab/` (archived/removed)

## L1. Purpose

`wallfacer-core-eval-v1` measures the **engine** on synthetic cases; the Phase 0 ratchet measures the **static auditor** on a real corpus. Neither proves the full white-box loop on a production project. This section records the measured numbers of that loop on a real upstream target, so the platform claim stays tied to observed data instead of architecture diagrams.

## L2. Measured Numbers

| Stage | Metric | Value |
| --- | --- | --- |
| SAST | Findings (Semgrep 1.188.0, `p/default` + 4 platform rules) | **182** |
| SAST | Corpus size | 3.06 MB SARIF (`sources/code/semgrep.sarif.json`) |
| Sync | Nodes / edges / synced layers | **2 557 / 2 931 / 5 of 5** |
| Alignment | Cross-layer edges (`a.layer <> b.layer`) | **528** |
| Alignment | Unaligned nodes | **0** |
| Deduction | Kill chains | **152** |
| Deduction | Chains with a source-to-sink path | **20** |
| Deduction | Chains marked `candidate: no route reaches the sink` | 132 |
| Verification | Verified chain | `searxng-lab:sink:0ebe529a95adf6c7:ssrf:1` (CWE-918) |
| Verification | `verification_level` | **sandbox_confirmed** (live containers + live CRS) |
| Verification | Gates bypassed | `initial_access`, `waf_bypass`, `edr_evasion` (runtime-confirmed) |
| Verification | Gates blocked | `perimeter_exposure` |
| Verification | Runtime EDR observation | Wazuh Indexer queried inside the probe window: **0 alerts** for the workload agent (`wazuh-agent-005`) while the sink triggered -> `edr_silent_observed` |
| Verification | EDR agent attribution | resolved through the graph relation `DEPLOYED_ON -> MONITORED_BY` (not the first agent of the blast radius) |
| Closure | Ranked remediations across 5 layers | **6** (incl. `edr_policy_harden`, emitted only after the runtime observation overturned the snapshot verdict) |
| Baseline | Runtime Trivy CVE | **2 248** (CRITICAL 30 / HIGH 378 / MEDIUM 1 060 / LOW 779) |

## L3. Live Replay Controls

The SSRF verdict rests on a replay plus controls, not on a single 200 response:

| Variant | Response | Meaning |
| --- | --- | --- |
| WAF entry, signed, `https` target | **200** + `<svg` body | WAF did **not** block; server-side fetch happened |
| Direct target, signed, `https` target | **200** + `<svg` body (98 B) | Identical to the WAF path -> the gap is the WAF, not the app |
| Unsigned request | **400** | The HMAC gate is effective (probe validity control) |
| Plaintext `http://` target | **400** (`Protocol "http" is disabled`) | The outbound scheme allow-list is effective |
| Host-side fetch of the internal canary | **000** | The canary is reachable **only inside the container network**, so the 200 body can only come from the server |
| EDR alert query inside the probe window | **0 alerts** for `wazuh-agent-005` (921 historical alerts prove the query path works) | The EDR did not observe the activity: the static `policy_mode=block` posture does not reflect runtime coverage |

## L4. Regression Gate Status at Merge Time

| Gate | Result |
| --- | --- |
| `wallfacer-core-eval-v1` | **20 / 20 (100%)**, all deltas `0.0` |
| Phase 0 static audit (Python 3.12, baseline interpreter) | **no regression** — P=0.4906 R=0.4298 F1=0.4581 (TP=52 FP=54 FN=69) |
| Phase 0 static audit (Python 3.10, older interpreter) | `[phase0] SKIPPED` (exit 0) — the pinned corpus needs PEP 701 f-strings (>= 3.12); an interpreter gap is **not** a regression, a collector defect still is |
| Unit tests / coverage | **471 OK** / **88.94%** (>= 85% ratchet) |
| `make check` | **exit 0** |

---

# Per-Layer Precision/Recall on Real Products (N4-4)

> Publication document: [`benchmarks/real/per_layer_metrics.json`](../benchmarks/real/per_layer_metrics.json)  
> Fixture manifest: [`benchmarks/real/fixtures.json`](../benchmarks/real/fixtures.json)  
> Publisher: [`scripts/run_per_layer_metrics.py`](../scripts/run_per_layer_metrics.py)

## R1. Purpose

The N1-5 baseline ([`benchmarks/real/README.md`](../benchmarks/real/README.md)) proves the offline real-product runner works. This section **publishes** the per-layer numbers it produces, so a reader can see recall and precision per layer on real, unmodified upstream products instead of a single aggregate.

## R2. Published Per-Layer Metrics (`wallfacer.per_layer_metrics.v1`)

| Product | Fixture | Layer | Expected | Found | TP | Recall | Precision |
| --- | --- | --- | --- | --- | --- | --- | --- |
| gogs | gogs-v0.14.4-offline | cloud | 2 | 464 | 2 | 1.00 | 0.0043 |
| gogs | gogs-v0.14.4-offline | code | 1 | 200 | 1 | 1.00 | 0.0050 |
| searxng | searxng-offline | cloud | 1 | 139 | 1 | 1.00 | 0.0072 |
| searxng | searxng-offline | code | 1 | 139 | 1 | 1.00 | 0.0072 |

Aggregate per fixture: gogs `noise_reduction=0.6988` over 664 chains, searxng `noise_reduction=0.5000` over 278 chains. `all_expected_matched=true` for both, so every annotated expectation is found (recall = 1.00) while per-layer precision stays low because the same layer also carries hundreds of unannotated candidate chains — the fixture annotation is deliberately small, so precision here is a floor, not a ceiling.

## R3. Optional Empirical Tiers

Empirical validation stays below `compose`/`lab`: `EMPIRICAL_TIER_ORDER` is `rule < twin < compose < lab`, and a publication that claims an empirical tier records its rank (`empirical_tier_rank`) so a reader can see it is not an equivalent claim. The published document above is a deterministic offline snapshot run (`empirical=false`).

## R4. Reproduction

```bash
PYTHONPATH=src python3 scripts/run_per_layer_metrics.py \
    --fixtures benchmarks/real/fixtures.json
```

The script rewrites [`benchmarks/real/per_layer_metrics.json`](../benchmarks/real/per_layer_metrics.json), prints the table above, and exits non-zero when any annotated expectation is missed.

---

# LLM Incremental Discovery & Unified Live-Range Baseline

## D1. North-Star Criterion

In addition to unifying the defender's omniscient multi-layer view, a core design goal of Cyber Wallfacer is to **unlock deeper risk and vulnerability discovery through the LLM/Agent than deterministic scanners and static probe profiles can achieve alone**. Evaluating platform progress solely by aggregate chain or receipt totals obscures whether an engineering change actually raised the Agent's discovery ceiling.

## D2. Mandatory Two-Layer Attribution

Every live-range verification round recorded in the repository MUST separate:

| Layer | Scope | What It Measures |
| --- | --- | --- |
| Deterministic Baseline (0 tokens) | Static collectors (`Semgrep`, `Trivy`, IaC/proxy warmups), deterministic entity alignment, and preset `probes.json` replays | Zero-LLM baseline floor; ensures framework refactors never regress deterministic coverage |
| LLM Incremental Discovery (`llm_incremental_discovery`) | `AGENT_ANCHORED` cross-layer alignment edges (`ConfigReconAgent`), Agent-discovered code/business-logic flaws (`CodeAuditAgent`), autonomous multi-role/stateful HTTP probes outside preset `probes.json` (`WallbreakerAgentEngine`), and persisted `obs:stateful:*` / `sink:stateful:*` findings backed by verified `HttpReceipt`s | Real incremental depth contributed by the LLM, plus exploration-to-persisted-finding conversion rate and any framework guardrail defect that truncated write-back |

## D3. Unified Longitudinal Tracking Discipline

1. **Single continuous series per range**: Append each live regression round into the unified sanitized JSON ledger (for example, [`examples/dolibarr-benchmark/results/single-agent-20261224.json`](../examples/dolibarr-benchmark/results/single-agent-20261224.json)) and the corresponding bilingual lab report ([`docs/DOLIBARR_LAB_REPORT.md`](DOLIBARR_LAB_REPORT.md) / [`docs/zh/DOLIBARR_LAB_REPORT.md`](zh/DOLIBARR_LAB_REPORT.md)), while keeping historical milestone baselines (such as `regression-summary.json`) immutable.
2. **Depth-first budget discipline**: Do not cap inner discovery Agents (`ConfigReconAgent`, `CodeAuditAgent`, `WallbreakerAgentEngine`) with micro-budgets that terminate exploration before `record_*` write-back steps; track both exploration breadth and persisted `AGENT_ANCHORED` / stateful findings across every round.
3. **Strict sanitization**: Strip all hostnames, non-loopback IPs, local filesystem paths, credentials, cookies, usernames, and LLM API endpoints before committing any live baseline artifact.

## D4. Phase 4 Dual-Stack Regression Summary (Model-Controlled Assessment, `main@2ce8b94`)

Following the merge of Phase 4 (`P4-A`..`P4-D`, PR #150) and review hardening (PR #151), we executed parallel live-range regressions on both **PHP (Dolibarr 24.0.4)** and **Java (RuoYi-Vue v3.9.3)** and separated model-style variance (`MiniMax-M3.1-Flash` deep exploration vs. `glm-5.3-flash` fast convergence) from model-controlled framework gains:

| Target & Control Pair | Baseline (Pre-P4 / Pre-N6) | Post-P4 (`main@2ce8b94`) | Model-Controlled Framework Finding |
| --- | --- | --- | --- |
| **Dolibarr 24.0.4 · Same-Model GLM** (`20261224T171709Z-80c0df` vs. `20261225T053625Z-daf8e4`) | `20` steps / `760,799` tok; `138` `sandbox_confirmed` gates; `0` `sandbox_confirmed exploitable`; `6` stateful nodes | `28` steps / `1,398,456` tok (`3m40s`); **`171` `sandbox_confirmed` gates (`+24%`)**; **`3` `sandbox_confirmed exploitable`** (all 3 core targets); **`8` stateful nodes** (+`/public/recruitment/view.php`, `/viewimage.php`) | N6+P4 substantially raised live exploit confirmation under the same fast-converging model; `P4-C` propagated `+1` sibling while PR #151 WAF guardrail blocked `2` non-sibling cross-route attempts |
| **Dolibarr 24.0.4 · Deterministic P4-A Choke Points** (model-independent on 323-chain graph) | #1 `proxy:43-backend:nginx`, #2 `authm:dolibarr:api_key`, #3 `proxy:caddy:/admin` | **#1 `/install/inc.php`** (`frontier_risk_reduction=1009.7–1039.5`, `top_cut=36`), #2 `proxy:43-backend:nginx` (`647.9–659.5`, `top_cut=34–35`), **#3 `/admin/tools/ui/components/test_buttons.php`** (`132.0`, `top_cut=3`) | Reproduced identically across both MiniMax (`20261225T051612Z-395406`, interrupted at step 52 on quota exhaustion) and GLM full runs |
| **RuoYi-Vue v3.9.3 · Same-Model Stage 3 GLM** (`20261225T040441Z-601e1f` vs. `20261225T052857Z-3a69a7`) | `138` chains; `12` `record_gate_verdict` calls -> `12` chains (`1.00` chains/call); `75` `mitigated` | **`230` chains (`+67%`)**; **`9` `record_gate_verdict` calls -> `22` chains** (`+13` sibling propagated; **`2.44` chains/call**, `-59%` calls/verdict); `155` `mitigated`; `7` stateful nodes | Confirmed `P4-C` sibling propagation efficiency without relaxing `enforce_verdict_evidence`; see [`docs/JAVA_LAB_REPORT.md`](JAVA_LAB_REPORT.md) §11 |

**Open empirical items tracked honestly**:
1. Full-run **MiniMax-to-MiniMax** Dolibarr token reduction for `P4-C` remains pending (the MiniMax run reached step 52 with `7` valid `record_gate_verdict` calls propagating `+6` siblings — `1.86` chains/call — before hitting provider quota HTTP 429; tightening `ControlLayer.WAF` propagation in PR #151 trades raw broadcast volume for zero cross-route false verdicts).
2. Cross-provider failover from a large-context primary (`~191K` tokens) to a smaller-window relay requires configuring `context_window` or `WALLFACER_LLM_CONTEXT_WINDOW` (setting `128000` let the full GLM Dolibarr run complete cleanly in `3m40s`).


