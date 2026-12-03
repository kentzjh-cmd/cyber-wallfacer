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
| Latency (`total` / `P50` / `P95` ms) | **296.86 / 0.73 / 72.74** |

### Category Breakdown

| Category | Passed | Probes Sent | WAF Triggered | Wasted Probes | Unexecuted Probes | P50 (ms) |
| --- | --- | --- | --- | --- | --- | --- |
| `tp` | 6 / 6 | 2 | 0 | 0 | 0 | 0.73 |
| `tn` | 6 / 6 | 1 | 0 | 0 | 0 | 0.49 |
| `waf_block` | 4 / 4 | 4 | 4 | 0 | 0 | 3.38 |
| `drift` | 4 / 4 | 1 | 1 | 0 | 1 | 0.61 |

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

# Phase 0 Static Audit Benchmark (`wallfacer-phase0-sast-v1`)

> Tracking issue: [#18](https://github.com/kentzjh-cmd/cyber-wallfacer/issues/18)  
> Corpus: **OWASP Benchmark for Python v0.1** (GPL-3.0, **not vendored** — cloned at a pinned commit)  
> Machine-readable baseline: [`benchmarks/phase0/baseline.json`](../benchmarks/phase0/baseline.json)  
> Materialiser: [`scripts/fetch_owasp_benchmark.py`](../scripts/fetch_owasp_benchmark.py)  
> Runner: [`scripts/eval_phase0.py`](../scripts/eval_phase0.py)

## P1. Purpose & Methodology

`wallfacer-core-eval-v1` measures the **chain-level** engine. It cannot measure **Phase 0**
(the deterministic static audit and the LLM analysis audit), because that stage had never
been exercised against real source code: the only fixture was the synthetic
`examples/orders-benchmark` workspace (3 endpoints, 2 SARIF rules).

`wallfacer-phase0-sast-v1` closes that gap with the OWASP Benchmark, which ships an
official ground truth (`expectedresults-0.1.csv`: category, CWE, and whether each test
case contains a *real* vulnerability).

* **Corpus** — 1 230 Flask test cases (452 true-positive / 778 false-positive-labelled).
* **Scored subset** — the four vulnerability classes the deterministic auditor claims:
  `sqli` (CWE-89), `cmdi` (CWE-78), `pathtraver` (CWE-22), `codeinj` (CWE-94) and
  `deserialization` (CWE-502) → **311 in-scope cases**.
* **Out-of-scope files** — `xss`, `xxe`, `ldapi`, `xpathi`, `weakrand`, `hash`,
  `securecookie`, `trustbound`, `redirect` (919 files). Detections there are reported
  separately and are **not** scored, because the auditor does not claim those classes.
* **Granularity** — file level (the ground truth is per test case): a file counts as
  detected when the auditor reports a sink of the expected class in it.
* **Metrics** — per-class and overall precision / recall / F1, plus runtime, node and edge
  counts, the number of **files the auditor could not parse** (`unparsed_file_count`), the
  **vocabulary coverage** (`vocabulary_coverage`, i.e. the share of findings that landed in a
  known vulnerability class), and an **idempotency** check (two consecutive runs must yield
  identical node and edge sets).

> **Interpreter requirement.** The corpus targets **Python 3.12+**: 472 of the 1 230 files use
> PEP 701 f-strings (nested same-type quotes), which are a `SyntaxError` before 3.12. On
> Python 3.10 / 3.11 the auditor silently lost 38 % of the corpus and the metrics collapsed to
> P=0.4296 / R=0.4793 / F1=0.4531. The gate therefore runs on **3.12 only** in CI, and
> `unparsed_file_count` is now part of the baseline so a blind spot can never be silent again
> (the collector records every file it could not analyse instead of skipping it).

## P2. Deterministic Baseline

| Metric | Baseline Value |
| --- | --- |
| In-scope cases | **311** (of 1 230 corpus files) |
| Overall Precision | **0.4247** |
| Overall Recall | **0.6529** |
| Overall F1 | **0.5147** |
| TP / FP / FN | **79 / 107 / 42** |
| Detections | 466 sinks, 2 460 endpoints, 3 392 nodes, 1 398 edges |
| Runtime | ≈ 6 s (single pass, 1 230 files) |
| Idempotent | **true** |
| Unparsable files | **0** (blind-spot counter, must stay 0) |
| Vocabulary coverage | **1.0** (`CODE_EXEC` 83 / `PATH_TRAVERSAL` 367 / `SQLi` 16) |
| Out-of-scope detections | 280 (not scored) |

### Per-class Breakdown

| Class | TP | FP | FN | Precision | Recall | F1 |
| --- | --- | --- | --- | --- | --- | --- |
| `SQLi` | 5 | 11 | 0 | 0.3125 | 1.0000 | 0.4762 |
| `CMD_INJECTION` | 0 | 0 | 13 | 0.0000 | 0.0000 | 0.0000 |
| `PATH_TRAVERSAL` | 36 | 51 | 29 | 0.4138 | 0.5538 | 0.4737 |
| `CODE_EXEC` | 38 | 45 | 0 | 0.4578 | 1.0000 | 0.6281 |

### Known Baseline Defects (targets for the follow-up layers)

| # | Defect | Evidence |
| --- | --- | --- |
| 1 | `CMD_INJECTION` recall is **zero**: the rule only fires on `shell=True`, while the benchmark passes an argument list (`subprocess.run(argList)`) | `collectors/code.py` `_detect_call_vuln` |
| 2 | `SQLi` precision is low: an f-string **without** any placeholder is still treated as dynamic | `_is_dynamic_expr` treats every `JoinedStr` as dynamic |
| 3 | `CODE_EXEC` precision is low: `eval` / `exec` / `pickle.loads` are flagged regardless of the argument provenance | `_EXEC_FUNCS` is matched unconditionally |
| 4 | `PATH_TRAVERSAL` misses `codecs.open(...)` and only fires inside functions that declare parameters | rule shape is `open` + `has_params` |
| 5 | The auditor has **no taint-source notion**: "non-constant argument" is treated as "attacker controlled" | L3 (taint sources) is not implemented yet |
| 6 | Files that cannot be parsed were **silently skipped**, hiding an analysis blind spot (38 % of this corpus on Python < 3.12) | fixed in this PR: `CodeCollector.unparsed_files` + `unparsed_file_count` in the baseline |
| 7 | The vulnerability class was guessed from the **rule id text**, ignoring the CWE carried by the rule, and the guess used **bare substring matching** (`rce` matched inside `source`, so a hardcoded-credential rule was classified as code execution) | fixed in this PR: `wallfacer.vulns` vocabulary with CWE-first classification and word-sequence matching; see the L2 section |

## P2.1 L2 Vocabulary — Classification Quality on a Real Semgrep Rule Set

The OWASP Benchmark corpus exercises the **AST** detectors only. To validate the
classification layer (L2) the same collector was pointed at the **real Semgrep
OSS 1.186.0 rule set** shipped with the Juice Shop lab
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
vocabulary does not cover yet (hardcoded secrets, ReDoS, format strings). The
`vocabulary_coverage` metric tracks that gap and is part of the baseline ratchet.

## P3. Reproduction & Regression Diff Commands

Materialise the corpus (network required, results are cached in `.cache/`), then evaluate:

```bash
make phase0-fetch
make phase0-eval          # fails on any metric regression against the baseline
```

Manual invocation with a full JSON report:

```bash
PYTHONPATH=src python3 scripts/eval_phase0.py \
  --cache-dir .cache/owasp-benchmark \
  --baseline benchmarks/phase0/baseline.json \
  --fail-on-regression \
  --json /tmp/phase0-report.json
```

Refresh the baseline (only with an explicit justification in the tracking issue — the
gate is a ratchet, so a deliberate precision-first trade-off must be recorded there):

```bash
PYTHONPATH=src python3 scripts/eval_phase0.py \
  --cache-dir .cache/owasp-benchmark \
  --write-baseline benchmarks/phase0/baseline.json
```
