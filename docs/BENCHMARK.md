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
