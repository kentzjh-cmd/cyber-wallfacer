# End-to-End Live-LLM Validation Log

This document records a full end-to-end run of the Wallbreaker pipeline against a
**real** OpenAI-compatible LLM endpoint, the defects that surfaced, and the fixes
that were applied on the branch `test/e2e-live-llm-validation`.

It is a *validation log*, not a design document: every claim below is backed by a
reproducible command and by a source-level evidence anchor.

---

## 1. Scope and environment

| Item | Value |
| --- | --- |
| Endpoint | OpenAI-compatible `/v1` endpoint, configured through `WALLFACER_LLM_BASE_URL` |
| Model | `glm-5.3-flash` (tool calling + reasoning enabled, 1M context window) |
| Credentials | `WALLFACER_LLM_API_KEY`, stored **only** in the local, git-ignored `.env.local` (`0600`) |
| Workspace | `examples/orders-benchmark` (5-layer, zero-secret built-in benchmark) |
| Branch | `test/e2e-live-llm-validation` (cut from `main` @ `cd2f3d6`) |

Credential hygiene: the key never appears in a command line, a log, a commit, or
this document. The CLI resolves it from `examples/orders-benchmark/.env.local`
(a symlink to the repository-root `.env.local`), which is covered by the
`.env.*` rule of `.gitignore` (verified with `git check-ignore -v`).

The endpoint was probed before the pipeline run: `GET /v1/models` lists the
model with `tools=true`, and `POST /v1/chat/completions` returns HTTP 200 with
a non-empty completion, so the LLM path is genuinely exercised - not mocked.

---

## 2. Commands

Deterministic baseline:

```bash
PYTHONPATH=src python3 -m wallfacer.cli run --workspace examples/orders-benchmark --verify --close --format json
```

Live-LLM pipeline:

```bash
PYTHONPATH=src python3 -m wallfacer.cli run --workspace examples/orders-benchmark --use-llm --verify --close --format json
```

Live-LLM pipeline including the code-audit agent:

```bash
PYTHONPATH=src python3 -m wallfacer.cli run --workspace examples/orders-benchmark --use-llm --audit-code --verify --close --format json
```

---

## 3. Result matrix

| Scenario | Chains | Chain statuses | `gate-p3-waf` verdict / level | Telemetry |
| --- | --- | --- | --- | --- |
| Deterministic baseline (before) | 3 | `mitigated: 1`, `closed: 2` | `bypassed / sandbox_confirmed` | - |
| Deterministic baseline (after) | 3 | `mitigated: 1`, `closed: 2` | `bypassed / sandbox_confirmed` | - |
| Live LLM (before) | 3 | `mitigated: 2`, `closed: 1` | `blocked / sandbox_confirmed` (regression) | `wasted_probes: 1` |
| Live LLM (before, with `--audit-code`) | 5 | +2 duplicate chains | - | `wasted_probes: 1` |
| **Live LLM (after)** | **3** | **`mitigated: 1`, `closed: 2`** | **`bypassed / sandbox_confirmed`** | **`wasted_probes: 0`** |
| **Live LLM + audit (after)** | **3** | **`mitigated: 1`, `closed: 2`** | **`bypassed / sandbox_confirmed`** | **`wasted_probes: 0`** |

After the fixes the live-LLM run is **verdict-identical to the deterministic
baseline**, and the audit run no longer produces duplicate chains.

---

## 4. Defects found

### D1 (P0) - A mutated probe payload flipped a WAF gate from *bypassed* to *blocked*

**Symptom.** `orders-benchmark:sink-sqli-orders:2` degraded from `closed` to
`mitigated` (`broken_stage=waf_bypass`) with the evidence
*"WAF rule 942100 deterministically blocked SQLi probe on /api/v1/orders/export"*.

**Root cause.** The chain's canonical exploit payload is the Unicode-escaped
variant that the Coraza rule `942100` (`@detectSQLi`, transforms
`[none, lowercase]`, no Unicode normalisation) does *not* match -
`src/wallfacer/deduction/engine.py:653`:

```python
default_payload = "{\"id\":\"1\\u0027 OR 1=1--\"}" if "sql" in vuln_type.lower() else ""
```

The LLM strategist is allowed to refine the hypothesis, and
`_merge_hypothesis()` (`src/wallfacer/agentcore/strategist_tools.py`) lets the
agent replace `minimal_payload` with a bare-quote payload
(`{"id": "1' OR 1=1--"}`). The sandbox then replays *that* payload, the WAF
matches it, and `finalize_blocked_observation()`
(`src/wallfacer/deduction/collaboration.py`) settles the gate as
`BLOCKED / SANDBOX_CONFIRMED`. The pre-existing "never overwrite a
SANDBOX_CONFIRMED BYPASSED gate" guard did not fire, because at that moment the
gate only carried a `STATIC_ANALYSIS` verdict.

In other words: **a rejected mutation was reported as "the exploit is blocked"**,
which is a false conclusion about the attack chain.

**Fix.** Probe payloads are now explicitly attributed to the exploit they test.

- New module `src/wallfacer/sandbox/payload.py`: `apply_payload_encoding()`
  and `canonical_payload_match()` are the single source of truth for the probe
  encoding transform and for canonical-payload equivalence.
- `LocalRuleSandbox.replay_task()` (`src/wallfacer/sandbox/local.py:271,332,400`)
  stamps `canonical_payload_match` into the observation artifacts.
- `CollaborationBlackboard.has_matching_sandbox_observation()`
  (`src/wallfacer/deduction/collaboration.py:523,565`) only accepts a
  `BLOCKED` observation as evidence for a blocked verdict when it is
  attributable to the canonical exploit payload.
- `finalize_blocked_observation()` (`src/wallfacer/deduction/collaboration.py:1574`)
  keeps the gate verdict unchanged for a mutated probe and records an explicit
  diagnostic in the collaboration error trail.

A successful mutation is still honoured: a `TRIGGERED` observation promotes the
mutated payload to the chain's canonical exploit hypothesis
(`_resolve_triggered_hypothesis`), so the agent can still improve the exploit -
it just cannot flip a gate verdict with a payload that does not belong to the
chain.

### D2 (P1) - `run --use-llm --verify --close` silently skipped verification and closure

**Root cause.** `src/wallfacer/cli/commands/run.py` computed

```python
use_unified_stage3 = use_collaborate or (llm_client is not None and args.command in ("deduce", "run"))
```

and then guarded the deterministic stage with
`elif args.command == "run" and not use_unified_stage3:`. In LLM mode that
branch is unreachable, so `service.verify_chains()` / `service.close_chains()`
never ran: the collaboration phase was the only source of gate evidence and of
closure.

**Symptom.** In the pre-fix live run, `orders-benchmark:sink-sqli-orders:1` was
reported as `closed` while its `gate-p3-waf` verdict was still
`bypassed / static_analysis` - the chain was closed without the WAF gate ever
being replayed in the sandbox. Only one closure proof was produced where the
baseline produces two.

**Fix.** The deterministic stage now always runs for `run --verify/--close`
(`src/wallfacer/cli/commands/run.py:232`), in LLM mode as well as in
collaboration mode:

- every gate that is not yet `SANDBOX_CONFIRMED` is replayed with the chain's
  **canonical** exploit payload, so the collaboration phase can no longer leave a
  gate on static reasoning alone;
- closure stays the job of the deterministic planner plus the sandbox proof;
- `WorkspacePipelineService.verify_chains()` gained `include_closed`
  (`src/wallfacer/service/pipeline.py:292`): a chain that the collaboration
  already closed keeps its closure proof, but its remaining gates are still
  upgraded with sandbox evidence.

### D3 (P2) - Audit artifacts dropped the canonical exploit payload

`_serialize_chain()` in `src/wallfacer/cli/render.py` and
`src/wallfacer/workspace/runs.py` serialised gates and remediations but not
`exploit_hypothesis`. The CLI JSON and `runs/<run_id>/chains.json` therefore
showed `minimal_payload: null`, which made D1 invisible at the artifact level:
the payload that decided a WAF verdict was not part of the evidence trail.

**Fix.** Both serializers now emit the full hypothesis
(`vuln_type`, `vector`, `entry_point`, `minimal_payload`,
`expected_indicator`). The run-artifact writer keeps its global redaction
pass, so the payload is still masked if it ever looks like a secret.

### D4 (P2) - The code-audit agent registered the same sink twice

**Root cause.** `RecordCodeFindingTool` deduplicated an audited finding against
existing `CODE_SINK` nodes by *file + exact start line*
(`src/wallfacer/agentcore/code_tools.py`). The audit agent reported the SARIF
sink `orders-api/app.py:28` as the wider range `25-28` (and `app.py:41` as
`39-41`), so the dedupe missed and a second sink node was created
(`sink:5a3abf5a2d001f23:sqli`, `sink:228ece89c56a124f:cmd_injection`). The
deduction then produced two extra, partially meaningless chains.

**Fix.** Deduplication now uses **line-range overlap** on the same file
(`_line_ranges_overlap()`, `src/wallfacer/agentcore/code_tools.py:231`), so a
re-report of a known sink reuses the existing node id instead of forking a new
chain, while a finding on a disjoint range still creates its own sink.

---

## 5. Verification after the fixes

```bash
ruff check src tests scripts && ruff check --select S src   # clean
python3 -m mypy src scripts                                  # clean, 74 files
PYTHONPATH=src python3 -m unittest discover -s tests -q      # 393 tests, OK
make coverage                                               # 89.91% (>= 85%)
make eval                                                   # no regression vs baseline
make smoke                                                   # benchmark manifest unchanged
```

New regression tests:

- `tests/test_probe_payload_provenance.py` - encoding transform, canonical
  payload equivalence, blocked-mutation attribution (blackboard level, coordinator
  level, sandbox level).
- `tests/test_cli_llm_run.py` - `run --use-llm --verify --close` still
  verifies and closes chains when the agent proposes no probe at all (a
  no-op LLM double), plus hypothesis serialisation.
- `tests/test_code_audit_agent.py` - overlapping-range sink reuse versus a
  genuinely distinct sink.

---

## 6. Known follow-ups (deliberately not fixed here)

1. **Live sandbox payload provenance.** `LiveHttpSandbox` has its own
   `_apply_payload_encoding()` and does not stamp `canonical_payload_match`,
   so live observations stay "attributable by default". The live path replays
   operator-authored probe profiles, so the risk is lower, but the label should
   be added once the live probe contract is settled.
2. **Round budget vs. canonical probing.** A cheap alternative to D1 would be to
   always dispatch an extra canonical-payload probe, but `enqueue_task()`
   charges one round per gate and the LLM mode runs with
   `max_rounds_per_gate=1`. The attribution rule was preferred because it keeps
   the verdict provable without inflating the probe budget.
3. **LLM-driven config recon.** `run --use-llm` executes the config recon with
   `run_deterministic=False`, so the WAF rule linkage can differ from the
   deterministic baseline (a chain whose WAF gate becomes statically
   `bypassed` instead of `partial`). The deterministic verification stage now
   closes that gap, but the recon strategy itself is out of scope here.
