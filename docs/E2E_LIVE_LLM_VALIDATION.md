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

1. ~~**Live sandbox payload provenance.**~~ **Resolved.** The live path now stamps
   `canonical_payload_match`: `src/wallfacer/sandbox/payload.py` owns the shared
   `apply_payload_encoding()` / `canonical_payload_match()` helpers, and
   `src/wallfacer/sandbox/live.py` records the label in the replay artifacts
   (`canonical_payload_match` at `live.py:1325`). The live observations are no
   longer "attributable by default".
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

---

## 7. Part 2: Full-Stack L3 Live Lab Validation (`examples/juice-shop-lab`)

Following the Phase S0 sandbox tier rollout (`SandboxTier` + `sandbox_backend`),
a second live validation round ran against the full-stack L3 container lab on
localhost:

- **Target app**: OWASP Juice Shop (`wallfacer-target-agent:4.14.11`, `127.0.0.1:18080`)
- **WAF**: OWASP ModSecurity CRS (`owasp/modsecurity-crs:nginx`, `127.0.0.1:8080`, `Host: juice.lab.local`)
- **EDR**: Wazuh 4.14.11 (`https://127.0.0.1:55000`, live agents `000` + `004 wallfacer-target.lab.local` active, read-only API)
- **Graph store**: Both in-memory `SecurityGraph` and live Neo4j 5.26.2 (`127.0.0.1:7688`, 2,455 nodes / 2,892 edges)
- **LLM endpoint**: Real OpenAI-compatible `/v1` (`glm-5.3-flash`, credentials kept only in git-ignored `.env.local`)

### L3 Commands Exercised

```bash
# 1. Deterministic + Neo4j + live CRS WAF/Juice Shop
PYTHONPATH=src python3 -m wallfacer.cli run --workspace examples/juice-shop-lab --store neo4j --verify --close --sandbox live --target sink:57ce07bada23affd:sqli --format json

# 2. Live-LLM full pipeline with --save-run
PYTHONPATH=src python3 -m wallfacer.cli run --workspace examples/juice-shop-lab --store memory --use-llm --verify --close --sandbox live --target sink:57ce07bada23affd:sqli --save-run --format json

# 3. Single-chain LLM collaborate verify against live CRS WAF + Juice Shop
PYTHONPATH=src python3 -m wallfacer.cli verify --workspace examples/juice-shop-lab --store memory --use-llm --collaborate --sandbox live --chain juice-shop-lab:sink:57ce07bada23affd:sqli:1 --format json
```

### L3 Result Matrix

| Scenario | Before Fixes | After Fixes |
| --- | --- | --- |
| Live Neo4j + CRS WAF (`run --store neo4j --verify --close --sandbox live`) | 2,455 nodes / 2,892 edges; `gate-p3-waf` = `blocked / sandbox_confirmed` | **2,455 nodes / 2,892 edges; `gate-p3-waf` = `blocked / sandbox_confirmed`** |
| Live-LLM pipeline (`run --use-llm --verify --close --sandbox live --save-run`) | — | **`gate-p3-waf` = `blocked / sandbox_confirmed`; `summary.json` `telemetry.sandbox_backend = "live"`** |
| Single-chain `verify --use-llm --collaborate --chain ...` | 0 tasks (`MITIGATED` skipped); prompt overflow `121,317 > 64,000` once enabled | **`prompt_tokens = 25,247`, `completion_tokens = 2,509`, `probes_sent = 2`, `waf_triggered = 2`, `wasted_probes = 0`, `sandbox_backend = "live"`** |
| Open-P1 live-LLM collaboration (`allow_synthesis=True`, `gate-p1-edr` & `gate-p3-perimeter` bypassed) | `strategist:initial: Agent token budget exceeded: 122,122 > 64,000` | **0 errors; `prompt_tokens = 21,636`, `completion_tokens = 1,756`, `probes_sent = 1`, `waf_triggered = 1`, `sandbox_tier = "lab"`, `canonical_payload_match = True`, `gate-p3-waf` = `blocked / sandbox_confirmed`** |

### L3 Defects Found & Fixed

- **L3-1 (P0) — `VerificationContext.to_dict()` overflowed Strategist prompt budget on full CRS rule sets (`58,775` chars for 73 rules).**
  Added `VerificationContext.to_prompt_dict()` (`src/wallfacer/models.py`) prioritizing `covers_target_vuln=True` rules, capping rule count (`12`), operator/msg length (`120` chars), and `source_node_ids` (`24`), while leaving `to_dict()` lossless. Context JSON shrank from `58,775` to `8,650` chars.
- **L3-6 (P0) — `ThreatStrategistAgent._summarize_chain()` dumped 2,180 Trivy CVE node IDs (`116,520` chars) into Step 1.**
  Prioritized non-`vuln:` infrastructure/identity nodes first and capped `blast_radius_node_ids` to `25` (`blast_radius_count` / `omitted_blast_radius_count`) in `src/wallfacer/deduction/collaboration.py`.
- **L3-4 (P0) — Unbounded `QueryGraphTool` & `InspectWafRulesTool` outputs on 2,455-node graphs.**
  Added bounded `limit` defaults (`50` / `25`, max `100`), `_compact_attributes()` (200-char string cap), and truncation metadata in `src/wallfacer/agentcore/graph_tools.py`, plus a `16,000`-char tool-message cap in `AgentHarness.run()` (`src/wallfacer/agentcore/harness.py`).
- **L3-2 & L3-5 (P1) — `LiveHttpSandbox.replay_task()` lacked `canonical_payload_match` provenance.**
  Wired `canonical_payload_match` into `src/wallfacer/sandbox/live.py`: unmodified static probes and live dual-path probes that both block at the WAF and empirically trigger the real direct sink (`waf_blocked and sink_triggered`) stamp `canonical_payload_match=True`; non-triggering agent mutations still stamp `False` so the D1 guardrail protects gate verdicts.
- **L3-3 (P1) — `verify --collaborate --chain <id>` silently skipped open `PARTIAL`/`UNKNOWN` gates on `MITIGATED` chains.**
  Added opt-in `include_mitigated=False` across `AsyncCollaborationCoordinator`, `CollaborationBlackboard`, `WorkspacePipelineService.collaborate()`, and CLI `verify --collaborate --chain`, keeping default P1 pruning intact while allowing explicit single-chain verification.

Regression tests for L3-1 through L3-6 live in `tests/test_l3_live_iteration.py`.

---

## 8. Part 3 — White-Box Extraction, Zero-Template Dynamic Synthesis, Runtime EDR & Blue-Team Closure (2026-12-07)

Building on L3-1..L3-6, a second full-stack L3 iteration closed the end-to-end blue-team loop (**white-box AST/route/param analysis -> dynamic probe synthesis -> runtime EDR window observation -> context-aware remediation & closure proof -> actionable Markdown report**):

### Capabilities & Measured Results

| Capability / Scenario | Verified Scope & Observed Output |
| --- | --- |
| White-box Express/TS extraction (`collectors/code_ts.py`) | Resolved ES/CJS `module_hint` (fixing `2fa.verify` vs `fileServer.verify` collision), `app.use(...)` mounts, 1-hop same-file helpers, and HTTP params (`body:email, password`; `query:to`; `query:q`; `path:file`). Route-linked sinks in `juice-shop-lab` increased from **11 -> 16** (136 `CODE_ENDPOINT` nodes). |
| Probe-free SQLi login bypass (`POST /rest/user/login`, `--sandbox live --allow-synthesis`, **no static probe in `probes.json`**) | Auto-extracted `body_params=['email', 'password']`, populated sibling field + `' OR '1'='1'--`, verified `live-target-probe:waf` -> `403`, `live-target-probe:direct` -> `200` (`sink_triggered=True` via JWT token regex), `gate-p3-waf` -> **`blocked / sandbox_confirmed`**. |
| Real `OPEN -> CLOSED` Proof-of-Closure on live stack | Starting from an `EXPLOITABLE` (`OPEN`) `/rest/user/login` chain, `MinimalCostClosurePlanner.plan_remediations(..., store=store)` selected `waf_virtual_patch` and `close_chain()` verified `ProofOfClosureResult.closed == True` (`sandbox_tier=SandboxTier.LAB`, `5` closure evidences, `status=closed`). |
| Live LLM + Neo4j `--save-run` Markdown bundle (`GET /rest/products/search`) | `2,478` nodes / `2,991` edges; `gate-p3-waf = blocked / sandbox_confirmed`; `save_run_audit()` persisted `summary.json`, `chains.json`, `audit_log.json`, `report.sarif.json`, and compact redacted `report.md` (Executive Summary table, condensed CVE count, Gate Matrix table, fenced code patches). |
| Runtime EDR verification (`S4-1`–`S4-4`: `sandbox/edr_plane.py`, `WazuhIndexerClient`, `LiveHttpSandbox.observe_edr`) | `MockEdrControlPlane.export_snapshot()` matched `examples/juice-shop-lab/sources/edr/wazuh/wazuh-edr.json` field-for-field; live read-only query against `https://127.0.0.1:9200` returned graceful `query_error` (`HTTP 401`) when `WAZUH_INDEXER_URL` / `WAZUH_INDEXER_USER` / `WAZUH_INDEXER_PASSWORD` are not configured in `.env.local`. |
| Context-aware closure + `wallfacer workspace init --auto` | Tailors WAF (`coraza`/`safeline`/`nginx`), Express/TS file:line code patches, Wazuh XML `<active-response>`, and container-scoped perimeter rules (`tests/test_context_aware_closure.py`, `tests/test_workspace_discovery.py`). |
| Honest live limitation on Open-P1 `/redirect` LLM collaboration | Round-1 probe `?to=http://127.0.0.1/` hit CRS rule `920350` (`403`) on WAF and `406` on direct target (`sink_triggered=False`); Round-2 LLM ReAct (`strategist:react:1`) exceeded its `64,000` token cap (`68,766`) before emitting the allowlist-bypass retry. |
