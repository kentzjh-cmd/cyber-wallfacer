# Dolibarr 24.0.4 Benchmark & Regression Report

> Milestone baseline: **N5 Agent-First Live 3-Node 2B Exercise** · Target: unmodified **Dolibarr 24.0.4** (PHP 8.5.4-FPM + Nginx + MariaDB 11.8.6)
> Sanitized workspace fixture: [`examples/dolibarr-benchmark/`](../examples/dolibarr-benchmark/) · Regression dataset: [`results/regression-summary.json`](../examples/dolibarr-benchmark/results/regression-summary.json)

This report archives the sanitized, zero-secret results of running Cyber Wallfacer end-to-end against an unmodified real-world B2B ERP/CRM application (**Dolibarr 24.0.4**). It serves as the new milestone benchmark for regression testing across five capabilities:

1. **Multi-layer graph fusion & SARIF noise reduction**
2. **Non-destructive live CVE precondition verification**
3. **Autonomous multi-step `CodeAuditAgent` execution (SSE streaming, 400K/70% compaction)**
4. **Offline host-posture static analysis (P1/P2 context)**
5. **Multi-role authenticated RBAC/IDOR matrix checking**

> All hostnames, public/private IP addresses, credentials, session tokens, and API keys have been stripped or replaced with generic placeholders (`node-edge-proxy`, `node-workload`, `${DOLIBARR_*_USER}`).

---

## 1. Environment Topology (Sanitized)

| Node ID | Role | Stack | Listener |
| --- | --- | --- | --- |
| `node-edge-proxy` | Pluggable edge proxy (`caddy` active; `apache`/`nginx` profiles) | Ubuntu 24.04.4 LTS | `127.0.0.1:18080` |
| `node-workload` | Application & backend proxy | Ubuntu 26.04.1 LTS · Dolibarr 24.0.4 · PHP 8.5.4-FPM · Nginx | `127.0.0.1:18081` |
| `cj-dolibarr-mariadb` | Crown-jewel database | MariaDB 11.8.6 (`customers`, `invoices`, `contracts`, `accounting`, `users`) | `127.0.0.1:3306` |

Static scan inputs collected during the run (not committed as raw blobs):
- **Semgrep 1.188.0** (`p/php` + `p/owasp-top-ten`): 3,554 files (2,469 PHP), 95 rules, 102 blocking findings (`3m06s`).
- **Trivy 0.77.0** (`trivy fs`): 2 Composer lockfiles (0 lockfile CVEs), plus the Trivy v2 CVE snapshot of 4 real Dolibarr 24.0.4 CVEs included in [`dolibarr-cves-trivy.json`](../examples/dolibarr-benchmark/sources/host/dolibarr-cves-trivy.json).

---

## 2. Pipeline Progression & Regression Baseline

| Stage / Run | Nodes | Edges | Chains by Status | Key Outcome |
| --- | ---: | ---: | --- | --- |
| `baseline-cve-live` (no SARIF) | 25 | 13 | `needs_sandbox_check: 3`, `mitigated: 5` | All 4 CVEs + install lock live-verified (`sandbox=live`) |
| `sarif-unclustered` (raw PHP SARIF) | 229 | 115 | `needs_sandbox_check: 202`, `mitigated: 5` | High noise before `(uri, rule_id)` clustering |
| `sarif-clustered` (clustered SARIF) | 117 | 59 | `needs_sandbox_check: 95`, `mitigated: 5` | **53.0% noise reduction** (`202 -> 95` unverified chains) |
| `code-audit-pre-sse` (30s non-stream) | 117 | 59 | — | Failed at step 31 (`term=error`, read timeout) |
| `code-audit-sse-completed` (SSE + 180s) | 121 | 63 | — | **`completed` in 79 steps / 133 tool calls / `Batch Errors: 0`** |

Final `code-audit-sse-completed` telemetry:
- Prompt tokens: `7,791,457` · Completion tokens: `254,926` · Total tokens: `8,046,383`
- Wall-clock duration: `2,004,327 ms` (`33m24s`)
- Graph write calls: `1` × `review_ast_finding`, `5` × `record_code_finding`
- Termination reason: `completed`

---

## 3. Live-Verified CVEs & Exposure Findings

### 3.1 Real Dolibarr 24.0.4 CVEs (Non-Destructive Probes)

Probe contract: [`probes/dolibarr.probes.json`](../examples/dolibarr-benchmark/probes/dolibarr.probes.json) (each probe pairs with a benign `/index.php` control).

| CVE | Severity | Verdict | Verification Level | Observed Guard / Note |
| --- | --- | --- | --- | --- |
| `CVE-2026-142691` | CRITICAL | `mitigated` | `sandbox_confirmed` | WebDAV module disabled (`HTTP 200` body marker: `disabled`) |
| `CVE-2026-156009` | HIGH | `mitigated` | `sandbox_confirmed` | WebDAV module disabled (`HTTP 200` body marker: `disabled`) |
| `CVE-2026-156008` | HIGH | `mitigated` | `sandbox_confirmed` | Website module disabled / login gate enforced |
| `CVE-2026-156326` | HIGH | `mitigated` | `sandbox_confirmed` | Shadowed by missing `fastcgi_split_path_info` in backend Nginx (**upgrade to 24.0.5 before fixing Nginx**) |

### 3.2 Confirmed Exposure & Verified Guards

- **Confirmed unauthenticated exposure**: `/admin/tools/ui/components/test_buttons.php` (`NOLOGIN=1`, `NOCSRFCHECK=1`, misses `empty($dolibarr_main_test)` guard) returns `HTTP 200` (`8,724B`) unauthenticated via the edge proxy.
- **Verified guard**: `/install/index.php` is blocked by `/var/lib/dolibarr/documents/install.lock` despite returning `HTTP 200`.

### 3.3 Autonomous `CodeAuditAgent` Findings (Missed by Semgrep)

| ID | Type | Confidence | Location | Summary |
| --- | --- | ---: | --- | --- |
| `sink:964ab83bb92ccc13:idor` | `IDOR` | `0.82` | `dolibarr/htdocs/takepos/invoice.php:1068-1080` | `CommonObject::update_note()` writes `note_public` on request-supplied `invoiceid` loaded by `Facture::fetch($rowid)` without an entity filter (`facture.class.php:2339-2342`). |
| `sink:c29c84995c3f8ec1:idor` | `IDOR` | `0.85` | `dolibarr/htdocs/takepos/invoice.php:1176-1201` | `Facture::updateline()` only checks `isLineOfObject($rowid)` on the attacker-chosen invoice, allowing cross-entity draft invoice line tampering (requires `takepos->editlines`). |
| `sink:1c4b780955922973:sqli` | `SQLi` | `0.93` | `dolibarr/htdocs/takepos/invoice.php:1101` | **Suppressed as `false_positive`**: `$placeid` is explicitly cast to `(int)` before SQL concatenation. |

---

## 4. Offline Host Posture (Static Analysis, `configured`)

Captured in [`sources/host/host-posture.json`](../examples/dolibarr-benchmark/sources/host/host-posture.json) and graded strictly as `epistemic_grade=configured` / `verification_level=static_analysis`:

- `php8.5-fpm` systemd hardening disabled: `no_new_privileges=false`, `private_tmp=false`, `protect_system=no`, `protect_home=false`.
- PHP hardening gaps: `disable_functions` empty, `open_basedir` empty.
- Config file `/opt/dolibarr/htdocs/conf/conf.php` is both readable and writable by `www-data`.
- `sudo_granted=false`, `suid_custom=[]`, `edr_mode=none` (defense-in-depth detection gap noted).

---

## 5. Platform Gaps Discovered & Fixed

Every platform defect exposed by this benchmark was fixed and merged in PR #119:
- **SSE streaming + 180s timeout** in `agentcore/llm.py` (resolved step-31 read timeout; enabled 79-step completion with `Batch Errors: 0`).
- **400K single-turn context / 70% compaction** in `agentcore/harness.py` and adaptive single-session `CodeAuditAgent` (`batch_size=None`).
- **SARIF `(uri, rule_id)` clustering** & `route_hint` extraction in `collectors/code.py` (`53.0%` chain noise reduction).
- **First-party CVE reachability & entry-point derivation** in `deduction/cve_verifier.py` and `sandbox/probe_profile.py`.
- **Offline host-posture analyzer** (`collectors/host_posture.py`), **multi-role CSRF-aware auth matrix runner** (`sandbox/auth_matrix.py`), and **`recon` (`Config Recon`) pipeline stage** in `workspace/runs.py`.

---

## 6. Single-Agent Live Exercise & Hardening (2026-12-24, PR #123–#127)

Sanitized dataset: [`results/single-agent-20261224.json`](../examples/dolibarr-benchmark/results/single-agent-20261224.json)

After migrating Stage 3/4 deduction to the single-agent `WallbreakerAgentEngine` and stdio MCP async probe tools (PR #123–#125), we ran four live exercises against the same unmodified Dolibarr 24.0.4 3-node environment (`127` nodes, `68` base synced edges, `52` exported chains in `chains.json`: `6` signal / `46` `:no-route`, `5` `sandbox_confirmed` mitigated chains, top choke point `proxy:caddy:/admin` with `leverage_score=2.6667`):

| Label | Mode | Aligned Edges (Unaligned) | Wallbreaker Agent Telemetry | Progress Events | Outcome |
| --- | --- | --- | --- | ---: | --- |
| `deterministic-baseline` | No LLM | `1` (`10`) | — | 10 | `completed` (`9.7s`, 12 receipts) |
| `agent-recon-pre-fix` | `--use-llm --recon-config` (pre-PR #127) | `1` (`10`) | Silent drop (`tool-call budget exceeded: 25 > 24`) | 13 | Exposed tight `12/24` cap & missing heartbeat |
| `agent-fast-align-partial-fix` | `--use-llm --fast-align` (`12/24` cap) | `14` (`0`) | 12 steps / 24 calls / `119,857` tokens (`106.8s`) | 13 | `truncated_budget` (telemetry preserved) |
| `agent-recon-uncapped-budget` | `--use-llm --recon-config` (`200/400` cap) | `8` (`5`) | 26 steps / 48 calls / `742,405` tokens (`304.8s`) | 200 | `error` (step 26 transient DNS `Errno -3`) |

Key behaviors observed during `agent-recon-uncapped-budget`:
- `ConfigReconAgent` ran `2,188.3s` (`36m28s`), emitted live step heartbeats (`200` events in `progress.json`), and added `8` cross-layer edges (`unaligned: 10 -> 5`).
- `WallbreakerAgentEngine` concurrently submitted `3` async probes (`submit_sandbox_probe`), polled completion (`poll_sandbox_probes`), and replayed `corridor:cj-dolibarr-mariadb:1:chain` (`gate-p3-waf`, `HTTP 200`, `waf_blocked=false`, `5` evidences) before hitting a transient DNS lookup failure at step 26; `termination_reason="error"` and full telemetry were preserved, and deterministic `verify` still completed with `5` `mitigated` chains and `14` HTTP receipts.

### 6.1 Post-Fix MCP Checks (PR #127, `205709b`)

- **Pipeline → async probe chain cache**: `wallfacer_run_pipeline` → `wallfacer_submit_sandbox_probe` → `wallfacer_poll_sandbox_probes` → `wallfacer_cancel_chain_probes` passed (`CVE-2026-142691`: `blocked`; `cj-dolibarr-mariadb:1:chain`: `inconclusive`).
- **Flat `auth_profiles` + CSRF preflight**: `wallfacer_check_readiness(test_auth_profiles=true)` returned `ready: true` with `admin`, `sales`, and `viewer` all `ok: true` and `has_cookies: true` on the unmodified workspace manifest.

### 6.2 Fixes Shipped in PR #127 & Remaining P2 Observations

Fixed in PR #127 (`205709b`):
- Default `AgentBudget` raised to `max_steps=200`, `max_tool_calls=400` (`max_tokens=None`, `max_wall_clock_seconds=None`), keeping `raise_on_budget=False` in `WallbreakerAgentEngine` so partial telemetry is preserved.
- Step-level `on_progress` heartbeats wired for `audit`, `recon`, and `deduce`.
- MCP `wallfacer_run_pipeline` caches deduced `SecurityGraph` with disk-snapshot invalidation so async probe tools see all deduced chains.
- `OpenAICompatibleClient` transient retry raised to `max_retries=6` with `30s` backoff cap (including `Retry-After`).
- Zero-breaking flat `auth_profiles` normalization and generic HTML hidden CSRF preflight extraction in `sandbox/auth_session.py`.

Open P2 observations (tracked for follow-up):
- **[Resolved in PR #139]** `summary.json` reports `100` chains (`needs_sandbox_check: 95`, `mitigated: 5`) while `chains.json` exports `52` chains (`6` signal / `46` `:no-route`); reproduced across both deterministic and LLM runs. Now exact match (`325 == 325`) in Round 12e.
- `ConfigReconAgent` keeps `raise_on_budget=True` for batch isolation, so a failing batch's partial `AgentRunResult` is not persisted to `audit_log.json`.
- Three `Caddyfile` edge anchor hashes drifted and auto-reverted from `confirmed` to `unreviewed` during MCP review-queue reload.

---

## 7. Round 11–12e Live Iteration, Checkpoint Resume & Full Completion (2026-12-25, PR #135–#143)

Sanitized series appended to [`results/single-agent-20261224.json`](../examples/dolibarr-benchmark/results/single-agent-20261224.json) (`round11_12_series`; frozen `regression-summary.json` remains immutable).

Against the unmodified Dolibarr 24.0.4 3-node baseline (`127` nodes, `69` edges, `1` aligned edge, `52` exported chains, `12` receipts, `0` stateful findings), we executed a full live discovery run with MiniMax primary + backup failover and iterated through five CI-verified PRs (#139–#143), resuming directly from the checkpointed `recon` + `audit` stages (saving `37m16s` per resume):

| Run Label | Commit | Nodes / Edges | Chains (`summary == chains`) | Stage 3 `WallbreakerAgentEngine` | Receipts | Outcome |
| --- | --- | --- | --- | --- | ---: | --- |
| `deterministic-baseline` | — | `127` / `69` | `52` (`47` / `5` exported; old `summary`: `100`) | — | 12 | `completed` (`9.7s`) |
| `round12-full-recon-audit-checkpoint` | `69b01af` | `177` / `210` | `7,098` (pre-PR #140 explosion) | Aborted step 7 (`'mitigated'` invalid enum; `556.8K` Step-1 tokens) | 155 | Checkpointed `recon` (`20m23s`) + `audit` (`16m53s`), `0` compactions |
| `round12b-resume-pr139-pr140` | `be42519` | `177` / `210` | `323 == 323` (`185` mitigated / `138` check) | Step 4 guardrail error (telemetry dropped); Step-1 prompt `28.2K` | 117 | `recon` `1.3s` / `audit` `0.8s` resume; `verify` `17.8s` |
| `round12c-resume-pr141` | `f8d71b3` | `178` / `210` | `323 == 323` | `11` steps / `19` calls / `363.7K` tokens (`67.4s`, preserved) | 116 | Exposed WAF layer-change raw `AgentGuardrailError` |
| `round12d-resume-pr142` | `64d3276` | `179` / `210` | `324 == 324` (`187` / `137`) | `15` steps / `35` calls / `560.9K` tokens (`117.0s`, preserved) | 117 | Exposed `probe_executed=false` WAF verdict deadlock |
| `round12e-resume-pr143-completed` | `d1bdc2f` | **`180` / `211`** | **`325 == 325`** (`185` / `140`) | **`20` steps / `46` calls / `760.8K` tokens (`121.1s`)** | **133** | **`completed`** (clean `final_answer`, zero deadlocks) |

### 7.1 LLM Incremental Discovery vs. Deterministic Baseline (`round12e`)

- **Cross-layer topology (`ConfigReconAgent`, `3/3` batches, `0` compactions)**: added **`111` cross-layer edges** (`121` `llm_inferred` + `8` `agent_anchored` edges total in graph, vs. `1` deterministic aligned edge) and `16` `request_code_audit` handoffs.
- **White-box code audit (`CodeAuditAgent`, `3/3` batches, `0` compactions)**: discovered **`12` new `CODE_SINK` entries** beyond Semgrep (`UNAUTHENTICATED_FILE_WRITE`, `IP_ALLOWLIST_BYPASS` on `dav/fileserver.php`, `CODE_EXEC` in `install/step1.php:write_conf_file()`, `AUTH_BYPASS` on `test_buttons.php`, `CORS_MISCONFIGURATION` on `/api/index.php`, `INSTALLER_EXPOSURE` on `install/inc.php`, plus 6 guard verification notes).
- **Autonomous stateful multi-role verification (`WallbreakerAgentEngine`)**: persisted **`6` receipt-backed stateful/runtime nodes** (**`3` `agent_anchored` / `confirmed`** after PR #140), anchored `/admin/tools/ui/components/test_buttons.php` exposure directly to `Caddyfile:12-17`, and classified 18+ routes via real HTTP body markers (disabled modules, `MissingOrBadSecureKey`, input filter `403`, `install.lock` mitigation page) without falsely claiming `sandbox_confirmed`.

### 7.2 Live Defects Fixed in PR #139–#143

- **PR #139 (`69b01af`)**: Pruned superseded duplicate leaf/corridor chains from `GraphStore` (`summary.json == chains.json`).
- **PR #140 (`be42519`)**: Added `enum` constraints to `record_gate_verdict`; set `AGENT_ANCHORED` / `CONFIRMED` provenance on `record_code_finding`, `record_stateful_finding`, and `anchor_runtime_observation` (and `review_status` on `review_ast_finding`); clarified `record_code_finding` against recording clean guards; switched `find_backward_paths()` in both `SecurityGraph` and `Neo4jGraphStore` to shortest-first bounded BFS (`max_paths=64`, excluding `HAS_BASELINE`/context hops while retaining `PROTECTED_BY`) cutting Dolibarr from **`7,098 -> 323` chains (95.4% reduction)**; bounded Stage 3 prompt to top 40 prioritized chains (`556.8K -> 28.2K` tokens); added `[batch-N]` prefixes and raised timeline retention `200 -> 1000`.
- **PR #141 (`f8d71b3`)**: Converted gate-proof rejections in `RecordGateVerdictTool` to recoverable `ToolInputError`, preserved `AgentHarness` telemetry on guardrail errors (`raise_on_budget=False`), and added `KillChainStage` enum to `submit_sandbox_probe`.
- **PR #142 (`64d3276`)**: Converted the remaining 3 validation raises in `graph_tools.py` to recoverable `ToolInputError`.
- **PR #143 (`d1bdc2f`)**: Exposed `probe_executed` + escape-hatch note in `ReplayInSandboxTool`, updated `RecordGateVerdictTool` hints, and added the rule to `_WALLBREAKER_STAGE3_SYSTEM_PROMPT`.

---

## 8. Round 13a–13b N6 Least-Resistance Greedy Exercise & Hardening (2026-12-25)

Sanitized series appended to [`results/single-agent-20261224.json`](../examples/dolibarr-benchmark/results/single-agent-20261224.json) (`round13_n6_series`).

After landing PR #145 (resume snapshot isolation, bounded BFS, review ledger) and PR #146 (**N6** least-resistance greedy frontier `deduction/frontier.py`, `get_priority_frontier`, `sandbox_diff_request`, `extract_fields`), we ran two live-fire drills against the unmodified Dolibarr 24.0.4 3-node range resuming from the Round 12 `recon` + `audit` checkpoints:

| Run Label | Code State | Chains (`mitigated` / `exploitable` / `check`) | `sandbox_confirmed` Chains | Stage 3 Steps / Calls / Tokens | Receipts | Key Outcome |
| --- | --- | --- | ---: | --- | ---: | --- |
| `round12e-resume-pr143-completed` | Pre-N6 (`d1bdc2f`) | `325` (`185` / `0` / `140`) | — | `20` / `46` / `760.8K` (`2m01s`) | 133 | Baseline single-agent completion |
| `round13a-n6-raw-resume` | N6 raw (`f808115`) | `323` (`192` / `0` / `131`) | `137` | `75` / `173` / `8.23M` (`27m31s`) | 140 | Exercised N6 frontier (`4`), diff (`3`), cancel (`7`); exposed 7 live defects |
| `round13b-n6-post-fix-resume` | N6 + Round 13 fixes | **`323` (`231` / `15` / `77`)** | **`166`** | **`159` / `355` / `27.98M` (`30m25s`)** | **182** | **Discovered & live-proved `/install/step1.php` `install.lock` bypass**; clean L1–L3 compaction at Step 133 (`320.6K -> 159.2K`) |

### 8.1 Breakthrough LLM Incremental Discovery (`round13b`)

- **Unauthenticated live installer bypass escaping `install.lock` (`/install/step1.php`)** — missed by Semgrep, Trivy, static probes, and all prior benchmark rounds (Rounds 1–13a):
  - **Root cause chain**: `htdocs/install/step1.php:31` defines `DONOTLOADCONF`, so `htdocs/install/inc.php:204` skips loading `conf.php`, leaving `DOL_DATA_ROOT` null; `inc.php:323-328` then falls back to the relative path `'../../documents/install.lock'` (which does not exist because the actual lock resides at `/var/lib/dolibarr/documents/install.lock`), keeping `$islocked = false`.
  - **Live proof**: Anonymous `GET /install/step1.php` via the edge proxy returns `HTTP 200` (`2,549B`, rendering the live Dolibarr installer configuration page, `length_spread=0` across `anonymous`/`admin`/`sales`/`viewer`), while all 6 sibling installer endpoints (`index.php`, `check.php`, `step2.php`, `repair.php`, `phpinfo.php`, `inc.php`) return the 453-byte `install.lock` guard.
  - **Cross-layer crown-jewel impact**: Fused with offline host posture (`htdocs/conf/conf.php` writable by `www-data`), `is_writable($conffile)` (`step1.php:219-223`) passes, unlocking `write_conf_file()` (`step1.php:571,892-949`) for unauthenticated configuration overwrite.
- **Confirmed perimeter/auth findings & differential proofs**:
  - `/admin/tools/ui/components/test_buttons.php` (`AUTH_BYPASS`, `NOLOGIN`): all 4 roles identical `8,739B` (`length_spread=0`), flipping `15` `/admin/*` chains to `status=exploitable` (`verification_level=sandbox_confirmed`).
  - `/api/index.php` (`CORS_MISCONFIGURATION`): wildcard `ACAO: *` + `Authorization, DOLAPIKEY` verified with hostile `Origin`.
  - Multi-role differential matrix accurately separated protected enterprise HTML routes despite HTTP 200 status codes: `/commande/card.php` (`anonymous=7,832B` vs `admin=24,647B`, `length_spread=16,815`, `body_diverged=true`) and `/takepos/invoice.php` (`anonymous=7,834B` vs auth `4,787B`, `length_spread=3,047`).
  - Static cross-layer note (Round 13a): `Caddyfile:14` forwards raw client `X-Forwarded-For`, trusted by `functions.lib.php:5247` (`getUserRemoteIP(0)`) for IP allowlists and brute-force counters.

### 8.2 Live Defects Fixed Between Round 13a and Round 13b (Plus Post-13b Polish)

- **HTTP session budget**: Raised `DEFAULT_SESSION_MAX_STEPS` in `sandbox/http_session.py` from `24` to `200` (eliminating 6 lockout errors + 3 futile resets; Round 13b executed 48 `sandbox_http_request` + 5 `sandbox_diff_request` calls with 0 budget errors).
- **True response length & body-hash differential**: Recorded full redacted `response_length` and `body_sha256` on `SessionStepRecord` and surfaced true `length_spread`, `body_diverged`, `first_diff_offset`, and `diff_excerpts` in `SandboxDiffRequestTool` (resolving false `4096 == 4096` / `length_spread=0` on >4KB HTML responses).
- **`body_regex` `"pattern"` alias**: Accepted `"pattern"` alongside canonical `"value"` in `sandbox/probe_profile.py` (`_validate_sink_spec` and `evaluate_sink`), resolving the `invalid sink predicate` failure on Dolibarr probes and enabling `15` `sandbox_confirmed` `exploitable` chains.
- **Tool schema & prompt efficiency**: Added explicit `evidences.items` schema (including `receipt:` verbatim `quote="..."` guidance) + summary aliases in `RecordGateVerdictTool`, optional `provenance` / `node_id_prefix` filters in `QueryGraphTool`, live-stage hints in `SubmitSandboxProbeTool`, terminal-job delivery deduplication (`include_delivered=false`) in `PollSandboxProbesTool`, and `code_quotes` omission guidance when `read_code_context` is active in `RecordStatefulFindingTool` / `AnchorRuntimeObservationTool` (malformed JSON errors `3 -> 0`).
- **Foothold-unlock contract alignment**: Persisted `endpoint_node_id` on anchored stateful nodes in `session_tools.py` and checked both `verified_by_stateful_session` and incoming `CALLS`/`OBSERVED_AS` edges in `deduction/frontier.py`.
- **Live backup-model failover verification**: Verified live `glm-5.3-flash-backup` native OpenAI tool calling (`5.26s`), hard-quota HTTP 429 fail-fast (`primary_hits=1`, zero retry backoff, failover in `2.88s`), and cooldown sticky routing (`primary_hits=1`, `1.63s`).

---

## 9. `v0.14.0` Clean Cold-Start Live-Fire Verification & Fixes (2026-12-30)

> Baseline: `main` @ `2498b85` (`v0.14.0`, incl. N7 open standards, N8 tool distillation, `deduce_subgraph`, `WIND_DOWN` write-only guard) | Target: unmodified **Dolibarr 24.0.4** 3-node range (`node-edge-proxy` + `node-workload` + `cj-dolibarr-mariadb`, `auth_profiles` `3/3 ok`) | Mode: clean cold-start (no prior `graph_snapshot.json`), model `MiniMax-M3.1-Flash`

### 9.1 Run Summary & Prior Baseline Comparison

| Run | Mode / Flags | Nodes / Edges (Aligned / Unaligned) | Chains (`mitigated / exploitable / check`) | `sandbox_confirmed` (Receipts) | Tokens (Prompt / Cache Hit) | Wall-Clock | Outcome |
| --- | --- | --- | --- | ---: | --- | ---: | --- |
| Deterministic (`20261230T155416Z-c3180f`) | `--verify --include-crown-jewels --include-cves` | `108 / 60` (`1 / 1`) | `50` (`4 / 0 / 46`) | `4` (`8`) | `0` | `13s` | `completed` (`exit 0`) |
| **Live-LLM (`20261230T155451Z-d17918`)** | `--recon-config --audit-code --verify --use-llm --include-crown-jewels --include-cves` | **`143 / 130` (`57 / 0`)** | **`59` (`5 / 2 / 52`)** | **`2` (`17`)** | **`19,138,764`** (`18.68M` / **`94.2%`**) | **`60m14s`** (`3,614s`) | `error`\* (`exit 0`, empty `stderr`) |
| No-op Incremental (`20261230T165529Z-3d7e19`, pre-fix) | `--incremental --base-run 20261230T155451Z-d17918` | `139 / 110` (`7 / 13`) | `77` (`8 / 7 / 62`) | `6` | `0` | `14s` | Exposed **BUG-1** (`is_empty=False`, `pruned_nodes=4`, `revived_chains=15`) |
| Rebuilt Manifest Diff (post-BUG-1 fix) | `build_asset_manifest` + `diff_manifests` on saved snapshots | — | — | — | `0` | — | **`is_empty=True`** (`rules`: `['waf-43-backend-nginx']` == `['waf-43-backend-nginx']`) |

*\*`5/6` batches reached `fsm_converged`; `code-audit:batch-1` hit `termination_reason="error"` at step `64` due to **BUG-2** below.*

### 9.2 Per-Batch Telemetry & Cache Efficiency

| Batch | Termination | Steps / Calls | Total Tokens | Cache Hit % | Elapsed |
| --- | --- | ---: | ---: | ---: | ---: |
| `config-recon:batch-1` | `fsm_converged` | `19 / 46` | `370,956` | `83.2%` | `211s` |
| `config-recon:batch-2` | `fsm_converged` | `78 / 163` | `5,042,454` | **`97.7%`** | `675s` |
| `code-audit:batch-1` | `error` (**BUG-2**) | `64 / 180` | `7,427,151` | `94.0%` | `1,658s` |
| `code-audit:batch-2` | `fsm_converged` | `31 / 62` | `1,676,629` | `88.8%` | `544s` |
| `code-audit:batch-3` | `fsm_converged` | `35 / 65` | `1,548,654` | `91.5%` | `478s` |
| `wallbreaker:stage3` | `fsm_converged` | `52 / 100` | `3,072,920` | `94.5%` | `785s` |

### 9.3 Standard Exports & LLM Incremental Discoveries

- **SARIF 2.1.0 (`wallfacer export --format sarif`)**:
  - Deterministic: `50` results (`4` `codeFlows`).
  - Live-LLM: `59` results (`7` `codeFlows`: `7` `runtime_proven`, `52` `hardening_hypothesis`), `version: "2.1.0"`.
- **OpenVEX (`wallfacer export --format openvex`)**:
  - Deterministic: `46` `under_investigation`, `4` `not_affected` (`inline_mitigations_already_exist` on all 4 real Dolibarr CVEs).
  - Live-LLM: `52` `under_investigation`, `5` `not_affected` (`inline_mitigations_already_exist`), `2` `affected` (see **BUG-3** below).
- **LLM incremental discoveries (beyond 4 Trivy CVEs & Semgrep baseline)**:
  - `60` agent-anchored/inferred cross-layer edges (`0` unaligned nodes vs `1` deterministic).
  - `code_confirmed`: `Sabre\DAV\FS\Directory::getChild()` path traversal (`Directory.php:74`), `Sabre\DAV\Server` root collection IDOR (`fileserver.php:198`).
  - `hardening_hypothesis`: `install/phpinfo.php:26` unauthenticated `phpinfo()`, `public/members/public_list.php:203` unescaped DB output XSS, `admin/tools/ui/components/test_buttons.php:27` config-flag-only auth gate.
  - `refuted`: `fileserver.php:246` `Auth\Plugin` claim and `api/index.php:66` `DOLENTITY` claim.
  - Live runtime proofs (`17` receipts): confirmed WebDAV module disabled (rendering `CVE-2026-142691`/`156009` and `fileserver.php:198` unreachable) and backend Nginx missing `fastcgi_split_path_info` shadowing `/api/index.php/<object>`.

### 9.4 Defects Discovered & Fixed

1. **BUG-1 — Non-collector rule nodes drifted `AssetManifest.rules` (`src/wallfacer/workspace/manifest.py`)**: `ConfigReconAgent`-created `edr:*`, `iam:*`, and `waf-*` nodes leaked into `rules` (`base=5` vs `inc=1`), causing no-op `--incremental` runs to report `pruned_nodes=4` / `is_empty=False`. Fixed by excluding `provenance != COLLECTOR` nodes unless collector-origin metadata (`collected_at`, `collection_mode`, or `detector="deterministic-collector"`) is present, preserving enriched collector nodes like `waf-43-backend-nginx`.
2. **BUG-2 — Parallel malformed `review_ast_finding` burst aborted `code-audit:batch-1` (`src/wallfacer/agentcore/harness.py`, `src/wallfacer/service/actions/graph_write_actions.py`)**: At step `64`, 7 parallel `review_ast_finding` calls with `start_line=None` tripped the per-call `consecutive_tool_errors` limit (`8`), ending a `7.43M`-token batch with `termination_reason="error"`. Fixed by counting `consecutive_tool_errors` per LLM step (resetting on any success) and falling back to `sink_node.attributes["line"]` when `start_line` is `None`.
3. **BUG-3 — Negative/unreachable runtime findings defaulted to `exploitable` / OpenVEX `affected` (`src/wallfacer/guardrails/finding_confidence.py`, `src/wallfacer/service/actions/session_finding_actions.py`, `src/wallfacer/agentcore/session_tools.py`)**: Both `obs:stateful:rcpt-8555e258b3f4d413` and `obs:stateful:rcpt-e8a0b9015bb19d3f` stated routes/modules were disabled or unreachable at runtime, yet defaulted to `verdict="confirmed"`. Extended `is_refuted_text()` for unambiguous runtime-mitigated/unreachable wording and suffixes (with negative controls so `"auth disabled"` / `"WAF disabled"` stay confirmed), passed `summary` from `action_record_stateful_finding`, and clarified the `verdict` schema description.
4. **BUG-4 — `home/<user>/...` path prefix leak on single-repo `local_repo` workspaces (`src/wallfacer/workspace/manager.py`, `src/wallfacer/guardrails/finding_confidence.py`)**: When `repo_paths: []`, sibling `ControlLayer.CODE` directory sources were not passed as `repo_paths` to `semgrep`/`sarif` collectors. Fixed `_resolve_source_config()` and added `/sources/code/` stripping in `normalize_finding_path()`. Re-verified live `sync_sources` on Dolibarr: **`0` `home/` paths** (`dolibarr/htdocs/...`).
