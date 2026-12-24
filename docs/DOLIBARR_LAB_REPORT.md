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
