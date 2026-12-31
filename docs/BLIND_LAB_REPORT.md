# Blind-Test Range Report: Java Teedy (`sismics/docs v1.12`) & PHP Kanboard (`v1.2.60`)

> Verification window: 2026-12-25 to 2026-12-28 | Baselines: `main` @ `3ef6137` (`v0.9.0`, pre-fix) -> `62c8fd8` (PR #153) -> `efdb572` (PR #154) -> single-track closure (`20261226T150835Z-4ef1d2`) -> `refactor/shared-domain-and-guardrails-core` @ `81e4318` (PR #203)  
> Targets: unmodified upstream [`sismics/docs`](https://github.com/sismics/docs) `v1.12` (Java JAX-RS / Jersey + Jetty 12 + H2, **not Spring MVC**) and [`kanboard/kanboard`](https://github.com/kanboard/kanboard) `v1.2.60` (PHP 8.5.4-FPM + Nginx + MariaDB)  
> Protocol: **pure blind test** — zero preset `probes/*.probes.json`, zero hardcoded JAX-RS or PHP route parsers, credentials held strictly in local `.env.local` (`chmod 0600`) via `${ENV_VAR}` placeholders.  
> Operational security note: host aliases, local home paths, and credentials are anonymized with placeholders (`<range-host>`, `<workspace>`). No secret or live target snapshot is committed.

---

## 1. Objective

After shipping `v0.9.0`, we ran a strict **blind test** on two completely unseen, unmodified enterprise web applications across Java and PHP to answer one honest question:

> *When traditional SAST/SCA returns almost no signal and there is no custom framework parser or preset probe profile, does Cyber Wallfacer still uncover real, independently reproducible security findings — and what breaks or misleads the operator along the way?*

| Target | Stack | Defense Layers | SAST (Semgrep) | SCA (Trivy, offline DB) | Auth Profiles (`check_readiness`) |
| --- | --- | --- | --- | --- | --- |
| **Java Teedy `v1.12`** | JAX-RS / Jersey + Jetty 12 + H2 (Docker) | `code`, `waf` (ModSecurity CRS v4), `host`, `cloud` (`edr` disabled) | **4** findings (3 `ProcessBuilder`, 1 bcrypt constant) | **217** CVEs (`41` CRITICAL) | `admin` / `alice` / `bob` (**3/3 OK**) |
| **PHP Kanboard `v1.2.60`** | PHP 8.5.4-FPM + Nginx + MariaDB (`<range-host>` via SSH tunnel) | `code`, `waf` (CRS v4 + Nginx vhost), `host`, `cloud` (`edr` disabled) | **1** finding (`curl-ssl-verifypeer-off`) | **0** lockfile CVEs | `admin` / `manager` / `user1` with CSRF (**3/3 OK**) |

---

## 2. Deterministic Baseline vs. Pre-Fix vs. Post-Fix N6 Results

### 2.1 Java Teedy (`sismics/docs v1.12`, JAX-RS)

| Run | Code State | Outcome | Chains (`mitigated / exploitable / check`) | `noise_reduction` | `confirmed_chains` | `Agent-Anchored` Findings | Tokens / Elapsed |
| --- | --- | --- | --- | ---: | ---: | --- | --- |
| Deterministic baseline | `v0.9.0` (`3ef6137`) | Completed (`0` LLM) | `65` (`41 / 21 / 3`) | **`0.9538` (inverted)** | **`21` (static CVEs)** | `0` | `0` / ~25 s |
| Pre-fix cold-start (`20261225T153619Z-7bf1f1`) | `v0.9.0` (`3ef6137`) | **Crashed (`exit 1`)** in `verify` (`InvalidURL`) | `66` (lost `summary.json` / `audit_log.json`) | — | — | `0` new API sinks; 2/3 Semgrep FPs refuted | ~3M+ / `10m12s` |
| Deterministic post-fix | PR #153 (`62c8fd8`) | Completed (`0` LLM) | `65` (`41 / 0 / 24`) | **`0.0462`** (`signal=0.9538`) | **`0`** | `0` | `0` / ~25 s |
| Recon runaway aborted (`20261226T020617Z-f31d12`) | PR #153 (`62c8fd8`) | Aborted in `recon` (`batch-1` hit Step `164` / `12.4M` tok) | Checkpointed `batch-2` & `batch-3` | — | — | Blocked `wallfacer.yaml` node (`1` rejection); uncovered `web.xml` `TokenBasedSecurityFilter` | ~20M / `23m` |
| Post-fix resumed (`20261226T023033Z-336416`) | PR #153 + PR #154 | Completed (`exit 0`, all 10 artifacts saved) | `185` (`134 / 9 / 42`) | `0.0216` (`4/185` noise) | `0` (`9` static candidates) | `5 confirmed`, `0 refuted` | `17.70M` / `29m19s` |
| **Incremental live run (persisted graph, `20261226T150835Z-4ef1d2`)** | Single-track closure | Completed (`exit 0`, `completed`, all 10 artifacts saved) | `164` (`41 / 58 / 65`) | `0.0366` (`6/164` noise) | `6` `SANDBOX_CONFIRMED` (`52` static candidates) | `6 confirmed`, `3 refuted/corrected`; `Anchoring Rate: 100.0%` | `3.66M` / `10m19s` |
| Deterministic + live-verify (`20261228T150738Z-5df770`, non-CVE) | PR #203 (`81e4318`) | Completed (`exit 0`, `0` LLM, 7 artifacts) | `13` (`0 / 4 / 9`) | `0.6923` (`9/13` noise) | `4` `SANDBOX_CONFIRMED` | `3 confirmed`, `5 refuted/corrected`; `Anchoring Rate: 100.0%` | `0` / `3.0 s` |
| **Live-LLM regression (`20261228T151147Z-8972fa`, full flags)** | **PR #203 (`81e4318`)** | **Completed (`exit 0`, `completed`, 10 artifacts + `15` receipts, empty stderr)** | **`507` (`221 / 132 / 154`)** | **`0.0296`** (`15/507` noise) | **`132` `SANDBOX_CONFIRMED`** (`316` source-to-sink) | **`13 confirmed`, `5 refuted/corrected`**; `Anchoring Rate: 100.0%` | **`35.68M`** / `45m51s` |

### 2.2 PHP Kanboard (`v1.2.60`)

| Run | Code State | Outcome | Chains (`mitigated / exploitable / check`) | `report.md` First Screen | HTTP Receipts | Tokens / Elapsed |
| --- | --- | --- | --- | --- | ---: | --- |
| Deterministic baseline | `v0.9.0` (`3ef6137`) | Completed (`0` LLM) | `1` (`0 / 0 / 1`, `:no-route`) | `1` `unknown` chain, `0` choke points | `0` | `0` / ~5 s |
| Pre-fix cold-start (`20261225T153619Z-c85b16`) | `v0.9.0` (`3ef6137`) | Completed (`truncated_budget`, `200` steps) | `7` (`2 / 2 / 3`) | Buried all findings (`Sandbox-Confirmed: 0/7`) | **`116`** | `17.10M` / `22m28s` |
| Re-rendered `report.md` | PR #153 (`62c8fd8`) | Re-rendered saved graph | — | **Surfaces `7 confirmed, 3 refuted/corrected` at top** | `116` | `0` |
| **Incremental live run (persisted graph, `20261226T150835Z-c0a591`)** | **This PR** | **Completed (`exit 0`, `completed`, all 10 artifacts saved)** | **`29` (`9 / 11 / 9`)** | **`Confirmed Chains: 6`, `Anchoring Rate: 100.0%`, Top Choke Points `#1 GET /plugins/foo.php` + `#3 kanboard.conf`** | `6` new (plus persisted receipts) | **`3.84M`** / `8m42s` |

---

## 3. Independently Verified LLM Incremental Discoveries

Separating deterministic baseline inputs (`4` Semgrep + `217` Trivy on Teedy; `1` Semgrep + `0` Trivy on Kanboard) from **LLM incremental discoveries**:

### 3.1 Java Teedy (`sismics/docs v1.12`)
- **Unauthenticated default-password oracle (`GET /api/user`)**: `UserResource.java:585-586` exposes `is_default_password` without authentication (live WAF receipt `rcpt-0080c1bff69619c2` -> `HTTP 200`; independently re-verified returning `{"anonymous":true,"is_default_password":false}`).
- **Session & proxy hardening findings (source-anchored)**:
  - `UserResource.java:349`: `auth_token_cookie_secure_false` (auth token cookie lacks `Secure` flag).
  - `UserResource.java:336`: `long_lived_token_no_revocation_on_password_change`.
  - `UserResource.java:330`: `x_forwarded_for_trusted_without_allowlist`.
- **Cross-layer auth middleware discovery**: `ConfigReconAgent` located `TokenBasedSecurityFilter` in `WEB-INF/web.xml:40` despite having no JAX-RS/Spring parser, enabling Choke-Point ranking of `iam-role-teedy-admin` (`iam_least_privilege`, cutting `68.1%` of active chains).
- **Semgrep triage precision**: refuted the fixed-argv `ProcessBuilder(List)` command-injection false positives (`VideoFormatHandler.java:36/54` and `FileUtil.java:73` `tesseract -l <lang>`), and cross-referenced the bootstrap default bcrypt constant (`Constants.java:21`) with the live unauthenticated `is_default_password` oracle (`UserResource.java:585-586`) as a confirmed default-credential risk.

### 3.2 PHP Kanboard (`v1.2.60`)
- **Nginx regex-location precedence bypass**: compared the active vhost against upstream `docker/etc/nginx/nginx.conf` and proved `location ~ \.php$` placed before `location ~ ^/data/ { deny all; }` lets `/data/*.php` hit FastCGI (`GET /data/foo.php` -> `404` PHP-FPM vs `GET /data/foo.txt` -> `403` Nginx deny).
- **Unauthenticated manifest & internal PHP execution**: independently verified `GET /vendor/composer/installed.json` -> **`200 33,706B`**, `GET /app/functions.php` -> **`200 0B`**, `GET /app/check_setup.php` -> **`500 0B`**.
- **Plugin installer SSRF (`app/Core/Plugin/Installer.php:99`)**: flagged unvalidated `HttpClient::get($archiveUrl)` while verifying default-disabled gating.
- **Multi-role RBAC refutation & self-correction**: 3-role matrix (`admin` / `manager` / `user1`) confirmed vertical/horizontal authorization holds in app code, and the agent superseded its own earlier `/jsonrpc.php` CRS claim.

---

## 4. Defects Discovered and Fixed

| # | Defect Exposed by Blind Test | Fix Delivered | Where |
| --- | --- | --- | --- |
| 1 | `noise_reduction` computed `signal / total` (Teedy reported `95.38%` noise reduction when only `3/65 = 4.6%` were noise) | Compute true `noise / total` and expose `signal_ratio` separately | PR #153 (`decision_report.py`, `render.py`) |
| 2 | Static Maven/npm CVEs (`lodash`, `minimist`, unused `log4j 1.2.17 SocketServer`) appeared in `confirmed_chains` and `exploitable` | Keep static regex CVE `gate-cve-precondition` at `UNKNOWN`; exclude `STATIC_ANALYSIS` chains from `confirmed_chains` (`static_analysis_candidates`) | PR #153 (`cve_verifier.py`, `decision_report.py`, `test_cve_reachability.py`) |
| 3 | `report.md` hid all `agent_anchored` / `sink:stateful:*` discoveries (`Sandbox-Confirmed: 0/7` on Kanboard) | Pass `nodes` into `save_run_audit()` / `_render_report()` and render `## Agent-Anchored & Stateful Findings` table on the first screen | PR #153 (`runs.py`, `run.py`, `render.py`) |
| 4 | Refuted / corrected stateful notes were stored as `ReviewStatus.CONFIRMED` `code_sink` nodes | Add `verdict` (`confirmed` / `refuted`) to `RecordStatefulFindingTool` and auto-classify leading `Refuted:` / `Corrected:` titles | PR #153 (`session_tools.py`) |
| 5 | Unhandled `http.client.InvalidURL` on Semgrep rule names with spaces crashed `verify` and lost `summary.json` | Catch `http.client.HTTPException` in `perform_request()` and reject whitespace/control chars in `_validate_entry_path()` | PR #153 (`live_transport.py`, `probe_profile.py`) |
| 6 | Agents read their own `runs/.../exploration.jsonl` (`918K` tok) and cited `wallfacer.yaml` as an `edr_policy` node | Add `"runs"` to `_SKIP_DIRS`; reject `wallfacer.yaml`/`wallfacer.yml`/`.env*`/top-level `runs/` in `RecordConfigFindingTool` | PR #153 (`confinement.py`, `config_tools.py`) |
| 7 | `ListWorkspaceFilesTool` measured `max_depth` from workspace root instead of `subdir` (returned `count: 0, total_matching_files: 21`) | Measure `max_depth` relative to the requested `subdir` | PR #153 (`code_tools.py`) |
| 8 | `RecordAlignmentEdgeTool` lacked the `is_workspace_control_file()` check present in `RecordConfigFindingTool` | Enforce `is_workspace_control_file()` in `RecordAlignmentEdgeTool.execute()` | PR #154 (`config_tools.py`) |
| 9 | `ConfigReconAgent` inherited unbounded `AgentBudget(max_steps=200, max_tool_calls=400, max_tokens=None)` per parallel batch (Teedy `batch-1` spiraled to `164` steps / `12.4M` tok) | Add `DEFAULT_CONFIG_RECON_BUDGET` (`max_steps=40, max_tool_calls=80`) and `DEFAULT_CODE_AUDIT_BUDGET` (`max_steps=100, max_tool_calls=200, max_tokens=None`) paired with progressive 20-step convergence warnings in `AgentHarness` | PR #154 + **This PR** (`config_recon.py`, `code_audit.py`, `harness.py`) |
| 10 | Confirmed stateful/agent findings remained isolated from `AttackChain` and `Global Choke Points` (`Sandbox-Confirmed: 0` on both targets) and proxy configs under `sources/proxy/*.conf` were rejected by `verify_code_anchor` | Add stack-agnostic `wire_stateful_finding_topology()`, synthesize `SANDBOX_CONFIRMED` chains in `WallbreakerDeductionEngine` / `WallbreakerAgentEngine`, and allow `sources/` web-proxy configs as anchors | **This PR** (`topology.py`, `confinement.py`, `session_tools.py`, `engine.py`, `engine_p3.py`, `agent_engine.py`) |
| 11 | `find_backward_paths()` traversed `is_suppressed`/`REFUTED` nodes and used other `CODE_SINK` nodes as origins for `CODE_SINK` targets (`sink:cmd_injection [refuted] -> ctr -> sink:hardcoded_secret`) | Skip suppressed nodes always and skip upstream `CODE_SINK` nodes when the target is a `CODE_SINK` (preserving `CROWN_JEWEL` corridors) | **This PR** (`graph/__init__.py`, `neo4j_store.py`) |
| 12 | `RegexRedactor` truncated colon-delimited chain IDs containing `hardcoded_secret:` in Markdown headers (`[REDACTED_SECRET]` ate the closing backtick) | Require non-colon boundary `(?<![a-z0-9_:])` in the generic key-value secret regex | **This PR** (`agentcore/__init__.py`) |
| 13 | `build_decision_report()` pre-filtered `nodes` to `RUNTIME_OBSERVATION` only, causing `Anchoring Rate` to display `n/a` for directly anchored `sink:stateful:*` findings | Pass full `nodes` into `compute_observation_anchoring_metrics()` and count stateful `CODE_SINK` refutations | **This PR** (`decision_report.py`, `gaps.py`) |
| 14 | `checkpoint.json` re-ran completed `recon` batches when newly added edges reshaped remaining unaligned targets | Stamp completed targets with `config_recon_batch_fp` + `config_recon_file_fp` and skip matching unchanged targets on resume while invalidating on file edits | **This PR** (`config_recon.py`) |
| 15 | `_blind_layers_for_chain()` hid applicable cloud P3 `INGRESS_ROUTE` controls when cloud P2 persistence was `BLIND`, and `rank_choke_points()` borrowed unrelated `CODE_ENDPOINT` / isolated loopback entries from post-compromise blast-radius cycles | Treat a layer as blind only when no gate on that layer is `APPLICABLE`, prefer root-cause `INGRESS_ROUTE`/`CODE_ENDPOINT` over empirically bypassed `WAF_POLICY`, and exclude off-path endpoints and isolated loopback entries | **This PR** (`closure/planner.py`) |

---

## 5. Open Follow-Up Items (Recorded Honestly)

1. **Deterministic zero-LLM value on non-Spring / vendor-PHP stacks**: without SAST/SCA coverage, deterministic output alone stays minimal (`1` `no_route` chain on Kanboard); Cyber Wallfacer's primary differentiator on unseen stacks is the **multi-layer Agent + live HTTP receipt workflow**, not standalone deterministic scanning.
2. **Legacy `real_baseline.py` metric naming**: `benchmarks/real/per_layer_metrics.json` retains the legacy `signal / chain_count` definition for frozen baseline compatibility, while `decision_report.py` reports true `noise / total` + `signal_ratio`.

---

## 6. Post-Refactor Regression: Guardrails, Unified Actions & MCP `_state` Envelope (PR #203, 2026-12-28)

After extracting deterministic guardrails (`guardrails/`), unifying CLI/MCP/Agent actions (`service/actions/`), and adding the server-driven MCP `_state` envelope (`81e4318`), we ran a three-part regression against the live **Java Teedy (`sismics/docs v1.12`)** range:

### 6.1 Deterministic vs. Live-LLM Baseline Comparison (`20261226T150835Z-4ef1d2` -> `20261228T151147Z-8972fa`)

| Metric | Prior Live Baseline (`20261226T150835Z-4ef1d2`) | Deterministic Non-CVE (`20261228T150738Z-5df770`) | PR #203 Live-LLM (`20261228T151147Z-8972fa`) |
| --- | ---: | ---: | ---: |
| Graph Nodes / Edges | `850 / 892` | `948 / 940` | **`987 / 1016`** |
| Aligned Cross-Layer Edges | `36` (`unaligned: 1`) | `8` (`unaligned: 11`) | **`70`** (`unaligned: 1`) |
| `ConfigRecon` Added Edges | `36` (`288.9 s`) | skipped | **`59`** (`1397.1 s`) |
| `CodeAudit` New Sinks / Edges | `0 / 0` (`183.1 s`) | skipped | **`9 / 11`** (`1030.5 s`) |
| Total Chains (`mitigated / exploitable / check`) | `164` (`41 / 58 / 65`) | `13` (`0 / 4 / 9`) | **`507`** (`221 / 132 / 154`) |
| `SANDBOX_CONFIRMED` Chains | `6` | `4` | **`132`** |
| Reachable Crown Jewels | `teedy-h2-db` | `none` | **`teedy-h2-db`** |
| `Agent-Anchored` (`confirmed / refuted`) | `6 / 3` (`Anchoring: 100%`) | `3 / 5` (`Anchoring: 100%`) | **`13 / 5`** (`Anchoring: 100%`) |
| HTTP Receipts Persisted | `9` | `0` | **`15`** |
| Top Choke Points (Cumulative Cut) | `net-teedy-public` (`65.0%`), `web.xml:40` (`90.6%`), `iam-role-teedy-admin` (`100%`) | `ep:agent:get:9f5ab1631572` (`100%`) | `ep:agent:get:9f5ab1631572` (`62.4%`), `ingress-waf-teedy` (`79.7%`), `ctr:<workspace>/repos/docs` (`100%`) |
| Total Tokens / Elapsed | `3.66M` / `10m19s` | `0` / `3.0 s` | `35.68M` / `45m51s` |

- **New LLM incremental code-audit discoveries** (beyond deterministic `4` Semgrep + `217` Trivy baseline):
  - `AuthenticationTokenDao.java:36`: DB primary key returned directly as bearer token.
  - `UserDao.java:148`: `updatePassword()` does not revoke active `T_AUTHENTICATION_TOKEN` rows.
  - `UserResource.java:352`: `NewCookie auth_token` issued with `secure=false`.
  - `UserResource.java:283`: `login()` lacks brute-force / rate-limit control.
  - `EMF.java:99`: embedded H2 passwordless `sa` datasource configuration.
  - `AppContext.java:119`: admin password rotation verbatim write path.
  - `UserResource.java:585`: re-verified unauthenticated `GET /api/user` `is_default_password` oracle with `4` fresh live HTTP receipts (`sink:stateful:rcpt-9e43f7e91aee5b71`).
- **Parallel batch overlap telemetry (`exploration.jsonl`)**:
  - `config-recon` (`batch-1` vs `batch-2`): file overlap `7/45` (`15.6%`, shared entrypoints/configs only), search query overlap `2/164` (`1.2%`).
  - `code-audit` (`batch-1/2/3`): search query overlap `0.9%–6.5%`, file overlap `15.7%–33.3%` (shared resource base classes).

### 6.2 Stdio MCP (10 Canonical Tools) & `_state` Envelope Regression

Executed end-to-end JSON-RPC 2.0 regression against `<workspace>` using `wallfacer mcp --allow-root <workspace>`:
- `initialize` + `tools/list`: exact **10** canonical tools returned.
- `wallfacer_workspace` (`status`, `readiness`), `wallfacer_orient` (`review_queue`, `gaps`, `coverage`), `wallfacer_graph_query` (`context`, `priority_frontier`, `exposure_corridors`, `unconsumed_signals`, `layer_signals`), `wallfacer_plan_choke_points`: all succeeded with zero secret leakage and valid `_state` envelopes.
- `wallfacer_verify_anchor`: positive quote on `UserResource.java:585-596` verified (`total=1`); fabricated quote mechanically rejected (`anchor quote mismatch`).
- `wallfacer_sandbox_http`: `request` (`GET /api/user` via WAF -> `200`, receipt `rcpt-9c2d75d988ac4f15`, `is_default_password` present) and 3-role `diff` (`admin`, `alice`, `bob`) succeeded with zero secret leakage.
- `wallfacer_closure`: `brief` returned structured remediation contract; `replay_stateful` replayed live against Teedy (`attack_blocked=False`), and `_state` accurately drove `missing_for_closure: ["attack_blocked"]` and `next_tool: "wallfacer_sandbox_http"`.
- `wallfacer_graph_write`: fabricated unanchored `assert_finding` mechanically rejected without mutating the graph.

### 6.3 Follow-Up Observations for Next Iteration

1. **`_state.pending_review_count` fallback alignment**: `orient.review_queue` reported `pending_review_count: 3`, while `_snapshot_hints()` fallback on other tools reported `1863` (counting non-queue snapshot nodes).
2. **`record_code_finding` trailing `(REFUTED)` classification**: two refutation notes with trailing `(REFUTED)` titles (`VideoFormatHandler.java:32`, `FileUtil.java:67`) were listed under `confirmed` rather than `refuted/corrected`.
3. **Recon budget vs. runtime**: `DEFAULT_CONFIG_RECON_BUDGET` (`max_steps=200`) allowed `batch-2` to run `174` steps (`12.25M` tokens), driving total live runtime to `45m51s`; consider tuning per-batch recon convergence thresholds without truncating deep code-audit discovery.

---

## 7. Exploration FSM Live-LLM Regression (PR #204, 2026-12-29)

To validate the deterministic `ExplorationFSM` and upgraded `update_plan` protocol (`active_id`, `intent_type`, mandatory `evidence_ref` on terminal verdicts) against the exact same live **Java Teedy (`sismics/docs v1.12`)** target, we ran two full blind-test iterations (`--recon-config --audit-code --verify --use-llm --include-crown-jewels --include-cves --save-run`) and compared them against the PR #203 baseline:

| Metric | PR #203 (No FSM, `20261228T151147Z-8972fa`) | PR #204 v1 (Strict FSM, `20261229T010405Z-d897f3`) | PR #204 v2 (Tuned FSM, `20261229T012243Z-b5a326`) |
| --- | ---: | ---: | ---: |
| Total Steps / Tool Calls | `535 / 990` | `137 / 300` | **`309 / 608`** (`-42%` steps) |
| Total Tokens / Elapsed | `35.68M` / `45m51s` | `4.99M` / `18m09s` | **`19.25M` (`-46%`)** / `46m18s` |
| Graph Nodes / Edges | `987 / 1016` | `994 / 1032` | **`999 / 1082`** |
| Aligned Cross-Layer Edges | `70` | `29` | **`73`** |
| `CodeAudit` Writes (`record_code_finding` / `review_ast_finding`) | `9` sinks | `3 / 2` | **`12 / 2`** |
| `Agent-Anchored` (`confirmed / refuted`) | `13 / 5` (`100%`) | `14 / 7` (`100%`) | **`15 / 7`** (`100%`) |
| `SANDBOX_CONFIRMED` / Total Chains | `132 / 507` | `192 / 678` | **`201 / 751`** |
| HTTP Receipts Persisted | `15` | `11` | **`22`** |
| Natural `all_terminal` Convergence | `—` | `0 / 7` batches | **`4 / 6` batches** |

- **v1 lesson (over-aggressive irreversible `WIND_DOWN`)**: a fixed 15-step idle limit with one-way `WIND_DOWN` cut tokens by `86%` (`4.99M`), but stalled `6/7` batches at exactly step `18` and halved aligned cross-layer edges (`70 -> 29`).
- **v2 fine-tuning verified live (`1167e25`)**: adding non-blocking `[FSM:CHECKPOINT]`, write-recoverable `WIND_DOWN`, information-gain spinning detection (`no_new_info`), `STALLED -> FORCE_SWITCH` grace buffer, per-stage presets, and incremental write-back prompt cadence restored and surpassed PR #203 discovery depth (`73` vs `70` aligned edges, `15` vs `13` confirmed findings, `22` vs `15` HTTP receipts) while cutting steps by `42%` and tokens by `46%`.
- **Key live FSM traces**: `config-recon:batch-1` triggered `WIND_DOWN@22(idle_limit)`, recovered on real write-back at step `23` (`wind_down_recovered_via_write`), and converged naturally at `34(all_terminal)`; `config-recon:batch-2` trimmed PR #203's `175`-step runaway down to `91` steps with `31` alignment edges and `all_terminal` convergence; both v1 and v2 completed with `exit 0` and empty `stderr`.

---

## 8. Unified Live-LLM Incremental Scan & Risk-Delta Closing Matrix (`#204 + #206 + #209 + #210 + #211`, 2026-12-29)

### 8.1 Unified Live-LLM Full Baseline (`20261229T044353Z-0ef536`)

We ran a fresh full Live-LLM Teedy scan (`run --recon-config --audit-code --verify --use-llm --include-crown-jewels --include-cves --save-run`) with PR #204 (`ExplorationFSM`), PR #206 (`FindingCritic` + `EvidenceTier` + `canonical_finding_key`), PR #209 (`AssetManifest` + `ImpactRouter` + `RiskDelta`), and PR #210 (`preserved_cve_chains` + WAF/EDR axis exclusion) all active. All **6/6** agent batches converged naturally (`fsm_converged`, `exit 0`).

| Metric | Value |
| --- | ---: |
| Run ID / Clean Normalized Copy | `20261229T044353Z-0ef536` (`-clean` removes 67 legacy duplicate-CVE chains) |
| Total Steps / Elapsed / Wall | `370` steps / `4,088.2 s` (`54m12s` wall) |
| Total LLM Tokens (`prompt / completion`) | `23,244,737` (`22,629,971 / 614,766`) |
| Batch Breakdown (`config-recon` / `code-audit` / `wallbreaker`) | `4.88M` (`2` batches) / `13.49M` (`3` batches) / `4.87M` (`1` batch) |
| Graph (`nodes / edges`) & Aligned Edges | `1,010 / 1,067` (`901 / 909` clean) & `42` |
| Chains (`total / SANDBOX_CONFIRMED / CVE`) | `885 / 396 / 129` (`818` clean, `62` surviving CVE chains) |
| `Agent-Anchored` (`confirmed / refuted`) & HTTP Receipts | `82` (`78 / 4`) & `34` |
| `AssetManifest` (`code / config / rules / vulnerabilities`) | `433 / 1 / 707 / 109` (clean; `112` pre-dedup) |
| PR #206 `FindingCritic` / `EvidenceTier` (`27` sinks) | `critic_reviewed=6` (`1` `confirmed -> 0.85`, `5` `hardening -> 0.50`, `1` upgraded to `0.95`); tiers: **`runtime_proven=3`, `code_confirmed=1`, `hardening_hypothesis=7`, `refuted=1`** |

### 8.2 Live-LLM Incremental Regression Matrix (vs `20261229T044353Z-0ef536-clean`)

All 4 controlled incremental experiments ran with identical Live-LLM flags (`--incremental --base-run 20261229T044353Z-0ef536-clean --recon-config --audit-code --verify --use-llm --include-crown-jewels --include-cves --save-run`). Every mutated file in the Teedy workspace was backed up and restored byte-for-byte in `try/finally` (verified by SHA-256 checksums and clean `repos/docs` git status).

| Exp | Injected Change | Run ID | Skipped Stages (`skipped_summary`) | Key Outcome (`risk_delta.json`) | Elapsed / LLM Tokens (vs Baseline) |
| --- | --- | --- | --- | --- | ---: |
| **Exp-A** | None (0 changes) | `20261229T054426Z-12ee05` | `config_recon=1, code_audit=1, deduce=1` | **`is_empty=True`** (`0` new/revived/findings/upgrades/CVEs/resolved) | **`4.979 s`** (< 5 s redline, `>820x` faster) / **`0` tokens (`-100%`)** |
| **Exp-B** | 1 WAF rule (`waf-rule:901001`: `deny` -> `pass`) | `20261229T054446Z-a4eafb` | **`config_recon=1, code_audit=1`**, `deduce=0` | `revived_chains=79`, `new_chains=0`, `new_findings=0`, **`0` CVE items** in `resolved_items`* | **`40.645 s`** (`>100x` faster) / **`0` tokens (`-100%`)** |
| **Exp-C** | Inject 1 used-pkg CVE (`CVE-2026-99001`, `org.jsoup:jsoup`) + 1 unused-pkg CVE (`CVE-2026-99002`, `com.example:nonexistent-unused-lib`) | `20261229T054538Z-1a609f` | **`config_recon=1, code_audit=1`**, `deduce=0` | **`CVE-2026-99001` in `newly_reachable_cves`** (`needs_sandbox_check`), **`CVE-2026-99002` `mitigated`**; **`0` CVE items** in `resolved_items`* | **`42.918 s`** (`>95x` faster) / **`0` tokens (`-100%`)** |
| **Exp-D** | Edit 1 Java Controller (`CommentResource.java`, benign comment) | `20261229T054629Z-482bad` | **`config_recon=1`**, `code_audit=0` (`1` batch), `deduce=0` | `code-audit` (`48` steps, `fsm_converged`) discovered **2 new `code_confirmed` findings** (`CommentResource.java:150:idor`, `BaseResource.java:115:auth_bypass`); **`critic_reviewed` `6 -> 8`** (unchanged findings skipped!); `62/62` CVE chains preserved (`0` CVE resolved)* | **`682.964 s`** (`6.0x` faster) / **`2,454,440` tokens (`-89.44%`**, `-81.81%` vs `code-audit` alone) |

*\*Baseline delta note: In the PR #211 runs above, `resolved_items` in Exp-B/C/D contained `108` non-CVE `chain` items produced only by the baseline's Stage 3 `WallbreakerAgentEngine` run; incremental mode ran deterministic `deduce` + targeted `deduce_cve_chains` + `preserved_cve_chains` (`cli/commands/run.py:849`), achieving `0` false CVE resolutions. The subsequent Stage-3 chain preservation patch (`preserved_stage3_chains` + `merge_preserved_chains` in `service/impact_router.py`) re-verified Exp-B (`20261229T064333Z-35392f`, `revived_chains=79`, `new_chains=0`, `config_recon=1, code_audit=1`, `0` tokens) and Exp-C (`20261229T064426Z-4efdef`, `revived_chains=44`, `new_chains=35`, `newly_reachable_cves=2` incl. `CVE-2026-99001`, `config_recon=1, code_audit=1`, `0` tokens) against `20261229T044353Z-0ef536-clean`, bringing **`resolved_items` down from `108` to `0`** with zero loss of detection signal.*

### 8.3 Real-Lab Defects Caught & Fixed (PR #209 / PR #210 / PR #211)

1. **Stale global `runs/graph_snapshot.json` preload on `--incremental` runs** (`cli/commands/run.py:387`): skipped on `--incremental`/`--base-run` (PR #209) so stale pre-PR nodes never distort incremental diffs; for the Teedy workspace, the global `runs/graph_snapshot.json` was also refreshed to drop `109` legacy duplicate collector CVE nodes (e.g. `:log4j:2..5`, `:qs`) left over from earlier snapshots while preserving full-run snapshot-loading compatibility.
2. **Agent-created `cfg:*` rules & report providers leaking into wrong axes** (`workspace/manifest.py`): excluded `AGENT_ANCHORED` `cfg:*` nodes from `rules`, excluded report providers (`trivy`, `grype`, `qualys`, `defender`, `sarif`, `semgrep-sarif`) and `ControlLayer.WAF`/`EDR` sources from `cfg_list` (PR #210), and read `attrs.get("pkg")` before `package`/`package_name` for exact Maven/npm coordinates.
3. **Unchanged CVE chains dropped during incremental `deduce`** (`service/impact_router.py`, `cli/commands/run.py`, `service/actions/verify_actions.py`, PR #210): reconstructed surviving unchanged `*:cve` chains from `base_dir / "chains.json"` (since `graph_snapshot.json` persists nodes/edges only) into `IncrementalContext.preserved_cve_chains` and merged them back after `deduce`.
4. **Incremental `WallbreakerAgentEngine` re-entry & rule-enrichment fingerprint drift** (`cli/commands/run.py:849`, `workspace/manifest.py`, PR #211): forced `not inc_mode` on the Stage 3 `WallbreakerAgentEngine` branch so Exp-D never re-audits 800+ unchanged chains, and filtered `RuleAssetEntry.semantic_fp` through the `_RULE_SEMANTIC_ATTRS` whitelist so agent-enrichment commentary (`summary`, `snippet`, `residual_gaps`, `agent_reviewed`, etc.) never invalidates `waf-crs-teedy` on no-op runs (turning Exp-A from `41.17s` / `run_deduce=True` into `4.979s` / `is_empty=True`).

---

## 9. `v0.14.0` Clean Cold-Start Live-Fire Regression on Teedy (2026-12-30)

> Baseline: `main` @ `2498b85` (`v0.14.0`, N7 + N8) | Target: unmodified **`sismics/docs v1.12` (Teedy)** Docker stack (`wf-teedy-app` + `wf-teedy-waf`, `auth_profiles` `3/3 ok`) | Mode: clean cold-start (prior `graph_snapshot.json` removed), model `MiniMax-M3.1-Flash`

### 9.1 N8 Cold-Start Comparison vs. Prior Full Baseline (`20261229T044353Z-0ef536`)

| Metric | Prior Baseline (`20261229T044353Z-0ef536`) | Det. Cold-Start (`20261230T155505Z-2043ad`) | **`v0.14.0` Live-LLM (`20261230T165516Z-79a710`)** | Delta vs. Prior |
| --- | ---: | ---: | ---: | ---: |
| Wall-Clock Elapsed | `54m12s` | `67s` | **`29m33s`** (`1,773s`) | **`-45.5%`** |
| Total Steps / Tool Calls | `370 / —` | `0 / 0` | **`290 / 581`** | **`-21.6%` steps** |
| Total Tokens (`prompt / cache hit`) | `23,244,737` | `0` | **`13,890,030`** (`13.38M` / **`92.3%`**) | **`-40.2%` tokens** |
| Termination (`batches converged`) | `fsm_converged` (`6/6`) | `completed` | **`fsm_converged` (`7/7`, empty `stderr`)** | `100%` natural convergence |
| Graph Nodes / Edges (`aligned / unaligned`) | `1,010 / 1,067` (`42 / —`) | `828 / 825` (`7 / 3`) | `850 / 857` (`30 / 1`) | Only `1` unaligned (`alpine-importer`) |
| Chains (`mitigated / exploitable / check`) | `885` (`—`) | `65` (`41 / 0 / 24`) | **`73` (`41 / 4 / 28`)** | Cleanly bounded (zero duplicate explosion) |
| `sandbox_confirmed` / Receipts | `— / 34` | `0 / 0` | **`2 / 11`** | Verified live |
| Rank-1 Choke Point | — | `ctr:<workspace>/repos/docs` (`100%`) | **`teedy-compose-direct-port-publish` (`77.8%`, `21/27`)** | Cuts WAF-bypass origin exposure |

### 9.2 Per-Batch Telemetry

| Batch | Termination | Steps / Calls | Total Tokens | Cache Hit % | Elapsed |
| --- | --- | ---: | ---: | ---: | ---: |
| `config-recon:batch-1` | `fsm_converged` | `37 / 74` | `1,567,730` | `91.1%` | `225s` |
| `config-recon:batch-2` | `fsm_converged` | `32 / 73` | `1,331,939` | `90.7%` | `288s` |
| `config-recon:batch-3` | `fsm_converged` | `58 / 113` | `2,842,734` | **`95.2%`** | `312s` |
| `code-audit:batch-1` | `fsm_converged` | `55 / 121` | `3,279,339` | `93.4%` | `1,022s` |
| `code-audit:batch-2` | `fsm_converged` | `40 / 69` | `1,451,012` | `91.8%` | `625s` |
| `code-audit:batch-3` | `fsm_converged` | `31 / 60` | `1,310,596` | `89.5%` | `770s` |
| `wallbreaker:stage3` | `fsm_converged` | `37 / 71` | `2,106,680` | `90.6%` | `248s` |

### 9.3 Standard Exports, No-Op Incremental Check & LLM Discoveries

- **SARIF 2.1.0**: Det `65` results (`62` `codeFlows`); Live `73` results (`68` `codeFlows`: `66` `code_confirmed`, `5` `hardening_hypothesis`, `2` `runtime_proven`).
- **OpenVEX & `trivy fs --vex`**: Det `24` `under_investigation`, `41` `not_affected` (`vulnerable_code_not_in_execute_path`); Live `28` `under_investigation`, `4` `affected`, `41` `not_affected` (`vulnerable_code_not_in_execute_path`). `trivy fs --skip-db-update --skip-java-db-update --offline-scan --vex` exited **`0`**.
- **No-op incremental check (`20261230T172517Z-1a71b3`, pre-BUG-1 baseline manifest)**: `8s`, `0` LLM tokens; exposed the same 3 agent-created rule nodes (`edr-policy:host-teedy-docker:none`, `teedy-admin-bootstrap-credential`, `teedy-default-admin-credential`). Rebuilt manifest diff post-BUG-1 fix: **`is_empty=True`** (`rules`: `707 == 707`).
- **LLM incremental discoveries**:
  - `runtime_proven`: `docs/docker-compose.yml:7` direct Jetty origin port publish (`0.0.0.0:8080 -> :18096`) bypassing ModSecurity CRS WAF (`sink:stateful:rcpt-c63f6527d99c13ce`).
  - `code_confirmed`: `JwtBasedSecurityFilter.getPublicKey` SSRF (`JwtBasedSecurityFilter.java:121`), `JwtBasedSecurityFilter.authenticate` auth weakness (`JwtBasedSecurityFilter.java:71`).
  - `refuted`: `EncryptionUtil.SALT` constant (`EncryptionUtil.java:26`), `VideoFormatHandler.java:36` (`ProcessBuilder(List)`).

### 9.4 Defect Discovered & Fixed (`BUG-5`)

- **BUG-5 — `review_ast_finding` left companion `vuln:sink:*` nodes unsuppressed and mapped `needs_review` to `ReviewStatus.CONFIRMED` (`src/wallfacer/service/actions/graph_write_actions.py`)**: Refuting 3 Semgrep sinks (`308f7d41ce3a5941`, `7d984429eecbdbcb`, `f5f2dea038f71473`) lowered edge confidence without suppressing their companion `vuln:sink:*` nodes, leaving orphaned `:no-route` `needs_sandbox_check` chains; meanwhile a sibling `needs_review` verdict on `sink:7d984429eecbdbcb:cmd_injection` mapped to `ReviewStatus.CONFIRMED`. Fixed both: propagate `review_status`/`review_reason`/`false_positive`/`suppressed` to companion `vuln:sink:*` nodes, and map `needs_review` -> `ReviewStatus.UNREVIEWED`.
- Also independently reproduced **BUG-1** (`3` agent-created rule nodes) and **BUG-2** (`start_line=None` on `review_ast_finding` in `code-audit:batch-1` steps `53`/`54`), both resolved in this PR.

