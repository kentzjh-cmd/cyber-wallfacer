# Blind-Test Range Report: Java Teedy (`sismics/docs v1.12`) & PHP Kanboard (`v1.2.60`)

> Verification window: 2026-12-25 to 2026-12-26 | Baselines: `main` @ `3ef6137` (`v0.9.0`, pre-fix) -> `62c8fd8` (PR #153) -> follow-up branch (this PR)  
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
| **Post-fix resumed (`20261226T023033Z-336416`)** | **PR #153 + this PR** | **Completed (`exit 0`, all 10 artifacts saved)** | **`185` (`134 / 9 / 42`)** | **`0.0216`** (`4/185` noise) | **`0` (`9` static candidates)** | **`5 confirmed`, `0 refuted`** + **3/3 Semgrep FPs refuted** | **`17.70M`** / `29m19s` (`recon` capped at `2.05M` / `1.99M`) |

### 2.2 PHP Kanboard (`v1.2.60`)

| Run | Code State | Outcome | Chains (`mitigated / exploitable / check`) | `report.md` First Screen | HTTP Receipts | Tokens / Elapsed |
| --- | --- | --- | --- | --- | ---: | --- |
| Deterministic baseline | `v0.9.0` (`3ef6137`) | Completed (`0` LLM) | `1` (`0 / 0 / 1`, `:no-route`) | `1` `unknown` chain, `0` choke points | `0` | `0` / ~5 s |
| Pre-fix cold-start (`20261225T153619Z-c85b16`) | `v0.9.0` (`3ef6137`) | Completed (`truncated_budget`, `200` steps) | `7` (`2 / 2 / 3`) | Buried all findings (`Sandbox-Confirmed: 0/7`) | **`116`** | `17.10M` / `22m28s` |
| Re-rendered `report.md` | PR #153 (`62c8fd8`) | Re-rendered saved graph | — | **Surfaces `7 confirmed, 3 refuted/corrected` at top** | `116` | `0` |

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
- **100% Semgrep FP adjudication**: refuted all **3/3** Semgrep findings (bootstrap default bcrypt hash constant, `VideoFormatHandler.java:36` fixed-argv `ProcessBuilder(List)`, and `FileUtil.java:73` `tesseract -l <lang>` fixed-argv `ProcessBuilder(List)`).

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
| 8 | `RecordAlignmentEdgeTool` lacked the `is_workspace_control_file()` check present in `RecordConfigFindingTool` | Enforce `is_workspace_control_file()` in `RecordAlignmentEdgeTool.execute()` | **This PR** (`config_tools.py`) |
| 9 | `ConfigReconAgent` inherited unbounded `AgentBudget(max_steps=200, max_tool_calls=400, max_tokens=None)` per parallel batch (Teedy `batch-1` spiraled to `164` steps / `12.4M` tok) | Add `DEFAULT_CONFIG_RECON_BUDGET` (`max_steps=40, max_tool_calls=80, max_tokens=2_000_000`) when caller passes no explicit budget | **This PR** (`config_recon.py`) |

---

## 5. Open Follow-Up Items (Recorded Honestly)

1. **`checkpoint.json` batch skipping**: during `20261226T023033Z-336416`, `recon:batch-2` was re-executed despite already appearing in `completed_batches` from `20261226T020617Z-f31d12`.
2. **`CodeAuditAgent` cost ceiling**: Teedy `audit:batch-3` completed in `72` steps / `4.81M` tokens (`max_tokens=None`); introducing smarter compaction or diminishing-returns early stop (without micro-budget truncation) remains high leverage.
3. **`Anchoring Rate` scope in `report.md`**: still counts only `NodeType.RUNTIME_OBSERVATION` nodes, so `sink:stateful:*` anchored directly to `file:line` shows `n/a` in the `Anchoring Rate` row despite appearing in `Agent-Anchored Findings`.
4. **Deterministic zero-LLM value on non-Spring / vendor-PHP stacks**: without SAST/SCA coverage, deterministic output alone stays minimal (`1` `no_route` chain on Kanboard); Cyber Wallfacer's primary differentiator on unseen stacks is the **multi-layer Agent + live HTTP receipt workflow**, not standalone deterministic scanning.
