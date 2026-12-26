# Fresh Open-Source Lab & WAF Component-Swap Report

> Verified: 2026-12-26 to 2026-12-27 | Baseline: `main` @ `5907e56` -> PR #156 (`2f3ba4c`) -> PR #157 (`b2b7095`) -> PR #158 (`98fd90b`) -> this PR  
> Targets: unmodified upstream [`dgtlmoon/changedetection.io`](https://github.com/dgtlmoon/changedetection.io) `0.71.4` (Python / Flask) and [`filebrowser/filebrowser`](https://github.com/filebrowser/filebrowser) `v2.9.0` (Go + Vue)  
> Environment: **clean zero-dependency Python 3.12 wheel venv** (no third-party runtime packages, no PyYAML, no Docker Neo4j) + isolated local Docker targets and live proxy/WAF swap (`owasp/modsecurity-crs:nginx` -> `caddy:2.8-alpine`).  
> Redaction note: local directories and credentials use placeholders (`<workspace>`, `${ENV_VAR}`); no plaintext secrets or live snapshots are committed.

---

## 1. Acceptance Criteria Tested

1. **Deep real-vulnerability discovery on an untested open-source project** (`changedetection.io:0.71.4`, zero preset probes, zero prior graph snapshot).
2. **Clean-environment reliability** (built wheel installed with `--no-deps` in a fresh Python 3.12 venv; `discover`, `workspace init --auto`, `onboard`, `doctor`, `run`, `mcp`).
3. **Component swap & Coding-Agent onboarding UX** (`filebrowser:v2.9.0` swapped live from **Nginx + ModSecurity CRS v4** to **Caddy 2.8 `Caddyfile`** with zero hardcoded Caddy parser across fresh stdio MCP subprocesses).

---

## 2. Fresh Blind Target: `changedetection.io` `0.71.4` (Python / Flask)

| Layer | Input | Measured Scale |
| --- | --- | --- |
| `code` | Semgrep OSS `p/python` + Python AST | `29` static findings |
| `waf` | `owasp/modsecurity-crs:nginx` v4 rules + active vhost | Live HTTPS (`200` normal / `403` SQLi probe) |
| `host` | Offline Trivy image scan | `598` CVEs (`1` CRITICAL, `108` HIGH) |
| `cloud` | Real Docker topology snapshot (`perimeter.json`) | Crown Jewel `cd-datastore` |
| `edr` | Disabled (`disabled_layers: ["edr"]`) | Cleanly suppressed `missing_layer` noise |

### 2.1 Deterministic Baseline vs. Cold-Start LLM Live Run

| Run | Mode | Nodes / Edges / Aligned | Unaligned | Chains (Noise Reduced) | `SANDBOX_CONFIRMED` | `Agent-Anchored` Findings |
| --- | --- | --- | ---: | --- | ---: | --- |
| Deterministic baseline | `0` LLM tokens | `1,277 / 1,291 / 206` | `1` | `24` (`14/24 = 58.3%`) | `0` | `0` |
| **Cold-start LLM run (`20261226T155628Z-100a5b`)** | Clean wheel + `ModelPool` | **`1,290 / 1,691 / 600`** | `3` | `70` (`23/70 = 32.9%`) | **`6`** (CRS XSS blocks) | **`4 confirmed`, `0 refuted`** |

> **Honest run note**: Both external LLM providers (`minimax-primary` and `glm-fallback`) hit HTTP 429 quota late in `code-audit` (`batch-1` at Step `95/100`, `batch-3` at Step `79/100`, `batch-2` completed cleanly at Step `78/100`), causing `wallbreaker:stage3` to stop at Step 1 (`termination_reason: error`). Despite that external quota interruption, `ConfigReconAgent` (`batch-1`/`batch-2`) completed cleanly with `592` aligned cross-layer edges and `CodeAuditAgent` persisted `4` independently verified findings while producing `0` `Workspace path not found` root-name errors and `0` `wallfacer.yaml` citations (both previously common in Teedy/Kanboard runs).

### 2.2 Independently Verified LLM Incremental Discoveries (Missed by Semgrep & Trivy)

1. **Global Session/Remember Cookie Path Poisoning (`changedetectionio/flask_app.py:1516-1522`)**: When `USE_X_SETTINGS` is set, `before_request_handle_cookie_x_settings()` writes the untrusted `X-Forwarded-Prefix` header directly into process-global `app.config['REMEMBER_COOKIE_PATH']` and `app.config['SESSION_COOKIE_PATH']`, poisoning cookie scope across requests and users.
2. **Unbounded `X-Forwarded-*` Trust Without Proxy Allowlist (`changedetectionio/forwarded_headers.py:62-74`)**: With `USE_X_SETTINGS` enabled and neither `TRUSTED_PROXIES` nor `guard_on` configured, `restrict_proxy_fix_trust()` returns raw `ProxyFix`-wrapped WSGI, allowing any client to spoof `request.remote_addr` (affecting login throttling, MCP anonymous rate limiting, and MCP OAuth registration).
3. **Login Flood-Protection Bypass Behind Reverse Proxy (`changedetectionio/login_throttle.py:73-84`)**: `client_key()` returns `None` whenever a loopback/private proxy forwards `X-Forwarded-For` without `werkzeug.proxy_fix.orig`, silently disabling brute-force throttling (`seconds_left(None) == 0`).
4. **State-Changing `GET` Route (`changedetectionio/blueprint/ui/diff.py:482-506`)**: `GET /diff/<uuid>/llm-summary` calls `_mark_viewed(uuid)` and destructively pops errors via `summary_jobs.take_error(...)`.

---

## 3. Live WAF Component Swap Over Zero-Dependency MCP (`filebrowser` `v2.9.0`)

Executed end-to-end across **3 fresh stdio MCP subprocesses** using the clean Python 3.12 wheel (zero hardcoded Caddy parser, zero hand-edited YAML):

1. **Phase 1 (Nginx + ModSecurity CRS v4)**:
   - `wallfacer_discover_workspace` accurately labeled Go repo as `('code', 'go-ast')` and active proxy as `('waf', 'nginx')`.
   - `wallfacer_assert_finding` anchored active `sources/waf/proxy/default.conf:3-3`.
   - `wallfacer_run_pipeline(save_run=true)` persisted discovered Go endpoints to `runs/graph_snapshot.json` while preserving `agent_anchored` findings.
   - Fresh subprocess `wallfacer_get_review_queue` returned **`[]`** unreviewed proxy configs (inactive `proxy-profiles/caddy/Caddyfile` cleanly ignored).
2. **Live Swap (Nginx + CRS -> Caddy 2.8)**:
   - Replaced `wf-fb-waf` (`200` normal / `403` SQLi) with `caddy:2.8-alpine` (`200` normal / `200` SQLi) on port `15100`.
   - Moved `default.conf` out of `sources/waf/proxy/` and copied active `Caddyfile` into `sources/waf/proxy/Caddyfile`.
3. **Phase 2 (Coding-Agent Onboarding via MCP)**:
   - `wallfacer_get_review_queue` automatically reverted `ingress-nginx-fb` from `confirmed` -> `unreviewed` (`reverted_node_count: 1`) and surfaced **only** `proxy_config:sources/waf/proxy/Caddyfile`.
   - Fabricated quote `FABRICATED_DIRECTIVE` was **100% rejected** by the anti-hallucination gate.
   - Real verbatim `Caddyfile:5-8` anchor (`reverse_proxy wf-fb-app:80`) was admitted as `agent_anchored` / `confirmed`, and `wallfacer_assert_link` linked `ingress-caddy-fb` -> `ep:any:/api/users` (`ROUTES_TO`) directly against the persisted Go endpoint.
   - Post-assert `wallfacer_get_review_queue` and `wallfacer doctor` both reported `unreviewed_proxies: none`.

---

## 4. Defects Found & Fixed in This Cycle

| PR | Commit | Fix |
| --- | --- | --- |
| **#156** | `2f3ba4c` | Added compact `AgentScratchpad` (`update_plan`) rehydrated into L2 checkpoints; fixed `resolve_confined_path()` bare root names & nested `<workspace>/<repo>/<rel>` paths; excluded control files from `build_workspace_map()`; added self-healing `format_read_ranges_hint()`; fixed suppressed/FP agent sinks reported as `confirmed`; split `Marginal Cut` vs `Total Cut %` in Choke-Point Markdown. |
| **#157** | `b2b7095` | Added secret-safe `wallfacer doctor` (`wallfacer.doctor.v1`); suppressed noisy third-party `SyntaxWarning` in `ast.parse()`; filtered `unittest.mock.patch` decorators without dropping relative Flask routes; deduplicated `discover_proxy_config_files()` by resolved path and included `ws.repo_paths` across MCP `orient.py`/`assert_refute.py`; added unrecognized `nodes`/`edges` cloud snapshot diagnostics; refreshed stale Phase 0 OWASP baseline (`vocabulary_coverage` `0.6472 -> 0.724`, P/R/F1 & `2460` endpoints unchanged). |
| **#158** | `98fd90b` | Added `load_graph_snapshot(..., agent_overlay_only=True)` in `graph/snapshot.py` so `sync_and_align()` and `overlay_stateful_findings()` never overwrite freshly synced collector nodes or `RUNTIME_OBSERVATION` grades; persisted `runs/graph_snapshot.json` from `wallfacer_run_pipeline(save_run=true)`; excluded inactive `proxy-profiles/` and `templates/` from `review_queue`; detected `go-ast` / `java-ast` / `ts-ast` / `python-ast` honestly in `discover_workspace()`. |
| **This PR** | — | Added `completed`/`done`/`resolved` status aliases and partial-update title inheritance to `update_plan` (`scratchpad.py`) after live `changedetection.io` telemetry; removed redundant `load_graph_snapshot` import in `pipeline_tools.py`; archived this bilingual report. |
