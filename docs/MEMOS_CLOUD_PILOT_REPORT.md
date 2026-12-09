# Real Cloud Blue-Team Pilot Report: `usememos/memos v0.18.2`

> Verification date: 2026-12-09 | Baseline: `main` @ `0d41bab` (PRs `#63`–`#66` merged, CI + Security all green)  
> Target project: [`usememos/memos`](https://github.com/usememos/memos) @ `v0.18.2` (Go + Echo + SQLite, real upstream release, **CVE-2024-29029** SSRF in `/o/get/image`)  
> Operational security note: all host IPs, operator source IPs, SSH aliases, and credentials in this report are anonymized using RFC 5737 documentation addresses (`203.0.113.10`, `198.51.100.20`) and environment variable placeholders (`${MEMOS_PILOT_USER}`, `${MEMOS_PILOT_PASS}`).

---

## 1. Pilot Objective & Real-World Constraints

Unlike local Docker/KVM lab runs, this pilot validates Cyber Wallfacer in a **realistic enterprise blue-team deployment topology**:

1. **Constrained remote cloud host (2 vCPU / 2 GB RAM, no Docker)**: the target application, reverse proxy, WAF, and EDR agent all run natively on an Ubuntu 24.04 cloud server with zero container runtime overhead (~130 MB incremental RAM).
2. **Public HTTPS WAF entry + zero public direct exposure**: only the Nginx + ModSecurity OWASP CRS HTTPS listener (`203.0.113.10:5080`, IP-allowlisted to `198.51.100.20/32`) is exposed; the backend target binds strictly to remote `127.0.0.1:18080` and is reached only over an SSH forward tunnel (`127.0.0.1:18088`).
3. **Cross-network EDR management**: a native `wazuh-agent` (`4.14.11`) on the remote cloud server enrolls and reports to the local `wallfacer-wazuh-manager` container over an SSH reverse tunnel (`1514`/`1515`), with runtime alert-window queries executed against the local `wallfacer-wazuh-indexer`.
4. **Real login state & authenticated benign control**: `usememos/memos v0.18.2` enforces `JWTMiddleware` (`Set-Cookie: memos.access-token=<JWT>` issued by `POST /api/v1/auth/signin`); verification must authenticate automatically without plaintext secrets in `wallfacer.yaml` and confirm that normal logged-in requests (`GET /api/v1/user/me`) still return `200` after remediation.

```text
                       [ Local Blue-Team Workstation ]
  ├─ Wallfacer Workspace (GitHub source + Semgrep SARIF + 5-layer read-only snapshots)
  ├─ Local Wazuh Manager + Indexer (127.0.0.1:55000 / 1514 / 1515 / 9200)
  │
  │  (1) Public HTTPS WAF Entry (allow_remote=true, verify_tls=false)
  │      --> https://203.0.113.10:5080  (Nginx + ModSecurity OWASP CRS 3.3.5, IP-allowlisted)
  │
  │  (2) SSH Forward Tunnel (Direct Target Channel, never exposed publicly)
  │      ssh -L 127.0.0.1:18088:127.0.0.1:18080  --> Remote Memos v0.18.2 (127.0.0.1:18080)
  │                                                  + Remote Loopback Canary (127.0.0.1:19999)
  │
  │  (3) SSH Reverse Tunnel (Remote EDR -> Local Manager)
  │      ssh -R 127.0.0.1:1514:127.0.0.1:1514 -R 127.0.0.1:1515:127.0.0.1:1515
  │      <-- Remote native wazuh-agent 4.14.11 (manager.address = 127.0.0.1)
```

---

## 2. Five-Layer Ingestion & Alignment Results

| Layer | Source | Collection Mode | Measured Outcome |
| --- | --- | --- | --- |
| **Code & SAST** | `usememos/memos @ v0.18.2` + Semgrep SARIF | `offline_snapshot` (local git clone + M8 Go extractor) | **62** Echo endpoints extracted (**48** `JWTMiddleware`-guarded); `ep:get:/o/get/image` linked via `CALLS` to `sink:7947c01de55b119d:ssrf` (`memos/api/v1/http_getter.go:29`) |
| **WAF** | Remote Nginx ModSecurity + OWASP CRS `3.3.5` | `offline_snapshot` (read-only export via SSH) | **916** CRS rules loaded initially; **917** after deploying virtual patch `VP-99001` |
| **Cloud / Perimeter** | Remote Nginx site config + perimeter topology | `offline_snapshot` | Public entry `net-internet-pilot -> ing-nginx-pilot -> ep:get:/o/get/image`, Crown Jewel `memos-sqlite-db` |
| **EDR** | Local `wallfacer-wazuh-manager` + `indexer` | `online_readonly` (`wallfacer source pull` + alert-window API) | Remote agent enrolled (`Active`); runtime alert query confirms **0 alerts** during SSRF probe window (`edr_silent_observed`) |
| **Graph Alignment** | `DeterministicEntityAligner` (9-rule table) | Deterministic (0 tokens) | **208** nodes / **315** edges / **126** aligned cross-layer edges / **0** unaligned nodes |

---

## 3. Four Generic Platform Gaps Exposed & Fixed

Running on a real remote Go application immediately surfaced four **general** platform defects that synthetic labs had masked; all four were fixed, unit-tested, and merged into `main`:

| Gap | Symptom Observed During Pilot | General Fix Delivered | PR |
| --- | --- | --- | --- |
| **P1: Login state & self-signed staging TLS** | Static `auth_headers_env` could not execute `POST /api/v1/auth/signin`, extract `Set-Cookie` / JSON JWTs, refresh expired `401` sessions, or connect to self-signed HTTPS staging WAFs | Added pure-stdlib [`AuthSessionProvider`](../src/wallfacer/sandbox/auth_session.py) (declarative JSON/form login with `${ENV_VAR}` interpolation, `Set-Cookie`/JWT/CSRF extraction, bounded `401` auto-refresh, multi-role `auth_profiles`, literal-value redaction) and opt-in `verify_tls` in [`LiveHttpSandbox`](../src/wallfacer/sandbox/live.py) | [#64](https://github.com/kentzjh-cmd/cyber-wallfacer/pull/64) |
| **P2: Cross-file Go route-group propagation** | `usememos/memos` defines `apiV1Group := rootGroup.Group("/api/v1")` and `publicGroup := rootGroup.Group("/o")` with multi-line `.Use(func(...) { return JWTMiddleware(...) })` in `api/v1/v1.go` and passes them to helper methods in other `.go` files; single-file parsing lost the `/api/v1` and `/o` prefixes and reported `0/62` auth-guarded routes | Added two-pass cross-file route-group delegate propagation and multi-line `.Use(...)` middleware extraction in [`collectors/code_go.py`](../src/wallfacer/collectors/code_go.py); `48/62` Echo routes now retain full prefixes and `JWTMiddleware` guards | [#65](https://github.com/kentzjh-cmd/cyber-wallfacer/pull/65) |
| **P3: Secret-hygiene false positive on `${ENV_VAR}`** | `verification.options.auth.json_body.password: "${MEMOS_PILOT_PASS}"` was rejected as a plaintext credential when persisting manifests | Exempted exact `${UPPER_SNAKE}` placeholders in [`workspace/manager.py`](../src/wallfacer/workspace/manager.py) and [`workspace/schema.py`](../src/wallfacer/workspace/schema.py) while still rejecting plaintext, mixed strings, and lowercase values | [#66](https://github.com/kentzjh-cmd/cyber-wallfacer/pull/66) |
| **P4: AWS HCL emitted for self-hosted Nginx hosts** | Perimeter remediation output `aws_security_group_rule` HCL even when the ingress/workload was a self-hosted Nginx proxy + Linux host | Extended [`closure/planner.py`](../src/wallfacer/closure/planner.py) to emit Nginx `allow`/`deny` + `ufw` + loopback upstream remediation snippets for self-hosted host topologies | [#66](https://github.com/kentzjh-cmd/cyber-wallfacer/pull/66) |

> Note on plaintext HTTP over public networks: testing plaintext HTTP SQLi probes against the public IP resulted in an upstream network TCP RST (`curl (56)`) before reaching Nginx. Switching the public WAF listener to **HTTPS** (matching real enterprise deployments) ensured traffic reached ModSecurity end-to-end and returned deterministic `HTTP 403` verdicts with audit logs.

---

## 4. Falsifiable Two-Phase Live Verification & Closure Matrix

| Drill Phase | Remote WAF State | Public HTTPS WAF (`/o/get/image?url=http://127.0.0.1:19999/canary.svg`) | Direct SSH Tunnel (`127.0.0.1:18088`) | Authenticated Benign Control (`GET /api/v1/user/me`) | Runtime EDR Window (`wazuh-indexer`) | Wallfacer Verdict |
| --- | --- | --- | --- | --- | --- | --- |
| **Phase 1A: Observe-Only (Bypass)** | `SecRuleEngine DetectionOnly` (916 rules) | **`200`** (SSRF passed through) | **`200`** + `WALLFACER-INTERNAL-CANARY-OK` | — | **0 alerts** (`edr_silent_observed`) | `waf_bypass = BYPASSED (sandbox_confirmed)`, `Verified Closed: 0`, top fix = `waf_virtual_patch` |
| **Phase 1B: Virtual Patch (`VP-99001`)** | `SecRuleEngine On` + `VP-99001` (917 rules) | **`403 Forbidden`** | **`200`** + `WALLFACER-INTERNAL-CANARY-OK` | **`200`** via auto-login `memos.access-token` Cookie (`control_passed=True`) | **0 alerts** (`edr_silent_observed`) | `waf_bypass = BLOCKED (sandbox_confirmed)`, **`Verified Closed: 2`**, `closure_verified=True` |

---

## 5. End-to-End MCP Agent Closure Verification

Driving the zero-dependency stdio JSON-RPC 2.0 server (`python3 -m wallfacer.cli mcp --allow-root <pilot-workspace>`) end-to-end against the live cloud pilot confirmed:

1. `wallfacer_get_remediation_brief` returned `wallfacer.remediation_brief.v1` with `GET /o/get/image`, handler `GetImage` (`echo`), parameter hint `query:url`, `auth_required=true`, and sink coordinates `memos/api/v1/http_getter.go:29-37`.
2. `wallfacer_close_chain` (`apply_sandbox=true`, `require_control_check=true`, `include_pr_evidence=true`) returned:
   - `closed=True`, `control_passed=True`, `chain.status="closed"`;
   - a PR-ready `closure_proof_markdown` block containing all five live evidence records (`live-target-probe:waf`, `:direct`, `:compare`, `:control`, `:closure`);
   - **zero secret leakage** across the entire JSON-RPC stdout stream (verified mechanically against every credential in `.env.local` and the dynamically issued session cookie).
