# SearXNG Closed-Loop Validation Report on a Real Production Project

> Report version: `v1.0` (2026-12-08)  
> Corresponding code baseline: `main` @ `9c2fb6d` (PR [#43](https://github.com/kentzjh-cmd/cyber-wallfacer/pull/43) has been merged)  
> Target: **SearXNG** (a real upstream open-source project, commit `41017942909eb759cf3f0ed820d7b8001582ef0a`)  
> Workspace: [examples/searxng-lab/](../examples/searxng-lab/) · Probe contract: [probes/searxng-crs.probes.json](../examples/searxng-lab/probes/searxng-crs.probes.json)

---

## 0. Conclusion Summary

**On a real production-grade project, the white-box closed loop holds.** This validation reuses no
lab-specific special case: the target is unmodified real upstream code (only the existing
`SEARXNG_SECRET` environment variable is wired into the runtime, which is itself a new platform
capability added in this round), and every verdict is produced by the deterministic engine plus a
real-container live-fire replay; not a single conclusion comes from LLM intuition.

| Stage | Input | Output | Basis of the verdict |
| --- | --- | --- | --- |
| SAST static audit | The full SearXNG `/srv/app` source | **182 findings** | Semgrep 1.188.0 (`p/default` + 4 platform-general rules), SARIF written to `sources/code/semgrep.sarif.json` |
| Five-layer collection sync | code / waf / edr / baseline / cloud | **2 557 nodes / 2 931 edges**, 5/5 `synced` | `source sync --store neo4j` |
| Cross-layer alignment | Five-layer entities | **528 cross-layer edges** | `align` (Join Key hit, `unaligned_node_ids=[]`) |
| Wallbreaker deduction | The aligned graph | **152 Kill Chains**, of which **20 have a source-to-sink path** | `deduce` (P1→P2→P3 gates) |
| Live-fire validation | 1 `LiveProbeProfile` + runtime EDR observation | `verification_level=sandbox_confirmed` (including a live-fire recheck of `gate-p1-edr`) | Real container + real CRS + real Wazuh Indexer |
| Proof-of-Closure | The bypassed gates | **5 ranked remediation plans** (across 5 layers) | `close --apply-sandbox` (evidence enforced) |

**Core finding (a real vulnerability, not a lab contrivance)**: SearXNG's `/image` image proxy
carries an **SSRF (CWE-918)**. The WAF did not block it, the auth HMAC did not stop it, and the
request is issued by the server to fetch an internal resource — this chain is judged **bypassed**
on both `initial_access` and `waf_bypass`, and the conclusion is locked by live-fire replay
evidence.

**Second real finding (also runtime evidence)**: the live-fire recheck overturned the EDR's
**snapshot conclusion**. The static snapshot showed the Wazuh agent online with the policy
`block`, so the `edr_evasion` gate was statically judged blocked; once runtime alert observation
was connected, the agent produced **0 alerts** within the window in which the probe triggered the
sink (`edr_silent_observed`), the gate was flipped to **bypassed** (`sandbox_confirmed`), the
chain's `broken_stage` moved forward from `edr_evasion` to `perimeter_exposure`, and the
remediation plan gained one extra EDR active-response hardening item. A snapshot cannot replace
runtime evidence; this conclusion is backed by measurement.

**At the same time, 4 platform-general defects were fixed** (target runtime secret injection /
probe secret interpolation / closed-loop eligibility decision / report readability) + 1 evaluation
infrastructure defect (Phase-0 baseline comparability decision). All of them are general contracts;
no SearXNG-specific branch logic was written.

---

## 1. Target and Topology

### 1.1 Target identity

| Item | Value |
| --- | --- |
| Upstream project | SearXNG metasearch (`searxng/searxng`) |
| Commit | `41017942909eb759cf3f0ed820d7b8001582ef0a` |
| Commit time | 2026-12-06T17:14:00+01:00 (`[upd] web-client (simple): Bump the minor group (#7014)`) |
| Source path in the container | `/srv/app` (unpacked from a read-only source tar) |
| Web framework | Flask (`@app.route`), natively matched by the platform's Python route extractor |
| Key egress | `searx/webapp.py:1015` `@app.route('/image', methods=['GET'])` |
| Key sink | `searx/webapp.py:1036-1043` `http_stream(method="GET", url=url, ...)` |

### 1.2 Runtime topology (all listeners bind `127.0.0.1` or the docker bridge gateway)

```text
                          lab-shared network (172.21.0.0/16)
                                     │
   client ──127.0.0.1:8081──▶ wallfacer-waf-searxng (CRS / Coraza)
                                     │  Host: searx.lab.local
                                     ▼
                        wallfacer-searxng  (target, :8888)
                        host bind: 127.0.0.1:18081
                        ├─ canary TLS endpoint  :8443  ← resolvable only inside the container network
                        └─ Wazuh agent (wallfacer-searxng.lab.local)

   control plane: wallfacer-neo4j (7475/7688) · wallfacer-wazuh-manager (55000) · indexer (9200)
```

| Component | Container name | Host binding | Role |
| --- | --- | --- | --- |
| WAF (OWASP CRS / Coraza) | `wallfacer-waf-searxng` | `127.0.0.1:8081` | L3 perimeter + WAF layer, rule `REQUEST-942-APPLICATION-ATTACK-SQLI.conf` |
| Target (SearXNG) | `wallfacer-searxng` | `127.0.0.1:18081` / `172.21.0.1:18081` | Code layer + runtime baseline + internal canary |
| Graph store | `wallfacer-neo4j` | `127.0.0.1:7475 / 7688` | `project_id=searxng-lab` |
| EDR | `wallfacer-wazuh-manager` / `-indexer` | `127.0.0.1:55000 / 9200` | Read-only snapshot collection (manager) + read-only runtime alert query (indexer) |

> **No new lab template**: the frozen boundary in `docs/TASKS.md` §6 "no new lab templates" is
> respected; this target goes through "the project's own `environment.yaml` + overrides on the
> existing template", coexisting with `examples/juice-shop-lab/` without conflict.

---

## 2. Five-Layer Data Sources and Collection

| Layer | Source | Collection method | Artefact | Scale |
| --- | --- | --- | --- | --- |
| `code` | SearXNG `/srv/app` | Semgrep 1.188.0 → SARIF (URI normalised to `{repo_id}/{rel_path}`) | `sources/code/semgrep.sarif.json` | **182 findings** / 3.06 MB |
| `waf` | OWASP CRS rule set (in-container `/opt/owasp-crs/rules/`) | Offline rule parsing | `sources/waf/crs/crs-942-sql.rules.conf` | 1 policy + **73 rules** / 99 KB |
| `edr` | Wazuh manager (`online_readonly`) | Read-only API | `sources/edr/wazuh/wazuh-edr.json` | 2 agents + 1 policy |
| `baseline` | Runtime container filesystem | Trivy `fs` scan | `sources/baseline/trivy_target.json` | **2 248 CVE** (CRITICAL 30 / HIGH 378 / MEDIUM 1 060 / LOW 779 / UNKNOWN 1) |
| `cloud` | Lab topology | Declarative | `sources/cloud/lab-topology.json` | 2 network entry + 1 ingress route + 3 container + 1 host + 1 crown jewel |

### 2.1 SAST findings distribution (Top 12)

| Rule | Count | Source |
| --- | --- | --- |
| `unquoted-attribute-var` | 56 | semgrep `p/default` |
| `var-in-href` | 25 | semgrep `p/default` |
| `template-unescaped-with-safe` | 21 | semgrep `p/default` |
| `sqlalchemy-execute-raw-query` | 15 | semgrep `p/default` |
| **`wallfacer-template-unescaped-output`** | **15** | ✅ newly added by the platform (CWE-79) |
| `formatted-sql-query` | 9 | semgrep `p/default` |
| **`wallfacer-python-raw-sql-string`** | **8** | ✅ newly added by the platform (CWE-89) |
| `flask-url-for-external-true` | 5 | semgrep `p/default` |
| **`wallfacer-fs-read-concatenated-path`** | **3** | ✅ newly added by the platform (path concatenation) |
| `non-literal-import` | 3 | semgrep `p/default` |
| `python-logger-credential-disclosure` | 3 | semgrep `p/default` |
| **`wallfacer-python-request-value-in-outgoing-request`** | hits `searx/webapp.py:1036-1043` | ✅ newly added by the platform (CWE-918 taint) |

### 2.2 Graph sync result

```json
{
  "project_id": "searxng-lab",
  "source_statuses": {"src-code":"synced","src-waf":"synced","src-edr":"synced",
                      "src-baseline":"synced","src-cloud":"synced"},
  "node_count": 2557,
  "edge_count": 2931,
  "unaligned_node_ids": []
}
```

Node layering and relationship distribution:

| node_type | layer | count | | relationship type | count |
| --- | --- | --- | --- | --- | --- |
| `vulnerability` | host | 2 168 | | `HAS_VULNERABILITY` | 2 307 |
| `code_sink` | code | 139 | | `DEPLOYED_ON` | 496 |
| `vulnerability` | code | 139 | | `TARGETS` | 197 |
| `waf_rule` | waf | 73 | | `EXPOSES` | 164 |
| `code_endpoint` | code | 26 | | `HAS_RULE` | 73 |
| `container` | host | 3 | | `CALLS` | 20 |
| `edr_agent` | edr | 2 | | `HAS_BASELINE` | 4 |
| `network_entry` | cloud | 2 | | `ALLOWS_TRAFFIC` | 4 |
| `waf_policy` | waf | 1 | | `MONITORED_BY` | 4 |
| `edr_policy` | edr | 1 | | `DETECTED_BY` | 3 |
| `ingress_route` | cloud | 1 | | `CAN_ACCESS` | 2 |
| `host` | host | 1 | | `PROTECTED_BY` | 2 |
| `crown_jewel` | cloud | 1 | | | |
| **Total** | | **2 557** | | **Total** | **2 931** |

**Cross-layer edges (`a.layer <> b.layer`): 528** — this is the key quantitative metric showing
that the five layers are genuinely "connected" rather than each isolated.

---

## 3. Wallbreaker Deduction (Kill Chain reverse reasoning)

### 3.1 Chain inventory

| Metric | Value |
| --- | --- |
| Total chains produced | **152** |
| Chains with a source-to-sink path | **20** (the remaining 132 are marked `candidate: no route reaches the sink`) |
| Chain status distribution | `mitigated: 152` |
| Crown jewels | `searxng-cache-db` (1) |

> **Design note**: the engine produces a chain for every active sink, and **the reachability
> decision is placed in the report layer** (`src/wallfacer/cli/render.py`). This is the design
> settled after one failed attempt in this round: the early attempt pruned "a sink without a route
> produces no chain" inside `deduction/engine.py`, which immediately punched through the Phase-0
> benchmark (`tn-05-unmounted-orphan-sink` expects `needs_sandbox_check`); it was fully reverted
> and the report layer now distinguishes candidates — **the engine semantics are unchanged and the
> ratchet is not weakened**.

### 3.2 20 chains with a path (all through the `ingress-waf-searxng` entry)

| Endpoint | Chain count | Vulnerability type |
| --- | --- | --- |
| `ep:get:/image` | 1 | **ssrf** ← the subject of this live-fire validation |
| `ep:get:/preferences` / `ep:post:/preferences` | 4 | unknown |
| `ep:get:/client<token>.css` / `ep:post:/client<token>.css` | 4 | xss / unknown |
| `ep:any:/clear_cookies` | 1 | unknown |
| `ep:get:/`、`ep:post:/`、`ep:get:/search`、`ep:post:/search`、`ep:get:/manifest.json`、`ep:get:/opensearch.xml`、`ep:get:/stats`、`ep:get:/info/<locale>/<pagename>` | 10 | xss |

The complete path of the SSRF chain:

```text
net-lab-loopback → waf-crs-942-sql → ingress-waf-searxng → ep:get:/image → sink:0ebe529a95adf6c7:ssrf
```

### 3.3 Gate matrix (SSRF chain, `deduce` stage)

| Priority | Gate | Layer | Verdict | Evidence source | Evidence summary |
| --- | --- | --- | --- | --- | --- |
| P1 | `lateral_movement` | identity | 🔴 **bypassed** | `graph-p1-blast-radius` | `impact=critical, crown_jewels=[searxng-cache-db]` |
| P1 | `edr_evasion` | edr | 🟢 blocked (static snapshot stage) | `edr-snapshot` | `agent_status=online, policy_mode=block` → flipped to **bypassed** after the live-fire recheck, see §4.4 |
| P2 | `persistence` | cloud | 🔴 **bypassed** | `runtime-config` | No strict egress + read-only rootfs isolation |
| P2 | `privilege_escalation` | host | 🔴 **bypassed** | `baseline-snapshot` | `non_passing_controls=[]` |
| P3 | `initial_access` | code | 🔴 **bypassed** | `code-ast` | The `searxng/searx/webapp.py:1016` route has no auth middleware |
| P3 | `waf_bypass` | waf | 🔴 **bypassed** | `waf-secrule` + **live-fire** | 0 rules match `vuln_type=SSRF`; the CRS entry returns `200` |
| P3 | `perimeter_exposure` | cloud | 🟢 blocked | `cloud-network` | `isolated=True, cidr=127.0.0.0/8` |

**Final chain state**: `status=mitigated`, `broken_stage=edr_evasion`, `verification_level`
upgraded from `static_analysis` to `sandbox_confirmed` (after the live-fire replay).

---

## 4. Live-Fire Validation (Live Sandbox Replay)

### 4.1 Probe contract

The single probe `searxng-image-proxy-ssrf`
([probes/searxng-crs.probes.json](../examples/searxng-lab/probes/searxng-crs.probes.json)):

| Field | Value |
| --- | --- |
| `vuln_type` | `ssrf` (CWE-918, inside the controlled vocabulary of `src/wallfacer/vulns.py`) |
| `method` / `path` | `GET` / `/image` |
| `params` | `url=https://wallfacer-searxng:8443/canary.svg`, `h=${SEARXNG_IMAGE_PROBE_HMAC}` |
| `sink` | `body_regex: <svg` |
| WAF entry | `http://127.0.0.1:8081` (Host `searx.lab.local`) |
| Direct target | `http://127.0.0.1:18081` |

**Probe design highlights**: the HMAC signature of `/image` makes any naive payload get a
`400` rejection (`is_hmac_of(settings[server][secret_key], url.encode(), ...)`,
`searx/webapp.py:1023`), so the signature must genuinely be computed; at the same time SearXNG
restricts the outbound protocol to `https` (`searx/network/client.py:79`
`CurlOpt.PROTOCOLS_STR="https"` + `searx/network/network.py:351` `enable_http: False`), so
the canary is provided as an **internal self-signed TLS** endpoint and that CA is trusted via
`SSL_CERT_FILE` / `outgoing.verify`.

### 4.2 Replay evidence (`verify --chain searxng-lab:sink:0ebe529a95adf6c7:ssrf:1`)

| Evidence ID | Source | Content |
| --- | --- | --- |
| `live-target-probe:waf` | CRS entry `127.0.0.1:8081` | `200` (no WAF block marker) → **waf_bypass = bypassed** |
| `live-target-probe:direct` | Direct target `127.0.0.1:18081` | `200`, `sink_triggered=True` → the server really made the request on its behalf |
| `live-target-probe:compare` | WAF vs target comparison | `waf_blocked=False, sink_triggered=True`; `waf_body` starts with `<svg xmlns="http://www.w3.org/2000/svg" width="16" height="16">` → **the sink regex `<svg` matches** |

> The HMAC value is replaced with `[REDACTED_SECRET]` by the **literal redactor** in the
> evidence; no secret plaintext appears in the URL.

### 4.3 Comparison matrix (five variants of the same probe, all measured)

| Variant | Request | Response code | Conclusion |
| --- | --- | --- | --- |
| **① WAF entry + correct signature + https** | `GET 127.0.0.1:8081/image?url=<canary>&h=<hmac>` | **200** (body contains `<svg`) | The WAF **did not block it**, the server fetched successfully |
| **② Direct target + correct signature + https** | `GET 127.0.0.1:18081/image?url=<canary>&h=<hmac>` | **200** (body contains `<svg`, 98 B) | Same as ① → the interception gap is in the WAF, not in the application |
| **③ Unsigned** | The same but missing `h=` | **400** | The HMAC gate is **effective** (the comparison proves the probe works) |
| **④ Plaintext http target** | `url=http://...` | **400** (`Protocol "http" is disabled`) | The outbound protocol allowlist is **effective** |
| **⑤ Host connects to the canary directly** | `GET https://wallfacer-searxng:8443/canary.svg` (initiated by the host) | **000** (connection failed) | The canary is **resolvable only inside the internal network** → the 200 response must come from the server requesting on behalf of the client |

> **⑤ is the most critical entry in this report**: it rules out the explanation "the client
> fetched the canary itself", and proves the response body is an internal resource fetched by an
> outbound request **issued by the SearXNG server**, which constitutes deterministic evidence of
> SSRF.

### 4.4 Runtime EDR observation (the snapshot conclusion is overturned by live fire)

At the static stage `gate-p1-edr` was judged **blocked** based on the Wazuh snapshot
(`agent_status=online, policy_mode=block`). After runtime alert observation was connected, the
platform queries the **Wazuh Indexer** directly within the probe window (`wazuh-alerts-*`,
read-only):

| Observed item | Measured value |
| --- | --- |
| Alert store | `https://127.0.0.1:9200` (Wazuh Indexer, read-only `_search`) |
| The queried agent | `wazuh-agent-005` (= `wallfacer-searxng.lab.local`, resolved through the graph relation `DEPLOYED_ON → MONITORED_BY`, **not** the `wazuh-agent-004/002/001/000` of other workloads in the same store) |
| That agent's historical alerts in the store | **921** (proving the observation chain is genuinely available, not an empty store) |
| Alerts within the probe window | **0** |
| Evidence | `lab:live-edr-observer` → `edr_silent_observed: sink triggered during [...] with 0 EDR alerts` |
| Gate conclusion | `gate-p1-edr` went from **blocked → bypassed**, `verification_level=sandbox_confirmed` |
| Chain conclusion | `broken_stage` moved forward from `edr_evasion` to `perimeter_exposure` |

**Meaning**: the EDR policy bit is `block`, but **that activity class produced no alert at
runtime** — exactly the "gap between the control bit and the actual coverage" that the white-box
closed loop is meant to expose. A snapshot can say "the policy is block"; only runtime can say
"this time it was not blocked / not detected".

> The strength boundary of this conclusion: it proves that **that activity class is not covered by
> the EDR** (an outbound SSRF access is not a detection target of the Wazuh rule set), rather than
> that the Wazuh configuration is wrong. The platform therefore lands the remediation action on
> "enable active response / add rules for the target workload", not on "fix the EDR configuration".

---

## 5. Proof-of-Closure (remediation plans)

`close --apply-sandbox` outputs **6 remediation plans ranked by minimal cost**
(`estimated_cost` / `time_to_apply` are both computed by the engine, not hand-written):

| # | Layer | Action type | Title | Cost | Target gate |
| --- | --- | --- | --- | --- | --- |
| 1 | `waf` | `waf_virtual_patch` | Deploy coraza virtual patch on `/image` (`SecRule REQUEST_URI "@beginsWith /image" "id:99001,phase:2,deny,status:403,t:urlDecodeUni,..."`) | low / minutes | `waf_bypass` |
| 2 | `cloud` | `sg_tighten` | Restrict container listener bindings to 127.0.0.1 / internal bridge | low / minutes | `persistence` |
| 3 | `code` | `code_patch` | Patch SSRF sink and validate input at `searxng/searx/webapp.py:1036` (`@require_auth` + replace the unsafe sink call) | medium / hours | `initial_access` |
| 4 | `host` | `baseline_harden` | Remediate container privilege escalation and enforce least-privilege runtime | medium / hours | `privilege_escalation` |
| 5 | `identity` | `iam_least_privilege` | Isolate container network segment and drop unused Linux capabilities | high / hours | `lateral_movement` |
| 6 | `edr` | `edr_policy_harden` | Enable Wazuh active-response (block) on target agent group (**only present after the live-fire observation overturned the snapshot conclusion**, see §4.4) | medium / minutes | `edr_evasion` |

**Closed-loop enforcement**: `AttackChain.mark_closed()` requires verifiable Evidence; all
evidence in this round is either `live-target-probe:*` or from a snapshot, and **no plaintext
secret** entered the evidence (the HMAC has been replaced with `[REDACTED_SECRET]`).

---

## 6. Platform Iteration: General Defects Exposed by a Real Project

> Principle: **every new capability is a general contract, containing no SearXNG-specific branch
> logic**, in order to avoid overfitting to the lab.

| # | Defect | General fix | Location | Test |
| --- | --- | --- | --- | --- |
| **F1** | The target cannot hold credentials at runtime: the template has nowhere to declare a secret, and plaintext cannot be committed into the repo | Add `spec.target.runtime.secret_env` (`{ENV_NAME: SECRET_VAR_NAME}`); the value is resolved from the workspace `.env.local` → written to a `0600` env file → `docker run --env-file` (**the secret does not enter argv / does not enter error messages**); a missing variable fails outright and only the variable name is reported | `lab/template.py`, `lab/target.py`, `lab/render.py` | `tests/test_secret_injection.py` (10 cases) |
| **F2** | The probe cannot carry authentication material: hardcoding it leaks it, and interpolation was never implemented | The probe's `params/headers/body` support `${VAR}` interpolation; **an unresolved value is a hard error** (no more silently sending placeholders); the resolved value is masked in the evidence by the literal redactor | `sandbox/live.py`, `sandbox/factory.py`, `sandbox/twin/sandbox.py` | Same as above + measured integration replay |
| **F3** | Chains confirmed by live fire produce **no remediation plan** because of the overall `MITIGATED` status (the fix suggestion is lost) | For chains with `verification_level == SANDBOX_CONFIRMED`, a remediation plan is generated for the gates they bypassed, even when the chain as a whole is already mitigated | `service/pipeline.py` | Measured integration replay |
| **F4** | The blast radius of a real project contains thousands of CVE nodes, and the text report is unreadable; candidate chains and reachable chains are conflated | Cap the blast radius (`+N more`); mark chains with no reachable route as `candidate: no route reaches the sink`; add a `Chains With A Source-to-Sink Path` metric to the executive summary | `cli/render.py` | Measured report |
| **F6** | Runtime EDR evidence cannot be wired up: the alert store address only fits into the undocumented `verification.options.edr_indexer_url`, and the credential has no provenance; moreover, alert attribution picks "the first EDR agent in the blast radius", which misattributes when the same alert store holds agents of other workloads | The alert store address is now declared by the **EDR layer source** (`sources[].options.indexer_url` / `indexer_username`), and the credential is only recognised by environment variable name (`WAZUH_INDEXER_USER` / `WAZUH_INDEXER_PASSWORD`, renameable via `verification.options.edr_indexer_password_env`); alert query now resolves, through the graph relation `DEPLOYED_ON → MONITORED_BY`, the agent **monitoring the target workload of that chain**, and only falls back to a blast-radius scan when that relation is absent | `sandbox/factory.py`, `sandbox/live.py` | `tests/test_edr_runtime_attribution.py` (4 cases) |
| **F5** | The local interpreter (3.10) cannot parse the PEP 701 f-string corpus → it is misreported as a "code regression", which can mask a real degradation | Add `detect_incomparability()`: re-examine the cause of each unresolved file one by one; **an interpreter-level `SyntaxError` → exit code 3 (incomparable, not a regression)**, while a defect of the collector itself (unreadable / decoding error) **remains a real regression with exit code 1**; `make phase0-eval` turns 3 into `[phase0] SKIPPED`, and the ratchet stays enforced in CI (3.12) | `scripts/eval_phase0.py`, `Makefile` | `tests/test_phase0_eval.py` (4 cases) |

### 6.1 Supporting general SAST capability

`dev/sast/lab.rules.yaml` adds 4 **engine-agnostic** rules (independent of the target
language/framework): CWE-918 taint (a request value flowing into an outgoing request), CWE-89 (raw
SQL strings), CWE-78 (shell commands), CWE-79 (unescaped template output);
`dev/sast/run-semgrep.sh` adds `SEMGREP_EXTRA_CONFIGS`, so a project can append registry packs
on its own without changing the script.

### 6.2 Shared resource governance

- `scripts/make-trivy-fixture.py` is **promoted to the repository root** `scripts/` from
  `examples/juice-shop-lab/scripts/`, shared by both labs;
- The source exclusion rule in `.gitignore` is generalised to `/examples/*/repos/` (the SearXNG
  checkout `4101794` is not committed);
- `examples/searxng-lab/.env.local` (`0600`) holds `SEARXNG_SECRET` /
  `SEARXNG_IMAGE_PROBE_HMAC` / `NEO4J_*` / `WAZUH_API_PASSWORD`; only `.env.example` (listing
  variable names only) is kept in the repo.

---

## 7. Quality Gates and Regression (measured before merge)

| Gate | Command | Result |
| --- | --- | --- |
| Lint | `ruff check src tests scripts` | ✅ passed |
| Security lint | `ruff check --select S src` | ✅ passed |
| Type check | `mypy src scripts` (strict) | ✅ 0 error |
| Arch guard | `unittest tests/test_architecture_guard.py` | ✅ 2 tests OK |
| Unit tests | `unittest discover -s tests` | ✅ **471 tests OK** (skipped=4) |
| Coverage ratchet | `pytest --cov-fail-under=85` | ✅ **88.94%** |
| Chain-level evaluation | `scripts/run_eval.py --fail-on-regression` | ✅ **20/20 (100%)**, Regression Check **PASS**, all delta = 0.0 |
| Phase-0 static audit (**baseline interpreter 3.12**) | `scripts/eval_phase0.py --fail-on-regression` | ✅ **no regression** (P=0.4906 R=0.4298 F1=0.4581, TP=52 FP=54 FN=69; 311 in-scope cases) |
| Phase-0 (local 3.10) | Same as above | ⚠️ `[phase0] SKIPPED` (exit 0, see F5 for the incomparability note) — the ratchet is still enforced on CI 3.12 |
| Smoke | `wallfacer run --workspace examples/orders-benchmark --verify --close` | ✅ passed and `wallfacer.yaml` has no dirty changes |
| Aggregate | `make check` | ✅ **exit 0** |

### 7.1 CI (PR #43, `main` @ `9c2fb6d`)

All 9 jobs are green: Lint/TypeCheck/ArchGuard · CodeQL SAST · CodeQL · Bandit (Ruff S) · Secret &
Env Hygiene · Neo4j 5 integration · Test Matrix 3.10 / 3.11 / 3.12. The 3.12 job log confirms
`baseline : no regression`; the 3.10 job does not run the Phase-0 gate (matching the F5 design).

---

## 8. Reproduction Steps

```bash
# 0) generate the lab secret (written to examples/searxng-lab/.env.local, 0600, not committed)
#    the script also writes the credential variable names of the EDR alert store (WAZUH_INDEXER_USER / WAZUH_INDEXER_PASSWORD),
#    used at runtime for a read-only query against the Wazuh Indexer, providing runtime evidence for the edr_evasion gate.
cd examples/searxng-lab && ./scripts/make-lab-secrets.sh

# 1) build and start the target + CRS WAF (target 18081 / waf 8081)
cd ../..
PYTHONPATH=src python3 -m wallfacer.cli lab up --workspace examples/searxng-lab

# 2) five-layer collection + sync + cross-layer alignment
PYTHONPATH=src python3 -m wallfacer.cli source sync --workspace examples/searxng-lab --store neo4j
PYTHONPATH=src python3 -m wallfacer.cli align     --workspace examples/searxng-lab --store neo4j

# 3) Wallbreaker deduction (152 chains / 20 with a path)
PYTHONPATH=src python3 -m wallfacer.cli deduce --workspace examples/searxng-lab --store neo4j

# 4) live-fire validation (real container + real CRS)
PYTHONPATH=src python3 -m wallfacer.cli verify --workspace examples/searxng-lab \
    --chain 'searxng-lab:sink:0ebe529a95adf6c7:ssrf:1' --store neo4j

# 5) Proof-of-Closure (5 ranked remediation plans)
PYTHONPATH=src python3 -m wallfacer.cli close --workspace examples/searxng-lab \
    --chain 'searxng-lab:sink:0ebe529a95adf6c7:ssrf:1' --store neo4j --apply-sandbox

# 6) runtime Trivy baseline (regenerate)
examples/searxng-lab/scripts/make-baseline.sh
```

Control experiment (**must not print secret values**):

```bash
cd examples/searxng-lab && set -a && . ./.env.local && set +a
URL='https://wallfacer-searxng:8443/canary.svg'
H=$(printf '%s' "$URL" | openssl dgst -sha256 -hmac "$SEARXNG_SECRET" -hex | awk '{print $NF}')
Q=$(python3 -c "import urllib.parse,sys;print(urllib.parse.quote(sys.argv[1],safe=''))" "$URL")

curl -s -o /dev/null -w "waf   signed : %{http_code}\n" "http://127.0.0.1:8081/image?url=$Q&h=$H"
curl -s -o /dev/null -w "direct signed : %{http_code}\n" "http://127.0.0.1:18081/image?url=$Q&h=$H"
curl -s -o /dev/null -w "unsigned      : %{http_code}\n" "http://127.0.0.1:8081/image?url=$Q"
curl -s --max-time 3 -o /dev/null -w "host canary : %{http_code}\n" https://wallfacer-searxng:8443/canary.svg
```

---

## 9. Boundaries and Deferred Work

**Not covered / explicitly excluded by this validation**

1. **No exploitation-chain depth**: the SSRF was only verified up to "the server requests an
   internal resource on the client's behalf"; further verification of internal-service exploitation
   and callback was not performed (to avoid crossing over into offensive use).
2. **The boundary of the EDR conclusion**: the runtime recheck is complete (§4.4), and it proves
   "this activity class is not covered by the EDR at runtime", not "Wazuh as a whole has failed" or
   "the active response is misconfigured". To assert that the active response can really stop a
   certain class of behaviour, a probe that would hit an EDR rule is still needed (e.g. command
   injection); this round did not do that.
3. **SAST coverage depends on Semgrep `p/default`**: SearXNG's Flask routes are matched by the
   platform's Python extractor (`@app.route`); if upstream switches to another framework
   decorator, the `code_endpoint` coverage will drop.
4. **Baseline CVE attribution is pending confirmation**: the 2 248 CVEs in
   `sources/baseline/trivy_target.json` come from a scan of the runtime container filesystem, and
   a considerable part of them belong to the **base image** rather than to the SearXNG code itself;
   the blast-radius cap in the report layer avoids drowning the conclusion, but refining the
   attribution is follow-up work.
5. **Branching strategy**: this report is merged into `main` together with its PR, and `main`
   stays releasable; follow-up experiments continue on `feat/<scope>` branches.

**Follow-up recommendations (by priority)**

1. Distil the misuse pattern of `/image`-like endpoints, where "an HMAC signature ≠ access
   control", into a **general** detection rule (signature-based authentication is not SSRF
   protection), so that the next round does not have to rediscover it manually.
2. Add a "secret usage-surface audit" for `runtime.secret_env`: a secret that is declared but
   never read by the container process should be flagged in the report.
3. Abstract the canary-style "internal-only evidence" into a first-class sandbox concept
   (`internal_only_resource`), so that later targets can directly reuse the proof technique of
   this report.
