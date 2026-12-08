# SearXNG Lab (a real open-source project as the local verification target)

This workspace brings the **real production-grade open-source project**
[SearXNG](https://github.com/searxng/searxng) (metasearch, commit `4101794`) into Wallfacer's
local lab and runs the whole chain:
**SAST → code collection → five-layer graph alignment → Wallbreaker deduction → live-fire probe
verification → remediation plan and closure**.

How it differs from `examples/juice-shop-lab`: Juice Shop is a lab application with
**deliberately planted vulnerabilities**, while SearXNG is a real upstream project — SAST
produces 182 findings on it, of which only 20 have a "route → sink" source-to-sink path, while
the remaining 132 are **candidates that no route can reach**. This is exactly the value of the
white-box loop: separating static noise from the real attack surface.

## Topology (everything binds only to 127.0.0.1 or the docker bridge)

| Component | Address | Notes |
| --- | --- | --- |
| WAF entry | `http://127.0.0.1:8081` (Host: `searx.lab.local`) | OWASP CRS 4.31.0 (ModSecurity) reverse proxy |
| Direct target | `http://127.0.0.1:18081` | SearXNG container (internal 8888) |
| Internal canary | `https://wallfacer-searxng:8443/canary.svg` | a self-signed TLS asset resolvable only inside the container network |
| EDR | `https://127.0.0.1:55000` | Wazuh manager, agent `wallfacer-searxng.lab.local` |
| EDR runtime alert store | `https://127.0.0.1:9200` | Wazuh Indexer (read-only `_search`), queried inside the probe window during live-fire verification |
| Graph | `bolt://127.0.0.1:7688` | Neo4j 5.26.2 |

```
lab-shared (172.21.0.0/16)
  ├── wallfacer-waf-searxng   127.0.0.1:8081  ->  172.21.0.1:18081
  └── wallfacer-searxng       127.0.0.1:18081 ->  :8888 (SearXNG)
                                └── :8443 canary (TLS, reachable from the internal network only)
```

## Five-Layer Sources

| Layer | Source | Artifact |
| --- | --- | --- |
| code | `sources/code/semgrep.sarif.json` | 182 findings (semgrep `p/default` + `p/security-audit` + `p/owasp-top-ten` + `dev/sast/lab.rules.yaml`) |
| waf | `sources/waf/crs/crs-942-sql.rules.conf` | a snapshot of the 942 rules exported from a **running** CRS container |
| edr | `sources/edr/wazuh/wazuh-edr.json` | a read-only Wazuh manager snapshot (agent 005 online / block) |
| host | `sources/baseline/trivy_target.json` | a **runtime** Trivy fs scan (2248 CVEs, including the Python dependencies in the venv) |
| cloud | `sources/cloud/lab-topology.json` | network entry / ingress / containers / hosts / Crown Jewels |

## Real Findings (with evidence)

### 1. SSRF: the `/image` image proxy (CWE-918) — **confirmed reachable by live fire, no WAF coverage**

- Source: `searxng/searx/webapp.py:1015-1043` (`@app.route('/image')` →
  `http_stream(url=url, ...)`);
- SAST: hit by the **generic** taint rule
  `wallfacer-python-request-value-in-outgoing-request` (CWE-918);
- Route binding: `ep:get:/image` → `sink:...:ssrf` (the function body in the same file
  contains the sink — a deterministic platform binding);
- Live fire: the direct target returns `200 image/svg+xml` and the response body is
  **internal-network-only** canary content (`body_regex='<svg'` matches)
  → the server really made the request on the attacker's behalf; the host's own
  `curl https://wallfacer-searxng:8443/...` returns `000` (DNS unreachable), which is
  evidence of an internal fetch that cannot be reproduced directly from outside;
- Boundary: the `waf_bypass` gate is **bypassed** — CRS 942 (the SQLi rule set) has **0 rules**
  for SSRF, and `initial_access` is bypassed too (`/image` has no auth middleware).

### 2. Two controls proven effective by measurement (evidence too, not verbal conclusions)

| Comparison | Result | Meaning |
| --- | --- | --- |
| Correct signature + `https://` internal address | `200` + canary body | the sink is reachable |
| **No signature** (`h` missing/wrong) | `400` | the HMAC gate works |
| Correct signature but a plaintext `http://` address | `400` (log `Protocol "http" is disabled`) | upstream `outgoing.enable_http=false` allows https egress only |

### 3. The EDR Snapshot Conclusion Is Overturned by Runtime Evidence

- At the static stage, `gate-p1-edr` is judged **blocked** based on the Wazuh snapshot
  (agent 005 `online`, policy `block`);
- At the live-fire stage the platform **read-only** queries the Wazuh Indexer
  (`wazuh-alerts-*`) inside the probe window, and the graph relation
  `DEPLOYED_ON → MONITORED_BY` resolves the agent precisely to
  `wazuh-agent-005` (the same store serves
  4 other agents, so attributing by "first in the blast radius" would misattribute);
- That agent's store holds **921** historical alerts (proving the observation chain really
  works), but **0 within the probe window** → evidence `edr_silent_observed`;
- The gate flips from **blocked to bypassed** (`sandbox_confirmed`), the chain's `broken_stage`
  moves forward from `edr_evasion` to `perimeter_exposure`, and the remediation plan gains
  `edr_policy_harden`.

> Conclusion boundary: this proves that **this activity category is not covered by the EDR**, not
> that the Wazuh configuration is wrong.

### 4. Separating SAST Noise From the Real Attack Surface

- 182 findings → 152 Kill Chains, of which **20 carry a source-to-sink path** and 132 are
  "sinks that no route can reach";
- The platform keeps the Phase-0 baseline semantics unchanged (orphan sinks still produce
  chains), but at the report layer it marks the latter as
  `candidate: no route reaches the sink`, and reports the
  `Chains With A Source-to-Sink Path` metric in the executive summary;
- Template-level XSS (15 items such as `result.content|safe`) belongs to the engine's content
  surface, is **not request-reachable**, and also falls into the candidate area.

## Reproduction

```bash
# 1) Secret environment (plaintext only into .env.local, 0600, not committed)
examples/searxng-lab/scripts/make-lab-secrets.sh

# 2) Build and start the target + WAF (source cloned to examples/searxng-lab/repos/searxng, not committed)
PYTHONPATH=src python3 -m wallfacer.cli lab up --workspace examples/searxng-lab

# 3) Five-layer collection + graph sync
PYTHONPATH=src python3 -m wallfacer.cli source sync --workspace examples/searxng-lab --store neo4j
PYTHONPATH=src python3 -m wallfacer.cli align   --workspace examples/searxng-lab --store neo4j

# 4) Deduction → live-fire verification → closure
PYTHONPATH=src python3 -m wallfacer.cli deduce --workspace examples/searxng-lab --store neo4j
PYTHONPATH=src python3 -m wallfacer.cli verify  --workspace examples/searxng-lab \
    --chain 'searxng-lab:sink:0ebe529a95adf6c7:ssrf:1' --store neo4j
PYTHONPATH=src python3 -m wallfacer.cli close   --workspace examples/searxng-lab \
    --chain 'searxng-lab:sink:0ebe529a95adf6c7:ssrf:1' --store neo4j

# 5) Regenerate the baseline (runtime Trivy fs)
examples/searxng-lab/scripts/make-baseline.sh
```

## Secret Handling

- `environment.yaml` only names variables:
  `runtime.secret_env: {SEARXNG_SECRET: SEARXNG_SECRET}`;
- The platform resolves the values and writes them into a `0600` env file, injected with
  `docker run --env-file` — **the secret never enters argv, never enters logs**;
- The probe file contains `${SEARXNG_IMAGE_PROBE_HMAC}`, resolved at runtime from
  `.env.local`; the resolved value is redacted in the evidence;
- `.env.local` is not committed (`.gitignore` covers `.env.*`), and `.env.example` only lists
  variable names;
- The Wazuh Indexer read-only credentials (`WAZUH_INDEXER_USER` / `WAZUH_INDEXER_PASSWORD`)
  likewise go only into `.env.local`; the manifest only records the alert store address
  (`indexer_url`).

## Directory

```
examples/searxng-lab/
├── environment.yaml           # the verification environment description shipped with the project (container target + CRS WAF)
├── wallfacer.yaml             # five-layer sources / deployment bindings / probe contract
├── compose/crs-proxy.compose.yml
├── probes/searxng-crs.probes.json
├── scripts/make-lab-secrets.sh
├── scripts/make-baseline.sh
└── sources/{code,waf,edr,baseline,cloud}/
```
