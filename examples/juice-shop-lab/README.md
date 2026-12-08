# Juice Shop Lab (container target + CRS WAF + Wazuh EDR + Neo4j)

This is the **live-fire verification workspace** of Cyber Wallfacer: a real, runnable lab that
feeds the five-layer sources — "code → WAF → baseline → cloud topology → EDR" — into the graph,
lets Wallbreaker run a Kill Chain reverse deduction over it, and closes the loop with
live-fire requests.

It belongs to the **L2 compose rehearsal tier + L3 live-fire elements** of the layering in
[docs/SANDBOX_PLAN.md](../../docs/SANDBOX_PLAN.md):

- **L2 rehearsal part** (reproducible, no SafeLine dependency): a CRS WAF proxy + a Juice Shop
  target container — two containers run the whole chain.
- **L3 live-fire part** (optional): the Wazuh manager/indexer and Neo4j are the full stack,
  **managed by the project's own builder**, and do not enter CI.

## Five-Layer Sources

| Source | Layer | Collection method | On-disk location |
| --- | --- | --- | --- |
| `src-code` | code | offline snapshot (semgrep SARIF, 46 findings, including the SQLi sink at `routes/search.ts:23`) | `sources/code/semgrep.sarif.json` |
| `src-waf` | waf | offline snapshot (the real `SecRule` text exported from a running CRS container) | `sources/waf/crs/crs-942-sql.rules.conf` |
| `src-baseline` | host | offline snapshot (trivy: runtime filesystem vulnerabilities + image Dockerfile misconfig) | `sources/baseline/trivy_target.json` |
| `src-cloud` | cloud | offline snapshot (container-tier topology: entries, containers, hosts, Crown Jewels and edges) | `sources/cloud/lab-topology.json` |
| `src-edr` | edr | **online read-only** (Wazuh API: agent status / policy mode / tactics coverage) | `sources/edr/wazuh/wazuh-edr.json` |

## The Two WAF Backend Tiers

| profile | backend | when to use |
| --- | --- | --- |
| `probes/juice-shop-crs.probes.json` | OWASP CRS (ModSecurity) proxy `127.0.0.1:8080` | **the default tier for this workspace**, no SafeLine needed |
| `probes/juice-shop.probes.json` | SafeLine CE tengine `127.0.0.1:8080` | the L3 live-fire profile, requires SafeLine to actually be deployed |

The two profiles share the **same payloads, the same sink criteria and the same verdict
semantics**; only `waf.base_url` and `block_markers` differ — which is exactly what
`SANDBOX_PLAN` S2-5 / G2 asks for: "the criteria are declared by the profile". The live snapshot
of the SafeLine control plane lives in `archive/safeline-live/` and is **not collected** (it
would otherwise pollute the graph like a stale protection-app snapshot).

## Reproduction

```bash
cd cyber-wallfacer && export PYTHONPATH=src

# 0. Credentials: only variable names, plaintext only goes into .env.local (0600)
cp examples/juice-shop-lab/.env.example examples/juice-shop-lab/.env.local
chmod 600 examples/juice-shop-lab/.env.local

# 1. Target image (the Wazuh agent is pre-installed into the image, see target/Dockerfile)
cd examples/juice-shop-lab/target
curl -fsSL -o wazuh-agent_4.14.11-1_amd64.deb \
  https://packages.wazuh.com/4.x/apt/pool/main/w/wazuh-agent/wazuh-agent_4.14.11-1_amd64.deb
docker build -t wallfacer-target-agent:4.14.11 .
cd -

# 2. Wazuh indexer certificates (a fresh clone must run this once)
#    The certificates are not committed (.pem/.key are secret files) but compose
#    bind-mounts them, so without this step the Wazuh stack cannot start.
examples/juice-shop-lab/scripts/lab-wazuh-certs.sh

# 3. Bring up the environment: Neo4j + Wazuh + CRS WAF + Juice Shop target
python3 -m wallfacer.cli lab up     --workspace examples/juice-shop-lab
python3 -m wallfacer.cli lab status --workspace examples/juice-shop-lab

# 4. Collection → graph → cross-layer alignment → deduction → live-fire verification → closure
python3 -m wallfacer.cli source pull --workspace examples/juice-shop-lab
python3 -m wallfacer.cli source sync --workspace examples/juice-shop-lab --store neo4j
python3 -m wallfacer.cli align       --workspace examples/juice-shop-lab --store neo4j
python3 -m wallfacer.cli run --workspace examples/juice-shop-lab --store neo4j \
    --verify --close --sandbox live --format json
```

> `align` is an **independent step**: `source sync` only turns each source's snapshot into
> nodes and same-layer edges; the cross-layer alignment (EDR agent ↔ host, topology ↔ WAF
> policy) needs a separate `align` run, otherwise `gate-p1-edr` / `gate-p3-perimeter` stay at
> `UNKNOWN`.

## Wazuh Agent: Baked Into the Image, Not Installed by Hand at Runtime

`target/Dockerfile` pre-installs the agent into the target image, and `target/entrypoint.sh`
does the following on first startup:

1. use `WAZUH_MANAGER` to rewrite the manager address in `ossec.conf` (the placeholder is
   `MANAGER_IP`);
2. if `/var/ossec/etc/client.keys` is empty, register with `agent-auth` (the manager's authd
   runs `use_password=no`, so no shared key is needed);
3. after `wazuh-control start`, hand over to the lab's own startup script with `exec "$@"`.

`environment.yaml` mounts the whole `/var/ossec/etc` as the named volume
`wallfacer-target-ossec-etc`, so **client.keys survives a rebuild** and a rebuilt container
does not register a second time.

If a stale agent record with the same name is left on the manager (Wazuh authd refuses a second
registration under the same name — that is by design), clear it on the host:

```bash
examples/juice-shop-lab/scripts/lab-reset-agent.sh          # default wallfacer-target.lab.local
docker exec wallfacer-wazuh-manager /var/ossec/bin/manage_agents -l
```

This is an operational action against the manager **the project itself declared**; the
`collectors/live/wazuh.py` collector stays read-only throughout (one login + a few GETs).

## Baseline Evidence

`sources/baseline/trivy_target.json` is a **runtime** baseline, not a base-image baseline:

- vulnerability part: `trivy fs --scanners vuln` against the real filesystem of the running
  container, 2370 OS CVEs (the base image has only 64);
- configuration part: `trivy config` scans the target image's Dockerfile, `DS-0002 FAIL HIGH`
  (Image user should not be root), `DS-0026 FAIL LOW` (No HEALTHCHECK defined).

The raw trivy report carries a description and a reference link for every vulnerability, which
is too large; the repository keeps only the fields the collector really consumes. To regenerate
it:

```bash
python3 scripts/make-trivy-fixture.py /tmp/trivy-merged.json \
    examples/juice-shop-lab/sources/baseline/trivy_target.json
```

## Verdicts Can Flip (Not Fake Evidence That Is Always Blocked)

Switch the CRS rule engine to `DetectionOnly` (`environment.yaml` with `WAF_RULE_ENGINE`), and
the same probe goes from 403 to 200:

| Mode | WAF entry | Direct | Gate verdict | Chain status |
| --- | --- | --- | --- | --- |
| `On` | 403 | 200 + sink triggered | `blocked` / `sandbox_confirmed` | `mitigated` |
| `DetectionOnly` | 200 | 200 + sink triggered | `bypassed` / `sandbox_confirmed` | `needs_sandbox_check` |

This side-by-side comparison shows that the verdict comes from a **real block**, not from the
coincidence of the WAF probe always returning 403.

## Current Measured Conclusions (2026-12-07)

- **all 43 chains are `mitigated`**; the graph holds 2455 nodes / 2892 edges / 43 chains, and
  `align` leaves `unaligned_after` empty.
- `gate-p1-edr`: 43 `blocked` — agent `wazuh-agent-004` online, `policy_mode=block`,
  `active_response_enforcing=true`.
- `gate-p3-waf`: 1 `blocked` / `sandbox_confirmed` (live-fire: WAF 403 + direct sink
  triggered, items=46 ≥ threshold 5), 39 `bypassed` are **static rule candidates** (CRS 942
  family hits), 3 `unknown`.
- `gate-p3-perimeter`: 11 `blocked` (`net-lab-loopback` is loopback-only and isolated),
  32 `unknown`.
- `gate-p2-priv-esc`: 43 `bypassed`; the failing items are `DS-0002` / `DS-0026` from the
  baseline.

The full record is in [docs/LAB_ENV_REPRODUCTION.md](../../docs/LAB_ENV_REPRODUCTION.md) §6.

## Known Constraints

- SafeLine CE is not deployed: in `environment.yaml` it is `external: true` and has **no
  `site`**, so the builder only reports `external` and never modifies any external control
  plane.
- The probes only cover SQLi (`/rest/products/search`); the remaining sinks (path traversal /
  code exec / XSS) keep a static verdict by design.
- The EDR snapshot only reflects agent coverage, policy mode and tactics coverage; it contains
  no concrete alert events (indexer event retrieval has not been done yet).
- The container IP changes with every rebuild, so the `sources/cloud/lab-topology.json`
  `172.21.0.3` must match `docker inspect`, otherwise the EDR alignment mismatches.
