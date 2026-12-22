# Gogs Lab (a real upstream release verified without touching its code)

This workspace brings a **real upstream product** into the Wallfacer lab:
[Gogs](https://github.com/gogs/gogs) `v0.14.4`, the self-hosted Git service.

What makes this lab different from the other three:

| Property | This lab |
| --- | --- |
| Workload | The **official release binary** of Gogs `v0.14.4`, installed on a plain Ubuntu 24.04 base exactly like the upstream server guide describes it |
| Application code | **Never modified.** No patch, no instrumentation, no injected endpoint; the release archive is pinned to the upstream `sha256` and the running binary is hashed by the regression harness |
| EDR | The Wazuh agent is **baked into the target image**, so the workload carries its own EDR coverage |
| WAF | A live OWASP CRS (ModSecurity) proxy in front of the target, read-only snapshot exported from the running container |
| Purpose | A **stage regression** of the platform itself on a real, unmodified product |

The lab answers one question: *does the white-box loop still hold when the target is a
product we did not write, deploy in our own way, and are not allowed to patch?*

## Topology (everything binds only to 127.0.0.1 or the docker bridge)

| Component | Address | Notes |
| --- | --- | --- |
| WAF entry | `http://127.0.0.1:8082` (Host: `gogs.lab.local`) | OWASP CRS 4.31.0 (ModSecurity) reverse proxy |
| Direct target | `http://127.0.0.1:18082` | Gogs release on the container, internal port 3000 |
| Git over SSH | `127.0.0.1:18022` | the built-in SSH server of the release, internal port 2222 |
| EDR | `https://127.0.0.1:55000` | Wazuh manager, agent `wallfacer-gogs.lab.local` |
| EDR runtime alert store | `https://127.0.0.1:9200` | Wazuh Indexer (read-only `_search`) |
| Graph | `bolt://127.0.0.1:7688` | Neo4j 5.26.2 |

```
lab-shared (172.21.0.0/16)
  ├── wallfacer-waf-gogs   127.0.0.1:8082  ->  172.21.0.1:18082
  └── wallfacer-gogs       127.0.0.1:18082 ->  :3000 (Gogs v0.14.4 release)
                           127.0.0.1:18022 ->  :2222 (built-in SSH server)
```

## The target

| Property | Value |
| --- | --- |
| Project | [gogs/gogs](https://github.com/gogs/gogs) `v0.14.4` (build commit `ee8f68306c6b8631fb9c3bb9753331affb8b8af4`) |
| Artifact | `https://dl.gogs.io/0.14.4/gogs_v0.14.4_linux_amd64.tar.gz`, archive `sha256 9ee864cb...b258d0` (upstream checksum file), binary `sha256 0eab3a38...901b` |
| Runtime | `gogs web` on a plain Ubuntu 24.04 base, SQLite database, work directory `/data/gogs` |
| Deployment form | server-style: release binary + rendered `app.ini` + a named volume for the work directory |
| EDR | `wazuh-agent 4.14.11` baked into the image, enrolled against the lab manager on first start |
| Router | Macaron (`gopkg.in/macaron.v1`) — a router family the Go extractor does not model natively |

## The five layers

| Layer | Source | Artifact |
| --- | --- | --- |
| code | `sources/code/semgrep.sarif.json` | 255 findings (semgrep `p/default` + `p/security-audit` + `p/golang` + `dev/sast/lab.rules.yaml`) |
| waf | `sources/waf/crs/` + `sources/waf/modsecurity.conf` | the OWASP CRS 4.31.0 rules exported read-only from the **running** proxy |
| edr | `sources/edr/wazuh/wazuh-edr.json` | a read-only Wazuh manager snapshot, refreshed with `wallfacer source pull` |
| host | `sources/baseline/trivy_target.json` | a runtime Trivy fs scan of the running container (91 CVEs) |
| cloud | `sources/cloud/lab-topology.json` | network entry / ingress / containers / hosts / crown jewels |

## Reproduction

```bash
# 1) Secrets (plaintext only into .env.local, 0600, never committed)
examples/gogs-lab/scripts/make-lab-secrets.sh

# 2) Build the target image (Ubuntu base + official release + baked-in agent)
docker build -t wallfacer-gogs-target:0.14.4 -f examples/gogs-lab/target/Dockerfile examples/gogs-lab

# 3) Start the WAF entry and the target
examples/gogs-lab/scripts/up.sh

# 4) Collect the five layers and align them into the graph
PYTHONPATH=src python3 -m wallfacer.cli source pull --workspace examples/gogs-lab --source src-edr
PYTHONPATH=src python3 -m wallfacer.cli source sync --workspace examples/gogs-lab --store neo4j
PYTHONPATH=src python3 -m wallfacer.cli align   --workspace examples/gogs-lab --store neo4j

# 5) Deduction, live-fire verification and closure
PYTHONPATH=src python3 -m wallfacer.cli deduce --workspace examples/gogs-lab --store neo4j
PYTHONPATH=src python3 -m wallfacer.cli verify --workspace examples/gogs-lab --store neo4j \
    --chain 'gogs-lab:sink:ba56c361a797c980:xss:1'
PYTHONPATH=src python3 -m wallfacer.cli close  --workspace examples/gogs-lab --store neo4j \
    --chain 'gogs-lab:sink:ba56c361a797c980:xss:1'

# 6) The stage regression harness (hard invariants + known defect markers)
examples/gogs-lab/scripts/run-zero-probe-regression.sh
```

## The probes

The probe contract (`probes/gogs-crs.probes.json`) only uses routes that the
**unmodified** release already exposes. Every probe is replayed against the WAF
entry and against the direct target, so the engine can tell a blocked request
from a request that reached the application.

| Probe | Route | Sink predicate | Observed |
| --- | --- | --- | --- |
| `gogs-home-root-query` | `GET /` | the parameter is reflected unchanged | WAF `403`, direct `200` (not reflected) |
| `gogs-markdown-api-script-tag` | `POST /api/v1/markdown` | the rendered answer contains the script element | WAF `403`, direct `200` (sanitised) |
| `gogs-markdown-api-img-onerror` | `POST /api/v1/markdown` | the rendered answer contains the event handler | WAF `403`, direct `200` (sanitised) |

Each probe carries a **benign control**, so a missing sink match is a property of
the application and not a connectivity artifact.

## Secret handling

- `wallfacer.yaml` only names variables: `${GOGS_ADMIN_USER}`, `${GOGS_ADMIN_PASSWORD}`, ... — never a credential;
- the administrator password of the target is generated into `.env.local` (`0600`, git-ignored);
- the Wazuh API and indexer credentials stay in `.env.local` as well; the manifest only records the read-only endpoints;
- the server secret of the release is generated inside the container on first start and kept in the work directory volume.

## Directory

```
examples/gogs-lab/
├── wallfacer.yaml                     # five-layer sources / deployment binding / verification options
├── target/Dockerfile                  # Ubuntu base + official release (sha256 pinned) + baked-in Wazuh agent
├── target/entrypoint.sh               # enrolment, configuration rendering, start of the release
├── target/app.ini.template            # deployment configuration of the release
├── compose/gogs-target.compose.yml    # the target container
├── compose/crs-proxy.compose.yml      # the WAF entry
├── probes/gogs-crs.probes.json        # the live probe contract of the lab
├── scripts/                           # start/stop, secrets, baseline, WAF snapshot, regression harness
└── sources/{code,waf,edr,baseline,cloud}/
```

The measured result of this lab is archived in
[docs/GOGS_LAB_REPORT.md](../../docs/GOGS_LAB_REPORT.md).
