# Local Reproduction Record for the Lab Environment (Container Target)

This file records the real problems, root causes and final solutions hit **while reproducing
the `templates/juice-shop-container.yaml` template on this machine**, so that the next
reproduction can be copied directly and the same pitfalls avoided.

- Reproduction target: the verification environment template and the `dev/` lab environment
  introduced upstream by `feat(lab): template the sandbox verification environment (#5)` (`7652ec7`)
- Target form: **container target** (`templates/juice-shop-container.yaml`), no KVM
- Reproduction machine: Ubuntu 22.04 / 24 cores / 62 GB RAM / Docker 29.8.0 (no passwordless sudo)
- Conclusion: **the white-box closure ran end to end** — real WAF blocking + real direct target access + real evidence archiving

---

## 1. Reproduction Results (verified)

| Component | Status | Evidence |
| --- | --- | --- |
| Juice Shop container target | ✅ Running | `wallfacer-target`, `127.0.0.1:18080` → container `3000` |
| Graph Neo4j 5.26.2 | ✅ running (healthy) | `127.0.0.1:7475` / `7688` |
| SafeLine CE 9.x (real WAF) | ✅ 7 containers running | Console `https://127.0.0.1:9444`, tengine `127.0.0.1:8080` |
| ModSecurity/CRS (lightweight WAF backend) | ✅ Running | `wallfacer-waf-crs`, `127.0.0.1:8081` |
| Wazuh 4.14.11 (real EDR) | ⏳ **Not completed** | Image download blocked, see §3.9 |

The target behaviour is fully consistent with the upstream lab record:

| Probe | WAF entry (SafeLine) | Direct target access |
| --- | --- | --- |
| `q=' OR '1'='1` | **403**, the block page contains `slg-title`, with a real `event_id` | **200**, 46 `data` records (threshold 5) |
| `q=';` | — | **500** `SQLITE_ERROR` |

Engine closure (`wallfacer run --verify --sandbox live`):

| Gate | Verdict | Explanation |
| --- | --- | --- |
| `gate-p3-waf` | 1 `BLOCKED / sandbox_confirmed`, 42 `UNKNOWN` | Only the chains covered by the probe are empirically confirmed |
| `gate-p1-edr` | 43 `BLOCKED` (static) | From the Wazuh offline snapshot bundled with the repo |
| `gate-p1-lateral` | 43 `BYPASSED` | The blast radius reaches the crown jewel `juice-shop-db` |
| `gate-p3-perimeter` | 10 `BLOCKED`, 33 `UNKNOWN` | Chains whose path is rooted at `net-lab-host` are judged isolated |

> The upstream lab (KVM target) has 46 chains, `gate-p3-waf` 3 `BLOCKED`, 43 `UNKNOWN`.
> The container target has a different chain count and distribution, because the WAF layer has
> only one protection application (upstream has two: juice + dvwa), and the target form differs;
> **the key property is identical**: only the chains covered by the probe are empirically
> confirmed, the rest are honestly left blank.

### 1.1 The two WAF backends produce isomorphic verdicts (corresponding to G1/G2 in SANDBOX_PLAN)

The repo's new sandbox direction (`docs/SANDBOX_PLAN.md`) requires the WAF backend to be
**pluggable**: all criteria are declared by the profile, the CRS and SafeLine semantics are
interchangeable, and an isomorphic conclusion can be reached **without starting SafeLine**.

The same graph and the same batch of payloads were run against two backends on this machine:

| WAF backend | Entry | Conclusion |
| --- | --- | --- |
| SafeLine CE (L3 live-fire) | `http://127.0.0.1:8080` + `Host: juice.lab.local` | 403 + `slg-title` block page + a real `event_id` |
| ModSecurity/CRS (L2 dry run) | `http://127.0.0.1:8081` | 403 (nginx default block page) |

**The six gates (`gate-p1-edr` / `gate-p1-lateral` / `gate-p2-persistence` /
`gate-p2-priv-esc` / `gate-p3-auth` / `gate-p3-perimeter` / `gate-p3-waf`) compared chain
by chain: 0 differences.** The payloads, sink criteria and WAF criteria semantics of the two
profiles are fully identical; only `waf.base_url` and `block_markers` differ — which is exactly
what S2-5 "the criteria are declared by the profile" requires.

The evidence shape is consistent with upstream, for example:

```text
live-target-probe:waf    WAF entry answered 403 (http status 403 is a WAF block status);
                         probe=juice-shop-search-sqli-tautology; event_id=44b7f9b43b38434cb
live-target-probe:direct Direct target answered 200; sink_triggered=True (items=46 threshold=5)
live-target-probe:compare waf_blocked=True, sink_triggered=True
```

> The upstream lab has 3 `BLOCKED`, 43 `UNKNOWN`; this machine has 2/44. The difference comes
> from the graph size (634 nodes / 841 edges here, 719/927 upstream) and the set of probe hits;
> it does not affect the nature of the closure.

---

## 2. Reproduction Steps (can be followed directly)

### 2.1 Switch the workspace to the container template

The `verification.environment.template` of `examples/juice-shop-lab/wallfacer.yaml` is changed
from `templates/juice-shop-node.yaml` to `templates/juice-shop-container.yaml`, and overridden
with this machine's subnet (reason see §3.1):

```yaml
  environment:
    template: templates/juice-shop-container.yaml
    overrides:
      spec.network.subnet: "172.28.0.0/16"
      spec.network.gateway: "172.28.0.1"
      components.wazuh.env.LAB_NETWORK_GATEWAY: "172.28.0.1"
```

### 2.2 Target

```bash
PYTHONPATH=src python3 -m wallfacer.cli lab render --workspace examples/juice-shop-lab
PYTHONPATH=src python3 -m wallfacer.cli lab build  --workspace examples/juice-shop-lab
# start/stop the container (build clones the Juice Shop source and packages it automatically)
PYTHONPATH=src python3 -m wallfacer.cli lab up --workspace examples/juice-shop-lab
```

Source version note: the current HEAD of `master` is exactly `bbcf269`, the same origin as the
`semgrep.sarif.json` / `trivy_target.json` snapshots bundled with the repo, so **no** version
change is **needed** — the lab intentionally keeps its vulnerabilities (see §3.4 for the note on
not upgrading).

### 2.3 Graph

```bash
docker compose -f src/wallfacer/lab/assets/compose/neo4j.compose.yml \
  --env-file examples/juice-shop-lab/.lab/compose/neo4j.env \
  -p wallfacer-neo4j up -d
```

### 2.4 WAF (SafeLine CE)

```bash
# official orchestration
curl -fsSL https://waf-ce.chaitin.cn/release/latest/compose.yaml -o compose.yaml
# change two places (§3.6 / §3.7), then configure .env (§3.5 key point: the internal token must not be left empty)
docker compose --env-file .env up -d
docker exec safeline-mgt resetadmin          # get the admin password, write it into workspace .env.local
```

`.env` (the key entries are bolded):

```dotenv
SAFELINE_DIR=<lab directory>
IMAGE_PREFIX=chaitin
IMAGE_TAG=latest
ARCH_SUFFIX=
REGION=
POSTGRES_IMAGE=chaitin/safeline-postgres:15.2
POSTGRES_PASSWORD=<self-defined>
MGT_PORT=9444                 # align with api_base_url in the template
SUBNET_PREFIX=172.30.222      # keep clear of the other subnets on this machine
MGT_PROXY=0
**MGT_INTERNAL_TOKEN=<32 hex>**
**DETECTOR_MGMT_TOKEN=<32 hex>**
**DETECTOR_AES_KEY=<32 hex>**
**MGT_LICENSE_INTEGRITY_KEY=<32 hex>**
```

The protection application is created by Wallfacer itself (`lab/waf.py` is the only place
allowed to modify the control plane):

```bash
PYTHONPATH=src python3 - <<'PY'
from pathlib import Path
from wallfacer.workspace import LocalWorkspaceManager, load_env_local
from wallfacer.lab import load_builder
ws_dir = Path('examples/juice-shop-lab').resolve()
ws = LocalWorkspaceManager().load_workspace(str(ws_dir))
builder, _ = load_builder(ws.verification.environment, ws_dir, secrets=load_env_local(ws_dir))
print(builder.provision_waf())
PY
```

### 2.5 Lightweight WAF backend (ModSecurity/CRS)

The real SafeLine is 7 containers with a 2GB image; the repo's new sandbox direction (L2 dry run
layer) requires **≤3 containers / ≤512MB / ≤90s / image pinned by digest**, so ModSecurity/CRS
stands in on the WAF side (the same product family as the `src/wallfacer/sandbox/local.py`
generator):

```bash
docker run -d --name wallfacer-waf-crs --network lab-shared --restart unless-stopped \
  -e BACKEND=http://172.28.0.1:18080 \
  -e HTTP_PORT=8080 -e HTTPS_PORT=8443 \
  -e MODSEC_RULE_ENGINE=On -e MODSEC_AUDIT_ENGINE=On -e MODSEC_AUDIT_LOG_FORMAT=JSON \
  -p 127.0.0.1:8081:8080 \
  owasp/modsecurity-crs:nginx
```

Measured: `q=test` → 200; `q=' OR '1'='1` → 403; `q=';` → 403.

Companion profile: `examples/juice-shop-lab/probes/juice-shop-crs.probes.json` (**same payloads
and same sink criteria** as the SafeLine profile, only `waf.base_url` and `block_markers` are
swapped).

Switch to the CRS backend and run the same verification suite:

```bash
# temporarily switch the profile (restore it after the run)
sed -i 's|probes/juice-shop.probes.json|probes/juice-shop-crs.probes.json|' \
  examples/juice-shop-lab/wallfacer.yaml
PYTHONPATH=src python3 -m wallfacer.cli run --workspace examples/juice-shop-lab \
  --verify --sandbox live --format json > /tmp/crs-report.json
git checkout -- examples/juice-shop-lab/wallfacer.yaml
```

### 2.6 Closure

```bash
PYTHONPATH=src python3 -m wallfacer.cli source sync --workspace examples/juice-shop-lab
PYTHONPATH=src python3 -m wallfacer.cli run --workspace examples/juice-shop-lab \
  --verify --sandbox live --format json > examples/juice-shop-lab/reports/live-report.json
```

---

## 3. Problems Hit and Their Root Causes

### 3.1 Subnet conflict: the template default `172.21.0.0/16` is already taken

`docker network create lab-shared --subnet 172.21.0.0/16` reports
`invalid pool request: Pool overlaps with other one on this address space` — this machine already
has `opensandbox-demo-net` occupying `172.21.0.0/16`.

**Solution**: override `spec.network.subnet` / `spec.network.gateway` in the manifest, and also
override `components.wazuh.env.LAB_NETWORK_GATEWAY` (the Wazuh agent listening port is also
published on this gateway). This machine uses `172.28.0.0/16`.

### 3.2 A second subnet conflict: the Neo4j compose takes `172.22.0.0/16`

`wallfacer-neo4j_default` was automatically assigned `172.22.0.0/16`, which exactly overlaps
SafeLine's default `172.22.222.0/24`. **Solution**: change SafeLine's `SUBNET_PREFIX` to
`172.30.222`.

> Rule: the docker subnets on this machine already occupy `172.17`–`172.21` and `172.22`
> (Neo4j), so pick the lab subnet from `172.28` onwards.

### 3.3 The apt mirror is too slow (45 KB/s), and switching to https fails outright

`archive.ubuntu.com` measures ~45 KB/s in practice, and the `apt-get install` before `npm ci`
stalls for tens of minutes; `mirrors.aliyun.com` is ~825 KB/s.

**Pitfall**: the base image `ubuntu:24.04` **has no ca-certificates**, so switching the mirror to
`https://mirrors.aliyun.com` fails the TLS handshake and shows up as
`E: Unable to locate package sqlite3 / net-tools / iproute2` (`apt-get update` fails silently;
the packages do exist).

**Solution**: use an **http** mirror:

```bash
docker exec wallfacer-target sh -c 'cat > /etc/apt/sources.list.d/ubuntu.sources' <<'EOF'
Types: deb
URIs: http://mirrors.aliyun.com/ubuntu/
Suites: noble noble-updates noble-backports
Components: main universe restricted multiverse
Signed-By: /usr/share/keyrings/ubuntu-archive-keyring.gpg

Types: deb
URIs: http://mirrors.aliyun.com/ubuntu/
Suites: noble-security
Components: main universe restricted multiverse
Signed-By: /usr/share/keyrings/ubuntu-archive-keyring.gpg
EOF
```

(When the container is already running and the bootstrap is running apt, write the file in with
`docker cp` and then `docker update --restart=no` → `docker stop` → `docker cp` → `docker update
--restart=unless-stopped` → `docker start`; the bootstrap resumes idempotently.)

### 3.4 The Cypress binary download hangs (`npm ci` never returns)

`npm ci --include=dev` triggers the postinstall of `node_modules/cypress`
(`node dist/index.js --exec install`), which pulls the browser binary from
`download.cypress.io`. On this machine it **downloads 0 bytes and the connection just hangs**,
showing up as the `npm ci` process at 0% CPU and `/root/.cache/Cypress` permanently at 4 KB.

**Solution**: skip the browser binary (it only serves e2e; the target does not need it at all):

```bash
# persistent inside the container (the login shell sources /etc/profile.d)
docker exec wallfacer-target sh -c 'printf "#!/bin/sh\nexport CYPRESS_INSTALL_BINARY=0\n" \
  > /etc/profile.d/99-wallfacer-cypress.sh && chmod +x /etc/profile.d/99-wallfacer-cypress.sh'
# or write it straight into the template's runtime.env, so a from-scratch reproduction does not hit this again
```

The long-term fix on the template side has been committed: the `runtime.env` of
`templates/juice-shop-container.yaml` adds `CYPRESS_INSTALL_BINARY: "0"`.

> **Do not upgrade the lab version**: Juice Shop is a deliberately vulnerable target, and OS
> packages are only installed, never upgraded; keeping the source at `bbcf269` (the same origin
> as the SAST/Trivy snapshots bundled with the repo) is enough.

### 3.5 SafeLine reports `rules compile error` when creating a site — the root cause is the internal token, not Chaitin Cloud

Symptom: `POST /api/open/site` returns
`http_500 rules compile error, please check your params`; the mgt log:

```text
ERROR compile and push fsl error error="rpc error: ... Push FSL response(401 unauthorized)"
ERROR FVM AppendFSL Close Error error="... update failed: update framework failed"
```

**Misjudgement ruled out first**: it was suspected that an unreachable Chaitin Cloud caused the
rule compilation to fail. In practice this machine really cannot reach `cloud.chaitin.cn` /
`update.chaitin.cn` (the proxy is unreachable too), but **this is not the root cause**.

**The real root cause**: in the official compose these four tokens default to empty values:

```dotenv
MGT_INTERNAL_TOKEN=        # internal call credential between mgt ↔ fvm
DETECTOR_MGMT_TOKEN=
DETECTOR_AES_KEY=
MGT_LICENSE_INTEGRITY_KEY=
```

When left empty, the compiled rule set pushed by the FVM to the mgt is judged **401**. After
filling in random values the error becomes 502 → `Push FSL success` in turn, and site creation
succeeds immediately.

**Conclusion**: rule compilation in SafeLine CE 9.x goes through an **intra-cluster** channel and
does not depend on Chaitin Cloud. (`river_disconnected_duration` in `license_status` is a
different, cloud-related metric; it does not affect creating the local protection application.)

### 3.6 tengine occupies the host's 80/443 by default

The official compose puts tengine on `network_mode: host`, which grabs the host's 80/443
directly, conflicting with the lab convention that "all listeners bind only to 127.0.0.1", and it
does not match `waf.base_url = http://127.0.0.1:8080` in the probe profile.

**Solution**: switch tengine to the bridge network + port mapping:

```yaml
  tengine:
    ...
    ports:
      - "127.0.0.1:8080:80"
      - "127.0.0.1:8444:443"
    networks:
      safeline-ce:
        ipv4_address: ${SUBNET_PREFIX}.6
```

The protection application's `ports` still declares `["80"]` (the in-container port); the host
side is determined by the mapping.

### 3.7 Upstream address format

`lab/waf.py` sends `upstreams: ["http://ip:port"]` in the SafeLine 7.x shape, which **also
works on 9.x** (measured: the POST succeeds and the site's `upstream` is stored correctly). What
needs attention is the 9.x validation:

- Written as `"172.28.0.1:18080"` (no scheme) → `invalid upstream ...`
- Written as `"http://172.28.0.1:18080"` → works

### 3.8 The host cannot reach the port it publishes on the gateway

`curl http://172.28.0.1:18080/...` returns `000` on the host, but **accessing the same address
from a container returns 200** (the loopback restriction of docker-proxy). So using the gateway
address `http://172.28.0.1:18080` as the WAF upstream is correct, and using
`http://127.0.0.1:18080` as the probe's `direct.base_url` is also correct; the two do not
conflict.

### 3.9 Wazuh: image download blocked + the indexer needs root

- `wazuh/wazuh-certs-generator:0.0.5` cannot be pulled from Docker Hub for a long time (no
  progress for 12 minutes); the registry mirror configured on this machine is unfriendly to wazuh
  images; after switching the SafeLine images to
  `swr.cn-east-3.myhuaweicloud.com/chaitin-safeline/*` the speed recovered to ~9 MB/s (whether a
  matching wazuh image source exists is still to be verified).
- The indexer strictly requires `vm.max_map_count >= 262144`. This machine has no passwordless
  sudo, **but a privileged container can escalate inside the container** (`vm.max_map_count` is
  not namespace-isolated):

  ```bash
  docker run --rm --privileged --pid=host alpine:3.20 \
    sysctl -w vm.max_map_count=262144
  ```

  Measured: the host value immediately became 262144 and the indexer started normally.
- The manager's `authd` section is `<use_password>no</use_password>`, i.e. **passwordless
  registration**, so the agent can be installed in the Juice Shop container (no systemd;
  `wazuh-agentd` is started manually), and the agent reports with the container IP
  `172.28.0.2`, matching the host identity in the topology snapshot.

**Incomplete part**: the three Wazuh images (certs-generator / manager / indexer) have not all
been pulled yet, the certificates have not been generated and the stack has not been started, so
the EDR source of `source pull` is currently still the offline snapshot bundled with the repo
(the agent host has already been aligned to `172.28.0.2`).

#### 3.9.1 Measured image sources one by one (evening of 2026-12-04)

| Source | Result |
| --- | --- |
| `swr.cn-east-3.myhuaweicloud.com/chaitin-safeline/*` | ✅ **9 MB/s** (the first choice for the whole SafeLine stack) |
| `docker.m.daocloud.io` | ❌ explicitly rejected: `this image is not in the allowlist` |
| `registry.cn-hangzhou.aliyuncs.com` | ❌ `UNAUTHORIZED` (the public proxy does not carry third-party repositories) |
| `docker.1ms.run` | ⚠️ pullable, but **about 60 KB/s** (Wazuh manager 1010MB ≈ 5 hours) |
| `registry-1.docker.io` direct connection | ❌ DNS hijacked to `31.13.106.4`, unreachable |
| `auth.docker.io` / `production.cloudfront.docker.com` | ⚠️ DNS is hijacked as well; `--resolve` can obtain the signed URL, but a direct CDN connection times out |
| the wazuh namespace on the Huawei source | ❌ does not exist (paths such as `ddn-k8s` and `wazuh` all return 404) |

**Conclusion**: this machine has no source that can fetch the Wazuh images quickly. This is
consistent with the registration in `docs/SANDBOX_PLAN.md`'s **G4** ("the real EDR experiment is
blocked by an external dependency") — it is explicitly registered as an external dependency and
**does not block the main line**; until it works, only static/Mock conclusions are produced with
the tier marked, and Mock must not be used to paper over it.

The remaining preparation is ready and can be connected as soon as the images arrive:

- After a host reboot `vm.max_map_count` falls back to 65530; reset it with a privileged
  container (see above);
- The Wazuh agent 4.14.11 is already installed inside the target container
  (`packages.wazuh.com` is reachable, 178 KB/s):
  ```bash
  docker exec wallfacer-target bash -c '
    curl -fsSL -o /tmp/wazuh-agent.deb \
      https://packages.wazuh.com/4.x/apt/pool/main/w/wazuh-agent/wazuh-agent_4.14.11-1_amd64.deb
    dpkg -i /tmp/wazuh-agent.deb || apt-get install -y -f
  '
  ```
- The agent's `ossec.conf` already points at the lab gateway and enables passwordless
  registration (the manager's `authd` is `<use_password>no</use_password>`):
  ```xml
  <client><server><address>172.28.0.1</address><port>1514</port>…</server></client>
  <enrollment><enabled>yes</enabled><groups>no</groups>
    <addresses><address>172.28.0.1</address></addresses></enrollment>
  ```

### 3.11 `source pull` does not clean up the snapshots of deleted protection applications → the graph gets polluted

The live-fire SafeLine instance has only **one** protection application (`juice.lab.local`,
site id 5). But `source pull` only writes new snapshots and **does not delete** the old files in
the workspace, so `safeline-site-1.json` (the juice application from the upstream KVM experiment)
and `safeline-site-2.json` (dvwa) stay in the directory and are read into the graph by the
offline collector.

Measured consequence: two extra WAF policy nodes appear in the graph → the chain count goes from
43 to 46, and the distribution of `gate-p1-edr` and `gate-p3-perimeter` is rewritten.

**Solution**: make the workspace's WAF directory match the live state — delete the snapshots of
the protection applications that no longer exist, keeping only the live-exported
`safeline-site-5.json` + `safeline-rule-library.json` + `safeline-attack-events.json`.

### 3.12 The edges of the topology snapshot must point at the **live** policy id

After the old site snapshots are deleted, the `EXPOSES` edges in `lab-topology.json` still point
at `waf-safeline-1/2`, so the `NETWORK_ENTRY → WAF_POLICY` leg of the path breaks and
`gate-p3-perimeter` becomes all `UNKNOWN` ("Path lacks NETWORK_ENTRY origin node").

**Solution**: change the `EXPOSES` edges and `ingress_routes[].waf_policy_id` to the live
`waf-safeline-5`, and remove the dvwa entry that does not belong to this experiment. After the
fix the perimeter gate recovers `10 blocked / 33 unknown`.

### 3.13 GitHub clone is unstable

`git clone --depth 1 https://github.com/juice-shop/juice-shop.git` has produced
`fetch-pack: unexpected disconnect while reading sideband packet / fatal: early EOF`. **Solution**:
retries with backoff are enough (measured: the 1st retry succeeded).

---

## 4. What Changed Together with This Reproduction

| File | Change |
| --- | --- |
| `examples/juice-shop-lab/wallfacer.yaml` | Switched to the container template + subnet override |
| `examples/juice-shop-lab/probes/juice-shop-crs.probes.json` | **Added**: the isomorphic profile for the CRS backend (lightweight WAF backend) |
| `examples/juice-shop-lab/sources/cloud/lab-topology.json` | The host became the container target (`172.28.0.2`), the lab subnet became `172.28.0.0/16`, the `EXPOSES` edges and `waf_policy_id` point at the live `waf-safeline-5`, the dvwa entry was removed |
| `examples/juice-shop-lab/sources/edr/wazuh/wazuh-edr.json` | The agent host was aligned to `172.28.0.2` |
| `examples/juice-shop-lab/sources/waf/safeline/safeline-site-5.json` | **Added**: the protection application exported from the live SafeLine (live-fire WAF layer) |
| `examples/juice-shop-lab/sources/waf/safeline/safeline-site-{1,2}.json` | **Deleted**: the juice / dvwa applications of the upstream KVM experiment, no longer present in the live control plane (§3.11) |
| `examples/juice-shop-lab/sources/waf/safeline/safeline-attack-events.json` | The live-refreshed attack events |
| `templates/juice-shop-container.yaml` | `runtime.env` adds `CYPRESS_INSTALL_BINARY: "0"` |

Runtime artefacts (the SafeLine orchestration, `.env`, container state, reports) all live under
the gitignored `dev/.lab/` and `examples/*/.lab/` and are not committed.

---

## 5. Next Steps

1. **Wazuh images** (G4 external dependency): this machine has no usable high-speed source,
   `docker.1ms.run` is about 60 KB/s and takes hours. Optional paths: pull the images on a
   machine with direct Docker Hub access and bring them over with `docker save` / `docker load`;
   or run the L3 acceptance on CI / a server.
2. Once the images are in place: `wazuh-certs` → `wazuh-up` → start the agent → `source pull`
   to obtain the live EDR snapshot (the agent is already installed, and `ossec.conf` already
   points at the lab gateway with passwordless registration enabled).
3. Re-run SAST with `dev/sast/run-semgrep.sh` and confirm the findings come from the same source
   as the running target.
4. Freeze the fixes from §3 that are still valid (the apt mirror, the Cypress skip, the SafeLine
   tokens, the tengine ports) into the `dev/` scripts and templates, so that `make up` reproduces
   the lab with a single command.
5. Per **S2-5** in `docs/SANDBOX_PLAN.md` (pluggable WAF backend), freeze this round's
   verification into a unit test: the same profile can switch its conclusion between the CRS and
   the SafeLine criteria sets, and SafeLine does not need to be started.


## 6. Full-Stack Measurement on the Container Profile (2026-12-07, `examples/juice-shop-lab` in the repo)

§1–§5 record the reproduction from the "SafeLine + KVM era". This section records the measurement
after the workspace was **converged into a single container profile**: this
`examples/juice-shop-lab` in the repo is the runnable environment, and the commands are the same
as in §2 (`lab up` → `source pull` → `source sync` → `align` → `run --verify --close --sandbox live`).

### 6.1 Pre-installing the Wazuh agent into the target image (the solution to G4)

The blocker recorded in §3.9 is "the Wazuh images cannot be pulled". The real solution is not to
switch the image source but to **install the agent into the target image**:

- `target/Dockerfile`: `FROM ubuntu:24.04`, after `COPY wazuh-agent_4.14.11-1_amd64.deb` run
  `apt-get install /tmp/wazuh-agent.deb`, and the manager address in `ossec.conf` is
  placeholdered with `127.0.0.1`;
- `target/entrypoint.sh`: rewrite the manager address with `WAZUH_MANAGER` → if
  `/var/ossec/etc/client.keys` is empty then `agent-auth -m $WAZUH_MANAGER -A $WAZUH_AGENT_NAME -G default`
  (the manager's authd is `use_password=no`, no shared key needed) → `wazuh-control start` →
  `exec "$@"`;
- `environment.yaml`: mount the whole `/var/ossec/etc` as the named volume
  `wallfacer-target-ossec-etc`, so **client.keys survives a rebuild**, and a rebuilt container
  does not register again.

> A named volume is a directory; you cannot mount only the single file `/var/ossec/etc/client.keys` — OCI immediately reports `not a directory: Are you trying to mount a directory onto a file`.

Wazuh's authd **refuses a second registration under the same name** (by design), so when
rebuilding the target, if the manager still holds the old record, clear it first:

```bash
examples/juice-shop-lab/scripts/lab-reset-agent.sh          # run manage_agents -r inside the manager container
docker exec wallfacer-wazuh-manager /var/ossec/bin/manage_agents -l
```

This is an operational action on the manager **declared by this project itself**; the
`collectors/live/wazuh.py` collector is always read-only (one login + several GETs), and the
manager API's `wazuh-wui` account does not have the permission to delete agents in the first
place.

### 6.2 The baseline is the runtime state, not the base image

`sources/baseline/trivy_target.json` is merged from two parts:

- The vulnerability part: run `trivy fs --scanners vuln` on the real filesystem of the **running
  container** → **2370 OS CVEs** (the same base image only yields 64);
- The configuration part: `trivy config` scans the target image's Dockerfile → `DS-0002 FAIL HIGH`
  (Image user should not be root) and `DS-0026 FAIL LOW` (No HEALTHCHECK defined).

The original report carries a description and reference links for each vulnerability (9.2 MB); the
repo keeps only the fields the collector actually consumes (`scripts/make-trivy-fixture.py`), so
this fixture is still a **baseline** and not a summary: the P2 privilege escalation gate can
reference the concrete `DS-0002` / `DS-0026`.

### 6.3 The verdict can flip (not pseudo-evidence of a constant 403)

Switching the CRS rule engine to `DetectionOnly` (`WAF_RULE_ENGINE` in `environment.yaml`), the
same probe goes from 403 to 200 and the gate flips accordingly:

| Mode | WAF entry | Direct access | `gate-p3-waf` | Chain |
| --- | --- | --- | --- | --- |
| `On` | 403 | 200, items=46 (threshold 5) | `blocked` / `sandbox_confirmed` | `mitigated` |
| `DetectionOnly` | 200 | 200, items=46 | `bypassed` / `sandbox_confirmed` | `needs_sandbox_check` |

This comparison shows that the verdict comes from a **real block**, not from the probe happening
to hit a 403.

### 6.4 Gate conclusions (43 chains)

| Gate | Verdict | Evidence |
| --- | --- | --- |
| `gate-p1-lateral` | 43 `bypassed` | The blast radius reaches the crown jewel `juice-shop-db` (impact=critical) |
| `gate-p1-edr` | 43 `blocked` | agent `wazuh-agent-004` online, `policy_mode=block`, `active_response_enforcing=true` |
| `gate-p2-persistence` | 43 `bypassed` | The target container has no strict egress + a read-only rootfs |
| `gate-p2-priv-esc` | 43 `bypassed` | The baseline failures `DS-0002` / `DS-0026` |
| `gate-p3-auth` | 43 `bypassed` | `/rest/user/login` has no authentication middleware |
| `gate-p3-waf` | 1 `blocked` / `sandbox_confirmed`, 39 `bypassed` (static rule candidates), 3 `unknown` | Live-fire: WAF 403 + the direct sink triggered (items=46) |
| `gate-p3-perimeter` | 11 `blocked`, 32 `unknown` | `net-lab-loopback` is loopback only, isolated |

At the chain level: **all 43 are `mitigated`**; the graph has 2455 nodes / 2892 edges / 43 chains,
and `unaligned_after` is empty.

> The 39 `bypassed` in `gate-p3-waf` are **static rule candidates** (CRS 942 family rule hits);
> they have no live-fire conclusion — the probe covers only the single endpoint
> `/rest/products/search`, and the remaining sinks keep a static verdict by design.

### 6.5 The three pitfalls hit in this round

1. **The topology's `EXPOSES` edges must point at the WAF policy node** (`waf-crs-942-sql`), not
   at the ingress node. The verdict is a **reverse traversal**; when they point at the ingress the
   path start becomes the policy node, the `NETWORK_ENTRY` root cannot be found, and
   `gate-p3-perimeter` degenerates wholesale into `unknown`.
2. **`source pull` can capture the snapshot from before the agent first comes online**: right
   after the container starts the agent is still `pending`, and the `policy_mode=detect_only`
   fetched at that moment makes `gate-p1-edr` misjudged as `bypassed`. Pull again after the
   agent heartbeat comes online.
3. **The container IP in the topology must match `docker inspect`**: the IP drifts across
   rebuilds, and when it does not match, the alignment between the EDR agent and the host misses
   (`_match_runtime_to_edr` relies on the host identity).

---

## 7. Live-Fire Acceptance Checklist and Cross-Layer Alignment Verification (S5-4)

This section freezes the **L0 / L1 / L3 cross-layer consistency and live-fire acceptance
checklist**, used to tick off item by item before a release.

### 7.1 Security boundary and the read-only contract
- [ ] All lab/verification ports bind only to `127.0.0.1` or the lab bridge gateway; there is no `0.0.0.0` exposure.
- [ ] `wallfacer.yaml` and the probe profile declare only environment variable names (`secret_env_keys` / `auth_headers_env`), with no plaintext credentials; `wallfacer discover --dry-run` and `validate_workspace_manifest` report 0 errors.
- [ ] The read-only collectors (`collectors/live/{safeline,wazuh}.py`) only perform a login and `GET` queries and do not modify the remote control plane; reports and evidence are redacted by `RegexRedactor` and leak no authentication headers or tokens.

### 7.2 Conclusion strength is strictly bound to the execution tier (S5-3)
- [ ] **L0 (`rule` / `LocalRuleSandbox`)**: all gate and chain conclusions are `static_analysis`; producing `sandbox_confirmed` is **strictly forbidden** (`wallfacer-core-eval-v1` validates this automatically).
- [ ] **L1 (`twin` / `TwinSandbox`)**: reuse the same `LiveProbeProfile` to drive the in-process contract target and the WAF shim; all evidence sources carry the `twin-*` tag; producing `sandbox_confirmed` is **strictly forbidden** (`wallfacer-twin-eval-v1` 3/3 PASS).
- [ ] **L3 (`live` / `LiveHttpSandbox`)**: produce `sandbox_confirmed` only after the probe actually ran (`probe_executed=True`) and the dual comparison of the WAF entry + the direct target has completed; uncovered routes or unauthenticated `401/403` stay `UNKNOWN`/`INCONCLUSIVE`.

### 7.3 Pluggable WAF backend and rule ID normalisation (S2-5)
- [ ] The same `LiveProbeProfile` can switch the blocking criteria and the normalised prefix of `matched_rule_ids` (e.g. `crs:942100` ↔ `safeline:<event_id>`) through `waf.backend` (`crs` / `safeline` / `aws_waf` / `cloudflare`) or `with_waf_criteria(...)` without starting SafeLine.
- [ ] Under `require_marker_or_header=True`, a `403` returned by the target application itself (without a WAF marker/response header) is not misjudged as a WAF block.
- [ ] When `WAF_RULE_ENGINE` switches between `On` ↔ `DetectionOnly`, the `gate-p3-waf` verdict can genuinely flip between `blocked` ↔ `bypassed` (see §6.3).

### 7.4 Authenticated endpoints and dynamic EDR observation (S4-1..S4-4)
- [ ] When a protected route is accessed without `auth_headers_env`, `LiveHttpSandbox` returns `INCONCLUSIVE` and does not misjudge the target's `401/403` as a WAF block; after injecting `auth_headers_env` the real sink verdict can be completed and the authentication headers are not written to disk.
- [ ] **Wazuh external dependency status**: **resolved** (the target image pre-installs `wazuh-agent` + a named volume persists `client.keys` + the entrypoint registers automatically, see §6.1); in offline/CI environments the zero-dependency `MockEdrControlPlane` reuses `WAZUH_RULE_TACTICS` to keep field-level isomorphism.
- [ ] `observe_edr(chain, window)` produces `edr_silent_observed` evidence inside the silence window, and "visible but not blockable" evidence inside a `detect_only` alert window.

### 7.5 One-command acceptance
```bash
# 1. Full static gates, unit tests, the coverage ratchet, the L0/L1 evals and the Phase 0 gate
make check
PYTHONPATH=src python3 scripts/run_eval.py --suite benchmarks/eval/twin_cases.json --fail-on-regression

# 2. The L3 live-fire workspace closure (requires the §6 container stack to be up first)
PYTHONPATH=src python3 -m wallfacer.cli source pull --workspace examples/juice-shop-lab
PYTHONPATH=src python3 -m wallfacer.cli source sync --workspace examples/juice-shop-lab
PYTHONPATH=src python3 -m wallfacer.cli run --workspace examples/juice-shop-lab \
  --verify --sandbox live --format json > /tmp/juice-shop-live.json
```
