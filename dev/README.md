# Cyber Wallfacer — Local Development Environment and Lab

This directory provides an **actually runnable** white-box security lab: a real WAF (SafeLine CE), a real EDR (Wazuh OSS), a real application target (the OWASP Juice Shop source code inside a KVM virtual machine), a real graph (Neo4j 5), and the Wallfacer engine that ties them together.

All listening ports bind only to `127.0.0.1` or the docker bridge gateway and are **not exposed to the LAN**.

---

## 1. Topology

```text
                        ┌──────────────────────────────────────────┐
   Attacker (local) ───▶│ SafeLine tengine  127.0.0.1:8080         │
        │               │   Host: juice.lab.local                  │
        │               │   Upstream http://172.21.0.1:18080       │
        │               └───────────────┬──────────────────────────┘
        │                               │ hostfwd (docker bridge)
        │               ┌───────────────▼──────────────────────────┐
        │               │ KVM target 192.168.56.10 (Ubuntu 24.04)  │
        │               │   Juice Shop (git source + npm ci)       │
        │               │   127.0.0.1:3000  (hostfwd → 18080)      │
        │               │   Wazuh agent 4.14.11                    │
        │               └───────────────┬──────────────────────────┘
        │                               │ agent registration/events
        │               ┌───────────────▼──────────────────────────┐
        │               │ Wazuh manager  127.0.0.1:55000 (API)     │
        │               │ Wazuh indexer  127.0.0.1:9200            │
        │               └──────────────────────────────────────────┘
        │
        └──▶ Wallfacer engine ──▶ Neo4j 5  127.0.0.1:7475 / 7688
```

| Component | Version | Ports | Notes |
| --- | --- | --- | --- |
| SafeLine CE | 7.x (`swr.cn-east-3.myhuaweicloud.com/chaitin-safeline/*`) | console 9444, tengine 8080/8444 | WAF, reusing `/home/volvo/target/safeline` |
| KVM target | Ubuntu 24.04 (noble cloud image) | SSH 18022, app 18080 | QEMU user-mode NAT + cloud-init |
| Juice Shop | git `bbcf269` (master) | 3000 inside the target | real `npm ci` build, managed by systemd |
| Wazuh | 4.14.11 (manager / indexer / agent) | API 55000, indexer 9200, agent 1514/1515 | OSS EDR, AR enforcing → `policy_mode=block` |
| Neo4j | 5.26.2 | 7475 / 7688 | Wallfacer-dedicated instance (7474/7687 are taken by another stack) |
| semgrep | container `semgrep/semgrep:latest` | — | SAST, produces SARIF |

---

## 2. Directory Structure

```text
dev/
├── env.sh                     # the single source of truth for all variables (ports/paths/images)
├── Makefile                   # unified orchestration entry point
├── vm/
│   ├── build-vm.sh            # download the cloud image, build the overlay, cloud-init seed, source CD
│   ├── bootstrap-vm.sh        # inside the target: Node v22, npm ci, systemd juice-shop
│   └── vmctl.sh               # build / start / stop / status / ssh / snapshot
├── sast/
│   ├── lab.rules.yaml         # lab-specific rules (4)
│   └── run-semgrep.sh         # semgrep scan + SARIF URI normalisation
└── .lab/                      # runtime state (disk images, SSH keys, snapshots), not committed

src/wallfacer/lab/assets/compose/   # control-plane compose stack (shipped with the wheel)
├── neo4j.compose.yml          # Wallfacer-dedicated Neo4j
├── wazuh.compose.yml          # Wazuh manager + indexer (ports bound to 127.0.0.1)
└── wazuh/                     # indexer certificate generation + vendor configuration
```

> The compose stack ships with the package in `src/wallfacer/lab/assets/compose/`; both `wallfacer lab` and `dev/Makefile` take it from there, so the control plane can be brought up even with only the wheel installed.

---

## 3. Quick Start

```bash
cd dev

# 1) One-shot startup (Neo4j + Wazuh + KVM target)
make up

# 2) Show the status of every component + WAF/direct comparison
make status

# 3) Full white-box loop: SAST → graph → real-target direct probe
make verify        # report written to examples/juice-shop-lab/reports/wallfacer-report.json

# 4) Close and record the proof-of-closure
make close
```

The first run needs the target image built first (it downloads a ~600MB cloud image):

```bash
make vm-build      # equivalent to dev/vm/build-vm.sh
```

---

## 4. How the White-Box Loop Runs

```text
SAST (semgrep)                           → sources/code/semgrep.sarif.json
   │  46 findings, paths normalised to the repo root
   ▼
Code collector                           → CODE_SINK / CODE_ENDPOINT nodes
   │  Zero-dependency Express route extraction: app.get('/rest/products/search',
   │  utils.asyncHandler(searchProducts())) → handler body → sink binding
   ▼
Online read-only adapter                 → sources/waf/safeline/*.json
   │  SafeLine: site policy + effective rules + attack events
   │  Wazuh: agent / policy / enforcement mode
   ▼
Graph alignment                          → NET → WAF → INGRESS → ENDPOINT → SINK
   │  719 nodes / 927 edges
   ▼
Wallbreaker reverse deduction (P1→P2→P3) → 46 attack chains
   │  gate-p3-waf static verdict = PARTIAL (candidate rule matched, awaiting replay)
   ▼
LiveHttpSandbox                          → gate-p3-waf = BLOCKED (sandbox_confirmed)
      WAF entry 403 + real event_id
      Direct-to-target 200 and the sink holds
```

Measured evidence (`examples/juice-shop-lab`):

| Probe | WAF entry | Direct to target | Conclusion |
| --- | --- | --- | --- |
| `q=' OR '1'='1` | **403** (SafeLine block page, `event_id=d8b427eb…`) | **200**, `data` 46 records ≥ threshold 5 | injection holds, the WAF blocks it effectively |
| `q=';` | **403** | **500** `SQLITE_ERROR` | error-based injection reaches the database directly |

Verdict results (`make verify`):

| Gate | Verdict | Notes |
| --- | --- | --- |
| `gate-p3-waf` | 3 `BLOCKED / sandbox_confirmed`, 43 `UNKNOWN` | only chains **covered by the probes** are empirically confirmed; the rest stay honestly blank, and no other probe is passed off as proof |
| `gate-p1-edr` | 12 `BLOCKED` | the Wazuh agent is online and AR is enforcing (`policy_mode=block`) |
| `gate-p1-lateral` | 12 `BYPASSED` | the blast radius reaches the crown jewel `juice-shop-db` |
| `gate-p3-perimeter` | 12 `BLOCKED` | the network entry `net-lab-host` is loopback-only, isolated |

> These 43 chains are `UNKNOWN` because they correspond to **non-SQLi** sinks such as
> `express-res-sendfile` and `eval-detected`, while the probe profile currently defines
> only SQLi payloads. The engine will not borrow an unrelated probe just to fill out the
> conclusions — to cover them, add the corresponding payloads to
> `probes/juice-shop.probes.json`.

---

## 5. Key Design Notes

### 5.1 Why the WAF Gate Needs "Rules Derived from Semantic Switches"

SafeLine's **built-in protection** (SQLi / XSS / SSRF …) is not implemented by the skynet rule
set — the rule set contains only framework vulnerability signatures. Measured: in the rule set
`attack_type=1` (SQL injection) there is only 1 entry and it is `mode=disable`, yet the
engine did intercept SQLi. The real switch is `m_sqli` in the global semantic table.

Therefore the collector generates an "effective rule set" for each protection app:

- each **non-disabled** semantic switch → one `safeline-global-m_*` rule (`action=deny`);
- rules in the rule set that are **enabled themselves** and whose category is not disabled;
- site custom rules.

This model is confirmed by the official attack log: `GET /api/open/records` returns
`rule_id=m_sqli, module=m_sqli, action=1, event_id=…`, i.e. the block is indeed driven by
`m_sqli`.

### 5.2 Why a Same-Named Handler Destroys Route Binding

OWASP Juice Shop ships challenge code under `data/static/codefixes/`, where functions such as
`searchProducts` and `login` are redefined. The early implementation used `setdefault()` to
take the **first** implementation with the same name, so routes were bound to the challenge stub
files and all real sinks were lost.

The current implementation picks the winner by "**the number of sinks actually carried**": among
the candidate implementations, the one wrapping the most sinks is the one the route really
dispatches to. `routes/search.ts:23` is therefore correctly bound to
`ep:get:/rest/products/search`.

### 5.3 Host Identity Is Aligned by IP

The EDR agent reports the monitored host by IP (`host: 192.168.56.10`), while the topology
snapshot puts the same address in the `ip` attribute. `_match_host` originally compared only
the `host` attribute, so the agent could not be aligned with its own target and
`gate-p1-edr` was permanently BYPASSED. Host identity now takes the union of
`host / hostname / ip / private_ip / address`.

---

## 6. Common Commands

```bash
# Target
dev/vm/vmctl.sh status              # status + API health check
dev/vm/vmctl.sh ssh 'systemctl status juice-shop'
dev/vm/vmctl.sh snapshot pre-fix    # qcow2 snapshot, to keep a copy before the fix
dev/vm/vmctl.sh console             # serial console

# SafeLine (reusing the existing instance)
docker exec safeline-mgt resetadmin  # reset the admin password

# Wazuh
docker compose -f src/wallfacer/lab/assets/compose/wazuh.compose.yml logs -f wazuh.manager
curl -k -u wazuh-wui:$WAZUH_API_PASSWORD https://127.0.0.1:55000/agents

# Engine
PYTHONPATH=src python3 -m wallfacer.cli source pull  --workspace examples/juice-shop-lab
PYTHONPATH=src python3 -m wallfacer.cli source sync  --workspace examples/juice-shop-lab
PYTHONPATH=src python3 -m wallfacer.cli run --workspace examples/juice-shop-lab \
    --verify --sandbox live --format json
```

---

## 7. Another Target Shape: The Container Target

The KVM target in `dev/` suits scenarios where "the EDR agent needs to observe a real operating
system"; if you only need to wire the business workload to the WAF/EDR control plane, a
**container target** is faster and more reproducible — no disk image, no boot wait, ready as
soon as the dependencies are installed.

> The complete reproduction steps for the container target on a real machine, the pitfalls hit
> along the way and the root-cause analysis are in
> [`docs/LAB_ENV_REPRODUCTION.md`](../docs/LAB_ENV_REPRODUCTION.md).

```bash
# Build an environment document from the container template (or edit verification.environment.template directly)
PYTHONPATH=src python3 -m wallfacer.cli lab render --workspace examples/juice-shop-lab
PYTHONPATH=src python3 -m wallfacer.cli lab build  --workspace examples/juice-shop-lab
PYTHONPATH=src python3 -m wallfacer.cli lab up     --workspace examples/juice-shop-lab
```

Key points:

- The target is an `ubuntu:24.04` container; the source is delivered through a **read-only
  mount**, and the generated provisioning script installs the runtime → unpacks the source →
  `npm ci` → starts the service; the container main process is the service process;
- Host ports are published only on `127.0.0.1` and the lab gateway (`172.21.0.1`), semantically
  identical to the KVM target, so the WAF upstream address, the probe direct-connect address and
  the probe profile all stay unchanged;
- The container target installs **no SSH by default** (just do not declare `target.ssh` in the
  template); declare it when SSH is needed and the builder generates the key, installs
  `openssh-server` and publishes the port;
- The KVM target and the container target **share the same set of ports**, so only one of them
  can run at a time;
- The scripts in `dev/` (such as `vmctl.sh`) only know about the KVM target; use the
  `wallfacer lab` command family for the container target.

---

## 8. Security Boundaries

- The collectors are **read-only**: SafeLine / Wazuh only receive `GET` plus one login;
- The probes only send **predefined** payloads (`probes/juice-shop.probes.json`) and never
  modify the target;
- Remediation is performed manually by the operator on the target; the sandbox is only
  responsible for **replay observation**;
- Credentials appear in `wallfacer.yaml` only as environment variable names
  (`secret_env_keys`); plaintext values only land in `.env.local` (excluded by `.gitignore`);
- All ports bind to `127.0.0.1` or the docker bridge gateway;
- No plaintext secrets appear in templates; `wallfacer lab` only modifies the WAF protection
  app **the project itself declared**.

### Local Demo Credentials (non-production)

| Service | User | Password | Notes |
| --- | --- | --- | --- |
| SafeLine console | `admin` | `SAFELINE_PASSWORD` | stored in `.env.local`, resettable with `docker exec safeline-mgt resetadmin` |
| Wazuh API | `wazuh-wui` | `WAZUH_API_PASSWORD` | stored in `.env.local` |
| Wazuh indexer | `admin` | `SecretPassword` | **the public demo default from upstream wazuh/wazuh-docker**, localhost only |
| Neo4j | `neo4j` | `wallfacer_dev_only` | `dev/env.sh`: `NEO4J_AUTH`, localhost only |

> The Wazuh indexer demo hash is a public value vendored verbatim from the upstream repository
> (`internal_users.yml`); its origin is documented in the `.gitleaks.toml` allowlist.
> **Any non-localhost environment must change it first.**

See `SECURITY.md` and `AGENTS.md` at the repository root.
