# Cyber Wallfacer (Wallfacer)

[![CI](https://github.com/kentzjh-cmd/cyber-wallfacer/actions/workflows/ci.yml/badge.svg)](https://github.com/kentzjh-cmd/cyber-wallfacer/actions/workflows/ci.yml)
[![Security](https://github.com/kentzjh-cmd/cyber-wallfacer/actions/workflows/security.yml/badge.svg)](https://github.com/kentzjh-cmd/cyber-wallfacer/actions/workflows/security.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](./LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](https://www.python.org/downloads/)

> **Blue-team-first, white-box AI security agent for Cyber Kill Chain reverse deduction, multi-layer sandbox verification, and risk closure.**

Most automated penetration frameworks blindly brute-force from a pure red-team black-box perspective; **Cyber Wallfacer (Wallfacer)** takes the **defender-side / blue-team omniscient perspective**, carrying local source code, read-only cloud topology and IAM, host/container baselines (Defender / Qualys / Trivy), EDR monitoring policies and WAF management control planes in a unified **Project Workspace**, building a **project-isolated Neo4j unified security graph**, and achieving automated governance from "alert noise" to "chain-break closure" through **Cyber Kill Chain tail-first local reverse deduction + isolated sandbox empirical verification**.

---

## Core Philosophy

1. **Project Workspace & omniscient blue-team context**
   Command-line arguments and data sources are no longer fragmented into isolated pieces: every business assessment owns an independent workspace and a Neo4j `project_id` namespace, and accesses 5 dual-mode data source families through the local Web workbench (`127.0.0.1`) and the modular CLI:
   `Code / SAST` ↔ `Host / Baseline (Defender/Qualys/Trivy)` ↔ `EDR Runtime` ↔ `Cloud / IAM` ↔ `WAF Control Plane`

2. **Cyber Kill Chain tail-first local reverse deduction**
   Although anchored at potential code-side sinks or exposed workloads, verification priority is **deduced backwards from the conditions for an APT to hold and from its silent lateral-expansion state**:
   * **P1 (highest priority)**: lateral movement and blast radius (IAM / internal reachability / crown jewels) + **EDR silence and detection blind spots** (whether no probe is installed or it only runs in observe-only mode); once no diffusion is possible and EDR strongly blocks, prune early to save compute.
   * **P2 (medium priority)**: persistence and outbound channels + container/host baseline and privilege-escalation gaps.
   * **P3 (deep empirical verification)**: only high-risk unclosed paths get Wallbreaker multi-step Agent and sandbox compute, working backwards through code authorization, WAF bypass and external exposure.

3. **Sandbox empirical verification and minimal-cost closure**
   On top of an ARTEX-inspired lightweight `agentcore` (automatic redaction on model input, budget circuit-breaker, no verdicts without evidence), minimal payloads are deterministically replayed in an isolated sandbox (supporting parser-difference evaluation and `internal: true` dual-container orchestration); for confirmed penetrable chains, remediation options are ranked by cost, the patch is loaded in the sandbox and the same PoC is replayed, and only after evidence is collected does the chain transition to `CLOSED`.

---

## Quickstart

The core engine and the built-in 5-layer target workspace ([examples/orders-benchmark](examples/orders-benchmark/wallfacer.yaml)) run with **zero third-party dependencies**:

```bash
# 1. Run the full unit test suite and the logic tabletop simulation
PYTHONPATH=src python3 -m unittest discover -s tests -v

# 2. One-shot run in the 5-layer target workspace: sync -> align -> P1->P3 reverse deduction -> sandbox empirical verification -> minimal-cost closure
PYTHONPATH=src python3 -m wallfacer.cli run \
  --workspace examples/orders-benchmark \
  --verify --close --format markdown

# 3. Export a standard SARIF 2.1.0 report and save the full redacted audit bundle (runs/)
PYTHONPATH=src python3 -m wallfacer.cli run \
  --workspace examples/orders-benchmark \
  --verify --close --format sarif \
  --save-run --runs-dir /tmp/wallfacer-runs > /tmp/orders-benchmark.sarif.json

# 4. Start the local Project Workspace Web workbench (binds 127.0.0.1 only)
PYTHONPATH=src python3 -m wallfacer.cli serve --workspace examples/orders-benchmark
```

---

## Local Neo4j Development

To persist the security graph, visualise it in the Neo4j Browser and run the real-time Cypher integration tests, start a local Neo4j 5 Community with Docker Compose:

```bash
# 1. Copy the local environment template (.env.local is git-ignored — never commit it)
cp .env.example .env.local

# 2. Start the local Neo4j 5 Community container (binds 127.0.0.1:7474 / 7687 only) and wait for the health check
docker compose up -d --wait

# 3. Install the Python Neo4j driver and the development dependencies
python3 -m venv .venv && .venv/bin/pip install -e ".[neo4j,yaml,dev]"

# 4. Verify Bolt connectivity and the schema constraints/indexes
.venv/bin/wallfacer graph check --workspace examples/orders-benchmark

# 5. Run the full pipeline on the Neo4j persistence backend and start the Web workbench
.venv/bin/wallfacer run --workspace examples/orders-benchmark --store neo4j --verify --close --format markdown
.venv/bin/wallfacer serve --workspace examples/orders-benchmark --store neo4j

# 6. Clean the local graph data by project_id & run the live Neo4j integration tests
.venv/bin/wallfacer workspace reset --workspace examples/orders-benchmark --store neo4j
set -a && . ./.env.local && set +a && .venv/bin/pytest tests/test_neo4j_integration.py -v
```

---

## Live Target Lab

The repository ships `dev/`, a **really running** white-box target lab: SafeLine CE (WAF), Wazuh OSS
(EDR), OWASP Juice Shop source hosted by systemd inside a KVM guest, and a Wallfacer-dedicated
Neo4j 5 instance. Every port binds `127.0.0.1` or the docker bridge gateway only.

```bash
cd dev

make up          # Start Neo4j + Wazuh + the KVM target
make status      # Inspect component status and the WAF/direct-access comparison
make verify      # SAST -> graph alignment -> reverse deduction -> direct probe against the real target
make close       # Close the chain and record the proof-of-closure
```

Measured: the same SQLi payload returns **403** through the WAF entry (SafeLine block page with a
real `event_id`), while the direct target access returns **200** with a confirmed injection — the
engine therefore promotes `gate-p3-waf` from `PARTIAL` to
`BLOCKED (sandbox_confirmed)`.

Topology, port table, design trade-offs and safety boundaries: [dev/README.md](dev/README.md).

---

## Templated Verification Environments

The target lab no longer has to be hand-rolled: `src/wallfacer/lab/` abstracts "the sandbox
verification environment a project needs" into a single
**declarative document** (`apiVersion: wallfacer.dev/v1` / `kind: VerificationEnvironment`),
and the toolchain handles locating, overriding, validating, rendering, building, starting and
observing it.

```text
spec:
  network:    { name: lab-shared, gateway: 172.21.0.1 }
  components: [ neo4j(graph) · wazuh(edr) · safeline(waf) ]
  target:     { kind: kvm | container, image, runtime, app, health }
```

* **Two target shapes**: `kind: kvm` runs QEMU + cloud-init + a source CD; `kind: container`
  starts a container straight from an Ubuntu image, where the generated provisioning script
  installs the runtime, injects the source, installs the dependencies and brings the
  application up — **building takes seconds and starting needs no boot wait**.
* **Shared template library**: the repository root `templates/` provides full-stack templates
  (`juice-shop-node.yaml` for the VM flavour / `juice-shop-container.yaml` for the container
  flavour); the package ships `container-node.yaml` and `kvm-node.yaml` as minimal usable
  environments.
* **Project-owned environments**: a project can also ship a complete description in
  `environment.yaml`, referenced by the manifest with `verification.environment.file`; both
  support dotted-path overrides (lists addressed by `id`).

```bash
# Generate a local environment document inside the project workspace
PYTHONPATH=src python3 -m wallfacer.cli lab init --workspace <project>

# Render -> build -> start -> inspect -> stop
PYTHONPATH=src python3 -m wallfacer.cli lab render --workspace <project>
PYTHONPATH=src python3 -m wallfacer.cli lab build  --workspace <project>
PYTHONPATH=src python3 -m wallfacer.cli lab up     --workspace <project>
PYTHONPATH=src python3 -m wallfacer.cli lab status --workspace <project>
PYTHONPATH=src python3 -m wallfacer.cli lab down   --workspace <project>
```

Safety boundaries are unchanged: published host ports may only bind `127.0.0.1` or the docker
bridge gateway (template validation rejects anything else); **no plaintext secret** ever appears
in a template — a component only declares `secret_env_keys`, and the values are resolved from
the workspace `.env.local` and injected through a `0600` env file; collectors stay read-only,
and the single place allowed to mutate a control plane is `lab/waf.py`, and only for the
protection application the project itself declared.

---

## Roadmap & Tasks

The project currently focuses on **quantitative evaluation regression guards + complex hotspot
refactoring + precise static/runtime context alignment** (heavyweight target labs and Neo4j
incremental features are frozen; no cross-run memory store, no Web SSE and no other
non-core infrastructure). Full design and the live board: [iteration plan](docs/ITERATION_PLAN.md)
and [execution task board](docs/TASKS.md):

| Milestone | Target version | GitHub Issue | Status | Core focus |
| --- | --- | --- | --- | --- |
| **M1 Quality gates & telemetry** | `v0.3.0` | [#8](https://github.com/kentzjh-cmd/cyber-wallfacer/issues/8) | `✅ 6/6 Done` | `mypy --strict`, `85%` core coverage ratchet, `lab/waf.py` unit tests, token/probe telemetry |
| **M2 Evaluation baseline & precise hotspot refactoring** | `v0.3.1` | [#9](https://github.com/kentzjh-cmd/cyber-wallfacer/issues/9) | `✅ 6/6 Done` | 20-case regression evaluation set, stdlib structured logging, `aligner.align` & `collaboration.run` decomposition |
| **M3-A Static audit ↔ runtime context precise alignment** | `v0.4.0-rc1` | [#10](https://github.com/kentzjh-cmd/cyber-wallfacer/issues/10) | `✅ 6/6 Done` | `VerificationContextCompiler` + pre-flight validation + parameterised controlled probes + multi-model comparison |
| **M3-B Runtime simulation sandbox (EDR silence measurement)** | `v0.4.0` | [#10](https://github.com/kentzjh-cmd/cyber-wallfacer/issues/10) | `✅ Done (L2 Frozen)` | `S0`, `S1` (L1 `TwinSandbox`), `S2-5` (pluggable WAF criteria), `S4` (EDR dynamic observation), `S5-3`/`S5-4` |
| **M4 Lightweight agent entry closure** | `v0.5.0` | [#11](https://github.com/kentzjh-cmd/cyber-wallfacer/issues/11) | `✅ 4/4 Done` | `wallfacer gaps --json` + `wallfacer discover --dry-run` + zero-dependency `wallfacer mcp` + `SKILL.md` |
| **M5 Real production project lab closure** | `v0.4.1` | — | `✅ 6/6 Done` | Full white-box closure on a real upstream project (SearXNG, commit `4101794`): 182 findings → 152 chains → 20 source-to-sink paths → live SSRF confirmation → 5 ranked remediations |
| **M6 Runtime EDR evidence closure** | `v0.4.1` | — | `✅ 3/3 Done` | EDR verdicts upgraded from posture snapshot to runtime evidence, with workload-scoped alert attribution |

The current release is **`v0.4.0`** (2026-12-08). M4, M5 and M6 were planned for `v0.5.0` /
`v0.4.1` but shipped inside `v0.4.0`; the authoritative status, dependencies and acceptance
criteria live in [docs/TASKS.md](docs/TASKS.md).

---

## Documentation & Governance

**English is the primary language of this documentation set.** The documents below are the
canonical, maintained versions; the original Chinese texts are kept as a frozen archive under
[docs/zh/](docs/zh/) and are not a second maintained translation target.

* [Iteration plan (ITERATION_PLAN)](docs/ITERATION_PLAN.md) — strategic convergence principles, measured metric comparison, M1~M4 stage planning and frozen boundaries
* [Execution task board (TASKS)](docs/TASKS.md) — live task table by milestone/sprint, dependencies, acceptance criteria and delivery records
* [Quantitative evaluation baseline (BENCHMARK)](docs/BENCHMARK.md) — the `wallfacer-core-eval-v1` 20-case regression benchmark and its reproduction commands
* [SearXNG lab closure verification report (SEARXNG_LAB_REPORT)](docs/SEARXNG_LAB_REPORT.md) — full measured data for the 5-layer collection → deduction → live replay → remediation loop on a real upstream project
* [Phase 1 input contract specification (INPUT_SPEC)](docs/INPUT_SPEC.md) — field-level schemas and cross-layer alignment join keys for `wallfacer.yaml` and the 5 data source families, for Agents / LLMs
* [Product requirements document (PRD)](docs/PRD.md) — project workspace UX, local Web workbench and CLI contracts, 5 data source specifications, Hero Benchmark and the M0~M4 milestones
* [System architecture design (ARCHITECTURE)](docs/ARCHITECTURE.md) — 5-layer architecture, Kill Chain P1→P2→P3 flowcharts, Neo4j schema, ARTEX-style `agentcore` and the dual-container isolated sandbox
* [Sandbox environment iteration plan (SANDBOX_PLAN)](docs/SANDBOX_PLAN.md) — lightweight-first sandbox roadmap: tier ladder, coverage matrix, claim strength and real-experiment alignment constraints
* [Stage retrospective (RETROSPECTIVE)](docs/RETROSPECTIVE.md) — stage review and the four strategic evaluations (lab cost, Neo4j ROI, quantitative evaluation, context alignment)
* [Logic tabletop simulation report (TABLETOP_SIMULATION)](docs/TABLETOP_SIMULATION.md) — 4 core and adversarial simulation scenarios with an executable verification matrix
* [Live-lab environment reproduction guide (LAB_ENV_REPRODUCTION)](docs/LAB_ENV_REPRODUCTION.md) — how to reproduce the live verification environment, including the external dependency record
* [End-to-end live-LLM validation log (E2E_LIVE_LLM_VALIDATION)](docs/E2E_LIVE_LLM_VALIDATION.md) — a full live-LLM run, the four defects it surfaced and the verification matrix
* [Agent collaboration & engineering standards (AGENTS)](AGENTS.md) — safety red lines, credential isolation, module layering and branch/CI governance
* [Contributing guide (CONTRIBUTING)](CONTRIBUTING.md) · [Security policy (SECURITY)](SECURITY.md) · [Changelog (CHANGELOG)](CHANGELOG.md)

---

## License

This project is open source under the [MIT License](./LICENSE).
