# Cyber Wallfacer

[![CI](https://github.com/kentzjh-cmd/cyber-wallfacer/actions/workflows/ci.yml/badge.svg)](https://github.com/kentzjh-cmd/cyber-wallfacer/actions/workflows/ci.yml)
[![Security](https://github.com/kentzjh-cmd/cyber-wallfacer/actions/workflows/security.yml/badge.svg)](https://github.com/kentzjh-cmd/cyber-wallfacer/actions/workflows/security.yml)
[![Release](https://img.shields.io/github/v/release/kentzjh-cmd/cyber-wallfacer)](https://github.com/kentzjh-cmd/cyber-wallfacer/releases)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](./LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](https://www.python.org/downloads/)

English | [Chinese (docs/zh/README.md)](docs/zh/README.md)

> **Blue-team-first, white-box AI security agent for Cyber Kill Chain reverse deduction, isolated sandbox verification, and evidence-backed risk closure.**

Traditional SAST tools flood teams with unverified alerts, while black-box red-team AI agents blindly probe from the outside without defender context. **Cyber Wallfacer** operates from the **blue-team omniscient perspective** inside a unified Project Workspace—correlating source code, cloud/IAM topology, host/container baselines, EDR policies, and WAF rules into a single security graph. It evaluates attack chains **tail-first (P1 -> P2 -> P3)**, verifies exploitability inside an isolated sandbox, and only marks a chain `CLOSED` after replaying the PoC against the remediation.

| Dimension | Traditional SAST / ASPM | Red-Team AI Pentest | Cyber Wallfacer |
| --- | --- | --- | --- |
| **Perspective** | Code-only / fragmented alerts | External black-box probing | **Omniscient blue-team** (5 layers correlated in one graph) |
| **Prioritization** | Static CVSS / rule severity | Opportunistic brute-force | **Kill Chain tail-first (P1 -> P3)**: prune early if blast radius is zero or EDR blocks |
| **Verification** | None (high false positives) | Live probing (production risk) | **Isolated sandbox replay** (local rule, twin container, or live lab) |
| **Remediation** | Generic advice | Exploit report only | **Cost-ranked fixes + PoC replay proof-of-closure** (with benign regression guard) |
| **AI & Determinism** | Rules only | Pure LLM guesswork | **Deterministic core (0 tokens)** + optional BYOK LLM & native **MCP Server** |

---

## Proven on Real Targets

Cyber Wallfacer is validated against real upstream applications, real WAF/EDR stacks, and a deterministic regression suite:

* **Real Cloud Blue-Team Pilot — `usememos/memos v0.18.2` (`CVE-2024-29029`)**: Validated on a constrained 2 vCPU / 2 GB Ubuntu cloud host behind a public HTTPS Nginx + ModSecurity OWASP CRS (`3.3.5`, 916 -> 917 rules) WAF, an SSH-tunneled direct channel, and a cross-network `wazuh-agent` (`4.14.11`). Extracted **62** Echo routes (**48** `JWTMiddleware`-guarded), aligned **208 nodes / 315 edges / 0 unaligned**, reproduced live SSRF (`200` bypass in `DetectionOnly` -> `403` blocked after virtual patch `VP-99001`), verified authenticated benign control (`GET /api/v1/user/me` via auto-login JWT Cookie, `control_passed=True`), and closed end-to-end via `wallfacer mcp` with zero secret leakage. Full report: [Cloud Blue-Team Pilot Report](docs/MEMOS_CLOUD_PILOT_REPORT.md).
* **Java / Spring Boot Range Lab & Antigravity (`agy`) Live E2E — `yangzongzhuan/RuoYi-Vue v3.9.3`**: Validated on a Tencent Cloud range node behind Nginx + ModSecurity CRS (`3.3.8`, 796 rules), `wazuh-agent 4.14.11`, and Neo4j `5.26.2` (**1001 nodes / 1433 edges / 0 unaligned / 18 chains**). Verified multi-role JWT differential IDOR / auth-bypass probes (`admin-console` vs `operator-console`), runtime Wazuh EDR alert-window blindness (`sandbox_confirmed`), Antigravity (`agy`) stdio MCP integration, 10 evidence-backed workflow gaps (G2–G3 & G5–G10 fixed & live re-verified), and inner-agent playbook ablations (`strategist_waf_differential` `-23.3%` latency; `CodeAuditAgent` 128K budget + context scoping). Full reports: [Java Range Lab Report](docs/JAVA_LAB_REPORT.md) · [Antigravity (`agy`) & Range E2E Report](docs/AGY_RANGE_E2E_REPORT.md).
* **Real Upstream Project — SearXNG (`commit 4101794`)**: Full 5-layer white-box run collapsed **182 raw SAST findings -> 152 attack chains -> 20 reachable source-to-sink paths -> live SSRF confirmation -> 5 cost-ranked remediations**. Full breakdown: [SearXNG Lab Closure Report](docs/SEARXNG_LAB_REPORT.md).
* **Live WAF + EDR Lab — OWASP Juice Shop (KVM + SafeLine CE + Wazuh)**: Replaying the same SQLi payload returned **HTTP 403** through SafeLine CE (with a real `event_id`) and **HTTP 200** with confirmed injection directly against the target—mechanically promoting `gate-p3-waf` from `PARTIAL` to `BLOCKED (sandbox_confirmed)`. Setup guide: [dev/README.md](dev/README.md).
* **Regression Benchmark & Multi-Language Coverage**: **20/20** pass rate on `wallfacer-core-eval-v1` ([BENCHMARK.md](docs/BENCHMARK.md)) with zero-dependency static route, auth-middleware, and call-graph extraction across **Python**, **TypeScript/Express**, **Go** (`net/http`, Gin, Echo, Chi), and **Java Spring** (`@RestController`, `@PreAuthorize`).

---

## Architecture & How It Works

```mermaid
flowchart LR
    subgraph L5["5-Layer Read-Only Workspace"]
        C["Code & SAST<br/>(Py / TS / Go / Java)"]
        H["Host & Container<br/>Baselines"]
        E["EDR Runtime<br/>(Wazuh / Policies)"]
        CL["Cloud & IAM<br/>(K8s / SG / Roles)"]
        W["WAF Control Plane<br/>(SafeLine / ModSec)"]
    end

    G["Project-Isolated<br/>Security Graph<br/>(In-Memory / Neo4j)"]
    D["Tail-First Reverse Deduction<br/>P1 Impact & EDR -> P2 PrivEsc -> P3 Code/WAF"]
    S["Isolated Sandbox Replay<br/>(Local Rule / Twin / Live Lab)"]
    R["Cost-Ranked Remediation<br/>& Proof-of-Closure (CLOSED)"]

    C & H & E & CL & W --> G --> D
    D -- "Pruned early<br/>(low impact / EDR blocks)" --> M["MITIGATED"]
    D -- "Unblocked path" --> S --> R
```

1. **Omniscient 5-Layer Security Graph**: Every assessment lives in an isolated Project Workspace (and `project_id` namespace in Neo4j), aligning `Code/SAST`, `Host/Baseline`, `EDR`, `Cloud/IAM`, and `WAF` into one traversable graph.
2. **Kill Chain Tail-First Reverse Deduction (`P1 -> P2 -> P3`)**: Instead of verifying every code sink blindly, Wallfacer checks **P1** (blast radius, crown jewels, IAM reachability, and EDR enforcement/blind spots) first. Chains that cannot spread or are hard-blocked by EDR are pruned immediately; only live, high-impact chains spend compute on **P2** (persistence/privilege escalation) and **P3** (auth, WAF bypass, perimeter exposure).
3. **Deterministic Core + Optional BYOK LLM (`agentcore`)**:
   * **Zero-token deterministic default**: 5-layer sync, cross-layer alignment, P1->P3 gate deduction, sandbox verification, and proof-of-closure run **100% deterministically with zero LLM calls and zero third-party dependencies**.
   * **Optional BYOK LLM**: Opt in with `--use-llm`, `--audit-code`, `--recon-config`, or `--collaborate` for multi-turn config reconnaissance, deep source-to-sink auditing, or Strategist <-> Verifier collaboration. Every LLM call passes through `agentcore` automatic secret redaction, token/probe budget circuit-breakers, and mechanical evidence-backed verdict enforcement (no verdict or `CLOSED` status without verifiable evidence).

---

## 30-Second Quickstart

The core engine and the built-in 5-layer benchmark workspace ([examples/orders-benchmark](examples/orders-benchmark/wallfacer.yaml)) run out of the box with **Python 3.10+ and zero third-party dependencies**:

```bash
git clone https://github.com/kentzjh-cmd/cyber-wallfacer.git
cd cyber-wallfacer

# 1. Run the full pipeline: sync -> align -> P1->P3 deduction -> sandbox verify -> proof-of-closure
PYTHONPATH=src python3 -m wallfacer.cli run \
  --workspace examples/orders-benchmark \
  --verify --close --format markdown

# 2. (Optional) Export SARIF 2.1.0 + redacted audit bundle
PYTHONPATH=src python3 -m wallfacer.cli run \
  --workspace examples/orders-benchmark \
  --verify --close --format sarif \
  --save-run --runs-dir /tmp/wallfacer-runs > /tmp/orders-benchmark.sarif.json

# 3. (Zero-Docker onboarding) one command from a repo or IaC/K8s/Trivy directory
PYTHONPATH=src python3 -m wallfacer.cli onboard examples/k8s-iam-ci-lab

# 4. Diff-aware PR gate: only newly introduced reachable risks fail (baseline-suppressed)
PYTHONPATH=src python3 -m wallfacer.cli gate --workspace examples/orders-benchmark --format json

# 5. Launch the local read-only Web workbench (binds 127.0.0.1 only)
PYTHONPATH=src python3 -m wallfacer.cli serve --workspace examples/orders-benchmark
```

### Example Output (`orders-benchmark`)

```text
## Workspace Summary
- Nodes: 25 | Edges: 25 | Aligned Cross-Layer Edges: 12 | Unaligned Nodes: 0
- Sources: src-code=synced, src-waf=synced, src-baseline=synced, src-edr=synced, src-cloud=synced

## Executive Summary
| Total Attack Chains | Blocked / Mitigated | Verified Closed | Reachable Crown Jewels |
| 3                   | 1 (pruned at P1 EDR)| 2 (sandbox_confirmed) | rds-orders-prod  |

### Chain `orders-benchmark:sink-sqli-orders:2`  [Status: CLOSED | Impact: critical]
- Path: net-internet -> waf-orders -> ing-orders -> ep:get:/api/v1/orders/export -> sink-sqli-orders
- Top Fix [low/minutes] waf_virtual_patch: Deploy Coraza virtual patch on /api/v1/orders/export
- Proof-of-Closure: [rule:local-rule-sandbox] Virtual patch VP-99001 blocked normalized payload
```

### Local Web Workbench (`127.0.0.1`)

![Cyber Wallfacer Local Web Workbench](docs/assets/workbench-overview.png)

*Live 5-layer verification on the Tencent Cloud Java range (`examples/java-lab`, `1001` nodes / `1433` edges / `0` unaligned, `SANDBOX: LIVE`, `0` tokens):*

![Cyber Wallfacer Live Java Range Verification](docs/assets/java-lab-live-verify.png)

---

## Use with AI Coding Agents (MCP) & BYOK LLM

### Native MCP Server (Antigravity `agy` / Claude Code / Cursor / Codex)

Cyber Wallfacer ships a **zero-dependency stdio MCP server** (`wallfacer mcp`, **24 tools**) and a packaged agent workflow skill ([skills/wallfacer/SKILL.md](skills/wallfacer/SKILL.md)). External coding agents can orchestrate the complete fix-and-verify loop: discover and initialize a workspace, inspect gaps, run deduction, pull a structured remediation brief (`wallfacer_get_remediation_brief`), patch code, replay both the attack PoC and a benign control regression check, and emit a `pr_proof_block` for pull requests.

* **Blank-client install & Antigravity (`agy`) quickstart**:

```bash
# 1. Install Cyber Wallfacer into a clean Python 3.10+ environment (zero third-party dependencies)
pip install cyber-wallfacer
# Or install the latest main branch: pip install "git+https://github.com/kentzjh-cmd/cyber-wallfacer.git"

# 2. Register the stdio MCP server in Antigravity (agy)
agy mcp add wallfacer -- "$(which wallfacer)" mcp --allow-root /path/to/your/workspace

# 3. Install the packaged agent skill
wallfacer skill install --target agy      # global: ~/.gemini/config/skills/wallfacer/SKILL.md
# Or repo-local discovery: wallfacer skill install --target agents
```

* **Real-world usage scenarios & end-to-end flow**:

| Scenario | Enabled Layers | Sandbox Tier | Typical Goal |
| --- | --- | --- | --- |
| **Lightweight dev / PR check** | `code` (optional SARIF); disable absent layers | `local_rule` (zero Docker) | Cold-start route/sink discovery, minimal patch, structured closure summary |
| **5-layer blue-team triage** | `code` + `waf` + `edr` + `host` + `cloud` (read-only) | `twin` or authorized staging `live` | Prune SAST/CVE noise via P1->P3 reverse deduction; converge top Choke Points |
| **Incident / CVE closure & PR proof** | Target workspace + multi-role `auth_profiles` | `live` staging / container sandbox | Reproduce bypass/IDOR/CVE, apply fix, verify attack blocked + benign control intact (`CLOSED`) |

Once connected, prompt your Coding Agent in plain language inside your project directory; it drives the full loop via MCP without touching production or pasting secrets into chat:
1. `wallfacer_discover_workspace` -> `wallfacer_init_workspace` (creates `wallfacer.yaml` + `.env.local.example` with absent optional layers disabled).
2. Populate any required `.env.local` keys locally (`chmod 600`) -> `wallfacer_check_readiness` (`ready=true`).
3. `wallfacer_list_gaps` -> `wallfacer_run_pipeline(verify=true, save_run=true)` -> `wallfacer_plan_choke_points`.
4. `wallfacer_get_remediation_brief` -> apply minimal code/config fix locally -> run unit tests.
5. `wallfacer_close_chain(apply_sandbox=true)` -> paste the returned `closure_proof_markdown` into your PR.

* **Running directly from a source checkout (without `pip install`)**: add the server to `~/.gemini/config/mcp_config.json` (or `.mcp.json` for Claude Code / Cursor / Codex):

```json
{
  "mcpServers": {
    "wallfacer": {
      "command": "python3",
      "args": ["-m", "wallfacer.cli", "mcp", "--allow-root", "/path/to/your/workspace"],
      "env": { "PYTHONPATH": "/path/to/cyber-wallfacer/src" }
    }
  }
}
```

See the [Antigravity (`agy`) & Range E2E Report](docs/AGY_RANGE_E2E_REPORT.md) for live verification results and workflow details.

### Bring Your Own LLM (BYOK)

To enable optional LLM-assisted modes (`--use-llm`, `--audit-code`, `--recon-config`, `--collaborate`), configure any **OpenAI-compatible endpoint** (OpenAI, OpenRouter, xAI/Grok, DeepSeek, Anthropic-compatible gateways, or local Ollama/vLLM) in your workspace `.env.local` (git-ignored) or environment:

```bash
export WALLFACER_LLM_BASE_URL="https://api.openai.com/v1"   # or http://127.0.0.1:11434/v1 for Ollama
export WALLFACER_LLM_MODEL="gpt-4o-mini"
export WALLFACER_LLM_API_KEY="sk-..."

PYTHONPATH=src python3 -m wallfacer.cli run \
  --workspace examples/orders-benchmark \
  --use-llm --verify --close --format markdown
```

---

## Advanced: Neo4j Persistence & Live Target Labs

### Local Neo4j 5 Graph Store

Persist project-isolated security graphs and query them in Neo4j Browser (binds `127.0.0.1:7474 / 7687` only):

```bash
cp .env.example .env.local
docker compose up -d --wait
python3 -m venv .venv && .venv/bin/pip install -e ".[neo4j,yaml,dev]"
.venv/bin/wallfacer run --workspace examples/orders-benchmark --store neo4j --verify --close
```

### Live Target Lab & Templated Verification Environments

For live end-to-end verification against real controls, the repository includes:

* **Full Live Lab (`dev/`)**: SafeLine CE (WAF) + Wazuh OSS (EDR) + OWASP Juice Shop (KVM guest) + Neo4j 5, all bound strictly to `127.0.0.1` or the Docker bridge gateway (`cd dev && make up && make verify && make close`). Full topology and safety boundaries: [dev/README.md](dev/README.md).
* **Declarative Verification Environments (`src/wallfacer/lab/`, `templates/`)**: Define a project's sandbox (`kind: kvm` or fast `kind: container`, plus Neo4j/Wazuh/SafeLine) as a single `wallfacer.dev/v1` `VerificationEnvironment` YAML with zero plaintext secrets (resolved from `.env.local` into `0600` env files):

```bash
PYTHONPATH=src python3 -m wallfacer.cli lab init   --workspace <project>
PYTHONPATH=src python3 -m wallfacer.cli lab up     --workspace <project>
PYTHONPATH=src python3 -m wallfacer.cli lab status --workspace <project>
PYTHONPATH=src python3 -m wallfacer.cli lab down   --workspace <project>
```

---

## Release Status & Development

### What's in `v0.8.0`

* **Advanced APT Planes & Offline Snapshot Fixture (M14-1 & M14-2)**: orthogonal `HOST`/`CLOUD` P2 applicability in `_GATE_APPLICABILITY_MATRIX`, `RelationType.CAN_ASSUME_ROLE` and `gate-p2-identity-pivot`, local `SecurityEdge.requires_all` / `ControlGate.requires_all` AND preconditions, plus K8s RBAC/NetworkPolicy/workload, native AWS IAM `Roles` JSON, and CI runner snapshot collectors backed by [examples/k8s-iam-ci-lab/](examples/k8s-iam-ci-lab/).
* **MCP Exposure for Assume Breach, Choke Points & Incremental Resume (M14-3)**: extended `wallfacer_run_pipeline`, `wallfacer_verify_gate`, `wallfacer_get_remediation_brief`, and `wallfacer_close_chain` with `assume_breach_node_id`, `include_crown_jewels`, `save_run`/`resume_run_id`, Choke Point ranking, and asset coverage, plus dedicated `wallfacer_plan_choke_points` and `wallfacer_get_coverage` MCP tools.
* **Lightweight Web Coverage, Lineage & Choke-Point Panels (M14-4)**: read-only `/api/workspaces/<id>/coverage`, `/lineage`, `/runs/<run_id>/lineage`, and `/choke-points` endpoints with pure DOM/SVG rendering and sanitized Mermaid `flowchart LR` generation in the loopback workbench.
* **Java / Spring Boot Range Lab & Follow-ups (`JAVA-1`–`JAVA-8`)**: [examples/java-lab/](examples/java-lab/) (`RuoYi-Vue v3.9.3`), bounded multi-hop BFS Java call resolution and permission-annotation preservation in `code_java.py`, code-first remediation ranking for `IDOR`/`AUTH_BYPASS`, and non-destructive read-only probes.

### Roadmap: M11–M14 (`v0.6.0` → `v0.8.0`)

| Milestone | Target | Status | Theme | Key deliverables |
| --- | --- | --- | --- | --- |
| **M11** | `v0.6.0` | ✅ Done (5/5) | Deterministic APT deduction & choke-point convergence | Gate Applicability Matrix, orthogonal `detection_coverage`, crown-jewel reverse traversal + `Assume Breach`, greedy cross-chain Choke Point ranking, 0-Token APT eval suite |
| **M12** | `v0.6.5` | ✅ Done (7/7) | Dual-graph lineage, verifiable receipts, `ModelPool` | Stdlib `ExplorationGraph` (`exploration.jsonl` + `TRACE_REF`), fingerprint-keyed `--resume-run`, hint handoff, `ModelPool` priority list, cooldown & role routing |
| **M13** | `v0.7.0` | ✅ Done (7/7) | Intent-driven loop & read-only workers | `AuditIntent` / `WorkerReceipt` + leases + 0-intent completion, Trivy & Semgrep workers (argv allowlist + nonce framing, offensive binaries out of scope), internal playbooks + machine-checked skill contracts, bounded `select_many` probes, Coverage Delta stall brake |
| **M14** | `v0.8.0` | ✅ Done (4/4) | Advanced APT planes, MCP exposure, workbench views | Identity Pivot + local `requires_all` preconditions (`M14-1`), CI / K8s RBAC / NetworkPolicy / IAM snapshot collectors & fixture (`M14-2`), MCP exposure (`Assume Breach` / Choke Points / incremental resume, `M14-3`), SVG-Mermaid coverage & lineage panels (`M14-4`) |

Task-level status, dependencies and acceptance criteria live in [docs/TASKS.md](docs/TASKS.md) (§4.8 M11 · §4.9 M12 · §4.10 M13 · §4.11 M14); the strategic rationale and the non-negotiable guardrails for M11–M14 are in [docs/ITERATION_PLAN.md](docs/ITERATION_PLAN.md) §9.

### What's Next

* **M11–M14 (`v0.7.0`–`v0.8.0`) are complete**: post-M14 candidate work (`M15`) focuses on multi-vulnerability application chaining with stateful multi-step sandbox probes and evidence-gated dynamic discovery of business-logic flaws.
* **On demand**: decompose the complexity hotspots that touched modules register in [docs/TECHDEBT.md](docs/TECHDEBT.md) (e.g. `cli/mcp_server.py`, `collectors/cloud.py`, `web/server.py`, `agentcore/config_tools.py`), and extend MCP orchestration (lab lifecycle control, fine-grained graph/run-history queries, controlled custom probe replay).

<details>
<summary>Completed Milestones History (M1–M14)</summary>

| Milestone | Release | Status | Summary |
| --- | --- | --- | --- |
| **M1** Quality gates & telemetry | `v0.3.0` | Done | `mypy --strict`, 85% core coverage ratchet, `lab/waf.py` tests, token/probe telemetry |
| **M2** Evaluation baseline & refactoring | `v0.3.1` | Done | 20-case `wallfacer-core-eval-v1` suite, structured logging, `aligner` & `collaboration` split |
| **M3-A/B** Context alignment & twin sandbox | `v0.4.0` | Done | `VerificationContextCompiler`, parameterized probes, `TwinSandbox`, dynamic EDR observation |
| **M4** Lightweight agent entry | `v0.4.0` | Done | `wallfacer gaps --json`, `discover --dry-run`, zero-dep `wallfacer mcp`, `SKILL.md` |
| **M5** Real upstream lab closure | `v0.4.0` | Done | Full white-box closure on SearXNG (`4101794`): 182 -> 20 paths -> live SSRF -> 5 remediations |
| **M6** Runtime EDR evidence closure | `v0.4.0` | Done | Runtime alert attribution upgrading EDR verdicts beyond static posture snapshots |
| **M7** Automated remediation loop | `v0.5.0` | Done | `wallfacer_get_remediation_brief`, benign control regression guard, `pr_proof_block` |
| **M8** Go & Java Spring extractors | `v0.5.0` | Done | Zero-dep Go (`net/http`/Gin/Echo/Chi) and Java Spring route/auth/CALLS extractors |
| **M9** Real cloud pilot & login-state closure | `v0.7.0` | Done | `AuthSessionProvider`, `verify_tls`, Memos `v0.18.2` cloud pilot ([report](docs/MEMOS_CLOUD_PILOT_REPORT.md)) |
| **M10** Onboarding, IDOR audit & CVE verification | `v0.7.0` | Done | Guided MCP onboarding, IDOR/BOLA & auth-bypass audit, CVE reachability + runtime verification |
| **M11** Deterministic APT deduction & choke-point convergence | `v0.7.0` | Done | `PrimitiveType` Gate Applicability Matrix, orthogonal `detection_coverage`, `deduce_from_crown_jewels()` / `Assume Breach`, cross-chain Choke Point ranking, 0-Token APT eval suite |
| **M12** Dual-graph lineage, verifiable receipts & `ModelPool` | `v0.7.0` | Done | Stdlib `ExplorationGraph` (`exploration.jsonl` + `TRACE_REF`), fingerprint-keyed `--resume-run`, hint handoff, `TerminationReason`, `HttpReceipt` verbatim checks, `ModelPool` failover & role routing |
| **M13** Intent-driven loop, defensive workers & stall brake | `v0.7.0` | Done | `AuditIntent`/`WorkerReceipt` + leases, read-only Trivy & Semgrep workers (argv allowlist + nonce framing), internal `playbooks/` + skill contracts, bounded `select_many` probes, Coverage Delta stall brake |
| **M14** Advanced APT planes, MCP exposure & workbench views | `v0.8.0` | Done | Orthogonal P2 applicability + Identity Pivot + `requires_all`, K8s/AWS IAM/CI collectors & fixture, MCP Assume Breach / Choke Points / resume, lightweight SVG/Mermaid coverage & lineage panels |

</details>

### Local Development & Verification

```bash
# Run unit tests, architecture & doc guards, mypy --strict, ruff, coverage, and 20-case eval
make check

# Or run the zero-dependency unit test suite directly
PYTHONPATH=src python3 -m unittest discover -s tests -v
```

---

## Documentation

**English is the primary language of this documentation set**, and every guide below has a **Chinese counterpart maintained in parallel** under [docs/zh/](docs/zh/). When the two versions disagree, the English document is authoritative.

### Core Guides

* [System Architecture (ARCHITECTURE.md)](docs/ARCHITECTURE.md) — 5-layer architecture, Kill Chain P1->P3 flow, Neo4j schema, `agentcore` guardrails, and sandbox tiers
* [Cloud Blue-Team Pilot Report (MEMOS_CLOUD_PILOT_REPORT.md)](docs/MEMOS_CLOUD_PILOT_REPORT.md) — real cloud pilot on `usememos/memos v0.18.2` (`CVE-2024-29029`) with HTTPS ModSecurity WAF, cross-network Wazuh EDR, and authenticated MCP closure
* [Java Range Lab Report (JAVA_LAB_REPORT.md)](docs/JAVA_LAB_REPORT.md) — five-layer Spring Boot (`RuoYi-Vue v3.9.3`) live range verification, remediation drill, and proof of closure
* [Antigravity (`agy`) & Range E2E Report (AGY_RANGE_E2E_REPORT.md)](docs/AGY_RANGE_E2E_REPORT.md) — Antigravity MCP/skill integration, live Tencent Cloud range testing, screenshot evidence, and discovered workflow gaps
* [SearXNG Lab Report (SEARXNG_LAB_REPORT.md)](docs/SEARXNG_LAB_REPORT.md) — full measured data on a real upstream project from SAST ingestion to live SSRF closure
* [Quantitative Benchmark (BENCHMARK.md)](docs/BENCHMARK.md) — `wallfacer-core-eval-v1` 20-case regression suite and reproduction commands
* [Input Specification (INPUT_SPEC.md)](docs/INPUT_SPEC.md) — `wallfacer.yaml` contract, 5-layer schemas, and cross-layer alignment join keys
* [AI Agent Skill (SKILL.md)](skills/wallfacer/SKILL.md) — step-by-step MCP orchestration workflow for coding agents
* [Technical Debt Register (TECHDEBT.md)](docs/TECHDEBT.md) — measured complexity hotspots and the repayment rules

<details>
<summary>Engineering & Iteration Docs</summary>

* [Product Requirements (PRD.md)](docs/PRD.md)
* [Iteration Plan (ITERATION_PLAN.md)](docs/ITERATION_PLAN.md)
* [Live Task Board (TASKS.md)](docs/TASKS.md)
* [Sandbox Environment Plan (SANDBOX_PLAN.md)](docs/SANDBOX_PLAN.md)
* [Stage Retrospective (RETROSPECTIVE.md)](docs/RETROSPECTIVE.md)
* [Logic Tabletop Simulation (TABLETOP_SIMULATION.md)](docs/TABLETOP_SIMULATION.md)
* [Live-Lab Reproduction Guide (LAB_ENV_REPRODUCTION.md)](docs/LAB_ENV_REPRODUCTION.md)
* [Live-LLM Validation Log (E2E_LIVE_LLM_VALIDATION.md)](docs/E2E_LIVE_LLM_VALIDATION.md)
* [Agent Collaboration & Engineering Standards (AGENTS.md)](AGENTS.md)

</details>

[Contributing](CONTRIBUTING.md) · [Security Policy](SECURITY.md) · [Changelog](CHANGELOG.md)

---

## License

Open source under the [MIT License](./LICENSE).
