# Cyber Wallfacer

[![CI](https://github.com/kentzjh-cmd/cyber-wallfacer/actions/workflows/ci.yml/badge.svg)](https://github.com/kentzjh-cmd/cyber-wallfacer/actions/workflows/ci.yml)
[![Security](https://github.com/kentzjh-cmd/cyber-wallfacer/actions/workflows/security.yml/badge.svg)](https://github.com/kentzjh-cmd/cyber-wallfacer/actions/workflows/security.yml)
[![Release](https://img.shields.io/github/v/release/kentzjh-cmd/cyber-wallfacer)](https://github.com/kentzjh-cmd/cyber-wallfacer/releases)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](./LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](https://www.python.org/downloads/)
[![Zero Dependencies](https://img.shields.io/badge/runtime%20deps-0%20(pure%20stdlib)-brightgreen.svg)](./pyproject.toml)

English | [Chinese (docs/zh/README.md)](docs/zh/README.md)

> **Blue-team security MCP & CLI with zero third-party runtime dependencies, mechanical anti-hallucination (`LayeredAnchor` + 3-state epistemic grading), and isolated sandbox proof-of-closure.**

![Cyber Wallfacer agy MCP anti-hallucination demo](docs/assets/mcp-anti-hallucination-demo.gif)

---

## Copy-Paste to Your Coding Agent

Paste this one line into **Antigravity (`agy`)**, **Claude Code**, **Cursor**, or **Codex**:

```text
Use the wallfacer MCP server (or install `cyber-wallfacer` and run `wallfacer onboard .`) to perform a read-only security audit of this repo. Degrade gracefully via `disabled_layers` if semgrep, trivy, Docker, or cloud/WAF/EDR snapshots are absent. Verify every claim with LayeredAnchor before writing, and report noise reduction plus the Top 1 Choke Point.
```

## 2-Line Quick Install

```bash
pip install cyber-wallfacer && wallfacer onboard .
# Or zero-install ephemeral run:
uvx --from cyber-wallfacer wallfacer onboard .
```

## 1-Line MCP Setup (4 Clients)

| Client | Register MCP Server & Install Packaged Skills |
| --- | --- |
| **Antigravity (`agy`)** | `agy mcp add wallfacer -- "$(which wallfacer)" mcp --allow-root . && wallfacer skill install --target agy` |
| **Claude Code** | `claude mcp add wallfacer -- "$(which wallfacer)" mcp --allow-root . && wallfacer skill install --target claude` |
| **Codex** | `codex mcp add wallfacer -- "$(which wallfacer)" mcp --allow-root . && wallfacer skill install --target codex` |
| **Cursor** | Add `.cursor/mcp.json` below and run `wallfacer skill install --target cursor` |

<details>
<summary>Cursor <code>.cursor/mcp.json</code>, additional Coding Agents (mcode/zcode/pi/opencode/kimi) & source-checkout MCP snippet</summary>

```json
{
  "mcpServers": {
    "wallfacer": {
      "command": "wallfacer",
      "args": ["mcp", "--allow-root", "."]
    }
  }
}
```

Install packaged skills for additional Coding Agents (or use `--target agents` for repo-local `.agents/skills/` shared by OpenCode, Pi, ZCode, and Kimi Code):

```bash
wallfacer skill install --target mcode     # MiniMax Code CLI / Desktop (~/.minimax/skills/)
wallfacer skill install --target zcode     # Zhipu ZCode CLI / Desktop (~/.zcode/skills/)
wallfacer skill install --target pi        # Pi Coding Agent (~/.pi/agent/skills/)
wallfacer skill install --target opencode  # OpenCode (~/.config/opencode/skills/)
wallfacer skill install --target kimi      # Kimi Code CLI (~/.kimi/skills/)
wallfacer skill install --target agents    # Repo-local ./.agents/skills/ (OpenCode, Pi, ZCode, Kimi Code)
```

From a source checkout (without `pip install`):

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

</details>

---

## Why Cyber Wallfacer?

Traditional SAST/ASPM tools flood defenders with disconnected, unverified alerts, while black-box red-team AI agents blindly probe from the outside without defender context. **Cyber Wallfacer** fuses **five read-only blue-team layers**—source code & SAST, web proxies & WAFs, cloud/IaC/IAM, host/container baselines, and EDR runtime telemetry—with **Agent-anchored discoveries** inside one project-isolated `SecurityGraph`, verifies the **attacker's path of least resistance** in an isolated sandbox, and only marks a chain `CLOSED` after replaying both the attack PoC and a benign control regression check.

| Dimension | Traditional SAST / ASPM | Black-Box Red-Team AI Pentest | Cyber Wallfacer |
| --- | --- | --- | --- |
| **Perspective** | Code-only / fragmented silos | External blind probing | **Omniscient blue-team** (5 read-only layers + Agent-anchored graph) |
| **Discovery Ceiling** | Hardcoded language/server regex rules | Unbounded black-box trial & error | **Model Ceiling + Framework Guardrails**: LLM discovers logic/config flaws; code enforces fusion, anchors & coverage |
| **Prioritization** | Static CVSS / rule severity | Opportunistic brute-force | **Tail-first (`P1 -> P3`) + Least-Resistance Greedy Frontier** (`Impact * Evidence / Resistance`, 3-tier role oracle) |
| **Epistemic Rigor** | Unverified alerts (high FP) | Unverified claims / live prod risk | **3-state grading (`configured` / `effective` / `verified`)** + mechanical `LayeredAnchor` & `HttpReceipt` checks |
| **Remediation** | Generic advice | Exploit report only | **Advisory cross-layer Choke Points + PoC replay proof-of-closure** (with benign control regression guard) |
| **Runtime & Surface** | Heavy proprietary stacks | LLM-only, opaque | **Pure-stdlib 0-token deterministic core** + optional BYOK LLM (`ModelPool`) + native **10-tool canonical MCP Server** |

---

## 30-Second CLI Quickstart (From Source)

The core engine and the built-in 5-layer benchmark workspace ([examples/orders-benchmark](examples/orders-benchmark/wallfacer.yaml)) run out of the box with **Python 3.10+ and zero third-party dependencies**:

```bash
git clone https://github.com/kentzjh-cmd/cyber-wallfacer.git
cd cyber-wallfacer

# 1. Full pipeline: sync -> align -> P1->P3 deduction -> sandbox verify -> proof-of-closure
PYTHONPATH=src python3 -m wallfacer.cli run \
  --workspace examples/orders-benchmark \
  --verify --close --format markdown

# 2. (Optional) Export SARIF 2.1.0 + redacted audit bundle
PYTHONPATH=src python3 -m wallfacer.cli run \
  --workspace examples/orders-benchmark \
  --verify --close --format sarif \
  --save-run --runs-dir /tmp/wallfacer-runs > /tmp/orders-benchmark.sarif.json

# 3. Zero-Docker onboarding from a repo or non-code IaC/K8s/Trivy directory
PYTHONPATH=src python3 -m wallfacer.cli onboard examples/k8s-iam-ci-lab

# 4. Diff-aware PR gate: only newly introduced reachable risks fail (baseline-suppressed)
PYTHONPATH=src python3 -m wallfacer.cli gate --workspace examples/orders-benchmark --format json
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

## Architecture & How It Works

```mermaid
flowchart LR
    subgraph L5["5-Layer Read-Only Workspace"]
        C["Code & SAST<br/>(Py / TS / Go / Java / Any Repo)"]
        W["Web Proxy & WAF<br/>(Nginx / Caddy / SafeLine / ModSec)"]
        CL["Cloud & IaC / IAM<br/>(K8s / AWS IAM / Terraform / CI)"]
        H["Host & Container<br/>(Trivy / Defender / Host Posture)"]
        E["EDR Runtime<br/>(Wazuh / Enforcement & Alerts)"]
    end

    G["Project-Isolated SecurityGraph<br/>(Collector Warmup + Agent-Anchored<br/>In-Memory / Neo4j)"]
    D["Tail-First Corridors (P1 -> P3)<br/>+ N6 Greedy Frontier<br/>(Impact * Evidence / Resistance)"]
    S["Isolated Sandbox Replay<br/>(Local Rule / Twin / Live Lab<br/>+ Stateful HTTP & HttpReceipt)"]
    R["Advisory Choke Points<br/>& Verified Proof-of-Closure (CLOSED)"]

    C & W & CL & H & E --> G --> D
    D -- "Pruned early<br/>(effective gate / no spread)" --> M["MITIGATED"]
    D -- "Least-resistance<br/>active frontier" --> S
    S -- "LayeredAnchor +<br/>foothold unlock" --> G
    S -- "Attack blocked +<br/>benign control pass" --> R
```

### Canonical 10-Tool MCP Surface

Cyber Wallfacer exposes **10 orthogonal tools** over stdio JSON-RPC 2.0 (`wallfacer mcp`) with a server-driven `_state` cursor envelope, paired with packaged playbooks ([skills/wallfacer/SKILL.md](skills/wallfacer/SKILL.md), [skills/wallfacer-collect/SKILL.md](skills/wallfacer-collect/SKILL.md)):

* **Orient & Workspace**: `wallfacer_workspace`, `wallfacer_orient`
* **Inspect**: `wallfacer_graph_query`
* **Assert / Refute & Verify**: `wallfacer_verify_anchor`, `wallfacer_graph_write`, `wallfacer_sandbox_http`, `wallfacer_sandbox_probe`
* **Converge & Close**: `wallfacer_run_pipeline`, `wallfacer_plan_choke_points`, `wallfacer_closure`

See [Antigravity (`agy`) & Range E2E Report](docs/AGY_RANGE_E2E_REPORT.md) for live MCP orchestration telemetry and workflow details.

### Pluggable Skills (`.wallfacer/skills/`)

Stage-bound Markdown skills (`recon`, `code_audit`, `stage3_verify`, `closure`) are loaded in **Operator-First** priority order:

1. **Workspace tier**: `<workspace>/.wallfacer/skills/**/*.md` (highest priority; team/framework-specific invariants)
2. **User / plugin tier**: `--skills-dir`, `WALLFACER_SKILLS_DIR`, or `~/.wallfacer/skills/**/*.md`
3. **Built-in tier**: packaged defaults under `src/wallfacer/playbooks/skills/`

Every skill must pass a mechanical `<!-- wallfacer-contract: {...} -->` admission gate (`non_destructive_only: true`, sandbox ceiling, canonical 10-tool allowlist, `<= 1,200` chars for `contextual` skills, and safety-override screening). Inspect or validate locally with:

```bash
wallfacer skill list --workspace /path/to/workspace
wallfacer skill validate /path/to/workspace/.wallfacer/skills
```

See [skills/wallfacer/references/custom-skill-authoring.md](skills/wallfacer/references/custom-skill-authoring.md) for frontmatter fields, cache-boundary placement (`core` vs. `contextual`), and deterministic trigger tags.

> Note: Runtime auto-injection is currently wired for `code_audit` and `stage3_verify`; `recon` and `closure` contract slots are registered and validated offline for upcoming runtime wiring.

### Bring Your Own LLM (BYOK) & `ModelPool` Failover

Optional LLM-assisted modes (`--use-llm`, `--recon-config`, `--audit-code`) accept any **OpenAI-compatible endpoint** (OpenAI, OpenRouter, DeepSeek, MiniMax, GLM, Anthropic-compatible gateways, or local Ollama/vLLM) with `ModelPool` failover:

```bash
export WALLFACER_LLM_BASE_URL="https://api.openai.com/v1"   # or http://127.0.0.1:11434/v1 for Ollama
export WALLFACER_LLM_MODEL="gpt-4o-mini"
export WALLFACER_LLM_API_KEY="sk-..."

PYTHONPATH=src python3 -m wallfacer.cli run \
  --workspace examples/orders-benchmark \
  --use-llm --recon-config --audit-code --verify --close --format markdown
```

---

<details>
<summary><b>Design Philosophy: Model Ceiling + Framework Guardrails</b></summary>

1. **The LLM/Agent Defines the Discovery Ceiling — Never Endless Regex Parsers**: Existing deterministic collectors stay a zero-token warmup floor; business-logic IDORs, auth gaps, arbitrary proxies, and multi-step chains are discovered by the Agent guided by stack-agnostic playbooks ([skills/wallfacer/SKILL.md](skills/wallfacer/SKILL.md)).
2. **Organic Persistent Fusion (`Collector` Warmup + `Agent-Anchored` Knowledge)**: Findings and links fuse into one `project_id`-scoped `SecurityGraph` with `provenance`, `review_status`, and content-hash staleness invalidation.
3. **Mechanical Anti-Hallucination & Three-State Epistemic Grading**: Every write passes `LayeredAnchor` or `HttpReceipt` verification. Gates enforce `configured` (never prunes/closes), `effective` (may prune low-impact noise, never `CLOSED`), and `verified` (empirical sandbox replay + benign control pass — the only state allowed to mark `CLOSED`).
4. **Anti-Laziness Guardrails & Corridor-vs-Chain Discipline**: Persistent review queues, `unconsumed_signals`, and explicit coverage gaps remain visible until confirmed or refuted with evidence. Corridors model Assume Breach reachability; an `AttackChain` forms only when a corridor confluences with a real exposure/defect primitive.
5. **Adversarial Least-Resistance Greedy Exploration & LLM Incremental Discovery**: Rank chains by `Impact * Evidence / Resistance` across a 3-tier role oracle (`anonymous` < `low_priv` < `privileged` oracle) and separate the 0-token deterministic floor from LLM incremental discoveries in every benchmark.

Grounded in four invariants ([AGENTS.md](AGENTS.md)): **Compounding Error & Verifier Dominance ($p^k$)**, **POMDP & Value of Information (VoI)**, **Context as a Scarce Working Register**, and **The Bitter Lesson Filter**.

</details>

<details>
<summary><b>Empirical Results & Measured Benchmarks (6 Real Upstream Apps)</b></summary>

#### 1. Real-World Target Matrix (Unmodified Upstream Applications)

| Target & Stack | Defense Layers | Graph Scale & Noise Reduction | Headline Live-Verified & LLM Incremental Discoveries | Report |
| --- | --- | --- | --- | --- |
| **Dolibarr 24.0.4** (PHP 8.5-FPM + Nginx + MariaDB, 3-node B2B ERP/CRM) | Caddy edge + Nginx + Host Posture + Trivy CVEs + Semgrep (`4` layers) | `180` nodes / `211` edges (`+111` Agent-aligned edges vs. `1` deterministic); SARIF clustering **`-53.0%`**; BFS bounding **`-95.4%`** (`7,098 -> 323` chains); **`166` `sandbox_confirmed`**, `182` HTTP receipts | **Unauthenticated `/install/step1.php` `install.lock` bypass**; `/admin/tools/ui/components/test_buttons.php` `NOLOGIN` (`15` `exploitable` chains); `/api/index.php` wildcard CORS; `2` `takepos/invoice.php` IDORs missed by Semgrep + `1` SQLi FP suppressed; `4` real CVEs live-verified | [DOLIBARR_LAB_REPORT.md](docs/DOLIBARR_LAB_REPORT.md) |
| **RuoYi-Vue v3.9.3** (Java 17 / Spring Boot 4.1.2 + MySQL 8 + Redis 7.4) | OWASP ModSecurity CRS v4 (`796–864` rules) + Wazuh EDR `4.14.11` + Trivy + Cloud (`5` full layers) | `1,007` nodes / `1,576` edges / `0` unaligned; `135–138` chains (`11–12` `sandbox_confirmed` gates, `8–11` `exploitable`); cold-start `CodeAuditAgent` `8` sinks / `7` auto-linked routes | **`/system/notice/{id}` & `/test/user/{id}` 3-gate `sandbox_confirmed` IDORs**; **`/test/user/list`** plaintext credential leak; `CacheController` read-perm Redis flush (blocked by guardrail); `SecurityConfig.java:106` + `application-druid.yml` + `/druid/basic.json`; source-vs-jar drift catch | [JAVA_LAB_REPORT.md](docs/JAVA_LAB_REPORT.md) · [AGY_RANGE_E2E_REPORT.md](docs/AGY_RANGE_E2E_REPORT.md) |
| **usememos/memos v0.18.2** (Go / Echo, 2 vCPU / 2 GB cloud host) | Public HTTPS Nginx + ModSecurity CRS `3.3.5` (`916 -> 917` rules) + cross-network Wazuh `4.14.11` | `62` Echo routes (`48` `JWTMiddleware`-guarded); `208` nodes / `315` edges / `0` unaligned | Live **`CVE-2024-29029`** SSRF (`200` bypass in `DetectionOnly` -> `403` blocked by virtual patch `VP-99001`), authenticated benign control (`control_passed=True`), closed end-to-end via `wallfacer mcp` | [MEMOS_CLOUD_PILOT_REPORT.md](docs/MEMOS_CLOUD_PILOT_REPORT.md) |
| **Gogs v0.14.4** (Go / Macaron, unmodified upstream release binary) | OWASP CRS `4.31.0` (`706` rules) + Wazuh EDR + Trivy (`91` CVEs) + Semgrep (`255` findings) | `1,384` nodes / `2,298` edges / `0` unaligned; `236` chains -> **`8`** reachable source-to-sink paths | `sandbox_confirmed` WAF interception (`403` CRS `941xxx` vs. `200` direct) + declarative CSRF-aware login; fixed 4 general platform extraction/alignment defects (D1–D4) | [GOGS_LAB_REPORT.md](docs/GOGS_LAB_REPORT.md) |
| **SearXNG `4101794`** (Python / Flask) | OWASP CRS + Wazuh EDR + Trivy (`2,248` CVEs) + Semgrep (`182` findings) | `2,557` nodes / `2,931` edges (`528` cross-layer) / `0` unaligned; **`182` SAST -> `152` chains -> `20` reachable paths** | Live **`sandbox_confirmed` SSRF** (CWE-918); runtime Wazuh alert-window blindness overturned static `policy_mode=block` posture -> `6` ranked remediations across 5 layers | [SEARXNG_LAB_REPORT.md](docs/SEARXNG_LAB_REPORT.md) |
| **OWASP Juice Shop** (Node.js / Express on KVM guest) | SafeLine CE WAF + Wazuh OSS EDR + Neo4j 5 (`dev/` full lab) | Dual-channel replay (`403` + real SafeLine `event_id` vs. `200` direct SQLi) | Mechanically promoted `gate-p3-waf` from `PARTIAL` to `BLOCKED (sandbox_confirmed)` with verifiable runtime citation | [dev/README.md](dev/README.md) |

#### 2. PHP + Java Dual-Stack N6 Baseline

| Dimension | PHP Stack Baseline (`Dolibarr 24.0.4`, Round 13b) | Java Stack Baseline (`RuoYi-Vue v3.9.3`, PR #148 Runs 2–3) |
| --- | --- | --- |
| **Auth & Denial Protocol** | Form POST + HTML hidden CSRF + PHP session cookie; HTTP `200` HTML refusal banners | JSON `POST /login` JWT `Bearer` + Servlet `JSESSIONID`; HTTP `200` JSON `{"code":401\|403}` envelopes |
| **Deterministic Floor (0 tokens)** | `127` nodes / `69` edges / `1` aligned edge / `12` receipts / `0` stateful findings | `12` Semgrep candidates / `147` Spring routes / `796` CRS rules / `7` static probes |
| **LLM Incremental Discovery** | **`+111` cross-layer edges**, **`12` new `CODE_SINK`s**, **`182` receipts**, **`166` `sandbox_confirmed` chains**, **`15` `exploitable`** | **`8` cold-start code sinks / `7` auto-linked routes**, **`11–12` `sandbox_confirmed` gates**, **`3` `code_anchored` stateful findings** outside `probes.json` |

#### 3. Quantitative Suites & CI Quality Gates

| Suite / Gate | Scope | Measured Baseline | Reference |
| --- | --- | --- | --- |
| **`wallfacer-core-eval-v1` (Deterministic)** | 20 cases (`tp`, `tn`, `waf_block`, `drift`; local + loopback HTTP) | **20 / 20 (100%)** · Recall `1.0000` · Precision `1.0000` · **FPR `0.0000`** · `0` tokens | [BENCHMARK.md](docs/BENCHMARK.md) |
| **`wallfacer-core-eval-v1` (Live LLM)** | Same 20 cases with historical dual-agent across 2 LLMs | `glm-5.3-flash`: **18/20** (`FPR 0.0000`) · `deepseek-v4.1-flash`: **13/20** (`FPR 0.0000`) · `0` hallucinated verdicts | [BENCHMARK.md](docs/BENCHMARK.md) §2.1 |
| **Phase 0 Static Audit (`Semgrep 1.188.0`)** | OWASP Python Benchmark (`1,230` Flask files, `311` in-scope) | `P=0.4906` / `R=0.4298` / `F1=0.4581` · `100%` idempotent | [BENCHMARK.md](docs/BENCHMARK.md) §P2 |
| **Offline Real-Product Per-Layer CI** | Zero-Docker per-PR fixtures (Gogs, SearXNG, non-code K8s/IAM/CI) | **Recall `1.00`**; noise reduction **`69.9%`** (Gogs) & **`50.0%`** (SearXNG) | [BENCHMARK.md](docs/BENCHMARK.md) §R2 |
| **Unit Tests, Typing & Security CI** | Python `3.10–3.12` matrix + wheel E2E + docs/arch guards | **`1,265+` tests** (`0` runtime deps) · `mypy --strict` · `ruff` + `ruff --select S` · `≥ 85%` coverage | [Makefile](Makefile) |

</details>

<details>
<summary><b>Evolution & Delivery Status (N1–N8 & Archived M1–M16-A)</b></summary>

| Stage | Status | Theme | Key Capabilities Delivered |
| --- | --- | --- | --- |
| **N1** | ✅ Delivered | Semantic correction for real attack chains | Explicit `AnchorRole` + Exposure Corridors vs. `AttackChain`, all-layer `RiskSignal`, 3-state gates, orthogonal `reachability` × `exploitability`, typed transitions |
| **N2** | ✅ Delivered | MCP-first usability & productization | Read-only MCP tools, zero-Docker `wallfacer onboard`, diff-aware `wallfacer gate` + SARIF GitHub Action, decision-first reports |
| **N3** | ✅ Delivered | Evidence & state continuity | Layer-typed `LayeredAnchor`, `ChainStep` handoff, stateful `HttpReceipt` step binding, anchoring policy gate, K8s advisory actions |
| **N4** | ✅ Delivered | Layer parity & stage depth | Per-layer freshness & time-drift guard, online read-only K8s/AWS IAM connectors, ATT&CK stages, composed multi-vuln chaining |
| **N5** | ✅ Delivered | Agent-first organic fusion | Dual-source persistent graph, `review_status` + hash staleness, SSE streaming & 400K/70% compaction, Dolibarr 24.0.4 benchmark |
| **N6** | ✅ Delivered | Least-resistance greedy exploration | Single-agent `WallbreakerAgentEngine` + `AsyncProbeDispatcher`, greedy frontier + 3-tier role oracle, PHP + Java dual-stack baseline |
| **N7** | ✅ Delivered | Open-standards funnel & surface consolidation | 5 adapters under `collectors/standards/` (`sarif`, `cyclonedx`, `ocsf`, `iac_ir`, `gateway_ir`), plugins, `wallfacer export`, 10-tool MCP + `_state`, removed `legacy/` & `web/` |
| **N8** | 🔄 In Progress | Token efficiency, evidence packets & Stage 6 validation | Tool-output distillation & token ledger, `UncertaintyItem` frontier, routed-chain equivalence folding, round-0 evidence packet, `WIND_DOWN` write-only guard |

Earlier `M1–M16-A` milestones are archived in [docs/DELIVERED_MILESTONES.md](docs/DELIVERED_MILESTONES.md). Task-level details live in [docs/ITERATION_PLAN.md](docs/ITERATION_PLAN.md), [docs/TASKS.md](docs/TASKS.md), and [CHANGELOG.md](CHANGELOG.md).

</details>

<details>
<summary><b>Advanced: Neo4j Persistence, Live Target Labs & Local Development</b></summary>

* **Local Neo4j 5 Graph Store** (`127.0.0.1:7474 / 7687` only):
  ```bash
  cp .env.example .env.local
  docker compose up -d --wait
  python3 -m venv .venv && .venv/bin/pip install -e ".[neo4j,yaml,dev]"
  .venv/bin/wallfacer run --workspace examples/orders-benchmark --store neo4j --verify --close
  ```
* **Full Live Lab (`dev/`)**: SafeLine CE + Wazuh OSS + OWASP Juice Shop + Neo4j 5 (`cd dev && make up && make verify && make close`). See [dev/README.md](dev/README.md).
* **Local Development & Verification**:
  ```bash
  make check
  PYTHONPATH=src python3 -m unittest discover -s tests -v
  ```

</details>

---

## Documentation

**English is the primary language of this documentation set**, with parallel Chinese counterparts under [docs/zh/](docs/zh/INDEX.md). When the two versions disagree, the English document is authoritative.

* [System Architecture (ARCHITECTURE.md)](docs/ARCHITECTURE.md) · [Input Spec (INPUT_SPEC.md)](docs/INPUT_SPEC.md) · [Benchmark (BENCHMARK.md)](docs/BENCHMARK.md)
* [Dolibarr 24.0.4 Report](docs/DOLIBARR_LAB_REPORT.md) · [Java Range Lab Report](docs/JAVA_LAB_REPORT.md) · [Memos Cloud Pilot](docs/MEMOS_CLOUD_PILOT_REPORT.md) · [Gogs Lab](docs/GOGS_LAB_REPORT.md) · [SearXNG Lab](docs/SEARXNG_LAB_REPORT.md) · [N7 Live-Fire & Stage 6](docs/N7_LIVEFIRE_REPORT.md) · [Antigravity (`agy`) E2E Report](docs/AGY_RANGE_E2E_REPORT.md)
* [AI Agent Skill (SKILL.md)](skills/wallfacer/SKILL.md) · [Collector Skill](skills/wallfacer-collect/SKILL.md) · [Contributing](CONTRIBUTING.md) · [Code of Conduct](CODE_OF_CONDUCT.md) · [Security Policy](SECURITY.md) · [Changelog](CHANGELOG.md)

<details>
<summary>Engineering & Governance Docs</summary>

* [Agent Collaboration & Engineering Standards (AGENTS.md)](AGENTS.md)
* [Product Requirements (PRD.md)](docs/PRD.md)
* [Iteration Plan (ITERATION_PLAN.md)](docs/ITERATION_PLAN.md)
* [Live Task Board (TASKS.md)](docs/TASKS.md)
* [Delivered Milestones Archive (DELIVERED_MILESTONES.md)](docs/DELIVERED_MILESTONES.md)
* [Technical Debt Register (TECHDEBT.md)](docs/TECHDEBT.md)
* [Sandbox Environment Plan (SANDBOX_PLAN.md)](docs/SANDBOX_PLAN.md)
* [Stage Retrospective (RETROSPECTIVE.md)](docs/RETROSPECTIVE.md)
* [Logic Tabletop Simulation (TABLETOP_SIMULATION.md)](docs/TABLETOP_SIMULATION.md)
* [Live-Lab Reproduction Guide (LAB_ENV_REPRODUCTION.md)](docs/LAB_ENV_REPRODUCTION.md)
* [Live-LLM Validation Log (E2E_LIVE_LLM_VALIDATION.md)](docs/E2E_LIVE_LLM_VALIDATION.md)

</details>

---

## License

Open source under the [MIT License](./LICENSE).

<!-- mcp-name: io.github.kentzjh-cmd/cyber-wallfacer -->
