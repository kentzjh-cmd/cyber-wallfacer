# Cyber Wallfacer

[![CI](https://github.com/kentzjh-cmd/cyber-wallfacer/actions/workflows/ci.yml/badge.svg)](https://github.com/kentzjh-cmd/cyber-wallfacer/actions/workflows/ci.yml)
[![Security](https://github.com/kentzjh-cmd/cyber-wallfacer/actions/workflows/security.yml/badge.svg)](https://github.com/kentzjh-cmd/cyber-wallfacer/actions/workflows/security.yml)
[![Release](https://img.shields.io/github/v/release/kentzjh-cmd/cyber-wallfacer)](https://github.com/kentzjh-cmd/cyber-wallfacer/releases)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](./LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](https://www.python.org/downloads/)
[![Zero Dependencies](https://img.shields.io/badge/runtime%20deps-0%20(pure%20stdlib)-brightgreen.svg)](./pyproject.toml)

English | [Chinese (docs/zh/README.md)](docs/zh/README.md)

> **Blue-team-first, multi-layer security context fusion and Agent-driven risk discovery platform — uniting an omniscient white-box security graph, adversarial least-resistance greedy deduction, isolated sandbox verification, and evidence-backed proof-of-closure.**

Traditional SAST/ASPM tools flood defenders with disconnected, unverified alerts, while black-box red-team AI agents blindly probe from the outside without defender context. **Cyber Wallfacer** fuses **five read-only blue-team layers**—source code & SAST, web proxies & WAFs, cloud/IaC/IAM, host/container baselines, and EDR runtime telemetry—with **Agent-anchored discoveries** inside one project-isolated `SecurityGraph`. It computes potential exposure corridors from high-value targets, explores the **attacker's path of least resistance** first inside an isolated sandbox, and only marks an attack chain `CLOSED` after replaying both the attack PoC and a benign control regression check.

| Dimension | Traditional SAST / ASPM | Black-Box Red-Team AI Pentest | Cyber Wallfacer |
| --- | --- | --- | --- |
| **Perspective** | Code-only / fragmented silos | External blind probing | **Omniscient blue-team** (5 read-only layers + Agent-anchored graph) |
| **Discovery Ceiling** | Hardcoded language/server regex rules | Unbounded black-box trial & error | **Model Ceiling + Framework Guardrails**: LLM discovers logic/config flaws; code enforces fusion, anchors & coverage |
| **Prioritization** | Static CVSS / rule severity | Opportunistic brute-force | **Tail-first (`P1 -> P3`) + Least-Resistance Greedy Frontier** (`Impact * Evidence / Resistance`, 3-tier role oracle) |
| **Epistemic Rigor** | Unverified alerts (high FP) | Unverified claims / live prod risk | **3-state grading (`configured` / `effective` / `verified`)** + mechanical `LayeredAnchor` & `HttpReceipt` checks |
| **Remediation** | Generic advice | Exploit report only | **Advisory cross-layer Choke Points + PoC replay proof-of-closure** (with benign control regression guard) |
| **Runtime & Surface** | Heavy proprietary stacks | LLM-only, opaque | **Pure-stdlib 0-token deterministic core** + optional BYOK LLM (`ModelPool`) + native **10-tool canonical MCP Server** |

---

## Design Philosophy: Model Ceiling + Framework Guardrails

Cyber Wallfacer is built around five explicit engineering principles (codified in [AGENTS.md](AGENTS.md)):

1. **The LLM/Agent Defines the Discovery Ceiling — Never Endless Regex Parsers**
   Static scanners stall when forced to write an endless catalog of per-server (`httpd.py`, `caddy.py`, `envoy.py`) and per-language (`code_php.py`, `code_rust.py`) regex parsers. Existing deterministic collectors remain as a **zero-token warmup floor**, while external intrusion beachheads—business-logic IDORs, authentication symmetry violations, arbitrary reverse-proxy configs, and multi-step stateful chains—are discovered by the Agent guided by stack-agnostic playbooks ([skills/wallfacer/SKILL.md](skills/wallfacer/SKILL.md), `playbooks/`).
2. **Organic Persistent Fusion (`Collector` Warmup + `Agent-Anchored` Knowledge)**
   Collector snapshots and Agent-discovered findings/edges fuse into one persistent, `project_id`-scoped `SecurityGraph` carrying `provenance` (`collector` vs. `agent_anchored`), `review_status` (`unreviewed` / `confirmed` / `refuted`), and content-hash staleness invalidation—so confirmed knowledge compounds across runs and automatically reverts to `unreviewed` whenever underlying files drift.
3. **Mechanical Anti-Hallucination & Three-State Epistemic Grading**
   No finding, cross-layer edge, gate verdict, or refutation enters persistent storage on bare LLM intuition. Every write must pass mechanical `LayeredAnchor` verification (confined file path + line range + verbatim quote/hash, read-only cloud receipt, or content-addressed `HttpReceipt`), and control gates enforce three non-negotiable epistemic states:
   * **`configured`** (static posture only) — **never prunes, mitigates, or closes** a chain.
   * **`effective`** (deterministic applicability + bypass analysis with recorded environment `scope`) — may prune low-impact noise, never claims `CLOSED`.
   * **`verified`** (isolated sandbox empirical replay + benign control pass) — the **only** state permitted to mark a chain `CLOSED` or `sandbox_confirmed`.
4. **Anti-Laziness Guardrails & Corridor-vs-Chain Discipline**
   Persistent review queues (`wallfacer_get_review_queue`), `unconsumed_signals`, and explicit coverage gaps keep unreviewed configs, public entrypoints, and stale layers visible until confirmed or refuted with evidence. Reverse deduction from Crown Jewels produces **Potential Exposure Corridors** (Assume Breach reachability without guessing IAM business intent); an `AttackChain` is instantiated only when a corridor confluences with an actual exposure/defect primitive, and non-HTTP cross-layer Choke Points remain transparently **advisory**.
5. **Adversarial Least-Resistance Greedy Exploration & LLM Incremental Discovery**
   The defender's white-box global view is used to compute and verify the **red team's path of least resistance** first. The single-agent N6 kernel (`WallbreakerAgentEngine` + `deduction/frontier.py`) ranks chains dynamically by domain-agnostic `Impact * Evidence / Resistance` across a **three-tier role oracle** (`anonymous` Tier 0 -> `low_priv` Tier 1 starting foothold -> `privileged` Tier 2 differential oracle), prunes dead-end siblings in real time, boosts downstream chains unlocked by confirmed footholds, and pivots read-only between runtime HTTP diffs (`sandbox_diff_request`) and source code (`read_code_context`). Every live benchmark explicitly tracks **two-layer attribution**: separating the **0-token deterministic baseline** from **LLM Incremental Discovery** beyond SAST, Trivy, and static probe profiles.

#### Theoretical Grounding: Why These Guardrails Compound

Rather than tuning agent orchestration purely by trial and error, the five principles above rest on four architectural invariants:

- **Compounding Error & Verifier Dominance ($p^k$)**: An unverified $k$-step stochastic trajectory decays exponentially in reliability ($p^k$). Moving deterministic work out of the LLM shortens $k$, while mechanical verifiers (`LayeredAnchor`, `HttpReceipt`, `enforce_verdict_evidence`) convert open-loop decay into bounded closed-loop convergence.
- **POMDP & Value of Information (VoI)**: Blue-team investigation is a Partially Observable Markov Decision Process over a shared belief state (`SecurityGraph`). Optimal actions maximize risk-uncertainty reduction per unit cost ($\Delta H / C(a)$)—modeling the **analytical workflow**, not human org-chart silos.
- **Context as a Scarce Working Register**: Multi-turn input cost scales quadratically ($O(N^2)$) while irrelevant payloads dilute attention. Distilling tool outputs at ingress (with `expand_receipt` on demand), **retaining shared global working memory** (with L1/L2 compaction) rather than wiping cross-target context, and folding equivalence classes strictly for **routed** chains strictly dominates naive stateless resets (validated in N7 Stage 6 A/B).
- **The Bitter Lesson Filter**: Hard-coded multi-agent roleplay scripts depreciate with every frontier model generation. Cyber Wallfacer invests only in assets that **compound as models improve**: open-standard deterministic ingestion (N7), unforgeable verifiers, and high-signal graph pruning structures.

---

## Empirical Results & Measured Benchmarks

Cyber Wallfacer is validated continuously on **six unmodified upstream real-world applications** spanning PHP, Java, Go, Python, and Node.js, alongside zero-dependency quantitative regression suites.

### 1. Real-World Target Matrix (Unmodified Upstream Applications)

| Target & Stack | Defense Layers | Graph Scale & Noise Reduction | Headline Live-Verified & LLM Incremental Discoveries | Report |
| --- | --- | --- | --- | --- |
| **Dolibarr 24.0.4** (PHP 8.5-FPM + Nginx + MariaDB, 3-node B2B ERP/CRM) | Caddy edge + Nginx + Host Posture + Trivy CVEs + Semgrep (`4` layers) | `180` nodes / `211` edges (`+111` Agent-aligned edges vs. `1` deterministic); SARIF clustering **`-53.0%`**; BFS bounding **`-95.4%`** (`7,098 -> 323` chains); **`166` `sandbox_confirmed`**, `182` HTTP receipts | **Unauthenticated `/install/step1.php` `install.lock` bypass** (`DONOTLOADCONF` -> null `DOL_DATA_ROOT` -> writable `conf.php` overwrite — missed by Semgrep, Trivy & Rounds 1–13a); `/admin/tools/ui/components/test_buttons.php` `NOLOGIN` (`15` `exploitable` chains); `/api/index.php` wildcard CORS; `2` `takepos/invoice.php` IDORs missed by Semgrep + `1` SQLi FP suppressed; `4` real CVEs live-verified | [DOLIBARR_LAB_REPORT.md](docs/DOLIBARR_LAB_REPORT.md) |
| **RuoYi-Vue v3.9.3** (Java 17 / Spring Boot 4.1.2 + MySQL 8 + Redis 7.4) | OWASP ModSecurity CRS v4 (`796–864` rules) + Wazuh EDR `4.14.11` + Trivy + Cloud (`5` full layers) | `1,007` nodes / `1,576` edges / `0` unaligned; `135–138` chains (`11–12` `sandbox_confirmed` gates, `8–11` `exploitable`); cold-start `CodeAuditAgent` `8` sinks / `7` auto-linked routes | **`/system/notice/{id}` & `/test/user/{id}` 3-gate `sandbox_confirmed` IDORs** (auth bypassed, WAF bypassed, Wazuh EDR blind; unlocking `10` crown-jewel chains); **`/test/user/list`** plaintext credential leak; `CacheController` read-perm Redis flush (blocked by non-destructive guardrail); `SecurityConfig.java:106` + `application-druid.yml` + autonomous **`/druid/basic.json`** internal leak; source-vs-deployed-jar drift catch & `/roleMenuTreeselect/{roleId}` static-probe blind-spot catch (`roleId=2`) | [JAVA_LAB_REPORT.md](docs/JAVA_LAB_REPORT.md) · [AGY_RANGE_E2E_REPORT.md](docs/AGY_RANGE_E2E_REPORT.md) |
| **usememos/memos v0.18.2** (Go / Echo, 2 vCPU / 2 GB cloud host) | Public HTTPS Nginx + ModSecurity CRS `3.3.5` (`916 -> 917` rules) + cross-network Wazuh `4.14.11` | `62` Echo routes (`48` `JWTMiddleware`-guarded); `208` nodes / `315` edges / `0` unaligned | Live **`CVE-2024-29029`** SSRF (`200` bypass in `DetectionOnly` -> `403` blocked by virtual patch `VP-99001`), authenticated benign control (`GET /api/v1/user/me`, `control_passed=True`), closed end-to-end via `wallfacer mcp` with zero secret leakage | [MEMOS_CLOUD_PILOT_REPORT.md](docs/MEMOS_CLOUD_PILOT_REPORT.md) |
| **Gogs v0.14.4** (Go / Macaron, unmodified upstream release binary) | OWASP CRS `4.31.0` (`706` rules) + Wazuh EDR + Trivy (`91` CVEs) + Semgrep (`255` findings) | `1,384` nodes / `2,298` edges / `0` unaligned; `236` chains -> **`8`** reachable source-to-sink paths | `sandbox_confirmed` WAF interception (`403` CRS `941xxx` vs. `200` direct) + declarative CSRF-aware login; exposed and fixed 4 general platform extraction/alignment defects (D1–D4) | [GOGS_LAB_REPORT.md](docs/GOGS_LAB_REPORT.md) |
| **SearXNG `4101794`** (Python / Flask) | OWASP CRS + Wazuh EDR + Trivy (`2,248` CVEs) + Semgrep (`182` findings) | `2,557` nodes / `2,931` edges (`528` cross-layer) / `0` unaligned; **`182` SAST -> `152` chains -> `20` reachable paths** | Live **`sandbox_confirmed` SSRF** (CWE-918) with signed/unsigned/scheme/canary controls; runtime Wazuh alert-window blindness (`0` alerts in window) overturned static `policy_mode=block` posture -> `6` ranked remediations across 5 layers | [SEARXNG_LAB_REPORT.md](docs/SEARXNG_LAB_REPORT.md) |
| **OWASP Juice Shop** (Node.js / Express on KVM guest) | SafeLine CE WAF + Wazuh OSS EDR + Neo4j 5 (`dev/` full lab) | Dual-channel replay (`403` + real SafeLine `event_id` vs. `200` direct SQLi) | Mechanically promoted `gate-p3-waf` from `PARTIAL` to `BLOCKED (sandbox_confirmed)` with verifiable runtime citation | [dev/README.md](dev/README.md) |

### 2. PHP + Java Dual-Stack N6 Baseline & LLM Incremental Discovery

The same **N6 single-agent kernel** (`WallbreakerAgentEngine` + `deduction/frontier.py` + `SandboxHttpSession` + `AsyncProbeDispatcher`) holds a verified live-fire baseline across two contrasting enterprise stacks and two independent LLM providers — with **zero target-specific rules or hardcoded stack parsers**:

| Dimension | PHP Stack Baseline (`Dolibarr 24.0.4`, Round 13b) | Java Stack Baseline (`RuoYi-Vue v3.9.3`, PR #148 Runs 2–3) |
| --- | --- | --- |
| **Auth & Denial Protocol** | Form POST + HTML hidden CSRF + PHP session cookie; HTTP `200` HTML refusal banners | JSON `POST /login` JWT `Bearer` + Servlet `JSESSIONID`; HTTP `200` JSON `{"code":401\|403}` envelopes |
| **Model & Failover Verified** | `MiniMax-M3.1-Flash` (+ `glm-5.3-flash` hard-quota `429` fail-fast in **`2.88s`**, `primary_hits=1`; cooldown sticky routing **`1.63s`**) | `glm-5.3-flash` (zero-config cross-model cold-start & warm-graph execution) |
| **Deterministic Floor (0 tokens)** | `127` nodes / `69` edges / `1` aligned edge / `12` receipts / `0` stateful findings | `12` Semgrep candidates / `147` Spring routes / `796` CRS rules / `7` static probes |
| **LLM Incremental Discovery** | **`+111` cross-layer edges**, **`12` new `CODE_SINK`s**, **`182` receipts**, **`166` `sandbox_confirmed` chains**, **`15` `exploitable`**, breakthrough `/install/step1.php` `install.lock` bypass | **`8` cold-start code sinks / `7` auto-linked routes**, **`11–12` `sandbox_confirmed` gates**, **`3` `code_anchored` stateful findings** outside `probes.json` (`/test/user/list`, `/druid/basic.json`, `/roleMenuTreeselect/2`), `10` footholds unlocked |
| **Runtime Guardrail Discipline** | `0` malformed tool calls, clean L1–L3 context compaction (`320.6K -> 159.2K`), true `length_spread` / `body_sha256` differential detection | Refused destructive `DELETE` on `CacheController`; refuted stale static IDOR against patched binary in Run 1; anchored `application-druid.yml:44-51` while rejecting non-code docs/manifests |

### 3. Quantitative Suites & CI Quality Gates

| Suite / Gate | Scope | Measured Baseline | Reference |
| --- | --- | --- | --- |
| **`wallfacer-core-eval-v1` (Deterministic)** | 20 cases (`tp`, `tn`, `waf_block`, `drift`; local + loopback HTTP) | **20 / 20 (100%)** · Recall `1.0000` · Precision `1.0000` · **FPR `0.0000`** · Gate Accuracy `19/19` · `0` wasted probes · `0` tokens · `52.7 ms` (`P50 1.17 ms`) | [BENCHMARK.md](docs/BENCHMARK.md) |
| **`wallfacer-core-eval-v1` (Live LLM)** | Same 20 cases with historical dual-agent `ThreatStrategistAgent` across 2 LLMs | `glm-5.3-flash`: **18/20** (`Recall 1.00`, **`FPR 0.0000`**) · `deepseek-v4.1-flash`: **13/20** (`Precision 1.00`, **`FPR 0.0000`**) · **`0` hallucinated verdicts or epistemic violations** | [BENCHMARK.md](docs/BENCHMARK.md) §2.1 |
| **Phase 0 Static Audit (`Semgrep 1.188.0`)** | OWASP Python Benchmark (`1,230` Flask files, `311` in-scope) | `P=0.4906` / `R=0.4298` / `F1=0.4581` · `400` linked sinks / `777` `CALLS` edges · **`0` unparsable files** · `100%` idempotent | [BENCHMARK.md](docs/BENCHMARK.md) §P2 |
| **Offline Real-Product Per-Layer CI** | Zero-Docker per-PR fixtures (Gogs, SearXNG, non-code K8s/IAM/CI) | **Recall `1.00`** across all annotated expectations; noise reduction **`69.9%`** (Gogs, `664` chains) & **`50.0%`** (SearXNG, `278` chains) | [BENCHMARK.md](docs/BENCHMARK.md) §R2 |
| **Unit Tests, Typing & Security CI** | Python `3.10–3.12` matrix + wheel E2E + docs/arch guards | **`1,232+` unit tests** (`0` runtime deps) · `mypy --strict` · `ruff` + `ruff --select S` · `≥ 85%` core coverage ratchet · `100%` bilingual mirror parity | [Makefile](Makefile) |

---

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

1. **Omniscient 5-Layer Persistent Graph**: Every assessment runs inside a `project_id`-isolated workspace (in-memory or Neo4j 5), fusing zero-token collector warmups with `LayeredAnchor`-verified Agent findings and cross-layer links (`provenance`, `review_status`, and content-hash staleness checks).
2. **Tail-First Corridors (`P1 -> P2 -> P3`) & Least-Resistance Greedy Frontier**: Wallbreaker first evaluates **P1** (Crown Jewels, blast radius, IAM reachability, EDR enforcement/blind spots) to prune dead branches early, distinguishes pure **Exposure Corridors** from defect-backed **Attack Chains**, and then prioritizes active verification via `Impact * Evidence / Resistance` with 3-tier role-oracle awareness (`anonymous` < `low_priv` < `privileged` oracle) and real-time foothold unlocking.
3. **Deterministic Core + Optional BYOK LLM (`agentcore`)**:
   * **Zero-token deterministic default**: 5-layer sync, alignment, P1->P3 deduction, advisory Choke-Point planning, local/twin/live probe replay, diff-aware PR gating, and proof-of-closure run **100% deterministically with zero LLM calls and zero third-party dependencies**.
   * **Optional BYOK LLM (`--use-llm`, `--recon-config`, `--audit-code`)**: Runs the single-agent N6 kernel with `ModelPool` priority failover and cooldown routing, SSE streaming, 400K/70% context compaction, automatic secret redaction (`Redactor`), non-destructive sandbox guardrails, and mechanical evidence verification (`enforce_verdict_evidence`, `verify_layered_anchor`).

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

# 3. (Zero-Docker onboarding) one command from a repo or non-code IaC/K8s/Trivy directory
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

## Use with AI Coding Agents (MCP) & BYOK LLM

### Native Zero-Dependency MCP Server (Antigravity `agy` / Claude Code / Cursor / Codex)

Cyber Wallfacer ships a **zero-dependency stdio JSON-RPC 2.0 MCP server** (`wallfacer mcp`, **10 canonical orthogonal tools**) and a packaged agent workflow skill ([skills/wallfacer/SKILL.md](skills/wallfacer/SKILL.md)). External coding agents drive the complete discovery, verification, and closure loop across four tool families:

* **Orient & Workspace**: `wallfacer_workspace`, `wallfacer_orient`
* **Inspect**: `wallfacer_graph_query`
* **Assert / Refute & Verify**: `wallfacer_verify_anchor`, `wallfacer_graph_write`, `wallfacer_sandbox_http`, `wallfacer_sandbox_probe`
* **Converge & Close**: `wallfacer_run_pipeline`, `wallfacer_plan_choke_points`, `wallfacer_closure`

* **Blank-client install & Antigravity (`agy`) quickstart**:

```bash
# 1. Install Cyber Wallfacer into a clean Python 3.10+ environment (zero runtime dependencies)
pip install cyber-wallfacer
# Or install latest main: pip install "git+https://github.com/kentzjh-cmd/cyber-wallfacer.git"

# 2. Register the stdio MCP server in Antigravity (agy)
agy mcp add wallfacer -- "$(which wallfacer)" mcp --allow-root /path/to/your/workspace

# 3. Install the packaged agent skill
wallfacer skill install --target agy      # global: ~/.gemini/config/skills/wallfacer/SKILL.md
# Or repo-local discovery: wallfacer skill install --target agents
```

* **Real-world usage scenarios**:

| Scenario | Enabled Layers | Sandbox Tier | Typical Goal |
| --- | --- | --- | --- |
| **Lightweight dev / PR check** | `code` (optional SARIF); disable absent layers | `local_rule` (zero Docker) | Cold-start route/sink discovery, minimal patch, diff-aware PR gate |
| **5-layer blue-team triage** | `code` + `waf` + `edr` + `host` + `cloud` (read-only) | `twin` or authorized staging `live` | Prune SAST/CVE noise via P1->P3 corridors & converge Top Choke Points |
| **Agent-driven deep audit & CVE closure** | Target workspace + multi-role `auth_profiles` | `live` staging / container sandbox | Drain `review_queue`, live-prove business-logic/IDOR/CVE chains, verify fix + benign control (`CLOSED`) |

* **Running directly from a source checkout (without `pip install`)**: add to `~/.gemini/config/mcp_config.json` (or `.mcp.json` for Claude Code / Cursor / Codex):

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

See [Antigravity (`agy`) & Range E2E Report](docs/AGY_RANGE_E2E_REPORT.md) for live MCP orchestration telemetry and workflow details.

### Bring Your Own LLM (BYOK) & `ModelPool` Failover

To enable optional LLM-assisted modes (`--use-llm`, `--recon-config`, `--audit-code`), configure any **OpenAI-compatible endpoint** (OpenAI, OpenRouter, DeepSeek, MiniMax, GLM, Anthropic-compatible gateways, or local Ollama/vLLM) in your git-ignored workspace `.env.local` or environment. `ModelPool` supports ordered primary/backup failover with hard-quota `429` fail-fast and cooldown sticky routing:

```bash
export WALLFACER_LLM_BASE_URL="https://api.openai.com/v1"   # or http://127.0.0.1:11434/v1 for Ollama
export WALLFACER_LLM_MODEL="gpt-4o-mini"
export WALLFACER_LLM_API_KEY="sk-..."

PYTHONPATH=src python3 -m wallfacer.cli run \
  --workspace examples/orders-benchmark \
  --use-llm --recon-config --audit-code --verify --close --format markdown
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

### Live Target Labs & Declarative Verification Environments

* **Full Live Lab (`dev/`)**: SafeLine CE (WAF) + Wazuh OSS (EDR) + OWASP Juice Shop (KVM guest) + Neo4j 5, bound strictly to `127.0.0.1` or the Docker bridge gateway (`cd dev && make up && make verify && make close`). Full topology: [dev/README.md](dev/README.md).

---

## Evolution & Delivery Status (N1–N7 Delivered, N8 In Progress)

Building on the delivered `M1–M16-A` foundation (archived in [docs/DELIVERED_MILESTONES.md](docs/DELIVERED_MILESTONES.md)), the **N1–N7** multi-layer & Agent-first architecture is delivered and verified on `main`, and **N8** efficiency/orchestration work is in progress:

| Stage | Status | Theme | Key Capabilities Delivered |
| --- | --- | --- | --- |
| **N1** | ✅ Delivered | Semantic correction for real attack chains | Explicit `AnchorRole` + Potential Exposure Corridors vs. `AttackChain` confluence, all-layer `RiskSignal` default + caps/`unconsumed_signals`, 3-state epistemic gates (`configured`/`effective`/`verified`) + pruning invalidation, orthogonal `reachability` × `exploitability`, typed attack transitions, zero-Docker real-product CI fixtures |
| **N2** | ✅ Delivered | MCP-first usability & productization | Read-only MCP layer/corridor/context tools, zero-Docker `wallfacer onboard` (repos & non-code IaC/K8s/Trivy dirs), diff-aware `wallfacer gate` + SARIF GitHub Action, decision-first reports |
| **N3** | ✅ Delivered | Evidence & state continuity | Layer-typed `LayeredAnchor` verification (`code`/`config`/`cloud_k8s`/`runtime`), `ChainStep` capability handoff, stateful `HttpReceipt` step binding & closure, anchoring policy gate, action-instance Choke-Point cut cost & K8s advisory action types |
| **N4** | ✅ Delivered | Layer parity & stage depth | Per-layer context freshness & cross-layer time-drift guard, online read-only K8s & AWS IAM connectors, ATT&CK-aligned stages, composed multi-vulnerability chaining, published per-layer real-product precision metrics |
| **N5** | ✅ Delivered | Agent-first organic fusion, anti-hallucination & anti-laziness | Dual-source persistent graph (`collector` + `agent_anchored` + `review_status` + hash staleness), MCP `assert_finding`/`assert_link`/`refute_item` + `get_review_queue`, SSE streaming & 400K/70% compaction, sanitized Dolibarr 24.0.4 3-node benchmark |
| **N6** | ✅ Delivered | Least-resistance greedy exploration & dual-stack live fire | Single-agent `WallbreakerAgentEngine` + `AsyncProbeDispatcher`, domain-agnostic greedy frontier (`Impact * Evidence / Resistance`) + 3-tier role oracle, `sandbox_diff_request` (`length_spread`/`body_sha256`), `read_code_context`, auto-linked code findings, verified PHP + Java dual-stack live-fire baseline |
| **N7** | ✅ Delivered | Open-standards ingestion funnel & surface consolidation | 5 open-standard adapters under `collectors/standards/` (`sarif`, `cyclonedx`, `ocsf`, `iac_ir`, `gateway_ir`), `wallfacer.collectors` plugin entry points, `wallfacer export --format sarif|openvex`, `.github/workflows/wallfacer-pr-gate.yml`, `cli/mcp/` 10 canonical orthogonal tools + `_state` cursor envelope, and removal of `legacy/` & `web/` |
| **N8** | 🔄 In Progress | Token efficiency, evidence packets & Stage 6 validation | Tool-output distillation & token efficiency ledger (N8-1), `UncertaintyItem` frontier, equivalence folding for routed chains, round-0 evidence packet & `deduce_subgraph` (N8-2); stateless short episodes pruned after Stage 6 A/B falsification (N8-3, PR #225) |

Task-level details and strategic guardrails live in [docs/ITERATION_PLAN.md](docs/ITERATION_PLAN.md), [docs/TASKS.md](docs/TASKS.md), and [CHANGELOG.md](CHANGELOG.md).

<details>
<summary>Archived Earlier Milestones (M1–M16-A)</summary>

See [docs/DELIVERED_MILESTONES.md](docs/DELIVERED_MILESTONES.md) for the complete M1–M16-A archive, including quality gates & telemetry (M1), `wallfacer-core-eval-v1` (M2), `TwinSandbox` & context compiler (M3), stdio MCP & `SKILL.md` (M4), SearXNG closure (M5), runtime EDR attribution (M6), remediation brief & benign control (M7), Go & Java Spring extractors (M8), Memos cloud pilot & `AuthSessionProvider` (M9), IDOR/CVE verification (M10), APT choke points & Assume Breach (M11), `ExplorationGraph` & `ModelPool` (M12), intent-driven defensive workers (M13), Identity Pivot & K8s/IAM/CI fixtures (M14), interactive stateful HTTP sessions (M15), and `EvidenceGrade` code anchoring (M16-A).

</details>

### Local Development & Verification

```bash
# Run lint, security lint, mypy --strict, arch/docs guards, unit tests, coverage, 20-case eval & smoke
make check

# Or run the zero-dependency unit test suite directly
PYTHONPATH=src python3 -m unittest discover -s tests -v
```

---

## Documentation

**English is the primary language of this documentation set**, and every guide below has a **Chinese counterpart maintained in parallel** under [docs/zh/](docs/zh/INDEX.md). When the two versions disagree, the English document is authoritative.

### Core Guides & Empirical Reports

* [System Architecture (ARCHITECTURE.md)](docs/ARCHITECTURE.md) — 5-layer graph, corridor-vs-chain deduction, Neo4j schema, `agentcore` guardrails, and sandbox tiers
* [Dolibarr 24.0.4 Benchmark & N6 Report (DOLIBARR_LAB_REPORT.md)](docs/DOLIBARR_LAB_REPORT.md) — 3-node B2B PHP ERP/CRM live-fire series, Round 13b `/install/step1.php` `install.lock` bypass discovery, and failover proof
* [Java Range Lab & Dual-Stack N6 Report (JAVA_LAB_REPORT.md)](docs/JAVA_LAB_REPORT.md) — Spring Boot (`RuoYi-Vue v3.9.3`) 5-layer live verification, Role-Tier Frontier, and PHP+Java dual-stack N6 baseline
* [Cloud Blue-Team Pilot Report (MEMOS_CLOUD_PILOT_REPORT.md)](docs/MEMOS_CLOUD_PILOT_REPORT.md) — `usememos/memos v0.18.2` (`CVE-2024-29029`) with HTTPS ModSecurity WAF, cross-network Wazuh EDR, and authenticated MCP closure
* [Gogs Unmodified Release Lab Report (GOGS_LAB_REPORT.md)](docs/GOGS_LAB_REPORT.md) — unmodified `Gogs v0.14.4` five-layer stage regression and platform defects D1–D4
* [SearXNG Lab Report (SEARXNG_LAB_REPORT.md)](docs/SEARXNG_LAB_REPORT.md) — `182` SAST findings collapsed to live SSRF confirmation and runtime EDR blindness closure
* [Antigravity (`agy`) & Range E2E Report (AGY_RANGE_E2E_REPORT.md)](docs/AGY_RANGE_E2E_REPORT.md) — MCP/skill integration, live range E2E testing, and workflow gap analysis
* [Quantitative Benchmark (BENCHMARK.md)](docs/BENCHMARK.md) — `wallfacer-core-eval-v1` (0-token + multi-model LLM), Phase 0 OWASP Python Benchmark, per-layer metrics, and LLM Incremental Discovery discipline
* [Input Specification (INPUT_SPEC.md)](docs/INPUT_SPEC.md) — `wallfacer.yaml` contract, 5-layer schemas, and cross-layer alignment join keys
* [AI Agent Skill (SKILL.md)](skills/wallfacer/SKILL.md) — stack-agnostic MCP orchestration playbook for coding agents
* [N7 Live-Fire & Stage 6 Report (N7_LIVEFIRE_REPORT.md)](docs/N7_LIVEFIRE_REPORT.md) — open-standards funnel live-fire series and N8 Stage 6 A/B retrospective
* [Collector Skill (skills/wallfacer-collect/SKILL.md)](skills/wallfacer-collect/SKILL.md) — read-only artifact export and open-standard ingestion guide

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

[Contributing](CONTRIBUTING.md) · [Security Policy](SECURITY.md) · [Changelog](CHANGELOG.md)

---

## License

Open source under the [MIT License](./LICENSE).
