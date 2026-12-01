# AGENTS.md — Cyber Wallfacer (面壁者)

This file defines the project conventions, architecture boundaries, safety rules, and version-control / CI governance for AI coding agents and human contributors working on **Cyber Wallfacer**.

---

## 1. Project Mission & Perspective

**Cyber Wallfacer（面壁者）** is a **blue-team-first, white-box AI security agent platform**.

Unlike pure red-team black-box pentesting agents that probe externally without context, Cyber Wallfacer operates with **full defender transparency** inside a unified **Project Workspace** across:
- **Code & API Routes** (local cloned repos, SAST SARIF findings, source-to-sink dataflow, auth middleware)
- **Hosts & Baselines** (Microsoft Defender / Qualys / Trivy host & container baselines, OS/package CVEs)
- **EDR & Runtime Telemetry** (agent coverage, enforcement mode `block` vs. `detect_only`, behavioral detection gaps)
- **Cloud & IaC** (read-only AWS/Aliyun/GCP configs, Terraform/K8s manifests, security groups, ALB/Ingress, IAM roles)
- **Perimeter & WAF Rules** (WAF control-plane policies, ModSecurity/Coraza `SecRule`, Nginx/Gateway rules)

Its core engine (**Wallbreaker / 破壁人**) performs **Cyber Kill Chain tail-first local reverse deduction**: anchored at code sinks or exposed workloads, it prioritizes verifying **P1 (Lateral Movement / Impact & EDR Evasion)**, then **P2 (Persistence & Privilege Escalation)**, and finally **P3 (Code Initial Access, WAF Bypass & Perimeter Exposure)** inside an **isolated dual-container sandbox**, producing **minimal-cost remediation + proof-of-closure**.

---

## 2. Non-Negotiable Safety & Security Rules

When designing, implementing, or running agents in this repository:

1. **Never Attack Production Directly**
   - Production collectors (code, cloud, baseline, EDR, WAF) MUST remain **read-only**.
   - Active PoC / payload replay MUST run strictly inside isolated sandboxes (`src/wallfacer/sandbox/`, `internal: true` network) against cloned configs or staging replicas.
2. **Evidence-Backed Conclusions Only**
   - Every claimed vulnerability, bypass, gate verdict, or closure claim MUST attach verifiable `Evidence`: file path + line range, config/IAM/EDR policy snapshot, WAF rule ID, or sandbox execution trace.
   - Never rely purely on LLM intuition to declare a WAF rule bypassed/blocked or close an attack chain without deterministic rule matching or sandbox replay (`enforce_verdict_evidence` and `AttackChain.mark_closed` enforce this mechanically).
3. **Secret & Credential Hygiene**
   - Never hardcode, commit, or log API keys, AK/SK, `.env.local` secrets, or internal target tokens.
   - Workspace manifests (`wallfacer.yaml`) may reference secret environment variable names (`secret_env_keys`) ONLY—never plaintext credentials.
   - All telemetry, source snippets, and configs MUST pass through `agentcore.Redactor` before entering LLM prompts.
4. **Minimal-Privilege Collectors**
   - Cloud, baseline, EDR, and WAF connectors must document exact read-only permissions required (e.g., `SecurityAudit` / `Describe*` / `Get*`).

---

## 3. Repository Structure

```text
.
├── AGENTS.md                       # AI Agent collaboration guide, guardrails, & CI workflow
├── README.md                       # Project overview, badges, & quickstart
├── LICENSE                         # MIT License
├── SECURITY.md                     # Vulnerability disclosure & safety boundaries
├── CONTRIBUTING.md                 # Branching, Conventional Commits, & PR checklist
├── CHANGELOG.md                    # Keep-a-Changelog release history
├── pyproject.toml                  # Package metadata, Ruff, & Mypy configuration
├── docker-compose.yml              # Optional local Neo4j 5 Community service
├── .gitleaks.toml                  # Secret scanner allowlist for synthetic test fixtures
├── .github/
│   ├── dependabot.yml              # Weekly GitHub Actions & pip dependency updates
│   ├── PULL_REQUEST_TEMPLATE.md    # Standardized PR review & safety checklist
│   ├── ISSUE_TEMPLATE/             # Structured bug report & feature request forms
│   └── workflows/
│       ├── ci.yml                  # Ruff, Mypy, Py 3.10-3.12 matrix, & live Neo4j 5 CI
│       ├── security.yml            # CodeQL SAST, Ruff S security rules, & Gitleaks
│       └── release.yml             # Tag-triggered wheel/sdist build & GitHub Release
├── docs/
│   ├── PRD.md                      # Product requirements, workspace UX, & milestones
│   ├── ARCHITECTURE.md             # System design, Neo4j schema, & Kill Chain reverse flow
│   └── TABLETOP_SIMULATION.md      # Logic tabletop scenarios & feasibility verification
├── examples/
│   └── orders-benchmark/           # Built-in 5-layer zero-secret benchmark workspace
├── src/wallfacer/
│   ├── __init__.py
│   ├── models.py                   # Zero-dependency core domain models & enums
│   ├── workspace/                  # Project workspace manifest, credential isolation, & sync
│   ├── collectors/                 # Dual-mode read-only collectors (code, host/baseline, EDR, cloud, WAF)
│   ├── graph/                      # GraphStore protocol, Neo4j adapter, InMemory SecurityGraph, & alignment
│   ├── agentcore/                  # ARTEX-inspired lightweight kernel (Redactor, budget, evidence guardrails)
│   ├── deduction/                  # Wallbreaker P1->P2->P3 Cyber Kill Chain reverse-deduction engine
│   ├── sandbox/                    # Isolated dual-container verification sandbox (WAF + Target App + Canary)
│   ├── closure/                    # Minimal-cost remediation ranking & proof-of-closure regression
│   ├── cli/                        # Modular CLI commands sharing WorkspaceManager service layer
│   └── web/                        # Localhost (127.0.0.1) Project Workspace workbench API & UI
└── tests/                          # Unit, architecture guard, tabletop, web, CLI, & Neo4j CI tests
```

---

## 4. Engineering & Code Quality Standards

- **Language & Style**: Python 3.10+, strict type hints (`from __future__ import annotations`), concise docstrings on every public class/function, Ruff (`E`, `F`, `I`, `B`, `UP`, `S`) and Mypy (`disallow_untyped_defs = true`) compliant.
- **Dependency Layering**:
  - `models.py` and core subpackage `__init__.py` contracts MUST remain pure Python stdlib (`dataclasses` / `enum` / `typing`) with zero third-party top-level imports (`tests/test_architecture_guard.py` enforces this mechanically).
  - External drivers/SDKs (`neo4j`, HTTP LLM clients, Docker control) MUST stay isolated behind their respective adapter modules (`graph/`, `agentcore/`, `sandbox/`), with in-memory/mock substitutes available for fast offline unit testing.
- **Separation of Concerns**:
  - `workspace/` owns project workspace lifecycle, `.env.local` isolation, source registration, and unified sync state.
  - `collectors/` only normalize online/offline artifacts into snapshots and `SecurityNode`/`SecurityEdge` observations—never perform cross-layer deduction inside a collector.
  - `graph/` owns `project_id`-scoped persistence (`Neo4jGraphStore` / `SecurityGraph`), entity alignment (`origin` & `confidence`), and backward/blast-radius traversal.
  - `agentcore/` enforces redaction (`Redactor`), execution budgets (`AgentBudget`), workspace file confinement, tool auditing, and `enforce_verdict_evidence`.
  - `deduction/` evaluates P1 → P2 → P3 Kill Chain control gates and decides pruning vs. sandbox verification.
  - `sandbox/` executes isolated checks; it never alters external state.
  - `closure/` ranks minimal-cost fixes across layers and requires sandbox proof before calling `AttackChain.mark_closed()`.
  - `cli/` and `web/` are thin UX layers delegating all business operations to the shared workspace and engine services.
- **Testing**: Every parser, graph alignment rule, guardrail, and Kill Chain pruning rule must have unit tests in `tests/`.

---

## 5. Version Control, Branching, & CI/CD Governance

To maintain clean history and leverage GitHub Actions on resource-constrained local environments:

1. **Branching & PR Discipline**
   - Keep `main` always green and releasable.
   - Major features, refactors, or infrastructure changes MUST be developed on scoped branches (`feat/<scope>`, `fix/<scope>`, `refactor/<scope>`, `docs/<scope>`, `ci/<scope>`) and merged via Pull Request.
2. **Conventional Commits & Releases**
   - Commit messages MUST follow Conventional Commits (`feat(...)`, `fix(...)`, `docs(...)`, `ci(...)`, `chore(...)`, `refactor(...)`, `test(...)`).
   - Update `CHANGELOG.md` under `[Unreleased]` for user-visible changes; tag releases using SemVer (`vX.Y.Z`) to trigger `.github/workflows/release.yml`.
3. **GitHub Actions CI & Security Gates**
   - **`ci.yml`**: Runs `ruff`, `mypy`, `tests/test_architecture_guard.py`, Python `3.10`/`3.11`/`3.12` unit/coverage matrix, benchmark CLI smoke test, and **live `neo4j:5-community` container integration** (`tests/test_neo4j_integration.py`).
   - **`security.yml`**: Runs CodeQL Python SAST, Ruff `S` security rules on `src/`, `.env.local` tracking check, and Gitleaks secret scanning.
   - Always monitor CI status after pushing (`gh run list` / `gh run watch`) before considering a milestone complete.
4. **Pre-Commit / Pre-Push Local Checklist**
   - Run `PYTHONPATH=src python3 -m unittest discover -s tests -v` (zero-dep stdlib suite).
   - Run `PYTHONPATH=src python3 -m wallfacer.cli run --workspace examples/orders-benchmark --verify --close --format json > /dev/null`.
   - Confirm `git status -s` shows no `.env.local`, `.db`, or unintended diffs on `examples/orders-benchmark/wallfacer.yaml`.
