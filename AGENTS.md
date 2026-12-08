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
├── Makefile                        # Local unified check & eval targets (`make check`)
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
│   ├── INPUT_SPEC.md               # Agent/LLM-ready Phase 1 manifest, 5-layer schemas, & join keys
│   ├── TABLETOP_SIMULATION.md      # Logic tabletop scenarios & feasibility verification
│   ├── ITERATION_PLAN.md           # Authoritative Sprint M1-M4 roadmap & freeze boundaries
│   ├── TASKS.md                    # Live milestone & sprint execution task board
│   ├── BENCHMARK.md                # Quantitative regression benchmark report & commands
│   ├── SANDBOX_PLAN.md             # Sandbox tier ladder, coverage matrix & claim strength
│   ├── RETROSPECTIVE.md            # Stage retrospective & strategic evaluations
│   ├── LAB_ENV_REPRODUCTION.md     # Live-lab environment reproduction guide
│   ├── SEARXNG_LAB_REPORT.md        # Real-upstream-project lab closure verification report
│   ├── E2E_LIVE_LLM_VALIDATION.md  # End-to-end live-LLM validation log
│   └── zh/                         # Frozen archive of the original Chinese documents
├── examples/
│   ├── orders-benchmark/           # Built-in 5-layer zero-secret benchmark workspace
│   └── juice-shop-lab/             # Live target workspace (KVM Juice Shop + SafeLine CE + Wazuh)
├── templates/                      # Shared verification environment templates (repository library)
│   ├── juice-shop-node.yaml        # Full-stack KVM target + SafeLine CE + Wazuh + Neo4j
│   └── juice-shop-container.yaml   # Full-stack container target + SafeLine CE + Wazuh + Neo4j
├── dev/                            # Local dev lab (never shipped in the wheel)
│   ├── env.sh                      # Single source of truth for ports, paths & images
│   ├── Makefile                    # Orchestration: up/down/status/scan/pull/sync/verify/close
│   ├── compose/                    # Wallfacer-dedicated Neo4j + Wazuh manager/indexer
│   ├── vm/                         # QEMU/cloud-init KVM target builder & lifecycle control
│   ├── sast/                       # semgrep runner + lab rules, SARIF URI normalisation
│   └── target/                     # Target source checkout helper
├── src/wallfacer/
│   ├── __init__.py
│   ├── models.py                   # Zero-dependency core domain models & enums
│   ├── paths.py                    # Canonical `{repo_id}/{rel_path}` source coordinates & finding identity
│   ├── vulns.py                    # Controlled vulnerability vocabulary, CWE-first classification & rule-set versioning
│   ├── paths.py                    # Canonical source coordinates ({repo_id}/{rel_path}) & finding fingerprints
│   ├── workspace/                  # Project workspace manifest, credential isolation, & sync
│   ├── collectors/                 # Dual-mode read-only collectors (code, host/baseline, EDR, cloud, WAF)
│   │   ├── code_ts.py              # Zero-dependency Express/TypeScript route & handler extraction
│   │   └── live/                   # Read-only SafeLine CE & Wazuh control-plane adapters
│   ├── graph/                      # GraphStore protocol, Neo4j adapter, InMemory SecurityGraph, & alignment
│   │   └── attributes.py           # Layer-aware attribute ownership & node-level evidence merge policy
│   ├── agentcore/                  # ARTEX-inspired lightweight kernel (Redactor, budget, evidence guardrails)
│   ├── deduction/                  # Wallbreaker P1->P2->P3 Cyber Kill Chain reverse-deduction engine
│   ├── sandbox/                    # Isolated dual-container verification sandbox (WAF + Target App + Canary)
│   │   └── live.py                 # LiveHttpSandbox: real WAF entry vs. direct target probe
│   ├── closure/                    # Minimal-cost remediation ranking & proof-of-closure regression
│   ├── lab/                        # Templated verification environments (schema, render, target drivers, WAF)
│   │   ├── template.py             # Locate / override / validate a VerificationEnvironment document
│   │   ├── render.py               # Render cloud-init, bootstrap, container run & env artifacts
│   │   ├── target.py               # Target drivers: KVM guest & docker container lifecycles
│   │   ├── builder.py              # Orchestrate build / up / down / status / destroy
│   │   ├── waf.py                  # The single place that may mutate the declared WAF protection app
│   │   └── assets/                 # Compose files & built-in templates shipped with the wheel
│   ├── cli/                        # Modular CLI commands sharing WorkspaceManager service layer
│   └── web/                        # Localhost (127.0.0.1) Project Workspace workbench API & UI
├── scripts/                         # Developer tooling (eval runners, corpus materialisers)
│   ├── run_eval.py                 # Chain-level quantitative regression runner (wallfacer-core-eval-v1)
│   ├── eval_phase0.py              # Phase 0 static-audit evaluator (wallfacer-phase0-sast-v1)
│   └── fetch_owasp_benchmark.py    # Materialise the pinned OWASP Benchmark corpus (no vendored source)
├── benchmarks/
│   ├── eval/                       # Chain-level suite + baseline (wallfacer-core-eval-v1)
│   └── phase0/                     # Phase 0 baseline on OWASP Benchmark (wallfacer-phase0-sast-v1)
└── tests/                          # Unit, architecture guard, tabletop, web, CLI, live-lab, & Neo4j CI tests
```

---

## 3.1 Documentation Language & Navigation

**English is the primary language of the documentation set.** Every canonical document
is maintained in English, and the invariant is enforced mechanically by
`tests/test_documentation_language.py` (no untranslated CJK in a
canonical document; every relative Markdown link resolves).

The original Chinese documents are preserved as a **frozen archive** under `docs/zh/`.
The archive is a historical snapshot, **not** a second maintained translation target:
it is not updated when the English documents change, and no PR is expected to keep the
two in sync.

| Document | Purpose |
| --- | --- |
| [docs/PRD.md](docs/PRD.md) | Product requirements, workspace UX, & milestones |
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | System design, Neo4j schema, & Kill Chain reverse flow |
| [docs/INPUT_SPEC.md](docs/INPUT_SPEC.md) | Agent/LLM-ready Phase 1 manifest, 5-layer schemas, & join keys |
| [docs/ITERATION_PLAN.md](docs/ITERATION_PLAN.md) | Authoritative Sprint M1-M4 roadmap & freeze boundaries |
| [docs/TASKS.md](docs/TASKS.md) | Live milestone & sprint execution task board |
| [docs/BENCHMARK.md](docs/BENCHMARK.md) | Quantitative regression benchmark report & commands |
| [docs/SANDBOX_PLAN.md](docs/SANDBOX_PLAN.md) | Sandbox tier ladder, coverage matrix & claim strength |
| [docs/TABLETOP_SIMULATION.md](docs/TABLETOP_SIMULATION.md) | Logic tabletop scenarios & feasibility verification |
| [docs/RETROSPECTIVE.md](docs/RETROSPECTIVE.md) | Stage retrospective & strategic evaluations |
| [docs/LAB_ENV_REPRODUCTION.md](docs/LAB_ENV_REPRODUCTION.md) | Live-lab environment reproduction guide |
| [docs/SEARXNG_LAB_REPORT.md](docs/SEARXNG_LAB_REPORT.md) | Real-upstream-project lab closure verification report |
| [docs/E2E_LIVE_LLM_VALIDATION.md](docs/E2E_LIVE_LLM_VALIDATION.md) | End-to-end live-LLM validation log |
| [docs/zh/](docs/zh/) | Frozen archive of the original Chinese documents |

## 4. Engineering & Code Quality Standards

- **Language & Style**: Python 3.10+, strict type hints (`from __future__ import annotations`), concise docstrings on every public class/function, Ruff (`E`, `F`, `I`, `B`, `UP` across `src/` and `tests/`, plus `S` security rules enforced on `src/` in `.github/workflows/security.yml`) and Mypy (`strict = true`) compliant.
- **Dependency Layering**:
  - `models.py` and core subpackage `__init__.py` contracts MUST remain pure Python stdlib (`dataclasses` / `enum` / `typing`) with zero third-party top-level imports (`tests/test_architecture_guard.py` enforces this mechanically).
  - External drivers/SDKs (`neo4j`, HTTP LLM clients, Docker control) MUST stay isolated behind their respective adapter modules (`graph/`, `agentcore/`, `sandbox/`), with in-memory/mock substitutes available for fast offline unit testing.
- **Separation of Concerns**:
  - `workspace/` owns project workspace lifecycle, `.env.local` isolation, source registration, and unified sync state.
  - `collectors/` only normalize online/offline artifacts into snapshots and `SecurityNode`/`SecurityEdge` observations—never perform cross-layer deduction inside a collector.
  - `collectors/live/` holds **read-only** control-plane adapters (SafeLine CE, Wazuh). They may issue `GET` requests plus the single login call required to obtain a token; they MUST NOT mutate the remote control plane.
  - `graph/` owns `project_id`-scoped persistence (`Neo4jGraphStore` / `SecurityGraph`), entity alignment (`origin` & `confidence`), and backward/blast-radius traversal.
  - `agentcore/` enforces redaction (`Redactor`), execution budgets (`AgentBudget`), workspace file confinement, tool auditing, and `enforce_verdict_evidence`.
  - `deduction/` evaluates P1 → P2 → P3 Kill Chain control gates and decides pruning vs. sandbox verification.
  - `sandbox/` executes isolated checks; it never alters external state. `sandbox/live.py` replays **predefined** probe payloads against a real WAF entry point and the real target; remediation is always applied by the operator, never by the sandbox.
  - `closure/` ranks minimal-cost fixes across layers and requires sandbox proof before calling `AttackChain.mark_closed()`.
  - `cli/` and `web/` are thin UX layers delegating all business operations to the shared workspace and engine services.
- **Verification Environments (`lab/`, `templates/`)**: A *verification environment* is a declarative document (`apiVersion: wallfacer.dev/v1`, `kind: VerificationEnvironment`) that describes the target workload plus the control-plane components (graph, WAF, EDR) and the network they share.
  - `lab/template.py` locates the document (shared template in `templates/`, project-owned `environment.yaml`, or a built-in asset), applies dotted-path overrides (lists are addressed by `id`, never by index) and validates it **before** anything is built. Published host ports may only bind `127.0.0.1` or the lab gateway.
  - `lab/render.py` renders every artifact from the resolved document; no template value is ever evaluated by a shell.
  - `lab/target.py` owns the target runtimes: a **KVM guest** (`qemu-system-x86_64` + cloud-init seed + source CD) and a **container target** (`docker run` with a generated provisioning script and a read-only source mount). Both expose the same lifecycle, so the builder and the CLI stay runtime agnostic.
  - `lab/waf.py` is the ONLY place that may mutate a control plane, and only the protection app the project itself declared.
  - Secrets never appear in a template: a component declares `secret_env_keys` and the builder resolves the values from the workspace `.env.local` into a `0600` env file.
- **Live Lab (`dev/`)**: The `dev/` directory is a local-only lab (KVM target, SafeLine CE, Wazuh, dedicated Neo4j). It is excluded from the wheel, every listener binds to `127.0.0.1` or the docker bridge gateway, and runtime state (`dev/.lab/`) plus vendored target checkouts MUST stay out of version control.
- **Testing**: Every parser, graph alignment rule, guardrail, and Kill Chain pruning rule must have unit tests in `tests/`.
- **Phase 0 measurement discipline**: The deterministic static audit MUST be measured against a real corpus with ground truth (OWASP Benchmark, pinned commit, **never vendored** because it is GPL-3.0) before any detection rule changes land. `make phase0-eval` is a **ratchet**: a metric may improve silently, but a regression fails CI and must be justified in Issue `#18` before the baseline is refreshed.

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
   - Run `make check` (or manually run `PYTHONPATH=src python3 -m unittest discover -s tests -v`, `ruff`, `mypy`, core coverage, `scripts/run_eval.py`, and the benchmark CLI smoke test).
   - Run `PYTHONPATH=src python3 -m wallfacer.cli run --workspace examples/orders-benchmark --verify --close --format json > /dev/null`.
   - Keep `docs/TASKS.md` and the corresponding GitHub Issue checklist (`#9`–`#11`) synchronized when completing tasks.
   - Confirm `git status -s` shows no `.env.local`, `.db`, or unintended diffs on `examples/orders-benchmark/wallfacer.yaml`.
