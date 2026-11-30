# AGENTS.md — Cyber Wallfacer (面壁者)

This file defines the project conventions, architecture boundaries, and safety rules for AI coding agents and contributors working on **Cyber Wallfacer**.

---

## 1. Project Mission & Perspective

**Cyber Wallfacer（面壁者）** is a **blue-team-first, white-box AI security agent platform**.

Unlike pure red-team black-box pentesting agents that probe externally without context, Cyber Wallfacer operates with **full defender transparency** across:
- **Code & API Routes** (SAST findings, source-to-sink dataflow, auth middleware)
- **Hosts & Containers** (installed packages, open ports, runtime CVEs)
- **Cloud & IaC** (Terraform/K8s manifests, security groups, ALB/Ingress, IAM roles)
- **Perimeter & WAF Rules** (ModSecurity/Coraza `SecRule`, Nginx/Gateway rules, cloud WAF policies)

Its core engine (**Wallbreaker / 破壁人**) performs **backward-chaining attack-path deduction** from vulnerabilities or crown-jewel assets back through each defensive control, verifies unblocked gaps in an **isolated sandbox**, and produces **minimal-cost remediation + proof-of-closure**.

---

## 2. Non-Negotiable Safety & Security Rules

When designing, implementing, or running agents in this repository:

1. **Never Attack Production Directly**
   - Production collectors (code, cloud, host, WAF) MUST remain **read-only**.
   - Active PoC / payload replay MUST run strictly inside isolated sandboxes (`src/wallfacer/sandbox/`) against cloned configs or staging replicas.
2. **Evidence-Backed Conclusions Only**
   - Every claimed vulnerability, bypass, or "blocked" conclusion MUST attach verifiable evidence: file path + line range, config/IAM policy snapshot, WAF rule ID, or sandbox execution trace.
   - Never rely purely on LLM intuition to declare a WAF rule bypassed or safe without deterministic rule matching or sandbox replay.
3. **Secret & Credential Hygiene**
   - Never hardcode, commit, or log API keys, AK/SK, `.env` secrets, or internal target tokens.
   - Redact sensitive values before passing telemetry or configs to LLM prompts.
4. **Minimal-Privilege Collectors**
   - Cloud and host connectors must document exact read-only IAM permissions required (e.g., `SecurityAudit` / `Describe*` / `Get*`).

---

## 3. Repository Structure

```text
.
├── AGENTS.md                 # Agent collaboration guide & safety guardrails
├── README.md                 # Project overview & quick navigation
├── LICENSE                   # Apache License 2.0
├── pyproject.toml            # Python package & tooling configuration
├── docs/
│   └── ARCHITECTURE.md       # System design, graph schema, & phased roadmap
├── src/wallfacer/
│   ├── __init__.py
│   ├── models.py             # Core domain models (Graph nodes/edges, ControlGate, AttackChain)
│   ├── collectors/           # Read-only collectors: code, host, cloud/IaC, WAF rules
│   ├── graph/                # Unified security graph & cross-layer entity resolution
│   ├── deduction/            # Wallbreaker backward-chaining deduction & pruning engine
│   ├── sandbox/              # Isolated verification sandbox (Coraza/Nginx/app replay)
│   └── closure/              # Remediation planner & proof-of-closure regression
└── tests/                    # Unit & integration tests
```

---

## 4. Engineering & Code Quality Standards

- **Language & Style**: Python 3.10+, strict type hints (`from __future__ import annotations`), concise docstrings on every public class/function.
- **No Premature Complexity**: Keep core domain models dependency-light (stdlib `dataclasses` / `typing` where practical) before introducing heavy external dependencies.
- **Separation of Concerns**:
  - `collectors/` only normalize raw artifacts into structured observations—never perform cross-layer deduction inside a collector.
  - `graph/` owns entity alignment (`repo/route <-> workload <-> cloud <-> waf`) and graph traversal.
  - `deduction/` evaluates control gates along candidate chains and decides pruning vs. verification.
  - `sandbox/` executes isolated deterministic checks; it never alters external state.
  - `closure/` proposes minimal-cost fixes (Code PR / WAF virtual patch / SG or IAM tightening) and re-verifies chain breakage.
- **Testing**: Every parser, graph alignment rule, and backward-chaining pruning rule must have unit tests in `tests/`. Run `pytest` before pushing changes.
