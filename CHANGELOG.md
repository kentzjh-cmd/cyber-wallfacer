# Changelog

All notable changes to **Cyber Wallfacer** are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- Switched project license to **MIT** (`LICENSE`, `pyproject.toml`, documentation).
- Added GitHub Actions workflows:
  - `CI` (`.github/workflows/ci.yml`): Ruff lint, Mypy static type check, architecture dependency guard, Python `3.10`/`3.11`/`3.12` test & coverage matrix, CLI benchmark smoke test, and live `neo4j:5-community` integration service job.
  - `Security` (`.github/workflows/security.yml`): CodeQL Python SAST, Ruff `S` security lint, `.env.local` tracking guard, and Gitleaks secret scan (`.gitleaks.toml`).
  - `Release` (`.github/workflows/release.yml`): wheel/sdist packaging and GitHub Release creation on `v*.*.*` tags.
- Added repository governance files (`SECURITY.md`, `CONTRIBUTING.md`, `CHANGELOG.md`, Dependabot, PR & Issue templates).
- Added `tests/test_architecture_guard.py` and `tests/test_neo4j_integration.py`.

### Fixed
- Updated `Neo4jGraphStore` Cypher constraints (`scoped_id IS UNIQUE`) and `EXISTS { ... }` syntax for full Neo4j 5 Community Edition compatibility, and fixed missing node prefix on `c.payload_json` in `save_chain()`.

## [0.1.0] - 2026-12-01

### Added
- Project Workspace (`LocalWorkspaceManager`) with `.env.local` credential isolation and dual-mode source management.
- Five offline read-only collectors (`CodeCollector` SARIF + Python AST, `WafCollector` multiline `SecRule`, `BaselineCollector` Trivy/Defender/Qualys, `EdrCollector`, `CloudCollector` JSON/Terraform/K8s YAML).
- Unified `GraphStore` protocol, `SecurityGraph` in-memory store, `Neo4jGraphStore` adapter, `DeterministicEntityAligner`, and `LLMEntityAligner`.
- Wallbreaker deterministic P1→P2→P3 Cyber Kill Chain reverse-deduction engine with P1 early pruning and multi-path OR semantics.
- ARTEX-inspired `agentcore` kernel (`AgentHarness`, `RegexRedactor`, `AgentBudget`, `enforce_verdict_evidence`, `OpenAICompatibleClient`, 7 controlled Wallbreaker tools).
- `LocalRuleSandbox` (parser-differential evaluation + `internal: true` Compose generator) and `MinimalCostClosurePlanner` with Proof-of-Closure.
- Modular CLI (`workspace`, `source`, `align`, `deduce`, `verify`, `close`, `run`, `serve`) and `127.0.0.1` localhost Web workbench.
- Built-in 5-layer `examples/orders-benchmark` workspace and executable logic tabletop simulation suite.
