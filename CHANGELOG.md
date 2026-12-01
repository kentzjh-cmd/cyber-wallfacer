# Changelog

All notable changes to **Cyber Wallfacer** are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- Upgraded `CodeCollector` (`src/wallfacer/collectors/code.py`) with zero-dependency Python AST sink scanning (SQLi, CMD_INJECTION, SSRF, PATH_TRAVERSAL, CODE_EXEC deduplicated against SARIF), router-level `APIRouter(dependencies=[...])` auth detection, and BFS cross-file call-graph linking (`CODE_ENDPOINT -[:CALLS]-> CODE_SINK`).
- Added controlled workspace code-audit tools (`ListWorkspaceFilesTool`, `SearchCodeTool`, `FindCallersTool`, `RecordCodeFindingTool`, and `build_code_audit_tools`) with `.env*` secret blocking, redaction, and verified file/line guardrails.
- Added bounded local `CodeAuditAgent` (`src/wallfacer/deduction/code_audit.py`), CLI `audit` subcommand & `run --audit-code`, and Web workbench `POST /api/workspaces/{project_id}/audit`.
- Added controlled configuration reconnaissance tools (`InspectConfigSectionTool`, `FindConfigReferencesTool`, `RecordAlignmentEdgeTool`, `RecordConfigFindingTool`, and `build_config_recon_tools` in `src/wallfacer/agentcore/config_tools.py`) enforcing disk `file:line` verification, read-before-write guards, and authoritative-edge preservation.
- Added multi-turn `ConfigReconAgent` (`src/wallfacer/graph/config_recon.py`) implementing `EntityAligner` with cross-layer gap prioritization and batched execution, wired into CLI `align` / `run --recon-config` (preserving `--fast-align` single-turn fallback) and Web workbench `POST /api/workspaces/{project_id}/align`.
- Upgraded collector architecture to two-dimensional `(layer, provider)` routing (`CollectorRegistry` and `ConnectorSpec` in `src/wallfacer/collectors/registry.py`), added `NginxProxyCollector` (`src/wallfacer/collectors/nginx.py`) for self-hosted VM reverse-proxy configs, propagated Canonical Join Keys (`network_scope`, `private_ips`, `upstream_targets`, `deployment_kind`), and added declarative `DeploymentBinding` stitching (`wallfacer binding`, `wallfacer source catalog`, `GET /api/connectors/catalog`, and `POST /api/workspaces/{project_id}/bindings`).
- Added Blackboard + Async Dual-Agent Collaboration foundation (`CollaborationBlackboard`, `AsyncCollaborationCoordinator`, `ThreatStrategistAgent`, `VerificationExecutorAgent`, and `DeterministicStrategist` in `src/wallfacer/deduction/collaboration.py`), pure-stdlib `VerificationTask` / `ExecutionObservation` / `CollaborationBudget` contracts (`src/wallfacer/models.py`), observation-grounded blackboard tools (`src/wallfacer/agentcore/strategist_tools.py`), task-scoped `LocalRuleSandbox.replay_task` (`src/wallfacer/sandbox/local.py`), CLI `--collaborate` (`deduce`/`verify`/`run`), and Web `POST /api/workspaces/{project_id}/collaborate`.
- Unified Stage 3 + Stage 4 into an event-driven streaming closure pipeline (`auto_close=True` dispatching priority-4 `VerificationTaskKind.CLOSURE_REGRESSION` as soon as any chain becomes `EXPLOITABLE`, preempted by P1–P3 Stage 3 tasks), added cost-ranked remediation fallback on failed closure regressions across `AsyncCollaborationCoordinator`, CLI `_close_chains` / `run --collaborate --close`, and Web `WorkbenchState.close`, wired cooperative `cancel_event` signals into `VerificationExecutorAgent` and `LocalRuleSandbox`, and added non-blocking background Web job endpoints (`POST /api/workspaces/{project_id}/collaborate` returning `202 Accepted` when `async=true`, plus `GET /api/workspaces/{project_id}/runs` and `GET /api/workspaces/{project_id}/runs/{run_id}`).

### Changed
- Hardened local code auditing and `AgentHarness`: separated recoverable `ToolInputError` self-correction from hard security `AgentGuardrailError` boundaries, scoped Python call-graph callee resolution to prevent generic method false positives, refined AST taint/scope rules (`Path / input`, multi-step SQL / `text()`, constant URL SSRF filtering), enforced read-before-write & authoritative-edge preservation on `RecordCodeFindingTool`, added `GetFileOutlineTool` + `ReviewAstFindingTool` (`false_positive` filtering & `ExploitHypothesis` propagation), supported external `repo_paths` via `allowed_roots`, and upgraded `CodeAuditAgent` to blue-team graph-prioritized batched execution.
- Updated `docs/ARCHITECTURE.md` and `docs/PRD.md` to `v0.3`, establishing full multi-turn autonomous capability parity between `CodeAuditAgent` and `ConfigReconAgent` (configuration reconnaissance & cross-layer graph integration) under the unified Graph-as-Blackboard collaboration model.

### Fixed
- Fixed `resolve_workspace_code_roots` (`src/wallfacer/deduction/code_audit.py`) to include top-level `ws.repo_paths` and resolve relative paths against `ws.root_dir` instead of the current working directory.
- Aligned `CodeAuditAgent` prioritization (`src/wallfacer/deduction/code_audit.py`, `src/wallfacer/cli/app.py`, `src/wallfacer/web/server.py`) by running deterministic cross-layer entity alignment before code auditing, matching `policy_mode` / missing-EDR probe blind-spot semantics with `WallbreakerDeductionEngine`, and reporting separate `active_sink_count` and `suppressed_sink_count` fields.
- Hardened `AgentHarness` (`src/wallfacer/agentcore/harness.py`) to treat malformed tool JSON (`JSONDecodeError`) and argument validation errors (`KeyError`, `TypeError`, `ValueError`) as recoverable LLM self-correction turns up to `max_consecutive_tool_errors`.
- Enforced sink file-ownership validation on `ReviewAstFindingTool` and added configurable `max_file_bytes` (default 2 MiB) limits across workspace file-reading, AST outline, caller-lookup, and regex search tools (`src/wallfacer/agentcore/tools.py`).
- Hardened `ConfigReconAgent` & `config_tools` (`src/wallfacer/graph/config_recon.py`, `src/wallfacer/agentcore/config_tools.py`, `src/wallfacer/cli/app.py`): switched to per-batch refreshed Top-K `candidate_nodes` catalogs (`max_candidate_nodes`), added unaligned fallback context for `--target-file`, enforced `_NODE_TYPE_ALLOWED_LAYERS` and deterministic control attribute protection (`recon_overrides`), hardened HCL/Nginx/YAML/JSON section parsers against interpolations/block scalars/minified JSON, executed `ConfigReconAgent` prior to `CodeAuditAgent` in `wallfacer run`, and deduplicated `aligned_edges_count`.
- Hardened multi-provider collectors, `NginxProxyCollector`, `DeterministicEntityAligner`, and catalog/binding validation (`src/wallfacer/collectors/`, `src/wallfacer/graph/aligner.py`, `src/wallfacer/cli/app.py`, `src/wallfacer/web/server.py`): removed `(ControlLayer.WAF, "nginx")` misrouting to `NginxProxyCollector`, stopped defaulting `waf_enabled=False` when `waf_policy_id` is omitted, enforced `network_scope` compatibility on Rules 1–4, aligned Nginx `rewrite_target` prefixes in Rule 1, resolved loopback Nginx upstreams (`127.0.0.1` / `localhost` / `[::1]`) and loopback `listen` publicity plus quoted/regex brace scanning, switched `DeploymentBinding` dual `service`+`repo_path` filtering to `AND` with deduplicated `proxy_host` links, exposed `ConnectorSpec.aliases` in CLI/Web catalogs, and validated array types in Web `add_binding`.
- Hardened async dual-agent collaboration and thread safety (`src/wallfacer/graph/__init__.py`, `src/wallfacer/sandbox/local.py`, `src/wallfacer/agentcore/strategist_tools.py`, `src/wallfacer/deduction/collaboration.py`, `src/wallfacer/web/server.py`): persisted Round 2+ bypass hypotheses back to `chain.exploit_hypothesis` and the graph store for downstream closure regression, guarded `LocalRuleSandbox` & `DeterministicStrategist` against cross-layer stage mismatches (`INCONCLUSIVE` for unsupported stages while consuming `probe_overrides` headers/encodings), made `SecurityGraph` and `CollaborationBlackboard` thread-safe with `RLock` and isolated `AttackChain` snapshots plus stateless `LocalRuleSandbox.verify_closure`, cancelled same-priority sibling tasks upon block (`min_priority=broken_pri`), prevented stale early `BLOCKED` observations or `deferred_blocked_obs` flushes from overwriting latest `TRIGGERED` bypasses / `UNKNOWN` finalizations / explicit strategist verdicts, preserved prior `node_id` and evidences on gate updates, partitioned `ThreatStrategistAgent.plan_initial` into prioritized batches, and released `WorkbenchState._lock` while long-running collaborations execute.

## [0.2.0] - 2026-12-01

### Added
- Integrated `WallbreakerAgentEngine` (`src/wallfacer/deduction/agent_engine.py`) combining P1→P3 fast deterministic pruning with bounded `AgentHarness` tool execution on `NEEDS_SANDBOX_CHECK` chains.
- Added SARIF 2.1.0 report exporter (`src/wallfacer/cli/sarif.py`, `--format sarif` across `deduce`/`verify`/`close`/`run`, and `GET /api/workspaces/{project_id}/sarif`).
- Added redacted run audit bundle persistence (`save_run_audit` in `src/wallfacer/workspace/runs.py`, `--save-run` / `--runs-dir` CLI options).
- Added `--use-llm` option on `align`, `deduce`, and `run`, plus `POST /api/workspaces/{project_id}/edges/override` in the Web workbench.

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
- Switched project license to **MIT** (`LICENSE`, `pyproject.toml`, documentation).
- Added GitHub Actions workflows (`CI` with Python 3.10–3.12 matrix & live `neo4j:5-community` service container, `Security` with CodeQL/Ruff S/Gitleaks, and tag-triggered `Release`).
- Added governance and security documentation (`SECURITY.md`, `CONTRIBUTING.md`, `AGENTS.md` CI/branching rules, Dependabot, PR & Issue templates).

### Fixed
- Updated `Neo4jGraphStore` Cypher constraints (`scoped_id IS UNIQUE`) and `EXISTS { ... }` syntax for full Neo4j 5 Community Edition compatibility, and fixed `c.payload_json` in `save_chain()`.
- Added zero-dependency stdlib YAML fallback (`wallfacer._yaml_fallback`) for bare Python environments without `PyYAML`.
