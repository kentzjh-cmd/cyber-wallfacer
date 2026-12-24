"""Zero-dependency stdio JSON-RPC 2.0 MCP server for Cyber Wallfacer (S4-3).

Exposes safe, evidence-enforced blue-team security tools to external Coding
Agents without introducing any third-party MCP SDK dependency. Every mutating
verdict or closure operation strictly enforces ``enforce_verdict_evidence`` and
sandbox proof-of-closure (no evidence-less ``CLOSED`` transitions allowed).
"""

from __future__ import annotations

import json
import os
import sys
import threading
from collections.abc import Callable
from pathlib import Path
from typing import Any, TextIO

from wallfacer import __version__
from wallfacer.agentcore import AgentGuardrailError, RegexRedactor, enforce_verdict_evidence
from wallfacer.agentcore.layered_anchors import (
    LAYERED_ANCHOR_SCHEMA_VERSION,
    layered_anchor_summary,
    verify_layered_anchors,
)
from wallfacer.agentcore.session_tools import (
    AnchorRuntimeObservationTool,
    RecordStatefulFindingTool,
    RefuteRuntimeObservationTool,
    ReplayStatefulClosureTool,
)
from wallfacer.cli.mcp import build_n5_tool_definitions, dispatch_n5_tool
from wallfacer.closure import (
    MinimalCostClosurePlanner,
    build_remediation_brief,
    evaluate_stateful_closure,
    render_pr_closure_markdown,
    select_remediation_option,
)
from wallfacer.deduction import WallbreakerDeductionEngine, resolve_workspace_code_roots
from wallfacer.deduction.engine import resolve_anchor_role
from wallfacer.deduction.signals import (
    enumerate_risk_signals,
    rank_signals,
    unconsumed_signal_summary,
)
from wallfacer.graph import SecurityGraph, default_graph_snapshot_path, load_graph_snapshot
from wallfacer.models import (
    AnchorRole,
    ChainStatus,
    ChokePointRecommendation,
    ControlLayer,
    Evidence,
    EvidenceGrade,
    GateVerdict,
    NodeType,
    ProofOfClosureResult,
    RelationType,
    SecurityEdge,
    SecurityNode,
)
from wallfacer.sandbox import (
    RuntimeCommandRunner,
    SandboxHttpSession,
    TwinSandbox,
    build_cve_runtime_verifier,
    build_workspace_http_session,
    build_workspace_sandbox,
)
from wallfacer.service import (
    WorkspacePipelineService,
    analyze_workspace_gaps,
    check_workspace_readiness,
    configure_workspace_source,
    init_guided_workspace,
)
from wallfacer.service.gaps import compute_observation_anchoring_metrics
from wallfacer.service.review_queue import (
    invalidate_stale_reviews,
    resolve_workspace_review_roots,
)
from wallfacer.workspace import (
    EXPLORATION_FILENAME,
    LocalWorkspaceManager,
    discover_workspace,
    generate_run_id,
    validate_workspace_manifest,
)

MCP_PROTOCOL_VERSION = "2024-11-05"
SERVER_NAME = "cyber-wallfacer"
SERVER_VERSION = __version__

TOOL_DEFINITIONS: tuple[dict[str, Any], ...] = (
    {
        "name": "wallfacer_workspace_status",
        "description": (
            "Load a Cyber Wallfacer workspace, validate wallfacer.yaml schema & secret hygiene, "
            "and return source statuses and graph statistics."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "workspace": {"type": "string", "description": "Path to workspace directory"},
            },
            "required": ["workspace"],
        },
    },
    {
        "name": "wallfacer_discover_workspace",
        "description": (
            "Preview auto-discovered code, SAST, WAF, baseline, EDR, and cloud sources in a "
            "directory (read-only dry-run; does not write to disk)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "directory": {"type": "string", "description": "Target directory to inspect"},
                "project_id": {"type": "string"},
                "name": {"type": "string"},
            },
            "required": ["directory"],
        },
    },
    {
        "name": "wallfacer_init_workspace",
        "description": (
            "Initialize a Cyber Wallfacer workspace with auto-discovered code sources, explicit "
            "optional disabled_layers (e.g. ['waf', 'edr'] when not deployed), optional auth "
            "profiles, and a secret-free .env.local.example template. Rejects plaintext secrets."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "directory": {"type": "string", "description": "Target workspace directory"},
                "project_id": {"type": "string"},
                "name": {"type": "string"},
                "repo_paths": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": (
                        "Additional workspace-relative local code repository paths to include "
                        "(must stay inside the workspace root; absolute paths are rejected)"
                    ),
                },
                "disabled_layers": {
                    "type": "array",
                    "items": {"type": "string", "enum": ["waf", "edr", "host", "cloud"]},
                    "description": "Optional control layers explicitly marked as not deployed / skipped",
                },
                "sandbox": {
                    "type": "string",
                    "enum": ["local_rule", "twin", "live"],
                    "description": "Verification sandbox mode (default: local_rule)",
                },
                "waf_url": {"type": "string"},
                "target_url": {"type": "string"},
                "waf_host_header": {"type": "string"},
                "edr_url": {"type": "string"},
                "edr_indexer_url": {"type": "string"},
                "auth_headers_env": {
                    "type": "object",
                    "additionalProperties": {"type": "string"},
                    "description": "Map of HTTP header names to UPPER_SNAKE_CASE env var names",
                },
                "auth_profiles": {
                    "type": "object",
                    "description": "Declarative multi-role HTTP login profiles using ${ENV_VAR} placeholders only",
                },
                "overwrite": {
                    "type": "boolean",
                    "description": "Allow overwriting an existing wallfacer.yaml (default: false)",
                },
            },
            "required": ["directory"],
        },
    },
    {
        "name": "wallfacer_configure_source",
        "description": (
            "Attach, update, or remove a data source (code/waf/edr/host/cloud), or mark an "
            "optional layer disabled/enabled. Accepts env var names only in secret_env_keys "
            "(never plaintext secrets) and optionally pulls online read-only snapshots."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "workspace": {"type": "string", "description": "Path to workspace directory"},
                "action": {
                    "type": "string",
                    "enum": ["upsert", "remove", "disable_layer", "enable_layer"],
                    "description": "Mutation to apply (default: upsert)",
                },
                "source_id": {"type": "string"},
                "layer": {
                    "type": "string",
                    "enum": ["code", "waf", "edr", "host", "cloud"],
                },
                "provider": {"type": "string"},
                "location": {
                    "type": "string",
                    "description": (
                        "Source location. For mode='offline_snapshot' it must resolve inside the "
                        "workspace root; for mode='online_readonly' it is a URL/ARN and is used "
                        "as-is."
                    ),
                },
                "mode": {
                    "type": "string",
                    "enum": ["offline_snapshot", "online_readonly"],
                },
                "secret_env_keys": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "UPPER_SNAKE_CASE env var names (never plaintext secrets)",
                },
                "options": {"type": "object"},
                "pull": {
                    "type": "boolean",
                    "description": "Pull a fresh read-only snapshot immediately for online_readonly sources",
                },
            },
            "required": ["workspace"],
        },
    },
    {
        "name": "wallfacer_check_readiness",
        "description": (
            "Check workspace readiness before running the pipeline: graph store mode "
            "(zero-config memory vs optional neo4j), optional layer status, .env.local key "
            "presence (never echoes values), source health, and optional auth_profiles login test."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "workspace": {"type": "string", "description": "Path to workspace directory"},
                "store": {
                    "type": "string",
                    "enum": ["memory", "neo4j"],
                    "description": "Knowledge graph backend to check (default: memory)",
                },
                "check_sources": {
                    "type": "boolean",
                    "description": "Validate configured source paths/connectivity (default: true)",
                },
                "test_auth_profiles": {
                    "type": "boolean",
                    "description": "Test configured auth_profiles login endpoints without echoing tokens (default: false)",
                },
            },
            "required": ["workspace"],
        },
    },
    {
        "name": "wallfacer_list_gaps",
        "description": (
            "Analyze a workspace and return the versioned blue-team gap inventory "
            "(missing layers, source errors, unverified/unclosed chains, auth gaps)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "workspace": {"type": "string", "description": "Path to workspace directory"},
                "sync": {"type": "boolean", "description": "Sync sources and deduce chains before analyzing gaps"},
            },
            "required": ["workspace"],
        },
    },
    {
        "name": "wallfacer_run_pipeline",
        "description": (
            "Run read-only sync, alignment, Kill Chain reverse deduction (including optional "
            "Assume Breach anchor and Crown Jewel deduction), cross-chain Choke Point ranking, "
            "optional incremental run_id resume, and isolated sandbox verification on a workspace."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "workspace": {"type": "string", "description": "Path to workspace directory"},
                "verify": {"type": "boolean", "description": "Run isolated sandbox verification"},
                "assume_breach_node_id": {
                    "type": "string",
                    "description": (
                        "Optional compromised asset node ID for Assume Breach deduction "
                        "(evaluates internal/post-compromise blast radius and identity pivots)"
                    ),
                },
                "include_crown_jewels": {
                    "type": "boolean",
                    "description": (
                        "Include crown-jewel reverse-deduction chains when assume_breach_node_id "
                        "is not set (default: false)"
                    ),
                },
                "include_cves": {
                    "type": "boolean",
                    "description": "Include system and component CVE reachability/precondition chains (default: false)",
                },
                "min_cve_severity": {
                    "type": "string",
                    "enum": ["LOW", "MEDIUM", "HIGH", "CRITICAL"],
                    "description": "Minimum CVE severity when include_cves=true (default: HIGH)",
                },
                "sandbox": {
                    "type": "string",
                    "enum": ["local_rule", "twin", "live"],
                    "description": "Optional sandbox backend override",
                },
                "target": {
                    "type": "string",
                    "description": "Optional anchor node_id to focus deduction and verification",
                },
                "use_llm": {
                    "type": "boolean",
                    "description": "Enable workspace-configured LLM for config recon and dual-agent collaboration (default: false)",
                },
                "audit_code": {
                    "type": "boolean",
                    "description": "Run bounded LLM CodeAuditAgent before deduction (requires configured LLM; default: false)",
                },
                "collaborate": {
                    "type": "boolean",
                    "description": "[Legacy/Deprecated] Opt-in to AsyncCollaborationCoordinator dual-agent blackboard (default: false; prefer direct MCP + persistent SecurityGraph tools)",
                },
                "resume_run_id": {
                    "type": "string",
                    "description": (
                        "Optional prior run_id under runs/<run_id>/exploration.jsonl to resume "
                        "incrementally (unchanged refuted gates are skipped; changed assets are "
                        "invalidated and re-verified)"
                    ),
                },
                "save_run": {
                    "type": "boolean",
                    "description": (
                        "Persist run exploration lineage under runs/<run_id>/exploration.jsonl "
                        "for future incremental resume (default: false)"
                    ),
                },
                "run_id": {
                    "type": "string",
                    "description": "Optional explicit run_id when save_run=true (alphanumeric/._- only)",
                },
                "include_choke_points": {
                    "type": "boolean",
                    "description": "Include global cross-chain Top-N Choke Point convergence recommendations (default: true)",
                },
                "choke_point_top_n": {
                    "type": "integer",
                    "description": "Maximum number of Choke Points to return (default: 5, range: 1-50)",
                },
            },
            "required": ["workspace"],
        },
    },
    {
        "name": "wallfacer_plan_choke_points",
        "description": (
            "Compute global cross-chain Top-N Choke Point convergence recommendations and asset "
            "coverage for a workspace (read-only; supports Assume Breach and Crown Jewel deduction)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "workspace": {"type": "string", "description": "Path to workspace directory"},
                "assume_breach_node_id": {
                    "type": "string",
                    "description": "Optional compromised asset node ID for Assume Breach deduction",
                },
                "include_crown_jewels": {
                    "type": "boolean",
                    "description": "Include crown-jewel reverse-deduction chains (default: false)",
                },
                "include_cves": {
                    "type": "boolean",
                    "description": "Include system/component CVE chains (default: false)",
                },
                "min_cve_severity": {
                    "type": "string",
                    "enum": ["LOW", "MEDIUM", "HIGH", "CRITICAL"],
                    "description": "Minimum CVE severity when include_cves=true (default: HIGH)",
                },
                "top_n": {
                    "type": "integer",
                    "description": "Maximum number of Choke Points to return (default: 5, range: 1-50)",
                },
                "include_mitigated": {
                    "type": "boolean",
                    "description": "Include already-mitigated chains when ranking Choke Points (default: false)",
                },
            },
            "required": ["workspace"],
        },
    },
    {
        "name": "wallfacer_get_coverage",
        "description": (
            "Return workspace asset coverage summary (covered_assets / total_assets / "
            "coverage_ratio and per-layer counts). When run_id is provided, also evaluates "
            "incremental resume against runs/<run_id>/exploration.jsonl to report reusable vs. "
            "invalidated intents and changed assets."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "workspace": {"type": "string", "description": "Path to workspace directory"},
                "run_id": {
                    "type": "string",
                    "description": "Optional prior run_id to inspect incremental exploration resume status",
                },
                "assume_breach_node_id": {
                    "type": "string",
                    "description": "Optional Assume Breach node ID when computing live coverage without run_id",
                },
                "include_crown_jewels": {
                    "type": "boolean",
                    "description": "Include crown-jewel chains when computing live coverage without run_id (default: false)",
                },
            },
            "required": ["workspace"],
        },
    },
    {
        "name": "wallfacer_verify_gate",
        "description": (
            "Replay isolated sandbox verification for a specific chain and gate, enforcing "
            "evidence-backed verdicts via enforce_verdict_evidence."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "workspace": {"type": "string"},
                "chain_id": {"type": "string"},
                "gate_id": {"type": "string"},
                "include_cves": {
                    "type": "boolean",
                    "description": "Include system/component CVE chains when locating chain_id (auto-enabled for ':cve:' chain IDs)",
                },
                "min_cve_severity": {
                    "type": "string",
                    "enum": ["LOW", "MEDIUM", "HIGH", "CRITICAL"],
                },
                "assume_breach_node_id": {"type": "string"},
                "include_crown_jewels": {"type": "boolean"},
                "sandbox": {"type": "string", "enum": ["local_rule", "twin", "live"]},
            },
            "required": ["workspace", "chain_id"],
        },
    },
    {
        "name": "wallfacer_get_remediation_brief",
        "description": (
            "Return a redacted, Coding-Agent-ready remediation brief (wallfacer.remediation_brief.v1) "
            "for a specific attack chain, including entry route, sink coordinates, failed gates, "
            "ranked remediations, and regression contract."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "workspace": {"type": "string", "description": "Path to workspace directory"},
                "chain_id": {"type": "string", "description": "Target attack chain ID"},
                "preferred_action": {
                    "type": "string",
                    "description": "Preferred remediation action_type (default: code_patch)",
                },
                "assume_breach_node_id": {"type": "string"},
                "include_crown_jewels": {"type": "boolean"},
                "verify": {
                    "type": "boolean",
                    "description": "Run isolated sandbox gate verification before compiling the brief",
                },
                "include_cves": {
                    "type": "boolean",
                    "description": "Include system/component CVE chains when locating chain_id (auto-enabled for ':cve:' chain IDs)",
                },
                "min_cve_severity": {
                    "type": "string",
                    "enum": ["LOW", "MEDIUM", "HIGH", "CRITICAL"],
                },
                "sandbox": {"type": "string", "enum": ["local_rule", "twin", "live"]},
            },
            "required": ["workspace", "chain_id"],
        },
    },
    {
        "name": "wallfacer_close_chain",
        "description": (
            "Plan minimal-cost remediation and verify proof-of-closure inside an isolated sandbox. "
            "Refuses to mark any chain CLOSED without deterministic sandbox proof, benign control "
            "pass (when declared), and verifiable evidence."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "workspace": {"type": "string"},
                "chain_id": {"type": "string"},
                "action_type": {
                    "type": "string",
                    "description": "Optional remediation action_type to verify (e.g. code_patch, waf_virtual_patch)",
                },
                "apply_sandbox": {
                    "type": "boolean",
                    "description": "Must be true to run sandbox proof-of-closure; false returns ranked plan only",
                },
                "force_closed": {
                    "type": "boolean",
                    "description": "Rejected by safety guardrail: evidence-less CLOSED transitions are forbidden",
                },
                "require_control_check": {
                    "type": "boolean",
                    "description": "Reject closure when a declared benign control probe fails (default: true)",
                },
                "include_pr_evidence": {
                    "type": "boolean",
                    "description": "Include PR-ready closure_proof_markdown block in output (default: true)",
                },
                "assume_breach_node_id": {"type": "string"},
                "include_crown_jewels": {"type": "boolean"},
                "include_cves": {
                    "type": "boolean",
                    "description": "Include system/component CVE chains when locating chain_id (default: false)",
                },
                "min_cve_severity": {
                    "type": "string",
                    "enum": ["LOW", "MEDIUM", "HIGH", "CRITICAL"],
                },
                "container": {
                    "type": "string",
                    "description": (
                        "Optional isolated sandbox container name for dynamic CVE proof-of-closure "
                        "(must match verification.options.sandbox_container / "
                        "verification.options.target_container declared by the workspace)"
                    ),
                },
                "sandbox": {"type": "string", "enum": ["local_rule", "twin", "live"]},
            },
            "required": ["workspace", "chain_id"],
        },
    },
    {
        "name": "wallfacer_verify_cve_runtime",
        "description": (
            "Execute non-destructive dynamic P1 (EDR shell canary), P2 (UID/CapEff/read-only rootfs), "
            "and P3 (live installed package version) runtime verification for system/component CVE "
            "chains inside an explicitly declared isolated sandbox container."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "workspace": {"type": "string", "description": "Path to workspace directory"},
                "chain_id": {
                    "type": "string",
                    "description": "Optional specific CVE chain_id; omit to verify all deduced CVE chains",
                },
                "container": {
                    "type": "string",
                    "description": (
                        "Isolated sandbox container name (defaults to verification.options.sandbox_container); "
                        "it must match a container declared by the workspace"
                    ),
                },
                "min_cve_severity": {
                    "type": "string",
                    "enum": ["LOW", "MEDIUM", "HIGH", "CRITICAL"],
                    "description": "Minimum CVE severity to verify (default: HIGH)",
                },
                "allow_remote_edr": {
                    "type": "boolean",
                    "description": "Allow querying a remote EDR alert store during P1 observation (default: false)",
                },
            },
            "required": ["workspace"],
        },
    },
    {
        "name": "wallfacer_sandbox_request",
        "description": (
            "Execute one stateful, sandbox-confined HTTP request against the workspace's "
            "isolated verification target without requiring a static probes.json. Maintains "
            "per-(session_id, auth_profile) cookies, supports multi-role auth_profile switching, "
            "enforces SSRF and non-destructive guardrails, redacts all secrets, and returns a "
            "content-addressed HttpReceipt ID."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "workspace": {"type": "string", "description": "Path to workspace directory"},
                "method": {
                    "type": "string",
                    "enum": ["GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"],
                    "description": "HTTP method (default: GET; DELETE requires workspace opt-in)",
                },
                "path": {
                    "type": "string",
                    "description": "Relative request path starting with '/'",
                },
                "params": {
                    "type": "object",
                    "additionalProperties": {"type": "string"},
                    "description": "Optional path-template or query parameters",
                },
                "headers": {
                    "type": "object",
                    "additionalProperties": {"type": "string"},
                    "description": "Optional extra request headers",
                },
                "body": {"type": "string", "description": "Optional raw request body"},
                "json_body": {"description": "Optional JSON request body"},
                "auth_profile": {
                    "type": "string",
                    "description": "Optional auth_profile name (or 'anonymous')",
                },
                "channel": {
                    "type": "string",
                    "enum": ["waf", "direct"],
                    "description": "Target channel ('waf' or 'direct')",
                },
                "session_id": {
                    "type": "string",
                    "description": "Logical cookie-jar session identifier (default: 'default')",
                },
                "chain_id": {"type": "string"},
                "gate_id": {"type": "string"},
            },
            "required": ["workspace", "path"],
        },
    },
    {
        "name": "wallfacer_sandbox_session_reset",
        "description": (
            "Clear stored cookies (and optionally step history) in the workspace's interactive "
            "sandbox HTTP session to start a clean multi-step verification sequence."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "workspace": {"type": "string", "description": "Path to workspace directory"},
                "session_id": {
                    "type": "string",
                    "description": "Specific session_id to reset; omit to reset all sessions",
                },
                "clear_history": {
                    "type": "boolean",
                    "description": (
                        "Also clear recorded step history without resetting the "
                        "execution budget (default: false)"
                    ),
                },
            },
            "required": ["workspace"],
        },
    },
    {
        "name": "wallfacer_record_stateful_finding",
        "description": (
            "Record an evidence-backed multi-step or business-logic finding verified via "
            "wallfacer_sandbox_request. Without verified evidence_refs + code_quotes it is "
            "recorded as an observed RUNTIME_OBSERVATION (pending code anchor); with verified "
            "code anchors it is promoted directly to a code_anchored CODE_SINK."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "workspace": {"type": "string", "description": "Path to workspace directory"},
                "title": {"type": "string"},
                "vuln_type": {"type": "string"},
                "summary": {"type": "string"},
                "receipt_ids": {"type": "array", "items": {"type": "string"}},
                "verbatim_quotes": {
                    "type": "object",
                    "additionalProperties": {"type": "string"},
                },
                "entry_point": {"type": "string"},
                "file_path": {"type": "string"},
                "start_line": {"type": "integer"},
                "evidence_refs": {"type": "array", "items": {"type": "string"}},
                "code_quotes": {
                    "type": "object",
                    "additionalProperties": {"type": "string"},
                },
                "remediation_title": {"type": "string"},
                "remediation_patch_preview": {"type": "string"},
            },
            "required": ["workspace", "title", "vuln_type", "summary", "receipt_ids"],
        },
    },
    {
        "name": "wallfacer_anchor_runtime_observation",
        "description": (
            "Bind an observed RUNTIME_OBSERVATION to machine-verified source-code lines "
            "(evidence_refs + verbatim code_quotes), promoting it to a code_anchored CODE_SINK "
            "linked via OBSERVED_AS and CALLS."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "workspace": {"type": "string", "description": "Path to workspace directory"},
                "observation_id": {"type": "string"},
                "evidence_refs": {"type": "array", "items": {"type": "string"}},
                "code_quotes": {
                    "type": "object",
                    "additionalProperties": {"type": "string"},
                },
                "rationale": {"type": "string"},
                "endpoint_node_id": {"type": "string"},
                "remediation_title": {"type": "string"},
                "remediation_patch_preview": {"type": "string"},
            },
            "required": ["workspace", "observation_id", "evidence_refs", "code_quotes"],
        },
    },
    {
        "name": "wallfacer_refute_runtime_observation",
        "description": (
            "Mark an observed RUNTIME_OBSERVATION as refuted/suppressed with verifiable "
            "code (evidence_refs + code_quotes) or receipt evidence."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "workspace": {"type": "string", "description": "Path to workspace directory"},
                "observation_id": {"type": "string"},
                "rationale": {"type": "string"},
                "evidence_refs": {"type": "array", "items": {"type": "string"}},
                "code_quotes": {
                    "type": "object",
                    "additionalProperties": {"type": "string"},
                },
                "receipt_ids": {"type": "array", "items": {"type": "string"}},
            },
            "required": ["workspace", "observation_id", "rationale"],
        },
    },
    {
        "name": "wallfacer_replay_stateful_closure",
        "description": (
            "Replay a recorded multi-step attack sequence and benign control steps against "
            "the sandbox after a code fix. Returns closed=true only when the attack is "
            "neutralized and every benign control step still succeeds; closure_eligible=true "
            "requires binding to a code_anchored finding_id."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "workspace": {"type": "string", "description": "Path to workspace directory"},
                "finding_id": {"type": "string"},
                "attack_receipt_ids": {"type": "array", "items": {"type": "string"}},
                "attack_steps": {"type": "array", "items": {"type": "object"}},
                "attack_indicator_quote": {"type": "string"},
                "benign_steps": {"type": "array", "items": {"type": "object"}},
                "chain_id": {
                    "type": "string",
                    "description": (
                        "Optional chain_id: when given, also return step-level "
                        "stateful_closure (wallfacer.stateful_closure.v1) for that chain"
                    ),
                },
            },
            "required": ["workspace"],
        },
    },
    {
        "name": "wallfacer_layer_signals",
        "description": (
            "Enumerate and rank all-layer RiskSignal objects (exposure/identity/baseline/CVE/"
            "EDR/WAF/auth/code-sink) by reachability to a high-value target plus impact level, "
            "applying per-layer caps as a volume safeguard. Read-only."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "workspace": {"type": "string", "description": "Path to workspace directory"},
                "min_confidence": {"type": "number", "description": "Minimum signal confidence (default 0.75)"},
                "caps": {
                    "type": "object",
                    "description": "Optional per-layer cap overrides (e.g. {\"code\": 50})",
                    "additionalProperties": {"type": "integer"},
                },
                "layer": {
                    "type": "string",
                    "description": "Optional layer filter: code/cloud/identity/baseline/edr/waf/host",
                },
                "limit": {"type": "integer", "description": "Maximum ranked signals to return (default 50)"},
            },
            "required": ["workspace"],
        },
    },
    {
        "name": "wallfacer_exposure_corridors",
        "description": (
            "Return potential exposure corridors (reverse paths from entries to terminal/"
            "high-value targets) without claiming exploitability; a corridor is confluent only "
            "when an exposure/defect primitive sits on the path. Read-only."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "workspace": {"type": "string", "description": "Path to workspace directory"},
                "target_node_ids": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Optional terminal/high-value target node IDs (default: declared crown jewels)",
                },
                "confluent_only": {
                    "type": "boolean",
                    "description": "Only return corridors that carry an exposure/defect primitive (default false)",
                },
                "limit": {"type": "integer", "description": "Maximum corridors to return (default 100)"},
            },
            "required": ["workspace"],
        },
    },
    {
        "name": "wallfacer_unconsumed_signals",
        "description": (
            "Report the unconsumed_signals summary: total/consumed/unconsumed counts, "
            "per-layer totals and caps, and the signal IDs capped out of chain instantiation. "
            "Read-only."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "workspace": {"type": "string", "description": "Path to workspace directory"},
                "caps": {
                    "type": "object",
                    "description": "Optional per-layer cap overrides",
                    "additionalProperties": {"type": "integer"},
                },
            },
            "required": ["workspace"],
        },
    },
    {
        "name": "wallfacer_context_query",
        "description": (
            "Answer a per-layer context query for a workspace in one view: configured layer "
            "sources, per-layer signal totals/caps, potential corridor counts, coverage summary, "
            "and gaps. Read-only."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "workspace": {"type": "string", "description": "Path to workspace directory"},
                "layer": {
                    "type": "string",
                    "description": "Optional layer filter: code/cloud/identity/baseline/edr/waf/host",
                },
            },
            "required": ["workspace"],
        },
    },
    {
        "name": "wallfacer_verify_layered_anchor",
        "description": (
            "Mechanically verify layer-typed evidence anchors (PRD §6.6): code_quote and "
            "config_quote (file + line range + verbatim quote + content fingerprint), "
            "cloud_receipt (read-only call + digest), and runtime_window (ordered ISO-8601 "
            "timestamps). Returns wallfacer.layered_anchor.v1 with per-anchor fingerprints. Read-only."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "workspace": {
                    "type": "string",
                    "description": "Path to workspace directory (confined roots for file anchors)",
                },
                "anchors": {
                    "type": "array",
                    "items": {"type": "object"},
                    "description": (
                        "Layer-typed anchor payloads: {layer|kind, ref, quote} for code/config, "
                        "{layer: cloud_k8s, call, digest} for cloud receipts, "
                        "{layer: runtime, window_start, window_end} for runtime windows"
                    ),
                },
            },
            "required": ["anchors"],
        },
    },
    *build_n5_tool_definitions(),
)


def _is_cve_chain_id(chain_id: str) -> bool:
    """Return True if ``chain_id`` names a system/component CVE chain."""
    return ":cve:" in chain_id or chain_id.endswith(":cve")


class WallfacerMcpServer:
    """Pure-stdlib JSON-RPC 2.0 MCP server for blue-team workflows."""

    def __init__(
        self,
        *,
        manager: LocalWorkspaceManager | None = None,
        allowed_roots: tuple[Path, ...] | None = None,
        cve_runner_factory: Callable[[str | None], RuntimeCommandRunner] | None = None,
        http_session_factory: Callable[[Any], SandboxHttpSession] | None = None,
    ) -> None:
        self._manager = manager or LocalWorkspaceManager()
        self._allowed_roots = (
            tuple(p.resolve() for p in allowed_roots) if allowed_roots is not None else None
        )
        self._redactor = RegexRedactor()
        self._cve_runner_factory = cve_runner_factory
        self._http_session_factory = http_session_factory
        self._http_sessions: dict[str, SandboxHttpSession] = {}
        self._stateful_findings_lock = threading.Lock()
        self._probe_dispatchers: dict[str, Any] = {}
        self._probe_dispatcher_snapshots: dict[str, tuple[int, int] | None] = {}

    def close(self) -> None:
        """Shut down cached async probe dispatchers and clear snapshot tracking."""
        dispatchers = getattr(self, "_probe_dispatchers", {})
        for dispatcher in list(dispatchers.values()):
            shutdown = getattr(dispatcher, "shutdown", None)
            if callable(shutdown):
                shutdown(wait=False)
        dispatchers.clear()
        snapshots = getattr(self, "_probe_dispatcher_snapshots", None)
        if isinstance(snapshots, dict):
            snapshots.clear()
        pipeline_stores = getattr(self, "_pipeline_stores", None)
        if isinstance(pipeline_stores, dict):
            pipeline_stores.clear()

    @staticmethod
    def _is_cve_chain_id(chain_id: str) -> bool:
        return ":cve:" in chain_id or chain_id.endswith(":cve")

    def _resolve_workspace_path(self, raw_path: str) -> Path:
        raw = str(raw_path or "").strip()
        if not raw:
            raise ValueError("'workspace' path is required.")
        candidate = Path(raw).resolve()
        if self._allowed_roots is not None:
            if not any(
                candidate == root or root in candidate.parents for root in self._allowed_roots
            ):
                raise PermissionError(
                    f"Workspace path '{candidate}' is outside allowed MCP roots."
                )
        return candidate

    def _resolve_declared_container(self, workspace: Any, raw_container: Any) -> str | None:
        """Return the caller-supplied container only when the workspace declares it.

        The container name ends up in a ``docker exec`` invocation on the host, so the
        MCP surface may only target containers the workspace itself declares under
        ``verification.options.sandbox_container`` / ``verification.options.target_container``.
        Anything else (including an unrelated host container) is rejected before the
        name can reach a runner factory or ``build_cve_runtime_verifier``.
        """
        container = str(raw_container or "").strip()
        if not container:
            return None
        raw_options = getattr(getattr(workspace, "verification", None), "options", None)
        options: dict[str, Any] = raw_options if isinstance(raw_options, dict) else {}
        declared = {
            str(options.get("sandbox_container") or "").strip(),
            str(options.get("target_container") or "").strip(),
        }
        declared.discard("")
        if container not in declared:
            project_id = str(getattr(workspace, "project_id", "") or "")
            raise ValueError(
                f"Container '{container}' is not declared by workspace '{project_id}'. "
                "Only containers declared in verification.options.sandbox_container / "
                "verification.options.target_container may be used for dynamic CVE runtime "
                "verification."
            )
        return container

    @staticmethod
    def _stateful_findings_path(ws: Any) -> Path:
        return Path(str(ws.root_dir)) / "runs" / "mcp-stateful-findings.json"

    @staticmethod
    def _serialize_stateful_node(node: SecurityNode) -> dict[str, Any]:
        return {
            "node_id": node.node_id,
            "node_type": node.node_type.value,
            "layer": node.layer.value,
            "name": node.name,
            "attributes": dict(node.attributes),
            "project_id": node.project_id,
            "evidence": [
                {
                    "source": ev.source,
                    "location": ev.location,
                    "summary": ev.summary,
                    "raw_ref": ev.raw_ref,
                }
                for ev in node.evidence
            ],
        }

    @staticmethod
    def _deserialize_stateful_node(raw: Any) -> SecurityNode | None:
        if not isinstance(raw, dict):
            return None
        node_id = str(raw.get("node_id") or "").strip()
        project_id = str(raw.get("project_id") or "").strip()
        if not node_id or not project_id:
            return None
        try:
            node_type = NodeType(str(raw.get("node_type") or ""))
            layer = ControlLayer(str(raw.get("layer") or ""))
        except ValueError:
            return None
        raw_attributes = raw.get("attributes")
        attributes: dict[str, Any] = (
            dict(raw_attributes) if isinstance(raw_attributes, dict) else {}
        )
        evidences: list[Evidence] = []
        raw_evidence = raw.get("evidence")
        if isinstance(raw_evidence, list):
            for item in raw_evidence:
                if not isinstance(item, dict):
                    continue
                source = str(item.get("source") or "").strip()
                location = str(item.get("location") or "").strip()
                summary = str(item.get("summary") or "").strip()
                if not (source and location and summary):
                    continue
                raw_ref = item.get("raw_ref")
                evidences.append(
                    Evidence(
                        source=source,
                        location=location,
                        summary=summary,
                        raw_ref=str(raw_ref) if raw_ref else None,
                    )
                )
        # Legacy M15 migration: unanchored stateful CODE_SINK nodes without verified
        # evidence_refs are downgraded to RUNTIME_OBSERVATION (evidence_grade=observed).
        if (
            node_type == NodeType.CODE_SINK
            and bool(attributes.get("verified_by_stateful_session"))
            and not attributes.get("evidence_refs")
            and str(attributes.get("evidence_grade") or "") != EvidenceGrade.CODE_ANCHORED.value
        ):
            node_type = NodeType.RUNTIME_OBSERVATION
            if node_id.startswith("sink:stateful:"):
                node_id = "obs:stateful:" + node_id[len("sink:stateful:") :]
            attributes["evidence_grade"] = EvidenceGrade.OBSERVED.value
            if "file" in attributes and "hint_file" not in attributes:
                attributes["hint_file"] = attributes.pop("file")
            if "line" in attributes and "hint_line" not in attributes:
                attributes["hint_line"] = attributes.pop("line")
        return SecurityNode(
            node_id=node_id,
            node_type=node_type,
            layer=layer,
            name=str(raw.get("name") or node_id),
            attributes=attributes,
            project_id=project_id,
            evidence=tuple(evidences),
        )

    @staticmethod
    def _relation_str(relation: RelationType | str) -> str:
        return relation.value if isinstance(relation, RelationType) else str(relation)

    @classmethod
    def _serialize_stateful_edge(cls, edge: SecurityEdge) -> dict[str, Any]:
        return {
            "source_id": edge.source_id,
            "target_id": edge.target_id,
            "relation": cls._relation_str(edge.relation),
            "confidence": edge.confidence,
            "project_id": edge.project_id,
            "evidence": [
                {
                    "source": ev.source,
                    "location": ev.location,
                    "summary": ev.summary,
                    "raw_ref": ev.raw_ref,
                }
                for ev in edge.evidence
            ],
        }

    @staticmethod
    def _deserialize_stateful_edge(raw: Any) -> SecurityEdge | None:
        if not isinstance(raw, dict):
            return None
        source_id = str(raw.get("source_id") or "").strip()
        target_id = str(raw.get("target_id") or "").strip()
        project_id = str(raw.get("project_id") or "").strip()
        if not (source_id and target_id and project_id):
            return None
        try:
            relation = RelationType(str(raw.get("relation") or ""))
        except ValueError:
            return None
        evidences: list[Evidence] = []
        raw_ev = raw.get("evidence")
        if isinstance(raw_ev, list):
            for item in raw_ev:
                if not isinstance(item, dict):
                    continue
                src = str(item.get("source") or "").strip()
                loc = str(item.get("location") or "").strip()
                summ = str(item.get("summary") or "").strip()
                if src and loc and summ:
                    raw_ref = item.get("raw_ref")
                    evidences.append(
                        Evidence(
                            source=src,
                            location=loc,
                            summary=summ,
                            raw_ref=str(raw_ref) if raw_ref else None,
                        )
                    )
        return SecurityEdge(
            source_id=source_id,
            target_id=target_id,
            relation=relation,
            confidence=float(raw.get("confidence", 1.0) or 1.0),
            evidence=tuple(evidences),
            project_id=project_id,
        )

    def _load_stateful_state(self, ws: Any) -> tuple[list[SecurityNode], list[SecurityEdge]]:
        path = self._stateful_findings_path(ws)
        if not path.is_file():
            return [], []
        try:
            raw = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return [], []
        raw_edges: Any = []
        if isinstance(raw, dict):
            if str(raw.get("project_id") or ws.project_id) != str(ws.project_id):
                return [], []
            entries = raw.get("findings")
            raw_edges = raw.get("edges") or []
        else:
            entries = raw
        if not isinstance(entries, list):
            return [], []
        nodes: list[SecurityNode] = []
        for entry in entries:
            node = self._deserialize_stateful_node(entry)
            if node is not None and node.project_id == str(ws.project_id):
                nodes.append(node)
        edges: list[SecurityEdge] = []
        if isinstance(raw_edges, list):
            for entry in raw_edges:
                edge = self._deserialize_stateful_edge(entry)
                if edge is not None and edge.project_id == str(ws.project_id):
                    edges.append(edge)
        return nodes, edges

    def _load_stateful_findings(self, ws: Any) -> list[SecurityNode]:
        nodes, _edges = self._load_stateful_state(ws)
        return nodes

    def _persist_stateful_state(
        self,
        ws: Any,
        nodes: list[SecurityNode],
        edges: list[SecurityEdge] | None = None,
    ) -> Path:
        path = self._stateful_findings_path(ws)
        with self._stateful_findings_lock:
            existing_nodes_list, existing_edges_list = self._load_stateful_state(ws)
            existing_nodes = {item.node_id: item for item in existing_nodes_list}
            for node in nodes:
                existing_nodes[node.node_id] = node
            existing_edges = {
                (e.source_id, self._relation_str(e.relation), e.target_id): e
                for e in existing_edges_list
            }
            for edge in edges or ():
                existing_edges[(edge.source_id, self._relation_str(edge.relation), edge.target_id)] = edge
            payload: dict[str, Any] = {
                "project_id": ws.project_id,
                "findings": [
                    self._serialize_stateful_node(item)
                    for item in sorted(existing_nodes.values(), key=lambda item: item.node_id)
                ],
                "edges": [
                    self._serialize_stateful_edge(item)
                    for item in sorted(
                        existing_edges.values(),
                        key=lambda e: (e.source_id, self._relation_str(e.relation), e.target_id),
                    )
                ],
            }
            path.parent.mkdir(parents=True, exist_ok=True)
            tmp = path.with_name(f".{path.name}.{os.getpid()}.{threading.get_ident()}.tmp")
            tmp.write_text(
                json.dumps(payload, indent=2, ensure_ascii=False) + "\n",
                encoding="utf-8",
            )
            os.replace(str(tmp), str(path))
        return path

    def _persist_stateful_finding(self, ws: Any, node: SecurityNode) -> Path:
        return self._persist_stateful_state(ws, [node])

    def _overlay_stateful_findings(self, ws: Any, store: SecurityGraph) -> None:
        snap_path = default_graph_snapshot_path(ws.root_dir)
        if snap_path.is_file():
            load_graph_snapshot(snap_path, store=store, project_id=ws.project_id)
            review_roots = resolve_workspace_review_roots(ws.root_dir, ws)
            invalidate_stale_reviews(store, review_roots, project_id=ws.project_id)
        nodes, edges = self._load_stateful_state(ws)
        for node in nodes:
            store.upsert_node(node)
        for edge in edges:
            store.upsert_edge(edge)

    def _serialize_chain_summary(self, chain: Any) -> dict[str, Any]:
        return {
            "chain_id": chain.chain_id,
            "target_node_id": chain.target_node_id,
            "anchor_node_id": chain.anchor_node_id,
            "anchor_mode": chain.anchor_mode.value,
            "status": chain.status.value,
            "broken_stage": chain.broken_stage.value if chain.broken_stage else None,
            "impact_level": chain.impact_level.value,
            "verification_level": chain.verification_level.value,
            "gates": [
                {
                    "gate_id": g.gate_id,
                    "stage": g.stage.value,
                    "layer": g.layer.value,
                    "verdict": g.verdict.value,
                    "applicability": g.applicability.value,
                    "verification_level": g.verification_level.value,
                    "evidence_count": len(g.evidences),
                    **({"requires_all": list(g.requires_all)} if g.requires_all else {}),
                }
                for g in chain.gates
            ],
        }

    def _collect_stage_warnings(self, stage: str, batch_errors: dict[str, str]) -> list[str]:
        """Convert per-batch agent errors into redacted, caller-visible warnings."""
        warnings: list[str] = []
        for key in sorted(batch_errors):
            message = self._redactor.redact_text(str(batch_errors[key]))
            warnings.append(f"{stage}: {key}: {message}")
        return warnings

    @staticmethod
    def _serialize_choke_point(cp: ChokePointRecommendation) -> dict[str, Any]:
        return {
            "node_id": cp.node_id,
            "node_type": cp.node_type.value,
            "layer": cp.layer.value,
            "name": cp.name,
            "covered_chain_ids": list(cp.covered_chain_ids),
            "newly_cut_chain_ids": list(cp.newly_cut_chain_ids),
            "total_active_chains": cp.total_active_chains,
            "cut_ratio": cp.cut_ratio,
            "cumulative_cut_ratio": cp.cumulative_cut_ratio,
            "weighted_cut_risk": cp.weighted_cut_risk,
            "remediation_cost": cp.remediation_cost,
            "leverage_score": cp.leverage_score,
            "recommended_action": cp.recommended_action,
            "rationale": cp.rationale,
            "advisory": cp.advisory,
        }

    @staticmethod
    def _clamped_top_n(raw: Any, default: int = 5) -> int:
        if raw is None or isinstance(raw, bool):
            return default
        try:
            value = int(raw)
        except (TypeError, ValueError):
            return default
        return max(1, min(50, value))

    @staticmethod
    def _asset_coverage_summary(
        store: SecurityGraph,
        project_id: str,
        exploration: Any,
    ) -> dict[str, Any]:
        cov = dict(exploration.coverage())
        nodes_by_layer: dict[str, int] = {}
        for node in store.list_nodes(project_id=project_id):
            layer_key = node.layer.value
            nodes_by_layer[layer_key] = nodes_by_layer.get(layer_key, 0) + 1
        cov["nodes_by_layer"] = dict(sorted(nodes_by_layer.items()))
        return cov

    @staticmethod
    def _list_exploration_runs(workspace_root: str | Path) -> list[str]:
        runs_base = Path(workspace_root) / "runs"
        if not runs_base.is_dir():
            return []
        found: list[str] = []
        for entry in sorted(runs_base.iterdir(), key=lambda p: p.name, reverse=True):
            if entry.is_dir() and (entry / EXPLORATION_FILENAME).is_file():
                found.append(entry.name)
        return found

    _NON_SECRET_METADATA_KEYS: frozenset[str] = frozenset(
        {
            "secret_env_keys",
            "required_env_keys",
            "missing_env_keys",
            "present_env_keys",
            "cookie_names",
        }
    )

    def _redact_mapping_payload(self, mapping: dict[str, Any]) -> dict[str, Any]:
        """Recursively redact secrets in a dict payload while preserving env-key metadata."""
        redacted: dict[str, Any] = {}
        for key, item in mapping.items():
            key_str = str(key)
            cleaned = self._redact_payload(item)
            if key_str not in self._NON_SECRET_METADATA_KEYS and self._redactor._SENSITIVE_KEY_PATTERN.search(
                key_str
            ):
                if isinstance(cleaned, str) and not cleaned.startswith("[REDACTED_"):
                    cleaned = "[REDACTED_SECRET]"
                elif isinstance(cleaned, list):
                    cleaned = [
                        "[REDACTED_SECRET]"
                        if isinstance(elem, str) and not elem.startswith("[REDACTED_")
                        else elem
                        for elem in cleaned
                    ]
                elif isinstance(cleaned, tuple):
                    cleaned = tuple(
                        "[REDACTED_SECRET]"
                        if isinstance(elem, str) and not elem.startswith("[REDACTED_")
                        else elem
                        for elem in cleaned
                    )
            redacted[key] = cleaned
        return redacted

    def _redact_payload(self, value: Any) -> Any:
        """Recursively redact secrets in MCP tool responses while preserving env-key metadata."""
        if isinstance(value, str):
            return self._redactor.redact_text(value)
        if isinstance(value, list):
            return [self._redact_payload(item) for item in value]
        if isinstance(value, tuple):
            return tuple(self._redact_payload(item) for item in value)
        if isinstance(value, dict):
            return self._redact_mapping_payload(value)
        return value

    def call_tool(self, name: str, arguments: dict[str, Any]) -> dict[str, Any]:
        """Dispatch an MCP tool invocation and return a redacted, JSON-safe dict."""
        result = self._dispatch_tool(name, arguments)
        return self._redact_mapping_payload(result)

    def _dispatch_tool(self, name: str, arguments: dict[str, Any]) -> dict[str, Any]:
        """Internal MCP tool dispatcher prior to central response redaction."""
        dispatch_table: dict[str, Callable[[dict[str, Any]], dict[str, Any]]] = {
            "wallfacer_workspace_status": self._handle_workspace_status,
            "wallfacer_init_workspace": self._handle_init_workspace,
            "wallfacer_configure_source": self._handle_configure_source,
            "wallfacer_check_readiness": self._handle_check_readiness,
            "wallfacer_discover_workspace": self._handle_discover_workspace,
            "wallfacer_list_gaps": self._handle_list_gaps,
            "wallfacer_run_pipeline": self._handle_run_pipeline,
            "wallfacer_plan_choke_points": self._handle_plan_choke_points,
            "wallfacer_get_coverage": self._handle_get_coverage,
            "wallfacer_layer_signals": self._handle_layer_signals,
            "wallfacer_exposure_corridors": self._handle_exposure_corridors,
            "wallfacer_unconsumed_signals": self._handle_unconsumed_signals,
            "wallfacer_context_query": self._handle_context_query,
            "wallfacer_verify_layered_anchor": self._handle_verify_layered_anchor,
            "wallfacer_verify_gate": self._handle_verify_gate,
            "wallfacer_get_remediation_brief": self._handle_get_remediation_brief,
            "wallfacer_close_chain": self._handle_close_chain,
            "wallfacer_verify_cve_runtime": self._handle_verify_cve_runtime,
            "wallfacer_sandbox_request": self._handle_sandbox_request,
            "wallfacer_sandbox_session_reset": self._handle_sandbox_session_reset,
            "wallfacer_record_stateful_finding": self._handle_record_stateful_finding,
            "wallfacer_anchor_runtime_observation": self._handle_anchor_runtime_observation,
            "wallfacer_refute_runtime_observation": self._handle_refute_runtime_observation,
            "wallfacer_replay_stateful_closure": self._handle_replay_stateful_closure,
        }
        handler = dispatch_table.get(name)
        if handler is None:
            n5_result = dispatch_n5_tool(self, name, arguments)
            if n5_result is not None:
                return n5_result
            raise KeyError(f"Unknown MCP tool: {name!r}")
        return handler(arguments)

    def _handle_workspace_status(self, arguments: dict[str, Any]) -> dict[str, Any]:
        ws_dir = self._resolve_workspace_path(str(arguments.get("workspace") or ""))
        validation = validate_workspace_manifest(ws_dir)
        ws = self._manager.load_workspace(str(ws_dir))
        statuses = self._manager.check_sources(ws, persist=False)
        return {
            "project_id": ws.project_id,
            "name": ws.name,
            "root_dir": ws.root_dir,
            "disabled_layers": [layer.value for layer in ws.disabled_layers],
            "required_env_keys": self._manager.collect_required_env_keys(ws),
            "manifest_validation": validation.to_dict(),
            "sources": [
                {
                    "source_id": s.source_id,
                    "layer": s.layer.value,
                    "provider": s.provider,
                    "mode": s.mode.value,
                    "status": statuses.get(s.source_id, s.status).value,
                    "location": s.location,
                }
                for s in ws.sources
            ],
        }

    def _handle_init_workspace(self, arguments: dict[str, Any]) -> dict[str, Any]:
        target_dir = self._resolve_workspace_path(str(arguments.get("directory") or ""))
        raw_repos = arguments.get("repo_paths")
        raw_disabled = arguments.get("disabled_layers")
        raw_auth_hdrs = arguments.get("auth_headers_env")
        raw_auth_profiles = arguments.get("auth_profiles")
        return init_guided_workspace(
            self._manager,
            target_dir,
            project_id=str(arguments.get("project_id") or ""),
            name=str(arguments.get("name") or ""),
            repo_paths=list(raw_repos) if isinstance(raw_repos, list) else None,
            disabled_layers=list(raw_disabled) if isinstance(raw_disabled, list) else None,
            sandbox=str(arguments.get("sandbox") or ""),
            waf_url=str(arguments.get("waf_url") or ""),
            target_url=str(arguments.get("target_url") or ""),
            waf_host_header=str(arguments.get("waf_host_header") or ""),
            edr_url=str(arguments.get("edr_url") or ""),
            edr_indexer_url=str(arguments.get("edr_indexer_url") or ""),
            auth_headers_env=dict(raw_auth_hdrs) if isinstance(raw_auth_hdrs, dict) else None,
            auth_profiles=dict(raw_auth_profiles) if isinstance(raw_auth_profiles, dict) else None,
            overwrite=bool(arguments.get("overwrite", False)),
        )

    def _handle_configure_source(self, arguments: dict[str, Any]) -> dict[str, Any]:
        ws_dir = self._resolve_workspace_path(str(arguments.get("workspace") or ""))
        raw_keys = arguments.get("secret_env_keys")
        raw_opts = arguments.get("options")
        pull_requested = bool(arguments.get("pull", False))
        pull_fn = None
        if pull_requested:
            from wallfacer.cli.commands.source import _pull_live_source

            pull_fn = _pull_live_source
        return configure_workspace_source(
            self._manager,
            ws_dir,
            action=str(arguments.get("action") or "upsert"),
            source_id=str(arguments.get("source_id") or ""),
            layer=str(arguments.get("layer") or ""),
            provider=str(arguments.get("provider") or ""),
            location=str(arguments.get("location") or ""),
            mode=str(arguments.get("mode") or "offline_snapshot"),
            secret_env_keys=list(raw_keys) if isinstance(raw_keys, list) else None,
            options=dict(raw_opts) if isinstance(raw_opts, dict) else None,
            pull=pull_requested,
            pull_fn=pull_fn,
        )

    def _handle_check_readiness(self, arguments: dict[str, Any]) -> dict[str, Any]:
        ws_dir = self._resolve_workspace_path(str(arguments.get("workspace") or ""))
        return check_workspace_readiness(
            self._manager,
            ws_dir,
            store_mode=str(arguments.get("store") or "memory"),
            check_sources=bool(arguments.get("check_sources", True)),
            test_auth_profiles=bool(arguments.get("test_auth_profiles", False)),
            redactor=self._redactor,
        )

    def _handle_discover_workspace(self, arguments: dict[str, Any]) -> dict[str, Any]:
        target_dir = self._resolve_workspace_path(str(arguments.get("directory") or ""))
        ws = discover_workspace(
            target_dir,
            project_id=str(arguments.get("project_id") or ""),
            name=str(arguments.get("name") or ""),
        )
        return {
            "dry_run": True,
            "project_id": ws.project_id,
            "name": ws.name,
            "sandbox": ws.verification.sandbox,
            "crown_jewel_candidates": list(ws.crown_jewel_candidates),
            "sources": [
                {
                    "source_id": s.source_id,
                    "layer": s.layer.value,
                    "provider": s.provider,
                    "location": s.location,
                    "mode": s.mode.value,
                }
                for s in ws.sources
            ],
        }

    def _handle_list_gaps(self, arguments: dict[str, Any]) -> dict[str, Any]:
        ws_dir = self._resolve_workspace_path(str(arguments.get("workspace") or ""))
        ws = self._manager.load_workspace(str(ws_dir))
        store = SecurityGraph()
        self._overlay_stateful_findings(ws, store)
        chains = None
        if bool(arguments.get("sync", True)):
            service = WorkspacePipelineService(self._manager)
            service.sync_and_align(ws, store)
            chains = service.deduce(ws, store)
        return analyze_workspace_gaps(self._manager, store, ws, chains=chains)

    def _handle_verify_gate(self, arguments: dict[str, Any]) -> dict[str, Any]:
        ws_dir = self._resolve_workspace_path(str(arguments.get("workspace") or ""))
        chain_id = str(arguments.get("chain_id") or "").strip()
        gate_id = str(arguments.get("gate_id") or "").strip()
        ws = self._manager.load_workspace(str(ws_dir))
        store = SecurityGraph()
        service = WorkspacePipelineService(self._manager)
        self._overlay_stateful_findings(ws, store)
        service.sync_and_align(ws, store)
        include_cves = (
            bool(arguments["include_cves"])
            if "include_cves" in arguments
            else _is_cve_chain_id(chain_id)
        )
        chains = service.deduce(
            ws,
            store,
            assume_breach_node_id=str(arguments.get("assume_breach_node_id") or "").strip() or None,
            include_crown_jewels=bool(arguments.get("include_crown_jewels", False)),
            include_cves=include_cves,
            min_cve_severity=str(arguments.get("min_cve_severity") or "HIGH"),
        )
        target_chain = next((c for c in chains if c.chain_id == chain_id), None)
        if target_chain is None:
            raise KeyError(f"Chain '{chain_id}' not found in workspace '{ws.project_id}'.")
        sandbox_kind = arguments.get("sandbox")
        sandbox = build_workspace_sandbox(
            store,
            ws,
            sandbox_kind=str(sandbox_kind) if sandbox_kind else None,
        )
        try:
            verified_gates: list[dict[str, Any]] = []
            for gate in target_chain.gates:
                if gate_id and gate.gate_id != gate_id:
                    continue
                sandbox.verify_gate(target_chain, gate)
                if gate.verdict != GateVerdict.UNKNOWN:
                    enforce_verdict_evidence(gate)
                verified_gates.append(
                    {
                        "gate_id": gate.gate_id,
                        "verdict": gate.verdict.value,
                        "verification_level": gate.verification_level.value,
                        "evidence_count": len(gate.evidences),
                    }
                )
        finally:
            if isinstance(sandbox, TwinSandbox):
                sandbox.close()
        return {
            "chain": self._serialize_chain_summary(target_chain),
            "verified_gates": verified_gates,
        }

    def _handle_get_remediation_brief(self, arguments: dict[str, Any]) -> dict[str, Any]:
        ws_dir = self._resolve_workspace_path(str(arguments.get("workspace") or ""))
        chain_id = str(arguments.get("chain_id") or "").strip()
        preferred_action = str(arguments.get("preferred_action") or "code_patch").strip()
        ws = self._manager.load_workspace(str(ws_dir))
        store = SecurityGraph()
        service = WorkspacePipelineService(self._manager)
        self._overlay_stateful_findings(ws, store)
        service.sync_and_align(ws, store)
        include_cves = (
            bool(arguments["include_cves"])
            if "include_cves" in arguments
            else _is_cve_chain_id(chain_id)
        )
        chains = service.deduce(
            ws,
            store,
            assume_breach_node_id=str(arguments.get("assume_breach_node_id") or "").strip() or None,
            include_crown_jewels=bool(arguments.get("include_crown_jewels", False)),
            include_cves=include_cves,
            min_cve_severity=str(arguments.get("min_cve_severity") or "HIGH"),
        )
        target_chain = next((c for c in chains if c.chain_id == chain_id), None)
        if target_chain is None:
            raise KeyError(f"Chain '{chain_id}' not found in workspace '{ws.project_id}'.")
        sandbox_kind = str(arguments.get("sandbox") or ws.verification.sandbox or "local_rule")
        if bool(arguments.get("verify", False)):
            sandbox = build_workspace_sandbox(
                store,
                ws,
                sandbox_kind=str(arguments.get("sandbox")) if arguments.get("sandbox") else None,
            )
            try:
                for gate in target_chain.gates:
                    if gate.verdict in (
                        GateVerdict.UNKNOWN,
                        GateVerdict.PARTIAL,
                    ) and gate.stage in getattr(sandbox, "supported_stages", ()):
                        sandbox.verify_gate(target_chain, gate)
                        if gate.verdict != GateVerdict.UNKNOWN:
                            enforce_verdict_evidence(gate)
            finally:
                if isinstance(sandbox, TwinSandbox):
                    sandbox.close()
        planner = MinimalCostClosurePlanner()
        options = planner.plan_remediations(target_chain, store=store)
        return build_remediation_brief(
            target_chain,
            store,
            options=options,
            preferred_action=preferred_action,
            sandbox_kind=sandbox_kind,
            redactor=self._redactor,
        )

    def _handle_close_chain(self, arguments: dict[str, Any]) -> dict[str, Any]:
        # Guardrail: explicitly reject any attempt to force CLOSED without sandbox proof.
        if bool(arguments.get("force_closed", False)):
            raise ValueError(
                "Evidence guardrail violation: cannot force a chain to CLOSED without "
                "deterministic sandbox proof-of-closure and verifiable evidence."
            )
        ws_dir = self._resolve_workspace_path(str(arguments.get("workspace") or ""))
        chain_id = str(arguments.get("chain_id") or "").strip()
        apply_sandbox = bool(arguments.get("apply_sandbox", False))
        action_type = str(arguments.get("action_type") or "").strip() or None
        require_control_check = bool(arguments.get("require_control_check", True))
        include_pr_evidence = bool(arguments.get("include_pr_evidence", True))
        ws = self._manager.load_workspace(str(ws_dir))
        # Guardrail: the container name must be declared by the workspace itself.
        container_arg = self._resolve_declared_container(ws, arguments.get("container"))
        store = SecurityGraph()
        service = WorkspacePipelineService(self._manager)
        self._overlay_stateful_findings(ws, store)
        service.sync_and_align(ws, store)
        include_cves = (
            bool(arguments["include_cves"])
            if "include_cves" in arguments
            else _is_cve_chain_id(chain_id)
        )
        chains = service.deduce(
            ws,
            store,
            assume_breach_node_id=str(arguments.get("assume_breach_node_id") or "").strip() or None,
            include_crown_jewels=bool(arguments.get("include_crown_jewels", False)),
            include_cves=include_cves,
            min_cve_severity=str(arguments.get("min_cve_severity") or "HIGH"),
        )
        target_chain = next((c for c in chains if c.chain_id == chain_id), None)
        if target_chain is None:
            raise KeyError(f"Chain '{chain_id}' not found in workspace '{ws.project_id}'.")
        planner = MinimalCostClosurePlanner()
        options = planner.plan_remediations(target_chain, store=store)
        if not apply_sandbox:
            return {
                "chain": self._serialize_chain_summary(target_chain),
                "closed": False,
                "remediation_options": [
                    {
                        "layer": opt.layer.value,
                        "title": opt.title,
                        "action_type": opt.action_type,
                        "estimated_cost": opt.estimated_cost,
                    }
                    for opt in options
                ],
            }
        selected = select_remediation_option(options, action_type=action_type)
        verification_opts = getattr(getattr(ws, "verification", None), "options", None) or {}
        has_cve_runtime = bool(
            container_arg
            or verification_opts.get("sandbox_container")
            or verification_opts.get("target_container")
            or self._cve_runner_factory is not None
        )
        if _is_cve_chain_id(target_chain.chain_id) and has_cve_runtime:
            runner = self._cve_runner_factory(container_arg) if self._cve_runner_factory else None
            verifier = build_cve_runtime_verifier(
                ws,
                container_name=container_arg,
                runner=runner,
            )
            proof: ProofOfClosureResult = verifier.verify_closure(store, target_chain, selected)
            if not proof.closed or not proof.evidences:
                raise ValueError(
                    f"Dynamic CVE runtime proof-of-closure failed for chain '{chain_id}'; "
                    "refusing to mark chain CLOSED without verified runtime closure evidence."
                )
            target_chain.mark_closed(list(proof.evidences))
        else:
            sandbox_kind = arguments.get("sandbox")
            sandbox = build_workspace_sandbox(
                store,
                ws,
                sandbox_kind=str(sandbox_kind) if sandbox_kind else None,
            )
            try:
                proof = sandbox.verify_closure(target_chain, selected)
                if require_control_check and proof.control_passed is False:
                    raise ValueError(
                        f"Benign control regression check failed for chain '{chain_id}'; "
                        "refusing to mark chain CLOSED because the remediation broke legitimate traffic."
                    )
                if not proof.closed or not proof.evidences:
                    raise ValueError(
                        f"Sandbox proof-of-closure failed for chain '{chain_id}'; "
                        "refusing to mark chain CLOSED without verified closure evidence."
                    )
                target_chain.mark_closed(list(proof.evidences))
            finally:
                if isinstance(sandbox, TwinSandbox):
                    sandbox.close()
        result: dict[str, Any] = {
            "chain": self._serialize_chain_summary(target_chain),
            "closed": target_chain.status == ChainStatus.CLOSED,
            "remediation": selected.title,
            "action_type": selected.action_type,
            "control_passed": proof.control_passed,
            "evidence_count": len(proof.evidences),
        }
        if proof.control_passed is None:
            result["control_note"] = (
                "Benign control regression check was not executed (no probe profile with a "
                "control request or local_rule sandbox). Declare probes/*.probes.json with a "
                "benign control request and run against twin or live sandbox to verify "
                "legitimate traffic preservation."
            )
        if include_pr_evidence:
            result["closure_proof_markdown"] = render_pr_closure_markdown(
                target_chain, proof, redactor=self._redactor
            )
        return result

    def _handle_verify_cve_runtime(self, arguments: dict[str, Any]) -> dict[str, Any]:
        ws_dir = self._resolve_workspace_path(str(arguments.get("workspace") or ""))
        target_chain_id = str(arguments.get("chain_id") or "").strip() or None
        min_cve_severity = str(arguments.get("min_cve_severity") or "HIGH").strip().upper()
        allow_remote_edr = bool(arguments.get("allow_remote_edr", False))

        ws = self._manager.load_workspace(str(ws_dir))
        # Guardrail: the container name must be declared by the workspace itself.
        container_arg = self._resolve_declared_container(ws, arguments.get("container"))
        store = SecurityGraph()
        service = WorkspacePipelineService(self._manager)
        self._overlay_stateful_findings(ws, store)
        service.sync_and_align(ws, store)
        chains = service.deduce(
            ws,
            store,
            include_cves=True,
            min_cve_severity=min_cve_severity,
        )
        cve_chains = [c for c in chains if _is_cve_chain_id(c.chain_id)]
        if target_chain_id is not None:
            cve_chains = [c for c in cve_chains if c.chain_id == target_chain_id]
            if not cve_chains:
                raise KeyError(
                    f"CVE chain '{target_chain_id}' not found in workspace '{ws.project_id}'."
                )

        runner = self._cve_runner_factory(container_arg) if self._cve_runner_factory else None
        verifier = build_cve_runtime_verifier(
            ws,
            container_name=container_arg,
            runner=runner,
            allow_remote_edr=allow_remote_edr,
        )
        results = [verifier.verify_chain(store, chain).to_dict() for chain in cve_chains]
        return {
            "project_id": ws.project_id,
            "verified_count": len(results),
            "results": results,
        }

    def _get_or_create_http_session(self, ws_dir: Path, ws: Any) -> SandboxHttpSession:
        cache_key = str(ws_dir.resolve())
        existing = self._http_sessions.get(cache_key)
        if existing is not None:
            return existing
        if self._http_session_factory is not None:
            session = self._http_session_factory(ws)
        else:
            receipt_dir = ws_dir / "runs" / "mcp-receipts"
            session = build_workspace_http_session(ws, receipt_dir=receipt_dir)
        self._http_sessions[cache_key] = session
        return session

    def _handle_sandbox_request(self, arguments: dict[str, Any]) -> dict[str, Any]:
        ws_dir = self._resolve_workspace_path(str(arguments.get("workspace") or ""))
        ws = self._manager.load_workspace(str(ws_dir))
        session = self._get_or_create_http_session(ws_dir, ws)
        path = str(arguments.get("path") or "").strip()
        if not path:
            raise ValueError("'path' must be a non-empty string starting with '/'.")
        raw_params = arguments.get("params")
        if raw_params is not None and not isinstance(raw_params, dict):
            raise ValueError("'params' must be an object mapping strings to strings.")
        raw_headers = arguments.get("headers")
        if raw_headers is not None and not isinstance(raw_headers, dict):
            raise ValueError("'headers' must be an object mapping strings to strings.")
        raw_body = arguments.get("body")
        if raw_body is not None and not isinstance(raw_body, str):
            raise ValueError("'body' must be a string.")
        record = session.request(
            method=str(arguments.get("method") or "GET"),
            path=path,
            params=raw_params,
            headers=raw_headers,
            body=raw_body,
            json_body=arguments.get("json_body"),
            auth_profile=str(arguments.get("auth_profile") or ""),
            channel=str(arguments.get("channel") or ""),
            session_id=str(arguments.get("session_id") or "default"),
            chain_id=str(arguments.get("chain_id") or ""),
            gate_id=str(arguments.get("gate_id") or ""),
        )
        payload = record.to_dict()
        payload["project_id"] = ws.project_id
        payload["steps_used"] = session.steps_used
        payload["steps_remaining"] = max(0, session.max_steps - session.steps_used)
        return payload

    def _handle_sandbox_session_reset(self, arguments: dict[str, Any]) -> dict[str, Any]:
        ws_dir = self._resolve_workspace_path(str(arguments.get("workspace") or ""))
        ws = self._manager.load_workspace(str(ws_dir))
        cache_key = str(ws_dir.resolve())
        session = self._http_sessions.get(cache_key)
        raw_sid = arguments.get("session_id")
        session_id = str(raw_sid).strip() if raw_sid is not None and str(raw_sid).strip() else None
        clear_history = bool(arguments.get("clear_history", False))
        if session is None:
            return {
                "project_id": ws.project_id,
                "session_id": session_id or "*",
                "cleared_cookie_jars": 0,
                "cleared_steps": 0,
                "steps_used": 0,
                "steps_remaining": 0,
            }
        result = session.reset(session_id=session_id, clear_history=clear_history)
        result["project_id"] = ws.project_id
        return result

    def _handle_record_stateful_finding(self, arguments: dict[str, Any]) -> dict[str, Any]:
        ws_dir = self._resolve_workspace_path(str(arguments.get("workspace") or ""))
        ws = self._manager.load_workspace(str(ws_dir))
        session = self._get_or_create_http_session(ws_dir, ws)
        store = SecurityGraph()
        self._overlay_stateful_findings(ws, store)
        if arguments.get("evidence_refs"):
            WorkspacePipelineService(self._manager).sync_and_align(ws, store)
        tool = RecordStatefulFindingTool(
            session,
            store=store,
            project_id=ws.project_id,
            redactor=self._redactor,
            code_roots=resolve_workspace_code_roots(ws),
        )
        out = tool.execute(arguments)
        out["project_id"] = ws.project_id
        node_id = str(out.get("node_id") or "")
        node = store.get_node(node_id, project_id=ws.project_id) if node_id else None
        if node is None:
            out["persisted"] = False
            return out
        edges_to_save = [
            e
            for e in store.list_edges(project_id=ws.project_id)
            if e.target_id == node_id and e.relation == RelationType.CALLS
        ]
        path = self._persist_stateful_state(ws, [node], edges_to_save)
        out["persisted"] = True
        out["findings_path"] = str(path)
        return out

    def _handle_anchor_runtime_observation(self, arguments: dict[str, Any]) -> dict[str, Any]:
        ws_dir = self._resolve_workspace_path(str(arguments.get("workspace") or ""))
        ws = self._manager.load_workspace(str(ws_dir))
        store = SecurityGraph()
        self._overlay_stateful_findings(ws, store)
        WorkspacePipelineService(self._manager).sync_and_align(ws, store)
        tool = AnchorRuntimeObservationTool(
            store=store,
            project_id=ws.project_id,
            redactor=self._redactor,
            code_roots=resolve_workspace_code_roots(ws),
        )
        out = tool.execute(arguments)
        out["project_id"] = ws.project_id
        obs_id = str(out.get("observation_id") or "")
        sink_id = str(out.get("sink_node_id") or "")
        nodes_to_save = [
            n
            for nid in (obs_id, sink_id)
            if nid and (n := store.get_node(nid, project_id=ws.project_id)) is not None
        ]
        edges_to_save = [
            e
            for e in store.list_edges(project_id=ws.project_id)
            if e.target_id == sink_id and e.relation in (RelationType.OBSERVED_AS, RelationType.CALLS)
        ]
        path = self._persist_stateful_state(ws, nodes_to_save, edges_to_save)
        out["persisted"] = True
        out["findings_path"] = str(path)
        return out

    def _handle_refute_runtime_observation(self, arguments: dict[str, Any]) -> dict[str, Any]:
        ws_dir = self._resolve_workspace_path(str(arguments.get("workspace") or ""))
        ws = self._manager.load_workspace(str(ws_dir))
        store = SecurityGraph()
        self._overlay_stateful_findings(ws, store)
        cache_key = str(ws_dir.resolve())
        session = self._http_sessions.get(cache_key)
        tool = RefuteRuntimeObservationTool(
            session,
            store=store,
            project_id=ws.project_id,
            redactor=self._redactor,
            code_roots=resolve_workspace_code_roots(ws),
        )
        out = tool.execute(arguments)
        out["project_id"] = ws.project_id
        obs_id = str(out.get("observation_id") or "")
        node = store.get_node(obs_id, project_id=ws.project_id) if obs_id else None
        if node is not None:
            path = self._persist_stateful_state(ws, [node])
            out["persisted"] = True
            out["findings_path"] = str(path)
        else:
            out["persisted"] = False
        return out

    def _handle_replay_stateful_closure(self, arguments: dict[str, Any]) -> dict[str, Any]:
        ws_dir = self._resolve_workspace_path(str(arguments.get("workspace") or ""))
        ws = self._manager.load_workspace(str(ws_dir))
        session = self._get_or_create_http_session(ws_dir, ws)
        store = SecurityGraph()
        self._overlay_stateful_findings(ws, store)
        tool = ReplayStatefulClosureTool(
            session,
            store=store,
            project_id=ws.project_id,
        )
        out = tool.execute(arguments)
        out["project_id"] = ws.project_id
        chain_id = str(arguments.get("chain_id") or "").strip()
        if chain_id:
            chains = store.list_chains(project_id=ws.project_id)
            target_chain = next((c for c in chains if c.chain_id == chain_id), None)
            if target_chain is not None:
                out["stateful_closure"] = evaluate_stateful_closure(
                    target_chain,
                    closed_attack=bool(out.get("attack_blocked")),
                    control_passed=bool(out.get("control_passed")),
                    blocked_receipt_ids=list(out.get("attack_receipt_ids") or []),
                    attack_receipt_ids=list(out.get("attack_receipt_ids") or []),
                )
        if out.get("closure_eligible"):
            target_id = str(out.get("resolved_finding_id") or out.get("finding_id") or "")
            node = store.get_node(target_id, project_id=ws.project_id) if target_id else None
            if node is not None:
                self._persist_stateful_state(ws, [node])
        return out

    def _handle_run_pipeline(self, arguments: dict[str, Any]) -> dict[str, Any]:
        """Run the unified pipeline with optional LLM stages, collaboration, and resume support."""
        ws_dir = self._resolve_workspace_path(str(arguments.get("workspace") or ""))
        ws = self._manager.load_workspace(str(ws_dir))
        store = SecurityGraph()
        service = WorkspacePipelineService(self._manager)
        use_llm = bool(arguments.get("use_llm", False))
        audit_code_flag = bool(arguments.get("audit_code", False))
        collaborate_flag = bool(arguments.get("collaborate", False))
        verify = bool(arguments.get("verify", False))
        target_node_id = str(arguments.get("target") or "").strip() or None
        include_cves = bool(arguments.get("include_cves", False))
        min_cve_severity = str(arguments.get("min_cve_severity") or "HIGH")
        assume_breach_node_id = str(arguments.get("assume_breach_node_id") or "").strip() or None
        include_crown_jewels = bool(arguments.get("include_crown_jewels", False))
        resume_run_id = str(arguments.get("resume_run_id") or "").strip() or None
        save_run = bool(arguments.get("save_run", False))
        explicit_run_id = str(arguments.get("run_id") or "").strip() or None
        include_choke_points = bool(arguments.get("include_choke_points", True))
        choke_point_top_n = self._clamped_top_n(arguments.get("choke_point_top_n"), default=5)
        sandbox_kind = arguments.get("sandbox")
        sandbox_kind_str = str(sandbox_kind) if sandbox_kind else None

        warnings: list[str] = []
        llm_client = None
        if use_llm or audit_code_flag:
            from wallfacer.cli.commands.common import _build_llm_client

            try:
                llm_client = _build_llm_client(str(ws_dir), llm_pool=ws.llm_pool)
            except ValueError as exc:
                warnings.append(
                    f"llm_client: unavailable ({self._redactor.redact_text(str(exc))})"
                )
                llm_client = None

        self._overlay_stateful_findings(ws, store)
        service.sync_and_align(ws, store)

        resume_summary: dict[str, Any] | None = None
        reusable_gate_keys: set[tuple[str, str]] = set()
        if resume_run_id is not None:
            resume = service.resume_exploration(ws, store, run_id=resume_run_id)
            exploration = resume.graph
            reusable_gate_keys = set(resume.reusable_gate_keys)
            resume_summary = resume.summary()
        else:
            exploration = service.create_exploration(ws, store)

        if use_llm:
            if llm_client is None:
                warnings.append(
                    "use_llm=true but no LLM client is available; "
                    "configuration reconnaissance was skipped."
                )
            else:
                recon_report, _ = service.recon_config(
                    ws, store, llm_client=llm_client, exploration=exploration
                )
                warnings.extend(
                    self._collect_stage_warnings("config_recon", recon_report.batch_errors)
                )
                exploration.total_assets = len(store.list_nodes(project_id=ws.project_id))
        if audit_code_flag:
            if llm_client is None:
                warnings.append(
                    "audit_code=true but no LLM client is available; code audit was skipped."
                )
            else:
                audit_report, _ = service.audit_code(
                    ws, store, llm_client=llm_client, exploration=exploration
                )
                warnings.extend(
                    self._collect_stage_warnings("code_audit", audit_report.batch_errors)
                )
                if audit_report.llm_skipped:
                    warnings.append(
                        "code_audit: LLM stage skipped "
                        f"({audit_report.skip_reason or 'unknown reason'})."
                    )
                exploration.total_assets = len(store.list_nodes(project_id=ws.project_id))

        initial_chains = service.deduce(
            ws,
            store,
            target_node_id=target_node_id,
            assume_breach_node_id=assume_breach_node_id,
            include_crown_jewels=include_crown_jewels,
            include_cves=include_cves,
            min_cve_severity=min_cve_severity,
        )

        skipped_reusable_gates: list[list[str]] = []
        if resume_run_id is not None and reusable_gate_keys:
            for chain in initial_chains:
                reused_any = False
                for gate in chain.gates:
                    if (chain.chain_id, gate.gate_id) in reusable_gate_keys:
                        gate.verdict = GateVerdict.BLOCKED
                        gate.evidences.append(
                            Evidence(
                                source="exploration_resume",
                                location=f"runs/{resume_run_id}/{EXPLORATION_FILENAME}",
                                summary=(
                                    f"Reused verified BLOCKED verdict for gate '{gate.gate_id}' "
                                    f"from unchanged exploration run '{resume_run_id}'."
                                ),
                                raw_ref=resume_run_id,
                            )
                        )
                        enforce_verdict_evidence(gate)
                        reused_any = True
                        skipped_reusable_gates.append([chain.chain_id, gate.gate_id])
                if reused_any:
                    chain.refresh_status()
                    store.save_chain(chain)

        collaboration_summary: dict[str, Any] | None = None
        if collaborate_flag or (use_llm and verify):
            report = service.collaborate(
                ws,
                store,
                target_node_id=target_node_id,
                initial_chains=initial_chains,
                sandbox_kind=sandbox_kind_str,
                llm_client=llm_client if use_llm else None,
                include_cves=False,
                min_cve_severity=min_cve_severity,
                exploration=exploration,
                reusable_gate_keys=sorted(reusable_gate_keys),
            )
            chains = list(report.chains)
            collaboration_summary = {
                "tasks_count": len(report.tasks),
                "observations_count": len(report.observations),
                "completion_reason": report.completion_reason,
                "errors": list(report.errors),
                "telemetry": {
                    "elapsed_ms": report.telemetry.elapsed_ms,
                    "total_tokens": report.telemetry.total_tokens,
                    "probes_sent": report.telemetry.probes_sent,
                    "unexecuted_probes": report.telemetry.unexecuted_probes,
                    "sandbox_backend": report.telemetry.sandbox_backend,
                },
            }
        else:
            chains = initial_chains
        service.record_chain_lineage(ws, store, exploration, chains)

        if verify and collaboration_summary is None:
            sandbox = build_workspace_sandbox(
                store,
                ws,
                sandbox_kind=sandbox_kind_str,
            )
            try:
                service.verify_chains(
                    ws,
                    store,
                    chains,
                    sandbox=sandbox,
                    skip_mitigated=False,
                    skip_sandbox_confirmed=True,
                    exploration=exploration,
                    skip_gate_keys=reusable_gate_keys,
                )
            finally:
                if isinstance(sandbox, TwinSandbox):
                    sandbox.close()

        from wallfacer.cli.mcp.converge import _record_pipeline_store

        _record_pipeline_store(self, ws_dir, store, default_graph_snapshot_path(ws_dir))

        persisted_run_id: str | None = None
        if save_run:
            persisted_run_id = explicit_run_id or resume_run_id or generate_run_id()
            service.persist_exploration(ws, exploration, run_id=persisted_run_id)

        all_nodes = store.list_nodes(project_id=ws.project_id)
        anchoring = compute_observation_anchoring_metrics(all_nodes)
        pending_obs = [
            {
                "observation_id": n.node_id,
                "title": n.name,
                "vuln_type": str(n.attributes.get("vuln_type") or ""),
                "entry_point": str(n.attributes.get("entry_point") or ""),
                "evidence_grade": str(n.attributes.get("evidence_grade") or "observed"),
            }
            for n in all_nodes
            if n.node_type == NodeType.RUNTIME_OBSERVATION
            and str(n.attributes.get("evidence_grade") or "observed") == EvidenceGrade.OBSERVED.value
        ]
        payload: dict[str, Any] = {
            "project_id": ws.project_id,
            "chain_count": len(chains),
            "chains": [self._serialize_chain_summary(c) for c in chains],
            "coverage": self._asset_coverage_summary(store, ws.project_id, exploration),
            "observations_by_grade": anchoring["observations_by_grade"],
            "white_box_anchoring_rate": anchoring["white_box_anchoring_rate"],
        }
        if pending_obs:
            payload["runtime_observations"] = pending_obs
        if assume_breach_node_id is not None:
            payload["assume_breach_node_id"] = assume_breach_node_id
        if collaboration_summary is not None:
            payload["collaboration"] = collaboration_summary
        if include_choke_points:
            choke_points = service.planner.plan_choke_points(
                chains, store=store, top_n=choke_point_top_n
            )
            payload["choke_points"] = [self._serialize_choke_point(cp) for cp in choke_points]
        if resume_summary is not None:
            resume_summary["skipped_reusable_gates"] = skipped_reusable_gates
            payload["resume"] = resume_summary
        if persisted_run_id is not None:
            payload["run_id"] = persisted_run_id
        if warnings:
            payload["warnings"] = warnings
        return payload

    def _handle_plan_choke_points(self, arguments: dict[str, Any]) -> dict[str, Any]:
        ws_dir = self._resolve_workspace_path(str(arguments.get("workspace") or ""))
        ws = self._manager.load_workspace(str(ws_dir))
        store = SecurityGraph()
        service = WorkspacePipelineService(self._manager)
        self._overlay_stateful_findings(ws, store)
        service.sync_and_align(ws, store)
        assume_breach_node_id = str(arguments.get("assume_breach_node_id") or "").strip() or None
        include_crown_jewels = bool(arguments.get("include_crown_jewels", False))
        top_n = self._clamped_top_n(arguments.get("top_n"), default=5)
        include_mitigated = bool(arguments.get("include_mitigated", False))

        exploration = service.create_exploration(ws, store)
        chains = service.deduce(
            ws,
            store,
            assume_breach_node_id=assume_breach_node_id,
            include_crown_jewels=include_crown_jewels,
            include_cves=bool(arguments.get("include_cves", False)),
            min_cve_severity=str(arguments.get("min_cve_severity") or "HIGH"),
        )
        service.record_chain_lineage(ws, store, exploration, chains)
        choke_points = service.planner.plan_choke_points(
            chains,
            store=store,
            top_n=top_n,
            include_mitigated=include_mitigated,
        )
        active_count = sum(
            1
            for c in chains
            if (
                c.status != ChainStatus.CLOSED
                if include_mitigated
                else c.status not in (ChainStatus.CLOSED, ChainStatus.MITIGATED)
            )
        )
        cp_result: dict[str, Any] = {
            "project_id": ws.project_id,
            "chain_count": len(chains),
            "active_chain_count": active_count,
            "choke_points": [self._serialize_choke_point(cp) for cp in choke_points],
            "coverage": self._asset_coverage_summary(store, ws.project_id, exploration),
        }
        if assume_breach_node_id is not None:
            cp_result["assume_breach_node_id"] = assume_breach_node_id
        return cp_result

    def _handle_get_coverage(self, arguments: dict[str, Any]) -> dict[str, Any]:
        ws_dir = self._resolve_workspace_path(str(arguments.get("workspace") or ""))
        ws = self._manager.load_workspace(str(ws_dir))
        store = SecurityGraph()
        service = WorkspacePipelineService(self._manager)
        self._overlay_stateful_findings(ws, store)
        status, _aligned = service.sync_and_align(ws, store)
        run_id = str(arguments.get("run_id") or "").strip() or None
        available_runs = self._list_exploration_runs(ws.root_dir)

        if run_id is not None:
            resume = service.resume_exploration(ws, store, run_id=run_id)
            return {
                "project_id": ws.project_id,
                "run_id": run_id,
                "coverage": self._asset_coverage_summary(store, ws.project_id, resume.graph),
                "resume": resume.summary(),
                "unaligned_node_count": len(status.unaligned_node_ids),
                "available_exploration_runs": available_runs,
            }

        assume_breach_node_id = str(arguments.get("assume_breach_node_id") or "").strip() or None
        include_crown_jewels = bool(arguments.get("include_crown_jewels", False))
        exploration = service.create_exploration(ws, store)
        chains = service.deduce(
            ws,
            store,
            assume_breach_node_id=assume_breach_node_id,
            include_crown_jewels=include_crown_jewels,
        )
        service.record_chain_lineage(ws, store, exploration, chains)
        return {
            "project_id": ws.project_id,
            "chain_count": len(chains),
            "coverage": self._asset_coverage_summary(store, ws.project_id, exploration),
            "unaligned_node_count": len(status.unaligned_node_ids),
            "available_exploration_runs": available_runs,
        }

    # ------------------------------------------------------------------
    # N2-5: layer signals / corridors / unconsumed signals / context query
    # ------------------------------------------------------------------
    def _signal_store(self, workspace_dir: Path) -> tuple[Any, SecurityGraph]:
        """Load a workspace and sync its graph for the read-only signal tools."""
        ws = self._manager.load_workspace(str(workspace_dir))
        store = SecurityGraph()
        self._overlay_stateful_findings(ws, store)
        service = WorkspacePipelineService(self._manager)
        service.sync_and_align(ws, store, persist=False)
        return ws, store

    def _handle_layer_signals(self, arguments: dict[str, Any]) -> dict[str, Any]:
        ws_dir = self._resolve_workspace_path(str(arguments.get("workspace") or ""))
        ws, store = self._signal_store(ws_dir)
        min_confidence = float(arguments.get("min_confidence", 0.75))
        caps = arguments.get("caps") or None
        signals = enumerate_risk_signals(
            store, ws.project_id, min_confidence=min_confidence
        )
        ranking = rank_signals(signals, caps=caps)
        layer_filter = str(arguments.get("layer") or "").strip().lower()
        limit = max(1, int(arguments.get("limit") or 50))
        ranked = ranking.ranked
        if layer_filter:
            ranked = [s for s in ranked if s.layer.value == layer_filter]
        return {
            "project_id": ws.project_id,
            "total_signals": len(signals),
            "ranked_count": len(ranking.ranked),
            "unconsumed_count": len(ranking.unconsumed),
            "caps": dict(ranking.caps),
            "summary": ranking.summary(),
            "signals": [s.to_dict() for s in ranked[:limit]],
        }

    def _handle_exposure_corridors(self, arguments: dict[str, Any]) -> dict[str, Any]:
        ws_dir = self._resolve_workspace_path(str(arguments.get("workspace") or ""))
        ws, store = self._signal_store(ws_dir)
        target_ids = [str(t) for t in (arguments.get("target_node_ids") or []) if str(t)]
        if not target_ids:
            target_ids = [
                n.node_id
                for n in store.list_nodes(project_id=ws.project_id)
                if n.node_type == NodeType.CROWN_JEWEL
                or resolve_anchor_role(n) is AnchorRole.TERMINAL_HIGH_VALUE
            ]
        engine = WallbreakerDeductionEngine()
        corridors = engine.deduce_exposure_corridors(
            store, ws.project_id, target_node_ids=target_ids
        )
        confluent_only = bool(arguments.get("confluent_only", False))
        if confluent_only:
            corridors = [c for c in corridors if c.is_confluent]
        limit = max(1, int(arguments.get("limit") or 100))
        return {
            "project_id": ws.project_id,
            "target_node_ids": sorted(set(target_ids)),
            "corridor_count": len(corridors),
            "confluent_count": sum(1 for c in corridors if c.is_confluent),
            "corridors": [
                {
                    "corridor_id": c.corridor_id,
                    "target_node_id": c.target_node_id,
                    "anchor_role": c.anchor_role.value,
                    "path_node_ids": list(c.path_node_ids),
                    "defect_signal_ids": list(c.defect_signal_ids),
                    "is_confluent": c.is_confluent,
                    "impact_level": c.impact_level.value,
                    "crown_jewel_ids": list(c.crown_jewel_ids),
                }
                for c in corridors[:limit]
            ],
        }

    def _handle_unconsumed_signals(self, arguments: dict[str, Any]) -> dict[str, Any]:
        ws_dir = self._resolve_workspace_path(str(arguments.get("workspace") or ""))
        ws, store = self._signal_store(ws_dir)
        caps = arguments.get("caps") or None
        summary = unconsumed_signal_summary(store, ws.project_id, caps=caps)
        summary["project_id"] = ws.project_id
        return summary

    def _handle_context_query(self, arguments: dict[str, Any]) -> dict[str, Any]:
        ws_dir = self._resolve_workspace_path(str(arguments.get("workspace") or ""))
        ws, store = self._signal_store(ws_dir)
        layer_filter = str(arguments.get("layer") or "").strip().lower()
        signals = enumerate_risk_signals(store, ws.project_id)
        ranking = rank_signals(signals)
        exploration = WorkspacePipelineService(self._manager).create_exploration(ws, store)
        by_layer_signals: dict[str, int] = {}
        for signal in signals:
            by_layer_signals[signal.layer.value] = by_layer_signals.get(signal.layer.value, 0) + 1
        layer_sources: dict[str, list[str]] = {}
        for src in ws.sources:
            layer_sources.setdefault(src.layer.value, []).append(src.source_id)
        payload: dict[str, Any] = {
            "project_id": ws.project_id,
            "layers": {
                layer: {
                    "sources": layer_sources.get(layer, []),
                    "signal_count": by_layer_signals.get(layer, 0),
                    "cap": ranking.caps.get(layer),
                }
                for layer in sorted(
                    set(layer_sources) | set(by_layer_signals) | set(ranking.caps)
                )
            },
            "unconsumed_signals": len(ranking.unconsumed),
            "coverage": self._asset_coverage_summary(store, ws.project_id, exploration),
        }
        if layer_filter:
            payload["layer_filter"] = layer_filter
            payload["layers"] = {
                k: v for k, v in payload["layers"].items() if k == layer_filter
            }
        return payload

    def _handle_verify_layered_anchor(self, arguments: dict[str, Any]) -> dict[str, Any]:
        raw_anchors = arguments.get("anchors")
        roots: tuple[Path, ...] = ()
        ws_dir_raw = str(arguments.get("workspace") or "").strip()
        if ws_dir_raw:
            ws_dir = self._resolve_workspace_path(ws_dir_raw)
            ws = self._manager.load_workspace(str(ws_dir))
            roots = resolve_workspace_code_roots(ws)
            if not roots:
                roots = (ws_dir,)
        anchors = verify_layered_anchors(list(raw_anchors or []), roots=roots)
        summary = layered_anchor_summary(anchors)
        summary["schema_version"] = LAYERED_ANCHOR_SCHEMA_VERSION
        return summary

    def handle_message(self, request: dict[str, Any]) -> dict[str, Any] | None:
        """Process one JSON-RPC 2.0 request and return a response dict (or None for notifications)."""
        # Per JSON-RPC 2.0, notifications omit the 'id' member and require no response.
        # Requests carrying '"id": null' are valid requests and MUST receive a response.
        if "id" not in request:
            return None
        req_id = request["id"]
        method = str(request.get("method") or "")
        params = request.get("params") or {}
        if not isinstance(params, dict):
            params = {}

        try:
            if method == "initialize":
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "protocolVersion": MCP_PROTOCOL_VERSION,
                        "capabilities": {"tools": {}},
                        "serverInfo": {"name": SERVER_NAME, "version": SERVER_VERSION},
                    },
                }
            if method == "ping":
                return {"jsonrpc": "2.0", "id": req_id, "result": {}}
            if method == "tools/list":
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {"tools": list(TOOL_DEFINITIONS)},
                }
            if method == "tools/call":
                tool_name = str(params.get("name") or "")
                tool_args = params.get("arguments") or {}
                if not isinstance(tool_args, dict):
                    raise ValueError("tools/call arguments must be a JSON object")
                payload = self._redact_mapping_payload(self.call_tool(tool_name, tool_args))
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "content": [
                            {
                                "type": "text",
                                "text": json.dumps(payload, ensure_ascii=False, indent=2),
                            }
                        ],
                        "structuredContent": payload,
                        "isError": False,
                    },
                }
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32601, "message": f"Method not found: {method}"},
            }
        except (PermissionError, ValueError, KeyError, FileNotFoundError, AgentGuardrailError) as exc:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "content": [{"type": "text", "text": f"Error: {self._redactor.redact_text(str(exc))}"}],
                    "isError": True,
                },
            }
        except Exception as exc:  # pragma: no cover - defensive boundary
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32603, "message": self._redactor.redact_text(str(exc))},
            }

    def serve_stdio(
        self,
        stdin: TextIO | None = None,
        stdout: TextIO | None = None,
    ) -> int:
        """Run the newline-delimited JSON-RPC 2.0 loop over stdio."""
        in_stream = stdin if stdin is not None else sys.stdin
        out_stream = stdout if stdout is not None else sys.stdout
        for raw_line in in_stream:
            line = raw_line.strip()
            if not line:
                continue
            try:
                msg = json.loads(line)
            except json.JSONDecodeError as exc:
                err = {
                    "jsonrpc": "2.0",
                    "id": None,
                    "error": {"code": -32700, "message": f"Parse error: {exc}"},
                }
                out_stream.write(json.dumps(err, ensure_ascii=False) + "\n")
                out_stream.flush()
                continue
            if not isinstance(msg, dict):
                continue
            response = self.handle_message(msg)
            if response is not None:
                out_stream.write(json.dumps(response, ensure_ascii=False) + "\n")
                out_stream.flush()
        return 0


__all__ = [
    "MCP_PROTOCOL_VERSION",
    "TOOL_DEFINITIONS",
    "WallfacerMcpServer",
]
