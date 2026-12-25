"""Workspace onboarding, readiness, gaps, and coverage MCP tool definitions and handlers."""

from __future__ import annotations

from typing import Any

from wallfacer.graph import SecurityGraph
from wallfacer.service import (
    WorkspacePipelineService,
    analyze_workspace_gaps,
    check_workspace_readiness,
    configure_workspace_source,
    init_guided_workspace,
)
from wallfacer.workspace import discover_workspace, validate_workspace_manifest

WORKSPACE_TOOL_DEFINITIONS: tuple[dict[str, Any], ...] = (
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
                        "workspace root; for mode='online_readonly' it is a URL/ARN and is used as-is."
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
)


def handle_workspace_status(server: Any, arguments: dict[str, Any]) -> dict[str, Any]:
    ws_dir = server._resolve_workspace_path(str(arguments.get("workspace") or ""))
    validation = validate_workspace_manifest(ws_dir)
    ws = server._manager.load_workspace(str(ws_dir))
    statuses = server._manager.check_sources(ws, persist=False)
    return {
        "project_id": ws.project_id,
        "name": ws.name,
        "root_dir": ws.root_dir,
        "disabled_layers": [layer.value for layer in ws.disabled_layers],
        "required_env_keys": server._manager.collect_required_env_keys(ws),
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


def handle_init_workspace(server: Any, arguments: dict[str, Any]) -> dict[str, Any]:
    target_dir = server._resolve_workspace_path(str(arguments.get("directory") or ""))
    raw_repos = arguments.get("repo_paths")
    raw_disabled = arguments.get("disabled_layers")
    raw_auth_hdrs = arguments.get("auth_headers_env")
    raw_auth_profiles = arguments.get("auth_profiles")
    return init_guided_workspace(
        server._manager,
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


def handle_configure_source(server: Any, arguments: dict[str, Any]) -> dict[str, Any]:
    ws_dir = server._resolve_workspace_path(str(arguments.get("workspace") or ""))
    raw_keys = arguments.get("secret_env_keys")
    raw_opts = arguments.get("options")
    pull_requested = bool(arguments.get("pull", False))
    pull_fn = None
    if pull_requested:
        from wallfacer.cli.commands.source import _pull_live_source

        pull_fn = _pull_live_source
    return configure_workspace_source(
        server._manager,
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


def handle_check_readiness(server: Any, arguments: dict[str, Any]) -> dict[str, Any]:
    ws_dir = server._resolve_workspace_path(str(arguments.get("workspace") or ""))
    return check_workspace_readiness(
        server._manager,
        ws_dir,
        store_mode=str(arguments.get("store") or "memory"),
        check_sources=bool(arguments.get("check_sources", True)),
        test_auth_profiles=bool(arguments.get("test_auth_profiles", False)),
        redactor=server._redactor,
    )


def handle_discover_workspace(server: Any, arguments: dict[str, Any]) -> dict[str, Any]:
    target_dir = server._resolve_workspace_path(str(arguments.get("directory") or ""))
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


def handle_list_gaps(server: Any, arguments: dict[str, Any]) -> dict[str, Any]:
    ws_dir = server._resolve_workspace_path(str(arguments.get("workspace") or ""))
    ws = server._manager.load_workspace(str(ws_dir))
    store = SecurityGraph()
    server._overlay_stateful_findings(ws, store)
    chains = None
    if bool(arguments.get("sync", True)):
        service = WorkspacePipelineService(server._manager)
        service.sync_and_align(ws, store)
        chains = service.deduce(ws, store)
    return analyze_workspace_gaps(server._manager, store, ws, chains=chains)


def handle_get_coverage(server: Any, arguments: dict[str, Any]) -> dict[str, Any]:
    ws_dir = server._resolve_workspace_path(str(arguments.get("workspace") or ""))
    ws = server._manager.load_workspace(str(ws_dir))
    store = SecurityGraph()
    service = WorkspacePipelineService(server._manager)
    server._overlay_stateful_findings(ws, store)
    status, _aligned = service.sync_and_align(ws, store)
    run_id = str(arguments.get("run_id") or "").strip() or None
    available_runs = server._list_exploration_runs(ws.root_dir)

    if run_id is not None:
        resume = service.resume_exploration(ws, store, run_id=run_id)
        return {
            "project_id": ws.project_id,
            "run_id": run_id,
            "coverage": server._asset_coverage_summary(store, ws.project_id, resume.graph),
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
        "coverage": server._asset_coverage_summary(store, ws.project_id, exploration),
        "unaligned_node_count": len(status.unaligned_node_ids),
        "available_exploration_runs": available_runs,
    }


__all__ = [
    "WORKSPACE_TOOL_DEFINITIONS",
    "handle_check_readiness",
    "handle_configure_source",
    "handle_discover_workspace",
    "handle_get_coverage",
    "handle_init_workspace",
    "handle_list_gaps",
    "handle_workspace_status",
]
