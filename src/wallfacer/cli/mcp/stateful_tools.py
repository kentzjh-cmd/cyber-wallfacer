"""Stateful HTTP sandbox, Tier 0/1/2 diff request, observation anchoring & closure MCP tools."""

from __future__ import annotations

from typing import Any

from wallfacer.agentcore import ToolInputError
from wallfacer.agentcore.session_tools import (
    AnchorRuntimeObservationTool,
    RecordStatefulFindingTool,
    RefuteRuntimeObservationTool,
    ReplayStatefulClosureTool,
    SandboxDiffRequestTool,
)
from wallfacer.closure import evaluate_stateful_closure
from wallfacer.deduction import resolve_workspace_code_roots
from wallfacer.deduction.context_brief import classify_auth_profile_tier
from wallfacer.graph import SecurityGraph
from wallfacer.models import RelationType
from wallfacer.service import WorkspacePipelineService

STATEFUL_TOOL_DEFINITIONS: tuple[dict[str, Any], ...] = (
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
                "path": {"type": "string", "description": "Relative request path starting with '/'"},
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
                "channel": {"type": "string", "enum": ["waf", "direct"]},
                "session_id": {"type": "string", "description": "Logical cookie-jar session ID (default: 'default')"},
                "chain_id": {"type": "string"},
                "gate_id": {"type": "string"},
            },
            "required": ["workspace", "path"],
        },
    },
    {
        "name": "wallfacer_sandbox_diff_request",
        "description": (
            "Execute the same HTTP request across multiple Tier 0/1/2 auth_profiles "
            "(anonymous, low_priv, privileged) in one call and return a compact differential "
            "summary (status_diverged, body_diverged, length_spread, first_diff_offset, "
            "diff_excerpts, and content-addressed HttpReceipt IDs) to verify authorization "
            "boundaries or confirm a remediation across roles."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "workspace": {"type": "string", "description": "Path to workspace directory"},
                "path": {"type": "string", "description": "Relative request path starting with '/'"},
                "method": {
                    "type": "string",
                    "enum": ["GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH"],
                    "description": "HTTP method (default: GET)",
                },
                "profiles": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": (
                        "Auth profiles to compare (e.g. ['anonymous', 'operator-console', 'admin-console']). "
                        "When omitted, automatically uses anonymous plus all configured workspace auth_profiles."
                    ),
                },
                "params": {"type": "object", "additionalProperties": {"type": "string"}},
                "headers": {"type": "object", "additionalProperties": {"type": "string"}},
                "body": {"type": "string"},
                "json_body": {},
                "channel": {"type": "string", "enum": ["waf", "direct"]},
                "session_id": {"type": "string"},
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
                        "Also clear recorded step history without resetting the execution budget (default: false)"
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
                "verbatim_quotes": {"type": "object", "additionalProperties": {"type": "string"}},
                "entry_point": {"type": "string"},
                "file_path": {"type": "string"},
                "start_line": {"type": "integer"},
                "evidence_refs": {"type": "array", "items": {"type": "string"}},
                "code_quotes": {"type": "object", "additionalProperties": {"type": "string"}},
                "remediation_title": {"type": "string"},
                "remediation_patch_preview": {"type": "string"},
                "verdict": {
                    "type": "string",
                    "enum": ["confirmed", "refuted"],
                    "default": "confirmed",
                    "description": (
                        "Use 'refuted' when recording a runtime refutation or correction note "
                        "so it does not pollute confirmed findings."
                    ),
                },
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
                "code_quotes": {"type": "object", "additionalProperties": {"type": "string"}},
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
                "code_quotes": {"type": "object", "additionalProperties": {"type": "string"}},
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
)


def handle_sandbox_request(server: Any, arguments: dict[str, Any]) -> dict[str, Any]:
    ws_dir = server._resolve_workspace_path(str(arguments.get("workspace") or ""))
    ws = server._manager.load_workspace(str(ws_dir))
    session = server._get_or_create_http_session(ws_dir, ws)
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
    try:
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
    except RuntimeError as exc:
        raise ToolInputError(str(exc)) from exc
    payload: dict[str, Any] = dict(record.to_dict())
    payload["project_id"] = ws.project_id
    payload["steps_used"] = session.steps_used
    payload["steps_remaining"] = max(0, session.max_steps - session.steps_used)
    return payload


def handle_sandbox_diff_request(server: Any, arguments: dict[str, Any]) -> dict[str, Any]:
    """Handle ``wallfacer_sandbox_diff_request`` — multi-role Tier 0/1/2 differential probe."""
    ws_dir = server._resolve_workspace_path(str(arguments.get("workspace") or ""))
    ws = server._manager.load_workspace(str(ws_dir))
    session = server._get_or_create_http_session(ws_dir, ws)

    raw_profiles = arguments.get("profiles")
    raw_auth_profiles = getattr(getattr(ws, "verification", None), "options", {}).get(
        "auth_profiles"
    )
    configured_profiles: list[str] = []
    profile_tiers: dict[str, str] = {"anonymous": "anonymous"}
    if isinstance(raw_auth_profiles, dict):
        for pname, pcfg in raw_auth_profiles.items():
            name = str(pname).strip()
            if not name:
                continue
            configured_profiles.append(name)
            tier, _is_oracle = classify_auth_profile_tier(
                name, pcfg if isinstance(pcfg, dict) else None
            )
            profile_tiers[name] = tier

    ver_opts = getattr(getattr(ws, "verification", None), "options", None) or {}
    if raw_profiles is None:
        if configured_profiles:
            deduped = list(dict.fromkeys(["anonymous", *configured_profiles]))
            if len(deduped) > 5:
                selected: list[str] = ["anonymous"]
                seen_tiers: set[str] = {"anonymous"}
                for p in deduped[1:]:
                    tier = profile_tiers.get(p, "low_priv")
                    if tier not in seen_tiers and len(selected) < 5:
                        selected.append(p)
                        seen_tiers.add(tier)
                for p in deduped[1:]:
                    if p not in selected and len(selected) < 5:
                        selected.append(p)
                profiles = selected
            else:
                profiles = deduped
        elif isinstance(ver_opts.get("auth"), dict) or ver_opts.get("auth_headers_env"):
            profiles = ["anonymous", "default"]
            profile_tiers.setdefault("default", "low_priv")
        else:
            profiles = ["anonymous"]
    else:
        if not isinstance(raw_profiles, list):
            raise ValueError("'profiles' must be an array of auth profile names.")
        profiles = list(dict.fromkeys(str(p).strip() for p in raw_profiles if str(p).strip()))
        for p in profiles:
            if p not in profile_tiers:
                tier, _is_oracle = classify_auth_profile_tier(p)
                profile_tiers[p] = tier

    tool_args = {k: v for k, v in arguments.items() if k != "workspace"}
    tool_args["profiles"] = profiles
    tool = SandboxDiffRequestTool(session)
    out = tool.execute(tool_args)
    out["project_id"] = ws.project_id
    out["profile_tiers"] = {p: profile_tiers.get(p, "low_priv") for p in profiles}
    per_profile = out.get("per_profile") or {}
    if isinstance(per_profile, dict):
        out["receipt_ids"] = [
            str(entry["receipt_id"])
            for entry in per_profile.values()
            if isinstance(entry, dict) and entry.get("receipt_id")
        ]
    return out


def handle_sandbox_session_reset(server: Any, arguments: dict[str, Any]) -> dict[str, Any]:
    ws_dir = server._resolve_workspace_path(str(arguments.get("workspace") or ""))
    ws = server._manager.load_workspace(str(ws_dir))
    cache_key = str(ws_dir.resolve())
    session = server._http_sessions.get(cache_key)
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
    result: dict[str, Any] = dict(
        session.reset(session_id=session_id, clear_history=clear_history)
    )
    result["project_id"] = ws.project_id
    return result


def handle_record_stateful_finding(server: Any, arguments: dict[str, Any]) -> dict[str, Any]:
    ws_dir = server._resolve_workspace_path(str(arguments.get("workspace") or ""))
    ws = server._manager.load_workspace(str(ws_dir))
    session = server._get_or_create_http_session(ws_dir, ws)
    store = SecurityGraph()
    server._overlay_stateful_findings(ws, store)
    if arguments.get("evidence_refs"):
        WorkspacePipelineService(server._manager).sync_and_align(ws, store)
    before_node_ids = {n.node_id for n in store.list_nodes(project_id=ws.project_id)}
    before_edge_keys = {
        (
            e.source_id,
            e.relation.value if hasattr(e.relation, "value") else str(e.relation),
            e.target_id,
        )
        for e in store.list_edges(project_id=ws.project_id)
    }
    tool = RecordStatefulFindingTool(
        session,
        store=store,
        project_id=ws.project_id,
        redactor=server._redactor,
        code_roots=resolve_workspace_code_roots(ws),
    )
    out = tool.execute(arguments)
    out["project_id"] = ws.project_id
    node_id = str(out.get("node_id") or "")
    node = store.get_node(node_id, project_id=ws.project_id) if node_id else None
    if node is None:
        out["persisted"] = False
        return out
    nodes_by_id: dict[str, Any] = {node.node_id: node}
    for n in store.list_nodes(project_id=ws.project_id):
        if n.node_id not in before_node_ids:
            nodes_by_id[n.node_id] = n
    edges_to_save = [
        e
        for e in store.list_edges(project_id=ws.project_id)
        if (
            e.source_id,
            e.relation.value if hasattr(e.relation, "value") else str(e.relation),
            e.target_id,
        )
        not in before_edge_keys
        or (e.target_id == node_id and e.relation == RelationType.CALLS)
    ]
    path = server._persist_stateful_state(ws, list(nodes_by_id.values()), edges_to_save)
    out["persisted"] = True
    out["findings_path"] = str(path)
    return out


def handle_anchor_runtime_observation(server: Any, arguments: dict[str, Any]) -> dict[str, Any]:
    ws_dir = server._resolve_workspace_path(str(arguments.get("workspace") or ""))
    ws = server._manager.load_workspace(str(ws_dir))
    store = SecurityGraph()
    server._overlay_stateful_findings(ws, store)
    WorkspacePipelineService(server._manager).sync_and_align(ws, store)
    before_node_ids = {n.node_id for n in store.list_nodes(project_id=ws.project_id)}
    before_edge_keys = {
        (
            e.source_id,
            e.relation.value if hasattr(e.relation, "value") else str(e.relation),
            e.target_id,
        )
        for e in store.list_edges(project_id=ws.project_id)
    }
    tool = AnchorRuntimeObservationTool(
        store=store,
        project_id=ws.project_id,
        redactor=server._redactor,
        code_roots=resolve_workspace_code_roots(ws),
    )
    out = tool.execute(arguments)
    out["project_id"] = ws.project_id
    obs_id = str(out.get("observation_id") or "")
    sink_id = str(out.get("sink_node_id") or "")
    nodes_by_id: dict[str, Any] = {}
    for nid in (obs_id, sink_id):
        if nid and (n := store.get_node(nid, project_id=ws.project_id)) is not None:
            nodes_by_id[nid] = n
    for n in store.list_nodes(project_id=ws.project_id):
        if n.node_id not in before_node_ids:
            nodes_by_id[n.node_id] = n
    edges_to_save = [
        e
        for e in store.list_edges(project_id=ws.project_id)
        if (
            e.source_id,
            e.relation.value if hasattr(e.relation, "value") else str(e.relation),
            e.target_id,
        )
        not in before_edge_keys
        or (e.target_id == sink_id and e.relation in (RelationType.OBSERVED_AS, RelationType.CALLS))
    ]
    path = server._persist_stateful_state(ws, list(nodes_by_id.values()), edges_to_save)
    out["persisted"] = True
    out["findings_path"] = str(path)
    return out


def handle_refute_runtime_observation(server: Any, arguments: dict[str, Any]) -> dict[str, Any]:
    ws_dir = server._resolve_workspace_path(str(arguments.get("workspace") or ""))
    ws = server._manager.load_workspace(str(ws_dir))
    store = SecurityGraph()
    server._overlay_stateful_findings(ws, store)
    cache_key = str(ws_dir.resolve())
    session = server._http_sessions.get(cache_key)
    if session is None and arguments.get("receipt_ids"):
        try:
            session = server._get_or_create_http_session(ws_dir, ws)
        except (OSError, ValueError):
            session = None
    tool = RefuteRuntimeObservationTool(
        session,
        store=store,
        project_id=ws.project_id,
        redactor=server._redactor,
        code_roots=resolve_workspace_code_roots(ws),
    )
    out = tool.execute(arguments)
    out["project_id"] = ws.project_id
    obs_id = str(out.get("observation_id") or "")
    node = store.get_node(obs_id, project_id=ws.project_id) if obs_id else None
    if node is not None:
        path = server._persist_stateful_state(ws, [node])
        out["persisted"] = True
        out["findings_path"] = str(path)
    else:
        out["persisted"] = False
    return out


def handle_replay_stateful_closure(server: Any, arguments: dict[str, Any]) -> dict[str, Any]:
    from wallfacer.cli.mcp.converge import _load_workspace_graph_with_chains

    ws_dir = server._resolve_workspace_path(str(arguments.get("workspace") or ""))
    ws, store, _snap_path = _load_workspace_graph_with_chains(server, arguments)
    session = server._get_or_create_http_session(ws_dir, ws)
    server._overlay_stateful_findings(ws, store)
    tool = ReplayStatefulClosureTool(session, store=store, project_id=ws.project_id)
    out = tool.execute(arguments)
    out["project_id"] = ws.project_id
    chain_id = str(arguments.get("chain_id") or "").strip()
    target_id = str(out.get("resolved_finding_id") or out.get("finding_id") or "")
    if chain_id:
        chains = store.list_chains(project_id=ws.project_id)
        target_chain = next((c for c in chains if c.chain_id == chain_id), None)
        if target_chain is None:
            raise KeyError(f"Chain '{chain_id}' not found in workspace '{ws.project_id}'.")
        attack_blocked = bool(out.get("attack_blocked"))
        attack_rcpts = list(out.get("attack_receipt_ids") or [])
        raw_orig = arguments.get("attack_receipt_ids") or ()
        replayed_orig = [
            str(r).removeprefix("receipt:").strip()
            for r in raw_orig
            if str(r).strip()
        ]
        blocked_ids = (
            list(dict.fromkeys([*replayed_orig, *attack_rcpts])) if attack_blocked else ()
        )
        blocked_nodes = (
            [target_id] if (attack_blocked and out.get("closure_eligible") and target_id) else ()
        )
        out["stateful_closure"] = evaluate_stateful_closure(
            target_chain,
            closed_attack=attack_blocked,
            control_passed=bool(out.get("control_passed")),
            blocked_receipt_ids=blocked_ids,
            blocked_node_ids=blocked_nodes,
            attack_receipt_ids=attack_rcpts,
        )
    if out.get("closure_eligible"):
        node = store.get_node(target_id, project_id=ws.project_id) if target_id else None
        if node is not None:
            server._persist_stateful_state(ws, [node])
    return out


__all__ = [
    "STATEFUL_TOOL_DEFINITIONS",
    "handle_anchor_runtime_observation",
    "handle_record_stateful_finding",
    "handle_refute_runtime_observation",
    "handle_replay_stateful_closure",
    "handle_sandbox_diff_request",
    "handle_sandbox_request",
    "handle_sandbox_session_reset",
]
