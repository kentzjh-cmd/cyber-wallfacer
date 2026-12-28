"""Stateful HTTP sandbox, Tier 0/1/2 diff request, observation anchoring & closure MCP tools."""

from __future__ import annotations

from typing import Any

from wallfacer.closure import evaluate_stateful_closure
from wallfacer.deduction import resolve_workspace_code_roots
from wallfacer.deduction.context_brief import classify_auth_profile_tier
from wallfacer.graph import SecurityGraph
from wallfacer.models import RelationType
from wallfacer.service import WorkspacePipelineService
from wallfacer.service.actions.session_actions import (
    action_anchor_runtime_observation,
    action_record_stateful_finding,
    action_refute_runtime_observation,
    action_replay_stateful_closure,
    action_sandbox_diff_request,
    action_sandbox_request,
    action_sandbox_session_reset,
)


def handle_sandbox_request(server: Any, arguments: dict[str, Any]) -> dict[str, Any]:
    ws_dir = server._resolve_workspace_path(str(arguments.get("workspace") or ""))
    ws = server._manager.load_workspace(str(ws_dir))
    session = server._get_or_create_http_session(ws_dir, ws)
    res = action_sandbox_request(session, arguments)
    payload = dict(res.data)
    payload["project_id"] = ws.project_id
    return payload


def handle_sandbox_diff_request(server: Any, arguments: dict[str, Any]) -> dict[str, Any]:
    """Handle ``wallfacer_sandbox_diff_request`` — multi-role Tier 0/1/2 differential probe."""
    ws_dir = server._resolve_workspace_path(str(arguments.get("workspace") or ""))
    ws = server._manager.load_workspace(str(ws_dir))
    session = server._get_or_create_http_session(ws_dir, ws)

    raw_profiles = arguments.get("profiles")
    raw_auth_profiles = getattr(getattr(ws, "verification", None), "options", {}).get("auth_profiles")
    configured_profiles: list[str] = []
    profile_tiers: dict[str, str] = {"anonymous": "anonymous"}
    if isinstance(raw_auth_profiles, dict):
        for pname, pcfg in raw_auth_profiles.items():
            name = str(pname).strip()
            if not name:
                continue
            configured_profiles.append(name)
            tier, _ = classify_auth_profile_tier(name, pcfg if isinstance(pcfg, dict) else None)
            profile_tiers[name] = tier

    if raw_profiles is None:
        profiles = ["anonymous", *configured_profiles]
    else:
        if not isinstance(raw_profiles, list):
            raise ValueError("'profiles' must be an array of auth profile names.")
        profiles = [str(p).strip() for p in raw_profiles if str(p).strip()]
        for p in profiles:
            if p not in profile_tiers:
                tier, _ = classify_auth_profile_tier(p)
                profile_tiers[p] = tier

    tool_args = {k: v for k, v in arguments.items() if k != "workspace"}
    tool_args["profiles"] = profiles
    out = dict(action_sandbox_diff_request(session, tool_args).data)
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
    session = server._http_sessions.get(str(ws_dir.resolve()))
    result = dict(action_sandbox_session_reset(session, arguments).data)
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
    out = dict(
        action_record_stateful_finding(
            session,
            arguments,
            store=store,
            project_id=ws.project_id,
            redactor=server._redactor,
            code_roots=resolve_workspace_code_roots(ws),
        ).data
    )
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
    path = server._persist_stateful_state(ws, [node], edges_to_save)
    out["persisted"] = True
    out["findings_path"] = str(path)
    return out


def handle_anchor_runtime_observation(server: Any, arguments: dict[str, Any]) -> dict[str, Any]:
    ws_dir = server._resolve_workspace_path(str(arguments.get("workspace") or ""))
    ws = server._manager.load_workspace(str(ws_dir))
    store = SecurityGraph()
    server._overlay_stateful_findings(ws, store)
    WorkspacePipelineService(server._manager).sync_and_align(ws, store)
    out = dict(
        action_anchor_runtime_observation(
            arguments,
            store=store,
            project_id=ws.project_id,
            redactor=server._redactor,
            code_roots=resolve_workspace_code_roots(ws),
        ).data
    )
    out["project_id"] = ws.project_id
    obs_id = str(out.get("observation_id") or "")
    sink_id = str(out.get("sink_node_id") or "")
    nodes_to_save = [
        n for nid in (obs_id, sink_id) if nid and (n := store.get_node(nid, project_id=ws.project_id)) is not None
    ]
    edges_to_save = [
        e
        for e in store.list_edges(project_id=ws.project_id)
        if e.target_id == sink_id and e.relation in (RelationType.OBSERVED_AS, RelationType.CALLS)
    ]
    path = server._persist_stateful_state(ws, nodes_to_save, edges_to_save)
    out["persisted"] = True
    out["findings_path"] = str(path)
    return out


def handle_refute_runtime_observation(server: Any, arguments: dict[str, Any]) -> dict[str, Any]:
    ws_dir = server._resolve_workspace_path(str(arguments.get("workspace") or ""))
    ws = server._manager.load_workspace(str(ws_dir))
    store = SecurityGraph()
    server._overlay_stateful_findings(ws, store)
    session = server._http_sessions.get(str(ws_dir.resolve()))
    out = dict(
        action_refute_runtime_observation(
            session,
            arguments,
            store=store,
            project_id=ws.project_id,
            redactor=server._redactor,
            code_roots=resolve_workspace_code_roots(ws),
        ).data
    )
    out["project_id"] = ws.project_id
    obs_id = str(out.get("observation_id") or "")
    node = store.get_node(obs_id, project_id=ws.project_id) if obs_id else None
    if node is not None:
        out["persisted"] = True
        out["findings_path"] = str(server._persist_stateful_state(ws, [node]))
    else:
        out["persisted"] = False
    return out


def handle_replay_stateful_closure(server: Any, arguments: dict[str, Any]) -> dict[str, Any]:
    ws_dir = server._resolve_workspace_path(str(arguments.get("workspace") or ""))
    ws = server._manager.load_workspace(str(ws_dir))
    session = server._get_or_create_http_session(ws_dir, ws)
    store = SecurityGraph()
    server._overlay_stateful_findings(ws, store)
    out = dict(
        action_replay_stateful_closure(session, arguments, store=store, project_id=ws.project_id).data
    )
    out["project_id"] = ws.project_id
    chain_id = str(arguments.get("chain_id") or "").strip()
    if chain_id:
        target_chain = next((c for c in store.list_chains(project_id=ws.project_id) if c.chain_id == chain_id), None)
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
            server._persist_stateful_state(ws, [node])
    return out


__all__ = [
    "handle_anchor_runtime_observation",
    "handle_record_stateful_finding",
    "handle_refute_runtime_observation",
    "handle_replay_stateful_closure",
    "handle_sandbox_diff_request",
    "handle_sandbox_request",
    "handle_sandbox_session_reset",
]
