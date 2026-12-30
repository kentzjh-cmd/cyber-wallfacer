"""Server-driven ``_state`` guidance envelope for the 10 canonical MCP tools."""

from __future__ import annotations

from collections.abc import Mapping
from pathlib import Path
from typing import Any

from wallfacer.graph import default_graph_snapshot_path, load_graph_snapshot
from wallfacer.models import ChainStatus, ReviewStatus

_STATE_KEYS = ("pending_review_count", "top_frontier_chain", "epistemic_status", "missing_for_closure", "next_tool")


def _hints_from_store(store: Any, project_id: str = "") -> tuple[int, str | None]:
    keys = (project_id,) if project_id else tuple(
        sorted(set(getattr(store, "_nodes_by_project", ())) | set(getattr(store, "_edge_map_by_project", ())) | set(getattr(store, "_chains_by_project", ())))
    ) or ("default",)
    pending = sum(
        1 for pid in keys
        for item in (*store.list_nodes(project_id=pid), *store.list_edges(project_id=pid))
        if item.review_status == ReviewStatus.UNREVIEWED
    )
    top_chain = next(
        (c.chain_id for pid in keys for c in store.list_chains(project_id=pid) if c.status not in (ChainStatus.CLOSED, ChainStatus.MITIGATED)),
        None,
    )
    return pending, top_chain


def _snapshot_hints(server: Any, arguments: Mapping[str, Any], project_id: str = "") -> tuple[int, str | None]:
    """Read lightweight review count and top active chain from in-memory store or snapshot."""
    raw_ws = str(arguments.get("workspace") or arguments.get("directory") or "").strip()
    if not raw_ws:
        return 0, None
    try:
        ws_dir = server._resolve_workspace_path(raw_ws)
    except (PermissionError, ValueError, OSError):
        return 0, None
    cached_entry = (getattr(server, "_pipeline_stores", None) or {}).get(str(Path(ws_dir).resolve()))
    if isinstance(cached_entry, tuple) and cached_entry and cached_entry[0] is not None:
        return _hints_from_store(cached_entry[0], project_id)
    snap_path = default_graph_snapshot_path(ws_dir)
    if not Path(snap_path).is_file():
        return 0, None
    try:
        return _hints_from_store(load_graph_snapshot(snap_path), project_id)
    except (OSError, ValueError, KeyError):
        return 0, None


def _extract_pending_review(result: Mapping[str, Any]) -> int | None:
    for key in ("pending_count", "total_unreviewed"):
        val = result.get(key)
        if isinstance(val, int) and not isinstance(val, bool):
            return max(0, val)
    for list_key in ("items", "unreviewed_items"):
        items = result.get(list_key)
        if isinstance(items, list):
            return len(items)
    return None


def _extract_top_chain(result: Mapping[str, Any], arguments: Mapping[str, Any]) -> str | None:
    for list_key in ("frontier", "chains"):
        entries = result.get(list_key)
        if isinstance(entries, list) and entries and isinstance(entries[0], dict):
            cid = str(entries[0].get("chain_id") or "").strip()
            if cid:
                return cid
    chain_obj = result.get("chain")
    if isinstance(chain_obj, dict):
        cid = str(chain_obj.get("chain_id") or "").strip()
        if cid:
            return cid
    arg_cid = str(arguments.get("chain_id") or result.get("chain_id") or "").strip()
    return arg_cid or None


def _derive_epistemic_status(tool_name: str, result: Mapping[str, Any]) -> str:
    if result.get("closed") is True or result.get("closure_eligible") is True:
        return "verified"
    if tool_name == "wallfacer_sandbox_probe" and (
        result.get("persisted_chains") or result.get("verified_gates") or result.get("verified_count")
    ):
        return "verified"
    if tool_name == "wallfacer_graph_write":
        if result.get("evidence_grade") == "code_anchored":
            return "verified"
        if result.get("status") in ("admitted", "refuted") or result.get("refuted") or result.get("anchored"):
            return "effective"
        return "configured"
    if tool_name == "wallfacer_verify_anchor":
        raw_vc = result.get("verified_count")
        vc = raw_vc if isinstance(raw_vc, int) and not isinstance(raw_vc, bool) else 0
        return "effective" if vc > 0 or result.get("valid") is True else "configured"
    if tool_name in ("wallfacer_sandbox_http", "wallfacer_closure"):
        return "effective"
    return "configured"


def _derive_missing_for_closure(tool_name: str, result: Mapping[str, Any], epistemic: str) -> list[str]:
    if result.get("closed") is True or result.get("closure_eligible") is True:
        return []
    if tool_name == "wallfacer_closure":
        missing: list[str] = []
        if result.get("attack_blocked") is False:
            missing.append("attack_blocked")
        if result.get("control_passed") is False:
            missing.append("benign_control_pass")
        return missing or ["verified_poc_receipt", "benign_control_pass"]
    return ["benign_control_pass"] if epistemic == "verified" else ["verified_poc_receipt", "benign_control_pass"]


def _derive_next_tool(
    tool_name: str, arguments: Mapping[str, Any], result: Mapping[str, Any], pending: int, top_chain: str | None
) -> str:
    action = str(arguments.get("action") or arguments.get("view") or "").strip()
    if tool_name == "wallfacer_workspace":
        return "wallfacer_orient"
    if tool_name == "wallfacer_orient":
        return "wallfacer_verify_anchor" if pending > 0 else "wallfacer_graph_query"
    if tool_name == "wallfacer_graph_query":
        return "wallfacer_verify_anchor" if pending > 0 else ("wallfacer_sandbox_http" if top_chain else "wallfacer_run_pipeline")
    if tool_name == "wallfacer_verify_anchor":
        return "wallfacer_graph_write"
    if tool_name == "wallfacer_graph_write":
        if action in ("refute_item", "refute_observation"):
            return "wallfacer_orient"
        if result.get("evidence_grade") == "code_anchored" or action == "anchor_observation":
            return "wallfacer_closure"
        return "wallfacer_sandbox_http"
    if tool_name == "wallfacer_run_pipeline":
        return "wallfacer_plan_choke_points" if result.get("chain_count") else "wallfacer_orient"
    if tool_name == "wallfacer_plan_choke_points":
        return "wallfacer_sandbox_probe" if result.get("active_chain_count") else "wallfacer_orient"
    if tool_name == "wallfacer_sandbox_http":
        return "wallfacer_sandbox_http" if action == "reset" else "wallfacer_graph_write"
    if tool_name == "wallfacer_sandbox_probe":
        if result.get("persisted_chains") or result.get("verified_gates") or result.get("verified_count"):
            return "wallfacer_closure"
        raw_pending = result.get("pending_count")
        in_flight = isinstance(raw_pending, int) and not isinstance(raw_pending, bool) and raw_pending > 0
        if action == "submit" or (action == "poll" and in_flight):
            return "wallfacer_sandbox_probe"
        return "wallfacer_sandbox_http" if top_chain else "wallfacer_orient"
    if tool_name == "wallfacer_closure":
        if result.get("closed") is True or result.get("closure_eligible") is True:
            return "wallfacer_orient"
        if result.get("attack_blocked") is False or result.get("control_passed") is False:
            return "wallfacer_sandbox_http"
        return "wallfacer_closure" if action == "brief" else "wallfacer_sandbox_http"
    return "wallfacer_orient"


def attach_state_envelope(
    server: Any, tool_name: str, arguments: Mapping[str, Any], result: dict[str, Any]
) -> dict[str, Any]:
    """Return ``result`` with a compact server-driven ``_state`` guidance envelope."""
    pending = _extract_pending_review(result)
    top_chain = _extract_top_chain(result, arguments)
    if pending is None or top_chain is None:
        fallback_pending, fallback_chain = _snapshot_hints(server, arguments, str(result.get("project_id") or "").strip())
        if pending is None:
            pending = fallback_pending
        if top_chain is None:
            top_chain = fallback_chain
    epistemic = _derive_epistemic_status(tool_name, result)
    enriched = dict(result)
    state: dict[str, Any] = {
        "pending_review_count": pending,
        "top_frontier_chain": top_chain,
        "epistemic_status": epistemic,
        "missing_for_closure": _derive_missing_for_closure(tool_name, result, epistemic),
        "next_tool": _derive_next_tool(tool_name, arguments, result, pending, top_chain),
    }
    raw_delta = result.get("delta_summary") or result.get("risk_delta")
    if isinstance(raw_delta, Mapping):
        state["delta_summary"] = {
            k: raw_delta[k]
            for k in (
                "base_run_id",
                "new_chains",
                "revived_chains",
                "new_findings",
                "tier_upgraded_findings",
                "newly_reachable_cves",
                "resolved_items",
                "is_empty",
            )
            if k in raw_delta
        }
    enriched["_state"] = state
    return enriched


__all__ = ["_STATE_KEYS", "attach_state_envelope"]
