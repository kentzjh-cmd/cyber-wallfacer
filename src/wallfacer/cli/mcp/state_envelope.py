"""Server-driven ``_state`` guidance envelope for the 10 canonical MCP tools."""

from __future__ import annotations

from collections.abc import Mapping
from pathlib import Path
from typing import Any

from wallfacer.graph import default_graph_snapshot_path, load_graph_snapshot
from wallfacer.models import ChainStatus, ReviewStatus

_STATE_KEYS = (
    "pending_review_count",
    "top_frontier_chain",
    "epistemic_status",
    "missing_for_closure",
    "next_tool",
)


def _snapshot_hints(server: Any, arguments: Mapping[str, Any]) -> tuple[int, str | None]:
    """Read lightweight review-queue count and top active chain from local snapshot only."""
    raw_ws = str(arguments.get("workspace") or arguments.get("directory") or "").strip()
    if not raw_ws:
        return 0, None
    try:
        ws_dir = server._resolve_workspace_path(raw_ws)
    except (PermissionError, ValueError, OSError):
        return 0, None
    snap_path = default_graph_snapshot_path(ws_dir)
    if not Path(snap_path).is_file():
        return 0, None
    try:
        store = load_graph_snapshot(snap_path)
    except (OSError, ValueError, KeyError):
        return 0, None
    pending = sum(1 for n in store.list_nodes() if n.review_status == ReviewStatus.UNREVIEWED)
    pending += sum(1 for e in store.list_edges() if e.review_status == ReviewStatus.UNREVIEWED)
    top_chain: str | None = None
    for chain in store.list_chains():
        if chain.status not in (ChainStatus.CLOSED, ChainStatus.MITIGATED):
            top_chain = chain.chain_id
            break
    return pending, top_chain


def _extract_pending_review(result: Mapping[str, Any], fallback: int) -> int:
    for key in ("pending_count", "total_unreviewed"):
        val = result.get(key)
        if isinstance(val, int) and not isinstance(val, bool):
            return max(0, val)
    for list_key in ("items", "unreviewed_items"):
        items = result.get(list_key)
        if isinstance(items, list):
            return len(items)
    return fallback


def _extract_top_chain(result: Mapping[str, Any], arguments: Mapping[str, Any], fallback: str | None) -> str | None:
    frontier = result.get("frontier")
    if isinstance(frontier, list) and frontier and isinstance(frontier[0], dict):
        cid = str(frontier[0].get("chain_id") or "").strip()
        if cid:
            return cid
    chain_obj = result.get("chain")
    if isinstance(chain_obj, dict):
        cid = str(chain_obj.get("chain_id") or "").strip()
        if cid:
            return cid
    chains = result.get("chains")
    if isinstance(chains, list) and chains and isinstance(chains[0], dict):
        cid = str(chains[0].get("chain_id") or "").strip()
        if cid:
            return cid
    arg_cid = str(arguments.get("chain_id") or result.get("chain_id") or "").strip()
    return arg_cid or fallback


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
        return "effective" if result.get("verified_count", 0) or result.get("valid", True) else "configured"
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
        if not missing:
            missing = ["verified_poc_receipt", "benign_control_pass"]
        return missing
    if epistemic == "verified":
        return ["benign_control_pass"]
    return ["verified_poc_receipt", "benign_control_pass"]


def _derive_next_tool(
    tool_name: str,
    arguments: Mapping[str, Any],
    result: Mapping[str, Any],
    pending: int,
    top_chain: str | None,
) -> str:
    action = str(arguments.get("action") or arguments.get("view") or "").strip()
    if tool_name == "wallfacer_workspace":
        return "wallfacer_orient"
    if tool_name == "wallfacer_orient":
        return "wallfacer_verify_anchor" if pending > 0 else "wallfacer_graph_query"
    if tool_name == "wallfacer_graph_query":
        if pending > 0:
            return "wallfacer_verify_anchor"
        return "wallfacer_sandbox_http" if top_chain else "wallfacer_run_pipeline"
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
        return "wallfacer_sandbox_probe"
    if tool_name == "wallfacer_closure":
        if result.get("closed") is True or result.get("closure_eligible") is True:
            return "wallfacer_orient"
        return "wallfacer_closure"
    return "wallfacer_orient"


def attach_state_envelope(
    server: Any,
    tool_name: str,
    arguments: Mapping[str, Any],
    result: dict[str, Any],
) -> dict[str, Any]:
    """Return ``result`` with a compact server-driven ``_state`` guidance envelope."""
    fallback_pending, fallback_chain = _snapshot_hints(server, arguments)
    pending = _extract_pending_review(result, fallback_pending)
    top_chain = _extract_top_chain(result, arguments, fallback_chain)
    epistemic = _derive_epistemic_status(tool_name, result)
    missing = _derive_missing_for_closure(tool_name, result, epistemic)
    next_tool = _derive_next_tool(tool_name, arguments, result, pending, top_chain)
    enriched = dict(result)
    enriched["_state"] = {
        "pending_review_count": pending,
        "top_frontier_chain": top_chain,
        "epistemic_status": epistemic,
        "missing_for_closure": missing,
        "next_tool": next_tool,
    }
    return enriched


__all__ = ["_STATE_KEYS", "attach_state_envelope"]
