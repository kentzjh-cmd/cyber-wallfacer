"""Thin MCP converge workflow adapters delegating to ``wallfacer.service.actions``."""

from __future__ import annotations

from typing import Any

from wallfacer.service.actions.probe_and_verify_actions import (
    CacheSignature as _CacheSignature,
)
from wallfacer.service.actions.probe_and_verify_actions import (
    action_cancel_chain_probes,
    action_poll_sandbox_probes,
    action_submit_sandbox_probe,
    get_fresh_pipeline_store,
    get_or_create_dispatcher,
    invalidate_pipeline_store,
    load_workspace_graph_with_chains,
    record_pipeline_store,
    workspace_cache_signature,
)

CONVERGE_EXISTING_TOOLS: tuple[str, ...] = (
    "wallfacer_run_pipeline",
    "wallfacer_plan_choke_points",
    "wallfacer_verify_gate",
    "wallfacer_get_remediation_brief",
    "wallfacer_close_chain",
    "wallfacer_verify_cve_runtime",
)

_invalidate_pipeline_store = invalidate_pipeline_store
_record_pipeline_store = record_pipeline_store
_workspace_cache_signature = workspace_cache_signature


def handle_submit_sandbox_probe(server: Any, arguments: dict[str, Any]) -> dict[str, Any]:
    """Handle ``wallfacer_submit_sandbox_probe`` over persistent SecurityGraph."""
    ws, store, snap_path = load_workspace_graph_with_chains(server, arguments)
    dispatcher = get_or_create_dispatcher(server, ws, store, snap_path)
    return dict(action_submit_sandbox_probe(store, ws.project_id, dispatcher, arguments).data)


def handle_poll_sandbox_probes(server: Any, arguments: dict[str, Any]) -> dict[str, Any]:
    """Handle ``wallfacer_poll_sandbox_probes`` and optionally persist observations."""
    ws, store, snap_path = load_workspace_graph_with_chains(server, arguments)
    dispatcher = get_or_create_dispatcher(server, ws, store, snap_path)
    poll_args = dict(arguments)
    poll_args.setdefault("persist_to_graph", True)
    return dict(
        action_poll_sandbox_probes(
            store,
            ws.project_id,
            dispatcher,
            poll_args,
            snap_path=snap_path,
            cache_holder=server,
            ws_root=ws.root_dir,
        ).data
    )


def handle_cancel_chain_probes(server: Any, arguments: dict[str, Any]) -> dict[str, Any]:
    """Handle ``wallfacer_cancel_chain_probes`` via ``AsyncProbeDispatcher``."""
    ws, store, snap_path = load_workspace_graph_with_chains(server, arguments)
    dispatcher = get_or_create_dispatcher(server, ws, store, snap_path)
    return dict(action_cancel_chain_probes(dispatcher, arguments).data)


__all__ = [
    "CONVERGE_EXISTING_TOOLS",
    "_CacheSignature",
    "get_fresh_pipeline_store",
    "_invalidate_pipeline_store",
    "_record_pipeline_store",
    "_workspace_cache_signature",
    "handle_cancel_chain_probes",
    "handle_poll_sandbox_probes",
    "handle_submit_sandbox_probe",
]
