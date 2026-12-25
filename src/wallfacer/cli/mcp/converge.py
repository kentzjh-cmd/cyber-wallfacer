"""Converge workflow family for MCP (N5-4 / PR 2 async sandbox verification)."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from wallfacer.agentcore import ToolInputError
from wallfacer.agentcore.probe_tools import (
    CancelChainProbesTool,
    PollSandboxProbesTool,
    SubmitSandboxProbeTool,
)
from wallfacer.deduction.engine import WallbreakerDeductionEngine
from wallfacer.graph import (
    SecurityGraph,
    default_graph_snapshot_path,
    load_graph_snapshot,
    save_graph_snapshot,
)
from wallfacer.sandbox import AsyncProbeDispatcher, build_workspace_sandbox

CONVERGE_EXISTING_TOOLS: tuple[str, ...] = (
    "wallfacer_run_pipeline",
    "wallfacer_plan_choke_points",
    "wallfacer_verify_gate",
    "wallfacer_get_remediation_brief",
    "wallfacer_close_chain",
    "wallfacer_verify_cve_runtime",
)

CONVERGE_TOOL_DEFINITIONS: list[dict[str, Any]] = [
    {
        "name": "wallfacer_submit_sandbox_probe",
        "description": (
            "Submit an asynchronous sandbox verification probe for an AttackChain gate "
            "via AsyncProbeDispatcher without blocking external Agent reasoning. "
            "Returns a job_id for wallfacer_poll_sandbox_probes / wallfacer_cancel_chain_probes."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "workspace": {"type": "string"},
                "chain_id": {"type": "string"},
                "gate_id": {"type": "string"},
                "stage": {"type": "string"},
                "hypothesis": {"type": "object"},
                "probe_overrides": {"type": "object"},
                "rationale": {"type": "string"},
            },
            "required": ["workspace", "chain_id", "gate_id"],
        },
    },
    {
        "name": "wallfacer_poll_sandbox_probes",
        "description": (
            "Poll submitted asynchronous sandbox probe jobs for a workspace. "
            "When persist_to_graph is true (default), completed observations are "
            "persisted directly onto the workspace SecurityGraph snapshot."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "workspace": {"type": "string"},
                "job_ids": {"type": "array", "items": {"type": "string"}},
                "chain_id": {"type": "string"},
                "timeout": {"type": "number", "default": 0.5},
                "only_completed": {"type": "boolean", "default": False},
                "persist_to_graph": {"type": "boolean", "default": True},
            },
            "required": ["workspace"],
        },
    },
    {
        "name": "wallfacer_cancel_chain_probes",
        "description": (
            "Cooperatively cancel all pending or in-flight sandbox probes for a "
            "chain once a gate has already mitigated or refuted it."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "workspace": {"type": "string"},
                "chain_id": {"type": "string"},
                "reason": {"type": "string", "default": "gate_mitigated"},
            },
            "required": ["workspace", "chain_id"],
        },
    },
]


def _snapshot_signature(snap_path: Path | None) -> tuple[int, int] | None:
    if snap_path is None:
        return None
    try:
        stat = snap_path.stat()
    except OSError:
        return None
    return (stat.st_mtime_ns, stat.st_size)


def _get_or_create_dispatcher(
    server: Any,
    ws: Any,
    store: SecurityGraph,
    snap_path: Path | None = None,
) -> AsyncProbeDispatcher:
    cache: dict[str, AsyncProbeDispatcher] | None = getattr(server, "_probe_dispatchers", None)
    if cache is None:
        cache = {}
        server._probe_dispatchers = cache
    signatures: dict[str, tuple[int, int] | None] | None = getattr(
        server, "_probe_dispatcher_snapshots", None
    )
    if signatures is None:
        signatures = {}
        server._probe_dispatcher_snapshots = signatures
    key = str(ws.root_dir)
    effective_snap = (
        snap_path if snap_path is not None else default_graph_snapshot_path(ws.root_dir)
    )
    signature = _snapshot_signature(effective_snap)
    dispatcher = cache.get(key)
    if dispatcher is None:
        sandbox = build_workspace_sandbox(store, ws)
        dispatcher = AsyncProbeDispatcher(sandbox, max_workers=4)
        cache[key] = dispatcher
        signatures[key] = signature
    elif signatures.get(key) != signature and dispatcher.pending_count() == 0:
        # Refresh the cached sandbox after external Agent writes changed the snapshot.
        dispatcher.replace_sandbox(build_workspace_sandbox(store, ws))
        signatures[key] = signature
    return dispatcher


_CacheSignature = tuple[tuple[int, int] | None, tuple[int, int] | None]


def _workspace_cache_signature(
    ws_dir: str | Path,
    snap_path: Path | None = None,
) -> _CacheSignature:
    """Track both ``graph_snapshot.json`` and ``mcp-stateful-findings.json`` mtimes/sizes."""
    resolved_dir = Path(ws_dir).resolve()
    effective_snap = (
        snap_path if snap_path is not None else default_graph_snapshot_path(resolved_dir)
    )
    stateful_path = resolved_dir / "runs" / "mcp-stateful-findings.json"
    return (_snapshot_signature(effective_snap), _snapshot_signature(stateful_path))


def _record_pipeline_store(
    server: Any,
    ws_dir: str | Path,
    store: SecurityGraph,
    snap_path: Path | None = None,
) -> None:
    """Cache the latest ``wallfacer_run_pipeline`` graph paired with its composite file signature."""
    cache: dict[str, tuple[SecurityGraph, _CacheSignature]] | None = getattr(
        server, "_pipeline_stores", None
    )
    if cache is None:
        cache = {}
        server._pipeline_stores = cache
    resolved_dir = Path(ws_dir).resolve()
    cache[str(resolved_dir)] = (store, _workspace_cache_signature(resolved_dir, snap_path))


def _invalidate_pipeline_store(server: Any, ws_dir: str | Path) -> None:
    """Drop any cached pipeline graph for ``ws_dir`` after persistent graph/stateful writes."""
    cache: dict[str, Any] | None = getattr(server, "_pipeline_stores", None)
    if isinstance(cache, dict):
        resolved_key = str(Path(ws_dir).resolve())
        cache.pop(resolved_key, None)
        cache.pop(str(ws_dir), None)


def _get_fresh_pipeline_store(
    server: Any,
    ws_dir: str | Path,
    project_id: str,
    snap_path: Path | None = None,
) -> SecurityGraph | None:
    """Return cached pipeline ``SecurityGraph`` only if its snapshot & stateful files are unchanged."""
    cache: dict[str, tuple[SecurityGraph, _CacheSignature]] = (
        getattr(server, "_pipeline_stores", None) or {}
    )
    resolved_dir = Path(ws_dir).resolve()
    key = str(resolved_dir)
    cached_entry = cache.get(key)
    if cached_entry is None:
        return None
    cached_store, cached_sig = cached_entry
    current_sig = _workspace_cache_signature(resolved_dir, snap_path)
    if cached_sig == current_sig and cached_store.list_chains(project_id=project_id):
        return cached_store
    cache.pop(key, None)
    return None


def _load_workspace_graph_with_chains(
    server: Any,
    arguments: dict[str, Any],
) -> tuple[Any, SecurityGraph, Any]:
    raw_ws = str(arguments.get("workspace") or "").strip()
    if not raw_ws:
        raise ToolInputError("workspace is required")
    ws_dir = server._resolve_workspace_path(raw_ws)
    ws = server._manager.load_workspace(str(ws_dir))
    snap_path = default_graph_snapshot_path(ws_dir)
    cached_store = _get_fresh_pipeline_store(server, ws_dir, ws.project_id, snap_path=snap_path)
    if cached_store is not None:
        return ws, cached_store, snap_path
    if snap_path.is_file():
        store = load_graph_snapshot(snap_path)
    else:
        store = SecurityGraph()
        server._manager.sync_sources(ws, store=store, persist=False)
    if not store.list_chains(project_id=ws.project_id):
        deduced = WallbreakerDeductionEngine().deduce_all_sinks(store, project_id=ws.project_id)
        for chain in deduced:
            store.save_chain(chain)
    return ws, store, snap_path


def handle_submit_sandbox_probe(server: Any, arguments: dict[str, Any]) -> dict[str, Any]:
    """Handle ``wallfacer_submit_sandbox_probe`` over persistent SecurityGraph."""
    ws, store, snap_path = _load_workspace_graph_with_chains(server, arguments)
    dispatcher = _get_or_create_dispatcher(server, ws, store, snap_path)
    tool = SubmitSandboxProbeTool(store, ws.project_id, dispatcher)
    return tool.execute(arguments)


def handle_poll_sandbox_probes(server: Any, arguments: dict[str, Any]) -> dict[str, Any]:
    """Handle ``wallfacer_poll_sandbox_probes`` and optionally persist observations."""
    ws, store, snap_path = _load_workspace_graph_with_chains(server, arguments)
    dispatcher = _get_or_create_dispatcher(server, ws, store, snap_path)
    poll_args = dict(arguments)
    poll_args.setdefault("persist_to_graph", True)
    tool = PollSandboxProbesTool(store, ws.project_id, dispatcher)
    result = tool.execute(poll_args)
    if result.get("persisted_chains"):
        save_graph_snapshot(store, snap_path, project_id=ws.project_id)
        new_sig = _snapshot_signature(snap_path)
        signatures: dict[str, tuple[int, int] | None] | None = getattr(
            server, "_probe_dispatcher_snapshots", None
        )
        if isinstance(signatures, dict):
            signatures[str(ws.root_dir)] = new_sig
        pipeline_cache: dict[str, tuple[SecurityGraph, _CacheSignature]] | None = getattr(
            server, "_pipeline_stores", None
        )
        resolved_key = str(Path(ws.root_dir).resolve())
        if isinstance(pipeline_cache, dict) and resolved_key in pipeline_cache:
            pipeline_cache[resolved_key] = (
                store,
                _workspace_cache_signature(ws.root_dir, snap_path),
            )
        result["snapshot_path"] = str(snap_path)
    return result


def handle_cancel_chain_probes(server: Any, arguments: dict[str, Any]) -> dict[str, Any]:
    """Handle ``wallfacer_cancel_chain_probes`` via ``AsyncProbeDispatcher``."""
    ws, store, snap_path = _load_workspace_graph_with_chains(server, arguments)
    dispatcher = _get_or_create_dispatcher(server, ws, store, snap_path)
    tool = CancelChainProbesTool(dispatcher)
    return tool.execute(arguments)


__all__ = [
    "CONVERGE_EXISTING_TOOLS",
    "CONVERGE_TOOL_DEFINITIONS",
    "_get_fresh_pipeline_store",
    "_invalidate_pipeline_store",
    "_record_pipeline_store",
    "_workspace_cache_signature",
    "handle_cancel_chain_probes",
    "handle_poll_sandbox_probes",
    "handle_submit_sandbox_probe",
]
