"""Orient workflow family for MCP (N5-3 / N5-4)."""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Any

from wallfacer.graph import default_graph_snapshot_path, load_graph_snapshot, save_graph_snapshot
from wallfacer.service.review_queue import build_review_queue

LOGGER = logging.getLogger(__name__)

ORIENT_EXISTING_TOOLS: tuple[str, ...] = (
    "wallfacer_workspace_status",
    "wallfacer_discover_workspace",
    "wallfacer_init_workspace",
    "wallfacer_configure_source",
    "wallfacer_check_readiness",
    "wallfacer_list_gaps",
    "wallfacer_get_coverage",
)

ORIENT_TOOL_DEFINITIONS: list[dict[str, Any]] = [
    {
        "name": "wallfacer_get_review_queue",
        "description": (
            "Return the prioritized anti-laziness review queue of unreviewed web proxy "
            "configs (path-only enumeration), public entrypoints, unconsumed signals, "
            "and stale layers. Keep only the active proxy config under sources/ (store "
            "inactive templates outside sources/). Re-checks file fingerprints across "
            "all configured workspace/source roots so edited or moved items revert to "
            "unreviewed automatically."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "workspace": {
                    "type": "string",
                    "description": "Path to the workspace directory.",
                },
                "include_source_roots": {
                    "type": "boolean",
                    "description": "Also scan declared source locations under the workspace.",
                    "default": True,
                },
            },
            "required": ["workspace"],
        },
    }
]


def _collect_roots(ws_dir: Path, ws: Any, include_source_roots: bool) -> list[Path]:
    roots: list[Path] = [ws_dir.resolve()]
    if not include_source_roots or ws is None:
        return roots
    for src in getattr(ws, "sources", ()):
        loc = getattr(src, "location", "") or ""
        if not loc or "://" in loc:
            continue
        candidate = (ws_dir / loc).resolve()
        if candidate.is_dir() and candidate not in roots:
            roots.append(candidate)
    return roots


def handle_get_review_queue(server: Any, arguments: dict[str, Any]) -> dict[str, Any]:
    """Build and return the persistent ``review_queue`` for a workspace."""
    ws_dir = server._resolve_workspace_path(str(arguments.get("workspace", "")))
    include_source_roots = bool(arguments.get("include_source_roots", True))

    ws = None
    project_id = "default"
    try:
        ws = server._manager.load_workspace(str(ws_dir))
        project_id = ws.project_id
    except Exception as exc:
        LOGGER.debug("Falling back to default workspace context for %s: %s", ws_dir, exc)

    roots = _collect_roots(ws_dir, ws, include_source_roots)
    snap_path = default_graph_snapshot_path(ws_dir)
    store = load_graph_snapshot(snap_path, project_id=project_id)

    queue = build_review_queue(
        ws_dir,
        store=store,
        roots=roots,
        project_id=project_id,
        revalidate_anchors=True,
    )
    stale = queue.get("stale_reversions") or {}
    if stale.get("reverted_node_count") or stale.get("reverted_edge_count"):
        save_graph_snapshot(store, snap_path, project_id=project_id)
    return queue


__all__ = [
    "ORIENT_EXISTING_TOOLS",
    "ORIENT_TOOL_DEFINITIONS",
    "handle_get_review_queue",
]
