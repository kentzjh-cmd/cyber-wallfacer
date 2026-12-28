"""Thin MCP orient workflow adapter delegating to ``wallfacer.service.actions``."""

from __future__ import annotations

from typing import Any

from wallfacer.service.actions.workspace_actions import action_get_review_queue

ORIENT_EXISTING_TOOLS: tuple[str, ...] = (
    "wallfacer_workspace_status", "wallfacer_discover_workspace", "wallfacer_init_workspace",
    "wallfacer_configure_source", "wallfacer_check_readiness", "wallfacer_list_gaps", "wallfacer_get_coverage",
)


def handle_get_review_queue(server: Any, arguments: dict[str, Any]) -> dict[str, Any]:
    ws_dir = server._resolve_workspace_path(str(arguments.get("workspace", "")))
    return dict(action_get_review_queue(server._manager, ws_dir, arguments).data)


__all__ = ["ORIENT_EXISTING_TOOLS", "handle_get_review_queue"]
