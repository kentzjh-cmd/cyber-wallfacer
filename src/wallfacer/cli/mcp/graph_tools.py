"""Thin MCP graph query, signal, corridor, and layered-anchor handlers."""

from __future__ import annotations

from typing import Any

from wallfacer.service.actions.graph_query_actions import (
    action_context_query,
    action_exposure_corridors,
    action_layer_signals,
    action_unconsumed_signals,
    action_verify_layered_anchor,
)


def handle_layer_signals(server: Any, arguments: dict[str, Any]) -> dict[str, Any]:
    return dict(action_layer_signals(server._manager, server._resolve_workspace_path(str(arguments.get("workspace") or "")), arguments).data)


def handle_exposure_corridors(server: Any, arguments: dict[str, Any]) -> dict[str, Any]:
    return dict(action_exposure_corridors(server._manager, server._resolve_workspace_path(str(arguments.get("workspace") or "")), arguments).data)


def handle_unconsumed_signals(server: Any, arguments: dict[str, Any]) -> dict[str, Any]:
    return dict(action_unconsumed_signals(server._manager, server._resolve_workspace_path(str(arguments.get("workspace") or "")), arguments).data)


def handle_context_query(server: Any, arguments: dict[str, Any]) -> dict[str, Any]:
    return dict(action_context_query(server._manager, server._resolve_workspace_path(str(arguments.get("workspace") or "")), arguments).data)


def handle_verify_layered_anchor(server: Any, arguments: dict[str, Any]) -> dict[str, Any]:
    return dict(action_verify_layered_anchor(server._manager, arguments, resolve_workspace=server._resolve_workspace_path).data)


__all__ = [
    "handle_context_query", "handle_exposure_corridors", "handle_layer_signals",
    "handle_unconsumed_signals", "handle_verify_layered_anchor",
]
