"""Thin MCP Assert/Refute handlers delegating to ``wallfacer.service.actions``."""

from __future__ import annotations

from typing import Any

from wallfacer.service.actions.graph_write_actions import (
    action_assert_finding,
    action_assert_link,
    action_refute_item,
)

ASSERT_REFUTE_EXISTING_TOOLS: tuple[str, ...] = (
    "wallfacer_record_stateful_finding", "wallfacer_anchor_runtime_observation",
    "wallfacer_refute_runtime_observation", "wallfacer_replay_stateful_closure",
)


def handle_assert_finding(server: Any, arguments: dict[str, Any]) -> dict[str, Any]:
    return dict(action_assert_finding(server._manager, server._resolve_workspace_path(str(arguments.get("workspace", ""))), arguments).data)


def handle_assert_link(server: Any, arguments: dict[str, Any]) -> dict[str, Any]:
    return dict(action_assert_link(server._manager, server._resolve_workspace_path(str(arguments.get("workspace", ""))), arguments).data)


def handle_refute_item(server: Any, arguments: dict[str, Any]) -> dict[str, Any]:
    return dict(action_refute_item(server._manager, server._resolve_workspace_path(str(arguments.get("workspace", ""))), arguments).data)


__all__ = ["ASSERT_REFUTE_EXISTING_TOOLS", "handle_assert_finding", "handle_assert_link", "handle_refute_item"]
