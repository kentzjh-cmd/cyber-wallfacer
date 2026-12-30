"""Thin MCP workspace onboarding, readiness, gaps, and coverage handlers."""

from __future__ import annotations

from typing import Any

from wallfacer.service.actions.workspace_actions import (
    action_check_readiness,
    action_configure_source,
    action_discover_workspace,
    action_get_coverage,
    action_init_workspace,
    action_list_gaps,
    action_workspace_status,
)


def handle_workspace_status(server: Any, arguments: dict[str, Any]) -> dict[str, Any]:
    return dict(action_workspace_status(server._manager, server._resolve_workspace_path(str(arguments.get("workspace") or ""))).data)


def handle_init_workspace(server: Any, arguments: dict[str, Any]) -> dict[str, Any]:
    return dict(action_init_workspace(server._manager, server._resolve_workspace_path(str(arguments.get("directory") or "")), arguments).data)


def handle_configure_source(server: Any, arguments: dict[str, Any]) -> dict[str, Any]:
    ws_dir = server._resolve_workspace_path(str(arguments.get("workspace") or ""))
    pull_fn = None
    if bool(arguments.get("pull", False)):
        from wallfacer.cli.commands.source import pull_live_source

        pull_fn = pull_live_source
    return dict(action_configure_source(server._manager, ws_dir, arguments, pull_fn=pull_fn).data)


def handle_check_readiness(server: Any, arguments: dict[str, Any]) -> dict[str, Any]:
    return dict(
        action_check_readiness(
            server._manager,
            server._resolve_workspace_path(str(arguments.get("workspace") or "")),
            arguments,
            redactor=server._redactor,
        ).data
    )


def handle_discover_workspace(server: Any, arguments: dict[str, Any]) -> dict[str, Any]:
    return dict(action_discover_workspace(server._resolve_workspace_path(str(arguments.get("directory") or "")), arguments).data)


def handle_list_gaps(server: Any, arguments: dict[str, Any]) -> dict[str, Any]:
    return dict(action_list_gaps(server._manager, server._resolve_workspace_path(str(arguments.get("workspace") or "")), arguments).data)


def handle_get_coverage(server: Any, arguments: dict[str, Any]) -> dict[str, Any]:
    return dict(action_get_coverage(server._manager, server._resolve_workspace_path(str(arguments.get("workspace") or "")), arguments).data)


__all__ = [
    "handle_check_readiness", "handle_configure_source", "handle_discover_workspace",
    "handle_get_coverage", "handle_init_workspace", "handle_list_gaps", "handle_workspace_status",
]
