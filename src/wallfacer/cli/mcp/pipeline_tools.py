"""Thin MCP pipeline, choke-point, and priority frontier handlers."""

from __future__ import annotations

from typing import Any

from wallfacer.cli.mcp.protocol import resolve_build_workspace_sandbox
from wallfacer.service.actions.graph_query_actions import action_get_priority_frontier
from wallfacer.service.actions.verify_actions import action_plan_choke_points, action_run_pipeline


def handle_run_pipeline(server: Any, arguments: dict[str, Any]) -> dict[str, Any]:
    ws_dir = server._resolve_workspace_path(str(arguments.get("workspace") or ""))
    llm_factory = None
    if bool(arguments.get("use_llm", False)) or bool(arguments.get("audit_code", False)):
        from wallfacer.cli.commands.common import build_llm_client

        llm_factory = lambda ws_path, llm_pool: build_llm_client(ws_path, llm_pool=llm_pool)  # noqa: E731
    return dict(
        action_run_pipeline(
            server, server._manager, ws_dir, arguments,
            redactor=server._redactor, sandbox_factory=resolve_build_workspace_sandbox(),
            llm_client_factory=llm_factory,
        ).data
    )


def handle_plan_choke_points(server: Any, arguments: dict[str, Any]) -> dict[str, Any]:
    return dict(action_plan_choke_points(server._manager, server._resolve_workspace_path(str(arguments.get("workspace") or "")), arguments).data)


def handle_get_priority_frontier(server: Any, arguments: dict[str, Any]) -> dict[str, Any]:
    return dict(action_get_priority_frontier(server, server._manager, server._resolve_workspace_path(str(arguments.get("workspace") or "")), arguments).data)


__all__ = ["handle_get_priority_frontier", "handle_plan_choke_points", "handle_run_pipeline"]
