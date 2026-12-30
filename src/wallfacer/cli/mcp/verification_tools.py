"""Thin MCP gate verification, remediation brief, CVE runtime, and chain closure handlers."""

from __future__ import annotations

from typing import Any

from wallfacer.cli.mcp.protocol import resolve_build_workspace_sandbox
from wallfacer.service.actions.verify_actions import (
    action_close_chain,
    action_get_remediation_brief,
    action_verify_cve_runtime,
    action_verify_gate,
)


def handle_verify_gate(server: Any, arguments: dict[str, Any]) -> dict[str, Any]:
    ws_dir = server._resolve_workspace_path(str(arguments.get("workspace") or ""))
    return dict(action_verify_gate(server._manager, ws_dir, arguments, sandbox_factory=resolve_build_workspace_sandbox()).data)


def handle_get_remediation_brief(server: Any, arguments: dict[str, Any]) -> dict[str, Any]:
    ws_dir = server._resolve_workspace_path(str(arguments.get("workspace") or ""))
    return dict(
        action_get_remediation_brief(
            server._manager,
            ws_dir,
            arguments,
            redactor=server._redactor,
            sandbox_factory=resolve_build_workspace_sandbox(),
        ).data
    )


def handle_close_chain(server: Any, arguments: dict[str, Any]) -> dict[str, Any]:
    ws_dir = server._resolve_workspace_path(str(arguments.get("workspace") or ""))
    return dict(
        action_close_chain(
            server._manager, ws_dir, arguments, redactor=server._redactor,
            sandbox_factory=resolve_build_workspace_sandbox(),
            cve_runner_factory=server._cve_runner_factory,
            container_resolver=server._resolve_declared_container,
        ).data
    )


def handle_verify_cve_runtime(server: Any, arguments: dict[str, Any]) -> dict[str, Any]:
    ws_dir = server._resolve_workspace_path(str(arguments.get("workspace") or ""))
    return dict(
        action_verify_cve_runtime(
            server._manager, ws_dir, arguments,
            cve_runner_factory=server._cve_runner_factory,
            container_resolver=server._resolve_declared_container,
        ).data
    )


__all__ = ["handle_close_chain", "handle_get_remediation_brief", "handle_verify_cve_runtime", "handle_verify_gate"]
