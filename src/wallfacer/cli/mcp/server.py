"""Modular ``WallfacerMcpServer`` thin protocol shell over ``wallfacer.service.actions``."""

from __future__ import annotations

import threading
from collections.abc import Callable
from pathlib import Path
from typing import Any, TextIO

from wallfacer.cli.mcp import dispatch_n5_tool
from wallfacer.cli.mcp.canonical import CANONICAL_TOOL_DEFINITIONS, dispatch_canonical_tool
from wallfacer.cli.mcp.graph_tools import (
    handle_context_query,
    handle_exposure_corridors,
    handle_layer_signals,
    handle_unconsumed_signals,
    handle_verify_layered_anchor,
)
from wallfacer.cli.mcp.pipeline_tools import (
    handle_get_priority_frontier,
    handle_plan_choke_points,
    handle_run_pipeline,
)
from wallfacer.cli.mcp.protocol import (
    MCP_PROTOCOL_VERSION,
    SERVER_NAME,
    SERVER_VERSION,
    handle_mcp_message,
    is_cve_chain_id,
    redact_mapping_payload,
    redact_payload,
    serve_mcp_stdio,
)
from wallfacer.cli.mcp.stateful_tools import (
    handle_anchor_runtime_observation,
    handle_record_stateful_finding,
    handle_refute_runtime_observation,
    handle_replay_stateful_closure,
    handle_sandbox_diff_request,
    handle_sandbox_request,
    handle_sandbox_session_reset,
)
from wallfacer.cli.mcp.verification_tools import (
    handle_close_chain,
    handle_get_remediation_brief,
    handle_verify_cve_runtime,
    handle_verify_gate,
)
from wallfacer.cli.mcp.workspace_tools import (
    handle_check_readiness,
    handle_configure_source,
    handle_discover_workspace,
    handle_get_coverage,
    handle_init_workspace,
    handle_list_gaps,
    handle_workspace_status,
)
from wallfacer.graph import SecurityGraph
from wallfacer.guardrails import RegexRedactor
from wallfacer.sandbox import RuntimeCommandRunner, SandboxHttpSession, build_workspace_http_session
from wallfacer.service.actions.probe_and_verify_actions import invalidate_pipeline_store
from wallfacer.service.actions.stateful_store import (
    overlay_stateful_findings,
    persist_stateful_state,
)
from wallfacer.workspace import LocalWorkspaceManager

TOOL_DEFINITIONS: tuple[dict[str, Any], ...] = CANONICAL_TOOL_DEFINITIONS

_LEGACY_DISPATCH_TABLE: dict[str, Callable[[Any, dict[str, Any]], dict[str, Any]]] = {
    "wallfacer_workspace_status": handle_workspace_status,
    "wallfacer_init_workspace": handle_init_workspace,
    "wallfacer_configure_source": handle_configure_source,
    "wallfacer_check_readiness": handle_check_readiness,
    "wallfacer_discover_workspace": handle_discover_workspace,
    "wallfacer_list_gaps": handle_list_gaps,
    "wallfacer_get_coverage": handle_get_coverage,
    "wallfacer_run_pipeline": handle_run_pipeline,
    "wallfacer_plan_choke_points": handle_plan_choke_points,
    "wallfacer_get_priority_frontier": handle_get_priority_frontier,
    "wallfacer_layer_signals": handle_layer_signals,
    "wallfacer_exposure_corridors": handle_exposure_corridors,
    "wallfacer_unconsumed_signals": handle_unconsumed_signals,
    "wallfacer_context_query": handle_context_query,
    "wallfacer_verify_layered_anchor": handle_verify_layered_anchor,
    "wallfacer_verify_gate": handle_verify_gate,
    "wallfacer_get_remediation_brief": handle_get_remediation_brief,
    "wallfacer_close_chain": handle_close_chain,
    "wallfacer_verify_cve_runtime": handle_verify_cve_runtime,
    "wallfacer_sandbox_request": handle_sandbox_request,
    "wallfacer_sandbox_diff_request": handle_sandbox_diff_request,
    "wallfacer_sandbox_session_reset": handle_sandbox_session_reset,
    "wallfacer_record_stateful_finding": handle_record_stateful_finding,
    "wallfacer_anchor_runtime_observation": handle_anchor_runtime_observation,
    "wallfacer_refute_runtime_observation": handle_refute_runtime_observation,
    "wallfacer_replay_stateful_closure": handle_replay_stateful_closure,
}


class WallfacerMcpServer:
    """Pure-stdlib JSON-RPC 2.0 MCP server for blue-team workflows."""

    def __init__(
        self,
        *,
        manager: LocalWorkspaceManager | None = None,
        allowed_roots: tuple[Path, ...] | None = None,
        cve_runner_factory: Callable[[str | None], RuntimeCommandRunner] | None = None,
        http_session_factory: Callable[[Any], SandboxHttpSession] | None = None,
    ) -> None:
        self._manager = manager or LocalWorkspaceManager()
        self._allowed_roots = tuple(p.resolve() for p in allowed_roots) if allowed_roots is not None else None
        self._redactor = RegexRedactor()
        self._cve_runner_factory = cve_runner_factory
        self._http_session_factory = http_session_factory
        self._http_sessions: dict[str, SandboxHttpSession] = {}
        self._stateful_findings_lock = threading.Lock()
        self._probe_dispatchers: dict[str, Any] = {}
        self._probe_dispatcher_snapshots: dict[str, tuple[int, int] | None] = {}

    def close(self) -> None:
        """Shut down cached async probe dispatchers and clear snapshot tracking."""
        for dispatcher in list(getattr(self, "_probe_dispatchers", {}).values()):
            shutdown = getattr(dispatcher, "shutdown", None)
            if callable(shutdown):
                shutdown(wait=False)
        self._probe_dispatchers.clear()
        self._probe_dispatcher_snapshots.clear()
        pipeline_stores = getattr(self, "_pipeline_stores", None)
        if isinstance(pipeline_stores, dict):
            pipeline_stores.clear()

    @staticmethod
    def _is_cve_chain_id(chain_id: str) -> bool:
        return is_cve_chain_id(chain_id)

    def _resolve_workspace_path(self, raw_path: str) -> Path:
        raw = str(raw_path or "").strip()
        if not raw:
            raise ValueError("'workspace' path is required.")
        candidate = Path(raw).resolve()
        if self._allowed_roots is not None and not any(
            candidate == root or root in candidate.parents for root in self._allowed_roots
        ):
            raise PermissionError(f"Workspace path '{candidate}' is outside allowed MCP roots.")
        return candidate

    def _resolve_declared_container(self, workspace: Any, raw_container: Any) -> str | None:
        container = str(raw_container or "").strip()
        if not container:
            return None
        raw_options = getattr(getattr(workspace, "verification", None), "options", None)
        options: dict[str, Any] = raw_options if isinstance(raw_options, dict) else {}
        declared = {
            str(options.get("sandbox_container") or "").strip(),
            str(options.get("target_container") or "").strip(),
        }
        declared.discard("")
        if container not in declared:
            project_id = str(getattr(workspace, "project_id", "") or "")
            raise ValueError(
                f"Container '{container}' is not declared by workspace '{project_id}'. "
                "Only containers declared in verification.options.sandbox_container / "
                "verification.options.target_container may be used for dynamic CVE runtime verification."
            )
        return container

    def _get_or_create_http_session(self, ws_dir: Path, ws: Any) -> SandboxHttpSession:
        cache_key = str(ws_dir.resolve())
        existing = self._http_sessions.get(cache_key)
        if existing is not None:
            return existing
        session = (
            self._http_session_factory(ws)
            if self._http_session_factory is not None
            else build_workspace_http_session(ws, receipt_dir=ws_dir / "runs" / "mcp-receipts")
        )
        self._http_sessions[cache_key] = session
        return session

    def _persist_stateful_state(self, ws: Any, nodes: list[Any], edges: list[Any] | None = None) -> Path:
        path = persist_stateful_state(ws, self._stateful_findings_lock, nodes, edges)
        invalidate_pipeline_store(self, ws.root_dir)
        return path

    def _overlay_stateful_findings(self, ws: Any, store: SecurityGraph) -> None:
        overlay_stateful_findings(ws, store)

    def _redact_mapping_payload(self, mapping: dict[str, Any]) -> dict[str, Any]:
        return redact_mapping_payload(self._redactor, mapping)

    def _redact_payload(self, value: Any) -> Any:
        return redact_payload(self._redactor, value)

    def call_tool(self, name: str, arguments: dict[str, Any]) -> dict[str, Any]:
        """Dispatch an MCP tool invocation and return a redacted, JSON-safe dict."""
        return self._redact_mapping_payload(self._dispatch_tool(name, arguments))

    def _dispatch_tool(self, name: str, arguments: dict[str, Any]) -> dict[str, Any]:
        canonical_result = dispatch_canonical_tool(self, name, arguments)
        if canonical_result is not None:
            return canonical_result
        handler = _LEGACY_DISPATCH_TABLE.get(name)
        if handler is not None:
            return handler(self, arguments)
        n5_result = dispatch_n5_tool(self, name, arguments)
        if n5_result is not None:
            return n5_result
        raise KeyError(f"Unknown MCP tool: {name!r}")

    def handle_message(self, request: dict[str, Any]) -> dict[str, Any] | None:
        return handle_mcp_message(self, request, tool_definitions=TOOL_DEFINITIONS)

    def serve_stdio(self, stdin: TextIO | None = None, stdout: TextIO | None = None) -> int:
        return serve_mcp_stdio(self, stdin=stdin, stdout=stdout)


__all__ = ["MCP_PROTOCOL_VERSION", "SERVER_NAME", "SERVER_VERSION", "TOOL_DEFINITIONS", "WallfacerMcpServer"]
