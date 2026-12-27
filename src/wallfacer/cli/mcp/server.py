"""Modular ``WallfacerMcpServer`` orchestrator over ``wallfacer.cli.mcp.*`` (P4-B)."""

from __future__ import annotations

import threading
from collections.abc import Callable
from pathlib import Path
from typing import Any, TextIO

from wallfacer.agentcore import LiteralSecretRedactor, RegexRedactor
from wallfacer.cli.mcp import build_n5_tool_definitions, dispatch_n5_tool
from wallfacer.cli.mcp.graph_tools import (
    GRAPH_TOOL_DEFINITIONS,
    handle_context_query,
    handle_exposure_corridors,
    handle_layer_signals,
    handle_unconsumed_signals,
    handle_verify_layered_anchor,
)
from wallfacer.cli.mcp.pipeline_tools import (
    PIPELINE_TOOL_DEFINITIONS,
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
from wallfacer.cli.mcp.stateful_store import (
    asset_coverage_summary,
    clamped_top_n,
    deserialize_stateful_edge,
    deserialize_stateful_node,
    list_exploration_runs,
    load_stateful_state,
    overlay_stateful_findings,
    persist_stateful_state,
    relation_str,
    serialize_chain_summary,
    serialize_choke_point,
    serialize_stateful_edge,
    serialize_stateful_node,
    stateful_findings_path,
)
from wallfacer.cli.mcp.stateful_tools import (
    STATEFUL_TOOL_DEFINITIONS,
    handle_anchor_runtime_observation,
    handle_record_stateful_finding,
    handle_refute_runtime_observation,
    handle_replay_stateful_closure,
    handle_sandbox_diff_request,
    handle_sandbox_request,
    handle_sandbox_session_reset,
)
from wallfacer.cli.mcp.verification_tools import (
    VERIFICATION_TOOL_DEFINITIONS,
    handle_close_chain,
    handle_get_remediation_brief,
    handle_verify_cve_runtime,
    handle_verify_gate,
)
from wallfacer.cli.mcp.workspace_tools import (
    WORKSPACE_TOOL_DEFINITIONS,
    handle_check_readiness,
    handle_configure_source,
    handle_discover_workspace,
    handle_get_coverage,
    handle_init_workspace,
    handle_list_gaps,
    handle_workspace_status,
)
from wallfacer.graph import SecurityGraph
from wallfacer.models import ChokePointRecommendation, RelationType, SecurityEdge, SecurityNode
from wallfacer.observability import get_logger
from wallfacer.sandbox import (
    RuntimeCommandRunner,
    SandboxHttpSession,
    build_workspace_http_session,
)
from wallfacer.workspace import LocalWorkspaceManager

TOOL_DEFINITIONS: tuple[dict[str, Any], ...] = (
    *WORKSPACE_TOOL_DEFINITIONS,
    *PIPELINE_TOOL_DEFINITIONS,
    *GRAPH_TOOL_DEFINITIONS,
    *VERIFICATION_TOOL_DEFINITIONS,
    *STATEFUL_TOOL_DEFINITIONS,
    *build_n5_tool_definitions(),
)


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
        self._allowed_roots = (
            tuple(p.resolve() for p in allowed_roots) if allowed_roots is not None else None
        )
        self._redactor = RegexRedactor()
        self._cve_runner_factory = cve_runner_factory
        self._http_session_factory = http_session_factory
        self._http_sessions: dict[str, SandboxHttpSession] = {}
        self._stateful_findings_lock = threading.Lock()
        self._probe_dispatchers: dict[str, Any] = {}
        self._probe_dispatcher_snapshots: dict[str, tuple[int, int] | None] = {}

    def close(self) -> None:
        """Shut down cached async probe dispatchers and clear snapshot tracking."""
        dispatchers = getattr(self, "_probe_dispatchers", {})
        for dispatcher in list(dispatchers.values()):
            shutdown = getattr(dispatcher, "shutdown", None)
            if callable(shutdown):
                shutdown(wait=False)
        dispatchers.clear()
        snapshots = getattr(self, "_probe_dispatcher_snapshots", None)
        if isinstance(snapshots, dict):
            snapshots.clear()
        pipeline_stores = getattr(self, "_pipeline_stores", None)
        if isinstance(pipeline_stores, dict):
            pipeline_stores.clear()
        http_sessions = getattr(self, "_http_sessions", None)
        if isinstance(http_sessions, dict):
            for session in list(http_sessions.values()):
                close_fn = getattr(session, "close", None)
                if callable(close_fn):
                    try:
                        close_fn()
                    except Exception as exc:
                        get_logger(__name__).debug(
                            "Ignoring MCP HTTP session close error: %s", type(exc).__name__
                        )
            http_sessions.clear()

    def _build_redactor(self, ws_dir: Path | str | None = None) -> RegexRedactor:
        from wallfacer.workspace import load_env_local

        secrets: list[str] = []
        if ws_dir is not None and str(ws_dir).strip():
            try:
                candidate = Path(str(ws_dir).strip()).resolve()
                if candidate.is_dir():
                    env_vals = load_env_local(candidate)
                    secrets.extend(
                        v for v in env_vals.values() if isinstance(v, str) and len(v) >= 8
                    )
            except (OSError, ValueError) as exc:
                get_logger(__name__).debug(
                    "Skipping MCP .env.local redaction load: %s", type(exc).__name__
                )
        for session in list(getattr(self, "_http_sessions", {}).values()):
            auth_provider = getattr(session, "auth_provider", None)
            secret_fn = getattr(auth_provider, "secret_values", None) or getattr(
                session, "secret_values", None
            )
            if callable(secret_fn):
                try:
                    secrets.extend(
                        str(v) for v in secret_fn() if isinstance(v, str) and len(v) >= 8
                    )
                except Exception as exc:
                    get_logger(__name__).debug(
                        "Skipping MCP HTTP session secret collection: %s", type(exc).__name__
                    )
                    continue
        if secrets:
            return LiteralSecretRedactor(secrets, min_length=8)
        return self._redactor

    @staticmethod
    def _is_cve_chain_id(chain_id: str) -> bool:
        return is_cve_chain_id(chain_id)

    def _resolve_workspace_path(self, raw_path: str) -> Path:
        raw = str(raw_path or "").strip()
        if not raw:
            raise ValueError("'workspace' path is required.")
        candidate = Path(raw).resolve()
        if self._allowed_roots is not None:
            if not any(
                candidate == root or root in candidate.parents for root in self._allowed_roots
            ):
                raise PermissionError(
                    f"Workspace path '{candidate}' is outside allowed MCP roots."
                )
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
                "verification.options.target_container may be used for dynamic CVE runtime "
                "verification."
            )
        return container

    def _get_or_create_http_session(self, ws_dir: Path, ws: Any) -> SandboxHttpSession:
        cache_key = str(ws_dir.resolve())
        existing = self._http_sessions.get(cache_key)
        if existing is not None:
            return existing
        if self._http_session_factory is not None:
            session = self._http_session_factory(ws)
        else:
            receipt_dir = ws_dir / "runs" / "mcp-receipts"
            session = build_workspace_http_session(ws, receipt_dir=receipt_dir)
        self._http_sessions[cache_key] = session
        return session

    # Compatibility delegation helpers preserved for direct callers and tests
    @staticmethod
    def _stateful_findings_path(ws: Any) -> Path:
        return stateful_findings_path(ws)

    @staticmethod
    def _serialize_stateful_node(node: SecurityNode) -> dict[str, Any]:
        return serialize_stateful_node(node)

    @staticmethod
    def _deserialize_stateful_node(raw: Any) -> SecurityNode | None:
        return deserialize_stateful_node(raw)

    @staticmethod
    def _relation_str(relation: RelationType | str) -> str:
        return relation_str(relation)

    @classmethod
    def _serialize_stateful_edge(cls, edge: SecurityEdge) -> dict[str, Any]:
        return serialize_stateful_edge(edge)

    @staticmethod
    def _deserialize_stateful_edge(raw: Any) -> SecurityEdge | None:
        return deserialize_stateful_edge(raw)

    def _load_stateful_state(self, ws: Any) -> tuple[list[SecurityNode], list[SecurityEdge]]:
        return load_stateful_state(ws)

    def _load_stateful_findings(self, ws: Any) -> list[SecurityNode]:
        nodes, _edges = load_stateful_state(ws)
        return nodes

    def _persist_stateful_state(
        self,
        ws: Any,
        nodes: list[SecurityNode],
        edges: list[SecurityEdge] | None = None,
    ) -> Path:
        path = persist_stateful_state(ws, self._stateful_findings_lock, nodes, edges)
        from wallfacer.cli.mcp.converge import _invalidate_pipeline_store

        _invalidate_pipeline_store(self, ws.root_dir)
        return path

    def _persist_stateful_finding(self, ws: Any, node: SecurityNode) -> Path:
        return self._persist_stateful_state(ws, [node])

    def _overlay_stateful_findings(self, ws: Any, store: SecurityGraph) -> None:
        overlay_stateful_findings(ws, store)

    def _serialize_chain_summary(self, chain: Any) -> dict[str, Any]:
        return serialize_chain_summary(chain)

    def _collect_stage_warnings(self, stage: str, batch_errors: dict[str, str]) -> list[str]:
        return [
            f"{stage}: {key}: {self._redactor.redact_text(str(batch_errors[key]))}"
            for key in sorted(batch_errors)
        ]

    @staticmethod
    def _serialize_choke_point(cp: ChokePointRecommendation) -> dict[str, Any]:
        return serialize_choke_point(cp)

    @staticmethod
    def _clamped_top_n(raw: Any, default: int = 5) -> int:
        return clamped_top_n(raw, default=default)

    @staticmethod
    def _asset_coverage_summary(store: SecurityGraph, project_id: str, exploration: Any) -> dict[str, Any]:
        return asset_coverage_summary(store, project_id, exploration)

    @staticmethod
    def _list_exploration_runs(workspace_root: str | Path) -> list[str]:
        return list_exploration_runs(workspace_root)

    def _redact_mapping_payload(self, mapping: dict[str, Any]) -> dict[str, Any]:
        return redact_mapping_payload(self._redactor, mapping)

    def _redact_payload(self, value: Any) -> Any:
        return redact_payload(self._redactor, value)

    def call_tool(self, name: str, arguments: dict[str, Any]) -> dict[str, Any]:
        """Dispatch an MCP tool invocation and return a redacted, JSON-safe dict."""
        ws_arg = arguments.get("workspace") or arguments.get("directory")
        result = self._dispatch_tool(name, arguments)
        active_redactor = self._build_redactor(ws_arg if isinstance(ws_arg, (str, Path)) else None)
        return redact_mapping_payload(active_redactor, result)

    def _dispatch_tool(self, name: str, arguments: dict[str, Any]) -> dict[str, Any]:
        dispatch_table: dict[str, Callable[[Any, dict[str, Any]], dict[str, Any]]] = {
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
        handler = dispatch_table.get(name)
        if handler is None:
            n5_result = dispatch_n5_tool(self, name, arguments)
            if n5_result is not None:
                return n5_result
            raise KeyError(f"Unknown MCP tool: {name!r}")
        return handler(self, arguments)

    def handle_message(self, request: dict[str, Any]) -> dict[str, Any] | None:
        return handle_mcp_message(self, request, tool_definitions=TOOL_DEFINITIONS)

    def serve_stdio(
        self,
        stdin: TextIO | None = None,
        stdout: TextIO | None = None,
    ) -> int:
        return serve_mcp_stdio(self, stdin=stdin, stdout=stdout)


__all__ = [
    "MCP_PROTOCOL_VERSION",
    "SERVER_NAME",
    "SERVER_VERSION",
    "TOOL_DEFINITIONS",
    "WallfacerMcpServer",
]
