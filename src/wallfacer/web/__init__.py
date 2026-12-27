"""Localhost Web workbench contracts bound strictly to loopback for workspace UX."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class WebServerConfig:
    """Configuration for the local Cyber Wallfacer workspace workbench."""

    host: str = "127.0.0.1"
    port: int = 8765
    open_browser: bool = True
    allowed_workspace_roots: tuple[str, ...] = ()
    max_body_bytes: int = 1_048_576
    max_concurrent_jobs: int = 4
    max_stored_runs: int = 100
    read_only: bool = False


WEB_API_ROUTES: tuple[tuple[str, str, str], ...] = (
    ("GET", "/api/connectors/catalog", "List supported multi-provider connectors"),
    ("GET", "/api/workspaces", "List configured project workspaces"),
    ("POST", "/api/workspaces", "Create or initialize a project workspace"),
    ("GET", "/api/workspaces/{project_id}/status", "Get source health, graph metrics, and chain summary"),
    ("POST", "/api/workspaces/{project_id}/sources", "Register or update a data source configuration"),
    ("POST", "/api/workspaces/{project_id}/sources/check", "Test read-only connectivity or snapshot readability"),
    ("POST", "/api/workspaces/{project_id}/bindings", "Register or update a code-to-cloud deployment binding"),
    ("POST", "/api/workspaces/{project_id}/sync", "Synchronize sources into the persistent graph store"),
    ("POST", "/api/workspaces/{project_id}/align", "Run deterministic cross-layer entity alignment"),
    ("POST", "/api/workspaces/{project_id}/audit", "Run source-code AST and local-agent code audit"),
    ("POST", "/api/workspaces/{project_id}/deduce", "Trigger P1->P2->P3 Wallbreaker deduction"),
    ("POST", "/api/workspaces/{project_id}/verify", "Trigger dual-container sandbox verification"),
    ("POST", "/api/workspaces/{project_id}/collaborate", "Start legacy dual-agent collaboration job"),
    ("POST", "/api/workspaces/{project_id}/close", "Plan remediations and run sandbox proof-of-closure"),
    ("POST", "/api/workspaces/{project_id}/edges/override", "Apply manual cross-layer edge override"),
    ("GET", "/api/workspaces/{project_id}/coverage", "Get 5-layer coverage and gap summary"),
    ("GET", "/api/workspaces/{project_id}/lineage", "Get exploration lineage graph"),
    ("GET", "/api/workspaces/{project_id}/context-matrix", "Get cross-layer context matrix"),
    ("GET", "/api/workspaces/{project_id}/choke-points", "Get ranked advisory choke-point recommendations"),
    ("GET", "/api/workspaces/{project_id}/sarif", "Export deduced attack chains in SARIF 2.1.0 format"),
    ("GET", "/api/workspaces/{project_id}/runs", "List live and historical persisted runs for the workspace"),
    ("GET", "/api/workspaces/{project_id}/runs/{run_id}", "Get full progress, timeline, and attack chains for a run"),
    ("GET", "/api/workspaces/{project_id}/runs/{run_id}/lineage", "Get exploration lineage for a historical run"),
    ("GET", "/api/workspaces/{project_id}/runs/{run_id}/sarif", "Export SARIF 2.1.0 report for a specific historical run"),
    ("GET", "/api/workspaces/{project_id}/events", "Server-Sent Events stream for live run progress updates"),
)


from wallfacer.web.server import WorkbenchState, create_workbench_server  # noqa: E402

__all__ = [
    "WEB_API_ROUTES",
    "WebServerConfig",
    "WorkbenchState",
    "create_workbench_server",
]
