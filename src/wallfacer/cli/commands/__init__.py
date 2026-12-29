"""Domain-grouped CLI command handlers and shared runtime helpers."""

from __future__ import annotations

from wallfacer.cli.commands.agent import (
    handle_discover,
    handle_doctor,
    handle_gaps,
    handle_gate,
    handle_mcp,
    handle_onboard,
    handle_skill,
)
from wallfacer.cli.commands.common import (
    _build_store,
    _merged_neo4j_env,
    _verify_chains,
    build_llm_client,
    build_sandbox,
    close_chains,
)
from wallfacer.cli.commands.export import handle_export
from wallfacer.cli.commands.run import handle_auth_matrix, handle_pipeline
from wallfacer.cli.commands.source import handle_source, pull_live_source, resolve_tls_options
from wallfacer.cli.commands.workspace import (
    handle_binding,
    handle_graph,
    handle_workspace,
)

__all__ = [
    "build_llm_client",
    "build_sandbox",
    "_build_store",
    "close_chains",
    "_merged_neo4j_env",
    "pull_live_source",
    "resolve_tls_options",
    "_verify_chains",
    "handle_auth_matrix",
    "handle_binding",
    "handle_discover",
    "handle_doctor",
    "handle_export",
    "handle_gaps",
    "handle_gate",
    "handle_graph",
    "handle_mcp",
    "handle_onboard",
    "handle_pipeline",
    "handle_skill",
    "handle_source",
    "handle_workspace",
]
