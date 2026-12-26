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
    _build_llm_client,
    _build_sandbox,
    _build_store,
    _close_chains,
    _merged_neo4j_env,
    _verify_chains,
)
from wallfacer.cli.commands.lab import handle_lab
from wallfacer.cli.commands.run import handle_auth_matrix, handle_pipeline
from wallfacer.cli.commands.source import _pull_live_source, _resolve_tls_options, handle_source
from wallfacer.cli.commands.workspace import (
    handle_binding,
    handle_graph,
    handle_serve,
    handle_workspace,
)

__all__ = [
    "_build_llm_client",
    "_build_sandbox",
    "_build_store",
    "_close_chains",
    "_merged_neo4j_env",
    "_pull_live_source",
    "_resolve_tls_options",
    "_verify_chains",
    "handle_auth_matrix",
    "handle_binding",
    "handle_discover",
    "handle_doctor",
    "handle_gaps",
    "handle_gate",
    "handle_graph",
    "handle_lab",
    "handle_mcp",
    "handle_onboard",
    "handle_pipeline",
    "handle_serve",
    "handle_skill",
    "handle_source",
    "handle_workspace",
]
