"""Thin backward-compatibility shim for the modular ``wallfacer.cli.mcp`` server (P4-B).

All MCP schemas, handlers, protocol transport, and stateful store helpers now
live under ``src/wallfacer/cli/mcp/``. This module preserves public imports
(``WallfacerMcpServer``, ``TOOL_DEFINITIONS``, ``MCP_PROTOCOL_VERSION``,
``_is_cve_chain_id``) and ``build_workspace_sandbox`` monkeypatch points.
"""

from __future__ import annotations

from wallfacer.cli.mcp.protocol import (
    MCP_PROTOCOL_VERSION,
    SERVER_NAME,
    SERVER_VERSION,
)
from wallfacer.cli.mcp.protocol import is_cve_chain_id as _is_cve_chain_id
from wallfacer.cli.mcp.server import TOOL_DEFINITIONS, WallfacerMcpServer
from wallfacer.sandbox import build_workspace_sandbox

__all__ = [
    "MCP_PROTOCOL_VERSION",
    "SERVER_NAME",
    "SERVER_VERSION",
    "TOOL_DEFINITIONS",
    "WallfacerMcpServer",
    "_is_cve_chain_id",
    "build_workspace_sandbox",
]
