"""Modular MCP workflow families for Cyber Wallfacer (N5-4).

Groups all MCP tools into four Agent cognitive workflow families:

* **orient** — workspace discovery, warmup sync, coverage, gaps, and
  ``wallfacer_get_review_queue`` (anti-laziness).
* **inspect** — layer signals, exposure corridors, unconsumed signals, context
  queries, layered anchor verification, and sandbox requests.
* **assert_refute** — anti-hallucination graph write gates
  (``wallfacer_assert_finding``, ``wallfacer_assert_link``,
  ``wallfacer_refute_item``) backed by mechanical ``verify_layered_anchor()``.
* **converge** — reverse deduction pipeline, choke points, gate verification,
  remediation briefs, and chain closure.
"""

from __future__ import annotations

from typing import Any

from wallfacer.cli.mcp.assert_refute import (
    ASSERT_REFUTE_EXISTING_TOOLS,
    ASSERT_REFUTE_TOOL_DEFINITIONS,
    handle_assert_finding,
    handle_assert_link,
    handle_refute_item,
)
from wallfacer.cli.mcp.converge import (
    CONVERGE_EXISTING_TOOLS,
    CONVERGE_TOOL_DEFINITIONS,
    handle_cancel_chain_probes,
    handle_poll_sandbox_probes,
    handle_submit_sandbox_probe,
)
from wallfacer.cli.mcp.inspect import INSPECT_EXISTING_TOOLS
from wallfacer.cli.mcp.orient import (
    ORIENT_EXISTING_TOOLS,
    ORIENT_TOOL_DEFINITIONS,
    handle_get_review_queue,
)

TOOL_FAMILIES: dict[str, tuple[str, ...]] = {
    "orient": (
        *ORIENT_EXISTING_TOOLS,
        "wallfacer_get_review_queue",
    ),
    "inspect": INSPECT_EXISTING_TOOLS,
    "assert_refute": (
        *ASSERT_REFUTE_EXISTING_TOOLS,
        "wallfacer_assert_finding",
        "wallfacer_assert_link",
        "wallfacer_refute_item",
    ),
    "converge": (
        *CONVERGE_EXISTING_TOOLS,
        "wallfacer_submit_sandbox_probe",
        "wallfacer_poll_sandbox_probes",
        "wallfacer_cancel_chain_probes",
    ),
}

_TOOL_TO_FAMILY: dict[str, str] = {
    tool_name: family for family, tools in TOOL_FAMILIES.items() for tool_name in tools
}


def get_tool_family(tool_name: str) -> str | None:
    """Return the cognitive workflow family owning ``tool_name``."""
    return _TOOL_TO_FAMILY.get(tool_name)


def build_n5_tool_definitions() -> list[dict[str, Any]]:
    """Return the JSON-RPC tool schemas introduced by N5."""
    return [*ORIENT_TOOL_DEFINITIONS, *ASSERT_REFUTE_TOOL_DEFINITIONS, *CONVERGE_TOOL_DEFINITIONS]


def dispatch_n5_tool(
    server: Any,
    name: str,
    arguments: dict[str, Any],
) -> dict[str, Any] | None:
    """Dispatch an N5 tool call to its workflow subpackage, or return ``None``."""
    if name == "wallfacer_get_review_queue":
        return handle_get_review_queue(server, arguments)
    if name == "wallfacer_assert_finding":
        return handle_assert_finding(server, arguments)
    if name == "wallfacer_assert_link":
        return handle_assert_link(server, arguments)
    if name == "wallfacer_refute_item":
        return handle_refute_item(server, arguments)
    if name == "wallfacer_submit_sandbox_probe":
        return handle_submit_sandbox_probe(server, arguments)
    if name == "wallfacer_poll_sandbox_probes":
        return handle_poll_sandbox_probes(server, arguments)
    if name == "wallfacer_cancel_chain_probes":
        return handle_cancel_chain_probes(server, arguments)
    return None


__all__ = [
    "TOOL_FAMILIES",
    "build_n5_tool_definitions",
    "dispatch_n5_tool",
    "get_tool_family",
]
