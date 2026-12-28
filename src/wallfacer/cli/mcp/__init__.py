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
    handle_assert_finding,
    handle_assert_link,
    handle_refute_item,
)
from wallfacer.cli.mcp.converge import (
    CONVERGE_EXISTING_TOOLS,
    handle_cancel_chain_probes,
    handle_poll_sandbox_probes,
    handle_submit_sandbox_probe,
)
from wallfacer.cli.mcp.inspect import INSPECT_EXISTING_TOOLS
from wallfacer.cli.mcp.orient import (
    ORIENT_EXISTING_TOOLS,
    handle_get_review_queue,
)

# Canonical 10-tool cognitive families (Phase 4)
TOOL_FAMILIES: dict[str, tuple[str, ...]] = {
    "orient": (
        "wallfacer_workspace",
        "wallfacer_orient",
    ),
    "inspect": (
        "wallfacer_graph_query",
        "wallfacer_verify_anchor",
        "wallfacer_sandbox_http",
    ),
    "assert_refute": (
        "wallfacer_graph_write",
    ),
    "converge": (
        "wallfacer_run_pipeline",
        "wallfacer_plan_choke_points",
        "wallfacer_sandbox_probe",
        "wallfacer_closure",
    ),
}

_LEGACY_TOOL_TO_FAMILY: dict[str, str] = {
    **{t: "orient" for t in (*ORIENT_EXISTING_TOOLS, "wallfacer_get_review_queue")},
    **{t: "inspect" for t in INSPECT_EXISTING_TOOLS},
    **{
        t: "assert_refute"
        for t in (
            *ASSERT_REFUTE_EXISTING_TOOLS,
            "wallfacer_assert_finding",
            "wallfacer_assert_link",
            "wallfacer_refute_item",
        )
    },
    **{
        t: "converge"
        for t in (
            *CONVERGE_EXISTING_TOOLS,
            "wallfacer_submit_sandbox_probe",
            "wallfacer_poll_sandbox_probes",
            "wallfacer_cancel_chain_probes",
        )
    },
}

_TOOL_TO_FAMILY: dict[str, str] = {
    **_LEGACY_TOOL_TO_FAMILY,
    **{tool_name: family for family, tools in TOOL_FAMILIES.items() for tool_name in tools},
}


def get_tool_family(tool_name: str) -> str | None:
    """Return the cognitive workflow family owning ``tool_name`` (canonical or legacy alias)."""
    return _TOOL_TO_FAMILY.get(tool_name)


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
    "dispatch_n5_tool",
    "get_tool_family",
]
