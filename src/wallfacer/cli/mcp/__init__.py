"""Modular MCP workflow families for Cyber Wallfacer (N5-4)."""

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
from wallfacer.cli.mcp.orient import ORIENT_EXISTING_TOOLS, handle_get_review_queue

_INSPECT_EXISTING_TOOLS: tuple[str, ...] = (
    "wallfacer_layer_signals",
    "wallfacer_exposure_corridors",
    "wallfacer_unconsumed_signals",
    "wallfacer_context_query",
    "wallfacer_verify_layered_anchor",
    "wallfacer_sandbox_request",
    "wallfacer_sandbox_diff_request",
    "wallfacer_sandbox_session_reset",
)

TOOL_FAMILIES: dict[str, tuple[str, ...]] = {
    "orient": ("wallfacer_workspace", "wallfacer_orient"),
    "inspect": ("wallfacer_graph_query", "wallfacer_verify_anchor", "wallfacer_sandbox_http"),
    "assert_refute": ("wallfacer_graph_write",),
    "converge": ("wallfacer_run_pipeline", "wallfacer_plan_choke_points", "wallfacer_sandbox_probe", "wallfacer_closure"),
}

_TOOL_TO_FAMILY: dict[str, str] = {
    **{t: "orient" for t in (*ORIENT_EXISTING_TOOLS, "wallfacer_get_review_queue")},
    **{t: "inspect" for t in _INSPECT_EXISTING_TOOLS},
    **{t: "assert_refute" for t in (*ASSERT_REFUTE_EXISTING_TOOLS, "wallfacer_assert_finding", "wallfacer_assert_link", "wallfacer_refute_item")},
    **{t: "converge" for t in (*CONVERGE_EXISTING_TOOLS, "wallfacer_submit_sandbox_probe", "wallfacer_poll_sandbox_probes", "wallfacer_cancel_chain_probes")},
    **{tool_name: family for family, tools in TOOL_FAMILIES.items() for tool_name in tools},
}


def get_tool_family(tool_name: str) -> str | None:
    """Return the cognitive workflow family owning ``tool_name`` (canonical or legacy alias)."""
    return _TOOL_TO_FAMILY.get(tool_name)


def dispatch_n5_tool(server: Any, name: str, arguments: dict[str, Any]) -> dict[str, Any] | None:
    """Dispatch an N5 tool call to its workflow handler, or return ``None``."""
    handlers = {
        "wallfacer_get_review_queue": handle_get_review_queue,
        "wallfacer_assert_finding": handle_assert_finding,
        "wallfacer_assert_link": handle_assert_link,
        "wallfacer_refute_item": handle_refute_item,
        "wallfacer_submit_sandbox_probe": handle_submit_sandbox_probe,
        "wallfacer_poll_sandbox_probes": handle_poll_sandbox_probes,
        "wallfacer_cancel_chain_probes": handle_cancel_chain_probes,
    }
    handler = handlers.get(name)
    return handler(server, arguments) if handler is not None else None


__all__ = ["TOOL_FAMILIES", "dispatch_n5_tool", "get_tool_family"]
