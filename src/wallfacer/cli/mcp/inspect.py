"""Inspect workflow family for MCP (N5-4 / P4-B)."""

from __future__ import annotations

INSPECT_EXISTING_TOOLS: tuple[str, ...] = (
    "wallfacer_get_priority_frontier",
    "wallfacer_layer_signals",
    "wallfacer_exposure_corridors",
    "wallfacer_unconsumed_signals",
    "wallfacer_context_query",
    "wallfacer_verify_layered_anchor",
    "wallfacer_sandbox_request",
    "wallfacer_sandbox_diff_request",
    "wallfacer_sandbox_session_reset",
)

__all__ = ["INSPECT_EXISTING_TOOLS"]
