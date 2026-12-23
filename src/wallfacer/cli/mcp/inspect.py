"""Inspect workflow family for MCP (N5-4)."""

from __future__ import annotations

INSPECT_EXISTING_TOOLS: tuple[str, ...] = (
    "wallfacer_layer_signals",
    "wallfacer_exposure_corridors",
    "wallfacer_unconsumed_signals",
    "wallfacer_context_query",
    "wallfacer_verify_layered_anchor",
    "wallfacer_sandbox_request",
    "wallfacer_sandbox_session_reset",
)

__all__ = ["INSPECT_EXISTING_TOOLS"]
