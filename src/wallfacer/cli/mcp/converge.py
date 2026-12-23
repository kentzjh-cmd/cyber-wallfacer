"""Converge workflow family for MCP (N5-4)."""

from __future__ import annotations

CONVERGE_EXISTING_TOOLS: tuple[str, ...] = (
    "wallfacer_run_pipeline",
    "wallfacer_plan_choke_points",
    "wallfacer_verify_gate",
    "wallfacer_get_remediation_brief",
    "wallfacer_close_chain",
    "wallfacer_verify_cve_runtime",
)

__all__ = ["CONVERGE_EXISTING_TOOLS"]
