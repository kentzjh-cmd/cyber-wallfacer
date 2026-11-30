"""Wallbreaker (破壁人): backward-chaining attack-path deduction and pruning engine."""

from __future__ import annotations

from typing import Protocol

from wallfacer.graph import SecurityGraph
from wallfacer.models import AttackChain


class DeductionEngine(Protocol):
    """Contract for backward-chaining deduction from target sinks or vulnerabilities."""

    def deduce_chains(self, graph: SecurityGraph, target_node_id: str) -> list[AttackChain]:
        """Trace candidate attack chains backward from ``target_node_id`` and evaluate gates."""
        ...
