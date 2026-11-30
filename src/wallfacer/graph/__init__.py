"""Unified security graph store and cross-layer entity resolution."""

from __future__ import annotations

from wallfacer.models import SecurityEdge, SecurityNode


class SecurityGraph:
    """In-memory prototype graph supporting cross-layer node and edge indexing."""

    def __init__(self) -> None:
        self.nodes: dict[str, SecurityNode] = {}
        self.edges: list[SecurityEdge] = []

    def add_node(self, node: SecurityNode) -> None:
        """Register or update a node in the security graph."""
        self.nodes[node.node_id] = node

    def add_edge(self, edge: SecurityEdge) -> None:
        """Register a directed relationship between two nodes."""
        self.edges.append(edge)

    def incoming(self, target_id: str) -> list[SecurityEdge]:
        """Return all edges pointing into ``target_id`` for backward traversal."""
        return [edge for edge in self.edges if edge.target_id == target_id]

    def outgoing(self, source_id: str) -> list[SecurityEdge]:
        """Return all edges originating from ``source_id`` for blast-radius analysis."""
        return [edge for edge in self.edges if edge.source_id == source_id]
