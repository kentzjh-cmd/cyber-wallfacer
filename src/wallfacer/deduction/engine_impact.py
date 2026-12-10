"""Blast-radius and impact assessment for the Wallbreaker deduction engine.

The blast radius is the set of nodes that a compromised anchor can reach, and
the impact level is derived from the kind of node it reaches: a crown jewel is
critical, a cloud resource or a privileged IAM role is high, a privileged
runtime is medium.
"""

from __future__ import annotations

from wallfacer.deduction.engine_graph import edge_rel_name
from wallfacer.graph import GraphStore
from wallfacer.models import ImpactLevel, NodeType, RelationType, SecurityNode


def is_privileged_iam(node: SecurityNode) -> bool:
    """Return True if an IAM_ROLE node grants admin or wildcard privileges."""
    if bool(node.attributes.get("is_admin")):
        return True
    perms = node.attributes.get("permissions", [])
    if isinstance(perms, (list, tuple, set)):
        for perm in perms:
            if isinstance(perm, str) and ("*" in perm or "admin" in perm.lower()):
                return True
    return False


def assess_impact(blast_nodes: list[SecurityNode]) -> tuple[ImpactLevel, list[str]]:
    """Compute blast-radius ImpactLevel and reachable CROWN_JEWEL IDs."""
    crown_jewels = sorted(
        n.node_id for n in blast_nodes if n.node_type == NodeType.CROWN_JEWEL
    )
    if crown_jewels:
        return ImpactLevel.CRITICAL, crown_jewels

    cloud_resources = [n for n in blast_nodes if n.node_type == NodeType.CLOUD_RESOURCE]
    iam_roles = [n for n in blast_nodes if n.node_type == NodeType.IAM_ROLE]
    if cloud_resources or any(is_privileged_iam(r) for r in iam_roles):
        return ImpactLevel.HIGH, []

    runtimes = [n for n in blast_nodes if n.node_type in (NodeType.CONTAINER, NodeType.HOST)]
    if any(bool(rt.attributes.get("privileged")) for rt in runtimes):
        return ImpactLevel.MEDIUM, []

    return ImpactLevel.LOW, []


def collect_blast_radius(
    store: GraphStore,
    anchor_node_id: str,
    project_id: str,
    *,
    min_confidence: float,
) -> list[SecurityNode]:
    merged: dict[str, SecurityNode] = {}
    for node in store.find_blast_radius(
        anchor_node_id,
        project_id=project_id,
        min_confidence=min_confidence,
    ):
        merged[node.node_id] = node

    # Include blast radius attached to calling endpoints (DEPLOYED_ON on endpoint)
    for edge in store.incoming(anchor_node_id, project_id=project_id):
        if edge.confidence >= min_confidence and edge_rel_name(edge.relation) == RelationType.CALLS.value:
            for node in store.find_blast_radius(
                edge.source_id,
                project_id=project_id,
                min_confidence=min_confidence,
            ):
                if node.node_id != anchor_node_id:
                    merged.setdefault(node.node_id, node)
    return sorted(merged.values(), key=lambda n: n.node_id)


__all__ = [
    "assess_impact",
    "collect_blast_radius",
    "is_privileged_iam",
]
