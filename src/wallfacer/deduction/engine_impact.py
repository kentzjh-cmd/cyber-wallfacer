"""Blast-radius and impact assessment for the Wallbreaker deduction engine.

The blast radius is the set of nodes that a compromised anchor can reach, and
the impact level is derived from the kind of node it reaches: a crown jewel is
critical, a cloud resource or a privileged IAM role is high, a privileged
runtime is medium.
"""

from __future__ import annotations

from collections.abc import Sequence

from wallfacer.deduction.engine_graph import edge_rel_name
from wallfacer.graph import GraphStore
from wallfacer.graph.transitions import typed_blast_radius_nodes
from wallfacer.models import ImpactLevel, NodeType, RelationType, SecurityNode

_IMPACT_RANK: dict[ImpactLevel, int] = {
    ImpactLevel.LOW: 1,
    ImpactLevel.MEDIUM: 2,
    ImpactLevel.HIGH: 3,
    ImpactLevel.CRITICAL: 4,
}

_HIGH_SENSITIVITY = frozenset({"critical", "crown", "crown_jewel"})
_MEDIUM_HIGH_SENSITIVITY = frozenset({"high", "secret"})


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


def grade_high_value_target(node: SecurityNode) -> ImpactLevel | None:
    """Grade one node's high-value impact contribution, returning None if neutral."""
    if node.node_type == NodeType.CROWN_JEWEL:
        return ImpactLevel.CRITICAL
    sensitivity = str(
        node.attributes.get("sensitivity")
        or node.attributes.get("criticality")
        or ""
    ).strip().lower()
    if bool(node.attributes.get("high_value")) or sensitivity in _HIGH_SENSITIVITY:
        return ImpactLevel.CRITICAL
    if sensitivity in _MEDIUM_HIGH_SENSITIVITY:
        return ImpactLevel.HIGH
    if node.node_type == NodeType.CLOUD_RESOURCE:
        return ImpactLevel.HIGH
    if node.node_type == NodeType.IAM_ROLE and is_privileged_iam(node):
        return ImpactLevel.HIGH
    if node.node_type in (NodeType.CONTAINER, NodeType.HOST) and bool(
        node.attributes.get("privileged")
    ):
        return ImpactLevel.MEDIUM
    return None


def assess_impact(
    blast_nodes: list[SecurityNode],
    *,
    high_value_ids: Sequence[str] = (),
) -> tuple[ImpactLevel, list[str]]:
    """Grade blast-radius impact across high-value targets and return Crown Jewel IDs.

    The previous binary check returned ``CRITICAL`` only when a ``CROWN_JEWEL``
    node was present. Impact is now the highest grade contributed by any node,
    honoring explicit sensitivity attributes and declared high-value target IDs.
    """
    declared = {str(nid) for nid in high_value_ids if str(nid).strip()}
    crown_jewels = sorted(
        n.node_id
        for n in blast_nodes
        if n.node_type == NodeType.CROWN_JEWEL or n.node_id in declared
    )
    best = ImpactLevel.LOW
    for node in blast_nodes:
        grade = ImpactLevel.CRITICAL if node.node_id in declared else grade_high_value_target(node)
        if grade is not None and _IMPACT_RANK[grade] > _IMPACT_RANK[best]:
            best = grade
    return best, crown_jewels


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


def collect_typed_blast_radius(
    store: GraphStore,
    anchor_node_id: str,
    project_id: str,
    *,
    min_confidence: float,
) -> list[SecurityNode]:
    """Return the typed attack-transition blast radius (N1-4, PRD §6.7).

    Only nodes reachable by traversable attack transitions count; control-plane
    context edges (a WAF *guards* a route, a host *has baseline*) do not inflate
    the reachable impact.
    """
    ids = typed_blast_radius_nodes(
        store, anchor_node_id, project_id, min_confidence=min_confidence
    )
    nodes: list[SecurityNode] = []
    for nid in ids:
        node = store.get_node(nid, project_id=project_id)
        if node is not None:
            nodes.append(node)
    return sorted(nodes, key=lambda n: n.node_id)


__all__ = [
    "assess_impact",
    "collect_blast_radius",
    "collect_typed_blast_radius",
    "is_privileged_iam",
]
