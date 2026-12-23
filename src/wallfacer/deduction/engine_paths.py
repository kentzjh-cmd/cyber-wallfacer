"""Path traversal helpers for the Wallbreaker deduction engine.

The engine walks the asset graph in both directions: backwards from an anchor
to the reachable entry points, and forwards from a compromised node to the
reachable impact. These helpers resolve the nodes of a path and collect the
control nodes (EDR, WAF, IAM) that sit on it.
"""

from __future__ import annotations

from collections.abc import Sequence

from wallfacer.deduction.engine_graph import edge_rel_name
from wallfacer.graph import GraphStore
from wallfacer.graph.transitions import is_forward_traversable
from wallfacer.models import NodeType, RelationType, ReviewStatus, SecurityEdge, SecurityNode

#: Backwards-compatible view of the typed attack-transition allowlist: any
#: relation that is not forward-traversable is "non-lateral" (N1-4, PRD §6.7).
_NON_LATERAL_RELATIONS: frozenset[str] = frozenset(
    {
        RelationType.MONITORED_BY.value,
        RelationType.DETECTED_BY.value,
        RelationType.HAS_BASELINE.value,
        RelationType.PROTECTED_BY.value,
        RelationType.HAS_RULE.value,
        RelationType.GUARDED_BY_AUTH.value,
    }
)


def _forward_traversable(relation: str | RelationType) -> bool:
    """Return True when `relation` is an allowlisted typed attack transition (forward)."""
    return is_forward_traversable(relation)


def dedupe_nodes(nodes: Sequence[SecurityNode]) -> list[SecurityNode]:
    by_id: dict[str, SecurityNode] = {}
    for node in nodes:
        by_id.setdefault(node.node_id, node)
    return sorted(by_id.values(), key=lambda n: n.node_id)


def resolve_nodes(
    store: GraphStore,
    node_ids: Sequence[str],
    project_id: str,
) -> list[SecurityNode]:
    resolved: list[SecurityNode] = []
    for nid in node_ids:
        node = store.get_node(nid, project_id=project_id)
        if node is not None:
            resolved.append(node)
    return resolved


def collect_path_control_nodes(
    store: GraphStore,
    path_nodes: Sequence[SecurityNode],
    project_id: str,
    *,
    min_confidence: float,
    max_deploy_hops: int = 3,
) -> list[SecurityNode]:
    merged: dict[str, SecurityNode] = {n.node_id: n for n in path_nodes}
    queue: list[tuple[SecurityNode, int]] = [(node, 0) for node in path_nodes]
    visited_deploy: set[str] = {node.node_id for node in path_nodes}
    idx = 0
    while idx < len(queue):
        node, depth = queue[idx]
        idx += 1
        for edge in store.outgoing(node.node_id, project_id=project_id):
            if edge.confidence < min_confidence:
                continue
            rel = edge_rel_name(edge.relation)
            if rel in (
                RelationType.MONITORED_BY.value,
                RelationType.HAS_BASELINE.value,
                RelationType.DEPLOYED_ON.value,
                RelationType.PROTECTED_BY.value,
            ):
                target = store.get_node(edge.target_id, project_id=project_id)
                if target is None:
                    continue
                merged.setdefault(target.node_id, target)
                if (
                    rel == RelationType.DEPLOYED_ON.value
                    and depth < max_deploy_hops
                    and target.node_id not in visited_deploy
                ):
                    visited_deploy.add(target.node_id)
                    queue.append((target, depth + 1))
    return sorted(merged.values(), key=lambda n: n.node_id)


def find_forward_paths(
    store: GraphStore,
    start_id: str,
    project_id: str,
    *,
    max_depth: int = 8,
    min_confidence: float,
    max_paths: int = 256,
) -> list[list[str]]:
    results: list[list[str]] = []

    def _dfs(current_id: str, path: list[str], depth: int) -> None:
        if len(results) >= max_paths:
            return
        out_edges = [
            edge
            for edge in store.outgoing(current_id, project_id=project_id)
            if edge.confidence >= min_confidence
            and edge.review_status is not ReviewStatus.REFUTED
            and edge.target_id not in path
            and _forward_traversable(edge.relation)
            and edge_rel_name(edge.relation) not in _NON_LATERAL_RELATIONS
        ]
        next_ids = sorted({edge.target_id for edge in out_edges})
        if not next_ids or depth >= max_depth:
            if len(path) > 1:
                results.append(list(path))
            return
        for next_id in next_ids:
            if len(results) >= max_paths:
                return
            _dfs(next_id, [*path, next_id], depth + 1)

    _dfs(start_id, [start_id], 0)
    return results


def collect_path_edges(
    store: GraphStore,
    path: Sequence[str],
    project_id: str,
    *,
    min_confidence: float,
) -> list[SecurityEdge]:
    """Return all qualifying directed edges connecting consecutive nodes along ``path``."""
    matched: list[SecurityEdge] = []
    for idx in range(len(path) - 1):
        src_id = path[idx]
        dst_id = path[idx + 1]
        step_edges = [
            edge
            for edge in store.outgoing(src_id, project_id=project_id)
            if (
                edge.target_id == dst_id
                and edge.confidence >= min_confidence
                and edge.review_status is not ReviewStatus.REFUTED
            )
        ]
        step_edges.sort(key=lambda e: (edge_rel_name(e.relation), e.target_id))
        matched.extend(step_edges)
    return matched


def detect_identity_pivots(
    path_nodes: Sequence[SecurityNode],
    path_edges: Sequence[SecurityEdge],
) -> tuple[list[SecurityNode], list[SecurityEdge]]:
    """Return ``(pivoted_roles, pivot_edges)`` when ``path`` transitions between identities.

    An Identity Pivot occurs when a path traverses ``CAN_ASSUME_ROLE`` or transitions
    from one ``IAM_ROLE`` node to another ``IAM_ROLE`` node (e.g., cross-account or
    chained role assumption).
    """
    node_by_id = {n.node_id: n for n in path_nodes}
    pivot_edges: list[SecurityEdge] = []
    target_roles: dict[str, SecurityNode] = {}
    for edge in path_edges:
        rel = edge_rel_name(edge.relation)
        src = node_by_id.get(edge.source_id)
        dst = node_by_id.get(edge.target_id)
        if dst is None:
            continue
        is_role_to_role = (
            src is not None
            and src.node_type == NodeType.IAM_ROLE
            and dst.node_type == NodeType.IAM_ROLE
        )
        is_explicit_assume = (
            rel == RelationType.CAN_ASSUME_ROLE.value and dst.node_type == NodeType.IAM_ROLE
        )
        if is_role_to_role or is_explicit_assume:
            pivot_edges.append(edge)
            target_roles[dst.node_id] = dst
    return [target_roles[nid] for nid in sorted(target_roles)], pivot_edges


__all__ = [
    "collect_path_control_nodes",
    "collect_path_edges",
    "dedupe_nodes",
    "detect_identity_pivots",
    "find_forward_paths",
    "resolve_nodes",
]
