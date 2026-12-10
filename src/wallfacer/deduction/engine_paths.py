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
from wallfacer.models import RelationType, SecurityNode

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
) -> list[SecurityNode]:
    merged: dict[str, SecurityNode] = {n.node_id: n for n in path_nodes}
    for node in path_nodes:
        for edge in store.outgoing(node.node_id, project_id=project_id):
            if edge.confidence < min_confidence:
                continue
            if edge_rel_name(edge.relation) in (
                RelationType.MONITORED_BY.value,
                RelationType.HAS_BASELINE.value,
                RelationType.DEPLOYED_ON.value,
            ):
                target = store.get_node(edge.target_id, project_id=project_id)
                if target is not None:
                    merged.setdefault(target.node_id, target)
    return sorted(merged.values(), key=lambda n: n.node_id)


def find_forward_paths(
    store: GraphStore,
    start_id: str,
    project_id: str,
    *,
    max_depth: int = 8,
    min_confidence: float,
) -> list[list[str]]:
    results: list[list[str]] = []

    def _dfs(current_id: str, path: list[str], depth: int) -> None:
        out_edges = [
            edge
            for edge in store.outgoing(current_id, project_id=project_id)
            if edge.confidence >= min_confidence
            and edge.target_id not in path
            and edge_rel_name(edge.relation) not in _NON_LATERAL_RELATIONS
        ]
        out_edges.sort(key=lambda e: (e.target_id, edge_rel_name(e.relation)))
        if not out_edges or depth >= max_depth:
            if len(path) > 1:
                results.append(list(path))
            return
        for edge in out_edges:
            _dfs(edge.target_id, [*path, edge.target_id], depth + 1)

    _dfs(start_id, [start_id], 0)
    return results


__all__ = [
    "collect_path_control_nodes",
    "dedupe_nodes",
    "find_forward_paths",
    "resolve_nodes",
]
