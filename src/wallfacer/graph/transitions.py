"""Typed attack-transition table (N1-4, PRD §6.7 / ARCH §4.4).

Traversal over the asset graph used to be a generic DFS over mixed context and
control edges, so a control-plane edge (a WAF *guards* a route, a host *has
baseline*) could be walked as if an attacker could "traverse" it, inflating the
blast radius and, with it, the Choke-Point candidate set and `cut_ratio`.

This module makes the traversal rules explicit. Each relation type is placed
in an allowlist with:

* whether it is traversable **forward** (attacker progress from a compromised
  node toward impact),
* whether it is traversable **backward** (entry -> ... -> anchor deduction),
* a deterministic **weight** used to rank paths (higher = stronger attack
  transition; 0 means "context only, never traversed").

The Choke-Point controllable-node candidate set must be derived from paths that
use only traversable transitions, so blast-radius over-approximation no longer
inflates `cut_ratio` / `cumulative_cut_ratio`.
"""

from __future__ import annotations

from collections.abc import Iterable, Sequence
from dataclasses import dataclass

from wallfacer.models import RelationType


def edge_rel_name(rel: RelationType | str) -> str:
    """Return the comparable name of a relation type.

    The same helper lives in ``deduction.engine_graph``; it is re-stated
    here so the graph layer can normalise a relation without importing the
    deduction package (dependency layering, AGENTS.md section 4).
    """
    return rel.value if isinstance(rel, RelationType) else str(rel)


#: Relation types that represent control/context posture, never an attacker
#: transition. They must not be traversed in either direction and carry no
#: Choke-Point weight.
_CONTEXT_ONLY: frozenset[str] = frozenset(
    {
        RelationType.MONITORED_BY.value,
        RelationType.DETECTED_BY.value,
        RelationType.HAS_BASELINE.value,
        RelationType.PROTECTED_BY.value,
        RelationType.HAS_RULE.value,
        RelationType.GUARDED_BY_AUTH.value,
        RelationType.OBSERVED_AS.value,
    }
)


@dataclass(frozen=True, slots=True)
class Transition:
    """One typed attack transition rule for a relation type."""

    relation: str
    forward: bool
    backward: bool
    weight: int
    description: str = ""

    @property
    def traversable(self) -> bool:
        return self.forward or self.backward


#: The typed attack-transition allowlist. Weights are deterministic integer
#: scores per edge; paths are ranked by the sum of their transition weights.
_TRANSITIONS: dict[str, Transition] = {
    RelationType.EXPOSES.value: Transition(
        RelationType.EXPOSES.value, True, True, 3, "entry exposes endpoint"
    ),
    RelationType.CALLS.value: Transition(
        RelationType.CALLS.value, True, True, 3, "endpoint calls sink"
    ),
    RelationType.EXPOSED_TO.value: Transition(
        RelationType.EXPOSED_TO.value, True, True, 3, "resource exposed to network"
    ),
    RelationType.ALLOWS_TRAFFIC.value: Transition(
        RelationType.ALLOWS_TRAFFIC.value, True, True, 2, "network allows traffic"
    ),
    RelationType.DEPLOYED_ON.value: Transition(
        RelationType.DEPLOYED_ON.value, True, True, 2, "workload deployed on host"
    ),
    RelationType.CAN_ACCESS.value: Transition(
        RelationType.CAN_ACCESS.value, True, True, 3, "identity can access resource"
    ),
    RelationType.ASSUMES_ROLE.value: Transition(
        RelationType.ASSUMES_ROLE.value, True, True, 2, "identity assumes role"
    ),
    RelationType.CAN_ASSUME_ROLE.value: Transition(
        RelationType.CAN_ASSUME_ROLE.value, True, True, 2, "identity can assume role"
    ),
    RelationType.HAS_VULNERABILITY.value: Transition(
        RelationType.HAS_VULNERABILITY.value, True, True, 3, "asset has vulnerability"
    ),
}

#: Control/context relations: never traversed.
for _rel in _CONTEXT_ONLY:
    _TRANSITIONS[_rel] = Transition(_rel, False, False, 0, "control context (not traversable)")


def transition_for(relation: str | RelationType) -> Transition:
    """Return the typed transition rule for `relation` (default: context-only)."""
    key = edge_rel_name(relation) if not isinstance(relation, str) else relation
    key = key or ""
    rule = _TRANSITIONS.get(key)
    if rule is not None:
        return rule
    return Transition(key, False, False, 0, "unknown relation (not traversable)")


def is_forward_traversable(relation: str | RelationType) -> bool:
    return transition_for(relation).forward


def is_backward_traversable(relation: str | RelationType) -> bool:
    return transition_for(relation).backward


def transition_weight(relation: str | RelationType) -> int:
    return transition_for(relation).weight


def path_transition_weight(relations: Iterable[str | RelationType]) -> int:
    """Sum the deterministic transition weights of a path's edge relations."""
    return sum(transition_weight(rel) for rel in relations)


def rank_paths_by_transition_weight(
    paths: Sequence[Sequence[str]],
    relations_by_path: Sequence[Sequence[str | RelationType]],
) -> list[tuple[list[str], int]]:
    """Deterministically rank paths by descending transition weight, then id order."""
    scored = [
        (list(path), path_transition_weight(rels))
        for path, rels in zip(paths, relations_by_path, strict=False)
    ]
    scored.sort(key=lambda item: (-item[1], item[0]))
    return scored


def non_traversable_relations(relations: Iterable[str | RelationType]) -> set[str]:
    """Return the relation types in `relations` that are not traversable in either direction."""
    return {edge_rel_name(rel) for rel in relations if not transition_for(rel).traversable}


def typed_blast_radius_nodes(
    store: GraphStore,
    anchor_id: str,
    project_id: str,
    *,
    min_confidence: float = 0.0,
    max_depth: int = 8,
) -> list[str]:
    """Forward-reachable node IDs via *traversable* transitions only (PRD §6.7).

    Unlike the generic over-approximated blast radius, a control-plane edge
    (a WAF *guards* a route, a host *has baseline*) is never walked as if an
    attacker could traverse it. The returned node IDs therefore reflect only
    nodes an attacker can actually progress to.
    """
    from collections import deque

    visited: set[str] = {anchor_id}
    ordered: list[str] = []
    queue: deque[tuple[str, int]] = deque([(anchor_id, 0)])
    while queue:
        current_id, depth = queue.popleft()
        if depth >= max_depth:
            continue
        for edge in store.outgoing(current_id, project_id=project_id):
            if edge.confidence < min_confidence or edge.target_id in visited:
                continue
            if not is_forward_traversable(edge.relation):
                continue
            visited.add(edge.target_id)
            ordered.append(edge.target_id)
            queue.append((edge.target_id, depth + 1))
    return ordered


def typed_path_node_ids(
    store: GraphStore,
    path_node_ids: Sequence[str],
    project_id: str,
    *,
    min_confidence: float = 0.0,
) -> list[str]:
    """Return the subset of `path_node_ids` joined by traversable transitions.

    A path node is kept only when the edge that connects it to the previous
    kept node is a traversable attack transition; this is the candidate set
    the Choke-Point ranking is allowed to draw from.
    """
    if not path_node_ids:
        return []
    kept: list[str] = [path_node_ids[0]]
    for prev, nxt in zip(path_node_ids, path_node_ids[1:], strict=False):
        traversable = False
        for edge in store.outgoing(prev, project_id=project_id):
            if edge.target_id == nxt and edge.confidence >= min_confidence:
                if is_forward_traversable(edge.relation):
                    traversable = True
                    break
        if not traversable:
            break
        kept.append(nxt)
    return kept


from typing import TYPE_CHECKING  # noqa: E402

if TYPE_CHECKING:  # pragma: no cover
    from wallfacer.graph import GraphStore


__all__ = [
    "Transition",
    "is_backward_traversable",
    "is_forward_traversable",
    "non_traversable_relations",
    "path_transition_weight",
    "typed_blast_radius_nodes",
    "typed_path_node_ids",
    "rank_paths_by_transition_weight",
    "transition_for",
    "transition_weight",
]
