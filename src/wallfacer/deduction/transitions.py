"""Compatibility shim: the typed attack-transition table now lives in `wallfacer.graph.transitions`.

Kept so `wallfacer.deduction.transitions` remains importable (N1-4, PRD §6.7).
"""

from __future__ import annotations

from wallfacer.graph.transitions import (
    Transition,
    is_backward_traversable,
    is_forward_traversable,
    non_traversable_relations,
    path_transition_weight,
    rank_paths_by_transition_weight,
    transition_for,
    transition_weight,
    typed_blast_radius_nodes,
    typed_path_node_ids,
)

__all__ = [
    "Transition",
    "is_backward_traversable",
    "is_forward_traversable",
    "non_traversable_relations",
    "path_transition_weight",
    "rank_paths_by_transition_weight",
    "transition_for",
    "transition_weight",
    "typed_blast_radius_nodes",
    "typed_path_node_ids",
]
