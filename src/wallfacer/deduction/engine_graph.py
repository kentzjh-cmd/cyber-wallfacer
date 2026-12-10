"""Shared graph relation helpers for the Wallbreaker deduction engine.

The engine inspects the relation type of every edge it walks, so the relation
name is normalised in one place instead of being re-derived in each module.
"""

from __future__ import annotations

from wallfacer.models import RelationType


def edge_rel_name(rel: RelationType | str) -> str:
    """Return the comparable name of a relation type."""
    return rel.value if isinstance(rel, RelationType) else str(rel)


__all__ = [
    "edge_rel_name",
]
