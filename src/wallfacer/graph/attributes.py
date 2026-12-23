"""Layer-aware attribute and evidence merge policy for the security graph.

Phase 0 writes findings into the same graph from three directions: the
deterministic collectors (SARIF / AST), the LLM code-audit agent, and human
review. A deterministic re-scan replaces the scanner's facts, but it must
**not** erase a review verdict, a hypothesis, or the evidence trail that
explains why a finding was kept or dismissed.

The merge policy is therefore expressed in terms of **ownership**:

* every attribute key is owned by exactly one layer
  (:class:`wallfacer.models.AttrLayer`);
* a write may replace a key only if it owns that key, or if nobody owns it yet;
* evidence is **additive** — items from different sources accumulate on the
  same node instead of overwriting each other.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from typing import Any

from wallfacer.models import AttrLayer, Evidence, ReviewStatus, SecurityNode

DEFAULT_LAYER = AttrLayer.DETERMINISTIC.value
"""Layer assumed for attributes whose owner is not declared by the writer."""


def resolve_owners(
    attributes: Mapping[str, Any],
    declared: Mapping[str, str] | None = None,
    default_layer: str = DEFAULT_LAYER,
) -> dict[str, str]:
    """Return the owner map for ``attributes``, honouring explicitly declared owners."""
    owners: dict[str, str] = {}
    for key in attributes:
        owner = (declared or {}).get(key)
        owners[key] = owner if owner else default_layer
    return owners


def merge_attributes(
    existing: Mapping[str, Any],
    existing_owners: Mapping[str, str],
    incoming: Mapping[str, Any],
    incoming_owners: Mapping[str, str] | None = None,
) -> tuple[dict[str, Any], dict[str, str]]:
    """Merge ``incoming`` attributes into ``existing`` respecting layer ownership.

    Returns the merged attribute map and the merged owner map. A key owned by a
    different layer than the writer is left untouched — that is precisely what
    keeps an LLM review or a human verdict alive across a deterministic
    re-scan.
    """
    merged = dict(existing)
    owners = resolve_owners(existing, existing_owners)
    declared = incoming_owners or {}
    for key, value in incoming.items():
        owner = declared.get(key) or DEFAULT_LAYER
        current = owners.get(key)
        if current is None or current == owner or owner == AttrLayer.MANUAL.value:
            merged[key] = value
            owners[key] = owner
    return merged, owners


def merge_evidence(
    existing: Iterable[Evidence],
    incoming: Iterable[Evidence],
) -> tuple[Evidence, ...]:
    """Union two evidence collections, de-duplicated by source, location, and summary."""
    merged: list[Evidence] = []
    seen_index: dict[tuple[str, str, str], int] = {}
    for item in (*tuple(existing), *tuple(incoming)):
        key = (item.source, item.location, item.summary)
        existing_idx = seen_index.get(key)
        if existing_idx is not None:
            if merged[existing_idx].raw_ref is None and item.raw_ref is not None:
                merged[existing_idx] = Evidence(
                    source=merged[existing_idx].source,
                    location=merged[existing_idx].location,
                    summary=merged[existing_idx].summary,
                    raw_ref=item.raw_ref,
                )
            continue
        seen_index[key] = len(merged)
        merged.append(item)
    return tuple(merged)


def merge_layered_anchors(
    existing: Iterable[Mapping[str, Any]],
    incoming: Iterable[Mapping[str, Any]],
) -> tuple[dict[str, Any], ...]:
    """Union two serialized ``LayeredAnchor`` sequences, de-duplicated by key."""
    merged: list[dict[str, Any]] = []
    seen: set[tuple[str, str, str, str]] = set()
    for item in (*tuple(existing), *tuple(incoming)):
        if not isinstance(item, Mapping):
            continue
        copy = dict(item)
        key = (
            str(copy.get("layer", "")),
            str(copy.get("kind", "")),
            str(copy.get("ref", "")),
            str(copy.get("fingerprint", "")),
        )
        if key in seen:
            continue
        seen.add(key)
        merged.append(copy)
    return tuple(merged)


def is_suppressed(node: SecurityNode) -> bool:
    """Return True when a node was explicitly dismissed by a review layer.

    ``suppressed`` is the explicit signal written by the review tooling;
    ``false_positive`` is kept as a compatibility alias for older graphs;
    ``review_status == REFUTED`` is the N5-1 anchored refutation state.
    """
    if node.review_status is ReviewStatus.REFUTED:
        return True
    attributes = node.attributes
    return bool(attributes.get("suppressed") or attributes.get("false_positive"))


def is_stale_snapshot(node: SecurityNode) -> bool:
    """Return True when a collector node vanished in a subsequent source sync."""
    return bool(node.attributes.get("stale_snapshot"))


def is_active_sink(node: SecurityNode) -> bool:
    """Return True when a sink is neither review-suppressed nor stale from an older snapshot."""
    return not is_suppressed(node) and not is_stale_snapshot(node)


__all__ = [
    "DEFAULT_LAYER",
    "is_active_sink",
    "is_stale_snapshot",
    "is_suppressed",
    "merge_attributes",
    "merge_evidence",
    "merge_layered_anchors",
    "resolve_owners",
]
