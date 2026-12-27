"""Pure-stdlib JSON graph snapshot persistence and stale-review invalidation (N5-1).

Provides workspace-local persistence for the dual-source ``SecurityGraph``
across MCP sessions without introducing SQLite or third-party dependencies.
The snapshot preserves node/edge ``provenance``, ``review_status``,
``layered_anchors``, ``evidence``, ``attr_owners``, ``origin``, ``confidence``,
and ``requires_all`` fields.

When referenced files change on disk, :func:`invalidate_stale_reviews` re-checks
file-backed ``LayeredAnchor`` entries (``code_quote`` / ``config_quote``) and
reverts ``confirmed`` or ``refuted`` items back to ``unreviewed`` so stale
refutations never silently mask newly introduced risks.
"""

from __future__ import annotations

import json
import os
import threading
from pathlib import Path
from typing import Any

from wallfacer.graph import SecurityGraph
from wallfacer.models import (
    ControlLayer,
    EdgeOrigin,
    Evidence,
    GraphProvenance,
    NodeType,
    RelationType,
    ReviewStatus,
    SecurityEdge,
    SecurityNode,
)

GRAPH_SNAPSHOT_SCHEMA_VERSION = "wallfacer.graph_snapshot.v1"
DEFAULT_SNAPSHOT_RELPATH = Path("runs") / "graph_snapshot.json"


def default_graph_snapshot_path(workspace_dir: Path | str) -> Path:
    """Return the canonical workspace-local graph snapshot path."""
    return Path(workspace_dir) / DEFAULT_SNAPSHOT_RELPATH


def _serialize_evidence(items: tuple[Evidence, ...]) -> list[dict[str, Any]]:
    return [
        {
            "source": item.source,
            "location": item.location,
            "summary": item.summary,
            "raw_ref": item.raw_ref,
        }
        for item in items
    ]


def _deserialize_evidence(raw: Any) -> tuple[Evidence, ...]:
    if not isinstance(raw, list):
        return ()
    out: list[Evidence] = []
    for entry in raw:
        if not isinstance(entry, dict):
            continue
        out.append(
            Evidence(
                source=str(entry.get("source", "")),
                location=str(entry.get("location", "")),
                summary=str(entry.get("summary", "")),
                raw_ref=entry.get("raw_ref"),
            )
        )
    return tuple(out)


def _node_to_dict(node: SecurityNode) -> dict[str, Any]:
    return {
        "node_id": node.node_id,
        "node_type": node.node_type.value,
        "layer": node.layer.value,
        "name": node.name,
        "attributes": dict(node.attributes),
        "project_id": node.project_id,
        "attr_owners": dict(node.attr_owners),
        "evidence": _serialize_evidence(node.evidence),
        "provenance": node.provenance.value,
        "review_status": node.review_status.value,
        "layered_anchors": [dict(a) for a in node.layered_anchors],
    }


def _node_from_dict(data: dict[str, Any]) -> SecurityNode:
    try:
        provenance = GraphProvenance(str(data.get("provenance", GraphProvenance.COLLECTOR.value)))
    except ValueError:
        provenance = GraphProvenance.COLLECTOR
    try:
        review_status = ReviewStatus(
            str(data.get("review_status", ReviewStatus.UNREVIEWED.value))
        )
    except ValueError:
        review_status = ReviewStatus.UNREVIEWED
    anchors = data.get("layered_anchors")
    layered_anchors = (
        tuple(dict(a) for a in anchors if isinstance(a, dict))
        if isinstance(anchors, list)
        else ()
    )
    owners = data.get("attr_owners")
    attr_owners = (
        {str(k): str(v) for k, v in owners.items()} if isinstance(owners, dict) else {}
    )
    attrs = data.get("attributes")
    return SecurityNode(
        node_id=str(data["node_id"]),
        node_type=NodeType(str(data["node_type"])),
        layer=ControlLayer(str(data["layer"])),
        name=str(data.get("name", data["node_id"])),
        attributes=dict(attrs) if isinstance(attrs, dict) else {},
        project_id=str(data.get("project_id", "default")),
        attr_owners=attr_owners,
        evidence=_deserialize_evidence(data.get("evidence")),
        provenance=provenance,
        review_status=review_status,
        layered_anchors=layered_anchors,
    )


def _edge_to_dict(edge: SecurityEdge) -> dict[str, Any]:
    rel_value = edge.relation.value if hasattr(edge.relation, "value") else str(edge.relation)
    return {
        "source_id": edge.source_id,
        "target_id": edge.target_id,
        "relation": rel_value,
        "evidence": _serialize_evidence(edge.evidence),
        "origin": edge.origin.value,
        "confidence": edge.confidence,
        "project_id": edge.project_id,
        "requires_all": list(edge.requires_all),
        "provenance": edge.provenance.value,
        "review_status": edge.review_status.value,
        "layered_anchors": [dict(a) for a in edge.layered_anchors],
    }


def _edge_from_dict(data: dict[str, Any]) -> SecurityEdge:
    raw_rel = str(data["relation"])
    try:
        relation: RelationType | str = RelationType(raw_rel)
    except ValueError:
        relation = raw_rel
    try:
        origin = EdgeOrigin(str(data.get("origin", EdgeOrigin.DETERMINISTIC.value)))
    except ValueError:
        origin = EdgeOrigin.DETERMINISTIC
    try:
        provenance = GraphProvenance(
            str(data.get("provenance", GraphProvenance.from_edge_origin(origin).value))
        )
    except ValueError:
        provenance = GraphProvenance.from_edge_origin(origin)
    try:
        review_status = ReviewStatus(
            str(data.get("review_status", ReviewStatus.UNREVIEWED.value))
        )
    except ValueError:
        review_status = ReviewStatus.UNREVIEWED
    anchors = data.get("layered_anchors")
    layered_anchors = (
        tuple(dict(a) for a in anchors if isinstance(a, dict))
        if isinstance(anchors, list)
        else ()
    )
    requires_raw = data.get("requires_all")
    requires_all = (
        tuple(str(item) for item in requires_raw) if isinstance(requires_raw, list) else ()
    )
    return SecurityEdge(
        source_id=str(data["source_id"]),
        target_id=str(data["target_id"]),
        relation=relation,
        evidence=_deserialize_evidence(data.get("evidence")),
        origin=origin,
        confidence=float(data.get("confidence", 1.0)),
        project_id=str(data.get("project_id", "default")),
        requires_all=requires_all,
        provenance=provenance,
        review_status=review_status,
        layered_anchors=layered_anchors,
    )


def save_graph_snapshot(
    store: SecurityGraph,
    snapshot_path: Path | str,
    *,
    project_id: str = "default",
) -> Path:
    """Atomically write ``project_id`` nodes and edges to a JSON snapshot file."""
    path = Path(snapshot_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "schema_version": GRAPH_SNAPSHOT_SCHEMA_VERSION,
        "project_id": project_id,
        "nodes": [_node_to_dict(n) for n in store.list_nodes(project_id=project_id)],
        "edges": [_edge_to_dict(e) for e in store.list_edges(project_id=project_id)],
    }
    tmp_path = path.with_name(f".{path.name}.{os.getpid()}.{threading.get_ident()}.tmp")
    tmp_path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    os.replace(tmp_path, path)
    return path


def load_graph_snapshot(
    snapshot_path: Path | str,
    *,
    store: SecurityGraph | None = None,
    project_id: str | None = None,
    agent_overlay_only: bool = False,
) -> SecurityGraph:
    """Load a JSON graph snapshot into ``store`` (or a new :class:`SecurityGraph`).

    Missing snapshot files return ``store`` unchanged (or an empty graph).
    When ``agent_overlay_only=True``, stale collector warmup nodes and
    ``RUNTIME_OBSERVATION`` entries are skipped so freshly synced sources and
    stateful findings remain authoritative while ``agent_anchored`` discoveries
    and explicit ``confirmed``/``refuted`` review decisions are preserved.
    """
    target = store if store is not None else SecurityGraph()
    path = Path(snapshot_path)
    if not path.is_file():
        return target
    raw = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        return target
    for node_data in raw.get("nodes", []):
        if not isinstance(node_data, dict):
            continue
        node = _node_from_dict(node_data)
        if project_id is not None and node.project_id != project_id:
            continue
        if agent_overlay_only:
            if node.node_type == NodeType.RUNTIME_OBSERVATION:
                continue
            is_agent = node.provenance == GraphProvenance.AGENT_ANCHORED
            is_reviewed = node.review_status != ReviewStatus.UNREVIEWED
            if not (is_agent or is_reviewed):
                continue
            existing = target.get_node(node.node_id, project_id=node.project_id)
            if existing is None and not is_agent:
                # Do not resurrect deleted/renamed collector nodes on re-sync.
                continue
            if existing is not None and not is_agent:
                # Keep freshly collected attributes while preserving human/agent review
                # state, layered anchors, evidence, and review-owned attributes so
                # stale-review invalidation continues to work.
                review_attrs = {
                    k: v
                    for k, v in node.attributes.items()
                    if k
                    in (
                        "refutation_reason",
                        "stale_review_reason",
                        "suppressed",
                        "false_positive",
                        "review_status",
                        "review_reason",
                        "review_location",
                    )
                }
                if hasattr(target, "set_node_review_status"):
                    target.set_node_review_status(
                        node.node_id,
                        node.review_status,
                        project_id=node.project_id,
                        extra_attributes=review_attrs or None,
                        layered_anchors=node.layered_anchors or None,
                        evidence=node.evidence or None,
                    )
                continue
        target.upsert_node(node)
    for edge_data in raw.get("edges", []):
        if not isinstance(edge_data, dict):
            continue
        edge = _edge_from_dict(edge_data)
        if project_id is not None and edge.project_id != project_id:
            continue
        if agent_overlay_only:
            is_agent_e = edge.provenance == GraphProvenance.AGENT_ANCHORED
            is_reviewed_e = edge.review_status != ReviewStatus.UNREVIEWED
            if not (is_agent_e or is_reviewed_e):
                continue
            if (
                target.get_node(edge.source_id, project_id=edge.project_id) is None
                or target.get_node(edge.target_id, project_id=edge.project_id) is None
            ):
                # Avoid dangling edges in InMemory SecurityGraph (matching Neo4j semantics).
                continue
        target.upsert_edge(edge)
    return target


__all__ = [
    "DEFAULT_SNAPSHOT_RELPATH",
    "GRAPH_SNAPSHOT_SCHEMA_VERSION",
    "default_graph_snapshot_path",
    "load_graph_snapshot",
    "save_graph_snapshot",
]
