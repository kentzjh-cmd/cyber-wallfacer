"""Assert / Refute workflow family for MCP — anti-hallucination gates (N5-2 / N5-4).

Every finding, cross-layer link, or refutation admitted into the persistent
``SecurityGraph`` snapshot MUST pass mechanical ``verify_layered_anchor()``
verification against the confined workspace roots before any write happens.
"""

from __future__ import annotations

import logging
import math
from pathlib import Path
from typing import Any

from wallfacer.agentcore import ToolInputError
from wallfacer.agentcore.layered_anchors import verify_layered_anchor
from wallfacer.graph import (
    SecurityGraph,
    default_graph_snapshot_path,
    load_graph_snapshot,
    save_graph_snapshot,
)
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
from wallfacer.service.review_queue import resolve_workspace_review_roots

LOGGER = logging.getLogger(__name__)

ASSERT_REFUTE_EXISTING_TOOLS: tuple[str, ...] = (
    "wallfacer_record_stateful_finding",
    "wallfacer_anchor_runtime_observation",
    "wallfacer_refute_runtime_observation",
    "wallfacer_replay_stateful_closure",
)

_ANCHOR_SCHEMA: dict[str, Any] = {
    "type": "object",
    "description": (
        "Mechanically verifiable LayeredAnchor payload. For code/config anchors: "
        "{layer: 'code'|'config', ref: 'rel/path:start-end', quote: 'verbatim text'}. "
        "For cloud_k8s: {layer: 'cloud_k8s', call: 'Get*/List*/Describe* ...', digest: '...'}. "
        "For runtime: {layer: 'runtime', window_start: ISO8601, window_end: ISO8601}."
    ),
    "properties": {
        "layer": {"type": "string"},
        "ref": {"type": "string"},
        "quote": {"type": "string"},
        "call": {"type": "string"},
        "digest": {"type": "string"},
        "window_start": {"type": "string"},
        "window_end": {"type": "string"},
    },
}

ASSERT_REFUTE_TOOL_DEFINITIONS: list[dict[str, Any]] = [
    {
        "name": "wallfacer_assert_finding",
        "description": (
            "Assert an Agent-discovered node/finding into the persistent SecurityGraph. "
            "Requires a valid LayeredAnchor verified mechanically before persistence "
            "(supports extensionless proxy configs like Caddyfile and httpd.conf as well "
            "as code files across any language); tampered, out-of-workspace, or "
            "quote-mismatched anchors are rejected."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "workspace": {"type": "string"},
                "node_id": {"type": "string"},
                "node_type": {"type": "string"},
                "layer": {"type": "string"},
                "name": {"type": "string"},
                "summary": {"type": "string"},
                "attributes": {"type": "object"},
                "anchor": _ANCHOR_SCHEMA,
                "anchors": {"type": "array", "items": _ANCHOR_SCHEMA},
            },
            "required": ["workspace", "node_id", "node_type", "layer", "name"],
        },
    },
    {
        "name": "wallfacer_assert_link",
        "description": (
            "Assert an Agent-discovered directed edge across or within layers into the "
            "persistent SecurityGraph. Requires a mechanically verified LayeredAnchor "
            "before persistence."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "workspace": {"type": "string"},
                "source_id": {"type": "string"},
                "target_id": {"type": "string"},
                "relation": {"type": "string"},
                "confidence": {"type": "number", "default": 1.0},
                "summary": {"type": "string"},
                "anchor": _ANCHOR_SCHEMA,
                "anchors": {"type": "array", "items": _ANCHOR_SCHEMA},
            },
            "required": ["workspace", "source_id", "target_id", "relation"],
        },
    },
    {
        "name": "wallfacer_refute_item",
        "description": (
            "Explicitly refute an existing node or edge with a mechanically verified "
            "LayeredAnchor and rationale, marking review_status='refuted' in the "
            "persistent SecurityGraph."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "workspace": {"type": "string"},
                "target_kind": {"type": "string", "enum": ["node", "edge"]},
                "node_id": {"type": "string"},
                "source_id": {"type": "string"},
                "target_id": {"type": "string"},
                "relation": {"type": "string"},
                "reason": {"type": "string"},
                "anchor": _ANCHOR_SCHEMA,
                "anchors": {"type": "array", "items": _ANCHOR_SCHEMA},
            },
            "required": ["workspace", "target_kind", "reason"],
        },
    },
]


def _resolve_workspace_and_roots(server: Any, arguments: dict[str, Any]) -> tuple[Path, str, list[Path]]:
    ws_dir = server._resolve_workspace_path(str(arguments.get("workspace", "")))
    ws = None
    project_id = "default"
    try:
        ws = server._manager.load_workspace(str(ws_dir))
        project_id = ws.project_id
    except FileNotFoundError as exc:
        LOGGER.debug("No manifest yet at %s; using default workspace context: %s", ws_dir, exc)
    roots = resolve_workspace_review_roots(ws_dir, ws)
    return ws_dir, project_id, roots


def _verify_required_anchors(
    arguments: dict[str, Any],
    *,
    roots: list[Path],
    tool_name: str,
) -> tuple[dict[str, Any], ...]:
    raw_list: list[Any] = []
    if arguments.get("anchor") is not None:
        raw_list.append(arguments["anchor"])
    extra = arguments.get("anchors")
    if isinstance(extra, list):
        raw_list.extend(extra)
    if not raw_list:
        raise ToolInputError(
            f"{tool_name} requires at least one verifiable LayeredAnchor ('anchor' or 'anchors')."
        )
    verified: list[dict[str, Any]] = []
    for item in raw_list:
        if not isinstance(item, dict):
            raise ToolInputError(f"{tool_name} expects each anchor to be an object.")
        anchor = verify_layered_anchor(item, roots=roots, tool_name=tool_name)
        verified.append(anchor.to_dict())
    return tuple(verified)


def _anchors_to_evidence(
    anchors: tuple[dict[str, Any], ...],
    *,
    source: str,
    summary: str,
) -> tuple[Evidence, ...]:
    return tuple(
        Evidence(
            source=source,
            location=str(a.get("ref") or a.get("location") or "anchor"),
            summary=summary or f"Verified {a.get('kind', 'anchor')}",
            raw_ref=str(a.get("fingerprint") or "") or None,
        )
        for a in anchors
    )


def handle_assert_finding(server: Any, arguments: dict[str, Any]) -> dict[str, Any]:
    """Verify anchor(s) and persist an ``agent_anchored`` node."""
    ws_dir, project_id, roots = _resolve_workspace_and_roots(server, arguments)
    anchors = _verify_required_anchors(
        arguments, roots=roots, tool_name="wallfacer_assert_finding"
    )
    node_id = str(arguments.get("node_id", "")).strip()
    name = str(arguments.get("name", "")).strip()
    if not node_id or not name:
        raise ToolInputError("wallfacer_assert_finding requires non-empty node_id and name.")
    try:
        node_type = NodeType(str(arguments.get("node_type", "")).strip())
    except ValueError as exc:
        raise ToolInputError(f"Unsupported node_type: {arguments.get('node_type')!r}.") from exc
    try:
        layer = ControlLayer(str(arguments.get("layer", "")).strip())
    except ValueError as exc:
        raise ToolInputError(f"Unsupported layer: {arguments.get('layer')!r}.") from exc

    summary = str(arguments.get("summary") or f"Agent-anchored finding: {name}").strip()
    attrs = dict(arguments["attributes"]) if isinstance(arguments.get("attributes"), dict) else {}

    snap_path = default_graph_snapshot_path(ws_dir)
    store = load_graph_snapshot(snap_path, project_id=project_id)
    new_evidence = _anchors_to_evidence(
        anchors, source="agent_anchored:assert_finding", summary=summary
    )
    if isinstance(store, SecurityGraph) and store.get_node(node_id, project_id=project_id) is not None:
        updated_node = store.set_node_review_status(
            node_id,
            ReviewStatus.CONFIRMED,
            project_id=project_id,
            extra_attributes=attrs,
            layered_anchors=anchors,
            evidence=new_evidence,
            provenance=GraphProvenance.AGENT_ANCHORED,
        )
        if updated_node is None:
            raise ToolInputError(f"Node {node_id!r} disappeared during update.")
        node = updated_node
    else:
        node = SecurityNode(
            node_id=node_id,
            node_type=node_type,
            layer=layer,
            name=name,
            attributes=attrs,
            project_id=project_id,
            evidence=new_evidence,
            provenance=GraphProvenance.AGENT_ANCHORED,
            review_status=ReviewStatus.CONFIRMED,
            layered_anchors=anchors,
        )
        store.upsert_node(node)
    save_graph_snapshot(store, snap_path, project_id=project_id)
    return {
        "status": "admitted",
        "project_id": project_id,
        "node_id": node.node_id,
        "node_type": node.node_type.value,
        "layer": node.layer.value,
        "provenance": node.provenance.value,
        "review_status": node.review_status.value,
        "layered_anchors": list(anchors),
        "snapshot_path": str(snap_path),
    }


def handle_assert_link(server: Any, arguments: dict[str, Any]) -> dict[str, Any]:
    """Verify anchor(s) and persist an ``agent_anchored`` directed edge."""
    ws_dir, project_id, roots = _resolve_workspace_and_roots(server, arguments)
    anchors = _verify_required_anchors(
        arguments, roots=roots, tool_name="wallfacer_assert_link"
    )
    source_id = str(arguments.get("source_id", "")).strip()
    target_id = str(arguments.get("target_id", "")).strip()
    raw_rel = str(arguments.get("relation", "")).strip()
    if not source_id or not target_id or not raw_rel:
        raise ToolInputError(
            "wallfacer_assert_link requires non-empty source_id, target_id, and relation."
        )
    try:
        relation: RelationType | str = RelationType(raw_rel)
    except ValueError:
        relation = raw_rel
    confidence = float(arguments.get("confidence", 1.0))
    if not math.isfinite(confidence) or not (0.0 <= confidence <= 1.0):
        raise ToolInputError(
            f"wallfacer_assert_link confidence must be finite in [0.0, 1.0], got {confidence!r}."
        )
    summary = str(
        arguments.get("summary") or f"Agent-anchored link: {source_id} -[{raw_rel}]-> {target_id}"
    ).strip()

    snap_path = default_graph_snapshot_path(ws_dir)
    store = load_graph_snapshot(snap_path, project_id=project_id)
    if store.get_node(source_id, project_id=project_id) is None:
        raise ToolInputError(
            f"wallfacer_assert_link source_id {source_id!r} not found in project {project_id!r}."
        )
    if store.get_node(target_id, project_id=project_id) is None:
        raise ToolInputError(
            f"wallfacer_assert_link target_id {target_id!r} not found in project {project_id!r}."
        )
    edge = SecurityEdge(
        source_id=source_id,
        target_id=target_id,
        relation=relation,
        evidence=_anchors_to_evidence(
            anchors, source="agent_anchored:assert_link", summary=summary
        ),
        origin=EdgeOrigin.AGENT_ANCHORED,
        confidence=confidence,
        project_id=project_id,
        provenance=GraphProvenance.AGENT_ANCHORED,
        review_status=ReviewStatus.CONFIRMED,
        layered_anchors=anchors,
    )
    store.upsert_edge(edge)
    save_graph_snapshot(store, snap_path, project_id=project_id)
    rel_value = edge.relation.value if hasattr(edge.relation, "value") else str(edge.relation)
    return {
        "status": "admitted",
        "project_id": project_id,
        "source_id": edge.source_id,
        "target_id": edge.target_id,
        "relation": rel_value,
        "origin": edge.origin.value,
        "provenance": edge.provenance.value,
        "review_status": edge.review_status.value,
        "layered_anchors": list(anchors),
        "snapshot_path": str(snap_path),
    }


def handle_refute_item(server: Any, arguments: dict[str, Any]) -> dict[str, Any]:
    """Verify anchor(s) and mark an existing node or edge as ``refuted``."""
    ws_dir, project_id, roots = _resolve_workspace_and_roots(server, arguments)
    anchors = _verify_required_anchors(
        arguments, roots=roots, tool_name="wallfacer_refute_item"
    )
    target_kind = str(arguments.get("target_kind", "")).strip().lower()
    reason = str(arguments.get("reason", "")).strip()
    if not reason:
        raise ToolInputError("wallfacer_refute_item requires a non-empty 'reason'.")

    snap_path = default_graph_snapshot_path(ws_dir)
    store = load_graph_snapshot(snap_path, project_id=project_id)

    if target_kind == "node":
        node_id = str(arguments.get("node_id", "")).strip()
        if not node_id:
            raise ToolInputError("wallfacer_refute_item with target_kind='node' requires node_id.")
        existing = store.get_node(node_id, project_id=project_id)
        if existing is None:
            raise ToolInputError(f"Node {node_id!r} not found in project {project_id!r}.")
        new_evidence = _anchors_to_evidence(
            anchors, source="agent_anchored:refute_item", summary=reason
        )
        if isinstance(store, SecurityGraph):
            store.set_node_review_status(
                node_id,
                ReviewStatus.REFUTED,
                project_id=project_id,
                extra_attributes={"refutation_reason": reason},
                layered_anchors=anchors,
                evidence=new_evidence,
                provenance=GraphProvenance.AGENT_ANCHORED,
            )
        else:
            updated = SecurityNode(
                node_id=existing.node_id,
                node_type=existing.node_type,
                layer=existing.layer,
                name=existing.name,
                attributes={**existing.attributes, "refutation_reason": reason},
                project_id=existing.project_id,
                attr_owners=dict(existing.attr_owners),
                evidence=new_evidence,
                provenance=GraphProvenance.AGENT_ANCHORED,
                review_status=ReviewStatus.REFUTED,
                layered_anchors=anchors,
            )
            store.upsert_node(updated)
        save_graph_snapshot(store, snap_path, project_id=project_id)
        return {
            "status": "refuted",
            "target_kind": "node",
            "project_id": project_id,
            "node_id": node_id,
            "reason": reason,
            "review_status": ReviewStatus.REFUTED.value,
            "layered_anchors": list(anchors),
            "snapshot_path": str(snap_path),
        }

    if target_kind == "edge":
        source_id = str(arguments.get("source_id", "")).strip()
        target_id = str(arguments.get("target_id", "")).strip()
        raw_rel = str(arguments.get("relation", "")).strip()
        if not source_id or not target_id or not raw_rel:
            raise ToolInputError(
                "wallfacer_refute_item with target_kind='edge' requires "
                "source_id, target_id, and relation."
            )
        match = None
        for edge in store.list_edges(project_id=project_id):
            rel_val = edge.relation.value if hasattr(edge.relation, "value") else str(edge.relation)
            if edge.source_id == source_id and edge.target_id == target_id and rel_val == raw_rel:
                match = edge
                break
        if match is None:
            raise ToolInputError(
                f"Edge {source_id!r} -[{raw_rel}]-> {target_id!r} not found in project {project_id!r}."
            )
        new_evidence = _anchors_to_evidence(
            anchors, source="agent_anchored:refute_item", summary=reason
        )
        if isinstance(store, SecurityGraph):
            store.set_edge_review_status(
                match.source_id,
                match.target_id,
                match.relation,
                ReviewStatus.REFUTED,
                project_id=project_id,
                layered_anchors=anchors,
                evidence=new_evidence,
                provenance=GraphProvenance.AGENT_ANCHORED,
                origin=EdgeOrigin.AGENT_ANCHORED,
            )
        else:
            updated_edge = SecurityEdge(
                source_id=match.source_id,
                target_id=match.target_id,
                relation=match.relation,
                evidence=new_evidence,
                origin=EdgeOrigin.AGENT_ANCHORED,
                confidence=match.confidence,
                project_id=match.project_id,
                requires_all=match.requires_all,
                provenance=GraphProvenance.AGENT_ANCHORED,
                review_status=ReviewStatus.REFUTED,
                layered_anchors=anchors,
            )
            store.upsert_edge(updated_edge)
        save_graph_snapshot(store, snap_path, project_id=project_id)
        return {
            "status": "refuted",
            "target_kind": "edge",
            "project_id": project_id,
            "source_id": source_id,
            "target_id": target_id,
            "relation": raw_rel,
            "reason": reason,
            "review_status": ReviewStatus.REFUTED.value,
            "layered_anchors": list(anchors),
            "snapshot_path": str(snap_path),
        }

    raise ToolInputError(
        f"Unsupported target_kind {target_kind!r}; expected 'node' or 'edge'."
    )


__all__ = [
    "ASSERT_REFUTE_EXISTING_TOOLS",
    "ASSERT_REFUTE_TOOL_DEFINITIONS",
    "handle_assert_finding",
    "handle_assert_link",
    "handle_refute_item",
]
