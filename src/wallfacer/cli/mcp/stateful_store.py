"""Stateful findings persistence, snapshot overlay, and MCP payload serializers."""

from __future__ import annotations

import json
import os
import threading
from pathlib import Path
from typing import Any

from wallfacer.graph import SecurityGraph, default_graph_snapshot_path, load_graph_snapshot
from wallfacer.models import (
    ChokePointRecommendation,
    ControlLayer,
    EdgeOrigin,
    Evidence,
    EvidenceGrade,
    GraphProvenance,
    NodeType,
    RelationType,
    ReviewStatus,
    SecurityEdge,
    SecurityNode,
)
from wallfacer.service.review_queue import (
    invalidate_stale_reviews,
    resolve_workspace_review_roots,
)
from wallfacer.workspace import EXPLORATION_FILENAME


def stateful_findings_path(ws: Any) -> Path:
    return Path(str(ws.root_dir)) / "runs" / "mcp-stateful-findings.json"


def relation_str(relation: RelationType | str) -> str:
    return relation.value if isinstance(relation, RelationType) else str(relation)


def serialize_stateful_node(node: SecurityNode) -> dict[str, Any]:
    """Serialize a stateful node preserving provenance, review status, and anchors."""
    return {
        "node_id": node.node_id,
        "node_type": node.node_type.value,
        "layer": node.layer.value,
        "name": node.name,
        "attributes": dict(node.attributes),
        "project_id": node.project_id,
        "provenance": node.provenance.value,
        "review_status": node.review_status.value,
        "layered_anchors": [dict(a) for a in node.layered_anchors],
        "evidence": [
            {
                "source": ev.source,
                "location": ev.location,
                "summary": ev.summary,
                "raw_ref": ev.raw_ref,
            }
            for ev in node.evidence
        ],
    }


def deserialize_stateful_node(raw: Any) -> SecurityNode | None:
    if not isinstance(raw, dict):
        return None
    node_id = str(raw.get("node_id") or "").strip()
    project_id = str(raw.get("project_id") or "").strip()
    if not node_id or not project_id:
        return None
    try:
        node_type = NodeType(str(raw.get("node_type") or ""))
        layer = ControlLayer(str(raw.get("layer") or ""))
    except ValueError:
        return None
    raw_attributes = raw.get("attributes")
    attributes: dict[str, Any] = dict(raw_attributes) if isinstance(raw_attributes, dict) else {}
    evidences: list[Evidence] = []
    raw_evidence = raw.get("evidence")
    if isinstance(raw_evidence, list):
        for item in raw_evidence:
            if not isinstance(item, dict):
                continue
            source = str(item.get("source") or "").strip()
            location = str(item.get("location") or "").strip()
            summary = str(item.get("summary") or "").strip()
            if not (source and location and summary):
                continue
            raw_ref = item.get("raw_ref")
            evidences.append(
                Evidence(
                    source=source,
                    location=location,
                    summary=summary,
                    raw_ref=str(raw_ref) if raw_ref else None,
                )
            )
    if (
        node_type == NodeType.CODE_SINK
        and bool(attributes.get("verified_by_stateful_session"))
        and not attributes.get("evidence_refs")
        and str(attributes.get("evidence_grade") or "") != EvidenceGrade.CODE_ANCHORED.value
    ):
        node_type = NodeType.RUNTIME_OBSERVATION
        if node_id.startswith("sink:stateful:"):
            node_id = "obs:stateful:" + node_id[len("sink:stateful:") :]
        attributes["evidence_grade"] = EvidenceGrade.OBSERVED.value
        if "file" in attributes and "hint_file" not in attributes:
            attributes["hint_file"] = attributes.pop("file")
        if "line" in attributes and "hint_line" not in attributes:
            attributes["hint_line"] = attributes.pop("line")
    raw_prov = str(raw.get("provenance") or "").strip()
    if raw_prov:
        try:
            provenance = GraphProvenance(raw_prov)
        except ValueError:
            provenance = GraphProvenance.AGENT_ANCHORED
    elif node_id.startswith(("obs:stateful:", "sink:stateful:")) or bool(
        attributes.get("verified_by_stateful_session")
    ):
        provenance = GraphProvenance.AGENT_ANCHORED
    else:
        provenance = GraphProvenance.COLLECTOR

    raw_review = str(raw.get("review_status") or "").strip()
    try:
        review_status = ReviewStatus(raw_review) if raw_review else ReviewStatus.UNREVIEWED
    except ValueError:
        review_status = ReviewStatus.UNREVIEWED

    raw_anchors = raw.get("layered_anchors")
    layered_anchors = (
        tuple(dict(a) for a in raw_anchors if isinstance(a, dict))
        if isinstance(raw_anchors, list)
        else ()
    )
    return SecurityNode(
        node_id=node_id,
        node_type=node_type,
        layer=layer,
        name=str(raw.get("name") or node_id),
        attributes=attributes,
        project_id=project_id,
        evidence=tuple(evidences),
        provenance=provenance,
        review_status=review_status,
        layered_anchors=layered_anchors,
    )


def serialize_stateful_edge(edge: SecurityEdge) -> dict[str, Any]:
    return {
        "source_id": edge.source_id,
        "target_id": edge.target_id,
        "relation": relation_str(edge.relation),
        "origin": edge.origin.value,
        "confidence": edge.confidence,
        "project_id": edge.project_id,
        "provenance": edge.provenance.value,
        "review_status": edge.review_status.value,
        "layered_anchors": [dict(a) for a in edge.layered_anchors],
        "evidence": [
            {
                "source": ev.source,
                "location": ev.location,
                "summary": ev.summary,
                "raw_ref": ev.raw_ref,
            }
            for ev in edge.evidence
        ],
    }


def deserialize_stateful_edge(raw: Any) -> SecurityEdge | None:
    if not isinstance(raw, dict):
        return None
    source_id = str(raw.get("source_id") or "").strip()
    target_id = str(raw.get("target_id") or "").strip()
    project_id = str(raw.get("project_id") or "").strip()
    if not (source_id and target_id and project_id):
        return None
    try:
        relation = RelationType(str(raw.get("relation") or ""))
    except ValueError:
        return None
    evidences: list[Evidence] = []
    raw_ev = raw.get("evidence")
    if isinstance(raw_ev, list):
        for item in raw_ev:
            if not isinstance(item, dict):
                continue
            src = str(item.get("source") or "").strip()
            loc = str(item.get("location") or "").strip()
            summ = str(item.get("summary") or "").strip()
            if src and loc and summ:
                raw_ref = item.get("raw_ref")
                evidences.append(
                    Evidence(
                        source=src,
                        location=loc,
                        summary=summ,
                        raw_ref=str(raw_ref) if raw_ref else None,
                    )
                )
    raw_origin = str(raw.get("origin") or "").strip()
    try:
        origin = EdgeOrigin(raw_origin) if raw_origin else EdgeOrigin.AGENT_ANCHORED
    except ValueError:
        origin = EdgeOrigin.AGENT_ANCHORED
    raw_prov = str(raw.get("provenance") or "").strip()
    try:
        provenance = GraphProvenance(raw_prov) if raw_prov else GraphProvenance.AGENT_ANCHORED
    except ValueError:
        provenance = GraphProvenance.AGENT_ANCHORED
    raw_review = str(raw.get("review_status") or "").strip()
    try:
        review_status = ReviewStatus(raw_review) if raw_review else ReviewStatus.UNREVIEWED
    except ValueError:
        review_status = ReviewStatus.UNREVIEWED
    raw_anchors = raw.get("layered_anchors")
    layered_anchors = (
        tuple(dict(a) for a in raw_anchors if isinstance(a, dict))
        if isinstance(raw_anchors, list)
        else ()
    )
    return SecurityEdge(
        source_id=source_id,
        target_id=target_id,
        relation=relation,
        origin=origin,
        confidence=float(raw.get("confidence", 1.0) or 1.0),
        evidence=tuple(evidences),
        project_id=project_id,
        provenance=provenance,
        review_status=review_status,
        layered_anchors=layered_anchors,
    )


def load_stateful_state(ws: Any, *, strict: bool = False) -> tuple[list[SecurityNode], list[SecurityEdge]]:
    path = stateful_findings_path(ws)
    if not path.is_file():
        return [], []
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        if strict:
            raise ValueError(
                f"Refusing to overwrite unreadable stateful findings store {path}: {exc}"
            ) from exc
        return [], []
    raw_edges: Any = []
    if isinstance(raw, dict):
        stored_pid = str(raw.get("project_id") or ws.project_id)
        if stored_pid != str(ws.project_id):
            if strict:
                raise ValueError(
                    f"Stateful findings project_id mismatch in {path}: "
                    f"expected {ws.project_id!r}, got {stored_pid!r}"
                )
            return [], []
        entries = raw.get("findings")
        raw_edges = raw.get("edges") or []
    else:
        entries = raw
    if not isinstance(entries, list):
        if strict:
            raise ValueError(f"Stateful findings store {path} has invalid 'findings' structure.")
        return [], []
    nodes: list[SecurityNode] = []
    for entry in entries:
        node = deserialize_stateful_node(entry)
        if node is not None and node.project_id == str(ws.project_id):
            nodes.append(node)
    edges: list[SecurityEdge] = []
    if isinstance(raw_edges, list):
        for entry in raw_edges:
            edge = deserialize_stateful_edge(entry)
            if edge is not None and edge.project_id == str(ws.project_id):
                edges.append(edge)
    return nodes, edges


def persist_stateful_state(
    ws: Any,
    lock: threading.Lock,
    nodes: list[SecurityNode],
    edges: list[SecurityEdge] | None = None,
) -> Path:
    path = stateful_findings_path(ws)
    with lock:
        existing_nodes_list, existing_edges_list = load_stateful_state(ws, strict=True)
        existing_nodes = {item.node_id: item for item in existing_nodes_list}
        for node in nodes:
            existing_nodes[node.node_id] = node
        existing_edges = {
            (e.source_id, relation_str(e.relation), e.target_id): e
            for e in existing_edges_list
        }
        for edge in edges or ():
            existing_edges[(edge.source_id, relation_str(edge.relation), edge.target_id)] = edge
        payload: dict[str, Any] = {
            "project_id": ws.project_id,
            "findings": [
                serialize_stateful_node(item)
                for item in sorted(existing_nodes.values(), key=lambda item: item.node_id)
            ],
            "edges": [
                serialize_stateful_edge(item)
                for item in sorted(
                    existing_edges.values(),
                    key=lambda e: (e.source_id, relation_str(e.relation), e.target_id),
                )
            ],
        }
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_name(f".{path.name}.{os.getpid()}.{threading.get_ident()}.tmp")
        tmp.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        os.replace(str(tmp), str(path))
    return path


def overlay_stateful_findings(ws: Any, store: SecurityGraph) -> None:
    snap_path = default_graph_snapshot_path(ws.root_dir)
    if snap_path.is_file():
        load_graph_snapshot(
            snap_path,
            store=store,
            project_id=ws.project_id,
            agent_overlay_only=True,
        )
        review_roots = resolve_workspace_review_roots(ws.root_dir, ws)
        invalidate_stale_reviews(store, review_roots, project_id=ws.project_id)
    nodes, edges = load_stateful_state(ws)
    for node in nodes:
        store.upsert_node(node)
    for edge in edges:
        store.upsert_edge(edge)


def serialize_chain_summary(chain: Any) -> dict[str, Any]:
    return {
        "chain_id": chain.chain_id,
        "target_node_id": chain.target_node_id,
        "anchor_node_id": chain.anchor_node_id,
        "anchor_mode": chain.anchor_mode.value,
        "status": chain.status.value,
        "broken_stage": chain.broken_stage.value if chain.broken_stage else None,
        "impact_level": chain.impact_level.value,
        "verification_level": chain.verification_level.value,
        "gates": [
            {
                "gate_id": g.gate_id,
                "stage": g.stage.value,
                "layer": g.layer.value,
                "verdict": g.verdict.value,
                "applicability": g.applicability.value,
                "verification_level": g.verification_level.value,
                "evidence_count": len(g.evidences),
                **({"requires_all": list(g.requires_all)} if g.requires_all else {}),
            }
            for g in chain.gates
        ],
    }


def serialize_choke_point(cp: ChokePointRecommendation) -> dict[str, Any]:
    return {
        "node_id": cp.node_id,
        "node_type": cp.node_type.value,
        "layer": cp.layer.value,
        "name": cp.name,
        "covered_chain_ids": list(cp.covered_chain_ids),
        "newly_cut_chain_ids": list(cp.newly_cut_chain_ids),
        "total_active_chains": cp.total_active_chains,
        "cut_ratio": cp.cut_ratio,
        "cumulative_cut_ratio": cp.cumulative_cut_ratio,
        "weighted_cut_risk": cp.weighted_cut_risk,
        "remediation_cost": cp.remediation_cost,
        "leverage_score": cp.leverage_score,
        "frontier_risk_reduction": cp.frontier_risk_reduction,
        "top_frontier_chains_cut": cp.top_frontier_chains_cut,
        "target_summary": cp.target_summary,
        "recommended_action": cp.recommended_action,
        "rationale": cp.rationale,
        "advisory": cp.advisory,
    }


def clamped_top_n(raw: Any, default: int = 5) -> int:
    if raw is None or isinstance(raw, bool):
        return default
    try:
        value = int(raw)
    except (TypeError, ValueError):
        return default
    return max(1, min(50, value))


def asset_coverage_summary(
    store: SecurityGraph,
    project_id: str,
    exploration: Any,
) -> dict[str, Any]:
    cov = dict(exploration.coverage())
    nodes_by_layer: dict[str, int] = {}
    for node in store.list_nodes(project_id=project_id):
        layer_key = node.layer.value
        nodes_by_layer[layer_key] = nodes_by_layer.get(layer_key, 0) + 1
    cov["nodes_by_layer"] = dict(sorted(nodes_by_layer.items()))
    return cov


def list_exploration_runs(workspace_root: str | Path) -> list[str]:
    runs_base = Path(workspace_root) / "runs"
    if not runs_base.is_dir():
        return []
    found: list[str] = []
    for entry in sorted(runs_base.iterdir(), key=lambda p: p.name, reverse=True):
        if entry.is_dir() and (entry / EXPLORATION_FILENAME).is_file():
            found.append(entry.name)
    return found


__all__ = [
    "asset_coverage_summary",
    "clamped_top_n",
    "deserialize_stateful_edge",
    "deserialize_stateful_node",
    "list_exploration_runs",
    "load_stateful_state",
    "overlay_stateful_findings",
    "persist_stateful_state",
    "relation_str",
    "serialize_chain_summary",
    "serialize_choke_point",
    "serialize_stateful_edge",
    "serialize_stateful_node",
    "stateful_findings_path",
]
