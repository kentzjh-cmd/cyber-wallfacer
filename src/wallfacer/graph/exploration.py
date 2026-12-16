"""Run-scoped exploration lineage graph backing the M12 dual-graph workflow.

The *asset graph* (wallfacer.graph.SecurityGraph / Neo4j) answers **what
exists** in a project and stays stable across runs. This module adds the
second graph: **what was tried, why, and what came out of it** for one run.

Design constraints (AGENTS.md):

* Pure standard library, no third-party dependency.
* No Neo4j, no schema migration, no second asset model. Exploration nodes are
  anchored onto existing asset nodes through AuditAnchor bindings.
* State is disposable per run: it lives in runs/<run_id>/exploration.jsonl
  and is never merged into a cross-project memory database.

The five lineage edge types map onto the exploration lifecycle:

spawns
    a goal or intent started a worker trace.
derived_from
    a fact was derived from an intent.
yields
    a worker trace yielded a fact.
proves
    a fact proves a finding (a gate verdict or a confirmed defect).
invalidates
    a fact refutes the hypothesis carried by an intent.
"""

from __future__ import annotations

import re
import threading
from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import Any

from wallfacer.models import (
    AuditAnchor,
    Evidence,
    ExplorationEdgeType,
    ExplorationNodeType,
    ExplorationStatus,
)

_SEQ_SUFFIX_RE = re.compile(r":(\d+)$")

__all__ = [
    "ExplorationEdge",
    "ExplorationGraph",
    "ExplorationNode",
]


@dataclass(slots=True)
class ExplorationNode:
    """One node of the run-scoped exploration lineage."""

    node_id: str
    node_type: ExplorationNodeType
    title: str = ""
    summary: str = ""
    status: ExplorationStatus = ExplorationStatus.OPEN
    attributes: dict[str, Any] = field(default_factory=dict)
    evidence: tuple[Evidence, ...] = ()


@dataclass(frozen=True, slots=True)
class ExplorationEdge:
    """One directed lineage edge between two exploration nodes."""

    source_id: str
    target_id: str
    edge_type: ExplorationEdgeType
    attributes: dict[str, Any] = field(default_factory=dict)


def _as_enum(value: Any, enum_cls: type) -> Any:
    """Return the value as a member of enum_cls, tolerating plain strings."""
    if isinstance(value, enum_cls):
        return value
    try:
        return enum_cls(str(value))
    except ValueError:
        return value


def _evidence_to_dict(evidence: Evidence) -> dict[str, Any]:
    return {
        "source": evidence.source,
        "location": evidence.location,
        "summary": evidence.summary,
        "raw_ref": evidence.raw_ref,
    }


def _evidence_from_dict(raw: Any) -> Evidence | None:
    if not isinstance(raw, dict):
        return None
    try:
        return Evidence(
            source=str(raw.get("source") or ""),
            location=str(raw.get("location") or ""),
            summary=str(raw.get("summary") or ""),
            raw_ref=(str(raw["raw_ref"]) if raw.get("raw_ref") else None),
        )
    except (TypeError, ValueError):
        return None


class ExplorationGraph:
    """Thread-safe, run-scoped exploration lineage graph.

    The graph is intentionally *not* a second asset model: it stores lineage
    between exploration steps and points back at the asset graph through
    AuditAnchor bindings.
    """

    def __init__(self, project_id: str = "default", total_assets: int = 0) -> None:
        self.project_id = project_id
        self.total_assets = max(0, int(total_assets))
        self._lock = threading.RLock()
        self._nodes: dict[str, ExplorationNode] = {}
        self._edges: list[ExplorationEdge] = []
        self._anchors: list[AuditAnchor] = []
        self._seq = 0

    # ------------------------------------------------------------------
    # Node / edge / anchor recording
    # ------------------------------------------------------------------
    def _next_node_id(self, node_type: ExplorationNodeType) -> str:
        # The counter is shared by every node type, so a resumed graph must never
        # re-issue an id that already exists: skip until the id is free.
        while True:
            self._seq += 1
            candidate = f"{self.project_id}:exploration:{node_type.value}:{self._seq:04d}"
            if candidate not in self._nodes:
                return candidate

    def _sync_sequence(self, node_id: str) -> None:
        """Advance the auto-id counter past an explicitly provided node id.

        Only ids ending in a colon plus digits are auto-generated, for example
        PROJECT:exploration:hint:0007. Hand-written ids such as
        intent:task-0001 or goal:PROJECT:run carry no sequence and must not
        move the counter.
        """
        match = _SEQ_SUFFIX_RE.search(str(node_id))
        if match is None:
            return
        try:
            seq = int(match.group(1))
        except ValueError:
            return
        if seq > self._seq:
            self._seq = seq

    def record_node(
        self,
        node_type: ExplorationNodeType,
        title: str,
        *,
        node_id: str | None = None,
        summary: str = "",
        status: ExplorationStatus = ExplorationStatus.OPEN,
        attributes: dict[str, Any] | None = None,
        evidence: tuple[Evidence, ...] = (),
    ) -> ExplorationNode:
        """Record one exploration node and return it."""
        with self._lock:
            resolved_id = str(node_id).strip() if node_id else self._next_node_id(node_type)
            if not resolved_id:
                raise ValueError("Exploration node_id must be a non-empty string.")
            node = ExplorationNode(
                node_id=resolved_id,
                node_type=node_type,
                title=str(title),
                summary=str(summary),
                status=status,
                attributes=dict(attributes or {}),
                evidence=tuple(evidence),
            )
            self._nodes[resolved_id] = node
            self._sync_sequence(resolved_id)
            return node

    def record_goal(
        self,
        title: str,
        *,
        node_id: str | None = None,
        summary: str = "",
        attributes: dict[str, Any] | None = None,
    ) -> ExplorationNode:
        """Record the root goal of one exploration."""
        return self.record_node(
            ExplorationNodeType.GOAL,
            title,
            node_id=node_id,
            summary=summary,
            attributes=attributes,
        )

    def record_intent(
        self,
        title: str,
        *,
        node_id: str | None = None,
        summary: str = "",
        status: ExplorationStatus = ExplorationStatus.OPEN,
        attributes: dict[str, Any] | None = None,
    ) -> ExplorationNode:
        """Record an intent (a planned verification or audit direction)."""
        return self.record_node(
            ExplorationNodeType.INTENT,
            title,
            node_id=node_id,
            summary=summary,
            status=status,
            attributes=attributes,
        )

    def record_fact(
        self,
        title: str,
        *,
        node_id: str | None = None,
        summary: str = "",
        attributes: dict[str, Any] | None = None,
        evidence: tuple[Evidence, ...] = (),
    ) -> ExplorationNode:
        """Record an observed fact."""
        return self.record_node(
            ExplorationNodeType.FACT,
            title,
            node_id=node_id,
            summary=summary,
            attributes=attributes,
            evidence=evidence,
        )

    def record_hint(
        self,
        title: str,
        *,
        node_id: str | None = None,
        summary: str = "",
        status: ExplorationStatus = ExplorationStatus.OPEN,
        attributes: dict[str, Any] | None = None,
    ) -> ExplorationNode:
        """Record an open follow-up direction that another worker may pick up."""
        return self.record_node(
            ExplorationNodeType.HINT,
            title,
            node_id=node_id,
            summary=summary,
            status=status,
            attributes=attributes,
        )

    def record_finding(
        self,
        title: str,
        *,
        node_id: str | None = None,
        summary: str = "",
        attributes: dict[str, Any] | None = None,
        evidence: tuple[Evidence, ...] = (),
    ) -> ExplorationNode:
        """Record a conclusion supported by evidence."""
        return self.record_node(
            ExplorationNodeType.FINDING,
            title,
            node_id=node_id,
            summary=summary,
            attributes=attributes,
            evidence=evidence,
        )

    def record_edge(
        self,
        source_id: str,
        target_id: str,
        edge_type: ExplorationEdgeType,
        *,
        attributes: dict[str, Any] | None = None,
    ) -> ExplorationEdge:
        """Record one lineage edge."""
        with self._lock:
            source = str(source_id)
            target = str(target_id)
            for existing in self._edges:
                if (
                    existing.source_id == source
                    and existing.target_id == target
                    and existing.edge_type == edge_type
                ):
                    return existing
            edge = ExplorationEdge(
                source_id=source,
                target_id=target,
                edge_type=edge_type,
                attributes=dict(attributes or {}),
            )
            self._edges.append(edge)
            return edge

    def record_anchor(self, exploration_node_id: str, asset_node_id: str) -> AuditAnchor:
        """Bind one exploration node to one asset node of the security graph."""
        with self._lock:
            exploration_id = str(exploration_node_id)
            asset_id = str(asset_node_id)
            for existing in self._anchors:
                if (
                    existing.exploration_node_id == exploration_id
                    and existing.asset_node_id == asset_id
                ):
                    return existing
            anchor = AuditAnchor(
                exploration_node_id=exploration_id,
                asset_node_id=asset_id,
            )
            self._anchors.append(anchor)
            return anchor

    # ------------------------------------------------------------------
    # Lookups
    # ------------------------------------------------------------------
    def get_node(self, node_id: str) -> ExplorationNode | None:
        """Return the exploration node with the given id if present."""
        with self._lock:
            return self._nodes.get(str(node_id))

    def nodes(self) -> tuple[ExplorationNode, ...]:
        """Return every recorded exploration node."""
        with self._lock:
            return tuple(self._nodes.values())

    def edges(self) -> tuple[ExplorationEdge, ...]:
        """Return every recorded lineage edge."""
        with self._lock:
            return tuple(self._edges)

    def anchors(self) -> tuple[AuditAnchor, ...]:
        """Return every audit anchor."""
        with self._lock:
            return tuple(self._anchors)

    def nodes_of_type(self, node_type: ExplorationNodeType) -> tuple[ExplorationNode, ...]:
        """Return every node of the given node type."""
        with self._lock:
            return tuple(n for n in self._nodes.values() if n.node_type == node_type)

    def anchored_assets(self, exploration_node_id: str) -> tuple[str, ...]:
        """Return the asset node ids anchored to the given exploration node."""
        with self._lock:
            return tuple(
                a.asset_node_id
                for a in self._anchors
                if a.exploration_node_id == str(exploration_node_id)
            )

    def exploration_nodes_for_asset(self, asset_node_id: str) -> tuple[str, ...]:
        """Return the exploration node ids anchored to the given asset node."""
        with self._lock:
            return tuple(
                a.exploration_node_id
                for a in self._anchors
                if a.asset_node_id == str(asset_node_id)
            )

    def set_status(
        self,
        node_id: str,
        status: ExplorationStatus,
    ) -> ExplorationNode | None:
        """Update the lifecycle status of one exploration node."""
        with self._lock:
            node = self._nodes.get(str(node_id))
            if node is None:
                return None
            node.status = status
            return node

    def annotate(
        self,
        node_id: str,
        attributes: dict[str, Any],
    ) -> ExplorationNode | None:
        """Merge extra attributes into one exploration node and return it."""
        with self._lock:
            node = self._nodes.get(str(node_id))
            if node is None:
                return None
            node.attributes.update(dict(attributes or {}))
            return node

    def open_hints(self) -> tuple[ExplorationNode, ...]:
        """Return hints that are still open and therefore worth continuing."""
        with self._lock:
            return tuple(
                n
                for n in self._nodes.values()
                if n.node_type == ExplorationNodeType.HINT and n.status == ExplorationStatus.OPEN
            )

    def open_intents(self) -> tuple[ExplorationNode, ...]:
        """Return intents that are still open."""
        with self._lock:
            return tuple(
                n
                for n in self._nodes.values()
                if n.node_type == ExplorationNodeType.INTENT and n.status == ExplorationStatus.OPEN
            )

    def refuted_intents(self) -> tuple[ExplorationNode, ...]:
        """Return intents that were already refuted and may be skipped on resume."""
        with self._lock:
            return tuple(
                n
                for n in self._nodes.values()
                if n.node_type == ExplorationNodeType.INTENT
                and n.status == ExplorationStatus.REFUTED
            )

    # ------------------------------------------------------------------
    # Worker traces
    # ------------------------------------------------------------------
    def record_trace(
        self,
        intent_id: str,
        step_id: str,
        *,
        summary: str,
        tool_name: str = "",
        detail: str = "",
        node_id: str | None = None,
        attributes: dict[str, Any] | None = None,
    ) -> ExplorationNode:
        """Record one worker trace step linked to the given intent."""
        merged = {
            "intent_id": str(intent_id),
            "step_id": str(step_id),
            "tool_name": str(tool_name),
            "detail": str(detail),
        }
        merged.update(attributes or {})
        trace = self.record_node(
            ExplorationNodeType.TRACE_REF,
            str(summary) or f"trace {step_id}",
            node_id=node_id,
            summary=str(summary),
            attributes=merged,
        )
        if intent_id:
            self.record_edge(str(intent_id), trace.node_id, ExplorationEdgeType.SPAWNS)
        return trace

    def search_traces(self, query: str, limit: int = 20) -> list[dict[str, Any]]:
        """Return trace steps whose text matches the query (case-insensitive)."""
        needle = str(query or "").strip().lower()
        bound = max(1, int(limit))
        with self._lock:
            matches: list[dict[str, Any]] = []
            for node in self._nodes.values():
                if node.node_type != ExplorationNodeType.TRACE_REF:
                    continue
                haystack = " ".join(
                    [
                        node.title,
                        node.summary,
                        str(node.attributes.get("tool_name") or ""),
                        str(node.attributes.get("detail") or ""),
                        str(node.attributes.get("intent_id") or ""),
                    ]
                ).lower()
                if needle and needle not in haystack:
                    continue
                matches.append(self._trace_payload(node))
            matches.sort(key=lambda item: str(item.get("node_id")))
            return matches[:bound]

    def get_trace(
        self,
        intent_id: str,
        step_ids: Sequence[str] | None = None,
    ) -> list[dict[str, Any]]:
        """Return the trace steps recorded for the given intent."""
        wanted = {str(s) for s in step_ids} if step_ids else None
        with self._lock:
            results: list[dict[str, Any]] = []
            for node in self._nodes.values():
                if node.node_type != ExplorationNodeType.TRACE_REF:
                    continue
                if str(node.attributes.get("intent_id") or "") != str(intent_id):
                    continue
                if wanted is not None and str(node.attributes.get("step_id") or "") not in wanted:
                    continue
                results.append(self._trace_payload(node))
            results.sort(key=lambda item: str(item.get("node_id")))
            return results

    @staticmethod
    def _trace_payload(node: ExplorationNode) -> dict[str, Any]:
        return {
            "node_id": node.node_id,
            "intent_id": str(node.attributes.get("intent_id") or ""),
            "step_id": str(node.attributes.get("step_id") or ""),
            "tool_name": str(node.attributes.get("tool_name") or ""),
            "summary": node.summary,
            "detail": str(node.attributes.get("detail") or ""),
            "attributes": {
                k: v
                for k, v in node.attributes.items()
                if k not in ("intent_id", "step_id", "tool_name", "detail")
            },
        }

    # ------------------------------------------------------------------
    # Coverage
    # ------------------------------------------------------------------
    def coverage(self, total_assets: int | None = None) -> dict[str, Any]:
        """Return the covered_assets / total_assets coverage of this exploration.

        covered_assets counts the distinct asset nodes that at least one
        exploration node is anchored to; total_assets is the size of the asset
        universe, which the caller supplies (it lives in the asset graph, not
        in the exploration graph).
        """
        total = self.total_assets if total_assets is None else max(0, int(total_assets))
        covered = len({a.asset_node_id for a in self.anchors()})
        return {
            "covered_assets": covered,
            "total_assets": total,
            "coverage_ratio": round(covered / total, 4) if total else 0.0,
        }

    # ------------------------------------------------------------------
    # Serialization
    # ------------------------------------------------------------------
    def to_records(self) -> list[dict[str, Any]]:
        """Return JSON-serialisable records for the append-only exploration log."""
        with self._lock:
            records: list[dict[str, Any]] = []
            for node in self._nodes.values():
                records.append(
                    {
                        "kind": "node",
                        "node_id": node.node_id,
                        "node_type": node.node_type.value,
                        "title": node.title,
                        "summary": node.summary,
                        "status": node.status.value,
                        "attributes": dict(node.attributes),
                        "evidence": [_evidence_to_dict(e) for e in node.evidence],
                    }
                )
            for edge in self._edges:
                records.append(
                    {
                        "kind": "edge",
                        "source_id": edge.source_id,
                        "target_id": edge.target_id,
                        "edge_type": edge.edge_type.value,
                        "attributes": dict(edge.attributes),
                    }
                )
            for anchor in self._anchors:
                records.append(
                    {
                        "kind": "anchor",
                        "exploration_node_id": anchor.exploration_node_id,
                        "asset_node_id": anchor.asset_node_id,
                    }
                )
            coverage = self.coverage()
            records.append(
                {
                    "kind": "coverage",
                    "covered_assets": coverage["covered_assets"],
                    "total_assets": coverage["total_assets"],
                    "coverage_ratio": coverage["coverage_ratio"],
                }
            )
            return records

    @classmethod
    def from_records(
        cls,
        records: list[dict[str, Any]],
        *,
        project_id: str = "default",
        total_assets: int = 0,
    ) -> ExplorationGraph:
        """Rebuild an exploration graph from records written by to_records()."""
        graph = cls(project_id=project_id, total_assets=total_assets)
        for raw in records or []:
            if not isinstance(raw, dict):
                continue
            kind = str(raw.get("kind") or "")
            if kind == "node":
                node_type = _as_enum(raw.get("node_type"), ExplorationNodeType)
                if not isinstance(node_type, ExplorationNodeType):
                    continue
                status = _as_enum(raw.get("status"), ExplorationStatus)
                if not isinstance(status, ExplorationStatus):
                    status = ExplorationStatus.OPEN
                raw_node_id = str(raw.get("node_id") or "").strip()
                evidence = tuple(
                    e
                    for e in (_evidence_from_dict(item) for item in raw.get("evidence") or [])
                    if e is not None
                )
                graph.record_node(
                    node_type,
                    str(raw.get("title") or ""),
                    node_id=raw_node_id or None,
                    summary=str(raw.get("summary") or ""),
                    status=status,
                    attributes=dict(raw.get("attributes") or {}),
                    evidence=evidence,
                )
            elif kind == "edge":
                edge_type = _as_enum(raw.get("edge_type"), ExplorationEdgeType)
                if not isinstance(edge_type, ExplorationEdgeType):
                    continue
                src_id = str(raw.get("source_id") or "").strip()
                dst_id = str(raw.get("target_id") or "").strip()
                if not src_id or not dst_id:
                    continue
                graph.record_edge(
                    src_id,
                    dst_id,
                    edge_type,
                    attributes=dict(raw.get("attributes") or {}),
                )
            elif kind == "anchor":
                exp_id = str(raw.get("exploration_node_id") or "").strip()
                asset_id = str(raw.get("asset_node_id") or "").strip()
                if not exp_id or not asset_id:
                    continue
                graph.record_anchor(exp_id, asset_id)
        return graph

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serialisable snapshot of the whole exploration graph."""
        with self._lock:
            return {
                "project_id": self.project_id,
                "total_assets": self.total_assets,
                "nodes": [
                    {
                        "node_id": n.node_id,
                        "node_type": n.node_type.value,
                        "title": n.title,
                        "summary": n.summary,
                        "status": n.status.value,
                        "attributes": dict(n.attributes),
                        "evidence": [_evidence_to_dict(e) for e in n.evidence],
                    }
                    for n in self._nodes.values()
                ],
                "edges": [
                    {
                        "source_id": e.source_id,
                        "target_id": e.target_id,
                        "edge_type": e.edge_type.value,
                        "attributes": dict(e.attributes),
                    }
                    for e in self._edges
                ],
                "anchors": [
                    {
                        "exploration_node_id": a.exploration_node_id,
                        "asset_node_id": a.asset_node_id,
                    }
                    for a in self._anchors
                ],
                "coverage": self.coverage(),
            }
