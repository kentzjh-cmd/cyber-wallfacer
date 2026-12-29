"""Lightweight intermediate representation and unified graph builder for code collectors.

Language-specific extractors emit :class:`RawSink`, :class:`RawEndpoint`, and
:class:`RawCall` records while :class:`CodeGraphBuilder` owns canonical node ID
disambiguation, clustering/deduplication, auth-guard attachment, and
``SecurityNode`` / ``SecurityEdge`` assembly.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any

from wallfacer.models import (
    ControlLayer,
    EdgeOrigin,
    Evidence,
    NodeType,
    RelationType,
    SecurityEdge,
    SecurityNode,
)
from wallfacer.paths import files_match


def sinks_in_range(
    file_path: str,
    start_line: int,
    end_line: int,
    sinks: Sequence[tuple[SecurityNode, str, int]],
) -> list[tuple[SecurityNode, str, int]]:
    """Return sinks located in ``file_path`` within the inclusive line range."""
    return [
        sink
        for sink in sinks
        if files_match(file_path, sink[1]) and start_line <= sink[2] <= end_line
    ]


def emit_auth_guard_nodes_and_edges(
    *,
    endpoint_id: str,
    route_path: str,
    auth_middlewares: tuple[str, ...],
    source_name: str,
    file_path: str,
    line: int,
    project_id: str,
    auth_nodes_by_id: dict[str, SecurityNode],
    edges: list[SecurityEdge],
    seen_edges: set[tuple[str, str, str]],
    include_node_evidence: bool = True,
) -> None:
    """Attach ``AUTH_MIDDLEWARE`` nodes and ``GUARDED_BY_AUTH`` edges for an endpoint."""
    for mw in auth_middlewares:
        cleaned = mw.strip()
        if not cleaned:
            continue
        auth_id = f"auth:{cleaned}"
        if auth_id not in auth_nodes_by_id:
            node_evidence: tuple[Evidence, ...] = (
                (
                    Evidence(
                        source=source_name,
                        location=f"{file_path}:{line}",
                        summary=f"Auth middleware {cleaned} declared",
                    ),
                )
                if include_node_evidence
                else ()
            )
            auth_nodes_by_id[auth_id] = SecurityNode(
                node_id=auth_id,
                node_type=NodeType.AUTH_MIDDLEWARE,
                layer=ControlLayer.CODE,
                name=cleaned,
                attributes={"enforced": True, "file": file_path, "line": line},
                project_id=project_id,
                evidence=node_evidence,
            )
        edge_key = (endpoint_id, auth_id, RelationType.GUARDED_BY_AUTH.value)
        if edge_key in seen_edges:
            continue
        seen_edges.add(edge_key)
        edges.append(
            SecurityEdge(
                source_id=endpoint_id,
                target_id=auth_id,
                relation=RelationType.GUARDED_BY_AUTH,
                evidence=(
                    Evidence(
                        source=source_name,
                        location=f"{file_path}:{line}",
                        summary=f"Endpoint {route_path} guarded by {cleaned}",
                    ),
                ),
                origin=EdgeOrigin.DETERMINISTIC,
                confidence=1.0,
                project_id=project_id,
            )
        )


@dataclass(frozen=True, slots=True)
class RawCall:
    """A single endpoint-to-sink ``CALLS`` relationship emitted by an extractor."""

    sink_id: str
    source_name: str
    location: str
    summary: str


@dataclass(frozen=True, slots=True)
class RawEndpoint:
    """Language-agnostic HTTP endpoint IR fed into :class:`CodeGraphBuilder`."""

    method: str
    path: str
    file: str
    line: int
    source_name: str
    attributes: dict[str, Any]
    evidence_summary: str = ""
    auth_middlewares: tuple[str, ...] = ()
    auth_evidence_file: str = ""
    auth_evidence_line: int = 0
    auth_node_evidence: bool = True
    calls: tuple[RawCall, ...] = ()
    prefer_override: bool = True
    skip_duplicate_ep_id: bool = False


@dataclass(frozen=True, slots=True)
class RawSink:
    """Language-agnostic static finding IR fed into :class:`CodeGraphBuilder`."""

    sink_id: str
    rule_id: str
    name: str
    vuln_type: str
    vuln_type_raw: str
    file: str
    line: int
    end_line: int
    finding_key: str
    message: str
    source_name: str
    service: str = ""
    cwes: Any = ()
    ruleset: str = "sarif"
    ruleset_version: str = "unknown"
    route_hint: str = ""
    is_template_noise: bool = False
    explicit_node_id: bool = False
    partial_fingerprints: dict[str, str] | None = None


class CodeGraphBuilder:
    """Assemble deduplicated code-layer nodes and edges from extractor IR."""

    def __init__(self, project_id: str) -> None:
        self.project_id = project_id
        self._nodes_by_id: dict[str, SecurityNode] = {}
        self._auth_nodes_by_id: dict[str, SecurityNode] = {}
        self._edges: list[SecurityEdge] = []
        self._seen_edges: set[tuple[str, str, str]] = set()
        self._clustered_sinks: dict[tuple[str, str], tuple[SecurityNode, SecurityNode, list[int]]] = {}
        self._extra_nodes: list[SecurityNode] = []

    def add_sink(self, raw: RawSink) -> tuple[SecurityNode, str, int] | None:
        """Add or cluster a sink + vulnerability pair; return ``None`` when merged."""
        cluster_key = (raw.file, raw.rule_id)
        if cluster_key in self._clustered_sinks and not raw.explicit_node_id:
            existing_sink, existing_vuln, lines = self._clustered_sinks[cluster_key]
            if raw.line not in lines:
                lines.append(raw.line)
            sorted_lines = sorted(lines)
            existing_sink.attributes["occurrence_count"] = len(lines)
            existing_sink.attributes["lines"] = sorted_lines
            existing_vuln.attributes["occurrence_count"] = len(lines)
            existing_vuln.attributes["lines"] = sorted_lines
            return None

        ev = Evidence(
            source=raw.source_name,
            location=f"{raw.file}:{raw.line}",
            summary=raw.message,
        )
        sink_attrs: dict[str, Any] = {
            "rule_id": raw.rule_id,
            "finding_key": raw.finding_key,
            "file": raw.file,
            "line": raw.line,
            "end_line": raw.end_line,
            "lines": [raw.line],
            "occurrence_count": 1,
            "vuln_type": raw.vuln_type,
            "vuln_type_raw": raw.vuln_type_raw,
            "service": raw.service,
            "message": raw.message,
            "cwe": raw.cwes,
            "ruleset": raw.ruleset,
            "ruleset_version": raw.ruleset_version,
        }
        vuln_attrs: dict[str, Any] = {
            "rule_id": raw.rule_id,
            "vuln_type": raw.vuln_type,
            "vuln_type_raw": raw.vuln_type_raw,
            "file": raw.file,
            "line": raw.line,
            "lines": [raw.line],
            "occurrence_count": 1,
            "ruleset": raw.ruleset,
            "ruleset_version": raw.ruleset_version,
        }
        if raw.route_hint:
            sink_attrs["route_hint"] = raw.route_hint
            vuln_attrs["route_hint"] = raw.route_hint
        if raw.is_template_noise:
            sink_attrs["is_template_noise"] = True
            vuln_attrs["is_template_noise"] = True
        if raw.partial_fingerprints:
            sink_attrs["partial_fingerprints"] = dict(raw.partial_fingerprints)
            vuln_attrs["partial_fingerprints"] = dict(raw.partial_fingerprints)

        sink_node = SecurityNode(
            node_id=raw.sink_id,
            node_type=NodeType.CODE_SINK,
            layer=ControlLayer.CODE,
            name=raw.name,
            attributes=sink_attrs,
            project_id=self.project_id,
            evidence=(ev,),
        )
        vuln_id = f"vuln:{raw.sink_id}"
        vuln_node = SecurityNode(
            node_id=vuln_id,
            node_type=NodeType.VULNERABILITY,
            layer=ControlLayer.CODE,
            name=f"{raw.vuln_type} ({raw.rule_id})",
            attributes=vuln_attrs,
            project_id=self.project_id,
            evidence=(ev,),
        )
        self._clustered_sinks[cluster_key] = (sink_node, vuln_node, [raw.line])
        self._extra_nodes.extend((sink_node, vuln_node))
        self._edges.append(
            SecurityEdge(
                source_id=raw.sink_id,
                target_id=vuln_id,
                relation=RelationType.HAS_VULNERABILITY,
                evidence=(ev,),
                origin=EdgeOrigin.DETERMINISTIC,
                confidence=1.0,
                project_id=self.project_id,
            )
        )
        return (sink_node, raw.file, raw.line)

    def add_endpoint(self, raw: RawEndpoint) -> str | None:
        """Register an endpoint node, its auth guards, and its deduplicated ``CALLS`` edges."""
        http_method = raw.method.lower()
        base_ep_id = f"ep:{http_method}:{raw.path}"
        endpoint_id = (
            f"{base_ep_id}@{raw.file}:{raw.line}"
            if base_ep_id in self._nodes_by_id
            else base_ep_id
        )
        if raw.skip_duplicate_ep_id and endpoint_id in self._nodes_by_id:
            return None

        node_evidence: tuple[Evidence, ...] = (
            (
                Evidence(
                    source=raw.source_name,
                    location=f"{raw.file}:{raw.line}",
                    summary=raw.evidence_summary,
                ),
            )
            if raw.evidence_summary
            else ()
        )
        if endpoint_id not in self._nodes_by_id or raw.prefer_override:
            self._nodes_by_id[endpoint_id] = SecurityNode(
                node_id=endpoint_id,
                node_type=NodeType.CODE_ENDPOINT,
                layer=ControlLayer.CODE,
                name=f"{raw.method.upper()} {raw.path}",
                attributes=dict(raw.attributes),
                project_id=self.project_id,
                evidence=node_evidence,
            )

        if raw.auth_middlewares:
            emit_auth_guard_nodes_and_edges(
                endpoint_id=endpoint_id,
                route_path=raw.path,
                auth_middlewares=raw.auth_middlewares,
                source_name=raw.source_name,
                file_path=raw.auth_evidence_file or raw.file,
                line=raw.auth_evidence_line or raw.line,
                project_id=self.project_id,
                auth_nodes_by_id=self._auth_nodes_by_id,
                edges=self._edges,
                seen_edges=self._seen_edges,
                include_node_evidence=raw.auth_node_evidence,
            )

        for call in raw.calls:
            edge_key = (endpoint_id, call.sink_id, RelationType.CALLS.value)
            if edge_key in self._seen_edges:
                continue
            self._seen_edges.add(edge_key)
            self._edges.append(
                SecurityEdge(
                    source_id=endpoint_id,
                    target_id=call.sink_id,
                    relation=RelationType.CALLS,
                    evidence=(
                        Evidence(
                            source=call.source_name,
                            location=call.location,
                            summary=call.summary,
                        ),
                    ),
                    origin=EdgeOrigin.DETERMINISTIC,
                    confidence=1.0,
                    project_id=self.project_id,
                )
            )
        return endpoint_id

    def build(self) -> tuple[list[SecurityNode], list[SecurityEdge]]:
        """Return all assembled nodes and edges in deterministic insertion order."""
        return (
            [*self._extra_nodes, *self._nodes_by_id.values(), *self._auth_nodes_by_id.values()],
            list(self._edges),
        )


__all__ = [
    "CodeGraphBuilder",
    "RawCall",
    "RawEndpoint",
    "RawSink",
    "emit_auth_guard_nodes_and_edges",
    "sinks_in_range",
]
