"""Unified security graph store and cross-layer entity resolution."""

from __future__ import annotations

import threading
from collections import deque
from collections.abc import Sequence
from typing import Any, Protocol

from wallfacer.graph.attributes import (
    is_suppressed,
    merge_attributes,
    merge_evidence,
    merge_layered_anchors,
    resolve_owners,
)
from wallfacer.models import (
    AttackChain,
    AttrLayer,
    EdgeOrigin,
    Evidence,
    GraphProvenance,
    NodeType,
    RelationType,
    ReviewStatus,
    SecurityEdge,
    SecurityNode,
)

_EDGE_ORIGIN_RANK: dict[EdgeOrigin, int] = {
    EdgeOrigin.LLM_INFERRED: 0,
    EdgeOrigin.DETERMINISTIC: 1,
    EdgeOrigin.AGENT_ANCHORED: 2,
    EdgeOrigin.MANUAL_OVERRIDE: 3,
}


class GraphStore(Protocol):
    """Persistence contract for project-scoped cross-layer security graphs."""

    def upsert_node(self, node: SecurityNode) -> None:
        """Insert or update a security node scoped by ``node.project_id``."""
        ...

    def upsert_edge(self, edge: SecurityEdge) -> None:
        """Insert or update a directed security edge scoped by ``edge.project_id``."""
        ...

    def get_node(self, node_id: str, project_id: str = "default") -> SecurityNode | None:
        """Retrieve a node by ID within ``project_id``, or None if absent."""
        ...

    def list_nodes(self, project_id: str = "default") -> list[SecurityNode]:
        """List all nodes belonging to ``project_id``."""
        ...

    def incoming(self, target_id: str, project_id: str = "default") -> list[SecurityEdge]:
        """Return all edges pointing into ``target_id`` for backward traversal."""
        ...

    def outgoing(self, source_id: str, project_id: str = "default") -> list[SecurityEdge]:
        """Return all edges originating from ``source_id`` for blast-radius analysis."""
        ...

    def find_backward_paths(
        self,
        target_id: str,
        project_id: str = "default",
        max_depth: int = 8,
        min_confidence: float = 0.0,
    ) -> list[list[str]]:
        """Trace cycle-free paths ending at ``target_id``, ordered entry -> ... -> target."""
        ...

    def find_blast_radius(
        self,
        anchor_id: str,
        project_id: str = "default",
        max_depth: int = 8,
        min_confidence: float = 0.0,
    ) -> list[SecurityNode]:
        """Traverse outgoing edges forward from ``anchor_id`` to compute downstream reachability."""
        ...

    def save_chain(self, chain: AttackChain) -> None:
        """Persist or update an attack chain within ``chain.project_id``."""
        ...

    def delete_chain(self, chain_id: str, project_id: str = "default") -> bool:
        """Delete an attack chain by ID within ``project_id``; return whether it existed."""
        ...

    def get_chain(self, chain_id: str, project_id: str = "default") -> AttackChain | None:
        """Retrieve an attack chain by ID within ``project_id``."""
        ...

    def list_chains(self, project_id: str = "default") -> list[AttackChain]:
        """List all attack chains recorded under ``project_id``."""
        ...

    def get_project_stats(self, project_id: str = "default") -> dict[str, int]:
        """Return the project-scoped graph shape counts (nodes, edges, chains)."""
        ...


class EntityAligner(Protocol):
    """Contract for deterministic and LLM-assisted cross-layer entity resolution."""

    def align(self, store: GraphStore, project_id: str = "default") -> list[SecurityEdge]:
        """Discover and persist cross-layer edges with provenance and confidence."""
        ...


class SecurityGraph:
    """In-memory ``GraphStore`` implementation for unit tests and local tabletop simulations."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self.nodes: dict[str, SecurityNode] = {}
        self._nodes_by_project: dict[str, dict[str, SecurityNode]] = {}
        self._edge_map_by_project: dict[str, dict[tuple[str, str, str], SecurityEdge]] = {}
        self._outgoing_by_project: dict[str, dict[str, dict[tuple[str, str, str], SecurityEdge]]] = {}
        self._incoming_by_project: dict[str, dict[str, dict[tuple[str, str, str], SecurityEdge]]] = {}
        self._flat_edges_cache: list[SecurityEdge] | None = None
        self._chains_by_project: dict[str, dict[str, AttackChain]] = {}

    @staticmethod
    def _edge_key(edge: SecurityEdge) -> tuple[str, str, str]:
        rel_value = edge.relation.value if hasattr(edge.relation, "value") else str(edge.relation)
        return (edge.source_id, edge.target_id, rel_value)

    @property
    def edges(self) -> list[SecurityEdge]:
        """Return a flat list of all edges across projects (lazily cached)."""
        with self._lock:
            if self._flat_edges_cache is None:
                self._flat_edges_cache = [
                    edge
                    for project_edges in self._edge_map_by_project.values()
                    for edge in project_edges.values()
                ]
            return list(self._flat_edges_cache)

    def add_node(self, node: SecurityNode) -> None:
        """Register or update a node in the security graph."""
        self.upsert_node(node)

    def add_edge(self, edge: SecurityEdge) -> None:
        """Register a directed relationship between two nodes."""
        self.upsert_edge(edge)

    def upsert_node(self, node: SecurityNode) -> None:
        """Insert or update a security node scoped by ``node.project_id``.

        The write is **layer aware**: attributes owned by another provenance
        layer (an LLM review, a human verdict) are preserved, while the facts
        this writer owns are refreshed. Node-level evidence accumulates.
        """
        with self._lock:
            project_nodes = self._nodes_by_project.setdefault(node.project_id, {})
            existing = project_nodes.get(node.node_id)
            if existing is None:
                resolved_owners = resolve_owners(
                    node.attributes,
                    node.attr_owners,
                    default_layer=node.provenance.to_attr_layer().value,
                )
                stored = SecurityNode(
                    node_id=node.node_id,
                    node_type=node.node_type,
                    layer=node.layer,
                    name=node.name,
                    attributes=dict(node.attributes),
                    project_id=node.project_id,
                    attr_owners=resolved_owners,
                    evidence=tuple(node.evidence),
                    provenance=node.provenance,
                    review_status=node.review_status,
                    layered_anchors=merge_layered_anchors((), node.layered_anchors),
                )
            else:
                incoming_owners = resolve_owners(
                    node.attributes,
                    node.attr_owners,
                    default_layer=node.provenance.to_attr_layer().value,
                )
                attributes, owners = merge_attributes(
                    existing.attributes,
                    existing.attr_owners,
                    node.attributes,
                    incoming_owners,
                )
                merged_provenance = (
                    GraphProvenance.AGENT_ANCHORED
                    if (
                        existing.provenance is GraphProvenance.AGENT_ANCHORED
                        or node.provenance is GraphProvenance.AGENT_ANCHORED
                    )
                    else GraphProvenance.COLLECTOR
                )
                if node.provenance is GraphProvenance.AGENT_ANCHORED:
                    merged_review = (
                        node.review_status
                        if node.review_status is not ReviewStatus.UNREVIEWED
                        else existing.review_status
                    )
                elif existing.review_status is not ReviewStatus.UNREVIEWED:
                    # A deterministic collector re-sync must not wipe a prior review.
                    merged_review = existing.review_status
                else:
                    merged_review = node.review_status
                stored = SecurityNode(
                    node_id=node.node_id,
                    node_type=node.node_type,
                    layer=node.layer,
                    name=node.name,
                    attributes=attributes,
                    project_id=node.project_id,
                    attr_owners=owners,
                    evidence=merge_evidence(existing.evidence, node.evidence),
                    provenance=merged_provenance,
                    review_status=merged_review,
                    layered_anchors=merge_layered_anchors(
                        existing.layered_anchors, node.layered_anchors
                    ),
                )
            project_nodes[node.node_id] = stored
            existing_flat = self.nodes.get(node.node_id)
            if (
                node.project_id == "default"
                or existing_flat is None
                or existing_flat.project_id == node.project_id
            ):
                self.nodes[node.node_id] = stored

    def set_node_review_status(
        self,
        node_id: str,
        review_status: ReviewStatus,
        *,
        project_id: str = "default",
        extra_attributes: dict[str, Any] | None = None,
        layered_anchors: tuple[dict[str, Any], ...] | None = None,
        evidence: tuple[Evidence, ...] | None = None,
        provenance: GraphProvenance | None = None,
    ) -> SecurityNode | None:
        """Explicitly update a node's ``review_status`` (used by refutation & stale invalidation)."""
        with self._lock:
            project_nodes = self._nodes_by_project.get(project_id)
            if not project_nodes or node_id not in project_nodes:
                return None
            existing = project_nodes[node_id]
            attributes = dict(existing.attributes)
            owners = dict(existing.attr_owners)
            if extra_attributes:
                owner_layer = (
                    provenance.to_attr_layer().value
                    if provenance is not None
                    else AttrLayer.MANUAL.value
                )
                for key, val in extra_attributes.items():
                    attributes[key] = val
                    owners[key] = owner_layer
            updated = SecurityNode(
                node_id=existing.node_id,
                node_type=existing.node_type,
                layer=existing.layer,
                name=existing.name,
                attributes=attributes,
                project_id=existing.project_id,
                attr_owners=owners,
                evidence=(
                    merge_evidence(existing.evidence, evidence)
                    if evidence is not None
                    else existing.evidence
                ),
                provenance=provenance if provenance is not None else existing.provenance,
                review_status=review_status,
                layered_anchors=(
                    merge_layered_anchors(existing.layered_anchors, layered_anchors)
                    if layered_anchors is not None
                    else existing.layered_anchors
                ),
            )
            project_nodes[node_id] = updated
            if project_id == "default" or node_id in self.nodes:
                if node_id in self.nodes and self.nodes[node_id].project_id == project_id:
                    self.nodes[node_id] = updated
            return updated

    def upsert_edge(self, edge: SecurityEdge) -> None:
        """Insert or update a directed security edge scoped by ``edge.project_id`` in O(1)."""
        with self._lock:
            key = self._edge_key(edge)
            project_edges = self._edge_map_by_project.setdefault(edge.project_id, {})
            existing = project_edges.get(key)
            if existing is not None:
                merged_provenance = (
                    GraphProvenance.AGENT_ANCHORED
                    if (
                        existing.provenance is GraphProvenance.AGENT_ANCHORED
                        or edge.provenance is GraphProvenance.AGENT_ANCHORED
                    )
                    else GraphProvenance.COLLECTOR
                )
                if edge.provenance is GraphProvenance.AGENT_ANCHORED:
                    merged_review = (
                        edge.review_status
                        if edge.review_status is not ReviewStatus.UNREVIEWED
                        else existing.review_status
                    )
                elif existing.review_status is not ReviewStatus.UNREVIEWED:
                    merged_review = existing.review_status
                else:
                    merged_review = edge.review_status
                existing_rank = _EDGE_ORIGIN_RANK.get(existing.origin, 1)
                new_rank = _EDGE_ORIGIN_RANK.get(edge.origin, 1)
                if new_rank < existing_rank:
                    resolved_origin = existing.origin
                    resolved_confidence = existing.confidence
                else:
                    resolved_origin = edge.origin
                    resolved_confidence = edge.confidence
                edge = SecurityEdge(
                    source_id=edge.source_id,
                    target_id=edge.target_id,
                    relation=edge.relation,
                    evidence=merge_evidence(existing.evidence, edge.evidence),
                    origin=resolved_origin,
                    confidence=resolved_confidence,
                    project_id=edge.project_id,
                    requires_all=edge.requires_all or existing.requires_all,
                    provenance=merged_provenance,
                    review_status=merged_review,
                    layered_anchors=merge_layered_anchors(
                        existing.layered_anchors, edge.layered_anchors
                    ),
                )
            project_edges[key] = edge
            out_adj = self._outgoing_by_project.setdefault(edge.project_id, {})
            out_adj.setdefault(edge.source_id, {})[key] = edge
            in_adj = self._incoming_by_project.setdefault(edge.project_id, {})
            in_adj.setdefault(edge.target_id, {})[key] = edge
            self._flat_edges_cache = None

    def set_edge_review_status(
        self,
        source_id: str,
        target_id: str,
        relation: RelationType | str,
        review_status: ReviewStatus,
        *,
        project_id: str = "default",
        layered_anchors: tuple[dict[str, Any], ...] | None = None,
        evidence: tuple[Evidence, ...] | None = None,
        provenance: GraphProvenance | None = None,
        origin: EdgeOrigin | None = None,
    ) -> SecurityEdge | None:
        """Explicitly update an edge's ``review_status`` (used by refutation & stale invalidation)."""
        with self._lock:
            rel_value = relation.value if hasattr(relation, "value") else str(relation)
            key = (source_id, target_id, rel_value)
            project_edges = self._edge_map_by_project.get(project_id)
            if not project_edges or key not in project_edges:
                return None
            existing = project_edges[key]
            updated = SecurityEdge(
                source_id=existing.source_id,
                target_id=existing.target_id,
                relation=existing.relation,
                evidence=(
                    merge_evidence(existing.evidence, evidence)
                    if evidence is not None
                    else existing.evidence
                ),
                origin=origin if origin is not None else existing.origin,
                confidence=existing.confidence,
                project_id=existing.project_id,
                requires_all=existing.requires_all,
                provenance=provenance if provenance is not None else existing.provenance,
                review_status=review_status,
                layered_anchors=(
                    merge_layered_anchors(existing.layered_anchors, layered_anchors)
                    if layered_anchors is not None
                    else existing.layered_anchors
                ),
            )
            project_edges[key] = updated
            self._outgoing_by_project.setdefault(project_id, {}).setdefault(source_id, {})[key] = updated
            self._incoming_by_project.setdefault(project_id, {}).setdefault(target_id, {})[key] = updated
            self._flat_edges_cache = None
            return updated

    def get_node(self, node_id: str, project_id: str = "default") -> SecurityNode | None:
        """Retrieve a node by ID within ``project_id``, or None if absent."""
        with self._lock:
            return self._nodes_by_project.get(project_id, {}).get(node_id)

    def list_nodes(self, project_id: str = "default") -> list[SecurityNode]:
        """List all nodes belonging to ``project_id``."""
        with self._lock:
            return list(self._nodes_by_project.get(project_id, {}).values())

    def upsert_nodes_batch(self, nodes: Sequence[SecurityNode]) -> int:
        """Bulk-upsert security nodes into ``project_id`` namespaces."""
        with self._lock:
            for node in nodes:
                self.upsert_node(node)
            return len(nodes)

    def upsert_edges_batch(self, edges: Sequence[SecurityEdge]) -> int:
        """Bulk-upsert directed security edges into ``project_id`` namespaces."""
        with self._lock:
            for edge in edges:
                self.upsert_edge(edge)
            return len(edges)

    def list_edges(self, project_id: str = "default") -> list[SecurityEdge]:
        """List all directed edges belonging to ``project_id``."""
        with self._lock:
            return list(self._edge_map_by_project.get(project_id, {}).values())

    def incoming(self, target_id: str, project_id: str = "default") -> list[SecurityEdge]:
        """Return all edges pointing into ``target_id`` within ``project_id`` in O(deg_in)."""
        with self._lock:
            return list(
                self._incoming_by_project.get(project_id, {}).get(target_id, {}).values()
            )

    def outgoing(self, source_id: str, project_id: str = "default") -> list[SecurityEdge]:
        """Return all edges originating from ``source_id`` within ``project_id`` in O(deg_out)."""
        with self._lock:
            return list(
                self._outgoing_by_project.get(project_id, {}).get(source_id, {}).values()
            )

    def find_backward_paths(
        self,
        target_id: str,
        project_id: str = "default",
        max_depth: int = 8,
        min_confidence: float = 0.0,
        max_paths: int = 64,
        max_expansions: int | None = None,
    ) -> list[list[str]]:
        """Trace cycle-free paths ending at ``target_id`` (entry -> ... -> target).

        Traverses shortest-first (BFS), skips non-path control/context edges
        (while retaining ``PROTECTED_BY`` so ingress->WAF chains remain intact),
        deduplicates identical node sequences produced by parallel edges, and
        bounds both emitted paths (``max_paths``) and BFS node expansions
        (``max_expansions``) to prevent exponential blowup on dense LLM-aligned
        graphs.
        """
        non_path_relations = frozenset(
            {
                RelationType.OBSERVED_AS,
                RelationType.HAS_BASELINE,
                RelationType.MONITORED_BY,
                RelationType.DETECTED_BY,
                RelationType.HAS_RULE,
                RelationType.GUARDED_BY_AUTH,
            }
        )
        cap = max(1, int(max_paths))
        expansion_cap = (
            max(cap * 64, 4096) if max_expansions is None else max(1, int(max_expansions))
        )
        with self._lock:
            target_node = self.get_node(target_id, project_id=project_id)
            if target_node is None:
                return []
            forbid_code_sink_origin = target_node.node_type == NodeType.CODE_SINK

            results: list[list[str]] = []
            seen_paths: set[tuple[str, ...]] = set()
            queue: deque[tuple[str, tuple[str, ...]]] = deque([(target_id, (target_id,))])
            expansions = 0

            while queue and len(results) < cap and expansions < expansion_cap:
                current_id, reverse_path = queue.popleft()
                expansions += 1
                depth = len(reverse_path) - 1
                next_ids: list[str] = []
                if depth < max_depth:
                    seen_next: set[str] = set()
                    for edge in self.incoming(current_id, project_id=project_id):
                        if (
                            edge.confidence < min_confidence
                            or edge.review_status is ReviewStatus.REFUTED
                            or edge.source_id in reverse_path
                            or edge.relation in non_path_relations
                        ):
                            continue
                        src_node = self.get_node(edge.source_id, project_id=project_id)
                        if src_node is not None and (
                            is_suppressed(src_node)
                            or (forbid_code_sink_origin and src_node.node_type == NodeType.CODE_SINK)
                        ):
                            continue
                        if edge.source_id not in seen_next:
                            seen_next.add(edge.source_id)
                            next_ids.append(edge.source_id)
                    next_ids.sort()

                if not next_ids:
                    if len(reverse_path) > 1:
                        forward = tuple(reversed(reverse_path))
                        if forward not in seen_paths:
                            seen_paths.add(forward)
                            results.append(list(forward))
                    continue

                remaining = expansion_cap - expansions
                for src_id in next_ids:
                    if len(queue) >= remaining:
                        break
                    queue.append((src_id, (*reverse_path, src_id)))

            return results

    def find_blast_radius(
        self,
        anchor_id: str,
        project_id: str = "default",
        max_depth: int = 8,
        min_confidence: float = 0.0,
    ) -> list[SecurityNode]:
        """Traverse outgoing edges forward from ``anchor_id`` to compute downstream reachability."""
        with self._lock:
            if self.get_node(anchor_id, project_id=project_id) is None:
                return []

            visited: set[str] = {anchor_id}
            reachable: list[SecurityNode] = []
            queue: deque[tuple[str, int]] = deque([(anchor_id, 0)])

            while queue:
                current_id, depth = queue.popleft()
                if depth >= max_depth:
                    continue
                for edge in self.outgoing(current_id, project_id=project_id):
                    if (
                        edge.confidence < min_confidence
                        or edge.review_status is ReviewStatus.REFUTED
                        or edge.target_id in visited
                    ):
                        continue
                    visited.add(edge.target_id)
                    node = self.get_node(edge.target_id, project_id=project_id)
                    if node is not None:
                        reachable.append(node)
                    queue.append((edge.target_id, depth + 1))

            return reachable

    def save_chain(self, chain: AttackChain) -> None:
        """Persist or update an attack chain within ``chain.project_id``."""
        with self._lock:
            project_chains = self._chains_by_project.setdefault(chain.project_id, {})
            project_chains[chain.chain_id] = chain

    def get_chain(self, chain_id: str, project_id: str = "default") -> AttackChain | None:
        """Retrieve an attack chain by ID within ``project_id``."""
        with self._lock:
            return self._chains_by_project.get(project_id, {}).get(chain_id)

    def list_chains(self, project_id: str = "default") -> list[AttackChain]:
        """List all attack chains recorded under ``project_id``."""
        with self._lock:
            return list(self._chains_by_project.get(project_id, {}).values())

    def delete_chain(self, chain_id: str, project_id: str = "default") -> bool:
        """Delete an attack chain within ``project_id``; return True if deleted."""
        with self._lock:
            project_chains = self._chains_by_project.get(project_id)
            if not project_chains or chain_id not in project_chains:
                return False
            del project_chains[chain_id]
            return True

    def clear_project(self, project_id: str = "default") -> int:
        """Delete all nodes, edges, and chains belonging to ``project_id``."""
        with self._lock:
            removed_nodes = self._nodes_by_project.pop(project_id, {})
            self._edge_map_by_project.pop(project_id, None)
            self._outgoing_by_project.pop(project_id, None)
            self._incoming_by_project.pop(project_id, None)
            self._flat_edges_cache = None
            removed_chains = self._chains_by_project.pop(project_id, {})
            if project_id == "default":
                for nid in removed_nodes:
                    self.nodes.pop(nid, None)
            else:
                for nid in removed_nodes:
                    existing = self.nodes.get(nid)
                    if existing is not None and existing.project_id == project_id:
                        self.nodes.pop(nid, None)
            return len(removed_nodes) + len(removed_chains)

    def get_project_stats(self, project_id: str = "default") -> dict[str, int]:
        """Return node, edge, and chain counts for ``project_id``."""
        with self._lock:
            return {
                "node_count": len(self._nodes_by_project.get(project_id, {})),
                "edge_count": len(self._edge_map_by_project.get(project_id, {})),
                "chain_count": len(self._chains_by_project.get(project_id, {})),
            }


from wallfacer.graph.aligner import (  # noqa: E402
    DEFAULT_ALIGNMENT_RULES,
    AlignmentRule,
    DeterministicEntityAligner,
    find_unaligned_nodes,
)
from wallfacer.graph.config_recon import (  # noqa: E402
    ConfigReconAgent,
    ConfigReconReport,
    resolve_workspace_config_roots,
)
from wallfacer.graph.exploration import (  # noqa: E402
    ExplorationEdge,
    ExplorationGraph,
    ExplorationNode,
)
from wallfacer.graph.llm_aligner import LLMEntityAligner, apply_manual_override  # noqa: E402
from wallfacer.graph.neo4j_store import (  # noqa: E402
    Neo4jConfig,
    Neo4jGraphStore,
    resolve_neo4j_config,
)
from wallfacer.graph.snapshot import (  # noqa: E402
    DEFAULT_SNAPSHOT_RELPATH,
    GRAPH_SNAPSHOT_SCHEMA_VERSION,
    default_graph_snapshot_path,
    load_graph_snapshot,
    save_graph_snapshot,
)

__all__ = [
    "AlignmentRule",
    "ConfigReconAgent",
    "ConfigReconReport",
    "DEFAULT_ALIGNMENT_RULES",
    "DEFAULT_SNAPSHOT_RELPATH",
    "DeterministicEntityAligner",
    "EntityAligner",
    "ExplorationEdge",
    "ExplorationGraph",
    "ExplorationNode",
    "GRAPH_SNAPSHOT_SCHEMA_VERSION",
    "GraphStore",
    "LLMEntityAligner",
    "Neo4jConfig",
    "Neo4jGraphStore",
    "SecurityGraph",
    "apply_manual_override",
    "default_graph_snapshot_path",
    "find_unaligned_nodes",
    "load_graph_snapshot",
    "resolve_neo4j_config",
    "resolve_workspace_config_roots",
    "save_graph_snapshot",
]
