"""Neo4j GraphStore adapter with parameterized Cypher and lazy driver loading."""

from __future__ import annotations

import json
from typing import Any

from wallfacer.models import (
    AttackChain,
    ChainStatus,
    ControlGate,
    ControlLayer,
    EdgeOrigin,
    Evidence,
    ExploitHypothesis,
    GateVerdict,
    KillChainStage,
    NodeType,
    RelationType,
    RemediationOption,
    SecurityEdge,
    SecurityNode,
    VerificationLevel,
)

_ALLOWED_NODE_LABELS: frozenset[str] = frozenset(nt.name for nt in NodeType)
_ALLOWED_REL_TYPES: frozenset[str] = frozenset(rt.value for rt in RelationType)


def _validate_node_label(node_type: NodeType) -> str:
    label = node_type.name
    if label not in _ALLOWED_NODE_LABELS:
        raise ValueError(f"Unsupported Neo4j node label: {label!r}")
    return label


def _validate_rel_type(relation: RelationType | str) -> str:
    rel_value = relation.value if isinstance(relation, RelationType) else str(relation)
    if rel_value not in _ALLOWED_REL_TYPES:
        raise ValueError(f"Unsupported or unsafe Neo4j relationship type: {rel_value!r}")
    return rel_value


def _validate_max_depth(max_depth: int) -> int:
    if not isinstance(max_depth, int) or isinstance(max_depth, bool) or not (1 <= max_depth <= 20):
        raise ValueError(f"max_depth must be an integer between 1 and 20, got {max_depth!r}")
    return max_depth


def _serialize_evidences(evidences: tuple[Evidence, ...] | list[Evidence]) -> str:
    return json.dumps(
        [
            {
                "source": ev.source,
                "location": ev.location,
                "summary": ev.summary,
                "raw_ref": ev.raw_ref,
            }
            for ev in evidences
        ],
        ensure_ascii=False,
    )


def _deserialize_evidences(raw_json: str | None) -> list[Evidence]:
    if not raw_json:
        return []
    items = json.loads(raw_json)
    return [
        Evidence(
            source=item["source"],
            location=item["location"],
            summary=item["summary"],
            raw_ref=item.get("raw_ref"),
        )
        for item in items
    ]


def _serialize_chain(chain: AttackChain) -> str:
    payload: dict[str, Any] = {
        "chain_id": chain.chain_id,
        "project_id": chain.project_id,
        "target_node_id": chain.target_node_id,
        "anchor_node_id": chain.anchor_node_id,
        "path_node_ids": list(chain.path_node_ids),
        "status": chain.status.value,
        "blast_radius_node_ids": list(chain.blast_radius_node_ids),
        "verification_level": chain.verification_level.value,
        "exploit_hypothesis": (
            {
                "vuln_type": chain.exploit_hypothesis.vuln_type,
                "vector": chain.exploit_hypothesis.vector,
                "entry_point": chain.exploit_hypothesis.entry_point,
                "minimal_payload": chain.exploit_hypothesis.minimal_payload,
                "expected_indicator": chain.exploit_hypothesis.expected_indicator,
            }
            if chain.exploit_hypothesis is not None
            else None
        ),
        "gates": [
            {
                "gate_id": g.gate_id,
                "layer": g.layer.value,
                "description": g.description,
                "verdict": g.verdict.value,
                "stage": g.stage.value,
                "priority": g.priority,
                "node_id": g.node_id,
                "verification_level": g.verification_level.value,
                "confidence": g.confidence,
                "evidences": json.loads(_serialize_evidences(g.evidences)),
            }
            for g in chain.gates
        ],
        "remediations": [
            {
                "layer": r.layer.value,
                "title": r.title,
                "action_type": r.action_type,
                "estimated_cost": r.estimated_cost,
                "patch_preview": r.patch_preview,
                "target_stage": r.target_stage.value if r.target_stage else None,
                "time_to_apply": r.time_to_apply,
            }
            for r in chain.remediations
        ],
        "closure_evidences": json.loads(_serialize_evidences(chain.closure_evidences)),
    }
    return json.dumps(payload, ensure_ascii=False)


def _deserialize_chain(raw_json: str) -> AttackChain:
    data = json.loads(raw_json)
    hyp_data = data.get("exploit_hypothesis")
    hypothesis = (
        ExploitHypothesis(
            vuln_type=hyp_data["vuln_type"],
            vector=hyp_data["vector"],
            entry_point=hyp_data["entry_point"],
            minimal_payload=hyp_data.get("minimal_payload", ""),
            expected_indicator=hyp_data.get("expected_indicator", ""),
        )
        if hyp_data is not None
        else None
    )
    gates = [
        ControlGate(
            gate_id=g["gate_id"],
            layer=ControlLayer(g["layer"]),
            description=g["description"],
            verdict=GateVerdict(g["verdict"]),
            stage=KillChainStage(g["stage"]),
            priority=g.get("priority"),
            node_id=g.get("node_id"),
            verification_level=VerificationLevel(g["verification_level"]),
            confidence=float(g.get("confidence", 1.0)),
            evidences=[
                Evidence(
                    source=ev["source"],
                    location=ev["location"],
                    summary=ev["summary"],
                    raw_ref=ev.get("raw_ref"),
                )
                for ev in g.get("evidences", [])
            ],
        )
        for g in data.get("gates", [])
    ]
    remediations = [
        RemediationOption(
            layer=ControlLayer(r["layer"]),
            title=r["title"],
            action_type=r["action_type"],
            estimated_cost=r["estimated_cost"],
            patch_preview=r.get("patch_preview", ""),
            target_stage=KillChainStage(r["target_stage"]) if r.get("target_stage") else None,
            time_to_apply=r.get("time_to_apply", "minutes"),
        )
        for r in data.get("remediations", [])
    ]
    closure_evidences = [
        Evidence(
            source=ev["source"],
            location=ev["location"],
            summary=ev["summary"],
            raw_ref=ev.get("raw_ref"),
        )
        for ev in data.get("closure_evidences", [])
    ]
    return AttackChain(
        chain_id=data["chain_id"],
        target_node_id=data["target_node_id"],
        anchor_node_id=data.get("anchor_node_id"),
        path_node_ids=list(data.get("path_node_ids", [])),
        gates=gates,
        status=ChainStatus(data["status"]),
        remediations=remediations,
        project_id=data.get("project_id", "default"),
        exploit_hypothesis=hypothesis,
        blast_radius_node_ids=list(data.get("blast_radius_node_ids", [])),
        verification_level=VerificationLevel(
            data.get("verification_level", VerificationLevel.STATIC_ANALYSIS.value)
        ),
        closure_evidences=closure_evidences,
    )


class Neo4jGraphStore:
    """``GraphStore`` implementation backed by Neo4j via parameterized Cypher queries."""

    def __init__(self, driver: Any, database: str = "neo4j") -> None:
        self._driver = driver
        self._database = database

    @classmethod
    def from_uri(
        cls,
        uri: str,
        user: str,
        password: str,
        database: str = "neo4j",
    ) -> Neo4jGraphStore:
        """Create a ``Neo4jGraphStore`` using lazy ``neo4j`` driver initialization."""
        try:
            from neo4j import GraphDatabase  # type: ignore[import-not-found]
        except ImportError as exc:
            raise RuntimeError(
                "The 'neo4j' Python package is required for Neo4jGraphStore.from_uri(); "
                "install optional extra 'cyber-wallfacer[neo4j]'."
            ) from exc
        driver = GraphDatabase.driver(uri, auth=(user, password))
        return cls(driver=driver, database=database)

    def close(self) -> None:
        """Close the underlying Neo4j driver."""
        if hasattr(self._driver, "close"):
            self._driver.close()

    def __enter__(self) -> Neo4jGraphStore:
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()

    def _run(self, query: str, **params: Any) -> list[dict[str, Any]]:
        with self._driver.session(database=self._database) as session:
            result = session.run(query, parameters=params)
            if hasattr(result, "data"):
                return list(result.data())
            return [dict(row) for row in result]

    def ensure_constraints(self) -> None:
        """Create single-property uniqueness constraints compatible with Neo4j 5 Community."""
        self._run(
            "CREATE CONSTRAINT wallfacer_node_scoped_unique IF NOT EXISTS "
            "FOR (n:SecurityNode) REQUIRE n.scoped_id IS UNIQUE"
        )
        self._run(
            "CREATE CONSTRAINT wallfacer_chain_scoped_unique IF NOT EXISTS "
            "FOR (c:AttackChain) REQUIRE c.scoped_id IS UNIQUE"
        )

    def upsert_node(self, node: SecurityNode) -> None:
        """Insert or update a security node scoped by ``node.project_id``."""
        label = _validate_node_label(node.node_type)
        scoped_id = f"{node.project_id}:{node.node_id}"
        query = (
            f"MERGE (n:SecurityNode:{label} {{scoped_id: $scoped_id}}) "
            "SET n.project_id = $project_id, n.node_id = $node_id, "
            "n.name = $name, n.node_type = $node_type, n.layer = $layer, "
            "n.attributes_json = $attributes_json"
        )
        self._run(
            query,
            scoped_id=scoped_id,
            project_id=node.project_id,
            node_id=node.node_id,
            name=node.name,
            node_type=node.node_type.value,
            layer=node.layer.value,
            attributes_json=json.dumps(node.attributes, ensure_ascii=False),
        )

    def upsert_edge(self, edge: SecurityEdge) -> None:
        """Insert or update a directed security edge scoped by ``edge.project_id``."""
        rel_type = _validate_rel_type(edge.relation)
        query = (
            "MATCH (a:SecurityNode {project_id: $project_id, node_id: $source_id}), "
            "(b:SecurityNode {project_id: $project_id, node_id: $target_id}) "
            f"MERGE (a)-[r:{rel_type} {{project_id: $project_id}}]->(b) "
            "SET r.origin = $origin, r.confidence = $confidence, r.evidence_json = $evidence_json"
        )
        self._run(
            query,
            project_id=edge.project_id,
            source_id=edge.source_id,
            target_id=edge.target_id,
            origin=edge.origin.value,
            confidence=edge.confidence,
            evidence_json=_serialize_evidences(edge.evidence),
        )

    def get_node(self, node_id: str, project_id: str = "default") -> SecurityNode | None:
        """Retrieve a node by ID within ``project_id``, or None if absent."""
        rows = self._run(
            "MATCH (n:SecurityNode {project_id: $project_id, node_id: $node_id}) "
            "RETURN n.node_id AS node_id, n.node_type AS node_type, n.layer AS layer, "
            "n.name AS name, n.attributes_json AS attributes_json, n.project_id AS project_id",
            project_id=project_id,
            node_id=node_id,
        )
        if not rows:
            return None
        return self._row_to_node(rows[0])

    def list_nodes(self, project_id: str = "default") -> list[SecurityNode]:
        """List all nodes belonging to ``project_id``."""
        rows = self._run(
            "MATCH (n:SecurityNode {project_id: $project_id}) "
            "RETURN n.node_id AS node_id, n.node_type AS node_type, n.layer AS layer, "
            "n.name AS name, n.attributes_json AS attributes_json, n.project_id AS project_id",
            project_id=project_id,
        )
        return [self._row_to_node(row) for row in rows]

    def incoming(self, target_id: str, project_id: str = "default") -> list[SecurityEdge]:
        """Return all edges pointing into ``target_id`` within ``project_id``."""
        rows = self._run(
            "MATCH (s:SecurityNode {project_id: $project_id})-[r {project_id: $project_id}]->"
            "(t:SecurityNode {project_id: $project_id, node_id: $target_id}) "
            "RETURN s.node_id AS source_id, t.node_id AS target_id, type(r) AS relation, "
            "r.origin AS origin, r.confidence AS confidence, r.evidence_json AS evidence_json, "
            "r.project_id AS project_id",
            project_id=project_id,
            target_id=target_id,
        )
        return [self._row_to_edge(row) for row in rows]

    def outgoing(self, source_id: str, project_id: str = "default") -> list[SecurityEdge]:
        """Return all edges originating from ``source_id`` within ``project_id``."""
        rows = self._run(
            "MATCH (s:SecurityNode {project_id: $project_id, node_id: $source_id})-"
            "[r {project_id: $project_id}]->(t:SecurityNode {project_id: $project_id}) "
            "RETURN s.node_id AS source_id, t.node_id AS target_id, type(r) AS relation, "
            "r.origin AS origin, r.confidence AS confidence, r.evidence_json AS evidence_json, "
            "r.project_id AS project_id",
            project_id=project_id,
            source_id=source_id,
        )
        return [self._row_to_edge(row) for row in rows]

    def find_backward_paths(
        self,
        target_id: str,
        project_id: str = "default",
        max_depth: int = 8,
        min_confidence: float = 0.0,
    ) -> list[list[str]]:
        """Trace cycle-free paths ending at ``target_id``, ordered entry -> ... -> target."""
        depth = _validate_max_depth(max_depth)
        query = (
            f"MATCH p = (start:SecurityNode {{project_id: $project_id}})-[r*1..{depth}]->"
            "(target:SecurityNode {project_id: $project_id, node_id: $target_id}) "
            "WHERE NOT EXISTS { (:SecurityNode {project_id: $project_id})-->(start) } "
            "AND ALL(rel IN r WHERE rel.project_id = $project_id AND rel.confidence >= $min_confidence) "
            "RETURN [n IN nodes(p) | n.node_id] AS path_node_ids"
        )
        rows = self._run(
            query,
            project_id=project_id,
            target_id=target_id,
            min_confidence=min_confidence,
        )
        return [list(row["path_node_ids"]) for row in rows if row.get("path_node_ids")]

    def find_blast_radius(
        self,
        anchor_id: str,
        project_id: str = "default",
        max_depth: int = 8,
        min_confidence: float = 0.0,
    ) -> list[SecurityNode]:
        """Traverse outgoing edges forward from ``anchor_id`` to compute downstream reachability."""
        depth = _validate_max_depth(max_depth)
        query = (
            "MATCH (anchor:SecurityNode {project_id: $project_id, node_id: $anchor_id})"
            f"-[r*1..{depth}]->(n:SecurityNode {{project_id: $project_id}}) "
            "WHERE n.node_id <> $anchor_id "
            "AND ALL(rel IN r WHERE rel.project_id = $project_id AND rel.confidence >= $min_confidence) "
            "RETURN DISTINCT n.node_id AS node_id, n.node_type AS node_type, n.layer AS layer, "
            "n.name AS name, n.attributes_json AS attributes_json, n.project_id AS project_id"
        )
        rows = self._run(
            query,
            project_id=project_id,
            anchor_id=anchor_id,
            min_confidence=min_confidence,
        )
        return [self._row_to_node(row) for row in rows]

    def save_chain(self, chain: AttackChain) -> None:
        """Persist or update an attack chain within ``chain.project_id``."""
        scoped_id = f"{chain.project_id}:{chain.chain_id}"
        self._run(
            "MERGE (c:AttackChain {scoped_id: $scoped_id}) "
            "SET c.project_id = $project_id, c.chain_id = $chain_id, "
            "c.target_node_id = $target_node_id, c.status = $status, "
            "c.payload_json = $payload_json",
            scoped_id=scoped_id,
            project_id=chain.project_id,
            chain_id=chain.chain_id,
            target_node_id=chain.target_node_id,
            status=chain.status.value,
            payload_json=_serialize_chain(chain),
        )

    def get_chain(self, chain_id: str, project_id: str = "default") -> AttackChain | None:
        """Retrieve an attack chain by ID within ``project_id``."""
        rows = self._run(
            "MATCH (c:AttackChain {project_id: $project_id, chain_id: $chain_id}) "
            "RETURN c.payload_json AS payload_json",
            project_id=project_id,
            chain_id=chain_id,
        )
        if not rows:
            return None
        return _deserialize_chain(rows[0]["payload_json"])

    def list_chains(self, project_id: str = "default") -> list[AttackChain]:
        """List all attack chains recorded under ``project_id``."""
        rows = self._run(
            "MATCH (c:AttackChain {project_id: $project_id}) RETURN c.payload_json AS payload_json",
            project_id=project_id,
        )
        return [_deserialize_chain(row["payload_json"]) for row in rows]

    @staticmethod
    def _row_to_node(row: dict[str, Any]) -> SecurityNode:
        attrs = json.loads(row["attributes_json"]) if row.get("attributes_json") else {}
        return SecurityNode(
            node_id=row["node_id"],
            node_type=NodeType(row["node_type"]),
            layer=ControlLayer(row["layer"]),
            name=row["name"],
            attributes=attrs,
            project_id=row.get("project_id", "default"),
        )

    @staticmethod
    def _row_to_edge(row: dict[str, Any]) -> SecurityEdge:
        rel_str = row["relation"]
        try:
            relation: RelationType | str = RelationType(rel_str)
        except ValueError:
            relation = rel_str
        return SecurityEdge(
            source_id=row["source_id"],
            target_id=row["target_id"],
            relation=relation,
            evidence=tuple(_deserialize_evidences(row.get("evidence_json"))),
            origin=EdgeOrigin(row.get("origin", EdgeOrigin.DETERMINISTIC.value)),
            confidence=float(row.get("confidence", 1.0)),
            project_id=row.get("project_id", "default"),
        )


__all__ = ["Neo4jGraphStore"]
