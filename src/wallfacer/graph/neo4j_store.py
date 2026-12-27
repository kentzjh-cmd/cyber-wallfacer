"""Neo4j GraphStore adapter with parameterized Cypher and lazy driver loading."""

from __future__ import annotations

import json
import os
from collections import defaultdict
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any, TypeVar, cast

from wallfacer.graph.attributes import (
    merge_attributes,
    merge_evidence,
    merge_layered_anchors,
    resolve_owners,
)
from wallfacer.models import (
    AnchorMode,
    AnchorRole,
    AttackChain,
    AttrLayer,
    ChainStatus,
    ChainStep,
    ControlGate,
    ControlLayer,
    DetectionCoverage,
    EdgeOrigin,
    EpistemicState,
    Evidence,
    Exploitability,
    ExploitHypothesis,
    GateApplicability,
    GateVerdict,
    GraphProvenance,
    ImpactLevel,
    KillChainStage,
    NodeType,
    PruningDecision,
    Reachability,
    RelationType,
    RemediationOption,
    ReviewStatus,
    SecurityEdge,
    SecurityNode,
    VerificationLevel,
)

_ALLOWED_NODE_LABELS: frozenset[str] = frozenset(nt.name for nt in NodeType)
_ALLOWED_REL_TYPES: frozenset[str] = frozenset(rt.value for rt in RelationType)
_EDGE_ORIGIN_RANK: dict[EdgeOrigin, int] = {
    EdgeOrigin.MANUAL_OVERRIDE: 4,
    EdgeOrigin.AGENT_ANCHORED: 3,
    EdgeOrigin.DETERMINISTIC: 2,
    EdgeOrigin.LLM_INFERRED: 1,
}


def _is_suppressed_attrs(attributes: Mapping[str, Any]) -> bool:
    return bool(attributes.get("suppressed") or attributes.get("false_positive"))


def _validate_node_type_label(raw_node_type: str) -> str:
    if not raw_node_type:
        return ""
    try:
        return _validate_node_label(NodeType(raw_node_type))
    except ValueError:
        return ""


_T = TypeVar("_T")


def _scoped_id(project_id: str, entity_id: str) -> str:
    """Return a collision-free composite Neo4j key across arbitrary ``project_id`` strings."""
    safe_project = project_id.replace("%", "%25").replace(":", "%3A")
    return f"{safe_project}:{entity_id}"


def _evidence_to_dict(item: Evidence) -> dict[str, Any]:
    """Convert an evidence item into its persisted JSON representation."""
    return {
        "source": str(item.source),
        "location": str(item.location),
        "summary": str(item.summary),
        "raw_ref": item.raw_ref,
    }


def _load_json_object(raw: Any) -> dict[str, Any]:
    """Decode a persisted JSON object, tolerating missing or malformed payloads."""
    if isinstance(raw, dict):
        return dict(raw)
    if not raw:
        return {}
    try:
        decoded = json.loads(str(raw))
    except (TypeError, ValueError):
        return {}
    return dict(decoded) if isinstance(decoded, dict) else {}


def _load_json_list(raw: Any) -> list[dict[str, Any]]:
    """Decode a persisted JSON array of objects, tolerating missing or malformed payloads."""
    if isinstance(raw, list):
        return [dict(item) for item in raw if isinstance(item, dict)]
    if not raw:
        return []
    try:
        decoded = json.loads(str(raw))
    except (TypeError, ValueError):
        return []
    return [dict(item) for item in decoded if isinstance(item, dict)] if isinstance(decoded, list) else []


def _load_json_str_list(raw: Any) -> list[str]:
    """Decode a persisted JSON array of strings, tolerating missing or malformed payloads."""
    if isinstance(raw, list):
        return [str(item) for item in raw if str(item).strip()]
    if not raw:
        return []
    try:
        decoded = json.loads(str(raw))
    except (TypeError, ValueError):
        return []
    return [str(item) for item in decoded if str(item).strip()] if isinstance(decoded, list) else []


def _load_json_string_tuple(raw: Any) -> tuple[str, ...]:
    """Decode a persisted JSON string array into a tuple of non-empty strings."""
    if isinstance(raw, (list, tuple)):
        return tuple(str(item) for item in raw if str(item).strip())
    if not raw:
        return ()
    try:
        decoded = json.loads(str(raw))
    except (TypeError, ValueError):
        return ()
    if not isinstance(decoded, list):
        return ()
    return tuple(str(item) for item in decoded if str(item).strip())


@dataclass(frozen=True, slots=True)
class Neo4jConfig:
    """Resolved Neo4j connection parameters without storing secrets in workspace manifests."""

    uri: str
    user: str | None
    password: str | None = field(repr=False)
    database: str = "neo4j"


def resolve_neo4j_config(env: Mapping[str, str] | None = None) -> Neo4jConfig:
    """Resolve Neo4j connection settings from ``env`` (or ``os.environ``).

    Supports ``NEO4J_URI``, ``NEO4J_USER``, ``NEO4J_PASSWORD``, ``NEO4J_DATABASE``,
    and ``NEO4J_AUTH`` fallback (``user/secret`` or ``none``).
    """
    source = env if env is not None else os.environ
    uri = (source.get("NEO4J_URI") or "bolt://127.0.0.1:7687").strip()
    database = (source.get("NEO4J_DATABASE") or "neo4j").strip()
    raw_user = (source.get("NEO4J_USER") or "").strip()
    raw_secret = (source.get("NEO4J_PASSWORD") or "").strip()
    raw_auth = (source.get("NEO4J_AUTH") or "").strip()

    if not raw_secret and raw_auth:
        if raw_auth.lower() == "none":
            return Neo4jConfig(uri=uri, user=None, password=None, database=database)
        if "/" in raw_auth:
            auth_user, auth_secret = raw_auth.split("/", 1)
            if not raw_user:
                raw_user = auth_user.strip()
            raw_secret = auth_secret.strip()

    if not raw_secret:
        raise RuntimeError(
            "NEO4J_PASSWORD must be set in .env.local or environment "
            "(or set NEO4J_AUTH=user/pass or NEO4J_AUTH=none)."
        )

    user = raw_user or "neo4j"
    return Neo4jConfig(uri=uri, user=user, password=raw_secret, database=database)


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


def _deserialize_evidences(raw_json: Any) -> list[Evidence]:
    items = _load_json_list(raw_json)
    return [
        Evidence(
            source=str(item.get("source", "")),
            location=str(item.get("location", "")),
            summary=str(item.get("summary", "")),
            raw_ref=str(item["raw_ref"]) if item.get("raw_ref") is not None else None,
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
        "crown_jewel_ids": list(chain.crown_jewel_ids),
        "impact_level": chain.impact_level.value,
        "anchor_mode": chain.anchor_mode.value,
        "reachability": chain.reachability.value,
        "exploitability": (
            chain.exploitability.value if chain.exploitability is not None else None
        ),
        "anchor_role": chain.anchor_role.value if chain.anchor_role is not None else None,
        "pruning_decision": (
            chain.pruning_decision.to_dict() if chain.pruning_decision is not None else None
        ),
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
                "applicability": g.applicability.value,
                "detection_coverage": g.detection_coverage.value,
                "epistemic_state": g.resolved_epistemic_state.value,
                "scope": g.scope,
                "freshness_degraded": g.freshness_degraded,
                **({"requires_all": list(g.requires_all)} if g.requires_all else {}),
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
                "advisory": r.advisory,
                "closable": r.closable,
                "closure_note": r.closure_note,
            }
            for r in chain.remediations
        ],
        "closure_evidences": json.loads(_serialize_evidences(chain.closure_evidences)),
        **(
            {"steps": [step.to_dict() for step in chain.steps]}
            if chain.steps
            else {}
        ),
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
            applicability=GateApplicability(
                g.get("applicability", GateApplicability.APPLICABLE.value)
            ),
            detection_coverage=DetectionCoverage(
                g.get("detection_coverage", DetectionCoverage.UNKNOWN.value)
            ),
            epistemic_state=EpistemicState(
                g.get("epistemic_state", EpistemicState.CONFIGURED.value)
            ),
            scope=str(g.get("scope") or ""),
            freshness_degraded=bool(g.get("freshness_degraded", False)),
            requires_all=_load_json_string_tuple(g.get("requires_all")),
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
    raw_anchor_role = data.get("anchor_role")
    anchor_role: AnchorRole | None = None
    if raw_anchor_role:
        try:
            anchor_role = AnchorRole(str(raw_anchor_role))
        except ValueError:
            anchor_role = None
    raw_reach = data.get("reachability")
    try:
        reachability = Reachability(str(raw_reach)) if raw_reach else Reachability.UNKNOWN
    except ValueError:
        reachability = Reachability.UNKNOWN
    raw_expl = data.get("exploitability")
    try:
        exploitability = (
            Exploitability(str(raw_expl)) if raw_expl else Exploitability.CANDIDATE
        )
    except ValueError:
        exploitability = Exploitability.CANDIDATE
    raw_pd = data.get("pruning_decision")
    pruning_decision: PruningDecision | None = None
    if isinstance(raw_pd, dict):
        try:
            pruning_decision = PruningDecision(
                gate_id=str(raw_pd.get("gate_id") or ""),
                epistemic_state=EpistemicState(
                    str(raw_pd.get("epistemic_state") or EpistemicState.CONFIGURED.value)
                ),
                scope=str(raw_pd.get("scope") or ""),
                evidence_summary=tuple(str(x) for x in (raw_pd.get("evidence_summary") or ())),
                alignment_fingerprint=str(raw_pd.get("alignment_fingerprint") or ""),
                snapshot_fingerprint=str(raw_pd.get("snapshot_fingerprint") or ""),
                reason=str(raw_pd.get("reason") or ""),
                layers=tuple(str(x) for x in (raw_pd.get("layers") or ())),
                layer_timestamps={
                    str(k): str(v) for k, v in (raw_pd.get("layer_timestamps") or {}).items()
                },
            )
        except ValueError:
            pruning_decision = None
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
        crown_jewel_ids=list(data.get("crown_jewel_ids", [])),
        impact_level=ImpactLevel(data.get("impact_level", ImpactLevel.LOW.value)),
        anchor_mode=AnchorMode(data.get("anchor_mode", AnchorMode.CODE_SINK.value)),
        anchor_role=anchor_role,
        reachability=reachability,
        exploitability=exploitability,
        pruning_decision=pruning_decision,
        steps=[ChainStep.from_dict(step) for step in (data.get("steps") or [])],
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
        user: str | None = "neo4j",
        password: str | None = None,
        database: str = "neo4j",
        *,
        verify_connectivity: bool = False,
    ) -> Neo4jGraphStore:
        """Create a ``Neo4jGraphStore`` using lazy ``neo4j`` driver initialization."""
        try:
            from neo4j import GraphDatabase
        except ImportError as exc:
            raise RuntimeError(
                "The 'neo4j' Python package is required for Neo4jGraphStore.from_uri(); "
                "install optional extra 'cyber-wallfacer[neo4j]'."
            ) from exc
        if user is None and password is None:
            auth: tuple[str, str] | None = None
        else:
            cred = "" if password is None else password
            auth = (user or "neo4j", cred)
        driver = GraphDatabase.driver(uri, auth=auth)
        store = cls(driver=driver, database=database)
        if verify_connectivity:
            try:
                store.verify_connectivity()
            except Exception as exc:
                store.close()
                raise RuntimeError(
                    f"Failed to connect to Neo4j at {uri!r} (database={database!r}): {exc}"
                ) from exc
        return store

    @classmethod
    def from_env(
        cls,
        env: Mapping[str, str] | None = None,
        *,
        verify_connectivity: bool = True,
    ) -> Neo4jGraphStore:
        """Create a ``Neo4jGraphStore`` from ``NEO4J_*`` environment variables."""
        cfg = resolve_neo4j_config(env)
        return cls.from_uri(
            uri=cfg.uri,
            user=cfg.user,
            password=cfg.password,
            database=cfg.database,
            verify_connectivity=verify_connectivity,
        )

    def verify_connectivity(self) -> None:
        """Verify Bolt driver connectivity against the target Neo4j instance."""
        if hasattr(self._driver, "verify_connectivity"):
            self._driver.verify_connectivity()
        else:
            self._run("RETURN 1 AS ok")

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
            return self._run_on(session, query, **params)

    @staticmethod
    def _run_on(runner: Any, query: str, **params: Any) -> list[dict[str, Any]]:
        result = runner.run(query, parameters=params)
        if hasattr(result, "data"):
            return list(result.data())
        return [dict(row) for row in result]

    def _execute_write(self, fn: Callable[[Any], _T]) -> _T:
        with self._driver.session(database=self._database) as session:
            if hasattr(session, "execute_write"):
                return cast(_T, session.execute_write(fn))
            return fn(session)

    def ensure_constraints(self) -> None:
        """Create Neo4j 5 Community uniqueness constraints and composite lookup indexes."""
        self._run(
            "CREATE CONSTRAINT wallfacer_node_scoped_unique IF NOT EXISTS "
            "FOR (n:SecurityNode) REQUIRE n.scoped_id IS UNIQUE"
        )
        self._run(
            "CREATE CONSTRAINT wallfacer_chain_scoped_unique IF NOT EXISTS "
            "FOR (c:AttackChain) REQUIRE c.scoped_id IS UNIQUE"
        )
        self._run(
            "CREATE INDEX wallfacer_node_project_node_idx IF NOT EXISTS "
            "FOR (n:SecurityNode) ON (n.project_id, n.node_id)"
        )
        self._run(
            "CREATE INDEX wallfacer_chain_project_chain_idx IF NOT EXISTS "
            "FOR (c:AttackChain) ON (c.project_id, c.chain_id)"
        )

    def _load_existing_nodes(
        self,
        scoped_ids: Sequence[str],
        *,
        tx: Any | None = None,
    ) -> dict[str, dict[str, Any]]:
        """Load the persisted attribute, owner, and evidence payloads for the given nodes."""
        if not scoped_ids:
            return {}
        query = (
            "UNWIND $scoped_ids AS sid "
            "MATCH (n:SecurityNode {scoped_id: sid}) "
            "RETURN n.scoped_id AS scoped_id, n.node_type AS node_type, "
            "n.attributes_json AS attributes_json, "
            "n.attr_owners_json AS attr_owners_json, n.evidence_json AS evidence_json, "
            "n.provenance AS provenance, n.review_status AS review_status, "
            "n.layered_anchors_json AS layered_anchors_json"
        )
        rows = (
            self._run_on(tx, query, scoped_ids=list(scoped_ids))
            if tx is not None
            else self._run(query, scoped_ids=list(scoped_ids))
        )
        existing: dict[str, dict[str, Any]] = {}
        for row in rows:
            existing[str(row.get("scoped_id"))] = {
                "node_type": str(row.get("node_type") or ""),
                "attributes": _load_json_object(row.get("attributes_json")),
                "attr_owners": _load_json_object(row.get("attr_owners_json")),
                "evidence": _load_json_list(row.get("evidence_json")),
                "provenance": str(row.get("provenance") or GraphProvenance.COLLECTOR.value),
                "review_status": str(row.get("review_status") or ReviewStatus.UNREVIEWED.value),
                "layered_anchors": _load_json_list(row.get("layered_anchors_json")),
            }
        return existing

    def _merge_node_payloads(
        self,
        node: SecurityNode,
        existing: dict[str, Any] | None,
    ) -> tuple[dict[str, Any], dict[str, str], list[dict[str, Any]], str, str, list[dict[str, Any]]]:
        """Merge an incoming node with its persisted counterpart, respecting ownership."""
        if existing is None:
            attributes = dict(node.attributes)
            owners = resolve_owners(
                attributes,
                node.attr_owners,
                default_layer=node.provenance.to_attr_layer().value,
            )
            evidence = [_evidence_to_dict(item) for item in node.evidence]
            anchors = [dict(a) for a in merge_layered_anchors((), node.layered_anchors)]
            return (
                attributes,
                owners,
                evidence,
                node.provenance.value,
                node.review_status.value,
                anchors,
            )
        incoming_owners = resolve_owners(
            node.attributes,
            node.attr_owners,
            default_layer=node.provenance.to_attr_layer().value,
        )
        attributes, owners = merge_attributes(
            existing.get("attributes", {}),
            existing.get("attr_owners", {}),
            node.attributes,
            incoming_owners,
        )
        incoming_evidence = [_evidence_to_dict(item) for item in node.evidence]
        merged_evidence = [
            {
                "source": str(item.get("source", "")),
                "location": str(item.get("location", "")),
                "summary": str(item.get("summary", "")),
                "raw_ref": item.get("raw_ref"),
            }
            for item in (*existing.get("evidence", []), *incoming_evidence)
        ]
        deduped: list[dict[str, Any]] = []
        seen_index: dict[tuple[str, str, str], int] = {}
        for item in merged_evidence:
            evidence_key = (str(item["source"]), str(item["location"]), str(item["summary"]))
            existing_idx = seen_index.get(evidence_key)
            if existing_idx is not None:
                if deduped[existing_idx].get("raw_ref") is None and item.get("raw_ref") is not None:
                    deduped[existing_idx]["raw_ref"] = item["raw_ref"]
                continue
            seen_index[evidence_key] = len(deduped)
            deduped.append(item)
        existing_prov = str(existing.get("provenance") or GraphProvenance.COLLECTOR.value)
        merged_prov = (
            GraphProvenance.AGENT_ANCHORED.value
            if (
                existing_prov == GraphProvenance.AGENT_ANCHORED.value
                or node.provenance is GraphProvenance.AGENT_ANCHORED
            )
            else GraphProvenance.COLLECTOR.value
        )
        existing_review = str(existing.get("review_status") or ReviewStatus.UNREVIEWED.value)
        if node.provenance is GraphProvenance.AGENT_ANCHORED:
            merged_review = (
                node.review_status.value
                if node.review_status is not ReviewStatus.UNREVIEWED
                else existing_review
            )
        elif existing_review != ReviewStatus.UNREVIEWED.value:
            merged_review = existing_review
        else:
            merged_review = node.review_status.value
        anchors = [
            dict(a)
            for a in merge_layered_anchors(
                existing.get("layered_anchors", []), node.layered_anchors
            )
        ]
        return attributes, owners, deduped, merged_prov, merged_review, anchors

    def upsert_node(self, node: SecurityNode) -> None:
        """Insert or update a security node scoped by ``node.project_id``.

        The write is **layer aware**: attributes owned by another provenance
        layer (an LLM review, a human verdict) survive a deterministic re-scan,
        and node-level evidence accumulates instead of being replaced.
        """
        label = _validate_node_label(node.node_type)
        scoped_id = _scoped_id(node.project_id, node.node_id)
        def _tx(tx: Any) -> None:
            existing = self._load_existing_nodes([scoped_id], tx=tx).get(scoped_id)
            attributes, owners, evidence, provenance, review_status, anchors = (
                self._merge_node_payloads(node, existing)
            )
            old_label = (
                _validate_node_type_label(str(existing.get("node_type") or ""))
                if existing is not None
                else ""
            )
            remove_clause = f" REMOVE n:{old_label}" if (old_label and old_label != label) else ""
            query = (
                "MERGE (n:SecurityNode {scoped_id: $scoped_id}) "
                f"SET n:{label}, n.project_id = $project_id, n.node_id = $node_id, "
                "n.name = $name, n.node_type = $node_type, n.layer = $layer, "
                "n.attributes_json = $attributes_json, n.attr_owners_json = $attr_owners_json, "
                "n.evidence_json = $evidence_json, n.provenance = $provenance, "
                "n.review_status = $review_status, n.layered_anchors_json = $layered_anchors_json, "
                f"n.suppressed = $suppressed{remove_clause}"
            )
            self._run_on(
                tx,
                query,
                scoped_id=scoped_id,
                project_id=node.project_id,
                node_id=node.node_id,
                name=node.name,
                node_type=node.node_type.value,
                layer=node.layer.value,
                attributes_json=json.dumps(attributes, ensure_ascii=False),
                attr_owners_json=json.dumps(owners, ensure_ascii=False),
                evidence_json=json.dumps(evidence, ensure_ascii=False),
                provenance=provenance,
                review_status=review_status,
                layered_anchors_json=json.dumps(anchors, ensure_ascii=False),
                suppressed=_is_suppressed_attrs(attributes),
            )

        self._execute_write(_tx)

    def upsert_nodes_batch(self, nodes: Sequence[SecurityNode]) -> int:
        """Bulk-upsert security nodes grouped by label using parameterized ``UNWIND``."""
        if not nodes:
            return 0
        scoped_ids = [_scoped_id(node.project_id, node.node_id) for node in nodes]

        def _tx(tx: Any) -> None:
            existing_nodes = self._load_existing_nodes(scoped_ids, tx=tx)
            original_labels: dict[str, str] = {
                sid: _validate_node_type_label(str(payload.get("node_type") or ""))
                for sid, payload in existing_nodes.items()
            }
            final_by_scoped_id: dict[str, tuple[str, str, dict[str, Any]]] = {}
            for node in nodes:
                label = _validate_node_label(node.node_type)
                scoped_id = _scoped_id(node.project_id, node.node_id)
                attributes, owners, evidence, provenance, review_status, anchors = (
                    self._merge_node_payloads(node, existing_nodes.get(scoped_id))
                )
                existing_nodes[scoped_id] = {
                    "node_type": node.node_type.value,
                    "attributes": attributes,
                    "attr_owners": owners,
                    "evidence": evidence,
                    "provenance": provenance,
                    "review_status": review_status,
                    "layered_anchors": anchors,
                }
                orig_label = original_labels.get(scoped_id, "")
                old_label = orig_label if (orig_label and orig_label != label) else ""
                final_by_scoped_id[scoped_id] = (
                    label,
                    old_label,
                    {
                        "scoped_id": scoped_id,
                        "project_id": node.project_id,
                        "node_id": node.node_id,
                        "name": node.name,
                        "node_type": node.node_type.value,
                        "layer": node.layer.value,
                        "attributes_json": json.dumps(attributes, ensure_ascii=False),
                        "attr_owners_json": json.dumps(owners, ensure_ascii=False),
                        "evidence_json": json.dumps(evidence, ensure_ascii=False),
                        "provenance": provenance,
                        "review_status": review_status,
                        "layered_anchors_json": json.dumps(anchors, ensure_ascii=False),
                        "suppressed": _is_suppressed_attrs(attributes),
                    },
                )
            grouped: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
            for label, old_label, row in final_by_scoped_id.values():
                grouped[(label, old_label)].append(row)
            for (label, old_label), rows in grouped.items():
                remove_clause = f" REMOVE n:{old_label}" if old_label else ""
                query = (
                    "UNWIND $rows AS row "
                    "MERGE (n:SecurityNode {scoped_id: row.scoped_id}) "
                    f"SET n:{label}, "
                    "n.project_id = row.project_id, "
                    "n.node_id = row.node_id, "
                    "n.name = row.name, "
                    "n.node_type = row.node_type, "
                    "n.layer = row.layer, "
                    "n.attributes_json = row.attributes_json, "
                    "n.attr_owners_json = row.attr_owners_json, "
                    "n.evidence_json = row.evidence_json, "
                    "n.provenance = row.provenance, "
                    "n.review_status = row.review_status, "
                    "n.layered_anchors_json = row.layered_anchors_json, "
                    f"n.suppressed = row.suppressed{remove_clause}"
                )
                self._run_on(tx, query, rows=rows)

        self._execute_write(_tx)
        return len(nodes)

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
        """Explicitly update a node's ``review_status`` bypassing merge preservation."""
        existing = self.get_node(node_id, project_id=project_id)
        if existing is None:
            return None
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
        new_prov = provenance if provenance is not None else existing.provenance
        new_ev = evidence if evidence is not None else existing.evidence
        new_anchors = layered_anchors if layered_anchors is not None else existing.layered_anchors
        self._run(
            "MATCH (n:SecurityNode {project_id: $project_id, node_id: $node_id}) "
            "SET n.review_status = $review_status, n.provenance = $provenance, "
            "n.attributes_json = $attributes_json, n.attr_owners_json = $attr_owners_json, "
            "n.evidence_json = $evidence_json, n.layered_anchors_json = $layered_anchors_json, "
            "n.suppressed = $suppressed",
            project_id=project_id,
            node_id=node_id,
            review_status=review_status.value,
            provenance=new_prov.value,
            attributes_json=json.dumps(attributes, ensure_ascii=False),
            attr_owners_json=json.dumps(owners, ensure_ascii=False),
            evidence_json=_serialize_evidences(new_ev),
            layered_anchors_json=json.dumps([dict(a) for a in new_anchors], ensure_ascii=False),
            suppressed=_is_suppressed_attrs(attributes),
        )
        return SecurityNode(
            node_id=existing.node_id,
            node_type=existing.node_type,
            layer=existing.layer,
            name=existing.name,
            attributes=attributes,
            project_id=existing.project_id,
            attr_owners=owners,
            evidence=new_ev,
            provenance=new_prov,
            review_status=review_status,
            layered_anchors=new_anchors,
        )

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
        """Explicitly update an edge's ``review_status`` bypassing merge preservation."""
        rel_type = _validate_rel_type(relation)
        sets = ["r.review_status = $review_status"]
        params: dict[str, Any] = {
            "project_id": project_id,
            "source_id": source_id,
            "target_id": target_id,
            "review_status": review_status.value,
        }
        if provenance is not None:
            sets.append("r.provenance = $provenance")
            params["provenance"] = provenance.value
        if origin is not None:
            sets.append("r.origin = $origin")
            params["origin"] = origin.value
        if evidence is not None:
            sets.append("r.evidence_json = $evidence_json")
            params["evidence_json"] = _serialize_evidences(evidence)
        if layered_anchors is not None:
            sets.append("r.layered_anchors_json = $layered_anchors_json")
            params["layered_anchors_json"] = json.dumps(
                [dict(a) for a in layered_anchors], ensure_ascii=False
            )
        rows = self._run(
            "MATCH (a:SecurityNode {project_id: $project_id, node_id: $source_id})"
            f"-[r:{rel_type} {{project_id: $project_id}}]->"
            "(b:SecurityNode {project_id: $project_id, node_id: $target_id}) "
            f"SET {', '.join(sets)} "
            "RETURN a.node_id AS source_id, b.node_id AS target_id, type(r) AS relation, "
            "r.project_id AS project_id, r.origin AS origin, r.confidence AS confidence, "
            "r.evidence_json AS evidence_json, r.requires_all_json AS requires_all_json, "
            "r.provenance AS provenance, r.review_status AS review_status, "
            "r.layered_anchors_json AS layered_anchors_json",
            **params,
        )
        if not rows:
            return None
        return self._row_to_edge(rows[0])

    def _load_existing_edges(
        self,
        edges: Sequence[SecurityEdge],
        *,
        tx: Any,
    ) -> dict[tuple[str, str, str, str], dict[str, Any]]:
        """Load persisted edge payloads grouped by validated relation type."""
        keys_by_rel: dict[str, list[dict[str, str]]] = defaultdict(list)
        seen: set[tuple[str, str, str, str]] = set()
        for edge in edges:
            rel_type = _validate_rel_type(edge.relation)
            key = (edge.project_id, edge.source_id, edge.target_id, rel_type)
            if key in seen:
                continue
            seen.add(key)
            keys_by_rel[rel_type].append(
                {
                    "project_id": edge.project_id,
                    "source_id": edge.source_id,
                    "target_id": edge.target_id,
                }
            )
        existing: dict[tuple[str, str, str, str], dict[str, Any]] = {}
        for rel_type, edge_keys in keys_by_rel.items():
            query = (
                "UNWIND $edge_keys AS ek "
                "MATCH (a:SecurityNode {project_id: ek.project_id, node_id: ek.source_id})"
                f"-[r:{rel_type} {{project_id: ek.project_id}}]->"
                "(b:SecurityNode {project_id: ek.project_id, node_id: ek.target_id}) "
                "RETURN ek.project_id AS project_id, ek.source_id AS source_id, "
                "ek.target_id AS target_id, r.origin AS origin, r.confidence AS confidence, "
                "r.evidence_json AS evidence_json, r.requires_all_json AS requires_all_json, "
                "r.provenance AS provenance, r.review_status AS review_status, "
                "r.layered_anchors_json AS layered_anchors_json"
            )
            for row in self._run_on(tx, query, edge_keys=edge_keys):
                if row.get("project_id") is None or row.get("source_id") is None or row.get("target_id") is None:
                    continue
                ekey = (
                    str(row["project_id"]),
                    str(row["source_id"]),
                    str(row["target_id"]),
                    rel_type,
                )
                existing[ekey] = {
                    "origin": str(row.get("origin") or EdgeOrigin.DETERMINISTIC.value),
                    "confidence": float(row.get("confidence", 1.0)),
                    "evidence": _load_json_list(row.get("evidence_json")),
                    "requires_all": _load_json_str_list(row.get("requires_all_json")),
                    "provenance": str(row.get("provenance") or GraphProvenance.COLLECTOR.value),
                    "review_status": str(row.get("review_status") or ReviewStatus.UNREVIEWED.value),
                    "layered_anchors": _load_json_list(row.get("layered_anchors_json")),
                }
        return existing

    @staticmethod
    def _merge_edge_payload(
        edge: SecurityEdge,
        existing: dict[str, Any] | None,
    ) -> dict[str, Any]:
        """Merge an incoming edge with its persisted counterpart matching SecurityGraph."""
        if existing is None:
            return {
                "project_id": edge.project_id,
                "source_id": edge.source_id,
                "target_id": edge.target_id,
                "origin": edge.origin.value,
                "confidence": edge.confidence,
                "evidence": [
                    {
                        "source": ev.source,
                        "location": ev.location,
                        "summary": ev.summary,
                        **({"raw_ref": ev.raw_ref} if ev.raw_ref is not None else {}),
                    }
                    for ev in edge.evidence
                ],
                "requires_all": list(edge.requires_all),
                "provenance": edge.provenance.value,
                "review_status": edge.review_status.value,
                "layered_anchors": [dict(a) for a in edge.layered_anchors],
            }

        try:
            existing_origin = EdgeOrigin(str(existing.get("origin") or EdgeOrigin.DETERMINISTIC.value))
        except ValueError:
            existing_origin = EdgeOrigin.DETERMINISTIC
        existing_rank = _EDGE_ORIGIN_RANK.get(existing_origin, 1)
        new_rank = _EDGE_ORIGIN_RANK.get(edge.origin, 1)
        if new_rank < existing_rank:
            resolved_origin = existing_origin.value
            resolved_confidence = float(existing.get("confidence", 1.0))
        else:
            resolved_origin = edge.origin.value
            resolved_confidence = edge.confidence

        existing_ev = tuple(
            Evidence(
                source=str(item.get("source", "")),
                location=str(item.get("location", "")),
                summary=str(item.get("summary", "")),
                raw_ref=item.get("raw_ref"),
            )
            for item in existing.get("evidence", [])
            if isinstance(item, dict)
        )
        merged_ev = merge_evidence(existing_ev, edge.evidence)
        existing_req = tuple(str(x) for x in existing.get("requires_all", []) if str(x).strip())
        merged_req = list(edge.requires_all) if edge.requires_all else list(existing_req)
        existing_prov = str(existing.get("provenance") or GraphProvenance.COLLECTOR.value)
        merged_prov = (
            GraphProvenance.AGENT_ANCHORED.value
            if (
                existing_prov == GraphProvenance.AGENT_ANCHORED.value
                or edge.provenance is GraphProvenance.AGENT_ANCHORED
            )
            else GraphProvenance.COLLECTOR.value
        )
        existing_review = str(existing.get("review_status") or ReviewStatus.UNREVIEWED.value)
        if edge.provenance is GraphProvenance.AGENT_ANCHORED:
            merged_review = (
                edge.review_status.value
                if edge.review_status is not ReviewStatus.UNREVIEWED
                else existing_review
            )
        elif existing_review != ReviewStatus.UNREVIEWED.value:
            merged_review = existing_review
        else:
            merged_review = edge.review_status.value
        merged_anchors = [
            dict(a)
            for a in merge_layered_anchors(
                existing.get("layered_anchors", []), edge.layered_anchors
            )
        ]
        return {
            "project_id": edge.project_id,
            "source_id": edge.source_id,
            "target_id": edge.target_id,
            "origin": resolved_origin,
            "confidence": resolved_confidence,
            "evidence": [
                {
                    "source": ev.source,
                    "location": ev.location,
                    "summary": ev.summary,
                    **({"raw_ref": ev.raw_ref} if ev.raw_ref is not None else {}),
                }
                for ev in merged_ev
            ],
            "requires_all": merged_req,
            "provenance": merged_prov,
            "review_status": merged_review,
            "layered_anchors": merged_anchors,
        }

    def upsert_edge(self, edge: SecurityEdge) -> None:
        """Insert or update a directed security edge scoped by ``edge.project_id``."""
        rel_type = _validate_rel_type(edge.relation)
        key = (edge.project_id, edge.source_id, edge.target_id, rel_type)
        query = (
            "MATCH (a:SecurityNode {project_id: $project_id, node_id: $source_id}), "
            "(b:SecurityNode {project_id: $project_id, node_id: $target_id}) "
            f"MERGE (a)-[r:{rel_type} {{project_id: $project_id}}]->(b) "
            "SET r.origin = $origin, r.confidence = $confidence, "
            "r.evidence_json = $evidence_json, r.requires_all_json = $requires_all_json, "
            "r.provenance = $provenance, r.review_status = $review_status, "
            "r.layered_anchors_json = $layered_anchors_json"
        )

        def _tx(tx: Any) -> None:
            existing = self._load_existing_edges([edge], tx=tx).get(key)
            merged = self._merge_edge_payload(edge, existing)
            self._run_on(
                tx,
                query,
                project_id=merged["project_id"],
                source_id=merged["source_id"],
                target_id=merged["target_id"],
                origin=merged["origin"],
                confidence=merged["confidence"],
                evidence_json=json.dumps(merged["evidence"], ensure_ascii=False),
                requires_all_json=json.dumps(merged["requires_all"], ensure_ascii=False),
                provenance=merged["provenance"],
                review_status=merged["review_status"],
                layered_anchors_json=json.dumps(merged["layered_anchors"], ensure_ascii=False),
            )

        self._execute_write(_tx)

    def upsert_edges_batch(self, edges: Sequence[SecurityEdge]) -> int:
        """Bulk-upsert directed security edges grouped by type using parameterized ``UNWIND``."""
        if not edges:
            return 0
        for edge in edges:
            _validate_rel_type(edge.relation)

        def _tx(tx: Any) -> None:
            existing_edges = self._load_existing_edges(edges, tx=tx)
            final_by_key: dict[tuple[str, str, str, str], dict[str, Any]] = {}
            for edge in edges:
                rel_type = _validate_rel_type(edge.relation)
                key = (edge.project_id, edge.source_id, edge.target_id, rel_type)
                merged = self._merge_edge_payload(edge, existing_edges.get(key))
                existing_edges[key] = merged
                final_by_key[key] = {
                    "project_id": merged["project_id"],
                    "source_id": merged["source_id"],
                    "target_id": merged["target_id"],
                    "origin": merged["origin"],
                    "confidence": merged["confidence"],
                    "evidence_json": json.dumps(merged["evidence"], ensure_ascii=False),
                    "requires_all_json": json.dumps(merged["requires_all"], ensure_ascii=False),
                    "provenance": merged["provenance"],
                    "review_status": merged["review_status"],
                    "layered_anchors_json": json.dumps(merged["layered_anchors"], ensure_ascii=False),
                }
            grouped: dict[str, list[dict[str, Any]]] = defaultdict(list)
            for (_, _, _, rel_type), row in final_by_key.items():
                grouped[rel_type].append(row)
            for rel_type, rows in grouped.items():
                query = (
                    "UNWIND $rows AS row "
                    "MATCH (a:SecurityNode {project_id: row.project_id, node_id: row.source_id}), "
                    "(b:SecurityNode {project_id: row.project_id, node_id: row.target_id}) "
                    f"MERGE (a)-[r:{rel_type} {{project_id: row.project_id}}]->(b) "
                    "SET r.origin = row.origin, "
                    "r.confidence = row.confidence, "
                    "r.evidence_json = row.evidence_json, "
                    "r.requires_all_json = row.requires_all_json, "
                    "r.provenance = row.provenance, "
                    "r.review_status = row.review_status, "
                    "r.layered_anchors_json = row.layered_anchors_json"
                )
                self._run_on(tx, query, rows=rows)

        self._execute_write(_tx)
        return len(edges)

    def get_node(self, node_id: str, project_id: str = "default") -> SecurityNode | None:
        """Retrieve a node by ID within ``project_id``, or None if absent."""
        rows = self._run(
            "MATCH (n:SecurityNode {project_id: $project_id, node_id: $node_id}) "
            "RETURN n.node_id AS node_id, n.node_type AS node_type, n.layer AS layer, "
            "n.name AS name, n.attributes_json AS attributes_json, "
            "n.attr_owners_json AS attr_owners_json, n.evidence_json AS evidence_json, "
            "n.provenance AS provenance, n.review_status AS review_status, "
            "n.layered_anchors_json AS layered_anchors_json, "
            "n.project_id AS project_id",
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
            "n.name AS name, n.attributes_json AS attributes_json, "
            "n.attr_owners_json AS attr_owners_json, n.evidence_json AS evidence_json, "
            "n.provenance AS provenance, n.review_status AS review_status, "
            "n.layered_anchors_json AS layered_anchors_json, "
            "n.project_id AS project_id",
            project_id=project_id,
        )
        return [self._row_to_node(row) for row in rows]

    def list_edges(self, project_id: str = "default") -> list[SecurityEdge]:
        """List all security edges belonging to ``project_id``."""
        rows = self._run(
            "MATCH (s:SecurityNode {project_id: $project_id})-[r {project_id: $project_id}]->"
            "(t:SecurityNode {project_id: $project_id}) "
            "RETURN s.node_id AS source_id, t.node_id AS target_id, type(r) AS relation, "
            "r.origin AS origin, r.confidence AS confidence, r.evidence_json AS evidence_json, "
            "properties(r)['requires_all_json'] AS requires_all_json, "
            "r.provenance AS provenance, r.review_status AS review_status, "
            "r.layered_anchors_json AS layered_anchors_json, r.project_id AS project_id",
            project_id=project_id,
        )
        return [self._row_to_edge(row) for row in rows]

    def incoming(self, target_id: str, project_id: str = "default") -> list[SecurityEdge]:
        """Return all edges pointing into ``target_id`` within ``project_id``."""
        rows = self._run(
            "MATCH (s:SecurityNode {project_id: $project_id})-[r {project_id: $project_id}]->"
            "(t:SecurityNode {project_id: $project_id, node_id: $target_id}) "
            "RETURN s.node_id AS source_id, t.node_id AS target_id, type(r) AS relation, "
            "r.origin AS origin, r.confidence AS confidence, r.evidence_json AS evidence_json, "
            "properties(r)['requires_all_json'] AS requires_all_json, "
            "r.provenance AS provenance, r.review_status AS review_status, "
            "r.layered_anchors_json AS layered_anchors_json, r.project_id AS project_id",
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
            "properties(r)['requires_all_json'] AS requires_all_json, "
            "r.provenance AS provenance, r.review_status AS review_status, "
            "r.layered_anchors_json AS layered_anchors_json, r.project_id AS project_id",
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
        max_paths: int = 64,
    ) -> list[list[str]]:
        """Trace cycle-free paths ending at ``target_id``, ordered shortest-first."""
        depth = _validate_max_depth(max_depth)
        cap = max(1, int(max_paths))
        excluded_rels = sorted(
            [
                RelationType.OBSERVED_AS.value,
                RelationType.HAS_BASELINE.value,
                RelationType.MONITORED_BY.value,
                RelationType.DETECTED_BY.value,
                RelationType.HAS_RULE.value,
                RelationType.GUARDED_BY_AUTH.value,
            ]
        )
        query = (
            f"MATCH p = (start:SecurityNode {{project_id: $project_id}})-[r*1..{depth}]->"
            "(target:SecurityNode {project_id: $project_id, node_id: $target_id}) "
            "WHERE ALL(rel IN r WHERE rel.project_id = $project_id AND rel.confidence >= $min_confidence AND coalesce(rel.review_status, '') <> 'refuted' AND NOT type(rel) IN $excluded_rels) "
            "AND ALL(n IN nodes(p)[0..-1] WHERE coalesce(n.review_status, '') <> 'refuted' AND NOT coalesce(n.suppressed, false) AND (coalesce(target.node_type, '') <> 'code_sink' OR coalesce(n.node_type, '') <> 'code_sink')) "
            "AND ALL(i IN range(0, size(nodes(p)) - 2) WHERE NOT nodes(p)[i] IN nodes(p)[i + 1..]) "
            "AND ("
            "length(p) = $max_depth "
            "OR NOT EXISTS { "
            "MATCH (prev:SecurityNode {project_id: $project_id})-[inRel]->(start) "
            "WHERE inRel.project_id = $project_id "
            "AND inRel.confidence >= $min_confidence "
            "AND coalesce(inRel.review_status, '') <> 'refuted' "
            "AND coalesce(prev.review_status, '') <> 'refuted' "
            "AND NOT coalesce(prev.suppressed, false) "
            "AND (coalesce(target.node_type, '') <> 'code_sink' OR coalesce(prev.node_type, '') <> 'code_sink') "
            "AND NOT type(inRel) IN $excluded_rels "
            "AND NOT prev IN nodes(p)"
            " }"
            ") "
            "RETURN DISTINCT [n IN nodes(p) | n.node_id] AS path_node_ids, length(p) AS plen "
            "ORDER BY plen, path_node_ids "
            "LIMIT $max_paths"
        )
        rows = self._run(
            query,
            project_id=project_id,
            target_id=target_id,
            min_confidence=min_confidence,
            max_depth=depth,
            excluded_rels=excluded_rels,
            max_paths=cap,
        )
        return sorted(
            [list(row["path_node_ids"]) for row in rows if row.get("path_node_ids")],
            key=lambda p: (len(p), p),
        )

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
            "AND ALL(rel IN r WHERE rel.project_id = $project_id AND rel.confidence >= $min_confidence AND coalesce(rel.review_status, '') <> 'refuted') "
            "RETURN DISTINCT n.node_id AS node_id, n.node_type AS node_type, n.layer AS layer, "
            "n.name AS name, n.attributes_json AS attributes_json, "
            "n.attr_owners_json AS attr_owners_json, n.evidence_json AS evidence_json, "
            "n.provenance AS provenance, n.review_status AS review_status, "
            "n.layered_anchors_json AS layered_anchors_json, "
            "n.project_id AS project_id"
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
        scoped_id = _scoped_id(chain.project_id, chain.chain_id)
        target_scoped_id = _scoped_id(chain.project_id, chain.target_node_id)
        self._run(
            "MERGE (c:AttackChain {scoped_id: $scoped_id}) "
            "SET c.project_id = $project_id, c.chain_id = $chain_id, "
            "c.target_node_id = $target_node_id, c.anchor_node_id = $anchor_node_id, "
            "c.status = $status, c.payload_json = $payload_json "
            "WITH c "
            "OPTIONAL MATCH (t:SecurityNode {scoped_id: $target_scoped_id}) "
            "FOREACH (_ IN CASE WHEN t IS NOT NULL THEN [1] ELSE [] END | "
            "MERGE (c)-[:TARGETS {project_id: $project_id}]->(t)"
            ")",
            scoped_id=scoped_id,
            project_id=chain.project_id,
            chain_id=chain.chain_id,
            target_node_id=chain.target_node_id,
            anchor_node_id=chain.anchor_node_id,
            status=chain.status.value,
            payload_json=_serialize_chain(chain),
            target_scoped_id=target_scoped_id,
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

    def delete_chain(self, chain_id: str, project_id: str = "default") -> bool:
        """Delete an attack chain within ``project_id``; return True if deleted."""
        rows = self._run(
            "MATCH (c:AttackChain {project_id: $project_id, chain_id: $chain_id}) "
            "WITH c DETACH DELETE c RETURN count(*) AS deleted_count",
            project_id=project_id,
            chain_id=chain_id,
        )
        return bool(rows and int(rows[0].get("deleted_count", 0)) > 0)

    def clear_project(self, project_id: str = "default") -> int:
        """Delete all ``:SecurityNode`` and ``:AttackChain`` entities for ``project_id``."""
        rows = self._run(
            "MATCH (n) WHERE (n:SecurityNode OR n:AttackChain) AND n.project_id = $project_id "
            "WITH n DETACH DELETE n RETURN count(*) AS deleted_count",
            project_id=project_id,
        )
        return int(rows[0]["deleted_count"]) if rows else 0

    def get_project_stats(self, project_id: str = "default") -> dict[str, int]:
        """Return node, edge, and chain counts for ``project_id``."""
        node_rows = self._run(
            "MATCH (n:SecurityNode {project_id: $project_id}) RETURN count(n) AS cnt",
            project_id=project_id,
        )
        edge_rows = self._run(
            "MATCH (:SecurityNode {project_id: $project_id})-[r {project_id: $project_id}]->"
            "(:SecurityNode {project_id: $project_id}) RETURN count(r) AS cnt",
            project_id=project_id,
        )
        chain_rows = self._run(
            "MATCH (c:AttackChain {project_id: $project_id}) RETURN count(c) AS cnt",
            project_id=project_id,
        )
        return {
            "node_count": int(node_rows[0]["cnt"]) if node_rows else 0,
            "edge_count": int(edge_rows[0]["cnt"]) if edge_rows else 0,
            "chain_count": int(chain_rows[0]["cnt"]) if chain_rows else 0,
        }

    @staticmethod
    def _row_to_node(row: dict[str, Any]) -> SecurityNode:
        attrs = _load_json_object(row.get("attributes_json"))
        attr_owners = {
            str(k): str(v) for k, v in _load_json_object(row.get("attr_owners_json")).items()
        }
        evidence = tuple(_deserialize_evidences(row.get("evidence_json")))
        try:
            provenance = GraphProvenance(
                str(row.get("provenance") or GraphProvenance.COLLECTOR.value)
            )
        except ValueError:
            provenance = GraphProvenance.COLLECTOR
        try:
            review_status = ReviewStatus(
                str(row.get("review_status") or ReviewStatus.UNREVIEWED.value)
            )
        except ValueError:
            review_status = ReviewStatus.UNREVIEWED
        anchors = tuple(
            dict(a)
            for a in _load_json_list(row.get("layered_anchors_json"))
            if isinstance(a, dict)
        )
        return SecurityNode(
            node_id=row["node_id"],
            node_type=NodeType(row["node_type"]),
            layer=ControlLayer(row["layer"]),
            name=row["name"],
            attributes=attrs,
            project_id=row.get("project_id", "default"),
            attr_owners=attr_owners,
            evidence=evidence,
            provenance=provenance,
            review_status=review_status,
            layered_anchors=anchors,
        )

    @staticmethod
    def _row_to_edge(row: dict[str, Any]) -> SecurityEdge:
        rel_str = row["relation"]
        try:
            relation: RelationType | str = RelationType(rel_str)
        except ValueError:
            relation = rel_str
        origin = EdgeOrigin(row.get("origin", EdgeOrigin.DETERMINISTIC.value))
        try:
            provenance = GraphProvenance(
                str(row.get("provenance") or GraphProvenance.from_edge_origin(origin).value)
            )
        except ValueError:
            provenance = GraphProvenance.from_edge_origin(origin)
        try:
            review_status = ReviewStatus(
                str(row.get("review_status") or ReviewStatus.UNREVIEWED.value)
            )
        except ValueError:
            review_status = ReviewStatus.UNREVIEWED
        anchors = tuple(
            dict(a)
            for a in _load_json_list(row.get("layered_anchors_json"))
            if isinstance(a, dict)
        )
        return SecurityEdge(
            source_id=row["source_id"],
            target_id=row["target_id"],
            relation=relation,
            evidence=tuple(_deserialize_evidences(row.get("evidence_json"))),
            origin=origin,
            confidence=float(row.get("confidence", 1.0)),
            project_id=row.get("project_id", "default"),
            requires_all=_load_json_string_tuple(row.get("requires_all_json")),
            provenance=provenance,
            review_status=review_status,
            layered_anchors=anchors,
        )


__all__ = ["Neo4jConfig", "Neo4jGraphStore", "resolve_neo4j_config"]
