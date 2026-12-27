"""LLM-assisted cross-layer entity alignment with confidence gating and manual override."""

from __future__ import annotations

import json
import re
from typing import Any

from wallfacer.agentcore import LLMClient, Redactor, RegexRedactor, resolve_role_client
from wallfacer.graph import GraphStore
from wallfacer.graph.aligner import _network_scopes_compatible, find_unaligned_nodes
from wallfacer.models import (
    LLM_ROLE_WORKER,
    EdgeOrigin,
    Evidence,
    RelationType,
    SecurityEdge,
)

_JSON_BLOCK_RE = re.compile(r"```(?:json)?\s*(\{.*?\})\s*```", re.DOTALL)


def _extract_json_payload(content: str) -> dict[str, Any]:
    text = content.strip()
    match = _JSON_BLOCK_RE.search(text)
    if match:
        text = match.group(1)
    try:
        parsed = json.loads(text)
    except json.JSONDecodeError:
        return {}
    return parsed if isinstance(parsed, dict) else {}


def apply_manual_override(
    store: GraphStore,
    source_id: str,
    target_id: str,
    relation: RelationType | str,
    reason: str,
    project_id: str = "default",
) -> SecurityEdge:
    """Persist a human-confirmed cross-layer edge overriding automated alignment."""
    if store.get_node(source_id, project_id=project_id) is None:
        raise ValueError(f"Source node {source_id!r} not found in project {project_id!r}.")
    if store.get_node(target_id, project_id=project_id) is None:
        raise ValueError(f"Target node {target_id!r} not found in project {project_id!r}.")
    rel = relation if isinstance(relation, RelationType) else RelationType(str(relation))
    edge = SecurityEdge(
        source_id=source_id,
        target_id=target_id,
        relation=rel,
        evidence=(
            Evidence(
                source="manual-override",
                location=f"{source_id}->{target_id}",
                summary=reason,
            ),
        ),
        origin=EdgeOrigin.MANUAL_OVERRIDE,
        confidence=1.0,
        project_id=project_id,
    )
    store.upsert_edge(edge)
    return edge


class LLMEntityAligner:
    """``EntityAligner`` that asks an ``LLMClient`` to link unaligned cross-layer nodes."""

    def __init__(
        self,
        llm_client: LLMClient,
        redactor: Redactor | None = None,
        min_confidence: float = 0.0,
    ) -> None:
        # Entity alignment is an extraction task, so it belongs to the cheap or
        # local tier of the pool rather than the Planner tier.
        self.llm_client = resolve_role_client(llm_client, LLM_ROLE_WORKER)
        self.redactor: Redactor = redactor if redactor is not None else RegexRedactor()
        self.min_confidence = min_confidence

    def align(self, store: GraphStore, project_id: str = "default") -> list[SecurityEdge]:
        """Infer missing cross-layer edges with provenance ``LLM_INFERRED`` and confidence."""
        unaligned_ids = set(find_unaligned_nodes(store, project_id=project_id))
        if not unaligned_ids:
            return []

        node_summaries = [
            {
                "node_id": node.node_id,
                "node_type": node.node_type.value,
                "layer": node.layer.value,
                "name": self.redactor.redact_text(node.name),
                "unaligned": node.node_id in unaligned_ids,
                "attributes": self.redactor.redact_mapping(node.attributes),
            }
            for node in store.list_nodes(project_id=project_id)
        ]

        prompt = (
            "Given the redacted security graph nodes below, propose missing cross-layer edges "
            "connecting unaligned nodes using valid RelationType values.\n"
            f"Valid relations: {[r.value for r in RelationType]}\n"
            'Return strict JSON: {"edges": [{"source_id": "...", "target_id": "...", '
            '"relation": "...", "confidence": 0.0-1.0, "reason": "..."}]}\n'
            f"Nodes: {json.dumps(node_summaries, ensure_ascii=False)}"
        )
        response = self.llm_client.complete(
            messages=[
                {
                    "role": "system",
                    "content": "You are a defensive security graph entity alignment assistant. Return JSON only.",
                },
                {"role": "user", "content": prompt},
            ]
        )
        parsed = _extract_json_payload(str(response.get("content") or ""))

        raw_edges = parsed.get("edges", [])
        if not isinstance(raw_edges, list):
            return []

        created: list[SecurityEdge] = []
        for item in raw_edges:
            if not isinstance(item, dict):
                continue
            source_id = str(item.get("source_id") or "")
            target_id = str(item.get("target_id") or "")
            if not source_id or not target_id or source_id == target_id:
                continue
            if source_id not in unaligned_ids and target_id not in unaligned_ids:
                continue
            src_node = store.get_node(source_id, project_id=project_id)
            tgt_node = store.get_node(target_id, project_id=project_id)
            if src_node is None or tgt_node is None:
                continue
            if not _network_scopes_compatible(src_node, tgt_node):
                continue
            try:
                rel = RelationType(str(item.get("relation") or ""))
                confidence = float(item.get("confidence", 0.0))
            except (TypeError, ValueError):
                continue
            if not (0.0 <= confidence <= 1.0) or confidence < self.min_confidence:
                continue
            existing_authoritative = any(
                existing.target_id == target_id
                and existing.relation == rel
                and existing.origin
                in (
                    EdgeOrigin.DETERMINISTIC,
                    EdgeOrigin.AGENT_ANCHORED,
                    EdgeOrigin.MANUAL_OVERRIDE,
                )
                for existing in store.outgoing(source_id, project_id=project_id)
            )
            if existing_authoritative:
                continue

            reason = self.redactor.redact_text(str(item.get("reason") or "LLM inferred alignment"))
            edge = SecurityEdge(
                source_id=source_id,
                target_id=target_id,
                relation=rel,
                evidence=(
                    Evidence(
                        source="llm-aligner",
                        location=f"{source_id}->{target_id}",
                        summary=reason,
                    ),
                ),
                origin=EdgeOrigin.LLM_INFERRED,
                confidence=confidence,
                project_id=project_id,
            )
            store.upsert_edge(edge)
            created.append(edge)

        return created


__all__ = ["LLMEntityAligner", "apply_manual_override"]
