"""Runtime observation refutation and stateful closure replay tools."""

from __future__ import annotations

from collections.abc import Sequence
from pathlib import Path
from typing import Any

from wallfacer.agentcore import AgentTool, Redactor, RegexRedactor, ToolInputError
from wallfacer.agentcore.session_http_tools import HttpSessionRunner
from wallfacer.guardrails.confinement import (
    DEFAULT_MAX_FILE_BYTES,
    CodeAuditSessionState,
    normalize_roots,
    verify_code_anchor,
)
from wallfacer.models import (
    Evidence,
    EvidenceGrade,
    GraphProvenance,
    NodeType,
    ReviewStatus,
    SecurityNode,
)


class RefuteRuntimeObservationTool(AgentTool):
    """Mark an ``observed`` runtime observation as ``refuted`` with verifiable evidence."""

    name = "refute_runtime_observation"
    description = (
        "Mark a RUNTIME_OBSERVATION as refuted/suppressed when code or receipt evidence "
        "proves the observed behavior is expected or non-exploitable."
    )
    input_schema: dict[str, Any] = {
        "type": "object",
        "properties": {
            "observation_id": {"type": "string"},
            "rationale": {"type": "string"},
            "evidence_refs": {"type": "array", "items": {"type": "string"}},
            "code_quotes": {
                "type": "object",
                "additionalProperties": {"type": "string"},
            },
            "receipt_ids": {"type": "array", "items": {"type": "string"}},
        },
        "required": ["observation_id", "rationale"],
    }

    def __init__(
        self,
        session: HttpSessionRunner | None = None,
        *,
        store: Any = None,
        project_id: str = "default",
        redactor: Redactor | None = None,
        code_roots: Sequence[str | Path] | None = None,
        code_session: CodeAuditSessionState | None = None,
        max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
    ) -> None:
        self._session = session
        self._store = store
        self._project_id = project_id
        self._redactor: Redactor = redactor if redactor is not None else RegexRedactor()
        self._code_roots: tuple[Path, ...] = (
            tuple(normalize_roots(code_roots[0], code_roots)) if code_roots else ()
        )
        self._code_session = code_session
        self._max_file_bytes = max_file_bytes

    def execute(self, args: dict[str, Any]) -> dict[str, Any]:
        if self._store is None or not hasattr(self._store, "get_node"):
            raise ToolInputError("refute_runtime_observation requires an active graph store.")
        obs_id = str(args.get("observation_id") or "").strip()
        rationale = self._redactor.redact_text(str(args.get("rationale") or "").strip())
        if not obs_id or not rationale:
            raise ToolInputError("'observation_id' and 'rationale' must both be non-empty.")
        obs_node = self._store.get_node(obs_id, project_id=self._project_id)
        if obs_node is None or obs_node.node_type != NodeType.RUNTIME_OBSERVATION:
            raise ToolInputError(
                f"Runtime observation '{obs_id}' not found in project '{self._project_id}'."
            )

        extra_evidences: list[Evidence] = []
        raw_refs = args.get("evidence_refs")
        if raw_refs:
            if not self._code_roots:
                raise ToolInputError(
                    "evidence_refs cannot be verified without confined code roots."
                )
            _refs, code_ev, *_ = verify_code_anchor(
                raw_refs,
                roots=self._code_roots,
                session=self._code_session,
                code_quotes=args.get("code_quotes"),
                max_file_bytes=self._max_file_bytes,
                tool_name=self.name,
            )
            extra_evidences.extend(code_ev)

        raw_rids = args.get("receipt_ids")
        if raw_rids:
            if self._session is None:
                raise ToolInputError("receipt_ids cannot be verified without an active HTTP session.")
            resolver = self._session.receipt_resolver()
            for item in raw_rids:
                rid = str(item or "").strip()
                rcpt = resolver(rid)
                if rcpt is None:
                    raise ToolInputError(f"Receipt '{rid}' not found in sandbox session store.")
                extra_evidences.append(
                    Evidence(
                        source="sandbox:stateful-refutation",
                        location=f"{rcpt.method} {rcpt.url}",
                        summary=f"Refutation receipt {rcpt.receipt_id} returned HTTP {rcpt.status_code}",
                        raw_ref=rcpt.raw_ref,
                    )
                )

        if not extra_evidences:
            raise ToolInputError(
                "refute_runtime_observation requires verifiable evidence (evidence_refs or receipt_ids)."
            )

        updated_attrs = dict(obs_node.attributes)
        updated_attrs["evidence_grade"] = EvidenceGrade.REFUTED.value
        updated_attrs["review_status"] = "suppressed"
        updated_attrs["suppressed"] = True
        updated_attrs["refutation_rationale"] = rationale

        updated = SecurityNode(
            node_id=obs_node.node_id,
            node_type=NodeType.RUNTIME_OBSERVATION,
            layer=obs_node.layer,
            name=obs_node.name,
            attributes=updated_attrs,
            evidence=tuple(obs_node.evidence) + tuple(extra_evidences),
            project_id=self._project_id,
            provenance=GraphProvenance.AGENT_ANCHORED,
            review_status=ReviewStatus.REFUTED,
        )
        self._store.upsert_node(updated)
        return {
            "refuted": True,
            "observation_id": obs_id,
            "evidence_grade": EvidenceGrade.REFUTED.value,
            "evidence_count": len(updated.evidence),
        }


class ReplayStatefulClosureTool(AgentTool):
    """Replay a recorded multi-step attack + benign control sequence to prove closure."""

    name = "replay_stateful_closure"
    description = (
        "Replay a multi-step attack sequence (by recorded receipt_ids or explicit steps) and "
        "benign control steps after a code patch. Returns closed=true only when the attack is "
        "neutralized AND every benign control step still succeeds; closure_eligible=true requires "
        "a code_anchored finding_id."
    )
    input_schema: dict[str, Any] = {
        "type": "object",
        "properties": {
            "finding_id": {
                "type": "string",
                "description": "Optional finding/observation node_id to bind closure proof to",
            },
            "attack_receipt_ids": {
                "type": "array",
                "items": {"type": "string"},
                "description": "Ordered receipt IDs from the original attack sequence to replay",
            },
            "attack_steps": {
                "type": "array",
                "items": {"type": "object"},
                "description": "Explicit attack step specs (alternative to attack_receipt_ids)",
            },
            "attack_indicator_quote": {
                "type": "string",
                "description": "Optional response substring that indicates the attack still succeeded",
            },
            "benign_steps": {
                "type": "array",
                "items": {"type": "object"},
                "description": "Benign control workflow steps that must still succeed after the fix",
            },
        },
    }

    def __init__(
        self,
        session: HttpSessionRunner,
        *,
        store: Any = None,
        project_id: str = "default",
    ) -> None:
        self._session = session
        self._store = store
        self._project_id = project_id

    def execute(self, args: dict[str, Any]) -> dict[str, Any]:
        attack_rids = args.get("attack_receipt_ids") or ()
        attack_steps = args.get("attack_steps") or ()
        benign_steps = args.get("benign_steps") or ()
        indicator = str(args.get("attack_indicator_quote") or "")
        finding_id = str(args.get("finding_id") or "").strip()
        try:
            result = self._session.replay_closure(
                attack_receipt_ids=attack_rids,
                attack_steps=attack_steps,
                attack_indicator_quote=indicator,
                benign_steps=benign_steps,
            )
        except (ValueError, RuntimeError) as exc:
            raise ToolInputError(str(exc)) from exc
        out = result.to_dict() if hasattr(result, "to_dict") else dict(result)
        replay_closed = bool(out.get("closed"))

        if finding_id:
            out["finding_id"] = finding_id
            node = (
                self._store.get_node(finding_id, project_id=self._project_id)
                if self._store is not None and hasattr(self._store, "get_node")
                else None
            )
            if node is not None and node.node_type == NodeType.RUNTIME_OBSERVATION:
                promoted_id = str(node.attributes.get("promoted_node_id") or "").strip()
                if promoted_id and self._store is not None:
                    promoted = self._store.get_node(promoted_id, project_id=self._project_id)
                    if promoted is not None:
                        node = promoted
                        out["resolved_finding_id"] = promoted.node_id
            if node is None:
                out["closure_eligible"] = False
                out["closure_reason"] = "finding_not_found"
            elif (
                node.node_type == NodeType.RUNTIME_OBSERVATION
                or node.attributes.get("evidence_grade") != EvidenceGrade.CODE_ANCHORED.value
            ):
                out["closure_eligible"] = False
                out["closure_reason"] = "no_code_anchor"
            elif replay_closed:
                out["closure_eligible"] = True
                out["closure_reason"] = "verified_closed"
                if self._store is not None and hasattr(self._store, "upsert_node"):
                    updated_attrs = dict(node.attributes)
                    updated_attrs["closure_verified"] = True
                    updated_attrs["closure_summary"] = str(out.get("summary") or "")
                    closure_ev = Evidence(
                        source="sandbox:stateful-closure",
                        location=node.node_id,
                        summary=str(out.get("summary") or "Stateful closure replay verified"),
                    )
                    self._store.upsert_node(
                        SecurityNode(
                            node_id=node.node_id,
                            node_type=node.node_type,
                            layer=node.layer,
                            name=node.name,
                            attributes=updated_attrs,
                            evidence=tuple(node.evidence) + (closure_ev,),
                            project_id=self._project_id,
                            provenance=GraphProvenance.AGENT_ANCHORED,
                            review_status=node.review_status,
                        )
                    )
            else:
                out["closure_eligible"] = False
                out["closure_reason"] = "replay_not_closed"
        else:
            out["closure_eligible"] = False
            out["closure_reason"] = "unbound_finding"
        return out



__all__ = [
    "RefuteRuntimeObservationTool",
    "ReplayStatefulClosureTool",
]
