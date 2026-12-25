"""Controlled blackboard tools exposed exclusively to ThreatStrategistAgent."""

from __future__ import annotations

import json
import re
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import TYPE_CHECKING, Any, Protocol
from urllib.parse import urlsplit

from wallfacer.agentcore import (
    AgentGuardrailError,
    AgentTool,
    Redactor,
    RegexRedactor,
    ToolInputError,
    enforce_verdict_evidence,
)
from wallfacer.agentcore.exploration_tools import (
    ExplorationTraceProvider,
    build_exploration_tools,
)
from wallfacer.agentcore.graph_tools import _parse_evidence_items
from wallfacer.agentcore.tools import (
    DEFAULT_MAX_FILE_BYTES,
    CodeAuditSessionState,
    FindCallersTool,
    GetBackwardPathsTool,
    GetBlastRadiusTool,
    GetFileOutlineTool,
    InspectWafRulesTool,
    ListWorkspaceFilesTool,
    QueryGraphTool,
    ReadCodeContextTool,
    SearchCodeTool,
)
from wallfacer.models import (
    AttackChain,
    ChainStatus,
    CollaborationBudget,
    ControlGate,
    ControlLayer,
    ExecutionObservation,
    ExploitHypothesis,
    GateVerdict,
    KillChainStage,
    ObservationOutcome,
    SandboxTier,
    VerificationContext,
    VerificationLevel,
    VerificationTask,
    VerificationTaskKind,
)

if TYPE_CHECKING:
    from wallfacer.graph import GraphStore


class CollaborationBlackboardProtocol(Protocol):
    """Minimal contract connecting strategist tools to the collaboration blackboard."""

    @property
    def project_id(self) -> str:
        """Project identifier scoped on this blackboard."""
        ...

    @property
    def store(self) -> GraphStore:
        """Backing security graph store."""
        ...

    @property
    def budget(self) -> CollaborationBudget:
        """Active collaboration budget bounds."""
        ...

    def get_chain(self, chain_id: str) -> AttackChain | None:
        """Return a tracked AttackChain by ``chain_id`` if registered."""
        ...

    def get_task(self, task_id: str) -> VerificationTask | None:
        """Return a tracked VerificationTask by ``task_id`` if registered."""
        ...

    def register_chain(self, chain: AttackChain) -> AttackChain:
        """Register or update an AttackChain on the blackboard."""
        ...

    def enqueue_task(
        self,
        chain_id: str,
        gate_id: str,
        stage: KillChainStage,
        kind: VerificationTaskKind = VerificationTaskKind.GATE_VERIFY,
        hypothesis: ExploitHypothesis | None = None,
        priority: int | None = None,
        rationale: str = "",
        probe_overrides: dict[str, Any] | None = None,
    ) -> VerificationTask:
        """Enqueue a verification task after checking round, chain, and global budgets."""
        ...

    def cancel_chain_tasks(
        self,
        chain_id: str,
        reason: str,
        min_priority: int = 1,
    ) -> list[str]:
        """Cancel pending or in-flight tasks for ``chain_id`` at or below ``min_priority`` priority."""
        ...

    def has_matching_sandbox_observation(
        self,
        chain_id: str,
        gate_id: str,
        verdict: GateVerdict,
    ) -> ExecutionObservation | None:
        """Return a matching verifier observation with evidence if one exists."""
        ...

    def apply_verified_gate(
        self,
        chain_id: str,
        gate: ControlGate,
        save_to_store: bool = True,
        exploit_hypothesis: ExploitHypothesis | None = None,
    ) -> tuple[AttackChain, list[str]]:
        """Update a gate verdict on ``chain_id`` and cancel lower-priority tasks if blocked."""
        ...

    def try_mark_anchor_expanded(self, anchor_node_id: str) -> bool:
        """Attempt to reserve an expansion slot for ``anchor_node_id``."""
        ...

    def get_verification_context(self, chain_id: str) -> VerificationContext | None:
        """Return pre-compiled ``VerificationContext`` for ``chain_id``, if registered."""
        ...

    def get_gate_observations(
        self, chain_id: str, gate_id: str
    ) -> tuple[ExecutionObservation, ...]:
        """Return chronological ExecutionObservations recorded for ``(chain_id, gate_id)``."""
        ...

    def record_preflight_rejection(
        self, chain_id: str, gate_id: str, reason_code: str, message: str
    ) -> None:
        """Record a pre-flight validation rejection for telemetry reporting."""
        ...


_HTTP_VERB_RE = re.compile(r"\b(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\b", re.IGNORECASE)
_HTTP_VERBS = frozenset({"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"})
_CARRIER_FINGERPRINT_KEYS = frozenset(
    {
        "carrier",
        "param",
        "parameter",
        "params",
        "query",
        "json",
        "cookies",
        "header",
        "headers",
        "body",
        "content_type",
    }
)


def _normalize_request_path(raw: str) -> str:
    text = raw.strip()
    if not text:
        return ""
    parsed_path = urlsplit(text).path.strip()
    if not parsed_path:
        return "/"
    collapsed = re.sub(r"/{2,}", "/", parsed_path)
    if not collapsed.startswith("/"):
        collapsed = "/" + collapsed
    if len(collapsed) > 1:
        collapsed = collapsed.rstrip("/")
    return collapsed


def _is_route_param_segment(segment: str) -> bool:
    return (
        segment == "*"
        or segment.startswith(":")
        or (segment.startswith("<") and segment.endswith(">"))
        or (segment.startswith("{") and segment.endswith("}"))
    )


def _path_matches_template(requested_path: str, template_path: str) -> bool:
    req = _normalize_request_path(requested_path)
    tpl = _normalize_request_path(template_path)
    if not req or not tpl or req == tpl:
        return True
    req_parts = [part for part in req.split("/") if part]
    tpl_parts = [part for part in tpl.split("/") if part]
    for idx, tpl_seg in enumerate(tpl_parts):
        if idx == len(tpl_parts) - 1:
            if tpl_seg == "*":
                return len(req_parts) >= idx
            if tpl_seg.startswith("<path:") and tpl_seg.endswith(">"):
                return len(req_parts) > idx
        if idx >= len(req_parts):
            return False
        if not (_is_route_param_segment(tpl_seg) or req_parts[idx] == tpl_seg):
            return False
    return len(req_parts) == len(tpl_parts)


def _extract_requested_method(
    raw_hypothesis: dict[str, Any] | None,
    probe_overrides: dict[str, Any],
) -> str | None:
    raw_method = probe_overrides.get("method") or probe_overrides.get("http_method")
    if raw_method is None and isinstance(raw_hypothesis, dict):
        raw_method = raw_hypothesis.get("method") or raw_hypothesis.get("http_method")
        if raw_method is None and "vector" in raw_hypothesis and raw_hypothesis.get("vector"):
            match = _HTTP_VERB_RE.search(str(raw_hypothesis["vector"]))
            if match is not None:
                raw_method = match.group(1)
    if raw_method is None:
        return None
    normalized = str(raw_method).strip().upper()
    return normalized if normalized in _HTTP_VERBS else None


def _extract_blocked_rule_ids(obs: ExecutionObservation) -> tuple[str, ...]:
    rules: set[str] = set()
    if obs.replay_result is not None:
        for rule_id in obs.replay_result.matched_rule_ids:
            cleaned = str(rule_id).strip()
            if cleaned:
                rules.add(cleaned)
    raw_rules = obs.runtime_artifacts.get("matched_rule_ids")
    if isinstance(raw_rules, (list, tuple, set)):
        for rule_id in raw_rules:
            cleaned = str(rule_id).strip()
            if cleaned:
                rules.add(cleaned)
    return tuple(sorted(rules))


def _request_fingerprint(
    payload: str,
    overrides: dict[str, Any],
    method: str | None,
    norm_path: str,
) -> tuple[str, str, str, str, str]:
    clean_payload = payload.strip()
    encoding = str(overrides.get("encoding") or "").strip().lower()
    carrier_subset = {
        k: overrides[k] for k in sorted(overrides) if k in _CARRIER_FINGERPRINT_KEYS
    }
    carrier_key = json.dumps(carrier_subset, sort_keys=True, ensure_ascii=False)
    return (clean_payload, encoding, method or "", norm_path, carrier_key)


def _resolve_prior_method(
    obs: ExecutionObservation,
    prior_task: VerificationTask | None,
    prior_overrides: dict[str, Any],
) -> str | None:
    raw_method = (
        prior_overrides.get("method")
        or prior_overrides.get("http_method")
        or obs.runtime_artifacts.get("method")
    )
    if raw_method is not None:
        normalized = str(raw_method).strip().upper()
        if normalized in _HTTP_VERBS:
            return normalized
    if prior_task is not None and prior_task.hypothesis is not None and prior_task.hypothesis.vector:
        match = _HTTP_VERB_RE.search(prior_task.hypothesis.vector)
        if match is not None:
            return match.group(1).upper()
    return None


def validate_dispatch_preflight(
    chain: AttackChain,
    gate_id: str,
    kind: VerificationTaskKind,
    context: VerificationContext | None,
    hypothesis: ExploitHypothesis | None,
    raw_hypothesis: dict[str, Any] | None,
    probe_overrides: dict[str, Any],
    prior_observations: Sequence[ExecutionObservation],
    get_task_fn: Callable[[str], VerificationTask | None],
    *,
    advisory_preflight: bool = False,
) -> dict[str, Any] | None:
    """Reject deterministic route, method, or duplicate-rule-block conflicts pre-enqueue.

    When ``advisory_preflight=True``, route and HTTP method mismatches are not
    hard-rejected so Agents can freely explore cross-endpoint workflows and
    verb-tampering hypotheses while duplicate WAF blocks remain deduplicated.
    """
    if kind == VerificationTaskKind.CLOSURE_REGRESSION:
        return None

    raw_override_path = (
        probe_overrides.get("entry_point")
        or probe_overrides.get("path")
        or probe_overrides.get("url")
    )
    raw_hyp_path = raw_hypothesis.get("entry_point") if isinstance(raw_hypothesis, dict) else None
    base_hyp_path = chain.exploit_hypothesis.entry_point if chain.exploit_hypothesis is not None else None
    requested_path_raw = raw_override_path or raw_hyp_path or base_hyp_path
    norm_req_path = _normalize_request_path(str(requested_path_raw)) if requested_path_raw else ""

    if (
        not advisory_preflight
        and context is not None
        and context.entry.endpoint_node_id is not None
        and context.entry.external_path
        and norm_req_path
        and not _path_matches_template(norm_req_path, context.entry.external_path)
    ):
        backend_path = context.entry.backend_path
        external_path = context.entry.external_path
        if (
            backend_path
            and backend_path != external_path
            and _path_matches_template(norm_req_path, backend_path)
        ):
            reason = (
                f"Requested entry_point '{norm_req_path}' matches unrewritten backend path "
                f"'{backend_path}', but ingress exposes '{external_path}'."
            )
        else:
            reason = (
                f"Requested entry_point '{norm_req_path}' does not match aligned external route "
                f"'{external_path}'."
            )
        return {
            "accepted": False,
            "preflight_rejected": True,
            "status": "rejected",
            "chain_id": chain.chain_id,
            "gate_id": gate_id,
            "reason_code": "route_mismatch",
            "reason": reason,
            "expected": {
                "external_path": external_path,
                "backend_path": backend_path,
                "requested_path": norm_req_path,
                "allowed_methods": list(context.entry.allowed_methods),
            },
        }

    requested_method = _extract_requested_method(raw_hypothesis, probe_overrides)
    if (
        not advisory_preflight
        and context is not None
        and context.entry.allowed_methods
        and requested_method is not None
    ):
        allowed_set = {m.upper() for m in context.entry.allowed_methods}
        if requested_method not in allowed_set:
            return {
                "accepted": False,
                "preflight_rejected": True,
                "status": "rejected",
                "chain_id": chain.chain_id,
                "gate_id": gate_id,
                "reason_code": "method_not_allowed",
                "reason": (
                    f"HTTP method '{requested_method}' is not allowed on route "
                    f"'{context.entry.external_path}'; expected one of "
                    f"{list(context.entry.allowed_methods)}."
                ),
                "expected": {
                    "allowed_methods": list(context.entry.allowed_methods),
                    "requested_method": requested_method,
                    "external_path": context.entry.external_path,
                },
            }

    raw_override_payload = str(probe_overrides.get("payload") or "")
    cand_payload = (
        raw_override_payload
        if raw_override_payload.strip()
        else (hypothesis.minimal_payload if hypothesis is not None else "")
    )
    if cand_payload.strip():
        cand_method = requested_method
        if cand_method is None and hypothesis is not None and hypothesis.vector:
            match = _HTTP_VERB_RE.search(hypothesis.vector)
            if match is not None:
                cand_method = match.group(1).upper()
        cand_fp = _request_fingerprint(cand_payload, probe_overrides, cand_method, norm_req_path)
        for obs in prior_observations:
            if obs.outcome != ObservationOutcome.BLOCKED:
                continue
            blocked_rules = _extract_blocked_rule_ids(obs)
            if not blocked_rules:
                continue
            prior_task = get_task_fn(obs.task_id)
            prior_overrides = dict(prior_task.probe_overrides) if prior_task is not None else {}
            prior_raw_req = str(
                prior_overrides.get("payload")
                or (
                    prior_task.hypothesis.minimal_payload
                    if prior_task is not None and prior_task.hypothesis is not None
                    else ""
                )
                or ""
            )
            prior_tested = str(obs.runtime_artifacts.get("payload_tested") or "")
            candidate_prior_payloads = [p for p in (prior_raw_req, prior_tested) if p.strip()]
            if not candidate_prior_payloads:
                continue
            prior_method = _resolve_prior_method(obs, prior_task, prior_overrides)
            prior_path_raw = (
                obs.runtime_artifacts.get("entry_point")
                or prior_overrides.get("entry_point")
                or prior_overrides.get("path")
                or (
                    prior_task.hypothesis.entry_point
                    if prior_task is not None and prior_task.hypothesis is not None
                    else ""
                )
            )
            prior_norm_path = (
                _normalize_request_path(str(prior_path_raw)) if prior_path_raw else ""
            )
            if any(
                _request_fingerprint(pp, prior_overrides, prior_method, prior_norm_path) == cand_fp
                for pp in candidate_prior_payloads
            ):
                return {
                    "accepted": False,
                    "preflight_rejected": True,
                    "status": "rejected",
                    "chain_id": chain.chain_id,
                    "gate_id": gate_id,
                    "reason_code": "duplicate_blocked_payload",
                    "reason": (
                        f"Equivalent probe was already blocked in round {obs.round_index} "
                        f"by WAF rule(s) {list(blocked_rules)}; mutate encoding/carrier or confirm the block."
                    ),
                    "expected": {
                        "blocked_rule_ids": list(blocked_rules),
                        "previous_task_id": obs.task_id,
                        "previous_round_index": obs.round_index,
                        "suggestion": (
                            "Mutate payload encoding/transform/carrier or confirm the block via "
                            "record_verified_gate_verdict."
                        ),
                    },
                }

    return None


def _merge_hypothesis(
    base: ExploitHypothesis | None,
    override: dict[str, Any] | None,
    redactor: Redactor,
) -> ExploitHypothesis | None:
    if override is None:
        return base
    if not isinstance(override, dict):
        raise ToolInputError("hypothesis must be a JSON object.")
    cleaned = redactor.redact_mapping(override)
    vuln_type = str(cleaned.get("vuln_type") or (base.vuln_type if base else "SQLi")).strip()
    vector = str(cleaned.get("vector") or (base.vector if base else "")).strip()
    entry_point = str(cleaned.get("entry_point") or (base.entry_point if base else "/")).strip()
    minimal_payload = str(
        cleaned.get("minimal_payload")
        if "minimal_payload" in cleaned
        else (base.minimal_payload if base else "")
    )
    expected_indicator = str(
        cleaned.get("expected_indicator")
        or (base.expected_indicator if base else "sink_execution_canary")
    ).strip()
    return ExploitHypothesis(
        vuln_type=vuln_type,
        vector=vector or f"HTTP probe to {entry_point}",
        entry_point=entry_point,
        minimal_payload=minimal_payload,
        expected_indicator=expected_indicator,
    )


class DispatchVerificationTaskTool:
    """Enqueue an async VerificationTask for VerificationExecutorAgent without executing it directly."""

    name = "dispatch_verification_task"
    description = (
        "Validate probe constraints pre-flight against VerificationContext and dispatch a "
        "VerificationTask with a refined ExploitHypothesis to VerificationExecutorAgent."
    )
    input_schema: dict[str, Any] = {
        "type": "object",
        "properties": {
            "chain_id": {"type": "string"},
            "gate_id": {"type": "string"},
            "stage": {
                "type": "string",
                "enum": [s.value for s in KillChainStage],
                "default": KillChainStage.WAF_BYPASS.value,
            },
            "kind": {
                "type": "string",
                "enum": [k.value for k in VerificationTaskKind],
                "default": VerificationTaskKind.GATE_VERIFY.value,
            },
            "hypothesis": {"type": "object"},
            "priority": {"type": "integer"},
            "rationale": {"type": "string"},
            "probe_overrides": {"type": "object"},
        },
        "required": ["chain_id", "gate_id"],
    }

    def __init__(
        self,
        blackboard: CollaborationBlackboardProtocol,
        redactor: Redactor | None = None,
    ) -> None:
        self._blackboard = blackboard
        self._redactor: Redactor = redactor if redactor is not None else RegexRedactor()

    def execute(self, args: dict[str, Any]) -> dict[str, Any]:
        chain_id = str(args["chain_id"]).strip()
        gate_id = str(args["gate_id"]).strip()
        if not chain_id or not gate_id:
            raise ToolInputError("Both chain_id and gate_id must be non-empty strings.")

        chain = self._blackboard.get_chain(chain_id)
        if chain is None:
            raise ToolInputError(
                f"AttackChain '{chain_id}' is not registered on collaboration blackboard."
            )

        try:
            stage = KillChainStage(
                str(args.get("stage") or KillChainStage.WAF_BYPASS.value).strip()
            )
            kind = VerificationTaskKind(
                str(args.get("kind") or VerificationTaskKind.GATE_VERIFY.value).strip()
            )
        except ValueError as exc:
            raise ToolInputError(f"Invalid task stage or kind: {exc}") from exc

        priority_raw = args.get("priority")
        priority: int | None
        if priority_raw is not None:
            try:
                parsed_priority = int(priority_raw)
            except (TypeError, ValueError) as exc:
                raise ToolInputError(f"priority must be an integer >= 1, got {priority_raw!r}.") from exc
            if parsed_priority < 1:
                raise ToolInputError(f"priority must be >= 1, got {parsed_priority!r}.")
            priority = parsed_priority
        else:
            priority = None
        raw_hypothesis = args.get("hypothesis")
        hypothesis = _merge_hypothesis(chain.exploit_hypothesis, raw_hypothesis, self._redactor)
        rationale = self._redactor.redact_text(str(args.get("rationale") or "").strip())
        probe_overrides_raw = args.get("probe_overrides")
        if probe_overrides_raw is not None and not isinstance(probe_overrides_raw, dict):
            raise ToolInputError("probe_overrides must be a JSON object when provided.")
        probe_overrides = (
            self._redactor.redact_mapping(probe_overrides_raw)
            if isinstance(probe_overrides_raw, dict)
            else {}
        )

        context = self._blackboard.get_verification_context(chain_id)
        prior_obs = self._blackboard.get_gate_observations(chain_id, gate_id)
        rejection = validate_dispatch_preflight(
            chain=chain,
            gate_id=gate_id,
            kind=kind,
            context=context,
            hypothesis=hypothesis,
            raw_hypothesis=raw_hypothesis if isinstance(raw_hypothesis, dict) else None,
            probe_overrides=probe_overrides,
            prior_observations=prior_obs,
            get_task_fn=self._blackboard.get_task,
        )
        if rejection is not None:
            self._blackboard.record_preflight_rejection(
                chain_id=chain_id,
                gate_id=gate_id,
                reason_code=str(rejection["reason_code"]),
                message=str(rejection["reason"]),
            )
            return self._redactor.redact_mapping(rejection)

        task = self._blackboard.enqueue_task(
            chain_id=chain_id,
            gate_id=gate_id,
            stage=stage,
            kind=kind,
            hypothesis=hypothesis,
            priority=priority,
            rationale=rationale,
            probe_overrides=probe_overrides,
        )
        return {
            "accepted": True,
            "preflight_rejected": False,
            "task_id": task.task_id,
            "chain_id": task.chain_id,
            "gate_id": task.gate_id,
            "stage": task.stage.value,
            "kind": task.kind.value,
            "round_index": task.round_index,
            "priority": task.priority,
            "status": task.status.value,
        }


class CancelChainTasksTool:
    """Cancel lower-priority queued/running verification tasks on a pruned or blocked chain."""

    name = "cancel_chain_tasks"
    description = (
        "Cancel pending or in-flight verification tasks for an AttackChain when a higher-priority "
        "Kill Chain gate already blocks exploitation."
    )
    input_schema: dict[str, Any] = {
        "type": "object",
        "properties": {
            "chain_id": {"type": "string"},
            "reason": {"type": "string"},
            "min_priority": {"type": "integer", "default": 1},
        },
        "required": ["chain_id", "reason"],
    }

    def __init__(
        self,
        blackboard: CollaborationBlackboardProtocol,
        redactor: Redactor | None = None,
    ) -> None:
        self._blackboard = blackboard
        self._redactor: Redactor = redactor if redactor is not None else RegexRedactor()

    def execute(self, args: dict[str, Any]) -> dict[str, Any]:
        chain_id = str(args["chain_id"]).strip()
        if self._blackboard.get_chain(chain_id) is None:
            raise ToolInputError(
                f"AttackChain '{chain_id}' is not registered on collaboration blackboard."
            )
        reason = self._redactor.redact_text(str(args["reason"]).strip())
        if not reason:
            raise ToolInputError("Cancellation reason must be non-empty.")
        min_priority = int(args.get("min_priority", 1))
        if min_priority < 1:
            raise ToolInputError(f"min_priority must be >= 1, got {min_priority!r}.")
        cancelled = self._blackboard.cancel_chain_tasks(
            chain_id, reason=reason, min_priority=min_priority
        )
        return {
            "chain_id": chain_id,
            "cancelled_task_ids": cancelled,
            "cancelled_count": len(cancelled),
            "reason": reason,
        }


class RecordVerifiedGateVerdictTool:
    """Persist an evidence-backed ControlGate verdict grounded in verifier observations."""

    name = "record_verified_gate_verdict"
    description = (
        "Record a ControlGate verdict on the collaboration blackboard. Claims of sandbox_confirmed "
        "require a matching ExecutionObservation from VerificationExecutorAgent."
    )
    input_schema: dict[str, Any] = {
        "type": "object",
        "properties": {
            "chain_id": {"type": "string"},
            "gate_id": {"type": "string"},
            "layer": {"type": "string"},
            "stage": {"type": "string"},
            "verdict": {"type": "string"},
            "verification_level": {"type": "string"},
            "description": {"type": "string"},
            "evidences": {"type": "array"},
            "node_id": {"type": "string"},
        },
        "required": ["chain_id", "gate_id", "layer", "stage", "verdict", "description", "evidences"],
    }

    def __init__(
        self,
        blackboard: CollaborationBlackboardProtocol,
        redactor: Redactor | None = None,
    ) -> None:
        self._blackboard = blackboard
        self._redactor: Redactor = redactor if redactor is not None else RegexRedactor()

    def execute(self, args: dict[str, Any]) -> dict[str, Any]:
        chain_id = str(args["chain_id"]).strip()
        chain = self._blackboard.get_chain(chain_id)
        if chain is None:
            stored = self._blackboard.store.get_chain(
                chain_id, project_id=self._blackboard.project_id
            )
            if stored is None:
                raise ToolInputError(
                    f"AttackChain '{chain_id}' not found in project '{self._blackboard.project_id}'."
                )
            self._blackboard.register_chain(stored)
            chain = stored

        if chain is not None and chain.status == ChainStatus.CLOSED:
            raise AgentGuardrailError(
                f"Cannot mutate gate on CLOSED AttackChain '{chain_id}'."
            )

        try:
            evidences = _parse_evidence_items(
                args.get("evidences"),
                default_source="strategist-observation",
                default_location=chain_id,
                redactor=self._redactor,
            )
            gate = ControlGate(
                gate_id=str(args["gate_id"]).strip(),
                layer=ControlLayer(str(args["layer"]).strip()),
                stage=KillChainStage(str(args["stage"]).strip()),
                description=self._redactor.redact_text(str(args["description"])),
                verdict=GateVerdict(str(args["verdict"]).strip()),
                verification_level=VerificationLevel(
                    str(
                        args.get("verification_level", VerificationLevel.STATIC_ANALYSIS.value)
                    ).strip()
                ),
                evidences=evidences,
                node_id=args.get("node_id"),
            )
        except (KeyError, TypeError, ValueError) as exc:
            raise ToolInputError(f"Invalid ControlGate argument: {exc}") from exc

        existing_gate = (
            next((g for g in chain.gates if g.gate_id == gate.gate_id), None)
            if chain is not None
            else None
        )
        if existing_gate is not None and existing_gate.layer == ControlLayer.WAF:
            if gate.layer != ControlLayer.WAF:
                raise AgentGuardrailError(
                    f"Cannot change layer of existing WAF ControlGate '{gate.gate_id}' "
                    f"from 'waf' to '{gate.layer.value}'."
                )

        if (
            (
                gate.layer == ControlLayer.WAF
                or (existing_gate is not None and existing_gate.layer == ControlLayer.WAF)
            )
            and gate.verdict in (GateVerdict.BLOCKED, GateVerdict.BYPASSED)
            and gate.verification_level != VerificationLevel.SANDBOX_CONFIRMED
        ):
            raise AgentGuardrailError(
                f"WAF ControlGate '{gate.gate_id}' verdict '{gate.verdict.value}' recorded by "
                "strategist tool requires verification_level='sandbox_confirmed' backed by a "
                "VerificationExecutorAgent ExecutionObservation."
            )

        verified_hypothesis: ExploitHypothesis | None = None
        if gate.verification_level == VerificationLevel.SANDBOX_CONFIRMED:
            if gate.verdict not in (GateVerdict.BLOCKED, GateVerdict.BYPASSED):
                raise AgentGuardrailError(
                    f"sandbox_confirmed verdict on gate '{gate.gate_id}' must be 'blocked' or "
                    f"'bypassed', got '{gate.verdict.value}'."
                )
            matching_obs = self._blackboard.has_matching_sandbox_observation(
                chain_id, gate.gate_id, gate.verdict
            )
            if matching_obs is None:
                raise AgentGuardrailError(
                    f"Cannot mark gate '{gate.gate_id}' on chain '{chain_id}' as "
                    f"sandbox_confirmed ({gate.verdict.value}) without a matching "
                    "ExecutionObservation with evidence from VerificationExecutorAgent."
                )
            raw_tier = str(matching_obs.runtime_artifacts.get("sandbox_tier") or "").strip().lower()
            try:
                obs_tier = SandboxTier(raw_tier) if raw_tier else None
            except ValueError:
                obs_tier = None
            if obs_tier is not None and not obs_tier.confirms_empirically:
                gate.verification_level = VerificationLevel.STATIC_ANALYSIS
            if gate.verdict == GateVerdict.BYPASSED:
                matching_task = self._blackboard.get_task(matching_obs.task_id)
                if matching_task is not None and matching_task.hypothesis is not None:
                    verified_hypothesis = matching_task.hypothesis
            seen_locs = {(e.source, e.location, e.summary) for e in gate.evidences}
            for obs_ev in matching_obs.evidences:
                key = (obs_ev.source, obs_ev.location, obs_ev.summary)
                if key not in seen_locs:
                    gate.evidences.append(obs_ev)
                    seen_locs.add(key)

        enforce_verdict_evidence(gate)
        updated_chain, auto_cancelled = self._blackboard.apply_verified_gate(
            chain_id,
            gate,
            save_to_store=True,
            exploit_hypothesis=verified_hypothesis,
        )
        return {
            "chain_id": updated_chain.chain_id,
            "gate_id": gate.gate_id,
            "verdict": gate.verdict.value,
            "verification_level": gate.verification_level.value,
            "chain_status": updated_chain.status.value,
            "evidence_count": len(gate.evidences),
            "auto_cancelled_task_ids": auto_cancelled,
        }


class ExpandChainAnchorTool:
    """Dynamically deduce and register additional AttackChains from a pivot SecurityNode anchor."""

    name = "expand_chain_anchor"
    description = (
        "Trace backward Kill Chain paths from a newly identified pivot or non-sink SecurityNode "
        "anchor and register discovered chains onto the collaboration blackboard."
    )
    input_schema: dict[str, Any] = {
        "type": "object",
        "properties": {
            "anchor_node_id": {"type": "string"},
            "rationale": {"type": "string"},
        },
        "required": ["anchor_node_id"],
    }

    def __init__(
        self,
        blackboard: CollaborationBlackboardProtocol,
        expand_anchor_fn: Callable[[str], Sequence[AttackChain]] | None = None,
    ) -> None:
        self._blackboard = blackboard
        self._expand_anchor_fn = expand_anchor_fn

    def execute(self, args: dict[str, Any]) -> dict[str, Any]:
        anchor_node_id = str(args["anchor_node_id"]).strip()
        if not anchor_node_id:
            raise ToolInputError("anchor_node_id must be non-empty.")

        node = self._blackboard.store.get_node(
            anchor_node_id, project_id=self._blackboard.project_id
        )
        if node is None:
            raise ToolInputError(
                f"SecurityNode '{anchor_node_id}' not found in project '{self._blackboard.project_id}'."
            )

        if not self._blackboard.try_mark_anchor_expanded(anchor_node_id):
            raise ToolInputError(
                f"Anchor '{anchor_node_id}' already expanded or expansion limit reached."
            )

        if self._expand_anchor_fn is not None:
            deduced = list(self._expand_anchor_fn(anchor_node_id))
        else:
            from wallfacer.deduction.engine import WallbreakerDeductionEngine

            deduced = WallbreakerDeductionEngine().deduce_chains(
                self._blackboard.store,
                anchor_node_id,
                project_id=self._blackboard.project_id,
            )

        new_chain_ids: list[str] = []
        serialized: list[dict[str, Any]] = []
        for chain in deduced:
            existed = self._blackboard.get_chain(chain.chain_id) is not None
            registered = self._blackboard.register_chain(chain)
            if not existed:
                new_chain_ids.append(registered.chain_id)
            ctx = self._blackboard.get_verification_context(registered.chain_id)
            serialized.append(
                {
                    "chain_id": registered.chain_id,
                    "status": registered.status.value,
                    "path_node_ids": list(registered.path_node_ids),
                    "verification_context": ctx.to_prompt_dict() if ctx is not None else None,
                    "gates": [
                        {
                            "gate_id": g.gate_id,
                            "stage": g.stage.value,
                            "verdict": g.verdict.value,
                        }
                        for g in registered.ordered_gates()
                    ],
                }
            )

        return {
            "anchor_node_id": anchor_node_id,
            "chain_count": len(deduced),
            "new_chain_ids": new_chain_ids,
            "chains": serialized,
        }


def build_strategist_tools(
    blackboard: CollaborationBlackboardProtocol,
    workspace_root: str | Path,
    redactor: Redactor | None = None,
    allowed_roots: Sequence[str | Path] | None = None,
    session: CodeAuditSessionState | None = None,
    max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
    expand_anchor_fn: Callable[[str], Sequence[AttackChain]] | None = None,
    exploration: ExplorationTraceProvider | None = None,
) -> list[AgentTool]:
    """Build the controlled 13-tool surface for ThreatStrategistAgent (no sandbox execution tools).

    When an exploration lineage is supplied, the two worker-trace lookup tools
    are appended so the strategist can cross-check what other workers already
    tried during the same run.
    """
    active_redactor = redactor if redactor is not None else RegexRedactor()
    active_session = (
        session if session is not None else CodeAuditSessionState(max_file_bytes=max_file_bytes)
    )
    store = blackboard.store
    project_id = blackboard.project_id
    tools: list[AgentTool] = [
        QueryGraphTool(store, project_id, active_redactor),
        GetBackwardPathsTool(store, project_id),
        GetBlastRadiusTool(store, project_id, active_redactor),
        ListWorkspaceFilesTool(workspace_root, allowed_roots=allowed_roots),
        GetFileOutlineTool(
            workspace_root,
            active_redactor,
            allowed_roots=allowed_roots,
            session=active_session,
            max_file_bytes=max_file_bytes,
        ),
        SearchCodeTool(
            workspace_root,
            active_redactor,
            allowed_roots=allowed_roots,
            session=active_session,
            max_file_bytes=max_file_bytes,
        ),
        ReadCodeContextTool(
            workspace_root,
            active_redactor,
            allowed_roots=allowed_roots,
            session=active_session,
            max_file_bytes=max_file_bytes,
        ),
        FindCallersTool(
            workspace_root,
            active_redactor,
            allowed_roots=allowed_roots,
            session=active_session,
            max_file_bytes=max_file_bytes,
        ),
        InspectWafRulesTool(store, project_id, active_redactor),
        DispatchVerificationTaskTool(blackboard, active_redactor),
        CancelChainTasksTool(blackboard, active_redactor),
        RecordVerifiedGateVerdictTool(blackboard, active_redactor),
        ExpandChainAnchorTool(blackboard, expand_anchor_fn=expand_anchor_fn),
    ]
    if exploration is not None:
        tools.extend(build_exploration_tools(exploration, active_redactor))
    return tools


__all__ = [
    "CancelChainTasksTool",
    "CollaborationBlackboardProtocol",
    "DispatchVerificationTaskTool",
    "ExpandChainAnchorTool",
    "RecordVerifiedGateVerdictTool",
    "build_strategist_tools",
    "validate_dispatch_preflight",
]
