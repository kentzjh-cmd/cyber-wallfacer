"""Async sandbox probe tools for single-agent AgentHarness and MCP workflows.

Bridges stateless ``AsyncProbeDispatcher`` directly to persistent ``GraphStore``
and ``RecordGateVerdictTool``'s ``verified_sandbox_gates`` anti-hallucination
guardrail—replacing the legacy in-memory dual-agent blackboard for Phase 3/4
parallel verification.
"""

from __future__ import annotations

import uuid
from typing import TYPE_CHECKING, Any

from wallfacer.agentcore import ToolInputError
from wallfacer.models import (
    AttackChain,
    ChainStatus,
    ControlGate,
    ControlLayer,
    Evidence,
    ExecutionObservation,
    ExploitHypothesis,
    GateVerdict,
    KillChainStage,
    ObservationOutcome,
    SandboxTier,
    VerificationLevel,
    VerificationTask,
    VerificationTaskStatus,
)

if TYPE_CHECKING:
    from wallfacer.agentcore import AgentTool
    from wallfacer.graph import GraphStore
    from wallfacer.sandbox import AsyncProbeDispatcher, ProbeJob


def _parse_stage(raw: Any) -> KillChainStage:
    if isinstance(raw, KillChainStage):
        return raw
    text = str(raw or "").strip().lower()
    if not text:
        return KillChainStage.WAF_BYPASS
    try:
        return KillChainStage(text)
    except ValueError as exc:
        valid = ", ".join(s.value for s in KillChainStage)
        raise ToolInputError(f"Invalid stage {raw!r}; expected one of: {valid}") from exc


def _parse_hypothesis(raw: Any, fallback: ExploitHypothesis | None) -> ExploitHypothesis | None:
    if raw is None:
        return fallback
    if not isinstance(raw, dict):
        raise ToolInputError("hypothesis must be an object when provided")
    vuln_type = str(raw.get("vuln_type") or (fallback.vuln_type if fallback else "SQLi")).strip()
    vector = str(raw.get("vector") or (fallback.vector if fallback else "GET")).strip()
    entry_point = str(
        raw.get("entry_point") or (fallback.entry_point if fallback else "/")
    ).strip()
    minimal_payload = str(
        raw.get("minimal_payload")
        if raw.get("minimal_payload") is not None
        else (fallback.minimal_payload if fallback else "")
    )
    expected_indicator = str(
        raw.get("expected_indicator")
        or (fallback.expected_indicator if fallback else "sink_execution_canary")
    ).strip()
    return ExploitHypothesis(
        vuln_type=vuln_type,
        vector=vector,
        entry_point=entry_point,
        minimal_payload=minimal_payload,
        expected_indicator=expected_indicator,
    )


def _observation_to_verdict(obs: ExecutionObservation) -> GateVerdict | None:
    if obs.outcome == ObservationOutcome.TRIGGERED:
        return GateVerdict.BYPASSED
    if obs.outcome == ObservationOutcome.BLOCKED:
        return GateVerdict.BLOCKED
    return None


def _observation_verification_level(obs: ExecutionObservation) -> VerificationLevel:
    if obs.replay_result is not None and obs.replay_result.sandbox_tier == SandboxTier.RULE:
        return VerificationLevel.STATIC_ANALYSIS
    return VerificationLevel.SANDBOX_CONFIRMED


def apply_observation_to_store(
    store: GraphStore,
    project_id: str,
    obs: ExecutionObservation,
) -> AttackChain | None:
    """Persist a completed sandbox observation directly onto ``GraphStore``.

    Preserves anti-downgrade invariants: never downgrades an existing
    ``SANDBOX_CONFIRMED`` gate to a weaker level, never overwrites a
    ``SANDBOX_CONFIRMED BYPASSED`` verdict, and never mutates a ``CLOSED`` chain.
    """
    verdict = _observation_to_verdict(obs)
    if verdict is None:
        return None
    chain = store.get_chain(obs.chain_id, project_id=project_id)
    if chain is None or chain.status == ChainStatus.CLOSED:
        return chain

    target_gate_id = obs.gate_id or "gate-p3-waf"
    new_level = _observation_verification_level(obs)
    evidences = list(obs.evidences) or [
        Evidence(
            source="async-probe-dispatcher",
            location=f"task:{obs.task_id}",
            summary=f"Sandbox probe outcome={obs.outcome.value}",
        )
    ]

    existing_idx = next(
        (i for i, g in enumerate(chain.gates) if g.gate_id == target_gate_id),
        None,
    )
    if existing_idx is not None:
        existing = chain.gates[existing_idx]
        if (
            existing.verification_level == VerificationLevel.SANDBOX_CONFIRMED
            and new_level != VerificationLevel.SANDBOX_CONFIRMED
        ):
            return chain
        if (
            existing.verification_level == VerificationLevel.SANDBOX_CONFIRMED
            and existing.verdict == GateVerdict.BYPASSED
            and verdict != GateVerdict.BYPASSED
        ):
            return chain
        updated_gate = ControlGate(
            gate_id=existing.gate_id,
            layer=existing.layer,
            description=existing.description,
            verdict=verdict,
            evidences=[*existing.evidences, *evidences],
            stage=existing.stage,
            priority=existing.priority,
            node_id=existing.node_id,
            verification_level=new_level,
            confidence=1.0 if new_level == VerificationLevel.SANDBOX_CONFIRMED else existing.confidence,
            applicability=existing.applicability,
            detection_coverage=existing.detection_coverage,
            requires_all=existing.requires_all,
            epistemic_state=existing.epistemic_state,
            scope=existing.scope,
            freshness_degraded=existing.freshness_degraded,
        )
        chain.gates[existing_idx] = updated_gate
    else:
        chain.gates.append(
            ControlGate(
                gate_id=target_gate_id,
                layer=ControlLayer.WAF,
                description=f"Async sandbox probe verification ({target_gate_id})",
                verdict=verdict,
                evidences=evidences,
                stage=KillChainStage.WAF_BYPASS,
                verification_level=new_level,
                confidence=1.0 if new_level == VerificationLevel.SANDBOX_CONFIRMED else 0.85,
            )
        )

    chain.refresh_status()
    store.save_chain(chain)
    return chain


def serialize_probe_job(job: ProbeJob) -> dict[str, Any]:
    """Convert a ``ProbeJob`` snapshot into a JSON-safe tool response payload."""
    payload: dict[str, Any] = {
        "job_id": job.job_id,
        "task_id": job.task_id,
        "chain_id": job.chain_id,
        "gate_id": job.gate_id,
        "status": job.status.value,
    }
    if job.cancelled_reason:
        payload["cancelled_reason"] = job.cancelled_reason
    if job.observation is not None:
        obs = job.observation
        payload["observation"] = {
            "outcome": obs.outcome.value,
            "round_index": obs.round_index,
            "error_message": obs.error_message,
            "runtime_artifacts": dict(obs.runtime_artifacts),
            "evidences": [
                {"source": e.source, "location": e.location, "summary": e.summary}
                for e in obs.evidences
            ],
        }
    return payload


class SubmitSandboxProbeTool:
    """Submit an asynchronous sandbox verification probe via ``AsyncProbeDispatcher``."""

    name = "submit_sandbox_probe"
    description = (
        "Submit an asynchronous sandbox verification probe for an AttackChain gate "
        "without blocking analysis. Returns a job_id that can be harvested via "
        "poll_sandbox_probes or cancelled via cancel_chain_probes."
    )
    input_schema: dict[str, Any] = {
        "type": "object",
        "properties": {
            "chain_id": {"type": "string", "description": "Target AttackChain ID in SecurityGraph"},
            "gate_id": {"type": "string", "description": "Target ControlGate ID to verify"},
            "stage": {
                "type": "string",
                "enum": [e.value for e in KillChainStage],
                "description": (
                    "Kill-chain stage (default: waf_bypass). Live HTTP sandboxes execute "
                    "'waf_bypass' and 'initial_access' probes (plus 'edr_evasion' when an EDR "
                    "observer is active); for 'perimeter_exposure' or multi-role HTTP checks, "
                    "use sandbox_http_request / sandbox_diff_request or target gate-p3-waf with "
                    "stage='waf_bypass'."
                ),
            },
            "hypothesis": {
                "type": "object",
                "description": "Optional ExploitHypothesis override (vuln_type, vector, entry_point, minimal_payload)",
                "properties": {
                    "vuln_type": {"type": "string"},
                    "vector": {"type": "string"},
                    "entry_point": {"type": "string"},
                    "minimal_payload": {"type": "string"},
                    "expected_indicator": {"type": "string"},
                },
            },
            "probe_overrides": {
                "type": "object",
                "description": "Optional sandbox probe overrides (method, headers, params, body)",
            },
            "rationale": {"type": "string", "description": "Brief rationale for this probe"},
        },
        "required": ["chain_id", "gate_id"],
    }

    def __init__(
        self,
        store: GraphStore,
        project_id: str,
        dispatcher: AsyncProbeDispatcher,
    ) -> None:
        self._store = store
        self._project_id = project_id
        self._dispatcher = dispatcher

    def execute(self, args: dict[str, Any]) -> dict[str, Any]:
        chain_id = str(args.get("chain_id") or "").strip()
        gate_id = str(args.get("gate_id") or "").strip()
        if not chain_id or not gate_id:
            raise ToolInputError("chain_id and gate_id are required")
        chain = self._store.get_chain(chain_id, project_id=self._project_id)
        if chain is None:
            raise ToolInputError(f"Chain '{chain_id}' not found in project '{self._project_id}'")

        stage = _parse_stage(args.get("stage"))
        hypothesis = _parse_hypothesis(args.get("hypothesis"), chain.exploit_hypothesis)
        raw_overrides = args.get("probe_overrides")
        if raw_overrides is not None and not isinstance(raw_overrides, dict):
            raise ToolInputError("probe_overrides must be an object when provided")
        task = VerificationTask(
            intent_id=f"probe-task-{uuid.uuid4().hex[:10]}",
            chain_id=chain.chain_id,
            gate_id=gate_id,
            stage=stage,
            hypothesis=hypothesis,
            rationale=str(args.get("rationale") or "").strip(),
            probe_overrides=dict(raw_overrides) if raw_overrides else {},
            project_id=self._project_id,
        )
        job = self._dispatcher.submit(chain, task)
        return {
            "job_id": job.job_id,
            "task_id": job.task_id,
            "chain_id": job.chain_id,
            "gate_id": job.gate_id,
            "status": job.status.value,
            "pending_count": self._dispatcher.pending_count(),
        }


class PollSandboxProbesTool:
    """Poll asynchronous sandbox probe jobs and record verified gate observations."""

    name = "poll_sandbox_probes"
    description = (
        "Poll submitted sandbox probe jobs and return completed observations. "
        "Verified outcomes unlock sandbox_confirmed gate verdicts and can optionally "
        "be persisted directly to SecurityGraph."
    )
    input_schema: dict[str, Any] = {
        "type": "object",
        "properties": {
            "job_ids": {
                "type": "array",
                "items": {"type": "string"},
                "description": "Optional specific job_ids to poll (defaults to all jobs)",
            },
            "chain_id": {"type": "string", "description": "Optional filter by chain_id"},
            "timeout": {
                "type": "number",
                "description": "Max seconds to wait for in-flight jobs (0..30, default 0.5)",
            },
            "only_completed": {
                "type": "boolean",
                "description": "Return only terminal (completed/cancelled/failed) jobs",
            },
            "persist_to_graph": {
                "type": "boolean",
                "description": "Persist completed observations directly to SecurityGraph (default: false)",
            },
            "include_delivered": {
                "type": "boolean",
                "description": (
                    "When polling without explicit job_ids, include terminal jobs already "
                    "returned by an earlier poll call (default: false to avoid prompt bloat)."
                ),
            },
        },
    }

    def __init__(
        self,
        store: GraphStore,
        project_id: str,
        dispatcher: AsyncProbeDispatcher,
        *,
        verified_sandbox_gates: dict[tuple[str, str], set[GateVerdict]] | None = None,
    ) -> None:
        self._store = store
        self._project_id = project_id
        self._dispatcher = dispatcher
        self._verified_sandbox_gates = verified_sandbox_gates
        self._delivered_terminal_ids: set[str] = set()

    def execute(self, args: dict[str, Any]) -> dict[str, Any]:
        raw_ids = args.get("job_ids")
        if raw_ids is not None and not isinstance(raw_ids, list):
            raise ToolInputError("job_ids must be a list of strings when provided")
        job_ids = [str(item).strip() for item in raw_ids if str(item).strip()] if raw_ids else None
        chain_id = str(args.get("chain_id") or "").strip() or None
        raw_timeout = args.get("timeout", 0.5)
        try:
            timeout = max(0.0, min(30.0, float(raw_timeout)))
        except (TypeError, ValueError) as exc:
            raise ToolInputError("timeout must be a number") from exc
        only_completed = bool(args.get("only_completed", False))
        persist_to_graph = bool(args.get("persist_to_graph", False))
        include_delivered = bool(args.get("include_delivered", False))

        jobs = self._dispatcher.poll(
            job_ids=job_ids,
            chain_id=chain_id,
            timeout=timeout,
            only_completed=only_completed,
        )
        terminal_statuses = {
            VerificationTaskStatus.COMPLETED,
            VerificationTaskStatus.CANCELLED,
            VerificationTaskStatus.FAILED,
        }
        if job_ids is None and not include_delivered:
            jobs = [
                job
                for job in jobs
                if job.status not in terminal_statuses
                or job.job_id not in self._delivered_terminal_ids
            ]
        persisted_chains: list[str] = []
        unpersisted_terminal = 0
        for job in jobs:
            if job.status in terminal_statuses:
                self._delivered_terminal_ids.add(job.job_id)
            if job.status != VerificationTaskStatus.COMPLETED or job.observation is None:
                continue
            verdict = _observation_to_verdict(job.observation)
            if verdict is not None and self._verified_sandbox_gates is not None:
                key = (job.observation.chain_id, job.observation.gate_id or job.gate_id)
                self._verified_sandbox_gates.setdefault(key, set()).add(verdict)
            if persist_to_graph and verdict is not None:
                updated = apply_observation_to_store(self._store, self._project_id, job.observation)
                if updated is not None and updated.chain_id not in persisted_chains:
                    persisted_chains.append(updated.chain_id)
            elif verdict is not None and not persist_to_graph:
                unpersisted_terminal += 1

        out: dict[str, Any] = {
            "jobs": [serialize_probe_job(job) for job in jobs],
            "pending_count": self._dispatcher.pending_count(chain_id=chain_id),
            "persisted_chains": persisted_chains,
        }
        if unpersisted_terminal > 0:
            out["unpersisted_terminal_count"] = unpersisted_terminal
            out["hint"] = (
                "Terminal probe result(s) were returned with persist_to_graph=false; "
                "call record_gate_verdict or re-poll with include_delivered=true and "
                "persist_to_graph=true to persist them."
            )
        return out


class CancelChainProbesTool:
    """Cancel pending or in-flight sandbox probes for a pruned or mitigated chain."""

    name = "cancel_chain_probes"
    description = (
        "Cooperatively cancel all pending or in-flight sandbox probe jobs for a "
        "chain once a gate has already mitigated or refuted it (P1->P2->P3 early stop)."
    )
    input_schema: dict[str, Any] = {
        "type": "object",
        "properties": {
            "chain_id": {"type": "string", "description": "AttackChain ID whose probes to cancel"},
            "reason": {
                "type": "string",
                "description": "Cancellation rationale (default: gate_mitigated)",
            },
        },
        "required": ["chain_id"],
    }

    def __init__(self, dispatcher: AsyncProbeDispatcher) -> None:
        self._dispatcher = dispatcher

    def execute(self, args: dict[str, Any]) -> dict[str, Any]:
        chain_id = str(args.get("chain_id") or "").strip()
        if not chain_id:
            raise ToolInputError("chain_id is required")
        reason = str(args.get("reason") or "gate_mitigated").strip() or "gate_mitigated"
        cancelled = self._dispatcher.cancel_chain(chain_id, reason=reason)
        return {
            "chain_id": chain_id,
            "cancelled_job_ids": cancelled,
            "cancelled_count": len(cancelled),
            "reason": reason,
        }


def build_probe_tools(
    store: GraphStore,
    project_id: str,
    dispatcher: AsyncProbeDispatcher,
    *,
    verified_sandbox_gates: dict[tuple[str, str], set[GateVerdict]] | None = None,
) -> list[AgentTool]:
    """Build the 3 stateless async sandbox probe tools backed by ``AsyncProbeDispatcher``."""
    return [
        SubmitSandboxProbeTool(store, project_id, dispatcher),
        PollSandboxProbesTool(
            store,
            project_id,
            dispatcher,
            verified_sandbox_gates=verified_sandbox_gates,
        ),
        CancelChainProbesTool(dispatcher),
    ]


__all__ = [
    "CancelChainProbesTool",
    "PollSandboxProbesTool",
    "SubmitSandboxProbeTool",
    "apply_observation_to_store",
    "build_probe_tools",
    "serialize_probe_job",
]
