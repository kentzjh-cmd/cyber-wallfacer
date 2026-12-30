"""Collaboration telemetry, report models, and observation-to-gate projections."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import Any

from wallfacer.agentcore import AgentRunResult, TerminationReason
from wallfacer.models import (
    AttackChain,
    ControlGate,
    ControlLayer,
    DetectionCoverage,
    ExecutionObservation,
    ExploitHypothesis,
    GateApplicability,
    GateVerdict,
    KillChainStage,
    ObservationOutcome,
    ProofOfClosureResult,
    SandboxTier,
    VerificationLevel,
    VerificationTask,
)

_UNEXECUTED_PROBE_REASONS = frozenset(
    {
        "no_probe_match",
        "missing_probe_profile",
        "unsupported_stage_for_live_sandbox",
        "missing_remediation_override",
    }
)
_WASTED_HTTP_STATUSES = frozenset({401, 404, 405})


@dataclass(frozen=True, slots=True)
class CollaborationTelemetry:
    """Aggregated token, latency, probe, and WAF telemetry for a collaboration run."""

    elapsed_ms: float = 0.0
    prompt_tokens: int = 0
    cached_tokens: int = 0
    completion_tokens: int = 0
    tool_output_bytes: int = 0
    total_tokens: int = 0
    probes_sent: int = 0
    waf_triggered: int = 0
    wasted_probes: int = 0
    unexecuted_probes: int = 0
    preflight_rejections: int = 0
    sandbox_backend: str = ""


def compute_collaboration_telemetry(
    elapsed_ms: float,
    agent_runs: dict[str, AgentRunResult],
    observations: Sequence[ExecutionObservation],
    preflight_rejections: int = 0,
    sandbox_backend: str = "",
) -> CollaborationTelemetry:
    prompt_tokens = sum(r.prompt_tokens for r in agent_runs.values())
    cached_tokens = sum(int(getattr(r, "cached_tokens", 0) or 0) for r in agent_runs.values())
    completion_tokens = sum(r.completion_tokens for r in agent_runs.values())
    tool_output_bytes = sum(int(getattr(r, "tool_output_bytes", 0) or 0) for r in agent_runs.values())
    total_tokens = sum(r.tokens_used for r in agent_runs.values())
    probes_sent = 0
    waf_triggered = 0
    wasted_probes = 0
    unexecuted_probes = 0
    for obs in observations:
        artifacts = obs.runtime_artifacts or {}
        if bool(artifacts.get("cancelled")):
            continue
        reason = str(artifacts.get("reason") or "")
        if obs.replay_result is not None:
            executed = bool(obs.replay_result.probe_executed)
        else:
            executed = reason not in _UNEXECUTED_PROBE_REASONS
        if not executed:
            unexecuted_probes += 1
            continue

        probes_sent += 1
        waf_blocked = (
            bool(obs.replay_result.waf_blocked)
            if obs.replay_result is not None
            else bool(artifacts.get("waf_blocked"))
        )
        if waf_blocked:
            waf_triggered += 1
        http_status = (
            obs.replay_result.http_status
            if obs.replay_result is not None and obs.replay_result.http_status is not None
            else artifacts.get("http_status")
        )
        is_wasted_status = isinstance(http_status, int) and http_status in _WASTED_HTTP_STATUSES
        if (
            obs.outcome in (ObservationOutcome.INCONCLUSIVE, ObservationOutcome.ENV_ERROR)
            or is_wasted_status
        ):
            wasted_probes += 1
    return CollaborationTelemetry(
        elapsed_ms=round(max(0.0, elapsed_ms), 2),
        prompt_tokens=prompt_tokens,
        cached_tokens=cached_tokens,
        completion_tokens=completion_tokens,
        tool_output_bytes=tool_output_bytes,
        total_tokens=total_tokens,
        probes_sent=probes_sent,
        waf_triggered=waf_triggered,
        wasted_probes=wasted_probes,
        unexecuted_probes=unexecuted_probes,
        preflight_rejections=max(0, int(preflight_rejections)),
        sandbox_backend=sandbox_backend,
    )


@dataclass(frozen=True, slots=True)
class CollaborationReport:
    """Complete audit bundle returned by AsyncCollaborationCoordinator."""

    chains: tuple[AttackChain, ...]
    tasks: tuple[VerificationTask, ...] = ()
    observations: tuple[ExecutionObservation, ...] = ()
    cancelled_task_ids: tuple[str, ...] = ()
    closure_proofs: tuple[ProofOfClosureResult, ...] = ()
    agent_runs: dict[str, AgentRunResult] = field(default_factory=dict)
    rounds_by_gate: dict[str, int] = field(default_factory=dict)
    budget_exhausted_reason: str | None = None
    errors: tuple[str, ...] = ()
    telemetry: CollaborationTelemetry = field(default_factory=CollaborationTelemetry)
    preflight_rejections: tuple[dict[str, Any], ...] = ()
    completion_reason: str = ""

    @property
    def termination_reason(self) -> TerminationReason:
        """Return programmatic termination reason derived from budget, errors, and agent runs."""
        if self.budget_exhausted_reason:
            lowered = self.budget_exhausted_reason.lower()
            if "wall" in lowered or "clock" in lowered or "timeout" in lowered:
                return TerminationReason.TRUNCATED_WALL_CLOCK
            return TerminationReason.TRUNCATED_BUDGET
        if self.errors:
            return TerminationReason.ERROR
        for run in self.agent_runs.values():
            if run.termination_reason != TerminationReason.COMPLETED:
                return run.termination_reason
        return TerminationReason.COMPLETED


def _resolve_triggered_hypothesis(
    obs: ExecutionObservation,
    task: VerificationTask,
    existing_chain: AttackChain,
) -> ExploitHypothesis | None:
    if task.probe_overrides and any(
        k in task.probe_overrides for k in ("payload", "encoding", "entry_point", "vuln_type")
    ):
        base = task.hypothesis or existing_chain.exploit_hypothesis
        payload_tested = str(
            obs.runtime_artifacts.get("payload_tested")
            or (base.minimal_payload if base else "")
        )
        entry_point = str(
            obs.runtime_artifacts.get("entry_point")
            or (base.entry_point if base else "/")
        )
        vuln_type = str(
            obs.runtime_artifacts.get("vuln_type")
            or (base.vuln_type if base else "SQLi")
        )
        return ExploitHypothesis(
            vuln_type=vuln_type,
            vector=base.vector if base else f"HTTP probe to {entry_point}",
            entry_point=entry_point,
            minimal_payload=payload_tested,
            expected_indicator=(base.expected_indicator if base else "sink_execution_canary"),
        )
    if task.hypothesis is not None:
        return task.hypothesis
    return existing_chain.exploit_hypothesis


def verification_level_for_observation(obs: ExecutionObservation) -> VerificationLevel:
    """Return ``SANDBOX_CONFIRMED`` only for empirical container/live sandbox tiers (S5-3)."""
    raw_tier = str(obs.runtime_artifacts.get("sandbox_tier") or "").strip().lower()
    if not raw_tier:
        return VerificationLevel.STATIC_ANALYSIS
    try:
        tier = SandboxTier(raw_tier)
    except ValueError:
        return VerificationLevel.STATIC_ANALYSIS
    return (
        VerificationLevel.SANDBOX_CONFIRMED
        if tier.confirms_empirically
        else VerificationLevel.STATIC_ANALYSIS
    )


def build_gate_from_observation(
    chain: AttackChain,
    obs: ExecutionObservation,
    *,
    default_stage: KillChainStage,
    verdict: GateVerdict,
    description: str,
    verification_level: VerificationLevel,
) -> ControlGate:
    """Build an updated ControlGate preserving metadata and deduplicated evidence."""
    existing_gate = next((g for g in chain.gates if g.gate_id == obs.gate_id), None)
    stage = existing_gate.stage if existing_gate else default_stage
    layer = existing_gate.layer if existing_gate else ControlLayer.WAF
    priority = existing_gate.priority if existing_gate else stage.default_priority
    node_id = existing_gate.node_id if existing_gate else None
    evidences = list(existing_gate.evidences) if existing_gate else []
    seen = {(e.source, e.location, e.summary) for e in evidences}
    for ev in obs.evidences:
        key = (ev.source, ev.location, ev.summary)
        if key not in seen:
            evidences.append(ev)
            seen.add(key)
    resolved_level = (
        verification_level
        if existing_gate is None or verdict != GateVerdict.UNKNOWN
        else existing_gate.verification_level
    )
    return ControlGate(
        gate_id=obs.gate_id,
        layer=layer,
        stage=stage,
        priority=priority,
        node_id=node_id,
        description=description,
        verdict=verdict,
        verification_level=resolved_level,
        evidences=evidences,
        applicability=(
            existing_gate.applicability
            if existing_gate is not None
            else GateApplicability.APPLICABLE
        ),
        detection_coverage=(
            existing_gate.detection_coverage
            if existing_gate is not None
            else DetectionCoverage.UNKNOWN
        ),
        requires_all=existing_gate.requires_all if existing_gate is not None else (),
    )


__all__ = [
    "CollaborationReport",
    "CollaborationTelemetry",
    "_UNEXECUTED_PROBE_REASONS",
    "_WASTED_HTTP_STATUSES",
    "build_gate_from_observation",
    "compute_collaboration_telemetry",
    "_resolve_triggered_hypothesis",
    "verification_level_for_observation",
]
