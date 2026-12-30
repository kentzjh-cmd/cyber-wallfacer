"""Execution observations for the live verification sandbox.

The observation builders turn one probe execution into the deterministic
ExecutionObservation the deduction engine consumes: the runtime artifacts, the
evidence tuple and the outcome.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from wallfacer.guardrails import LiteralSecretRedactor
from wallfacer.models import (
    AttackChain,
    Evidence,
    ExecutionObservation,
    ObservationOutcome,
    RemediationOption,
    SandboxReplayResult,
    SandboxTier,
    VerificationTask,
)
from wallfacer.sandbox.live_evidence import build_evidences
from wallfacer.sandbox.live_probe import summarize_payload_tested
from wallfacer.sandbox.payload import canonical_payload_match
from wallfacer.sandbox.probe_profile import LiveProbe, LiveProbeProfile, ProbeResponse


@dataclass(frozen=True)
class LiveObservationContext:
    """Immutable snapshot of the sandbox state needed to build an observation."""

    redactor: LiteralSecretRedactor
    project_id: str
    sandbox_tier: SandboxTier
    synthesized_probes_executed: int


def build_probe_failure_observation(
    chain: AttackChain,
    task: VerificationTask,
    fail_reason: str,
    details: dict[str, Any],
    context: LiveObservationContext,
) -> ExecutionObservation:
    """Build the inconclusive observation of a probe that could not be resolved."""
    reason_code = fail_reason or "no_probe_match"
    fail_evidences = (
        Evidence(
            source="live-target-probe",
            location=f"task:{task.task_id}",
            summary=(
                "No live probe matches the hypothesis"
                if reason_code == "no_probe_match"
                else f"Live probe resolution failed ({reason_code})"
            ),
        ),
    )
    fail_replay = (
        None
        if reason_code in ("no_probe_match", "missing_probe_profile")
        else SandboxReplayResult(
            chain_id=chain.chain_id,
            gate_id=task.gate_id,
            waf_blocked=False,
            sink_triggered=False,
            http_status=None,
            matched_rule_ids=(),
            evidences=fail_evidences,
            probe_executed=False,
            sandbox_tier=context.sandbox_tier,
        )
    )
    redacted_details = context.redactor.redact_mapping(details) if details else {}
    return ExecutionObservation(
        task_id=task.task_id,
        chain_id=chain.chain_id,
        gate_id=task.gate_id,
        outcome=ObservationOutcome.INCONCLUSIVE,
        replay_result=fail_replay,
        runtime_artifacts={
            "reason": reason_code,
            "probe_synthesized": False,
            "sandbox_tier": context.sandbox_tier.value,
            **redacted_details,
        },
        error_message=(
            "No live probe matches the task hypothesis."
            if reason_code == "no_probe_match"
            else f"Live probe resolution failed: {reason_code}"
        ),
        evidences=fail_evidences,
        round_index=task.round_index,
        project_id=context.project_id,
    )


def build_transport_error_observation(
    chain: AttackChain,
    task: VerificationTask,
    profile: LiveProbeProfile,
    effective: LiveProbe,
    synthesized: bool,
    result: dict[str, Any],
    context: LiveObservationContext,
) -> ExecutionObservation:
    """Build the environment-error observation of a failed probe transport."""
    waf_response: ProbeResponse = result["waf_response"]
    direct_response: ProbeResponse = result["direct_response"]
    return ExecutionObservation(
        task_id=task.task_id,
        chain_id=chain.chain_id,
        gate_id=task.gate_id,
        outcome=ObservationOutcome.ENV_ERROR,
        runtime_artifacts={
            "transport_ok": False,
            "waf_error": context.redactor.redact_text(waf_response.error),
            "direct_error": context.redactor.redact_text(direct_response.error),
            "waf_status": waf_response.status,
            "direct_status": direct_response.status,
            "entry_point": effective.entry_point,
            "vuln_type": effective.vuln_type,
            "profile_id": profile.profile_id,
            "probe_synthesized": synthesized,
            "probe_id": effective.probe_id,
            "method": effective.method,
            "synthesized_probes_executed": context.synthesized_probes_executed,
            "sandbox_tier": context.sandbox_tier.value,
        },
        error_message=context.redactor.redact_text(str(result["transport_error"])),
        evidences=build_evidences(result, context.redactor),
        round_index=task.round_index,
        project_id=context.project_id,
    )


def build_task_observation(
    chain: AttackChain,
    task: VerificationTask,
    profile: LiveProbeProfile,
    effective: LiveProbe,
    synthesized: bool,
    details: dict[str, Any],
    overrides: dict[str, Any],
    result: dict[str, Any],
    context: LiveObservationContext,
    *,
    is_closure: bool,
    remediation: RemediationOption | None,
    has_positive_baseline: bool = True,
) -> ExecutionObservation:
    """Build the observation of one executed verification task."""
    waf_response: ProbeResponse = result["waf_response"]
    matched: tuple[str, ...] = tuple(result.get("matched_rule_ids") or ())
    evidences = list(build_evidences(result, context.redactor))
    if synthesized:
        evidences.append(
            Evidence(
                source="live-target-probe:synthesized",
                location=f"{effective.probe_id}@{effective.entry_point}",
                summary=(
                    f"Synthesized {effective.method} probe '{effective.probe_id}' "
                    f"({effective.vuln_type}) via carrier={details.get('carrier', 'query')} "
                    f"param={details.get('param', 'payload')}"
                ),
            )
        )
    effective_gate_id = task.gate_id or (
        f"closure:{remediation.action_type}"
        if is_closure and remediation is not None
        else "gate-p3-waf"
    )
    unverified_sink = not result["waf_blocked"] and not result.get("sink_evaluated")
    if unverified_sink:
        evidences.append(
            Evidence(
                source="live-target-probe:sink",
                location=f"{effective.probe_id}@{effective.entry_point}",
                summary=(
                    "WAF did not block and sink predicate was not evaluated "
                    f"({result['sink_reason']}); probe verdict is inconclusive"
                ),
            )
        )
    missing_baseline = bool(
        is_closure and not unverified_sink and not result["waf_blocked"]
        and not result["sink_triggered"] and not has_positive_baseline
    )
    closure_verified = (
        False
        if (unverified_sink or missing_baseline)
        else bool(result["waf_blocked"] or not result["sink_triggered"])
    )
    if is_closure and remediation is not None:
        note = ""
        if unverified_sink:
            note = "; sink predicate not evaluated, closure unverified"
        elif missing_baseline:
            note = (
                f"; missing positive-control baseline: probe '{effective.probe_id}' "
                "never reproduced sink_triggered=True before remediation; refusing to certify closure"
            )
        evidences.append(
            Evidence(
                source="live-target-probe:closure",
                location=f"remediation:{remediation.action_type}",
                summary=(
                    f"Replayed '{remediation.title}' probe after remediation: "
                    f"waf_blocked={bool(result['waf_blocked'])}, "
                    f"sink_triggered={bool(result['sink_triggered'])}, "
                    f"closure_verified={closure_verified}{note}"
                ),
            )
        )
    replay = SandboxReplayResult(
        chain_id=chain.chain_id,
        gate_id=effective_gate_id,
        waf_blocked=bool(result["waf_blocked"]),
        sink_triggered=bool(result["sink_triggered"]),
        http_status=waf_response.status,
        matched_rule_ids=matched,
        evidences=tuple(evidences),
        probe_executed=not unverified_sink,
        sandbox_tier=context.sandbox_tier,
    )
    payload_summary = summarize_payload_tested(effective, details, context.redactor)
    canonical_payload = (
        chain.exploit_hypothesis.minimal_payload
        if chain.exploit_hypothesis is not None
        else None
    )
    encoding = str(overrides.get("encoding") or "").strip()
    agent_mutated_override = any(
        k in overrides and overrides[k] is not None
        for k in ("payload", "params", "body", "json")
    )
    task_hyp_payload = (
        task.hypothesis.minimal_payload if task.hypothesis is not None else None
    )
    if (
        (bool(result["waf_blocked"]) and bool(result["sink_triggered"]))
        or (
            not synthesized
            and not agent_mutated_override
            and (task_hyp_payload is None or task_hyp_payload == canonical_payload)
        )
    ):
        canonical_match = True
    else:
        if "payload" in overrides and overrides["payload"] is not None:
            tested_raw = str(overrides["payload"])
        elif task_hyp_payload is not None:
            tested_raw = task_hyp_payload
        elif details.get("injected_payload"):
            tested_raw = str(details["injected_payload"])
        else:
            tested_raw = str(payload_summary)
        canonical_match = canonical_payload_match(tested_raw, canonical_payload, encoding)

    artifacts: dict[str, Any] = {
        "http_status": waf_response.status,
        "waf_blocked": result["waf_blocked"],
        "sink_triggered": result["sink_triggered"],
        "sink_evaluated": bool(result.get("sink_evaluated")),
        "block_reason": result["block_reason"],
        "sink_reason": result["sink_reason"],
        "entry_point": effective.entry_point,
        "vuln_type": effective.vuln_type,
        "payload_tested": payload_summary,
        "canonical_payload_match": canonical_match,
        "event_id": result["event_id"],
        "profile_id": profile.profile_id,
        "probe_synthesized": synthesized,
        "probe_id": effective.probe_id,
        "method": effective.method,
        "synthesized_probes_executed": context.synthesized_probes_executed,
        "sandbox_tier": context.sandbox_tier.value,
    }
    if is_closure and remediation is not None:
        artifacts.update(
            {
                "remediation_action_type": remediation.action_type,
                "remediation_title": remediation.title,
                "closure_verified": closure_verified,
            }
        )
    if unverified_sink or missing_baseline:
        artifacts["reason"] = (
            "unconfigured_or_invalid_sink_predicate"
            if unverified_sink
            else "missing_positive_control_baseline"
        )
        err_msg = (
            f"WAF did not block and sink predicate was not evaluated: {result['sink_reason']}"
            if unverified_sink
            else f"Probe '{effective.probe_id}' has no positive-control baseline (sink_triggered=True); refusing to certify closure."
        )
        return ExecutionObservation(
            task_id=task.task_id,
            chain_id=chain.chain_id,
            gate_id=effective_gate_id,
            outcome=ObservationOutcome.INCONCLUSIVE,
            replay_result=replay,
            runtime_artifacts=artifacts,
            error_message=err_msg,
            evidences=tuple(evidences),
            round_index=task.round_index,
            project_id=context.project_id,
        )

    outcome = (
        ObservationOutcome.BLOCKED
        if (result["waf_blocked"] or not result["sink_triggered"])
        else ObservationOutcome.TRIGGERED
    )
    return ExecutionObservation(
        task_id=task.task_id,
        chain_id=chain.chain_id,
        gate_id=effective_gate_id,
        outcome=outcome,
        replay_result=replay,
        runtime_artifacts=artifacts,
        evidences=tuple(evidences),
        round_index=task.round_index,
        project_id=context.project_id,
    )


def build_inconclusive_observation(
    chain: AttackChain,
    task: VerificationTask,
    *,
    runtime_artifacts: dict[str, Any],
    error_message: str,
    evidence_summary: str,
    evidence_location: str | None = None,
    replay_result: SandboxReplayResult | None = None,
    context: LiveObservationContext,
) -> ExecutionObservation:
    """Build the inconclusive observation of a task that could not be replayed."""
    return ExecutionObservation(
        task_id=task.task_id,
        chain_id=chain.chain_id,
        gate_id=task.gate_id,
        outcome=ObservationOutcome.INCONCLUSIVE,
        replay_result=replay_result,
        runtime_artifacts={
            **runtime_artifacts,
            "sandbox_tier": context.sandbox_tier.value,
        },
        error_message=error_message,
        evidences=(
            Evidence(
                source="live-target-probe",
                location=evidence_location or f"task:{task.task_id}",
                summary=evidence_summary,
            ),
        ),
        round_index=task.round_index,
        project_id=context.project_id,
    )


__all__ = [
    "LiveObservationContext",
    "build_inconclusive_observation",
    "build_probe_failure_observation",
    "build_task_observation",
    "build_transport_error_observation",
]
