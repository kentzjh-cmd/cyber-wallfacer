"""L1 in-process TwinSandbox implementing VerificationSandbox (S1-4, S1-7)."""

from __future__ import annotations

import threading
import weakref
from datetime import datetime, timedelta, timezone
from typing import Any

from wallfacer.agentcore import Redactor, RegexRedactor, enforce_verdict_evidence
from wallfacer.graph import GraphStore, SecurityGraph
from wallfacer.models import (
    AttackChain,
    ControlGate,
    ControlLayer,
    Evidence,
    ExecutionObservation,
    GateVerdict,
    KillChainStage,
    ObservationOutcome,
    ProofOfClosureResult,
    RemediationOption,
    SandboxReplayResult,
    SandboxTier,
    VerificationLevel,
    VerificationTask,
)
from wallfacer.sandbox.edr_plane import EdrAlertObservation, EdrObserver
from wallfacer.sandbox.live import (
    DEFAULT_BLOCKED_STATUS,
    DEFAULT_EVENT_PATTERN,
    LiveHttpSandbox,
    LiveProbe,
    LiveProbeProfile,
)
from wallfacer.sandbox.twin.contract import (
    TwinContract,
    contract_from_probe_profile,
)
from wallfacer.sandbox.twin.server import TwinHttpServer
from wallfacer.sandbox.twin.waf_shim import (
    CompiledWafRule,
    WafRuleShim,
    build_waf_shim,
    compile_rule_strings,
)


def _rewrite_evidence_for_twin(evidences: tuple[Evidence, ...] | list[Evidence]) -> tuple[Evidence, ...]:
    """Ensure every evidence record emitted by TwinSandbox carries a ``twin-*`` source."""
    out: list[Evidence] = []
    for ev in evidences:
        src = ev.source
        if src.startswith("twin-"):
            twin_src = src
        elif "waf" in src:
            twin_src = "twin-waf-shim"
        elif "edr" in src:
            twin_src = "twin-edr-observer"
        else:
            twin_src = "twin-target-probe"
        out.append(
            Evidence(
                source=twin_src,
                location=ev.location,
                summary=ev.summary,
                raw_ref=ev.raw_ref,
            )
        )
    return tuple(out)


class TwinSandbox:
    """Zero-Docker L1 contract-driven loopback sandbox implementing ``VerificationSandbox``.

    Reuses ``LiveProbeProfile`` as the single probe contract (S1-7), runs an
    ephemeral in-process ``TwinHttpServer`` on ``127.0.0.1`` backed by
    ``WafRuleShim``, tags all evidence as ``twin-*`` with
    ``SandboxTier.TWIN``, and NEVER emits ``VerificationLevel.SANDBOX_CONFIRMED``.
    """

    SANDBOX_TIER: SandboxTier = SandboxTier.TWIN
    SANDBOX_BACKEND: str = "twin"

    def __init__(
        self,
        store: GraphStore | None = None,
        *,
        project_id: str = "default",
        contract: TwinContract | None = None,
        profile: LiveProbeProfile | None = None,
        waf_shim: WafRuleShim | None = None,
        edr_observer: EdrObserver | None = None,
        allow_synthesis: bool = True,
        max_synthesized_probes: int | None = None,
        auth_headers: dict[str, str] | None = None,
        redactor: Redactor | None = None,
        secret_values: tuple[str, ...] = (),
    ) -> None:
        if contract is None and profile is None:
            raise ValueError("TwinSandbox requires at least one of 'contract' or 'profile'.")
        self._store: GraphStore = store if store is not None else SecurityGraph()
        self._project_id = project_id
        self._redactor: Redactor = redactor if redactor is not None else RegexRedactor()
        self._lock = threading.RLock()
        self._edr_observer = edr_observer
        self._auth_headers = dict(auth_headers or {})

        if contract is None:
            if profile is None:
                raise ValueError("TwinSandbox requires at least one of 'contract' or 'profile'.")
            contract = contract_from_probe_profile(profile)
        self._contract = contract

        block_marker = "twin-waf-blocked"
        block_status = 403
        if profile is not None and profile.probes:
            first_probe = profile.probes[0]
            if first_probe.block_markers:
                block_marker = first_probe.block_markers[0]
            if first_probe.blocked_status:
                block_status = first_probe.blocked_status[0]

        self._waf_shim = (
            waf_shim
            if waf_shim is not None
            else build_waf_shim(
                store,
                project_id,
                contract_rules=contract.waf_rules,
                contract_mode=contract.waf_mode,
                block_status=block_status,
                block_marker=block_marker,
            )
        )
        self._server = TwinHttpServer(contract=contract, waf_shim=self._waf_shim).start()
        self._finalizer = weakref.finalize(self, self._server.stop)
        try:
            bound_profile = self._bind_profile(profile, contract, block_marker, block_status)
            self._delegate = LiveHttpSandbox(
                self._store,
                project_id=project_id,
                profile=bound_profile,
                allow_synthesis=allow_synthesis,
                max_synthesized_probes=max_synthesized_probes,
                edr_observer=edr_observer,
                auth_headers=self._auth_headers,
                secret_values=secret_values,
            )
        except Exception:
            self._server.stop()
            raise

    def _bind_profile(
        self,
        profile: LiveProbeProfile | None,
        contract: TwinContract,
        block_marker: str,
        block_status: int,
    ) -> LiveProbeProfile:
        if profile is not None:
            return LiveProbeProfile(
                profile_id=f"twin:{profile.profile_id}",
                waf_base_url=self._server.waf_base_url,
                direct_base_url=self._server.direct_base_url,
                waf_host_header=profile.waf_host_header or contract.waf_host_header,
                timeout=min(int(profile.timeout), 10),
                probes=profile.probes,
                default_blocked_status=profile.default_blocked_status,
                default_block_markers=profile.default_block_markers or (block_marker,),
                default_event_id_pattern=profile.default_event_id_pattern,
            )
        return LiveProbeProfile(
            profile_id=f"twin:{contract.contract_id}",
            waf_base_url=self._server.waf_base_url,
            direct_base_url=self._server.direct_base_url,
            waf_host_header=contract.waf_host_header,
            timeout=5,
            probes=(),
            default_blocked_status=(block_status, *DEFAULT_BLOCKED_STATUS),
            default_block_markers=(block_marker, "twin-waf-blocked"),
            default_event_id_pattern=DEFAULT_EVENT_PATTERN,
        )

    @property
    def contract(self) -> TwinContract:
        return self._contract

    @property
    def waf_shim(self) -> WafRuleShim:
        return self._waf_shim

    @property
    def server(self) -> TwinHttpServer:
        return self._server

    @property
    def supported_stages(self) -> frozenset[KillChainStage]:
        stages = set(self._contract.supported_stages)
        if self._edr_observer is not None:
            stages.add(KillChainStage.EDR_EVASION)
        return frozenset(stages)

    def close(self) -> None:
        """Stop the ephemeral in-process loopback server."""
        self._finalizer()

    def __enter__(self) -> TwinSandbox:
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()

    def _tag_replay(self, replay: SandboxReplayResult) -> SandboxReplayResult:
        return SandboxReplayResult(
            chain_id=replay.chain_id,
            gate_id=replay.gate_id,
            waf_blocked=replay.waf_blocked,
            sink_triggered=replay.sink_triggered,
            http_status=replay.http_status,
            matched_rule_ids=replay.matched_rule_ids,
            evidences=_rewrite_evidence_for_twin(replay.evidences),
            probe_executed=replay.probe_executed,
            sandbox_tier=SandboxTier.TWIN,
        )

    def replay_chain(self, chain: AttackChain) -> SandboxReplayResult:
        """Execute dual-path (WAF shim + direct target) replay against the L1 twin."""
        with self._lock:
            replay = self._delegate.replay_chain(chain)
            return self._tag_replay(replay)

    def replay_task(
        self,
        chain: AttackChain,
        task: VerificationTask,
        cancel_event: Any = None,
    ) -> ExecutionObservation:
        """Execute one verification task against the L1 twin server."""
        if task.stage not in self.supported_stages:
            return ExecutionObservation(
                task_id=task.task_id,
                chain_id=chain.chain_id,
                gate_id=task.gate_id,
                outcome=ObservationOutcome.INCONCLUSIVE,
                evidences=(
                    Evidence(
                        source="twin-target-probe",
                        location=f"twin:{self._contract.contract_id}:{task.stage.value}",
                        summary=(
                            f"Stage {task.stage.value} is not declared in twin contract "
                            f"'{self._contract.contract_id}'."
                        ),
                    ),
                ),
                runtime_artifacts={
                    "sandbox_tier": SandboxTier.TWIN.value,
                    "sandbox_backend": self.SANDBOX_BACKEND,
                    "unsupported_stage": task.stage.value,
                    "probe_executed": False,
                },
                round_index=task.round_index,
                project_id=self._project_id,
            )
        with self._lock:
            obs = self._delegate.replay_task(chain, task, cancel_event=cancel_event)
        artifacts = dict(obs.runtime_artifacts)
        artifacts["sandbox_tier"] = SandboxTier.TWIN.value
        artifacts["sandbox_backend"] = self.SANDBOX_BACKEND
        artifacts["contract_id"] = self._contract.contract_id
        return ExecutionObservation(
            task_id=obs.task_id,
            chain_id=obs.chain_id,
            gate_id=obs.gate_id,
            outcome=obs.outcome,
            replay_result=self._tag_replay(obs.replay_result) if obs.replay_result is not None else None,
            runtime_artifacts=artifacts,
            error_message=obs.error_message,
            evidences=_rewrite_evidence_for_twin(obs.evidences),
            round_index=obs.round_index,
            project_id=obs.project_id,
        )

    def observe_edr(
        self,
        chain: AttackChain,
        window_start: datetime,
        window_end: datetime,
        *,
        sink_triggered: bool = True,
    ) -> tuple[Evidence | None, EdrAlertObservation | None]:
        """Query the attached ``EdrObserver`` and rewrite evidence sources as ``twin-*``."""
        ev, obs = self._delegate.observe_edr(
            chain,
            window_start,
            window_end,
            sink_triggered=sink_triggered,
        )
        if ev is not None:
            ev = _rewrite_evidence_for_twin((ev,))[0]
        return ev, obs

    def verify_gate(self, chain: AttackChain, gate: ControlGate) -> ControlGate:
        """Verify ``gate`` against the L1 twin without ever emitting ``SANDBOX_CONFIRMED``."""
        if gate.stage not in self.supported_stages:
            gate.verdict = GateVerdict.UNKNOWN
            gate.evidences.append(
                Evidence(
                    source="twin-target-probe",
                    location=f"twin:{self._contract.contract_id}:{gate.stage.value}",
                    summary=(
                        f"TwinSandbox does not declare stage '{gate.stage.value}'; "
                        "leaving gate verdict UNKNOWN."
                    ),
                )
            )
            return gate

        with self._lock:
            if gate.stage == KillChainStage.EDR_EVASION and self._edr_observer is not None:
                t_start = datetime.now(timezone.utc) - timedelta(seconds=2)
                replay = self.replay_chain(chain)
                t_end = datetime.now(timezone.utc) + timedelta(seconds=2)
                sink_triggered = bool(replay.probe_executed and replay.sink_triggered)
                ev, obs = self.observe_edr(chain, t_start, t_end, sink_triggered=sink_triggered)
                gate.evidences.extend(replay.evidences)
                if ev is not None:
                    gate.evidences.append(ev)
                if obs is None or obs.query_error:
                    gate.verdict = GateVerdict.UNKNOWN
                elif obs.alerts_found > 0 and obs.enforced:
                    gate.verdict = GateVerdict.BLOCKED
                elif sink_triggered and obs.alerts_found == 0:
                    gate.verdict = GateVerdict.BYPASSED
                elif obs.alerts_found > 0:
                    gate.verdict = GateVerdict.PARTIAL
                else:
                    gate.verdict = GateVerdict.UNKNOWN
                gate.verification_level = VerificationLevel.STATIC_ANALYSIS
                if gate.verdict != GateVerdict.UNKNOWN:
                    enforce_verdict_evidence(gate)
                chain.refresh_status()
                return gate

            replay = self.replay_chain(chain)
            if not replay.probe_executed:
                gate.verdict = GateVerdict.UNKNOWN
            elif replay.waf_blocked:
                gate.verdict = GateVerdict.BLOCKED
            elif replay.sink_triggered:
                gate.verdict = GateVerdict.BYPASSED
            else:
                gate.verdict = GateVerdict.BLOCKED

            # S1-3 guardrail: TwinSandbox MUST NOT emit SANDBOX_CONFIRMED.
            gate.verification_level = VerificationLevel.STATIC_ANALYSIS
            gate.evidences.extend(replay.evidences)
            if gate.verdict != GateVerdict.UNKNOWN:
                enforce_verdict_evidence(gate)
            chain.refresh_status()
            return gate

    def _compile_remediation_overlay(self, remediation: RemediationOption) -> list[CompiledWafRule]:
        rules: list[CompiledWafRule] = []
        if remediation.patch_preview and remediation.patch_preview.strip():
            rules.extend(compile_rule_strings(remediation.patch_preview.splitlines()))
        elif remediation.layer == ControlLayer.WAF:
            rules.append(
                CompiledWafRule(
                    rule_id=f"twin-patch-{remediation.action_type}",
                    pattern=r"('|\"|\bor\b|\bunion\b|\bselect\b|\.\./|<script|;\s*id\b)",
                    action="deny",
                    raw=remediation.title,
                )
            )
        return rules

    def verify_closure(
        self,
        chain: AttackChain,
        remediation: RemediationOption,
    ) -> ProofOfClosureResult:
        """Apply ``remediation`` to the in-process twin (WAF overlay or route patch) and replay."""
        with self._lock:
            before = self.replay_chain(chain)
            applied_waf_overlay = False
            patched_route: str | None = None
            try:
                if remediation.layer == ControlLayer.WAF:
                    overlay_rules = self._compile_remediation_overlay(remediation)
                    self._waf_shim.add_overlay_rules(overlay_rules)
                    applied_waf_overlay = True
                elif remediation.layer == ControlLayer.CODE:
                    entry = (
                        chain.exploit_hypothesis.entry_point
                        if chain.exploit_hypothesis is not None
                        else ""
                    )
                    if entry:
                        self._server.mark_route_patched(entry)
                        patched_route = entry
                after = self.replay_chain(chain)
                control_passed, raw_control_evidences = self._delegate.verify_benign_control(chain)
                control_evidences = _rewrite_evidence_for_twin(raw_control_evidences)
            finally:
                if applied_waf_overlay:
                    self._waf_shim.clear_overlays()
                if patched_route is not None:
                    self._server.clear_patched_routes()

        attack_broken = bool(after.probe_executed and (after.waf_blocked or not after.sink_triggered))
        # N2-1: advisory (non-HTTP) remediations are never closable under the
        # HTTP-only benign-control verification contract.
        closed = bool(attack_broken and control_passed is not False and not remediation.advisory)
        control_state = (
            "passed"
            if control_passed is True
            else ("failed" if control_passed is False else "skipped")
        )
        evidences = (
            *before.evidences,
            *after.evidences,
            *control_evidences,
            Evidence(
                source="twin-closure-verifier",
                location=f"twin:{self._contract.contract_id}:{remediation.action_type}",
                summary=(
                    f"L1 twin closure replay ({remediation.layer.value}): "
                    f"before(waf_blocked={before.waf_blocked}, sink_triggered={before.sink_triggered}) -> "
                    f"after(waf_blocked={after.waf_blocked}, sink_triggered={after.sink_triggered}), "
                    f"control_check={control_state}."
                ),
            ),
        )
        return ProofOfClosureResult(
            chain_id=chain.chain_id,
            remediation=remediation,
            closed=closed,
            replay_result=after,
            evidences=evidences,
            control_passed=control_passed,
        )

    def replay_probe(self, probe: LiveProbe) -> SandboxReplayResult:
        """Replay an explicit ``LiveProbe`` directly against the in-process twin."""
        with self._lock:
            result = self._delegate._execute(probe)
        waf_response = result["waf_response"]
        matched: tuple[str, ...] = tuple(result.get("matched_rule_ids") or ())
        evidences = _rewrite_evidence_for_twin(self._delegate._evidences(result))
        probe_executed = bool(result["transport_ok"]) and not bool(
            not result["waf_blocked"] and not result.get("sink_evaluated")
        )
        return SandboxReplayResult(
            chain_id=f"probe:{probe.probe_id}",
            gate_id="gate-p3-waf",
            waf_blocked=bool(result["waf_blocked"]),
            sink_triggered=bool(result["sink_triggered"]),
            http_status=waf_response.status if result["transport_ok"] else None,
            matched_rule_ids=matched,
            evidences=evidences,
            probe_executed=probe_executed,
            sandbox_tier=SandboxTier.TWIN,
        )
