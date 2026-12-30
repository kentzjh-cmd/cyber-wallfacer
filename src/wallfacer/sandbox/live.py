"""Live HTTP verification sandbox driving a real target behind a real WAF.

``LocalRuleSandbox`` replays a *simulated* WAF and target pair. This module
implements the same :class:`~wallfacer.sandbox.VerificationSandbox` contract
against the local lab: a KVM target host running the real application, fronted
by a real WAF (SafeLine CE).

Every probe is executed twice:

``waf``
    the request goes through the WAF entry point, so the verdict reflects the
    deployed control;
``direct``
    the same request goes straight to the target, which proves whether the
    vulnerable sink actually fires.

The difference between both answers is the evidence the deduction engine
needs: a blocked request plus a firing sink means the control works, a
pass-through request plus a firing sink means the chain is really open.

The sandbox never mutates the target: remediation is applied out of band by the
operator and ``verify_closure`` only re-runs the probe to observe the effect.
"""

from __future__ import annotations

import threading
from collections.abc import Callable, Sequence
from datetime import datetime, timedelta, timezone
from typing import TYPE_CHECKING, Any, Protocol

from wallfacer.graph import GraphStore
from wallfacer.guardrails import enforce_verdict_evidence
from wallfacer.models import (
    AttackChain,
    ControlGate,
    Evidence,
    ExecutionObservation,
    ExploitHypothesis,
    GateVerdict,
    KillChainStage,
    ObservationOutcome,
    ProofOfClosureResult,
    RemediationOption,
    SandboxReplayResult,
    SandboxTier,
    VerificationContext,
    VerificationLevel,
    VerificationTask,
    VerificationTaskKind,
)
from wallfacer.sandbox.edr_observer import (
    apply_edr_observation_to_gate,
    observe_edr_window,
    resolve_edr_target,
    resolve_workload_edr_agent,
)
from wallfacer.sandbox.live_evidence import (
    attach_receipt_refs,
    build_evidences,
    record_receipts,
)
from wallfacer.sandbox.live_execution import execute_probe
from wallfacer.sandbox.live_observation import (
    LiveObservationContext,
    build_inconclusive_observation,
    build_probe_failure_observation,
    build_task_observation,
    build_transport_error_observation,
)
from wallfacer.sandbox.live_probe import resolve_static_probe_overrides
from wallfacer.sandbox.live_transport import TransportContext
from wallfacer.sandbox.live_verdict import classify_response, evaluate_variant_probe_verdict
from wallfacer.sandbox.probe_profile import (
    DEFAULT_MAX_SYNTHESIZED_PROBES,
    BenignControlSpec,
    LiveProbe,
    LiveProbeProfile,
    ProbeResponse,
    UnsafeTargetURLError,
    _parse_remediation_override,
    evaluate_sink,
    load_probe_profile,
    validate_target_url,
)
from wallfacer.sandbox.probe_synthesis import (
    SAFE_SYNTHESIS_METHODS,
    SYNTHESIS_CANARY_TOKEN,
    ProbeSynthesisResult,
    _check_overrides_destructive,
    _check_probe_destructive,
    is_destructive_payload,
    synthesize_live_probe,
)
from wallfacer.sandbox.receipt import HttpReceiptStore
from wallfacer.sandbox.waf_criteria import (
    DEFAULT_BLOCKED_STATUS,
    DEFAULT_EVENT_PATTERN,
    WAF_BACKEND_PRESETS,
    WafBackendCriteria,
    normalize_matched_rule_ids,
    resolve_waf_criteria,
)

if TYPE_CHECKING:
    from wallfacer.sandbox.auth_session import AuthSessionProvider
    from wallfacer.sandbox.edr_plane import EdrAlertObservation, EdrObserver


class _ContextCompilerProtocol(Protocol):
    """Minimal structural protocol for compiling chain verification contexts."""

    def compile(
        self,
        store: GraphStore,
        chain: AttackChain,
        project_id: str | None = None,
    ) -> VerificationContext: ...


class LiveHttpSandbox:
    """Verification sandbox that replays probes against the live lab target."""

    SANDBOX_TIER: SandboxTier = SandboxTier.LAB
    SANDBOX_BACKEND: str = "live"
    SUPPORTED_STAGES: frozenset[KillChainStage] = frozenset(
        {KillChainStage.WAF_BYPASS, KillChainStage.INITIAL_ACCESS}
    )

    def __init__(
        self,
        store: GraphStore,
        project_id: str = "default",
        profile: LiveProbeProfile | None = None,
        *,
        allow_remote: bool = False,
        allow_synthesis: bool | None = None,
        max_synthesized_probes: int | None = None,
        context_compiler: _ContextCompilerProtocol | None = None,
        edr_observer: EdrObserver | None = None,
        auth_headers: dict[str, str] | None = None,
        auth_provider: AuthSessionProvider | None = None,
        verify_tls: bool = True,
        secret_values: Sequence[str] | None = None,
        receipt_store: HttpReceiptStore | None = None,
    ) -> None:
        self._store = store
        self._project_id = project_id
        self._transport = TransportContext.create(
            waf_base_url=profile.waf_base_url if profile is not None else "",
            direct_base_url=profile.direct_base_url if profile is not None else "",
            waf_host_header=profile.waf_host_header if profile is not None else "",
            allow_remote=allow_remote,
            verify_tls=verify_tls,
            timeout=profile.timeout if profile is not None else 15,
            auth_headers=auth_headers,
            auth_provider=auth_provider,
            secret_values=secret_values or (profile.secret_values if profile is not None else ()),
            include_url_encoded=True,
            waf_label="waf.base_url",
            direct_label="direct.base_url",
        )
        self._allow_remote = self._transport.allow_remote
        self._profile = profile
        self._allow_synthesis = (
            bool(allow_synthesis)
            if allow_synthesis is not None
            else (profile.allow_synthesis if profile is not None else False)
        )
        self._max_synthesized_probes = (
            max(0, int(max_synthesized_probes))
            if max_synthesized_probes is not None
            else (
                max(0, int(profile.max_synthesized_probes))
                if profile is not None
                else DEFAULT_MAX_SYNTHESIZED_PROBES
            )
        )
        self._context_compiler = context_compiler
        self._edr_observer = edr_observer
        self._receipt_store = receipt_store
        self._recorded_probes: dict[str, LiveProbe] = {}
        self._positive_baseline_probes: dict[str, set[str]] = {}
        self._recorded_probes_lock = threading.Lock()
        self._auth_headers = self._transport.auth_headers
        self._auth_provider = self._transport.auth_provider
        self._verify_tls = self._transport.verify_tls
        self._lock = threading.RLock()
        self._synthesized_probes_executed = 0
        self._redactor = self._transport.redactor

    @property
    def supported_stages(self) -> frozenset[KillChainStage]:
        """Return Kill Chain stages deterministically evaluable by this sandbox."""
        if self._edr_observer is not None:
            return self.SUPPORTED_STAGES | {KillChainStage.EDR_EVASION}
        return self.SUPPORTED_STAGES

    def _resolve_workload_edr_agent(self, chain: AttackChain) -> tuple[str, str] | None:
        """Resolve the EDR agent that monitors the workload hosting the chain sink."""
        return resolve_workload_edr_agent(self._store, chain)

    def _resolve_edr_target(self, chain: AttackChain) -> tuple[str, str]:
        """Resolve ``(agent_id, host)`` for the runtime EDR observation."""
        return resolve_edr_target(self._store, chain)

    def observe_edr(
        self,
        chain: AttackChain,
        window_start: datetime | str,
        window_end: datetime | str,
        *,
        sink_triggered: bool = False,
    ) -> tuple[Evidence | None, EdrAlertObservation | None]:
        """Query the attached ``EdrObserver`` for alerts inside the replay window."""
        if self._edr_observer is None:
            return None, None
        return observe_edr_window(
            self._edr_observer,
            self._store,
            chain,
            window_start,
            window_end,
            redact_text=self._redactor.redact_text,
            sink_triggered=sink_triggered,
        )

    def _apply_edr_observation(
        self,
        chain: AttackChain,
        edr_gate: ControlGate,
        window_start: datetime,
        window_end: datetime,
        *,
        sink_triggered: bool,
    ) -> EdrAlertObservation | None:
        ev, obs = self.observe_edr(
            chain,
            window_start,
            window_end,
            sink_triggered=sink_triggered,
        )
        return apply_edr_observation_to_gate(
            edr_gate,
            ev,
            obs,
            sink_triggered=sink_triggered,
        )

    @property
    def profile(self) -> LiveProbeProfile | None:
        """Return the configured live probe profile."""
        return self._profile

    @property
    def allow_remote(self) -> bool:
        """Return whether non-local/non-RFC1918 probe targets are permitted."""
        return self._allow_remote

    @property
    def allow_synthesis(self) -> bool:
        """Return whether unmatched chains may synthesize controlled probes."""
        return self._allow_synthesis

    @property
    def max_synthesized_probes(self) -> int:
        """Return the maximum number of synthesized probes permitted for this sandbox."""
        return self._max_synthesized_probes

    @property
    def synthesized_probes_executed(self) -> int:
        """Return how many synthesized probes have been dispatched by this sandbox."""
        with self._lock:
            return self._synthesized_probes_executed

    def _observation_context(self) -> LiveObservationContext:
        """Return the immutable sandbox snapshot used to build observations."""
        return LiveObservationContext(
            redactor=self._redactor,
            project_id=self._project_id,
            sandbox_tier=self.SANDBOX_TIER,
            synthesized_probes_executed=self.synthesized_probes_executed,
        )

    def _compile_context(self, chain: AttackChain) -> VerificationContext:
        if self._context_compiler is not None:
            return self._context_compiler.compile(self._store, chain, self._project_id)
        from wallfacer.deduction.context_compiler import VerificationContextCompiler

        return VerificationContextCompiler().compile(self._store, chain, self._project_id)


    def _resolve_synthesized_probe(
        self,
        chain: AttackChain,
        profile: LiveProbeProfile,
        hypothesis: ExploitHypothesis | None,
        overrides: dict[str, Any],
    ) -> tuple[LiveProbe | None, bool, str, dict[str, Any]]:
        """Synthesize a controlled probe within the configured synthesis budget."""
        with self._lock:
            if self._synthesized_probes_executed >= self._max_synthesized_probes:
                return (
                    None,
                    True,
                    "synthesis_budget_exhausted",
                    {
                        "synthesized_probes_executed": self._synthesized_probes_executed,
                        "max_synthesized_probes": self._max_synthesized_probes,
                    },
                )

        context = self._compile_context(chain)
        synth = synthesize_live_probe(
            context=context,
            profile=profile,
            hypothesis=hypothesis,
            overrides=overrides,
        )
        if synth.probe is None:
            return None, True, synth.reason or "synthesis_failed", dict(synth.details)

        post_destructive = _check_probe_destructive(synth.probe)
        if post_destructive is not None:
            return (
                None,
                True,
                "destructive_payload_rejected",
                {"detail": post_destructive, "probe_id": synth.probe.probe_id},
            )

        with self._lock:
            if self._synthesized_probes_executed >= self._max_synthesized_probes:
                return (
                    None,
                    True,
                    "synthesis_budget_exhausted",
                    {
                        "synthesized_probes_executed": self._synthesized_probes_executed,
                        "max_synthesized_probes": self._max_synthesized_probes,
                    },
                )
            self._synthesized_probes_executed += 1

        return synth.probe, True, "", dict(synth.details)

    def select_candidate_probes(
        self,
        hypothesis: ExploitHypothesis | None,
        *,
        max_probes: int = 3,
    ) -> tuple[LiveProbe, ...]:
        """Return up to ``max_probes`` bounded non-destructive candidates from the active profile."""
        if self._profile is None:
            return ()
        return self._profile.select_many(hypothesis, max_probes=max_probes)

    def _resolve_probe(
        self,
        chain: AttackChain,
        hypothesis: ExploitHypothesis | None,
        overrides: dict[str, Any],
    ) -> tuple[LiveProbe | None, bool, str, dict[str, Any]]:
        profile = self._profile
        if profile is None:
            return None, False, "missing_probe_profile", {}

        destructive_reason = _check_overrides_destructive(overrides)
        static_probe = profile.select(hypothesis)
        if static_probe is not None:
            return resolve_static_probe_overrides(
                static_probe, hypothesis, overrides, destructive_reason
            )
        if not self._allow_synthesis:
            return None, False, "no_probe_match", {}
        return self._resolve_synthesized_probe(chain, profile, hypothesis, overrides)

    # -- HTTP plumbing ---------------------------------------------------------
    def _request(
        self,
        method: str,
        base_url: str,
        entry_point: str,
        params: dict[str, str],
        headers: dict[str, str],
        body: str | None,
        host_header: str = "",
        timeout: int = 15,
    ) -> ProbeResponse:
        """Send one HTTP request to the validated target and return the response."""
        return self._transport.send(method, base_url, entry_point, params, headers, body, host_header, timeout)


    def _resolve_request_headers(
        self,
        probe_headers: dict[str, str],
        auth_profile: str = "",
        *,
        force_refresh: bool = False,
    ) -> dict[str, str]:
        """Merge static auth headers, dynamic session headers, and probe headers."""
        return self._transport.resolve_headers(probe_headers, auth_profile, force_refresh=force_refresh)

    # -- probe execution -------------------------------------------------------
    def _execute(self, probe: LiveProbe) -> dict[str, Any]:
        """Run one probe against the WAF entry and the direct target."""
        profile = self._profile
        if profile is None:
            raise RuntimeError("LiveHttpSandbox requires a probe profile")
        return execute_probe(
            probe, profile, request=self._request, resolve_headers=self._resolve_request_headers,
            auth_provider=self._auth_provider, redactor=self._redactor,
        )

    def _evidences(self, result: dict[str, Any]) -> tuple[Evidence, ...]:
        """Build the evidence tuple of a probe execution."""
        return build_evidences(result, self._redactor)

    # -- VerificationSandbox contract ------------------------------------------

    def receipt_resolver(self) -> Callable[[str], str | None] | None:
        """Return the receipt corpus resolver when receipts are recorded.

        The verdict evidence guard uses it to prove that every quoted evidence
        really comes from the recorded HTTP receipt. It is public so the
        collaboration blackboard can verify receipt-backed gate evidence too.
        """
        if self._receipt_store is None:
            return None
        return self._receipt_store.resolve_corpus


    @staticmethod
    def _replay_result_to_gate_verdict(replay: SandboxReplayResult) -> GateVerdict:
        """Map a single-probe ``SandboxReplayResult`` to its ``GateVerdict``."""
        if not replay.probe_executed:
            return GateVerdict.UNKNOWN
        if replay.waf_blocked or not replay.sink_triggered:
            return GateVerdict.BLOCKED
        return GateVerdict.BYPASSED

    def _replace_live_evidence(
        self, gate: ControlGate, evidences: Sequence[Evidence]
    ) -> None:
        """Replace the live probe evidence of a gate with the evidence of this run.

        A re-verification must not keep the live evidence of an earlier run:
        its receipts belong to the receipt store of that run, so the guardrail
        would resolve a receipt that does not exist any more and reject the
        whole verdict.
        """
        gate.evidences = [
            ev
            for ev in gate.evidences
            if not str(ev.source).startswith("live-target-probe")
        ]
        gate.evidences.extend(evidences)

    def _replay_single_probe(
        self,
        chain: AttackChain,
        executed_probe: LiveProbe,
        hypothesis: ExploitHypothesis | None,
        *,
        synthesized: bool,
        details: dict[str, Any],
        record_probe: bool = True,
    ) -> SandboxReplayResult:
        selected_wildcard = bool(details.get("selected_wildcard"))
        hypothesis_entry = str(hypothesis.entry_point if hypothesis else "").strip()
        result = self._execute(executed_probe)
        if record_probe and result["transport_ok"]:
            with self._recorded_probes_lock:
                self._recorded_probes[chain.chain_id] = executed_probe
                if result["sink_triggered"]:
                    self._positive_baseline_probes.setdefault(chain.chain_id, set()).add(executed_probe.probe_id)
        waf_ref, direct_ref = record_receipts(
            executed_probe,
            result,
            self._receipt_store,
            self._redactor,
            chain_id=chain.chain_id,
        )
        waf_response: ProbeResponse = result["waf_response"]
        matched: tuple[str, ...] = tuple(result.get("matched_rule_ids") or ())
        evidences = attach_receipt_refs(
            list(build_evidences(result, self._redactor)), waf_ref, direct_ref
        )
        if synthesized:
            evidences.append(
                Evidence(
                    source="live-target-probe:synthesized",
                    location=f"{executed_probe.probe_id}@{executed_probe.entry_point}",
                    summary=(
                        f"Synthesized {executed_probe.method} probe '{executed_probe.probe_id}' "
                        f"({executed_probe.vuln_type}) via carrier={details.get('carrier', 'query')} "
                        f"param={details.get('param', 'payload')}"
                    ),
                )
            )
        elif selected_wildcard or (
            hypothesis_entry and hypothesis_entry != executed_probe.entry_point
        ):
            evidences.append(
                Evidence(
                    source="live-target-probe:selection",
                    location=f"{executed_probe.probe_id}@{executed_probe.entry_point}",
                    summary=(
                        f"Probe '{executed_probe.probe_id}' ({executed_probe.vuln_type}) was selected "
                        f"for the hypothesis entry point '{hypothesis_entry}'"
                    ),
                )
            )
        if not result["transport_ok"]:
            return SandboxReplayResult(
                chain_id=chain.chain_id,
                gate_id="gate-p3-waf",
                waf_blocked=False,
                sink_triggered=False,
                http_status=None,
                matched_rule_ids=(),
                evidences=tuple(evidences),
                probe_executed=False,
                sandbox_tier=self.SANDBOX_TIER,
            )
        if not result["waf_blocked"] and not result.get("sink_evaluated"):
            evidences.append(
                Evidence(
                    source="live-target-probe:sink",
                    location=f"{executed_probe.probe_id}@{executed_probe.entry_point}",
                    summary=(
                        "WAF did not block and sink predicate was not evaluated "
                        f"({result['sink_reason']}); probe verdict is inconclusive"
                    ),
                )
            )
            return SandboxReplayResult(
                chain_id=chain.chain_id,
                gate_id="gate-p3-waf",
                waf_blocked=False,
                sink_triggered=False,
                http_status=waf_response.status,
                matched_rule_ids=matched,
                evidences=tuple(evidences),
                probe_executed=False,
                sandbox_tier=self.SANDBOX_TIER,
            )
        return SandboxReplayResult(
            chain_id=chain.chain_id,
            gate_id="gate-p3-waf",
            waf_blocked=bool(result["waf_blocked"]),
            sink_triggered=bool(result["sink_triggered"]),
            http_status=waf_response.status,
            matched_rule_ids=matched,
            evidences=tuple(evidences),
            sandbox_tier=self.SANDBOX_TIER,
        )

    def replay_chain(
        self,
        chain: AttackChain,
        *,
        prefer_recorded: bool = False,
    ) -> SandboxReplayResult:
        """Replay the chain hypothesis against the live WAF and target.

        When the profile declares multiple candidate probes for the hypothesis
        (``select_candidate_probes``) and the primary probe does not confirm a
        bypass, bounded variant probes are replayed and combined with
        ``evaluate_variant_probe_verdict`` so a variant may confirm ``BYPASSED``
        without ever promoting an ``UNKNOWN`` primary verdict to ``BLOCKED``.
        """
        hypothesis = chain.exploit_hypothesis
        recorded_probe: LiveProbe | None = None
        if prefer_recorded:
            with self._recorded_probes_lock:
                recorded_probe = self._recorded_probes.get(chain.chain_id)
        if recorded_probe is not None:
            executed_probe: LiveProbe | None = recorded_probe
            synthesized = False
            fail_reason = ""
            details: dict[str, Any] = {"replayed_recorded_probe": True}
        else:
            executed_probe, synthesized, fail_reason, details = self._resolve_probe(
                chain, hypothesis, {}
            )
        if executed_probe is None:
            if fail_reason in ("no_probe_match", "missing_probe_profile"):
                ev = Evidence(
                    source="live-target-probe",
                    location="probe-profile",
                    summary=(
                        "No live probe is configured for this chain; the WAF control "
                        "stays unverified"
                    ),
                )
            else:
                ev = Evidence(
                    source="live-target-probe",
                    location="probe-synthesis",
                    summary=(
                        f"No live probe executed ({fail_reason}): synthesis did not "
                        "produce a replayable probe"
                    ),
                )
            return SandboxReplayResult(
                chain_id=chain.chain_id,
                gate_id="gate-p3-waf",
                waf_blocked=False,
                sink_triggered=False,
                http_status=None,
                matched_rule_ids=(),
                evidences=(ev,),
                probe_executed=False,
                sandbox_tier=self.SANDBOX_TIER,
            )

        primary_replay = self._replay_single_probe(
            chain,
            executed_probe,
            hypothesis,
            synthesized=synthesized,
            details=details,
            record_probe=True,
        )
        primary_verdict = self._replay_result_to_gate_verdict(primary_replay)
        if (
            recorded_probe is not None
            or synthesized
            or primary_verdict == GateVerdict.BYPASSED
        ):
            return primary_replay

        candidates = self.select_candidate_probes(hypothesis)
        variant_probes = [p for p in candidates if p.probe_id != executed_probe.probe_id]
        if not variant_probes:
            return primary_replay

        for variant_probe in variant_probes:
            variant_replay = self._replay_single_probe(
                chain,
                variant_probe,
                hypothesis,
                synthesized=False,
                details={"selected_wildcard": variant_probe.wildcard},
                record_probe=False,
            )
            variant_verdict = self._replay_result_to_gate_verdict(variant_replay)
            combined = evaluate_variant_probe_verdict(primary_verdict, variant_verdict)
            if combined == GateVerdict.BYPASSED and variant_verdict == GateVerdict.BYPASSED:
                with self._recorded_probes_lock:
                    self._recorded_probes[chain.chain_id] = variant_probe
                combined_evidences = (
                    *primary_replay.evidences,
                    *variant_replay.evidences,
                    Evidence(
                        source="live-target-probe:variant",
                        location=f"{variant_probe.probe_id}@{variant_probe.entry_point}",
                        summary=(
                            f"Variant probe '{variant_probe.probe_id}' confirmed BYPASSED "
                            f"after primary probe '{executed_probe.probe_id}' "
                            f"({primary_verdict.value})"
                        ),
                    ),
                )
                return SandboxReplayResult(
                    chain_id=chain.chain_id,
                    gate_id="gate-p3-waf",
                    waf_blocked=False,
                    sink_triggered=True,
                    http_status=variant_replay.http_status,
                    matched_rule_ids=variant_replay.matched_rule_ids,
                    evidences=combined_evidences,
                    probe_executed=True,
                    sandbox_tier=self.SANDBOX_TIER,
                )

        # No variant confirmed BYPASSED: evaluate_variant_probe_verdict never
        # promotes UNKNOWN to BLOCKED, so preserve primary_replay intact.
        return primary_replay

    def verify_gate(self, chain: AttackChain, gate: ControlGate) -> ControlGate:
        """Replay the live probe for ``gate`` and record the verdict.

        When an ``edr_observer`` is attached, ``EDR_EVASION`` gates can be
        evaluated directly via empirical alert-window observation, and P3 probe
        replays that trigger the sink also enrich ``gate-p1-edr``.
        """
        if gate.stage == KillChainStage.EDR_EVASION and self._edr_observer is not None:
            t_start = datetime.now(timezone.utc) - timedelta(seconds=2)
            replay = self.replay_chain(chain) if self._profile is not None else None
            t_end = datetime.now(timezone.utc) + timedelta(seconds=2)
            sink_triggered = bool(replay is not None and replay.probe_executed and replay.sink_triggered)
            obs = self._apply_edr_observation(
                chain,
                gate,
                t_start,
                t_end,
                sink_triggered=sink_triggered,
            )
            if obs is not None and not obs.query_error and (obs.alerts_found > 0 or sink_triggered):
                chain.verification_level = VerificationLevel.SANDBOX_CONFIRMED
                chain.refresh_status()
            return gate

        t_start = datetime.now(timezone.utc) - timedelta(seconds=2)
        replay = self.replay_chain(chain)
        t_end = datetime.now(timezone.utc) + timedelta(seconds=2)
        if not replay.probe_executed:
            if (
                gate.verification_level != VerificationLevel.SANDBOX_CONFIRMED
                and gate.verdict not in (GateVerdict.BLOCKED, GateVerdict.BYPASSED)
            ):
                gate.verification_level = VerificationLevel.STATIC_ANALYSIS
                gate.verdict = GateVerdict.UNKNOWN
            self._replace_live_evidence(gate, replay.evidences)
            enforce_verdict_evidence(gate, receipt_resolver=self.receipt_resolver())
            return gate
        gate.verification_level = VerificationLevel.SANDBOX_CONFIRMED
        gate.verdict = (
            GateVerdict.BLOCKED
            if (replay.waf_blocked or not replay.sink_triggered)
            else GateVerdict.BYPASSED
        )
        self._replace_live_evidence(gate, replay.evidences)
        enforce_verdict_evidence(gate, receipt_resolver=self.receipt_resolver())
        if self._edr_observer is not None and replay.sink_triggered:
            for candidate_gate in chain.gates:
                if candidate_gate.stage == KillChainStage.EDR_EVASION:
                    self._apply_edr_observation(
                        chain,
                        candidate_gate,
                        t_start,
                        t_end,
                        sink_triggered=True,
                    )
                    break
        chain.verification_level = VerificationLevel.SANDBOX_CONFIRMED
        chain.refresh_status()
        return gate


    def _replay_edr_evasion_task(
        self,
        chain: AttackChain,
        task: VerificationTask,
    ) -> ExecutionObservation:
        t_start = datetime.now(timezone.utc) - timedelta(seconds=2)
        replay = self.replay_chain(chain) if self._profile is not None else None
        t_end = datetime.now(timezone.utc) + timedelta(seconds=2)
        sink_triggered = bool(replay is not None and replay.probe_executed and replay.sink_triggered)
        ev, obs = self.observe_edr(
            chain,
            t_start,
            t_end,
            sink_triggered=sink_triggered,
        )
        edr_evidences: tuple[Evidence, ...] = (
            (ev,)
            if ev is not None
            else (
                Evidence(
                    source="lab:live-edr-observer",
                    location=f"task:{task.task_id}",
                    summary="No EDR alerts and no triggered sink observed inside window",
                ),
            )
        )
        if obs is None or obs.query_error or (obs.alerts_found == 0 and not sink_triggered):
            outcome = ObservationOutcome.INCONCLUSIVE
        elif obs.alerts_found > 0 and obs.enforced:
            outcome = ObservationOutcome.BLOCKED
        else:
            outcome = ObservationOutcome.TRIGGERED
        return ExecutionObservation(
            task_id=task.task_id,
            chain_id=chain.chain_id,
            gate_id=task.gate_id,
            outcome=outcome,
            runtime_artifacts={
                "stage": task.stage.value,
                "gate_id": task.gate_id,
                "sandbox_tier": self.SANDBOX_TIER.value,
                "alerts_found": obs.alerts_found if obs is not None else 0,
                "edr_enforced": obs.enforced if obs is not None else False,
                "matched_rule_ids": list(obs.matched_rule_ids) if obs is not None else [],
                "sink_triggered": sink_triggered,
            },
            evidences=edr_evidences,
            round_index=task.round_index,
            project_id=self._project_id,
        )


    def replay_task(
        self,
        chain: AttackChain,
        task: VerificationTask,
        cancel_event: Any = None,
    ) -> ExecutionObservation:
        """Execute a verification task against the live lab target."""
        if cancel_event is not None and getattr(cancel_event, "is_set", lambda: False)():
            return build_inconclusive_observation(
                chain,
                task,
                runtime_artifacts={"cancelled": True, "stage": task.stage.value},
                error_message="Verification task cancelled before execution.",
                evidence_summary="Task cancelled via cooperative cancel_event before replay",
                context=self._observation_context(),
            )

        is_closure = task.kind == VerificationTaskKind.CLOSURE_REGRESSION
        remediation: RemediationOption | None = None
        overrides = dict(task.probe_overrides or {})
        if is_closure:
            remediation = _parse_remediation_override(overrides.get("remediation"))
            if remediation is None:
                return build_inconclusive_observation(
                    chain,
                    task,
                    runtime_artifacts={"reason": "missing_remediation_override"},
                    error_message="CLOSURE_REGRESSION task missing valid remediation override.",
                    evidence_summary="Missing or invalid remediation payload in CLOSURE_REGRESSION task",
                    context=self._observation_context(),
                )

        if (
            not is_closure
            and task.stage == KillChainStage.EDR_EVASION
            and self._edr_observer is not None
        ):
            return self._replay_edr_evasion_task(chain, task)

        if not is_closure and task.stage not in self.supported_stages:
            return build_inconclusive_observation(
                chain,
                task,
                runtime_artifacts={
                    "stage": task.stage.value,
                    "gate_id": task.gate_id,
                    "reason": "unsupported_stage_for_live_sandbox",
                },
                error_message=(
                    "LiveHttpSandbox verifies WAF and code-entry stages only; stage "
                    f"'{task.stage.value}' requires topology or runtime confirmation."
                ),
                evidence_summary=f"Stage '{task.stage.value}' is outside the live sandbox scope",
                evidence_location=f"task:{task.task_id}/{task.stage.value}",
                context=self._observation_context(),
            )

        profile = self._profile
        if profile is None:
            return build_inconclusive_observation(
                chain,
                task,
                runtime_artifacts={"reason": "missing_probe_profile"},
                error_message="LiveHttpSandbox requires a probe profile.",
                evidence_summary="No probe profile configured for the live sandbox",
                context=self._observation_context(),
            )

        hypothesis = task.hypothesis or chain.exploit_hypothesis
        effective, synthesized, fail_reason, details = self._resolve_probe(
            chain, hypothesis, overrides
        )
        if effective is None:
            return build_probe_failure_observation(
                chain, task, fail_reason, details, self._observation_context()
            )

        result = self._execute(effective)
        if not result["transport_ok"]:
            return build_transport_error_observation(chain, task, profile, effective, synthesized, result, self._observation_context())
        if not is_closure and result["sink_triggered"]:
            with self._recorded_probes_lock:
                self._positive_baseline_probes.setdefault(chain.chain_id, set()).add(effective.probe_id)
        return build_task_observation(
            chain, task, profile, effective, synthesized, details, overrides, result,
            self._observation_context(), is_closure=is_closure, remediation=remediation,
            has_positive_baseline=self._has_positive_baseline(chain, effective.probe_id) if is_closure else True,
        )

    def _has_positive_baseline(self, chain: AttackChain, probe_id: str) -> bool:
        """Return True only if ``probe_id`` previously reproduced ``sink_triggered=True``."""
        if not probe_id:
            return False
        with self._recorded_probes_lock:
            if probe_id in self._positive_baseline_probes.get(chain.chain_id, ()):
                return True
        prefix = f"{probe_id}@"
        return any(
            ev.source == "live-target-probe:compare" and ev.location.startswith(prefix) and "sink_triggered=True" in ev.summary
            for gate in chain.gates
            for ev in gate.evidences
        )

    def verify_benign_control(
        self,
        chain: AttackChain,
    ) -> tuple[bool | None, tuple[Evidence, ...]]:
        """Execute the probe's benign control request (if declared) to prevent destructive fixes."""
        profile = self._profile
        if profile is None:
            return None, ()
        executed_probe = self._recorded_probes.get(chain.chain_id)
        if executed_probe is None:
            executed_probe, _synthesized, _fail_reason, _details = self._resolve_probe(
                chain, chain.exploit_hypothesis, {}
            )
        if executed_probe is None or executed_probe.control is None:
            return None, ()

        ctrl = executed_probe.control
        method = ctrl.method or executed_probe.method
        entry_point = ctrl.entry_point or executed_probe.entry_point
        ctrl_auth_profile = ctrl.auth_profile or executed_probe.auth_profile
        headers = self._resolve_request_headers(ctrl.headers, ctrl_auth_profile)
        resp = self._request(
            method,
            profile.waf_base_url,
            entry_point,
            ctrl.params,
            headers,
            ctrl.body,
            host_header=profile.waf_host_header,
            timeout=profile.timeout,
        )
        if (
            self._auth_provider is not None
            and resp.status == 401
            and self._auth_provider.can_refresh(ctrl_auth_profile or None)
        ):
            refreshed = self._resolve_request_headers(
                ctrl.headers,
                ctrl_auth_profile,
                force_refresh=True,
            )
            resp = self._request(
                method,
                profile.waf_base_url,
                entry_point,
                ctrl.params,
                refreshed,
                ctrl.body,
                host_header=profile.waf_host_header,
                timeout=profile.timeout,
            )
        if not resp.ok:
            reason = self._redactor.redact_text(resp.error or f"status={resp.status}")
            ev = Evidence(
                source="live-target-probe:control",
                location=f"{executed_probe.probe_id}@{entry_point}",
                summary=(
                    f"Benign control request {method} {entry_point} failed transport check: {reason}"
                ),
            )
            return False, (ev,)

        blocked, block_reason = classify_response(executed_probe, resp, profile)
        status_ok = resp.status in ctrl.expected_status
        passed = bool(status_ok and not blocked)
        ev = Evidence(
            source="live-target-probe:control",
            location=f"{executed_probe.probe_id}@{entry_point}",
            summary=(
                f"Benign control request {method} {entry_point} returned status={resp.status} "
                f"(expected={list(ctrl.expected_status)}, waf_blocked={blocked}"
                + (f": {block_reason}" if blocked else "")
                + f") -> control_passed={passed}"
            ),
        )
        return passed, (ev,)

    def verify_closure(
        self,
        chain: AttackChain,
        remediation: RemediationOption,
    ) -> ProofOfClosureResult:
        """Re-run the live probe to confirm a remediation broke the chain.

        The remediation itself is applied by the operator (patch in the target
        host, WAF rule in the console, agent policy on the endpoint); this
        sandbox only observes the new behaviour and never mutates the target.
        """
        replay = self.replay_chain(chain, prefer_recorded=True)
        missing_baseline = False
        probe_id = ""
        if replay.probe_executed and not replay.waf_blocked and not replay.sink_triggered:
            probe_id = next((ev.location.split("@", 1)[0] for ev in replay.evidences if ev.source == "live-target-probe:compare" and "@" in ev.location), "")
            if not probe_id:
                with self._recorded_probes_lock:
                    rec = self._recorded_probes.get(chain.chain_id)
                    probe_id = rec.probe_id if rec is not None else ""
            missing_baseline = not self._has_positive_baseline(chain, probe_id)
        attack_broken = bool(replay.waf_blocked or not replay.sink_triggered) if (replay.probe_executed and not missing_baseline) else False
        control_passed, control_evidences = self.verify_benign_control(chain)
        # N2-1: advisory (non-HTTP) remediations are never closable under the HTTP-only benign-control contract.
        closed = bool(attack_broken and control_passed is not False and not remediation.advisory)
        control_state = "passed" if control_passed is True else ("failed" if control_passed is False else "skipped")
        evidences = [*replay.evidences, *control_evidences]
        detail = "" if replay.probe_executed else "; no probe executed, closure unverified"
        if missing_baseline:
            detail = (
                f"; missing positive-control baseline: probe '{probe_id or 'unknown'}' "
                "never reproduced sink_triggered=True before remediation; refusing to certify closure"
            )
        evidences.append(Evidence(
            source="live-target-probe:closure", location=f"remediation:{remediation.action_type}",
            summary=(
                f"Replayed '{remediation.title}' probe after remediation: "
                f"waf_blocked={replay.waf_blocked}, sink_triggered={replay.sink_triggered}, "
                f"control_check={control_state}, closure_verified={closed}{detail}"
            ),
        ))
        return ProofOfClosureResult(
            chain_id=chain.chain_id,
            remediation=remediation,
            closed=closed,
            replay_result=replay,
            evidences=tuple(evidences),
            control_passed=control_passed,
        )


__all__ = [
    "BenignControlSpec", "DEFAULT_BLOCKED_STATUS", "DEFAULT_EVENT_PATTERN", "DEFAULT_MAX_SYNTHESIZED_PROBES",
    "LiveHttpSandbox", "LiveProbe", "LiveProbeProfile", "ProbeResponse", "ProbeSynthesisResult",
    "SAFE_SYNTHESIS_METHODS", "SYNTHESIS_CANARY_TOKEN", "UnsafeTargetURLError", "WAF_BACKEND_PRESETS",
    "WafBackendCriteria", "evaluate_sink", "evaluate_variant_probe_verdict", "is_destructive_payload",
    "load_probe_profile", "normalize_matched_rule_ids", "resolve_waf_criteria", "synthesize_live_probe",
    "validate_target_url",
]
