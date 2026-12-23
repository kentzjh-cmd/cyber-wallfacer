"""Blackboard + async dual-agent collaboration engine (ThreatStrategistAgent <-> VerificationExecutorAgent)."""

from __future__ import annotations

import asyncio
import threading
import time
import uuid
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any, cast

from wallfacer.agentcore import (
    AgentBudget,
    AgentRunResult,
    LLMClient,
    RegexRedactor,
    ToolInputError,
)
from wallfacer.closure import MinimalCostClosurePlanner
from wallfacer.deduction.blackboard import (
    CollaborationBlackboard,
    _parse_remediation,
    _serialize_remediation,
)
from wallfacer.deduction.collab_agents import (
    DeterministicStrategist,
    ThreatStrategistAgent,
    VerificationExecutorAgent,
)
from wallfacer.deduction.collab_telemetry import (
    CollaborationReport,
    CollaborationTelemetry,
    _build_gate_from_observation,
    _compute_collaboration_telemetry,
    _resolve_triggered_hypothesis,
    _verification_level_for_observation,
)
from wallfacer.deduction.engine import WallbreakerDeductionEngine
from wallfacer.graph import GraphStore
from wallfacer.graph.exploration import ExplorationGraph
from wallfacer.models import (
    AttackChain,
    ChainStatus,
    CollaborationBudget,
    ExecutionObservation,
    GateVerdict,
    KillChainStage,
    ObservationOutcome,
    ProofOfClosureResult,
    RemediationOption,
    VerificationLevel,
    VerificationTask,
    VerificationTaskKind,
    WorkerReceipt,
)
from wallfacer.observability import current_log_context, get_logger, log_context
from wallfacer.sandbox import VerificationSandbox, resolve_sandbox_backend

_logger = get_logger(__name__)

class CollaborationPhase(str, Enum):
    """Explicit execution phases of :meth:`AsyncCollaborationCoordinator.run`."""

    SEEDING = "seeding"
    INITIAL_PLANNING = "initial_planning"
    DISPATCHING = "dispatching"
    WAITING = "waiting"
    PROCESSING_EVENTS = "processing_events"
    HANDLING_BUDGET = "handling_budget"
    FINALIZING = "finalizing"
    COMPLETED = "completed"


COLLABORATION_TRANSITIONS: dict[CollaborationPhase, frozenset[CollaborationPhase]] = {
    CollaborationPhase.SEEDING: frozenset({CollaborationPhase.INITIAL_PLANNING}),
    CollaborationPhase.INITIAL_PLANNING: frozenset({CollaborationPhase.DISPATCHING}),
    CollaborationPhase.DISPATCHING: frozenset(
        {CollaborationPhase.WAITING, CollaborationPhase.FINALIZING}
    ),
    CollaborationPhase.WAITING: frozenset(
        {CollaborationPhase.PROCESSING_EVENTS, CollaborationPhase.HANDLING_BUDGET}
    ),
    CollaborationPhase.PROCESSING_EVENTS: frozenset({CollaborationPhase.DISPATCHING}),
    CollaborationPhase.HANDLING_BUDGET: frozenset({CollaborationPhase.FINALIZING}),
    CollaborationPhase.FINALIZING: frozenset({CollaborationPhase.COMPLETED}),
    CollaborationPhase.COMPLETED: frozenset(),
}


@dataclass
class _CoordinatorSession:
    """Per-run finite-state-machine session backing AsyncCollaborationCoordinator.run."""

    coordinator: AsyncCollaborationCoordinator
    blackboard: CollaborationBlackboard
    executor: VerificationExecutorAgent
    strategist: ThreatStrategistAgent | None
    det_strategist: DeterministicStrategist
    run_started: float
    deadline: float
    phase: CollaborationPhase = CollaborationPhase.SEEDING
    phase_history: list[CollaborationPhase] = field(
        default_factory=lambda: [CollaborationPhase.SEEDING]
    )
    agent_runs: dict[str, AgentRunResult] = field(default_factory=dict)
    errors: list[str] = field(default_factory=list)
    budget_exhausted_reason: str | None = None
    pending_initial_batches: list[list[AttackChain]] = field(default_factory=list)
    initial_batch_idx: int = 0
    include_mitigated: bool = False
    verifier_futures: dict[asyncio.Task[WorkerReceipt], VerificationTask] = field(
        default_factory=dict
    )
    strategist_future: asyncio.Task[AgentRunResult] | None = None
    strategist_future_kind: str = "react"
    strategist_future_key: str = ""
    strategist_turn_idx: int = 0
    active_reaction_tasks: dict[tuple[str, str], str] = field(default_factory=dict)
    pending_observations: list[ExecutionObservation] = field(default_factory=list)
    deferred_blocked_obs: dict[tuple[str, str], tuple[ExecutionObservation, int]] = field(
        default_factory=dict
    )
    closure_in_progress: set[str] = field(default_factory=set)
    closure_options_by_chain: dict[str, list[RemediationOption]] = field(default_factory=dict)
    closure_next_index: dict[str, int] = field(default_factory=dict)
    intents_before_turn: int = 0
    zero_intent_rounds: int = 0
    stall_rounds: int = 0
    coverage_stalled: bool = False
    last_coverage_signature: tuple[int, int, int, int, int] = (0, 0, 0, 0, 0)
    graph_wakeups: int = 0
    max_graph_wakeups: int = 2
    graph_wakeup_exhausted: bool = False
    lease_reclaims: int = 0
    last_graph_change_count: int = 0
    completion_reason: str = ""
    probe_backed_chain_ids: set[str] = field(default_factory=set)
    supported_sandbox_stages: frozenset[KillChainStage] = field(default_factory=frozenset)

    def transition(self, next_phase: CollaborationPhase) -> None:
        """Advance to ``next_phase`` enforcing ``COLLABORATION_TRANSITIONS``."""
        allowed = COLLABORATION_TRANSITIONS[self.phase]
        if next_phase not in allowed:
            raise RuntimeError(
                f"Illegal collaboration FSM transition: {self.phase.value} -> {next_phase.value}"
            )
        self.phase = next_phase
        self.phase_history.append(next_phase)

    def seed_chains(
        self,
        anchor_node_id: str | None,
        initial_chains: Sequence[AttackChain] | None,
        *,
        include_mitigated: bool = False,
        additional_chains: Sequence[AttackChain] | None = None,
    ) -> tuple[list[AttackChain], list[AttackChain]]:
        self.include_mitigated = include_mitigated
        if initial_chains is not None:
            seeded_chains = list(initial_chains)
        elif anchor_node_id is not None:
            seeded_chains = self.coordinator.deduction_engine.deduce_chains(
                self.coordinator.store,
                anchor_node_id,
                project_id=self.coordinator.project_id,
            )
        else:
            seeded_chains = self.coordinator.deduction_engine.deduce_all_sinks(
                self.coordinator.store,
                project_id=self.coordinator.project_id,
            )
        if additional_chains:
            seeded_chains = [*seeded_chains, *additional_chains]
        for chain in seeded_chains:
            self.blackboard.register_chain(chain)
        self.supported_sandbox_stages = frozenset(
            getattr(self.coordinator.sandbox, "supported_stages", ()) or ()
        )
        uncertain_chains = [
            c
            for c in seeded_chains
            if c.status == ChainStatus.NEEDS_SANDBOX_CHECK
            or (
                include_mitigated
                and c.status == ChainStatus.MITIGATED
                and any(
                    g.verdict in (GateVerdict.PARTIAL, GateVerdict.UNKNOWN)
                    and g.verification_level != VerificationLevel.SANDBOX_CONFIRMED
                    for g in c.gates
                )
            )
        ]
        probe_selector = getattr(self.coordinator.sandbox, "select_candidate_probes", None)
        if callable(probe_selector):
            probe_backed_ids: set[str] = set()
            existing_ids = {c.chain_id for c in uncertain_chains}
            promoted_keys: set[tuple[str, str]] = set()
            promoted_chains: list[AttackChain] = []
            verifiable_stages = (
                self.supported_sandbox_stages
                & {KillChainStage.WAF_BYPASS, KillChainStage.INITIAL_ACCESS}
            ) or frozenset({KillChainStage.WAF_BYPASS, KillChainStage.INITIAL_ACCESS})
            for c in seeded_chains:
                if c.status == ChainStatus.CLOSED:
                    continue
                try:
                    matched_probes = probe_selector(c.exploit_hypothesis, max_probes=1)
                except Exception:
                    matched_probes = ()
                if not matched_probes:
                    continue
                probe_backed_ids.add(c.chain_id)
                if c.chain_id in existing_ids:
                    continue
                has_unconfirmed_stage = any(
                    g.stage in verifiable_stages
                    and g.verification_level != VerificationLevel.SANDBOX_CONFIRMED
                    for g in c.gates
                )
                if not has_unconfirmed_stage:
                    continue
                entry_key = (
                    c.target_node_id,
                    c.exploit_hypothesis.entry_point if c.exploit_hypothesis else "",
                )
                if entry_key in promoted_keys:
                    continue
                promoted_keys.add(entry_key)
                promoted_chains.append(c)
            self.probe_backed_chain_ids = probe_backed_ids
            self.blackboard.set_probe_backed_chains(probe_backed_ids)
            if promoted_chains:
                uncertain_chains = promoted_chains + uncertain_chains
        if self.blackboard.reusable_gate_keys:
            # A gate whose refutation still holds after an explicit resume must
            # not be verified again, so such chains leave the uncertain work set.
            uncertain_chains = [
                c
                for c in uncertain_chains
                if self._chain_needs_verification(c)
            ]
        _logger.info(
            "Collaboration loop started",
            extra={
                "event": "collaboration.start",
                "fields": {
                    "project_id": self.coordinator.project_id,
                    "seeded_chains": len(seeded_chains),
                    "uncertain_chains": len(uncertain_chains),
                    "has_llm": self.coordinator.llm_client is not None,
                    "auto_close": self.coordinator.auto_close,
                },
            },
        )
        return seeded_chains, uncertain_chains

    def _chain_needs_verification(self, chain: AttackChain) -> bool:
        """Return whether one chain still has a gate that must be verified.

        A chain that is already closed, or whose uncertain gates were all
        refuted in an earlier run and whose assets did not change, needs no
        sandbox budget. Chains with no uncertain gates are only kept open when
        they are explicitly probe-backed and still have an unconfirmed
        sandbox-verifiable gate.
        """
        if chain.status == ChainStatus.CLOSED:
            return False
        if chain.status == ChainStatus.MITIGATED and not self.include_mitigated:
            return False
        uncertain = [
            gate
            for gate in chain.gates
            if gate.verdict in (GateVerdict.PARTIAL, GateVerdict.UNKNOWN)
        ]
        if uncertain:
            if chain.is_blocked and not self.include_mitigated:
                return False
            return any(
                not self.blackboard.is_gate_reusable(chain.chain_id, gate.gate_id)
                for gate in uncertain
            )
        if chain.chain_id in self.probe_backed_chain_ids:
            verifiable_stages = (
                self.supported_sandbox_stages
                & {KillChainStage.WAF_BYPASS, KillChainStage.INITIAL_ACCESS}
            ) or frozenset({KillChainStage.WAF_BYPASS, KillChainStage.INITIAL_ACCESS})
            return any(
                gate.stage in verifiable_stages
                and gate.verification_level != VerificationLevel.SANDBOX_CONFIRMED
                and not self.blackboard.is_gate_reusable(chain.chain_id, gate.gate_id)
                for gate in chain.gates
            )
        return False

    def emit_progress(self, event: str) -> None:
        if self.coordinator.on_progress is None:
            return
        snap_chains = self.blackboard.list_chains()
        snap_tasks = self.blackboard.snapshot_tasks()
        snap_obs = self.blackboard.snapshot_observations()
        snap_proofs = self.blackboard.snapshot_closure_proofs()
        self.coordinator.on_progress(
            {
                "event": event,
                "chains_by_id": {c.chain_id: c.status.value for c in snap_chains},
                "tasks_count": len(snap_tasks),
                "observations_count": len(snap_obs),
                "closure_proofs_count": len(snap_proofs),
            }
        )

    def sync_cancelled_verifier_futures(self) -> None:
        for fut, task in list(self.verifier_futures.items()):
            if self.blackboard.is_task_cancelled(task.task_id) and not fut.done():
                fut.cancel()

    def _http_only_sandbox(self) -> bool:
        """True when the coordinator's sandbox is one of the HTTP-only tiers."""
        return resolve_sandbox_backend(self.coordinator.sandbox) in ("rule", "twin", "live")

    def schedule_next_closure_option(self, chain_id: str) -> bool:
        if not self.coordinator.auto_close:
            return False
        target_chain = self.blackboard.get_chain(chain_id)
        if (
            target_chain is None
            or target_chain.status == ChainStatus.CLOSED
            or target_chain.is_blocked
        ):
            return False
        if chain_id not in self.closure_options_by_chain:
            planner = self.coordinator.closure_planner
            from wallfacer.closure import MinimalCostClosurePlanner

            if isinstance(planner, MinimalCostClosurePlanner):
                options = planner.plan_remediations(
                    target_chain,
                    store=self.coordinator.store,
                )
            else:
                options = planner.plan_remediations(target_chain)
            self.blackboard.set_chain_remediations(chain_id, options, save_to_store=True)
            self.closure_options_by_chain[chain_id] = options
            self.closure_next_index[chain_id] = 0
        options = self.closure_options_by_chain[chain_id]
        idx = self.closure_next_index[chain_id]
        if idx >= len(options):
            return False
        # N2-1 / PRD §6.11: an advisory remediation (sg_tighten,
        # iam_least_privilege, baseline_harden, edr_policy_harden) can never
        # close under the HTTP-only benign-control contract used by the
        # built-in sandbox tiers, so never schedule a closure regression for it
        # there. A custom sandbox that implements its own verify_closure may
        # still attempt it.
        if options[idx].advisory and self._http_only_sandbox():
            self.closure_next_index[chain_id] = idx + 1
            return self.schedule_next_closure_option(chain_id)
        opt = options[idx]
        self.closure_next_index[chain_id] = idx + 1
        closure_gate_id = f"closure:{idx}:{opt.action_type}"
        try:
            self.blackboard.enqueue_task(
                chain_id=chain_id,
                gate_id=closure_gate_id,
                stage=opt.target_stage or KillChainStage.WAF_BYPASS,
                kind=VerificationTaskKind.CLOSURE_REGRESSION,
                hypothesis=target_chain.exploit_hypothesis,
                priority=4,
                rationale=f"Stage 4 streaming closure regression [{idx}] {opt.action_type}",
                probe_overrides={
                    "remediation": _serialize_remediation(opt),
                    "option_index": idx,
                },
            )
        except ToolInputError as exc:
            self.errors.append(f"closure:{chain_id}: {exc}")
            return False
        self.closure_in_progress.add(chain_id)
        return True

    def maybe_trigger_streaming_closure(self, chain_obj: AttackChain) -> None:
        if (
            self.coordinator.auto_close
            and chain_obj.chain_id not in self.closure_in_progress
            and chain_obj.status == ChainStatus.EXPLOITABLE
        ):
            self.schedule_next_closure_option(chain_obj.chain_id)

    async def run_initial_planning(
        self,
        seeded_chains: Sequence[AttackChain],
        uncertain_chains: Sequence[AttackChain],
    ) -> None:
        intents_before = self.blackboard.intents_dispatched()
        if self.strategist is not None and (uncertain_chains or not seeded_chains):
            batches = self.strategist.build_initial_batches(
                list(uncertain_chains),
                probe_backed_ids=self.probe_backed_chain_ids,
                supported_stages=self.supported_sandbox_stages,
            )
            single_initial_batch = len(batches) <= 1
            if batches:
                self.initial_batch_idx = 1
                run_key_init = (
                    "strategist:initial" if single_initial_batch else "strategist:initial:1"
                )
                try:
                    init_result = await asyncio.to_thread(
                        self.strategist.plan_initial,
                        batches[0],
                        probe_backed_ids=self.probe_backed_chain_ids,
                        supported_stages=self.supported_sandbox_stages,
                    )
                    self.agent_runs[run_key_init] = init_result
                except Exception as exc:
                    redacted_err = self.blackboard.redact_text(str(exc))
                    self.errors.append(f"{run_key_init}: {redacted_err}")
                self.pending_initial_batches = list(batches[1:])
        elif self.strategist is None and uncertain_chains:
            self.det_strategist.plan_initial(
                list(uncertain_chains),
                include_mitigated=self.include_mitigated,
            )

        self._note_planning_outcome(self.blackboard.intents_dispatched() - intents_before)
        self.last_graph_change_count = self.blackboard.graph_change_count()
        for seeded in self.blackboard.list_chains():
            self.maybe_trigger_streaming_closure(seeded)
        self.emit_progress("initialized")

    def finalize_blocked_observation(self, obs: ExecutionObservation) -> None:
        chain = self.blackboard.get_chain(obs.chain_id)
        if chain is None or chain.status == ChainStatus.CLOSED:
            return
        if obs.runtime_artifacts.get("canonical_payload_match") is False:
            self.errors.append(
                f"gate:{obs.gate_id}: blocked probe for chain '{obs.chain_id}' carried a mutated "
                "payload; the canonical exploit payload was not replayed, so the gate verdict "
                "is left unchanged."
            )
            return
        existing_gate = next((g for g in chain.gates if g.gate_id == obs.gate_id), None)
        if existing_gate is not None:
            if existing_gate.verdict == GateVerdict.BLOCKED:
                return
            if (
                existing_gate.verification_level == VerificationLevel.SANDBOX_CONFIRMED
                and existing_gate.verdict == GateVerdict.BYPASSED
            ):
                return
        if (
            self.blackboard.has_matching_sandbox_observation(
                obs.chain_id, obs.gate_id, GateVerdict.BLOCKED
            )
            is None
        ):
            return
        level = _verification_level_for_observation(obs)
        gate = _build_gate_from_observation(
            chain,
            obs,
            default_stage=KillChainStage.WAF_BYPASS,
            verdict=GateVerdict.BLOCKED,
            description=(
                f"Sandbox confirmed control gate '{obs.gate_id}' blocked execution "
                f"(round {obs.round_index})."
                if level == VerificationLevel.SANDBOX_CONFIRMED
                else f"Rule/twin sandbox evaluated control gate '{obs.gate_id}' as blocked "
                f"(round {obs.round_index})."
            ),
            verification_level=level,
        )
        self.blackboard.apply_verified_gate(obs.chain_id, gate, save_to_store=True)
        self.sync_cancelled_verifier_futures()

    def finalize_triggered_observation(
        self,
        obs: ExecutionObservation,
        task: VerificationTask,
    ) -> tuple[AttackChain | None, bool]:
        chain = self.blackboard.get_chain(obs.chain_id)
        if chain is None:
            return None, False
        level = _verification_level_for_observation(obs)
        gate = _build_gate_from_observation(
            chain,
            obs,
            default_stage=task.stage,
            verdict=GateVerdict.BYPASSED,
            description=(
                f"Sandbox confirmed exploit payload bypassed '{obs.gate_id}' "
                f"(round {obs.round_index})."
                if level == VerificationLevel.SANDBOX_CONFIRMED
                else f"Rule/twin sandbox evaluated exploit payload as bypassing '{obs.gate_id}' "
                f"(round {obs.round_index})."
            ),
            verification_level=level,
        )
        resolved_hyp = _resolve_triggered_hypothesis(obs, task, chain)
        updated_chain, _ = self.blackboard.apply_verified_gate(
            obs.chain_id,
            gate,
            save_to_store=True,
            exploit_hypothesis=resolved_hyp,
        )
        if task.kind == VerificationTaskKind.PIVOT_PROBE:
            return updated_chain, True
        remaining_uncertain = any(
            g.verdict in (GateVerdict.PARTIAL, GateVerdict.UNKNOWN)
            and not self.blackboard.has_active_tasks_for_gate(updated_chain.chain_id, g.gate_id)
            for g in updated_chain.gates
        )
        return updated_chain, remaining_uncertain

    def finalize_inconclusive_observation(self, obs: ExecutionObservation) -> None:
        self.deferred_blocked_obs.pop((obs.chain_id, obs.gate_id), None)
        chain = self.blackboard.get_chain(obs.chain_id)
        if chain is None or chain.status == ChainStatus.CLOSED:
            return
        existing_gate = next((g for g in chain.gates if g.gate_id == obs.gate_id), None)
        if (
            existing_gate is not None
            and existing_gate.verification_level == VerificationLevel.SANDBOX_CONFIRMED
        ):
            return
        gate = _build_gate_from_observation(
            chain,
            obs,
            default_stage=KillChainStage.WAF_BYPASS,
            verdict=GateVerdict.UNKNOWN,
            description=(
                f"Gate '{obs.gate_id}' remained inconclusive after round {obs.round_index}"
                + (f": {obs.error_message}" if obs.error_message else "")
            ),
            verification_level=VerificationLevel.STATIC_ANALYSIS,
        )
        self.blackboard.apply_verified_gate(obs.chain_id, gate, save_to_store=True)

    def dispatch_verifiers(self) -> None:
        self.sync_cancelled_verifier_futures()
        avail = self.coordinator.budget.max_concurrent_verifications - len(self.verifier_futures)
        if avail <= 0:
            return
        for task in self.blackboard.pop_next_pending_tasks(avail):
            queued_chain = self.blackboard.get_chain(task.chain_id)
            if queued_chain is None:
                self.blackboard.cancel_chain_tasks(
                    task.chain_id,
                    reason=f"Chain '{task.chain_id}' disappeared before verifier dispatch",
                    min_priority=1,
                )
                continue
            cancel_ev = self.blackboard.get_task_cancel_event(task.task_id)
            leased_version = self.blackboard.task_version(task.task_id)
            ver_fut = asyncio.create_task(
                asyncio.to_thread(
                    self.executor.execute_intent,
                    queued_chain,
                    task,
                    cancel_ev,
                    leased_version=leased_version,
                )
            )
            self.verifier_futures[ver_fut] = task

    def dispatch_strategist(self) -> None:
        if self.strategist is None or self.strategist_future is not None:
            return
        self.intents_before_turn = self.blackboard.intents_dispatched()
        if self.pending_observations:
            batch_obs = list(self.pending_observations)
            self.pending_observations.clear()
            self.active_reaction_tasks = {
                (o.chain_id, o.gate_id): o.task_id for o in batch_obs
            }
            self.strategist_turn_idx += 1
            self.strategist_future_kind = "react"
            self.strategist_future_key = f"strategist:react:{self.strategist_turn_idx}"
            self.strategist_future = asyncio.create_task(
                asyncio.to_thread(self.strategist.react_to_observations, batch_obs)
            )
        elif self.pending_initial_batches:
            next_batch = self.pending_initial_batches.pop(0)
            self.initial_batch_idx += 1
            self.strategist_future_kind = "initial"
            self.strategist_future_key = f"strategist:initial:{self.initial_batch_idx}"
            self.strategist_future = asyncio.create_task(
                asyncio.to_thread(
                    self.strategist.plan_initial,
                    next_batch,
                    probe_backed_ids=self.probe_backed_chain_ids,
                    supported_stages=self.supported_sandbox_stages,
                )
            )

    def is_idle(self) -> bool:
        return (
            not self.verifier_futures
            and self.strategist_future is None
            and not self.pending_observations
            and not self.pending_initial_batches
            and not self.blackboard.has_pending_tasks()
        )

    def reclaim_expired_leases(self) -> None:
        """Reclaim the intents whose lease expired while their worker never returned.

        An intent whose worker is still running is protected, so a slow worker
        can never be dispatched twice.
        """
        protected = {task.intent_id for task in self.verifier_futures.values()}
        reclaimed = self.blackboard.reclaim_expired_leases(protected=protected)
        if not reclaimed:
            return
        self.lease_reclaims += len(reclaimed)
        for intent in reclaimed:
            _logger.warning(
                "Intent lease expired and was reclaimed",
                extra={
                    "event": "collaboration.intent_lease_reclaimed",
                    "fields": {
                        "project_id": self.coordinator.project_id,
                        "intent_id": intent.intent_id,
                        "attempts": intent.attempts,
                        "status": intent.status.value,
                    },
                },
            )

    def plan_graph_wakeup(self) -> bool:
        """Wake the loop up when the security graph gained work worth another look.

        The wake-up is bounded: a graph that keeps changing cannot keep the loop
        alive forever, so the number of wake-ups is capped. When work is still
        waiting while the cap is exhausted, the loop records that it stopped
        because the wake-up budget ran out instead of idling out silently.
        """
        current = self.blackboard.graph_change_count()
        if current <= self.last_graph_change_count:
            return False
        self.last_graph_change_count = current
        open_chains = [
            chain for chain in self.blackboard.list_chains() if self._chain_needs_verification(chain)
        ]
        if not open_chains:
            return False
        if self.graph_wakeups >= self.max_graph_wakeups:
            self.graph_wakeup_exhausted = True
            return False
        batch = open_chains[: self.coordinator.max_chains_per_batch]
        self.graph_wakeups += 1
        if self.strategist is not None:
            self.pending_initial_batches.append(batch)
        else:
            intents_before = self.blackboard.intents_dispatched()
            self.det_strategist.plan_initial(
                batch,
                include_mitigated=self.include_mitigated,
            )
            self._note_planning_outcome(self.blackboard.intents_dispatched() - intents_before)
        _logger.info(
            "Intent loop woke up after a graph change",
            extra={
                "event": "collaboration.graph_wakeup",
                "fields": {
                    "project_id": self.coordinator.project_id,
                    "graph_wakeups": self.graph_wakeups,
                    "chains": len(batch),
                },
            },
        )
        return True

    def _note_planning_outcome(self, produced: int) -> None:
        """Record whether one planning round dispatched new intents.

        A round that dispatched at least one intent clears the zero-intent
        streak: the loop is making progress, so a later convergence must not be
        reported as a zero-intent completion.
        """
        if produced > 0:
            self.zero_intent_rounds = 0
        else:
            self.zero_intent_rounds += 1

    def check_coverage_delta(self) -> bool:
        """Update stall counter from blackboard coverage; return True if stalled."""
        sig = self.blackboard.coverage_signature()
        if any(cur > prev for cur, prev in zip(sig, self.last_coverage_signature, strict=True)):
            self.last_coverage_signature = sig
            self.stall_rounds = 0
            return False
        self.stall_rounds += 1
        if self.stall_rounds >= self.coordinator.budget.stall_round_limit:
            self.coverage_stalled = True
            return True
        return False

    def resolve_completion_reason(self) -> str:
        """Return why the intent loop stopped dispatching work."""
        if self.budget_exhausted_reason:
            return "budget_exhausted"
        if self.coverage_stalled:
            return "coverage_stall"
        if self.graph_wakeup_exhausted:
            return "graph_wakeup_exhausted"
        if self.zero_intent_rounds > 0:
            return "zero_intents"
        return "idle"

    async def wait_for_events(self) -> set[asyncio.Task[Any]] | None:
        remaining = self.deadline - time.monotonic()
        if remaining <= 0:
            self.budget_exhausted_reason = (
                f"Wall-clock budget of {self.coordinator.budget.max_wall_clock_seconds}s exceeded."
            )
            return None
        active_futures: set[asyncio.Task[Any]] = set(self.verifier_futures.keys())
        if self.strategist_future is not None:
            active_futures.add(self.strategist_future)
        done, _ = await asyncio.wait(
            active_futures,
            timeout=remaining,
            return_when=asyncio.FIRST_COMPLETED,
        )
        if not done:
            self.budget_exhausted_reason = (
                f"Wall-clock budget of {self.coordinator.budget.max_wall_clock_seconds}s exceeded."
            )
            return None
        return done

    def reconcile_reacted_deferred_blocks(self) -> None:
        for gate_key, reacted_task_id in list(self.active_reaction_tasks.items()):
            entry = self.deferred_blocked_obs.get(gate_key)
            if entry is None:
                continue
            deferred_obs, expected_ver = entry
            cid, gid = gate_key
            reacted_chain = self.blackboard.get_chain(cid)
            version_unchanged = self.blackboard.gate_version(cid, gid) == expected_ver
            if (
                reacted_chain is not None
                and (not reacted_chain.is_blocked or self.include_mitigated)
                and reacted_chain.status != ChainStatus.CLOSED
                and version_unchanged
            ):
                has_newer_pending = any(
                    (o.chain_id, o.gate_id) == gate_key for o in self.pending_observations
                )
                if (
                    deferred_obs.task_id == reacted_task_id
                    and not has_newer_pending
                    and not self.blackboard.has_active_tasks_for_gate(cid, gid)
                ):
                    self.deferred_blocked_obs.pop(gate_key, None)
                    self.finalize_blocked_observation(deferred_obs)
            else:
                self.deferred_blocked_obs.pop(gate_key, None)
        self.active_reaction_tasks.clear()

    def _record_strategist_traces(self, run_key: str) -> None:
        """Record one worker trace per strategist tool call in the exploration lineage."""
        run = self.agent_runs.get(run_key)
        if run is None:
            return
        intent_id = self.blackboard.record_exploration_agent_intent(run_key)
        if not intent_id:
            return
        for record in run.audit_log:
            self.blackboard.record_exploration_trace(
                intent_id,
                f"{run_key}:step-{record.step}",
                summary=f"{record.tool_name} on {run_key}",
                tool_name=record.tool_name,
                detail=f"{record.args_summary} -> {record.result_summary}",
            )

    def handle_strategist_completion(self, completed_fut: asyncio.Task[AgentRunResult]) -> None:
        produced = self.blackboard.intents_dispatched() - self.intents_before_turn
        # A turn that registered a new intent made progress; a turn that did
        # not is the programmatic end of the intent loop, not a stall.
        self._note_planning_outcome(produced)
        self.strategist_future = None
        finished_kind = self.strategist_future_kind
        run_key = self.strategist_future_key
        if not completed_fut.cancelled():
            try:
                self.agent_runs[run_key] = completed_fut.result()
            except Exception as exc:
                redacted_err = self.blackboard.redact_text(str(exc))
                self.errors.append(f"{run_key}: {redacted_err}")
                _logger.warning(
                    "Strategist agent error",
                    extra={
                        "event": "collaboration.strategist_error",
                        "fields": {"run_key": run_key, "error": redacted_err},
                    },
                )
        self._record_strategist_traces(run_key)
        # A graph change made *during* a planning turn by the strategist belongs
        # to that turn, unless a concurrent verifier worker modified the graph
        # while the strategist was in flight.
        if not getattr(self, "_worker_graph_changed_during_turn", False):
            self.last_graph_change_count = self.blackboard.graph_change_count()
        self._worker_graph_changed_during_turn = False
        if finished_kind == "react":
            self.reconcile_reacted_deferred_blocks()
        for ch in self.blackboard.list_chains():
            self.maybe_trigger_streaming_closure(ch)
        self.emit_progress(run_key)

    def handle_closure_observation(self, task: VerificationTask, obs: ExecutionObservation) -> None:
        with log_context(chain_id=task.chain_id):
            self._handle_closure_observation_in_context(task, obs)

    def _handle_closure_observation_in_context(
        self, task: VerificationTask, obs: ExecutionObservation
    ) -> None:
        opt_idx = int(task.probe_overrides.get("option_index", 0))
        remediation = _parse_remediation(task.probe_overrides.get("remediation"))
        if remediation is None:
            chain_opts = self.closure_options_by_chain.get(obs.chain_id, [])
            if 0 <= opt_idx < len(chain_opts):
                remediation = chain_opts[opt_idx]
        if remediation is not None:
            replay = obs.replay_result
            control_passed = obs.runtime_artifacts.get("control_passed")
            replay_ok = (
                True
                if replay is None
                else (
                    replay.probe_executed
                    and (replay.waf_blocked or not replay.sink_triggered)
                )
            )
            closed = (
                obs.outcome == ObservationOutcome.BLOCKED
                and bool(obs.evidences)
                and replay_ok
                and obs.runtime_artifacts.get("canonical_payload_match") is not False
                and control_passed is not False
            )
            if closed:
                try:
                    self.blackboard.mark_chain_closed(
                        obs.chain_id,
                        remediation,
                        obs.evidences,
                        save_to_store=True,
                        sandbox_tier=replay.sandbox_tier if replay is not None else None,
                    )
                except ValueError:
                    closed = False
            proof = ProofOfClosureResult(
                chain_id=obs.chain_id,
                remediation=remediation,
                closed=closed,
                replay_result=obs.replay_result,
                evidences=obs.evidences,
                control_passed=control_passed if isinstance(control_passed, bool) else None,
            )
            self.blackboard.record_closure_proof(proof)
            if closed:
                self.sync_cancelled_verifier_futures()
            else:
                self.schedule_next_closure_option(obs.chain_id)
        self.emit_progress(f"closure:{obs.chain_id}")

    def handle_gate_observation(self, task: VerificationTask, obs: ExecutionObservation) -> None:
        with log_context(chain_id=task.chain_id):
            self._handle_gate_observation_in_context(task, obs)

    def _handle_gate_observation_in_context(
        self, task: VerificationTask, obs: ExecutionObservation
    ) -> None:
        gate_key = (obs.chain_id, obs.gate_id)
        if obs.outcome == ObservationOutcome.TRIGGERED:
            self.deferred_blocked_obs.pop(gate_key, None)
            updated_chain, needs_wake = self.finalize_triggered_observation(obs, task)
            if updated_chain is not None:
                self.maybe_trigger_streaming_closure(updated_chain)
            if self.strategist is not None and needs_wake:
                self.pending_observations.append(obs)
        elif obs.outcome == ObservationOutcome.BLOCKED:
            if (
                self.strategist is None
                or obs.round_index >= self.coordinator.budget.max_rounds_per_gate
            ):
                self.deferred_blocked_obs.pop(gate_key, None)
                self.finalize_blocked_observation(obs)
            else:
                self.deferred_blocked_obs[gate_key] = (
                    obs,
                    self.blackboard.gate_version(obs.chain_id, obs.gate_id),
                )
                self.pending_observations.append(obs)
        else:
            inconc_count = self.blackboard.consecutive_inconclusive.get(gate_key, 0)
            if (
                self.strategist is None
                or inconc_count >= self.coordinator.budget.max_consecutive_inconclusive
                or obs.round_index >= self.coordinator.budget.max_rounds_per_gate
            ):
                self.finalize_inconclusive_observation(obs)
            else:
                self.pending_observations.append(obs)
        self.emit_progress(f"task:{task.task_id}")

    def handle_verifier_completion(self, done_fut: asyncio.Task[WorkerReceipt]) -> None:
        task = self.verifier_futures.pop(done_fut)
        with log_context(chain_id=task.chain_id):
            if done_fut.cancelled():
                # The worker was cancelled without returning a receipt: release
                # the lease so the intent does not stay RUNNING in the report.
                self.blackboard.fail_intent(task.intent_id)
                return
            if self.blackboard.is_task_cancelled(task.task_id):
                return
            try:
                receipt = done_fut.result()
            except Exception as exc:
                redacted_err = self.blackboard.redact_text(str(exc))
                self.errors.append(f"verifier:{task.task_id}: {redacted_err}")
                # The worker died without a receipt: release the lease instead of
                # leaving the intent stuck in RUNNING.
                self.blackboard.fail_intent(task.intent_id)
                _logger.warning(
                    "Verifier execution error",
                    extra={
                        "event": "collaboration.verifier_error",
                        "fields": {"task_id": task.task_id, "error": redacted_err},
                    },
                )
                return
            if not self.blackboard.apply_worker_receipt(receipt):
                # A stale receipt answers a superseded attempt: it must not write
                # an observation, because that observation belongs to an attempt
                # the board already reclaimed.
                _logger.warning(
                    "Stale worker receipt was rejected",
                    extra={
                        "event": "collaboration.stale_receipt",
                        "fields": {
                            "project_id": self.coordinator.project_id,
                            "task_id": task.task_id,
                        },
                    },
                )
                return
            obs = receipt.observation
            if obs is None:
                self.errors.append(
                    f"verifier:{task.task_id}: worker receipt carried no observation."
                )
                return
            if not self.blackboard.record_observation(obs):
                return
            graph_before = self.blackboard.graph_change_count()
            if task.kind == VerificationTaskKind.CLOSURE_REGRESSION:
                self.handle_closure_observation(task, obs)
            else:
                self.handle_gate_observation(task, obs)
            if (
                self.strategist_future is not None
                and self.blackboard.graph_change_count() > graph_before
            ):
                self._worker_graph_changed_during_turn = True

    def cancel_pending_futures(self) -> None:
        """Cancel any in-flight verifier or strategist tasks during cleanup."""
        for fut in list(self.verifier_futures):
            if not fut.done():
                fut.cancel()
        if self.strategist_future is not None and not self.strategist_future.done():
            self.strategist_future.cancel()

    def process_done_futures(self, done: set[asyncio.Task[Any]]) -> None:
        for done_fut in done:
            if self.strategist_future is not None and done_fut is self.strategist_future:
                self.handle_strategist_completion(cast(asyncio.Task[AgentRunResult], done_fut))
            elif done_fut in self.verifier_futures:
                self.handle_verifier_completion(cast(asyncio.Task[WorkerReceipt], done_fut))

    def cancel_in_flight_work(self, reason: str) -> None:
        """Cancel in-flight futures and pending/running blackboard intents, releasing leases."""
        for fut, task in list(self.verifier_futures.items()):
            self.blackboard.cancel_chain_tasks(
                task.chain_id,
                reason=reason,
                min_priority=1,
            )
            if not fut.done():
                fut.cancel()
        if self.strategist_future is not None and not self.strategist_future.done():
            self.strategist_future.cancel()
        for chain in self.blackboard.list_chains():
            self.blackboard.cancel_chain_tasks(
                chain.chain_id,
                reason=reason,
                min_priority=1,
            )
        self.cancel_pending_futures()

    def handle_budget_exhaustion(self) -> None:
        _logger.warning(
            "Collaboration budget exhausted",
            extra={
                "event": "collaboration.budget_exhausted",
                "fields": {
                    "project_id": self.coordinator.project_id,
                    "reason": self.budget_exhausted_reason,
                },
            },
        )
        self.cancel_in_flight_work(self.budget_exhausted_reason or "Wall-clock budget exceeded.")

    def flush_deferred_blocked_observations(self) -> None:
        for gate_key, (deferred_obs, expected_ver) in list(self.deferred_blocked_obs.items()):
            self.deferred_blocked_obs.pop(gate_key, None)
            cid, gid = gate_key
            flushed_chain = self.blackboard.get_chain(cid)
            if (
                flushed_chain is not None
                and (not flushed_chain.is_blocked or self.include_mitigated)
                and flushed_chain.status != ChainStatus.CLOSED
                and self.blackboard.gate_version(cid, gid) == expected_ver
            ):
                self.finalize_blocked_observation(deferred_obs)

    def build_report(self) -> CollaborationReport:
        observations = self.blackboard.snapshot_observations()
        preflight_rejections = self.blackboard.snapshot_preflight_rejections()
        sandbox_backend = resolve_sandbox_backend(self.coordinator.sandbox)
        telemetry = _compute_collaboration_telemetry(
            elapsed_ms=(time.perf_counter() - self.run_started) * 1000.0,
            agent_runs=self.agent_runs,
            observations=observations,
            preflight_rejections=len(preflight_rejections),
            sandbox_backend=sandbox_backend,
        )
        _logger.info(
            "Collaboration loop completed",
            extra={
                "event": "collaboration.complete",
                "fields": {
                    "project_id": self.coordinator.project_id,
                    "tasks": len(self.blackboard.snapshot_tasks()),
                    "observations": len(observations),
                    "probes_sent": telemetry.probes_sent,
                    "waf_triggered": telemetry.waf_triggered,
                    "wasted_probes": telemetry.wasted_probes,
                    "unexecuted_probes": telemetry.unexecuted_probes,
                    "preflight_rejections": telemetry.preflight_rejections,
                    "sandbox_backend": telemetry.sandbox_backend,
                    "total_tokens": telemetry.total_tokens,
                    "elapsed_ms": telemetry.elapsed_ms,
                    "errors": len(self.errors),
                },
            },
        )
        return CollaborationReport(
            chains=tuple(self.blackboard.list_chains()),
            tasks=self.blackboard.snapshot_tasks(),
            observations=observations,
            cancelled_task_ids=self.blackboard.snapshot_cancelled_task_ids(),
            closure_proofs=self.blackboard.snapshot_closure_proofs(),
            agent_runs=self.agent_runs,
            rounds_by_gate=self.blackboard.snapshot_rounds_by_gate(),
            budget_exhausted_reason=self.budget_exhausted_reason,
            errors=tuple(self.errors),
            telemetry=telemetry,
            preflight_rejections=preflight_rejections,
            completion_reason=self.completion_reason,
        )


def _sandbox_receipt_resolver(
    sandbox: VerificationSandbox | None,
) -> Callable[[str], str | None] | None:
    """Return the receipt resolver exposed by a receipt-recording sandbox.

    Only the live sandbox records HTTP receipts. When it does, the
    collaboration blackboard can prove that a receipt-backed gate verdict
    really quotes the recorded exchange.
    """
    factory = getattr(sandbox, "receipt_resolver", None)
    if not callable(factory):
        return None
    resolver = factory()
    return resolver if callable(resolver) else None


class AsyncCollaborationCoordinator:
    """Event-driven async coordinator orchestrating ThreatStrategistAgent and VerificationExecutorAgent."""

    def __init__(
        self,
        store: GraphStore,
        project_id: str = "default",
        sandbox: VerificationSandbox | None = None,
        llm_client: LLMClient | None = None,
        workspace_root: str | Path = ".",
        allowed_roots: Sequence[str | Path] | None = None,
        budget: CollaborationBudget | None = None,
        agent_budget: AgentBudget | None = None,
        min_confidence: float = 0.75,
        max_local_retries: int = 1,
        deduction_engine: WallbreakerDeductionEngine | None = None,
        auto_close: bool = False,
        closure_planner: MinimalCostClosurePlanner | None = None,
        max_chains_per_batch: int = 4,
        on_progress: Callable[[dict[str, Any]], None] | None = None,
        exploration: ExplorationGraph | None = None,
        reusable_gate_keys: Sequence[tuple[str, str]] = (),
    ) -> None:
        self.store = store
        self.project_id = project_id
        self.sandbox = sandbox
        self.llm_client = llm_client
        self.workspace_root = Path(workspace_root)
        self.allowed_roots = tuple(allowed_roots) if allowed_roots is not None else ()
        self.budget = budget if budget is not None else CollaborationBudget()
        self.agent_budget = agent_budget
        self.min_confidence = min_confidence
        self.max_local_retries = max(0, max_local_retries)
        self._engine = deduction_engine or WallbreakerDeductionEngine(min_confidence=min_confidence)
        self.auto_close = auto_close
        self._closure_planner = closure_planner or MinimalCostClosurePlanner()
        self.max_chains_per_batch = max(1, max_chains_per_batch)
        self.on_progress = on_progress
        self.exploration = exploration
        self.reusable_gate_keys: tuple[tuple[str, str], ...] = tuple(reusable_gate_keys)

    @property
    def deduction_engine(self) -> WallbreakerDeductionEngine:
        """Return the underlying P1->P2->P3 deduction engine."""
        return self._engine

    @property
    def closure_planner(self) -> MinimalCostClosurePlanner:
        """Return the closure planner used for Stage 4 streaming remediation."""
        return self._closure_planner

    def run_sync(
        self,
        anchor_node_id: str | None = None,
        initial_chains: Sequence[AttackChain] | None = None,
        *,
        include_mitigated: bool = False,
        additional_chains: Sequence[AttackChain] | None = None,
    ) -> CollaborationReport:
        """Synchronous wrapper executing ``run()`` cleanly even inside an active event loop."""
        try:
            asyncio.get_running_loop()
        except RuntimeError:
            return asyncio.run(
                self.run(
                    anchor_node_id=anchor_node_id,
                    initial_chains=initial_chains,
                    include_mitigated=include_mitigated,
                    additional_chains=additional_chains,
                )
            )

        report_holder: list[CollaborationReport] = []
        error_holder: list[BaseException] = []

        def _runner() -> None:
            try:
                report_holder.append(
                    asyncio.run(
                        self.run(
                            anchor_node_id=anchor_node_id,
                            initial_chains=initial_chains,
                            include_mitigated=include_mitigated,
                            additional_chains=additional_chains,
                        )
                    )
                )
            except Exception as exc:  # pragma: no cover - propagated below
                error_holder.append(exc)

        thread = threading.Thread(target=_runner, daemon=True)
        thread.start()
        thread.join()
        if error_holder:
            raise error_holder[0]
        return report_holder[0]

    def _create_session(self, *, include_mitigated: bool = False) -> _CoordinatorSession:
        redactor = RegexRedactor()
        receipt_resolver = _sandbox_receipt_resolver(self.sandbox)
        blackboard = CollaborationBlackboard(
            store=self.store,
            project_id=self.project_id,
            budget=self.budget,
            redactor=redactor,
            include_mitigated=include_mitigated,
            exploration=self.exploration,
            workspace_root=self.workspace_root,
            allowed_roots=self.allowed_roots,
            reusable_gate_keys=self.reusable_gate_keys,
            receipt_resolver=receipt_resolver,
        )
        executor = VerificationExecutorAgent(
            sandbox=self.sandbox,
            redactor=redactor,
            max_local_retries=self.max_local_retries,
        )
        strategist = (
            ThreatStrategistAgent(
                llm_client=self.llm_client,
                blackboard=blackboard,
                workspace_root=self.workspace_root,
                allowed_roots=self.allowed_roots,
                agent_budget=self.agent_budget,
                redactor=redactor,
                deduction_engine=self._engine,
                max_chains_per_batch=self.max_chains_per_batch,
            )
            if self.llm_client is not None
            else None
        )
        supported_stages = getattr(self.sandbox, "supported_stages", None)
        det_strategist = DeterministicStrategist(
            blackboard,
            supported_stages=supported_stages if isinstance(supported_stages, frozenset) else None,
        )
        return _CoordinatorSession(
            coordinator=self,
            blackboard=blackboard,
            executor=executor,
            strategist=strategist,
            det_strategist=det_strategist,
            run_started=time.perf_counter(),
            deadline=time.monotonic() + self.budget.max_wall_clock_seconds,
            max_graph_wakeups=self.budget.max_graph_wakeups,
        )

    async def run(
        self,
        anchor_node_id: str | None = None,
        initial_chains: Sequence[AttackChain] | None = None,
        *,
        include_mitigated: bool = False,
        additional_chains: Sequence[AttackChain] | None = None,
    ) -> CollaborationReport:
        """Execute explicit-FSM blackboard collaboration loop bounded by ``self.budget``."""
        effective_run_id = current_log_context().get("run_id") or f"run-{uuid.uuid4().hex[:12]}"
        with log_context(project_id=self.project_id, run_id=effective_run_id):
            session = self._create_session(include_mitigated=include_mitigated)
            try:
                seeded_chains, uncertain_chains = session.seed_chains(
                    anchor_node_id,
                    initial_chains,
                    include_mitigated=include_mitigated,
                    additional_chains=additional_chains,
                )
                # The seeded chains are the starting point, not a wake-up trigger:
                # the graph-change counter and coverage baseline start from them.
                session.last_graph_change_count = session.blackboard.graph_change_count()
                session.last_coverage_signature = session.blackboard.coverage_signature()

                session.transition(CollaborationPhase.INITIAL_PLANNING)
                await session.run_initial_planning(seeded_chains, uncertain_chains)
                session.transition(CollaborationPhase.DISPATCHING)

                while session.phase == CollaborationPhase.DISPATCHING:
                    session.reclaim_expired_leases()
                    session.dispatch_verifiers()
                    session.dispatch_strategist()
                    if session.is_idle():
                        if session.plan_graph_wakeup():
                            continue
                        session.completion_reason = session.resolve_completion_reason()
                        session.transition(CollaborationPhase.FINALIZING)
                        break
                    session.transition(CollaborationPhase.WAITING)
                    done = await session.wait_for_events()
                    if done is None:
                        session.transition(CollaborationPhase.HANDLING_BUDGET)
                        session.handle_budget_exhaustion()
                        session.completion_reason = session.resolve_completion_reason()
                        session.transition(CollaborationPhase.FINALIZING)
                        break
                    session.transition(CollaborationPhase.PROCESSING_EVENTS)
                    had_worker_event = any(f in session.verifier_futures for f in done)
                    session.process_done_futures(done)
                    session.transition(CollaborationPhase.DISPATCHING)
                    if had_worker_event and session.check_coverage_delta():
                        session.cancel_in_flight_work(
                            f"Coverage stall brake triggered after {session.stall_rounds} "
                            "rounds without new coverage."
                        )
                        session.completion_reason = session.resolve_completion_reason()
                        session.transition(CollaborationPhase.FINALIZING)
                        break

                session.flush_deferred_blocked_observations()
                session.transition(CollaborationPhase.COMPLETED)
                return session.build_report()
            finally:
                session.cancel_pending_futures()


__all__ = [
    "COLLABORATION_TRANSITIONS",
    "AsyncCollaborationCoordinator",
    "CollaborationBlackboard",
    "CollaborationPhase",
    "CollaborationReport",
    "CollaborationTelemetry",
    "DeterministicStrategist",
    "ThreatStrategistAgent",
    "VerificationExecutorAgent",
]
