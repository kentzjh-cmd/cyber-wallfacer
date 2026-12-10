"""Thread-safe shared blackboard for dual-agent collaboration."""

from __future__ import annotations

import threading
from collections.abc import Sequence
from typing import Any

from wallfacer.agentcore import (
    AgentGuardrailError,
    Redactor,
    RegexRedactor,
    ToolInputError,
    enforce_verdict_evidence,
)
from wallfacer.deduction.context_compiler import VerificationContextCompiler
from wallfacer.graph import GraphStore
from wallfacer.models import (
    AttackChain,
    ChainStatus,
    CollaborationBudget,
    ControlGate,
    ControlLayer,
    Evidence,
    ExecutionObservation,
    ExploitHypothesis,
    GateVerdict,
    KillChainStage,
    ObservationOutcome,
    ProofOfClosureResult,
    RemediationOption,
    VerificationContext,
    VerificationLevel,
    VerificationTask,
    VerificationTaskKind,
    VerificationTaskStatus,
)
from wallfacer.observability import get_logger

_logger = get_logger(__name__)

_STAGE_PRIORITY_ORDER: dict[KillChainStage, int] = {
    KillChainStage.OBJECTIVE_IMPACT: 0,
    KillChainStage.LATERAL_MOVEMENT: 1,
    KillChainStage.EDR_EVASION: 2,
    KillChainStage.PERSISTENCE: 3,
    KillChainStage.PRIVILEGE_ESCALATION: 4,
    KillChainStage.INITIAL_ACCESS: 5,
    KillChainStage.WAF_BYPASS: 6,
    KillChainStage.PERIMETER_EXPOSURE: 7,
}


def _clone_gate(gate: ControlGate) -> ControlGate:
    return ControlGate(
        gate_id=gate.gate_id,
        layer=gate.layer,
        description=gate.description,
        verdict=gate.verdict,
        evidences=list(gate.evidences),
        stage=gate.stage,
        priority=gate.priority,
        node_id=gate.node_id,
        verification_level=gate.verification_level,
        confidence=gate.confidence,
        applicability=gate.applicability,
        detection_coverage=gate.detection_coverage,
    )


def _clone_chain(chain: AttackChain) -> AttackChain:
    return AttackChain(
        chain_id=chain.chain_id,
        target_node_id=chain.target_node_id,
        path_node_ids=list(chain.path_node_ids),
        gates=[_clone_gate(g) for g in chain.gates],
        status=chain.status,
        remediations=list(chain.remediations),
        project_id=chain.project_id,
        anchor_node_id=chain.anchor_node_id,
        exploit_hypothesis=chain.exploit_hypothesis,
        blast_radius_node_ids=list(chain.blast_radius_node_ids),
        verification_level=chain.verification_level,
        closure_evidences=list(chain.closure_evidences),
        crown_jewel_ids=list(chain.crown_jewel_ids),
        impact_level=chain.impact_level,
    )


def _serialize_remediation(option: RemediationOption) -> dict[str, Any]:
    return {
        "layer": option.layer.value,
        "title": option.title,
        "action_type": option.action_type,
        "estimated_cost": option.estimated_cost,
        "patch_preview": option.patch_preview,
        "target_stage": option.target_stage.value if option.target_stage else None,
        "time_to_apply": option.time_to_apply,
    }


def _parse_remediation(raw: Any) -> RemediationOption | None:
    if isinstance(raw, RemediationOption):
        return raw
    if not isinstance(raw, dict):
        return None
    try:
        target_raw = raw.get("target_stage")
        return RemediationOption(
            layer=ControlLayer(str(raw["layer"]).strip()),
            title=str(raw["title"]).strip(),
            action_type=str(raw["action_type"]).strip(),
            estimated_cost=str(raw.get("estimated_cost", "medium")),
            patch_preview=str(raw.get("patch_preview", "")),
            target_stage=KillChainStage(str(target_raw).strip()) if target_raw else None,
            time_to_apply=str(raw.get("time_to_apply", "minutes")),
        )
    except (KeyError, TypeError, ValueError):
        return None


class CollaborationBlackboard:
    """Thread-safe shared blackboard coordinating ThreatStrategistAgent and VerificationExecutorAgent."""

    def __init__(
        self,
        store: GraphStore,
        project_id: str = "default",
        budget: CollaborationBudget | None = None,
        redactor: Redactor | None = None,
        max_expanded_anchors: int = 8,
        context_compiler: VerificationContextCompiler | None = None,
        include_mitigated: bool = False,
    ) -> None:
        self._store = store
        self._project_id = project_id
        self._budget = budget if budget is not None else CollaborationBudget()
        self._redactor: Redactor = redactor if redactor is not None else RegexRedactor()
        self._context_compiler = (
            context_compiler if context_compiler is not None else VerificationContextCompiler()
        )
        self._include_mitigated = include_mitigated
        self._lock = threading.RLock()
        self.chains: dict[str, AttackChain] = {}
        self.tasks: dict[str, VerificationTask] = {}
        self._task_order: dict[str, int] = {}
        self._task_cancel_events: dict[str, threading.Event] = {}
        self._seq = 0
        self._cancelled_in_flight: set[str] = set()
        self.observations: list[ExecutionObservation] = []
        self._obs_by_gate: dict[tuple[str, str], list[ExecutionObservation]] = {}
        self._gate_versions: dict[tuple[str, str], int] = {}
        self._contexts: dict[str, VerificationContext] = {}
        self._preflight_rejections: list[dict[str, Any]] = []
        self._closure_proofs: list[ProofOfClosureResult] = []
        self.rounds_by_gate: dict[tuple[str, str], int] = {}
        self.consecutive_inconclusive: dict[tuple[str, str], int] = {}
        self.cancelled_task_ids: list[str] = []
        self.cancellation_reasons: dict[str, str] = {}
        self.expanded_anchors: list[str] = []
        self.max_expanded_anchors = max(1, max_expanded_anchors)

    @property
    def project_id(self) -> str:
        return self._project_id

    @property
    def store(self) -> GraphStore:
        return self._store

    @property
    def budget(self) -> CollaborationBudget:
        return self._budget

    def register_chain(self, chain: AttackChain) -> AttackChain:
        """Register or replace an AttackChain tracked on the blackboard."""
        with self._lock:
            stored = _clone_chain(chain)
            self.chains[chain.chain_id] = stored
            self._contexts.pop(chain.chain_id, None)
            return _clone_chain(stored)

    def get_chain(self, chain_id: str) -> AttackChain | None:
        """Return an isolated snapshot of the tracked AttackChain for ``chain_id``, if any."""
        with self._lock:
            chain = self.chains.get(chain_id)
            return _clone_chain(chain) if chain is not None else None

    def get_verification_context(self, chain_id: str) -> VerificationContext | None:
        """Return cached or freshly compiled ``VerificationContext`` for ``chain_id``."""
        with self._lock:
            cached = self._contexts.get(chain_id)
            if cached is not None:
                return cached
            chain = self.chains.get(chain_id)
            if chain is None:
                return None
            compiled = self._context_compiler.compile(
                self._store, chain, project_id=self._project_id
            )
            self._contexts[chain_id] = compiled
            return compiled

    def get_gate_observations(
        self, chain_id: str, gate_id: str
    ) -> tuple[ExecutionObservation, ...]:
        """Return chronological ExecutionObservations recorded for ``(chain_id, gate_id)``."""
        with self._lock:
            return tuple(self._obs_by_gate.get((chain_id, gate_id), ()))

    def record_preflight_rejection(
        self, chain_id: str, gate_id: str, reason_code: str, message: str
    ) -> None:
        """Record a pre-flight validation rejection for audit telemetry."""
        with self._lock:
            self._preflight_rejections.append(
                {
                    "chain_id": chain_id,
                    "gate_id": gate_id,
                    "reason_code": reason_code,
                    "message": self._redactor.redact_text(message),
                }
            )

    def snapshot_preflight_rejections(self) -> tuple[dict[str, Any], ...]:
        """Return recorded pre-flight rejections in chronological order."""
        with self._lock:
            return tuple(dict(item) for item in self._preflight_rejections)

    def get_task(self, task_id: str) -> VerificationTask | None:
        """Return the tracked VerificationTask for ``task_id``, if any."""
        with self._lock:
            return self.tasks.get(task_id)

    def get_task_cancel_event(self, task_id: str) -> threading.Event | None:
        """Return the cooperative cancellation event bound to ``task_id``, if any."""
        with self._lock:
            return self._task_cancel_events.get(task_id)

    def gate_version(self, chain_id: str, gate_id: str) -> int:
        """Return the monotonic mutation version counter for ``(chain_id, gate_id)``."""
        with self._lock:
            return self._gate_versions.get((chain_id, gate_id), 0)

    def list_chains(self) -> list[AttackChain]:
        """Return isolated snapshots of all registered chains sorted by ``chain_id``."""
        with self._lock:
            return [_clone_chain(self.chains[cid]) for cid in sorted(self.chains)]

    def try_mark_anchor_expanded(self, anchor_node_id: str) -> bool:
        """Reserve an expansion slot for ``anchor_node_id`` if within bounds."""
        with self._lock:
            if anchor_node_id in self.expanded_anchors:
                return False
            if len(self.expanded_anchors) >= self.max_expanded_anchors:
                return False
            self.expanded_anchors.append(anchor_node_id)
            return True

    def enqueue_task(
        self,
        chain_id: str,
        gate_id: str,
        stage: KillChainStage = KillChainStage.WAF_BYPASS,
        kind: VerificationTaskKind = VerificationTaskKind.GATE_VERIFY,
        hypothesis: ExploitHypothesis | None = None,
        priority: int | None = None,
        rationale: str = "",
        probe_overrides: dict[str, Any] | None = None,
    ) -> VerificationTask:
        """Enqueue a verification task enforcing chain, gate-round, and global budgets."""
        with self._lock:
            chain = self.chains.get(chain_id)
            if chain is None:
                raise ToolInputError(
                    f"AttackChain '{chain_id}' is not registered on collaboration blackboard."
                )
            target_gate = next((g for g in chain.gates if g.gate_id == gate_id), None)
            allow_mitigated_gate = (
                self._include_mitigated
                and kind != VerificationTaskKind.CLOSURE_REGRESSION
                and target_gate is not None
                and target_gate.verdict in (GateVerdict.PARTIAL, GateVerdict.UNKNOWN)
            )
            if chain.is_blocked and not allow_mitigated_gate:
                broken_name = chain.broken_stage.value if chain.broken_stage else "blocked"
                raise ToolInputError(
                    f"AttackChain '{chain_id}' is already blocked at stage '{broken_name}'; "
                    "cannot enqueue additional verification tasks."
                )
            if chain.status == ChainStatus.CLOSED:
                raise ToolInputError(
                    f"AttackChain '{chain_id}' is already closed; "
                    "cannot enqueue additional verification tasks."
                )
            if len(self.tasks) >= self._budget.max_total_tasks:
                raise ToolInputError(
                    f"Global task budget exhausted ({len(self.tasks)} >= {self._budget.max_total_tasks})."
                )
            gate_key = (chain_id, gate_id)
            next_round = self.rounds_by_gate.get(gate_key, 0) + 1
            if next_round > self._budget.max_rounds_per_gate:
                raise ToolInputError(
                    f"Per-gate round budget exhausted for ({chain_id}, {gate_id}): "
                    f"{next_round} > {self._budget.max_rounds_per_gate}."
                )
            effective_priority = priority if priority is not None else stage.default_priority
            if effective_priority < 1:
                raise ToolInputError(
                    f"VerificationTask priority must be >= 1, got {effective_priority!r}."
                )

            self._seq += 1
            task_id = f"task-{self._seq:04d}"
            cleaned_hypothesis = self._redact_hypothesis(hypothesis)
            cleaned_overrides = (
                self._redactor.redact_mapping(probe_overrides) if probe_overrides else {}
            )
            task = VerificationTask(
                task_id=task_id,
                chain_id=chain_id,
                gate_id=gate_id,
                stage=stage,
                kind=kind,
                hypothesis=cleaned_hypothesis,
                round_index=next_round,
                priority=effective_priority,
                rationale=self._redactor.redact_text(rationale),
                probe_overrides=cleaned_overrides,
                status=VerificationTaskStatus.PENDING,
                project_id=self._project_id,
            )
            self.tasks[task_id] = task
            self._task_order[task_id] = self._seq
            self._task_cancel_events[task_id] = threading.Event()
            self.rounds_by_gate[gate_key] = next_round
            return task

    def _redact_hypothesis(self, hyp: ExploitHypothesis | None) -> ExploitHypothesis | None:
        if hyp is None:
            return None
        return ExploitHypothesis(
            vuln_type=self._redactor.redact_text(hyp.vuln_type),
            vector=self._redactor.redact_text(hyp.vector),
            entry_point=self._redactor.redact_text(hyp.entry_point),
            minimal_payload=self._redactor.redact_text(hyp.minimal_payload),
            expected_indicator=self._redactor.redact_text(hyp.expected_indicator),
        )

    def has_pending_tasks(self) -> bool:
        """Return True if any queued task remains in PENDING status."""
        with self._lock:
            return any(t.status == VerificationTaskStatus.PENDING for t in self.tasks.values())

    def has_active_tasks_for_gate(self, chain_id: str, gate_id: str) -> bool:
        """Return True if a task for ``(chain_id, gate_id)`` is PENDING or RUNNING."""
        with self._lock:
            return any(
                t.chain_id == chain_id
                and t.gate_id == gate_id
                and t.status in (VerificationTaskStatus.PENDING, VerificationTaskStatus.RUNNING)
                for t in self.tasks.values()
            )

    def pop_next_pending_tasks(self, limit: int) -> list[VerificationTask]:
        """Claim up to ``limit`` highest-priority PENDING tasks, auto-pruning blocked chains."""
        if limit <= 0:
            return []
        with self._lock:
            pending = [
                t for t in self.tasks.values() if t.status == VerificationTaskStatus.PENDING
            ]
            pending.sort(
                key=lambda t: (
                    t.priority if t.priority is not None else t.stage.default_priority,
                    _STAGE_PRIORITY_ORDER[t.stage],
                    t.round_index,
                    self._task_order.get(t.task_id, 0),
                )
            )
            claimed: list[VerificationTask] = []
            for task in pending:
                chain = self.chains.get(task.chain_id)
                task_priority = (
                    task.priority if task.priority is not None else task.stage.default_priority
                )
                if chain is not None and chain.status == ChainStatus.CLOSED:
                    self._cancel_single_task_locked(
                        task,
                        reason=f"Chain '{chain.chain_id}' already CLOSED",
                    )
                    continue
                if chain is not None and chain.is_blocked:
                    broken_pri = self._broken_priority(chain)
                    target_gate = next((g for g in chain.gates if g.gate_id == task.gate_id), None)
                    gate_already_blocked = (
                        target_gate is not None and target_gate.verdict == GateVerdict.BLOCKED
                    )
                    if gate_already_blocked or (
                        not self._include_mitigated and broken_pri <= task_priority
                    ):
                        self._cancel_single_task_locked(
                            task,
                            reason=f"Pruned by blocked gate (priority {broken_pri})",
                        )
                        continue
                task.status = VerificationTaskStatus.RUNNING
                claimed.append(task)
                if len(claimed) >= limit:
                    break
            return claimed

    @staticmethod
    def _broken_priority(chain: AttackChain) -> int:
        blocked_priorities = [
            g.priority if g.priority is not None else g.stage.default_priority
            for g in chain.gates
            if g.verdict == GateVerdict.BLOCKED
        ]
        return min(blocked_priorities) if blocked_priorities else 1

    def _cancel_single_task_locked(self, task: VerificationTask, reason: str) -> bool:
        if task.status in (
            VerificationTaskStatus.CANCELLED,
            VerificationTaskStatus.COMPLETED,
            VerificationTaskStatus.FAILED,
        ):
            return False
        was_running = task.status == VerificationTaskStatus.RUNNING
        task.status = VerificationTaskStatus.CANCELLED
        cancel_ev = self._task_cancel_events.get(task.task_id)
        if cancel_ev is not None:
            cancel_ev.set()
        if was_running:
            self._cancelled_in_flight.add(task.task_id)
        if task.task_id not in self.cancelled_task_ids:
            self.cancelled_task_ids.append(task.task_id)
        self.cancellation_reasons[task.task_id] = self._redactor.redact_text(reason)
        return True

    def cancel_chain_tasks(
        self,
        chain_id: str,
        reason: str,
        min_priority: int = 1,
    ) -> list[str]:
        """Cancel PENDING or RUNNING tasks on ``chain_id`` with ``priority >= min_priority``."""
        with self._lock:
            newly_cancelled: list[str] = []
            ordered_tasks = sorted(
                self.tasks.values(), key=lambda t: self._task_order.get(t.task_id, 0)
            )
            for task in ordered_tasks:
                if task.chain_id != chain_id:
                    continue
                task_priority = (
                    task.priority if task.priority is not None else task.stage.default_priority
                )
                if task_priority < min_priority:
                    continue
                if self._cancel_single_task_locked(task, reason=reason):
                    newly_cancelled.append(task.task_id)
            return newly_cancelled

    def is_task_cancelled(self, task_id: str) -> bool:
        """Return True if ``task_id`` has been cancelled."""
        with self._lock:
            task = self.tasks.get(task_id)
            if task is not None and task.status == VerificationTaskStatus.CANCELLED:
                return True
            return task_id in self._cancelled_in_flight

    def record_observation(self, obs: ExecutionObservation) -> bool:
        """Persist a Verifier observation unless its task was already cancelled."""
        with self._lock:
            task = self.tasks.get(obs.task_id)
            if task is not None and (
                task.status == VerificationTaskStatus.CANCELLED
                or obs.task_id in self._cancelled_in_flight
            ):
                return False
            if task is not None:
                task.status = (
                    VerificationTaskStatus.FAILED
                    if obs.outcome == ObservationOutcome.ENV_ERROR
                    else VerificationTaskStatus.COMPLETED
                )
            self.observations.append(obs)
            if task is None or task.kind != VerificationTaskKind.CLOSURE_REGRESSION:
                gate_key = (obs.chain_id, obs.gate_id)
                self._obs_by_gate.setdefault(gate_key, []).append(obs)
                if obs.outcome in (ObservationOutcome.INCONCLUSIVE, ObservationOutcome.ENV_ERROR):
                    self.consecutive_inconclusive[gate_key] = (
                        self.consecutive_inconclusive.get(gate_key, 0) + 1
                    )
                else:
                    self.consecutive_inconclusive[gate_key] = 0
            return True

    @staticmethod
    def _is_canonical_block_evidence(obs: ExecutionObservation) -> bool:
        """Return True when a BLOCKED observation is attributable to the canonical exploit.

        A probe carrying a mutated payload (an encoding variant, or an
        agent-proposed candidate exploit) can be rejected by the control gate, but
        that only proves the mutation was blocked.  Only a probe that replayed the
        chain's canonical exploit payload may settle the gate as blocked.
        """
        return obs.runtime_artifacts.get("canonical_payload_match") is not False

    def has_matching_sandbox_observation(
        self,
        chain_id: str,
        gate_id: str,
        verdict: GateVerdict,
    ) -> ExecutionObservation | None:
        """Return latest valid ExecutionObservation justifying ``verdict`` without stale overrides."""
        with self._lock:
            candidates = self._obs_by_gate.get((chain_id, gate_id), [])
            effective = [
                obs
                for obs in candidates
                if obs.outcome in (ObservationOutcome.TRIGGERED, ObservationOutcome.BLOCKED)
                and obs.evidences
            ]
            if not effective:
                return None
            if verdict == GateVerdict.BYPASSED:
                for obs in reversed(effective):
                    if obs.outcome == ObservationOutcome.TRIGGERED:
                        return obs
                return None
            if verdict == GateVerdict.BLOCKED:
                # Never allow an earlier BLOCKED observation to overwrite a proven TRIGGERED bypass.
                if any(obs.outcome == ObservationOutcome.TRIGGERED for obs in effective):
                    return None
                if effective[-1].outcome != ObservationOutcome.BLOCKED:
                    return None
                attributable = [
                    obs
                    for obs in effective
                    if obs.outcome == ObservationOutcome.BLOCKED
                    and self._is_canonical_block_evidence(obs)
                ]
                if not attributable:
                    return None
                return attributable[-1]
            return None

    def redact_text(self, text: str) -> str:
        """Mask secrets in arbitrary diagnostic or exception text using the blackboard redactor."""
        return self._redactor.redact_text(text)

    def apply_verified_gate(
        self,
        chain_id: str,
        gate: ControlGate,
        save_to_store: bool = True,
        exploit_hypothesis: ExploitHypothesis | None = None,
    ) -> tuple[AttackChain, list[str]]:
        """Apply an evidence-verified ControlGate update and prune blocked chains."""
        enforce_verdict_evidence(gate)
        ver_rank = {
            VerificationLevel.LLM_DEDUCED: 0,
            VerificationLevel.STATIC_ANALYSIS: 1,
            VerificationLevel.SANDBOX_CONFIRMED: 2,
        }
        with self._lock:
            chain = self.chains.get(chain_id)
            if chain is None:
                raise ToolInputError(
                    f"AttackChain '{chain_id}' is not registered on collaboration blackboard."
                )
            if chain.status == ChainStatus.CLOSED:
                raise AgentGuardrailError(
                    f"Cannot mutate gate '{gate.gate_id}' on CLOSED AttackChain '{chain_id}'."
                )
            incoming_gate = _clone_gate(gate)
            replaced = False
            for idx, existing in enumerate(chain.gates):
                if existing.gate_id == incoming_gate.gate_id:
                    if (
                        existing.verification_level == VerificationLevel.SANDBOX_CONFIRMED
                        and ver_rank.get(incoming_gate.verification_level, 0)
                        < ver_rank[VerificationLevel.SANDBOX_CONFIRMED]
                    ):
                        raise AgentGuardrailError(
                            f"Cannot downgrade SANDBOX_CONFIRMED gate '{incoming_gate.gate_id}' "
                            f"on chain '{chain_id}' to '{incoming_gate.verification_level.value}'."
                        )
                    if (
                        existing.verification_level == VerificationLevel.SANDBOX_CONFIRMED
                        and existing.verdict == GateVerdict.BYPASSED
                        and incoming_gate.verdict != GateVerdict.BYPASSED
                    ):
                        raise AgentGuardrailError(
                            f"Cannot overwrite SANDBOX_CONFIRMED BYPASSED gate "
                            f"'{incoming_gate.gate_id}' on chain '{chain_id}' with "
                            f"'{incoming_gate.verdict.value}'."
                        )
                    merged_evidences = list(existing.evidences)
                    seen_ev = {(e.source, e.location, e.summary) for e in merged_evidences}
                    for ev in incoming_gate.evidences:
                        key = (ev.source, ev.location, ev.summary)
                        if key not in seen_ev:
                            merged_evidences.append(ev)
                            seen_ev.add(key)
                    chain.gates[idx] = ControlGate(
                        gate_id=incoming_gate.gate_id,
                        layer=incoming_gate.layer,
                        description=incoming_gate.description,
                        verdict=incoming_gate.verdict,
                        evidences=merged_evidences,
                        stage=incoming_gate.stage,
                        priority=incoming_gate.priority,
                        node_id=(
                            incoming_gate.node_id
                            if incoming_gate.node_id is not None
                            else existing.node_id
                        ),
                        verification_level=incoming_gate.verification_level,
                        confidence=incoming_gate.confidence,
                    )
                    replaced = True
                    break
            if not replaced:
                chain.gates.append(incoming_gate)

            if exploit_hypothesis is not None:
                chain.exploit_hypothesis = exploit_hypothesis

            if incoming_gate.verification_level == VerificationLevel.SANDBOX_CONFIRMED:
                chain.verification_level = VerificationLevel.SANDBOX_CONFIRMED
            chain.refresh_status()
            self._contexts.pop(chain_id, None)
            gate_key = (chain_id, incoming_gate.gate_id)
            self._gate_versions[gate_key] = self._gate_versions.get(gate_key, 0) + 1
            if save_to_store:
                self._store.save_chain(_clone_chain(chain))

            auto_cancelled: list[str] = []
            if chain.is_blocked and not self._include_mitigated:
                broken_pri = self._broken_priority(chain)
                stage_label = (
                    chain.broken_stage.value if chain.broken_stage else incoming_gate.stage.value
                )
                auto_cancelled = self.cancel_chain_tasks(
                    chain_id,
                    reason=f"Chain blocked at stage '{stage_label}' (priority {broken_pri})",
                    min_priority=broken_pri,
                )
            return _clone_chain(chain), auto_cancelled

    def set_chain_remediations(
        self,
        chain_id: str,
        remediations: Sequence[RemediationOption],
        save_to_store: bool = True,
    ) -> AttackChain:
        """Persist planned remediation options onto ``chain_id`` under lock."""
        with self._lock:
            chain = self.chains.get(chain_id)
            if chain is None:
                raise ToolInputError(
                    f"AttackChain '{chain_id}' is not registered on collaboration blackboard."
                )
            chain.remediations = list(remediations)
            if save_to_store:
                self._store.save_chain(_clone_chain(chain))
            return _clone_chain(chain)

    def mark_chain_closed(
        self,
        chain_id: str,
        remediation: RemediationOption,
        evidences: Sequence[Evidence],
        save_to_store: bool = True,
    ) -> AttackChain:
        """Transition ``chain_id`` to CLOSED with proof evidences and cancel leftover tasks."""
        with self._lock:
            chain = self.chains.get(chain_id)
            if chain is None:
                raise ToolInputError(
                    f"AttackChain '{chain_id}' is not registered on collaboration blackboard."
                )
            if remediation not in chain.remediations:
                chain.remediations.append(remediation)
            chain.mark_closed(list(evidences))
            self.cancel_chain_tasks(
                chain_id,
                reason=f"Chain '{chain_id}' closed by remediation '{remediation.action_type}'",
                min_priority=1,
            )
            if save_to_store:
                self._store.save_chain(_clone_chain(chain))
            return _clone_chain(chain)

    def record_closure_proof(self, proof: ProofOfClosureResult) -> None:
        """Append a ProofOfClosureResult record thread-safely."""
        with self._lock:
            self._closure_proofs.append(proof)

    def snapshot_closure_proofs(self) -> tuple[ProofOfClosureResult, ...]:
        """Return recorded Stage 4 closure proofs in chronological order."""
        with self._lock:
            return tuple(self._closure_proofs)

    def snapshot_rounds_by_gate(self) -> dict[str, int]:
        """Return string-keyed per-gate round counts for reporting."""
        with self._lock:
            return {f"{cid}::{gid}": count for (cid, gid), count in sorted(self.rounds_by_gate.items())}

    def snapshot_tasks(self) -> tuple[VerificationTask, ...]:
        """Return tasks ordered by creation sequence."""
        with self._lock:
            ordered = sorted(self.tasks.values(), key=lambda t: self._task_order.get(t.task_id, 0))
            return tuple(ordered)

    def snapshot_observations(self) -> tuple[ExecutionObservation, ...]:
        """Return recorded observations in chronological order."""
        with self._lock:
            return tuple(self.observations)


__all__ = [
    "CollaborationBlackboard",
    "_STAGE_PRIORITY_ORDER",
    "_clone_chain",
    "_clone_gate",
    "_parse_remediation",
    "_serialize_remediation",
]
