"""Blackboard + async dual-agent collaboration engine (ThreatStrategistAgent <-> VerificationExecutorAgent)."""

from __future__ import annotations

import asyncio
import inspect
import json
import threading
import time
import uuid
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field, replace
from enum import Enum
from pathlib import Path
from typing import Any, cast

from wallfacer.agentcore import (
    AgentBudget,
    AgentGuardrailError,
    AgentHarness,
    AgentRunResult,
    LLMClient,
    Redactor,
    RegexRedactor,
    ToolInputError,
    build_strategist_tools,
    enforce_verdict_evidence,
)
from wallfacer.closure import MinimalCostClosurePlanner
from wallfacer.deduction.context_compiler import VerificationContextCompiler
from wallfacer.deduction.engine import WallbreakerDeductionEngine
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
    SandboxTier,
    VerificationContext,
    VerificationLevel,
    VerificationTask,
    VerificationTaskKind,
    VerificationTaskStatus,
)
from wallfacer.observability import current_log_context, get_logger, log_context
from wallfacer.sandbox import VerificationSandbox, resolve_sandbox_backend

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

_STRATEGIST_SYSTEM_PROMPT = (
    "You are Cyber Wallfacer's Threat Strategist Agent (威胁分析与推演规划 Agent). "
    "You have read-only white-box visibility over the security graph, source code, and WAF/config rules, "
    "but you CANNOT execute sandbox probes directly. "
    "Each chain and observation payload includes a pre-compiled verification_context describing "
    "entry.external_path, entry.allowed_methods, entry.parameter_hints, entry.auth_required, waf, edr, and sink. "
    "Honor verification_context.entry (especially external_path and allowed_methods) and avoid re-sending a payload "
    "already blocked by the same WAF rule. "
    "To verify any gate or test a payload, call dispatch_verification_task so the isolated "
    "VerificationExecutorAgent executes it inside the internal sandbox and returns an ExecutionObservation. "
    "If dispatch_verification_task returns preflight_rejected=true, adjust your probe according to its structured "
    "constraints instead of repeating the rejected call unchanged. "
    "When a BLOCKED observation returns matched_rule_ids or http_status, inspect the matched WAF rule "
    "(inspect_waf_rules) and source context (read_code_context) to either dispatch a refined hypothesis "
    "for the next round OR confirm the block via record_verified_gate_verdict (which cancels lower-priority "
    "tasks via P1->P2->P3 pruning). Use expand_chain_anchor when runtime evidence reveals a new pivot node. "
    "Never claim sandbox_confirmed without a matching ExecutionObservation."
)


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


class VerificationExecutorAgent:
    """Isolated verification worker owning only the VerificationSandbox (no LLM or workspace tools)."""

    def __init__(
        self,
        sandbox: VerificationSandbox | None,
        redactor: Redactor | None = None,
        max_local_retries: int = 1,
    ) -> None:
        self.sandbox = sandbox
        self.redactor: Redactor = redactor if redactor is not None else RegexRedactor()
        self.max_local_retries = max(0, max_local_retries)
        self._replay_task_accepts_cancel = False
        replay_task = getattr(sandbox, "replay_task", None)
        if callable(replay_task):
            try:
                sig = inspect.signature(replay_task)
                self._replay_task_accepts_cancel = "cancel_event" in sig.parameters or any(
                    p.kind == inspect.Parameter.VAR_KEYWORD for p in sig.parameters.values()
                )
            except (TypeError, ValueError):
                self._replay_task_accepts_cancel = False

    @staticmethod
    def _cancelled_observation(task: VerificationTask) -> ExecutionObservation:
        return ExecutionObservation(
            task_id=task.task_id,
            chain_id=task.chain_id,
            gate_id=task.gate_id,
            outcome=ObservationOutcome.INCONCLUSIVE,
            round_index=task.round_index,
            error_message="Verification task cancelled via cooperative cancel_event.",
            runtime_artifacts={"cancelled": True},
            evidences=(
                Evidence(
                    source="verification-executor",
                    location=f"task:{task.task_id}",
                    summary="Aborted due to cooperative cancellation signal",
                ),
            ),
            project_id=task.project_id,
        )

    def execute_task(
        self,
        chain: AttackChain,
        task: VerificationTask,
        cancel_event: threading.Event | None = None,
    ) -> ExecutionObservation:
        """Execute ``task`` inside the isolated sandbox with bounded local retries and cancellation."""
        with log_context(chain_id=task.chain_id):
            return self._execute_task_in_context(chain, task, cancel_event=cancel_event)

    def _execute_task_in_context(
        self,
        chain: AttackChain,
        task: VerificationTask,
        cancel_event: threading.Event | None = None,
    ) -> ExecutionObservation:
        if cancel_event is not None and cancel_event.is_set():
            return self._cancelled_observation(task)

        if self.sandbox is None:
            return ExecutionObservation(
                task_id=task.task_id,
                chain_id=task.chain_id,
                gate_id=task.gate_id,
                outcome=ObservationOutcome.ENV_ERROR,
                round_index=task.round_index,
                error_message="No VerificationSandbox configured.",
                evidences=(
                    Evidence(
                        source="verification-executor",
                        location=f"task:{task.task_id}",
                        summary="VerificationSandbox unavailable in executor",
                    ),
                ),
                project_id=task.project_id,
            )

        last_exc: Exception | None = None
        for attempt in range(1, self.max_local_retries + 2):
            if cancel_event is not None and cancel_event.is_set():
                return self._cancelled_observation(task)
            try:
                replay_task = getattr(self.sandbox, "replay_task", None)
                if callable(replay_task):
                    if self._replay_task_accepts_cancel:
                        obs = cast(
                            ExecutionObservation,
                            replay_task(chain, task, cancel_event=cancel_event),
                        )
                    else:
                        obs = cast(ExecutionObservation, replay_task(chain, task))
                else:
                    temp_chain = _clone_chain(chain)
                    temp_chain.exploit_hypothesis = task.hypothesis or chain.exploit_hypothesis
                    if task.kind == VerificationTaskKind.CLOSURE_REGRESSION:
                        remediation = _parse_remediation(
                            (task.probe_overrides or {}).get("remediation")
                        )
                        if remediation is None:
                            obs = ExecutionObservation(
                                task_id=task.task_id,
                                chain_id=chain.chain_id,
                                gate_id=task.gate_id,
                                outcome=ObservationOutcome.INCONCLUSIVE,
                                runtime_artifacts={"reason": "missing_remediation_override"},
                                error_message="CLOSURE_REGRESSION task missing valid remediation override.",
                                evidences=(
                                    Evidence(
                                        source="verification-executor:closure",
                                        location=f"task:{task.task_id}",
                                        summary="Missing or invalid remediation payload in CLOSURE_REGRESSION task",
                                    ),
                                ),
                                round_index=task.round_index,
                                project_id=task.project_id,
                            )
                        else:
                            proof = self.sandbox.verify_closure(temp_chain, remediation)
                            if (
                                proof.replay_result is not None
                                and not proof.replay_result.probe_executed
                            ):
                                outcome = ObservationOutcome.INCONCLUSIVE
                            elif proof.closed:
                                outcome = ObservationOutcome.BLOCKED
                            else:
                                outcome = ObservationOutcome.TRIGGERED
                            evidences = proof.evidences or (
                                Evidence(
                                    source="verification-executor:closure",
                                    location=f"remediation:{remediation.action_type}",
                                    summary=f"verify_closure returned closed={proof.closed}",
                                ),
                            )
                            obs = ExecutionObservation(
                                task_id=task.task_id,
                                chain_id=chain.chain_id,
                                gate_id=task.gate_id or f"closure:{remediation.action_type}",
                                outcome=outcome,
                                replay_result=proof.replay_result,
                                runtime_artifacts={
                                    "remediation_action_type": remediation.action_type,
                                    "remediation_title": remediation.title,
                                    "closure_verified": bool(proof.closed),
                                    "waf_blocked": (
                                        bool(proof.replay_result.waf_blocked)
                                        if proof.replay_result is not None
                                        else bool(proof.closed)
                                    ),
                                    "sink_triggered": (
                                        bool(proof.replay_result.sink_triggered)
                                        if proof.replay_result is not None
                                        else not bool(proof.closed)
                                    ),
                                },
                                evidences=evidences,
                                round_index=task.round_index,
                                project_id=task.project_id,
                            )
                    else:
                        replay = self.sandbox.replay_chain(temp_chain)
                        if not replay.probe_executed:
                            outcome = ObservationOutcome.INCONCLUSIVE
                        elif replay.waf_blocked or not replay.sink_triggered:
                            outcome = ObservationOutcome.BLOCKED
                        else:
                            outcome = ObservationOutcome.TRIGGERED
                        active_hyp = task.hypothesis or chain.exploit_hypothesis
                        obs = ExecutionObservation(
                            task_id=task.task_id,
                            chain_id=chain.chain_id,
                            gate_id=task.gate_id or replay.gate_id,
                            outcome=outcome,
                            replay_result=replay,
                            runtime_artifacts={
                                "http_status": replay.http_status,
                                "matched_rule_ids": list(replay.matched_rule_ids),
                                "waf_blocked": replay.waf_blocked,
                                "sink_triggered": replay.sink_triggered,
                                "entry_point": active_hyp.entry_point if active_hyp else "/",
                                "vuln_type": active_hyp.vuln_type if active_hyp else "SQLi",
                                "payload_tested": active_hyp.minimal_payload if active_hyp else "",
                            },
                            evidences=replay.evidences,
                            round_index=task.round_index,
                            project_id=task.project_id,
                        )
                return replace(
                    obs,
                    runtime_artifacts=self.redactor.redact_mapping(dict(obs.runtime_artifacts)),
                    error_message=self.redactor.redact_text(obs.error_message),
                )
            except (TimeoutError, ConnectionError, OSError) as exc:
                last_exc = exc
                if cancel_event is not None and cancel_event.is_set():
                    return self._cancelled_observation(task)
                if attempt <= self.max_local_retries:
                    continue
            except (ValueError, RuntimeError) as exc:
                last_exc = exc
                break

        err_msg = self.redactor.redact_text(str(last_exc or "Unknown sandbox execution failure"))
        return ExecutionObservation(
            task_id=task.task_id,
            chain_id=task.chain_id,
            gate_id=task.gate_id,
            outcome=ObservationOutcome.ENV_ERROR,
            round_index=task.round_index,
            error_message=err_msg,
            evidences=(
                Evidence(
                    source="verification-executor",
                    location=f"task:{task.task_id}",
                    summary=f"Sandbox execution failed: {err_msg}",
                ),
            ),
            project_id=task.project_id,
        )


class ThreatStrategistAgent:
    """White-box Threat Strategist planning verification probes and digesting runtime feedback."""

    def __init__(
        self,
        llm_client: LLMClient,
        blackboard: CollaborationBlackboard,
        workspace_root: str | Path = ".",
        allowed_roots: Sequence[str | Path] | None = None,
        agent_budget: AgentBudget | None = None,
        redactor: Redactor | None = None,
        deduction_engine: WallbreakerDeductionEngine | None = None,
        max_chains_per_batch: int = 4,
    ) -> None:
        self.llm_client = llm_client
        self.blackboard = blackboard
        self.workspace_root = workspace_root
        self.allowed_roots = tuple(allowed_roots) if allowed_roots is not None else ()
        self.agent_budget = agent_budget
        self.redactor: Redactor = redactor if redactor is not None else RegexRedactor()
        self._engine = deduction_engine or WallbreakerDeductionEngine()
        self.max_chains_per_batch = max(1, max_chains_per_batch)
        tools = build_strategist_tools(
            blackboard=blackboard,
            workspace_root=workspace_root,
            redactor=self.redactor,
            allowed_roots=self.allowed_roots,
            expand_anchor_fn=lambda anchor_id: self._engine.deduce_chains(
                blackboard.store, anchor_id, project_id=blackboard.project_id
            ),
        )
        self._harness = AgentHarness(
            llm_client=llm_client,
            tools=tools,
            redactor=self.redactor,
            budget=agent_budget,
        )

    def build_initial_batches(self, chains: Sequence[AttackChain]) -> list[list[AttackChain]]:
        """Sort uncertain chains by highest-priority open gate and partition into bounded batches."""
        if not chains:
            return [[]]

        def _sort_key(chain: AttackChain) -> tuple[int, str]:
            open_priorities = [
                g.priority if g.priority is not None else g.stage.default_priority
                for g in chain.ordered_gates()
                if g.verdict in (GateVerdict.PARTIAL, GateVerdict.UNKNOWN)
            ]
            return (min(open_priorities) if open_priorities else 99, chain.chain_id)

        ordered = sorted(chains, key=_sort_key)
        return [
            ordered[idx : idx + self.max_chains_per_batch]
            for idx in range(0, len(ordered), self.max_chains_per_batch)
        ]

    def _resolve_verification_context(self, chain: AttackChain) -> VerificationContext:
        ctx = self.blackboard.get_verification_context(chain.chain_id)
        if ctx is not None:
            return ctx
        return VerificationContextCompiler().compile(
            self.blackboard.store, chain, project_id=self.blackboard.project_id
        )

    def plan_initial(self, chains: Sequence[AttackChain]) -> AgentRunResult:
        """Analyze uncertain chains and dispatch initial P1->P3 verification tasks."""
        payload = {
            "phase": "initial_planning",
            "project_id": self.blackboard.project_id,
            "budget": {
                "max_rounds_per_gate": self.blackboard.budget.max_rounds_per_gate,
                "max_total_tasks": self.blackboard.budget.max_total_tasks,
            },
            "chains": [
                self._summarize_chain(
                    c, verification_context=self._resolve_verification_context(c)
                )
                for c in chains
            ],
        }
        prompt = (
            "Analyze these uncertain AttackChains (using each chain's pre-compiled verification_context "
            "for exact external_path, allowed_methods, parameter_hints, WAF rules, EDR posture, and sink criteria; "
            "and/or inspect graph anchors via query_graph / expand_chain_anchor) and dispatch Round-1 "
            "VerificationTasks via dispatch_verification_task:\n"
            + json.dumps(self.redactor.redact_mapping(payload), ensure_ascii=False)
        )
        return self._harness.run(_STRATEGIST_SYSTEM_PROMPT, prompt)

    def react_to_observations(
        self, observations: Sequence[ExecutionObservation]
    ) -> AgentRunResult:
        """Inspect sandbox observations and refine hypotheses, expand pivots, or finalize blocks."""
        serialized_obs = []
        verification_contexts: dict[str, dict[str, Any]] = {}
        for obs in observations:
            chain = self.blackboard.get_chain(obs.chain_id)
            if obs.chain_id not in verification_contexts:
                ctx = self.blackboard.get_verification_context(obs.chain_id)
                if ctx is not None:
                    verification_contexts[obs.chain_id] = ctx.to_prompt_dict(
                        max_waf_rules=6,
                        max_operator_chars=96,
                        max_source_nodes=12,
                    )
            compact_evidences = [
                {
                    "source": e.source,
                    "location": e.location[:160],
                    "summary": (
                        e.summary[:277] + "..." if len(e.summary) > 280 else e.summary
                    ),
                }
                for e in obs.evidences[:8]
            ]
            serialized_obs.append(
                {
                    "task_id": obs.task_id,
                    "chain_id": obs.chain_id,
                    "gate_id": obs.gate_id,
                    "round_index": obs.round_index,
                    "remaining_rounds": max(
                        0, self.blackboard.budget.max_rounds_per_gate - obs.round_index
                    ),
                    "outcome": obs.outcome.value,
                    "runtime_artifacts": dict(obs.runtime_artifacts),
                    "error_message": obs.error_message[:280],
                    "chain_status": chain.status.value if chain else None,
                    "evidences": compact_evidences,
                }
            )
        payload = {
            "phase": "observation_reaction",
            "project_id": self.blackboard.project_id,
            "verification_contexts": verification_contexts,
            "observations": serialized_obs,
        }
        prompt = (
            "Review these ExecutionObservations from VerificationExecutorAgent (refer to verification_contexts "
            "by chain_id for aligned external_path, allowed_methods, and WAF rules). For BLOCKED WAF probes, "
            "inspect the matched rule(s) or code context to either dispatch a refined next-round "
            "VerificationTask OR record_verified_gate_verdict(verdict='blocked', verification_level='sandbox_confirmed'). "
            "For pivot signals, call expand_chain_anchor if new blast-radius paths become reachable:\n"
            + json.dumps(self.redactor.redact_mapping(payload), ensure_ascii=False)
        )
        return self._harness.run(_STRATEGIST_SYSTEM_PROMPT, prompt)

    @staticmethod
    def _summarize_chain(
        chain: AttackChain,
        verification_context: VerificationContext | None = None,
        *,
        max_blast_radius: int = 25,
    ) -> dict[str, Any]:
        prioritized_blast = [
            nid for nid in chain.blast_radius_node_ids if not nid.startswith("vuln:")
        ] + [
            nid for nid in chain.blast_radius_node_ids if nid.startswith("vuln:")
        ]
        capped_blast = prioritized_blast[: max(0, max_blast_radius)]
        return {
            "chain_id": chain.chain_id,
            "target_node_id": chain.target_node_id,
            "status": chain.status.value,
            "path_node_ids": list(chain.path_node_ids),
            "blast_radius_node_ids": capped_blast,
            "blast_radius_count": len(chain.blast_radius_node_ids),
            "omitted_blast_radius_count": max(
                0, len(chain.blast_radius_node_ids) - len(capped_blast)
            ),
            "impact_level": chain.impact_level.value,
            "crown_jewel_ids": list(chain.crown_jewel_ids),
            "exploit_hypothesis": (
                {
                    "vuln_type": chain.exploit_hypothesis.vuln_type,
                    "vector": chain.exploit_hypothesis.vector,
                    "entry_point": chain.exploit_hypothesis.entry_point,
                    "minimal_payload": chain.exploit_hypothesis.minimal_payload,
                    "expected_indicator": chain.exploit_hypothesis.expected_indicator,
                }
                if chain.exploit_hypothesis
                else None
            ),
            "verification_context": (
                verification_context.to_prompt_dict()
                if verification_context is not None
                else None
            ),
            "gates": [
                {
                    "gate_id": g.gate_id,
                    "stage": g.stage.value,
                    "layer": g.layer.value,
                    "priority": g.priority if g.priority is not None else g.stage.default_priority,
                    "verdict": g.verdict.value,
                    "node_id": g.node_id,
                    "description": g.description,
                }
                for g in chain.ordered_gates()
            ],
        }


class DeterministicStrategist:
    """Zero-LLM rule-based strategist queuing P1->P3 checks for sandbox-supported uncertain gates."""

    def __init__(
        self,
        blackboard: CollaborationBlackboard,
        supported_stages: frozenset[KillChainStage] | None = None,
    ) -> None:
        self.blackboard = blackboard
        self.supported_stages = supported_stages

    def plan_initial(
        self,
        chains: Sequence[AttackChain],
        *,
        include_mitigated: bool = False,
    ) -> None:
        """Enqueue one Round-1 task for each PARTIAL/UNKNOWN gate supported by the sandbox."""
        for chain in chains:
            if not include_mitigated and chain.status != ChainStatus.NEEDS_SANDBOX_CHECK:
                continue
            for gate in chain.ordered_gates():
                if gate.verdict not in (GateVerdict.PARTIAL, GateVerdict.UNKNOWN):
                    continue
                if self.supported_stages is not None and gate.stage not in self.supported_stages:
                    continue
                self.blackboard.enqueue_task(
                    chain_id=chain.chain_id,
                    gate_id=gate.gate_id,
                    stage=gate.stage,
                    kind=VerificationTaskKind.GATE_VERIFY,
                    hypothesis=chain.exploit_hypothesis,
                    priority=gate.priority,
                    rationale=f"Deterministic Round-1 verification for {gate.gate_id}",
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
    completion_tokens: int = 0
    total_tokens: int = 0
    probes_sent: int = 0
    waf_triggered: int = 0
    wasted_probes: int = 0
    unexecuted_probes: int = 0
    preflight_rejections: int = 0
    sandbox_backend: str = ""


def _compute_collaboration_telemetry(
    elapsed_ms: float,
    agent_runs: dict[str, AgentRunResult],
    observations: Sequence[ExecutionObservation],
    preflight_rejections: int = 0,
    sandbox_backend: str = "",
) -> CollaborationTelemetry:
    prompt_tokens = sum(r.prompt_tokens for r in agent_runs.values())
    completion_tokens = sum(r.completion_tokens for r in agent_runs.values())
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
        completion_tokens=completion_tokens,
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


def _verification_level_for_observation(obs: ExecutionObservation) -> VerificationLevel:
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


def _build_gate_from_observation(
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
    )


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
    verifier_futures: dict[asyncio.Task[ExecutionObservation], VerificationTask] = field(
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
        for chain in seeded_chains:
            self.blackboard.register_chain(chain)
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
        if self.strategist is not None and (uncertain_chains or not seeded_chains):
            batches = self.strategist.build_initial_batches(list(uncertain_chains))
            single_initial_batch = len(batches) <= 1
            if batches:
                self.initial_batch_idx = 1
                run_key_init = (
                    "strategist:initial" if single_initial_batch else "strategist:initial:1"
                )
                try:
                    init_result = await asyncio.to_thread(
                        self.strategist.plan_initial, batches[0]
                    )
                    self.agent_runs[run_key_init] = init_result
                except AgentGuardrailError as exc:
                    redacted_err = self.blackboard.redact_text(str(exc))
                    self.errors.append(f"{run_key_init}: {redacted_err}")
                self.pending_initial_batches = list(batches[1:])
        elif self.strategist is None and uncertain_chains:
            self.det_strategist.plan_initial(
                list(uncertain_chains),
                include_mitigated=self.include_mitigated,
            )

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
                continue
            cancel_ev = self.blackboard.get_task_cancel_event(task.task_id)
            ver_fut = asyncio.create_task(
                asyncio.to_thread(self.executor.execute_task, queued_chain, task, cancel_ev)
            )
            self.verifier_futures[ver_fut] = task

    def dispatch_strategist(self) -> None:
        if self.strategist is None or self.strategist_future is not None:
            return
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
                asyncio.to_thread(self.strategist.plan_initial, next_batch)
            )

    def is_idle(self) -> bool:
        return (
            not self.verifier_futures
            and self.strategist_future is None
            and not self.pending_observations
            and not self.pending_initial_batches
            and not self.blackboard.has_pending_tasks()
        )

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

    def handle_strategist_completion(self, completed_fut: asyncio.Task[AgentRunResult]) -> None:
        self.strategist_future = None
        finished_kind = self.strategist_future_kind
        run_key = self.strategist_future_key
        if not completed_fut.cancelled():
            try:
                self.agent_runs[run_key] = completed_fut.result()
            except AgentGuardrailError as exc:
                redacted_err = self.blackboard.redact_text(str(exc))
                self.errors.append(f"{run_key}: {redacted_err}")
                _logger.warning(
                    "Strategist agent guardrail error",
                    extra={
                        "event": "collaboration.guardrail_error",
                        "fields": {"run_key": run_key, "error": redacted_err},
                    },
                )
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
            closed = obs.outcome == ObservationOutcome.BLOCKED and bool(obs.evidences)
            proof = ProofOfClosureResult(
                chain_id=obs.chain_id,
                remediation=remediation,
                closed=closed,
                replay_result=obs.replay_result,
                evidences=obs.evidences,
            )
            self.blackboard.record_closure_proof(proof)
            if closed:
                self.blackboard.mark_chain_closed(
                    obs.chain_id,
                    remediation,
                    obs.evidences,
                    save_to_store=True,
                )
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

    def handle_verifier_completion(self, done_fut: asyncio.Task[ExecutionObservation]) -> None:
        task = self.verifier_futures.pop(done_fut)
        with log_context(chain_id=task.chain_id):
            if done_fut.cancelled() or self.blackboard.is_task_cancelled(task.task_id):
                return
            try:
                obs = done_fut.result()
            except Exception as exc:
                redacted_err = self.blackboard.redact_text(str(exc))
                self.errors.append(f"verifier:{task.task_id}: {redacted_err}")
                _logger.warning(
                    "Verifier execution error",
                    extra={
                        "event": "collaboration.verifier_error",
                        "fields": {"task_id": task.task_id, "error": redacted_err},
                    },
                )
                return
            if not self.blackboard.record_observation(obs):
                return
            if task.kind == VerificationTaskKind.CLOSURE_REGRESSION:
                self.handle_closure_observation(task, obs)
            else:
                self.handle_gate_observation(task, obs)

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
                self.handle_verifier_completion(cast(asyncio.Task[ExecutionObservation], done_fut))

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
        for fut, task in list(self.verifier_futures.items()):
            self.blackboard.cancel_chain_tasks(
                task.chain_id,
                reason=self.budget_exhausted_reason or "Wall-clock budget exceeded.",
                min_priority=1,
            )
            if not fut.done():
                fut.cancel()
        if self.strategist_future is not None and not self.strategist_future.done():
            self.strategist_future.cancel()
        for chain in self.blackboard.list_chains():
            self.blackboard.cancel_chain_tasks(
                chain.chain_id,
                reason=self.budget_exhausted_reason or "Wall-clock budget exceeded.",
                min_priority=1,
            )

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
            cancelled_task_ids=tuple(self.blackboard.cancelled_task_ids),
            closure_proofs=self.blackboard.snapshot_closure_proofs(),
            agent_runs=self.agent_runs,
            rounds_by_gate=self.blackboard.snapshot_rounds_by_gate(),
            budget_exhausted_reason=self.budget_exhausted_reason,
            errors=tuple(self.errors),
            telemetry=telemetry,
            preflight_rejections=preflight_rejections,
        )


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
        blackboard = CollaborationBlackboard(
            store=self.store,
            project_id=self.project_id,
            budget=self.budget,
            redactor=redactor,
            include_mitigated=include_mitigated,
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
        )

    async def run(
        self,
        anchor_node_id: str | None = None,
        initial_chains: Sequence[AttackChain] | None = None,
        *,
        include_mitigated: bool = False,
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
                )

                session.transition(CollaborationPhase.INITIAL_PLANNING)
                await session.run_initial_planning(seeded_chains, uncertain_chains)
                session.transition(CollaborationPhase.DISPATCHING)

                while session.phase == CollaborationPhase.DISPATCHING:
                    session.dispatch_verifiers()
                    session.dispatch_strategist()
                    if session.is_idle():
                        session.transition(CollaborationPhase.FINALIZING)
                        break
                    session.transition(CollaborationPhase.WAITING)
                    done = await session.wait_for_events()
                    if done is None:
                        session.transition(CollaborationPhase.HANDLING_BUDGET)
                        session.handle_budget_exhaustion()
                        session.transition(CollaborationPhase.FINALIZING)
                        break
                    session.transition(CollaborationPhase.PROCESSING_EVENTS)
                    session.process_done_futures(done)
                    session.transition(CollaborationPhase.DISPATCHING)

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
