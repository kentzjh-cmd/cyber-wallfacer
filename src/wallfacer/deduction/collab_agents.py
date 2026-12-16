"""Collaboration agents: VerificationExecutorAgent, ThreatStrategistAgent, and DeterministicStrategist."""

from __future__ import annotations

import inspect
import json
import threading
from collections.abc import Sequence
from dataclasses import replace
from pathlib import Path
from typing import Any, cast

from wallfacer.agentcore import (
    AgentBudget,
    AgentHarness,
    AgentRunResult,
    LLMClient,
    Redactor,
    RegexRedactor,
    build_strategist_tools,
    resolve_role_client,
)
from wallfacer.deduction.blackboard import (
    CollaborationBlackboard,
    _clone_chain,
    _parse_remediation,
)
from wallfacer.deduction.context_compiler import VerificationContextCompiler
from wallfacer.deduction.engine import WallbreakerDeductionEngine
from wallfacer.models import (
    LLM_ROLE_PLANNER,
    AttackChain,
    ChainStatus,
    Evidence,
    ExecutionObservation,
    GateVerdict,
    KillChainStage,
    ObservationOutcome,
    VerificationContext,
    VerificationLevel,
    VerificationTask,
    VerificationTaskKind,
    VerificationTaskStatus,
    WorkerReceipt,
)
from wallfacer.observability import get_logger, log_context
from wallfacer.playbooks import render_playbook_guidance, select_strategist_playbooks
from wallfacer.sandbox import VerificationSandbox

_logger = get_logger(__name__)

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

    def execute_intent(
        self,
        chain: AttackChain,
        task: VerificationTask,
        cancel_event: threading.Event | None = None,
        *,
        leased_version: int | None = None,
    ) -> WorkerReceipt:
        """Execute one dispatched intent and return its worker receipt.

        The receipt captures the intent version that was leased *before* the
        execution started, so a late answer for an intent that was reclaimed and
        re-leased in the meantime is rejected instead of overwriting the newer
        attempt.
        """
        effective_version = leased_version if leased_version is not None else task.version
        observation = self.execute_task(chain, task, cancel_event=cancel_event)
        if observation.runtime_artifacts.get("cancelled"):
            status = VerificationTaskStatus.CANCELLED
        elif observation.outcome == ObservationOutcome.ENV_ERROR:
            status = VerificationTaskStatus.FAILED
        else:
            status = VerificationTaskStatus.COMPLETED
        return WorkerReceipt(
            intent_id=task.intent_id,
            worker_id="verification-executor",
            status=status,
            facts=(observation.outcome.value,),
            anchors=(observation.gate_id,) if observation.gate_id else (),
            observation=observation,
            intent_version=effective_version,
            error_message=observation.error_message,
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
                                    "control_passed": proof.control_passed,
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
        use_playbooks: bool = True,
    ) -> None:
        # The Planner is the strong-reasoning consumer of the model pool: it
        # must reach the planner tier even when the caller hands over a pool.
        self.llm_client = resolve_role_client(llm_client, LLM_ROLE_PLANNER)
        self.blackboard = blackboard
        self.workspace_root = workspace_root
        self.allowed_roots = tuple(allowed_roots) if allowed_roots is not None else ()
        self.agent_budget = agent_budget
        self.redactor: Redactor = redactor if redactor is not None else RegexRedactor()
        self._engine = deduction_engine or WallbreakerDeductionEngine()
        self.max_chains_per_batch = max(1, max_chains_per_batch)
        self.use_playbooks = use_playbooks
        tools = build_strategist_tools(
            blackboard=blackboard,
            workspace_root=workspace_root,
            redactor=self.redactor,
            allowed_roots=self.allowed_roots,
            expand_anchor_fn=lambda anchor_id: self._engine.deduce_chains(
                blackboard.store, anchor_id, project_id=blackboard.project_id
            ),
            exploration=getattr(blackboard, "exploration", None),
        )
        self._harness = AgentHarness(
            llm_client=self.llm_client,
            tools=tools,
            redactor=self.redactor,
            budget=agent_budget,
        )

    def build_initial_batches(
        self,
        chains: Sequence[AttackChain],
        *,
        probe_backed_ids: set[str] | frozenset[str] = frozenset(),
        supported_stages: set[KillChainStage] | frozenset[KillChainStage] = frozenset(),
    ) -> list[list[AttackChain]]:
        """Sort uncertain chains by probe availability, supported open gate, and priority."""
        if not chains:
            return [[]]

        def _sort_key(chain: AttackChain) -> tuple[int, int, int, str]:
            is_probe_backed = 0 if chain.chain_id in probe_backed_ids else 1
            has_supported_gate = (
                0
                if (
                    not supported_stages
                    or any(
                        g.stage in supported_stages
                        and (
                            g.verdict in (GateVerdict.PARTIAL, GateVerdict.UNKNOWN)
                            or (
                                chain.chain_id in probe_backed_ids
                                and g.verification_level != VerificationLevel.SANDBOX_CONFIRMED
                            )
                        )
                        for g in chain.gates
                    )
                )
                else 1
            )
            open_priorities = [
                g.priority if g.priority is not None else g.stage.default_priority
                for g in chain.ordered_gates()
                if g.verdict in (GateVerdict.PARTIAL, GateVerdict.UNKNOWN)
            ]
            return (
                is_probe_backed,
                has_supported_gate,
                min(open_priorities) if open_priorities else 99,
                chain.chain_id,
            )

        ordered = sorted(chains, key=_sort_key)
        return [
            ordered[idx : idx + self.max_chains_per_batch]
            for idx in range(0, len(ordered), self.max_chains_per_batch)
        ]

    def _open_hints(self) -> list[dict[str, Any]]:
        """Return the open hints other workers left in the shared exploration graph."""
        blackboard = self.blackboard
        lister = getattr(blackboard, "exploration_hints", None)
        if lister is None:
            return []
        return [dict(hint) for hint in lister()]

    def _resolve_verification_context(self, chain: AttackChain) -> VerificationContext:
        ctx = self.blackboard.get_verification_context(chain.chain_id)
        if ctx is not None:
            return ctx
        return VerificationContextCompiler().compile(
            self.blackboard.store, chain, project_id=self.blackboard.project_id
        )

    def plan_initial(
        self,
        chains: Sequence[AttackChain],
        *,
        probe_backed_ids: set[str] | frozenset[str] = frozenset(),
        supported_stages: set[KillChainStage] | frozenset[KillChainStage] = frozenset(),
    ) -> AgentRunResult:
        """Analyze uncertain chains and dispatch initial P1->P3 verification tasks."""
        payload: dict[str, Any] = {
            "phase": "initial_planning",
            "project_id": self.blackboard.project_id,
            "budget": {
                "max_rounds_per_gate": self.blackboard.budget.max_rounds_per_gate,
                "max_total_tasks": self.blackboard.budget.max_total_tasks,
            },
            "chains": [
                self._summarize_chain(
                    c,
                    verification_context=self._resolve_verification_context(c),
                    probe_backed=c.chain_id in probe_backed_ids,
                )
                for c in chains
            ],
            "open_hints": self._open_hints(),
        }
        if supported_stages:
            payload["supported_sandbox_stages"] = sorted(s.value for s in supported_stages)
        prompt = (
            "Analyze these uncertain AttackChains (using each chain's pre-compiled verification_context "
            "for exact external_path, allowed_methods, parameter_hints, WAF rules, EDR posture, and sink criteria; "
            "prioritize chains with probe_backed=true and dispatch gates whose stage is in supported_sandbox_stages "
            "such as waf_bypass or initial_access rather than unsupported stages. "
            "For any chain with probe_backed=true whose waf_bypass or initial_access gate still has "
            "verification_level='static_analysis' (not 'sandbox_confirmed'), ALWAYS dispatch a VerificationTask "
            "for that gate even if its static verdict is 'blocked' or 'bypassed' so the sandbox confirms it empirically) "
            "and dispatch Round-1 VerificationTasks via dispatch_verification_task:\n"
            + json.dumps(self.redactor.redact_mapping(payload), ensure_ascii=False)
        )
        has_waf_context = any(
            g.stage in (KillChainStage.WAF_BYPASS, KillChainStage.INITIAL_ACCESS)
            for c in chains
            for g in c.gates
        )
        system_prompt = _STRATEGIST_SYSTEM_PROMPT + render_playbook_guidance(
            select_strategist_playbooks(
                has_waf_context=has_waf_context, use_playbooks=self.use_playbooks
            )
        )
        return self._harness.run(system_prompt, prompt)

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
            "open_hints": self._open_hints(),
        }
        prompt = (
            "Review these ExecutionObservations from VerificationExecutorAgent (refer to verification_contexts "
            "by chain_id for aligned external_path, allowed_methods, and WAF rules). For BLOCKED WAF probes, "
            "inspect the matched rule(s) or code context to either dispatch a refined next-round "
            "VerificationTask OR record_verified_gate_verdict(verdict='blocked', verification_level='sandbox_confirmed'). "
            "For pivot signals, call expand_chain_anchor if new blast-radius paths become reachable:\n"
            + json.dumps(self.redactor.redact_mapping(payload), ensure_ascii=False)
        )
        has_waf_context = any(
            "waf" in (obs.gate_id or "").lower()
            or bool((obs.runtime_artifacts or {}).get("matched_rule_ids"))
            or (obs.runtime_artifacts or {}).get("waf_blocked") is not None
            for obs in observations
        )
        system_prompt = _STRATEGIST_SYSTEM_PROMPT + render_playbook_guidance(
            select_strategist_playbooks(
                has_waf_context=has_waf_context, use_playbooks=self.use_playbooks
            )
        )
        return self._harness.run(system_prompt, prompt)

    @staticmethod
    def _summarize_chain(
        chain: AttackChain,
        verification_context: VerificationContext | None = None,
        *,
        max_blast_radius: int = 25,
        probe_backed: bool = False,
    ) -> dict[str, Any]:
        prioritized_blast = [
            nid for nid in chain.blast_radius_node_ids if not nid.startswith("vuln:")
        ] + [
            nid for nid in chain.blast_radius_node_ids if nid.startswith("vuln:")
        ]
        capped_blast = prioritized_blast[: max(0, max_blast_radius)]
        summary: dict[str, Any] = {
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
                    "verification_level": g.verification_level.value,
                    "node_id": g.node_id,
                    "description": g.description,
                }
                for g in chain.ordered_gates()
            ],
        }
        if probe_backed:
            summary["probe_backed"] = True
        return summary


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
                if self.blackboard.is_gate_reusable(chain.chain_id, gate.gate_id):
                    # The gate was refuted in an earlier run and its asset did not
                    # change, so verifying it again would only waste budget.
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


__all__ = [
    "DeterministicStrategist",
    "ThreatStrategistAgent",
    "VerificationExecutorAgent",
    "_STRATEGIST_SYSTEM_PROMPT",
]
