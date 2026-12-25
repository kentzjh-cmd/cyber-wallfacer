"""Thread-safe shared blackboard for dual-agent collaboration."""

from __future__ import annotations

import threading
import time
from collections.abc import Callable, Collection, Sequence
from pathlib import Path
from typing import Any

from wallfacer.agentcore import (
    AgentGuardrailError,
    Redactor,
    RegexRedactor,
    ToolInputError,
    enforce_verdict_evidence,
)
from wallfacer.agentcore.confinement import confined_file_fingerprint, normalize_roots
from wallfacer.deduction.context_compiler import VerificationContextCompiler
from wallfacer.graph import GraphStore
from wallfacer.graph.exploration import ExplorationGraph
from wallfacer.models import (
    AttackChain,
    AuditIntent,
    ChainStatus,
    CollaborationBudget,
    ControlGate,
    ControlLayer,
    DetectionCoverage,
    Evidence,
    EvidenceGrade,
    ExecutionObservation,
    ExploitHypothesis,
    ExplorationEdgeType,
    ExplorationNodeType,
    ExplorationStatus,
    GateApplicability,
    GateVerdict,
    KillChainStage,
    NodeType,
    ObservationOutcome,
    ProofOfClosureResult,
    RemediationOption,
    SandboxTier,
    SecurityEdge,
    SecurityNode,
    VerificationContext,
    VerificationLevel,
    VerificationTask,
    VerificationTaskKind,
    VerificationTaskStatus,
    WorkerReceipt,
)
from wallfacer.observability import get_logger
from wallfacer.paths import asset_fingerprint, semantic_asset_fingerprint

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
        requires_all=tuple(gate.requires_all),
        epistemic_state=gate.epistemic_state,
        scope=gate.scope,
        freshness_degraded=gate.freshness_degraded,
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
        anchor_mode=chain.anchor_mode,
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
        exploration: ExplorationGraph | None = None,
        workspace_root: str | Path = ".",
        allowed_roots: Sequence[str | Path] | None = None,
        reusable_gate_keys: Sequence[tuple[str, str]] | None = None,
        receipt_resolver: Callable[[str], str | None] | None = None,
        clock: Callable[[], float] | None = None,
    ) -> None:
        self._store = store
        self._project_id = project_id
        self._budget = budget if budget is not None else CollaborationBudget()
        self._redactor: Redactor = redactor if redactor is not None else RegexRedactor()
        self._context_compiler = (
            context_compiler if context_compiler is not None else VerificationContextCompiler()
        )
        self._include_mitigated = include_mitigated
        self._exploration = exploration
        self._roots = normalize_roots(workspace_root, allowed_roots)
        self._receipt_resolver = receipt_resolver
        self._reusable_gate_keys: frozenset[tuple[str, str]] = frozenset(
            (str(chain_id), str(gate_id))
            for chain_id, gate_id in (reusable_gate_keys or ())
        )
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
        self._clock: Callable[[], float] = clock if clock is not None else time.monotonic
        self._intents: dict[str, AuditIntent] = {}
        self._intents_dispatched = 0
        self._graph_change_count = 0
        self._rejected_receipts = 0
        self._probe_backed_chain_ids: set[str] = set()

    @property
    def project_id(self) -> str:
        return self._project_id

    @property
    def store(self) -> GraphStore:
        return self._store

    @property
    def budget(self) -> CollaborationBudget:
        return self._budget

    @property
    def exploration(self) -> ExplorationGraph | None:
        """Return the run-scoped exploration lineage graph shared by both agents."""
        return self._exploration

    @property
    def reusable_gate_keys(self) -> frozenset[tuple[str, str]]:
        """Return the chain/gate pairs whose refutation still holds after a resume."""
        return self._reusable_gate_keys

    def is_gate_reusable(self, chain_id: str, gate_id: str) -> bool:
        """Return whether one gate may be skipped because its refutation still holds."""
        return (str(chain_id), str(gate_id)) in self._reusable_gate_keys

    # ------------------------------------------------------------------
    # Dual-graph exploration lineage
    # ------------------------------------------------------------------
    @staticmethod
    def _intent_node_id(task_id: str) -> str:
        """Return the exploration node id of the intent carried by one task."""
        return f"intent:{task_id}"

    @staticmethod
    def _agent_intent_node_id(run_key: str) -> str:
        """Return the exploration node id of the intent carried by one agent run."""
        return f"intent:agent:{run_key}"

    def record_exploration_intent(self, task: VerificationTask) -> str | None:
        """Register one verification task as an exploration intent.

        The intent is anchored to the asset behind the gate and carries the
        fingerprint of that asset, so a later resume can tell whether the
        refutation still holds or the underlying asset changed.
        """
        graph = self._exploration
        if graph is None:
            return None
        intent_id = self._intent_node_id(task.task_id)
        if graph.get_node(intent_id) is not None:
            return intent_id
        asset_node_id = self._gate_asset_node_id(task.chain_id, task.gate_id)
        attributes: dict[str, Any] = {
            "task_id": task.task_id,
            "chain_id": task.chain_id,
            "gate_id": task.gate_id,
            "stage": task.stage.value,
            "kind": task.kind.value,
            "priority": task.priority,
            "round_index": task.round_index,
        }
        if asset_node_id:
            attributes["asset_fingerprint"] = asset_fingerprint(asset_node_id)
            canonical_file, content_fp = self._asset_content_fingerprint(asset_node_id)
            if content_fp:
                attributes["asset_file"] = canonical_file
                attributes["asset_content_fingerprint"] = content_fp
                attributes["asset_fingerprint_kind"] = "content"
            else:
                semantic_fp = self._asset_semantic_fingerprint(asset_node_id)
                if semantic_fp:
                    attributes["asset_semantic_fingerprint"] = semantic_fp
                    attributes["asset_fingerprint_kind"] = "semantic"
        graph.record_intent(
            f"verify gate {task.gate_id} of chain {task.chain_id}",
            node_id=intent_id,
            summary=task.rationale,
            attributes=attributes,
        )
        if asset_node_id:
            graph.record_anchor(intent_id, asset_node_id)
        return intent_id

    def _asset_content_fingerprint(self, asset_node_id: str) -> tuple[str, str]:
        """Return the canonical coordinate and content fingerprint of one asset file."""
        node = self._store.get_node(asset_node_id, project_id=self._project_id)
        if node is None:
            return "", ""
        file_attr = str(node.attributes.get("file") or "")
        if not file_attr.strip():
            return "", ""
        return confined_file_fingerprint(self._roots, file_attr)

    def _asset_semantic_fingerprint(self, asset_node_id: str) -> str:
        """Return the semantic fingerprint of one non-file asset node.

        WAF policies, EDR policies, IAM roles and cloud security groups carry no
        file content, so their fingerprint is derived from the canonical snapshot
        of their attributes. A policy drift therefore changes the fingerprint
        instead of staying invisible to an incremental resume.
        """
        node = self._store.get_node(asset_node_id, project_id=self._project_id)
        if node is None:
            return ""
        return semantic_asset_fingerprint(
            node.node_type.value,
            node.layer.value,
            node.attributes,
        )

    def record_exploration_agent_intent(self, run_key: str, *, title: str = "") -> str | None:
        """Register one agent run as an exploration intent that owns worker traces."""
        graph = self._exploration
        if graph is None:
            return None
        intent_id = self._agent_intent_node_id(run_key)
        if graph.get_node(intent_id) is not None:
            return intent_id
        graph.record_intent(
            title or f"agent run {run_key}",
            node_id=intent_id,
            attributes={"run_key": str(run_key), "kind": "agent_run"},
        )
        return intent_id

    def record_exploration_trace(
        self,
        intent_id: str,
        step_id: str,
        *,
        summary: str,
        tool_name: str = "",
        detail: str = "",
    ) -> str | None:
        """Record one worker trace step under the given exploration intent."""
        graph = self._exploration
        if graph is None or not intent_id:
            return None
        trace = graph.record_trace(
            intent_id,
            step_id,
            summary=summary,
            tool_name=tool_name,
            detail=detail,
        )
        return trace.node_id

    def record_exploration_fact(
        self,
        task: VerificationTask | None,
        obs: ExecutionObservation,
        *,
        asset_node_id: str = "",
    ) -> str | None:
        """Record one sandbox observation as a fact derived from its intent."""
        graph = self._exploration
        if graph is None:
            return None
        intent_id = ""
        if task is not None:
            intent_id = self.record_exploration_intent(task) or ""
        fact_id = f"fact:{obs.task_id}"
        if graph.get_node(fact_id) is not None:
            return fact_id
        fact = graph.record_fact(
            f"sandbox observation {obs.outcome.value} for gate {obs.gate_id}",
            node_id=fact_id,
            summary=obs.error_message or "",
            attributes={
                "task_id": obs.task_id,
                "chain_id": obs.chain_id,
                "gate_id": obs.gate_id,
                "outcome": obs.outcome.value,
                "intent_id": intent_id,
            },
            evidence=tuple(obs.evidences),
        )
        if intent_id:
            graph.record_edge(intent_id, fact.node_id, ExplorationEdgeType.DERIVED_FROM)
        if asset_node_id:
            graph.record_anchor(fact.node_id, asset_node_id)
        if obs.outcome == ObservationOutcome.BLOCKED and intent_id:
            graph.record_edge(fact.node_id, intent_id, ExplorationEdgeType.INVALIDATES)
        return fact.node_id

    def record_exploration_finding(
        self,
        chain_id: str,
        gate: ControlGate,
        *,
        fact_id: str = "",
    ) -> str | None:
        """Record one evidence-backed gate verdict as a finding."""
        graph = self._exploration
        if graph is None:
            return None
        finding_id = f"finding:{chain_id}:{gate.gate_id}"
        if graph.get_node(finding_id) is not None:
            return finding_id
        finding = graph.record_finding(
            f"gate {gate.gate_id} verdict {gate.verdict.value}",
            node_id=finding_id,
            summary=gate.description,
            attributes={
                "chain_id": chain_id,
                "gate_id": gate.gate_id,
                "verdict": gate.verdict.value,
                "stage": gate.stage.value,
                "verification_level": gate.verification_level.value,
                "fact_id": fact_id,
            },
            evidence=tuple(gate.evidences),
        )
        if fact_id:
            graph.record_edge(fact_id, finding.node_id, ExplorationEdgeType.PROVES)
        if gate.node_id:
            graph.record_anchor(finding.node_id, gate.node_id)
        return finding.node_id

    def _gate_asset_node_id(self, chain_id: str, gate_id: str) -> str:
        """Return the asset node id backing one gate of one chain."""
        chain = self.chains.get(chain_id)
        if chain is None:
            return ""
        for gate in chain.gates:
            if gate.gate_id == gate_id and gate.node_id:
                return gate.node_id
        return chain.target_node_id

    def _latest_task_for_gate(self, chain_id: str, gate_id: str) -> VerificationTask | None:
        """Return the most recently enqueued task for one gate."""
        candidates = [
            t for t in self.tasks.values() if t.chain_id == chain_id and t.gate_id == gate_id
        ]
        if not candidates:
            return None
        return max(candidates, key=lambda t: self._task_order.get(t.task_id, 0))

    def exploration_hints(self) -> tuple[dict[str, Any], ...]:
        """Return the open hints other workers left in the shared exploration graph."""
        graph = self._exploration
        if graph is None:
            return ()
        return tuple(
            {
                "node_id": hint.node_id,
                "title": hint.title,
                "summary": hint.summary,
                "attributes": dict(hint.attributes),
            }
            for hint in graph.open_hints()
        )

    def set_probe_backed_chains(self, chain_ids: Sequence[str] | set[str]) -> None:
        """Record chain IDs that have a matching live probe profile for empirical confirmation."""
        with self._lock:
            self._probe_backed_chain_ids = set(chain_ids)

    def _allows_empirical_gate_confirmation(
        self,
        chain_id: str,
        target_gate: ControlGate | None,
        kind: VerificationTaskKind,
    ) -> bool:
        return (
            chain_id in self._probe_backed_chain_ids
            and kind != VerificationTaskKind.CLOSURE_REGRESSION
            and target_gate is not None
            and target_gate.stage in (KillChainStage.WAF_BYPASS, KillChainStage.INITIAL_ACCESS)
            and target_gate.verification_level != VerificationLevel.SANDBOX_CONFIRMED
        )

    def register_chain(self, chain: AttackChain) -> AttackChain:
        """Register or replace an AttackChain tracked on the blackboard.

        A newly registered chain is new work for the intent loop, so the
        registration is counted as a graph change: the coordinator may wake up
        and plan the new chain instead of terminating on an idle board.
        """
        with self._lock:
            stored = _clone_chain(chain)
            self.chains[chain.chain_id] = stored
            self._contexts.pop(chain.chain_id, None)
            self._graph_change_count += 1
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
            if (
                kind == VerificationTaskKind.GATE_VERIFY
                and self.is_gate_reusable(chain_id, gate_id)
            ):
                raise ToolInputError(
                    f"Gate '{gate_id}' of chain '{chain_id}' was already refuted and the"
                    " underlying asset did not change, so it must not be verified again."
                )
            target_gate = next((g for g in chain.gates if g.gate_id == gate_id), None)
            allow_mitigated_gate = (
                self._include_mitigated
                and kind != VerificationTaskKind.CLOSURE_REGRESSION
                and target_gate is not None
                and target_gate.verdict in (GateVerdict.PARTIAL, GateVerdict.UNKNOWN)
            ) or self._allows_empirical_gate_confirmation(chain_id, target_gate, kind)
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
                intent_id=task_id,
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
            self._intents[task.intent_id] = task
            self._intents_dispatched += 1
            self.record_exploration_intent(task)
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

    # ------------------------------------------------------------------
    # Intent registry (M13-1)
    # ------------------------------------------------------------------
    def register_intent(self, intent: AuditIntent) -> AuditIntent:
        """Register one intent in the run-scoped intent registry.

        Registering an intent is what the coordinator counts as *work
        dispatched*: a planning round that registers no new intent is the
        programmatic end of the intent loop.
        """
        with self._lock:
            self._intents[intent.intent_id] = intent
            self._intents_dispatched += 1
            return intent

    def register_code_anchor_intents(
        self,
        store: GraphStore,
        project_id: str,
    ) -> list[AuditIntent]:
        """Register bounded ``code_anchor`` intents for unanchored runtime observations."""
        registered: list[AuditIntent] = []
        nodes = sorted(store.list_nodes(project_id), key=lambda n: n.node_id)
        for node in nodes:
            if node.node_type != NodeType.RUNTIME_OBSERVATION:
                continue
            grade = str(node.attributes.get("evidence_grade") or EvidenceGrade.OBSERVED.value)
            if grade != EvidenceGrade.OBSERVED.value or bool(node.attributes.get("suppressed")):
                continue
            intent_id = f"code-anchor:{node.node_id}"
            with self._lock:
                if intent_id in self._intents:
                    continue
                intent = AuditIntent(
                    intent_id=intent_id,
                    chain_id=node.node_id,
                    gate_id="code_anchor",
                )
                self._intents[intent_id] = intent
                self._intents_dispatched += 1
                registered.append(intent)
        return registered

    def get_intent(self, intent_id: str) -> AuditIntent | None:
        """Return one registered intent by identifier."""
        with self._lock:
            return self._intents.get(intent_id)

    def snapshot_intents(self) -> tuple[AuditIntent, ...]:
        """Return the registered intents ordered by their identifier."""
        with self._lock:
            return tuple(self._intents[i] for i in sorted(self._intents))

    def intents_dispatched(self) -> int:
        """Return how many intents were registered since the last reset."""
        with self._lock:
            return self._intents_dispatched

    def reset_intents_dispatched(self) -> int:
        """Reset the dispatch counter and return its value before the reset."""
        with self._lock:
            previous = self._intents_dispatched
            self._intents_dispatched = 0
            return previous

    def graph_change_count(self) -> int:
        """Return how many graph changes were recorded so far."""
        with self._lock:
            return self._graph_change_count

    def lease_intent(self, intent_id: str, *, now: float | None = None) -> AuditIntent | None:
        """Lease one pending intent for dispatch and bump its version token.

        The lease stamps the reclamation deadline, so a worker that never
        returns a receipt does not stall the intent loop forever.
        """
        with self._lock:
            intent = self._intents.get(intent_id)
            if intent is None or intent.status != VerificationTaskStatus.PENDING:
                return None
            self._stamp_lease_locked(intent, self._clock() if now is None else now)
            return intent

    def reclaim_expired_leases(
        self,
        *,
        now: float | None = None,
        protected: Collection[str] = (),
    ) -> tuple[AuditIntent, ...]:
        """Reclaim the intents whose lease expired without a worker receipt.

        An intent whose worker is still running is protected: reclaiming it
        would dispatch the same work twice. A reclaimed intent becomes
        dispatchable again until it exhausts ``max_intent_attempts``, and is
        cancelled after that.
        """
        current = self._clock() if now is None else now
        guarded = frozenset(protected)
        reclaimed: list[AuditIntent] = []
        with self._lock:
            for intent in self._intents.values():
                if intent.status != VerificationTaskStatus.RUNNING:
                    continue
                if intent.intent_id in guarded:
                    continue
                if intent.lease_expires_at is None or intent.lease_expires_at > current:
                    continue
                if intent.attempts >= self._budget.max_intent_attempts:
                    if isinstance(intent, VerificationTask):
                        self._cancel_single_task_locked(
                            intent,
                            reason=(
                                f"Intent lease expired after {intent.attempts} attempt(s)"
                            ),
                        )
                    else:
                        intent.lease_expires_at = None
                        intent.status = VerificationTaskStatus.CANCELLED
                        intent.version += 1
                else:
                    intent.lease_expires_at = None
                    intent.status = VerificationTaskStatus.PENDING
                reclaimed.append(intent)
        return tuple(reclaimed)

    def apply_worker_receipt(self, receipt: WorkerReceipt) -> bool:
        """Apply one worker receipt to its intent.

        A receipt is rejected unless it answers the attempt that is currently
        leased: the intent version must still match (the intent was reclaimed
        and re-leased in the meantime, so the late answer belongs to a
        superseded attempt) and the intent must still be running (it was
        cancelled, failed or already completed meanwhile). A rejected receipt
        never overwrites the newer attempt.
        """
        with self._lock:
            intent = self._intents.get(receipt.intent_id)
            if intent is None or receipt.intent_version != intent.version:
                self._rejected_receipts += 1
                return False
            if intent.status != VerificationTaskStatus.RUNNING:
                self._rejected_receipts += 1
                return False
            intent.status = receipt.status
            intent.lease_expires_at = None
            return True

    def record_worker_artifacts(
        self,
        receipt: WorkerReceipt,
        *,
        nodes: Sequence[SecurityNode] = (),
        edges: Sequence[SecurityEdge] = (),
        evidences: Sequence[Evidence] = (),
    ) -> bool:
        """Apply a defensive worker receipt and ingest its normalized graph/exploration artifacts.

        A stale, cancelled, or superseded receipt is rejected before any node,
        edge, or exploration fact is written. Accepted completed receipts write
        nodes before edges (two-phase graph invariant), increment the graph
        change counter so the M13-1 wake-up observes the new facts, and record
        exploration lineage + ``audit_anchors`` when an exploration graph is bound.
        """
        with self._lock:
            if not self.apply_worker_receipt(receipt):
                return False
            if receipt.status != VerificationTaskStatus.COMPLETED:
                return True

            mutated = False
            for node in nodes:
                self._store.upsert_node(node)
                mutated = True
            for edge in edges:
                self._store.upsert_edge(edge)
                mutated = True
            if mutated:
                self._graph_change_count += 1

            graph = self._exploration
            if graph is not None:
                intent_node_id = self._intent_node_id(receipt.intent_id)
                if graph.get_node(intent_node_id) is None:
                    graph.record_intent(
                        f"worker intent {receipt.intent_id} ({receipt.worker_id})",
                        node_id=intent_node_id,
                        attributes={
                            "intent_id": receipt.intent_id,
                            "worker_id": receipt.worker_id,
                        },
                    )
                fact_id = f"fact:worker:{receipt.intent_id}"
                if graph.get_node(fact_id) is None:
                    fact = graph.record_fact(
                        f"{receipt.worker_id} completed ({len(receipt.facts)} facts)",
                        node_id=fact_id,
                        summary=self._redactor.redact_text(
                            "; ".join(receipt.facts[:10]) if receipt.facts else "no findings"
                        ),
                        attributes={
                            "intent_id": receipt.intent_id,
                            "worker_id": receipt.worker_id,
                            "fact_count": len(receipt.facts),
                            "anchor_count": len(receipt.anchors),
                        },
                        evidence=tuple(evidences),
                    )
                    graph.record_edge(intent_node_id, fact.node_id, ExplorationEdgeType.DERIVED_FROM)
                    for anchor_id in receipt.anchors:
                        if anchor_id:
                            graph.record_anchor(fact.node_id, anchor_id)
            return True

    def fail_intent(self, intent_id: str) -> bool:
        """Release one leased intent that ended without a worker receipt.

        A verifier that crashed, or a worker future that was cancelled, must
        not leave its intent in RUNNING: the lease is released and the intent
        is marked FAILED, so the final report never carries a task that never
        finished.
        """
        with self._lock:
            intent = self._intents.get(intent_id)
            if intent is None or intent.status != VerificationTaskStatus.RUNNING:
                return False
            intent.status = VerificationTaskStatus.FAILED
            intent.lease_expires_at = None
            intent.version += 1
            return True

    def rejected_receipts(self) -> int:
        """Return how many worker receipts were rejected as stale."""
        with self._lock:
            return self._rejected_receipts

    def _stamp_lease_locked(self, intent: AuditIntent, now: float) -> None:
        """Mark one intent as leased until the configured deadline."""
        intent.status = VerificationTaskStatus.RUNNING
        intent.lease_expires_at = now + self._budget.intent_lease_seconds
        intent.version += 1
        intent.attempts += 1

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
        """Claim up to ``limit`` highest-priority PENDING tasks, auto-pruning blocked chains.

        A claimed task is leased: the lease deadline, the version token and the
        attempt counter are stamped on the intent, so a worker that never
        returns can be reclaimed and a late receipt can be rejected.
        """
        if limit <= 0:
            return []
        now = self._clock()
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
                if chain is None:
                    self._cancel_single_task_locked(
                        task,
                        reason=f"Chain '{task.chain_id}' is not registered on blackboard",
                    )
                    continue
                task_priority = (
                    task.priority if task.priority is not None else task.stage.default_priority
                )
                if chain.status == ChainStatus.CLOSED:
                    self._cancel_single_task_locked(
                        task,
                        reason=f"Chain '{chain.chain_id}' already CLOSED",
                    )
                    continue
                if chain is not None and chain.is_blocked:
                    broken_pri = self._broken_priority(chain)
                    target_gate = next((g for g in chain.gates if g.gate_id == task.gate_id), None)
                    gate_already_blocked = (
                        target_gate is not None
                        and target_gate.verdict == GateVerdict.BLOCKED
                        and not self._allows_empirical_gate_confirmation(
                            chain.chain_id, target_gate, task.kind
                        )
                    )
                    if gate_already_blocked or (
                        not self._include_mitigated
                        and not self._allows_empirical_gate_confirmation(
                            chain.chain_id, target_gate, task.kind
                        )
                        and broken_pri <= task_priority
                    ):
                        self._cancel_single_task_locked(
                            task,
                            reason=f"Pruned by blocked gate (priority {broken_pri})",
                        )
                        continue
                self._stamp_lease_locked(task, now)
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
        # Releasing the lease and bumping the version token turns any receipt
        # the cancelled worker still returns into a stale one, so a cancelled
        # intent can never be revived by a late answer.
        task.lease_expires_at = None
        task.version += 1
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

    def snapshot_cancelled_task_ids(self) -> tuple[str, ...]:
        """Return a thread-safe snapshot of cancelled task IDs."""
        with self._lock:
            return tuple(self.cancelled_task_ids)

    def task_version(self, task_id: str) -> int:
        """Return the current version of ``task_id`` under lock."""
        with self._lock:
            task = self.tasks.get(task_id)
            return task.version if task is not None else 0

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
            self.record_exploration_fact(
                task,
                obs,
                asset_node_id=self._gate_asset_node_id(obs.chain_id, obs.gate_id),
            )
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
        enforce_verdict_evidence(gate, receipt_resolver=self._receipt_resolver)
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
                        applicability=(
                            incoming_gate.applicability
                            if incoming_gate.applicability != GateApplicability.APPLICABLE
                            else existing.applicability
                        ),
                        detection_coverage=(
                            incoming_gate.detection_coverage
                            if incoming_gate.detection_coverage != DetectionCoverage.UNKNOWN
                            else existing.detection_coverage
                        ),
                        requires_all=(
                            tuple(incoming_gate.requires_all)
                            if incoming_gate.requires_all
                            else tuple(existing.requires_all)
                        ),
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
            self.record_exploration_finding(chain_id, incoming_gate)
            if incoming_gate.verdict == GateVerdict.BLOCKED:
                blocked_task = self._latest_task_for_gate(chain_id, incoming_gate.gate_id)
                if blocked_task is not None:
                    intent_id = self._intent_node_id(blocked_task.task_id)
                    if self._exploration is not None:
                        self._exploration.set_status(intent_id, ExplorationStatus.REFUTED)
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
        *,
        sandbox_tier: SandboxTier | None = None,
    ) -> AttackChain:
        """Transition ``chain_id`` to CLOSED with proof evidences and cancel leftover tasks."""
        with self._lock:
            chain = self.chains.get(chain_id)
            if chain is None:
                raise ToolInputError(
                    f"AttackChain '{chain_id}' is not registered on collaboration blackboard."
                )
            if self._receipt_resolver is not None:
                for ev in evidences:
                    ref = (ev.raw_ref or "").strip()
                    if ref.startswith("http-receipt:") and self._receipt_resolver(ref) is None:
                        raise ValueError(
                            f"Closure evidence references unresolvable receipt '{ref}'."
                        )
            if remediation not in chain.remediations:
                chain.remediations.append(remediation)
            chain.mark_closed(list(evidences), sandbox_tier=sandbox_tier)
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

    def coverage_signature(self) -> tuple[int, int, int, int, int]:
        """Return a monotone knowledge-progress tuple.

        Tracks genuine new knowledge rather than raw observation appends so
        repeated ``INCONCLUSIVE`` / ``ENV_ERROR`` rounds on the same gate do
        not reset the Coverage Delta stall brake:
        ``(resolved_gates, bypassed_gates, expanded_anchors, facts, audit_anchors)``.
        """
        with self._lock:
            resolved_gates = 0
            bypassed_gates = 0
            for chain in self.chains.values():
                for gate in chain.gates:
                    if gate.verdict in (GateVerdict.BLOCKED, GateVerdict.BYPASSED):
                        resolved_gates += 1
                    if gate.verdict == GateVerdict.BYPASSED:
                        bypassed_gates += 1
            expanded_count = len(self.expanded_anchors)
            graph = self._exploration
        non_progress_outcomes = {
            ObservationOutcome.INCONCLUSIVE.value,
            ObservationOutcome.ENV_ERROR.value,
        }
        if graph is not None:
            non_progress_fact_ids = {
                node.node_id
                for node in graph.nodes_of_type(ExplorationNodeType.FACT)
                if str(node.attributes.get("outcome") or "").lower() in non_progress_outcomes
            }
            fact_count = (
                len(graph.nodes_of_type(ExplorationNodeType.FACT)) - len(non_progress_fact_ids)
            )
            anchor_count = len(
                {
                    anchor.asset_node_id
                    for anchor in graph.anchors()
                    if anchor.asset_node_id
                    and anchor.exploration_node_id not in non_progress_fact_ids
                }
            )
        else:
            fact_count = 0
            anchor_count = 0
        return (resolved_gates, bypassed_gates, expanded_count, fact_count, anchor_count)


__all__ = [
    "CollaborationBlackboard",
    "_STAGE_PRIORITY_ORDER",
    "_clone_chain",
    "_clone_gate",
    "_parse_remediation",
    "_serialize_remediation",
]
