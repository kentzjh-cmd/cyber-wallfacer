"""Controlled blackboard tools exposed exclusively to ThreatStrategistAgent."""

from __future__ import annotations

from collections.abc import Callable, Sequence
from pathlib import Path
from typing import TYPE_CHECKING, Any, Protocol

from wallfacer.agentcore import (
    AgentGuardrailError,
    AgentTool,
    Redactor,
    RegexRedactor,
    ToolInputError,
    enforce_verdict_evidence,
)
from wallfacer.agentcore.tools import (
    DEFAULT_MAX_FILE_BYTES,
    CodeAuditSessionState,
    FindCallersTool,
    GetBackwardPathsTool,
    GetBlastRadiusTool,
    GetFileOutlineTool,
    InspectWafRulesTool,
    ListWorkspaceFilesTool,
    QueryGraphTool,
    ReadCodeContextTool,
    SearchCodeTool,
)
from wallfacer.models import (
    AttackChain,
    CollaborationBudget,
    ControlGate,
    ControlLayer,
    Evidence,
    ExecutionObservation,
    ExploitHypothesis,
    GateVerdict,
    KillChainStage,
    VerificationLevel,
    VerificationTask,
    VerificationTaskKind,
)

if TYPE_CHECKING:
    from wallfacer.graph import GraphStore


class CollaborationBlackboardProtocol(Protocol):
    """Minimal contract connecting strategist tools to the collaboration blackboard."""

    @property
    def project_id(self) -> str:
        """Project identifier scoped on this blackboard."""
        ...

    @property
    def store(self) -> GraphStore:
        """Backing security graph store."""
        ...

    @property
    def budget(self) -> CollaborationBudget:
        """Active collaboration budget bounds."""
        ...

    def get_chain(self, chain_id: str) -> AttackChain | None:
        """Return a tracked AttackChain by ``chain_id`` if registered."""
        ...

    def get_task(self, task_id: str) -> VerificationTask | None:
        """Return a tracked VerificationTask by ``task_id`` if registered."""
        ...

    def register_chain(self, chain: AttackChain) -> AttackChain:
        """Register or update an AttackChain on the blackboard."""
        ...

    def enqueue_task(
        self,
        chain_id: str,
        gate_id: str,
        stage: KillChainStage,
        kind: VerificationTaskKind = VerificationTaskKind.GATE_VERIFY,
        hypothesis: ExploitHypothesis | None = None,
        priority: int | None = None,
        rationale: str = "",
        probe_overrides: dict[str, Any] | None = None,
    ) -> VerificationTask:
        """Enqueue a verification task after checking round, chain, and global budgets."""
        ...

    def cancel_chain_tasks(
        self,
        chain_id: str,
        reason: str,
        min_priority: int = 1,
    ) -> list[str]:
        """Cancel pending or in-flight tasks for ``chain_id`` at or below ``min_priority`` priority."""
        ...

    def has_matching_sandbox_observation(
        self,
        chain_id: str,
        gate_id: str,
        verdict: GateVerdict,
    ) -> ExecutionObservation | None:
        """Return a matching verifier observation with evidence if one exists."""
        ...

    def apply_verified_gate(
        self,
        chain_id: str,
        gate: ControlGate,
        save_to_store: bool = True,
        exploit_hypothesis: ExploitHypothesis | None = None,
    ) -> tuple[AttackChain, list[str]]:
        """Update a gate verdict on ``chain_id`` and cancel lower-priority tasks if blocked."""
        ...

    def try_mark_anchor_expanded(self, anchor_node_id: str) -> bool:
        """Attempt to reserve an expansion slot for ``anchor_node_id``."""
        ...


def _merge_hypothesis(
    base: ExploitHypothesis | None,
    override: dict[str, Any] | None,
    redactor: Redactor,
) -> ExploitHypothesis | None:
    if override is None:
        return base
    if not isinstance(override, dict):
        raise ToolInputError("hypothesis must be a JSON object.")
    cleaned = redactor.redact_mapping(override)
    vuln_type = str(cleaned.get("vuln_type") or (base.vuln_type if base else "SQLi")).strip()
    vector = str(cleaned.get("vector") or (base.vector if base else "")).strip()
    entry_point = str(cleaned.get("entry_point") or (base.entry_point if base else "/")).strip()
    minimal_payload = str(
        cleaned.get("minimal_payload")
        if "minimal_payload" in cleaned
        else (base.minimal_payload if base else "")
    )
    expected_indicator = str(
        cleaned.get("expected_indicator")
        or (base.expected_indicator if base else "sink_execution_canary")
    ).strip()
    return ExploitHypothesis(
        vuln_type=vuln_type,
        vector=vector or f"HTTP probe to {entry_point}",
        entry_point=entry_point,
        minimal_payload=minimal_payload,
        expected_indicator=expected_indicator,
    )


class DispatchVerificationTaskTool:
    """Enqueue an async VerificationTask for VerificationExecutorAgent without executing it directly."""

    name = "dispatch_verification_task"
    description = (
        "Dispatch a VerificationTask with a refined ExploitHypothesis to the isolated "
        "VerificationExecutorAgent via the shared blackboard."
    )
    input_schema: dict[str, Any] = {
        "type": "object",
        "properties": {
            "chain_id": {"type": "string"},
            "gate_id": {"type": "string"},
            "stage": {
                "type": "string",
                "enum": [s.value for s in KillChainStage],
                "default": KillChainStage.WAF_BYPASS.value,
            },
            "kind": {
                "type": "string",
                "enum": [k.value for k in VerificationTaskKind],
                "default": VerificationTaskKind.GATE_VERIFY.value,
            },
            "hypothesis": {"type": "object"},
            "priority": {"type": "integer"},
            "rationale": {"type": "string"},
            "probe_overrides": {"type": "object"},
        },
        "required": ["chain_id", "gate_id"],
    }

    def __init__(
        self,
        blackboard: CollaborationBlackboardProtocol,
        redactor: Redactor | None = None,
    ) -> None:
        self._blackboard = blackboard
        self._redactor: Redactor = redactor if redactor is not None else RegexRedactor()

    def execute(self, args: dict[str, Any]) -> dict[str, Any]:
        chain_id = str(args["chain_id"]).strip()
        gate_id = str(args["gate_id"]).strip()
        if not chain_id or not gate_id:
            raise ToolInputError("Both chain_id and gate_id must be non-empty strings.")

        chain = self._blackboard.get_chain(chain_id)
        if chain is None:
            raise ToolInputError(
                f"AttackChain '{chain_id}' is not registered on collaboration blackboard."
            )

        try:
            stage = KillChainStage(
                str(args.get("stage") or KillChainStage.WAF_BYPASS.value).strip()
            )
            kind = VerificationTaskKind(
                str(args.get("kind") or VerificationTaskKind.GATE_VERIFY.value).strip()
            )
        except ValueError as exc:
            raise ToolInputError(f"Invalid task stage or kind: {exc}") from exc

        priority_raw = args.get("priority")
        priority = int(priority_raw) if priority_raw is not None else None
        hypothesis = _merge_hypothesis(chain.exploit_hypothesis, args.get("hypothesis"), self._redactor)
        rationale = self._redactor.redact_text(str(args.get("rationale") or "").strip())
        probe_overrides_raw = args.get("probe_overrides")
        if probe_overrides_raw is not None and not isinstance(probe_overrides_raw, dict):
            raise ToolInputError("probe_overrides must be a JSON object when provided.")
        probe_overrides = (
            self._redactor.redact_mapping(probe_overrides_raw)
            if isinstance(probe_overrides_raw, dict)
            else {}
        )

        task = self._blackboard.enqueue_task(
            chain_id=chain_id,
            gate_id=gate_id,
            stage=stage,
            kind=kind,
            hypothesis=hypothesis,
            priority=priority,
            rationale=rationale,
            probe_overrides=probe_overrides,
        )
        return {
            "task_id": task.task_id,
            "chain_id": task.chain_id,
            "gate_id": task.gate_id,
            "stage": task.stage.value,
            "kind": task.kind.value,
            "round_index": task.round_index,
            "priority": task.priority,
            "status": task.status.value,
        }


class CancelChainTasksTool:
    """Cancel lower-priority queued/running verification tasks on a pruned or blocked chain."""

    name = "cancel_chain_tasks"
    description = (
        "Cancel pending or in-flight verification tasks for an AttackChain when a higher-priority "
        "Kill Chain gate already blocks exploitation."
    )
    input_schema: dict[str, Any] = {
        "type": "object",
        "properties": {
            "chain_id": {"type": "string"},
            "reason": {"type": "string"},
            "min_priority": {"type": "integer", "default": 1},
        },
        "required": ["chain_id", "reason"],
    }

    def __init__(
        self,
        blackboard: CollaborationBlackboardProtocol,
        redactor: Redactor | None = None,
    ) -> None:
        self._blackboard = blackboard
        self._redactor: Redactor = redactor if redactor is not None else RegexRedactor()

    def execute(self, args: dict[str, Any]) -> dict[str, Any]:
        chain_id = str(args["chain_id"]).strip()
        if self._blackboard.get_chain(chain_id) is None:
            raise ToolInputError(
                f"AttackChain '{chain_id}' is not registered on collaboration blackboard."
            )
        reason = self._redactor.redact_text(str(args["reason"]).strip())
        if not reason:
            raise ToolInputError("Cancellation reason must be non-empty.")
        min_priority = int(args.get("min_priority", 1))
        if min_priority < 1:
            raise ToolInputError(f"min_priority must be >= 1, got {min_priority!r}.")
        cancelled = self._blackboard.cancel_chain_tasks(
            chain_id, reason=reason, min_priority=min_priority
        )
        return {
            "chain_id": chain_id,
            "cancelled_task_ids": cancelled,
            "cancelled_count": len(cancelled),
            "reason": reason,
        }


class RecordVerifiedGateVerdictTool:
    """Persist an evidence-backed ControlGate verdict grounded in verifier observations."""

    name = "record_verified_gate_verdict"
    description = (
        "Record a ControlGate verdict on the collaboration blackboard. Claims of sandbox_confirmed "
        "require a matching ExecutionObservation from VerificationExecutorAgent."
    )
    input_schema: dict[str, Any] = {
        "type": "object",
        "properties": {
            "chain_id": {"type": "string"},
            "gate_id": {"type": "string"},
            "layer": {"type": "string"},
            "stage": {"type": "string"},
            "verdict": {"type": "string"},
            "verification_level": {"type": "string"},
            "description": {"type": "string"},
            "evidences": {"type": "array"},
            "node_id": {"type": "string"},
        },
        "required": ["chain_id", "gate_id", "layer", "stage", "verdict", "description", "evidences"],
    }

    def __init__(
        self,
        blackboard: CollaborationBlackboardProtocol,
        redactor: Redactor | None = None,
    ) -> None:
        self._blackboard = blackboard
        self._redactor: Redactor = redactor if redactor is not None else RegexRedactor()

    def execute(self, args: dict[str, Any]) -> dict[str, Any]:
        chain_id = str(args["chain_id"]).strip()
        chain = self._blackboard.get_chain(chain_id)
        if chain is None:
            stored = self._blackboard.store.get_chain(
                chain_id, project_id=self._blackboard.project_id
            )
            if stored is None:
                raise ToolInputError(
                    f"AttackChain '{chain_id}' not found in project '{self._blackboard.project_id}'."
                )
            self._blackboard.register_chain(stored)

        try:
            evidences = [
                Evidence(
                    source=self._redactor.redact_text(str(ev["source"])),
                    location=self._redactor.redact_text(str(ev["location"])),
                    summary=self._redactor.redact_text(str(ev["summary"])),
                    raw_ref=ev.get("raw_ref"),
                )
                for ev in args.get("evidences", [])
            ]
            gate = ControlGate(
                gate_id=str(args["gate_id"]).strip(),
                layer=ControlLayer(str(args["layer"]).strip()),
                stage=KillChainStage(str(args["stage"]).strip()),
                description=self._redactor.redact_text(str(args["description"])),
                verdict=GateVerdict(str(args["verdict"]).strip()),
                verification_level=VerificationLevel(
                    str(
                        args.get("verification_level", VerificationLevel.STATIC_ANALYSIS.value)
                    ).strip()
                ),
                evidences=evidences,
                node_id=args.get("node_id"),
            )
        except (KeyError, TypeError, ValueError) as exc:
            raise ToolInputError(f"Invalid ControlGate argument: {exc}") from exc

        verified_hypothesis: ExploitHypothesis | None = None
        if gate.verification_level == VerificationLevel.SANDBOX_CONFIRMED:
            if gate.verdict not in (GateVerdict.BLOCKED, GateVerdict.BYPASSED):
                raise AgentGuardrailError(
                    f"sandbox_confirmed verdict on gate '{gate.gate_id}' must be 'blocked' or "
                    f"'bypassed', got '{gate.verdict.value}'."
                )
            matching_obs = self._blackboard.has_matching_sandbox_observation(
                chain_id, gate.gate_id, gate.verdict
            )
            if matching_obs is None:
                raise AgentGuardrailError(
                    f"Cannot mark gate '{gate.gate_id}' on chain '{chain_id}' as "
                    f"sandbox_confirmed ({gate.verdict.value}) without a matching "
                    "ExecutionObservation with evidence from VerificationExecutorAgent."
                )
            if gate.verdict == GateVerdict.BYPASSED:
                matching_task = self._blackboard.get_task(matching_obs.task_id)
                if matching_task is not None and matching_task.hypothesis is not None:
                    verified_hypothesis = matching_task.hypothesis
            seen_locs = {(e.source, e.location, e.summary) for e in gate.evidences}
            for obs_ev in matching_obs.evidences:
                key = (obs_ev.source, obs_ev.location, obs_ev.summary)
                if key not in seen_locs:
                    gate.evidences.append(obs_ev)
                    seen_locs.add(key)

        enforce_verdict_evidence(gate)
        updated_chain, auto_cancelled = self._blackboard.apply_verified_gate(
            chain_id,
            gate,
            save_to_store=True,
            exploit_hypothesis=verified_hypothesis,
        )
        return {
            "chain_id": updated_chain.chain_id,
            "gate_id": gate.gate_id,
            "verdict": gate.verdict.value,
            "verification_level": gate.verification_level.value,
            "chain_status": updated_chain.status.value,
            "evidence_count": len(gate.evidences),
            "auto_cancelled_task_ids": auto_cancelled,
        }


class ExpandChainAnchorTool:
    """Dynamically deduce and register additional AttackChains from a pivot SecurityNode anchor."""

    name = "expand_chain_anchor"
    description = (
        "Trace backward Kill Chain paths from a newly identified pivot or non-sink SecurityNode "
        "anchor and register discovered chains onto the collaboration blackboard."
    )
    input_schema: dict[str, Any] = {
        "type": "object",
        "properties": {
            "anchor_node_id": {"type": "string"},
            "rationale": {"type": "string"},
        },
        "required": ["anchor_node_id"],
    }

    def __init__(
        self,
        blackboard: CollaborationBlackboardProtocol,
        expand_anchor_fn: Callable[[str], Sequence[AttackChain]] | None = None,
    ) -> None:
        self._blackboard = blackboard
        self._expand_anchor_fn = expand_anchor_fn

    def execute(self, args: dict[str, Any]) -> dict[str, Any]:
        anchor_node_id = str(args["anchor_node_id"]).strip()
        if not anchor_node_id:
            raise ToolInputError("anchor_node_id must be non-empty.")

        node = self._blackboard.store.get_node(
            anchor_node_id, project_id=self._blackboard.project_id
        )
        if node is None:
            raise ToolInputError(
                f"SecurityNode '{anchor_node_id}' not found in project '{self._blackboard.project_id}'."
            )

        if not self._blackboard.try_mark_anchor_expanded(anchor_node_id):
            raise ToolInputError(
                f"Anchor '{anchor_node_id}' already expanded or expansion limit reached."
            )

        if self._expand_anchor_fn is not None:
            deduced = list(self._expand_anchor_fn(anchor_node_id))
        else:
            from wallfacer.deduction.engine import WallbreakerDeductionEngine

            deduced = WallbreakerDeductionEngine().deduce_chains(
                self._blackboard.store,
                anchor_node_id,
                project_id=self._blackboard.project_id,
            )

        new_chain_ids: list[str] = []
        serialized: list[dict[str, Any]] = []
        for chain in deduced:
            existed = self._blackboard.get_chain(chain.chain_id) is not None
            registered = self._blackboard.register_chain(chain)
            if not existed:
                new_chain_ids.append(registered.chain_id)
            serialized.append(
                {
                    "chain_id": registered.chain_id,
                    "status": registered.status.value,
                    "path_node_ids": list(registered.path_node_ids),
                    "gates": [
                        {
                            "gate_id": g.gate_id,
                            "stage": g.stage.value,
                            "verdict": g.verdict.value,
                        }
                        for g in registered.ordered_gates()
                    ],
                }
            )

        return {
            "anchor_node_id": anchor_node_id,
            "chain_count": len(deduced),
            "new_chain_ids": new_chain_ids,
            "chains": serialized,
        }


def build_strategist_tools(
    blackboard: CollaborationBlackboardProtocol,
    workspace_root: str | Path,
    redactor: Redactor | None = None,
    allowed_roots: Sequence[str | Path] | None = None,
    session: CodeAuditSessionState | None = None,
    max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
    expand_anchor_fn: Callable[[str], Sequence[AttackChain]] | None = None,
) -> list[AgentTool]:
    """Build the controlled 13-tool surface for ThreatStrategistAgent (no sandbox execution tools)."""
    active_redactor = redactor if redactor is not None else RegexRedactor()
    active_session = (
        session if session is not None else CodeAuditSessionState(max_file_bytes=max_file_bytes)
    )
    store = blackboard.store
    project_id = blackboard.project_id
    return [
        QueryGraphTool(store, project_id, active_redactor),
        GetBackwardPathsTool(store, project_id),
        GetBlastRadiusTool(store, project_id, active_redactor),
        ListWorkspaceFilesTool(workspace_root, allowed_roots=allowed_roots),
        GetFileOutlineTool(
            workspace_root,
            active_redactor,
            allowed_roots=allowed_roots,
            session=active_session,
            max_file_bytes=max_file_bytes,
        ),
        SearchCodeTool(
            workspace_root,
            active_redactor,
            allowed_roots=allowed_roots,
            session=active_session,
            max_file_bytes=max_file_bytes,
        ),
        ReadCodeContextTool(
            workspace_root,
            active_redactor,
            allowed_roots=allowed_roots,
            session=active_session,
            max_file_bytes=max_file_bytes,
        ),
        FindCallersTool(
            workspace_root,
            active_redactor,
            allowed_roots=allowed_roots,
            session=active_session,
            max_file_bytes=max_file_bytes,
        ),
        InspectWafRulesTool(store, project_id, active_redactor),
        DispatchVerificationTaskTool(blackboard, active_redactor),
        CancelChainTasksTool(blackboard, active_redactor),
        RecordVerifiedGateVerdictTool(blackboard, active_redactor),
        ExpandChainAnchorTool(blackboard, expand_anchor_fn=expand_anchor_fn),
    ]


__all__ = [
    "CancelChainTasksTool",
    "CollaborationBlackboardProtocol",
    "DispatchVerificationTaskTool",
    "ExpandChainAnchorTool",
    "RecordVerifiedGateVerdictTool",
    "build_strategist_tools",
]
