"""Kill-chain gate, step, remediation, pruning, and attack-chain models."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any

from wallfacer.models.enums import (
    _STAGE_ORDER,
    AnchorMode,
    AnchorRole,
    ChainStatus,
    ControlLayer,
    DetectionCoverage,
    EpistemicState,
    Exploitability,
    GateApplicability,
    GateVerdict,
    ImpactLevel,
    KillChainStage,
    NodeType,
    Reachability,
    SandboxTier,
    VerificationLevel,
)
from wallfacer.models.graph import Evidence, _validate_confidence


@dataclass(slots=True)
class ControlGate:
    """A defensive checkpoint evaluated during Kill Chain reverse deduction."""

    gate_id: str
    layer: ControlLayer
    description: str
    verdict: GateVerdict = GateVerdict.UNKNOWN
    evidences: list[Evidence] = field(default_factory=list)
    stage: KillChainStage = KillChainStage.INITIAL_ACCESS
    priority: int | None = None
    node_id: str | None = None
    verification_level: VerificationLevel = VerificationLevel.STATIC_ANALYSIS
    confidence: float = 1.0
    applicability: GateApplicability = GateApplicability.APPLICABLE
    detection_coverage: DetectionCoverage = DetectionCoverage.UNKNOWN
    requires_all: tuple[str, ...] = ()
    epistemic_state: EpistemicState = EpistemicState.CONFIGURED
    scope: str = ""
    freshness_degraded: bool = False

    def __post_init__(self) -> None:
        if self.priority is None:
            self.priority = self.stage.default_priority
        if self.priority < 1:
            raise ValueError(f"ControlGate priority must be >= 1, got {self.priority!r}.")
        _validate_confidence(self.confidence, "ControlGate")
        # Backward compatibility: legacy callers that set no epistemic state get
        # one derived from the existing verdict evidence (PRD §6.2). A gate
        # backed by an empirical sandbox tier is `verified`; a deterministic
        # verdict that carries applicability/bypass-analysis evidence and is not
        # `blind` is `effective`; anything else stays a bare `configured`
        # posture that cannot prune, mitigate or close.
        if self.epistemic_state is EpistemicState.CONFIGURED:
            self.epistemic_state = self.resolved_epistemic_state

    def _derived_epistemic_state(self) -> EpistemicState:
        """Derive the epistemic state from the current verdict evidence (PRD §6.2).

        * `verified` — empirical sandbox evidence (`SANDBOX_CONFIRMED`).
        * `effective` — deterministic verdict with applicability/bypass
          evidence and the control actually applicable on this path.
        * `configured` — a bare posture claim with no analysis behind it.
        """
        if self.verification_level == VerificationLevel.SANDBOX_CONFIRMED:
            return EpistemicState.VERIFIED
        if (
            self.verdict in (GateVerdict.BLOCKED, GateVerdict.BYPASSED)
            and self.evidences
            and self.applicability is GateApplicability.APPLICABLE
        ):
            return EpistemicState.EFFECTIVE
        return EpistemicState.CONFIGURED

    @property
    def resolved_epistemic_state(self) -> EpistemicState:
        """Return the evidence-backed epistemic state for this gate.

        Gate fields (`verdict`, `verification_level`, `evidences`) may be
        mutated after construction by sandbox verifiers, so the epistemic state
        is re-derived from the current evidence rather than trusting a bare
        field-asserted ``epistemic_state`` without evidence (PRD §6.2). When a
        gate has been downgraded due to cross-layer snapshot skew
        (``freshness_degraded``), an ``effective`` claim is capped at
        ``configured`` until empirical sandbox verification promotes it to
        ``verified``.
        """
        derived = self._derived_epistemic_state()
        if self.freshness_degraded and derived is EpistemicState.EFFECTIVE:
            return EpistemicState.CONFIGURED
        return derived


@dataclass(frozen=True, slots=True)
class ExploitHypothesis:
    """Minimal exploit primitive and indicator deduced for sandbox verification."""

    vuln_type: str
    vector: str
    entry_point: str
    minimal_payload: str = ""
    expected_indicator: str = ""


@dataclass(slots=True)
class ChainStep:
    """One typed step of an attack chain (N3-2, PRD §6.4).

    A step is modelled as precondition -> primitive -> applicable controls ->
    postcondition/capability delta.  Legacy chains without steps still load:
    ``AttackChain.steps`` defaults to an empty list and serializers only emit
    ``steps`` when it is populated.
    """

    step_id: str
    node_id: str
    stage: KillChainStage | None = None
    primitive: str = ""
    precondition: tuple[str, ...] = ()
    controls: tuple[str, ...] = ()
    postcondition: tuple[str, ...] = ()
    capability_delta: tuple[str, ...] = ()
    receipt_ids: tuple[str, ...] = ()
    #: N4-3: ``(source chain id, source step id)`` when this step was re-keyed
    #: by ``compose_chains()``; empty for a step derived from one chain.
    composed_from: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "step_id": self.step_id,
            "node_id": self.node_id,
            "stage": self.stage.value if self.stage is not None else None,
            "primitive": self.primitive,
            "precondition": list(self.precondition),
            "controls": list(self.controls),
            "postcondition": list(self.postcondition),
            "capability_delta": list(self.capability_delta),
        }
        if self.receipt_ids:
            payload["receipt_ids"] = list(self.receipt_ids)
        if self.composed_from:
            payload["composed_from"] = list(self.composed_from)
        return payload

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> ChainStep:
        raw_stage = data.get("stage")
        stage: KillChainStage | None = None
        if raw_stage:
            try:
                stage = KillChainStage(str(raw_stage))
            except ValueError:
                stage = None
        return cls(
            step_id=str(data.get("step_id") or data.get("node_id") or ""),
            node_id=str(data.get("node_id") or ""),
            stage=stage,
            primitive=str(data.get("primitive") or ""),
            precondition=tuple(str(x) for x in (data.get("precondition") or ())),
            controls=tuple(str(x) for x in (data.get("controls") or ())),
            postcondition=tuple(str(x) for x in (data.get("postcondition") or ())),
            capability_delta=tuple(str(x) for x in (data.get("capability_delta") or ())),
            receipt_ids=tuple(str(x) for x in (data.get("receipt_ids") or ())),
            composed_from=tuple(str(x) for x in (data.get("composed_from") or ())),
        )


#: Remediation action types whose verification path does not exist under the
#: current HTTP-only benign-control contract (N2-1, PRD §6.11, ARCH §6.6).
#: These are emitted as *advisory* recommendations and explicitly labelled
#: **not closable with the current HTTP-only verification contract**.
ADVISORY_ACTION_TYPES: frozenset[str] = frozenset(
    {
        "sg_tighten",
        "iam_least_privilege",
        "baseline_harden",
        "edr_policy_harden",
        # N3-6: Kubernetes NetworkPolicy and RBAC bindings get their own
        # advisory action types instead of degrading to generic network
        # tightening; both are non-HTTP and stay explicitly advisory.
        "k8s_network_policy_deny",
        "k8s_rbac_least_privilege",
    }
)

ADVISORY_VERIFICATION_CONTRACT = "http_only_benign_control"


@dataclass(frozen=True, slots=True)
class RemediationOption:
    """A candidate action to break an attack chain at minimal operational cost."""

    layer: ControlLayer
    title: str
    action_type: str  # e.g., "code_patch", "waf_virtual_patch", "sg_tighten", "iam_least_privilege"
    estimated_cost: str  # e.g., "low", "medium", "high"
    patch_preview: str = ""
    target_stage: KillChainStage | None = None
    time_to_apply: str = "minutes"

    @property
    def advisory(self) -> bool:
        """True when this remediation is advisory only (not closable under HTTP-only proof)."""
        return self.action_type in ADVISORY_ACTION_TYPES

    @property
    def closable(self) -> bool:
        """True when this remediation can be verified/closed by the HTTP-only contract."""
        return not self.advisory

    @property
    def closure_note(self) -> str:
        """Human-readable closability statement for reports and MCP payloads."""
        if self.closable:
            return (
                f"'{self.action_type}' can be replayed by the HTTP-only benign-control "
                "verification contract."
            )
        return (
            f"Advisory only: '{self.action_type}' cannot be verified by the HTTP-only "
            "benign-control contract and is not closable; apply it with your own "
            "layer-specific evidence or policy simulator."
        )


@dataclass(frozen=True, slots=True)
class ChokePointRecommendation:
    """Cross-chain controllable node ranked by weighted risk cut per remediation cost."""

    node_id: str
    node_type: NodeType
    layer: ControlLayer
    name: str
    covered_chain_ids: tuple[str, ...]
    newly_cut_chain_ids: tuple[str, ...]
    total_active_chains: int
    cut_ratio: float
    cumulative_cut_ratio: float
    weighted_cut_risk: float
    remediation_cost: float
    leverage_score: float
    recommended_action: str
    rationale: str = ""
    #: N3-6: True when ``recommended_action`` is an advisory action type (it
    #: cannot be verified by the HTTP-only benign-control contract).
    advisory: bool = False
    #: P4-A: Sum of least-resistance frontier risk cut across ``newly_cut_chain_ids``.
    frontier_risk_reduction: float = 0.0
    #: P4-A: Count of Top least-resistance frontier chains cut by this node.
    top_frontier_chains_cut: int = 0
    #: P4-A: Concrete defender fix target hint (route, file:line, proxy rule, or permission).
    target_summary: str = ""


@dataclass(frozen=True, slots=True)
class PruningDecision:
    """Record of a gate-driven pruning decision and its invalidation key (PRD §6.2).

    A pruning decision is only trustworthy while the gate, the evidence that
    justified it, the recorded environment `scope`, and the alignment /
    snapshot fingerprint it was taken against still hold. When the alignment
    or snapshot fingerprint changes the decision is invalidated and the chain
    must be re-evaluated rather than silently staying pruned.
    """

    gate_id: str
    epistemic_state: EpistemicState
    scope: str
    evidence_summary: tuple[str, ...] = ()
    alignment_fingerprint: str = ""
    snapshot_fingerprint: str = ""
    reason: str = ""
    #: N4-0 / PRD §6.10: the layers this decision depends on, and the per-layer
    #: collection timestamps observed when it was taken.  A subsequent per-layer
    #: time drift inside ``layers`` invalidates the decision.
    layers: tuple[str, ...] = ()
    layer_timestamps: dict[str, str] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "gate_id": self.gate_id,
            "epistemic_state": self.epistemic_state.value,
            "scope": self.scope,
            "evidence_summary": list(self.evidence_summary),
            "alignment_fingerprint": self.alignment_fingerprint,
            "snapshot_fingerprint": self.snapshot_fingerprint,
            "reason": self.reason,
        }
        if self.layers:
            payload["layers"] = list(self.layers)
        if self.layer_timestamps:
            payload["layer_timestamps"] = dict(self.layer_timestamps)
        return payload

    def is_valid_for(
        self,
        *,
        alignment_fingerprint: str | None = None,
        snapshot_fingerprint: str | None = None,
    ) -> bool:
        """Return False when alignment or snapshot fingerprint changed since pruning."""
        if alignment_fingerprint is not None and alignment_fingerprint != self.alignment_fingerprint:
            return False
        if snapshot_fingerprint is not None and snapshot_fingerprint != self.snapshot_fingerprint:
            return False
        return True


@dataclass(slots=True)
class AttackChain:
    """A reverse-deduced path from code anchor through Kill Chain gates to impact."""

    chain_id: str
    target_node_id: str
    path_node_ids: list[str]
    gates: list[ControlGate] = field(default_factory=list)
    status: ChainStatus = ChainStatus.NEEDS_SANDBOX_CHECK
    remediations: list[RemediationOption] = field(default_factory=list)
    project_id: str = "default"
    anchor_node_id: str | None = None
    exploit_hypothesis: ExploitHypothesis | None = None
    blast_radius_node_ids: list[str] = field(default_factory=list)
    verification_level: VerificationLevel = VerificationLevel.STATIC_ANALYSIS
    closure_evidences: list[Evidence] = field(default_factory=list)
    crown_jewel_ids: list[str] = field(default_factory=list)
    impact_level: ImpactLevel = ImpactLevel.LOW
    anchor_mode: AnchorMode = AnchorMode.CODE_SINK
    anchor_role: AnchorRole | None = None
    pruning_decision: PruningDecision | None = None
    reachability: Reachability = Reachability.UNKNOWN
    exploitability: Exploitability | None = None
    steps: list[ChainStep] = field(default_factory=list)

    def __post_init__(self) -> None:
        if self.anchor_node_id is None:
            self.anchor_node_id = self.target_node_id
        if self.exploitability is None:
            self.exploitability = Exploitability.from_chain_status(self.status)
        if self.status == ChainStatus.CLOSED and not self.closure_evidences:
            raise ValueError(
                "AttackChain with status CLOSED requires at least one closure Evidence artifact."
            )

    @property
    def is_blocked(self) -> bool:
        """Return True if at least one gate *soundly* blocks the chain.

        Per PRD §6.2 a pure `configured` posture never prunes, mitigates or
        closes: only a gate whose epistemic state is at least `effective`
        (deterministic applicability/bypass analysis with a recorded scope) may
        count as a blocking control. Legacy gates default to `configured` and
        therefore stop pruning chains on their own; a gate that carries a
        deterministic verdict and a scope is upgraded to `effective`.
        """
        return any(
            gate.verdict == GateVerdict.BLOCKED
            and gate.resolved_epistemic_state.allows_prune
            for gate in self.gates
        )

    @property
    def blocking_gate(self) -> ControlGate | None:
        """Return the highest-priority sound blocking gate, if any."""
        for gate in self.ordered_gates():
            if gate.verdict == GateVerdict.BLOCKED and gate.resolved_epistemic_state.allows_prune:
                return gate
        return None

    def ordered_gates(self) -> list[ControlGate]:
        """Return control gates ordered by Kill Chain reverse-deduction priority."""
        return sorted(
            self.gates,
            key=lambda gate: (
                gate.priority if gate.priority is not None else gate.stage.default_priority,
                _STAGE_ORDER[gate.stage],
                gate.gate_id,
            ),
        )

    @property
    def broken_stage(self) -> KillChainStage | None:
        """Return the highest-priority Kill Chain stage that soundly blocks this chain, if any."""
        gate = self.blocking_gate
        return gate.stage if gate is not None else None

    def refresh_status(self) -> ChainStatus:
        """Recompute chain status from the current control gate verdicts.

        Reachability is orthogonal to exploitability (PRD §6.3): a chain with
        `reachability = no_route` is never reported `exploitable`, because the
        graph contains no entry route that would make the exploit reachable.
        """
        if self.status == ChainStatus.CLOSED and self.closure_evidences:
            self._sync_exploitability()
            return ChainStatus.CLOSED
        if self.is_blocked:
            self.status = ChainStatus.MITIGATED
        elif self.reachability is Reachability.NO_ROUTE:
            # A finding with no known entry route is a coverage gap/candidate,
            # never an `exploitable` chain.
            self.status = ChainStatus.NEEDS_SANDBOX_CHECK
        elif self.gates and all(gate.verdict == GateVerdict.BYPASSED for gate in self.gates):
            self.status = ChainStatus.EXPLOITABLE
        else:
            self.status = ChainStatus.NEEDS_SANDBOX_CHECK
        self._sync_exploitability()
        return self.status

    def _sync_exploitability(self) -> None:
        """Keep the orthogonal exploitability axis aligned with the chain status."""
        self.exploitability = Exploitability.from_chain_status(self.status)
        if self.reachability is Reachability.NO_ROUTE:
            # No route => at best a candidate, never confirmed.
            if self.exploitability is Exploitability.CONFIRMED:
                self.exploitability = Exploitability.CANDIDATE

    def mark_closed(
        self,
        evidences: list[Evidence],
        *,
        verification_level: VerificationLevel | None = None,
        sandbox_tier: SandboxTier | None = None,
    ) -> ChainStatus:
        """Transition chain to CLOSED only when verifiable closure evidence is provided."""
        if not evidences:
            raise ValueError("Closing an attack chain requires at least one Evidence artifact.")
        for ev in evidences:
            if not (ev.source.strip() and ev.location.strip() and ev.summary.strip()):
                raise ValueError(
                    "Closure Evidence artifacts must have non-empty source, location, and summary."
                )
        self.closure_evidences.extend(evidences)
        if verification_level is not None:
            self.verification_level = verification_level
        elif sandbox_tier is not None:
            self.verification_level = (
                VerificationLevel.SANDBOX_CONFIRMED
                if sandbox_tier.confirms_empirically
                else VerificationLevel.STATIC_ANALYSIS
            )
        else:
            self.verification_level = VerificationLevel.SANDBOX_CONFIRMED
        self.status = ChainStatus.CLOSED
        self._sync_exploitability()
        return self.status

