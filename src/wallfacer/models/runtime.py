"""Verification runtime, intent, observation, budget, and context models."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from wallfacer.models.chain import ExploitHypothesis, RemediationOption
from wallfacer.models.enums import (
    KillChainStage,
    ObservationOutcome,
    SandboxTier,
    VerificationTaskKind,
    VerificationTaskStatus,
)
from wallfacer.models.graph import Evidence


@dataclass(frozen=True, slots=True)
class SandboxReplayResult:
    """Deterministic outcome of replaying an exploit probe inside an isolated sandbox."""

    chain_id: str
    gate_id: str
    waf_blocked: bool
    sink_triggered: bool
    http_status: int | None = None
    matched_rule_ids: tuple[str, ...] = ()
    evidences: tuple[Evidence, ...] = ()
    # False when no probe could be executed at all. A missing probe carries no
    # information about the control, so it must not be read as "not blocked".
    probe_executed: bool = True
    sandbox_tier: SandboxTier | None = None


@dataclass(frozen=True, slots=True)
class ProofOfClosureResult:
    """Regression verification proof showing whether a remediation breaks the attack chain."""

    chain_id: str
    remediation: RemediationOption
    closed: bool
    replay_result: SandboxReplayResult | None = None
    evidences: tuple[Evidence, ...] = ()
    control_passed: bool | None = None


@dataclass(slots=True)
class AuditIntent:
    """One dispatchable unit of work inside the intent-driven collaboration loop.

    An intent is the unit the coordinator leases, dispatches and reclaims. It is
    deliberately chain-agnostic: a verification intent points at one gate of one
    chain, while a defensive-worker intent points at an asset only.

    ``lease_expires_at`` is the reclamation deadline of a dispatched intent. A
    worker that never returns a :class:`WorkerReceipt` before that deadline loses
    the lease, so the intent becomes dispatchable again instead of stalling the
    loop. ``version`` is the optimistic-concurrency token: it is bumped on every
    lease, and on cancellation or failure, so a late receipt for an
    already-reclaimed, cancelled or already finished intent is rejected rather
    than overwriting the newer attempt.
    """

    intent_id: str
    chain_id: str = ""
    gate_id: str = ""
    status: VerificationTaskStatus = VerificationTaskStatus.PENDING
    lease_expires_at: float | None = None
    version: int = 1
    attempts: int = 0

    def __post_init__(self) -> None:
        if not self.intent_id:
            raise ValueError("AuditIntent intent_id must not be empty.")
        if self.version < 1:
            raise ValueError(f"AuditIntent version must be >= 1, got {self.version!r}.")
        if self.attempts < 0:
            raise ValueError(f"AuditIntent attempts must be >= 0, got {self.attempts!r}.")


@dataclass(slots=True)
class VerificationTask(AuditIntent):
    """Task unit dispatched by ThreatStrategistAgent to VerificationExecutorAgent.

    A verification task is the specialised :class:`AuditIntent` of the
    intent-driven loop: it inherits the intent identifier, the lease deadline and
    the version token, and keeps ``task_id`` as a read-only alias of the inherited
    identifier so the existing task-shaped call sites stay unchanged.
    """

    stage: KillChainStage = KillChainStage.WAF_BYPASS
    kind: VerificationTaskKind = VerificationTaskKind.GATE_VERIFY
    hypothesis: ExploitHypothesis | None = None
    round_index: int = 1
    priority: int | None = None
    rationale: str = ""
    probe_overrides: dict[str, Any] = field(default_factory=dict)
    project_id: str = "default"

    def __post_init__(self) -> None:
        AuditIntent.__post_init__(self)
        if not self.chain_id or not self.gate_id:
            raise ValueError(
                "VerificationTask requires a non-empty chain_id and gate_id, got "
                f"chain_id={self.chain_id!r} gate_id={self.gate_id!r}."
            )
        if self.priority is None:
            self.priority = self.stage.default_priority
        if self.priority < 1:
            raise ValueError(f"VerificationTask priority must be >= 1, got {self.priority!r}.")
        if self.round_index < 1:
            raise ValueError(
                f"VerificationTask round_index must be >= 1, got {self.round_index!r}."
            )

    @property
    def task_id(self) -> str:
        """Return the inherited intent identifier under its legacy task-scoped name."""
        return self.intent_id


@dataclass(frozen=True, slots=True)
class ExecutionObservation:
    """Deterministic runtime observation written back to the collaboration blackboard."""

    task_id: str
    chain_id: str
    gate_id: str
    outcome: ObservationOutcome
    replay_result: SandboxReplayResult | None = None
    runtime_artifacts: dict[str, Any] = field(default_factory=dict)
    evidences: tuple[Evidence, ...] = ()
    round_index: int = 1
    error_message: str = ""
    project_id: str = "default"


@dataclass(frozen=True, slots=True)
class WorkerReceipt:
    """The receipt a worker returns for one dispatched intent.

    A receipt is the auditable answer to one intent: it names the worker that
    executed it, the facts and anchors it produced, and the runtime observation
    when the intent was a sandbox verification. The intent version is carried so
    a late receipt for an already-reclaimed intent can be rejected.
    """

    intent_id: str
    worker_id: str
    status: VerificationTaskStatus = VerificationTaskStatus.COMPLETED
    facts: tuple[str, ...] = ()
    anchors: tuple[str, ...] = ()
    observation: ExecutionObservation | None = None
    intent_version: int = 1
    error_message: str = ""


@dataclass(frozen=True, slots=True)
class CollaborationBudget:
    """Execution bounds preventing strategist-verifier ping-pong loops or resource exhaustion."""

    max_rounds_per_gate: int = 3
    max_total_tasks: int = 24
    max_concurrent_verifications: int = 4
    max_consecutive_inconclusive: int = 2
    max_wall_clock_seconds: float = 120.0
    intent_lease_seconds: float = 30.0
    max_intent_attempts: int = 2
    max_graph_wakeups: int = 2
    stall_round_limit: int = 3

    def __post_init__(self) -> None:
        for field_name in (
            "max_rounds_per_gate",
            "max_total_tasks",
            "max_concurrent_verifications",
            "max_consecutive_inconclusive",
            "stall_round_limit",
        ):
            val = getattr(self, field_name)
            if val < 1:
                raise ValueError(f"CollaborationBudget.{field_name} must be >= 1, got {val!r}.")
        if self.max_wall_clock_seconds <= 0:
            raise ValueError(
                "CollaborationBudget.max_wall_clock_seconds must be > 0, "
                f"got {self.max_wall_clock_seconds!r}."
            )
        if self.intent_lease_seconds <= 0:
            raise ValueError(
                "CollaborationBudget.intent_lease_seconds must be > 0, "
                f"got {self.intent_lease_seconds!r}."
            )
        if self.max_intent_attempts < 1:
            raise ValueError(
                "CollaborationBudget.max_intent_attempts must be >= 1, "
                f"got {self.max_intent_attempts!r}."
            )
        if self.max_graph_wakeups < 0:
            raise ValueError(
                "CollaborationBudget.max_graph_wakeups must be >= 0, "
                f"got {self.max_graph_wakeups!r}."
            )


@dataclass(frozen=True, slots=True)
class IngressRewriteStep:
    """Single ingress/proxy hop describing path prefix, rewrite, and listener exposure."""

    ingress_node_id: str
    path_prefix: str
    rewrite_target: str = ""
    server_names: tuple[str, ...] = ()
    listen_ports: tuple[int, ...] = ()
    upstream_targets: tuple[str, ...] = ()
    public: bool = False


@dataclass(frozen=True, slots=True)
class EntryContract:
    """Compiled HTTP entry contract across ingress rewrites, endpoint methods, and auth guards."""

    external_path: str
    backend_path: str
    allowed_methods: tuple[str, ...] = ()
    parameter_hints: tuple[str, ...] = ()
    auth_required: bool = False
    auth_middlewares: tuple[str, ...] = ()
    public_exposed: bool = False
    isolated: bool = False
    network_cidr: str = ""
    ingress_hops: tuple[IngressRewriteStep, ...] = ()
    endpoint_node_id: str | None = None
    service: str = ""


@dataclass(frozen=True, slots=True)
class WafRuleSummary:
    """Normalized summary of one WAF rule inspected along the ingress/endpoint path."""

    rule_id: str
    node_id: str
    action: str = ""
    variables: str = ""
    operator: str = ""
    transforms: tuple[str, ...] = ()
    tags: tuple[str, ...] = ()
    msg: str = ""
    covers_target_vuln: bool = False


@dataclass(frozen=True, slots=True)
class WafProfile:
    """Compiled WAF posture and ruleset summary attached to an attack chain."""

    policy_ids: tuple[str, ...] = ()
    effective_mode: str = "none"
    rules: tuple[WafRuleSummary, ...] = ()
    matching_rule_ids: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class EdrProfile:
    """Compiled EDR agent and enforcement posture reachable from the target workload."""

    agent_ids: tuple[str, ...] = ()
    online_agent_ids: tuple[str, ...] = ()
    policy_ids: tuple[str, ...] = ()
    enforcement_mode: str = "none"
    covered_tactics: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class SinkCriteria:
    """Compiled target sink identity, vulnerability class, and verification indicator."""

    sink_node_id: str
    vuln_type: str
    vuln_type_raw: str = ""
    file: str = ""
    line: int = 0
    end_line: int = 0
    name: str = ""
    detector: str = ""
    expected_indicator: str = "sink_execution_canary"
    evidence_locations: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class VerificationContext:
    """Deterministic pre-compiled verification context for one AttackChain."""

    chain_id: str
    project_id: str
    entry: EntryContract
    waf: WafProfile
    edr: EdrProfile
    sink: SinkCriteria
    open_gate_ids: tuple[str, ...] = ()
    source_node_ids: tuple[str, ...] = ()
    warnings: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        """Serialize into a deterministic JSON-compatible mapping."""
        return {
            "chain_id": self.chain_id,
            "project_id": self.project_id,
            "entry": {
                "external_path": self.entry.external_path,
                "backend_path": self.entry.backend_path,
                "allowed_methods": list(self.entry.allowed_methods),
                "parameter_hints": list(self.entry.parameter_hints),
                "auth_required": self.entry.auth_required,
                "auth_middlewares": list(self.entry.auth_middlewares),
                "public_exposed": self.entry.public_exposed,
                "isolated": self.entry.isolated,
                "network_cidr": self.entry.network_cidr,
                "endpoint_node_id": self.entry.endpoint_node_id,
                "service": self.entry.service,
                "ingress_hops": [
                    {
                        "ingress_node_id": hop.ingress_node_id,
                        "path_prefix": hop.path_prefix,
                        "rewrite_target": hop.rewrite_target,
                        "server_names": list(hop.server_names),
                        "listen_ports": list(hop.listen_ports),
                        "upstream_targets": list(hop.upstream_targets),
                        "public": hop.public,
                    }
                    for hop in self.entry.ingress_hops
                ],
            },
            "waf": {
                "policy_ids": list(self.waf.policy_ids),
                "effective_mode": self.waf.effective_mode,
                "matching_rule_ids": list(self.waf.matching_rule_ids),
                "rules": [
                    {
                        "rule_id": rule.rule_id,
                        "node_id": rule.node_id,
                        "action": rule.action,
                        "variables": rule.variables,
                        "operator": rule.operator,
                        "transforms": list(rule.transforms),
                        "tags": list(rule.tags),
                        "msg": rule.msg,
                        "covers_target_vuln": rule.covers_target_vuln,
                    }
                    for rule in self.waf.rules
                ],
            },
            "edr": {
                "agent_ids": list(self.edr.agent_ids),
                "online_agent_ids": list(self.edr.online_agent_ids),
                "policy_ids": list(self.edr.policy_ids),
                "enforcement_mode": self.edr.enforcement_mode,
                "covered_tactics": list(self.edr.covered_tactics),
            },
            "sink": {
                "sink_node_id": self.sink.sink_node_id,
                "vuln_type": self.sink.vuln_type,
                "vuln_type_raw": self.sink.vuln_type_raw,
                "file": self.sink.file,
                "line": self.sink.line,
                "end_line": self.sink.end_line,
                "name": self.sink.name,
                "detector": self.sink.detector,
                "expected_indicator": self.sink.expected_indicator,
                "evidence_locations": list(self.sink.evidence_locations),
            },
            "open_gate_ids": list(self.open_gate_ids),
            "source_node_ids": list(self.source_node_ids),
            "warnings": list(self.warnings),
        }

    def to_prompt_dict(
        self,
        *,
        max_waf_rules: int = 12,
        max_operator_chars: int = 120,
        max_source_nodes: int = 24,
    ) -> dict[str, Any]:
        """Return a bounded, LLM-budget-friendly projection of this context.

        ``to_dict()`` stays lossless for programmatic callers and tests, while
        prompt serialization caps large CRS rule sets and source-node lists so
        strategist prompts do not overflow model token budgets.
        """
        data = self.to_dict()

        def _truncate(text: str, limit: int) -> str:
            if limit <= 0 or len(text) <= limit:
                return text
            if limit <= 3:
                return text[:limit]
            return text[: limit - 3] + "..."

        prioritized_rules = sorted(
            self.waf.rules,
            key=lambda r: not r.covers_target_vuln,
        )
        kept_rules = prioritized_rules[: max(0, max_waf_rules)]
        compact_rules = [
            {
                "rule_id": rule.rule_id,
                "node_id": rule.node_id,
                "action": rule.action,
                "variables": rule.variables,
                "operator": _truncate(rule.operator, max_operator_chars),
                "transforms": list(rule.transforms),
                "tags": list(rule.tags[:4]),
                "msg": _truncate(rule.msg, 120),
                "covers_target_vuln": rule.covers_target_vuln,
            }
            for rule in kept_rules
        ]
        waf_section = dict(data["waf"])
        waf_section["rules"] = compact_rules
        waf_section["total_rules_count"] = len(self.waf.rules)
        waf_section["omitted_rules_count"] = max(0, len(self.waf.rules) - len(compact_rules))
        data["waf"] = waf_section

        capped_sources = list(self.source_node_ids[: max(0, max_source_nodes)])
        data["source_node_ids"] = capped_sources
        data["omitted_source_nodes_count"] = max(
            0, len(self.source_node_ids) - len(capped_sources)
        )
        return data

