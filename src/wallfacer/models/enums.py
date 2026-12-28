"""Domain enumerations and ATT&CK-aligned stage metadata for Cyber Wallfacer."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from enum import Enum
from typing import Any


class ControlLayer(str, Enum):
    """Security plane where an asset, vulnerability, or defense control resides."""

    CODE = "code"
    WAF = "waf"
    HOST = "host"
    EDR = "edr"
    CLOUD = "cloud"
    IDENTITY = "identity"


class NodeType(str, Enum):
    """Canonical node types inside the unified security graph."""

    CODE_ENDPOINT = "code_endpoint"
    CODE_SINK = "code_sink"
    RUNTIME_OBSERVATION = "runtime_observation"
    AUTH_MIDDLEWARE = "auth_middleware"
    INGRESS_ROUTE = "ingress_route"
    NETWORK_ENTRY = "network_entry"
    VULNERABILITY = "vulnerability"
    HOST = "host"
    CONTAINER = "container"
    BASELINE_CONTROL = "baseline_control"
    EDR_AGENT = "edr_agent"
    EDR_POLICY = "edr_policy"
    CLOUD_RESOURCE = "cloud_resource"
    IAM_ROLE = "iam_role"
    WAF_POLICY = "waf_policy"
    WAF_RULE = "waf_rule"
    CROWN_JEWEL = "crown_jewel"


class RelationType(str, Enum):
    """Canonical directed relationship types across security layers."""

    EXPOSES = "EXPOSES"
    CALLS = "CALLS"
    GUARDED_BY_AUTH = "GUARDED_BY_AUTH"
    DEPLOYED_ON = "DEPLOYED_ON"
    PROTECTED_BY = "PROTECTED_BY"
    ALLOWS_TRAFFIC = "ALLOWS_TRAFFIC"
    EXPOSED_TO = "EXPOSED_TO"
    ASSUMES_ROLE = "ASSUMES_ROLE"
    CAN_ASSUME_ROLE = "CAN_ASSUME_ROLE"
    CAN_ACCESS = "CAN_ACCESS"
    HAS_VULNERABILITY = "HAS_VULNERABILITY"
    HAS_RULE = "HAS_RULE"
    HAS_BASELINE = "HAS_BASELINE"
    MONITORED_BY = "MONITORED_BY"
    DETECTED_BY = "DETECTED_BY"
    OBSERVED_AS = "OBSERVED_AS"


class KillChainStage(str, Enum):
    """Cyber Kill Chain stages ordered for tail-first local reverse deduction.

    N4-2: the vocabulary is ATT&CK-aligned — the attacker progression also
    covers ``execution``, ``credential_access``, ``discovery``,
    ``command_and_control`` and ``collection_exfiltration`` alongside the
    original eight control-check stages.  The defender evaluation order is
    unchanged: :attr:`default_priority` (P1 -> P2 -> P3) and every legacy
    stage value stay stable.
    """

    OBJECTIVE_IMPACT = "objective_impact"
    LATERAL_MOVEMENT = "lateral_movement"
    EDR_EVASION = "edr_evasion"
    PERSISTENCE = "persistence"
    PRIVILEGE_ESCALATION = "privilege_escalation"
    INITIAL_ACCESS = "initial_access"
    WAF_BYPASS = "waf_bypass"
    PERIMETER_EXPOSURE = "perimeter_exposure"
    # N4-2: ATT&CK-aligned attacker-progression stages.
    EXECUTION = "execution"
    CREDENTIAL_ACCESS = "credential_access"
    DISCOVERY = "discovery"
    COMMAND_AND_CONTROL = "command_and_control"
    COLLECTION_EXFILTRATION = "collection_exfiltration"

    @property
    def default_priority(self) -> int:
        """Return deduction priority (1=P1 highest, 2=P2 medium, 3=P3 deep verify)."""
        if self in (
            KillChainStage.OBJECTIVE_IMPACT,
            KillChainStage.LATERAL_MOVEMENT,
            KillChainStage.EDR_EVASION,
            KillChainStage.COLLECTION_EXFILTRATION,
            KillChainStage.COMMAND_AND_CONTROL,
        ):
            return 1
        if self in (
            KillChainStage.PERSISTENCE,
            KillChainStage.PRIVILEGE_ESCALATION,
            KillChainStage.EXECUTION,
            KillChainStage.CREDENTIAL_ACCESS,
        ):
            return 2
        return 3

    def to_attack(self) -> AttackStageMapping:
        """Return the ATT&CK tactic mapping for this stage (N4-2)."""
        return ATTACK_STAGE_MAPPING.get(
            self, ATTACK_STAGE_MAPPING[KillChainStage.INITIAL_ACCESS]
        )


@dataclass(frozen=True, slots=True)
class AttackStageMapping:
    """ATT&CK tactic / technique context for one :class:`KillChainStage` (N4-2).

    ``tactic`` is the ATT&CK enterprise tactic name; ``technique_hints`` are
    advisory technique-id hints.  ``precondition`` is the attacker capability
    required before this stage can be reached — an optional precondition whose
    presence never breaks the P1 -> P2 -> P3 evaluation order.
    """

    tactic: str
    technique_hints: tuple[str, ...] = ()
    precondition: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "tactic": self.tactic,
            "technique_hints": list(self.technique_hints),
            "precondition": list(self.precondition),
        }


#: N4-2: ATT&CK tactic mapping + optional stage preconditions.
ATTACK_STAGE_MAPPING: dict[KillChainStage, AttackStageMapping] = {
    KillChainStage.PERIMETER_EXPOSURE: AttackStageMapping(
        tactic="initial-access",
        technique_hints=("T1190",),
    ),
    KillChainStage.WAF_BYPASS: AttackStageMapping(
        tactic="defense-evasion",
        technique_hints=("T1190",),
        precondition=("exposure_reachable",),
    ),
    KillChainStage.INITIAL_ACCESS: AttackStageMapping(
        tactic="initial-access",
        technique_hints=("T1190", "T1078"),
        precondition=("exposure_reachable",),
    ),
    KillChainStage.EXECUTION: AttackStageMapping(
        tactic="execution",
        technique_hints=("T1059", "T1203"),
        precondition=("initial_access",),
    ),
    KillChainStage.DISCOVERY: AttackStageMapping(
        tactic="discovery",
        technique_hints=("T1082", "T1613"),
        precondition=("execution",),
    ),
    KillChainStage.CREDENTIAL_ACCESS: AttackStageMapping(
        tactic="credential-access",
        technique_hints=("T1552", "T1528"),
        precondition=("execution",),
    ),
    KillChainStage.PRIVILEGE_ESCALATION: AttackStageMapping(
        tactic="privilege-escalation",
        technique_hints=("T1068", "T1098"),
        precondition=("credential_access",),
    ),
    KillChainStage.PERSISTENCE: AttackStageMapping(
        tactic="persistence",
        technique_hints=("T1053", "T1543"),
        precondition=("execution",),
    ),
    KillChainStage.EDR_EVASION: AttackStageMapping(
        tactic="defense-evasion",
        technique_hints=("T1562",),
        precondition=("persistence",),
    ),
    KillChainStage.LATERAL_MOVEMENT: AttackStageMapping(
        tactic="lateral-movement",
        technique_hints=("T1021", "T1550"),
        precondition=("credential_access",),
    ),
    KillChainStage.COMMAND_AND_CONTROL: AttackStageMapping(
        tactic="command-and-control",
        technique_hints=("T1071",),
        precondition=("execution",),
    ),
    KillChainStage.COLLECTION_EXFILTRATION: AttackStageMapping(
        tactic="collection",
        technique_hints=("T1005", "T1041"),
        precondition=("credential_access",),
    ),
    KillChainStage.OBJECTIVE_IMPACT: AttackStageMapping(
        tactic="impact",
        technique_hints=("T1485", "T1486"),
        precondition=("collection_exfiltration",),
    ),
}


def stage_attack_metadata(stage: KillChainStage | str | None) -> dict[str, Any]:
    """Return the ATT&CK metadata dict for ``stage`` (or an empty dict)."""
    if stage is None:
        return {}
    if isinstance(stage, str):
        try:
            stage = KillChainStage(stage)
        except ValueError:
            return {}
    mapping = ATTACK_STAGE_MAPPING.get(stage)
    return mapping.to_dict() if mapping is not None else {}


def stage_precondition_satisfied(
    stage: KillChainStage | str | None,
    *,
    available: Sequence[str] | set[str] | None = None,
) -> bool:
    """Return True when ``stage``'s optional precondition is met by ``available``."""
    if stage is None:
        return True
    if isinstance(stage, str):
        try:
            stage = KillChainStage(stage)
        except ValueError:
            return True
    mapping = ATTACK_STAGE_MAPPING.get(stage)
    if mapping is None or not mapping.precondition:
        return True
    provided = set(available or ())
    return all(need in provided for need in mapping.precondition)


_STAGE_ORDER: dict[KillChainStage, float] = {
    KillChainStage.OBJECTIVE_IMPACT: 0,
    KillChainStage.COLLECTION_EXFILTRATION: 0.5,
    KillChainStage.LATERAL_MOVEMENT: 1,
    KillChainStage.COMMAND_AND_CONTROL: 1.5,
    KillChainStage.EDR_EVASION: 2,
    KillChainStage.PERSISTENCE: 3,
    KillChainStage.PRIVILEGE_ESCALATION: 4,
    KillChainStage.CREDENTIAL_ACCESS: 4.5,
    KillChainStage.EXECUTION: 5,
    KillChainStage.DISCOVERY: 5.5,
    KillChainStage.INITIAL_ACCESS: 6,
    KillChainStage.WAF_BYPASS: 7,
    KillChainStage.PERIMETER_EXPOSURE: 8,
}


class EdgeOrigin(str, Enum):
    """Provenance indicating how a security graph edge was established."""

    DETERMINISTIC = "deterministic"
    AGENT_ANCHORED = "agent_anchored"
    LLM_INFERRED = "llm_inferred"
    MANUAL_OVERRIDE = "manual_override"


class GraphProvenance(str, Enum):
    """Dual-source provenance for nodes and edges in the persistent SecurityGraph (N5-1).

    Reconciles with :class:`EdgeOrigin` and :class:`AttrLayer`:
    * ``collector`` — zero-token deterministic warmup layers (existing collectors).
    * ``agent_anchored`` — Agent-submitted findings, links, or reviews that passed
      mechanical ``verify_layered_anchor()`` verification before persistence.
    """

    COLLECTOR = "collector"
    AGENT_ANCHORED = "agent_anchored"

    def to_attr_layer(self) -> AttrLayer:
        """Map dual-source graph provenance to the per-attribute ownership layer."""
        if self is GraphProvenance.AGENT_ANCHORED:
            return AttrLayer.AGENT
        return AttrLayer.DETERMINISTIC

    @classmethod
    def from_edge_origin(cls, origin: EdgeOrigin | str) -> GraphProvenance:
        """Derive dual-source provenance from an :class:`EdgeOrigin` value."""
        value = origin.value if isinstance(origin, EdgeOrigin) else str(origin)
        if value == EdgeOrigin.AGENT_ANCHORED.value:
            return cls.AGENT_ANCHORED
        return cls.COLLECTOR


class ReviewStatus(str, Enum):
    """Explicit review accountability state for SecurityGraph items (N5-1)."""

    UNREVIEWED = "unreviewed"
    CONFIRMED = "confirmed"
    REFUTED = "refuted"


class VulnType(str, Enum):
    """Controlled vocabulary for code-level vulnerability classes.

    Every code finding carries a canonical class drawn from this vocabulary so
    that metrics, WAF rule matching, and sandbox payload selection all reason
    about the same identifiers. The original, unnormalised label is always kept
    alongside it in the ``vuln_type_raw`` attribute.
    """

    SQLI = "SQLi"
    CMD_INJECTION = "CMD_INJECTION"
    PATH_TRAVERSAL = "PATH_TRAVERSAL"
    CODE_EXEC = "CODE_EXEC"
    SSRF = "SSRF"
    XSS = "XSS"
    SSTI = "SSTI"
    XXE = "XXE"
    DESERIALIZATION = "DESERIALIZATION"
    OPEN_REDIRECT = "OPEN_REDIRECT"
    IDOR = "IDOR"
    AUTH_BYPASS = "AUTH_BYPASS"
    CSRF = "CSRF"
    WEAK_CRYPTO = "WEAK_CRYPTO"
    MISCONFIG = "MISCONFIG"
    HARDCODED_SECRET = "HARDCODED_SECRET"  # noqa: S105
    UNKNOWN = "UNKNOWN"


class AttrLayer(str, Enum):
    """Provenance layer that owns a node attribute.

    Attribute ownership decides who may overwrite what: a deterministic
    re-scan may only refresh the facts it owns, while an LLM review or a
    human verdict keeps its own conclusions even after the scanner re-runs.
    """

    DETERMINISTIC = "deterministic"
    AGENT = "agent"
    MANUAL = "manual"


class VerificationLevel(str, Enum):
    """Confidence tier of a gate verdict or attack-chain conclusion."""

    STATIC_ANALYSIS = "static_analysis"
    LLM_DEDUCED = "llm_deduced"
    SANDBOX_CONFIRMED = "sandbox_confirmed"


class EvidenceGrade(str, Enum):
    """Evidence maturity grade for runtime-discovered observations."""

    OBSERVED = "observed"
    CODE_ANCHORED = "code_anchored"
    REFUTED = "refuted"


class SandboxTier(str, Enum):
    """Realism tier of the sandbox backend producing verification evidence."""

    RULE = "rule"
    TWIN = "twin"
    COMPOSE = "compose"
    LAB = "lab"

    @property
    def confirms_empirically(self) -> bool:
        """Return True only for container/live tiers permitted to emit ``SANDBOX_CONFIRMED``."""
        return self in (SandboxTier.COMPOSE, SandboxTier.LAB)


class ConnectorMode(str, Enum):
    """Data acquisition mode supported by a project workspace data source."""

    ONLINE_READONLY = "online_readonly"
    OFFLINE_SNAPSHOT = "offline_snapshot"


class ConnectorStatus(str, Enum):
    """Operational synchronization state of a configured data source."""

    UNCONFIGURED = "unconfigured"
    CONNECTED = "connected"
    SYNCED = "synced"
    ERROR = "error"


class GateVerdict(str, Enum):
    """Outcome of evaluating a defensive control gate along an attack chain."""

    BLOCKED = "blocked"
    BYPASSED = "bypassed"
    PARTIAL = "partial"
    UNKNOWN = "unknown"


class PrimitiveType(str, Enum):
    """Attack primitive class used to evaluate control-plane applicability."""

    CODE_EXEC = "code_exec"
    DATA_QUERY = "data_query"
    IDENTITY_ABUSE = "identity_abuse"
    NETWORK_PIVOT = "network_pivot"
    SUPPLY_CHAIN = "supply_chain"


class GateApplicability(str, Enum):
    """Whether a defensive control plane can observe or block a given attack primitive."""

    APPLICABLE = "applicable"
    BLIND = "blind"


class DetectionCoverage(str, Enum):
    """Orthogonal detection visibility of a control gate independent of prevention."""

    ALERTING = "alerting"
    SILENT = "silent"
    UNKNOWN = "unknown"


class EpistemicState(str, Enum):
    """Evidence-graded epistemic strength of a control gate verdict (PRD §6.2).

    * `configured` — posture merely declares the control; no applicability,
      bypass, or scope verification. It MUST NEVER alone prune a chain,
      report `MITIGATED`, or report `CLOSED`.
    * `effective` — deterministic applicability and static/rule bypass
      analysis with a recorded `scope` shows the control still governs the
      primitive on this path. It may prune or map to legacy `MITIGATED`
      but never closes or emits `SANDBOX_CONFIRMED`.
    * `verified` — empirical sandbox/runtime evidence on `compose`/`lab`.
      Only `verified` may close or empirically confirm mitigation.
    """

    CONFIGURED = "configured"
    EFFECTIVE = "effective"
    VERIFIED = "verified"

    @property
    def rank(self) -> int:
        """Return a monotonic ordering rank for epistemic comparisons."""
        return _EPISTEMIC_RANK[self]

    @property
    def allows_prune(self) -> bool:
        """Return True when this state may prune a chain or map to `MITIGATED`."""
        return self in (EpistemicState.EFFECTIVE, EpistemicState.VERIFIED)

    @property
    def allows_closure(self) -> bool:
        """Return True only for empirically verified gate verdicts."""
        return self is EpistemicState.VERIFIED


_EPISTEMIC_RANK: dict[EpistemicState, int] = {
    EpistemicState.CONFIGURED: 1,
    EpistemicState.EFFECTIVE: 2,
    EpistemicState.VERIFIED: 3,
}


class AnchorMode(str, Enum):
    """Entry mode describing how a deduced attack chain was anchored."""

    CODE_SINK = "code_sink"
    EXPOSURE = "exposure"
    WORKLOAD = "workload"
    IDENTITY = "identity"
    CROWN_JEWEL = "crown_jewel"
    ASSUME_BREACH = "assume_breach"


class AnchorRole(str, Enum):
    """Role an anchor plays in reverse deduction (PRD §6.1).

    ``TERMINAL_HIGH_VALUE`` targets are the trunk of reverse deduction and form
    potential exposure corridors. ``EXPOSURE_DEFECT`` primitives confluence with
    a corridor to instantiate an ``AttackChain``. ``CONTROL_CONTEXT_MODIFIER``
    anchors modify the risk of an existing path but never originate a chain.
    """

    TERMINAL_HIGH_VALUE = "terminal_high_value"
    EXPOSURE_DEFECT = "exposure_defect"
    CONTROL_CONTEXT_MODIFIER = "control_context_modifier"

    @property
    def can_originate_chain(self) -> bool:
        """Return False for control-context modifiers, which never originate chains."""
        return self is not AnchorRole.CONTROL_CONTEXT_MODIFIER


class ChainStatus(str, Enum):
    """Overall exploitability and closure state of a deduced attack chain."""

    EXPLOITABLE = "exploitable"
    MITIGATED = "mitigated"
    NEEDS_SANDBOX_CHECK = "needs_sandbox_check"
    CLOSED = "closed"


class Reachability(str, Enum):
    """Whether an attack chain has a known entry route (PRD §6.3, orthogonal to exploitability).

    * `unknown` — route not established.
    * `no_route` — the anchor has no backward path from any entry; the chain
      is a coverage gap/candidate, never `exploitable`, and does not
      participate in Choke-Point risk weights.
    * `reachable` — a backward path from an entry exists.
    """

    UNKNOWN = "unknown"
    NO_ROUTE = "no_route"
    REACHABLE = "reachable"


class Exploitability(str, Enum):
    """How strongly an attack chain's exploitability is established (orthogonal to reachability).

    * `candidate` — a signal with no route or no exploit evidence yet.
    * `partial` — some gates resolved, others need sandbox verification.
    * `confirmed` — exploit path empirically confirmed.
    * `closed` — remediated with closure proof.
    """

    CANDIDATE = "candidate"
    PARTIAL = "partial"
    CONFIRMED = "confirmed"
    CLOSED = "closed"

    @classmethod
    def from_chain_status(cls, status: ChainStatus) -> Exploitability:
        """Map a legacy `ChainStatus` onto the orthogonal exploitability axis."""
        return _STATUS_TO_EXPLOITABILITY[status]


_STATUS_TO_EXPLOITABILITY: dict[ChainStatus, Exploitability] = {
    ChainStatus.EXPLOITABLE: Exploitability.CONFIRMED,
    ChainStatus.MITIGATED: Exploitability.PARTIAL,
    ChainStatus.NEEDS_SANDBOX_CHECK: Exploitability.PARTIAL,
    ChainStatus.CLOSED: Exploitability.CLOSED,
}


class ImpactLevel(str, Enum):
    """Blast-radius impact tier of an attack chain, independent of blocking control gates."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


class VerificationTaskStatus(str, Enum):
    """Lifecycle status of an asynchronous sandbox verification task."""

    PENDING = "pending"
    RUNNING = "running"
    COMPLETED = "completed"
    CANCELLED = "cancelled"
    FAILED = "failed"


class VerificationTaskKind(str, Enum):
    """Purpose classification for a VerificationTask dispatched via the blackboard."""

    GATE_VERIFY = "gate_verify"
    PIVOT_PROBE = "pivot_probe"
    CLOSURE_REGRESSION = "closure_regression"


class ObservationOutcome(str, Enum):
    """Deterministic runtime outcome returned by the isolated verification executor."""

    TRIGGERED = "triggered"
    BLOCKED = "blocked"
    INCONCLUSIVE = "inconclusive"
    ENV_ERROR = "env_error"

class ExplorationNodeType(str, Enum):
    """Node kind inside a run-scoped exploration lineage graph.

    The exploration graph records *what was tried and why* for one run. It is
    deliberately separate from the asset graph (:class:`NodeType`), which records
    *what exists* and stays stable across runs.
    """

    GOAL = "goal"
    INTENT = "intent"
    FACT = "fact"
    HINT = "hint"
    FINDING = "finding"
    TRACE_REF = "trace_ref"


class ExplorationEdgeType(str, Enum):
    """Lineage relationship between two exploration nodes."""

    SPAWNS = "spawns"
    DERIVED_FROM = "derived_from"
    YIELDS = "yields"
    PROVES = "proves"
    INVALIDATES = "invalidates"


class ExplorationStatus(str, Enum):
    """Lifecycle status of one exploration node."""

    OPEN = "open"
    CLOSED = "closed"
    REFUTED = "refuted"


class CapabilityKind(str, Enum):
    """Attacker capability handed from one chain step to the next (PRD §6.4)."""

    CREDENTIAL = "credential"
    TOKEN = "token"  # noqa: S105 - capability kind name, not a secret
    EXECUTION = "execution"
    IDENTITY = "identity"
    FILE_WRITE = "file_write"

