"""Core domain models for Cyber Wallfacer's unified security graph and backward-chaining engine."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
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


@dataclass(frozen=True, slots=True)
class AuditAnchor:
    """Binding between one exploration node and one asset node in the security graph.

    ``audit_anchors`` lets a reviewer walk from an exploration step back to the
    concrete asset it touched, which is what makes the exploration lineage
    auditable rather than a private agent scratchpad.
    """

    exploration_node_id: str
    asset_node_id: str


def _validate_confidence(confidence: float, owner: str) -> None:
    if not (0.0 <= confidence <= 1.0):
        raise ValueError(f"{owner} confidence must be between 0.0 and 1.0, got {confidence!r}.")


@dataclass(frozen=True, slots=True)
class Evidence:
    """Verifiable artifact backing any graph edge, gate verdict, or closure claim."""

    source: str
    location: str
    summary: str
    raw_ref: str | None = None


@dataclass(slots=True)
class DataSourceConfig:
    """Configuration for a single read-only or offline snapshot data source."""

    source_id: str
    layer: ControlLayer
    provider: str
    mode: ConnectorMode = ConnectorMode.OFFLINE_SNAPSHOT
    location: str = ""
    secret_env_keys: tuple[str, ...] = ()
    status: ConnectorStatus = ConnectorStatus.UNCONFIGURED
    options: dict[str, Any] = field(default_factory=dict)


@dataclass(slots=True)
class DeploymentBinding:
    """Declarative stitching rule linking source code repositories to cloud/proxy/host entities."""

    binding_id: str
    service: str = ""
    repo_path: str = ""
    network_scope: str = ""
    deployment_kind: str = ""
    ingress_ids: tuple[str, ...] = ()
    proxy_host: str = ""
    container_ids: tuple[str, ...] = ()
    host_ids: tuple[str, ...] = ()
    image: str = ""
    cluster: str = ""
    namespace: str = ""
    iam_role_id: str = ""
    notes: str = ""


@dataclass(slots=True)
class LabEnvironmentRef:
    """Reference to the sandbox verification environment a project provides.

    ``template`` points at a shared template of the repository template library
    (resolved against the workspace, the repository root, or the built-in
    package assets), ``file`` points at a complete environment description that
    the project ships itself. ``overrides`` are dotted-path patches applied on
    top of the resolved document.
    """

    template: str = ""
    file: str = ""
    overrides: dict[str, Any] = field(default_factory=dict)
    state_dir: str = ""


@dataclass(slots=True)
class VerificationConfig:
    """Declarative verification sandbox configuration for a project workspace.

    ``sandbox`` selects the verification backend (``local_rule`` for the
    deterministic rule sandbox, ``live`` for real HTTP probes against a lab
    target), ``probe_profile`` points at the probe profile used by the live
    sandbox and ``environment`` references the sandbox verification
    environment that the project provides.
    """

    sandbox: str = "local_rule"
    probe_profile: str = ""
    options: dict[str, Any] = field(default_factory=dict)
    environment: LabEnvironmentRef = field(default_factory=LabEnvironmentRef)


#: Role served by the strong reasoning model that plans verification probes.
LLM_ROLE_PLANNER = "planner"
#: Role served by the low-cost or local model that performs retrieval and extraction.
LLM_ROLE_WORKER = "worker"
#: Every role name a workspace manifest may declare for an LLM provider.
LLM_ROLES: frozenset[str] = frozenset({LLM_ROLE_PLANNER, LLM_ROLE_WORKER})


@dataclass(slots=True)
class LLMProviderConfig:
    """One OpenAI-compatible provider entry of a workspace model pool.

    ``api_key_env`` names the environment variable that holds the credential,
    never the credential itself, so a manifest can declare a provider pool
    without leaking a secret.
    """

    provider_id: str
    base_url: str
    model: str
    api_key_env: str = ""
    priority: int = 100
    roles: tuple[str, ...] = ()
    cooldown_seconds: float = 60.0
    timeout_seconds: float = 180.0
    #: In-client retries before the pool fails over. The default of ``2``
    #: matches the single-provider client, so a manifest behaves like the
    #: ``WALLFACER_LLM_*`` fallback unless it declares another value.
    max_retries: int = 2
    #: Optional explicit context window (in tokens) for this provider. When
    #: omitted, ``WALLFACER_LLM_CONTEXT_WINDOW`` or model-family defaults apply.
    context_window: int | None = None


@dataclass(slots=True)
class LLMPoolConfig:
    """Ordered provider pool with role routing declared by a workspace manifest.

    Providers are ordered by ascending ``priority``, so the strongest model is
    tried first and the cheap local model is the last resort. The order is
    global: a provider bound to another role is never used for this role, but
    an unscoped provider is tried in the same priority order as a
    role-specific one.
    """

    providers: list[LLMProviderConfig] = field(default_factory=list)
    default_role: str = LLM_ROLE_PLANNER


@dataclass(slots=True)
class WorkspaceConfig:
    """Project workspace manifest binding source code, data sources, and crown jewels."""

    project_id: str
    name: str
    root_dir: str
    repo_paths: list[str] = field(default_factory=list)
    sources: list[DataSourceConfig] = field(default_factory=list)
    crown_jewel_ids: list[str] = field(default_factory=list)
    crown_jewel_candidates: list[str] = field(default_factory=list)
    deployment_bindings: list[DeploymentBinding] = field(default_factory=list)
    verification: VerificationConfig = field(default_factory=VerificationConfig)
    disabled_layers: list[ControlLayer] = field(default_factory=list)
    llm_pool: LLMPoolConfig = field(default_factory=LLMPoolConfig)


@dataclass(slots=True)
class SecurityNode:
    """A normalized entity in the cross-layer security graph."""

    node_id: str
    node_type: NodeType
    layer: ControlLayer
    name: str
    attributes: dict[str, Any] = field(default_factory=dict)
    project_id: str = "default"
    attr_owners: dict[str, str] = field(default_factory=dict)
    """Per-attribute provenance layer (see :class:`AttrLayer`)."""
    evidence: tuple[Evidence, ...] = ()
    """Node-level evidence; multiple sources may contribute to the same node."""
    provenance: GraphProvenance = GraphProvenance.COLLECTOR
    """Dual-source provenance: ``collector`` warmup or ``agent_anchored`` (N5-1)."""
    review_status: ReviewStatus = ReviewStatus.UNREVIEWED
    """Explicit review status for anti-laziness accountability (N5-1)."""
    layered_anchors: tuple[dict[str, Any], ...] = ()
    """Serialized :class:`LayeredAnchor` dicts backing this node (N5-1)."""


@dataclass(frozen=True, slots=True)
class SecurityEdge:
    """A directed relationship connecting two security nodes across or within layers."""

    source_id: str
    target_id: str
    relation: RelationType | str
    evidence: tuple[Evidence, ...] = ()
    origin: EdgeOrigin = EdgeOrigin.DETERMINISTIC
    confidence: float = 1.0
    project_id: str = "default"
    requires_all: tuple[str, ...] = ()
    provenance: GraphProvenance = GraphProvenance.COLLECTOR
    review_status: ReviewStatus = ReviewStatus.UNREVIEWED
    layered_anchors: tuple[dict[str, Any], ...] = ()

    def __post_init__(self) -> None:
        _validate_confidence(self.confidence, "SecurityEdge")
        if (
            self.provenance is GraphProvenance.COLLECTOR
            and self.origin is EdgeOrigin.AGENT_ANCHORED
        ):
            object.__setattr__(self, "provenance", GraphProvenance.AGENT_ANCHORED)
        elif (
            self.provenance is GraphProvenance.AGENT_ANCHORED
            and self.origin is EdgeOrigin.DETERMINISTIC
        ):
            object.__setattr__(self, "origin", EdgeOrigin.AGENT_ANCHORED)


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
            and self.verification_level != VerificationLevel.LLM_DEDUCED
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


class CapabilityKind(str, Enum):
    """Attacker capability handed from one chain step to the next (PRD §6.4)."""

    CREDENTIAL = "credential"
    TOKEN = "token"  # noqa: S105 - capability kind name, not a secret
    EXECUTION = "execution"
    IDENTITY = "identity"
    FILE_WRITE = "file_write"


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
        "base_image_or_runtime_harden",
        "host_harden",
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


@dataclass(slots=True)
class ExposureCorridor:
    """Potential exposure corridor from an entry to a terminal/high-value target.

    A corridor is the Assume Breach / blast-radius view of reverse deduction and
    does not claim exploitability. It becomes an ``AttackChain`` only when at
    least one exposure/defect primitive confluences with the path.
    """

    corridor_id: str
    target_node_id: str
    anchor_node_id: str
    path_node_ids: list[str]
    project_id: str = "default"
    anchor_role: AnchorRole = AnchorRole.TERMINAL_HIGH_VALUE
    defect_signal_ids: list[str] = field(default_factory=list)
    impact_level: ImpactLevel = ImpactLevel.LOW
    crown_jewel_ids: list[str] = field(default_factory=list)

    @property
    def is_confluent(self) -> bool:
        """Return True when an exposure/defect primitive is present on the corridor."""
        return bool(self.defect_signal_ids)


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
            self.verification_level = VerificationLevel.STATIC_ANALYSIS
        self.status = ChainStatus.CLOSED
        self._sync_exploitability()
        return self.status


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


__all__ = [
    "AnchorMode",
    "AttackChain",
    "AttrLayer",
    "CapabilityKind",
    "ChainStatus",
    "ChainStep",
    "ChokePointRecommendation",
    "CollaborationBudget",
    "ConnectorMode",
    "ConnectorStatus",
    "ControlGate",
    "ControlLayer",
    "DataSourceConfig",
    "DeploymentBinding",
    "DetectionCoverage",
    "EdgeOrigin",
    "EdrProfile",
    "EntryContract",
    "Evidence",
    "ExecutionObservation",
    "ExploitHypothesis",
    "GateApplicability",
    "GateVerdict",
    "ImpactLevel",
    "IngressRewriteStep",
    "ATTACK_STAGE_MAPPING",
    "AttackStageMapping",
    "KillChainStage",
    "stage_attack_metadata",
    "stage_precondition_satisfied",
    "LabEnvironmentRef",
    "NodeType",
    "ObservationOutcome",
    "PrimitiveType",
    "ProofOfClosureResult",
    "RelationType",
    "ADVISORY_ACTION_TYPES",
    "RemediationOption",
    "SandboxReplayResult",
    "SandboxTier",
    "SecurityEdge",
    "SecurityNode",
    "SinkCriteria",
    "VerificationConfig",
    "VerificationContext",
    "VerificationLevel",
    "VerificationTask",
    "VerificationTaskKind",
    "VerificationTaskStatus",
    "VulnType",
    "WafProfile",
    "WafRuleSummary",
    "WorkspaceConfig",
]
