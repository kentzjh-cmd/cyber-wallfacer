"""Workspace, provenance, graph entity, and exposure-corridor models."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from wallfacer.models.enums import (
    AnchorRole,
    ConnectorMode,
    ConnectorStatus,
    ControlLayer,
    EdgeOrigin,
    GraphProvenance,
    ImpactLevel,
    NodeType,
    RelationType,
    ReviewStatus,
)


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

