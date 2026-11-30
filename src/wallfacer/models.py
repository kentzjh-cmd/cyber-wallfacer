"""Core domain models for Cyber Wallfacer's unified security graph and backward-chaining engine."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class ControlLayer(str, Enum):
    """Security plane where an asset, vulnerability, or defense control resides."""

    CODE = "code"
    WAF = "waf"
    HOST = "host"
    CLOUD = "cloud"
    IDENTITY = "identity"


class NodeType(str, Enum):
    """Canonical node types inside the unified security graph."""

    CODE_ENDPOINT = "code_endpoint"
    CODE_SINK = "code_sink"
    VULNERABILITY = "vulnerability"
    HOST = "host"
    CONTAINER = "container"
    CLOUD_RESOURCE = "cloud_resource"
    IAM_ROLE = "iam_role"
    WAF_POLICY = "waf_policy"
    WAF_RULE = "waf_rule"
    CROWN_JEWEL = "crown_jewel"


class GateVerdict(str, Enum):
    """Outcome of evaluating a defensive control gate along an attack chain."""

    BLOCKED = "blocked"
    BYPASSED = "bypassed"
    PARTIAL = "partial"
    UNKNOWN = "unknown"


class ChainStatus(str, Enum):
    """Overall exploitability and closure state of a deduced attack chain."""

    EXPLOITABLE = "exploitable"
    MITIGATED = "mitigated"
    NEEDS_SANDBOX_CHECK = "needs_sandbox_check"
    CLOSED = "closed"


@dataclass(frozen=True, slots=True)
class Evidence:
    """Verifiable artifact backing any graph edge, gate verdict, or closure claim."""

    source: str
    location: str
    summary: str
    raw_ref: str | None = None


@dataclass(slots=True)
class SecurityNode:
    """A normalized entity in the cross-layer security graph."""

    node_id: str
    node_type: NodeType
    layer: ControlLayer
    name: str
    attributes: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class SecurityEdge:
    """A directed relationship connecting two security nodes across or within layers."""

    source_id: str
    target_id: str
    relation: str
    evidence: tuple[Evidence, ...] = ()


@dataclass(slots=True)
class ControlGate:
    """A defensive checkpoint evaluated during backward-chaining deduction."""

    gate_id: str
    layer: ControlLayer
    description: str
    verdict: GateVerdict = GateVerdict.UNKNOWN
    evidences: list[Evidence] = field(default_factory=list)


@dataclass(frozen=True, slots=True)
class RemediationOption:
    """A candidate action to break an attack chain at minimal operational cost."""

    layer: ControlLayer
    title: str
    action_type: str  # e.g., "code_patch", "waf_virtual_patch", "sg_tighten", "iam_least_privilege"
    estimated_cost: str  # e.g., "low", "medium", "high"
    patch_preview: str = ""


@dataclass(slots=True)
class AttackChain:
    """A backward-deduced path from entry surface through controls to impact."""

    chain_id: str
    target_node_id: str
    path_node_ids: list[str]
    gates: list[ControlGate] = field(default_factory=list)
    status: ChainStatus = ChainStatus.NEEDS_SANDBOX_CHECK
    remediations: list[RemediationOption] = field(default_factory=list)

    @property
    def is_blocked(self) -> bool:
        """Return True if at least one control gate deterministically blocks the chain."""
        return any(gate.verdict == GateVerdict.BLOCKED for gate in self.gates)

    def refresh_status(self) -> ChainStatus:
        """Recompute chain status from the current control gate verdicts."""
        if self.is_blocked:
            self.status = ChainStatus.MITIGATED
        elif self.gates and all(gate.verdict == GateVerdict.BYPASSED for gate in self.gates):
            self.status = ChainStatus.EXPLOITABLE
        else:
            self.status = ChainStatus.NEEDS_SANDBOX_CHECK
        return self.status
