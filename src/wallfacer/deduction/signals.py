"""Layer-agnostic risk signal projection (N1-1b, PRD §6.1 / ARCH §4.2).

Any layer may raise a risk *signal*: a public network entry, an explicit IAM
posture defect, a failing baseline control, a reachable CVE, a detect-only EDR
policy, a detection-only WAF policy, a code sink, or an unauthenticated route.
Signals are projected deterministically from the existing graph, deduplicated,
ranked by reachability to a high-value target plus impact level, and capped per
layer as a volume safeguard.

Caps never replace the ranking: they only bound how many signals of one layer
are turned into chains. Every signal that is capped out is reported in
``unconsumed_signals`` so coverage/gaps output stays honest.
"""

from __future__ import annotations

import hashlib
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

from wallfacer.deduction.engine_impact import grade_high_value_target
from wallfacer.graph import GraphStore
from wallfacer.graph.attributes import is_active_sink
from wallfacer.graph.transitions import is_forward_traversable
from wallfacer.models import (
    AnchorRole,
    ControlLayer,
    Evidence,
    ImpactLevel,
    NodeType,
    RelationType,
    ReviewStatus,
    SecurityNode,
)

_OPEN_CIDRS: frozenset[str] = frozenset({"0.0.0.0/0", "::/0"})

_IMPACT_RANK: dict[ImpactLevel, int] = {
    ImpactLevel.LOW: 1,
    ImpactLevel.MEDIUM: 2,
    ImpactLevel.HIGH: 3,
    ImpactLevel.CRITICAL: 4,
}

#: Default per-layer signal caps used as a volume safeguard on top of ranking.
#: The values are validated against the offline Gogs/eval fixtures before the
#: signal-first path becomes the pipeline default.
DEFAULT_SIGNAL_CAPS: dict[str, int] = {
    "code": 200,
    "cloud": 100,
    "identity": 100,
    "baseline": 100,
    "edr": 60,
    "waf": 60,
}


@dataclass(frozen=True, slots=True)
class RiskSignal:
    """One layer-agnostic risk signal projected from the asset graph."""

    signal_id: str
    layer: ControlLayer
    signal_kind: str
    subject_node_id: str
    condition: str
    produced_by: str
    preconditions: tuple[str, ...] = ()
    evidence: tuple[Evidence, ...] = ()
    confidence: float = 1.0
    scope: str = ""
    reachability_score: int = 0
    impact_level: ImpactLevel = ImpactLevel.LOW
    high_value_target_ids: tuple[str, ...] = ()
    anchor_role: AnchorRole | None = None
    dedupe_key: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "signal_id": self.signal_id,
            "layer": self.layer.value,
            "signal_kind": self.signal_kind,
            "subject_node_id": self.subject_node_id,
            "condition": self.condition,
            "produced_by": self.produced_by,
            "preconditions": list(self.preconditions),
            "evidence": [
                {
                    "source": e.source,
                    "location": e.location,
                    "summary": e.summary,
                }
                for e in self.evidence
            ],
            "confidence": self.confidence,
            "scope": self.scope,
            "reachability_score": self.reachability_score,
            "impact_level": self.impact_level.value,
            "high_value_target_ids": list(self.high_value_target_ids),
            "anchor_role": self.anchor_role.value if self.anchor_role else None,
        }


@dataclass(slots=True)
class SignalRanking:
    """Ranked, deduplicated, per-layer capped signals for one project."""

    project_id: str
    ranked: list[RiskSignal] = field(default_factory=list)
    unconsumed: list[RiskSignal] = field(default_factory=list)
    caps: dict[str, int] = field(default_factory=dict)
    total_by_layer: dict[str, int] = field(default_factory=dict)
    consumed_by_layer: dict[str, int] = field(default_factory=dict)

    def summary(self) -> dict[str, Any]:
        """Return a JSON-serializable summary for gaps/coverage output."""
        unconsumed_by_layer: dict[str, int] = {}
        for signal in self.unconsumed:
            key = signal.layer.value
            unconsumed_by_layer[key] = unconsumed_by_layer.get(key, 0) + 1
        return {
            "total_signals": sum(self.total_by_layer.values()),
            "consumed_signals": len(self.ranked),
            "unconsumed_signals": len(self.unconsumed),
            "caps": dict(self.caps),
            "total_by_layer": dict(self.total_by_layer),
            "consumed_by_layer": dict(self.consumed_by_layer),
            "unconsumed_by_layer": unconsumed_by_layer,
        }


def _signal_id(project_id: str, layer: ControlLayer, kind: str, node_id: str) -> str:
    digest = hashlib.sha256(
        f"{project_id}|{layer.value}|{kind}|{node_id}".encode()
    ).hexdigest()[:12]
    return f"signal:{layer.value}:{kind}:{digest}"


def _evidence_for(node: SecurityNode, summary: str) -> tuple[Evidence, ...]:
    if node.evidence:
        return tuple(node.evidence[:4])
    return (
        Evidence(
            source=node.layer.value,
            location=f"node:{node.node_id}",
            summary=summary,
        ),
    )


def _produced_by(node: SecurityNode) -> str:
    for key in ("provider", "scanner", "source_id", "ruleset"):
        value = str(node.attributes.get(key) or "").strip()
        if value:
            return value
    return node.layer.value


def _is_public(node: SecurityNode) -> bool:
    if bool(node.attributes.get("public_exposed")):
        return True
    cidr = str(node.attributes.get("cidr") or "").strip()
    return cidr in _OPEN_CIDRS


def _iam_posture_condition(node: SecurityNode) -> tuple[str, AnchorRole] | None:
    """Classify an IAM_ROLE node's posture signal and anchor role.

    Explicit posture misconfigurations (missing MFA, wildcard trust policy) are
    ``AnchorRole.EXPOSURE_DEFECT``. Pure high-privilege / admin roles without an
    explicit posture misconfiguration are downgraded to
    ``AnchorRole.TERMINAL_HIGH_VALUE`` exposure/impact context because the
    engine cannot infer whether an admin role is a legitimate business role.
    """
    attrs = node.attributes
    if attrs.get("mfa_required") is False:
        return "iam_missing_mfa", AnchorRole.EXPOSURE_DEFECT
    if attrs.get("trust_policy_restricted") is False:
        return "iam_wildcard_trust", AnchorRole.EXPOSURE_DEFECT
    if attrs.get("explicit_deny_wildcard_trust") is False:
        return "iam_wildcard_trust", AnchorRole.EXPOSURE_DEFECT
    for key in ("wildcard_trust", "allow_all_principals", "unconditional_trust"):
        if bool(attrs.get(key)):
            return "iam_wildcard_trust", AnchorRole.EXPOSURE_DEFECT
    principal = str(attrs.get("trust_principal") or attrs.get("principal") or "").strip()
    if principal == "*":
        return "iam_wildcard_trust", AnchorRole.EXPOSURE_DEFECT
    is_admin = bool(attrs.get("is_admin"))
    permissions = attrs.get("permissions") or []
    if isinstance(permissions, (list, tuple, set)):
        wildcard = any(
            isinstance(p, str) and ("*" in p or "admin" in p.lower())
            for p in permissions
        )
    else:
        wildcard = False
    if is_admin or wildcard:
        return "iam_privileged_context", AnchorRole.TERMINAL_HIGH_VALUE
    return None


def _waf_condition(node: SecurityNode) -> str | None:
    mode = str(node.attributes.get("mode") or node.attributes.get("policy_mode") or "").strip().lower()
    if mode in ("detection_only", "detect_only", "detect", "log"):
        return "waf_detection_only"
    if mode in ("off", "disabled", "unknown", ""):
        return "waf_unprotected"
    return None


def _edr_condition(node: SecurityNode) -> str | None:
    if node.node_type == NodeType.EDR_AGENT:
        status = str(node.attributes.get("agent_status") or "").strip().lower()
        if status in ("offline", "disconnected", "stopped", "inactive"):
            return "edr_agent_offline"
        return None
    mode = str(node.attributes.get("policy_mode") or node.attributes.get("mode") or "").strip().lower()
    if mode in ("detect_only", "detect", "monitor", "alert"):
        return "edr_detect_only"
    if mode in ("off", "disabled", "none", ""):
        return "edr_disabled"
    return None


def _baseline_condition(node: SecurityNode) -> str | None:
    status = str(node.attributes.get("status") or "").strip().lower()
    if status in ("failed", "failing", "fail", "non_compliant", "non-compliant"):
        return "baseline_control_failed"
    if bool(node.attributes.get("privileged")):
        return "privileged_runtime"
    if bool(node.attributes.get("egress_open")):
        return "open_egress"
    if node.attributes.get("readonly_rootfs") is False:
        return "writable_rootfs"
    return None


def _node_signal(node: SecurityNode) -> tuple[str, str, AnchorRole] | None:
    """Return ``(signal_kind, condition, anchor_role)`` for one graph node."""
    if node.review_status is ReviewStatus.REFUTED:
        return None
    if node.node_type == NodeType.CODE_SINK:
        if is_active_sink(node):
            return "code_sink", "active_code_sink", AnchorRole.EXPOSURE_DEFECT
        return None
    if node.node_type == NodeType.VULNERABILITY:
        severity = str(node.attributes.get("severity") or "").strip().upper()
        if severity in ("", "UNKNOWN", "LOW", "MEDIUM", "HIGH", "CRITICAL"):
            return "vulnerability", f"cve_{severity.lower() or 'unknown'}", AnchorRole.EXPOSURE_DEFECT
        return "vulnerability", "cve", AnchorRole.EXPOSURE_DEFECT
    if node.node_type in (NodeType.NETWORK_ENTRY, NodeType.INGRESS_ROUTE):
        if _is_public(node):
            return "exposure", "public_exposure", AnchorRole.EXPOSURE_DEFECT
        return None
    if node.node_type == NodeType.IAM_ROLE:
        posture = _iam_posture_condition(node)
        if posture is not None:
            condition, role = posture
            return "identity", condition, role
        return None
    if node.node_type == NodeType.WAF_POLICY:
        waf_cond = _waf_condition(node)
        return ("waf", waf_cond, AnchorRole.CONTROL_CONTEXT_MODIFIER) if waf_cond else None
    if node.node_type in (NodeType.EDR_POLICY, NodeType.EDR_AGENT):
        edr_cond = _edr_condition(node)
        return ("edr", edr_cond, AnchorRole.CONTROL_CONTEXT_MODIFIER) if edr_cond else None
    if node.node_type == NodeType.BASELINE_CONTROL:
        baseline_cond = _baseline_condition(node)
        return (
            ("baseline", baseline_cond, AnchorRole.CONTROL_CONTEXT_MODIFIER)
            if baseline_cond
            else None
        )
    if node.node_type in (NodeType.CONTAINER, NodeType.HOST):
        if bool(node.attributes.get("privileged")):
            return "baseline", "privileged_runtime", AnchorRole.EXPOSURE_DEFECT
        return None
    if node.node_type == NodeType.CODE_ENDPOINT:
        if node.attributes.get("auth_required") is False:
            return "auth", "missing_auth", AnchorRole.EXPOSURE_DEFECT
        return None
    return None


def _layer_for_signal(node: SecurityNode, kind: str) -> ControlLayer:
    if kind in ("exposure", "identity"):
        return ControlLayer.CLOUD if node.layer == ControlLayer.CLOUD else node.layer
    return node.layer


def _reachable_high_value(
    store: GraphStore,
    start_id: str,
    project_id: str,
    *,
    min_confidence: float,
    max_depth: int = 8,
) -> tuple[int, ImpactLevel, tuple[str, ...]]:
    """Return ``(distance_score, impact_level, high_value_ids)`` reachable from ``start_id``."""
    visited: set[str] = {start_id}
    queue: list[tuple[str, int]] = [(start_id, 0)]
    best_score = 0
    best_impact = ImpactLevel.LOW
    targets: set[str] = set()
    head = 0
    while head < len(queue):
        current_id, depth = queue[head]
        head += 1
        if depth >= max_depth:
            continue
        for edge in store.outgoing(current_id, project_id=project_id):
            if edge.confidence < min_confidence or edge.target_id in visited:
                continue
            if edge.review_status == ReviewStatus.REFUTED:
                continue
            if not is_forward_traversable(edge.relation):
                continue
            visited.add(edge.target_id)
            node = store.get_node(edge.target_id, project_id=project_id)
            if node is None:
                continue
            next_depth = depth + 1
            grade = grade_high_value_target(node)
            if grade is not None:
                targets.add(node.node_id)
                if _IMPACT_RANK[grade] > _IMPACT_RANK[best_impact]:
                    best_impact = grade
                score = max(1, 100 - next_depth * 10)
                if score > best_score:
                    best_score = score
            queue.append((edge.target_id, next_depth))
    return best_score, best_impact, tuple(sorted(targets))


def _is_code_sink_companion_vuln(
    store: GraphStore,
    node: SecurityNode,
    project_id: str,
) -> bool:
    """Return True when ``node`` is a companion ``VULNERABILITY`` owned by a ``CODE_SINK``."""
    if node.node_type != NodeType.VULNERABILITY:
        return False
    for edge in store.incoming(node.node_id, project_id=project_id):
        if edge.relation != RelationType.HAS_VULNERABILITY:
            continue
        parent = store.get_node(edge.source_id, project_id=project_id)
        if parent is not None and parent.node_type == NodeType.CODE_SINK:
            return True
    return False


def _signal_for_node(
    store: GraphStore,
    node: SecurityNode,
    project_id: str,
    *,
    min_confidence: float,
) -> RiskSignal | None:
    if _is_code_sink_companion_vuln(store, node, project_id):
        return None
    spec = _node_signal(node)
    if spec is None:
        return None
    kind, condition, role = spec
    layer = _layer_for_signal(node, kind)
    reach, impact, targets = _reachable_high_value(
        store,
        node.node_id,
        project_id,
        min_confidence=min_confidence,
    )
    # A high-value node is itself an impact target; grade it directly too.
    # A defect that reaches no high-value target is only a candidate: its
    # impact is capped at MEDIUM so it never outranks a ranked reachable path.
    own_grade = grade_high_value_target(node)
    if own_grade is not None and _IMPACT_RANK[own_grade] > _IMPACT_RANK[impact]:
        impact = own_grade
        targets = tuple(sorted({*targets, node.node_id}))
    if not targets and _IMPACT_RANK[impact] > _IMPACT_RANK[ImpactLevel.MEDIUM]:
        impact = ImpactLevel.MEDIUM
    summary = f"{kind}: {condition} on {node.node_id} ({node.node_type.value})"
    return RiskSignal(
        signal_id=_signal_id(project_id, layer, kind, node.node_id),
        layer=layer,
        signal_kind=kind,
        subject_node_id=node.node_id,
        condition=condition,
        produced_by=_produced_by(node),
        preconditions=(node.node_type.value, condition),
        evidence=_evidence_for(node, summary),
        confidence=1.0,
        scope=str(node.attributes.get("network_scope") or node.attributes.get("namespace") or ""),
        reachability_score=reach,
        impact_level=impact,
        high_value_target_ids=targets,
        anchor_role=role,
        dedupe_key=f"{layer.value}|{kind}|{condition}|{node.node_id}",
    )


def enumerate_risk_signals(
    store: GraphStore,
    project_id: str = "default",
    *,
    min_confidence: float = 0.75,
) -> list[RiskSignal]:
    """Project and deduplicate risk signals across all layers of ``project_id``."""
    signals: list[RiskSignal] = []
    seen: set[str] = set()
    for node in sorted(store.list_nodes(project_id=project_id), key=lambda n: n.node_id):
        signal = _signal_for_node(
            store, node, project_id, min_confidence=min_confidence
        )
        if signal is None:
            continue
        if signal.dedupe_key in seen:
            continue
        seen.add(signal.dedupe_key)
        signals.append(signal)
    return signals


def rank_signals(
    signals: Sequence[RiskSignal],
    *,
    caps: Mapping[str, int] | None = None,
) -> SignalRanking:
    """Deduplicate, rank by reachability+impact, then apply per-layer caps."""
    effective_caps = dict(DEFAULT_SIGNAL_CAPS)
    if caps:
        for key, value in caps.items():
            effective_caps[str(key)] = max(0, int(value))

    unique: dict[str, RiskSignal] = {}
    for signal in signals:
        unique.setdefault(signal.dedupe_key or signal.signal_id, signal)

    ordered = sorted(
        unique.values(),
        key=lambda s: (
            -_IMPACT_RANK[s.impact_level],
            -s.reachability_score,
            s.layer.value,
            s.signal_kind,
            s.subject_node_id,
        ),
    )

    total_by_layer: dict[str, int] = {}
    for signal in ordered:
        key = signal.layer.value
        total_by_layer[key] = total_by_layer.get(key, 0) + 1

    consumed_by_layer: dict[str, int] = {}
    ranked: list[RiskSignal] = []
    unconsumed: list[RiskSignal] = []
    for signal in ordered:
        key = signal.layer.value
        cap = effective_caps.get(key, 0)
        if consumed_by_layer.get(key, 0) < cap:
            consumed_by_layer[key] = consumed_by_layer.get(key, 0) + 1
            ranked.append(signal)
        else:
            unconsumed.append(signal)

    return SignalRanking(
        project_id="",
        ranked=ranked,
        unconsumed=unconsumed,
        caps=effective_caps,
        total_by_layer=total_by_layer,
        consumed_by_layer=consumed_by_layer,
    )


def unconsumed_signal_summary(
    store: GraphStore,
    project_id: str = "default",
    *,
    caps: Mapping[str, int] | None = None,
    min_confidence: float = 0.75,
) -> dict[str, Any]:
    """Return the ``unconsumed_signals`` summary for gaps/coverage output."""
    ranking = rank_signals(
        enumerate_risk_signals(store, project_id, min_confidence=min_confidence),
        caps=caps,
    )
    summary = ranking.summary()
    summary["project_id"] = project_id
    summary["unconsumed_signal_ids"] = [s.signal_id for s in ranking.unconsumed]
    return summary


__all__ = [
    "DEFAULT_SIGNAL_CAPS",
    "RiskSignal",
    "SignalRanking",
    "enumerate_risk_signals",
    "rank_signals",
    "unconsumed_signal_summary",
]
