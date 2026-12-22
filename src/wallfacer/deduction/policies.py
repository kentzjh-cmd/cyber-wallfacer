"""Shared deterministic WAF, EDR, and baseline policy evaluation helpers."""

from __future__ import annotations

import re
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from typing import Any

from wallfacer.graph import GraphStore
from wallfacer.models import (
    ControlLayer,
    DetectionCoverage,
    GateApplicability,
    NodeType,
    PrimitiveType,
    RelationType,
    SecurityNode,
    VulnType,
)
from wallfacer.vulns import normalize_vuln_type

WAF_MODE_PRECEDENCE: dict[str, int] = {
    "block": 4,
    "detection_only": 3,
    "off": 2,
    "unknown": 1,
    "none": 0,
}

PASSING_BASELINE_STATUSES: frozenset[str] = frozenset(
    {"passed", "pass", "ok", "compliant", "healthy"}
)

_TOKEN_SEP_RE = re.compile(r"[^a-z0-9]+")

_WAF_SINGLE_TOKENS: dict[str, frozenset[str]] = {
    VulnType.SQLI.value: frozenset({"sql", "sqli", "detectsqli"}),
    VulnType.SSRF.value: frozenset({"ssrf"}),
    VulnType.CMD_INJECTION.value: frozenset({"rce", "cmd", "cmdi", "command", "exec", "shell"}),
    VulnType.PATH_TRAVERSAL.value: frozenset({"lfi", "traversal", "pathtraversal"}),
    VulnType.XSS.value: frozenset({"xss", "detectxss"}),
    VulnType.XXE.value: frozenset({"xxe", "xml"}),
    VulnType.SSTI.value: frozenset({"ssti", "template", "templates"}),
    VulnType.CODE_EXEC.value: frozenset({"rce", "eval"}),
    VulnType.DESERIALIZATION.value: frozenset(
        {"deserialization", "deserialize", "deserial", "unserialize", "pickle"}
    ),
    VulnType.OPEN_REDIRECT.value: frozenset({"redirect", "redirection"}),
}

_WAF_PHRASES: dict[str, tuple[tuple[str, ...], ...]] = {
    VulnType.SSRF.value: (("request", "forgery"),),
    VulnType.CMD_INJECTION.value: (("os", "command"), ("command", "injection")),
    VulnType.PATH_TRAVERSAL.value: (("path", "traversal"), ("directory", "traversal")),
    VulnType.XSS.value: (("cross", "site"),),
    VulnType.CODE_EXEC.value: (
        ("code", "exec"),
        ("code", "execution"),
        ("code", "injection"),
    ),
}


@dataclass(frozen=True, slots=True)
class EdrPosture:
    """Aggregated deterministic EDR posture across reachable agents and policies."""

    agent_ids: tuple[str, ...] = ()
    online_agent_ids: tuple[str, ...] = ()
    policy_ids: tuple[str, ...] = ()
    enforcement_mode: str = "none"
    covered_tactics: tuple[str, ...] = ()
    blocking_agent: SecurityNode | None = None
    blocking_policy: SecurityNode | None = None


def _edge_rel_name(rel: RelationType | str) -> str:
    return rel.value if isinstance(rel, RelationType) else str(rel)


def _as_str_tuple(raw: Any) -> tuple[str, ...]:
    if isinstance(raw, str):
        stripped = raw.strip()
        return (stripped,) if stripped else ()
    if isinstance(raw, (list, tuple, set)):
        items: list[str] = []
        for entry in raw:
            text = str(entry).strip()
            if text:
                items.append(text)
        return tuple(items)
    return ()


def _tokenize(text: str) -> list[str]:
    return [tok for tok in _TOKEN_SEP_RE.split(text.lower()) if tok]


def _has_phrase(tokens: Sequence[str], phrase: tuple[str, ...]) -> bool:
    size = len(phrase)
    if size == 0 or size > len(tokens):
        return False
    for index in range(len(tokens) - size + 1):
        if tuple(tokens[index : index + size]) == phrase:
            return True
    return False


def normalize_waf_mode(raw: Any) -> str:
    """Normalize SecRuleEngine / WAF policy mode values into canonical tokens."""
    mode = str(raw or "").strip().lower()
    if mode in ("on", "block", "blocking"):
        return "block"
    if mode in ("detectiononly", "detection_only", "detect_only", "detect"):
        return "detection_only"
    if mode == "off":
        return "off"
    return "unknown"


def waf_rule_matches_vuln(rule: SecurityNode, vuln_type: str) -> bool:
    """Return True if ``rule`` metadata covers canonicalized ``vuln_type``."""
    vt = normalize_vuln_type(vuln_type)
    if vt == VulnType.UNKNOWN.value:
        return False
    tags = " ".join(_as_str_tuple(rule.attributes.get("tags"))).lower()
    msg = str(rule.attributes.get("msg", "")).lower()
    op = str(rule.attributes.get("operator", "")).lower()
    rule_id = str(rule.attributes.get("rule_id", "")).lower()
    haystack = f"{rule_id} {tags} {msg} {op}"
    tokens = _tokenize(haystack)
    token_set = set(tokens)

    if token_set & _WAF_SINGLE_TOKENS.get(vt, frozenset()):
        return True
    if any(_has_phrase(tokens, phrase) for phrase in _WAF_PHRASES.get(vt, ())):
        return True
    if vt == VulnType.SSRF.value and "169.254" in haystack:
        return True
    if vt == VulnType.PATH_TRAVERSAL.value and ".." in op:
        return True
    return False


def collect_waf_policies(
    store: GraphStore,
    project_id: str,
    path_nodes: Sequence[SecurityNode],
    ingress_nodes: Sequence[SecurityNode],
    endpoint: SecurityNode | None,
    *,
    min_confidence: float = 0.0,
) -> list[SecurityNode]:
    """Collect on-path and side-attached (``PROTECTED_BY``) ``WAF_POLICY`` nodes."""
    by_id: dict[str, SecurityNode] = {}
    for node in path_nodes:
        if node.node_type == NodeType.WAF_POLICY:
            by_id[node.node_id] = node

    targets: list[SecurityNode] = list(ingress_nodes)
    if endpoint is not None and endpoint not in targets:
        targets.append(endpoint)

    for target in targets:
        edges: Iterable[Any] = (
            *store.incoming(target.node_id, project_id=project_id),
            *store.outgoing(target.node_id, project_id=project_id),
        )
        for edge in edges:
            if edge.confidence < min_confidence:
                continue
            if _edge_rel_name(edge.relation) != RelationType.PROTECTED_BY.value:
                continue
            other_id = edge.source_id if edge.target_id == target.node_id else edge.target_id
            other = store.get_node(other_id, project_id=project_id)
            if other is not None and other.node_type == NodeType.WAF_POLICY:
                by_id[other.node_id] = other

    return [by_id[nid] for nid in sorted(by_id)]


def normalize_edr_mode(raw: Any) -> str:
    """Normalize an EDR policy or agent mode string to block/detect_only/off."""
    mode = str(raw or "").strip().lower()
    if mode in ("block", "blocking", "enforce", "enforcing"):
        return "block"
    if mode in ("detect_only", "detect", "detection_only", "alert", "monitor", "audit"):
        return "detect_only"
    if mode in ("off", "disabled", "none"):
        return "off"
    return ""


def is_blocking_edr_policy(pol: SecurityNode) -> bool:
    """Return True if an ``EDR_POLICY`` node enforces blocking."""
    return normalize_edr_mode(pol.attributes.get("policy_mode") or pol.attributes.get("mode")) == "block"


def is_agent_blocking_under_policy(agent: SecurityNode, pol: SecurityNode) -> bool:
    """Return True if ``agent`` is online and actively enforcing ``pol``."""
    status = str(agent.attributes.get("agent_status", "online")).strip().lower()
    if status != "online":
        return False
    if agent.attributes.get("active_response_enforcing") is False:
        return False
    raw_agent_mode = agent.attributes.get("policy_mode")
    if raw_agent_mode is not None and str(raw_agent_mode).strip():
        if normalize_edr_mode(raw_agent_mode) != "block":
            return False
    return is_blocking_edr_policy(pol)


_VULN_TO_PRIMITIVE: dict[str, PrimitiveType] = {
    VulnType.CMD_INJECTION.value: PrimitiveType.CODE_EXEC,
    VulnType.CODE_EXEC.value: PrimitiveType.CODE_EXEC,
    VulnType.DESERIALIZATION.value: PrimitiveType.CODE_EXEC,
    VulnType.SSTI.value: PrimitiveType.CODE_EXEC,
    VulnType.PATH_TRAVERSAL.value: PrimitiveType.CODE_EXEC,
    VulnType.XXE.value: PrimitiveType.CODE_EXEC,
    VulnType.SQLI.value: PrimitiveType.DATA_QUERY,
    VulnType.XSS.value: PrimitiveType.DATA_QUERY,
    VulnType.OPEN_REDIRECT.value: PrimitiveType.DATA_QUERY,
    VulnType.IDOR.value: PrimitiveType.IDENTITY_ABUSE,
    VulnType.AUTH_BYPASS.value: PrimitiveType.IDENTITY_ABUSE,
    VulnType.CSRF.value: PrimitiveType.IDENTITY_ABUSE,
    VulnType.MISCONFIG.value: PrimitiveType.IDENTITY_ABUSE,
    VulnType.HARDCODED_SECRET.value: PrimitiveType.IDENTITY_ABUSE,
    VulnType.WEAK_CRYPTO.value: PrimitiveType.DATA_QUERY,
    VulnType.SSRF.value: PrimitiveType.NETWORK_PIVOT,
}

_GATE_APPLICABILITY_MATRIX: dict[ControlLayer, dict[PrimitiveType, GateApplicability]] = {
    ControlLayer.EDR: {
        PrimitiveType.CODE_EXEC: GateApplicability.APPLICABLE,
        PrimitiveType.SUPPLY_CHAIN: GateApplicability.APPLICABLE,
        PrimitiveType.NETWORK_PIVOT: GateApplicability.APPLICABLE,
        PrimitiveType.DATA_QUERY: GateApplicability.BLIND,
        PrimitiveType.IDENTITY_ABUSE: GateApplicability.BLIND,
    },
    ControlLayer.WAF: {
        PrimitiveType.CODE_EXEC: GateApplicability.APPLICABLE,
        PrimitiveType.DATA_QUERY: GateApplicability.APPLICABLE,
        PrimitiveType.NETWORK_PIVOT: GateApplicability.APPLICABLE,
        PrimitiveType.SUPPLY_CHAIN: GateApplicability.APPLICABLE,
        PrimitiveType.IDENTITY_ABUSE: GateApplicability.BLIND,
    },
    ControlLayer.HOST: {
        PrimitiveType.CODE_EXEC: GateApplicability.APPLICABLE,
        PrimitiveType.SUPPLY_CHAIN: GateApplicability.APPLICABLE,
        PrimitiveType.NETWORK_PIVOT: GateApplicability.APPLICABLE,
        PrimitiveType.DATA_QUERY: GateApplicability.BLIND,
        PrimitiveType.IDENTITY_ABUSE: GateApplicability.BLIND,
    },
    ControlLayer.CLOUD: {
        PrimitiveType.CODE_EXEC: GateApplicability.APPLICABLE,
        PrimitiveType.SUPPLY_CHAIN: GateApplicability.APPLICABLE,
        PrimitiveType.NETWORK_PIVOT: GateApplicability.APPLICABLE,
        PrimitiveType.DATA_QUERY: GateApplicability.BLIND,
        PrimitiveType.IDENTITY_ABUSE: GateApplicability.BLIND,
    },
}


_APP_LOGIC_RAW_KEYWORDS: frozenset[str] = frozenset(
    {
        "business_logic",
        "workflow",
        "state_transition",
        "state_bypass",
        "mass_assignment",
        "race_condition",
        "idempotency",
        "privilege",
        "tenant",
        "approval",
        "logic_flaw",
    }
)


def infer_anchor_primitive(anchor: SecurityNode) -> PrimitiveType:
    """Deterministically infer the ``PrimitiveType`` of a deduction anchor node."""
    explicit = str(anchor.attributes.get("primitive_type") or "").strip().lower()
    if explicit:
        try:
            return PrimitiveType(explicit)
        except ValueError:
            pass

    if anchor.node_type == NodeType.IAM_ROLE:
        return PrimitiveType.IDENTITY_ABUSE
    if anchor.node_type == NodeType.VULNERABILITY:
        return PrimitiveType.SUPPLY_CHAIN
    if anchor.node_type in (NodeType.NETWORK_ENTRY, NodeType.INGRESS_ROUTE):
        return PrimitiveType.NETWORK_PIVOT

    raw_vuln = str(anchor.attributes.get("vuln_type") or "").strip()
    raw_label = str(anchor.attributes.get("vuln_type_raw") or raw_vuln).strip().lower()
    if raw_vuln:
        canonical = normalize_vuln_type(raw_vuln)
        mapped = _VULN_TO_PRIMITIVE.get(canonical)
        if mapped is not None:
            return mapped
    if raw_label and any(kw in raw_label for kw in _APP_LOGIC_RAW_KEYWORDS):
        return PrimitiveType.IDENTITY_ABUSE
    return PrimitiveType.CODE_EXEC


def evaluate_gate_applicability(
    layer: ControlLayer,
    primitive: PrimitiveType,
) -> GateApplicability:
    """Return whether ``layer`` can observe/prevent ``primitive`` (Applicable vs Blind)."""
    layer_rules = _GATE_APPLICABILITY_MATRIX.get(layer)
    if layer_rules is None:
        return GateApplicability.APPLICABLE
    return layer_rules.get(primitive, GateApplicability.APPLICABLE)


def infer_edr_detection_coverage(
    posture: EdrPosture,
    applicability: GateApplicability = GateApplicability.APPLICABLE,
) -> DetectionCoverage:
    """Derive orthogonal EDR detection visibility independent of prevention verdict."""
    if applicability == GateApplicability.BLIND:
        return DetectionCoverage.SILENT
    if posture.enforcement_mode in ("block", "detect_only"):
        return DetectionCoverage.ALERTING
    return DetectionCoverage.SILENT


def _resolve_enforcement_mode(
    *,
    has_block: bool,
    has_detect: bool,
    has_off: bool,
    has_online_agent: bool,
) -> str:
    if has_block:
        return "block"
    if has_detect:
        return "detect_only"
    if has_off:
        return "off"
    if has_online_agent:
        return "unconfigured"
    return "offline"


def _evaluate_fallback_edr_policies(fallback_policies: Sequence[SecurityNode]) -> EdrPosture:
    if not fallback_policies:
        return EdrPosture(enforcement_mode="none")
    pol_ids = tuple(sorted(pol.node_id for pol in fallback_policies))
    tactics_only: list[str] = []
    has_block = False
    has_detect = False
    has_off = False
    blocking_pol: SecurityNode | None = None
    for pol in fallback_policies:
        tactics_only.extend(_as_str_tuple(pol.attributes.get("covered_tactics")))
        mode = normalize_edr_mode(pol.attributes.get("policy_mode") or pol.attributes.get("mode"))
        if mode == "block":
            has_block = True
            if blocking_pol is None:
                blocking_pol = pol
        elif mode == "detect_only":
            has_detect = True
        elif mode == "off":
            has_off = True
    eff = _resolve_enforcement_mode(
        has_block=has_block,
        has_detect=has_detect,
        has_off=has_off,
        has_online_agent=True,
    )
    return EdrPosture(
        policy_ids=pol_ids,
        enforcement_mode=eff,
        covered_tactics=tuple(sorted(set(tactics_only))),
        blocking_policy=blocking_pol,
    )


def _effective_non_blocking_mode(agent: SecurityNode, pol_node: SecurityNode) -> str:
    raw_agent_mode = agent.attributes.get("policy_mode")
    agent_mode = normalize_edr_mode(raw_agent_mode) if raw_agent_mode else ""
    pol_mode = normalize_edr_mode(
        pol_node.attributes.get("policy_mode") or pol_node.attributes.get("mode")
    )
    effective_mode = agent_mode or pol_mode
    if agent.attributes.get("active_response_enforcing") is False and effective_mode == "block":
        return "detect_only"
    return effective_mode


def evaluate_edr_posture(
    store: GraphStore,
    project_id: str,
    agents: Sequence[SecurityNode],
    *,
    fallback_policies: Sequence[SecurityNode] = (),
    min_confidence: float = 0.0,
) -> EdrPosture:
    """Evaluate aggregate EDR enforcement posture across agents and attached policies."""
    if not agents:
        return _evaluate_fallback_edr_policies(fallback_policies)

    agent_ids: list[str] = []
    online_agent_ids: list[str] = []
    policies_by_id: dict[str, SecurityNode] = {}
    tactics: list[str] = []
    has_online_block = False
    has_online_detect = False
    has_online_off = False
    blocking_agent: SecurityNode | None = None
    blocking_policy: SecurityNode | None = None

    for agent in agents:
        agent_ids.append(agent.node_id)
        is_online = str(agent.attributes.get("agent_status", "online")).strip().lower() == "online"
        if is_online:
            online_agent_ids.append(agent.node_id)
        for edge in store.outgoing(agent.node_id, project_id=project_id):
            if edge.confidence < min_confidence:
                continue
            if _edge_rel_name(edge.relation) != RelationType.DETECTED_BY.value:
                continue
            pol_node = store.get_node(edge.target_id, project_id=project_id)
            if pol_node is None or pol_node.node_type != NodeType.EDR_POLICY:
                continue
            policies_by_id[pol_node.node_id] = pol_node
            tactics.extend(_as_str_tuple(pol_node.attributes.get("covered_tactics")))
            if not is_online:
                continue
            if is_agent_blocking_under_policy(agent, pol_node):
                has_online_block = True
                if blocking_agent is None:
                    blocking_agent = agent
                    blocking_policy = pol_node
            else:
                effective_mode = _effective_non_blocking_mode(agent, pol_node)
                if effective_mode in ("detect_only", "block"):
                    has_online_detect = True
                elif effective_mode == "off":
                    has_online_off = True

    enforcement_mode = _resolve_enforcement_mode(
        has_block=has_online_block,
        has_detect=has_online_detect,
        has_off=has_online_off,
        has_online_agent=bool(online_agent_ids),
    )
    return EdrPosture(
        agent_ids=tuple(agent_ids),
        online_agent_ids=tuple(online_agent_ids),
        policy_ids=tuple(sorted(policies_by_id)),
        enforcement_mode=enforcement_mode,
        covered_tactics=tuple(sorted(set(tactics))),
        blocking_agent=blocking_agent,
        blocking_policy=blocking_policy,
    )


__all__ = [
    "PASSING_BASELINE_STATUSES",
    "WAF_MODE_PRECEDENCE",
    "EdrPosture",
    "collect_waf_policies",
    "evaluate_edr_posture",
    "evaluate_gate_applicability",
    "infer_anchor_primitive",
    "infer_edr_detection_coverage",
    "is_agent_blocking_under_policy",
    "is_blocking_edr_policy",
    "normalize_edr_mode",
    "normalize_waf_mode",
    "waf_rule_matches_vuln",
]
