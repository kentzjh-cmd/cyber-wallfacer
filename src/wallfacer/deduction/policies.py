"""Shared deterministic WAF, EDR, and baseline policy evaluation helpers."""

from __future__ import annotations

import re
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from typing import Any

from wallfacer.graph import GraphStore
from wallfacer.models import (
    NodeType,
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
        if has_block:
            eff = "block"
        elif has_detect:
            eff = "detect_only"
        elif has_off:
            eff = "off"
        else:
            eff = "unconfigured"
        return EdrPosture(
            policy_ids=pol_ids,
            enforcement_mode=eff,
            covered_tactics=tuple(sorted(set(tactics_only))),
            blocking_policy=blocking_pol,
        )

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
            if is_online:
                if is_agent_blocking_under_policy(agent, pol_node):
                    has_online_block = True
                    if blocking_agent is None:
                        blocking_agent = agent
                        blocking_policy = pol_node
                else:
                    raw_agent_mode = agent.attributes.get("policy_mode")
                    agent_mode = normalize_edr_mode(raw_agent_mode) if raw_agent_mode else ""
                    pol_mode = normalize_edr_mode(
                        pol_node.attributes.get("policy_mode") or pol_node.attributes.get("mode")
                    )
                    effective_mode = agent_mode or pol_mode
                    if agent.attributes.get("active_response_enforcing") is False and effective_mode == "block":
                        effective_mode = "detect_only"
                    if effective_mode in ("detect_only", "block"):
                        has_online_detect = True
                    elif effective_mode == "off":
                        has_online_off = True

    if has_online_block:
        enforcement_mode = "block"
    elif has_online_detect:
        enforcement_mode = "detect_only"
    elif has_online_off:
        enforcement_mode = "off"
    elif online_agent_ids:
        enforcement_mode = "unconfigured"
    else:
        enforcement_mode = "offline"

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
    "is_agent_blocking_under_policy",
    "is_blocking_edr_policy",
    "normalize_edr_mode",
    "normalize_waf_mode",
    "waf_rule_matches_vuln",
]
