"""Deterministic compiler from SecurityGraph + AttackChain to VerificationContext."""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping, Sequence
from typing import Any

from wallfacer.graph import GraphStore
from wallfacer.models import (
    AttackChain,
    EdrProfile,
    EntryContract,
    GateVerdict,
    IngressRewriteStep,
    NodeType,
    RelationType,
    SecurityNode,
    SinkCriteria,
    VerificationContext,
    VulnType,
    WafProfile,
    WafRuleSummary,
)
from wallfacer.vulns import normalize_vuln_type

_HTTP_VERBS = frozenset({"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS", "ANY"})
_REWRITE_SPLIT_RE = re.compile(r"[\$?(\[*+]")
_BRACE_PARAM_RE = re.compile(r"\{([A-Za-z0-9_.-]+)\}")
_ANGLE_PARAM_RE = re.compile(r"<(?:[A-Za-z0-9_]+:)?([A-Za-z0-9_.-]+)>")
_COLON_PARAM_RE = re.compile(r"(?:^|/)\:([A-Za-z0-9_.-]+)(?=/|$)")
_VECTOR_PARAM_RE = re.compile(r"param=([A-Za-z0-9_.-]+)")
_TOKEN_SEP_RE = re.compile(r"[^a-z0-9]+")

_WAF_MODE_PRECEDENCE: dict[str, int] = {
    "block": 4,
    "detection_only": 3,
    "off": 2,
    "unknown": 1,
    "none": 0,
}


def _edge_rel_name(rel: RelationType | str) -> str:
    return rel.value if isinstance(rel, RelationType) else str(rel)


def _normalize_path(raw: str) -> str:
    cleaned = raw.strip()
    if not cleaned:
        return ""
    if not cleaned.startswith("/"):
        cleaned = "/" + cleaned.lstrip("/")
    while cleaned.startswith("//"):
        cleaned = cleaned[1:]
    return cleaned


def _extract_rewrite_prefix(raw: str) -> str:
    cleaned = raw.strip()
    if not cleaned:
        return ""
    prefix = _REWRITE_SPLIT_RE.split(cleaned, maxsplit=1)[0].strip()
    if not prefix:
        return ""
    return _normalize_path(prefix)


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


def _as_int_tuple(raw: Any) -> tuple[int, ...]:
    if not isinstance(raw, (list, tuple, set)):
        return ()
    ports: list[int] = []
    for entry in raw:
        try:
            ports.append(int(entry))
        except (TypeError, ValueError):
            continue
    return tuple(ports)


def _normalize_waf_mode(raw: Any) -> str:
    mode = str(raw or "").strip().lower()
    if mode in ("on", "block", "blocking"):
        return "block"
    if mode in ("detectiononly", "detection_only", "detect_only", "detect"):
        return "detection_only"
    if mode == "off":
        return "off"
    return "unknown"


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


def _rule_matches_vuln(rule: SecurityNode, vuln_type: str) -> bool:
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


def _extract_path_params(path: str) -> list[str]:
    found: list[str] = []
    if not path:
        return found
    for pattern in (_BRACE_PARAM_RE, _ANGLE_PARAM_RE, _COLON_PARAM_RE):
        for match in pattern.finditer(path):
            name = match.group(1).strip()
            if name:
                found.append(f"path:{name}")
    return found


def _collect_param_hints(
    *,
    backend_path: str,
    external_path: str,
    endpoint: SecurityNode | None,
    sink: SecurityNode | None,
    chain: AttackChain,
) -> tuple[str, ...]:
    hints: list[str] = []
    hints.extend(_extract_path_params(external_path))
    hints.extend(_extract_path_params(backend_path))

    if endpoint is not None:
        attrs = endpoint.attributes
        for attr_name, prefix in (
            ("path_params", "path"),
            ("query_params", "query"),
            ("body_params", "body"),
            ("header_params", "header"),
            ("params", "param"),
            ("parameters", "param"),
        ):
            for entry in _as_str_tuple(attrs.get(attr_name)):
                hints.append(entry if ":" in entry else f"{prefix}:{entry}")

    if sink is not None:
        raw_hyp = sink.attributes.get("exploit_hypothesis")
        if isinstance(raw_hyp, Mapping):
            param_name = str(raw_hyp.get("parameter") or "").strip()
            if param_name:
                carrier = str(raw_hyp.get("carrier") or raw_hyp.get("location") or "param").strip()
                prefix = carrier.lower() if carrier else "param"
                hints.append(param_name if ":" in param_name else f"{prefix}:{param_name}")

    if chain.exploit_hypothesis is not None and chain.exploit_hypothesis.vector:
        for match in _VECTOR_PARAM_RE.finditer(chain.exploit_hypothesis.vector):
            param_name = match.group(1).strip()
            if param_name:
                hints.append(f"param:{param_name}")

    return tuple(dict.fromkeys(hints))


def _extract_allowed_methods(
    endpoint: SecurityNode | None,
    warnings: list[str],
) -> tuple[str, ...]:
    if endpoint is None:
        warnings.append("http_method_unconstrained")
        return ()

    candidates: list[str] = []
    raw_methods = endpoint.attributes.get("methods")
    if isinstance(raw_methods, (list, tuple, set)):
        for item in raw_methods:
            candidates.append(str(item).strip().upper())
    elif isinstance(raw_methods, str) and raw_methods.strip():
        for part in raw_methods.split(","):
            candidates.append(part.strip().upper())

    single_method = str(endpoint.attributes.get("method") or "").strip().upper()
    if single_method:
        candidates.append(single_method)

    if not candidates and endpoint.name:
        lead = endpoint.name.strip().split(maxsplit=1)[0].upper()
        if lead in _HTTP_VERBS:
            candidates.append(lead)

    filtered = tuple(
        dict.fromkeys(m for m in candidates if m and m not in ("ANY", "*"))
    )
    if not filtered:
        warnings.append("http_method_unconstrained")
    return filtered


def _compose_external_path(
    backend_path: str,
    ingress_nodes: Sequence[SecurityNode],
    warnings: list[str],
) -> str:
    current = backend_path
    for ing in reversed(ingress_nodes):
        path_prefix = _normalize_path(
            str(ing.attributes.get("path_prefix") or ing.attributes.get("path") or "")
        )
        raw_rewrite = str(ing.attributes.get("rewrite_target") or "")
        rewrite_prefix = _extract_rewrite_prefix(raw_rewrite)
        if rewrite_prefix:
            rewrite_trimmed = rewrite_prefix.rstrip("/")
            if rewrite_trimmed == "":
                if current:
                    suffix = current if current.startswith("/") else "/" + current
                else:
                    suffix = ""
            elif current == rewrite_trimmed:
                suffix = ""
            elif current.startswith(rewrite_trimmed + "/"):
                suffix = current[len(rewrite_trimmed) :]
            else:
                warnings.append("ingress_rewrite_mismatch")
                continue

            base = path_prefix.rstrip("/")
            combined = (base + suffix) or "/"
            current = _normalize_path(combined)
            continue

        if path_prefix and path_prefix != "/" and current:
            trimmed_prefix = path_prefix.rstrip("/")
            if not (current == trimmed_prefix or current.startswith(trimmed_prefix + "/")):
                warnings.append("ingress_prefix_mismatch")
    return current


def _collect_waf_policies(
    store: GraphStore,
    project_id: str,
    path_nodes: Sequence[SecurityNode],
    ingress_nodes: Sequence[SecurityNode],
    endpoint: SecurityNode | None,
) -> list[SecurityNode]:
    by_id: dict[str, SecurityNode] = {}
    for node in path_nodes:
        if node.node_type == NodeType.WAF_POLICY:
            by_id[node.node_id] = node

    targets: list[SecurityNode] = list(ingress_nodes)
    if endpoint is not None:
        targets.append(endpoint)

    for target in targets:
        for edge in (*store.incoming(target.node_id, project_id=project_id), *store.outgoing(target.node_id, project_id=project_id)):
            if _edge_rel_name(edge.relation) != RelationType.PROTECTED_BY.value:
                continue
            other_id = edge.source_id if edge.target_id == target.node_id else edge.target_id
            other = store.get_node(other_id, project_id=project_id)
            if other is not None and other.node_type == NodeType.WAF_POLICY:
                by_id[other.node_id] = other

    return [by_id[nid] for nid in sorted(by_id)]


def _collect_edr_agents(
    store: GraphStore,
    project_id: str,
    chain: AttackChain,
    anchor_id: str,
    endpoint: SecurityNode | None,
) -> list[SecurityNode]:
    by_id: dict[str, SecurityNode] = {}
    for node_id in chain.blast_radius_node_ids:
        node = store.get_node(node_id, project_id=project_id)
        if node is not None and node.node_type == NodeType.EDR_AGENT:
            by_id[node.node_id] = node

    if not by_id and anchor_id:
        query_roots = [anchor_id]
        if endpoint is not None and endpoint.node_id != anchor_id:
            query_roots.append(endpoint.node_id)
        for root_id in query_roots:
            for node in store.find_blast_radius(root_id, project_id=project_id):
                if node.node_type == NodeType.EDR_AGENT:
                    by_id[node.node_id] = node

    return [by_id[nid] for nid in sorted(by_id)]


def _iter_values(items: Iterable[str]) -> tuple[str, ...]:
    return tuple(dict.fromkeys(items))


class VerificationContextCompiler:
    """Zero-LLM deterministic compiler turning an AttackChain into VerificationContext."""

    def compile(
        self,
        store: GraphStore,
        chain: AttackChain,
        project_id: str | None = None,
    ) -> VerificationContext:
        """Compile entry, WAF, EDR, and sink verification context for ``chain``."""
        pid = project_id or chain.project_id
        warnings: list[str] = []
        source_node_ids: set[str] = set()

        path_nodes: list[SecurityNode] = []
        for node_id in chain.path_node_ids:
            node = store.get_node(node_id, project_id=pid)
            if node is not None:
                path_nodes.append(node)
                source_node_ids.add(node.node_id)

        anchor_id = chain.anchor_node_id or chain.target_node_id
        sink = store.get_node(anchor_id, project_id=pid) if anchor_id else None
        if sink is None:
            sink = next(
                (n for n in reversed(path_nodes) if n.node_type == NodeType.CODE_SINK),
                None,
            )
        if sink is not None:
            source_node_ids.add(sink.node_id)

        endpoint = next(
            (n for n in reversed(path_nodes) if n.node_type == NodeType.CODE_ENDPOINT),
            None,
        )
        if endpoint is None:
            warnings.append("no_code_endpoint_on_path")

        ingress_nodes = [n for n in path_nodes if n.node_type == NodeType.INGRESS_ROUTE]
        if not ingress_nodes:
            warnings.append("no_ingress_route_on_path")

        entry = self._compile_entry(
            store=store,
            project_id=pid,
            chain=chain,
            endpoint=endpoint,
            sink=sink,
            path_nodes=path_nodes,
            ingress_nodes=ingress_nodes,
            source_node_ids=source_node_ids,
            warnings=warnings,
        )
        sink_criteria = self._compile_sink(
            chain=chain,
            sink=sink,
            fallback_id=anchor_id,
        )
        waf = self._compile_waf(
            store=store,
            project_id=pid,
            path_nodes=path_nodes,
            ingress_nodes=ingress_nodes,
            endpoint=endpoint,
            target_vuln_type=sink_criteria.vuln_type,
            source_node_ids=source_node_ids,
            warnings=warnings,
        )
        edr = self._compile_edr(
            store=store,
            project_id=pid,
            chain=chain,
            anchor_id=sink_criteria.sink_node_id,
            endpoint=endpoint,
            source_node_ids=source_node_ids,
        )

        open_gate_ids = tuple(
            gate.gate_id
            for gate in chain.ordered_gates()
            if gate.verdict in (GateVerdict.PARTIAL, GateVerdict.UNKNOWN)
        )

        return VerificationContext(
            chain_id=chain.chain_id,
            project_id=pid,
            entry=entry,
            waf=waf,
            edr=edr,
            sink=sink_criteria,
            open_gate_ids=open_gate_ids,
            source_node_ids=tuple(sorted(source_node_ids)),
            warnings=_iter_values(warnings),
        )

    def compile_many(
        self,
        store: GraphStore,
        chains: Sequence[AttackChain],
        project_id: str | None = None,
    ) -> dict[str, VerificationContext]:
        """Compile verification contexts keyed by ``chain.chain_id``."""
        return {
            chain.chain_id: self.compile(store, chain, project_id=project_id)
            for chain in chains
        }

    def _compile_entry(
        self,
        *,
        store: GraphStore,
        project_id: str,
        chain: AttackChain,
        endpoint: SecurityNode | None,
        sink: SecurityNode | None,
        path_nodes: Sequence[SecurityNode],
        ingress_nodes: Sequence[SecurityNode],
        source_node_ids: set[str],
        warnings: list[str],
    ) -> EntryContract:
        raw_backend = ""
        if endpoint is not None and endpoint.attributes.get("path"):
            raw_backend = str(endpoint.attributes.get("path"))
        elif chain.exploit_hypothesis is not None and chain.exploit_hypothesis.entry_point:
            raw_backend = chain.exploit_hypothesis.entry_point
        backend_path = _normalize_path(raw_backend)

        hops = tuple(
            IngressRewriteStep(
                ingress_node_id=ing.node_id,
                path_prefix=_normalize_path(
                    str(ing.attributes.get("path_prefix") or ing.attributes.get("path") or "")
                ),
                rewrite_target=str(ing.attributes.get("rewrite_target") or "").strip(),
                server_names=_as_str_tuple(ing.attributes.get("server_names")),
                listen_ports=_as_int_tuple(ing.attributes.get("listen_ports")),
                upstream_targets=_as_str_tuple(ing.attributes.get("upstream_targets")),
                public=bool(ing.attributes.get("public")),
            )
            for ing in ingress_nodes
        )

        external_path = _compose_external_path(backend_path, ingress_nodes, warnings)
        allowed_methods = _extract_allowed_methods(endpoint, warnings)
        parameter_hints = _collect_param_hints(
            backend_path=backend_path,
            external_path=external_path,
            endpoint=endpoint,
            sink=sink,
            chain=chain,
        )

        auth_required = bool(endpoint.attributes.get("auth_required")) if endpoint is not None else False
        auth_middlewares: list[str] = []
        if endpoint is not None:
            for edge in store.outgoing(endpoint.node_id, project_id=project_id):
                if _edge_rel_name(edge.relation) != RelationType.GUARDED_BY_AUTH.value:
                    continue
                auth_node = store.get_node(edge.target_id, project_id=project_id)
                if auth_node is None:
                    auth_required = True
                    auth_middlewares.append(edge.target_id)
                    continue
                source_node_ids.add(auth_node.node_id)
                auth_middlewares.append(auth_node.name or auth_node.node_id)
                if auth_node.attributes.get("enforced", True):
                    auth_required = True

        net_entry = next(
            (n for n in path_nodes if n.node_type == NodeType.NETWORK_ENTRY),
            None,
        )
        if net_entry is not None:
            network_cidr = str(net_entry.attributes.get("cidr") or "")
            public_exposed = bool(net_entry.attributes.get("public_exposed")) or network_cidr == "0.0.0.0/0"
            isolated = bool(net_entry.attributes.get("isolated", False))
        else:
            network_cidr = ""
            public_exposed = any(hop.public for hop in hops)
            isolated = False

        service = ""
        for candidate in (endpoint, sink, *(reversed(ingress_nodes))):
            if candidate is not None and candidate.attributes.get("service"):
                service = str(candidate.attributes["service"]).strip()
                break

        return EntryContract(
            external_path=external_path,
            backend_path=backend_path,
            allowed_methods=allowed_methods,
            parameter_hints=parameter_hints,
            auth_required=auth_required,
            auth_middlewares=tuple(dict.fromkeys(auth_middlewares)),
            public_exposed=public_exposed,
            isolated=isolated,
            network_cidr=network_cidr,
            ingress_hops=hops,
            endpoint_node_id=endpoint.node_id if endpoint is not None else None,
            service=service,
        )

    def _compile_waf(
        self,
        *,
        store: GraphStore,
        project_id: str,
        path_nodes: Sequence[SecurityNode],
        ingress_nodes: Sequence[SecurityNode],
        endpoint: SecurityNode | None,
        target_vuln_type: str,
        source_node_ids: set[str],
        warnings: list[str],
    ) -> WafProfile:
        policies = _collect_waf_policies(store, project_id, path_nodes, ingress_nodes, endpoint)
        if not policies:
            warnings.append("waf_policy_missing")
            return WafProfile(effective_mode="none")

        effective_mode = "none"
        policy_ids: list[str] = []
        rules_by_node: dict[str, SecurityNode] = {}
        for pol in policies:
            source_node_ids.add(pol.node_id)
            policy_ids.append(pol.node_id)
            mode = _normalize_waf_mode(pol.attributes.get("mode"))
            if _WAF_MODE_PRECEDENCE[mode] > _WAF_MODE_PRECEDENCE[effective_mode]:
                effective_mode = mode
            for edge in store.outgoing(pol.node_id, project_id=project_id):
                if _edge_rel_name(edge.relation) != RelationType.HAS_RULE.value:
                    continue
                rule_node = store.get_node(edge.target_id, project_id=project_id)
                if rule_node is not None and rule_node.node_type == NodeType.WAF_RULE:
                    rules_by_node[rule_node.node_id] = rule_node
                    source_node_ids.add(rule_node.node_id)

        sorted_rules = sorted(
            rules_by_node.values(),
            key=lambda r: (str(r.attributes.get("rule_id") or r.node_id), r.node_id),
        )
        summaries: list[WafRuleSummary] = []
        matching_ids: list[str] = []
        for rule in sorted_rules:
            rule_id = str(rule.attributes.get("rule_id") or rule.node_id)
            covers = _rule_matches_vuln(rule, target_vuln_type)
            if covers:
                matching_ids.append(rule_id)
            summaries.append(
                WafRuleSummary(
                    rule_id=rule_id,
                    node_id=rule.node_id,
                    action=str(rule.attributes.get("action") or ""),
                    variables=str(rule.attributes.get("variables") or ""),
                    operator=str(rule.attributes.get("operator") or ""),
                    transforms=_as_str_tuple(rule.attributes.get("transforms")),
                    tags=_as_str_tuple(rule.attributes.get("tags")),
                    msg=str(rule.attributes.get("msg") or ""),
                    covers_target_vuln=covers,
                )
            )

        return WafProfile(
            policy_ids=tuple(policy_ids),
            effective_mode=effective_mode,
            rules=tuple(summaries),
            matching_rule_ids=tuple(dict.fromkeys(matching_ids)),
        )

    def _compile_edr(
        self,
        *,
        store: GraphStore,
        project_id: str,
        chain: AttackChain,
        anchor_id: str,
        endpoint: SecurityNode | None,
        source_node_ids: set[str],
    ) -> EdrProfile:
        agents = _collect_edr_agents(store, project_id, chain, anchor_id, endpoint)
        if not agents:
            return EdrProfile(enforcement_mode="none")

        agent_ids: list[str] = []
        online_agent_ids: list[str] = []
        policies_by_id: dict[str, SecurityNode] = {}
        tactics: list[str] = []
        has_online_block = False
        has_online_detect = False
        has_online_off = False

        for agent in agents:
            source_node_ids.add(agent.node_id)
            agent_ids.append(agent.node_id)
            is_online = str(agent.attributes.get("agent_status", "online")).lower() == "online"
            if is_online:
                online_agent_ids.append(agent.node_id)
            for edge in store.outgoing(agent.node_id, project_id=project_id):
                if _edge_rel_name(edge.relation) != RelationType.DETECTED_BY.value:
                    continue
                pol = store.get_node(edge.target_id, project_id=project_id)
                if pol is None or pol.node_type != NodeType.EDR_POLICY:
                    continue
                source_node_ids.add(pol.node_id)
                policies_by_id[pol.node_id] = pol
                tactics.extend(_as_str_tuple(pol.attributes.get("covered_tactics")))
                if is_online:
                    mode = str(pol.attributes.get("policy_mode", "")).strip().lower()
                    if mode in ("block", "blocking", "enforce", "enforcing"):
                        has_online_block = True
                    elif mode in ("detect_only", "detect", "detection_only", "alert", "monitor", "audit"):
                        has_online_detect = True
                    elif mode in ("off", "disabled", "none"):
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

        return EdrProfile(
            agent_ids=tuple(agent_ids),
            online_agent_ids=tuple(online_agent_ids),
            policy_ids=tuple(sorted(policies_by_id)),
            enforcement_mode=enforcement_mode,
            covered_tactics=tuple(sorted(set(tactics))),
        )

    def _compile_sink(
        self,
        *,
        chain: AttackChain,
        sink: SecurityNode | None,
        fallback_id: str,
    ) -> SinkCriteria:
        hyp_raw = ""
        if chain.exploit_hypothesis is not None:
            hyp_raw = chain.exploit_hypothesis.vuln_type

        if sink is None:
            vuln_type = normalize_vuln_type(hyp_raw)
            expected_indicator = (
                chain.exploit_hypothesis.expected_indicator
                if chain.exploit_hypothesis is not None and chain.exploit_hypothesis.expected_indicator
                else "sink_execution_canary"
            )
            return SinkCriteria(
                sink_node_id=fallback_id,
                vuln_type=vuln_type,
                vuln_type_raw=hyp_raw,
                expected_indicator=expected_indicator,
            )

        attrs = sink.attributes
        vuln_type_raw = str(
            attrs.get("vuln_type_raw") or attrs.get("vuln_type") or hyp_raw or ""
        ).strip()
        candidate_for_norm = str(attrs.get("vuln_type") or vuln_type_raw).strip()
        vuln_type = normalize_vuln_type(candidate_for_norm)

        try:
            line = int(attrs.get("line") or 0)
        except (TypeError, ValueError):
            line = 0
        try:
            end_line = int(attrs.get("end_line") or line or 0)
        except (TypeError, ValueError):
            end_line = line

        expected_indicator = ""
        if chain.exploit_hypothesis is not None and chain.exploit_hypothesis.expected_indicator:
            expected_indicator = chain.exploit_hypothesis.expected_indicator
        else:
            raw_hyp = attrs.get("exploit_hypothesis")
            if isinstance(raw_hyp, Mapping) and raw_hyp.get("expected_indicator"):
                expected_indicator = str(raw_hyp["expected_indicator"])
        if not expected_indicator:
            expected_indicator = "sink_execution_canary"

        evidence_locations = tuple(
            sorted({ev.location for ev in sink.evidence if ev.location})
        )
        return SinkCriteria(
            sink_node_id=sink.node_id,
            vuln_type=vuln_type,
            vuln_type_raw=vuln_type_raw,
            file=str(attrs.get("file") or ""),
            line=line,
            end_line=end_line,
            name=sink.name,
            detector=str(attrs.get("ruleset") or attrs.get("detector") or ""),
            expected_indicator=expected_indicator,
            evidence_locations=evidence_locations,
        )


__all__ = ["VerificationContextCompiler"]
