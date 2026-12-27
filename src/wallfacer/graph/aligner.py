"""Deterministic cross-layer entity resolution and unaligned-node detection."""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from typing import Any

from wallfacer.graph import GraphStore
from wallfacer.models import (
    DeploymentBinding,
    EdgeOrigin,
    Evidence,
    NodeType,
    RelationType,
    SecurityEdge,
    SecurityNode,
)


def _match_service(a: SecurityNode, b: SecurityNode) -> bool:
    svc_a = str(a.attributes.get("service") or a.attributes.get("app") or "").strip()
    svc_b = str(b.attributes.get("service") or b.attributes.get("app") or "").strip()
    return bool(svc_a and svc_b and svc_a == svc_b)


def _is_loopback_or_unspecified(value: str) -> bool:
    raw = value.strip().lower()
    if not raw:
        return False
    if raw == "localhost":
        return True
    if raw.startswith("[") and raw.endswith("]"):
        raw = raw[1:-1]
    try:
        ip = ipaddress.ip_address(raw)
    except ValueError:
        return False
    return ip.is_loopback or ip.is_unspecified


def _host_identities(node: SecurityNode) -> set[str]:
    """Return the set of names/addresses that identify ``node``'s machine.

    A host is identified by its hostname *or* by its address: an EDR agent
    reports the monitored machine by IP while the topology snapshot records the
    same address in the ``ip`` attribute. Comparing only the ``host``
    attribute therefore leaves the agent unaligned with its own workload.
    """
    tokens: set[str] = set()
    for key in ("host", "hostname", "ip", "private_ip", "address"):
        value = str(node.attributes.get(key) or "").strip().lower()
        if value and not _is_loopback_or_unspecified(value):
            tokens.add(value)
    for list_key in ("private_ips", "public_ips"):
        raw_ips = node.attributes.get(list_key)
        if isinstance(raw_ips, (list, tuple, set)):
            for item in raw_ips:
                val = str(item or "").strip().lower()
                if val and not _is_loopback_or_unspecified(val):
                    tokens.add(val)
    if node.node_type == NodeType.HOST:
        name = str(node.name or "").strip().lower()
        if name and not _is_loopback_or_unspecified(name):
            tokens.add(name)
    return tokens


def _match_host(a: SecurityNode, b: SecurityNode) -> bool:
    """Return whether two nodes describe the same machine."""
    return bool(_host_identities(a) & _host_identities(b))


def _network_scopes_compatible(a: SecurityNode, b: SecurityNode) -> bool:
    scope_a = str(a.attributes.get("network_scope") or "").strip().lower()
    scope_b = str(b.attributes.get("network_scope") or "").strip().lower()
    return not scope_a or not scope_b or scope_a == scope_b


def _is_ip_literal(addr: str) -> bool:
    try:
        ipaddress.ip_address(addr.strip("[]"))
        return True
    except ValueError:
        return False


def _is_loopback_target(host: str) -> bool:
    clean = host.strip().strip("[]").lower()
    if not clean:
        return False
    if clean == "localhost":
        return True
    try:
        return ipaddress.ip_address(clean).is_loopback
    except ValueError:
        return False


def _normalize_rewrite_prefix(raw: str) -> str:
    cleaned = raw.strip()
    if not cleaned:
        return ""
    prefix = re.split(r"[\$?(\[*+]", cleaned, maxsplit=1)[0].strip()
    if not prefix:
        return ""
    if not prefix.startswith("/"):
        prefix = "/" + prefix.lstrip("/")
    return prefix


def _path_prefix_matches(ep_path: str, prefix: str) -> bool:
    if not ep_path or not prefix:
        return False
    if prefix == "/":
        return ep_path.startswith("/")
    trimmed = prefix.rstrip("/")
    if not trimmed:
        return False
    return ep_path == trimmed or ep_path.startswith(trimmed + "/")


def _parse_target_host_port(raw_target: str) -> tuple[str, int | None]:
    trimmed = raw_target.strip()
    if "://" in trimmed:
        _, trimmed = trimmed.split("://", 1)
    trimmed = trimmed.split("/", 1)[0].strip()
    if not trimmed:
        return "", None
    if trimmed.startswith("["):
        if "]:" in trimmed:
            host_part, port_part = trimmed.rsplit("]:", 1)
            return host_part.lstrip("[").lower(), (int(port_part) if port_part.isdigit() else None)
        return trimmed.strip("[]").lower(), None
    if ":" in trimmed:
        host_part, port_part = trimmed.rsplit(":", 1)
        if port_part.isdigit():
            return host_part.lower(), int(port_part)
    return trimmed.lower(), None


def _node_ips(node: SecurityNode) -> set[str]:
    ips: set[str] = set()
    for key in ("private_ips", "public_ips"):
        raw = node.attributes.get(key)
        if isinstance(raw, (list, tuple, set)):
            for item in raw:
                text = str(item).strip().lower()
                if text:
                    ips.add(text)
    for key in ("private_ip", "public_ip", "ip"):
        val = str(node.attributes.get(key) or "").strip().lower()
        if val:
            ips.add(val)
    return ips


def _node_ports(node: SecurityNode) -> set[int]:
    ports: set[int] = set()
    for key in ("listen_ports", "ports"):
        raw = node.attributes.get(key)
        if isinstance(raw, (list, tuple, set)):
            for item in raw:
                if str(item).isdigit():
                    ports.add(int(item))
    single = node.attributes.get("port")
    if single is not None and str(single).isdigit():
        ports.add(int(single))
    return ports


def _strip_dot_slash(path_str: str) -> str:
    cleaned = path_str.replace("\\", "/")
    while cleaned.startswith("./"):
        cleaned = cleaned[2:]
    return cleaned


def _path_matches_repo(node_file: str, repo_path: str) -> bool:
    raw_rp = repo_path.strip().replace("\\", "/")
    nf = _strip_dot_slash(node_file.strip()).lstrip("/")
    if not nf:
        return False
    if raw_rp in (".", "./"):
        return True
    rp = _strip_dot_slash(raw_rp).strip("/")
    if not rp:
        return False
    repo_name = rp.rsplit("/", 1)[-1]
    return (
        nf == rp
        or nf.startswith(rp + "/")
        or nf == repo_name
        or nf.startswith(repo_name + "/")
    )


def find_unaligned_nodes(store: GraphStore, project_id: str = "default") -> list[str]:
    """Return IDs of nodes in ``project_id`` that have zero incoming and zero outgoing edges."""
    isolated: list[str] = []
    for node in store.list_nodes(project_id=project_id):
        if not store.incoming(node.node_id, project_id=project_id) and not store.outgoing(
            node.node_id, project_id=project_id
        ):
            isolated.append(node.node_id)
    return sorted(isolated)


@dataclass(frozen=True)
class AlignmentContext:
    """Indexed project graph view passed to declarative alignment rules."""

    store: GraphStore
    project_id: str
    by_type: dict[NodeType, list[SecurityNode]]
    nodes_by_id: dict[str, SecurityNode]
    bindings: Sequence[DeploymentBinding]

    def nodes(self, *types: NodeType) -> list[SecurityNode]:
        """Return nodes matching ``types`` in declared order."""
        result: list[SecurityNode] = []
        for node_type in types:
            result.extend(self.by_type.get(node_type, ()))
        return result


@dataclass(frozen=True)
class AlignmentMatch:
    """Candidate cross-layer edge emitted by an :class:`AlignmentRule`."""

    source: SecurityNode
    target: SecurityNode
    relation: RelationType
    reason: str
    origin: EdgeOrigin = EdgeOrigin.DETERMINISTIC
    evidence_source: str = "deterministic-aligner"
    location: str | None = None
    requires_all: tuple[str, ...] = ()

    def to_edge(self, project_id: str) -> SecurityEdge:
        """Convert this match into an evidence-backed :class:`SecurityEdge`."""
        return SecurityEdge(
            source_id=self.source.node_id,
            target_id=self.target.node_id,
            relation=self.relation,
            evidence=(
                Evidence(
                    source=self.evidence_source,
                    location=self.location or f"{self.source.node_id}->{self.target.node_id}",
                    summary=self.reason,
                ),
            ),
            origin=self.origin,
            confidence=1.0,
            project_id=project_id,
            requires_all=self.requires_all,
        )


@dataclass(frozen=True)
class AlignmentRule:
    """Declarative cross-layer alignment rule entry."""

    rule_id: str
    description: str
    source_types: tuple[NodeType, ...]
    target_types: tuple[NodeType, ...]
    relation: RelationType | None
    evaluate: Callable[[AlignmentContext], list[AlignmentMatch]]


def _make_pairwise_rule(
    *,
    rule_id: str,
    description: str,
    source_types: tuple[NodeType, ...],
    target_types: tuple[NodeType, ...],
    relation: RelationType,
    predicate: Callable[[SecurityNode, SecurityNode], str | None],
) -> AlignmentRule:
    """Build an :class:`AlignmentRule` that evaluates a pairwise predicate across scoped candidates."""

    def _evaluate(ctx: AlignmentContext) -> list[AlignmentMatch]:
        sources = ctx.nodes(*source_types)
        targets = ctx.nodes(*target_types)
        matches: list[AlignmentMatch] = []
        for source in sources:
            for target in targets:
                if not _network_scopes_compatible(source, target):
                    continue
                reason = predicate(source, target)
                if reason is not None:
                    matches.append(
                        AlignmentMatch(
                            source=source,
                            target=target,
                            relation=relation,
                            reason=reason,
                        )
                    )
        return matches

    return AlignmentRule(
        rule_id=rule_id,
        description=description,
        source_types=source_types,
        target_types=target_types,
        relation=relation,
        evaluate=_evaluate,
    )


def _rewrite_prefix_allowed(ing: SecurityNode, ep: SecurityNode, raw_rewrite: str, rewrite_prefix: str) -> bool:
    if not rewrite_prefix:
        return False
    return rewrite_prefix != "/" or raw_rewrite.strip() == "/" or _match_service(ing, ep)


def _match_ingress_to_endpoint(ing: SecurityNode, ep: SecurityNode) -> str | None:
    ing_svc = str(ing.attributes.get("service") or "")
    ep_svc = str(ep.attributes.get("service") or "")
    if ing_svc and ep_svc and ing_svc != ep_svc:
        return None
    ing_prefix = str(ing.attributes.get("path_prefix") or ing.attributes.get("path") or "")
    ep_path = str(ep.attributes.get("path") or ep.name or "")
    if ing_prefix and _path_prefix_matches(ep_path, ing_prefix):
        return f"Ingress path_prefix={ing_prefix!r} matches endpoint path={ep_path!r}"
    raw_rewrite = str(ing.attributes.get("rewrite_target") or "")
    rewrite_prefix = _normalize_rewrite_prefix(raw_rewrite)
    if _rewrite_prefix_allowed(ing, ep, raw_rewrite, rewrite_prefix) and _path_prefix_matches(ep_path, rewrite_prefix):
        return (
            f"Ingress rewrite_target={raw_rewrite!r} (prefix={rewrite_prefix!r}) "
            f"matches endpoint path={ep_path!r}"
        )
    if _match_service(ing, ep) and not ing_prefix and not rewrite_prefix:
        return f"Ingress service={ing_svc!r} matches endpoint"
    return None


def _match_waf_to_ingress(waf: SecurityNode, ing: SecurityNode) -> str | None:
    if ing.attributes.get("waf_enabled") is False:
        return None
    waf_policy_id = str(waf.attributes.get("policy_id") or waf.node_id)
    waf_scope_path = str(waf.attributes.get("scope_path") or "")
    ing_waf = str(ing.attributes.get("waf_policy_id") or "")
    ing_prefix = str(ing.attributes.get("path_prefix") or ing.attributes.get("path") or "")
    if ing_waf and ing_waf in (waf.node_id, waf_policy_id):
        return f"Ingress references waf_policy_id={ing_waf!r}"
    if _match_service(waf, ing) and (not waf_scope_path or _path_prefix_matches(ing_prefix, waf_scope_path)):
        return f"WAF policy scope matches ingress service/path ({waf_scope_path!r})"
    return None


def _match_code_to_container(code_node: SecurityNode, ctr: SecurityNode) -> str | None:
    if _match_service(code_node, ctr):
        return f"Code artifact service={code_node.attributes.get('service')!r} deployed on container"
    return None


def _match_container_to_host(ctr: SecurityNode, host: SecurityNode) -> str | None:
    if _match_host(ctr, host):
        return f"Container runs on host={host.name!r}"
    return None


def _match_runtime_to_baseline(runtime: SecurityNode, base: SecurityNode) -> str | None:
    rt_image = str(runtime.attributes.get("image") or "")
    base_image = str(base.attributes.get("image") or "")
    if rt_image and base_image and rt_image != base_image:
        return None
    rt_hosts = _host_identities(runtime)
    base_hosts = _host_identities(base)
    if rt_hosts and base_hosts and rt_hosts.isdisjoint(base_hosts):
        return None
    if rt_image and base_image and rt_image == base_image:
        return f"Matched container image={rt_image!r}"
    if _match_service(runtime, base):
        return "Matched service tag on baseline control"
    if _match_host(runtime, base):
        return "Matched host name on baseline control"
    return None


def _match_runtime_to_edr(runtime: SecurityNode, agent: SecurityNode) -> str | None:
    rt_hosts = _host_identities(runtime)
    ag_hosts = _host_identities(agent)
    if rt_hosts and ag_hosts:
        if rt_hosts & ag_hosts:
            return "Matched host for EDR agent"
        return None
    if _match_service(runtime, agent):
        return "Matched service tag for EDR agent"
    rt_cluster = str(runtime.attributes.get("cluster") or "")
    ag_cluster = str(agent.attributes.get("cluster") or "")
    if rt_cluster and ag_cluster and rt_cluster == ag_cluster:
        return f"Matched cluster={rt_cluster!r}"
    return None


def _match_proxy_to_host(ing: SecurityNode, host: SecurityNode) -> str | None:
    ing_kind = str(ing.attributes.get("deployment_kind") or "").strip().lower()
    ing_host_id = str(ing.attributes.get("host_id") or "").strip()
    ing_host = str(ing.attributes.get("host") or "").strip()
    if ing_kind != "self_hosted_proxy" and not ing_host_id and not ing_host:
        return None
    if (ing_host_id and ing_host_id == host.node_id) or _match_host(ing, host):
        return f"Self-hosted proxy deployed on host={host.node_id!r}"
    return None


def _find_co_located_hosts(ctx: AlignmentContext, ing: SecurityNode) -> list[SecurityNode]:
    deployed_host_ids = {
        edge.target_id
        for edge in ctx.store.outgoing(ing.node_id, project_id=ctx.project_id)
        if edge.relation == RelationType.DEPLOYED_ON
    }
    ing_host_id = str(ing.attributes.get("host_id") or "").strip()
    matched: list[SecurityNode] = []
    for host in ctx.nodes(NodeType.HOST):
        if not _network_scopes_compatible(ing, host):
            continue
        if (
            host.node_id in deployed_host_ids
            or (ing_host_id and ing_host_id == host.node_id)
            or _match_host(ing, host)
        ):
            matched.append(host)
    return matched


def _container_runs_on_hosts(
    ctx: AlignmentContext,
    ctr: SecurityNode,
    ing: SecurityNode,
    local_hosts: Sequence[SecurityNode],
    local_host_ids: set[str],
) -> bool:
    for edge in ctx.store.outgoing(ctr.node_id, project_id=ctx.project_id):
        if edge.relation == RelationType.DEPLOYED_ON and edge.target_id in local_host_ids:
            return True
    if str(ctr.attributes.get("host_id") or "").strip() in local_host_ids:
        return True
    if any(_match_host(ctr, host) for host in local_hosts):
        return True
    return _match_host(ctr, ing)


def _find_co_located_containers(
    ctx: AlignmentContext,
    ing: SecurityNode,
    local_hosts: Sequence[SecurityNode],
) -> list[SecurityNode]:
    local_host_ids = {host.node_id for host in local_hosts}
    return [
        ctr
        for ctr in ctx.nodes(NodeType.CONTAINER)
        if _network_scopes_compatible(ing, ctr)
        and _container_runs_on_hosts(ctx, ctr, ing, local_hosts, local_host_ids)
    ]


def _resolve_loopback_upstream(
    ctx: AlignmentContext,
    ing: SecurityNode,
    raw_target: str,
    target_port: int | None,
) -> list[AlignmentMatch]:
    local_hosts = _find_co_located_hosts(ctx, ing)
    local_ctrs = _find_co_located_containers(ctx, ing, local_hosts)
    matched_ctrs = [
        ctr
        for ctr in local_ctrs
        if target_port is None or not _node_ports(ctr) or target_port in _node_ports(ctr)
    ]
    matches = [
        AlignmentMatch(
            source=ing,
            target=ctr,
            relation=RelationType.ALLOWS_TRAFFIC,
            reason=f"Loopback upstream {raw_target!r} resolves to co-located container {ctr.node_id}",
        )
        for ctr in matched_ctrs
    ]
    for host in local_hosts:
        h_ports = _node_ports(host)
        port_ok = target_port is None or not h_ports or target_port in h_ports
        explicit_host_port = target_port is not None and target_port in h_ports
        if port_ok and (not matched_ctrs or explicit_host_port):
            matches.append(
                AlignmentMatch(
                    source=ing,
                    target=host,
                    relation=RelationType.ALLOWS_TRAFFIC,
                    reason=f"Loopback upstream {raw_target!r} resolves to co-located host {host.node_id}",
                )
            )
    return matches


def _match_remote_upstream_candidate(
    ing: SecurityNode,
    cand: SecurityNode,
    target_host: str,
    target_port: int | None,
    is_ip: bool,
) -> bool:
    if cand.node_id == ing.node_id or not _network_scopes_compatible(ing, cand):
        return False
    if is_ip:
        matched = target_host in _node_ips(cand)
    else:
        cand_svc = str(cand.attributes.get("service") or cand.attributes.get("app") or "").strip().lower()
        cand_host = str(cand.attributes.get("host") or "").strip().lower()
        identifiers = {
            cand_svc,
            cand_host,
            cand.name.strip().lower(),
            cand.node_id.strip().lower(),
        } - {""}
        matched = target_host in identifiers
    if not matched:
        return False
    cand_ports = _node_ports(cand)
    return target_port is None or not cand_ports or target_port in cand_ports


def _resolve_remote_upstream(
    ing: SecurityNode,
    raw_target: str,
    target_host: str,
    target_port: int | None,
    candidates: Sequence[SecurityNode],
) -> list[AlignmentMatch]:
    is_ip = _is_ip_literal(target_host)
    return [
        AlignmentMatch(
            source=ing,
            target=cand,
            relation=RelationType.ALLOWS_TRAFFIC,
            reason=f"Upstream target {raw_target!r} resolves to {cand.node_id}",
        )
        for cand in candidates
        if _match_remote_upstream_candidate(ing, cand, target_host, target_port, is_ip)
    ]


def _rule_ingress_upstream_traffic(ctx: AlignmentContext) -> list[AlignmentMatch]:
    candidates = ctx.nodes(NodeType.HOST, NodeType.CONTAINER, NodeType.INGRESS_ROUTE)
    matches: list[AlignmentMatch] = []
    for ing in ctx.nodes(NodeType.INGRESS_ROUTE):
        raw_targets = ing.attributes.get("upstream_targets") or []
        if not isinstance(raw_targets, (list, tuple)):
            continue
        for raw_target in raw_targets:
            target_str = str(raw_target)
            target_host, target_port = _parse_target_host_port(target_str)
            if not target_host:
                continue
            if _is_loopback_target(target_host):
                matches.extend(_resolve_loopback_upstream(ctx, ing, target_str, target_port))
            else:
                matches.extend(
                    _resolve_remote_upstream(ing, target_str, target_host, target_port, candidates)
                )
    return matches


def _node_matches_scope(node: SecurityNode, b_scope: str) -> bool:
    if not b_scope:
        return True
    node_scope = str(node.attributes.get("network_scope") or "").strip().lower()
    return not node_scope or node_scope == b_scope


def _binding_matches_code(
    node: SecurityNode,
    binding: DeploymentBinding,
    b_scope: str = "",
) -> bool:
    if not _node_matches_scope(node, b_scope):
        return False
    if not (binding.service or binding.repo_path):
        return False
    if binding.service:
        node_svc = str(node.attributes.get("service") or node.attributes.get("app") or "").strip()
        if node_svc != binding.service:
            return False
    if binding.repo_path:
        return _path_matches_repo(str(node.attributes.get("file") or ""), binding.repo_path)
    return True


def _binding_matches_container(
    ctr: SecurityNode,
    binding: DeploymentBinding,
    b_scope: str = "",
) -> bool:
    if not _node_matches_scope(ctr, b_scope):
        return False
    if ctr.node_id in binding.container_ids:
        return True
    if binding.image and str(ctr.attributes.get("image") or "") == binding.image:
        return True
    if not (binding.cluster or binding.namespace):
        return False
    if binding.cluster and str(ctr.attributes.get("cluster") or "") != binding.cluster:
        return False
    if binding.namespace and str(ctr.attributes.get("namespace") or "") != binding.namespace:
        return False
    if binding.service:
        ctr_svc = str(ctr.attributes.get("service") or ctr.attributes.get("app") or "").strip()
        return ctr_svc == binding.service
    return True


def _binding_matches_host(host: SecurityNode, binding: DeploymentBinding, b_scope: str) -> bool:
    if not _node_matches_scope(host, b_scope):
        return False
    if host.node_id in binding.host_ids or host.name in binding.host_ids:
        return True
    target_ips = {hid.strip().lower() for hid in binding.host_ids}
    return bool(_node_ips(host) & target_ips)


def _binding_match(
    source: SecurityNode,
    target: SecurityNode,
    relation: RelationType,
    reason: str,
    location: str,
) -> AlignmentMatch:
    return AlignmentMatch(
        source=source,
        target=target,
        relation=relation,
        reason=reason,
        origin=EdgeOrigin.MANUAL_OVERRIDE,
        evidence_source="workspace-binding",
        location=location,
    )


def _resolve_binding_proxy_matches(
    binding: DeploymentBinding,
    bind_loc: str,
    b_scope: str,
    all_hosts: Sequence[SecurityNode],
    matched_ingresses: Sequence[SecurityNode],
    matched_hosts: Sequence[SecurityNode],
) -> list[AlignmentMatch]:
    if not binding.proxy_host:
        return []
    proxy_key = binding.proxy_host.strip().lower()
    matches: list[AlignmentMatch] = []
    for host in all_hosts:
        if not _node_matches_scope(host, b_scope):
            continue
        if proxy_key not in ({host.node_id.lower(), host.name.lower()} | _node_ips(host)):
            continue
        for ing in matched_ingresses:
            if not _network_scopes_compatible(ing, host):
                continue
            matches.append(
                _binding_match(
                    ing,
                    host,
                    RelationType.DEPLOYED_ON,
                    f"DeploymentBinding '{binding.binding_id}' runs proxy on host {host.node_id}",
                    bind_loc,
                )
            )
            for tgt_host in matched_hosts:
                if tgt_host.node_id != host.node_id and _network_scopes_compatible(ing, tgt_host):
                    matches.append(
                        _binding_match(
                            ing,
                            tgt_host,
                            RelationType.ALLOWS_TRAFFIC,
                            f"DeploymentBinding '{binding.binding_id}' proxies traffic to host {tgt_host.node_id}",
                            bind_loc,
                        )
                    )
    return matches


def _resolve_binding_workload_matches(
    binding: DeploymentBinding,
    bind_loc: str,
    matched_code: Sequence[SecurityNode],
    matched_ctrs: Sequence[SecurityNode],
    matched_hosts: Sequence[SecurityNode],
    matched_ingresses: Sequence[SecurityNode],
) -> list[AlignmentMatch]:
    matches: list[AlignmentMatch] = []
    for cn in matched_code:
        targets = matched_ctrs if matched_ctrs else matched_hosts
        target_kind = "container" if matched_ctrs else "host"
        for tgt in targets:
            if not _network_scopes_compatible(cn, tgt):
                continue
            matches.append(
                _binding_match(
                    cn,
                    tgt,
                    RelationType.DEPLOYED_ON,
                    f"DeploymentBinding '{binding.binding_id}' links code to {target_kind} {tgt.node_id}",
                    bind_loc,
                )
            )
    for ctr in matched_ctrs:
        for host in matched_hosts:
            if not _network_scopes_compatible(ctr, host):
                continue
            matches.append(
                _binding_match(
                    ctr,
                    host,
                    RelationType.DEPLOYED_ON,
                    f"DeploymentBinding '{binding.binding_id}' runs container on host {host.node_id}",
                    bind_loc,
                )
            )
    for ing in matched_ingresses:
        for ep in matched_code:
            if ep.node_type == NodeType.CODE_ENDPOINT and _network_scopes_compatible(ing, ep):
                matches.append(
                    _binding_match(
                        ing,
                        ep,
                        RelationType.EXPOSES,
                        f"DeploymentBinding '{binding.binding_id}' exposes endpoint {ep.node_id}",
                        bind_loc,
                    )
                )
    return matches


def _resolve_binding_iam_matches(
    ctx: AlignmentContext,
    binding: DeploymentBinding,
    bind_loc: str,
    b_scope: str,
    runtimes: Sequence[SecurityNode],
) -> list[AlignmentMatch]:
    if not binding.iam_role_id:
        return []
    iam_node = ctx.nodes_by_id.get(binding.iam_role_id)
    if (
        iam_node is None
        or iam_node.node_type != NodeType.IAM_ROLE
        or not _node_matches_scope(iam_node, b_scope)
    ):
        return []
    return [
        _binding_match(
            runtime,
            iam_node,
            RelationType.ASSUMES_ROLE,
            f"DeploymentBinding '{binding.binding_id}' binds IAM role {iam_node.node_id}",
            bind_loc,
        )
        for runtime in runtimes
        if _network_scopes_compatible(runtime, iam_node)
    ]


def _resolve_single_binding(
    ctx: AlignmentContext,
    binding: DeploymentBinding,
) -> list[AlignmentMatch]:
    bind_loc = f"wallfacer.yaml:deployment_bindings[{binding.binding_id}]"
    b_scope = binding.network_scope.strip().lower()
    all_code = ctx.nodes(NodeType.CODE_ENDPOINT, NodeType.CODE_SINK)
    all_hosts = ctx.nodes(NodeType.HOST)

    matched_code = [cn for cn in all_code if _binding_matches_code(cn, binding, b_scope)]
    matched_ctrs = [
        ctr
        for ctr in ctx.nodes(NodeType.CONTAINER)
        if _binding_matches_container(ctr, binding, b_scope)
    ]
    matched_hosts = [host for host in all_hosts if _binding_matches_host(host, binding, b_scope)]
    matched_ingresses = [
        ing
        for ing in ctx.nodes(NodeType.INGRESS_ROUTE)
        if ing.node_id in binding.ingress_ids and _node_matches_scope(ing, b_scope)
    ]

    matches = _resolve_binding_workload_matches(
        binding, bind_loc, matched_code, matched_ctrs, matched_hosts, matched_ingresses
    )
    matches.extend(
        _resolve_binding_proxy_matches(
            binding, bind_loc, b_scope, all_hosts, matched_ingresses, matched_hosts
        )
    )
    matches.extend(
        _resolve_binding_iam_matches(ctx, binding, bind_loc, b_scope, [*matched_ctrs, *matched_hosts])
    )
    return matches


def _rule_deployment_bindings(ctx: AlignmentContext) -> list[AlignmentMatch]:
    matches: list[AlignmentMatch] = []
    for binding in ctx.bindings:
        matches.extend(_resolve_single_binding(ctx, binding))
    return matches


def _iam_role_exact_tokens(role: SecurityNode) -> set[str]:
    tokens = {role.node_id.strip().lower()}
    arn = str(role.attributes.get("arn") or "").strip().lower()
    if arn:
        tokens.add(arn)
    return tokens


def _iam_role_short_tokens(role: SecurityNode) -> set[str]:
    tokens: set[str] = set()
    for key in ("role_name", "name"):
        val = str(role.attributes.get(key) or "").strip().lower()
        if val:
            tokens.add(val)
    if role.name:
        tokens.add(role.name.strip().lower())
    return tokens


def _resolve_iam_role_token(
    raw_ref: str,
    source: SecurityNode,
    exact_by_token: dict[str, SecurityNode],
    short_by_token: dict[str, list[SecurityNode]],
) -> SecurityNode | None:
    """Resolve an IAM role reference preferring exact ID/ARN, then scoped/same-namespace short names."""
    ref = raw_ref.strip().lower()
    if not ref:
        return None
    exact = exact_by_token.get(ref)
    if exact is not None:
        if exact.node_id != source.node_id and _network_scopes_compatible(source, exact):
            return exact
        return None
    candidates = [
        role
        for role in short_by_token.get(ref, [])
        if role.node_id != source.node_id and _network_scopes_compatible(source, role)
    ]
    if not candidates:
        return None
    if len(candidates) == 1:
        return candidates[0]
    src_ns = str(source.attributes.get("namespace") or "").strip()
    if src_ns:
        same_ns = [
            role
            for role in candidates
            if str(role.attributes.get("namespace") or "").strip() == src_ns
        ]
        if len(same_ns) == 1:
            return same_ns[0]
        if same_ns:
            candidates = same_ns
    src_cluster = str(source.attributes.get("cluster") or "").strip()
    if src_cluster:
        same_cluster = [
            role
            for role in candidates
            if str(role.attributes.get("cluster") or "").strip() == src_cluster
        ]
        if len(same_cluster) == 1:
            return same_cluster[0]
        if same_cluster:
            candidates = same_cluster
    # Ambiguous short name across accounts/namespaces/clusters: fail closed so
    # callers keep the entity unaligned instead of guessing candidates[0].
    return None


def _rule_iam_identity_pivot_alignment(ctx: AlignmentContext) -> list[AlignmentMatch]:
    """Resolve K8s IRSA, CI OIDC role ARNs, and IAM ``sts:AssumeRole`` targets into identity edges."""
    matches: list[AlignmentMatch] = []
    iam_roles = sorted(ctx.nodes(NodeType.IAM_ROLE), key=lambda n: n.node_id)
    if not iam_roles:
        return matches

    exact_by_token: dict[str, SecurityNode] = {}
    short_by_token: dict[str, list[SecurityNode]] = {}
    for role in iam_roles:
        for tok in _iam_role_exact_tokens(role):
            exact_by_token.setdefault(tok, role)
        for tok in _iam_role_short_tokens(role):
            short_by_token.setdefault(tok, []).append(role)

    # 1. Container/Host OIDC / ServiceAccount -> IAM_ROLE (ASSUMES_ROLE)
    for rt in ctx.nodes(NodeType.CONTAINER, NodeType.HOST):
        sa_name = str(rt.attributes.get("service_account") or "").strip()
        rt_ns = str(rt.attributes.get("namespace") or "").strip()
        rt_cluster = str(rt.attributes.get("cluster") or "").strip()
        if sa_name:
            for role in iam_roles:
                if role.attributes.get("kind") != "ServiceAccount":
                    continue
                if not _network_scopes_compatible(rt, role):
                    continue
                if str(role.attributes.get("service_account") or "").strip() != sa_name:
                    continue
                if not _network_scopes_compatible(rt, role):
                    continue
                role_ns = str(role.attributes.get("namespace") or "").strip()
                role_cluster = str(role.attributes.get("cluster") or "").strip()
                if rt_ns and role_ns and rt_ns != role_ns:
                    continue
                if rt_cluster and role_cluster and rt_cluster != role_cluster:
                    continue
                matches.append(
                    AlignmentMatch(
                        source=rt,
                        target=role,
                        relation=RelationType.ASSUMES_ROLE,
                        reason=f"Workload {rt.node_id} bound to ServiceAccount {role.node_id}",
                    )
                )

        raw_reqs = rt.attributes.get("requires_all")
        rt_requires_all = (
            tuple(str(c).strip() for c in raw_reqs if str(c).strip())
            if isinstance(raw_reqs, (list, tuple))
            else ()
        )
        seen_targets: set[str] = set()
        role_refs: list[tuple[str, str]] = []
        for ref_key in ("oidc_role_arn", "assumes_role"):
            raw_ref = str(rt.attributes.get(ref_key) or "").strip()
            if raw_ref:
                role_refs.append((ref_key, raw_ref))
        raw_assumes_list = rt.attributes.get("assumes_roles")
        if isinstance(raw_assumes_list, (list, tuple, set)):
            for item in raw_assumes_list:
                cleaned = str(item).strip()
                if cleaned:
                    role_refs.append(("assumes_roles", cleaned))
        for ref_key, raw_ref in role_refs:
            target_role = _resolve_iam_role_token(
                raw_ref, rt, exact_by_token, short_by_token
            )
            if target_role is not None and target_role.node_id not in seen_targets:
                seen_targets.add(target_role.node_id)
                matches.append(
                    AlignmentMatch(
                        source=rt,
                        target=target_role,
                        relation=RelationType.ASSUMES_ROLE,
                        reason=f"Workload {rt.node_id} assumes IAM role {target_role.node_id} via {ref_key}",
                        requires_all=rt_requires_all,
                    )
                )

    # 2. IAM_ROLE / ServiceAccount (IRSA / sts:AssumeRole) -> IAM_ROLE (CAN_ASSUME_ROLE)
    for role in iam_roles:
        targets: list[str] = []
        for key in ("assumes_iam_role", "aws_role_arn", "gcp_service_account"):
            val = str(role.attributes.get(key) or "").strip()
            if val:
                targets.append(val)
        raw_list = role.attributes.get("can_assume_roles")
        if isinstance(raw_list, (list, tuple, set)):
            targets.extend(str(item).strip() for item in raw_list if str(item).strip())
        seen_role_targets: set[str] = set()
        for raw_target in targets:
            target_role = _resolve_iam_role_token(
                raw_target, role, exact_by_token, short_by_token
            )
            if target_role is not None and target_role.node_id not in seen_role_targets:
                seen_role_targets.add(target_role.node_id)
                matches.append(
                    AlignmentMatch(
                        source=role,
                        target=target_role,
                        relation=RelationType.CAN_ASSUME_ROLE,
                        reason=f"Identity {role.node_id} can assume role {target_role.node_id}",
                    )
                )
    return matches


def _match_pod_selector_expressions(labels: dict[str, Any], exprs: list[Any]) -> bool:
    for expr in exprs:
        if not isinstance(expr, dict):
            return False
        key = str(expr.get("key") or "").strip()
        op = str(expr.get("operator") or "").strip()
        raw_vals = expr.get("values") or []
        vals = {str(v) for v in raw_vals} if isinstance(raw_vals, (list, tuple, set)) else set()
        if not key:
            return False
        has_key = key in labels
        val_str = str(labels.get(key, "")) if has_key else ""
        if op == "In":
            if not has_key or val_str not in vals:
                return False
        elif op == "NotIn":
            if has_key and val_str in vals:
                return False
        elif op == "Exists":
            if not has_key:
                return False
        elif op == "DoesNotExist":
            if has_key:
                return False
        else:
            return False
    return True


def _match_container_to_network_policy(ctr: SecurityNode, res: SecurityNode) -> str | None:
    if res.attributes.get("kind") != "NetworkPolicy":
        return None
    if not _network_scopes_compatible(ctr, res):
        return None
    ctr_ns = str(ctr.attributes.get("namespace") or "").strip()
    np_ns = str(res.attributes.get("namespace") or "").strip()
    if not ctr_ns or not np_ns or ctr_ns != np_ns:
        return None
    ctr_cluster = str(ctr.attributes.get("cluster") or "").strip()
    np_cluster = str(res.attributes.get("cluster") or "").strip()
    if ctr_cluster and np_cluster and ctr_cluster != np_cluster:
        return None
    raw_selector = res.attributes.get("pod_selector")
    selector_dict = raw_selector if isinstance(raw_selector, dict) else {}
    raw_match_exprs = (
        res.attributes.get("pod_selector_match_expressions")
        or res.attributes.get("pod_selector_expressions")
    )
    expr_list = raw_match_exprs if isinstance(raw_match_exprs, list) else []
    if selector_dict or expr_list:
        labels = ctr.attributes.get("labels")
        if not isinstance(labels, dict):
            return None
        if selector_dict and not all(
            str(labels.get(k, "")) == str(v) for k, v in selector_dict.items()
        ):
            return None
        if expr_list and not _match_pod_selector_expressions(labels, expr_list):
            return None
    return f"NetworkPolicy {res.node_id} scopes container {ctr.node_id} in namespace '{np_ns}'"


DEFAULT_ALIGNMENT_RULES: tuple[AlignmentRule, ...] = (
    _make_pairwise_rule(
        rule_id="ingress_exposes_endpoint",
        description="Link ingress routes to exposed code endpoints by path prefix, rewrite target, or service.",
        source_types=(NodeType.INGRESS_ROUTE,),
        target_types=(NodeType.CODE_ENDPOINT,),
        relation=RelationType.EXPOSES,
        predicate=_match_ingress_to_endpoint,
    ),
    _make_pairwise_rule(
        rule_id="waf_protects_ingress",
        description="Link WAF policies to ingress routes via explicit policy reference or service/path scope.",
        source_types=(NodeType.WAF_POLICY,),
        target_types=(NodeType.INGRESS_ROUTE,),
        relation=RelationType.PROTECTED_BY,
        predicate=_match_waf_to_ingress,
    ),
    _make_pairwise_rule(
        rule_id="code_deployed_on_container",
        description="Link code sinks and endpoints to containers sharing the same service/app tag.",
        source_types=(NodeType.CODE_SINK, NodeType.CODE_ENDPOINT),
        target_types=(NodeType.CONTAINER,),
        relation=RelationType.DEPLOYED_ON,
        predicate=_match_code_to_container,
    ),
    _make_pairwise_rule(
        rule_id="container_deployed_on_host",
        description="Link containers to the hosts running them by hostname or IP identity.",
        source_types=(NodeType.CONTAINER,),
        target_types=(NodeType.HOST,),
        relation=RelationType.DEPLOYED_ON,
        predicate=_match_container_to_host,
    ),
    _make_pairwise_rule(
        rule_id="runtime_has_baseline",
        description="Link containers and hosts to baseline controls by image, service, or host identity.",
        source_types=(NodeType.CONTAINER, NodeType.HOST),
        target_types=(NodeType.BASELINE_CONTROL,),
        relation=RelationType.HAS_BASELINE,
        predicate=_match_runtime_to_baseline,
    ),
    _make_pairwise_rule(
        rule_id="runtime_monitored_by_edr",
        description="Link containers and hosts to EDR agents by host, service, or cluster identity.",
        source_types=(NodeType.CONTAINER, NodeType.HOST),
        target_types=(NodeType.EDR_AGENT,),
        relation=RelationType.MONITORED_BY,
        predicate=_match_runtime_to_edr,
    ),
    _make_pairwise_rule(
        rule_id="proxy_ingress_deployed_on_host",
        description="Link self-hosted proxy ingresses to their host machines.",
        source_types=(NodeType.INGRESS_ROUTE,),
        target_types=(NodeType.HOST,),
        relation=RelationType.DEPLOYED_ON,
        predicate=_match_proxy_to_host,
    ),
    AlignmentRule(
        rule_id="deployment_binding_stitching",
        description="Apply declarative DeploymentBinding overrides from workspace configuration.",
        source_types=(
            NodeType.CODE_ENDPOINT,
            NodeType.CODE_SINK,
            NodeType.CONTAINER,
            NodeType.HOST,
            NodeType.INGRESS_ROUTE,
        ),
        target_types=(
            NodeType.CODE_ENDPOINT,
            NodeType.CONTAINER,
            NodeType.HOST,
            NodeType.IAM_ROLE,
        ),
        relation=None,
        evaluate=_rule_deployment_bindings,
    ),
    AlignmentRule(
        rule_id="ingress_upstream_traffic",
        description="Resolve ingress upstream_targets (including loopback co-location) to downstream nodes.",
        source_types=(NodeType.INGRESS_ROUTE,),
        target_types=(NodeType.HOST, NodeType.CONTAINER, NodeType.INGRESS_ROUTE),
        relation=RelationType.ALLOWS_TRAFFIC,
        evaluate=_rule_ingress_upstream_traffic,
    ),
    AlignmentRule(
        rule_id="iam_identity_pivot_alignment",
        description="Resolve K8s ServiceAccount/IRSA, CI OIDC role ARNs, and IAM sts:AssumeRole identity pivots.",
        source_types=(NodeType.CONTAINER, NodeType.HOST, NodeType.IAM_ROLE),
        target_types=(NodeType.IAM_ROLE,),
        relation=None,
        evaluate=_rule_iam_identity_pivot_alignment,
    ),
    _make_pairwise_rule(
        rule_id="network_policy_scopes_container",
        description="Link containers to matching Kubernetes NetworkPolicies by namespace and podSelector.",
        source_types=(NodeType.CONTAINER,),
        target_types=(NodeType.CLOUD_RESOURCE,),
        relation=RelationType.PROTECTED_BY,
        predicate=_match_container_to_network_policy,
    ),
)


class DeterministicEntityAligner:
    """Resolve deterministic cross-layer bindings via a declarative rule registry."""

    def __init__(self, rules: Sequence[AlignmentRule] | None = None) -> None:
        self._rules: tuple[AlignmentRule, ...] = (
            DEFAULT_ALIGNMENT_RULES if rules is None else tuple(rules)
        )

    @property
    def rules(self) -> tuple[AlignmentRule, ...]:
        """Return the ordered tuple of alignment rules executed by :meth:`align`."""
        return self._rules

    def align(
        self,
        store: GraphStore,
        project_id: str = "default",
        bindings: Sequence[DeploymentBinding] = (),
    ) -> list[SecurityEdge]:
        """Discover and persist deterministic and binding-declared cross-layer edges inside ``project_id``."""
        nodes = store.list_nodes(project_id=project_id)
        by_type: dict[NodeType, list[SecurityNode]] = {}
        nodes_by_id: dict[str, SecurityNode] = {}
        for node in nodes:
            by_type.setdefault(node.node_type, []).append(node)
            nodes_by_id[node.node_id] = node

        ctx = AlignmentContext(
            store=store,
            project_id=project_id,
            by_type=by_type,
            nodes_by_id=nodes_by_id,
            bindings=bindings,
        )
        created_by_key: dict[tuple[str, str, RelationType | str], SecurityEdge] = {}
        # Persist each rule's edges immediately so downstream rules (e.g. loopback upstream resolution)
        # observe DEPLOYED_ON edges produced by earlier rules in the same align() pass.
        # Never overwrite an existing MANUAL_OVERRIDE edge with a lower-precedence deterministic edge.
        for rule in self._rules:
            for match in rule.evaluate(ctx):
                edge = match.to_edge(project_id)
                if edge.origin not in (EdgeOrigin.MANUAL_OVERRIDE, EdgeOrigin.AGENT_ANCHORED):
                    existing_higher = any(
                        ex.target_id == edge.target_id
                        and ex.relation == edge.relation
                        and ex.origin in (EdgeOrigin.MANUAL_OVERRIDE, EdgeOrigin.AGENT_ANCHORED)
                        for ex in store.outgoing(edge.source_id, project_id=project_id)
                    )
                    if existing_higher:
                        continue
                store.upsert_edge(edge)
                created_by_key[(edge.source_id, edge.target_id, edge.relation)] = edge
        return list(created_by_key.values())


__all__ = [
    "AlignmentContext",
    "AlignmentMatch",
    "AlignmentRule",
    "DEFAULT_ALIGNMENT_RULES",
    "DeterministicEntityAligner",
    "find_unaligned_nodes",
]
