"""Deterministic cross-layer entity resolution and unaligned-node detection."""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Sequence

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
        if value:
            tokens.add(value)
    if node.node_type == NodeType.HOST:
        name = str(node.name or "").strip().lower()
        if name:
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
    if ep_path.startswith(prefix):
        return True
    trimmed = prefix.rstrip("/")
    return bool(trimmed and ep_path == trimmed)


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


def _path_matches_repo(node_file: str, repo_path: str) -> bool:
    nf = node_file.strip().lstrip("./").replace("\\", "/")
    rp = repo_path.strip().strip("/").lstrip("./").replace("\\", "/")
    if not nf or not rp:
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


class DeterministicEntityAligner:
    """Resolve deterministic cross-layer bindings (paths, services, images, hosts, proxies, WAF scopes)."""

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

        created: list[SecurityEdge] = []

        def _add(
            source: SecurityNode,
            target: SecurityNode,
            rel: RelationType,
            reason: str,
            *,
            origin: EdgeOrigin = EdgeOrigin.DETERMINISTIC,
            evidence_source: str = "deterministic-aligner",
            location: str | None = None,
        ) -> None:
            edge = SecurityEdge(
                source_id=source.node_id,
                target_id=target.node_id,
                relation=rel,
                evidence=(
                    Evidence(
                        source=evidence_source,
                        location=location or f"{source.node_id}->{target.node_id}",
                        summary=reason,
                    ),
                ),
                origin=origin,
                confidence=1.0,
                project_id=project_id,
            )
            store.upsert_edge(edge)
            created.append(edge)

        # 1. INGRESS_ROUTE -[EXPOSES]-> CODE_ENDPOINT
        for ing in by_type.get(NodeType.INGRESS_ROUTE, []):
            ing_prefix = str(ing.attributes.get("path_prefix") or ing.attributes.get("path") or "")
            raw_rewrite = str(ing.attributes.get("rewrite_target") or "")
            rewrite_prefix = _normalize_rewrite_prefix(raw_rewrite)
            ing_svc = str(ing.attributes.get("service") or "")
            for ep in by_type.get(NodeType.CODE_ENDPOINT, []):
                if not _network_scopes_compatible(ing, ep):
                    continue
                ep_path = str(ep.attributes.get("path") or ep.name or "")
                ep_svc = str(ep.attributes.get("service") or "")
                if ing_svc and ep_svc and ing_svc != ep_svc:
                    continue
                if ing_prefix and _path_prefix_matches(ep_path, ing_prefix):
                    _add(
                        ing,
                        ep,
                        RelationType.EXPOSES,
                        f"Ingress path_prefix={ing_prefix!r} matches endpoint path={ep_path!r}",
                    )
                elif (
                    rewrite_prefix
                    and (
                        rewrite_prefix != "/"
                        or raw_rewrite.strip() == "/"
                        or _match_service(ing, ep)
                    )
                    and _path_prefix_matches(ep_path, rewrite_prefix)
                ):
                    _add(
                        ing,
                        ep,
                        RelationType.EXPOSES,
                        (
                            f"Ingress rewrite_target={raw_rewrite!r} (prefix={rewrite_prefix!r}) "
                            f"matches endpoint path={ep_path!r}"
                        ),
                    )
                elif _match_service(ing, ep) and not ing_prefix and not rewrite_prefix:
                    _add(
                        ing,
                        ep,
                        RelationType.EXPOSES,
                        f"Ingress service={ing_svc!r} matches endpoint",
                    )

        # 2. WAF_POLICY -[PROTECTED_BY]-> INGRESS_ROUTE (keeps entry flow NETWORK -> WAF -> INGRESS)
        for waf in by_type.get(NodeType.WAF_POLICY, []):
            waf_policy_id = str(waf.attributes.get("policy_id") or waf.node_id)
            waf_scope_path = str(waf.attributes.get("scope_path") or "")
            for ing in by_type.get(NodeType.INGRESS_ROUTE, []):
                if ing.attributes.get("waf_enabled") is False:
                    continue
                if not _network_scopes_compatible(waf, ing):
                    continue
                ing_waf = str(ing.attributes.get("waf_policy_id") or "")
                ing_prefix = str(ing.attributes.get("path_prefix") or "")
                if ing_waf and ing_waf in (waf.node_id, waf_policy_id):
                    _add(
                        waf,
                        ing,
                        RelationType.PROTECTED_BY,
                        f"Ingress references waf_policy_id={ing_waf!r}",
                    )
                elif _match_service(waf, ing) and (
                    not waf_scope_path or ing_prefix.startswith(waf_scope_path)
                ):
                    _add(
                        waf,
                        ing,
                        RelationType.PROTECTED_BY,
                        f"WAF policy scope matches ingress service/path ({waf_scope_path!r})",
                    )

        # 3. CODE_SINK / CODE_ENDPOINT -[DEPLOYED_ON]-> CONTAINER
        for code_node in by_type.get(NodeType.CODE_SINK, []) + by_type.get(NodeType.CODE_ENDPOINT, []):
            for ctr in by_type.get(NodeType.CONTAINER, []):
                if not _network_scopes_compatible(code_node, ctr):
                    continue
                if _match_service(code_node, ctr):
                    _add(
                        code_node,
                        ctr,
                        RelationType.DEPLOYED_ON,
                        f"Code artifact service={code_node.attributes.get('service')!r} deployed on container",
                    )

        # 4. CONTAINER -[DEPLOYED_ON]-> HOST
        for ctr in by_type.get(NodeType.CONTAINER, []):
            for host in by_type.get(NodeType.HOST, []):
                if not _network_scopes_compatible(ctr, host):
                    continue
                if _match_host(ctr, host):
                    _add(
                        ctr,
                        host,
                        RelationType.DEPLOYED_ON,
                        f"Container runs on host={host.name!r}",
                    )

        # 5. CONTAINER / HOST -[HAS_BASELINE]-> BASELINE_CONTROL
        for runtime in by_type.get(NodeType.CONTAINER, []) + by_type.get(NodeType.HOST, []):
            rt_image = str(runtime.attributes.get("image") or "")
            for base in by_type.get(NodeType.BASELINE_CONTROL, []):
                if not _network_scopes_compatible(runtime, base):
                    continue
                base_image = str(base.attributes.get("image") or "")
                if rt_image and base_image and rt_image == base_image:
                    _add(runtime, base, RelationType.HAS_BASELINE, f"Matched container image={rt_image!r}")
                elif _match_service(runtime, base):
                    _add(runtime, base, RelationType.HAS_BASELINE, "Matched service tag on baseline control")
                elif _match_host(runtime, base):
                    _add(runtime, base, RelationType.HAS_BASELINE, "Matched host name on baseline control")

        # 6. CONTAINER / HOST -[MONITORED_BY]-> EDR_AGENT
        for runtime in by_type.get(NodeType.CONTAINER, []) + by_type.get(NodeType.HOST, []):
            rt_cluster = str(runtime.attributes.get("cluster") or "")
            for agent in by_type.get(NodeType.EDR_AGENT, []):
                if not _network_scopes_compatible(runtime, agent):
                    continue
                ag_cluster = str(agent.attributes.get("cluster") or "")
                if _match_host(runtime, agent):
                    _add(runtime, agent, RelationType.MONITORED_BY, "Matched host for EDR agent")
                elif _match_service(runtime, agent):
                    _add(runtime, agent, RelationType.MONITORED_BY, "Matched service tag for EDR agent")
                elif rt_cluster and ag_cluster and rt_cluster == ag_cluster:
                    _add(runtime, agent, RelationType.MONITORED_BY, f"Matched cluster={rt_cluster!r}")

        # 7. INGRESS_ROUTE(self_hosted_proxy) -[DEPLOYED_ON]-> HOST
        for ing in by_type.get(NodeType.INGRESS_ROUTE, []):
            ing_kind = str(ing.attributes.get("deployment_kind") or "").strip().lower()
            ing_host_id = str(ing.attributes.get("host_id") or "").strip()
            ing_host = str(ing.attributes.get("host") or "").strip()
            if ing_kind != "self_hosted_proxy" and not ing_host_id and not ing_host:
                continue
            for host in by_type.get(NodeType.HOST, []):
                if not _network_scopes_compatible(ing, host):
                    continue
                if (ing_host_id and ing_host_id == host.node_id) or _match_host(ing, host):
                    _add(
                        ing,
                        host,
                        RelationType.DEPLOYED_ON,
                        f"Self-hosted proxy deployed on host={host.node_id!r}",
                    )

        # 8. INGRESS_ROUTE(upstream_targets) -[ALLOWS_TRAFFIC]-> HOST | CONTAINER | INGRESS_ROUTE
        upstream_candidates = (
            by_type.get(NodeType.HOST, [])
            + by_type.get(NodeType.CONTAINER, [])
            + by_type.get(NodeType.INGRESS_ROUTE, [])
        )
        for ing in by_type.get(NodeType.INGRESS_ROUTE, []):
            raw_targets = ing.attributes.get("upstream_targets") or []
            if not isinstance(raw_targets, (list, tuple)):
                continue
            for raw_target in raw_targets:
                target_host, target_port = _parse_target_host_port(str(raw_target))
                if not target_host:
                    continue
                if _is_loopback_target(target_host):
                    deployed_host_ids = {
                        e.target_id
                        for e in store.outgoing(ing.node_id, project_id=project_id)
                        if e.relation == RelationType.DEPLOYED_ON
                    }
                    ing_host_id = str(ing.attributes.get("host_id") or "").strip()
                    local_hosts = [
                        h
                        for h in by_type.get(NodeType.HOST, [])
                        if _network_scopes_compatible(ing, h)
                        and (
                            h.node_id in deployed_host_ids
                            or (ing_host_id and ing_host_id == h.node_id)
                            or _match_host(ing, h)
                        )
                    ]
                    local_host_ids = {h.node_id for h in local_hosts}
                    local_ctrs = [
                        ctr
                        for ctr in by_type.get(NodeType.CONTAINER, [])
                        if _network_scopes_compatible(ing, ctr)
                        and (
                            any(
                                e.relation == RelationType.DEPLOYED_ON
                                and e.target_id in local_host_ids
                                for e in store.outgoing(ctr.node_id, project_id=project_id)
                            )
                            or str(ctr.attributes.get("host_id") or "").strip() in local_host_ids
                            or any(_match_host(ctr, h) for h in local_hosts)
                            or _match_host(ctr, ing)
                        )
                    ]
                    matched_local_ctrs = [
                        ctr
                        for ctr in local_ctrs
                        if target_port is None
                        or not _node_ports(ctr)
                        or target_port in _node_ports(ctr)
                    ]
                    for ctr in matched_local_ctrs:
                        _add(
                            ing,
                            ctr,
                            RelationType.ALLOWS_TRAFFIC,
                            f"Loopback upstream {raw_target!r} resolves to co-located container {ctr.node_id}",
                        )
                    for h in local_hosts:
                        h_ports = _node_ports(h)
                        if (target_port is None or not h_ports or target_port in h_ports) and (
                            not matched_local_ctrs
                            or (target_port is not None and target_port in h_ports)
                        ):
                            _add(
                                ing,
                                h,
                                RelationType.ALLOWS_TRAFFIC,
                                f"Loopback upstream {raw_target!r} resolves to co-located host {h.node_id}",
                            )
                    continue
                is_ip = _is_ip_literal(target_host)
                for cand in upstream_candidates:
                    if cand.node_id == ing.node_id:
                        continue
                    if not _network_scopes_compatible(ing, cand):
                        continue
                    if is_ip:
                        matched = target_host in _node_ips(cand)
                    else:
                        cand_svc = str(cand.attributes.get("service") or cand.attributes.get("app") or "").strip().lower()
                        cand_host = str(cand.attributes.get("host") or "").strip().lower()
                        matched = target_host in {
                            cand_svc,
                            cand_host,
                            cand.name.strip().lower(),
                            cand.node_id.strip().lower(),
                        } - {""}
                    if not matched:
                        continue
                    cand_ports = _node_ports(cand)
                    if target_port is not None and cand_ports and target_port not in cand_ports:
                        continue
                    _add(
                        ing,
                        cand,
                        RelationType.ALLOWS_TRAFFIC,
                        f"Upstream target {raw_target!r} resolves to {cand.node_id}",
                    )

        # 9. Declarative DeploymentBinding stitching from wallfacer.yaml
        code_endpoints = by_type.get(NodeType.CODE_ENDPOINT, [])
        code_sinks = by_type.get(NodeType.CODE_SINK, [])
        all_code_nodes = code_endpoints + code_sinks
        all_containers = by_type.get(NodeType.CONTAINER, [])
        all_hosts = by_type.get(NodeType.HOST, [])
        all_ingresses = by_type.get(NodeType.INGRESS_ROUTE, [])

        for binding in bindings:
            bind_loc = f"wallfacer.yaml:deployment_bindings[{binding.binding_id}]"
            b_scope = binding.network_scope.strip().lower()

            matched_code = [
                cn
                for cn in all_code_nodes
                if (binding.service or binding.repo_path)
                and (
                    not binding.service
                    or str(cn.attributes.get("service") or cn.attributes.get("app") or "").strip()
                    == binding.service
                )
                and (
                    not binding.repo_path
                    or _path_matches_repo(str(cn.attributes.get("file") or ""), binding.repo_path)
                )
            ]
            matched_ctrs = [
                ctr
                for ctr in all_containers
                if (
                    ctr.node_id in binding.container_ids
                    or (binding.image and str(ctr.attributes.get("image") or "") == binding.image)
                    or (
                        (binding.cluster or binding.namespace)
                        and (not binding.cluster or str(ctr.attributes.get("cluster") or "") == binding.cluster)
                        and (not binding.namespace or str(ctr.attributes.get("namespace") or "") == binding.namespace)
                        and (
                            not binding.service
                            or str(ctr.attributes.get("service") or ctr.attributes.get("app") or "").strip()
                            == binding.service
                        )
                    )
                )
            ]
            matched_hosts = [
                host
                for host in all_hosts
                if (
                    not b_scope
                    or not str(host.attributes.get("network_scope") or "").strip()
                    or str(host.attributes.get("network_scope") or "").strip().lower() == b_scope
                )
                and (
                    host.node_id in binding.host_ids
                    or host.name in binding.host_ids
                    or bool(_node_ips(host) & {hid.strip().lower() for hid in binding.host_ids})
                )
            ]
            matched_ingresses = [
                ing for ing in all_ingresses if ing.node_id in binding.ingress_ids
            ]

            for cn in matched_code:
                for ctr in matched_ctrs:
                    _add(
                        cn,
                        ctr,
                        RelationType.DEPLOYED_ON,
                        f"DeploymentBinding '{binding.binding_id}' links code to container {ctr.node_id}",
                        origin=EdgeOrigin.MANUAL_OVERRIDE,
                        evidence_source="workspace-binding",
                        location=bind_loc,
                    )
                if not matched_ctrs:
                    for host in matched_hosts:
                        _add(
                            cn,
                            host,
                            RelationType.DEPLOYED_ON,
                            f"DeploymentBinding '{binding.binding_id}' links code to host {host.node_id}",
                            origin=EdgeOrigin.MANUAL_OVERRIDE,
                            evidence_source="workspace-binding",
                            location=bind_loc,
                        )

            for ctr in matched_ctrs:
                for host in matched_hosts:
                    _add(
                        ctr,
                        host,
                        RelationType.DEPLOYED_ON,
                        f"DeploymentBinding '{binding.binding_id}' runs container on host {host.node_id}",
                        origin=EdgeOrigin.MANUAL_OVERRIDE,
                        evidence_source="workspace-binding",
                        location=bind_loc,
                    )

            matched_eps = [cn for cn in matched_code if cn.node_type == NodeType.CODE_ENDPOINT]
            for ing in matched_ingresses:
                for ep in matched_eps:
                    _add(
                        ing,
                        ep,
                        RelationType.EXPOSES,
                        f"DeploymentBinding '{binding.binding_id}' exposes endpoint {ep.node_id}",
                        origin=EdgeOrigin.MANUAL_OVERRIDE,
                        evidence_source="workspace-binding",
                        location=bind_loc,
                    )

            if binding.proxy_host:
                proxy_key = binding.proxy_host.strip().lower()
                for host in all_hosts:
                    host_scope = str(host.attributes.get("network_scope") or "").strip().lower()
                    if b_scope and host_scope and host_scope != b_scope:
                        continue
                    if proxy_key in (
                        {host.node_id.lower(), host.name.lower()} | _node_ips(host)
                    ):
                        for ing in matched_ingresses:
                            _add(
                                ing,
                                host,
                                RelationType.DEPLOYED_ON,
                                f"DeploymentBinding '{binding.binding_id}' runs proxy on host {host.node_id}",
                                origin=EdgeOrigin.MANUAL_OVERRIDE,
                                evidence_source="workspace-binding",
                                location=bind_loc,
                            )
                            for tgt_host in matched_hosts:
                                if tgt_host.node_id != host.node_id:
                                    _add(
                                        ing,
                                        tgt_host,
                                        RelationType.ALLOWS_TRAFFIC,
                                        f"DeploymentBinding '{binding.binding_id}' proxies traffic to host {tgt_host.node_id}",
                                        origin=EdgeOrigin.MANUAL_OVERRIDE,
                                        evidence_source="workspace-binding",
                                        location=bind_loc,
                                    )

            if binding.iam_role_id:
                iam_node = nodes_by_id.get(binding.iam_role_id)
                if iam_node is not None and iam_node.node_type == NodeType.IAM_ROLE:
                    for runtime in matched_ctrs + matched_hosts:
                        _add(
                            runtime,
                            iam_node,
                            RelationType.ASSUMES_ROLE,
                            f"DeploymentBinding '{binding.binding_id}' binds IAM role {iam_node.node_id}",
                            origin=EdgeOrigin.MANUAL_OVERRIDE,
                            evidence_source="workspace-binding",
                            location=bind_loc,
                        )

        return created


__all__ = ["DeterministicEntityAligner", "find_unaligned_nodes"]
