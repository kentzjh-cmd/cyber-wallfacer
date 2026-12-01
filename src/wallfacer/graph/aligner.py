"""Deterministic cross-layer entity resolution and unaligned-node detection."""

from __future__ import annotations

from wallfacer.graph import GraphStore
from wallfacer.models import (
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


def _match_host(a: SecurityNode, b: SecurityNode) -> bool:
    host_a = str(a.attributes.get("host") or (a.name if a.node_type == NodeType.HOST else "")).strip()
    host_b = str(b.attributes.get("host") or (b.name if b.node_type == NodeType.HOST else "")).strip()
    return bool(host_a and host_b and host_a == host_b)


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
    """Resolve deterministic cross-layer bindings (paths, services, images, hosts, WAF scopes)."""

    def align(self, store: GraphStore, project_id: str = "default") -> list[SecurityEdge]:
        """Discover and persist deterministic cross-layer edges inside ``project_id``."""
        nodes = store.list_nodes(project_id=project_id)
        by_type: dict[NodeType, list[SecurityNode]] = {}
        for node in nodes:
            by_type.setdefault(node.node_type, []).append(node)

        created: list[SecurityEdge] = []

        def _add(source: SecurityNode, target: SecurityNode, rel: RelationType, reason: str) -> None:
            edge = SecurityEdge(
                source_id=source.node_id,
                target_id=target.node_id,
                relation=rel,
                evidence=(
                    Evidence(
                        source="deterministic-aligner",
                        location=f"{source.node_id}->{target.node_id}",
                        summary=reason,
                    ),
                ),
                origin=EdgeOrigin.DETERMINISTIC,
                confidence=1.0,
                project_id=project_id,
            )
            store.upsert_edge(edge)
            created.append(edge)

        # 1. INGRESS_ROUTE -[EXPOSES]-> CODE_ENDPOINT
        for ing in by_type.get(NodeType.INGRESS_ROUTE, []):
            ing_prefix = str(ing.attributes.get("path_prefix") or ing.attributes.get("path") or "")
            ing_svc = str(ing.attributes.get("service") or "")
            for ep in by_type.get(NodeType.CODE_ENDPOINT, []):
                ep_path = str(ep.attributes.get("path") or ep.name or "")
                ep_svc = str(ep.attributes.get("service") or "")
                if ing_svc and ep_svc and ing_svc != ep_svc:
                    continue
                if ing_prefix and ep_path.startswith(ing_prefix):
                    _add(
                        ing,
                        ep,
                        RelationType.EXPOSES,
                        f"Ingress path_prefix={ing_prefix!r} matches endpoint path={ep_path!r}",
                    )
                elif _match_service(ing, ep) and not ing_prefix:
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
                ag_cluster = str(agent.attributes.get("cluster") or "")
                if _match_host(runtime, agent):
                    _add(runtime, agent, RelationType.MONITORED_BY, "Matched host for EDR agent")
                elif _match_service(runtime, agent):
                    _add(runtime, agent, RelationType.MONITORED_BY, "Matched service tag for EDR agent")
                elif rt_cluster and ag_cluster and rt_cluster == ag_cluster:
                    _add(runtime, agent, RelationType.MONITORED_BY, f"Matched cluster={rt_cluster!r}")

        return created


__all__ = ["DeterministicEntityAligner", "find_unaligned_nodes"]
