"""Read-only Cloud, IAM, Terraform, and Kubernetes IaC collector."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from wallfacer._yaml_fallback import load_all_yaml_or_json
from wallfacer.collectors import CollectorHealth
from wallfacer.models import (
    ControlLayer,
    DataSourceConfig,
    EdgeOrigin,
    Evidence,
    NodeType,
    RelationType,
    SecurityEdge,
    SecurityNode,
)


def _load_structured_docs(file_path: Path) -> list[dict[str, Any]]:
    text = file_path.read_text(encoding="utf-8")
    if file_path.suffix == ".json":
        loaded = json.loads(text)
        return loaded if isinstance(loaded, list) else [loaded]
    try:
        import yaml

        return [doc for doc in yaml.safe_load_all(text) if isinstance(doc, dict)]
    except ImportError:
        return [doc for doc in load_all_yaml_or_json(text) if isinstance(doc, dict)]


class CloudCollector:
    """Read-only collector normalizing Cloud snapshots, Terraform JSON, and Kubernetes YAML."""

    layer: ControlLayer = ControlLayer.CLOUD

    def health_check(self, config: DataSourceConfig) -> CollectorHealth:
        """Verify cloud/IaC snapshot path exists."""
        loc = Path(config.location) if config.location else None
        if loc is not None and loc.exists():
            return CollectorHealth(
                source_id=config.source_id,
                ok=True,
                message=f"Cloud/IaC snapshot readable at {loc}",
                mode=config.mode,
            )
        return CollectorHealth(
            source_id=config.source_id,
            ok=False,
            message=f"Cloud/IaC snapshot not found: {config.location!r}",
            mode=config.mode,
        )

    def collect(
        self,
        config: DataSourceConfig,
        project_id: str = "default",
    ) -> tuple[list[SecurityNode], list[SecurityEdge]]:
        """Normalize cloud network entries, ingress routes, containers, IAM roles, and crown jewels."""
        loc = Path(config.location)
        files = (
            [loc]
            if loc.is_file()
            else sorted(
                list(loc.rglob("*.json")) + list(loc.rglob("*.yaml")) + list(loc.rglob("*.yml"))
            )
        )
        nodes: list[SecurityNode] = []
        edges: list[SecurityEdge] = []
        crown_jewel_ids = set(config.options.get("crown_jewel_ids", []))

        for file_path in files:
            for doc in _load_structured_docs(file_path):
                if "planned_values" in doc or "values" in doc:
                    n, e = self._parse_terraform(doc, file_path.name, crown_jewel_ids, project_id, config)
                elif "apiVersion" in doc and "kind" in doc:
                    n, e = self._parse_k8s(doc, file_path.name, project_id, config)
                else:
                    n, e = self._parse_normalized_cloud(
                        doc, file_path.name, crown_jewel_ids, project_id, config
                    )
                nodes.extend(n)
                edges.extend(e)
        return nodes, edges

    @staticmethod
    def _apply_common_scope_attrs(
        attrs: dict[str, Any],
        config: DataSourceConfig,
    ) -> dict[str, Any]:
        scope = str(config.options.get("network_scope") or "").strip()
        if scope and not attrs.get("network_scope"):
            attrs["network_scope"] = scope
        if config.provider and not attrs.get("provider"):
            attrs["provider"] = config.provider
        return attrs

    def _parse_normalized_cloud(
        self,
        doc: dict[str, Any],
        filename: str,
        crown_jewel_ids: set[str],
        project_id: str,
        config: DataSourceConfig | None = None,
    ) -> tuple[list[SecurityNode], list[SecurityEdge]]:
        nodes: list[SecurityNode] = []
        edges: list[SecurityEdge] = []

        group_map: tuple[tuple[str, NodeType, ControlLayer], ...] = (
            ("network_entries", NodeType.NETWORK_ENTRY, ControlLayer.CLOUD),
            ("ingress_routes", NodeType.INGRESS_ROUTE, ControlLayer.CLOUD),
            ("containers", NodeType.CONTAINER, ControlLayer.HOST),
            ("hosts", NodeType.HOST, ControlLayer.HOST),
            ("cloud_resources", NodeType.CLOUD_RESOURCE, ControlLayer.CLOUD),
            ("iam_roles", NodeType.IAM_ROLE, ControlLayer.IDENTITY),
            ("crown_jewels", NodeType.CROWN_JEWEL, ControlLayer.CLOUD),
        )

        for key, default_type, default_layer in group_map:
            for item in doc.get(key, []):
                node_id = str(item["node_id"])
                effective_type = (
                    NodeType.CROWN_JEWEL if node_id in crown_jewel_ids else default_type
                )
                attrs = {k: v for k, v in item.items() if k not in ("node_id", "name")}
                if effective_type == NodeType.INGRESS_ROUTE and not attrs.get("deployment_kind"):
                    attrs["deployment_kind"] = (
                        "self_hosted_proxy"
                        if attrs.get("host") or attrs.get("proxy_engine")
                        else "managed_lb"
                    )
                if config is not None:
                    self._apply_common_scope_attrs(attrs, config)
                nodes.append(
                    SecurityNode(
                        node_id=node_id,
                        node_type=effective_type,
                        layer=default_layer,
                        name=str(item.get("name") or node_id),
                        attributes=attrs,
                        project_id=project_id,
                    )
                )

        for idx, rel in enumerate(doc.get("edges", []), start=1):
            rel_name = str(rel["relation"])
            try:
                relation: RelationType | str = RelationType(rel_name)
            except ValueError:
                relation = rel_name
            edges.append(
                SecurityEdge(
                    source_id=str(rel["source_id"]),
                    target_id=str(rel["target_id"]),
                    relation=relation,
                    evidence=(
                        Evidence(
                            source="cloud-snapshot",
                            location=f"{filename}#edges[{idx - 1}]",
                            summary=str(rel.get("summary") or f"{rel['source_id']} -[{rel_name}]-> {rel['target_id']}"),
                        ),
                    ),
                    origin=EdgeOrigin.DETERMINISTIC,
                    confidence=1.0,
                    project_id=project_id,
                )
            )
        return nodes, edges

    @staticmethod
    def _collect_tf_resources(module: Any) -> list[dict[str, Any]]:
        if not isinstance(module, dict):
            return []
        collected: list[dict[str, Any]] = [
            r for r in (module.get("resources") or []) if isinstance(r, dict)
        ]
        for child in module.get("child_modules") or []:
            collected.extend(CloudCollector._collect_tf_resources(child))
        return collected

    def _parse_terraform(
        self,
        doc: dict[str, Any],
        filename: str,
        crown_jewel_ids: set[str],
        project_id: str,
        config: DataSourceConfig | None = None,
    ) -> tuple[list[SecurityNode], list[SecurityEdge]]:
        root_mod = (
            (doc.get("planned_values") or {}).get("root_module")
            or (doc.get("values") or {}).get("root_module")
            or {}
        )
        resources = self._collect_tf_resources(root_mod)
        nodes: list[SecurityNode] = []
        edges: list[SecurityEdge] = []
        default_scope = str(config.options.get("network_scope") or "").strip() if config else ""

        for res in resources:
            rtype = str(res.get("type", ""))
            addr = str(res.get("address") or f"{rtype}.{res.get('name', 'res')}")
            vals = dict(res.get("values") or {})
            res_scope = str(vals.get("vpc_id") or vals.get("network_scope") or default_scope).strip()

            if rtype == "aws_security_group":
                ingress_rules = vals.get("ingress") or []
                egress_rules = vals.get("egress") or []
                public = any(
                    "0.0.0.0/0" in (rule.get("cidr_blocks") or [])
                    or "::/0" in (rule.get("ipv6_cidr_blocks") or [])
                    for rule in ingress_rules
                    if isinstance(rule, dict)
                )
                egress_open = any(
                    "0.0.0.0/0" in (rule.get("cidr_blocks") or [])
                    or "::/0" in (rule.get("ipv6_cidr_blocks") or [])
                    for rule in egress_rules
                    if isinstance(rule, dict)
                )
                sg_attrs: dict[str, Any] = {
                    "public_exposed": public,
                    "egress_open": egress_open,
                    "cidr": "0.0.0.0/0" if public else "vpc",
                    "network_scope": res_scope,
                }
                if config is not None:
                    self._apply_common_scope_attrs(sg_attrs, config)
                nodes.append(
                    SecurityNode(
                        node_id=addr,
                        node_type=NodeType.NETWORK_ENTRY,
                        layer=ControlLayer.CLOUD,
                        name=str(vals.get("name") or addr),
                        attributes=sg_attrs,
                        project_id=project_id,
                    )
                )
            elif rtype in ("aws_lb", "aws_alb", "alicloud_slb_load_balancer"):
                lb_attrs: dict[str, Any] = {
                    **vals,
                    "deployment_kind": "managed_lb",
                    "path_prefix": str(vals.get("path_prefix") or "/"),
                    "service": str(vals.get("service") or vals.get("name") or ""),
                    "network_scope": res_scope,
                }
                if config is not None:
                    self._apply_common_scope_attrs(lb_attrs, config)
                nodes.append(
                    SecurityNode(
                        node_id=addr,
                        node_type=NodeType.INGRESS_ROUTE,
                        layer=ControlLayer.CLOUD,
                        name=str(vals.get("name") or addr),
                        attributes=lb_attrs,
                        project_id=project_id,
                    )
                )
            elif rtype == "aws_iam_role":
                role_attrs = dict(vals)
                if config is not None:
                    self._apply_common_scope_attrs(role_attrs, config)
                nodes.append(
                    SecurityNode(
                        node_id=addr,
                        node_type=NodeType.IAM_ROLE,
                        layer=ControlLayer.IDENTITY,
                        name=str(vals.get("name") or addr),
                        attributes=role_attrs,
                        project_id=project_id,
                    )
                )
            elif rtype in ("aws_rds_cluster", "aws_db_instance", "aws_s3_bucket"):
                ntype = (
                    NodeType.CROWN_JEWEL
                    if (addr in crown_jewel_ids or vals.get("crown_jewel"))
                    else NodeType.CLOUD_RESOURCE
                )
                res_attrs = {**vals, "network_scope": res_scope}
                if config is not None:
                    self._apply_common_scope_attrs(res_attrs, config)
                nodes.append(
                    SecurityNode(
                        node_id=addr,
                        node_type=ntype,
                        layer=ControlLayer.CLOUD,
                        name=str(vals.get("identifier") or vals.get("bucket") or addr),
                        attributes=res_attrs,
                        project_id=project_id,
                    )
                )
            elif rtype in ("aws_ecs_service", "aws_instance"):
                priv_ips = [str(x) for x in (vals.get("private_ips") or []) if x]
                if vals.get("private_ip") and str(vals["private_ip"]) not in priv_ips:
                    priv_ips.append(str(vals["private_ip"]))
                rt_attrs: dict[str, Any] = {
                    **vals,
                    "service": vals.get("name") or "",
                    "network_scope": res_scope,
                    "private_ips": priv_ips,
                }
                if config is not None:
                    self._apply_common_scope_attrs(rt_attrs, config)
                nodes.append(
                    SecurityNode(
                        node_id=addr,
                        node_type=NodeType.CONTAINER if rtype == "aws_ecs_service" else NodeType.HOST,
                        layer=ControlLayer.HOST,
                        name=str(vals.get("name") or addr),
                        attributes=rt_attrs,
                        project_id=project_id,
                    )
                )
                role_ref = vals.get("iam_role")
                if role_ref:
                    edges.append(
                        SecurityEdge(
                            source_id=addr,
                            target_id=str(role_ref),
                            relation=RelationType.ASSUMES_ROLE,
                            evidence=(Evidence("terraform", filename, f"{addr} assumes {role_ref}"),),
                            origin=EdgeOrigin.DETERMINISTIC,
                            confidence=1.0,
                            project_id=project_id,
                        )
                    )
        return nodes, edges

    def _parse_k8s(
        self,
        doc: dict[str, Any],
        filename: str,
        project_id: str,
        config: DataSourceConfig | None = None,
    ) -> tuple[list[SecurityNode], list[SecurityEdge]]:
        kind = str(doc.get("kind", ""))
        meta = dict(doc.get("metadata") or {})
        name = str(meta.get("name", "k8s-obj"))
        namespace = str(meta.get("namespace") or "default")
        cluster = str(config.options.get("cluster") or "") if config else ""
        annotations = dict(meta.get("annotations") or {})
        nodes: list[SecurityNode] = []
        edges: list[SecurityEdge] = []

        if kind == "Ingress":
            waf_policy_id = str(annotations.get("wallfacer.io/waf-policy") or "")
            for idx, rule in enumerate((doc.get("spec") or {}).get("rules") or [], start=1):
                if not isinstance(rule, dict):
                    continue
                for p_idx, p in enumerate((rule.get("http") or {}).get("paths") or [], start=1):
                    if not isinstance(p, dict):
                        continue
                    path_prefix = str(p.get("path") or "/")
                    svc = str(((p.get("backend") or {}).get("service") or {}).get("name") or "")
                    ing_id = f"ing:{name}:{idx}:{p_idx}"
                    ing_attrs: dict[str, Any] = {
                        "deployment_kind": "k8s_ingress",
                        "path_prefix": path_prefix,
                        "service": svc,
                        "namespace": namespace,
                        "cluster": cluster,
                        "waf_policy_id": waf_policy_id,
                        "waf_enabled": True if waf_policy_id else None,
                    }
                    if config is not None:
                        self._apply_common_scope_attrs(ing_attrs, config)
                    nodes.append(
                        SecurityNode(
                            node_id=ing_id,
                            node_type=NodeType.INGRESS_ROUTE,
                            layer=ControlLayer.CLOUD,
                            name=f"{name} {path_prefix}",
                            attributes=ing_attrs,
                            project_id=project_id,
                        )
                    )
        elif kind == "Deployment":
            pod_spec = doc.get("spec", {}).get("template", {}).get("spec", {})
            for ctr in pod_spec.get("containers", []):
                ctr_id = f"ctr:{name}:{ctr.get('name', 'app')}"
                sec_ctx = dict(ctr.get("securityContext", {}))
                ctr_attrs: dict[str, Any] = {
                    "service": name,
                    "image": str(ctr.get("image", "")),
                    "namespace": namespace,
                    "cluster": cluster,
                    "privileged": bool(sec_ctx.get("privileged", False)),
                    "readonly_rootfs": bool(sec_ctx.get("readOnlyRootFilesystem", False)),
                }
                if config is not None:
                    self._apply_common_scope_attrs(ctr_attrs, config)
                nodes.append(
                    SecurityNode(
                        node_id=ctr_id,
                        node_type=NodeType.CONTAINER,
                        layer=ControlLayer.HOST,
                        name=str(ctr.get("name") or name),
                        attributes=ctr_attrs,
                        project_id=project_id,
                    )
                )
                sa_name = pod_spec.get("serviceAccountName")
                if sa_name:
                    edges.append(
                        SecurityEdge(
                            source_id=ctr_id,
                            target_id=str(sa_name),
                            relation=RelationType.ASSUMES_ROLE,
                            evidence=(Evidence("k8s-yaml", filename, f"Deployment {name} uses SA {sa_name}"),),
                            origin=EdgeOrigin.DETERMINISTIC,
                            confidence=1.0,
                            project_id=project_id,
                        )
                    )
        return nodes, edges


__all__ = ["CloudCollector"]
