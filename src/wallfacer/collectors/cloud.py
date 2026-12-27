"""Read-only Cloud, IAM, Terraform, and Kubernetes IaC collector."""

from __future__ import annotations

import json
import logging
from pathlib import Path
from typing import Any

from wallfacer._yaml_fallback import load_all_yaml_or_json
from wallfacer.collectors import CollectorHealth
from wallfacer.collectors._io import iter_confined_files, read_bounded_text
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

_log = logging.getLogger(__name__)


def _load_structured_docs(file_path: Path) -> list[dict[str, Any]]:
    text = read_bounded_text(file_path)
    if text is None:
        return []
    if file_path.suffix == ".json":
        try:
            loaded = json.loads(text)
        except json.JSONDecodeError as exc:
            _log.warning("Skipping invalid JSON snapshot %s: %s", file_path, exc)
            return []
        if isinstance(loaded, list):
            return [doc for doc in loaded if isinstance(doc, dict)]
        if isinstance(loaded, dict):
            return [loaded]
        return []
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
        files = iter_confined_files(loc, ("*.json", "*.yaml", "*.yml"))
        nodes: list[SecurityNode] = []
        edges: list[SecurityEdge] = []
        crown_jewel_ids = set(config.options.get("crown_jewel_ids", []))

        for file_path in files:
            for doc in _load_structured_docs(file_path):
                if (
                    (isinstance(doc.get("planned_values"), dict) and "root_module" in doc["planned_values"])
                    or (isinstance(doc.get("values"), dict) and "root_module" in doc["values"])
                ):
                    n, e = self._parse_terraform(doc, file_path.name, crown_jewel_ids, project_id, config)
                elif "apiVersion" in doc and "kind" in doc:
                    n, e = self._parse_k8s(doc, file_path.name, project_id, config)
                elif "Roles" in doc and isinstance(doc.get("Roles"), list):
                    n, e = self._parse_aws_iam_snapshot(
                        doc, file_path.name, crown_jewel_ids, project_id, config
                    )
                elif "ci_runners" in doc or "runners" in doc or "ci_workflows" in doc:
                    n, e = self._parse_ci_snapshot(
                        doc, file_path.name, crown_jewel_ids, project_id, config
                    )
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
            ("network_policies", NodeType.CLOUD_RESOURCE, ControlLayer.CLOUD),
            ("iam_roles", NodeType.IAM_ROLE, ControlLayer.IDENTITY),
            ("service_accounts", NodeType.IAM_ROLE, ControlLayer.IDENTITY),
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
            raw_reqs = rel.get("requires_all") or ()
            requires_all = tuple(str(c).strip() for c in raw_reqs if str(c).strip())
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
                    requires_all=requires_all,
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
        elif kind in ("Deployment", "StatefulSet", "DaemonSet", "Pod"):
            if kind == "Pod":
                pod_spec = dict(doc.get("spec") or {})
                pod_labels = dict(meta.get("labels") or {})
            else:
                tpl = dict((doc.get("spec") or {}).get("template") or {})
                pod_spec = dict(tpl.get("spec") or {})
                pod_labels = dict((tpl.get("metadata") or {}).get("labels") or meta.get("labels") or {})
            sa_name = str(pod_spec.get("serviceAccountName") or "").strip()
            for ctr in pod_spec.get("containers", []):
                if not isinstance(ctr, dict):
                    continue
                ctr_id = f"ctr:{name}:{ctr.get('name', 'app')}"
                sec_ctx = dict(ctr.get("securityContext") or {})
                ctr_attrs: dict[str, Any] = {
                    "service": name,
                    "image": str(ctr.get("image", "")),
                    "namespace": namespace,
                    "cluster": cluster,
                    "labels": pod_labels,
                    "service_account": sa_name,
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
                if sa_name:
                    target_sa = sa_name if ":" in sa_name else f"sa:{namespace}:{sa_name}"
                    edges.append(
                        SecurityEdge(
                            source_id=ctr_id,
                            target_id=target_sa,
                            relation=RelationType.ASSUMES_ROLE,
                            evidence=(Evidence("k8s-yaml", filename, f"{kind} {name} uses SA {sa_name}"),),
                            origin=EdgeOrigin.DETERMINISTIC,
                            confidence=1.0,
                            project_id=project_id,
                        )
                    )
        elif kind == "ServiceAccount":
            sa_id = f"sa:{namespace}:{name}"
            aws_role_arn = str(annotations.get("eks.amazonaws.com/role-arn") or "").strip()
            gcp_sa = str(annotations.get("iam.gke.io/gcp-service-account") or "").strip()
            assumes_target = aws_role_arn or gcp_sa
            sa_attrs: dict[str, Any] = {
                "kind": "ServiceAccount",
                "service_account": name,
                "namespace": namespace,
                "cluster": cluster,
                "is_admin": False,
                "mfa_required": False,
                "automount_service_account_token": bool(
                    doc.get("automountServiceAccountToken", True)
                ),
            }
            if aws_role_arn:
                sa_attrs["aws_role_arn"] = aws_role_arn
            if gcp_sa:
                sa_attrs["gcp_service_account"] = gcp_sa
            if assumes_target:
                sa_attrs["assumes_iam_role"] = assumes_target
            if config is not None:
                self._apply_common_scope_attrs(sa_attrs, config)
            nodes.append(
                SecurityNode(
                    node_id=sa_id,
                    node_type=NodeType.IAM_ROLE,
                    layer=ControlLayer.IDENTITY,
                    name=f"{namespace}/{name}",
                    attributes=sa_attrs,
                    project_id=project_id,
                )
            )
        elif kind in ("Role", "ClusterRole"):
            role_id = (
                f"k8s-clusterrole:{name}" if kind == "ClusterRole" else f"k8s-role:{namespace}:{name}"
            )
            rules = [r for r in (doc.get("rules") or []) if isinstance(r, dict)]
            permissions: list[str] = []
            can_read_secrets = False
            can_exec_pods = False
            can_impersonate = False
            is_admin = False
            for rule in rules:
                resources = [str(r) for r in (rule.get("resources") or [])]
                verbs = [str(v) for v in (rule.get("verbs") or [])]
                for res in resources:
                    for verb in verbs:
                        permissions.append(f"{res}:{verb}")
                if "*" in resources and ("*" in verbs or "create" in verbs or "escalate" in verbs):
                    is_admin = True
                if any(r in ("secrets", "*") for r in resources) and any(
                    v in ("get", "list", "watch", "*") for v in verbs
                ):
                    can_read_secrets = True
                if any(r in ("pods/exec", "pods", "*") for r in resources) and any(
                    v in ("create", "*") for v in verbs
                ):
                    can_exec_pods = True
                if "impersonate" in verbs:
                    can_impersonate = True
                if any(r in ("clusterroles", "clusterrolebindings", "rolebindings") for r in resources) and any(
                    v in ("bind", "escalate", "create", "patch", "update", "*") for v in verbs
                ):
                    is_admin = True
            if can_read_secrets and kind == "ClusterRole":
                is_admin = True
            role_attrs: dict[str, Any] = {
                "kind": kind,
                "namespace": "" if kind == "ClusterRole" else namespace,
                "cluster": cluster,
                "permissions": permissions,
                "is_admin": is_admin,
                "can_read_secrets": can_read_secrets,
                "can_exec_pods": can_exec_pods,
                "can_impersonate": can_impersonate,
                "mfa_required": False,
            }
            if config is not None:
                self._apply_common_scope_attrs(role_attrs, config)
            nodes.append(
                SecurityNode(
                    node_id=role_id,
                    node_type=NodeType.IAM_ROLE,
                    layer=ControlLayer.IDENTITY,
                    name=name,
                    attributes=role_attrs,
                    project_id=project_id,
                )
            )
        elif kind in ("RoleBinding", "ClusterRoleBinding"):
            role_ref = dict(doc.get("roleRef") or {})
            ref_kind = str(role_ref.get("kind") or "Role")
            ref_name = str(role_ref.get("name") or "").strip()
            if ref_name:
                target_role_id = (
                    f"k8s-clusterrole:{ref_name}"
                    if ref_kind == "ClusterRole"
                    else f"k8s-role:{namespace}:{ref_name}"
                )
                for subj in doc.get("subjects") or []:
                    if not isinstance(subj, dict):
                        continue
                    subj_kind = str(subj.get("kind") or "ServiceAccount")
                    subj_name = str(subj.get("name") or "").strip()
                    subj_ns = str(subj.get("namespace") or namespace)
                    if not subj_name:
                        continue
                    src_id = (
                        f"sa:{subj_ns}:{subj_name}"
                        if subj_kind == "ServiceAccount"
                        else f"principal:{subj_kind.lower()}:{subj_name}"
                    )
                    edges.append(
                        SecurityEdge(
                            source_id=src_id,
                            target_id=target_role_id,
                            relation=RelationType.CAN_ASSUME_ROLE,
                            evidence=(
                                Evidence(
                                    "k8s-rbac",
                                    filename,
                                    f"{kind} {name} binds {subj_kind} {subj_ns}/{subj_name} -> {ref_kind}/{ref_name}",
                                ),
                            ),
                            origin=EdgeOrigin.DETERMINISTIC,
                            confidence=1.0,
                            project_id=project_id,
                        )
                    )
        elif kind == "NetworkPolicy":
            spec = dict(doc.get("spec") or {})
            raw_pod_selector = spec.get("podSelector")
            pod_selector_dict = dict(raw_pod_selector) if isinstance(raw_pod_selector, dict) else {}
            pod_selector = dict(pod_selector_dict.get("matchLabels") or {})
            raw_match_exprs = pod_selector_dict.get("matchExpressions")
            pod_selector_match_expressions = (
                [dict(e) for e in raw_match_exprs if isinstance(e, dict)]
                if isinstance(raw_match_exprs, list)
                else []
            )
            policy_types = [str(t) for t in (spec.get("policyTypes") or [])]
            if not policy_types:
                if "ingress" in spec:
                    policy_types.append("Ingress")
                if "egress" in spec:
                    policy_types.append("Egress")
            egress_rules = spec.get("egress")
            ingress_rules = spec.get("ingress")
            allows_all_egress = self._network_policy_rule_allows_all(egress_rules, "to")
            allows_all_ingress = self._network_policy_rule_allows_all(ingress_rules, "from")
            egress_restricted = "Egress" in policy_types and not allows_all_egress
            ingress_restricted = "Ingress" in policy_types and not allows_all_ingress
            np_attrs: dict[str, Any] = {
                "kind": "NetworkPolicy",
                "namespace": namespace,
                "cluster": cluster,
                "pod_selector": pod_selector,
                "pod_selector_match_expressions": pod_selector_match_expressions,
                "pod_selector_selects_all": not pod_selector and not pod_selector_match_expressions,
                "policy_types": policy_types,
                "egress_restricted": egress_restricted,
                "ingress_restricted": ingress_restricted,
                "egress_open": not egress_restricted,
            }
            if config is not None:
                self._apply_common_scope_attrs(np_attrs, config)
            nodes.append(
                SecurityNode(
                    node_id=f"netpol:{namespace}:{name}",
                    node_type=NodeType.CLOUD_RESOURCE,
                    layer=ControlLayer.CLOUD,
                    name=f"{namespace}/{name}",
                    attributes=np_attrs,
                    project_id=project_id,
                )
            )
        return nodes, edges

    @staticmethod
    def _network_policy_rule_allows_all(rules: Any, peer_key: str) -> bool:
        """Return True if any K8s NetworkPolicy rule allows unrestricted traffic."""
        if not isinstance(rules, list):
            return False
        for rule in rules:
            if not isinstance(rule, dict):
                continue
            if not rule:
                return True
            peers = rule.get(peer_key)
            if peers is None or (isinstance(peers, list) and len(peers) == 0):
                return True
            if isinstance(peers, list):
                for peer in peers:
                    if not isinstance(peer, dict):
                        continue
                    if not peer:
                        return True
                    # In K8s NetworkPolicy, an empty podSelector or namespaceSelector
                    # matches all pods / all namespaces.
                    if "podSelector" in peer and peer["podSelector"] == {}:
                        return True
                    if "namespaceSelector" in peer and peer["namespaceSelector"] == {}:
                        return True
                    ip_block = peer.get("ipBlock")
                    if isinstance(ip_block, dict):
                        cidr = str(ip_block.get("cidr") or "").strip()
                        if cidr in ("0.0.0.0/0", "::/0"):
                            return True
        return False

    @staticmethod
    def _condition_requires_mfa(cond: Any) -> bool:
        """Return True when an IAM Condition explicitly enforces truthy MFA."""
        if not isinstance(cond, dict):
            return False
        # Exclude *IfExists operators: in AWS IAM they evaluate true when the key is absent.
        truthy_ops = frozenset({"bool", "stringequals"})
        for op, kv in cond.items():
            if str(op).strip().lower() not in truthy_ops or not isinstance(kv, dict):
                continue
            for key, val in kv.items():
                if str(key).strip().lower() != "aws:multifactorauthpresent":
                    continue
                if isinstance(val, bool):
                    if val:
                        return True
                elif isinstance(val, list):
                    if val and all(
                        (isinstance(item, bool) and item)
                        or (isinstance(item, str) and item.strip().lower() == "true")
                        for item in val
                    ):
                        return True
                elif str(val).strip().lower() == "true":
                    return True
        return False

    @staticmethod
    def _condition_requires_external_id(cond: Any) -> bool:
        """Return True when an IAM Condition enforces a non-wildcard ``sts:ExternalId``."""
        if not isinstance(cond, dict):
            return False
        # Exclude *IfExists operators: in AWS IAM they allow missing ExternalId.
        eq_ops = frozenset(
            {
                "stringequals",
                "stringlike",
                "foranyvalue:stringequals",
                "forallvalues:stringequals",
            }
        )
        for op, kv in cond.items():
            norm_op = str(op).strip().lower()
            if norm_op not in eq_ops or not isinstance(kv, dict):
                continue
            for key, val in kv.items():
                if str(key).strip().lower() != "sts:externalid":
                    continue
                if isinstance(val, list):
                    cleaned = [str(item).strip() for item in val if str(item).strip()]
                    if cleaned and all(
                        item != "*"
                        and not (norm_op == "stringlike" and ("*" in item or "?" in item))
                        for item in cleaned
                    ):
                        return True
                else:
                    cleaned_val = str(val or "").strip()
                    if (
                        cleaned_val
                        and cleaned_val != "*"
                        and not (
                            norm_op == "stringlike"
                            and ("*" in cleaned_val or "?" in cleaned_val)
                        )
                    ):
                        return True
        return False

    @staticmethod
    def _statement_trust_restricted(stmt: dict[str, Any]) -> bool:
        """Return True when a single Allow trust statement restricts both Principal and Condition."""
        cond = stmt.get("Condition")
        if not isinstance(cond, dict) or not cond:
            return False
        principal = stmt.get("Principal")
        if not isinstance(principal, dict) or not principal:
            return False

        def _is_concrete_principal(entry: Any) -> bool:
            if not isinstance(entry, str):
                return False
            s = entry.strip()
            return bool(s) and "*" not in s and "?" not in s

        for val in principal.values():
            if isinstance(val, list):
                if not val or not all(_is_concrete_principal(item) for item in val):
                    return False
            elif not _is_concrete_principal(val):
                return False

        allowed_ops = frozenset(
            {
                "bool",
                "stringequals",
                "stringequalsignorecase",
                "arnequals",
                "arnlike",
                "stringlike",
                "ipaddress",
            }
        )

        def _value_restricts(op: str, key: str, value: Any) -> bool:
            items = value if isinstance(value, list) else [value]
            if not items:
                return False
            key_lower = key.strip().lower()
            for item in items:
                if op == "bool":
                    if item is True:
                        continue
                    if isinstance(item, str) and item.strip().lower() == "true":
                        continue
                    return False
                if not isinstance(item, str):
                    return False
                cleaned = item.strip()
                if not cleaned:
                    return False
                if op in ("stringequals", "stringequalsignorecase", "arnequals"):
                    if cleaned == "*":
                        return False
                elif op in ("stringlike", "arnlike"):
                    if cleaned.strip("*?") == "":
                        return False
                    if cleaned.endswith(":*") or cleaned.endswith("/*"):
                        return False
                    if key_lower == "sts:externalid" and ("*" in cleaned or "?" in cleaned):
                        return False
                elif op == "ipaddress":
                    if cleaned in ("0.0.0.0/0", "::/0"):
                        return False
            return True

        has_positive_constraint = False
        for raw_op, body in cond.items():
            if not isinstance(raw_op, str) or not isinstance(body, dict) or not body:
                continue
            op = raw_op.strip().lower()
            if op.endswith("ifexists"):
                continue
            for prefix in ("foranyvalue:", "forallvalues:"):
                if op.startswith(prefix):
                    op = op[len(prefix) :]
                    break
            if op not in allowed_ops:
                continue
            for key, val in body.items():
                if not isinstance(key, str) or not key.strip():
                    continue
                if _value_restricts(op, key, val):
                    has_positive_constraint = True
                    break
            if has_positive_constraint:
                break
        return has_positive_constraint

    @staticmethod
    def _parse_policy_statements(doc_or_str: Any) -> list[dict[str, Any]]:
        if isinstance(doc_or_str, str):
            try:
                parsed = json.loads(doc_or_str)
            except ValueError:
                return []
        elif isinstance(doc_or_str, dict):
            parsed = doc_or_str
        else:
            return []
        stmts = parsed.get("Statement") if isinstance(parsed, dict) else None
        if isinstance(stmts, dict):
            return [stmts]
        if isinstance(stmts, list):
            return [s for s in stmts if isinstance(s, dict)]
        return []

    def _parse_aws_iam_snapshot(
        self,
        doc: dict[str, Any],
        filename: str,
        crown_jewel_ids: set[str],
        project_id: str,
        config: DataSourceConfig | None = None,
    ) -> tuple[list[SecurityNode], list[SecurityEdge]]:
        """Parse native AWS IAM ``list-roles`` / ``get-account-authorization-details`` JSON."""
        nodes: list[SecurityNode] = []
        edges: list[SecurityEdge] = []
        for idx, role in enumerate(doc.get("Roles") or []):
            if not isinstance(role, dict):
                continue
            role_name = str(role.get("RoleName") or f"role-{idx}")
            role_arn = str(role.get("Arn") or "")
            node_id = str(role.get("node_id") or f"iam:{role_name}")

            trust_stmts = self._parse_policy_statements(role.get("AssumeRolePolicyDocument"))
            allow_trust_stmts = [
                stmt
                for stmt in trust_stmts
                if str(stmt.get("Effect", "")).lower() == "allow"
            ]
            mfa_required = bool(allow_trust_stmts) and all(
                self._condition_requires_mfa(stmt.get("Condition"))
                for stmt in allow_trust_stmts
            )
            external_id_required = bool(allow_trust_stmts) and all(
                self._condition_requires_external_id(stmt.get("Condition"))
                for stmt in allow_trust_stmts
            )
            trust_restricted = bool(allow_trust_stmts) and all(
                self._statement_trust_restricted(stmt)
                for stmt in allow_trust_stmts
            )

            permissions: list[str] = []
            can_assume_roles: list[str] = []
            can_access_targets: list[str] = []
            is_admin = False

            for attached in role.get("AttachedManagedPolicies") or []:
                if not isinstance(attached, dict):
                    continue
                pname = str(attached.get("PolicyName") or "")
                if pname:
                    permissions.append(pname)
                if pname in ("AdministratorAccess", "PowerUserAccess", "IAMFullAccess"):
                    is_admin = True

            for inline in role.get("RolePolicyList") or []:
                if not isinstance(inline, dict):
                    continue
                for stmt in self._parse_policy_statements(inline.get("PolicyDocument")):
                    if str(stmt.get("Effect", "")).lower() != "allow":
                        continue
                    actions = stmt.get("Action") or []
                    if isinstance(actions, str):
                        actions = [actions]
                    resources = stmt.get("Resource") or []
                    if isinstance(resources, str):
                        resources = [resources]
                    for act in actions:
                        act_s = str(act)
                        permissions.append(act_s)
                        if act_s in ("*", "*:*", "iam:*") and "*" in resources:
                            is_admin = True
                        if act_s.lower() in ("sts:assumerole", "sts:*"):
                            for res in resources:
                                res_s = str(res).strip()
                                if res_s and res_s != "*":
                                    can_assume_roles.append(res_s)
                    for res in resources:
                        res_s = str(res).strip()
                        if res_s in crown_jewel_ids:
                            can_access_targets.append(res_s)

            role_attrs: dict[str, Any] = {
                "kind": "AWS::IAM::Role",
                "role_name": role_name,
                "arn": role_arn,
                "is_admin": is_admin,
                "permissions": permissions,
                "mfa_required": mfa_required,
                "external_id_required": external_id_required,
                "trust_policy_restricted": trust_restricted,
                "can_assume_roles": can_assume_roles,
            }
            if config is not None:
                self._apply_common_scope_attrs(role_attrs, config)
            nodes.append(
                SecurityNode(
                    node_id=node_id,
                    node_type=NodeType.IAM_ROLE,
                    layer=ControlLayer.IDENTITY,
                    name=role_name,
                    attributes=role_attrs,
                    project_id=project_id,
                )
            )
            for target_cj in can_access_targets:
                edges.append(
                    SecurityEdge(
                        source_id=node_id,
                        target_id=target_cj,
                        relation=RelationType.CAN_ACCESS,
                        evidence=(
                            Evidence(
                                "aws-iam-snapshot",
                                f"{filename}#Roles[{idx}]",
                                f"IAM role {role_name} inline policy grants access to {target_cj}",
                            ),
                        ),
                        origin=EdgeOrigin.DETERMINISTIC,
                        confidence=1.0,
                        project_id=project_id,
                    )
                )
        return nodes, edges

    def _parse_ci_snapshot(
        self,
        doc: dict[str, Any],
        filename: str,
        crown_jewel_ids: set[str],
        project_id: str,
        config: DataSourceConfig | None = None,
    ) -> tuple[list[SecurityNode], list[SecurityEdge]]:
        """Parse CI/CD runner & workflow offline snapshots into workload/identity graph entities."""
        nodes: list[SecurityNode] = []
        edges: list[SecurityEdge] = []
        items = list(doc.get("ci_runners") or []) + list(doc.get("runners") or []) + list(
            doc.get("ci_workflows") or []
        )
        for idx, item in enumerate(items):
            if not isinstance(item, dict):
                continue
            node_id = str(item.get("node_id") or f"ci:{item.get('name', idx)}")
            attrs = {k: v for k, v in item.items() if k not in ("node_id", "name")}
            attrs.setdefault("plane", "ci_runner")
            attrs.setdefault("readonly_rootfs", False)
            attrs.setdefault("egress_open", True)
            if config is not None:
                self._apply_common_scope_attrs(attrs, config)
            role_targets = [
                str(r).strip() for r in (item.get("assumes_roles") or []) if str(r).strip()
            ]
            if role_targets:
                attrs["assumes_roles"] = list(role_targets)
            if item.get("assumes_role"):
                single_role = str(item["assumes_role"]).strip()
                if single_role and single_role not in role_targets:
                    role_targets.append(single_role)
            raw_reqs = item.get("requires_all") or ()
            requires_all = tuple(str(c).strip() for c in raw_reqs if str(c).strip())
            if requires_all:
                attrs["requires_all"] = list(requires_all)
            nodes.append(
                SecurityNode(
                    node_id=node_id,
                    node_type=NodeType.CONTAINER,
                    layer=ControlLayer.HOST,
                    name=str(item.get("name") or node_id),
                    attributes=attrs,
                    project_id=project_id,
                )
            )
            for target_role in role_targets:
                edges.append(
                    SecurityEdge(
                        source_id=node_id,
                        target_id=str(target_role),
                        relation=RelationType.ASSUMES_ROLE,
                        evidence=(
                            Evidence(
                                "ci-snapshot",
                                f"{filename}#runners[{idx}]",
                                f"CI runner {node_id} assumes role {target_role}",
                            ),
                        ),
                        origin=EdgeOrigin.DETERMINISTIC,
                        confidence=1.0,
                        project_id=project_id,
                        requires_all=requires_all,
                    )
                )
        # Also allow co-located normalized resources/edges inside the same CI snapshot file
        extra_nodes, extra_edges = self._parse_normalized_cloud(
            doc, filename, crown_jewel_ids, project_id, config
        )
        nodes.extend(extra_nodes)
        edges.extend(extra_edges)
        return nodes, edges


__all__ = ["CloudCollector"]
