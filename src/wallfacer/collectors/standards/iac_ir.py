"""Evaluated IaC IR adapter for Terraform JSON/State and rendered Kubernetes YAML."""

from __future__ import annotations

import json
import logging
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from wallfacer.collectors import CollectorHealth
from wallfacer.collectors._io import discover_files, safe_load_docs
from wallfacer.models import (
    ConnectorMode,
    ControlLayer,
    DataSourceConfig,
    EdgeOrigin,
    Evidence,
    NodeType,
    RelationType,
    SecurityEdge,
    SecurityNode,
)

_LOGGER = logging.getLogger(__name__)
_SG_TYPES = frozenset({"aws_security_group", "azurerm_network_security_group", "google_compute_firewall"})
_IAM_TYPES = frozenset({"aws_iam_role", "aws_iam_role_policy", "aws_iam_policy"})
_LB_TYPES = frozenset({"aws_lb", "aws_alb"})
_BUCKET_TYPES = frozenset({"aws_s3_bucket", "aws_s3_bucket_policy"})
_PUBLIC_CIDRS = frozenset({"0.0.0.0/0", "::/0"})


def _edge(src: str, dst: str, rel: RelationType, location: str, summary: str, project_id: str) -> SecurityEdge:
    return SecurityEdge(
        source_id=src, target_id=dst, relation=rel,
        evidence=(Evidence(source="iac_ir", location=location, summary=summary),),
        origin=EdgeOrigin.DETERMINISTIC, confidence=1.0, project_id=project_id,
    )


def _walk_tf_modules(module: Mapping[str, Any]) -> list[tuple[str, str, dict[str, Any]]]:
    items: list[tuple[str, str, dict[str, Any]]] = []
    for res in module.get("resources") or ():
        if not isinstance(res, Mapping):
            continue
        rtype = str(res.get("type") or "").strip()
        addr = str(res.get("address") or res.get("name") or rtype).strip()
        vals = dict(res.get("values") or {}) if isinstance(res.get("values"), Mapping) else {}
        if rtype:
            items.append((rtype, addr, vals))
    for child in module.get("child_modules") or ():
        if isinstance(child, Mapping):
            items.extend(_walk_tf_modules(child))
    return items


def _walk_tfstate_resources(doc: Mapping[str, Any]) -> list[tuple[str, str, dict[str, Any]]]:
    items: list[tuple[str, str, dict[str, Any]]] = []
    for res in doc.get("resources") or ():
        if not isinstance(res, Mapping):
            continue
        rtype = str(res.get("type") or "").strip()
        rname = str(res.get("name") or "").strip()
        mod_prefix = f"{res['module']}." if res.get("module") else ""
        base_addr = f"{mod_prefix}{rtype}.{rname}" if rname else f"{mod_prefix}{rtype}"
        instances = [i for i in (res.get("instances") or ()) if isinstance(i, Mapping)]
        for idx, inst in enumerate(instances):
            attrs = dict(inst.get("attributes") or {}) if isinstance(inst.get("attributes"), Mapping) else {}
            addr = f"{base_addr}[{idx}]" if len(instances) > 1 else base_addr
            items.append((rtype, addr, attrs))
    return items


def _extract_sg_cidrs_ports(vals: Mapping[str, Any]) -> tuple[list[str], list[int], list[str], bool]:
    cidrs: list[str] = []
    ports: list[int] = []
    protocols: list[str] = []
    rules = list(vals.get("ingress") or ()) + list(vals.get("security_rule") or ()) + list(vals.get("allow") or ())
    if vals.get("source_ranges"):
        cidrs.extend(str(c) for c in vals["source_ranges"] if c)
    for rule in rules:
        if not isinstance(rule, Mapping):
            continue
        for key in ("cidr_blocks", "ipv6_cidr_blocks", "source_ranges"):
            raw = rule.get(key)
            if isinstance(raw, list):
                cidrs.extend(str(c) for c in raw if c)
        single = str(rule.get("source_address_prefix") or "").strip()
        if single:
            cidrs.append("0.0.0.0/0" if single in ("*", "Internet") else single)
        for pkey in ("from_port", "to_port", "destination_port_range"):
            raw_p = rule.get(pkey)
            if raw_p is not None and str(raw_p).isdigit():
                ports.append(int(raw_p))
        for raw_p in rule.get("ports") or () if isinstance(rule.get("ports"), list) else ():
            if str(raw_p).isdigit():
                ports.append(int(raw_p))
        proto = str(rule.get("protocol") or rule.get("IPProtocol") or "").strip().lower()
        if proto:
            protocols.append(proto)
    uniq_cidrs = sorted(set(cidrs))
    is_public = any(c in _PUBLIC_CIDRS for c in uniq_cidrs)
    return uniq_cidrs, sorted(set(ports)), sorted(set(protocols)), is_public


def _parse_policy_actions(raw_policy: Any) -> tuple[list[str], bool]:
    doc: Any = raw_policy
    if isinstance(raw_policy, str):
        try:
            doc = json.loads(raw_policy)
        except ValueError:
            return [], False
    if not isinstance(doc, Mapping):
        return [], False
    stmts = doc.get("Statement") or ()
    if isinstance(stmts, Mapping):
        stmts = [stmts]
    actions: list[str] = []
    for stmt in stmts:
        if not isinstance(stmt, Mapping) or str(stmt.get("Effect") or "Allow").lower() != "allow":
            continue
        raw_act = stmt.get("Action") or ()
        if isinstance(raw_act, str):
            actions.append(raw_act)
        elif isinstance(raw_act, list):
            actions.extend(str(a) for a in raw_act if a)
    uniq = sorted(set(actions))
    is_admin = any(a == "*" or a.endswith(":*") for a in uniq)
    return uniq, is_admin


def _is_public_bucket_policy(raw_policy: Any) -> bool:
    doc = raw_policy
    if isinstance(raw_policy, str):
        try:
            doc = json.loads(raw_policy)
        except ValueError:
            return False
    if not isinstance(doc, Mapping):
        return False
    stmts = doc.get("Statement") or ()
    for stmt in ([stmts] if isinstance(stmts, Mapping) else stmts):
        if isinstance(stmt, Mapping) and str(stmt.get("Effect") or "").lower() == "allow":
            principal = stmt.get("Principal")
            if principal == "*" or (isinstance(principal, Mapping) and principal.get("AWS") == "*"):
                return True
    return False


def _handle_tf_resources(
    resources: list[tuple[str, str, dict[str, Any]]],
    filename: str,
    crown_jewel_ids: set[str],
    project_id: str,
    config: DataSourceConfig,
) -> tuple[list[SecurityNode], list[SecurityEdge]]:
    nodes: list[SecurityNode] = []
    edges: list[SecurityEdge] = []
    scope = str(config.options.get("network_scope") or "").strip()

    for rtype, addr, vals in resources:
        common: dict[str, Any] = {"file": filename, "resource_type": rtype}
        if scope:
            common["network_scope"] = scope
        if vals.get("arn"):
            common["arn"] = str(vals["arn"])

        if rtype in _SG_TYPES:
            cidrs, ports, protos, is_public = _extract_sg_cidrs_ports(vals)
            attrs = {
                **common, "resource_type": "security_group",
                "ingress": list(vals.get("ingress") or ()), "egress": list(vals.get("egress") or ()),
                "cidrs": cidrs, "ports": ports, "protocol": ",".join(protos),
                "public": is_public, "exposed": is_public,
            }
            nodes.append(
                SecurityNode(
                    node_id=addr,
                    node_type=NodeType.CLOUD_RESOURCE,
                    layer=ControlLayer.CLOUD,
                    name=str(vals.get("name") or addr),
                    attributes=attrs,
                    project_id=project_id,
                )
            )
            if is_public:
                net_id = f"net:{addr}"
                nodes.append(
                    SecurityNode(
                        node_id=net_id,
                        node_type=NodeType.NETWORK_ENTRY,
                        layer=ControlLayer.CLOUD,
                        name=f"Public ingress ({addr})",
                        attributes={
                            "public_exposed": True,
                            "cidrs": cidrs,
                            "ports": ports,
                            **({"network_scope": scope} if scope else {}),
                        },
                        project_id=project_id,
                    )
                )
                edges.append(_edge(net_id, addr, RelationType.ALLOWS_TRAFFIC, f"{filename}:{addr}", f"Public CIDR ingress allowed by {addr}", project_id))
        elif rtype in _LB_TYPES or bool(vals.get("publicly_accessible")):
            is_public = bool(vals.get("publicly_accessible")) or not bool(vals.get("internal", False))
            ntype = NodeType.INGRESS_ROUTE if rtype in _LB_TYPES else NodeType.CLOUD_RESOURCE
            nodes.append(
                SecurityNode(
                    node_id=addr,
                    node_type=ntype,
                    layer=ControlLayer.CLOUD,
                    name=str(vals.get("name") or addr),
                    attributes={
                        **common,
                        "public": is_public,
                        "exposed": is_public,
                        "public_exposed": is_public,
                        "path_prefix": "/",
                    },
                    project_id=project_id,
                )
            )
            if is_public:
                net_id = f"net:{addr}"
                nodes.append(
                    SecurityNode(
                        node_id=net_id,
                        node_type=NodeType.NETWORK_ENTRY,
                        layer=ControlLayer.CLOUD,
                        name=f"Public entry ({addr})",
                        attributes={
                            "public_exposed": True,
                            **({"network_scope": scope} if scope else {}),
                        },
                        project_id=project_id,
                    )
                )
                edges.append(_edge(net_id, addr, RelationType.ALLOWS_TRAFFIC, f"{filename}:{addr}", f"Public exposure via {addr}", project_id))
        elif rtype in _IAM_TYPES:
            actions, is_admin = _parse_policy_actions(vals.get("policy"))
            role_name = str(vals.get("name") or vals.get("role") or addr).strip()
            attrs = {**common, "role_name": role_name, "actions": actions, "permissions": actions, "is_admin": is_admin, "privileged": is_admin}
            nodes.append(
                SecurityNode(
                    node_id=addr,
                    node_type=NodeType.IAM_ROLE,
                    layer=ControlLayer.IDENTITY,
                    name=role_name,
                    attributes=attrs,
                    project_id=project_id,
                )
            )
        elif rtype in _BUCKET_TYPES:
            is_public = rtype == "aws_s3_bucket_policy" and _is_public_bucket_policy(vals.get("policy"))
            ntype = NodeType.CROWN_JEWEL if addr in crown_jewel_ids else NodeType.CLOUD_RESOURCE
            nodes.append(
                SecurityNode(
                    node_id=addr,
                    node_type=ntype,
                    layer=ControlLayer.CLOUD,
                    name=str(vals.get("bucket") or addr),
                    attributes={**common, "public": is_public, "exposed": is_public},
                    project_id=project_id,
                )
            )
    return nodes, edges


def _handle_k8s_doc(
    doc: Mapping[str, Any],
    filename: str,
    project_id: str,
    config: DataSourceConfig,
) -> tuple[list[SecurityNode], list[SecurityEdge]]:
    kind = str(doc.get("kind") or "").strip()
    meta = _m if isinstance(_m := doc.get("metadata"), Mapping) else {}
    spec = _s if isinstance(_s := doc.get("spec"), Mapping) else {}
    name = str(meta.get("name") or "unnamed").strip()
    ns = str(meta.get("namespace") or "default").strip()
    scope = str(config.options.get("network_scope") or "").strip()
    base_attrs: dict[str, Any] = {"kind": kind, "namespace": ns, "file": filename}
    if scope:
        base_attrs["network_scope"] = scope
    nodes: list[SecurityNode] = []
    edges: list[SecurityEdge] = []

    if kind == "Service":
        svc_type = str(spec.get("type") or "ClusterIP").strip()
        if svc_type in ("LoadBalancer", "NodePort"):
            ports = [int(p["port"]) for p in (spec.get("ports") or ()) if isinstance(p, Mapping) and str(p.get("port", "")).isdigit()]
            net_id = f"k8s-svc:{ns}:{name}"
            nodes.append(
                SecurityNode(
                    node_id=net_id,
                    node_type=NodeType.NETWORK_ENTRY,
                    layer=ControlLayer.CLOUD,
                    name=name,
                    attributes={
                        **base_attrs,
                        "service": name,
                        "service_type": svc_type,
                        "ports": ports,
                        "public_exposed": True,
                    },
                    project_id=project_id,
                )
            )
    elif kind == "Ingress":
        for rule in spec.get("rules") or ():
            if not isinstance(rule, Mapping):
                continue
            host = str(rule.get("host") or "").strip()
            http = _h if isinstance(_h := rule.get("http"), Mapping) else {}
            for path_obj in http.get("paths") or ():
                if not isinstance(path_obj, Mapping):
                    continue
                path_val = str(path_obj.get("path") or "/")
                svc_name = str(((path_obj.get("backend") or {}).get("service") or {}).get("name") or "").strip()
                ing_id = f"k8s-ing:{ns}:{name}:{path_val}"
                nodes.append(
                    SecurityNode(
                        node_id=ing_id,
                        node_type=NodeType.INGRESS_ROUTE,
                        layer=ControlLayer.CLOUD,
                        name=f"{name} {path_val}",
                        attributes={
                            **base_attrs,
                            "host": host,
                            "path_prefix": path_val,
                            "service": svc_name,
                            "upstream_target": svc_name,
                        },
                        project_id=project_id,
                    )
                )
    elif kind == "NetworkPolicy":
        pod_labels = (spec.get("podSelector") or {}).get("matchLabels") or {}
        svc = str(pod_labels.get("app") or pod_labels.get("service") or name).strip()
        nodes.append(
            SecurityNode(
                node_id=f"k8s-np:{ns}:{name}",
                node_type=NodeType.CLOUD_RESOURCE,
                layer=ControlLayer.CLOUD,
                name=name,
                attributes={
                    **base_attrs,
                    "resource_type": "network_policy",
                    "service": svc,
                    "ingress": list(spec.get("ingress") or ()),
                    "egress": list(spec.get("egress") or ()),
                },
                project_id=project_id,
            )
        )
    elif kind in ("ClusterRoleBinding", "RoleBinding"):
        role_ref = _r if isinstance(_r := doc.get("roleRef"), Mapping) else {}
        role_name = str(role_ref.get("name") or name).strip()
        is_admin = role_name.lower() in ("cluster-admin", "admin")
        subjects = [str(s.get("name") or "") for s in (doc.get("subjects") or ()) if isinstance(s, Mapping) and s.get("name")]
        role_id = f"k8s-role:{role_name}"
        nodes.append(
            SecurityNode(
                node_id=role_id,
                node_type=NodeType.IAM_ROLE,
                layer=ControlLayer.IDENTITY,
                name=role_name,
                attributes={
                    **base_attrs,
                    "role_name": role_name,
                    "is_admin": is_admin,
                    "privileged": is_admin,
                    "subjects": subjects,
                },
                project_id=project_id,
            )
        )
        for subj in subjects:
            edges.append(_edge(f"k8s-sa:{ns}:{subj}", role_id, RelationType.CAN_ASSUME_ROLE, f"{filename}:{name}", f"{subj} bound to {role_name}", project_id))
    elif kind in ("Pod", "Deployment"):
        pod_spec = spec if kind == "Pod" else ((spec.get("template") or {}).get("spec") or {})
        containers = [c for c in (pod_spec.get("containers") or ()) if isinstance(c, Mapping)]
        sa_name = str(pod_spec.get("serviceAccountName") or "default").strip()
        host_net = bool(pod_spec.get("hostNetwork", False))
        for c in containers or [{}]:
            image = str(c.get("image") or "").strip()
            priv = bool((c.get("securityContext") or {}).get("privileged", False))
            ctr_id = f"k8s-ctr:{ns}:{name}:{c.get('name') or 'app'}"
            nodes.append(
                SecurityNode(
                    node_id=ctr_id,
                    node_type=NodeType.CONTAINER,
                    layer=ControlLayer.HOST,
                    name=str(c.get("name") or name),
                    attributes={
                        **base_attrs,
                        "service": name,
                        "image": image,
                        "host_network": host_net,
                        "privileged": priv,
                        "service_account": sa_name,
                    },
                    project_id=project_id,
                )
            )
            if sa_name and sa_name != "default":
                edges.append(
                    _edge(
                        ctr_id,
                        f"k8s-sa:{ns}:{sa_name}",
                        RelationType.ASSUMES_ROLE,
                        f"{filename}:{name}",
                        f"Workload {name} runs as SA {sa_name}",
                        project_id,
                    )
                )
    return nodes, edges


class EvaluatedIacCollector:
    """Read-only collector for evaluated Terraform JSON/state and rendered K8s YAML."""

    layer: ControlLayer = ControlLayer.CLOUD

    def health_check(self, config: DataSourceConfig) -> CollectorHealth:
        loc = Path(config.location) if config.location else None
        ok = loc is not None and loc.exists()
        msg = f"Evaluated IaC IR readable at {loc}" if ok else f"Evaluated IaC location not found: {config.location!r}"
        return CollectorHealth(source_id=config.source_id, ok=ok, message=msg, mode=ConnectorMode(config.mode))

    def collect(
        self,
        config: DataSourceConfig,
        project_id: str = "default",
    ) -> tuple[list[SecurityNode], list[SecurityEdge]]:
        crown_jewel_ids = set(config.options.get("crown_jewel_ids", []))
        nodes: list[SecurityNode] = []
        edges: list[SecurityEdge] = []
        for file_path in discover_files([Path(config.location)], suffixes=(".json", ".yaml", ".yml", ".tfstate")):
            for doc in safe_load_docs(file_path, _LOGGER, "IaC IR", json_suffixes=(".json", ".tfstate")):
                if isinstance(doc.get("planned_values"), Mapping) and "root_module" in doc["planned_values"]:
                    n, e = _handle_tf_resources(_walk_tf_modules(doc["planned_values"]["root_module"]), file_path.name, crown_jewel_ids, project_id, config)
                elif isinstance(doc.get("values"), Mapping) and "root_module" in doc["values"]:
                    n, e = _handle_tf_resources(_walk_tf_modules(doc["values"]["root_module"]), file_path.name, crown_jewel_ids, project_id, config)
                elif int(doc.get("version") or 0) >= 4 and isinstance(doc.get("resources"), list):
                    n, e = _handle_tf_resources(_walk_tfstate_resources(doc), file_path.name, crown_jewel_ids, project_id, config)
                elif "apiVersion" in doc and "kind" in doc:
                    n, e = _handle_k8s_doc(doc, file_path.name, project_id, config)
                else:
                    continue
                nodes.extend(n)
                edges.extend(e)
        return nodes, edges


__all__ = ["EvaluatedIacCollector"]
