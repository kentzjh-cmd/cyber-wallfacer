"""Universal Gateway & Policy IR adapter (IngressRoute / PolicyRule)."""

from __future__ import annotations

import json
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from wallfacer._yaml_fallback import load_all_yaml_or_json
from wallfacer.collectors import CollectorHealth
from wallfacer.collectors._io import discover_files, safe_read_text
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

# Strictly aligned with workspace/manifest.py::_RULE_SEMANTIC_ATTRS
_RULE_ATTR_KEYS = (
    "policy_id", "rule_id", "action", "mode", "enforcement_mode", "enabled",
    "service", "scope_path", "phase", "pattern", "regex", "operator",
    "variables", "severity", "tags", "msg", "target",
)


@dataclass(frozen=True, slots=True)
class IngressRouteIR:
    """Normalized reverse-proxy / gateway route record."""

    route_id: str
    match_host: str = ""
    match_path: str = "/"
    methods: tuple[str, ...] = ()
    upstream_target: str = ""
    tls: bool = False
    service: str = ""
    network_scope: str = ""
    source_file: str = ""


@dataclass(frozen=True, slots=True)
class PolicyRuleIR:
    """Normalized WAF / gateway policy rule record."""

    rule_id: str
    policy_id: str
    layer: str = "waf"
    action: str = "block"
    scope: str = "/"
    semantic_attrs: dict[str, Any] = field(default_factory=dict)
    source_file: str = ""


def _load_docs(file_path: Path) -> list[dict[str, Any]]:
    text = safe_read_text(file_path)
    if file_path.suffix.lower() == ".json":
        loaded = json.loads(text)
        return loaded if isinstance(loaded, list) else ([loaded] if isinstance(loaded, dict) else [])
    try:
        import yaml

        return [d for d in yaml.safe_load_all(text) if isinstance(d, dict)]
    except ImportError:
        return [d for d in load_all_yaml_or_json(text) if isinstance(d, dict)]


def _normalize_waf_rule(
    raw: Mapping[str, Any],
    *,
    policy_id: str,
    default_service: str,
    default_scope: str,
    filename: str,
    idx: int,
) -> PolicyRuleIR:
    rule_id = str(raw.get("rule_id") or raw.get("id") or f"{policy_id}-rule-{idx}").strip()
    action = str(raw.get("action") or raw.get("effect") or "block").strip().lower()
    mode = str(raw.get("mode") or raw.get("enforcement_mode") or ("block" if action in ("block", "deny", "drop") else "detect_only")).strip().lower()
    scope = str(raw.get("scope_path") or raw.get("scope") or raw.get("uri") or default_scope or "/").strip()
    service = str(raw.get("service") or default_service or "").strip()
    pattern = raw.get("pattern") or raw.get("regex") or raw.get("statement") or ""
    if isinstance(pattern, Mapping):
        pattern = json.dumps(pattern, sort_keys=True)
    sem: dict[str, Any] = {
        "policy_id": policy_id,
        "rule_id": rule_id,
        "action": action,
        "mode": mode,
        "enforcement_mode": str(raw.get("enforcement_mode") or mode),
        "enabled": bool(raw.get("enabled", True)),
        "scope_path": scope,
        "pattern": str(pattern),
        "severity": str(raw.get("severity") or "MEDIUM").strip().upper(),
        "msg": str(raw.get("msg") or raw.get("description") or raw.get("name") or "").strip(),
    }
    if service:
        sem["service"] = service
    for key in ("phase", "regex", "operator", "variables", "target"):
        if raw.get(key) is not None and str(raw.get(key)).strip():
            sem[key] = raw[key]
    if isinstance(raw.get("tags"), list):
        sem["tags"] = [str(t) for t in raw["tags"]]
    return PolicyRuleIR(
        rule_id=rule_id,
        policy_id=policy_id,
        layer=str(raw.get("layer") or "waf").strip().lower(),
        action=action,
        scope=scope,
        semantic_attrs={k: v for k, v in sem.items() if k in _RULE_ATTR_KEYS},
        source_file=filename,
    )


def _normalize_native_ir(
    doc: Mapping[str, Any],
    filename: str,
    config: DataSourceConfig,
) -> tuple[list[IngressRouteIR], list[PolicyRuleIR], str, str]:
    opts = config.options
    default_service = str(doc.get("service") or opts.get("service") or "").strip()
    default_scope = str(doc.get("scope_path") or opts.get("scope_path") or "/").strip()
    policy_id = str(doc.get("policy_id") or opts.get("policy_id") or f"gw-policy:{Path(filename).stem}").strip()
    net_scope = str(doc.get("network_scope") or opts.get("network_scope") or "").strip()

    routes: list[IngressRouteIR] = []
    for idx, raw in enumerate(doc.get("routes") or doc.get("ingress_routes") or (), start=1):
        if not isinstance(raw, Mapping):
            continue
        methods = tuple(str(m).upper() for m in (raw.get("methods") or ()) if str(m).strip())
        routes.append(
            IngressRouteIR(
                route_id=str(raw.get("route_id") or raw.get("id") or f"route:{Path(filename).stem}:{idx}").strip(),
                match_host=str(raw.get("match_host") or raw.get("host") or "").strip(),
                match_path=str(raw.get("match_path") or raw.get("path_prefix") or raw.get("path") or "/").strip(),
                methods=methods,
                upstream_target=str(raw.get("upstream_target") or raw.get("upstream") or "").strip(),
                tls=bool(raw.get("tls", False)),
                service=str(raw.get("service") or default_service).strip(),
                network_scope=str(raw.get("network_scope") or net_scope).strip(),
                source_file=filename,
            )
        )

    raw_rules = doc.get("policy_rules") or doc.get("rules") or ()
    rules = [
        _normalize_waf_rule(
            raw, policy_id=policy_id, default_service=default_service,
            default_scope=default_scope, filename=filename, idx=idx,
        )
        for idx, raw in enumerate(raw_rules, start=1)
        if isinstance(raw, Mapping)
    ]
    return routes, rules, policy_id, str(doc.get("mode") or opts.get("mode") or "block").strip().lower()


def _normalize_k8s_route(
    doc: Mapping[str, Any],
    filename: str,
    config: DataSourceConfig,
) -> list[IngressRouteIR]:
    kind = str(doc.get("kind") or "").strip()
    meta = doc.get("metadata") if isinstance(doc.get("metadata"), Mapping) else {}
    spec = doc.get("spec") if isinstance(doc.get("spec"), Mapping) else {}
    name = str(meta.get("name") or "route").strip()
    ns = str(meta.get("namespace") or "default").strip()
    net_scope = str(config.options.get("network_scope") or "").strip()
    default_service = str(config.options.get("service") or "").strip()
    routes: list[IngressRouteIR] = []

    if kind == "HTTPRoute":
        hosts = [str(h) for h in (spec.get("hostnames") or ()) if str(h).strip()] or [""]
        for r_idx, rule in enumerate(spec.get("rules") or (), start=1):
            if not isinstance(rule, Mapping):
                continue
            backends = [b for b in (rule.get("backendRefs") or ()) if isinstance(b, Mapping)]
            upstream = str(backends[0].get("name") or "") if backends else default_service
            matches = [m for m in (rule.get("matches") or ()) if isinstance(m, Mapping)] or [{}]
            for m_idx, m in enumerate(matches, start=1):
                path_val = str((m.get("path") or {}).get("value") or "/") if isinstance(m.get("path"), Mapping) else "/"
                method = str(m.get("method") or "").strip().upper()
                for host in hosts:
                    routes.append(
                        IngressRouteIR(
                            route_id=f"httproute:{ns}:{name}:{r_idx}:{m_idx}:{host or 'any'}",
                            match_host=host,
                            match_path=path_val,
                            methods=(method,) if method else (),
                            upstream_target=upstream,
                            tls=bool(spec.get("parentRefs")),
                            service=upstream or default_service,
                            network_scope=net_scope,
                            source_file=filename,
                        )
                    )
    elif kind == "Ingress":
        tls = bool(spec.get("tls"))
        for r_idx, rule in enumerate(spec.get("rules") or (), start=1):
            if not isinstance(rule, Mapping):
                continue
            host = str(rule.get("host") or "").strip()
            http = rule.get("http") if isinstance(rule.get("http"), Mapping) else {}
            for p_idx, p_obj in enumerate(http.get("paths") or (), start=1):
                if not isinstance(p_obj, Mapping):
                    continue
                path_val = str(p_obj.get("path") or "/")
                svc = str(((p_obj.get("backend") or {}).get("service") or {}).get("name") or default_service).strip()
                routes.append(
                    IngressRouteIR(
                        route_id=f"ingress:{ns}:{name}:{r_idx}:{p_idx}",
                        match_host=host,
                        match_path=path_val,
                        upstream_target=svc,
                        tls=tls,
                        service=svc,
                        network_scope=net_scope,
                        source_file=filename,
                    )
                )
    return routes


def _emit_ir(
    routes: list[IngressRouteIR],
    rules: list[PolicyRuleIR],
    policy_id: str,
    policy_mode: str,
    filename: str,
    config: DataSourceConfig,
    project_id: str,
) -> tuple[list[SecurityNode], list[SecurityEdge]]:
    nodes: list[SecurityNode] = []
    edges: list[SecurityEdge] = []
    default_service = str(config.options.get("service") or "").strip()
    waf_policy_id = str(config.options.get("waf_policy_id") or (policy_id if rules else "")).strip()

    for r in routes:
        attrs: dict[str, Any] = {
            "host": r.match_host,
            "path_prefix": r.match_path,
            "match_path": r.match_path,
            "methods": list(r.methods),
            "upstream_target": r.upstream_target,
            "tls": r.tls,
            "service": r.service or default_service,
            "file": r.source_file or filename,
            "deployment_kind": "gateway_ir",
        }
        if r.network_scope:
            attrs["network_scope"] = r.network_scope
        if waf_policy_id:
            attrs["waf_policy_id"] = waf_policy_id
        nodes.append(
            SecurityNode(
                node_id=r.route_id, node_type=NodeType.INGRESS_ROUTE,
                layer=ControlLayer.CLOUD, name=f"{r.match_host or '*'} {r.match_path}".strip(),
                attributes=attrs, project_id=project_id,
            )
        )

    if rules:
        policy_attrs: dict[str, Any] = {
            "policy_id": policy_id,
            "mode": policy_mode,
            "enforcement_mode": policy_mode,
            "rule_count": len(rules),
            "service": default_service,
            "file": filename,
        }
        nodes.append(
            SecurityNode(
                node_id=policy_id, node_type=NodeType.WAF_POLICY,
                layer=ControlLayer.WAF, name=policy_id,
                attributes=policy_attrs, project_id=project_id,
            )
        )
        for rule in rules:
            r_node_id = f"waf-rule:{policy_id}:{rule.rule_id}"
            nodes.append(
                SecurityNode(
                    node_id=r_node_id, node_type=NodeType.WAF_RULE,
                    layer=ControlLayer.WAF, name=rule.rule_id,
                    attributes={**rule.semantic_attrs, "file": rule.source_file or filename},
                    project_id=project_id,
                )
            )
            edges.append(
                SecurityEdge(
                    source_id=policy_id, target_id=r_node_id,
                    relation=RelationType.HAS_RULE,
                    evidence=(Evidence(source="gateway_ir", location=f"{filename}:{rule.rule_id}", summary=f"Policy {policy_id} rule {rule.rule_id} action={rule.action}"),),
                    origin=EdgeOrigin.DETERMINISTIC, confidence=1.0, project_id=project_id,
                )
            )
    return nodes, edges


class GatewayIrCollector:
    """Read-only collector for normalized Gateway routes and WAF/policy rule exports."""

    layer: ControlLayer = ControlLayer.WAF

    def health_check(self, config: DataSourceConfig) -> CollectorHealth:
        loc = Path(config.location) if config.location else None
        ok = loc is not None and loc.exists()
        msg = f"Gateway/Policy IR readable at {loc}" if ok else f"Gateway/Policy IR not found: {config.location!r}"
        return CollectorHealth(source_id=config.source_id, ok=ok, message=msg, mode=ConnectorMode(config.mode))

    def collect(
        self,
        config: DataSourceConfig,
        project_id: str = "default",
    ) -> tuple[list[SecurityNode], list[SecurityEdge]]:
        nodes: list[SecurityNode] = []
        edges: list[SecurityEdge] = []
        for file_path in discover_files([Path(config.location)], suffixes=(".json", ".yaml", ".yml")):
            for doc in _load_docs(file_path):
                if doc.get("kind") in ("HTTPRoute", "Ingress"):
                    routes = _normalize_k8s_route(doc, file_path.name, config)
                    n, e = _emit_ir(routes, [], "", "", file_path.name, config, project_id)
                elif any(k in doc for k in ("routes", "ingress_routes", "policy_rules", "rules")):
                    routes, rules, pid, pmode = _normalize_native_ir(doc, file_path.name, config)
                    n, e = _emit_ir(routes, rules, pid, pmode, file_path.name, config, project_id)
                else:
                    continue
                nodes.extend(n)
                edges.extend(e)
        return nodes, edges


__all__ = ["GatewayIrCollector", "IngressRouteIR", "PolicyRuleIR"]
