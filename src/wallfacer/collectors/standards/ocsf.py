"""OCSF 2002 (Vulnerability Finding) & 2003 (Compliance Finding) standard adapter."""

from __future__ import annotations

import json
import logging
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

from wallfacer.collectors import CollectorHealth
from wallfacer.collectors._io import discover_files, safe_load_docs, safe_read_text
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
OCSF_CLASS_VULNERABILITY = 2002
OCSF_CLASS_COMPLIANCE = 2003


def _extract_resource_id(res: Mapping[str, Any]) -> str:
    """Resolve OCSF resource identifier via ``uid -> data.arn -> name`` fallback."""
    uid = str(res.get("uid") or "").strip()
    if uid:
        return uid
    data = res.get("data")
    if isinstance(data, Mapping) and str(data.get("arn") or "").strip():
        return str(data["arn"]).strip()
    return str(res.get("name") or "").strip()


def _extract_cloud_context(event: Mapping[str, Any]) -> dict[str, str]:
    cloud = event.get("cloud")
    if not isinstance(cloud, Mapping):
        return {}
    account = _acc if isinstance(_acc := cloud.get("account"), Mapping) else {}
    pairs = (
        ("cloud_provider", cloud.get("provider")),
        ("account_id", account.get("uid")),
        ("region", cloud.get("region")),
    )
    return {k: str(v).strip() for k, v in pairs if str(v or "").strip()}


def _classify_resource_node(res: Mapping[str, Any], rid: str) -> tuple[NodeType, ControlLayer, str]:
    raw_type = str(res.get("type") or "").strip().lower()
    data = _d if isinstance(_d := res.get("data"), Mapping) else {}
    if any(tok in raw_type for tok in ("container", "image", "pod", "ecr")) or data.get("image"):
        return NodeType.CONTAINER, ControlLayer.HOST, f"ctr:{rid}"
    if any(tok in raw_type for tok in ("ec2", "host", "vm", "instance", "machine", "endpoint", "server")):
        return NodeType.HOST, ControlLayer.HOST, f"host:{rid}"
    if raw_type.startswith(("aws", "azure", "gcp")) or rid.startswith("arn:"):
        return NodeType.CLOUD_RESOURCE, ControlLayer.CLOUD, f"cloud:{rid}"
    return NodeType.HOST, ControlLayer.HOST, f"host:{rid}"


def _build_asset_node(
    res: Mapping[str, Any],
    cloud_ctx: Mapping[str, str],
    config: DataSourceConfig,
    project_id: str,
) -> SecurityNode | None:
    rid = _extract_resource_id(res)
    if not rid:
        return None
    node_type, layer, node_id = _classify_resource_node(res, rid)
    data = _d if isinstance(_d := res.get("data"), Mapping) else {}
    name = str(res.get("name") or rid).strip()
    attrs: dict[str, Any] = {
        "resource_id": rid,
        "resource_type": str(res.get("type") or "").strip(),
        "scanner": "ocsf",
        **cloud_ctx,
    }
    arn = str(data.get("arn") or (rid if rid.startswith("arn:") else "")).strip()
    if arn:
        attrs["arn"] = arn
    for key in ("image", "ip"):
        if str(data.get(key) or "").strip():
            attrs[key] = str(data[key]).strip()
    if node_type == NodeType.HOST:
        host_val = str(data.get("hostname") or res.get("name") or rid).strip()
        attrs["host"] = host_val
        attrs["hostname"] = host_val
    elif node_type == NodeType.CONTAINER:
        attrs.setdefault("image", name)
    for opt_key in ("service", "host", "image", "network_scope"):
        val = str(config.options.get(opt_key) or "").strip()
        if val:
            attrs.setdefault(opt_key, val)
    return SecurityNode(
        node_id=node_id, node_type=node_type, layer=layer,
        name=name, attributes=attrs, project_id=project_id,
    )


def _collect_event_assets(
    event: Mapping[str, Any],
    cloud_ctx: Mapping[str, str],
    config: DataSourceConfig,
    project_id: str,
    nodes_by_id: dict[str, SecurityNode],
) -> list[SecurityNode]:
    assets: list[SecurityNode] = []
    for res in event.get("resources") or ():
        if not isinstance(res, Mapping):
            continue
        asset = _build_asset_node(res, cloud_ctx, config, project_id)
        if asset is not None:
            nodes_by_id.setdefault(asset.node_id, asset)
            assets.append(nodes_by_id[asset.node_id])
    return assets


def _normalize_compliance_status(raw: str) -> str:
    low = str(raw or "").strip().lower()
    if low in ("pass", "passed", "compliant", "ok"):
        return "passed"
    if low in ("fail", "failed", "non_compliant", "non-compliant", "warning"):
        return "failed"
    if low in ("manual", "not_applicable", "other", "unknown", ""):
        return "unknown"
    return low


def _load_ocsf_events(file_path: Path) -> list[dict[str, Any]]:
    if file_path.suffix.lower() not in (".jsonl", ".ndjson"):
        return safe_load_docs(file_path, _LOGGER, "OCSF", json_suffixes=(".json",))
    try:
        text = safe_read_text(file_path)
    except (OSError, UnicodeDecodeError) as exc:
        _LOGGER.warning("Skipping unreadable OCSF file %s: %s", file_path, exc)
        return []
    events: list[dict[str, Any]] = []
    for line_no, line in enumerate(text.splitlines(), start=1):
        if not (stripped := line.strip()):
            continue
        try:
            obj = json.loads(stripped)
        except ValueError as exc:
            _LOGGER.warning("Skipping malformed OCSF line %s:%d: %s", file_path, line_no, exc)
            continue
        if isinstance(obj, dict):
            events.append(obj)
    return events


def _link_finding(
    nodes_by_id: dict[str, SecurityNode],
    edges: list[SecurityEdge],
    asset: SecurityNode | None,
    node: SecurityNode,
    relation: RelationType,
    source: str,
    location: str,
    summary: str,
    project_id: str,
) -> None:
    nodes_by_id[node.node_id] = node
    if asset is not None:
        edges.append(
            SecurityEdge(
                source_id=asset.node_id,
                target_id=node.node_id,
                relation=relation,
                evidence=(Evidence(source=source, location=location, summary=summary),),
                origin=EdgeOrigin.DETERMINISTIC,
                confidence=1.0,
                project_id=project_id,
            )
        )


def _handle_vuln_event(
    event: Mapping[str, Any],
    filename: str,
    cloud_ctx: Mapping[str, str],
    config: DataSourceConfig,
    project_id: str,
    nodes_by_id: dict[str, SecurityNode],
    edges: list[SecurityEdge],
) -> None:
    finding_info = _fi if isinstance(_fi := event.get("finding_info"), Mapping) else {}
    base_sev = str(event.get("severity") or "UNKNOWN").strip().upper()
    assets = _collect_event_assets(event, cloud_ctx, config, project_id, nodes_by_id)
    vulns = [v for v in (event.get("vulnerabilities") or ()) if isinstance(v, Mapping)] or [{}]
    default_service = str(config.options.get("service") or "").strip()

    for vuln in vulns:
        cve_obj = _c if isinstance(_c := vuln.get("cve"), Mapping) else {}
        cve_id = str(cve_obj.get("uid") or vuln.get("title") or finding_info.get("uid") or "").strip().upper()
        if not cve_id:
            continue
        pkgs = vuln.get("affected_packages")
        first_pkg = pkgs[0] if isinstance(pkgs, list) and pkgs and isinstance(pkgs[0], Mapping) else {}
        vuln_sev = str(cve_obj.get("severity") or vuln.get("severity") or base_sev).strip().upper()
        for asset in (assets if assets else (None,)):
            scope = asset.node_id if asset is not None else "ocsf"
            attrs: dict[str, Any] = {
                "cve_id": cve_id,
                "pkg": str(first_pkg.get("name") or vuln.get("package_name") or "").strip(),
                "package_name": str(first_pkg.get("name") or vuln.get("package_name") or "").strip(),
                "installed_version": str(first_pkg.get("version") or "").strip(),
                "fixed_version": str(first_pkg.get("fixed_in_version") or "").strip(),
                "severity": vuln_sev,
                "title": str(finding_info.get("title") or vuln.get("desc") or cve_id),
                "scanner": "ocsf",
                "class_uid": OCSF_CLASS_VULNERABILITY,
                "target": filename,
                **cloud_ctx,
            }
            if default_service:
                attrs["service"] = default_service
            if asset is not None:
                attrs["resource_id"] = str(asset.attributes.get("resource_id") or "")
            node = SecurityNode(
                node_id=f"cve:{scope}:{cve_id}", node_type=NodeType.VULNERABILITY,
                layer=config.layer, name=cve_id, attributes=attrs, project_id=project_id,
            )
            _link_finding(
                nodes_by_id, edges, asset, node, RelationType.HAS_VULNERABILITY,
                "ocsf:2002", f"{filename}:{cve_id}", f"{cve_id} ({vuln_sev}) on {scope}", project_id,
            )


def _handle_compliance_event(
    event: Mapping[str, Any],
    filename: str,
    cloud_ctx: Mapping[str, str],
    config: DataSourceConfig,
    project_id: str,
    nodes_by_id: dict[str, SecurityNode],
    edges: list[SecurityEdge],
) -> None:
    finding_info = _fi if isinstance(_fi := event.get("finding_info"), Mapping) else {}
    compliance = _cp if isinstance(_cp := event.get("compliance"), Mapping) else {}
    status = _normalize_compliance_status(str(
        compliance.get("status") or event.get("status_code") or compliance.get("status_code") or event.get("status") or ""
    ))
    standards = [str(s) for s in (compliance.get("standards") or ()) if str(s).strip()]
    ctrl_id = str(
        compliance.get("control") or finding_info.get("uid") or finding_info.get("title") or "OCSF-CTRL"
    ).strip()
    severity = str(event.get("severity") or "MEDIUM").strip().upper()
    default_service = str(config.options.get("service") or "").strip()
    assets = _collect_event_assets(event, cloud_ctx, config, project_id, nodes_by_id)

    for asset in (assets if assets else (None,)):
        scope = asset.node_id if asset is not None else "ocsf"
        attrs: dict[str, Any] = {
            "control_id": ctrl_id,
            "status": status,
            "standards": standards,
            "severity": severity,
            "scanner": "ocsf",
            "class_uid": OCSF_CLASS_COMPLIANCE,
            "file": filename,
            **cloud_ctx,
        }
        if default_service:
            attrs["service"] = default_service
        if asset is not None:
            attrs["resource_id"] = str(asset.attributes.get("resource_id") or "")
        node = SecurityNode(
            node_id=f"baseline:{scope}:{ctrl_id}", node_type=NodeType.BASELINE_CONTROL,
            layer=config.layer, name=str(finding_info.get("title") or ctrl_id),
            attributes=attrs, project_id=project_id,
        )
        _link_finding(
            nodes_by_id, edges, asset, node, RelationType.HAS_BASELINE,
            "ocsf:2003", f"{filename}:{ctrl_id}", f"Compliance {ctrl_id} status={status} on {scope}", project_id,
        )


def parse_ocsf_events(
    events: Sequence[Mapping[str, Any]],
    *,
    filename: str,
    config: DataSourceConfig,
    project_id: str = "default",
) -> tuple[list[SecurityNode], list[SecurityEdge]]:
    """Normalize OCSF 2002/2003 events into graph nodes and edges."""
    nodes_by_id: dict[str, SecurityNode] = {}
    edges: list[SecurityEdge] = []
    for event in events:
        if not isinstance(event, Mapping):
            continue
        try:
            class_uid = int(event.get("class_uid") or 0)
        except (TypeError, ValueError):
            continue
        cloud_ctx = _extract_cloud_context(event)
        if class_uid == OCSF_CLASS_VULNERABILITY:
            _handle_vuln_event(event, filename, cloud_ctx, config, project_id, nodes_by_id, edges)
        elif class_uid == OCSF_CLASS_COMPLIANCE:
            _handle_compliance_event(event, filename, cloud_ctx, config, project_id, nodes_by_id, edges)
    return list(nodes_by_id.values()), edges


class OcsfCollector:
    """Read-only collector for OCSF 2002 (Vulnerability) and 2003 (Compliance) JSON/JSONL."""

    layer: ControlLayer = ControlLayer.HOST

    def health_check(self, config: DataSourceConfig) -> CollectorHealth:
        loc = Path(config.location) if config.location else None
        ok = loc is not None and loc.exists()
        msg = f"OCSF export readable at {loc}" if ok else f"OCSF source location not found: {config.location!r}"
        return CollectorHealth(source_id=config.source_id, ok=ok, message=msg, mode=ConnectorMode(config.mode))

    def collect(
        self,
        config: DataSourceConfig,
        project_id: str = "default",
    ) -> tuple[list[SecurityNode], list[SecurityEdge]]:
        nodes: list[SecurityNode] = []
        edges: list[SecurityEdge] = []
        for file_path in discover_files([Path(config.location)], suffixes=(".json", ".jsonl", ".ndjson")):
            n, e = parse_ocsf_events(
                _load_ocsf_events(file_path),
                filename=file_path.name,
                config=config,
                project_id=project_id,
            )
            nodes.extend(n)
            edges.extend(e)
        return nodes, edges


__all__ = [
    "OCSF_CLASS_COMPLIANCE",
    "OCSF_CLASS_VULNERABILITY",
    "OcsfCollector",
    "_extract_resource_id",
    "parse_ocsf_events",
]
