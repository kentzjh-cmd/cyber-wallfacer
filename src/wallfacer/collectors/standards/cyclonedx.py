"""CycloneDX 1.5+ SBOM & VEX pure-stdlib adapter (Trivy, Syft, Dependency-Track, GitHub SBOM)."""

from __future__ import annotations

import logging
from collections.abc import Mapping
from pathlib import Path
from typing import Any
from urllib.parse import unquote

from wallfacer.collectors import CollectorHealth
from wallfacer.collectors._io import discover_files, safe_read_json_optional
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
_ECOSYSTEM_TO_PKG_META: dict[str, tuple[str, str]] = {
    "pypi": ("lang-pkgs", "pip"),
    "npm": ("lang-pkgs", "npm"),
    "maven": ("lang-pkgs", "jar"),
    "gradle": ("lang-pkgs", "gradle"),
    "golang": ("lang-pkgs", "gomod"),
    "go": ("lang-pkgs", "gomod"),
    "cargo": ("lang-pkgs", "cargo"),
    "nuget": ("lang-pkgs", "nuget"),
    "gem": ("lang-pkgs", "gem"),
    "composer": ("lang-pkgs", "composer"),
    "deb": ("os-pkgs", "debian"),
    "rpm": ("os-pkgs", "redhat"),
    "apk": ("os-pkgs", "alpine"),
    "alpm": ("os-pkgs", "arch"),
}

_SEVERITY_RANK = {"UNKNOWN": 0, "NONE": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}


def _parse_purl(purl: str) -> tuple[str, str, str]:
    """Parse a Package URL into ``(ecosystem, package_name, version)`` using stdlib only."""
    raw = str(purl or "").strip()
    if not raw.startswith("pkg:"):
        return "", "", ""
    body = raw[4:].split("#", 1)[0].split("?", 1)[0]
    if "/" not in body:
        return "", "", ""
    eco_raw, rest = body.split("/", 1)
    ecosystem = eco_raw.strip().lower()
    version = ""
    if "@" in rest:
        path_part, version_part = rest.rsplit("@", 1)
        version = unquote(version_part.strip())
    else:
        path_part = rest
    decoded_parts = [unquote(seg) for seg in path_part.split("/") if seg]
    if not decoded_parts:
        return ecosystem, "", version
    if ecosystem == "maven" and len(decoded_parts) >= 2:
        package_name = f"{'.'.join(decoded_parts[:-1])}:{decoded_parts[-1]}"
    elif ecosystem in ("golang", "go", "npm"):
        package_name = "/".join(decoded_parts)
    else:
        package_name = decoded_parts[-1]
    return ecosystem, package_name, version


def _pkg_meta_for_ecosystem(ecosystem: str) -> tuple[str, str, str]:
    eco = ecosystem.strip().lower()
    if eco in _ECOSYSTEM_TO_PKG_META:
        pkg_class, pkg_type = _ECOSYSTEM_TO_PKG_META[eco]
        category = "dependency" if pkg_class == "lang-pkgs" else "system"
        return pkg_class, pkg_type, category
    return "os-pkgs", eco or "unknown", "system"


def _highest_severity(ratings: Any) -> str:
    if not isinstance(ratings, list):
        return "UNKNOWN"
    best = "UNKNOWN"
    best_rank = 0
    for rating in ratings:
        if not isinstance(rating, Mapping):
            continue
        sev = str(rating.get("severity") or "UNKNOWN").strip().upper()
        rank = _SEVERITY_RANK.get(sev, 0)
        if rank > best_rank:
            best = sev
            best_rank = rank
    return best


def _extract_fixed_version(affect_entry: Mapping[str, Any]) -> str:
    versions = affect_entry.get("versions")
    if not isinstance(versions, list):
        return ""
    for item in versions:
        if not isinstance(item, Mapping):
            continue
        status = str(item.get("status") or "").strip().lower()
        ver = str(item.get("version") or "").strip()
        if status == "unaffected" and ver:
            return ver
    return ""


def _resolve_workload(
    doc: Mapping[str, Any],
    filename: str,
    config: DataSourceConfig,
    project_id: str,
) -> tuple[SecurityNode, str]:
    opts = config.options
    meta = _m if isinstance(_m := doc.get("metadata"), Mapping) else {}
    comp = _c if isinstance(_c := meta.get("component"), Mapping) else {}
    comp_type = str(comp.get("type") or "container").strip().lower()
    comp_name = str(
        opts.get("image")
        or opts.get("host")
        or comp.get("name")
        or opts.get("service")
        or Path(filename).stem
    ).strip()
    is_host = comp_type in ("operating-system", "device", "machine") and not opts.get("image")
    node_type = NodeType.HOST if is_host else NodeType.CONTAINER
    node_id = f"{'host' if is_host else 'ctr'}:{comp_name}"
    attrs: dict[str, Any] = {"scanner": "cyclonedx", "component_type": comp_type}
    if is_host:
        attrs["host"] = str(opts.get("host") or comp_name)
    else:
        attrs["image"] = str(opts.get("image") or comp_name)
    if comp.get("version"):
        attrs["version"] = str(comp["version"])
    if comp.get("purl"):
        attrs["purl"] = str(comp["purl"])
    for opt_key in ("service", "host", "image", "network_scope"):
        val = str(opts.get(opt_key) or "").strip()
        if val:
            attrs[opt_key] = val
    node = SecurityNode(
        node_id=node_id,
        node_type=node_type,
        layer=ControlLayer.HOST,
        name=comp_name,
        attributes=attrs,
        project_id=project_id,
    )
    return node, comp_name


def _index_components(doc: Mapping[str, Any]) -> dict[str, dict[str, str]]:
    indexed: dict[str, dict[str, str]] = {}
    raw_comps = doc.get("components")
    if not isinstance(raw_comps, list):
        return indexed
    for comp in raw_comps:
        if not isinstance(comp, Mapping):
            continue
        bom_ref = str(comp.get("bom-ref") or comp.get("purl") or comp.get("name") or "").strip()
        if not bom_ref:
            continue
        purl = str(comp.get("purl") or "").strip()
        eco, purl_pkg, purl_ver = _parse_purl(purl)
        name = purl_pkg or str(comp.get("name") or "").strip()
        if not eco and comp.get("group") and comp.get("name"):
            name = f"{comp['group']}:{comp['name']}"
        version = str(comp.get("version") or purl_ver or "").strip()
        entry = {
            "bom_ref": bom_ref,
            "purl": purl,
            "ecosystem": eco,
            "package_name": name,
            "version": version,
            "type": str(comp.get("type") or "library").strip().lower(),
        }
        indexed[bom_ref] = entry
        if purl and purl not in indexed:
            indexed[purl] = entry
    return indexed


def parse_cyclonedx_data(
    data: Mapping[str, Any],
    *,
    filename: str,
    config: DataSourceConfig,
    project_id: str = "default",
) -> tuple[list[SecurityNode], list[SecurityEdge]]:
    """Normalize a CycloneDX 1.5+ SBOM/VEX document into workload and vulnerability nodes."""
    workload, workload_name = _resolve_workload(data, filename, config, project_id)
    comp_index = _index_components(data)
    nodes: list[SecurityNode] = [workload]
    edges: list[SecurityEdge] = []
    seen_vuln_ids: set[str] = set()
    opts = config.options
    default_service = str(opts.get("service") or "").strip()

    raw_vulns = data.get("vulnerabilities")
    if not isinstance(raw_vulns, list):
        return nodes, edges

    for vuln in raw_vulns:
        if not isinstance(vuln, Mapping):
            continue
        cve_id = str(vuln.get("id") or "").strip().upper()
        if not cve_id:
            continue
        severity = _highest_severity(vuln.get("ratings"))
        description = str(vuln.get("description") or "").strip()
        analysis = _a if isinstance(_a := vuln.get("analysis"), Mapping) else {}
        vex_state = str(analysis.get("state") or "").strip().lower()
        vex_justification = str(analysis.get("justification") or "").strip().lower()

        affects = vuln.get("affects")
        affect_list = [a for a in affects if isinstance(a, Mapping)] if isinstance(affects, list) else []
        if not affect_list:
            affect_list = [{}]

        for affect in affect_list:
            ref = str(affect.get("ref") or "").strip()
            comp = comp_index.get(ref)
            if comp is not None:
                eco = comp["ecosystem"]
                pkg_name = comp["package_name"]
                installed_ver = comp["version"]
                purl = comp["purl"]
            else:
                eco, pkg_name, installed_ver = _parse_purl(ref)
                purl = ref if ref.startswith("pkg:") else ""
                if not pkg_name:
                    pkg_name = ref
            pkg_class, pkg_type, category = _pkg_meta_for_ecosystem(eco)
            fixed_ver = _extract_fixed_version(affect)
            suffix = f":{pkg_name}" if pkg_name else ""
            v_node_id = f"cve:{workload_name}:{cve_id}{suffix}"
            if v_node_id in seen_vuln_ids:
                continue
            seen_vuln_ids.add(v_node_id)

            attrs: dict[str, Any] = {
                "cve_id": cve_id,
                "pkg": pkg_name,
                "package_name": pkg_name,
                "installed_version": installed_ver,
                "fixed_version": fixed_ver,
                "severity": severity,
                "title": description,
                "pkg_class": pkg_class,
                "pkg_type": pkg_type,
                "category": category,
                "ecosystem": eco,
                "purl": purl,
                "target": filename,
                "scanner": "cyclonedx",
            }
            if default_service:
                attrs["service"] = default_service
            # Anti-hallucination rule: upstream VEX "not_affected" is advisory only;
            # never skip or suppress local code reachability verification.
            if vex_state:
                attrs["upstream_vex_status"] = vex_state
            if vex_justification:
                attrs["upstream_vex_justification"] = vex_justification

            nodes.append(
                SecurityNode(
                    node_id=v_node_id,
                    node_type=NodeType.VULNERABILITY,
                    layer=config.layer,
                    name=cve_id,
                    attributes=attrs,
                    project_id=project_id,
                )
            )
            edges.append(
                SecurityEdge(
                    source_id=workload.node_id,
                    target_id=v_node_id,
                    relation=RelationType.HAS_VULNERABILITY,
                    evidence=(
                        Evidence(
                            source="cyclonedx",
                            location=f"{filename}:{cve_id}",
                            summary=f"{cve_id} ({severity}) in {pkg_name or workload_name}",
                        ),
                    ),
                    origin=EdgeOrigin.DETERMINISTIC,
                    confidence=1.0,
                    project_id=project_id,
                )
            )
    return nodes, edges


class CycloneDxCollector:
    """Read-only collector for CycloneDX 1.5+ SBOM & VEX JSON snapshots."""

    layer: ControlLayer = ControlLayer.HOST

    def health_check(self, config: DataSourceConfig) -> CollectorHealth:
        loc = Path(config.location) if config.location else None
        if loc is not None and loc.exists():
            return CollectorHealth(
                source_id=config.source_id,
                ok=True,
                message=f"CycloneDX SBOM/VEX readable at {loc}",
                mode=ConnectorMode(config.mode),
            )
        return CollectorHealth(
            source_id=config.source_id,
            ok=False,
            message=f"CycloneDX snapshot not found: {config.location!r}",
            mode=ConnectorMode(config.mode),
        )

    def collect(
        self,
        config: DataSourceConfig,
        project_id: str = "default",
    ) -> tuple[list[SecurityNode], list[SecurityEdge]]:
        loc = Path(config.location)
        files = discover_files([loc], suffixes=(".json",))
        nodes: list[SecurityNode] = []
        edges: list[SecurityEdge] = []
        for file_path in files:
            data = safe_read_json_optional(file_path, _LOGGER, "CycloneDX")
            if not isinstance(data, Mapping):
                continue
            n, e = parse_cyclonedx_data(
                data,
                filename=file_path.name,
                config=config,
                project_id=project_id,
            )
            nodes.extend(n)
            edges.extend(e)
        return nodes, edges


__all__ = ["CycloneDxCollector", "_parse_purl", "parse_cyclonedx_data"]
