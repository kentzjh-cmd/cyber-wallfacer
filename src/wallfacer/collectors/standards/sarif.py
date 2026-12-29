"""SARIF 2.1.0 multi-vendor standard adapter (CodeQL, Semgrep, Snyk Code, Defender DevOps)."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

from wallfacer.collectors import CollectorHealth
from wallfacer.collectors._io import discover_files, safe_read_json
from wallfacer.collectors.code_builder import CodeGraphBuilder, RawSink
from wallfacer.models import (
    ConnectorMode,
    ControlLayer,
    DataSourceConfig,
    SecurityEdge,
    SecurityNode,
)
from wallfacer.paths import canonicalize_uri, finding_fingerprint, sink_node_id
from wallfacer.vulns import classify_vuln_type, extract_cwes

_SARIF_WEBROOT_PREFIXES = ("htdocs/", "www/", "public/", "webroot/")
_SARIF_NOISE_SEGMENTS = (
    "/template/",
    "/templates/",
    "/modulebuilder/template/",
    "/fixtures/",
    "/examples/",
)


def _is_sarif_template_noise(uri: str) -> bool:
    norm = "/" + uri.strip().replace("\\", "/").lstrip("/").lower()
    return any(seg in norm for seg in _SARIF_NOISE_SEGMENTS)


def _derive_sarif_route_hint(uri: str) -> str:
    """Derive a best-effort web route hint from a relative SARIF URI without language parsing."""
    norm = uri.strip().replace("\\", "/")
    if not norm or _is_sarif_template_noise(norm):
        return ""
    lower = norm.lower()
    if ".class." in lower or ".lib." in lower or ".inc." in lower:
        return ""
    for prefix in _SARIF_WEBROOT_PREFIXES:
        idx = lower.find(prefix)
        if idx >= 0:
            rel = norm[idx + len(prefix) :].lstrip("/")
            if rel:
                return "/" + rel
    return ""


def _index_run_rules(run: Mapping[str, Any]) -> tuple[dict[str, dict[str, Any]], list[dict[str, Any]]]:
    """Index rules from ``tool.driver.rules`` and ``tool.extensions[].rules``."""
    tool = run.get("tool") or {}
    if not isinstance(tool, Mapping):
        return {}, []
    rules_by_id: dict[str, dict[str, Any]] = {}
    driver = tool.get("driver") or {}
    driver_rules: list[dict[str, Any]] = []
    if isinstance(driver, Mapping):
        raw_driver_rules = driver.get("rules") or []
        if isinstance(raw_driver_rules, list):
            for rule in raw_driver_rules:
                if isinstance(rule, dict):
                    driver_rules.append(rule)
                    if rule.get("id"):
                        rules_by_id[str(rule["id"])] = rule
    extensions = tool.get("extensions") or []
    if isinstance(extensions, list):
        for ext in extensions:
            if not isinstance(ext, Mapping):
                continue
            ext_rules = ext.get("rules") or []
            if isinstance(ext_rules, list):
                for rule in ext_rules:
                    if isinstance(rule, dict) and rule.get("id"):
                        rules_by_id.setdefault(str(rule["id"]), rule)
    return rules_by_id, driver_rules


def _normalize_partial_fingerprints(raw: Any) -> dict[str, str]:
    if not isinstance(raw, Mapping):
        return {}
    return {
        str(k).strip(): str(v).strip()
        for k, v in raw.items()
        if str(k).strip() and str(v).strip()
    }


def _resolve_rule_meta(
    res: Mapping[str, Any],
    rule_id: str,
    rules_by_id: Mapping[str, dict[str, Any]],
    driver_rules: Sequence[dict[str, Any]],
) -> dict[str, Any]:
    if rule_id in rules_by_id:
        return rules_by_id[rule_id]
    rule_idx = res.get("ruleIndex")
    if isinstance(rule_idx, int) and 0 <= rule_idx < len(driver_rules):
        return driver_rules[rule_idx]
    rule_ref = res.get("rule")
    if isinstance(rule_ref, Mapping):
        ref_idx = rule_ref.get("index")
        if isinstance(ref_idx, int) and 0 <= ref_idx < len(driver_rules):
            return driver_rules[ref_idx]
        ref_id = str(rule_ref.get("id") or "")
        if ref_id in rules_by_id:
            return rules_by_id[ref_id]
    return {}


def discover_sarif_files(config: DataSourceConfig) -> list[Path]:
    """Discover SARIF JSON files under ``config.location`` via confined collector I/O."""
    if not config.location:
        return []
    loc = Path(config.location)
    if loc.is_file():
        return [loc]
    if not loc.is_dir():
        return []
    files = discover_files(
        [loc],
        suffixes=(".json", ".sarif"),
        predicate=lambda p: p.suffix == ".sarif" or "sarif" in p.name.lower(),
    )
    return sorted(files, key=lambda p: (0 if p.suffix == ".json" else 1, str(p)))


def parse_sarif_data(
    data: Mapping[str, Any],
    *,
    source_name: str = "semgrep.sarif.json",
    project_id: str = "default",
    default_service: str = "",
    repo_ids: Sequence[str] = (),
    repo_roots: Sequence[Path] = (),
) -> tuple[list[SecurityNode], list[SecurityEdge], list[tuple[SecurityNode, str, int]]]:
    """Normalize an in-memory SARIF 2.1.0 payload into graph nodes, edges, and sinks."""
    builder = CodeGraphBuilder(project_id)
    sinks: list[tuple[SecurityNode, str, int]] = []
    for run in data.get("runs") or []:
        if not isinstance(run, Mapping):
            continue
        rules_by_id, driver_rules = _index_run_rules(run)
        tool = run.get("tool") or {}
        driver = tool.get("driver", {}) if isinstance(tool, Mapping) else {}
        if not isinstance(driver, Mapping):
            driver = {}
        ruleset = str(driver.get("name") or "sarif")
        ruleset_version = str(
            driver.get("semanticVersion") or driver.get("version") or "unknown"
        )
        for idx, res in enumerate(run.get("results") or [], start=1):
            if not isinstance(res, Mapping):
                continue
            rule_id = str(res.get("ruleId") or f"rule-{idx}")
            rule_meta = _resolve_rule_meta(res, rule_id, rules_by_id, driver_rules)
            if not res.get("ruleId") and rule_meta.get("id"):
                rule_id = str(rule_meta["id"])
            msg_obj = res.get("message") or {}
            msg = str((msg_obj.get("text") if isinstance(msg_obj, Mapping) else None) or rule_id)
            props = dict(res.get("properties") or {}) if isinstance(res.get("properties"), Mapping) else {}
            locs = res.get("locations") or []
            first_loc = locs[0] if locs and isinstance(locs[0], Mapping) else {}
            phys = first_loc.get("physicalLocation") or {}
            art_loc = phys.get("artifactLocation") or {} if isinstance(phys, Mapping) else {}
            raw_uri = str(
                (art_loc.get("uri") if isinstance(art_loc, Mapping) else None) or "unknown.py"
            )
            uri = canonicalize_uri(raw_uri, repo_ids, repo_roots=repo_roots)
            region = phys.get("region") or {} if isinstance(phys, Mapping) else {}
            line = int((region.get("startLine") if isinstance(region, Mapping) else None) or 1)
            end_line = int((region.get("endLine") if isinstance(region, Mapping) else None) or line)
            rule_props = (
                dict(rule_meta.get("properties") or {})
                if isinstance(rule_meta.get("properties"), Mapping)
                else {}
            )
            cwes = extract_cwes(props, rule_props, rule_meta)
            vuln_type, vuln_type_raw = classify_vuln_type(
                rule_id, msg, cwes, props.get("vuln_type")
            )
            finding_key = finding_fingerprint(uri, line, end_line)
            sink_id = str(props.get("node_id") or sink_node_id(finding_key, vuln_type))
            partial_fps = _normalize_partial_fingerprints(res.get("partialFingerprints"))
            added = builder.add_sink(
                RawSink(
                    sink_id=sink_id,
                    rule_id=rule_id,
                    name=str(props.get("sink_name") or rule_id),
                    vuln_type=vuln_type,
                    vuln_type_raw=vuln_type_raw,
                    file=uri,
                    line=line,
                    end_line=end_line,
                    finding_key=finding_key,
                    message=msg,
                    source_name=f"sarif:{source_name}",
                    service=str(props.get("service") or default_service),
                    cwes=cwes or props.get("cwe") or rule_props.get("cwe", []),
                    ruleset=ruleset,
                    ruleset_version=ruleset_version,
                    route_hint=_derive_sarif_route_hint(uri),
                    is_template_noise=_is_sarif_template_noise(uri),
                    explicit_node_id=bool(props.get("node_id")),
                    partial_fingerprints=partial_fps or None,
                )
            )
            if added is not None:
                sinks.append(added)
    nodes, edges = builder.build()
    return nodes, edges, sinks


class SarifCollector:
    """Standalone read-only collector for multi-vendor SARIF 2.1.0 reports."""

    layer: ControlLayer = ControlLayer.CODE

    def health_check(self, config: DataSourceConfig) -> CollectorHealth:
        loc = Path(config.location) if config.location else None
        if loc is not None and loc.exists():
            return CollectorHealth(
                source_id=config.source_id,
                ok=True,
                message=f"SARIF report readable at {loc}",
                mode=ConnectorMode(config.mode),
            )
        return CollectorHealth(
            source_id=config.source_id,
            ok=False,
            message=f"SARIF source location not found: {config.location!r}",
            mode=ConnectorMode(config.mode),
        )

    def collect(
        self,
        config: DataSourceConfig,
        project_id: str = "default",
    ) -> tuple[list[SecurityNode], list[SecurityEdge]]:
        default_service = str(config.options.get("service") or "")
        repo_roots = [
            Path(str(raw))
            for raw in config.options.get("repo_paths", [])
            if str(raw).strip()
        ]
        repo_ids: list[str] = []
        for root in repo_roots:
            if root.name and root.name not in repo_ids:
                repo_ids.append(root.name)
        nodes: list[SecurityNode] = []
        edges: list[SecurityEdge] = []
        for sarif_file in discover_sarif_files(config):
            data = safe_read_json(sarif_file)
            if not isinstance(data, Mapping):
                continue
            sarif_nodes, sarif_edges, _ = parse_sarif_data(
                data,
                source_name=sarif_file.name,
                project_id=project_id,
                default_service=default_service,
                repo_ids=repo_ids,
                repo_roots=repo_roots,
            )
            nodes.extend(sarif_nodes)
            edges.extend(sarif_edges)
        return nodes, edges


__all__ = [
    "SarifCollector",
    "_derive_sarif_route_hint",
    "_is_sarif_template_noise",
    "discover_sarif_files",
    "parse_sarif_data",
]
