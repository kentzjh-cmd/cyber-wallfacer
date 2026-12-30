"""Four-axis persistent AssetManifest and deterministic ChangeSet for incremental scans."""

from __future__ import annotations

import hashlib
import json
import os
import tempfile
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from wallfacer.guardrails.confinement import confined_file_fingerprint, normalize_roots
from wallfacer.models import ControlLayer, GraphProvenance, NodeType, SecurityNode, WorkspaceConfig
from wallfacer.paths import semantic_asset_fingerprint

MANIFEST_SCHEMA_VERSION = 1
ASSET_MANIFEST_FILENAME = "asset_manifest.json"
RUN_GRAPH_SNAPSHOT_NAME = "graph_snapshot.json"
VALID_BASELINE_TERMINATIONS: frozenset[str] = frozenset({"completed", "fsm_converged"})

_SEVERITY_RANK = {"UNKNOWN": 0, "NONE": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
_SKIP_DIRS = frozenset({".git", "node_modules", "vendor", "__pycache__", ".venv", "venv", "dist", "build", "runs", "target", ".gradle", "out"})
_CODE_EXTS = frozenset({".py", ".go", ".js", ".jsx", ".ts", ".tsx", ".java", ".kt", ".php", ".rb", ".rs", ".cs", ".c", ".cpp", ".h", ".jsp"})
_CONFIG_EXTS = frozenset({".yml", ".yaml", ".json", ".toml", ".ini", ".cfg", ".conf", ".xml", ".properties", ".tf", ".tfvars", ".hcl", ".tfstate"})
_LANG_PKG_CLASSES = frozenset({"lang-pkgs", "language", "dependency", "library"})
_LANG_PKG_TYPES = frozenset({"pip", "python-pkg", "poetry", "pipenv", "gomod", "npm", "yarn", "pnpm", "jar", "pom", "gradle"})
_RULE_NODE_KIND = {
    NodeType.WAF_RULE: "waf",
    NodeType.WAF_POLICY: "waf",
    NodeType.EDR_POLICY: "edr",
    NodeType.IAM_ROLE: "iam",
    NodeType.CLOUD_RESOURCE: "sg",
}
_DEP_TARGET_HINTS = ("requirements.txt", "pyproject.toml", "go.mod", "package-lock.json", "pom.xml", "yarn.lock")
_REPORT_PROVIDERS = frozenset({"trivy", "grype", "qualys", "defender", "sarif", "semgrep-sarif", "cyclonedx", "ocsf"})
_RULE_SEMANTIC_ATTRS: frozenset[str] = frozenset({
    "policy_id", "rule_id", "action", "mode", "enforcement_mode", "enabled",
    "service", "scope_path", "rule_count", "phase", "pattern", "regex",
    "operator", "variables", "severity", "tags", "msg", "target", "source_id",
    "role_name", "arn", "actions", "permissions", "policies", "trust_policy",
    "assume_role_policy", "is_admin", "privileged", "resource", "effect", "principal",
    "resource_type", "kind", "ingress", "egress", "rules", "cidr", "cidrs",
    "port", "ports", "protocol", "direction", "public", "exposed", "host",
})
_MAX_FILES_PER_ROOT = 2000


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def atomic_write_json(path: Path, payload: Mapping[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(payload, handle, indent=2, sort_keys=True, ensure_ascii=False)
            handle.write("\n")
        os.replace(tmp_name, path)
    except BaseException:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def _vuln_category(attrs: Mapping[str, Any]) -> str:
    pkg_class = str(attrs.get("pkg_class") or "").strip().lower()
    pkg_type = str(attrs.get("pkg_type") or "").strip().lower()
    target = str(attrs.get("target") or "").strip().lower()
    if pkg_class in _LANG_PKG_CLASSES or pkg_type in _LANG_PKG_TYPES or any(h in target for h in _DEP_TARGET_HINTS):
        return "dependency"
    return "system"


def _vuln_semantic_fp(
    *, cve_id: str, category: str, package_name: str, installed_version: str,
    fixed_version: str, severity: str, pkg_class: str, kev: bool,
) -> str:
    """Whitelist-only semantic hash immune to scanner timestamp/version noise."""
    canonical = {
        "cve_id": cve_id.strip().upper(),
        "category": category.strip().lower(),
        "package_name": package_name.strip(),
        "installed_version": installed_version.strip(),
        "fixed_version": fixed_version.strip(),
        "severity": severity.strip().upper(),
        "pkg_class": pkg_class.strip().lower(),
        "kev": bool(kev),
    }
    return hashlib.sha256(json.dumps(canonical, sort_keys=True, ensure_ascii=False).encode("utf-8")).hexdigest()[:16]


def _normalize_verdict(raw: str) -> str:
    val = str(raw or "").strip().lower()
    if val in ("reachable_in_code", "runtime_precondition_met", "reachable"):
        return "reachable"
    if val in ("unused_in_code", "unreachable"):
        return "unreachable"
    if val in ("mitigated_by_runtime", "not_exposed"):
        return "not_exposed"
    return ""


@dataclass(frozen=True, slots=True)
class FileAssetEntry:
    path: str
    kind: str  # "code" | "config"
    sha256: str
    size: int
    node_ids: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {"path": self.path, "kind": self.kind, "sha256": self.sha256, "size": self.size, "node_ids": list(self.node_ids)}

    @classmethod
    def from_dict(cls, d: Mapping[str, Any]) -> FileAssetEntry:
        return cls(
            str(d.get("path") or ""),
            str(d.get("kind") or "code"),
            str(d.get("sha256") or ""),
            int(d.get("size") or 0),
            tuple(str(n) for n in (d.get("node_ids") or ())),
        )


@dataclass(frozen=True, slots=True)
class RuleAssetEntry:
    rule_id: str
    rule_kind: str  # "waf" | "edr" | "iam" | "sg"
    semantic_fp: str
    source_file: str = ""
    node_ids: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "rule_kind": self.rule_kind,
            "semantic_fp": self.semantic_fp,
            "source_file": self.source_file,
            "node_ids": list(self.node_ids),
        }

    @classmethod
    def from_dict(cls, d: Mapping[str, Any]) -> RuleAssetEntry:
        return cls(
            str(d.get("rule_id") or ""),
            str(d.get("rule_kind") or "waf"),
            str(d.get("semantic_fp") or ""),
            str(d.get("source_file") or ""),
            tuple(str(n) for n in (d.get("node_ids") or ())),
        )


@dataclass(frozen=True, slots=True)
class VulnAssetEntry:
    vuln_key: str  # canonical: cve_id@pkg@ver@workload
    cve_id: str
    category: str  # "dependency" | "system"
    package_name: str
    installed_version: str
    fixed_version: str
    severity: str
    semantic_fp: str
    last_verdict: str = ""  # "reachable" | "unreachable" | "not_exposed" | ""
    node_id: str = ""
    source_file: str = ""
    kev: bool = False
    pkg_class: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "vuln_key": self.vuln_key, "cve_id": self.cve_id, "category": self.category,
            "package_name": self.package_name, "installed_version": self.installed_version,
            "fixed_version": self.fixed_version, "severity": self.severity, "semantic_fp": self.semantic_fp,
            "last_verdict": self.last_verdict, "node_id": self.node_id, "source_file": self.source_file,
            "kev": self.kev, "pkg_class": self.pkg_class,
        }

    @classmethod
    def from_dict(cls, d: Mapping[str, Any]) -> VulnAssetEntry:
        return cls(
            str(d.get("vuln_key") or ""), str(d.get("cve_id") or ""), str(d.get("category") or "system"),
            str(d.get("package_name") or ""), str(d.get("installed_version") or ""), str(d.get("fixed_version") or ""),
            str(d.get("severity") or "UNKNOWN"), str(d.get("semantic_fp") or ""), str(d.get("last_verdict") or ""),
            str(d.get("node_id") or ""), str(d.get("source_file") or ""), bool(d.get("kev", False)), str(d.get("pkg_class") or ""),
        )


@dataclass(frozen=True, slots=True)
class AssetManifest:
    schema_version: int
    run_id: str
    project_id: str
    created_at: str
    code: dict[str, FileAssetEntry] = field(default_factory=dict)
    config: dict[str, FileAssetEntry] = field(default_factory=dict)
    rules: dict[str, RuleAssetEntry] = field(default_factory=dict)
    vulnerabilities: dict[str, VulnAssetEntry] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version, "run_id": self.run_id,
            "project_id": self.project_id, "created_at": self.created_at,
            "code": {k: v.to_dict() for k, v in sorted(self.code.items())},
            "config": {k: v.to_dict() for k, v in sorted(self.config.items())},
            "rules": {k: v.to_dict() for k, v in sorted(self.rules.items())},
            "vulnerabilities": {k: v.to_dict() for k, v in sorted(self.vulnerabilities.items())},
        }

    @classmethod
    def from_dict(cls, d: Mapping[str, Any]) -> AssetManifest:
        return cls(
            int(d.get("schema_version") or 0), str(d.get("run_id") or ""),
            str(d.get("project_id") or ""), str(d.get("created_at") or ""),
            code={k: FileAssetEntry.from_dict(v) for k, v in (d.get("code") or {}).items() if isinstance(v, Mapping)},
            config={k: FileAssetEntry.from_dict(v) for k, v in (d.get("config") or {}).items() if isinstance(v, Mapping)},
            rules={k: RuleAssetEntry.from_dict(v) for k, v in (d.get("rules") or {}).items() if isinstance(v, Mapping)},
            vulnerabilities={k: VulnAssetEntry.from_dict(v) for k, v in (d.get("vulnerabilities") or {}).items() if isinstance(v, Mapping)},
        )


@dataclass(frozen=True, slots=True)
class AxisDiff:
    added: tuple[str, ...] = ()
    modified: tuple[str, ...] = ()
    removed: tuple[str, ...] = ()

    @property
    def is_empty(self) -> bool:
        return not (self.added or self.modified or self.removed)

    def to_dict(self) -> dict[str, list[str]]:
        return {"added": list(self.added), "modified": list(self.modified), "removed": list(self.removed)}


@dataclass(frozen=True, slots=True)
class ChangeSet:
    base_run_id: str
    code: AxisDiff
    config: AxisDiff
    rules: AxisDiff
    vulnerabilities: AxisDiff
    upgraded_vulns: tuple[str, ...] = ()

    @property
    def is_empty(self) -> bool:
        return self.code.is_empty and self.config.is_empty and self.rules.is_empty and self.vulnerabilities.is_empty

    def to_dict(self) -> dict[str, Any]:
        return {
            "base_run_id": self.base_run_id, "is_empty": self.is_empty,
            "code": self.code.to_dict(), "config": self.config.to_dict(),
            "rules": self.rules.to_dict(), "vulnerabilities": self.vulnerabilities.to_dict(),
            "upgraded_vulns": list(self.upgraded_vulns),
        }


def _collect_roots(ws: WorkspaceConfig) -> tuple[tuple[Path, ...], list[Path], list[Path]]:
    root_dir = Path(ws.root_dir).resolve()
    code_list: list[Path] = []
    cfg_list: list[Path] = []
    seen_code: set[Path] = set()
    seen_cfg: set[Path] = set()

    def _add(raw: str, bucket: list[Path], seen: set[Path]) -> None:
        s = str(raw or "").strip()
        if not s:
            return
        p = Path(s)
        rp = p.resolve() if p.is_absolute() else (root_dir / p).resolve()
        if rp.exists() and rp not in seen:
            seen.add(rp)
            bucket.append(rp)

    for raw in ws.repo_paths:
        _add(raw, code_list, seen_code)
    for src in ws.sources:
        for raw in src.options.get("repo_paths", ()):
            _add(raw, code_list, seen_code)
        if src.layer == ControlLayer.CODE:
            _add(src.location, code_list, seen_code)
        elif src.layer in (ControlLayer.WAF, ControlLayer.EDR):
            continue
        elif str(getattr(src, "provider", "") or "").strip().lower() not in _REPORT_PROVIDERS:
            _add(src.location, cfg_list, seen_cfg)
    return normalize_roots(root_dir, (*code_list, *cfg_list)), code_list, cfg_list


def _walk_files(targets: Sequence[Path], exts: frozenset[str]) -> list[Path]:
    found: list[Path] = []
    seen: set[Path] = set()
    for base in targets:
        if len(found) >= _MAX_FILES_PER_ROOT:
            break
        for cand in ([base] if base.is_file() else sorted(base.rglob("*"))):
            if len(found) >= _MAX_FILES_PER_ROOT:
                break
            name = cand.name
            is_secret_env = name == ".env" or (name.startswith(".env.") and not name.endswith(".example"))
            if not cand.is_file() or cand in seen or is_secret_env or any(p in _SKIP_DIRS for p in cand.parts):
                continue
            if base.is_dir() and cand.suffix.lower() not in exts:
                continue
            seen.add(cand)
            found.append(cand)
    return found


def _build_assessment_map(cve_assessments: Sequence[Any] | Mapping[str, str] | None) -> dict[str, str]:
    if cve_assessments is None:
        return {}
    if isinstance(cve_assessments, Mapping):
        return {str(k): _normalize_verdict(str(v)) for k, v in cve_assessments.items()}
    return {
        str(getattr(item, "cve_node_id", "") or ""): _normalize_verdict(str(getattr(item, "reachability_status", "") or ""))
        for item in cve_assessments
        if getattr(item, "cve_node_id", "")
    }


def _scan_file_entries(
    roots: tuple[Path, ...], targets: Sequence[Path], exts: frozenset[str], kind: str, node_ids_by_path: Mapping[str, list[str]],
) -> dict[str, FileAssetEntry]:
    entries: dict[str, FileAssetEntry] = {}
    for cand in _walk_files(targets, exts):
        canonical, fp = confined_file_fingerprint(roots, str(cand))
        if canonical and fp:
            entries[canonical] = FileAssetEntry(canonical, kind, fp, cand.stat().st_size, tuple(sorted(set(node_ids_by_path.get(canonical, ())))))
    return entries


def build_asset_manifest(
    ws: WorkspaceConfig, store: Any, *, run_id: str = "",
    cve_assessments: Sequence[Any] | Mapping[str, str] | None = None,
) -> AssetManifest:
    """Build a deterministic 4-axis ``AssetManifest`` from workspace files and graph state."""
    roots, code_targets, cfg_targets = _collect_roots(ws)
    nodes: list[SecurityNode] = list(store.list_nodes(project_id=ws.project_id)) if store is not None else []
    node_ids_by_path: dict[str, list[str]] = {}
    for node in nodes:
        raw_file = str(
            node.attributes.get("file")
            or node.attributes.get("file_path")
            or node.attributes.get("hint_file")
            or node.attributes.get("config_file")
            or ""
        ).strip()
        if raw_file:
            canon, _ = confined_file_fingerprint(roots, raw_file)
            node_ids_by_path.setdefault(canon or raw_file.replace("\\", "/").removeprefix("./"), []).append(node.node_id)

    verdict_map = _build_assessment_map(cve_assessments)
    node_types = {n.node_id: n.node_type for n in nodes}
    workload_map: dict[str, str] = {}
    if store is not None and callable(getattr(store, "list_edges", None)):
        for edge in store.list_edges(project_id=ws.project_id):
            rel = edge.relation.value if hasattr(edge.relation, "value") else str(edge.relation)
            if rel == "HAS_VULNERABILITY" and node_types.get(edge.source_id) in (NodeType.CONTAINER, NodeType.HOST):
                workload_map[edge.target_id] = edge.source_id

    code_entries = _scan_file_entries(roots, code_targets, _CODE_EXTS, "code", node_ids_by_path)
    config_entries = _scan_file_entries(roots, cfg_targets, _CONFIG_EXTS, "config", node_ids_by_path)
    rule_entries: dict[str, RuleAssetEntry] = {}
    vuln_entries: dict[str, VulnAssetEntry] = {}

    for node in sorted(nodes, key=lambda n: n.node_id):
        rule_kind = _RULE_NODE_KIND.get(node.node_type)
        if rule_kind is not None and node.node_type == NodeType.CLOUD_RESOURCE:
            rk = str(node.attributes.get("resource_type") or node.attributes.get("kind") or "").lower()
            if not any(tok in rk for tok in ("security_group", "sg", "network_policy", "firewall", "ingress", "acl")):
                rule_kind = None
        if rule_kind is not None and node.provenance != GraphProvenance.COLLECTOR:
            node_attrs = node.attributes or {}
            is_collector_origin = bool(node_attrs.get("collected_at") or node_attrs.get("collection_mode")) or (
                str(node_attrs.get("detector") or "").strip().lower() == "deterministic-collector"
            )
            if not is_collector_origin:
                continue
        if rule_kind is not None:
            rule_attrs = {k: v for k, v in (node.attributes or {}).items() if k in _RULE_SEMANTIC_ATTRS}
            sem_fp = semantic_asset_fingerprint(node.node_type.value, node.layer.value, rule_attrs)
            src = str(node.attributes.get("file") or node.attributes.get("config_file") or "").strip()
            if src:
                src = confined_file_fingerprint(roots, src)[0] or src
            rule_entries[node.node_id] = RuleAssetEntry(node.node_id, rule_kind, sem_fp, src, (node.node_id,))
        elif node.node_type == NodeType.VULNERABILITY and not node.node_id.startswith("vuln:sink"):
            attrs = node.attributes or {}
            cve_id = str(attrs.get("cve_id") or "").strip().upper()
            if not cve_id:
                continue
            cat = _vuln_category(attrs)
            pkg = str(attrs.get("pkg") or attrs.get("package") or attrs.get("package_name") or "").strip()
            inst = str(attrs.get("installed_version") or "").strip()
            fixed = str(attrs.get("fixed_version") or "").strip()
            sev = str(attrs.get("severity") or "UNKNOWN").strip().upper()
            pcls = str(attrs.get("pkg_class") or "").strip().lower()
            kev = bool(attrs.get("kev") or attrs.get("in_kev") or False)
            vkey = f"{cve_id}@{pkg}@{inst}@{workload_map.get(node.node_id, '')}"
            sfp = _vuln_semantic_fp(
                cve_id=cve_id,
                category=cat,
                package_name=pkg,
                installed_version=inst,
                fixed_version=fixed,
                severity=sev,
                pkg_class=pcls,
                kev=kev,
            )
            verdict = verdict_map.get(node.node_id) or _normalize_verdict(str(attrs.get("reachability_status") or attrs.get("last_verdict") or ""))
            vuln_entries[vkey] = VulnAssetEntry(
                vkey,
                cve_id,
                cat,
                pkg,
                inst,
                fixed,
                sev,
                sfp,
                verdict,
                node.node_id,
                str(attrs.get("target") or attrs.get("file") or "").strip(),
                kev,
                pcls,
            )

    return AssetManifest(MANIFEST_SCHEMA_VERSION, run_id, ws.project_id, _utc_now_iso(), code_entries, config_entries, rule_entries, vuln_entries)


def save_asset_manifest(manifest: AssetManifest, run_dir: str | Path) -> Path:
    target = Path(run_dir) / ASSET_MANIFEST_FILENAME
    atomic_write_json(target, manifest.to_dict())
    return target


def load_asset_manifest(run_dir_or_path: str | Path) -> AssetManifest | None:
    raw = Path(run_dir_or_path)
    path = raw if raw.name == ASSET_MANIFEST_FILENAME else raw / ASSET_MANIFEST_FILENAME
    if not path.is_file():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if not isinstance(data, Mapping) or int(data.get("schema_version") or 0) != MANIFEST_SCHEMA_VERSION:
        return None
    return AssetManifest.from_dict(data)


def _diff_axis(prev: Mapping[str, Any], curr: Mapping[str, Any], fp_attr: str) -> AxisDiff:
    pk, ck = set(prev), set(curr)
    return AxisDiff(
        added=tuple(sorted(ck - pk)),
        modified=tuple(sorted(k for k in (pk & ck) if getattr(prev[k], fp_attr) != getattr(curr[k], fp_attr))),
        removed=tuple(sorted(pk - ck)),
    )


def diff_manifests(prev: AssetManifest, curr: AssetManifest) -> ChangeSet:
    code_diff = _diff_axis(prev.code, curr.code, "sha256")
    cfg_diff = _diff_axis(prev.config, curr.config, "sha256")
    rule_diff = _diff_axis(prev.rules, curr.rules, "semantic_fp")
    vuln_diff = _diff_axis(prev.vulnerabilities, curr.vulnerabilities, "semantic_fp")
    upgraded = tuple(
        sorted(
            k for k in vuln_diff.modified
            if _SEVERITY_RANK.get(curr.vulnerabilities[k].severity.upper(), 0) > _SEVERITY_RANK.get(prev.vulnerabilities[k].severity.upper(), 0)
            or (not prev.vulnerabilities[k].kev and curr.vulnerabilities[k].kev)
        )
    )
    return ChangeSet(prev.run_id, code_diff, cfg_diff, rule_diff, vuln_diff, upgraded)


def find_latest_baseline_run(
    workspace_root: str | Path, project_id: str, *,
    runs_dir: str | Path | None = None, exclude_run_id: str | None = None,
) -> str | None:
    """Return newest successful run ID carrying a valid manifest and graph snapshot."""
    root = Path(runs_dir) if runs_dir is not None else Path(workspace_root) / "runs"
    if not root.is_dir():
        return None
    candidates: list[tuple[str, str]] = []
    for child in root.iterdir():
        if not child.is_dir() or (exclude_run_id and child.name == exclude_run_id):
            continue
        sp = child / "summary.json"
        if not sp.is_file() or not (child / RUN_GRAPH_SNAPSHOT_NAME).is_file():
            continue
        try:
            summary = json.loads(sp.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        if not isinstance(summary, Mapping) or str(summary.get("termination_reason") or "") not in VALID_BASELINE_TERMINATIONS:
            continue
        ws_info = summary.get("workspace")
        if isinstance(ws_info, Mapping) and str(ws_info.get("project_id") or "") not in ("", project_id):
            continue
        if load_asset_manifest(child) is not None:
            candidates.append((str(summary.get("generated_at") or ""), child.name))
    candidates.sort(reverse=True)
    return candidates[0][1] if candidates else None


__all__ = [
    "ASSET_MANIFEST_FILENAME", "AssetManifest", "AxisDiff", "ChangeSet",
    "FileAssetEntry", "MANIFEST_SCHEMA_VERSION", "RuleAssetEntry",
    "VALID_BASELINE_TERMINATIONS", "VulnAssetEntry", "atomic_write_json",
    "build_asset_manifest", "diff_manifests", "find_latest_baseline_run",
    "load_asset_manifest", "save_asset_manifest",
]
