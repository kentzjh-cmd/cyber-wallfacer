"""Dynamic workspace source and endpoint auto-discovery."""

from __future__ import annotations

import json
import os
import re
from pathlib import Path

from wallfacer.models import (
    ConnectorMode,
    ConnectorStatus,
    ControlLayer,
    DataSourceConfig,
    VerificationConfig,
    WorkspaceConfig,
)

_SKIP_DIRS = frozenset(
    {
        ".git",
        ".venv",
        "venv",
        "node_modules",
        "dist",
        "build",
        "__pycache__",
        "runs",
        "state",
        ".lab",
    }
)


def _iter_workspace_files(root: Path, *, max_depth: int = 4) -> list[Path]:
    """Walk ``root`` while pruning build/vendor/runtime directories."""
    results: list[Path] = []
    root_resolved = root.resolve()
    for dirpath, dirnames, filenames in os.walk(root_resolved):
        rel = Path(dirpath).relative_to(root_resolved)
        depth = 0 if rel == Path(".") else len(rel.parts)
        dirnames[:] = sorted(
            d
            for d in dirnames
            if d not in _SKIP_DIRS and not d.startswith(".")
        )
        if depth >= max_depth:
            dirnames[:] = []
        for fname in sorted(filenames):
            if fname.startswith("."):
                continue
            results.append(Path(dirpath) / fname)
    return results


_SOURCE_EXTENSIONS = frozenset({".py", ".ts", ".tsx", ".js", ".jsx", ".go", ".java"})
_NON_APP_TOP_DIRS = frozenset(
    {"sources", "probes", "waf", "edr", "cloud", "baseline", "docs", "tests", "test"}
)


def _detect_repo_paths(root: Path, files: list[Path] | None = None) -> list[str]:
    repo_paths: list[str] = []
    repos_dir = root / "repos"
    if repos_dir.is_dir():
        for child in sorted(repos_dir.iterdir()):
            if child.is_dir() and not child.name.startswith("."):
                repo_paths.append(child.relative_to(root).as_posix())
    if not repo_paths:
        code_markers = (
            "package.json",
            "pyproject.toml",
            "requirements.txt",
            "go.mod",
            "pom.xml",
            "build.gradle",
            "build.gradle.kts",
        )
        for marker in code_markers:
            if (root / marker).is_file():
                repo_paths.append(".")
                break
        if not repo_paths and any(
            (root / d).is_dir()
            for d in ("src", "routes", "app", "cmd", "pkg", "api", "backend", "server")
        ):
            repo_paths.append(".")
        if not repo_paths and files:
            root_resolved = root.resolve()
            for p in files:
                if p.suffix.lower() not in _SOURCE_EXTENSIONS:
                    continue
                try:
                    rel_parts = p.resolve().relative_to(root_resolved).parts
                except ValueError:
                    continue
                if len(rel_parts) > 1 and rel_parts[0].lower() in _NON_APP_TOP_DIRS:
                    continue
                repo_paths.append(".")
                break
    return repo_paths


def _propose_crown_jewel_candidates(files: list[Path], root: Path) -> list[str]:
    """Propose Crown Jewel candidates from explicit cloud snapshot metadata."""
    candidates: set[str] = set()
    root_resolved = root.resolve()
    for path in files:
        if path.suffix != ".json":
            continue
        lower_name = path.name.lower()
        lower_parent = path.parent.name.lower()
        if "cloud" not in lower_parent and "cloud" not in lower_name and not any(
            token in lower_name for token in ("infra", "topology", "resource")
        ):
            continue
        try:
            parsed = json.loads(path.read_text(encoding="utf-8", errors="ignore"))
        except (OSError, json.JSONDecodeError):
            continue
        if not isinstance(parsed, dict):
            continue
        try:
            path.relative_to(root_resolved)
        except ValueError:
            continue
        raw_jewels = parsed.get("crown_jewels", [])
        if isinstance(raw_jewels, list):
            for item in raw_jewels:
                if isinstance(item, dict):
                    nid = str(item.get("node_id") or item.get("id") or "").strip()
                else:
                    nid = str(item).strip()
                if nid:
                    candidates.add(nid)
        for key in ("resources", "cloud_resources"):
            raw_resources = parsed.get(key, [])
            if not isinstance(raw_resources, list):
                continue
            for item in raw_resources:
                if not isinstance(item, dict):
                    continue
                sensitivity = str(
                    item.get("sensitivity") or item.get("criticality") or ""
                ).strip().lower()
                if bool(item.get("crown_jewel")) or sensitivity in {
                    "critical",
                    "crown",
                    "crown_jewel",
                }:
                    nid = str(item.get("node_id") or item.get("id") or "").strip()
                    if nid:
                        candidates.add(nid)
    return sorted(candidates)


def discover_workspace(
    root_dir: str | Path,
    *,
    project_id: str = "",
    name: str = "",
    waf_url: str = "",
    target_url: str = "",
    waf_host_header: str = "",
    edr_url: str = "",
    edr_indexer_url: str = "",
) -> WorkspaceConfig:
    """Inspect ``root_dir`` and construct a ``WorkspaceConfig`` without plaintext secrets."""
    root = Path(root_dir).resolve()
    slug = re.sub(r"[^a-z0-9-]+", "-", root.name.lower()).strip("-")
    effective_project_id = project_id.strip() or slug or "wallfacer-project"
    effective_name = name.strip() or root.name or effective_project_id

    files = _iter_workspace_files(root) if root.exists() else []
    repo_paths = _detect_repo_paths(root, files=files)
    sources: list[DataSourceConfig] = []

    # 1. Code / SAST SARIF sources
    sarif_files = [
        p
        for p in files
        if p.name.endswith((".sarif", ".sarif.json"))
    ]
    if sarif_files:
        rel_sarif = sarif_files[0].relative_to(root).as_posix()
        sources.append(
            DataSourceConfig(
                source_id="src-code",
                layer=ControlLayer.CODE,
                provider="semgrep-sarif",
                mode=ConnectorMode.OFFLINE_SNAPSHOT,
                location=rel_sarif,
                status=ConnectorStatus.UNCONFIGURED,
                options={"service": effective_project_id},
            )
        )
    elif repo_paths:
        sources.append(
            DataSourceConfig(
                source_id="src-code",
                layer=ControlLayer.CODE,
                provider="python-ast",
                mode=ConnectorMode.OFFLINE_SNAPSHOT,
                location=repo_paths[0],
                status=ConnectorStatus.UNCONFIGURED,
                options={"service": effective_project_id},
            )
        )

    # 2. WAF / Nginx perimeter rules
    waf_dirs: list[Path] = []
    nginx_files: list[Path] = []
    for p in files:
        if p.suffix == ".conf":
            try:
                head = p.read_text(encoding="utf-8", errors="ignore")[:4096]
            except OSError:
                head = ""
            if "SecRule" in head:
                if p.parent not in waf_dirs:
                    waf_dirs.append(p.parent)
            elif "server_name" in head or "proxy_pass" in head or "location " in head:
                nginx_files.append(p)
        elif p.name == "nginx.conf" or p.name.endswith(".nginx"):
            nginx_files.append(p)

    if waf_dirs:
        rel_waf = waf_dirs[0].relative_to(root).as_posix() or "."
        sources.append(
            DataSourceConfig(
                source_id="src-waf",
                layer=ControlLayer.WAF,
                provider="coraza",
                mode=ConnectorMode.OFFLINE_SNAPSHOT,
                location=rel_waf,
                status=ConnectorStatus.UNCONFIGURED,
                options={"service": effective_project_id, "scope_path": "/"},
            )
        )
    elif nginx_files:
        sources.append(
            DataSourceConfig(
                source_id="src-waf",
                layer=ControlLayer.WAF,
                provider="nginx",
                mode=ConnectorMode.OFFLINE_SNAPSHOT,
                location=nginx_files[0].relative_to(root).as_posix(),
                status=ConnectorStatus.UNCONFIGURED,
                options={"service": effective_project_id, "scope_path": "/"},
            )
        )

    # 3. Host baseline snapshots (Trivy JSON / baseline JSON)
    baseline_files = [
        p
        for p in files
        if p.suffix == ".json"
        and (
            "trivy" in p.name.lower()
            or "baseline" in p.name.lower()
            or "baseline" in p.parent.name.lower()
        )
    ]
    if baseline_files:
        sources.append(
            DataSourceConfig(
                source_id="src-baseline",
                layer=ControlLayer.HOST,
                provider="trivy",
                mode=ConnectorMode.OFFLINE_SNAPSHOT,
                location=baseline_files[0].relative_to(root).as_posix(),
                status=ConnectorStatus.UNCONFIGURED,
                options={"service": effective_project_id},
            )
        )

    # 4. EDR control plane (live Wazuh URL or offline snapshot)
    if edr_url.strip():
        sources.append(
            DataSourceConfig(
                source_id="src-edr",
                layer=ControlLayer.EDR,
                provider="wazuh",
                mode=ConnectorMode.ONLINE_READONLY,
                location="sources/edr/wazuh",
                secret_env_keys=("WAZUH_API_PASSWORD",),
                status=ConnectorStatus.UNCONFIGURED,
                options={
                    "api_base_url": edr_url.strip(),
                    "username": "wazuh-wui",
                    "service": effective_project_id,
                },
            )
        )
    else:
        edr_files = [
            p
            for p in files
            if p.suffix == ".json"
            and (
                "wazuh" in p.name.lower()
                or "edr" in p.name.lower()
                or "edr" in p.parent.name.lower()
            )
        ]
        if edr_files:
            sources.append(
                DataSourceConfig(
                    source_id="src-edr",
                    layer=ControlLayer.EDR,
                    provider="wazuh",
                    mode=ConnectorMode.OFFLINE_SNAPSHOT,
                    location=edr_files[0].relative_to(root).as_posix(),
                    status=ConnectorStatus.UNCONFIGURED,
                    options={"service": effective_project_id},
                )
            )

    # 5. Cloud / IaC sources
    cloud_json_dirs: list[Path] = []
    tf_files: list[Path] = []
    for p in files:
        if p.suffix == ".tf":
            tf_files.append(p)
        elif p.suffix == ".json" and "cloud" in p.parent.name.lower():
            try:
                parsed = json.loads(p.read_text(encoding="utf-8", errors="ignore"))
            except (OSError, json.JSONDecodeError):
                parsed = None
            if isinstance(parsed, dict) and any(
                k in parsed for k in ("resources", "ingresses", "iam_roles", "containers")
            ):
                if p.parent not in cloud_json_dirs:
                    cloud_json_dirs.append(p.parent)

    if cloud_json_dirs:
        sources.append(
            DataSourceConfig(
                source_id="src-cloud",
                layer=ControlLayer.CLOUD,
                provider="json",
                mode=ConnectorMode.OFFLINE_SNAPSHOT,
                location=cloud_json_dirs[0].relative_to(root).as_posix(),
                status=ConnectorStatus.UNCONFIGURED,
                options={"network_scope": "default"},
            )
        )
    elif tf_files:
        sources.append(
            DataSourceConfig(
                source_id="src-cloud",
                layer=ControlLayer.CLOUD,
                provider="terraform",
                mode=ConnectorMode.OFFLINE_SNAPSHOT,
                location=tf_files[0].parent.relative_to(root).as_posix() or ".",
                status=ConnectorStatus.UNCONFIGURED,
                options={"network_scope": "default"},
            )
        )

    # 6. Probe profile or probe-free dynamic live sandbox options
    probe_profiles = [p for p in files if p.name.endswith(".probes.json")]
    verification = VerificationConfig()
    if waf_url.strip() and target_url.strip():
        options: dict[str, object] = {
            "waf_base_url": waf_url.strip(),
            "target_base_url": target_url.strip(),
            "allow_synthesis": True,
        }
        if waf_host_header.strip():
            options["waf_host_header"] = waf_host_header.strip()
        if edr_indexer_url.strip():
            options["edr_indexer_url"] = edr_indexer_url.strip()
        verification = VerificationConfig(
            sandbox="live",
            probe_profile=probe_profiles[0].relative_to(root).as_posix() if probe_profiles else "",
            options=options,
        )
    elif probe_profiles:
        verification = VerificationConfig(
            sandbox="live",
            probe_profile=probe_profiles[0].relative_to(root).as_posix(),
            options={"allow_synthesis": True},
        )

    crown_jewel_candidates = _propose_crown_jewel_candidates(files, root)
    return WorkspaceConfig(
        project_id=effective_project_id,
        name=effective_name,
        root_dir=str(root),
        repo_paths=repo_paths,
        sources=sources,
        crown_jewel_ids=[],
        crown_jewel_candidates=crown_jewel_candidates,
        verification=verification,
    )


__all__ = ["discover_workspace"]
