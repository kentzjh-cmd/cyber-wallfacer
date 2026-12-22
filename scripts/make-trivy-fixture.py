#!/usr/bin/env python3
"""Build the committed Trivy baseline fixture of the verification target.

The raw Trivy report of a running container filesystem carries a description and
a reference list for every finding, which makes it far too large to keep in the
repository. This script projects the raw report onto the field set the
baseline collector actually consumes (``collectors/baseline.py::_parse_trivy``),
so the committed fixture stays a faithful baseline instead of a summary.

Usage:
    # 1. raw vulnerability scan of the running target filesystem
    trivy fs --format json --scanners vuln /path/to/rootfs > /tmp/trivy-fs.json
    # 2. raw misconfiguration scan of the target image definition
    trivy config --format json target/Dockerfile > /tmp/trivy-config.json
    # 3. merge both into one report, then project it
    python3 scripts/make-trivy-fixture.py /tmp/trivy-merged.json \
        sources/baseline/trivy_target.json

The merged report keeps the raw artifact metadata, so the provenance of the
fixture (image name, digest, scan time) stays visible in the repository.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

VULN_FIELDS = (
    "VulnerabilityID",
    "PkgName",
    "InstalledVersion",
    "FixedVersion",
    "Severity",
    "Title",
    "Status",
    "PrimaryURL",
)

MISCONFIG_FIELDS = (
    "Type",
    "ID",
    "AVDID",
    "Title",
    "Message",
    "Severity",
    "Status",
    "Resolution",
    "PrimaryURL",
)

TOP_FIELDS = (
    "SchemaVersion",
    "Trivy",
    "ReportID",
    "CreatedAt",
    "ArtifactID",
    "ArtifactName",
    "ArtifactType",
    "Metadata",
    "Results",
)

MAX_TITLE = 240
MAX_MESSAGE = 600


def _clip(value: Any, limit: int) -> Any:
    """Shorten a free-text field without changing its meaning."""
    if isinstance(value, str) and len(value) > limit:
        return value[: limit - 1].rstrip() + "\u2026"
    return value


def _project_vulnerability(raw: dict[str, Any]) -> dict[str, Any]:
    out = {key: raw[key] for key in VULN_FIELDS if key in raw}
    if "Title" in out:
        out["Title"] = _clip(out["Title"], MAX_TITLE)
    return out


def _project_misconfiguration(raw: dict[str, Any]) -> dict[str, Any]:
    out = {key: raw[key] for key in MISCONFIG_FIELDS if key in raw}
    if "Message" in out:
        out["Message"] = _clip(out["Message"], MAX_MESSAGE)
    if "Resolution" in out:
        out["Resolution"] = _clip(out["Resolution"], MAX_MESSAGE)
    layer = raw.get("Layer")
    if isinstance(layer, dict):
        out["Layer"] = {
            key: layer[key]
            for key in ("Digest", "DiffID", "CreatedBy")
            if key in layer
        }
    return out


def _project_result(raw: dict[str, Any]) -> dict[str, Any]:
    out: dict[str, Any] = {
        "Target": raw.get("Target", ""),
        "Class": raw.get("Class", ""),
        "Type": raw.get("Type", ""),
    }
    vulns = raw.get("Vulnerabilities") or []
    if vulns:
        out["Vulnerabilities"] = [_project_vulnerability(v) for v in vulns]
    misconfigs = raw.get("Misconfigurations") or []
    if misconfigs:
        out["Misconfigurations"] = [_project_misconfiguration(m) for m in misconfigs]
    return out


def project(raw: dict[str, Any], *, artifact_name: str | None = None) -> dict[str, Any]:
    """Project a raw Trivy report onto the committed fixture shape."""
    out: dict[str, Any] = {key: raw[key] for key in TOP_FIELDS if key in raw}
    if artifact_name:
        raw_name = str(out.get("ArtifactName") or "")
        out["ArtifactName"] = artifact_name
        if raw_name and raw_name != artifact_name:
            metadata = dict(out.get("Metadata") or {}) if isinstance(out.get("Metadata"), dict) else {}
            metadata["RawArtifactName"] = raw_name
            out["Metadata"] = metadata
    out["Results"] = [_project_result(r) for r in (raw.get("Results") or [])]
    return out


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path, help="raw (merged) Trivy JSON report")
    parser.add_argument("target", type=Path, help="fixture path to write")
    parser.add_argument(
        "--artifact-name",
        default=None,
        help="stable workload/image identity to stamp onto ArtifactName (replaces ephemeral /tmp export paths)",
    )
    args = parser.parse_args(argv)

    raw = json.loads(args.source.read_text(encoding="utf-8"))
    fixture = project(raw, artifact_name=args.artifact_name)
    args.target.parent.mkdir(parents=True, exist_ok=True)
    args.target.write_text(
        json.dumps(fixture, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )

    vulns = sum(
        len(r.get("Vulnerabilities") or []) for r in fixture.get("Results") or []
    )
    misconfigs = sum(
        len(r.get("Misconfigurations") or []) for r in fixture.get("Results") or []
    )
    size = args.target.stat().st_size
    print(
        f"[make-trivy-fixture] {args.target}: {size} bytes, "
        f"{vulns} vulnerabilities, {misconfigs} misconfigurations"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())