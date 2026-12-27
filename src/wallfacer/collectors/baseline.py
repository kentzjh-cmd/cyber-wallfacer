"""Host and container security baseline collector (Trivy, Defender, Qualys JSON)."""

from __future__ import annotations

import json
import logging
from pathlib import Path
from typing import Any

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


class BaselineCollector:
    """Read-only collector normalizing Trivy, Defender, and Qualys baseline reports."""

    layer: ControlLayer = ControlLayer.HOST

    def health_check(self, config: DataSourceConfig) -> CollectorHealth:
        """Verify baseline JSON snapshot exists and is readable."""
        loc = Path(config.location) if config.location else None
        if loc is not None and loc.exists():
            return CollectorHealth(
                source_id=config.source_id,
                ok=True,
                message=f"Baseline snapshot readable at {loc}",
                mode=config.mode,
            )
        return CollectorHealth(
            source_id=config.source_id,
            ok=False,
            message=f"Baseline snapshot not found: {config.location!r}",
            mode=config.mode,
        )

    def collect(
        self,
        config: DataSourceConfig,
        project_id: str = "default",
    ) -> tuple[list[SecurityNode], list[SecurityEdge]]:
        """Parse Trivy or Defender/Qualys baseline snapshots into graph nodes and edges."""
        loc = Path(config.location)
        files = iter_confined_files(loc, ("*.json",))
        nodes: list[SecurityNode] = []
        edges: list[SecurityEdge] = []

        for file_path in files:
            raw_text = read_bounded_text(file_path)
            if raw_text is None:
                continue
            try:
                data = json.loads(raw_text)
            except json.JSONDecodeError as exc:
                logging.getLogger(__name__).warning(
                    "Skipping invalid baseline JSON snapshot %s: %s", file_path, exc
                )
                continue
            if not isinstance(data, dict):
                continue
            if "Results" in data and "ArtifactName" in data:
                n, e = self._parse_trivy(data, file_path.name, project_id, config=config)
            elif (
                isinstance(data, dict)
                and (data.get("host_id") or data.get("host"))
                and any(
                    k in data
                    for k in (
                        "systemd_sandbox",
                        "runtime_config",
                        "filesystem_permissions",
                        "edr_mode",
                    )
                )
            ):
                n, e = self._parse_host_posture(data, file_path.name, project_id, config=config)
            else:
                n, e = self._parse_normalized_baseline(
                    data, file_path.name, project_id, config=config
                )
            nodes.extend(n)
            edges.extend(e)
        return nodes, edges

    def _parse_host_posture(
        self,
        data: dict[str, Any],
        filename: str,
        project_id: str,
        *,
        config: DataSourceConfig | None = None,
    ) -> tuple[list[SecurityNode], list[SecurityEdge]]:
        from wallfacer.collectors.host_posture import assess_host_posture

        assessment = assess_host_posture(data, source_ref=filename)
        host_attrs: dict[str, Any] = {
            "os": assessment.os_info,
            "kernel": assessment.kernel,
            "service": assessment.service_name,
            "edr_mode": assessment.edr_mode,
            "epistemic_grade": assessment.epistemic_grade,
            "verification_level": assessment.verification_level.value,
            "host_posture_summary": assessment.to_dict()["summary"],
        }
        self._apply_common_options(host_attrs, config)
        nodes: list[SecurityNode] = [
            SecurityNode(
                node_id=assessment.host_id,
                node_type=NodeType.HOST,
                layer=ControlLayer.HOST,
                name=assessment.host_id,
                attributes=host_attrs,
                project_id=project_id,
            )
        ]
        edges: list[SecurityEdge] = []
        for hyp in assessment.hypotheses:
            b_attrs: dict[str, Any] = {
                "control_id": hyp.hypothesis_id,
                "category": hyp.category,
                "status": "failed",
                "severity": hyp.severity.upper(),
                "remediation": hyp.remediation,
                "epistemic_grade": hyp.epistemic_grade,
                "verification_level": hyp.verification_level.value,
                "scanner": "host-posture-offline",
            }
            self._apply_common_options(b_attrs, config)
            nodes.append(
                SecurityNode(
                    node_id=hyp.hypothesis_id,
                    node_type=NodeType.BASELINE_CONTROL,
                    layer=ControlLayer.HOST,
                    name=hyp.summary,
                    attributes=b_attrs,
                    project_id=project_id,
                    evidence=hyp.evidence,
                )
            )
            edges.append(
                SecurityEdge(
                    source_id=assessment.host_id,
                    target_id=hyp.hypothesis_id,
                    relation=RelationType.HAS_BASELINE,
                    evidence=hyp.evidence,
                    origin=EdgeOrigin.DETERMINISTIC,
                    confidence=1.0,
                    project_id=project_id,
                )
            )
        return nodes, edges

    @staticmethod
    def _apply_common_options(attrs: dict[str, Any], config: DataSourceConfig | None) -> None:
        if config is None:
            return
        for opt_key in ("network_scope", "service", "host", "cluster"):
            opt_val = config.options.get(opt_key)
            if opt_val and not attrs.get(opt_key):
                attrs[opt_key] = str(opt_val)

    def parse_trivy_report(
        self,
        data: dict[str, Any],
        *,
        filename: str = "trivy-report.json",
        project_id: str = "default",
        config: DataSourceConfig | None = None,
    ) -> tuple[list[SecurityNode], list[SecurityEdge]]:
        """Normalize an in-memory Trivy JSON report (fs/config/sbom) into graph nodes and edges."""
        return self._parse_trivy(data, filename, project_id, config=config)

    @staticmethod
    def _is_temp_artifact_path(name: str) -> bool:
        cleaned = name.strip()
        if not cleaned:
            return False
        parts = tuple(p for p in cleaned.replace("\\", "/").split("/") if p)
        if not cleaned.startswith(("/", "\\")) or not parts:
            return False
        if parts[0] == "tmp":
            return True
        return len(parts) >= 2 and parts[:2] in (
            ("var", "tmp"),
            ("var", "folders"),
            ("private", "tmp"),
        )

    @classmethod
    def _resolve_trivy_artifact_name(
        cls,
        data: dict[str, Any],
        config: DataSourceConfig | None,
    ) -> tuple[str, str]:
        """Resolve a stable workload/image identity for a Trivy report.

        Returns ``(resolved_name, raw_name)``. Explicit ``artifact_name`` options
        always win; when ``ArtifactName`` is an ephemeral temp export directory
        (e.g. ``/tmp/tmp.XXXXXX`` from ``docker export`` + ``trivy fs``), fall
        back to declared ``image`` / ``container`` / ``service`` / ``host``
        options so baseline findings attach to the real workload instead of a
        non-existent ``ctr:/tmp/...`` node.
        """
        raw = str(data.get("ArtifactName") or "").strip()
        opts = config.options if config is not None else {}
        explicit = str(opts.get("artifact_name") or "").strip()
        if explicit:
            return explicit, raw
        if not raw or cls._is_temp_artifact_path(raw):
            for key in ("image", "container", "service", "host"):
                candidate = str(opts.get(key) or "").strip()
                if candidate:
                    return candidate, raw
        return raw or "unknown-image", raw

    def _parse_trivy(
        self,
        data: dict[str, Any],
        filename: str,
        project_id: str,
        *,
        config: DataSourceConfig | None = None,
    ) -> tuple[list[SecurityNode], list[SecurityEdge]]:
        image, raw_artifact = self._resolve_trivy_artifact_name(data, config)
        ctr_id = f"ctr:{image}"
        ctr_attrs: dict[str, Any] = {"image": image, "scanner": "trivy"}
        if raw_artifact and raw_artifact != image:
            ctr_attrs["raw_artifact_name"] = raw_artifact
        self._apply_common_options(ctr_attrs, config)
        nodes: list[SecurityNode] = [
            SecurityNode(
                node_id=ctr_id,
                node_type=NodeType.CONTAINER,
                layer=ControlLayer.HOST,
                name=image,
                attributes=ctr_attrs,
                project_id=project_id,
            )
        ]
        edges: list[SecurityEdge] = []

        seen_cve_ids: set[str] = set()
        seen_misconfig_ids: set[str] = set()

        for res in data.get("Results") or []:
            if not isinstance(res, dict):
                continue
            target = str(res.get("Target", ""))
            result_class = str(res.get("Class", ""))
            result_type = str(res.get("Type", ""))
            for vuln in res.get("Vulnerabilities") or []:
                if not isinstance(vuln, dict):
                    continue
                cve_id = str(vuln.get("VulnerabilityID", "CVE-UNKNOWN"))
                pkg = str(vuln.get("PkgName", "") or "")
                v_node_id = f"cve:{image}:{cve_id}"
                if v_node_id in seen_cve_ids:
                    suffix = pkg or target or "dup"
                    candidate = f"cve:{image}:{cve_id}:{suffix}"
                    counter = 2
                    while candidate in seen_cve_ids:
                        candidate = f"cve:{image}:{cve_id}:{suffix}:{counter}"
                        counter += 1
                    v_node_id = candidate
                seen_cve_ids.add(v_node_id)
                v_attrs: dict[str, Any] = {
                    "cve_id": cve_id,
                    "pkg": vuln.get("PkgName", ""),
                    "installed_version": vuln.get("InstalledVersion", ""),
                    "fixed_version": vuln.get("FixedVersion", ""),
                    "severity": vuln.get("Severity", "UNKNOWN"),
                    "title": vuln.get("Title", ""),
                    "pkg_class": result_class,
                    "pkg_type": result_type,
                    "target": target,
                }
                self._apply_common_options(v_attrs, config)
                nodes.append(
                    SecurityNode(
                        node_id=v_node_id,
                        node_type=NodeType.VULNERABILITY,
                        layer=ControlLayer.HOST,
                        name=cve_id,
                        attributes=v_attrs,
                        project_id=project_id,
                    )
                )
                edges.append(
                    SecurityEdge(
                        source_id=ctr_id,
                        target_id=v_node_id,
                        relation=RelationType.HAS_VULNERABILITY,
                        evidence=(
                            Evidence(
                                source="trivy",
                                location=f"{filename}:{target}",
                                summary=f"{cve_id} ({vuln.get('Severity', 'UNKNOWN')}) in {vuln.get('PkgName', '')}",
                            ),
                        ),
                        origin=EdgeOrigin.DETERMINISTIC,
                        confidence=1.0,
                        project_id=project_id,
                    )
                )
            for mis in res.get("Misconfigurations") or []:
                if not isinstance(mis, dict):
                    continue
                ctrl_id = str(mis.get("ID", "MISCONFIG"))
                b_node_id = f"baseline:{image}:{ctrl_id}"
                if b_node_id in seen_misconfig_ids:
                    suffix = target or "dup"
                    candidate = f"baseline:{image}:{ctrl_id}:{suffix}"
                    counter = 2
                    while candidate in seen_misconfig_ids:
                        candidate = f"baseline:{image}:{ctrl_id}:{suffix}:{counter}"
                        counter += 1
                    b_node_id = candidate
                seen_misconfig_ids.add(b_node_id)
                status = "passed" if str(mis.get("Status", "")).upper() == "PASS" else "failed"
                b_attrs_trivy: dict[str, Any] = {
                    "control_id": ctrl_id,
                    "status": status,
                    "severity": mis.get("Severity", "MEDIUM"),
                    "image": image,
                    "scanner": "trivy",
                    "target": target,
                }
                self._apply_common_options(b_attrs_trivy, config)
                nodes.append(
                    SecurityNode(
                        node_id=b_node_id,
                        node_type=NodeType.BASELINE_CONTROL,
                        layer=ControlLayer.HOST,
                        name=str(mis.get("Title") or ctrl_id),
                        attributes=b_attrs_trivy,
                        project_id=project_id,
                    )
                )
                edges.append(
                    SecurityEdge(
                        source_id=ctr_id,
                        target_id=b_node_id,
                        relation=RelationType.HAS_BASELINE,
                        evidence=(
                            Evidence(
                                source="trivy-misconfig",
                                location=f"{filename}:{target}",
                                summary=f"{ctrl_id}: {status}",
                            ),
                        ),
                        origin=EdgeOrigin.DETERMINISTIC,
                        confidence=1.0,
                        project_id=project_id,
                    )
                )
        return nodes, edges

    def _parse_normalized_baseline(
        self,
        data: dict[str, Any],
        filename: str,
        project_id: str,
        *,
        config: DataSourceConfig | None = None,
    ) -> tuple[list[SecurityNode], list[SecurityEdge]]:
        nodes: list[SecurityNode] = []
        edges: list[SecurityEdge] = []
        provider = str(data.get("provider", "defender"))

        for host in data.get("hosts") or []:
            host_id = str(host["node_id"])
            host_attrs = dict(host)
            self._apply_common_options(host_attrs, config)
            nodes.append(
                SecurityNode(
                    node_id=host_id,
                    node_type=NodeType.HOST,
                    layer=ControlLayer.HOST,
                    name=str(host.get("name") or host_id),
                    attributes=host_attrs,
                    project_id=project_id,
                )
            )

        for ctrl in data.get("controls") or []:
            ctrl_id = str(ctrl["control_id"])
            node_id = str(ctrl.get("node_id") or f"baseline:{ctrl_id}")
            attrs = dict(ctrl)
            attrs.setdefault("scanner", provider)
            self._apply_common_options(attrs, config)
            nodes.append(
                SecurityNode(
                    node_id=node_id,
                    node_type=NodeType.BASELINE_CONTROL,
                    layer=ControlLayer.HOST,
                    name=str(ctrl.get("title") or ctrl_id),
                    attributes=attrs,
                    project_id=project_id,
                )
            )
            target_runtime = ctrl.get("target_node_id")
            if target_runtime:
                edges.append(
                    SecurityEdge(
                        source_id=str(target_runtime),
                        target_id=node_id,
                        relation=RelationType.HAS_BASELINE,
                        evidence=(
                            Evidence(
                                source=f"baseline:{provider}",
                                location=f"{filename}:{ctrl_id}",
                                summary=f"{ctrl_id} status={ctrl.get('status', 'unknown')}",
                            ),
                        ),
                        origin=EdgeOrigin.DETERMINISTIC,
                        confidence=1.0,
                        project_id=project_id,
                    )
                )

        for vuln in data.get("vulnerabilities") or []:
            if not isinstance(vuln, dict):
                continue
            cve_id = str(vuln.get("cve_id") or vuln.get("id") or "CVE-UNKNOWN")
            target_runtime = str(vuln.get("target_node_id") or "")
            v_node_id = str(vuln.get("node_id") or f"cve:{target_runtime or provider}:{cve_id}")
            v_attrs = dict(vuln)
            v_attrs.setdefault("cve_id", cve_id)
            v_attrs.setdefault("pkg", str(vuln.get("package") or vuln.get("pkg") or ""))
            v_attrs.setdefault("severity", str(vuln.get("severity") or "UNKNOWN").upper())
            v_attrs.setdefault("scanner", provider)
            self._apply_common_options(v_attrs, config)
            nodes.append(
                SecurityNode(
                    node_id=v_node_id,
                    node_type=NodeType.VULNERABILITY,
                    layer=ControlLayer.HOST,
                    name=cve_id,
                    attributes=v_attrs,
                    project_id=project_id,
                )
            )
            if target_runtime:
                edges.append(
                    SecurityEdge(
                        source_id=target_runtime,
                        target_id=v_node_id,
                        relation=RelationType.HAS_VULNERABILITY,
                        evidence=(
                            Evidence(
                                source=f"baseline:{provider}",
                                location=f"{filename}:{cve_id}",
                                summary=(
                                    f"{cve_id} ({v_attrs.get('severity', 'UNKNOWN')}) "
                                    f"in {v_attrs.get('pkg', '')}"
                                ),
                            ),
                        ),
                        origin=EdgeOrigin.DETERMINISTIC,
                        confidence=1.0,
                        project_id=project_id,
                    )
                )
        return nodes, edges


__all__ = ["BaselineCollector"]
