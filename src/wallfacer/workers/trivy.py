"""Read-only Trivy defensive worker (SCA/SBOM and IaC baseline)."""

from __future__ import annotations

import json
import time
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from wallfacer.agentcore import Redactor, RegexRedactor
from wallfacer.agentcore.confinement import normalize_roots, resolve_confined_path
from wallfacer.collectors.baseline import BaselineCollector
from wallfacer.models import (
    ConnectorMode,
    ControlLayer,
    DataSourceConfig,
    NodeType,
    VerificationTaskStatus,
    WorkerReceipt,
)
from wallfacer.observability import get_logger
from wallfacer.workers.base import (
    DefensiveScanIntent,
    WorkerExecutionResult,
    redact_graph_artifacts,
)
from wallfacer.workers.policy import (
    CommandPrefixPolicy,
    SubprocessRunner,
    WorkerCommandPolicyError,
    default_subprocess_runner,
    frame_untrusted_output,
    sanitized_worker_env,
    validate_simple_command_argv,
)

_logger = get_logger(__name__)

_TRIVY_MODES: frozenset[str] = frozenset({"fs", "config", "sbom"})

TRIVY_COMMAND_POLICY = CommandPrefixPolicy(
    worker_id="trivy-worker",
    allowed_prefixes=(
        ("trivy", "fs"),
        ("trivy", "config"),
        ("trivy", "sbom"),
    ),
    allowed_flags=frozenset(
        {
            "--format",
            "--scanners",
            "--quiet",
            "--severity",
            "--ignore-unfixed",
            "--offline-scan",
            "--skip-db-update",
        }
    ),
    forbidden_flags=frozenset(
        {
            "--server",
            "--token",
            "--username",
            "--password",
            "--registry-token",
            "--db-repository",
            "--java-db-repository",
            "--checks-bundle-repository",
        }
    ),
)


class TrivyWorker:
    """Read-only defensive worker running Trivy (`fs`, `config`, or `sbom`) inside workspace bounds."""

    worker_id: str = "trivy-worker"
    worker_type: str = "trivy"
    policy: CommandPrefixPolicy = TRIVY_COMMAND_POLICY

    def __init__(
        self,
        *,
        runner: SubprocessRunner | None = None,
        redactor: Redactor | None = None,
        binary: str = "trivy",
        collector: BaselineCollector | None = None,
    ) -> None:
        self._runner: SubprocessRunner = runner if runner is not None else default_subprocess_runner
        self._redactor: Redactor = redactor if redactor is not None else RegexRedactor()
        self._binary = binary
        self._collector = collector if collector is not None else BaselineCollector()

    def build_argv(self, mode: str, confined_target: Path) -> tuple[str, ...]:
        """Construct and validate the read-only Trivy simple command argv."""
        normalized_mode = (mode or "fs").strip().lower()
        if normalized_mode not in _TRIVY_MODES:
            raise WorkerCommandPolicyError(
                f"Unsupported Trivy scan_mode={mode!r}; allowed: {sorted(_TRIVY_MODES)}."
            )
        if normalized_mode == "fs":
            raw_argv: list[str] = [
                self._binary,
                "fs",
                "--format",
                "json",
                "--scanners",
                "vuln,misconfig",
                "--quiet",
                str(confined_target),
            ]
        elif normalized_mode == "config":
            raw_argv = [
                self._binary,
                "config",
                "--format",
                "json",
                "--quiet",
                str(confined_target),
            ]
        else:
            raw_argv = [
                self._binary,
                "sbom",
                "--format",
                "json",
                "--quiet",
                str(confined_target),
            ]
        return validate_simple_command_argv(raw_argv, self.policy)

    def execute_intent(
        self,
        intent: DefensiveScanIntent,
        *,
        workspace_root: str | Path,
        allowed_roots: Sequence[str | Path] | None = None,
    ) -> WorkerExecutionResult:
        """Execute one read-only Trivy scan intent and return a normalized WorkerReceipt."""
        leased_version = intent.version
        mode = (intent.scan_mode or "fs").strip().lower()
        roots = normalize_roots(workspace_root, allowed_roots)
        targets: list[tuple[Path, Path]] = []
        if intent.target_files:
            for raw_file in intent.target_files:
                targets.append(resolve_confined_path(roots, raw_file))
        else:
            targets.append(resolve_confined_path(roots, intent.target_path))

        env = sanitized_worker_env({"TRIVY_NO_PROGRESS": "true"})
        deadline = time.monotonic() + float(intent.timeout_seconds)
        all_nodes_by_id: dict[str, Any] = {}
        all_edges_by_key: dict[tuple[str, str, str], Any] = {}
        all_evidences: list[Any] = []
        seen_evidence_keys: set[tuple[str, str, str]] = set()
        last_argv: tuple[str, ...] = ()
        last_returncode = 0

        for confined_target, matched_root in targets:
            remaining = deadline - time.monotonic()
            argv = self.build_argv(mode, confined_target)
            last_argv = argv
            if remaining <= 0:
                err = self._redactor.redact_text(
                    f"Trivy scan timed out after {intent.timeout_seconds}s before scanning {confined_target.name}"
                )
                return self._failed_result(intent, leased_version, argv, err, exit_code=-1)

            _logger.info(
                "Executing read-only Trivy worker",
                extra={
                    "event": "worker.trivy.start",
                    "fields": {"intent_id": intent.intent_id, "mode": mode},
                },
            )

            try:
                run_out = self._runner(argv, matched_root, max(0.01, remaining), env)
            except FileNotFoundError:
                err = self._redactor.redact_text(
                    f"Trivy binary {self._binary!r} is not installed or not on PATH."
                )
                return self._failed_result(intent, leased_version, argv, err, exit_code=None)
            except OSError as exc:
                err = self._redactor.redact_text(f"Failed to invoke Trivy worker: {exc}")
                return self._failed_result(intent, leased_version, argv, err, exit_code=None)

            last_returncode = run_out.returncode
            if run_out.timed_out:
                err = self._redactor.redact_text(
                    f"Trivy scan timed out after {intent.timeout_seconds}s: {run_out.stderr.strip()}"
                )
                return self._failed_result(
                    intent, leased_version, argv, err, exit_code=run_out.returncode
                )

            if run_out.returncode != 0:
                err = self._redactor.redact_text(
                    f"Trivy exited with code {run_out.returncode}: {run_out.stderr.strip()}"
                )
                return self._failed_result(
                    intent, leased_version, argv, err, exit_code=run_out.returncode
                )

            try:
                parsed = json.loads(run_out.stdout) if run_out.stdout.strip() else {}
            except json.JSONDecodeError as exc:
                err = self._redactor.redact_text(f"Trivy returned invalid JSON: {exc}")
                return self._failed_result(
                    intent, leased_version, argv, err, exit_code=run_out.returncode
                )

            if not isinstance(parsed, dict):
                err = "Trivy output root JSON value must be an object."
                return self._failed_result(
                    intent, leased_version, argv, err, exit_code=run_out.returncode
                )

            if not parsed.get("ArtifactName"):
                parsed = {**parsed, "ArtifactName": confined_target.name or "workspace"}

            source_cfg = DataSourceConfig(
                source_id=f"worker:{self.worker_id}:{intent.intent_id}",
                layer=ControlLayer.HOST,
                provider="trivy",
                mode=ConnectorMode.OFFLINE_SNAPSHOT,
                location=str(confined_target),
                options={"service": intent.service} if intent.service else {},
            )
            raw_nodes, raw_edges = self._collector.parse_trivy_report(
                parsed,
                filename=f"trivy-{mode}.json",
                project_id=intent.project_id,
                config=source_cfg,
            )
            t_nodes, t_edges, t_evidences = redact_graph_artifacts(
                raw_nodes, raw_edges, self._redactor
            )
            for node in t_nodes:
                all_nodes_by_id.setdefault(node.node_id, node)
            for edge in t_edges:
                rel_val = edge.relation.value if hasattr(edge.relation, "value") else str(edge.relation)
                all_edges_by_key.setdefault((edge.source_id, edge.target_id, rel_val), edge)
            for ev in t_evidences:
                ev_key = (ev.source, ev.location, ev.summary)
                if ev_key not in seen_evidence_keys:
                    seen_evidence_keys.add(ev_key)
                    all_evidences.append(ev)

        nodes = tuple(all_nodes_by_id.values())
        edges = tuple(all_edges_by_key.values())
        evidences = tuple(all_evidences)
        argv = last_argv

        facts: list[str] = []
        anchors: list[str] = []
        summary_findings: list[dict[str, Any]] = []
        for node in nodes:
            if node.node_id not in anchors:
                anchors.append(node.node_id)
            if node.node_type == NodeType.VULNERABILITY:
                cve_id = str(node.attributes.get("cve_id") or node.name)
                pkg = str(node.attributes.get("pkg") or "")
                ver = str(node.attributes.get("installed_version") or "")
                sev = str(node.attributes.get("severity") or "UNKNOWN")
                facts.append(f"cve:{cve_id}:{pkg}@{ver}:{sev}")
                summary_findings.append(
                    {
                        "kind": "vulnerability",
                        "node_id": node.node_id,
                        "cve_id": cve_id,
                        "pkg": pkg,
                        "installed_version": ver,
                        "fixed_version": str(node.attributes.get("fixed_version") or ""),
                        "severity": sev,
                        "title": str(node.attributes.get("title") or ""),
                    }
                )
            elif node.node_type == NodeType.BASELINE_CONTROL:
                ctrl_id = str(node.attributes.get("control_id") or node.name)
                status = str(node.attributes.get("status") or "unknown")
                sev = str(node.attributes.get("severity") or "MEDIUM")
                facts.append(f"misconfig:{ctrl_id}:{status}:{sev}")
                summary_findings.append(
                    {
                        "kind": "misconfiguration",
                        "node_id": node.node_id,
                        "control_id": ctrl_id,
                        "status": status,
                        "severity": sev,
                        "title": node.name,
                    }
                )

        summary_payload = {
            "worker_id": self.worker_id,
            "scan_mode": mode,
            "target": confined_target.name,
            "finding_count": len(summary_findings),
            "findings": summary_findings,
        }
        framed = frame_untrusted_output(
            summary_payload,
            worker_id=self.worker_id,
            redactor=self._redactor,
        )

        receipt = WorkerReceipt(
            intent_id=intent.intent_id,
            worker_id=self.worker_id,
            status=VerificationTaskStatus.COMPLETED,
            facts=tuple(facts),
            anchors=tuple(anchors),
            observation=None,
            intent_version=leased_version,
            error_message="",
        )
        return WorkerExecutionResult(
            receipt=receipt,
            nodes=nodes,
            edges=edges,
            evidences=evidences,
            framed_output=framed,
            argv=argv,
            raw_exit_code=last_returncode,
            injection_markers=framed.injection_markers,
        )

    def _failed_result(
        self,
        intent: DefensiveScanIntent,
        leased_version: int,
        argv: tuple[str, ...],
        error_message: str,
        *,
        exit_code: int | None,
    ) -> WorkerExecutionResult:
        framed = frame_untrusted_output(
            {"worker_id": self.worker_id, "error": error_message},
            worker_id=self.worker_id,
            redactor=self._redactor,
        )
        receipt = WorkerReceipt(
            intent_id=intent.intent_id,
            worker_id=self.worker_id,
            status=VerificationTaskStatus.FAILED,
            facts=(),
            anchors=(),
            observation=None,
            intent_version=leased_version,
            error_message=error_message,
        )
        return WorkerExecutionResult(
            receipt=receipt,
            nodes=(),
            edges=(),
            evidences=(),
            framed_output=framed,
            argv=argv,
            raw_exit_code=exit_code,
            injection_markers=framed.injection_markers,
        )


__all__ = ["TRIVY_COMMAND_POLICY", "TrivyWorker"]
