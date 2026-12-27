"""Read-only scoped Semgrep SAST defensive worker."""

from __future__ import annotations

import json
import re
import time
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from wallfacer.agentcore import Redactor, RegexRedactor
from wallfacer.agentcore.confinement import normalize_roots, resolve_confined_path
from wallfacer.collectors.code import CodeCollector
from wallfacer.models import (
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

_REGISTRY_PACK_RE = re.compile(r"^p/[A-Za-z0-9][A-Za-z0-9._-]*$")

SEMGREP_COMMAND_POLICY = CommandPrefixPolicy(
    worker_id="semgrep-worker",
    allowed_prefixes=(("semgrep", "scan"),),
    allowed_flags=frozenset(
        {
            "--sarif",
            "--config",
            "--metrics",
            "--disable-version-check",
            "--quiet",
            "--no-git-ignore",
            "--exclude",
            "--include",
        }
    ),
    forbidden_flags=frozenset(
        {
            "--autofix",
            "--autofix-dry-run",
            "--login",
            "--logout",
            "--publish",
            "--pro",
            "--supply-chain",
            "--send-metrics",
            "--upload-findings",
        }
    ),
)


def _normalize_sarif_workspace_uris(
    data: dict[str, Any],
    *,
    matched_root: Path | None = None,
    repo_ids: Sequence[str] = (),
) -> dict[str, Any]:
    """Normalize SARIF URIs by stripping ``/workspace/`` and canonicalizing multi-root relative paths."""
    multi_root = len(repo_ids) > 1
    matched_repo_id = matched_root.name if matched_root is not None else ""
    known_repo_prefixes = {f"{rid}/" for rid in repo_ids if rid}

    def _strip(uri: str) -> str:
        cleaned = uri
        for prefix in ("/workspace/", "workspace/"):
            if cleaned.startswith(prefix):
                cleaned = cleaned[len(prefix) :]
                break
        if (
            multi_root
            and matched_repo_id
            and cleaned
            and not cleaned.startswith("/")
            and "://" not in cleaned
            and not any(cleaned.startswith(pref) for pref in known_repo_prefixes)
        ):
            rel = cleaned.removeprefix("./")
            while rel.startswith("./"):
                rel = rel[2:]
            if rel:
                return f"{matched_repo_id}/{rel}"
        return cleaned

    runs = data.get("runs")
    if not isinstance(runs, list):
        return data

    normalized_runs: list[Any] = []
    for run in runs:
        if not isinstance(run, dict):
            normalized_runs.append(run)
            continue
        run_copy = dict(run)
        raw_results = run.get("results")
        if isinstance(raw_results, list):
            new_results: list[Any] = []
            for res in raw_results:
                if not isinstance(res, dict):
                    new_results.append(res)
                    continue
                res_copy = dict(res)
                raw_locs = res.get("locations")
                if isinstance(raw_locs, list):
                    new_locs: list[Any] = []
                    for loc in raw_locs:
                        if not isinstance(loc, dict):
                            new_locs.append(loc)
                            continue
                        loc_copy = dict(loc)
                        phys = loc.get("physicalLocation")
                        if isinstance(phys, dict):
                            phys_copy = dict(phys)
                            art = phys.get("artifactLocation")
                            if isinstance(art, dict) and "uri" in art:
                                art_copy = dict(art)
                                art_copy["uri"] = _strip(str(art["uri"]))
                                phys_copy["artifactLocation"] = art_copy
                            loc_copy["physicalLocation"] = phys_copy
                        new_locs.append(loc_copy)
                    res_copy["locations"] = new_locs
                new_results.append(res_copy)
            run_copy["results"] = new_results
        normalized_runs.append(run_copy)
    return {**data, "runs": normalized_runs}


class SemgrepWorker:
    """Read-only defensive worker running scoped ``semgrep scan --sarif`` inside workspace bounds."""

    worker_id: str = "semgrep-worker"
    worker_type: str = "semgrep"
    policy: CommandPrefixPolicy = SEMGREP_COMMAND_POLICY

    def __init__(
        self,
        *,
        runner: SubprocessRunner | None = None,
        redactor: Redactor | None = None,
        binary: str = "semgrep",
        collector: CodeCollector | None = None,
    ) -> None:
        self._runner: SubprocessRunner = runner if runner is not None else default_subprocess_runner
        self._redactor: Redactor = redactor if redactor is not None else RegexRedactor()
        self._binary = binary
        self._collector = collector if collector is not None else CodeCollector()

    @staticmethod
    def _resolve_rule_configs(
        rule_configs: Sequence[str],
        roots: Sequence[Path],
    ) -> tuple[str, ...]:
        """Validate Semgrep rule packs (`p/<pack>`) or workspace-confined local rule files."""
        raw_configs = tuple(rule_configs) if rule_configs else ("p/default",)
        resolved: list[str] = []
        for raw in raw_configs:
            item = str(raw).strip()
            if not item:
                raise WorkerCommandPolicyError("Semgrep rule_config must not be empty.")
            lowered = item.lower()
            if lowered.startswith(("http://", "https://", "file://")):
                raise WorkerCommandPolicyError(
                    f"Remote or URI-scheme Semgrep config {item!r} is forbidden."
                )
            if _REGISTRY_PACK_RE.match(item):
                resolved.append(item)
                continue
            confined_cfg, _ = resolve_confined_path(roots, item)
            if not confined_cfg.is_file():
                raise WorkerCommandPolicyError(
                    f"Local Semgrep config {item!r} does not resolve to a confined rule file."
                )
            resolved.append(str(confined_cfg))
        return tuple(resolved)

    def build_argv(
        self,
        *,
        scan_mode: str,
        resolved_configs: Sequence[str],
        confined_targets: Sequence[Path],
    ) -> tuple[str, ...]:
        """Construct and validate the read-only Semgrep simple command argv."""
        normalized_mode = (scan_mode or "scan").strip().lower()
        if normalized_mode != "scan":
            raise WorkerCommandPolicyError(
                f"Unsupported Semgrep scan_mode={scan_mode!r}; only 'scan' is allowed."
            )
        if not confined_targets:
            raise WorkerCommandPolicyError("Semgrep scan requires at least one confined target.")
        raw_argv: list[str] = [
            self._binary,
            "scan",
            "--sarif",
            "--metrics",
            "off",
            "--disable-version-check",
            "--quiet",
        ]
        for cfg in resolved_configs:
            raw_argv.extend(["--config", cfg])
        for target in confined_targets:
            raw_argv.append(str(target))
        return validate_simple_command_argv(raw_argv, self.policy)

    def execute_intent(
        self,
        intent: DefensiveScanIntent,
        *,
        workspace_root: str | Path,
        allowed_roots: Sequence[str | Path] | None = None,
    ) -> WorkerExecutionResult:
        """Execute one scoped read-only Semgrep scan intent and return a WorkerReceipt."""
        leased_version = intent.version
        roots = normalize_roots(workspace_root, allowed_roots)
        resolved_configs = self._resolve_rule_configs(intent.rule_configs, roots)

        # Group targets by owning root so multi-root intents never mis-prefix
        # relative SARIF URIs from one repository with another root's name.
        targets_by_root: dict[Path, list[Path]] = {}
        if intent.target_files:
            for raw_file in intent.target_files:
                target_path, root = resolve_confined_path(roots, raw_file)
                targets_by_root.setdefault(root, []).append(target_path)
        else:
            target_path, matched_root = resolve_confined_path(roots, intent.target_path)
            targets_by_root.setdefault(matched_root, []).append(target_path)

        env = sanitized_worker_env({"SEMGREP_SEND_METRICS": "off"})
        deadline = time.monotonic() + float(intent.timeout_seconds)
        repo_ids = tuple(dict.fromkeys(r.name for r in roots if r.name))
        all_nodes_by_id: dict[str, Any] = {}
        all_edges_by_key: dict[tuple[str, str, str], Any] = {}
        all_evidences: list[Any] = []
        seen_evidence_keys: set[tuple[str, str, str]] = set()
        last_argv: tuple[str, ...] = ()
        last_returncode = 0
        # Fixed overhead: binary + "scan" + "--json" + "--quiet" + "--no-git-ignore" + configs + "--"
        base_overhead = 6 + 2 * len(resolved_configs) + 1
        chunk_size = max(1, self.policy.max_argv_len - base_overhead)

        for matched_root, group_targets in targets_by_root.items():
            for offset in range(0, len(group_targets), chunk_size):
                chunk = group_targets[offset : offset + chunk_size]
                remaining = deadline - time.monotonic()
                argv = self.build_argv(
                    scan_mode=intent.scan_mode,
                    resolved_configs=resolved_configs,
                    confined_targets=chunk,
                )
                last_argv = argv
                if remaining <= 0:
                    err = self._redactor.redact_text(
                        f"Semgrep scan timed out after {intent.timeout_seconds}s"
                    )
                    return self._failed_result(intent, leased_version, argv, err, exit_code=-1)

                _logger.info(
                    "Executing read-only Semgrep worker",
                    extra={
                        "event": "worker.semgrep.start",
                        "fields": {
                            "intent_id": intent.intent_id,
                            "target_count": len(chunk),
                        },
                    },
                )

                try:
                    run_out = self._runner(argv, matched_root, max(0.01, remaining), env)
                except FileNotFoundError:
                    err = self._redactor.redact_text(
                        f"Semgrep binary {self._binary!r} is not installed or not on PATH."
                    )
                    return self._failed_result(intent, leased_version, argv, err, exit_code=None)
                except OSError as exc:
                    err = self._redactor.redact_text(f"Failed to invoke Semgrep worker: {exc}")
                    return self._failed_result(intent, leased_version, argv, err, exit_code=None)

                last_returncode = run_out.returncode
                if run_out.timed_out:
                    err = self._redactor.redact_text(
                        f"Semgrep scan timed out after {intent.timeout_seconds}s: {run_out.stderr.strip()}"
                    )
                    return self._failed_result(
                        intent, leased_version, argv, err, exit_code=run_out.returncode
                    )

                if run_out.returncode != 0:
                    err = self._redactor.redact_text(
                        f"Semgrep exited with code {run_out.returncode}: {run_out.stderr.strip()}"
                    )
                    return self._failed_result(
                        intent, leased_version, argv, err, exit_code=run_out.returncode
                    )

                try:
                    parsed = json.loads(run_out.stdout) if run_out.stdout.strip() else {"runs": []}
                except json.JSONDecodeError as exc:
                    err = self._redactor.redact_text(f"Semgrep returned invalid SARIF JSON: {exc}")
                    return self._failed_result(
                        intent, leased_version, argv, err, exit_code=run_out.returncode
                    )

                if not isinstance(parsed, dict):
                    err = "Semgrep SARIF root JSON value must be an object."
                    return self._failed_result(
                        intent, leased_version, argv, err, exit_code=run_out.returncode
                    )

                normalized_sarif = _normalize_sarif_workspace_uris(
                    parsed,
                    matched_root=matched_root,
                    repo_ids=repo_ids,
                )
                raw_nodes, raw_edges, _ = self._collector.parse_sarif_data(
                    normalized_sarif,
                    source_name=f"semgrep-{intent.intent_id}.sarif.json",
                    project_id=intent.project_id,
                    default_service=intent.service,
                    repo_ids=repo_ids,
                    repo_roots=roots,
                )
                group_nodes, group_edges, group_evidences = redact_graph_artifacts(
                    raw_nodes, raw_edges, self._redactor
                )
                for node in group_nodes:
                    all_nodes_by_id.setdefault(node.node_id, node)
                for edge in group_edges:
                    rel_val = edge.relation.value if hasattr(edge.relation, "value") else str(edge.relation)
                    all_edges_by_key.setdefault((edge.source_id, edge.target_id, rel_val), edge)
                for ev in group_evidences:
                    ev_key = (ev.source, ev.location, ev.summary)
                    if ev_key not in seen_evidence_keys:
                        seen_evidence_keys.add(ev_key)
                        all_evidences.append(ev)

        nodes = tuple(all_nodes_by_id.values())
        edges = tuple(all_edges_by_key.values())
        evidences = tuple(all_evidences)
        argv = last_argv
        run_returncode = last_returncode

        facts: list[str] = []
        anchors: list[str] = []
        summary_findings: list[dict[str, Any]] = []
        for node in nodes:
            if node.node_id not in anchors:
                anchors.append(node.node_id)
            if node.node_type == NodeType.CODE_SINK:
                vuln_type = str(node.attributes.get("vuln_type") or "unknown")
                file_path = str(node.attributes.get("file") or "")
                line = int(node.attributes.get("line") or 1)
                rule_id = str(node.attributes.get("rule_id") or node.name)
                facts.append(f"sast:{vuln_type}:{file_path}:{line}:{rule_id}")
                summary_findings.append(
                    {
                        "kind": "code_sink",
                        "node_id": node.node_id,
                        "rule_id": rule_id,
                        "vuln_type": vuln_type,
                        "file": file_path,
                        "line": line,
                        "message": str(node.attributes.get("message") or ""),
                    }
                )

        summary_payload = {
            "worker_id": self.worker_id,
            "configs": list(resolved_configs),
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
            raw_exit_code=run_returncode,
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


__all__ = ["SEMGREP_COMMAND_POLICY", "SemgrepWorker"]
