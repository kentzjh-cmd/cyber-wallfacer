"""Redacted audit bundle and live progress persistence under workspace ``runs/<run_id>/``."""

from __future__ import annotations

import json
import os
import re
import threading
import time
import uuid
from collections.abc import Sequence
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from wallfacer.agentcore import AgentRunResult, Redactor, RegexRedactor
from wallfacer.agentcore.layer_freshness import (
    DEFAULT_MAX_TIME_DRIFT_SECONDS,
    invalidate_pruning_for_layers,
)
from wallfacer.cli.sarif import chains_to_sarif
from wallfacer.models import AttackChain, ChokePointRecommendation, stage_attack_metadata
from wallfacer.workspace import WorkspaceStatus

_SAFE_RUN_ID_RE = re.compile(r"^[A-Za-z0-9._-]+$")
_MAX_TIMELINE_EVENTS = 1000

EXPLORATION_FILENAME = "exploration.jsonl"
"""Append-only exploration lineage log written next to the run audit bundle."""

CHECKPOINT_FILENAME = "checkpoint.json"
"""Atomic stage/batch checkpoint state written under ``runs/<run_id>/checkpoint.json``."""

CHECKPOINT_SCHEMA_VERSION = "wallfacer.checkpoint.v1"

RUN_GRAPH_SNAPSHOT_FILENAME = "graph_snapshot.json"
"""Run-scoped SecurityGraph snapshot persisted incrementally for checkpoint resume."""

PIPELINE_STAGES: tuple[tuple[str, str], ...] = (
    ("sync", "Sources Sync"),
    ("recon", "Config Recon"),
    ("align", "Graph Align"),
    ("audit", "Code Audit"),
    ("deduce", "Deduce (P1->P3)"),
    ("verify", "Sandbox Verify"),
    ("close", "Proof of Closure"),
)


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def generate_run_id() -> str:
    """Generate a chronologically sortable, collision-resistant run identifier."""
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    return f"{stamp}-{uuid.uuid4().hex[:6]}"


def _validate_run_id(run_id: str) -> str:
    if (
        not run_id
        or "\x00" in run_id
        or not _SAFE_RUN_ID_RE.match(run_id)
        or run_id in (".", "..")
    ):
        raise ValueError(f"Invalid run_id {run_id!r}: must match ^[A-Za-z0-9._-]+$")
    return run_id


def _resolve_runs_base(workspace_root: str | Path, runs_dir: str | Path | None = None) -> Path:
    base_raw = Path(runs_dir) if runs_dir is not None else Path(workspace_root) / "runs"
    return Path(os.path.realpath(str(base_raw)))


def _resolve_run_dir(
    workspace_root: str | Path,
    run_id: str,
    runs_dir: str | Path | None = None,
) -> Path:
    safe_id = _validate_run_id(run_id)
    base_str = str(_resolve_runs_base(workspace_root, runs_dir=runs_dir))
    normalized = os.path.normpath(os.path.join(base_str, safe_id))
    if not normalized.startswith(base_str + os.sep):
        raise ValueError(f"run_id {safe_id!r} escapes runs directory {base_str}")
    resolved = os.path.realpath(normalized)
    if not resolved.startswith(base_str + os.sep):
        raise ValueError(f"run_id {safe_id!r} escapes runs directory {base_str}")
    return Path(resolved)


def _find_persisted_run_dir(
    workspace_root: str | Path,
    run_id: str,
    *,
    runs_dir: str | Path | None = None,
) -> Path | None:
    """Locate an existing run directory by directory listing without joining user input into paths."""
    safe_id = _validate_run_id(run_id)
    base_runs = _resolve_runs_base(workspace_root, runs_dir=runs_dir)
    if not base_runs.is_dir():
        return None
    base_str = str(base_runs)
    for entry in base_runs.iterdir():
        if entry.name == safe_id and entry.is_dir():
            resolved = os.path.realpath(str(entry))
            if not resolved.startswith(base_str + os.sep):
                return None
            return Path(resolved)
    return None


_EXPLORATION_APPEND_LOCK = threading.Lock()


def _atomic_write_text(path: Path, text: str) -> None:
    tmp_path = path.with_name(f".{path.name}.{os.getpid()}.{threading.get_ident()}.tmp")
    tmp_path.write_text(text, encoding="utf-8")
    os.replace(str(tmp_path), str(path))


def _atomic_write_json(path: Path, payload: dict[str, Any]) -> None:
    text = json.dumps(payload, indent=2, ensure_ascii=False) + "\n"
    _atomic_write_text(path, text)


def _read_json_if_exists(path: Path) -> dict[str, Any] | None:
    if not path.is_file():
        return None
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    return raw if isinstance(raw, dict) else None


def _compute_progress_pct(stages: Sequence[dict[str, Any]], status: str) -> int:
    if status == "completed":
        return 100
    active = [s for s in stages if s.get("status") != "skipped"]
    if not active:
        return 0
    done = sum(1 for s in active if s.get("status") == "completed")
    running = sum(1 for s in active if s.get("status") == "running")
    pct = int(round(((done + 0.5 * running) / len(active)) * 100))
    return max(0, min(99, pct))


def serialize_workspace_status(status: WorkspaceStatus) -> dict[str, Any]:
    """Serialize a :class:`WorkspaceStatus` into a JSON-compatible dictionary."""
    return {
        "project_id": status.project_id,
        "workspace_name": status.workspace_name,
        "source_statuses": {k: v.value for k, v in status.source_statuses.items()},
        "node_count": status.node_count,
        "edge_count": status.edge_count,
        "unaligned_node_ids": list(status.unaligned_node_ids),
        "chain_counts_by_status": {k.value: v for k, v in status.chain_counts_by_status.items()},
    }


_serialize_status = serialize_workspace_status


def serialize_chain(chain: AttackChain) -> dict[str, Any]:
    """Serialize an ``AttackChain`` into the canonical JSON schema shared by CLI, Web, and run bundles."""
    return {
        "chain_id": chain.chain_id,
        "project_id": chain.project_id,
        "target_node_id": chain.target_node_id,
        "anchor_node_id": chain.anchor_node_id,
        "anchor_mode": chain.anchor_mode.value,
        "status": chain.status.value,
        "broken_stage": chain.broken_stage.value if chain.broken_stage else None,
        "reachability": chain.reachability.value,
        "exploitability": (
            chain.exploitability.value if chain.exploitability is not None else None
        ),
        "verification_level": chain.verification_level.value,
        "path_node_ids": list(chain.path_node_ids),
        "blast_radius_node_ids": list(chain.blast_radius_node_ids),
        "impact_level": chain.impact_level.value,
        "crown_jewel_ids": list(chain.crown_jewel_ids),
        "exploit_hypothesis": (
            {
                "vuln_type": chain.exploit_hypothesis.vuln_type,
                "vector": chain.exploit_hypothesis.vector,
                "entry_point": chain.exploit_hypothesis.entry_point,
                "minimal_payload": chain.exploit_hypothesis.minimal_payload,
                "expected_indicator": chain.exploit_hypothesis.expected_indicator,
            }
            if chain.exploit_hypothesis is not None
            else None
        ),
        "gates": [
            {
                "gate_id": g.gate_id,
                "priority": g.priority,
                "stage": g.stage.value,
                "layer": g.layer.value,
                "verdict": g.verdict.value,
                "applicability": g.applicability.value,
                "detection_coverage": g.detection_coverage.value,
                "verification_level": g.verification_level.value,
                "epistemic_state": g.resolved_epistemic_state.value,
                "scope": g.scope,
                "freshness_degraded": g.freshness_degraded,
                "description": g.description,
                **({"node_id": g.node_id} if g.node_id else {}),
                **({"requires_all": list(g.requires_all)} if g.requires_all else {}),
                **(
                    {"stage_attack": stage_attack_metadata(g.stage)}
                    if stage_attack_metadata(g.stage)
                    else {}
                ),
                "evidences": [
                    (
                        {
                            "source": e.source,
                            "location": e.location,
                            "summary": e.summary,
                            "raw_ref": e.raw_ref,
                        }
                        if e.raw_ref is not None
                        else {"source": e.source, "location": e.location, "summary": e.summary}
                    )
                    for e in g.evidences
                ],
            }
            for g in chain.ordered_gates()
        ],
        "remediations": [
            {
                "layer": r.layer.value,
                "title": r.title,
                "action_type": r.action_type,
                "estimated_cost": r.estimated_cost,
                "time_to_apply": r.time_to_apply,
                "target_stage": r.target_stage.value if r.target_stage else None,
                "patch_preview": r.patch_preview,
                "advisory": r.advisory,
                "closable": r.closable,
                "closure_note": r.closure_note,
            }
            for r in chain.remediations
        ],
        "closure_evidences": [
            (
                {
                    "source": e.source,
                    "location": e.location,
                    "summary": e.summary,
                    "raw_ref": e.raw_ref,
                }
                if e.raw_ref is not None
                else {"source": e.source, "location": e.location, "summary": e.summary}
            )
            for e in chain.closure_evidences
        ],
        "pruning_decision": (
            chain.pruning_decision.to_dict() if chain.pruning_decision is not None else None
        ),
        **({"steps": [step.to_dict() for step in chain.steps]} if chain.steps else {}),
    }


_serialize_chain = serialize_chain


class RunProgressTracker:
    """Thread-safe atomic writer for live CLI/Web run progress under ``runs/<run_id>/``."""

    def __init__(
        self,
        workspace_root: str | Path,
        *,
        project_id: str,
        command: str,
        source: str = "cli",
        run_id: str | None = None,
        runs_dir: str | Path | None = None,
        enabled_stages: Sequence[str] | None = None,
        redactor: Redactor | None = None,
    ) -> None:
        self._redactor: Redactor = redactor or RegexRedactor()
        self._lock = threading.Lock()
        self.run_id = _validate_run_id(run_id or generate_run_id())
        self.project_id = project_id
        self.command = command
        self.source = source
        self.run_dir = _resolve_run_dir(workspace_root, self.run_id, runs_dir=runs_dir)
        self.run_dir.mkdir(parents=True, exist_ok=True)
        self._progress_path = self.run_dir / "progress.json"

        self._started_mono = time.monotonic()
        self._stage_starts: dict[str, float] = {}
        now = _utc_now_iso()
        enabled_set = set(enabled_stages) if enabled_stages is not None else None
        self._stages: list[dict[str, Any]] = [
            {
                "id": stage_id,
                "label": label,
                "status": (
                    "pending" if (enabled_set is None or stage_id in enabled_set) else "skipped"
                ),
                "started_at": None,
                "finished_at": None,
                "elapsed_ms": 0.0,
                "detail": "",
            }
            for stage_id, label in PIPELINE_STAGES
        ]
        self._state: dict[str, Any] = {
            "run_id": self.run_id,
            "project_id": project_id,
            "command": command,
            "source": source,
            "status": "running",
            "started_at": now,
            "updated_at": now,
            "finished_at": None,
            "elapsed_ms": 0.0,
            "current_stage": None,
            "progress_pct": 0,
            "stages": self._stages,
            "progress": {},
            "events": [
                {
                    "ts": now,
                    "stage": "init",
                    "message": f"Started {command} run ({self.run_id})",
                }
            ],
            "workspace": None,
            "telemetry": None,
            "error": None,
        }
        self._flush_locked()

    def _find_stage_locked(self, stage_id: str) -> dict[str, Any] | None:
        for stage in self._stages:
            if stage["id"] == stage_id:
                return stage
        return None

    def _append_event_locked(
        self,
        stage_id: str,
        message: str,
        progress: dict[str, Any] | None = None,
    ) -> None:
        event: dict[str, Any] = {
            "ts": _utc_now_iso(),
            "stage": stage_id,
            "message": self._redactor.redact_text(message),
        }
        if progress:
            event["progress"] = self._redactor.redact_mapping(dict(progress))
        events: list[dict[str, Any]] = self._state["events"]
        events.append(event)
        if len(events) > _MAX_TIMELINE_EVENTS:
            del events[: len(events) - _MAX_TIMELINE_EVENTS]

    def _flush_locked(self) -> None:
        self._state["updated_at"] = _utc_now_iso()
        self._state["elapsed_ms"] = round((time.monotonic() - self._started_mono) * 1000.0, 2)
        self._state["progress_pct"] = _compute_progress_pct(
            self._stages, str(self._state["status"])
        )
        redacted = self._redactor.redact_mapping(self._state)
        _atomic_write_json(self._progress_path, redacted)

    def start_stage(self, stage_id: str, detail: str = "") -> None:
        """Mark ``stage_id`` as running and persist progress immediately."""
        with self._lock:
            now = _utc_now_iso()
            self._state["current_stage"] = stage_id
            stage = self._find_stage_locked(stage_id)
            if stage is not None:
                stage["status"] = "running"
                stage["started_at"] = now
                stage["detail"] = self._redactor.redact_text(detail)
                self._stage_starts[stage_id] = time.monotonic()
            msg = detail or f"Running {stage_id}"
            self._append_event_locked(stage_id, msg)
            self._flush_locked()

    def complete_stage(self, stage_id: str, detail: str = "") -> None:
        """Mark ``stage_id`` as completed and persist elapsed time."""
        with self._lock:
            now = _utc_now_iso()
            stage = self._find_stage_locked(stage_id)
            if stage is not None:
                stage["status"] = "completed"
                stage["finished_at"] = now
                started = self._stage_starts.get(stage_id)
                if started is not None:
                    stage["elapsed_ms"] = round((time.monotonic() - started) * 1000.0, 2)
                if detail:
                    stage["detail"] = self._redactor.redact_text(detail)
            msg = detail or f"Completed {stage_id}"
            self._append_event_locked(stage_id, msg)
            self._flush_locked()

    def skip_stage(self, stage_id: str, detail: str = "") -> None:
        """Mark ``stage_id`` as skipped."""
        with self._lock:
            stage = self._find_stage_locked(stage_id)
            if stage is not None:
                stage["status"] = "skipped"
                if detail:
                    stage["detail"] = self._redactor.redact_text(detail)
            self._flush_locked()

    def record_event(
        self,
        stage_id: str,
        message: str,
        progress: dict[str, Any] | None = None,
    ) -> None:
        """Append a live progress event (e.g. collaboration round or sandbox probe)."""
        with self._lock:
            if progress:
                self._state["progress"] = self._redactor.redact_mapping(dict(progress))
            self._append_event_locked(stage_id, message, progress=progress)
            self._flush_locked()

    def complete(
        self,
        status: WorkspaceStatus,
        *,
        telemetry: dict[str, Any] | None = None,
        sandbox_backend: str | None = None,
    ) -> None:
        """Mark the run completed and store final workspace and telemetry summary."""
        with self._lock:
            now = _utc_now_iso()
            for stage in self._stages:
                if stage["status"] == "pending":
                    stage["status"] = "skipped"
            self._state["status"] = "completed"
            self._state["finished_at"] = now
            self._state["current_stage"] = None
            self._state["workspace"] = _serialize_status(status)
            if telemetry is not None:
                tel = dict(telemetry)
                if sandbox_backend and not str(tel.get("sandbox_backend") or "").strip():
                    tel["sandbox_backend"] = sandbox_backend
                self._state["telemetry"] = tel
            elif sandbox_backend:
                self._state["telemetry"] = {"sandbox_backend": sandbox_backend}
            self._append_event_locked("done", f"Completed {self.command} run")
            self._flush_locked()

    def fail(self, error: str) -> None:
        """Mark the run and its active stage as failed."""
        with self._lock:
            now = _utc_now_iso()
            safe_error = self._redactor.redact_text(error)
            active_stage = self._state.get("current_stage")
            if isinstance(active_stage, str):
                stage = self._find_stage_locked(active_stage)
                if stage is not None and stage["status"] == "running":
                    stage["status"] = "failed"
                    stage["finished_at"] = now
                    stage["detail"] = safe_error
            self._state["status"] = "failed"
            self._state["finished_at"] = now
            self._state["error"] = safe_error
            self._append_event_locked(str(active_stage or "error"), f"Failed: {safe_error}")
            self._flush_locked()


def save_run_audit(
    workspace_root: str | Path,
    status: WorkspaceStatus,
    chains: Sequence[AttackChain],
    agent_runs: dict[str, AgentRunResult] | None = None,
    run_id: str | None = None,
    runs_dir: str | Path | None = None,
    telemetry: dict[str, Any] | None = None,
    sandbox_backend: str | None = None,
    completion_reason: str | None = None,
    anchoring_metrics: dict[str, Any] | None = None,
    aligned_edges_count: int = 0,
    choke_points: Sequence[ChokePointRecommendation] | None = None,
    composed_chains: Sequence[Any] | None = None,
    nodes: Sequence[Any] | None = None,
    redactor: Redactor | None = None,
) -> Path:
    """Persist redacted ``summary.json``, ``chains.json``, ``audit_log.json``, ``report.sarif.json``, and ``report.md``."""
    from wallfacer.cli.render import _render_report

    active_redactor: Redactor = redactor or RegexRedactor()
    effective_run_id = _validate_run_id(run_id or generate_run_id())
    run_dir = _resolve_run_dir(workspace_root, effective_run_id, runs_dir=runs_dir)
    run_dir.mkdir(parents=True, exist_ok=True)

    runs_map = agent_runs or {}
    if telemetry is not None:
        summary_telemetry = dict(telemetry)
        if not str(summary_telemetry.get("sandbox_backend") or "").strip():
            summary_telemetry["sandbox_backend"] = str(sandbox_backend or "")
    else:
        summary_telemetry = {
            "prompt_tokens": sum(res.prompt_tokens for res in runs_map.values()),
            "completion_tokens": sum(res.completion_tokens for res in runs_map.values()),
            "total_tokens": sum(res.tokens_used for res in runs_map.values()),
            "elapsed_ms": round(sum(res.elapsed_ms for res in runs_map.values()), 2),
            "sandbox_backend": str(sandbox_backend or ""),
        }

    termination_reasons = [
        res.termination_reason.value for res in runs_map.values()
    ]
    overall_termination = next(
        (r for r in termination_reasons if r != "completed"),
        "completed",
    )
    summary_raw: dict[str, Any] = {
        "run_id": effective_run_id,
        "generated_at": _utc_now_iso(),
        "termination_reason": overall_termination,
        "completion_reason": completion_reason or "",
        "aligned_edges_count": int(aligned_edges_count),
        "workspace": _serialize_status(status),
        "telemetry": summary_telemetry,
    }
    if choke_points is not None:
        summary_raw["choke_points"] = [
            {
                "rank": idx,
                "node_id": rec.node_id,
                "node_type": rec.node_type.value,
                "layer": rec.layer.value,
                "name": rec.name,
                "covered_chain_ids": list(rec.covered_chain_ids),
                "newly_cut_chain_ids": list(rec.newly_cut_chain_ids),
                "total_active_chains": rec.total_active_chains,
                "cut_ratio": rec.cut_ratio,
                "cumulative_cut_ratio": rec.cumulative_cut_ratio,
                "weighted_cut_risk": rec.weighted_cut_risk,
                "remediation_cost": rec.remediation_cost,
                "leverage_score": rec.leverage_score,
                "recommended_action": rec.recommended_action,
                "rationale": rec.rationale,
                "advisory": rec.advisory,
                "frontier_risk_reduction": rec.frontier_risk_reduction,
                "top_frontier_chains_cut": rec.top_frontier_chains_cut,
                "target_summary": rec.target_summary,
            }
            for idx, rec in enumerate(choke_points, start=1)
        ]
    if anchoring_metrics is not None:
        summary_raw["observations_by_grade"] = dict(
            anchoring_metrics.get("observations_by_grade") or {}
        )
        summary_raw["white_box_anchoring_rate"] = anchoring_metrics.get("white_box_anchoring_rate")
    step_receipts = {
        step.step_id: list(step.receipt_ids)
        for chain in chains
        for step in chain.steps
        if step.receipt_ids
    }
    if step_receipts:
        summary_raw["step_receipt_ids"] = step_receipts
    serialized_compositions = [
        c.to_dict() if hasattr(c, "to_dict") else dict(c)
        for c in (composed_chains or ())
    ]
    if serialized_compositions:
        summary_raw["composed_chains_count"] = len(serialized_compositions)
    summary_payload = active_redactor.redact_mapping(summary_raw)
    chains_raw: dict[str, Any] = {
        "run_id": effective_run_id,
        "chains": [_serialize_chain(c) for c in chains],
    }
    if serialized_compositions:
        chains_raw["composed_chains"] = serialized_compositions
    chains_payload = active_redactor.redact_mapping(chains_raw)
    audit_payload = active_redactor.redact_mapping(
        {
            "run_id": effective_run_id,
            "termination_reason": overall_termination,
            "completion_reason": completion_reason or "",
            "agent_runs": {
                cid: {
                    "final_answer": res.final_answer,
                    "steps_used": res.steps_used,
                    "tool_calls_used": res.tool_calls_used,
                    "prompt_tokens": res.prompt_tokens,
                    "completion_tokens": res.completion_tokens,
                    "tokens_used": res.tokens_used,
                    "elapsed_ms": res.elapsed_ms,
                    "termination_reason": res.termination_reason.value,
                    "termination_detail": res.termination_detail,
                    "audit_log": [
                        {
                            "step": rec.step,
                            "tool_name": rec.tool_name,
                            "args_summary": rec.args_summary,
                            "result_summary": rec.result_summary,
                            "evidence_count": rec.evidence_count,
                        }
                        for rec in res.audit_log
                    ],
                }
                for cid, res in runs_map.items()
            },
        }
    )
    sarif_payload = active_redactor.redact_mapping(
        chains_to_sarif(
            status,
            chains,
            termination_reason=overall_termination,
            redactor=active_redactor,
        )
    )

    _atomic_write_json(run_dir / "summary.json", summary_payload)
    _atomic_write_json(run_dir / "chains.json", chains_payload)
    _atomic_write_json(run_dir / "audit_log.json", audit_payload)
    _atomic_write_json(run_dir / "report.sarif.json", sarif_payload)
    markdown_report = active_redactor.redact_text(
        _render_report(
            status,
            list(chains),
            fmt="markdown",
            aligned_edges_count=int(aligned_edges_count),
            termination_reason=overall_termination,
            choke_points=choke_points,
            nodes=nodes,
        )
    )
    _atomic_write_text(run_dir / "report.md", markdown_report + "\n")
    return run_dir


def exploration_run_path(
    workspace_root: str | Path,
    run_id: str,
    runs_dir: str | Path | None = None,
) -> Path:
    """Return the append-only exploration log path of one run."""
    return _resolve_run_dir(workspace_root, run_id, runs_dir=runs_dir) / EXPLORATION_FILENAME


def run_checkpoint_path(
    workspace_root: str | Path,
    run_id: str,
    runs_dir: str | Path | None = None,
) -> Path:
    """Return the stage/batch checkpoint file path of one run."""
    return _resolve_run_dir(workspace_root, run_id, runs_dir=runs_dir) / CHECKPOINT_FILENAME


def run_graph_snapshot_path(
    workspace_root: str | Path,
    run_id: str,
    runs_dir: str | Path | None = None,
) -> Path:
    """Return the run-scoped SecurityGraph snapshot path of one run."""
    return _resolve_run_dir(workspace_root, run_id, runs_dir=runs_dir) / RUN_GRAPH_SNAPSHOT_FILENAME


def load_run_checkpoint(
    workspace_root: str | Path,
    run_id: str,
    *,
    runs_dir: str | Path | None = None,
) -> dict[str, Any] | None:
    """Load persisted ``runs/<run_id>/checkpoint.json`` if present and valid."""
    run_dir = _find_persisted_run_dir(workspace_root, run_id, runs_dir=runs_dir)
    if run_dir is None:
        return None
    doc = _read_json_if_exists(run_dir / CHECKPOINT_FILENAME)
    if not isinstance(doc, dict):
        return None
    return doc


def find_run_graph_snapshot(
    workspace_root: str | Path,
    run_id: str,
    *,
    runs_dir: str | Path | None = None,
) -> Path | None:
    """Return existing ``runs/<run_id>/graph_snapshot.json`` path, or ``None``."""
    run_dir = _find_persisted_run_dir(workspace_root, run_id, runs_dir=runs_dir)
    if run_dir is None:
        return None
    snap = run_dir / RUN_GRAPH_SNAPSHOT_FILENAME
    return snap if snap.is_file() else None


class RunCheckpointStore:
    """Thread-safe atomic persistence for stage- and batch-level pipeline checkpoints."""

    def __init__(
        self,
        workspace_root: str | Path,
        *,
        run_id: str,
        project_id: str,
        runs_dir: str | Path | None = None,
        resumed_from_run_id: str | None = None,
        inherited: dict[str, Any] | None = None,
        collector_fingerprint: str = "",
        redactor: Redactor | None = None,
    ) -> None:
        self._lock = threading.Lock()
        self._redactor: Redactor = redactor or RegexRedactor()
        self.run_id = _validate_run_id(run_id)
        self.project_id = project_id
        self.run_dir = _resolve_run_dir(workspace_root, self.run_id, runs_dir=runs_dir)
        self.run_dir.mkdir(parents=True, exist_ok=True)
        self.path = self.run_dir / CHECKPOINT_FILENAME
        self.graph_snapshot_path = self.run_dir / RUN_GRAPH_SNAPSHOT_FILENAME

        completed_stages: dict[str, dict[str, Any]] = {}
        completed_batches: dict[str, dict[str, str]] = {}
        prior_collector_fp = (
            str(inherited.get("collector_fingerprint") or "")
            if isinstance(inherited, dict)
            else ""
        )
        collector_changed = bool(
            prior_collector_fp
            and collector_fingerprint
            and prior_collector_fp != collector_fingerprint
        )
        if isinstance(inherited, dict):
            raw_stages = inherited.get("completed_stages")
            if isinstance(raw_stages, dict) and not collector_changed:
                for stage_key, stage_meta in raw_stages.items():
                    if isinstance(stage_meta, dict):
                        completed_stages[str(stage_key)] = dict(stage_meta)
            raw_batches = inherited.get("completed_batches")
            if isinstance(raw_batches, dict):
                for stage_key, batch_map in raw_batches.items():
                    # If underlying collector/config sources changed, drop prior recon batch
                    # checkpoints because proxy/config files may not map 1:1 to node attrs.
                    if collector_changed and str(stage_key) == "recon":
                        continue
                    if isinstance(batch_map, dict):
                        completed_batches[str(stage_key)] = {
                            str(k): str(v) for k, v in batch_map.items() if str(k) and str(v)
                        }

        self._state: dict[str, Any] = {
            "schema_version": CHECKPOINT_SCHEMA_VERSION,
            "run_id": self.run_id,
            "project_id": project_id,
            "resumed_from_run_id": resumed_from_run_id or None,
            "collector_fingerprint": str(collector_fingerprint or prior_collector_fp),
            "updated_at": _utc_now_iso(),
            "completed_stages": completed_stages,
            "completed_batches": completed_batches,
            "failed_batches": {},
        }

    def _flush_locked(self) -> None:
        self._state["updated_at"] = _utc_now_iso()
        _atomic_write_json(self.path, self._state)

    def completed_batch_fingerprints(self, stage: str) -> dict[str, str]:
        """Return a snapshot copy of ``{batch_key: fingerprint}`` completed for *stage*."""
        with self._lock:
            return dict(self._state["completed_batches"].get(stage) or {})

    def stage_checkpoint(self, stage: str) -> dict[str, Any] | None:
        """Return the completed stage metadata dict for *stage*, or ``None``."""
        with self._lock:
            entry = self._state["completed_stages"].get(stage)
            return dict(entry) if isinstance(entry, dict) else None

    def invalidate_stage(self, stage: str) -> None:
        """Remove *stage* from completed_stages (e.g. after fingerprint change) and flush."""
        with self._lock:
            if stage in self._state["completed_stages"]:
                self._state["completed_stages"].pop(stage, None)
                self._flush_locked()

    def mark_batch_completed(self, stage: str, batch_key: str, fingerprint: str) -> None:
        """Atomically record a cleanly completed batch and clear any prior failure."""
        if not batch_key or not fingerprint:
            return
        with self._lock:
            stage_batches = self._state["completed_batches"].setdefault(stage, {})
            stage_batches[str(batch_key)] = str(fingerprint)
            stage_failures = self._state["failed_batches"].get(stage)
            if isinstance(stage_failures, dict):
                stage_failures.pop(str(batch_key), None)
            self._flush_locked()

    def mark_batch_failed(self, stage: str, batch_key: str, error: str) -> None:
        """Record a failed/truncated batch without marking it completed."""
        if not batch_key:
            return
        with self._lock:
            stage_failures = self._state["failed_batches"].setdefault(stage, {})
            stage_failures[str(batch_key)] = self._redactor.redact_text(str(error))[:400]
            self._flush_locked()

    def mark_stage_completed(
        self,
        stage: str,
        *,
        fingerprint: str = "",
        detail: str = "",
        meta: dict[str, Any] | None = None,
    ) -> None:
        """Atomically mark a pipeline stage completed with its input fingerprint."""
        with self._lock:
            entry: dict[str, Any] = {
                "completed_at": _utc_now_iso(),
                "fingerprint": str(fingerprint),
                "detail": self._redactor.redact_text(detail),
            }
            if meta:
                entry["meta"] = self._redactor.redact_mapping(dict(meta))
            self._state["completed_stages"][stage] = entry
            self._flush_locked()

    def to_dict(self) -> dict[str, Any]:
        with self._lock:
            raw: dict[str, Any] = json.loads(json.dumps(self._state))
            return raw


def append_exploration_records(
    workspace_root: str | Path,
    run_id: str,
    records: Sequence[dict[str, Any]],
    runs_dir: str | Path | None = None,
    redactor: Redactor | None = None,
) -> Path:
    """Append exploration lineage records to runs/<run_id>/exploration.jsonl.

    The log is append-only on purpose: an exploration lineage is a forensic
    record of what was tried, and rewriting history would destroy the very
    evidence an auditor reads. Records are redacted before they reach disk so
    that source snippets or tokens picked up by an agent never persist.
    """
    active_redactor = redactor or RegexRedactor()
    run_dir = _resolve_run_dir(workspace_root, run_id, runs_dir=runs_dir)
    run_dir.mkdir(parents=True, exist_ok=True)
    path = run_dir / EXPLORATION_FILENAME
    lines: list[str] = []
    for record in records:
        payload = active_redactor.redact_mapping(dict(record))
        lines.append(json.dumps(payload, ensure_ascii=False, sort_keys=True))
    if not lines:
        return path
    with _EXPLORATION_APPEND_LOCK:
        with path.open("a", encoding="utf-8") as handle:
            for line in lines:
                handle.write(line + "\n")
            handle.flush()
            os.fsync(handle.fileno())
    return path


def load_exploration_records(
    workspace_root: str | Path,
    run_id: str,
    runs_dir: str | Path | None = None,
) -> list[dict[str, Any]]:
    """Read back the exploration lineage records of one run (skipping malformed lines)."""
    path = exploration_run_path(workspace_root, run_id, runs_dir=runs_dir)
    if not path.is_file():
        return []
    try:
        raw_text = path.read_text(encoding="utf-8")
    except OSError:
        return []
    records: list[dict[str, Any]] = []
    for line in raw_text.splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        try:
            parsed = json.loads(stripped)
        except json.JSONDecodeError:
            continue
        if isinstance(parsed, dict):
            records.append(parsed)
    return records


def _build_run_record(
    run_id: str,
    run_dir: Path,
    *,
    include_details: bool,
) -> dict[str, Any] | None:
    progress_doc = _read_json_if_exists(run_dir / "progress.json")
    summary_doc = _read_json_if_exists(run_dir / "summary.json")
    if progress_doc is None and summary_doc is None:
        return None

    chains_doc = _read_json_if_exists(run_dir / "chains.json") if include_details else None
    audit_doc = _read_json_if_exists(run_dir / "audit_log.json") if include_details else None
    checkpoint_doc = _read_json_if_exists(run_dir / CHECKPOINT_FILENAME)
    has_sarif = (run_dir / "report.sarif.json").is_file()

    workspace_obj = (
        (summary_doc or {}).get("workspace")
        or (progress_doc or {}).get("workspace")
        or {}
    )
    telemetry_obj = (
        (summary_doc or {}).get("telemetry")
        or (progress_doc or {}).get("telemetry")
        or {}
    )
    status = str((progress_doc or {}).get("status") or "completed")
    stages = list((progress_doc or {}).get("stages") or [])
    if not stages and summary_doc is not None:
        stages = [
            {
                "id": stage_id,
                "label": label,
                "status": "completed",
                "started_at": None,
                "finished_at": summary_doc.get("generated_at"),
                "elapsed_ms": 0.0,
                "detail": "",
            }
            for stage_id, label in PIPELINE_STAGES
        ]

    started_at = (
        (progress_doc or {}).get("started_at")
        or (summary_doc or {}).get("generated_at")
        or datetime.fromtimestamp(run_dir.stat().st_mtime, tz=timezone.utc).isoformat()
    )
    updated_at = (progress_doc or {}).get("updated_at") or (summary_doc or {}).get("generated_at") or started_at
    finished_at = (progress_doc or {}).get("finished_at") or (summary_doc or {}).get("generated_at")
    elapsed_ms = (progress_doc or {}).get("elapsed_ms")
    if elapsed_ms is None:
        elapsed_ms = telemetry_obj.get("elapsed_ms", 0.0) if isinstance(telemetry_obj, dict) else 0.0

    record: dict[str, Any] = {
        "run_id": run_id,
        "project_id": (
            (progress_doc or {}).get("project_id")
            or (workspace_obj.get("project_id") if isinstance(workspace_obj, dict) else "")
            or ""
        ),
        "command": str((progress_doc or {}).get("command") or "run"),
        "source": str((progress_doc or {}).get("source") or "cli"),
        "status": status,
        "started_at": started_at,
        "updated_at": updated_at,
        "finished_at": finished_at,
        "elapsed_ms": float(elapsed_ms or 0.0),
        "current_stage": (progress_doc or {}).get("current_stage"),
        "progress_pct": int(
            (progress_doc or {}).get("progress_pct", _compute_progress_pct(stages, status))
        ),
        "stages": stages,
        "progress": dict((progress_doc or {}).get("progress") or {}),
        "workspace": workspace_obj if isinstance(workspace_obj, dict) else {},
        "telemetry": telemetry_obj if isinstance(telemetry_obj, dict) else {},
        "error": (progress_doc or {}).get("error"),
        "has_sarif": has_sarif,
        "has_checkpoint": checkpoint_doc is not None,
    }
    if checkpoint_doc is not None:
        record["checkpoint"] = {
            "completed_stages": sorted(
                str(k) for k in (checkpoint_doc.get("completed_stages") or {}).keys()
            ),
            "completed_batches": {
                str(stage): sorted(str(k) for k in batches.keys())
                for stage, batches in (checkpoint_doc.get("completed_batches") or {}).items()
                if isinstance(batches, dict)
            },
            "resumed_from_run_id": checkpoint_doc.get("resumed_from_run_id"),
            "updated_at": checkpoint_doc.get("updated_at"),
        }
    if include_details:
        record["events"] = list((progress_doc or {}).get("events") or [])
        record["chains"] = list((chains_doc or {}).get("chains") or [])
        record["agent_runs"] = dict((audit_doc or {}).get("agent_runs") or {})
        if isinstance((summary_doc or {}).get("choke_points"), list):
            record["choke_points"] = list((summary_doc or {}).get("choke_points") or [])
        if "aligned_edges_count" in (summary_doc or {}):
            record["aligned_edges_count"] = int((summary_doc or {}).get("aligned_edges_count") or 0)
        if isinstance((summary_doc or {}).get("observations_by_grade"), dict):
            record["observations_by_grade"] = dict((summary_doc or {}).get("observations_by_grade") or {})
        if "white_box_anchoring_rate" in (summary_doc or {}):
            record["white_box_anchoring_rate"] = (summary_doc or {}).get("white_box_anchoring_rate")
        record["result"] = (
            {
                "workspace": record["workspace"],
                "chains": record["chains"],
                "telemetry": record["telemetry"],
            }
            if status == "completed" and (record["workspace"] or record["chains"])
            else None
        )
    return record


def list_persisted_runs(
    workspace_root: str | Path,
    *,
    runs_dir: str | Path | None = None,
    limit: int = 50,
) -> list[dict[str, Any]]:
    """List persisted runs under ``<workspace>/runs/`` sorted newest-first."""
    base_runs = _resolve_runs_base(workspace_root, runs_dir=runs_dir)
    if not base_runs.is_dir():
        return []
    records: list[dict[str, Any]] = []
    for entry in base_runs.iterdir():
        if not entry.is_dir():
            continue
        name = entry.name
        if not _SAFE_RUN_ID_RE.match(name) or name in (".", ".."):
            continue
        rec = _build_run_record(name, entry, include_details=False)
        if rec is not None:
            records.append(rec)
    records.sort(key=lambda r: (str(r.get("started_at") or ""), str(r.get("run_id") or "")), reverse=True)
    return records[: max(1, limit)]


def load_persisted_run(
    workspace_root: str | Path,
    run_id: str,
    *,
    runs_dir: str | Path | None = None,
) -> dict[str, Any]:
    """Load full persisted progress, chains, and audit summary for ``run_id``."""
    run_dir = _find_persisted_run_dir(workspace_root, run_id, runs_dir=runs_dir)
    if run_dir is None:
        raise KeyError(f"Persisted run {run_id!r} not found.")
    rec = _build_run_record(run_dir.name, run_dir, include_details=True)
    if rec is None:
        raise KeyError(f"Persisted run {run_id!r} contains no readable metadata.")
    return rec


def load_persisted_run_sarif(
    workspace_root: str | Path,
    run_id: str,
    *,
    runs_dir: str | Path | None = None,
) -> dict[str, Any]:
    """Load persisted ``report.sarif.json`` for ``run_id``."""
    run_dir = _find_persisted_run_dir(workspace_root, run_id, runs_dir=runs_dir)
    if run_dir is None:
        raise KeyError(f"SARIF report for run {run_id!r} not found.")
    sarif = _read_json_if_exists(run_dir / "report.sarif.json")
    if sarif is None:
        raise KeyError(f"SARIF report for run {run_id!r} not found.")
    return sarif


def invalidate_stale_pruning_decisions(
    chains_payload: Sequence[dict[str, Any]] | list[dict[str, Any]],
    *,
    alignment_fingerprint: str | None = None,
    snapshot_fingerprint: str | None = None,
    layer_timestamps: dict[str, str] | None = None,
    max_time_drift_seconds: float | None = None,
) -> list[str]:
    """Return the chain IDs whose recorded pruning decision is now stale (PRD §6.2).

    A pruning decision records the gate, evidence, `scope`, and the alignment /
    snapshot fingerprint it was taken against. When alignment or the snapshot
    fingerprint changes the decision is invalidated and the chain must be
    re-evaluated instead of silently staying pruned. The input `chains_payload`
    is the persisted `chains.json` list; the returned IDs are those whose
    `pruning_decision` no longer matches the supplied fingerprints.

    N4-0 / PRD §6.10: invalidation is also keyed on **per-layer collection
    timestamps**. When `layer_timestamps` (layer -> ISO-8601 collected_at) shows
    a cross-layer time drift beyond `max_time_drift_seconds`, a decision that
    depends on a skewed layer is invalidated and re-evaluated — a re-collect of
    one layer therefore invalidates only the decisions that depend on it.
    """
    stale: list[str] = []
    for entry in chains_payload or []:
        if not isinstance(entry, dict):
            continue
        decision = entry.get("pruning_decision")
        if not isinstance(decision, dict):
            continue
        chain_id = str(entry.get("chain_id") or "")
        recorded_alignment = str(decision.get("alignment_fingerprint") or "")
        recorded_snapshot = str(decision.get("snapshot_fingerprint") or "")
        if alignment_fingerprint is not None and alignment_fingerprint != recorded_alignment:
            stale.append(chain_id)
        elif snapshot_fingerprint is not None and snapshot_fingerprint != recorded_snapshot:
            stale.append(chain_id)

    if layer_timestamps:
        threshold = (
            float(max_time_drift_seconds)
            if max_time_drift_seconds is not None
            else DEFAULT_MAX_TIME_DRIFT_SECONDS
        )
        skewed = invalidate_pruning_for_layers(
            chains_payload or [],
            layer_timestamps=layer_timestamps,
            threshold_seconds=threshold,
        )
        for chain_id in skewed:
            if chain_id not in stale:
                stale.append(chain_id)
    return stale


def runs_directory_signature(
    workspace_root: str | Path,
    *,
    runs_dir: str | Path | None = None,
) -> str:
    """Compute a lightweight change signature for SSE polling without reading JSON files."""
    base_runs = _resolve_runs_base(workspace_root, runs_dir=runs_dir)
    if not base_runs.is_dir():
        return ""
    tokens: list[str] = []
    try:
        entries = sorted(base_runs.iterdir(), key=lambda p: p.name)
    except OSError:
        return ""
    for entry in entries:
        if not entry.is_dir() or not _SAFE_RUN_ID_RE.match(entry.name):
            continue
        for fname in (
            "progress.json",
            "summary.json",
            "chains.json",
            EXPLORATION_FILENAME,
            CHECKPOINT_FILENAME,
        ):
            fpath = entry / fname
            try:
                st = fpath.stat()
            except OSError:
                continue
            tokens.append(f"{entry.name}/{fname}:{st.st_mtime_ns}:{st.st_size}")
    return "|".join(tokens)


__all__ = [
    "CHECKPOINT_FILENAME",
    "CHECKPOINT_SCHEMA_VERSION",
    "EXPLORATION_FILENAME",
    "PIPELINE_STAGES",
    "RUN_GRAPH_SNAPSHOT_FILENAME",
    "RunCheckpointStore",
    "RunProgressTracker",
    "append_exploration_records",
    "exploration_run_path",
    "find_run_graph_snapshot",
    "generate_run_id",
    "load_exploration_records",
    "load_run_checkpoint",
    "list_persisted_runs",
    "load_persisted_run",
    "invalidate_stale_pruning_decisions",
    "run_checkpoint_path",
    "run_graph_snapshot_path",
    "load_persisted_run_sarif",
    "runs_directory_signature",
    "save_run_audit",
    "serialize_chain",
]
