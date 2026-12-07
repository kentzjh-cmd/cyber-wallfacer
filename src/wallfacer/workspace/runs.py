"""Redacted audit bundle persistence under workspace ``runs/<run_id>/``."""

from __future__ import annotations

import json
import re
from collections.abc import Sequence
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from wallfacer.agentcore import AgentRunResult, RegexRedactor
from wallfacer.cli.sarif import chains_to_sarif
from wallfacer.models import AttackChain
from wallfacer.workspace import WorkspaceStatus

_SAFE_RUN_ID_RE = re.compile(r"^[A-Za-z0-9._-]+$")


def _serialize_status(status: WorkspaceStatus) -> dict[str, Any]:
    return {
        "project_id": status.project_id,
        "workspace_name": status.workspace_name,
        "source_statuses": {k: v.value for k, v in status.source_statuses.items()},
        "node_count": status.node_count,
        "edge_count": status.edge_count,
        "unaligned_node_ids": list(status.unaligned_node_ids),
        "chain_counts_by_status": {k.value: v for k, v in status.chain_counts_by_status.items()},
    }


def _serialize_chain(chain: AttackChain) -> dict[str, Any]:
    return {
        "chain_id": chain.chain_id,
        "project_id": chain.project_id,
        "target_node_id": chain.target_node_id,
        "anchor_node_id": chain.anchor_node_id,
        "status": chain.status.value,
        "broken_stage": chain.broken_stage.value if chain.broken_stage else None,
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
                "verification_level": g.verification_level.value,
                "description": g.description,
                "evidences": [
                    {"source": e.source, "location": e.location, "summary": e.summary}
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
            }
            for r in chain.remediations
        ],
        "closure_evidences": [
            {"source": e.source, "location": e.location, "summary": e.summary}
            for e in chain.closure_evidences
        ],
    }


def save_run_audit(
    workspace_root: str | Path,
    status: WorkspaceStatus,
    chains: Sequence[AttackChain],
    agent_runs: dict[str, AgentRunResult] | None = None,
    run_id: str | None = None,
    runs_dir: str | Path | None = None,
    telemetry: dict[str, Any] | None = None,
    sandbox_backend: str | None = None,
) -> Path:
    """Persist redacted ``summary.json``, ``chains.json``, ``audit_log.json``, ``report.sarif.json``, and ``report.md``."""
    from wallfacer.cli.render import _render_report

    redactor = RegexRedactor()
    effective_run_id = run_id or datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    if (
        not _SAFE_RUN_ID_RE.match(effective_run_id)
        or effective_run_id in (".", "..")
    ):
        raise ValueError(f"Invalid run_id {effective_run_id!r}: must match ^[A-Za-z0-9._-]+$")
    base_runs = (Path(runs_dir) if runs_dir is not None else Path(workspace_root) / "runs").resolve()
    run_dir = (base_runs / effective_run_id).resolve()
    if not run_dir.is_relative_to(base_runs) or run_dir == base_runs:
        raise ValueError(f"run_id {effective_run_id!r} escapes runs directory {base_runs}")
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

    summary_payload = redactor.redact_mapping(
        {
            "run_id": effective_run_id,
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "workspace": _serialize_status(status),
            "telemetry": summary_telemetry,
        }
    )
    chains_payload = redactor.redact_mapping(
        {
            "run_id": effective_run_id,
            "chains": [_serialize_chain(c) for c in chains],
        }
    )
    audit_payload = redactor.redact_mapping(
        {
            "run_id": effective_run_id,
            "agent_runs": {
                cid: {
                    "final_answer": res.final_answer,
                    "steps_used": res.steps_used,
                    "tool_calls_used": res.tool_calls_used,
                    "prompt_tokens": res.prompt_tokens,
                    "completion_tokens": res.completion_tokens,
                    "tokens_used": res.tokens_used,
                    "elapsed_ms": res.elapsed_ms,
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
    sarif_payload = redactor.redact_mapping(chains_to_sarif(status, chains))

    (run_dir / "summary.json").write_text(
        json.dumps(summary_payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    (run_dir / "chains.json").write_text(
        json.dumps(chains_payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    (run_dir / "audit_log.json").write_text(
        json.dumps(audit_payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    (run_dir / "report.sarif.json").write_text(
        json.dumps(sarif_payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    markdown_report = redactor.redact_text(
        _render_report(status, list(chains), fmt="markdown")
    )
    (run_dir / "report.md").write_text(markdown_report + "\n", encoding="utf-8")
    return run_dir


__all__ = ["save_run_audit"]
