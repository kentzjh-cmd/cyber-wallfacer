"""CLI serialization and report rendering helpers."""

from __future__ import annotations

import json
from typing import Any

from wallfacer.cli.sarif import chains_to_sarif
from wallfacer.deduction import CodeAuditReport, CollaborationReport
from wallfacer.graph import ConfigReconReport
from wallfacer.models import AttackChain
from wallfacer.workspace import WorkspaceStatus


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
                "gate_id": gate.gate_id,
                "priority": gate.priority,
                "stage": gate.stage.value,
                "layer": gate.layer.value,
                "verdict": gate.verdict.value,
                "verification_level": gate.verification_level.value,
                "description": gate.description,
                "evidences": [
                    {"source": ev.source, "location": ev.location, "summary": ev.summary}
                    for ev in gate.evidences
                ],
            }
            for gate in chain.ordered_gates()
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
            {"source": ev.source, "location": ev.location, "summary": ev.summary}
            for ev in chain.closure_evidences
        ],
    }


def _serialize_audit_report(report: CodeAuditReport) -> dict[str, Any]:
    return {
        "project_id": report.project_id,
        "audited_endpoints": list(report.audited_endpoints),
        "audited_targets": list(report.audited_targets),
        "target_counts": dict(report.target_counts),
        "llm_skipped": report.llm_skipped,
        "skip_reason": report.skip_reason,
        "discovered_sink_ids": list(report.discovered_sink_ids),
        "total_sink_count": report.total_sink_count,
        "active_sink_count": report.active_sink_count,
        "suppressed_sink_count": report.suppressed_sink_count,
        "stale_sink_count": report.stale_sink_count,
        "linked_call_edges": report.linked_call_edges,
        "agent_runs_count": len(report.agent_runs),
        "batch_errors": dict(report.batch_errors),
    }


def _serialize_recon_report(report: ConfigReconReport) -> dict[str, Any]:
    return {
        "project_id": report.project_id,
        "inspected_targets": list(report.inspected_targets),
        "unaligned_before": list(report.unaligned_before),
        "unaligned_after": list(report.unaligned_after),
        "created_edges_count": len(report.created_edges),
        "discovered_node_ids": list(report.discovered_node_ids),
        "enriched_node_ids": list(report.enriched_node_ids),
        "agent_runs_count": len(report.agent_runs),
        "batch_errors": dict(report.batch_errors),
    }


def _render_recon_report(
    status: WorkspaceStatus,
    report: ConfigReconReport,
    aligned_edges_count: int,
    fmt: str,
) -> str:
    if fmt == "json":
        return json.dumps(
            {
                "aligned_edges_count": aligned_edges_count,
                "workspace": _serialize_status(status),
                "recon": _serialize_recon_report(report),
            },
            indent=2,
            ensure_ascii=False,
        )
    if fmt == "markdown":
        lines = [
            f"# Cyber Wallfacer Config Recon & Alignment: {status.workspace_name} (`{status.project_id}`)",
            "",
            f"- Aligned Cross-Layer Edges: **{aligned_edges_count}** | Recon Edges Added: **{len(report.created_edges)}**",
            f"- Inspected Gap Targets: `{list(report.inspected_targets)}`",
            f"- Discovered Nodes: `{list(report.discovered_node_ids)}` | Enriched Nodes: `{list(report.enriched_node_ids)}`",
            f"- Unaligned Before -> After: `{len(report.unaligned_before)}` -> `{len(report.unaligned_after)}`",
            f"- Agent Runs Executed: **{len(report.agent_runs)}**",
        ]
        return "\n".join(lines)
    return "\n".join(
        [
            f"Workspace: {status.workspace_name} ({status.project_id})",
            f"Aligned Cross-Layer Edges: {aligned_edges_count} (recon +{len(report.created_edges)})",
            f"Inspected Gap Targets ({len(report.inspected_targets)}): {list(report.inspected_targets)}",
            f"Discovered Nodes: {list(report.discovered_node_ids)} | Enriched: {list(report.enriched_node_ids)}",
            f"Unaligned Nodes: {list(report.unaligned_after)}",
        ]
    )


def _render_audit_report(
    status: WorkspaceStatus,
    report: CodeAuditReport,
    fmt: str,
) -> str:
    if fmt == "json":
        return json.dumps(
            {
                "workspace": _serialize_status(status),
                "audit": _serialize_audit_report(report),
            },
            indent=2,
            ensure_ascii=False,
        )
    if fmt == "markdown":
        lines = [
            f"# Cyber Wallfacer Code Audit: {status.workspace_name} (`{status.project_id}`)",
            "",
            f"- Audited Endpoints: `{list(report.audited_endpoints)}`",
            f"- Newly Discovered Sinks: `{list(report.discovered_sink_ids)}`",
            (
                f"- Code Sinks: **{report.active_sink_count}** active / **{report.suppressed_sink_count}** suppressed "
                f"/ **{report.stale_sink_count}** stale (total {report.total_sink_count}) "
                f"| Endpoint->Sink CALLS Edges: **{report.linked_call_edges}**"
            ),
            f"- Agent Runs Executed: **{len(report.agent_runs)}**",
        ]
        return "\n".join(lines)
    return "\n".join(
        [
            f"Workspace: {status.workspace_name} ({status.project_id})",
            f"Audited Endpoints ({len(report.audited_endpoints)}): {list(report.audited_endpoints)}",
            f"Discovered Sinks ({len(report.discovered_sink_ids)}): {list(report.discovered_sink_ids)}",
            (
                f"Code Sinks: {report.active_sink_count} active / {report.suppressed_sink_count} suppressed "
                f"/ {report.stale_sink_count} stale (total {report.total_sink_count}) "
                f"| CALLS Edges: {report.linked_call_edges}"
            ),
        ]
    )


def _serialize_collaboration_report(report: CollaborationReport) -> dict[str, Any]:
    return {
        "tasks_count": len(report.tasks),
        "observations_count": len(report.observations),
        "cancelled_task_ids": list(report.cancelled_task_ids),
        "closure_proofs_count": len(report.closure_proofs),
        "closed_chains_count": sum(1 for p in report.closure_proofs if p.closed),
        "rounds_by_gate": dict(report.rounds_by_gate),
        "budget_exhausted_reason": report.budget_exhausted_reason,
        "errors": list(report.errors),
        "telemetry": {
            "elapsed_ms": report.telemetry.elapsed_ms,
            "prompt_tokens": report.telemetry.prompt_tokens,
            "completion_tokens": report.telemetry.completion_tokens,
            "total_tokens": report.telemetry.total_tokens,
            "probes_sent": report.telemetry.probes_sent,
            "waf_triggered": report.telemetry.waf_triggered,
            "wasted_probes": report.telemetry.wasted_probes,
            "unexecuted_probes": report.telemetry.unexecuted_probes,
            "preflight_rejections": report.telemetry.preflight_rejections,
        },
    }


def _render_report(
    status: WorkspaceStatus,
    chains: list[AttackChain],
    fmt: str,
    aligned_edges_count: int = 0,
    collaboration_report: CollaborationReport | None = None,
) -> str:
    if fmt == "sarif":
        return json.dumps(chains_to_sarif(status, chains), indent=2, ensure_ascii=False)
    if fmt == "json":
        payload: dict[str, Any] = {
            "workspace": _serialize_status(status),
            "aligned_edges_count": aligned_edges_count,
            "chains": [_serialize_chain(c) for c in chains],
        }
        if collaboration_report is not None:
            payload["collaboration"] = _serialize_collaboration_report(collaboration_report)
        return json.dumps(
            payload,
            indent=2,
            ensure_ascii=False,
        )

    is_md = fmt == "markdown"
    lines: list[str] = []
    if is_md:
        lines.append(f"# Cyber Wallfacer Report: {status.workspace_name} (`{status.project_id}`)")
        lines.append("")
        lines.append("## Workspace Summary")
        lines.append(
            f"- Nodes: **{status.node_count}** | Edges: **{status.edge_count}** | "
            f"Aligned Cross-Layer Edges: **{aligned_edges_count}**"
        )
        lines.append(f"- Unaligned Nodes: `{status.unaligned_node_ids}`")
        lines.append(
            "- Sources: "
            + ", ".join(f"`{sid}={st.value}`" for sid, st in status.source_statuses.items())
        )
        lines.append("")
        lines.append("## Deduced Attack Chains (Kill Chain P1 -> P2 -> P3)")
    else:
        lines.append(f"Workspace: {status.workspace_name} ({status.project_id})")
        lines.append(
            f"Graph: {status.node_count} nodes, {status.edge_count} edges, {aligned_edges_count} aligned"
        )
        lines.append(
            "Sources: " + ", ".join(f"{sid}={st.value}" for sid, st in status.source_statuses.items())
        )
        lines.append("")

    for chain in chains:
        broken = chain.broken_stage.value if chain.broken_stage else "none"
        if is_md:
            lines.append(f"### Chain `{chain.chain_id}`")
            lines.append(
                f"- Status: **{chain.status.value}** | Impact: `{chain.impact_level.value}` | "
                f"Broken Stage: `{broken}` | Verification: `{chain.verification_level.value}`"
            )
            lines.append(f"- Path: `{' -> '.join(chain.path_node_ids)}`")
            if chain.crown_jewel_ids:
                lines.append(f"- Crown Jewels: `{chain.crown_jewel_ids}`")
            lines.append(f"- Blast Radius: `{chain.blast_radius_node_ids}`")
            lines.append("- Gates (P1 -> P2 -> P3):")
        else:
            lines.append(
                f"[{chain.status.value.upper()}] {chain.chain_id} "
                f"(impact={chain.impact_level.value}, broken_stage={broken})"
            )
            lines.append(f"  Path: {' -> '.join(chain.path_node_ids)}")
            if chain.crown_jewel_ids:
                lines.append(f"  Crown Jewels: {', '.join(chain.crown_jewel_ids)}")
            lines.append(f"  Blast Radius: {', '.join(chain.blast_radius_node_ids) or 'none'}")

        for gate in chain.ordered_gates():
            ev_summary = "; ".join(f"[{e.source}] {e.summary}" for e in gate.evidences)
            if is_md:
                lines.append(
                    f"  - `P{gate.priority}` `{gate.stage.value}` (`{gate.layer.value}`) -> "
                    f"**{gate.verdict.value}**: {gate.description} ({ev_summary})"
                )
            else:
                lines.append(
                    f"    P{gate.priority} {gate.stage.value} ({gate.layer.value}): "
                    f"{gate.verdict.value} - {gate.description}"
                )

        if chain.remediations:
            if is_md:
                lines.append("- Ranked Remediations:")
                for rem in chain.remediations:
                    lines.append(
                        f"  - `[{rem.estimated_cost}/{rem.time_to_apply}]` `{rem.action_type}`: {rem.title}"
                    )
            else:
                lines.append("  Remediations:")
                for rem in chain.remediations:
                    lines.append(
                        f"    [{rem.estimated_cost}/{rem.time_to_apply}] {rem.action_type}: {rem.title}"
                    )

        if chain.closure_evidences:
            closure_summary = "; ".join(f"[{e.source}] {e.summary}" for e in chain.closure_evidences)
            if is_md:
                lines.append(f"- Proof-of-Closure: {closure_summary}")
            else:
                lines.append(f"  Proof-of-Closure: {closure_summary}")

        lines.append("")

    return "\n".join(lines).rstrip()


__all__ = [
    "_render_audit_report",
    "_render_recon_report",
    "_render_report",
    "_serialize_audit_report",
    "_serialize_chain",
    "_serialize_collaboration_report",
    "_serialize_recon_report",
    "_serialize_status",
]
