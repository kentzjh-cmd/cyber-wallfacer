"""CLI serialization and report rendering helpers."""

from __future__ import annotations

import json
from collections.abc import Sequence
from typing import Any

from wallfacer.cli.sarif import chains_to_sarif
from wallfacer.closure import render_choke_points_markdown
from wallfacer.deduction import CodeAuditReport, CollaborationReport
from wallfacer.graph import ConfigReconReport
from wallfacer.models import AttackChain, ChokePointRecommendation
from wallfacer.service.decision_report import build_decision_report
from wallfacer.workspace import WorkspaceStatus
from wallfacer.workspace import serialize_workspace_status as _serialize_status
from wallfacer.workspace.runs import serialize_chain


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
            f"- Agent Runs Executed: **{len(report.agent_runs)}** | Batch Errors: **{len(report.batch_errors)}**",
            f"- Audited Targets ({len(report.audited_targets)}): `{list(report.audited_targets)}`",
        ]
        if report.batch_errors:
            lines.append("")
            lines.append("### Batch Errors")
            for batch_key, err in sorted(report.batch_errors.items()):
                lines.append(f"- `{batch_key}`: {err}")
        return "\n".join(lines)
    text_lines = [
        f"Workspace: {status.workspace_name} ({status.project_id})",
        f"Audited Endpoints ({len(report.audited_endpoints)}): {list(report.audited_endpoints)}",
        f"Audited Targets ({len(report.audited_targets)}): {list(report.audited_targets)}",
        f"Discovered Sinks ({len(report.discovered_sink_ids)}): {list(report.discovered_sink_ids)}",
        (
            f"Code Sinks: {report.active_sink_count} active / {report.suppressed_sink_count} suppressed "
            f"/ {report.stale_sink_count} stale (total {report.total_sink_count}) "
            f"| CALLS Edges: {report.linked_call_edges}"
        ),
        f"Agent Runs Executed: {len(report.agent_runs)} | Batch Errors: {len(report.batch_errors)}",
    ]
    if report.batch_errors:
        for batch_key, err in sorted(report.batch_errors.items()):
            text_lines.append(f"Batch Error [{batch_key}]: {err}")
    return "\n".join(text_lines)


def _serialize_collaboration_report(report: CollaborationReport) -> dict[str, Any]:
    return {
        "tasks_count": len(report.tasks),
        "observations_count": len(report.observations),
        "cancelled_task_ids": list(report.cancelled_task_ids),
        "closure_proofs_count": len(report.closure_proofs),
        "closed_chains_count": sum(1 for p in report.closure_proofs if p.closed),
        "rounds_by_gate": dict(report.rounds_by_gate),
        "budget_exhausted_reason": report.budget_exhausted_reason,
        "completion_reason": report.completion_reason,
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
            "sandbox_backend": report.telemetry.sandbox_backend,
        },
    }


def _escape_md_cell(text: str) -> str:
    return text.replace("|", "\\|").replace("\r", " ").replace("\n", " ").strip()


def _has_source_to_sink_path(chain: AttackChain) -> bool:
    """Return whether the chain carries a route endpoint on its path.

    A static finding that no route reaches is a candidate, not a reachable
    chain: the finding stays in the graph, but the report has to say so.
    """
    return any(node_id.startswith("ep:") for node_id in chain.path_node_ids)


def _format_blast_radius_text(node_ids: Sequence[str], *, max_items: int = 12) -> str:
    """Return a capped, single line summary of the blast radius of a chain.

    A runtime baseline of a real workload carries thousands of CVE nodes, so
    an uncapped list buries the chain summary it belongs to.
    """
    if not node_ids:
        return "none"
    if len(node_ids) <= max_items:
        return ", ".join(node_ids)
    shown = ", ".join(node_ids[:max_items])
    return f"{shown} (+{len(node_ids) - max_items} more)"


def _format_blast_radius(node_ids: Sequence[str], *, max_assets: int = 15) -> str:
    if not node_ids:
        return "`none`"
    assets = [nid for nid in node_ids if not str(nid).startswith(("vuln:", "cve:"))]
    vuln_count = len(node_ids) - len(assets)
    parts: list[str] = []
    if assets:
        shown = assets[:max_assets]
        parts.append(", ".join(f"`{a}`" for a in shown))
        if len(assets) > max_assets:
            parts.append(f"+ {len(assets) - max_assets} more workload asset(s)")
    if vuln_count:
        parts.append(f"+ {vuln_count} baseline CVE finding(s)")
    return " ".join(parts) if parts else "`none`"


def _patch_code_lang(preview: str) -> str:
    stripped = preview.lstrip()
    if stripped.startswith("{"):
        return "json"
    if stripped.startswith("<"):
        return "xml"
    if stripped.startswith("SecRule"):
        return "apache"
    if stripped.startswith("//"):
        return "javascript"
    if stripped.startswith("location "):
        return "nginx"
    if stripped.startswith('resource "'):
        return "hcl"
    if stripped.startswith(("networks:", "securityContext:", "ports:", "cap_drop:")):
        return "yaml"
    return "text"


def _serialize_choke_point(cp: ChokePointRecommendation) -> dict[str, Any]:
    return {
        "node_id": cp.node_id,
        "node_type": cp.node_type.value,
        "layer": cp.layer.value,
        "name": cp.name,
        "covered_chain_ids": list(cp.covered_chain_ids),
        "newly_cut_chain_ids": list(cp.newly_cut_chain_ids),
        "total_active_chains": cp.total_active_chains,
        "cut_ratio": cp.cut_ratio,
        "cumulative_cut_ratio": cp.cumulative_cut_ratio,
        "weighted_cut_risk": cp.weighted_cut_risk,
        "remediation_cost": cp.remediation_cost,
        "leverage_score": cp.leverage_score,
        "frontier_risk_reduction": cp.frontier_risk_reduction,
        "top_frontier_chains_cut": cp.top_frontier_chains_cut,
        "target_summary": cp.target_summary,
        "recommended_action": cp.recommended_action,
        "rationale": cp.rationale,
        "advisory": cp.advisory,
    }


def _serialize_runtime_observation(node: Any) -> dict[str, Any]:
    return {
        "node_id": node.node_id,
        "name": node.name,
        "evidence_grade": str(node.attributes.get("evidence_grade") or "observed"),
        "vuln_type": str(node.attributes.get("vuln_type") or ""),
        "entry_point": str(node.attributes.get("entry_point") or ""),
        "summary": str(node.attributes.get("summary") or ""),
        "receipt_ids": list(node.attributes.get("receipt_ids") or ()),
        "hint_file": str(node.attributes.get("hint_file") or ""),
        "hint_line": int(node.attributes.get("hint_line") or 0),
    }


def render_report(
    status: WorkspaceStatus,
    chains: list[AttackChain],
    fmt: str,
    aligned_edges_count: int = 0,
    collaboration_report: CollaborationReport | None = None,
    choke_points: Sequence[ChokePointRecommendation] | None = None,
    termination_reason: str | None = None,
    runtime_observations: Sequence[Any] | None = None,
    nodes: Sequence[Any] | None = None,
    risk_delta: Any | None = None,
) -> str:
    effective_termination = termination_reason or (
        collaboration_report.termination_reason.value
        if collaboration_report is not None
        else None
    )
    pending_observations = [
        obs
        for obs in (runtime_observations or ())
        if str(obs.attributes.get("evidence_grade") or "observed") == "observed"
    ]
    if fmt == "sarif":
        return json.dumps(
            chains_to_sarif(
                status,
                chains,
                termination_reason=effective_termination,
                runtime_observations=pending_observations or None,
            ),
            indent=2,
            ensure_ascii=False,
        )
    decision_report = build_decision_report(
        chains,
        choke_points=list(choke_points or ()),
        nodes=list(nodes or runtime_observations or ()),
    )
    if fmt == "json":
        payload: dict[str, Any] = {
            "workspace": _serialize_status(status),
            "aligned_edges_count": aligned_edges_count,
            "decision_report": decision_report,
            "chains": [serialize_chain(c) for c in chains],
        }
        if effective_termination is not None:
            payload["termination_reason"] = effective_termination
        if collaboration_report is not None and collaboration_report.completion_reason:
            payload["completion_reason"] = collaboration_report.completion_reason
        if choke_points:
            payload["choke_points"] = [_serialize_choke_point(cp) for cp in choke_points]
        if pending_observations:
            payload["runtime_observations"] = [
                _serialize_runtime_observation(obs) for obs in pending_observations
            ]
        if collaboration_report is not None:
            payload["collaboration"] = _serialize_collaboration_report(collaboration_report)
        if risk_delta is not None:
            payload["risk_delta"] = risk_delta.to_dict() if hasattr(risk_delta, "to_dict") else dict(risk_delta)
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
        lines.append(f"- Unaligned Nodes: `{len(status.unaligned_node_ids)}`")
        lines.append(
            "- Sources: "
            + ", ".join(f"`{sid}={st.value}`" for sid, st in status.source_statuses.items())
        )
        lines.append("")

        status_counts: dict[str, int] = {}
        sandbox_confirmed = 0
        crown_jewels: list[str] = []
        for ch in chains:
            status_counts[ch.status.value] = status_counts.get(ch.status.value, 0) + 1
            if ch.verification_level.value == "sandbox_confirmed":
                sandbox_confirmed += 1
            for cj in ch.crown_jewel_ids:
                if cj not in crown_jewels:
                    crown_jewels.append(cj)

        lines.append("## Decision Summary")
        lines.append("_Five decision views before the raw chain list (N2-3)._")
        lines.append("| Decision View | Value |")
        lines.append("| --- | --- |")
        nr = decision_report["noise_reduction"]
        lines.append(
            f"| Noise Reduction | {nr['noise_chains']}/{nr['total_chains']} noise filtered "
            f"({nr['noise_reduction'] * 100:.1f}%; {nr['signal_chains']} signal) |"
        )
        cf = decision_report["confirmed_chains"]
        static_cands = int(cf.get("static_analysis_candidates") or 0)
        cf_label = (
            f"{cf['count']} ({static_cands} unverified static candidate(s))"
            if static_cands
            else f"{cf['count']}"
        )
        lines.append(f"| Confirmed Chains | {cf_label} |")
        ad = decision_report.get("agent_discoveries") or {}
        if ad.get("confirmed_count") or ad.get("refuted_count"):
            by_tier = ad.get("by_tier") or {}
            tier_bits = [
                f"{by_tier['runtime_proven']} runtime-proven" if by_tier.get("runtime_proven") else "",
                f"{by_tier['code_confirmed']} code-confirmed" if by_tier.get("code_confirmed") else "",
                f"{by_tier['hardening_hypothesis']} hardening" if by_tier.get("hardening_hypothesis") else "",
            ]
            tier_note = f" ({', '.join(b for b in tier_bits if b)})" if any(tier_bits) else ""
            lines.append(
                f"| Agent-Anchored Findings | {ad.get('confirmed_count', 0)} confirmed{tier_note}, "
                f"{ad.get('refuted_count', 0)} refuted/corrected |"
            )
        ar = decision_report["anchoring_rate"]
        rate = ar["white_box_anchoring_rate"]
        lines.append(
            f"| Anchoring Rate | {'n/a' if rate is None else f'{rate * 100:.1f}%'} "
            f"(grades: {ar['observations_by_grade']}) |"
        )
        cp_views = decision_report["closure_proofs"]
        lines.append(
            f"| Closure Proofs | {cp_views['closed_chains']} closed "
            f"({cp_views['chains_with_closure_evidence']} with closure evidence) |"
        )
        tcp = decision_report["top_choke_points"]
        lines.append(
            "| Top Choke Points | "
            + (
                ", ".join(
                    f"`{cp['node_id']}` (cuts {cp['cut_ratio'] * 100:.1f}%)" for cp in tcp[:5]
                )
                if tcp
                else "none"
            )
            + " |"
        )
        lines.append("")

        lines.append("## Executive Summary")
        lines.append("| Metric | Value |")
        lines.append("| --- | --- |")
        lines.append(f"| Total Attack Chains | {len(chains)} |")
        lines.append(
            f"| Open / Exploitable | {status_counts.get('exploitable', 0)} |"
        )
        lines.append(
            f"| Blocked / Mitigated | {status_counts.get('mitigated', 0)} |"
        )
        lines.append(
            f"| Verified Closed | {status_counts.get('closed', 0)} |"
        )
        lines.append(
            f"| Unverified / Needs Triage | {status_counts.get('needs_sandbox_check', 0)} |"
        )
        lines.append(
            f"| Sandbox-Confirmed Chains | {sandbox_confirmed} / {len(chains)} |"
        )
        reachable_chains = sum(1 for ch in chains if _has_source_to_sink_path(ch))
        lines.append(
            f"| Chains With A Source-to-Sink Path | {reachable_chains} / {len(chains)} |"
        )
        lines.append(
            "| Reachable Crown Jewels | "
            + (", ".join(f"`{cj}`" for cj in crown_jewels) if crown_jewels else "none")
            + " |"
        )
        if effective_termination is not None:
            lines.append(f"| Termination Reason | `{effective_termination}` |")
        if collaboration_report is not None and collaboration_report.completion_reason:
            lines.append(
                f"| Completion Reason | `{collaboration_report.completion_reason}` |"
            )
        if collaboration_report is not None:
            tel = collaboration_report.telemetry
            lines.append(
                f"| Collaboration Backend | `{tel.sandbox_backend or 'unknown'}` |"
            )
            lines.append(
                f"| Collaboration Probes | sent={tel.probes_sent}, waf_triggered={tel.waf_triggered}, wasted={tel.wasted_probes} |"
            )
            lines.append(
                f"| Collaboration Tokens / Latency | {tel.total_tokens} tokens / {tel.elapsed_ms:.1f} ms |"
            )
        lines.append("")
        if choke_points:
            lines.append(render_choke_points_markdown(choke_points))
            lines.append("")
        ad_section = decision_report.get("agent_discoveries") or {}
        if ad_section.get("confirmed") or ad_section.get("refuted"):
            lines.append("## Agent-Anchored & Stateful Findings")
            lines.append(
                "_Verified discoveries and refuted/corrected notes persisted during the run "
                "(separate from static deduction chains)._"
            )
            lines.append("| Status | Tier / Conf | Node | Entry / Location | Receipts | Summary |")
            lines.append("| --- | --- | --- | --- | ---: | --- |")
            for item in ad_section.get("confirmed") or ():
                where = " · ".join(
                    p for p in (item.get("entry_point"), item.get("location")) if p
                )
                title = (item.get("title") or "").replace("|", "\\|")
                where_safe = where.replace("|", "\\|")
                tier = str(item.get("evidence_tier") or "hardening_hypothesis")
                conf = float(item.get("calibrated_confidence") or 0.0)
                dups = int(item.get("duplicate_count") or 0)
                dup_note = f" (+{dups} merged)" if dups else ""
                lines.append(
                    f"| **confirmed** | `{tier}` ({conf:.2f}) | `{item['node_id']}`{dup_note} | "
                    f"`{where_safe}` | {item.get('receipt_count', 0)} | {title} |"
                )
            for item in ad_section.get("refuted") or ():
                where = " · ".join(
                    p for p in (item.get("entry_point"), item.get("location")) if p
                )
                title = (item.get("title") or "").replace("|", "\\|")
                where_safe = where.replace("|", "\\|")
                lines.append(
                    f"| refuted/corrected | `refuted` (0.00) | `{item['node_id']}` | "
                    f"`{where_safe}` | {item.get('receipt_count', 0)} | {title} |"
                )
            lines.append("")
        if risk_delta is not None:
            rd = risk_delta.to_dict() if hasattr(risk_delta, "to_dict") else dict(risk_delta)
            base_id = str(rd.get("base_run_id") or "baseline")
            lines.append(f"## Risk Delta (vs `{base_id}`)")
            lines.append(
                f"- New Chains: **{len(rd.get('new_chains') or ())}** | "
                f"Revived Chains: **{len(rd.get('revived_chains') or ())}** | "
                f"New Findings: **{len(rd.get('new_findings') or ())}** | "
                f"Tier Upgrades: **{len(rd.get('tier_upgraded_findings') or ())}** | "
                f"Newly Reachable CVEs: **{len(rd.get('newly_reachable_cves') or ())}** | "
                f"Resolved: **{len(rd.get('resolved_items') or ())}**"
            )
            for label, key in (
                ("New Chain", "new_chains"),
                ("Revived Chain", "revived_chains"),
                ("Newly Reachable CVE", "newly_reachable_cves"),
                ("Tier Upgraded", "tier_upgraded_findings"),
            ):
                for item in (rd.get(key) or ())[:10]:
                    ident = item.get("chain_id") or item.get("canonical_key") or item.get("key") or ""
                    extra = f" ({item['from_tier']} -> {item['to_tier']})" if item.get("to_tier") else ""
                    lines.append(f"  - **{label}**: `{ident}`{extra}")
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
        nr_t = decision_report["noise_reduction"]
        cf_t = decision_report["confirmed_chains"]
        ar_t = decision_report["anchoring_rate"]
        cl_t = decision_report["closure_proofs"]
        ad_t = decision_report.get("agent_discoveries") or {}
        lines.append(
            "Decision Summary: "
            f"noise_reduction={nr_t['noise_reduction'] * 100:.1f}% "
            f"(noise={nr_t['noise_chains']}/{nr_t['total_chains']}, signal={nr_t['signal_chains']}), "
            f"confirmed={cf_t['count']} (static_candidates={cf_t.get('static_analysis_candidates', 0)}), "
            f"agent_findings={ad_t.get('confirmed_count', 0)}/{ad_t.get('refuted_count', 0)}r, "
            f"anchoring_rate={ar_t['white_box_anchoring_rate']}, "
            f"closure_proofs={cl_t['closed_chains']}, "
            f"top_choke_points={len(decision_report['top_choke_points'])}"
        )
        if choke_points:
            lines.append("Top Choke Points:")
            for rank, cp in enumerate(choke_points, start=1):
                target = cp.target_summary or cp.node_id
                lines.append(
                    f"  #{rank} {cp.node_id} [{target}] ({cp.node_type.value}/{cp.recommended_action}): "
                    f"frontier_cut=-{cp.frontier_risk_reduction:.2f}, "
                    f"top_frontier={cp.top_frontier_chains_cut}, "
                    f"cut={cp.cut_ratio * 100:.1f}%, cumulative={cp.cumulative_cut_ratio * 100:.1f}%, "
                    f"leverage={cp.leverage_score:.2f}, "
                    f"{'advisory' if cp.advisory else 'closable'}"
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
            if chain.exploit_hypothesis is not None:
                hyp = chain.exploit_hypothesis
                lines.append(
                    f"- Target / Hypothesis: `{hyp.vuln_type}` via `{hyp.entry_point}` ({hyp.vector})"
                )
            if chain.crown_jewel_ids:
                lines.append(f"- Crown Jewels: `{chain.crown_jewel_ids}`")
            lines.append(
                f"- Blast Radius: {_format_blast_radius(chain.blast_radius_node_ids)}"
            )
            lines.append("")
            lines.append("- Gates (P1 -> P2 -> P3):")
            lines.append("| Priority | Stage | Layer | Verdict | Verification | Evidence |")
            lines.append("| --- | --- | --- | --- | --- | --- |")
        else:
            lines.append(
                f"[{chain.status.value.upper()}] {chain.chain_id} "
                f"(impact={chain.impact_level.value}, broken_stage={broken}"
                f"{', candidate: no route reaches the sink' if not _has_source_to_sink_path(chain) else ''})"
            )
            lines.append(f"  Path: {' -> '.join(chain.path_node_ids)}")
            if chain.crown_jewel_ids:
                lines.append(f"  Crown Jewels: {', '.join(chain.crown_jewel_ids)}")
            lines.append(f"  Blast Radius: {_format_blast_radius_text(chain.blast_radius_node_ids)}")

        for gate in chain.ordered_gates():
            ev_summary = "; ".join(f"[{e.source}] {e.summary}" for e in gate.evidences)
            if is_md:
                clipped_ev = ev_summary[:260] + ("..." if len(ev_summary) > 260 else "")
                lines.append(
                    f"| `P{gate.priority}` | `{gate.stage.value}` | `{gate.layer.value}` "
                    f"| **{gate.verdict.value}** | `{gate.verification_level.value}` "
                    f"| {_escape_md_cell(clipped_ev or gate.description)} |"
                )
            else:
                lines.append(
                    f"    P{gate.priority} {gate.stage.value} ({gate.layer.value}): "
                    f"{gate.verdict.value} - {gate.description}"
                )

        if chain.steps:
            if is_md:
                lines.append("")
                lines.append("- Steps (ChainStep capability handoff):")
                lines.append("| # | Node | Stage | Primitive | Precondition | Controls | Postcondition | Receipts |")
                lines.append("| --- | --- | --- | --- | --- | --- | --- | --- |")
                for idx, step in enumerate(chain.steps):
                    lines.append(
                        f"| {idx} | `{step.node_id}` | `{step.stage.value if step.stage else '-'}` "
                        f"| `{step.primitive or '-'}` | {', '.join(step.precondition) or '-'} "
                        f"| {', '.join(step.controls) or '-'} "
                        f"| {', '.join(step.postcondition) or '-'} "
                        f"| {', '.join(step.receipt_ids) or '-'} |"
                    )
            else:
                lines.append("  Steps:")
                for idx, step in enumerate(chain.steps):
                    receipts = f" receipts={','.join(step.receipt_ids)}" if step.receipt_ids else ""
                    lines.append(
                        f"    step{idx} {step.node_id} "
                        f"(stage={step.stage.value if step.stage else '-'}, "
                        f"primitive={step.primitive or '-'}{receipts})"
                    )

        if chain.remediations:
            if is_md:
                lines.append("")
                lines.append("- Ranked Remediations:")
                for rem in chain.remediations:
                    advisory_tag = " **(advisory; not closable)**" if rem.advisory else ""
                    lines.append(
                        f"  - `[{rem.estimated_cost}/{rem.time_to_apply}]` `{rem.action_type}`: {rem.title}{advisory_tag}"
                    )
                    if rem.advisory:
                        lines.append(f"    - {rem.closure_note}")
                    if rem.patch_preview:
                        lang = _patch_code_lang(rem.patch_preview)
                        lines.append(f"    ```{lang}")
                        for patch_line in rem.patch_preview.splitlines():
                            lines.append(f"    {patch_line}")
                        lines.append("    ```")
            else:
                lines.append("  Remediations:")
                for rem in chain.remediations:
                    advisory_tag = " [advisory; not closable]" if rem.advisory else ""
                    lines.append(
                        f"    [{rem.estimated_cost}/{rem.time_to_apply}] {rem.action_type}: {rem.title}{advisory_tag}"
                    )

        if chain.closure_evidences:
            closure_summary = "; ".join(f"[{e.source}] {e.summary}" for e in chain.closure_evidences)
            if is_md:
                lines.append(f"- Proof-of-Closure: {closure_summary}")
            else:
                lines.append(f"  Proof-of-Closure: {closure_summary}")

        lines.append("")

    if pending_observations:
        if is_md:
            lines.append("## Runtime Observations (Pending Code Anchor)")
            lines.append("| Observation ID | Title | Type | Entry Point | Grade |")
            lines.append("| --- | --- | --- | --- | --- |")
            for obs in pending_observations:
                lines.append(
                    f"| `{obs.node_id}` | {_escape_md_cell(obs.name)} "
                    f"| `{obs.attributes.get('vuln_type', '')}` "
                    f"| `{obs.attributes.get('entry_point', '')}` "
                    f"| `{obs.attributes.get('evidence_grade', 'observed')}` |"
                )
            lines.append("")
        else:
            lines.append("Runtime Observations (pending code anchor):")
            for obs in pending_observations:
                lines.append(
                    f"  [OBSERVED] {obs.node_id} ({obs.attributes.get('vuln_type', '')}) "
                    f"at {obs.attributes.get('entry_point', '')} - {obs.name}"
                )
            lines.append("")

    return "\n".join(lines).rstrip()


def render_onboarding_text(payload: dict[str, Any]) -> str:
    """Render N2-1 guided onboarding output with a compact first-10-line Aha Moment summary."""
    ranked = payload["ranked_findings"]
    reachable = sum(1 for item in ranked if item.get("reachability") == "reachable" and len(item.get("path_node_ids") or ()) > 1)
    unconsumed = int((payload.get("unconsumed_signals") or {}).get("total_unconsumed") or 0)
    scanned = len(ranked) + unconsumed
    pruned_pct = ((scanned - reachable) / scanned * 100.0) if scanned else 0.0
    top_cp = (payload["top_choke_points"] or [None])[0]
    cp_line = (
        f"Top 1 Choke Point: {top_cp['node_id']} ({top_cp.get('recommended_action', 'mitigate')}, "
        f"cuts {top_cp['cut_ratio'] * 100:.0f}%, leverage={top_cp['leverage_score']:.1f})"
        if top_cp
        else "Top 1 Choke Point: none"
    )
    lines = [
        f"Guided onboarding: '{payload['name']}' ({payload['project_id']}) at {payload['workspace_root']}",
        f"Decision Summary: {scanned} signal(s) -> {pruned_pct:.1f}% pruned -> {reachable} reachable chain(s) ({payload['exploitable_count']} exploitable)",
        cp_line,
        f"- sources: {len(payload['sources'])} | graph: {payload['graph']['node_count']} nodes / {payload['graph']['edge_count']} edges | "
        f"sandbox={payload['sandbox']} | llm_calls={payload['llm_calls']}",
        f"- workspace type: {'non-code (IaC/K8s/Trivy)' if payload['non_code_workspace'] else 'code repository'}",
        "",
        f"Ranked findings ({payload['chain_count']}, exploitable={payload['exploitable_count']}):",
    ]
    if not ranked:
        lines.append("  (no attack chains deduced)")
    for idx, item in enumerate(ranked, start=1):
        lines.append(
            f"  {idx}. [{item['status']}/{item['impact_level']}] {item['chain_id']} "
            f"(reachability={item['reachability']}, exploitability={item['exploitability']})"
        )
        for opt in item["remediations"]:
            tag = " [advisory; not closable]" if opt["advisory"] else ""
            lines.append(f"       - [{opt['estimated_cost']}/{opt['time_to_apply']}] {opt['action_type']}: {opt['title']}{tag}")
    if payload["top_choke_points"]:
        lines.extend(["", "Top Choke Points:"])
        for cp in payload["top_choke_points"]:
            lines.append(f"  - {cp['node_id']} ({cp['node_type']}/{cp['layer']}) cut_ratio={cp['cut_ratio']} leverage={cp['leverage_score']}")
    if payload["coverage_gaps"]:
        lines.extend(["", f"Coverage gaps ({len(payload['coverage_gaps'])}):"])
        for gap in payload["coverage_gaps"]:
            lines.append(f"  - [{gap['severity']}] {gap['gap_id']} ({gap['category']}): {gap['summary']}")
    lines.extend(["", f"Verification note: {payload['verification_note']}"])
    return "\n".join(lines)


__all__ = [
    "_render_audit_report",
    "_render_recon_report",
    "render_onboarding_text",
    "render_report",
    "_serialize_audit_report",
    "_serialize_collaboration_report",
    "_serialize_recon_report",
    "_serialize_status",
]
