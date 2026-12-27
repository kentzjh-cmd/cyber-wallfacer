"""Decision-first report views (N2-3, PRD §5, §6.11, §7; ARCH §8, §6.6).

The report first screen must show five decision views *before* the raw finding
list:

1. **noise reduction** — how many deduced chains are actionable signal versus
   noise (``no_route`` and single-node artifacts);
2. **confirmed chains** — chains whose exploitability is empirically confirmed
   or that are ``SANDBOX_CONFIRMED``;
3. **anchoring rate** — the white-box anchoring rate over runtime observations;
4. **closure proofs** — how many chains are closed with proof-of-closure;
5. **Top Choke Points** — the highest-leverage cut points, each with the share
   of high-risk paths it cuts (``cut_ratio`` / ``cumulative_cut_ratio``).

``build_decision_report()`` returns a stable, JSON-serializable document that
both the CLI report and the Web workbench render from.
"""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any

from wallfacer.deduction.composition import compose_chains
from wallfacer.models import (
    AttackChain,
    ChainStatus,
    ChokePointRecommendation,
    Exploitability,
    GraphProvenance,
    NodeType,
    Reachability,
    ReviewStatus,
    SecurityNode,
    VerificationLevel,
)
from wallfacer.service.gaps import compute_observation_anchoring_metrics

DECISION_REPORT_SCHEMA_VERSION = "wallfacer.decision_report.v1"

_REFUTED_TITLE_PREFIXES: tuple[str, ...] = (
    "refuted:",
    "refuted -",
    "refuted —",
    "corrected:",
    "correction:",
    "not exploitable:",
)


def _is_noise_chain(chain: AttackChain) -> bool:
    """A chain is noise when it has no route or is a single-node artifact."""
    if chain.reachability == Reachability.NO_ROUTE:
        return True
    return len(chain.path_node_ids) <= 1


def is_refuted_or_correction_node(node: SecurityNode) -> bool:
    """Return True when *node* is refuted, suppressed, false_positive, or a correction."""
    if node.review_status == ReviewStatus.REFUTED:
        return True
    attrs = node.attributes or {}
    if bool(attrs.get("suppressed")) or bool(attrs.get("false_positive")):
        return True
    if str(attrs.get("review_status") or "").strip().lower() in ("false_positive", "refuted"):
        return True
    if str(attrs.get("evidence_grade") or "").strip().lower() == "refuted":
        return True
    if str(attrs.get("verdict") or "").strip().lower() == "refuted":
        return True
    title = str(node.name or "").strip().lower()
    return title.startswith(_REFUTED_TITLE_PREFIXES)


_is_refuted_or_correction_node = is_refuted_or_correction_node


def _collect_agent_discoveries(nodes: Sequence[SecurityNode]) -> dict[str, Any]:
    """Summarize agent-anchored and stateful session findings separately from static chains."""
    confirmed: list[dict[str, Any]] = []
    refuted: list[dict[str, Any]] = []
    unreviewed: list[dict[str, Any]] = []
    present_ids = {str(n.node_id or "") for n in nodes}
    for node in nodes:
        nid = str(node.node_id or "")
        is_stateful = nid.startswith(("sink:stateful:", "obs:stateful:"))
        is_agent_sink = (
            node.provenance == GraphProvenance.AGENT_ANCHORED
            and node.node_type in (NodeType.CODE_SINK, NodeType.RUNTIME_OBSERVATION)
        )
        if not (is_stateful or is_agent_sink):
            continue
        attrs = node.attributes or {}
        if node.node_type == NodeType.RUNTIME_OBSERVATION:
            promoted_id = str(attrs.get("promoted_node_id") or "").strip()
            if promoted_id and promoted_id in present_ids:
                continue
        raw_receipts = attrs.get("receipt_ids")
        receipt_ids = (
            [str(r) for r in raw_receipts if r]
            if isinstance(raw_receipts, (list, tuple))
            else []
        )
        file_path = str(attrs.get("file") or attrs.get("file_path") or attrs.get("hint_file") or "")
        line_no = attrs.get("line") or attrs.get("start_line") or attrs.get("hint_line") or 0
        location = f"{file_path}:{line_no}" if (file_path and line_no) else file_path
        entry = {
            "node_id": nid,
            "node_type": node.node_type.value,
            "title": str(node.name or ""),
            "vuln_type": str(attrs.get("vuln_type") or ""),
            "entry_point": str(attrs.get("entry_point") or ""),
            "location": location,
            "evidence_grade": str(attrs.get("evidence_grade") or ""),
            "review_status": node.review_status.value,
            "receipt_count": len(receipt_ids),
            "receipt_ids": receipt_ids,
            "summary": str(attrs.get("summary") or attrs.get("message") or "")[:240],
        }
        if _is_refuted_or_correction_node(node):
            refuted.append(entry)
        elif bool(attrs.get("stale_review_reason")) or (
            node.review_status == ReviewStatus.UNREVIEWED
            and str(attrs.get("review_status") or "").strip().lower() != "confirmed"
            and not bool(attrs.get("verified_by_stateful_session"))
        ):
            unreviewed.append(entry)
        else:
            confirmed.append(entry)
    return {
        "confirmed_count": len(confirmed),
        "refuted_count": len(refuted),
        "unreviewed_count": len(unreviewed),
        "confirmed": confirmed,
        "refuted": refuted,
        "unreviewed": unreviewed,
    }


def build_decision_report(
    chains: Sequence[AttackChain],
    *,
    choke_points: Sequence[ChokePointRecommendation] = (),
    nodes: Sequence[SecurityNode] = (),
) -> dict[str, Any]:
    """Build the five decision views for the report first screen."""
    total = len(chains)
    noise = sum(1 for c in chains if _is_noise_chain(c))
    signal = total - noise
    noise_reduction = round(noise / total, 4) if total else 0.0
    signal_ratio = round(signal / total, 4) if total else 0.0

    confirmed = [
        c
        for c in chains
        if c.status not in (ChainStatus.CLOSED, ChainStatus.MITIGATED)
        and c.reachability != Reachability.NO_ROUTE
        and (
            c.verification_level == VerificationLevel.SANDBOX_CONFIRMED
            or (
                c.exploitability == Exploitability.CONFIRMED
                and c.verification_level != VerificationLevel.STATIC_ANALYSIS
            )
        )
    ]
    static_candidates = [
        c
        for c in chains
        if c.verification_level == VerificationLevel.STATIC_ANALYSIS
        and c.status == ChainStatus.EXPLOITABLE
    ]
    closed = [c for c in chains if c.status == ChainStatus.CLOSED]
    closure_proofs = [
        c
        for c in chains
        if c.closure_evidences
    ]

    anchoring = compute_observation_anchoring_metrics(list(nodes))
    agent_discoveries = _collect_agent_discoveries(nodes)

    def _cp_view(cp: Any, idx: int) -> dict[str, Any]:
        if isinstance(cp, dict):
            return {
                "rank": int(cp.get("rank") or idx),
                "node_id": cp.get("node_id"),
                "node_type": cp.get("node_type"),
                "layer": cp.get("layer"),
                "name": cp.get("name"),
                "recommended_action": cp.get("recommended_action"),
                "cut_ratio": cp.get("cut_ratio"),
                "cumulative_cut_ratio": cp.get("cumulative_cut_ratio"),
                "leverage_score": cp.get("leverage_score"),
                "newly_cut_chain_ids": list(cp.get("newly_cut_chain_ids") or []),
                "total_active_chains": cp.get("total_active_chains"),
                "weighted_cut_risk": cp.get("weighted_cut_risk"),
                "frontier_risk_reduction": float(cp.get("frontier_risk_reduction") or 0.0),
                "top_frontier_chains_cut": int(cp.get("top_frontier_chains_cut") or 0),
                "target_summary": str(cp.get("target_summary") or ""),
                "advisory": bool(cp.get("advisory")),
            }
        return {
            "rank": idx,
            "node_id": cp.node_id,
            "node_type": cp.node_type.value,
            "layer": cp.layer.value,
            "name": cp.name,
            "recommended_action": cp.recommended_action,
            "cut_ratio": cp.cut_ratio,
            "cumulative_cut_ratio": cp.cumulative_cut_ratio,
            "leverage_score": cp.leverage_score,
            "newly_cut_chain_ids": list(cp.newly_cut_chain_ids),
            "total_active_chains": cp.total_active_chains,
            "weighted_cut_risk": cp.weighted_cut_risk,
            "frontier_risk_reduction": cp.frontier_risk_reduction,
            "top_frontier_chains_cut": cp.top_frontier_chains_cut,
            "target_summary": cp.target_summary,
            "advisory": cp.advisory,
        }

    top_choke_points = [_cp_view(cp, idx) for idx, cp in enumerate(choke_points, start=1)]

    compositions = compose_chains(chains)
    composed_chains = {
        "count": len(compositions),
        "composition_ids": [c.composition_id for c in compositions],
        "capabilities": sorted({c.capability for c in compositions}),
        "receipt_ids": sorted({r for c in compositions for r in c.receipt_ids}),
        "compositions": [
            {
                "composition_id": c.composition_id,
                "prefix_chain_id": c.prefix_chain_id,
                "suffix_chain_id": c.suffix_chain_id,
                "capability": c.capability,
                "path_node_ids": list(c.path_node_ids),
                "receipt_ids": list(c.receipt_ids),
            }
            for c in compositions
        ],
    }

    return {
        "schema_version": DECISION_REPORT_SCHEMA_VERSION,
        "composed_chains": composed_chains,
        "noise_reduction": {
            "total_chains": total,
            "signal_chains": signal,
            "noise_chains": noise,
            "noise_reduction": noise_reduction,
            "signal_ratio": signal_ratio,
        },
        "confirmed_chains": {
            "count": len(confirmed),
            "static_analysis_candidates": len(static_candidates),
            "chain_ids": [c.chain_id for c in confirmed],
        },
        "agent_discoveries": agent_discoveries,
        "anchoring_rate": {
            "white_box_anchoring_rate": anchoring["white_box_anchoring_rate"],
            "observations_by_grade": anchoring["observations_by_grade"],
        },
        "closure_proofs": {
            "closed_chains": len(closed),
            "chains_with_closure_evidence": len(closure_proofs),
            "chain_ids": [c.chain_id for c in closed],
        },
        "top_choke_points": top_choke_points,
    }


__all__ = [
    "DECISION_REPORT_SCHEMA_VERSION",
    "build_decision_report",
]
