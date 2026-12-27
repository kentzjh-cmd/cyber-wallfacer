"""Read-only coverage, exploration lineage, and choke-point insight builders for the Web workbench."""

from __future__ import annotations

import re
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Any

from wallfacer.closure import rank_choke_points
from wallfacer.deduction.context_brief import classify_auth_profile_tier
from wallfacer.deduction.frontier import build_frontier_choke_inputs
from wallfacer.graph import ExplorationGraph, GraphStore
from wallfacer.models import (
    AnchorMode,
    AttackChain,
    ChainStatus,
    ChokePointRecommendation,
    ControlGate,
    ControlLayer,
    EpistemicState,
    Evidence,
    Exploitability,
    ExplorationNodeType,
    GateApplicability,
    GateVerdict,
    ImpactLevel,
    KillChainStage,
    PruningDecision,
    Reachability,
    SecurityNode,
    VerificationLevel,
    WorkspaceConfig,
)
from wallfacer.workspace import (
    EXPLORATION_FILENAME,
    list_persisted_runs,
    load_exploration_records,
    load_persisted_run,
)

_SAFE_RUN_ID_RE = re.compile(r"^[A-Za-z0-9._-]+$")


def serialize_choke_point(rank: int, rec: ChokePointRecommendation) -> dict[str, Any]:
    """Serialize one ranked :class:`ChokePointRecommendation` for the Web API."""
    return {
        "rank": rank,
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
        "frontier_risk_reduction": rec.frontier_risk_reduction,
        "top_frontier_chains_cut": rec.top_frontier_chains_cut,
        "target_summary": rec.target_summary,
        "recommended_action": rec.recommended_action,
        "rationale": rec.rationale,
        "advisory": rec.advisory,
    }


def sanitize_mermaid_label(raw: str, max_len: int = 64) -> str:
    """Return a single-line Mermaid-safe label free of control or delimiter characters."""
    cleaned = re.sub(r"[\r\n\t]+", " ", str(raw or "")).strip()
    cleaned = re.sub(r'["`\[\]{}<>;|]', " ", cleaned)
    cleaned = re.sub(r"\s+", " ", cleaned).strip()
    if len(cleaned) > max_len:
        return cleaned[: max_len - 1].rstrip() + "…"
    return cleaned or "-"


def render_exploration_mermaid(graph: ExplorationGraph) -> str:
    """Render a sanitized Mermaid ``flowchart LR`` diagram for an exploration lineage graph."""
    nodes = graph.nodes()
    edges = graph.edges()
    anchors = graph.anchors()
    if not nodes and not edges and not anchors:
        return 'flowchart LR\n  empty["No exploration lineage recorded"]'

    lines: list[str] = ["flowchart LR"]
    node_alias: dict[str, str] = {}
    for idx, node in enumerate(nodes):
        alias = f"n{idx}"
        node_alias[node.node_id] = alias
        title = sanitize_mermaid_label(node.title or node.node_id, max_len=48)
        tag = sanitize_mermaid_label(f"{node.node_type.value} ({node.status.value})", max_len=28)
        label = f"{tag}: {title}"
        if node.node_type == ExplorationNodeType.GOAL:
            lines.append(f'  {alias}(["{label}"])')
        elif node.node_type == ExplorationNodeType.HINT:
            lines.append(f'  {alias}{{{{"{label}"}}}}')
        elif node.node_type == ExplorationNodeType.FINDING:
            lines.append(f'  {alias}[["{label}"]]')
        elif node.node_type == ExplorationNodeType.TRACE_REF:
            lines.append(f'  {alias}("{label}")')
        else:
            lines.append(f'  {alias}["{label}"]')

    asset_alias: dict[str, str] = {}
    for anchor in anchors:
        if anchor.asset_node_id not in asset_alias:
            alias = f"a{len(asset_alias)}"
            asset_alias[anchor.asset_node_id] = alias
            asset_label = sanitize_mermaid_label(anchor.asset_node_id, max_len=48)
            lines.append(f'  {alias}[("asset: {asset_label}")]')

    for edge in edges:
        src = node_alias.get(edge.source_id)
        dst = node_alias.get(edge.target_id)
        if src and dst:
            rel = sanitize_mermaid_label(edge.edge_type.value, max_len=24)
            lines.append(f"  {src} -->|{rel}| {dst}")

    for anchor in anchors:
        src = node_alias.get(anchor.exploration_node_id)
        dst = asset_alias.get(anchor.asset_node_id)
        if src and dst:
            lines.append(f"  {src} -.->|anchors| {dst}")

    return "\n".join(lines)


def _safe_enum(enum_cls: type[Any], raw: Any, default: Any) -> Any:
    if isinstance(raw, enum_cls):
        return raw
    try:
        return enum_cls(str(raw))
    except ValueError:
        return default


def chain_from_persisted_dict(raw: dict[str, Any], project_id: str) -> AttackChain:
    """Reconstruct a lightweight :class:`AttackChain` from a persisted ``chains.json`` entry."""
    gates: list[ControlGate] = []
    for raw_gate in raw.get("gates") or []:
        if not isinstance(raw_gate, dict):
            continue
        gate_id = str(raw_gate.get("gate_id") or "")
        raw_node_id = raw_gate.get("node_id")
        gates.append(
            ControlGate(
                gate_id=gate_id,
                priority=int(raw_gate.get("priority") or 3),
                stage=_safe_enum(KillChainStage, raw_gate.get("stage"), KillChainStage.INITIAL_ACCESS),
                layer=_safe_enum(ControlLayer, raw_gate.get("layer"), ControlLayer.CODE),
                verdict=_safe_enum(GateVerdict, raw_gate.get("verdict"), GateVerdict.UNKNOWN),
                description=str(raw_gate.get("description") or ""),
                node_id=str(raw_node_id) if raw_node_id else None,
                verification_level=_safe_enum(
                    VerificationLevel,
                    raw_gate.get("verification_level"),
                    VerificationLevel.STATIC_ANALYSIS,
                ),
                applicability=_safe_enum(
                    GateApplicability,
                    raw_gate.get("applicability"),
                    GateApplicability.APPLICABLE,
                ),
                requires_all=tuple(str(item) for item in (raw_gate.get("requires_all") or ())),
                epistemic_state=_safe_enum(
                    EpistemicState,
                    raw_gate.get("epistemic_state"),
                    EpistemicState.CONFIGURED,
                ),
                scope=str(raw_gate.get("scope") or ""),
                freshness_degraded=bool(raw_gate.get("freshness_degraded", False)),
            )
        )
    closure_evidences: list[Evidence] = []
    for raw_evidence in raw.get("closure_evidences") or ():
        if not isinstance(raw_evidence, dict):
            continue
        source = str(raw_evidence.get("source") or "").strip()
        location = str(raw_evidence.get("location") or "").strip()
        summary = str(raw_evidence.get("summary") or "").strip()
        if not (source and location and summary):
            continue
        raw_ref = raw_evidence.get("raw_ref")
        closure_evidences.append(
            Evidence(
                source=source,
                location=location,
                summary=summary,
                raw_ref=str(raw_ref) if raw_ref is not None else None,
            )
        )
    return AttackChain(
        chain_id=str(raw.get("chain_id") or ""),
        project_id=str(raw.get("project_id") or project_id),
        target_node_id=str(raw.get("target_node_id") or ""),
        anchor_node_id=str(raw.get("anchor_node_id") or ""),
        anchor_mode=_safe_enum(AnchorMode, raw.get("anchor_mode"), AnchorMode.CODE_SINK),
        path_node_ids=[str(n) for n in (raw.get("path_node_ids") or ())],
        blast_radius_node_ids=[str(n) for n in (raw.get("blast_radius_node_ids") or ())],
        verification_level=_safe_enum(
            VerificationLevel,
            raw.get("verification_level"),
            VerificationLevel.STATIC_ANALYSIS,
        ),
        closure_evidences=closure_evidences,
        impact_level=_safe_enum(ImpactLevel, raw.get("impact_level"), ImpactLevel.LOW),
        crown_jewel_ids=[str(n) for n in (raw.get("crown_jewel_ids") or ())],
        gates=gates,
        status=_safe_enum(ChainStatus, raw.get("status"), ChainStatus.NEEDS_SANDBOX_CHECK),
        pruning_decision=_pruning_decision_from_dict(raw.get("pruning_decision")),
        reachability=_safe_enum(Reachability, raw.get("reachability"), Reachability.UNKNOWN),
        exploitability=(
            _safe_enum(Exploitability, raw.get("exploitability"), None)
            if raw.get("exploitability") is not None
            else None
        ),
    )


def _pruning_decision_from_dict(raw: Any) -> PruningDecision | None:
    """Reconstruct a :class:`PruningDecision` from a persisted chains.json entry."""
    if not isinstance(raw, dict):
        return None
    gate_id = str(raw.get("gate_id") or "").strip()
    if not gate_id:
        return None
    return PruningDecision(
        gate_id=gate_id,
        epistemic_state=_safe_enum(
            EpistemicState, raw.get("epistemic_state"), EpistemicState.CONFIGURED
        ),
        scope=str(raw.get("scope") or ""),
        evidence_summary=tuple(str(s) for s in (raw.get("evidence_summary") or ())),
        alignment_fingerprint=str(raw.get("alignment_fingerprint") or ""),
        snapshot_fingerprint=str(raw.get("snapshot_fingerprint") or ""),
        reason=str(raw.get("reason") or ""),
    )


def parse_query_top_n(query: dict[str, list[str]], default: int = 5) -> int:
    """Parse and clamp a ``top_n`` query parameter to ``[1, 20]``."""
    vals = query.get("top_n")
    if not vals or not vals[0].strip():
        return default
    try:
        parsed = int(vals[0].strip())
    except ValueError as exc:
        raise ValueError("'top_n' must be an integer.") from exc
    return max(1, min(20, parsed))


def parse_query_bool(query: dict[str, list[str]], key: str, default: bool = False) -> bool:
    """Parse a boolean query parameter."""
    vals = query.get(key)
    if not vals or not vals[0].strip():
        return default
    return vals[0].strip().lower() in {"1", "true", "yes", "on"}


def _is_safe_run_id(run_id: str) -> bool:
    return bool(run_id) and run_id not in {".", ".."} and bool(_SAFE_RUN_ID_RE.match(run_id))


def list_exploration_run_summaries(
    ws: WorkspaceConfig,
    total_assets_hint: int,
    *,
    limit: int = 50,
) -> list[dict[str, Any]]:
    """Return persisted runs that carry exploration lineage records (newest first).

    Scans ``runs/<run_id>/exploration.jsonl`` directly (matching
    ``mcp_server._list_exploration_runs``) so MCP-saved exploration-only runs
    that do not have ``progress.json`` or ``summary.json`` are also discovered.
    """
    runs_root = Path(ws.root_dir) / "runs"
    if not runs_root.is_dir():
        return []

    persisted_meta_by_id: dict[str, dict[str, Any]] = {}
    for run_meta in list_persisted_runs(ws.root_dir):
        rid = str(run_meta.get("run_id") or "")
        if rid:
            persisted_meta_by_id[rid] = run_meta

    candidates: list[tuple[float, str]] = []
    for entry in runs_root.iterdir():
        if not entry.is_dir() or not _is_safe_run_id(entry.name):
            continue
        expl_path = entry / EXPLORATION_FILENAME
        if not expl_path.is_file():
            continue
        try:
            mtime = expl_path.stat().st_mtime
        except OSError:
            mtime = 0.0
        candidates.append((mtime, entry.name))

    candidates.sort(key=lambda item: (item[0], item[1]), reverse=True)
    max_runs = max(1, int(limit)) if limit > 0 else len(candidates)

    summaries: list[dict[str, Any]] = []
    for _mtime, rid in candidates:
        if len(summaries) >= max_runs:
            break
        records = load_exploration_records(ws.root_dir, rid)
        if not records:
            continue
        run_meta = persisted_meta_by_id.get(rid, {})
        ws_meta = run_meta.get("workspace")
        run_total = total_assets_hint
        if run_total <= 0 and isinstance(ws_meta, dict):
            run_total = int(ws_meta.get("node_count") or 0)
        if run_total <= 0:
            for rec in reversed(records):
                if rec.get("kind") == "coverage" and int(rec.get("total_assets") or 0) > 0:
                    run_total = int(rec["total_assets"])
                    break
        graph = ExplorationGraph.from_records(
            records,
            project_id=ws.project_id,
            total_assets=run_total,
        )
        cov = graph.coverage(total_assets=run_total)
        summaries.append(
            {
                "run_id": rid,
                "record_count": len(records),
                "node_count": len(graph.nodes()),
                "edge_count": len(graph.edges()),
                "covered_assets": cov["covered_assets"],
                "total_assets": cov["total_assets"],
                "coverage_ratio": cov["coverage_ratio"],
            }
        )
    return summaries


def build_coverage_payload(
    ws: WorkspaceConfig,
    store_nodes: Sequence[SecurityNode],
    unaligned_count: int,
    *,
    run_id: str | None = None,
    get_run_fn: Callable[[str, str], dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Compute the read-only asset coverage payload for a workspace."""
    project_id = ws.project_id
    nodes_by_layer: dict[str, int] = {}
    nodes_by_type: dict[str, int] = {}
    for node in store_nodes:
        layer_key = node.layer.value
        type_key = node.node_type.value
        nodes_by_layer[layer_key] = nodes_by_layer.get(layer_key, 0) + 1
        nodes_by_type[type_key] = nodes_by_type.get(type_key, 0) + 1

    total_assets = len(store_nodes)
    selected_run_id = run_id.strip() if isinstance(run_id, str) and run_id.strip() else None

    exploration_runs = list_exploration_run_summaries(ws, total_assets)
    covered_asset_ids: set[str] = set()
    effective_run_id: str | None = selected_run_id

    if selected_run_id is not None:
        records = load_exploration_records(ws.root_dir, selected_run_id)
        if total_assets <= 0 and get_run_fn is not None:
            try:
                run_detail = get_run_fn(project_id, selected_run_id)
            except KeyError:
                run_detail = {}
            ws_meta = run_detail.get("workspace")
            if isinstance(ws_meta, dict):
                total_assets = int(ws_meta.get("node_count") or 0)
                if unaligned_count == 0:
                    unaligned_count = len(ws_meta.get("unaligned_node_ids") or ())
        if total_assets <= 0:
            for rec in reversed(records):
                if rec.get("kind") == "coverage" and int(rec.get("total_assets") or 0) > 0:
                    total_assets = int(rec["total_assets"])
                    break
        graph = ExplorationGraph.from_records(
            records,
            project_id=project_id,
            total_assets=total_assets,
        )
        covered_asset_ids = {a.asset_node_id for a in graph.anchors()}
    else:
        if exploration_runs:
            effective_run_id = str(exploration_runs[0]["run_id"])
            records = load_exploration_records(ws.root_dir, effective_run_id)
            if total_assets <= 0:
                total_assets = int(exploration_runs[0]["total_assets"] or 0)
            graph = ExplorationGraph.from_records(
                records,
                project_id=project_id,
                total_assets=total_assets,
            )
            covered_asset_ids = {a.asset_node_id for a in graph.anchors()}
        elif total_assets <= 0:
            persisted = list_persisted_runs(ws.root_dir, limit=1)
            if persisted and isinstance(persisted[0].get("workspace"), dict):
                ws_meta = persisted[0]["workspace"]
                total_assets = int(ws_meta.get("node_count") or 0)
                unaligned_count = len(ws_meta.get("unaligned_node_ids") or ())

    covered_count = len(covered_asset_ids)
    coverage_ratio = round(covered_count / total_assets, 4) if total_assets else 0.0

    return {
        "project_id": project_id,
        "run_id": effective_run_id,
        "total_assets": total_assets,
        "covered_assets": covered_count,
        "coverage_ratio": coverage_ratio,
        "unaligned_node_count": unaligned_count,
        "nodes_by_layer": dict(sorted(nodes_by_layer.items())),
        "nodes_by_type": dict(sorted(nodes_by_type.items())),
        "covered_asset_ids": sorted(covered_asset_ids),
        "exploration_runs": exploration_runs,
    }


def build_exploration_lineage_payload(
    ws: WorkspaceConfig,
    store_node_count: int,
    *,
    run_id: str | None = None,
    get_run_fn: Callable[[str, str], dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Compute the read-only exploration lineage graph and Mermaid payload for a run."""
    project_id = ws.project_id
    selected_run_id = run_id.strip() if isinstance(run_id, str) and run_id.strip() else None
    if selected_run_id is None:
        summaries = list_exploration_run_summaries(ws, store_node_count, limit=1)
        if summaries:
            selected_run_id = str(summaries[0]["run_id"])
        else:
            persisted = list_persisted_runs(ws.root_dir, limit=1)
            if persisted:
                selected_run_id = str(persisted[0].get("run_id") or "")

    records: list[dict[str, Any]] = []
    total_assets = store_node_count
    if selected_run_id:
        records = load_exploration_records(ws.root_dir, selected_run_id)
        if total_assets <= 0 and get_run_fn is not None:
            try:
                run_detail = get_run_fn(project_id, selected_run_id)
            except KeyError:
                run_detail = {}
            ws_meta = run_detail.get("workspace")
            if isinstance(ws_meta, dict):
                total_assets = int(ws_meta.get("node_count") or 0)
        if total_assets <= 0:
            for rec in reversed(records):
                if rec.get("kind") == "coverage" and int(rec.get("total_assets") or 0) > 0:
                    total_assets = int(rec["total_assets"])
                    break

    graph = ExplorationGraph.from_records(
        records,
        project_id=project_id,
        total_assets=total_assets,
    )
    snapshot = graph.to_dict()
    node_counts_by_type: dict[str, int] = {}
    for node in graph.nodes():
        key = node.node_type.value
        node_counts_by_type[key] = node_counts_by_type.get(key, 0) + 1
    edge_counts_by_type: dict[str, int] = {}
    for edge in graph.edges():
        key = edge.edge_type.value
        edge_counts_by_type[key] = edge_counts_by_type.get(key, 0) + 1

    return {
        "project_id": project_id,
        "run_id": selected_run_id,
        "nodes": snapshot["nodes"],
        "edges": snapshot["edges"],
        "anchors": snapshot["anchors"],
        "coverage": snapshot["coverage"],
        "node_counts_by_type": dict(sorted(node_counts_by_type.items())),
        "edge_counts_by_type": dict(sorted(edge_counts_by_type.items())),
        "mermaid": render_exploration_mermaid(graph),
    }


def build_choke_points_payload(
    ws: WorkspaceConfig,
    store: GraphStore,
    store_nodes: Sequence[SecurityNode],
    live_chains: Sequence[AttackChain],
    *,
    run_id: str | None = None,
    top_n: int = 5,
    include_mitigated: bool = False,
    get_run_fn: Callable[[str, str], dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Compute ranked cross-chain Choke-Point convergence recommendations."""
    project_id = ws.project_id
    clamped_top_n = max(1, min(20, int(top_n)))
    selected_run_id = run_id.strip() if isinstance(run_id, str) and run_id.strip() else None
    chains: list[AttackChain] = []
    source_run_id: str | None = selected_run_id
    persisted_choke_points: list[dict[str, Any]] | None = None

    def _extract_persisted_choke_points(detail: dict[str, Any]) -> list[dict[str, Any]] | None:
        raw_cps = detail.get("choke_points")
        if not isinstance(raw_cps, list):
            summary = detail.get("summary")
            if isinstance(summary, dict):
                raw_cps = summary.get("choke_points")
        if isinstance(raw_cps, list) and raw_cps and all(isinstance(x, dict) for x in raw_cps):
            return [dict(x) for x in raw_cps]
        return None

    if selected_run_id is not None:
        if get_run_fn is not None:
            run_detail = get_run_fn(project_id, selected_run_id)
        else:
            run_detail = load_persisted_run(ws.root_dir, selected_run_id)
        persisted_choke_points = _extract_persisted_choke_points(run_detail)
        raw_chains = run_detail.get("chains") or (
            (run_detail.get("result") or {}).get("chains")
            if isinstance(run_detail.get("result"), dict)
            else ()
        )
        if isinstance(raw_chains, list):
            chains = [
                chain_from_persisted_dict(item, project_id)
                for item in raw_chains
                if isinstance(item, dict)
            ]
    elif live_chains:
        chains = list(live_chains)
    else:
        persisted = list_persisted_runs(ws.root_dir, limit=1)
        if persisted:
            source_run_id = str(persisted[0].get("run_id") or "")
            if source_run_id:
                run_detail = load_persisted_run(ws.root_dir, source_run_id)
                persisted_choke_points = _extract_persisted_choke_points(run_detail)
                raw_chains = run_detail.get("chains") or ()
                if isinstance(raw_chains, list):
                    chains = [
                        chain_from_persisted_dict(item, project_id)
                        for item in raw_chains
                        if isinstance(item, dict)
                    ]

    active_chains = [
        c
        for c in chains
        if c.status != ChainStatus.CLOSED
        and (include_mitigated or c.status != ChainStatus.MITIGATED)
    ]
    if not store_nodes and not include_mitigated and persisted_choke_points is not None:
        serialized_cps = [
            {**cp, "advisory": bool(cp["advisory"])} if "advisory" in cp else {**cp, "advisory": True}
            for cp in persisted_choke_points[:clamped_top_n]
        ]
    else:
        active_store = store if store_nodes else None
        raw_auth_profiles = getattr(getattr(ws, "verification", None), "options", {}).get(
            "auth_profiles"
        )
        available_profiles: list[str] = []
        profile_tiers: dict[str, str] = {}
        if isinstance(raw_auth_profiles, dict):
            for pname, pcfg in raw_auth_profiles.items():
                name = str(pname).strip()
                if not name:
                    continue
                available_profiles.append(name)
                tier, _is_oracle = classify_auth_profile_tier(
                    name, pcfg if isinstance(pcfg, dict) else None
                )
                profile_tiers[name] = tier
        frontier_scores, frontier_tags = build_frontier_choke_inputs(
            chains,
            active_store,
            project_id=project_id,
            available_auth_profiles=available_profiles,
            auth_profile_tiers=profile_tiers or None,
        )
        recommendations = rank_choke_points(
            chains,
            store=active_store,
            top_n=clamped_top_n,
            include_mitigated=include_mitigated,
            frontier_scores=frontier_scores,
            frontier_tags=frontier_tags,
        )
        serialized_cps = [
            serialize_choke_point(idx, rec)
            for idx, rec in enumerate(recommendations, start=1)
        ]

    return {
        "project_id": project_id,
        "run_id": source_run_id,
        "total_chains": len(chains),
        "active_chains": len(active_chains),
        "include_mitigated": include_mitigated,
        "choke_points": serialized_cps,
    }


__all__ = [
    "build_choke_points_payload",
    "build_coverage_payload",
    "build_exploration_lineage_payload",
    "chain_from_persisted_dict",
    "list_exploration_run_summaries",
    "parse_query_bool",
    "parse_query_top_n",
    "render_exploration_mermaid",
    "sanitize_mermaid_label",
    "serialize_choke_point",
]
