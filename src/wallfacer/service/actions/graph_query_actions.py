"""Unified graph query, signals, corridor, frontier, and anchor-verification actions."""

from __future__ import annotations

from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any

from wallfacer.deduction import WallbreakerDeductionEngine, resolve_workspace_code_roots
from wallfacer.deduction.context_brief import classify_auth_profile_tier
from wallfacer.deduction.engine import resolve_anchor_role
from wallfacer.deduction.frontier import derive_frontier_feedback, rank_frontier_chains
from wallfacer.deduction.signals import (
    enumerate_risk_signals,
    rank_signals,
    unconsumed_signal_summary,
)
from wallfacer.graph import GraphStore, SecurityGraph
from wallfacer.guardrails import Redactor, RegexRedactor, ToolInputError
from wallfacer.guardrails.layered_anchors import (
    LAYERED_ANCHOR_SCHEMA_VERSION,
    layered_anchor_summary,
    verify_layered_anchors,
)
from wallfacer.models import (
    AnchorRole,
    ChainStatus,
    EdgeOrigin,
    NodeType,
    RelationType,
    SecurityEdge,
)
from wallfacer.service.actions.contracts import ActionResult
from wallfacer.service.actions.probe_and_verify_actions import get_fresh_pipeline_store
from wallfacer.service.actions.stateful_store import (
    asset_coverage_summary,
    clamped_top_n,
    overlay_stateful_findings,
)
from wallfacer.service.pipeline import WorkspacePipelineService


def edge_relation_name(edge: SecurityEdge) -> str:
    return edge.relation.value if isinstance(edge.relation, RelationType) else str(edge.relation)


def merge_preserving_authoritative_edge(
    store: GraphStore,
    project_id: str,
    candidate: SecurityEdge,
) -> SecurityEdge:
    """Upsert ``candidate`` without overwriting ``DETERMINISTIC`` or ``MANUAL_OVERRIDE`` authority."""
    rel_val = edge_relation_name(candidate)
    existing = next(
        (
            e
            for e in store.outgoing(candidate.source_id, project_id=project_id)
            if e.target_id == candidate.target_id and edge_relation_name(e) == rel_val
        ),
        None,
    )
    if existing is None:
        store.upsert_edge(candidate)
        return candidate
    existing_keys = {(ev.source, ev.location, ev.summary) for ev in existing.evidence}
    merged_evidence = list(existing.evidence)
    for ev in candidate.evidence:
        key = (ev.source, ev.location, ev.summary)
        if key not in existing_keys:
            existing_keys.add(key)
            merged_evidence.append(ev)
    preserve_auth = existing.origin in (EdgeOrigin.DETERMINISTIC, EdgeOrigin.MANUAL_OVERRIDE)
    merged = SecurityEdge(
        source_id=candidate.source_id,
        target_id=candidate.target_id,
        relation=candidate.relation,
        evidence=tuple(merged_evidence),
        origin=existing.origin if preserve_auth else candidate.origin,
        confidence=existing.confidence if preserve_auth else max(existing.confidence, candidate.confidence),
        project_id=project_id,
    )
    store.upsert_edge(merged)
    return merged


def compact_attributes(attrs: dict[str, Any], max_str_chars: int = 200) -> dict[str, Any]:
    return {
        k: (v[: max_str_chars - 3] + "..." if isinstance(v, str) and len(v) > max_str_chars else v)
        for k, v in attrs.items()
    }


def extract_workspace_profile_tiers(ws: Any) -> tuple[list[str], dict[str, str]]:
    raw_auth_profiles = getattr(getattr(ws, "verification", None), "options", {}).get("auth_profiles")
    available_profiles: list[str] = []
    profile_tiers: dict[str, str] = {}
    if isinstance(raw_auth_profiles, dict):
        for pname, pcfg in raw_auth_profiles.items():
            name = str(pname).strip()
            if not name:
                continue
            available_profiles.append(name)
            tier, _ = classify_auth_profile_tier(name, pcfg if isinstance(pcfg, dict) else None)
            profile_tiers[name] = tier
    return available_profiles, profile_tiers


def _signal_store(manager: Any, ws_dir: Path) -> tuple[Any, SecurityGraph]:
    ws = manager.load_workspace(str(ws_dir))
    store = SecurityGraph()
    overlay_stateful_findings(ws, store)
    WorkspacePipelineService(manager).sync_and_align(ws, store, persist=False)
    return ws, store


def action_query_graph(
    store: GraphStore,
    project_id: str,
    args: Mapping[str, Any],
    *,
    redactor: Redactor | None = None,
) -> ActionResult:
    active_redactor: Redactor = redactor if redactor is not None else RegexRedactor()
    node_type = args.get("node_type")
    layer = args.get("layer")
    service = args.get("service")
    provenance = str(args.get("provenance") or "").strip().lower()
    node_id_prefix = str(args.get("node_id_prefix") or "").strip()
    try:
        limit = max(1, min(100, int(args.get("limit", 50))))
    except (TypeError, ValueError):
        limit = 50
    matched: list[dict[str, Any]] = []
    total_count = 0
    for node in store.list_nodes(project_id=project_id):
        if node_type and node.node_type.value != node_type:
            continue
        if layer and node.layer.value != layer:
            continue
        if service and str(node.attributes.get("service", "")) != service:
            continue
        if provenance and node.provenance.value.lower() != provenance:
            continue
        if node_id_prefix and not node.node_id.startswith(node_id_prefix):
            continue
        total_count += 1
        if len(matched) < limit:
            matched.append(
                {
                    "node_id": node.node_id,
                    "node_type": node.node_type.value,
                    "layer": node.layer.value,
                    "provenance": node.provenance.value,
                    "name": node.name,
                    "attributes": compact_attributes(active_redactor.redact_mapping(node.attributes)),
                }
            )
    return ActionResult(
        data={"total_count": total_count, "count": len(matched), "truncated": total_count > len(matched), "nodes": matched}
    )


def action_get_backward_paths(store: GraphStore, project_id: str, args: Mapping[str, Any]) -> ActionResult:
    target_id = str(args["target_id"])
    paths = store.find_backward_paths(
        target_id=target_id,
        project_id=project_id,
        max_depth=int(args.get("max_depth", 8)),
        min_confidence=float(args.get("min_confidence", 0.75)),
    )
    return ActionResult(data={"target_id": target_id, "paths": paths})


def action_get_blast_radius(
    store: GraphStore,
    project_id: str,
    args: Mapping[str, Any],
    *,
    redactor: Redactor | None = None,
) -> ActionResult:
    active_redactor: Redactor = redactor if redactor is not None else RegexRedactor()
    anchor_id = str(args["anchor_id"])
    nodes = store.find_blast_radius(
        anchor_id=anchor_id,
        project_id=project_id,
        max_depth=int(args.get("max_depth", 8)),
        min_confidence=float(args.get("min_confidence", 0.75)),
    )
    return ActionResult(
        data={
            "anchor_id": anchor_id,
            "reachable": [
                {
                    "node_id": n.node_id,
                    "node_type": n.node_type.value,
                    "layer": n.layer.value,
                    "attributes": active_redactor.redact_mapping(n.attributes),
                }
                for n in nodes
            ],
        }
    )


def action_inspect_waf_rules(
    store: GraphStore,
    project_id: str,
    args: Mapping[str, Any],
    *,
    redactor: Redactor | None = None,
) -> ActionResult:
    active_redactor: Redactor = redactor if redactor is not None else RegexRedactor()
    policy_filter = args.get("policy_id")
    try:
        limit = max(1, min(100, int(args.get("limit", 25))))
    except (TypeError, ValueError):
        limit = 25
    policies: list[dict[str, Any]] = []
    for node in store.list_nodes(project_id=project_id):
        if node.node_type != NodeType.WAF_POLICY:
            continue
        if policy_filter and node.node_id != policy_filter:
            continue
        rules: list[dict[str, Any]] = []
        total_rules = 0
        for edge in store.outgoing(node.node_id, project_id=project_id):
            if edge_relation_name(edge) != RelationType.HAS_RULE.value:
                continue
            rule_node = store.get_node(edge.target_id, project_id=project_id)
            if rule_node is not None:
                total_rules += 1
                if len(rules) < limit:
                    rules.append(
                        {
                            "node_id": rule_node.node_id,
                            "name": rule_node.name,
                            "attributes": compact_attributes(active_redactor.redact_mapping(rule_node.attributes)),
                        }
                    )
        policies.append(
            {
                "policy_id": node.node_id,
                "mode": node.attributes.get("mode", "unknown"),
                "attributes": compact_attributes(active_redactor.redact_mapping(node.attributes)),
                "total_rules_count": total_rules,
                "truncated": total_rules > len(rules),
                "rules": rules,
            }
        )
    return ActionResult(data={"policies": policies})


def action_get_priority_frontier_tool(
    store: GraphStore,
    project_id: str,
    args: Mapping[str, Any],
    *,
    frontier_provider: Callable[..., dict[str, Any]] | None = None,
) -> ActionResult:
    raw_limit = args.get("limit", 10)
    try:
        limit = max(1, min(40, int(raw_limit)))
    except (TypeError, ValueError) as exc:
        raise ToolInputError(f"limit must be an integer between 1 and 40, got {raw_limit!r}") from exc
    include_mitigated = bool(args.get("include_mitigated", False))
    raw_exclude = args.get("exclude_chain_ids") or []
    if not isinstance(raw_exclude, list):
        raise ToolInputError("exclude_chain_ids must be a list of chain ID strings.")
    exclude_ids = [str(cid).strip() for cid in raw_exclude if str(cid).strip()]

    if frontier_provider is not None:
        return ActionResult(
            data=frontier_provider(
                store=store,
                project_id=project_id,
                limit=limit,
                include_mitigated=include_mitigated,
                exclude_chain_ids=exclude_ids,
            )
        )
    chains = store.list_chains(project_id=project_id)
    excluded = set(exclude_ids)
    items = [
        {"chain_id": c.chain_id, "target_node_id": c.target_node_id, "status": c.status.value}
        for c in chains
        if c.chain_id not in excluded and (include_mitigated or c.status == ChainStatus.NEEDS_SANDBOX_CHECK)
    ]
    top_chain = items[0]["chain_id"] if items else None
    return ActionResult(
        data={"project_id": project_id, "total_candidates": len(items), "returned": min(limit, len(items)), "frontier": items[:limit]},
        state_hint={"top_frontier_chain": top_chain, "next_tool": "wallfacer_sandbox_http" if top_chain else "wallfacer_orient"},
    )


def action_layer_signals(manager: Any, ws_dir: Path, arguments: Mapping[str, Any]) -> ActionResult:
    ws, store = _signal_store(manager, ws_dir)
    signals = enumerate_risk_signals(store, ws.project_id, min_confidence=float(arguments.get("min_confidence", 0.75)))
    ranking = rank_signals(signals, caps=arguments.get("caps") or None)
    layer_filter = str(arguments.get("layer") or "").strip().lower()
    limit = max(1, int(arguments.get("limit") or 50))
    ranked = [s for s in ranking.ranked if s.layer.value == layer_filter] if layer_filter else ranking.ranked
    return ActionResult(
        data={
            "project_id": ws.project_id,
            "total_signals": len(signals),
            "ranked_count": len(ranking.ranked),
            "unconsumed_count": len(ranking.unconsumed),
            "caps": dict(ranking.caps),
            "summary": ranking.summary(),
            "signals": [s.to_dict() for s in ranked[:limit]],
        },
        state_hint={"next_tool": "wallfacer_verify_anchor"},
    )


def action_exposure_corridors(manager: Any, ws_dir: Path, arguments: Mapping[str, Any]) -> ActionResult:
    ws, store = _signal_store(manager, ws_dir)
    target_ids = [str(t) for t in (arguments.get("target_node_ids") or []) if str(t)]
    if not target_ids:
        target_ids = [
            n.node_id
            for n in store.list_nodes(project_id=ws.project_id)
            if n.node_type == NodeType.CROWN_JEWEL or resolve_anchor_role(n) is AnchorRole.TERMINAL_HIGH_VALUE
        ]
    corridors = WallbreakerDeductionEngine().deduce_exposure_corridors(store, ws.project_id, target_node_ids=target_ids)
    if bool(arguments.get("confluent_only", False)):
        corridors = [c for c in corridors if c.is_confluent]
    limit = max(1, int(arguments.get("limit") or 100))
    return ActionResult(
        data={
            "project_id": ws.project_id,
            "target_node_ids": sorted(set(target_ids)),
            "corridor_count": len(corridors),
            "confluent_count": sum(1 for c in corridors if c.is_confluent),
            "corridors": [
                {
                    "corridor_id": c.corridor_id,
                    "target_node_id": c.target_node_id,
                    "anchor_role": c.anchor_role.value,
                    "path_node_ids": list(c.path_node_ids),
                    "defect_signal_ids": list(c.defect_signal_ids),
                    "is_confluent": c.is_confluent,
                    "impact_level": c.impact_level.value,
                    "crown_jewel_ids": list(c.crown_jewel_ids),
                }
                for c in corridors[:limit]
            ],
        },
        state_hint={"next_tool": "wallfacer_verify_anchor"},
    )


def action_unconsumed_signals(manager: Any, ws_dir: Path, arguments: Mapping[str, Any]) -> ActionResult:
    ws, store = _signal_store(manager, ws_dir)
    summary = unconsumed_signal_summary(store, ws.project_id, caps=arguments.get("caps") or None)
    summary["project_id"] = ws.project_id
    return ActionResult(data=summary, state_hint={"next_tool": "wallfacer_verify_anchor"})


def action_context_query(manager: Any, ws_dir: Path, arguments: Mapping[str, Any]) -> ActionResult:
    ws, store = _signal_store(manager, ws_dir)
    layer_filter = str(arguments.get("layer") or "").strip().lower()
    signals = enumerate_risk_signals(store, ws.project_id)
    ranking = rank_signals(signals)
    exploration = WorkspacePipelineService(manager).create_exploration(ws, store)
    by_layer_signals: dict[str, int] = {}
    for signal in signals:
        by_layer_signals[signal.layer.value] = by_layer_signals.get(signal.layer.value, 0) + 1
    layer_sources: dict[str, list[str]] = {}
    for src in ws.sources:
        layer_sources.setdefault(src.layer.value, []).append(src.source_id)
    payload: dict[str, Any] = {
        "project_id": ws.project_id,
        "layers": {
            layer: {"sources": layer_sources.get(layer, []), "signal_count": by_layer_signals.get(layer, 0), "cap": ranking.caps.get(layer)}
            for layer in sorted(set(layer_sources) | set(by_layer_signals) | set(ranking.caps))
        },
        "unconsumed_signals": len(ranking.unconsumed),
        "coverage": asset_coverage_summary(store, ws.project_id, exploration),
    }
    if layer_filter:
        payload["layer_filter"] = layer_filter
        payload["layers"] = {k: v for k, v in payload["layers"].items() if k == layer_filter}
    return ActionResult(data=payload, state_hint={"next_tool": "wallfacer_verify_anchor"})


def action_verify_layered_anchor(
    manager: Any,
    arguments: Mapping[str, Any],
    *,
    resolve_workspace: Callable[[str], Path] | None = None,
) -> ActionResult:
    raw_anchors = arguments.get("anchors")
    if raw_anchors is None and arguments.get("anchor") is not None:
        raw_anchors = [arguments["anchor"]]
    roots: tuple[Path, ...] = ()
    ws_dir_raw = str(arguments.get("workspace") or "").strip()
    if ws_dir_raw:
        ws_dir = resolve_workspace(ws_dir_raw) if resolve_workspace is not None else Path(ws_dir_raw).resolve()
        ws = manager.load_workspace(str(ws_dir))
        roots = resolve_workspace_code_roots(ws) or (ws_dir,)
    anchors = verify_layered_anchors(list(raw_anchors or []), roots=roots)
    summary = layered_anchor_summary(anchors)
    summary["schema_version"] = LAYERED_ANCHOR_SCHEMA_VERSION
    return ActionResult(
        data=summary,
        state_hint={"epistemic_status": "effective", "next_tool": "wallfacer_graph_write"},
    )


def action_get_priority_frontier(
    cache_holder: Any,
    manager: Any,
    ws_dir: Path,
    arguments: Mapping[str, Any],
) -> ActionResult:
    ws = manager.load_workspace(str(ws_dir))
    limit = clamped_top_n(arguments.get("limit"), default=10)
    include_mitigated = bool(arguments.get("include_mitigated", False))
    raw_exclude = arguments.get("exclude_chain_ids") or []
    if not isinstance(raw_exclude, list):
        raise ValueError("exclude_chain_ids must be an array of chain ID strings.")
    exclude_ids = [str(cid).strip() for cid in raw_exclude if str(cid).strip()]

    assume_breach_node_id = str(arguments.get("assume_breach_node_id") or "").strip() or None
    include_crown_jewels = bool(arguments.get("include_crown_jewels", False))
    include_cves = bool(arguments.get("include_cves", False))
    custom_deduce = bool(assume_breach_node_id or include_crown_jewels or include_cves)

    cached_store = None if custom_deduce else get_fresh_pipeline_store(cache_holder, ws_dir, ws.project_id)
    if cached_store is not None:
        store = cached_store
        chains = list(store.list_chains(project_id=ws.project_id))
    else:
        store = SecurityGraph()
        service = WorkspacePipelineService(manager)
        overlay_stateful_findings(ws, store)
        service.sync_and_align(ws, store, persist=False)
        chains = service.deduce(
            ws, store,
            assume_breach_node_id=assume_breach_node_id,
            include_crown_jewels=include_crown_jewels,
            include_cves=include_cves,
        )

    avail_profiles, prof_tiers = extract_workspace_profile_tiers(ws)
    feedback = derive_frontier_feedback(
        store, ws.project_id, chains,
        available_auth_profiles=avail_profiles,
        exclude_chain_ids=exclude_ids,
    )
    ranked = rank_frontier_chains(
        chains, store,
        project_id=ws.project_id,
        available_auth_profiles=avail_profiles,
        auth_profile_tiers=prof_tiers or None,
        feedback=feedback,
        limit=limit,
        include_exhausted=include_mitigated,
    )
    frontier_dicts = [item.to_summary_dict() for item in ranked]
    top_chain = str(frontier_dicts[0].get("chain_id") or "") if frontier_dicts else None
    return ActionResult(
        data={
            "project_id": ws.project_id,
            "total_chains": len(chains),
            "returned": len(ranked),
            "auth_profile_tiers": prof_tiers,
            "pruned_root_count": len(feedback.blocked_root_keys),
            "unlocked_foothold_count": len(feedback.unlocked_node_ids),
            "frontier": frontier_dicts,
        },
        state_hint={
            "top_frontier_chain": top_chain,
            "next_tool": "wallfacer_sandbox_http" if top_chain else "wallfacer_orient",
        },
    )


__all__ = [
    "action_context_query",
    "action_exposure_corridors",
    "action_get_backward_paths",
    "action_get_blast_radius",
    "action_get_priority_frontier",
    "action_get_priority_frontier_tool",
    "action_inspect_waf_rules",
    "action_layer_signals",
    "action_query_graph",
    "action_unconsumed_signals",
    "action_verify_layered_anchor",
    "compact_attributes",
    "edge_relation_name",
    "extract_workspace_profile_tiers",
    "merge_preserving_authoritative_edge",
]
