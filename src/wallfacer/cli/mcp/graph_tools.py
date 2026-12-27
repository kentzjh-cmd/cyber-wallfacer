"""Read-only signal, corridor, context query, and layered-anchor MCP tools."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from wallfacer.agentcore import ToolInputError
from wallfacer.agentcore.layered_anchors import (
    LAYERED_ANCHOR_SCHEMA_VERSION,
    layered_anchor_summary,
    verify_layered_anchors,
)
from wallfacer.deduction import WallbreakerDeductionEngine
from wallfacer.deduction.engine import resolve_anchor_role
from wallfacer.deduction.signals import (
    enumerate_risk_signals,
    rank_signals,
    unconsumed_signal_summary,
)
from wallfacer.graph import SecurityGraph
from wallfacer.models import AnchorRole, NodeType
from wallfacer.service import WorkspacePipelineService
from wallfacer.service.gaps import analyze_workspace_gaps
from wallfacer.service.review_queue import resolve_workspace_review_roots

GRAPH_TOOL_DEFINITIONS: tuple[dict[str, Any], ...] = (
    {
        "name": "wallfacer_layer_signals",
        "description": (
            "Enumerate and rank all-layer RiskSignal objects (exposure/identity/baseline/CVE/"
            "EDR/WAF/auth/code-sink) by reachability to a high-value target plus impact level, "
            "applying per-layer caps as a volume safeguard. Read-only."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "workspace": {"type": "string", "description": "Path to workspace directory"},
                "min_confidence": {"type": "number", "description": "Minimum signal confidence (default 0.75)"},
                "caps": {
                    "type": "object",
                    "description": 'Optional per-layer cap overrides (e.g. {"code": 50})',
                    "additionalProperties": {"type": "integer"},
                },
                "layer": {
                    "type": "string",
                    "description": "Optional layer filter: code/cloud/identity/baseline/edr/waf/host",
                },
                "limit": {"type": "integer", "description": "Maximum ranked signals to return (default 50)"},
            },
            "required": ["workspace"],
        },
    },
    {
        "name": "wallfacer_exposure_corridors",
        "description": (
            "Return potential exposure corridors (reverse paths from entries to terminal/"
            "high-value targets) without claiming exploitability; a corridor is confluent only "
            "when an exposure/defect primitive sits on the path. Read-only."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "workspace": {"type": "string", "description": "Path to workspace directory"},
                "target_node_ids": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Optional terminal/high-value target node IDs (default: declared crown jewels)",
                },
                "confluent_only": {
                    "type": "boolean",
                    "description": "Only return corridors that carry an exposure/defect primitive (default false)",
                },
                "limit": {"type": "integer", "description": "Maximum corridors to return (default 100)"},
            },
            "required": ["workspace"],
        },
    },
    {
        "name": "wallfacer_unconsumed_signals",
        "description": (
            "Report the unconsumed_signals summary: total/consumed/unconsumed counts, "
            "per-layer totals and caps, and the signal IDs capped out of chain instantiation. "
            "Read-only."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "workspace": {"type": "string", "description": "Path to workspace directory"},
                "caps": {
                    "type": "object",
                    "description": "Optional per-layer cap overrides",
                    "additionalProperties": {"type": "integer"},
                },
            },
            "required": ["workspace"],
        },
    },
    {
        "name": "wallfacer_context_query",
        "description": (
            "Answer a per-layer context query for a workspace in one view: configured layer "
            "sources, per-layer signal totals/caps, potential corridor counts, coverage summary, "
            "and gaps. Read-only."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "workspace": {"type": "string", "description": "Path to workspace directory"},
                "layer": {
                    "type": "string",
                    "description": "Optional layer filter: code/cloud/identity/baseline/edr/waf/host",
                },
            },
            "required": ["workspace"],
        },
    },
    {
        "name": "wallfacer_verify_layered_anchor",
        "description": (
            "Mechanically verify layer-typed evidence anchors (PRD §6.6): code_quote and "
            "config_quote (file + line range + verbatim quote + content fingerprint), "
            "cloud_receipt (read-only call + digest), and runtime_window (ordered ISO-8601 "
            "timestamps). Returns wallfacer.layered_anchor.v1 with per-anchor fingerprints. Read-only."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "workspace": {
                    "type": "string",
                    "description": "Path to workspace directory (confined roots for file anchors)",
                },
                "anchors": {
                    "type": "array",
                    "items": {"type": "object"},
                    "description": (
                        "Layer-typed anchor payloads: {layer|kind, ref, quote} for code/config, "
                        "{layer: cloud_k8s, call, digest} for cloud receipts, "
                        "{layer: runtime, window_start, window_end} for runtime windows"
                    ),
                },
            },
            "required": ["anchors"],
        },
    },
)


def _signal_store(server: Any, workspace_dir: Path) -> tuple[Any, SecurityGraph]:
    ws = server._manager.load_workspace(str(workspace_dir))
    store = SecurityGraph()
    server._overlay_stateful_findings(ws, store)
    service = WorkspacePipelineService(server._manager)
    service.sync_and_align(ws, store, persist=False)
    return ws, store


def handle_layer_signals(server: Any, arguments: dict[str, Any]) -> dict[str, Any]:
    ws_dir = server._resolve_workspace_path(str(arguments.get("workspace") or ""))
    ws, store = _signal_store(server, ws_dir)
    min_confidence = float(arguments.get("min_confidence", 0.75))
    caps = arguments.get("caps") or None
    signals = enumerate_risk_signals(store, ws.project_id, min_confidence=min_confidence)
    ranking = rank_signals(signals, caps=caps)
    layer_filter = str(arguments.get("layer") or "").strip().lower()
    limit = max(1, int(arguments.get("limit") or 50))
    ranked = ranking.ranked
    if layer_filter:
        ranked = [s for s in ranked if s.layer.value == layer_filter]
    return {
        "project_id": ws.project_id,
        "total_signals": len(signals),
        "ranked_count": len(ranking.ranked),
        "unconsumed_count": len(ranking.unconsumed),
        "caps": dict(ranking.caps),
        "summary": ranking.summary(),
        "signals": [s.to_dict() for s in ranked[:limit]],
    }


def handle_exposure_corridors(server: Any, arguments: dict[str, Any]) -> dict[str, Any]:
    ws_dir = server._resolve_workspace_path(str(arguments.get("workspace") or ""))
    ws, store = _signal_store(server, ws_dir)
    target_ids = [str(t) for t in (arguments.get("target_node_ids") or []) if str(t)]
    if not target_ids:
        target_ids = [
            n.node_id
            for n in store.list_nodes(project_id=ws.project_id)
            if n.node_type == NodeType.CROWN_JEWEL
            or resolve_anchor_role(n) is AnchorRole.TERMINAL_HIGH_VALUE
        ]
    engine = WallbreakerDeductionEngine()
    corridors = engine.deduce_exposure_corridors(
        store, ws.project_id, target_node_ids=target_ids
    )
    confluent_only = bool(arguments.get("confluent_only", False))
    if confluent_only:
        corridors = [c for c in corridors if c.is_confluent]
    limit = max(1, int(arguments.get("limit") or 100))
    return {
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
    }


def handle_unconsumed_signals(server: Any, arguments: dict[str, Any]) -> dict[str, Any]:
    ws_dir = server._resolve_workspace_path(str(arguments.get("workspace") or ""))
    ws, store = _signal_store(server, ws_dir)
    caps = arguments.get("caps") or None
    summary = unconsumed_signal_summary(store, ws.project_id, caps=caps)
    summary["project_id"] = ws.project_id
    return summary


def handle_context_query(server: Any, arguments: dict[str, Any]) -> dict[str, Any]:
    ws_dir = server._resolve_workspace_path(str(arguments.get("workspace") or ""))
    ws, store = _signal_store(server, ws_dir)
    layer_filter = str(arguments.get("layer") or "").strip().lower()
    signals = enumerate_risk_signals(store, ws.project_id)
    ranking = rank_signals(signals)
    corridors = WallbreakerDeductionEngine().deduce_exposure_corridors(
        store, project_id=ws.project_id, crown_jewel_ids=ws.crown_jewel_ids
    )
    confluent_count = sum(1 for c in corridors if c.is_confluent)
    chains = store.list_chains(project_id=ws.project_id)
    gaps_payload = analyze_workspace_gaps(server._manager, store, ws, chains=chains)
    exploration = WorkspacePipelineService(server._manager).create_exploration(ws, store)
    coverage = dict(server._asset_coverage_summary(store, ws.project_id, exploration))
    if not coverage.get("covered_assets"):
        nodes = store.list_nodes(project_id=ws.project_id)
        reviewed = sum(
            1
            for n in nodes
            if getattr(getattr(n, "review_status", None), "value", "") in ("confirmed", "refuted")
        )
        total = len(nodes)
        coverage["reviewed_assets"] = reviewed
        if total and reviewed:
            coverage["covered_assets"] = reviewed
            coverage["coverage_ratio"] = round(reviewed / total, 4)
    by_layer_signals: dict[str, int] = {}
    for signal in signals:
        by_layer_signals[signal.layer.value] = by_layer_signals.get(signal.layer.value, 0) + 1
    layer_sources: dict[str, list[str]] = {}
    for src in ws.sources:
        layer_sources.setdefault(src.layer.value, []).append(src.source_id)
    payload: dict[str, Any] = {
        "project_id": ws.project_id,
        "layers": {
            layer: {
                "sources": layer_sources.get(layer, []),
                "signal_count": by_layer_signals.get(layer, 0),
                "cap": ranking.caps.get(layer),
            }
            for layer in sorted(set(layer_sources) | set(by_layer_signals) | set(ranking.caps))
        },
        "corridor_count": len(corridors),
        "confluent_corridor_count": confluent_count,
        "gaps_count": len(gaps_payload.get("gaps") or ()),
        "gaps": list(gaps_payload.get("gaps") or ())[:10],
        "unconsumed_signals": len(ranking.unconsumed),
        "coverage": coverage,
    }
    if layer_filter:
        payload["layer_filter"] = layer_filter
        payload["layers"] = {k: v for k, v in payload["layers"].items() if k == layer_filter}
    return payload


def handle_verify_layered_anchor(server: Any, arguments: dict[str, Any]) -> dict[str, Any]:
    raw_anchors = arguments.get("anchors")
    if not isinstance(raw_anchors, list) or not raw_anchors:
        raise ToolInputError("'anchors' must be a non-empty JSON array of anchor objects.")
    roots: tuple[Path, ...] = ()
    ws_dir_raw = str(arguments.get("workspace") or "").strip()
    if ws_dir_raw:
        ws_dir = server._resolve_workspace_path(ws_dir_raw)
        ws = server._manager.load_workspace(str(ws_dir))
        roots = tuple(resolve_workspace_review_roots(ws_dir, ws))
    anchors = verify_layered_anchors(raw_anchors, roots=roots)
    summary = layered_anchor_summary(anchors)
    summary["schema_version"] = LAYERED_ANCHOR_SCHEMA_VERSION
    return summary


__all__ = [
    "GRAPH_TOOL_DEFINITIONS",
    "handle_context_query",
    "handle_exposure_corridors",
    "handle_layer_signals",
    "handle_unconsumed_signals",
    "handle_verify_layered_anchor",
]
