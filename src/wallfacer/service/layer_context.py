"""Layer-first context matrix (N2-4, PRD §3, §5; ARCH §8).

One view that shows, per control layer:

* **coverage** — how many graph assets that layer contributed;
* **signal sources** — the configured data sources and the ranked signal count
  with its per-layer cap (mirroring ``wallfacer_context_query` from N2-5);
* **control posture** — the aggregate gate verdicts for that layer across the
  deduced chains (bypassed / partial / blocked / unknown);
* **gaps** — per-layer visibility gaps (missing layer, unconfigured source).

``build_layer_context_matrix()`` returns a stable, JSON-serializable document
that the Web workbench renders from.
"""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any

from wallfacer.deduction.signals import enumerate_risk_signals, rank_signals
from wallfacer.graph import GraphStore
from wallfacer.models import AttackChain, ControlLayer, SecurityNode, WorkspaceConfig

LAYER_CONTEXT_SCHEMA_VERSION = "wallfacer.layer_context.v1"

_LAYER_ORDER = ("code", "waf", "host", "edr", "cloud", "identity")


def _ordered_layers(seen: set[str]) -> list[str]:
    ordered = [layer for layer in _LAYER_ORDER if layer in seen]
    ordered.extend(sorted(seen - set(ordered)))
    return ordered


def build_layer_context_matrix(
    ws: WorkspaceConfig,
    store: GraphStore,
    *,
    nodes: Sequence[SecurityNode] = (),
    chains: Sequence[AttackChain] = (),
    gaps: Sequence[dict[str, Any]] = (),
) -> dict[str, Any]:
    """Build the per-layer context matrix (coverage, sources, posture, gaps)."""
    signals = enumerate_risk_signals(store, ws.project_id)
    ranking = rank_signals(signals)

    source_layers: dict[str, list[str]] = {}
    for src in ws.sources:
        source_layers.setdefault(src.layer.value, []).append(src.source_id)

    signal_counts: dict[str, int] = {}
    for signal in signals:
        signal_counts[signal.layer.value] = signal_counts.get(signal.layer.value, 0) + 1

    asset_counts: dict[str, int] = {}
    for node in nodes:
        asset_counts[node.layer.value] = asset_counts.get(node.layer.value, 0) + 1

    posture: dict[str, dict[str, int]] = {}
    for chain in chains:
        for gate in chain.ordered_gates():
            bucket = posture.setdefault(gate.layer.value, {})
            verdict = gate.verdict.value
            bucket[verdict] = bucket.get(verdict, 0) + 1

    gaps_by_layer: dict[str, list[str]] = {}
    for gap in gaps:
        details = gap.get("details") if isinstance(gap, dict) else None
        layer = ""
        if isinstance(details, dict):
            layer = str(details.get("layer") or "")
        if not layer and isinstance(gap, dict):
            layer = str(gap.get("target_id") or "")
        if layer:
            gaps_by_layer.setdefault(layer, []).append(str(gap.get("gap_id") or ""))

    seen = (
        set(source_layers)
        | set(signal_counts)
        | set(asset_counts)
        | set(posture)
        | set(gaps_by_layer)
    )
    layers: dict[str, Any] = {}
    for layer in _ordered_layers(seen):
        layers[layer] = {
            "sources": source_layers.get(layer, []),
            "signal_count": signal_counts.get(layer, 0),
            "cap": ranking.caps.get(layer),
            "asset_count": asset_counts.get(layer, 0),
            "control_posture": posture.get(layer, {}),
            "gaps": gaps_by_layer.get(layer, []),
        }

    return {
        "schema_version": LAYER_CONTEXT_SCHEMA_VERSION,
        "project_id": ws.project_id,
        "layers": layers,
        "unconsumed_signals": len(ranking.unconsumed),
    }


__all__ = ["LAYER_CONTEXT_SCHEMA_VERSION", "build_layer_context_matrix"]
