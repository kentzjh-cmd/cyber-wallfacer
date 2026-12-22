"""Per-layer precision/recall publication for real products (N4-4, PRD §7.2).

N1-5 shipped the offline real-product *baseline* runner: it produces per-layer
metrics for every fixture, but those numbers were printed, never published.
This module turns them into a stable, machine-readable publication file
(``benchmarks/real/per_layer_metrics.json``) and aggregates them into the table
that [BENCHMARK.md](../../docs/BENCHMARK.md) renders.

The publication contract (schema ``wallfacer.per_layer_metrics.v1``) is:

* at least **two** real products (a product is a fixture ``product`` value that
  comes from an unmodified upstream repository, not a synthetic example);
* per layer ``expected``, ``found``, ``tp``, ``recall`` and ``precision``;
* optional empirical tiers stay labelled below ``compose``/``lab`` — a metric
  claimed from a weaker tier is reported with that tier name and never upgraded.

``build_per_layer_metrics()``` computes the document from the baseline report,
``write_per_layer_metrics()`` persists it, and ``render_per_layer_markdown()``
produces the Markdown table for the benchmark document.
"""

from __future__ import annotations

import json
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

__all__ = [
    "PER_LAYER_METRICS_SCHEMA_VERSION",
    "EMPIRICAL_TIER_ORDER",
    "build_per_layer_metrics",
    "render_per_layer_markdown",
    "write_per_layer_metrics",
]

PER_LAYER_METRICS_SCHEMA_VERSION = "wallfacer.per_layer_metrics.v1"

#: Sandbox tiers ordered by claim strength.  Only ``compose`` and ``lab`` may
#: confirm empirically; an optional empirical tier is always reported below them
#: and can never be presented as an equivalent claim.
EMPIRICAL_TIER_ORDER: tuple[str, ...] = ("rule", "twin", "compose", "lab")


def _layer_row(metrics: Mapping[str, Any]) -> dict[str, Any]:
    return {
        "layer": str(metrics.get("layer") or ""),
        "expected": int(metrics.get("expected") or 0),
        "found": int(metrics.get("found") or 0),
        "tp": int(metrics.get("tp") or 0),
        "recall": float(metrics.get("recall") or 0.0),
        "precision": float(metrics.get("precision") or 0.0),
    }


def build_per_layer_metrics(
    report: Mapping[str, Any],
    *,
    products: Sequence[str] | None = None,
    empirical_tier: str = "static",
    empirical: bool = False,
) -> dict[str, Any]:
    """Build the publication document from a real-baseline report.

    ``empirical``/``empirical_tier`` label the claim strength.  When an optional
    empirical tier is claimed it must be one of :data:`EMPIRICAL_TIER_ORDER` and
    its rank is recorded so a reader can see it sits below ``compose``/``lab``.
    """
    tier_rank = (
        EMPIRICAL_TIER_ORDER.index(empirical_tier)
        if empirical and empirical_tier in EMPIRICAL_TIER_ORDER
        else None
    )
    results = list(report.get("results") or [])
    selected = [r for r in results if not r.get("is_non_code")]
    if products:
        wanted = {str(p).lower() for p in products}
        selected = [
            r for r in results if str(r.get("product") or "").lower() in wanted
        ]
    entries: list[dict[str, Any]] = []
    for result in selected:
        entries.append(
            {
                "fixture_id": str(result.get("fixture_id") or ""),
                "product": str(result.get("product") or ""),
                "is_non_code": bool(result.get("is_non_code")),
                "chain_count": int(result.get("chain_count") or 0),
                "noise_reduction": float(result.get("noise_reduction") or 0.0),
                "by_layer": {
                    layer: _layer_row(metrics)
                    for layer, metrics in sorted(
                        (result.get("by_layer") or {}).items()
                    )
                },
            }
        )
    return {
        "schema_version": PER_LAYER_METRICS_SCHEMA_VERSION,
        "fixture_count": len(entries),
        "products": sorted({e["product"] for e in entries if e["product"]}),
        "all_expected_matched": bool(report.get("all_expected_matched")),
        "empirical": bool(empirical),
        "empirical_tier": empirical_tier if empirical else None,
        "empirical_tier_rank": tier_rank,
        "entries": entries,
    }


def write_per_layer_metrics(
    report: Mapping[str, Any],
    path: Path | str,
    **kwargs: Any,
) -> Path:
    """Build and persist the publication document; returns the written path."""
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    document = build_per_layer_metrics(report, **kwargs)
    target.write_text(
        json.dumps(document, indent=2, sort_keys=False) + "\n", encoding="utf-8"
    )
    return target


def render_per_layer_markdown(document: Mapping[str, Any]) -> str:
    """Render the per-layer publication document as a Markdown table."""
    lines = [
        "| Product | Fixture | Layer | Expected | Found | TP | Recall | Precision |",
        "| --- | --- | --- | --- | --- | --- | --- | --- |",
    ]
    for entry in document.get("entries") or []:
        for layer, metrics in (entry.get("by_layer") or {}).items():
            lines.append(
                "| {product} | {fixture} | {layer} | {expected} | {found} | {tp} | "
                "{recall:.2f} | {precision:.4f} |".format(
                    product=entry.get("product", ""),
                    fixture=entry.get("fixture_id", ""),
                    layer=layer,
                    expected=metrics.get("expected", 0),
                    found=metrics.get("found", 0),
                    tp=metrics.get("tp", 0),
                    recall=float(metrics.get("recall", 0.0)),
                    precision=float(metrics.get("precision", 0.0)),
                )
            )
    return "\n".join(lines)
