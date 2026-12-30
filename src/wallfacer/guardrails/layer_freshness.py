"""Per-layer context freshness and cross-layer time-drift guard (N4-0, PRD §6.10).

Every data source stamps its nodes with the collection time and the collection
mode (``offline_snapshot`` vs ``online_readonly``).  A graph assembled from
layers collected at different times is an explicitly **time-skewed** graph,
not a single point-in-time picture.  This module turns those per-layer
timestamps into:

* a ``wallfacer.layer_freshness.v1`` report (``evaluate_layer_freshness()``):
  per-layer snapshot timestamp + mode plus the spread between layers;
* a **cross-layer time-drift gap** when the spread exceeds the configured
  threshold (``DEFAULT_MAX_TIME_DRIFT_SECONDS``, read from
  ``verification.options.freshness.max_time_drift_seconds``);
* the set of **stale/skewed layers**, used to degrade ``effective`` gate claims
  and to invalidate pruning decisions that span the skewed layers
  (``stale_layers_for_path()``, ``invalidate_stale_pruning_decisions(layer_timestamps=...)``).

All timestamps are ISO-8601 strings so the report is deterministic and diffable.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
from datetime import datetime, timezone
from typing import Any

__all__ = [
    "DEFAULT_MAX_TIME_DRIFT_SECONDS",
    "LAYER_FRESHNESS_SCHEMA_VERSION",
    "LayerSnapshot",
    "collect_layer_snapshots",
    "degrade_gates_on_skewed_layers",
    "evaluate_layer_freshness",
    "invalidate_pruning_for_layers",
    "parse_timestamp",
    "resolve_freshness_policy",
    "stale_layers_for_path",
]

LAYER_FRESHNESS_SCHEMA_VERSION = "wallfacer.layer_freshness.v1"

#: Default maximum allowed spread between the oldest and newest layer snapshot.
DEFAULT_MAX_TIME_DRIFT_SECONDS = 3600.0


def parse_timestamp(raw: Any) -> datetime | None:
    """Parse an ISO-8601 timestamp string into an aware UTC ``datetime``."""
    if isinstance(raw, datetime):
        return raw if raw.tzinfo is not None else raw.replace(tzinfo=timezone.utc)
    text = str(raw or "").strip()
    if not text:
        return None
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    return parsed if parsed.tzinfo is not None else parsed.replace(tzinfo=timezone.utc)


class LayerSnapshot:
    """One per-layer snapshot timestamp + collection mode (PRD §6.10)."""

    __slots__ = ("layer", "source_id", "collected_at", "mode", "node_count")

    def __init__(
        self,
        layer: str,
        collected_at: str = "",
        *,
        source_id: str = "",
        mode: str = "offline_snapshot",
        node_count: int = 0,
    ) -> None:
        self.layer = str(layer or "").strip()
        self.source_id = str(source_id or "").strip()
        self.collected_at = str(collected_at or "").strip()
        self.mode = str(mode or "offline_snapshot").strip() or "offline_snapshot"
        self.node_count = int(node_count or 0)

    @property
    def collected_dt(self) -> datetime | None:
        return parse_timestamp(self.collected_at)

    def to_dict(self) -> dict[str, Any]:
        return {
            "layer": self.layer,
            "source_id": self.source_id,
            "collected_at": self.collected_at,
            "mode": self.mode,
            "node_count": self.node_count,
        }


def resolve_freshness_policy(raw: Any = None) -> dict[str, Any]:
    """Resolve the freshness threshold from ``verification.options.freshness``."""
    max_drift = DEFAULT_MAX_TIME_DRIFT_SECONDS
    if isinstance(raw, Mapping):
        candidate = raw.get("max_time_drift_seconds")
        if candidate is not None and not isinstance(candidate, bool):
            try:
                value = float(candidate)
            except (TypeError, ValueError):
                value = max_drift
            if value >= 0:
                max_drift = value
    return {
        "max_time_drift_seconds": max_drift,
        "enforce": True,
    }


def collect_layer_snapshots(
    nodes: Iterable[Any],
) -> list[LayerSnapshot]:
    """Collect one snapshot per (layer, source_id) from graph nodes.

    Each node stamped by ``sync_sources()`` carries ``collected_at``,
    ``collection_mode``, ``source_id`` and ``layer`` (``node.layer.value``).
    Nodes without a ``collected_at`` contribute nothing, so a legacy graph
    without freshness metadata reports **no** drift (it never had timestamps).
    """
    grouped: dict[tuple[str, str], dict[str, Any]] = {}
    for node in nodes:
        attrs = getattr(node, "attributes", None) or {}
        collected_at = str(attrs.get("collected_at") or "").strip()
        if not collected_at:
            continue
        layer = getattr(getattr(node, "layer", None), "value", None) or str(
            attrs.get("layer") or ""
        )
        source_id = str(attrs.get("source_id") or "").strip()
        key = (str(layer or ""), source_id)
        entry = grouped.get(key)
        if entry is None:
            grouped[key] = {
                "layer": str(layer or ""),
                "source_id": source_id,
                "timestamps": [collected_at],
                "mode": str(attrs.get("collection_mode") or "offline_snapshot"),
                "node_count": 1,
            }
        else:
            entry["timestamps"].append(collected_at)
            entry["node_count"] += 1
    snapshots: list[LayerSnapshot] = []
    for entry in grouped.values():
        # A layer/source reports its most recent snapshot timestamp.
        newest = max(entry["timestamps"], key=lambda t: parse_timestamp(t) or datetime.min.replace(tzinfo=timezone.utc))
        snapshots.append(
            LayerSnapshot(
                entry["layer"],
                newest,
                source_id=entry["source_id"],
                mode=entry["mode"],
                node_count=entry["node_count"],
            )
        )
    snapshots.sort(key=lambda s: (s.layer, s.source_id))
    return snapshots


def evaluate_layer_freshness(
    snapshots: Sequence[LayerSnapshot] | Sequence[Mapping[str, Any]],
    *,
    policy: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Evaluate per-layer freshness and the cross-layer time drift (PRD §6.10)."""
    resolved = resolve_freshness_policy(policy)
    threshold = float(resolved["max_time_drift_seconds"])
    entries: list[LayerSnapshot] = [
        s
        if isinstance(s, LayerSnapshot)
        else LayerSnapshot(
            str(s.get("layer") or ""),
            str(s.get("collected_at") or ""),
            source_id=str(s.get("source_id") or ""),
            mode=str(s.get("mode") or "offline_snapshot"),
            node_count=int(s.get("node_count") or 0),
        )
        for s in snapshots
    ]
    per_layer: list[dict[str, Any]] = []
    parsed: list[tuple[str, datetime]] = []
    for snap in entries:
        dt = snap.collected_dt
        if dt is not None:
            parsed.append((snap.layer, dt))
        per_layer.append(snap.to_dict())

    drift_seconds = 0.0
    oldest_layer = ""
    newest_layer = ""
    if len(parsed) >= 2:
        oldest_layer, oldest_dt = min(parsed, key=lambda item: item[1])
        newest_layer, newest_dt = max(parsed, key=lambda item: item[1])
        drift_seconds = abs((newest_dt - oldest_dt).total_seconds())

    policy_ok = drift_seconds <= threshold
    # When the spread exceeds the threshold every layer in the spread is
    # time-skewed: without a declared authoritative snapshot there is no basis
    # for trusting one layer's timestamp over another's.
    skewed_layers: list[str] = []
    if not policy_ok and parsed:
        skewed_layers = sorted({layer for layer, _dt in parsed})

    return {
        "schema_version": LAYER_FRESHNESS_SCHEMA_VERSION,
        "policy_ok": policy_ok,
        "max_time_drift_seconds": threshold,
        "measured_time_drift_seconds": round(drift_seconds, 3),
        "oldest_layer": oldest_layer,
        "newest_layer": newest_layer,
        "layers": per_layer,
        "skewed_layers": skewed_layers,
        "snapshot_count": len(entries),
    }


def stale_layers_for_path(
    layer_timestamps: Mapping[str, str],
    *,
    threshold_seconds: float = DEFAULT_MAX_TIME_DRIFT_SECONDS,
) -> list[str]:
    """Return the layers whose timestamps make a path span a time-drift window.

    A gate on a path may not be reported ``effective`` when its control layer
    and the path's reachability layer were collected outside the threshold.
    Returns an empty list when fewer than two layer timestamps exist.
    """
    parsed: list[tuple[str, datetime]] = []
    for layer, raw in layer_timestamps.items():
        dt = parse_timestamp(raw)
        if dt is not None:
            parsed.append((str(layer), dt))
    if len(parsed) < 2:
        return []
    oldest = min(dt for _l, dt in parsed)
    newest = max(dt for _l, dt in parsed)
    if abs((newest - oldest).total_seconds()) <= threshold_seconds:
        return []
    # The whole pair (and any layer in between) is skewed; there is no declared
    # authoritative layer to trust.
    return sorted({layer for layer, _dt in parsed})


def degrade_gates_on_skewed_layers(
    gates: Sequence[Any],
    *,
    layer_timestamps: Mapping[str, str],
    threshold_seconds: float = DEFAULT_MAX_TIME_DRIFT_SECONDS,
) -> list[str]:
    """Degrade ``effective`` gate claims on skewed layers (PRD §6.10).

    A gate may not be reported ``effective`` on a path whose control layer and
    reachability layer were collected outside the threshold.  For every gate
    whose layer belongs to the skewed set and whose ``resolved_epistemic_state``
    is ``effective``, the stored ``epistemic_state`` is downgraded to
    ``configured`` (the gate keeps its verdict, but it can no longer prune,
    mitigate, or close).  ``verified`` gates backed by empirical sandbox
    evidence are left alone: they were confirmed against a live target, not
    against the snapshot timestamps.

    Returns the gate IDs that were degraded.
    """
    drifted = set(
        stale_layers_for_path(layer_timestamps, threshold_seconds=threshold_seconds)
    )
    if not drifted:
        return []
    from wallfacer.models import EpistemicState

    degraded: list[str] = []
    for gate in gates:
        layer = getattr(getattr(gate, "layer", None), "value", None)
        state = getattr(gate, "epistemic_state", None)
        resolved = getattr(gate, "resolved_epistemic_state", state)
        if state is not EpistemicState.EFFECTIVE and resolved is not EpistemicState.EFFECTIVE:
            continue
        if str(layer or "") not in drifted:
            continue
        gate.epistemic_state = EpistemicState.CONFIGURED
        if hasattr(gate, "freshness_degraded"):
            gate.freshness_degraded = True
        degraded.append(str(getattr(gate, "gate_id", "")))
    return degraded


def invalidate_pruning_for_layers(
    chains_payload: Sequence[Mapping[str, Any]] | list[Mapping[str, Any]],
    *,
    layer_timestamps: Mapping[str, str] | None = None,
    threshold_seconds: float = DEFAULT_MAX_TIME_DRIFT_SECONDS,
) -> list[str]:
    """Return chain IDs whose pruning decision spans skewed layers (PRD §6.8/§6.10).

    Each pruning decision records the ``layers`` it was taken over and the
    per-layer timestamps (``layer_timestamps``) observed at the time.  When the
    current per-layer timestamps show a drift beyond the threshold inside the
    layers the decision depends on, the decision is invalidated and must be
    re-evaluated.
    """
    if not layer_timestamps:
        return []
    drifted = stale_layers_for_path(layer_timestamps, threshold_seconds=threshold_seconds)
    if not drifted:
        return []
    drifted_set = set(drifted)
    invalid: list[str] = []
    for entry in chains_payload or []:
        if not isinstance(entry, Mapping):
            continue
        decision = entry.get("pruning_decision")
        if not isinstance(decision, Mapping):
            continue
        layers = decision.get("layers") or ()
        if not layers:
            # A decision recorded without layer attribution is invalidated as
            # soon as any two layers disagree: its basis can no longer be dated.
            invalid.append(str(entry.get("chain_id") or ""))
            continue
        layer_set = {str(layer) for layer in layers}
        if not (drifted_set & layer_set):
            continue
        # Prefer the decision's own recorded per-layer timestamps when present:
        # only a layer whose collection timestamp actually moved invalidates
        # the decision, so re-collecting one layer leaves decisions on other
        # layers untouched (PRD §6.10).
        recorded = decision.get("layer_timestamps")
        if isinstance(recorded, Mapping) and recorded:
            moved = any(
                str(recorded.get(layer) or "") != str(layer_timestamps.get(layer) or "")
                for layer in layer_set
            )
            if not moved:
                continue
        invalid.append(str(entry.get("chain_id") or ""))
    return invalid
