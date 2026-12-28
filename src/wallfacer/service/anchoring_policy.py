"""M16-B anchoring policy: configurable thresholds and layered gating rules (N3-4).

PRD §6.6 / ARCH §6.2 define the anchoring rate as a *policy gate*, not only a
display metric.  This module turns the runtime-observation anchoring metrics
into an explicit, configurable policy:

* `min_anchoring_rate` — the white-box anchoring rate floor (default 0.5);
* `layers` — the layers whose anchors count toward layered anchoring
  (default `code` and `config`, i.e. file-backed anchors);
* `require_layered_anchor` — when true, an observation backed only by HTTP
  receipts (no layer-typed anchor) always produces a gap, regardless of rate.

The policy reads its thresholds from `verification.options["anchoring_policy"]`
when present, so a workspace can override the defaults.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from wallfacer.guardrails import AgentGuardrailError, ToolInputError
from wallfacer.guardrails.layered_anchors import verify_layered_anchors
from wallfacer.models import EvidenceGrade, NodeType, SecurityNode

__all__ = [
    "ANCHORING_POLICY_SCHEMA_VERSION",
    "DEFAULT_ANCHORING_POLICY",
    "AnchoringPolicy",
    "evaluate_anchoring_policy",
    "resolve_anchoring_policy",
]

ANCHORING_POLICY_SCHEMA_VERSION = "wallfacer.anchoring_policy.v1"

DEFAULT_ANCHORING_POLICY: dict[str, Any] = {
    "min_anchoring_rate": 0.5,
    "layers": ["code", "config"],
    "require_layered_anchor": False,
}


@dataclass(frozen=True, slots=True)
class AnchoringPolicy:
    """Resolved anchoring policy thresholds (M16-B, N3-4)."""

    min_anchoring_rate: float = 0.5
    layers: tuple[str, ...] = ("code", "config")
    require_layered_anchor: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "min_anchoring_rate": self.min_anchoring_rate,
            "layers": list(self.layers),
            "require_layered_anchor": self.require_layered_anchor,
        }


def resolve_anchoring_policy(raw: Mapping[str, Any] | None = None) -> AnchoringPolicy:
    """Resolve a policy from a workspace `verification.options["anchoring_policy"]` map."""
    base = dict(DEFAULT_ANCHORING_POLICY)
    if isinstance(raw, Mapping):
        for key in ("min_anchoring_rate", "layers", "require_layered_anchor"):
            if key in raw:
                base[key] = raw[key]
    try:
        rate = float(base["min_anchoring_rate"])
    except (TypeError, ValueError):
        rate = float(DEFAULT_ANCHORING_POLICY["min_anchoring_rate"])
    rate = max(0.0, min(1.0, rate))
    layers_raw = base.get("layers") or ()
    if isinstance(layers_raw, str):
        layers_raw = [layers_raw]
    layers = tuple(str(layer).strip().lower() for layer in layers_raw if str(layer).strip())
    return AnchoringPolicy(
        min_anchoring_rate=rate,
        layers=layers or ("code", "config"),
        require_layered_anchor=bool(base.get("require_layered_anchor", False)),
    )


def _node_layer(node: SecurityNode) -> str:
    return str(node.attributes.get("anchor_layer") or "").strip().lower()


def evaluate_anchoring_policy(
    nodes: Sequence[SecurityNode],
    *,
    policy: AnchoringPolicy | None = None,
    roots: Sequence[Path] | None = None,
) -> dict[str, Any]:
    """Evaluate the anchoring policy over runtime observation nodes.

    Returns a versioned dict with the white-box anchoring rate, per-layer
    counts, verified layered-anchor counts, and the list of policy violations
    (empty when the policy passes).
    """
    active = policy if policy is not None else resolve_anchoring_policy()
    observed = 0
    anchored = 0
    by_grade: dict[str, int] = {"observed": 0, "code_anchored": 0, "refuted": 0}
    by_layer: dict[str, int] = {}
    unanchored_ids: list[str] = []
    receipt_only_ids: list[str] = []
    verified_layered_count = 0
    layered_violations: list[dict[str, Any]] = []
    for node in nodes:
        if node.node_type != NodeType.RUNTIME_OBSERVATION:
            continue
        grade = str(node.attributes.get("evidence_grade") or EvidenceGrade.OBSERVED.value)
        by_grade[grade] = by_grade.get(grade, 0) + 1
        layer = _node_layer(node)
        if layer:
            by_layer[layer] = by_layer.get(layer, 0) + 1
        raw_layered = node.attributes.get("layered_anchors")
        if isinstance(raw_layered, Sequence) and not isinstance(raw_layered, (str, bytes)) and raw_layered:
            try:
                verified = verify_layered_anchors(
                    raw_layered,
                    roots=roots or (),
                    tool_name="anchoring_policy",
                )
            except (AgentGuardrailError, ToolInputError) as exc:
                layered_violations.append(
                    {
                        "rule": "layered_anchor_invalid",
                        "node_id": node.node_id,
                        "message": str(exc),
                    }
                )
            else:
                verified_layered_count += len(verified)
                for anchor in verified:
                    if not layer:
                        by_layer[anchor.layer.value] = by_layer.get(anchor.layer.value, 0) + 1
                if not layer and verified:
                    layer = verified[0].layer.value
        if grade == EvidenceGrade.CODE_ANCHORED.value:
            anchored += 1
        elif grade == EvidenceGrade.REFUTED.value:
            continue
        else:
            observed += 1
            if not bool(node.attributes.get("suppressed")):
                unanchored_ids.append(node.node_id)
                if not layer:
                    receipt_only_ids.append(node.node_id)
    denom = observed + anchored
    rate = round(anchored / denom, 4) if denom > 0 else None
    violations: list[dict[str, Any]] = list(layered_violations)
    if rate is not None and denom > 0 and rate < active.min_anchoring_rate:
        violations.append(
            {
                "rule": "min_anchoring_rate",
                "threshold": active.min_anchoring_rate,
                "actual": rate,
                "message": (
                    f"white_box_anchoring_rate {rate:.4f} is below the configured "
                    f"minimum {active.min_anchoring_rate:.4f}."
                ),
            }
        )
    if active.require_layered_anchor and receipt_only_ids:
        violations.append(
            {
                "rule": "require_layered_anchor",
                "threshold": True,
                "actual": len(receipt_only_ids),
                "message": (
                    f"{len(receipt_only_ids)} runtime observation(s) are backed only by "
                    "HTTP receipts and carry no layer-typed anchor."
                ),
            }
        )
    return {
        "schema_version": ANCHORING_POLICY_SCHEMA_VERSION,
        "policy": active.to_dict(),
        "white_box_anchoring_rate": rate,
        "observed": observed,
        "anchored": anchored,
        "observations_by_grade": by_grade,
        "anchors_by_layer": by_layer,
        "verified_layered_anchors": verified_layered_count,
        "unanchored_observation_ids": unanchored_ids,
        "receipt_only_observation_ids": receipt_only_ids,
        "violations": violations,
        "policy_ok": not violations,
    }
