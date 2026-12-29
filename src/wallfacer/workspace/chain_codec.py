"""Symmetric JSON codec for persisting and restoring ``AttackChain`` objects."""

from __future__ import annotations

import json
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from wallfacer.models import (
    AnchorMode,
    AttackChain,
    ChainStatus,
    ChainStep,
    ControlGate,
    ControlLayer,
    DetectionCoverage,
    EpistemicState,
    Evidence,
    Exploitability,
    ExploitHypothesis,
    GateApplicability,
    GateVerdict,
    ImpactLevel,
    KillChainStage,
    PruningDecision,
    Reachability,
    RemediationOption,
    VerificationLevel,
    stage_attack_metadata,
)


def _safe_enum(enum_cls: Any, value: Any, default: Any) -> Any:
    try:
        return enum_cls(value) if value is not None else default
    except ValueError:
        return default


def _serialize_evidences(evidences: list[Evidence]) -> list[dict[str, Any]]:
    return [
        {"source": e.source, "location": e.location, "summary": e.summary, **({"raw_ref": e.raw_ref} if e.raw_ref is not None else {})}
        for e in evidences
    ]


def _dicts(raw: Any) -> list[Mapping[str, Any]]:
    return [x for x in raw if isinstance(x, Mapping)] if isinstance(raw, list) else []


def _deserialize_evidences(raw: Any) -> list[Evidence]:
    return [
        Evidence(source=str(i.get("source") or ""), location=str(i.get("location") or ""), summary=str(i.get("summary") or ""),
                 raw_ref=str(i["raw_ref"]) if i.get("raw_ref") is not None else None)
        for i in _dicts(raw)
    ]


def serialize_chain(chain: AttackChain) -> dict[str, Any]:
    """Serialize an ``AttackChain`` into the canonical JSON schema shared by CLI, Web, and run bundles."""
    hyp = chain.exploit_hypothesis
    return {
        "chain_id": chain.chain_id,
        "project_id": chain.project_id,
        "target_node_id": chain.target_node_id,
        "anchor_node_id": chain.anchor_node_id,
        "anchor_mode": chain.anchor_mode.value,
        "status": chain.status.value,
        "broken_stage": chain.broken_stage.value if chain.broken_stage else None,
        "reachability": chain.reachability.value,
        "exploitability": chain.exploitability.value if chain.exploitability is not None else None,
        "verification_level": chain.verification_level.value,
        "path_node_ids": list(chain.path_node_ids),
        "blast_radius_node_ids": list(chain.blast_radius_node_ids),
        "impact_level": chain.impact_level.value,
        "crown_jewel_ids": list(chain.crown_jewel_ids),
        "exploit_hypothesis": (
            {"vuln_type": hyp.vuln_type, "vector": hyp.vector, "entry_point": hyp.entry_point,
             "minimal_payload": hyp.minimal_payload, "expected_indicator": hyp.expected_indicator}
            if hyp is not None else None
        ),
        "gates": [
            {
                "gate_id": g.gate_id, "priority": g.priority, "stage": g.stage.value, "layer": g.layer.value,
                "verdict": g.verdict.value, "applicability": g.applicability.value,
                "detection_coverage": g.detection_coverage.value, "verification_level": g.verification_level.value,
                "epistemic_state": g.resolved_epistemic_state.value, "scope": g.scope,
                "freshness_degraded": g.freshness_degraded, "description": g.description,
                **({"node_id": g.node_id} if g.node_id else {}),
                **({"requires_all": list(g.requires_all)} if g.requires_all else {}),
                **({"stage_attack": stage_attack_metadata(g.stage)} if stage_attack_metadata(g.stage) else {}),
                "evidences": _serialize_evidences(g.evidences),
            }
            for g in chain.ordered_gates()
        ],
        "remediations": [
            {
                "layer": r.layer.value, "title": r.title, "action_type": r.action_type,
                "estimated_cost": r.estimated_cost, "time_to_apply": r.time_to_apply,
                "target_stage": r.target_stage.value if r.target_stage else None,
                "patch_preview": r.patch_preview, "advisory": r.advisory,
                "closable": r.closable, "closure_note": r.closure_note,
            }
            for r in chain.remediations
        ],
        "closure_evidences": _serialize_evidences(chain.closure_evidences),
        "pruning_decision": chain.pruning_decision.to_dict() if chain.pruning_decision is not None else None,
        **({"steps": [step.to_dict() for step in chain.steps]} if chain.steps else {}),
    }


def deserialize_chain(raw: Mapping[str, Any], default_project_id: str = "default") -> AttackChain | None:
    """Restore an ``AttackChain`` from its canonical JSON mapping, or return ``None`` if invalid."""
    chain_id = str(raw.get("chain_id") or "").strip()
    target_node_id = str(raw.get("target_node_id") or "").strip()
    if not chain_id or not target_node_id:
        return None
    status = _safe_enum(ChainStatus, raw.get("status"), ChainStatus.NEEDS_SANDBOX_CHECK)
    closure_evs = _deserialize_evidences(raw.get("closure_evidences"))
    if status == ChainStatus.CLOSED and not closure_evs:
        status = ChainStatus.MITIGATED
    hyp_raw = raw.get("exploit_hypothesis")
    exploit_hypothesis = (
        ExploitHypothesis(
            vuln_type=str(hyp_raw.get("vuln_type") or ""), vector=str(hyp_raw.get("vector") or ""),
            entry_point=str(hyp_raw.get("entry_point") or ""), minimal_payload=str(hyp_raw.get("minimal_payload") or ""),
            expected_indicator=str(hyp_raw.get("expected_indicator") or ""),
        )
        if isinstance(hyp_raw, Mapping) else None
    )
    gates = [
        ControlGate(
            gate_id=str(g.get("gate_id") or ""), layer=_safe_enum(ControlLayer, g.get("layer"), ControlLayer.HOST),
            description=str(g.get("description") or ""), verdict=_safe_enum(GateVerdict, g.get("verdict"), GateVerdict.UNKNOWN),
            evidences=_deserialize_evidences(g.get("evidences")), stage=_safe_enum(KillChainStage, g.get("stage"), KillChainStage.INITIAL_ACCESS),
            priority=int(g["priority"]) if isinstance(g.get("priority"), int) else None,
            node_id=str(g["node_id"]) if g.get("node_id") else None,
            verification_level=_safe_enum(VerificationLevel, g.get("verification_level"), VerificationLevel.STATIC_ANALYSIS),
            applicability=_safe_enum(GateApplicability, g.get("applicability"), GateApplicability.APPLICABLE),
            detection_coverage=_safe_enum(DetectionCoverage, g.get("detection_coverage"), DetectionCoverage.UNKNOWN),
            requires_all=tuple(str(x) for x in (g.get("requires_all") or ())),
            epistemic_state=_safe_enum(EpistemicState, g.get("epistemic_state"), EpistemicState.CONFIGURED),
            scope=str(g.get("scope") or ""), freshness_degraded=bool(g.get("freshness_degraded", False)),
        )
        for g in _dicts(raw.get("gates"))
    ]
    remediations = [
        RemediationOption(
            layer=_safe_enum(ControlLayer, r.get("layer"), ControlLayer.CODE), title=str(r.get("title") or ""),
            action_type=str(r.get("action_type") or ""), estimated_cost=str(r.get("estimated_cost") or ""),
            patch_preview=str(r.get("patch_preview") or ""), time_to_apply=str(r.get("time_to_apply") or "minutes"),
            target_stage=_safe_enum(KillChainStage, r.get("target_stage"), None) if r.get("target_stage") else None,
        )
        for r in _dicts(raw.get("remediations"))
    ]
    pd_raw = raw.get("pruning_decision")
    pruning_decision = (
        PruningDecision(
            gate_id=str(pd_raw.get("gate_id") or ""), scope=str(pd_raw.get("scope") or ""),
            epistemic_state=_safe_enum(EpistemicState, pd_raw.get("epistemic_state"), EpistemicState.CONFIGURED),
            evidence_summary=tuple(str(x) for x in (pd_raw.get("evidence_summary") or ())),
            alignment_fingerprint=str(pd_raw.get("alignment_fingerprint") or ""),
            snapshot_fingerprint=str(pd_raw.get("snapshot_fingerprint") or ""), reason=str(pd_raw.get("reason") or ""),
            layers=tuple(str(x) for x in (pd_raw.get("layers") or ())),
            layer_timestamps=({str(k): str(v) for k, v in pd_raw["layer_timestamps"].items()} if isinstance(pd_raw.get("layer_timestamps"), Mapping) else {}),
        )
        if isinstance(pd_raw, Mapping) else None
    )
    steps = [ChainStep.from_dict(s) for s in _dicts(raw.get("steps"))]
    exp_raw = raw.get("exploitability")
    return AttackChain(
        chain_id=chain_id, project_id=str(raw.get("project_id") or default_project_id),
        target_node_id=target_node_id, anchor_node_id=str(raw.get("anchor_node_id") or target_node_id),
        anchor_mode=_safe_enum(AnchorMode, raw.get("anchor_mode"), AnchorMode.CODE_SINK),
        path_node_ids=[str(x) for x in (raw.get("path_node_ids") or ())],
        blast_radius_node_ids=[str(x) for x in (raw.get("blast_radius_node_ids") or ())],
        crown_jewel_ids=[str(x) for x in (raw.get("crown_jewel_ids") or ())],
        gates=gates, remediations=remediations, status=status,
        reachability=_safe_enum(Reachability, raw.get("reachability"), Reachability.UNKNOWN),
        exploitability=_safe_enum(Exploitability, exp_raw, None) if exp_raw is not None else None,
        verification_level=_safe_enum(VerificationLevel, raw.get("verification_level"), VerificationLevel.STATIC_ANALYSIS),
        impact_level=_safe_enum(ImpactLevel, raw.get("impact_level"), ImpactLevel.LOW),
        exploit_hypothesis=exploit_hypothesis, closure_evidences=closure_evs,
        pruning_decision=pruning_decision, steps=steps,
    )


def load_run_chains(run_dir: Path | str, *, default_project_id: str = "default") -> list[AttackChain]:
    """Load and deserialize ``chains.json`` from a persisted run directory."""
    chains_path = Path(run_dir) / "chains.json"
    if not chains_path.is_file():
        return []
    try:
        doc = json.loads(chains_path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return []
    raw_chains = doc.get("chains") if isinstance(doc, Mapping) else None
    if not isinstance(raw_chains, list):
        return []
    return [c for item in raw_chains if isinstance(item, Mapping) and (c := deserialize_chain(item, default_project_id)) is not None]


__all__ = ["deserialize_chain", "load_run_chains", "serialize_chain"]
