"""Round-trip regression tests for the symmetric AttackChain JSON codec."""

from __future__ import annotations

import json
from pathlib import Path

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
)
from wallfacer.workspace import runs as workspace_runs
from wallfacer.workspace.chain_codec import (
    deserialize_chain,
    load_run_chains,
    serialize_chain,
)


def _full_chain() -> AttackChain:
    return AttackChain(
        chain_id="proj-1:ep:login:sqli",
        project_id="proj-1",
        target_node_id="sink:sqli",
        anchor_node_id="ep:login",
        anchor_mode=AnchorMode.CODE_SINK,
        path_node_ids=["ep:login", "waf:rule:1", "sink:sqli"],
        blast_radius_node_ids=["db:users"],
        crown_jewel_ids=["cj:users"],
        status=ChainStatus.CLOSED,
        reachability=Reachability.REACHABLE,
        exploitability=Exploitability.CONFIRMED,
        verification_level=VerificationLevel.SANDBOX_CONFIRMED,
        impact_level=ImpactLevel.CRITICAL,
        exploit_hypothesis=ExploitHypothesis(
            vuln_type="SQLI",
            vector="POST /login",
            entry_point="/login",
            minimal_payload="' OR 1=1--",
            expected_indicator="sql_syntax_error",
        ),
        gates=[
            ControlGate(
                gate_id="g-waf",
                priority=2,
                stage=KillChainStage.INITIAL_ACCESS,
                layer=ControlLayer.WAF,
                description="WAF SQLi rule",
                verdict=GateVerdict.BLOCKED,
                node_id="waf:rule:1",
                verification_level=VerificationLevel.SANDBOX_CONFIRMED,
                applicability=GateApplicability.APPLICABLE,
                detection_coverage=DetectionCoverage.ALERTING,
                requires_all=("g-auth",),
                epistemic_state=EpistemicState.VERIFIED,
                scope="route:/login",
                freshness_degraded=True,
                evidences=[
                    Evidence(
                        source="sandbox",
                        location="waf:rule:1",
                        summary="blocked with 403",
                        raw_ref="rcpt-1",
                    ),
                    Evidence(
                        source="config",
                        location="nginx.conf:12",
                        summary="proxy_pass enabled",
                    ),
                ],
            )
        ],
        remediations=[
            RemediationOption(
                layer=ControlLayer.CODE,
                title="Parameterize SQL query",
                action_type="code_patch",
                estimated_cost="low",
                patch_preview="cursor.execute(sql, (user,))",
                target_stage=KillChainStage.INITIAL_ACCESS,
                time_to_apply="hours",
            )
        ],
        closure_evidences=[
            Evidence(
                source="sandbox_replay",
                location="POST /login",
                summary="replayed safely and blocked",
                raw_ref="rcpt-2",
            )
        ],
        pruning_decision=PruningDecision(
            gate_id="g-waf",
            epistemic_state=EpistemicState.VERIFIED,
            scope="route:/login",
            evidence_summary=("blocked by rule 1",),
            alignment_fingerprint="align-abc",
            snapshot_fingerprint="snap-def",
            reason="empirical block",
            layers=("waf", "code"),
            layer_timestamps={"waf": "2026-12-29T00:00:00Z"},
        ),
        steps=[
            ChainStep(
                step_id="s1",
                node_id="ep:login",
                stage=KillChainStage.INITIAL_ACCESS,
                primitive="http_post",
                precondition=("network_reachable",),
                controls=("waf:rule:1",),
                postcondition=("sql_exec",),
                capability_delta=("db_read",),
                receipt_ids=("rcpt-1",),
                composed_from=("c0", "s0"),
            )
        ],
    )


def test_serialize_chain_reexport_identity() -> None:
    assert workspace_runs.serialize_chain is serialize_chain


def test_serialize_deserialize_round_trip_is_lossless() -> None:
    original = _full_chain()
    payload = serialize_chain(original)
    restored = deserialize_chain(payload)
    assert restored is not None
    assert serialize_chain(restored) == payload
    assert restored.remediations == original.remediations
    assert restored.pruning_decision == original.pruning_decision
    assert restored.steps[0].to_dict() == original.steps[0].to_dict()
    assert restored.gates[0].evidences[0].raw_ref == "rcpt-1"
    assert restored.gates[0].evidences[1].raw_ref is None
    assert "raw_ref" not in payload["gates"][0]["evidences"][1]


def test_deserialize_chain_downgrades_closed_without_evidence() -> None:
    raw = {
        "chain_id": "p:t:c",
        "target_node_id": "t",
        "status": "closed",
        "closure_evidences": [],
    }
    restored = deserialize_chain(raw)
    assert restored is not None
    assert restored.status == ChainStatus.MITIGATED


def test_load_run_chains_handles_valid_missing_and_corrupt_files(tmp_path: Path) -> None:
    assert load_run_chains(tmp_path / "missing") == []

    bad_dir = tmp_path / "bad"
    bad_dir.mkdir()
    (bad_dir / "chains.json").write_text("{not json", encoding="utf-8")
    assert load_run_chains(bad_dir) == []

    valid_dir = tmp_path / "valid"
    valid_dir.mkdir()
    chain = _full_chain()
    (valid_dir / "chains.json").write_text(
        json.dumps(
            {
                "run_id": "r1",
                "chains": [
                    serialize_chain(chain),
                    {"chain_id": "", "target_node_id": "x"},
                    "not-a-dict",
                ],
            }
        ),
        encoding="utf-8",
    )
    loaded = load_run_chains(valid_dir)
    assert [c.chain_id for c in loaded] == [chain.chain_id]
