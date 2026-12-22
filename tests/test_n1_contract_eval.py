"""Zero-token eval suite for the N1 contracts (N1-6).

Consumes `benchmarks/eval/n1_contract_cases.json` and asserts every N1 contract
end-to-end against the deterministic core, without touching the existing 20/20
`wallfacer-core-eval-v1` suite.
"""

from __future__ import annotations

import json
import unittest
from pathlib import Path

from wallfacer.agentcore import AgentGuardrailError, enforce_epistemic_grading
from wallfacer.closure import rank_choke_points
from wallfacer.deduction import WallbreakerDeductionEngine
from wallfacer.deduction.engine import resolve_anchor_role
from wallfacer.deduction.engine_gates import build_pruning_decision
from wallfacer.deduction.signals import enumerate_risk_signals, rank_signals, unconsumed_signal_summary
from wallfacer.graph import SecurityGraph
from wallfacer.graph.transitions import is_forward_traversable, transition_for
from wallfacer.models import (
    AnchorRole,
    AttackChain,
    ChainStatus,
    ControlGate,
    ControlLayer,
    EpistemicState,
    Evidence,
    Exploitability,
    GateApplicability,
    GateVerdict,
    ImpactLevel,
    KillChainStage,
    NodeType,
    PruningDecision,
    Reachability,
    RelationType,
    SecurityEdge,
    SecurityNode,
    VerificationLevel,
)
from wallfacer.workspace import invalidate_stale_pruning_decisions

_SUITE_PATH = (
    Path(__file__).resolve().parents[1] / "benchmarks" / "eval" / "n1_contract_cases.json"
)


def _node(node_id: str, node_type: NodeType, layer: ControlLayer, **attrs: object) -> SecurityNode:
    return SecurityNode(
        node_id=node_id,
        node_type=node_type,
        layer=layer,
        name=node_id,
        attributes=dict(attrs),
        project_id="p",
    )


def _edge(src: str, dst: str, rel: RelationType) -> SecurityEdge:
    return SecurityEdge(source_id=src, target_id=dst, relation=rel, project_id="p")


def _gate(**kwargs) -> ControlGate:
    defaults = dict(
        gate_id="gate-eval",
        layer=ControlLayer.CLOUD,
        description="eval gate",
        stage=KillChainStage.PERIMETER_EXPOSURE,
    )
    defaults.update(kwargs)
    return ControlGate(**defaults)


class N1ContractEvalSuiteTests(unittest.TestCase):
    def setUp(self) -> None:
        self.suite = json.loads(_SUITE_PATH.read_text(encoding="utf-8"))

    def test_suite_metadata(self) -> None:
        self.assertEqual(self.suite["suite_id"], "wallfacer-n1-contract-eval-v1")
        self.assertGreaterEqual(len(self.suite["cases"]), 10)

    def test_all_n1_contract_cases(self) -> None:
        for case in self.suite["cases"]:
            with self.subTest(case=case["id"]):
                self._run_case(case)

    def _run_case(self, case: dict) -> None:
        cat = case["category"]
        if cat == "signals":
            store = SecurityGraph()
            store.upsert_node(_node("entry", NodeType.NETWORK_ENTRY, ControlLayer.CLOUD, public_exposed=True))
            store.upsert_node(_node("sink", NodeType.CODE_SINK, ControlLayer.CODE, active=True))
            store.upsert_node(_node("iam", NodeType.IAM_ROLE, ControlLayer.CLOUD, is_admin=True))
            store.upsert_node(_node("waf", NodeType.WAF_POLICY, ControlLayer.WAF, mode="detection_only"))
            store.upsert_node(_node("edr", NodeType.EDR_POLICY, ControlLayer.EDR, mode="detect_only"))
            store.upsert_node(_node("baseline", NodeType.BASELINE_CONTROL, ControlLayer.HOST, status="failed"))
            store.upsert_node(_node("cve", NodeType.VULNERABILITY, ControlLayer.CODE, severity="HIGH"))
            store.upsert_node(_node("auth", NodeType.CODE_ENDPOINT, ControlLayer.CODE, auth_required=False))
            kinds = {s.signal_kind for s in enumerate_risk_signals(store, "p")}
            for kind in case["expected_kinds_contain"]:
                self.assertIn(kind, kinds)
            return
        if cat == "signals_dedupe":
            store = SecurityGraph()
            store.upsert_node(_node("sink", NodeType.CODE_SINK, ControlLayer.CODE, active=True))
            signals = enumerate_risk_signals(store, "p")
            keys = [s.dedupe_key for s in signals]
            self.assertEqual(len(keys), len(set(keys)))
            return
        if cat == "signals_caps":
            store = SecurityGraph()
            for i in range(case["sinks"]):
                store.upsert_node(_node(f"sink-{i}", NodeType.CODE_SINK, ControlLayer.CODE, active=True))
            ranking = rank_signals(enumerate_risk_signals(store, "p"), caps=case["caps"])
            self.assertEqual(len(ranking.ranked), case["expected_consumed"])
            self.assertEqual(len(ranking.unconsumed), case["expected_unconsumed"])
            return
        if cat == "signal_summary":
            store = SecurityGraph()
            for i in range(case["sinks"]):
                store.upsert_node(_node(f"sink-{i}", NodeType.CODE_SINK, ControlLayer.CODE, active=True))
            summary = unconsumed_signal_summary(store, "p", caps=case["caps"])
            self.assertEqual(summary["unconsumed_signals"], case["sinks"] - case["caps"]["code"])
            return
        if cat == "signal_ranking":
            store = SecurityGraph()
            store.upsert_node(_node("entry", NodeType.NETWORK_ENTRY, ControlLayer.CLOUD, public_exposed=True))
            store.upsert_node(_node("sink", NodeType.CODE_SINK, ControlLayer.CODE, active=True))
            store.upsert_node(_node("crown", NodeType.CROWN_JEWEL, ControlLayer.CLOUD, sensitivity="critical"))
            store.upsert_node(_node("orphan", NodeType.CODE_SINK, ControlLayer.CODE, active=True))
            store.upsert_edge(_edge("entry", "sink", RelationType.EXPOSES))
            store.upsert_edge(_edge("sink", "crown", RelationType.CAN_ACCESS))
            ranked = rank_signals(enumerate_risk_signals(store, "p")).ranked
            self.assertEqual(ranked[0].subject_node_id, "sink")
            self.assertGreater(ranked[0].reachability_score, 0)
            return
        if cat == "anchor_roles":
            self.assertIs(resolve_anchor_role(_node("c", NodeType.CROWN_JEWEL, ControlLayer.CLOUD)), AnchorRole.TERMINAL_HIGH_VALUE)
            self.assertIs(resolve_anchor_role(_node("s", NodeType.CODE_SINK, ControlLayer.CODE)), AnchorRole.EXPOSURE_DEFECT)
            self.assertIs(resolve_anchor_role(_node("w", NodeType.WAF_POLICY, ControlLayer.WAF)), AnchorRole.CONTROL_CONTEXT_MODIFIER)
            return
        if cat == "anchor_no_fallback":
            node = _node("obs", NodeType(case["node_type"]), ControlLayer.CODE)
            self.assertIsNone(resolve_anchor_role(node))
            return
        if cat == "corridor_confluence":
            store = SecurityGraph()
            store.upsert_node(_node("entry", NodeType.NETWORK_ENTRY, ControlLayer.CLOUD, public_exposed=True))
            store.upsert_node(_node("sink", NodeType.CODE_SINK, ControlLayer.CODE, active=True))
            store.upsert_node(_node("crown", NodeType.CROWN_JEWEL, ControlLayer.CLOUD, sensitivity="critical"))
            store.upsert_edge(_edge("entry", "sink", RelationType.EXPOSES))
            store.upsert_edge(_edge("sink", "crown", RelationType.CAN_ACCESS))
            corridors = WallbreakerDeductionEngine().deduce_exposure_corridors(
                store, "p", target_node_ids=("crown",)
            )
            self.assertTrue(any(c.is_confluent for c in corridors))
            return
        if cat == "control_gap_no_chain":
            store = SecurityGraph()
            store.upsert_node(_node("waf", NodeType.WAF_POLICY, ControlLayer.WAF, mode="detection_only"))
            chains = WallbreakerDeductionEngine().deduce_chains(store, "waf", project_id="p")
            self.assertEqual(chains, [])
            return
        if cat == "gate_epistemic":
            state = case["state"]
            if state == "configured":
                gate = _gate(verdict=GateVerdict.BLOCKED)
                self.assertIs(gate.resolved_epistemic_state, EpistemicState.CONFIGURED)
                chain = AttackChain(chain_id="c", target_node_id="n", path_node_ids=["n"], gates=[gate])
                self.assertFalse(chain.is_blocked)
            elif state == "effective":
                gate = _gate(
                    verdict=GateVerdict.BLOCKED,
                    evidences=[Evidence(source="cloud", location="n", summary="isolated")],
                )
                chain = AttackChain(chain_id="c", target_node_id="n", path_node_ids=["n"], gates=[gate])
                self.assertTrue(chain.is_blocked)
                self.assertEqual(chain.refresh_status(), ChainStatus.MITIGATED)
            else:
                gate = _gate(
                    verdict=GateVerdict.BLOCKED,
                    evidences=[Evidence(source="sandbox", location="n", summary="replay")],
                    verification_level=VerificationLevel.SANDBOX_CONFIRMED,
                )
                self.assertIs(gate.resolved_epistemic_state, EpistemicState.VERIFIED)
            return
        if cat == "gate_evidence_graded":
            gate = _gate(verdict=GateVerdict.BLOCKED, epistemic_state=EpistemicState.EFFECTIVE)
            with self.assertRaises(AgentGuardrailError):
                enforce_epistemic_grading(gate)
            return
        if cat == "pruning_invalidation":
            decision = PruningDecision(
                gate_id="g", epistemic_state=EpistemicState.EFFECTIVE, scope="10.0.0.0/8",
                alignment_fingerprint="1:1:1", snapshot_fingerprint="1:1",
            )
            self.assertTrue(decision.is_valid_for(alignment_fingerprint="1:1:1"))
            self.assertFalse(decision.is_valid_for(snapshot_fingerprint="2:2"))
            stale = invalidate_stale_pruning_decisions(
                [{"chain_id": "c", "pruning_decision": {**decision.to_dict(), "epistemic_state": "effective"}}],
                snapshot_fingerprint="2:2",
            )
            self.assertEqual(stale, ["c"])
            return
        if cat == "reachability_no_route":
            chain = AttackChain(chain_id="c", target_node_id="o", path_node_ids=[],
                                reachability=Reachability.NO_ROUTE)
            self.assertNotEqual(chain.refresh_status(), ChainStatus.EXPLOITABLE)
            self.assertIs(Exploitability.from_chain_status(ChainStatus.EXPLOITABLE), Exploitability.CONFIRMED)
            return
        if cat == "no_single_node_chain":
            store = SecurityGraph()
            store.upsert_node(_node("orphan", NodeType.CODE_SINK, ControlLayer.CODE, active=True))
            chains = WallbreakerDeductionEngine().deduce_chains(store, "orphan", project_id="p")
            self.assertTrue(chains)
            for chain in chains:
                self.assertIs(chain.reachability, Reachability.NO_ROUTE)
                self.assertEqual(chain.path_node_ids, [])
            return
        if cat == "no_route_excluded":
            store = SecurityGraph()
            store.upsert_node(_node("entry", NodeType.NETWORK_ENTRY, ControlLayer.CLOUD, public_exposed=True))
            store.upsert_node(_node("sink", NodeType.CODE_SINK, ControlLayer.CODE, active=True))
            store.upsert_edge(_edge("entry", "sink", RelationType.EXPOSES))
            chains = WallbreakerDeductionEngine().deduce_chains(store, "sink", project_id="p")
            no_route_chain = AttackChain(chain_id="p:orphan:no-route", target_node_id="orphan",
                                         anchor_node_id="orphan", path_node_ids=[],
                                         reachability=Reachability.NO_ROUTE)
            no_route_chain.refresh_status()
            ranked = rank_choke_points([*chains, no_route_chain], store, top_n=5)
            for rec in ranked:
                self.assertNotIn("p:orphan:no-route", rec.covered_chain_ids)
            return
        if cat == "typed_transitions":
            self.assertFalse(is_forward_traversable(RelationType.HAS_BASELINE))
            self.assertFalse(is_forward_traversable(RelationType.PROTECTED_BY))
            self.assertTrue(is_forward_traversable(RelationType.EXPOSES))
            self.assertEqual(transition_for(RelationType.CALLS).weight, 3)
            return
        if cat == "choke_point_soundness":
            store = SecurityGraph()
            store.upsert_node(_node("entry", NodeType.NETWORK_ENTRY, ControlLayer.CLOUD, public_exposed=True))
            store.upsert_node(_node("sink", NodeType.CODE_SINK, ControlLayer.CODE, active=True))
            store.upsert_node(_node("host", NodeType.HOST, ControlLayer.HOST, privileged=True))
            store.upsert_edge(_edge("entry", "sink", RelationType.EXPOSES))
            store.upsert_edge(_edge("sink", "host", RelationType.HAS_BASELINE))
            chains = WallbreakerDeductionEngine().deduce_chains(store, "sink", project_id="p")
            ranked = rank_choke_points(chains, store, top_n=5)
            self.assertNotIn("host", {rec.node_id for rec in ranked})
            return
        self.fail(f"Unknown N1 eval case category: {cat!r}")


if __name__ == "__main__":
    unittest.main()
