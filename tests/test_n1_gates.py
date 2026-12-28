"""Zero-token tests for N1-2: three-state gates, scope, evidence grading, pruning invalidation.

Pins the N1-2 contract from PRD §6.2 / ARCH §5.3, §5.7:

1. `ControlGate` reports an epistemic state (`configured`/`effective`/`verified`) and `scope`;
2. a pure `configured` gate never prunes, mitigates, or closes;
3. `effective` requires applicability/bypass-analysis evidence and never closes;
4. only `verified` (empirical sandbox confirmation) closes;
5. a pruning decision records gate/evidence/scope and invalidates when the
   alignment or snapshot fingerprint changes.
"""

from __future__ import annotations

import unittest

from wallfacer.agentcore import AgentGuardrailError, enforce_epistemic_grading
from wallfacer.deduction.engine_gates import (
    build_pruning_decision,
    evaluate_edge_preconditions,
    evaluate_edr_gate,
    evaluate_identity_pivot_gates,
    evaluate_non_sink_p2_gates,
    evaluate_p2_gates,
)
from wallfacer.graph import SecurityGraph
from wallfacer.models import (
    AttackChain,
    ChainStatus,
    ControlGate,
    ControlLayer,
    EpistemicState,
    Evidence,
    GateApplicability,
    GateVerdict,
    KillChainStage,
    NodeType,
    PruningDecision,
    RelationType,
    SecurityEdge,
    SecurityNode,
    VerificationLevel,
)
from wallfacer.workspace import invalidate_stale_pruning_decisions


def _gate(**kwargs) -> ControlGate:
    defaults = dict(
        gate_id="gate-test",
        layer=ControlLayer.CLOUD,
        description="test gate",
        stage=KillChainStage.PERIMETER_EXPOSURE,
    )
    defaults.update(kwargs)
    return ControlGate(**defaults)


class EpistemicStateModelTests(unittest.TestCase):
    def test_bare_configured_gate_cannot_prune(self) -> None:
        gate = _gate(verdict=GateVerdict.BLOCKED)  # no evidence, no scope
        self.assertIs(gate.epistemic_state, EpistemicState.CONFIGURED)
        self.assertFalse(gate.epistemic_state.allows_prune)
        self.assertFalse(gate.epistemic_state.allows_closure)
        chain = AttackChain(chain_id="c1", target_node_id="n1", path_node_ids=["n1"], gates=[gate])
        self.assertFalse(chain.is_blocked)
        self.assertIsNone(chain.blocking_gate)
        self.assertIsNone(chain.broken_stage)
        self.assertNotEqual(chain.refresh_status(), ChainStatus.MITIGATED)

    def test_field_asserted_effective_without_evidence_cannot_prune(self) -> None:
        gate = _gate(verdict=GateVerdict.BLOCKED, epistemic_state=EpistemicState.EFFECTIVE)
        self.assertIs(gate.resolved_epistemic_state, EpistemicState.CONFIGURED)
        self.assertFalse(gate.resolved_epistemic_state.allows_prune)
        chain = AttackChain(chain_id="c1", target_node_id="n1", path_node_ids=["n1"], gates=[gate])
        self.assertFalse(chain.is_blocked)
        self.assertIsNone(chain.blocking_gate)
        self.assertIsNone(chain.broken_stage)

    def test_mark_closed_syncs_exploitability_to_closed(self) -> None:
        from wallfacer.models import Exploitability

        gate = _gate(
            verdict=GateVerdict.BYPASSED,
            evidences=[Evidence(source="cloud", location="n1", summary="exposed")],
        )
        chain = AttackChain(chain_id="c-close", target_node_id="n1", path_node_ids=["n1"], gates=[gate])
        chain.refresh_status()
        self.assertEqual(chain.status, ChainStatus.EXPLOITABLE)
        self.assertEqual(chain.exploitability, Exploitability.CONFIRMED)
        chain.mark_closed([Evidence(source="sandbox", location="n1", summary="blocked after fix")])
        self.assertEqual(chain.status, ChainStatus.CLOSED)
        self.assertEqual(chain.exploitability, Exploitability.CLOSED)

    def test_effective_requires_evidence_and_applicability(self) -> None:
        gate = _gate(
            verdict=GateVerdict.BLOCKED,
            evidences=[Evidence(source="cloud", location="n1", summary="cidr isolated")],
            applicability=GateApplicability.APPLICABLE,
        )
        self.assertIs(gate.resolved_epistemic_state, EpistemicState.EFFECTIVE)
        self.assertTrue(gate.resolved_epistemic_state.allows_prune)
        self.assertFalse(gate.resolved_epistemic_state.allows_closure)

        blind = _gate(
            verdict=GateVerdict.BLOCKED,
            evidences=[Evidence(source="cloud", location="n1", summary="blind")],
            applicability=GateApplicability.BLIND,
        )
        self.assertIs(blind.resolved_epistemic_state, EpistemicState.CONFIGURED)

    def test_verified_requires_sandbox_confirmation(self) -> None:
        gate = _gate(
            verdict=GateVerdict.BLOCKED,
            evidences=[Evidence(source="sandbox", location="n1", summary="replay blocked")],
            verification_level=VerificationLevel.SANDBOX_CONFIRMED,
        )
        self.assertIs(gate.resolved_epistemic_state, EpistemicState.VERIFIED)
        self.assertTrue(gate.resolved_epistemic_state.allows_closure)

    def test_effective_gate_prunes_and_mitigates_but_does_not_close(self) -> None:
        gate = _gate(
            verdict=GateVerdict.BLOCKED,
            evidences=[Evidence(source="cloud", location="n1", summary="isolated")],
        )
        chain = AttackChain(chain_id="c1", target_node_id="n1", path_node_ids=["n1"], gates=[gate])
        self.assertTrue(chain.is_blocked)
        self.assertEqual(chain.refresh_status(), ChainStatus.MITIGATED)
        self.assertIsNotNone(chain.blocking_gate)

    def test_enforce_epistemic_grading_rejects_field_asserted_effective(self) -> None:
        gate = _gate(verdict=GateVerdict.BLOCKED, epistemic_state=EpistemicState.EFFECTIVE)
        with self.assertRaises(AgentGuardrailError):
            enforce_epistemic_grading(gate)

    def test_enforce_epistemic_grading_rejects_unbacked_verified(self) -> None:
        gate = _gate(
            verdict=GateVerdict.BLOCKED,
            epistemic_state=EpistemicState.VERIFIED,
            evidences=[Evidence(source="x", location="n1", summary="claimed")],
        )
        with self.assertRaises(AgentGuardrailError):
            enforce_epistemic_grading(gate)

    def test_scope_is_reported_on_gate(self) -> None:
        gate = _gate(
            verdict=GateVerdict.BLOCKED,
            evidences=[Evidence(source="cloud", location="n1", summary="isolated")],
            scope="10.0.0.0/8",
        )
        self.assertEqual(gate.scope, "10.0.0.0/8")


class PruningDecisionTests(unittest.TestCase):
    def test_pruning_decision_records_gate_evidence_scope(self) -> None:
        gate = _gate(
            verdict=GateVerdict.BLOCKED,
            evidences=[Evidence(source="cloud", location="n1", summary="isolated")],
            scope="10.0.0.0/8",
        )
        store = SecurityGraph()
        decision = build_pruning_decision(gate, store=store, project_id="p", reason="test")
        self.assertEqual(decision.gate_id, gate.gate_id)
        self.assertEqual(decision.scope, "10.0.0.0/8")
        self.assertIn("isolated", " ".join(decision.evidence_summary))
        self.assertTrue(decision.alignment_fingerprint)
        self.assertTrue(decision.snapshot_fingerprint)

    def test_pruning_decision_invalidates_on_fingerprint_change(self) -> None:
        decision = PruningDecision(
            gate_id="gate-test",
            epistemic_state=EpistemicState.EFFECTIVE,
            scope="10.0.0.0/8",
            alignment_fingerprint="10:10:2",
            snapshot_fingerprint="10:10",
        )
        self.assertTrue(
            decision.is_valid_for(alignment_fingerprint="10:10:2", snapshot_fingerprint="10:10")
        )
        self.assertFalse(decision.is_valid_for(alignment_fingerprint="11:10:2"))
        self.assertFalse(decision.is_valid_for(snapshot_fingerprint="11:10"))

    def test_stale_pruning_decisions_are_reported(self) -> None:
        payload = [
            {
                "chain_id": "c1",
                "pruning_decision": {
                    "gate_id": "gate-test",
                    "epistemic_state": "effective",
                    "scope": "10.0.0.0/8",
                    "alignment_fingerprint": "10:10:2",
                    "snapshot_fingerprint": "10:10",
                },
            },
            {
                "chain_id": "c2",
                "pruning_decision": {
                    "gate_id": "gate-test",
                    "epistemic_state": "effective",
                    "scope": "10.0.0.0/8",
                    "alignment_fingerprint": "12:12:2",
                    "snapshot_fingerprint": "12:12",
                },
            },
        ]
        stale = invalidate_stale_pruning_decisions(
            payload, alignment_fingerprint="10:10:2", snapshot_fingerprint="10:10"
        )
        self.assertEqual(stale, ["c2"])

    def test_chain_without_pruning_decision_is_never_stale(self) -> None:
        stale = invalidate_stale_pruning_decisions(
            [{"chain_id": "c1"}], alignment_fingerprint="10:10:2"
        )
        self.assertEqual(stale, [])


class PruningInvalidationEndToEndTests(unittest.TestCase):
    """Persist a real run and assert its pruning decision invalidates on a new snapshot."""

    def test_saved_run_records_pruning_decision_and_invalidates(self) -> None:
        import contextlib
        import io
        import json
        import tempfile
        from pathlib import Path

        from wallfacer.cli import main as cli_main

        with tempfile.TemporaryDirectory() as tmp:
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = cli_main(
                    [
                        "run",
                        "--workspace",
                        "examples/orders-benchmark",
                        "--verify",
                        "--close",
                        "--format",
                        "json",
                        "--save-run",
                        "--runs-dir",
                        tmp,
                    ]
                )
            self.assertEqual(rc, 0)
            run_dir = next(Path(tmp).iterdir())
            chains_doc = json.loads((run_dir / "chains.json").read_text())
            chains = chains_doc.get("chains", chains_doc) if isinstance(chains_doc, dict) else chains_doc
            pruned = [c for c in chains if c.get("pruning_decision")]
            self.assertTrue(pruned)
            decision = pruned[0]["pruning_decision"]
            self.assertEqual(decision["epistemic_state"], "effective")
            self.assertTrue(decision["alignment_fingerprint"])

            # Same fingerprint => valid; changed snapshot => invalidated.
            self.assertEqual(
                invalidate_stale_pruning_decisions(
                    chains,
                    alignment_fingerprint=decision["alignment_fingerprint"],
                    snapshot_fingerprint=decision["snapshot_fingerprint"],
                ),
                [],
            )
            stale = invalidate_stale_pruning_decisions(
                chains, snapshot_fingerprint="999:999"
            )
            self.assertIn(pruned[0]["chain_id"], stale)


class P2GateEvaluationTests(unittest.TestCase):
    """Regression tests for this domain."""

    def test_evaluate_non_sink_p2_gates_emits_both_runtime_and_iam_gates(self) -> None:
        ctr = SecurityNode(
            node_id="ctr-1",
            node_type=NodeType.CONTAINER,
            layer=ControlLayer.HOST,
            name="app-ctr",
            attributes={"egress_open": True, "readonly_rootfs": False},
        )
        role = SecurityNode(
            node_id="role-admin",
            node_type=NodeType.IAM_ROLE,
            layer=ControlLayer.IDENTITY,
            name="admin-role",
            attributes={"is_admin": True, "permissions": ["*"]},
        )
        gates = evaluate_non_sink_p2_gates(
            control_nodes=[ctr],
            path_nodes=[ctr, role],
            project_id="proj-b2",
            anchor_node_id="ctr-1",
        )
        gate_ids = {g.gate_id for g in gates}
        self.assertIn("gate-p2-persistence", gate_ids)
        self.assertIn("gate-p2-iam", gate_ids)

    def test_multi_hop_identity_pivot_blocked_when_any_hop_is_guarded(self) -> None:
        sa = SecurityNode(
            node_id="sa-1",
            node_type=NodeType.IAM_ROLE,
            layer=ControlLayer.IDENTITY,
            name="sa",
        )
        role_a = SecurityNode(
            node_id="role-a",
            node_type=NodeType.IAM_ROLE,
            layer=ControlLayer.IDENTITY,
            name="role-a",
            attributes={"mfa_required": True},
        )
        role_b = SecurityNode(
            node_id="role-b",
            node_type=NodeType.IAM_ROLE,
            layer=ControlLayer.IDENTITY,
            name="role-b",
            attributes={"is_admin": True, "mfa_required": False},
        )
        edges = [
            SecurityEdge(
                source_id="sa-1",
                target_id="role-a",
                relation=RelationType.CAN_ASSUME_ROLE,
            ),
            SecurityEdge(
                source_id="role-a",
                target_id="role-b",
                relation=RelationType.CAN_ASSUME_ROLE,
            ),
        ]
        gates = evaluate_identity_pivot_gates(path_nodes=[sa, role_a, role_b], path_edges=edges)
        self.assertEqual(len(gates), 1)
        self.assertEqual(gates[0].verdict, GateVerdict.BLOCKED)
        self.assertEqual(gates[0].node_id, "role-a")

    def test_network_policy_egress_restriction_is_scoped_per_runtime(self) -> None:
        store = SecurityGraph()
        ctr_protected = SecurityNode(
            node_id="ctr-protected",
            node_type=NodeType.CONTAINER,
            layer=ControlLayer.HOST,
            name="protected",
            project_id="proj-b2",
            attributes={"egress_open": True, "readonly_rootfs": True},
        )
        ctr_unprotected = SecurityNode(
            node_id="ctr-unprotected",
            node_type=NodeType.CONTAINER,
            layer=ControlLayer.HOST,
            name="unprotected",
            project_id="proj-b2",
            attributes={"egress_open": True, "readonly_rootfs": True},
        )
        netpol = SecurityNode(
            node_id="np-deny-egress",
            node_type=NodeType.CLOUD_RESOURCE,
            layer=ControlLayer.CLOUD,
            name="deny-egress",
            project_id="proj-b2",
            attributes={"kind": "NetworkPolicy", "egress_restricted": True},
        )
        for n in (ctr_protected, ctr_unprotected, netpol):
            store.add_node(n)
        store.add_edge(
            SecurityEdge(
                source_id="ctr-protected",
                target_id="np-deny-egress",
                relation=RelationType.PROTECTED_BY,
                project_id="proj-b2",
            )
        )

        # Only ctr_protected is protected by np-deny-egress; ctr_unprotected is NOT.
        gates_mixed = evaluate_p2_gates(
            [ctr_protected, ctr_unprotected, netpol],
            "proj-b2",
            "sink-1",
            store=store,
        )
        persistence_mixed = next(g for g in gates_mixed if g.gate_id == "gate-p2-persistence")
        self.assertNotEqual(persistence_mixed.verdict, GateVerdict.BLOCKED)

        # When only ctr_protected is in blast_nodes, persistence IS blocked.
        gates_only_protected = evaluate_p2_gates(
            [ctr_protected, netpol],
            "proj-b2",
            "sink-1",
            store=store,
        )
        persistence_protected = next(
            g for g in gates_only_protected if g.gate_id == "gate-p2-persistence"
        )
        self.assertEqual(persistence_protected.verdict, GateVerdict.BLOCKED)

    def test_edr_scoping_non_sink_p2_netpol_and_edge_preconditions(self) -> None:
        graph = SecurityGraph()
        sink = SecurityNode("sink-1", NodeType.CODE_SINK, ControlLayer.CODE, "exec")
        rt_unmonitored = SecurityNode("rt-app", NodeType.CONTAINER, ControlLayer.HOST, "app", {"namespace": "app-ns", "readonly_rootfs": True, "egress_open": True})
        rt_downstream = SecurityNode("rt-db", NodeType.HOST, ControlLayer.HOST, "db", {"namespace": "db-ns"})
        edr_agent = SecurityNode("edr-db", NodeType.EDR_AGENT, ControlLayer.EDR, "edr", {"agent_status": "online"})
        edr_pol = SecurityNode("pol-db", NodeType.EDR_POLICY, ControlLayer.EDR, "block", {"mode": "block"})
        netpol_other = SecurityNode("np-db", NodeType.CLOUD_RESOURCE, ControlLayer.CLOUD, "np-db", {"kind": "NetworkPolicy", "namespace": "db-ns", "egress_restricted": True})
        role_ok = SecurityNode("role-mfa", NodeType.IAM_ROLE, ControlLayer.IDENTITY, "role-mfa", {"mfa_required": True, "is_admin": False})
        role_nomfa = SecurityNode("role-nomfa", NodeType.IAM_ROLE, ControlLayer.IDENTITY, "role-nomfa", {"mfa_required": False, "is_admin": True})
        isolated_entry = SecurityNode("net-iso", NodeType.NETWORK_ENTRY, ControlLayer.CLOUD, "iso", {"isolated": True})
        for n in (sink, rt_unmonitored, rt_downstream, edr_agent, edr_pol, netpol_other, role_ok, role_nomfa, isolated_entry):
            graph.upsert_node(n)
        graph.upsert_edge(SecurityEdge("sink-1", "rt-app", RelationType.DEPLOYED_ON))
        graph.upsert_edge(SecurityEdge("rt-app", "rt-db", RelationType.CAN_ACCESS))
        graph.upsert_edge(SecurityEdge("rt-db", "edr-db", RelationType.MONITORED_BY))
        graph.upsert_edge(SecurityEdge("edr-db", "pol-db", RelationType.PROTECTED_BY))

        # Downstream hardened EDR must NOT mark unmonitored anchor runtime as BLOCKED.
        edr_gate = evaluate_edr_gate(
            graph, "sink-1", [rt_unmonitored, rt_downstream, edr_agent, edr_pol], "default", min_confidence=0.75
        )
        self.assertEqual(edr_gate.verdict, GateVerdict.BYPASSED)

        # NetworkPolicy in db-ns must NOT protect container in app-ns.
        p2_gates = evaluate_p2_gates([rt_unmonitored, netpol_other], "default", "sink-1")
        pers = next(g for g in p2_gates if g.gate_id == "gate-p2-persistence")
        self.assertEqual(pers.verdict, GateVerdict.BYPASSED)

        # Non-sink P2 must include BOTH runtime and IAM gates.
        non_sink_gates = evaluate_non_sink_p2_gates(
            [rt_unmonitored], [rt_unmonitored, role_nomfa], "default", "rt-app"
        )
        gate_ids = {g.gate_id for g in non_sink_gates}
        self.assertIn("gate-p2-persistence", gate_ids)
        self.assertIn("gate-p2-iam", gate_ids)

        # Edge preconditions: isolated entry is not network_reachable; no_mfa scopes to target role.
        edge = SecurityEdge(
            "rt-app",
            "role-mfa",
            RelationType.CAN_ASSUME_ROLE,
            requires_all=("network_reachable", "no_mfa"),
        )
        precond_gates = evaluate_edge_preconditions(
            store=graph,
            path_edges=[edge],
            context_nodes=[isolated_entry, role_ok, role_nomfa],
            project_id="default",
        )
        self.assertEqual(precond_gates[0].verdict, GateVerdict.BLOCKED)


if __name__ == "__main__":
    unittest.main()
