"""Batch 2 consolidation regression tests: M13/M14 deduction & state-machine correctness."""

from __future__ import annotations

import json
import unittest

from wallfacer.deduction.blackboard import CollaborationBlackboard
from wallfacer.deduction.collab_agents import (
    DeterministicStrategist,
    VerificationExecutorAgent,
)
from wallfacer.deduction.collaboration import (
    AsyncCollaborationCoordinator,
    _CoordinatorSession,
)
from wallfacer.deduction.engine_gates import (
    evaluate_identity_pivot_gates,
    evaluate_non_sink_p2_gates,
    evaluate_p2_gates,
)
from wallfacer.deduction.engine_paths import collect_path_control_nodes
from wallfacer.graph import SecurityGraph
from wallfacer.graph.exploration import ExplorationGraph
from wallfacer.graph.neo4j_store import Neo4jGraphStore, _deserialize_chain, _serialize_chain
from wallfacer.models import (
    AnchorMode,
    AttackChain,
    ChainStatus,
    CollaborationBudget,
    ControlGate,
    ControlLayer,
    DetectionCoverage,
    Evidence,
    ExecutionObservation,
    GateApplicability,
    GateVerdict,
    KillChainStage,
    NodeType,
    ObservationOutcome,
    RelationType,
    SecurityEdge,
    SecurityNode,
    VerificationLevel,
    VerificationTaskStatus,
)
from wallfacer.sandbox import LocalRuleSandbox


def _make_chain(
    chain_id: str,
    gates: list[ControlGate],
    *,
    status: ChainStatus = ChainStatus.NEEDS_SANDBOX_CHECK,
) -> AttackChain:
    chain = AttackChain(
        chain_id=chain_id,
        target_node_id="sink-1",
        anchor_node_id="sink-1",
        path_node_ids=["ep-1", "sink-1"],
        gates=gates,
        status=status,
        project_id="proj-b2",
    )
    chain.refresh_status()
    return chain


class BlackboardAndCollaborationStateTests(unittest.TestCase):
    def test_stall_brake_triggers_with_exploration_graph_on_repeated_inconclusive(self) -> None:
        store = SecurityGraph()
        store.add_node(
            SecurityNode(
                node_id="waf-1",
                node_type=NodeType.WAF_POLICY,
                layer=ControlLayer.WAF,
                name="waf",
                project_id="proj-b2",
            )
        )
        exploration = ExplorationGraph()
        budget = CollaborationBudget(stall_round_limit=2, max_rounds_per_gate=5)
        blackboard = CollaborationBlackboard(
            store,
            project_id="proj-b2",
            budget=budget,
            exploration=exploration,
        )
        chain = _make_chain(
            "chain-stall",
            [
                ControlGate(
                    gate_id="gate-p3-waf",
                    layer=ControlLayer.WAF,
                    stage=KillChainStage.WAF_BYPASS,
                    node_id="waf-1",
                    description="WAF check",
                    verdict=GateVerdict.UNKNOWN,
                )
            ],
        )
        blackboard.register_chain(chain)

        # First inconclusive round may register the asset anchor once, but
        # repeated inconclusive/env_error rounds must NOT advance coverage_signature.
        t1 = blackboard.enqueue_task("chain-stall", "gate-p3-waf")
        blackboard.record_observation(
            ExecutionObservation(
                task_id=t1.task_id,
                chain_id="chain-stall",
                gate_id="gate-p3-waf",
                outcome=ObservationOutcome.INCONCLUSIVE,
                round_index=1,
                error_message="timeout 1",
            )
        )
        sig1 = blackboard.coverage_signature()

        t2 = blackboard.enqueue_task("chain-stall", "gate-p3-waf")
        blackboard.record_observation(
            ExecutionObservation(
                task_id=t2.task_id,
                chain_id="chain-stall",
                gate_id="gate-p3-waf",
                outcome=ObservationOutcome.ENV_ERROR,
                round_index=2,
                error_message="timeout 2",
            )
        )
        sig2 = blackboard.coverage_signature()
        self.assertEqual(sig1, sig2)

        # Substantive observation DOES advance coverage_signature.
        t3 = blackboard.enqueue_task("chain-stall", "gate-p3-waf")
        blackboard.record_observation(
            ExecutionObservation(
                task_id=t3.task_id,
                chain_id="chain-stall",
                gate_id="gate-p3-waf",
                outcome=ObservationOutcome.TRIGGERED,
                round_index=3,
                evidences=[Evidence(source="sandbox", location="waf-1", summary="bypassed")],
            )
        )
        sig3 = blackboard.coverage_signature()
        self.assertGreater(sig3[3], sig2[3])

    def test_apply_verified_gate_preserves_m14_fields(self) -> None:
        store = SecurityGraph()
        blackboard = CollaborationBlackboard(store, project_id="proj-b2")
        chain = _make_chain(
            "chain-m14",
            [
                ControlGate(
                    gate_id="gate-p1-edr",
                    layer=ControlLayer.EDR,
                    stage=KillChainStage.EDR_EVASION,
                    node_id="edr-1",
                    description="EDR check",
                    verdict=GateVerdict.PARTIAL,
                    applicability=GateApplicability.BLIND,
                    detection_coverage=DetectionCoverage.ALERTING,
                    requires_all=("cond-a", "cond-b"),
                )
            ],
        )
        blackboard.register_chain(chain)

        updated_chain, _ = blackboard.apply_verified_gate(
            "chain-m14",
            ControlGate(
                gate_id="gate-p1-edr",
                layer=ControlLayer.EDR,
                stage=KillChainStage.EDR_EVASION,
                description="EDR verified bypassed",
                verdict=GateVerdict.BYPASSED,
                verification_level=VerificationLevel.SANDBOX_CONFIRMED,
                evidences=[Evidence(source="sandbox", location="edr-1", summary="no alert")],
            ),
        )
        gate = updated_chain.gates[0]
        self.assertEqual(gate.applicability, GateApplicability.BLIND)
        self.assertEqual(gate.detection_coverage, DetectionCoverage.ALERTING)
        self.assertEqual(gate.requires_all, ("cond-a", "cond-b"))

    def test_expired_lease_cancellation_bumps_version_and_sets_cancel_event(self) -> None:
        now = [100.0]
        store = SecurityGraph()
        budget = CollaborationBudget(intent_lease_seconds=10.0, max_intent_attempts=1)
        blackboard = CollaborationBlackboard(
            store, project_id="proj-b2", budget=budget, clock=lambda: now[0]
        )
        chain = _make_chain(
            "chain-lease",
            [
                ControlGate(
                    gate_id="gate-p3-waf",
                    layer=ControlLayer.WAF,
                    stage=KillChainStage.WAF_BYPASS,
                    description="WAF",
                    verdict=GateVerdict.UNKNOWN,
                )
            ],
        )
        blackboard.register_chain(chain)
        task = blackboard.enqueue_task("chain-lease", "gate-p3-waf")
        cancel_ev = blackboard.get_task_cancel_event(task.task_id)
        claimed = blackboard.pop_next_pending_tasks(1)
        self.assertEqual(len(claimed), 1)
        version_while_running = task.version

        now[0] = 115.0
        reclaimed = blackboard.reclaim_expired_leases()
        self.assertEqual([i.intent_id for i in reclaimed], [task.intent_id])
        self.assertEqual(task.status, VerificationTaskStatus.CANCELLED)
        self.assertGreater(task.version, version_while_running)
        self.assertTrue(cancel_ev.is_set())
        self.assertIn(task.task_id, blackboard.cancelled_task_ids)

    def test_pop_next_pending_tasks_cancels_orphan_chain_task(self) -> None:
        store = SecurityGraph()
        blackboard = CollaborationBlackboard(store, project_id="proj-b2")
        chain = _make_chain(
            "chain-orphan",
            [
                ControlGate(
                    gate_id="gate-p3-waf",
                    layer=ControlLayer.WAF,
                    stage=KillChainStage.WAF_BYPASS,
                    description="WAF",
                    verdict=GateVerdict.UNKNOWN,
                )
            ],
        )
        blackboard.register_chain(chain)
        task = blackboard.enqueue_task("chain-orphan", "gate-p3-waf")
        # Remove chain before pop to simulate an orphaned task.
        blackboard.chains.pop("chain-orphan")
        claimed = blackboard.pop_next_pending_tasks(1)
        self.assertEqual(claimed, [])
        self.assertEqual(task.status, VerificationTaskStatus.CANCELLED)

    def test_chain_needs_verification_returns_false_for_settled_chains(self) -> None:
        store = SecurityGraph()
        sandbox = LocalRuleSandbox(store)
        coordinator = AsyncCollaborationCoordinator(
            store=store,
            sandbox=sandbox,
            project_id="proj-b2",
        )
        blackboard = CollaborationBlackboard(store, project_id="proj-b2")
        session = _CoordinatorSession(
            coordinator=coordinator,
            blackboard=blackboard,
            executor=VerificationExecutorAgent(sandbox=sandbox),
            strategist=None,
            det_strategist=DeterministicStrategist(blackboard),
            run_started=0.0,
            deadline=999999999.0,
            include_mitigated=False,
        )
        exploitable = _make_chain(
            "chain-exp",
            [
                ControlGate(
                    gate_id="gate-p3-waf",
                    layer=ControlLayer.WAF,
                    stage=KillChainStage.WAF_BYPASS,
                    description="bypassed",
                    verdict=GateVerdict.BYPASSED,
                    evidences=[Evidence(source="test", location="waf", summary="ok")],
                )
            ],
        )
        mitigated = _make_chain(
            "chain-mit",
            [
                ControlGate(
                    gate_id="gate-p3-waf",
                    layer=ControlLayer.WAF,
                    stage=KillChainStage.WAF_BYPASS,
                    description="blocked",
                    verdict=GateVerdict.BLOCKED,
                    evidences=[Evidence(source="test", location="waf", summary="ok")],
                )
            ],
        )
        closed = _make_chain(
            "chain-closed",
            [
                ControlGate(
                    gate_id="gate-p3-waf",
                    layer=ControlLayer.WAF,
                    stage=KillChainStage.WAF_BYPASS,
                    description="unknown",
                    verdict=GateVerdict.UNKNOWN,
                )
            ],
        )
        closed.mark_closed([Evidence(source="test", location="waf", summary="closed")])

        self.assertFalse(session._chain_needs_verification(exploitable))
        self.assertFalse(session._chain_needs_verification(mitigated))
        self.assertFalse(session._chain_needs_verification(closed))


class DeductionGatesAndPathsTests(unittest.TestCase):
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

    def test_collect_path_control_nodes_follows_deployed_on_to_host_edr(self) -> None:
        store = SecurityGraph()
        ctr = SecurityNode(
            node_id="ctr-1",
            node_type=NodeType.CONTAINER,
            layer=ControlLayer.HOST,
            name="ctr-1",
            project_id="proj-b2",
        )
        host = SecurityNode(
            node_id="host-1",
            node_type=NodeType.HOST,
            layer=ControlLayer.HOST,
            name="host-1",
            project_id="proj-b2",
        )
        edr = SecurityNode(
            node_id="edr-1",
            node_type=NodeType.EDR_AGENT,
            layer=ControlLayer.EDR,
            name="wazuh",
            project_id="proj-b2",
            attributes={"enforcement_mode": "block", "agent_status": "online"},
        )
        for n in (ctr, host, edr):
            store.add_node(n)
        store.add_edge(
            SecurityEdge(
                source_id="ctr-1",
                target_id="host-1",
                relation=RelationType.DEPLOYED_ON,
                project_id="proj-b2",
            )
        )
        store.add_edge(
            SecurityEdge(
                source_id="host-1",
                target_id="edr-1",
                relation=RelationType.MONITORED_BY,
                project_id="proj-b2",
            )
        )
        collected = collect_path_control_nodes(
            store, [ctr], "proj-b2", min_confidence=0.5
        )
        self.assertEqual({n.node_id for n in collected}, {"ctr-1", "host-1", "edr-1"})

    def test_neo4j_find_backward_paths_is_deterministically_ordered(self) -> None:
        recorded_queries: list[str] = []

        class _FakeResult:
            def __init__(self, rows: list[dict[str, object]]) -> None:
                self._rows = rows

            def data(self) -> list[dict[str, object]]:
                return list(self._rows)

        class _FakeSession:
            def __enter__(self) -> _FakeSession:
                return self

            def __exit__(self, *args: object) -> None:
                return None

            def run(self, query: str, **params: object) -> _FakeResult:
                recorded_queries.append(query)
                return _FakeResult(
                    [
                        {"path_node_ids": ["ep-b", "sink-1"]},
                        {"path_node_ids": ["ep-a", "sink-1"]},
                    ]
                )

        class _FakeDriver:
            def session(self, database: str = "neo4j") -> _FakeSession:
                return _FakeSession()

        store = Neo4jGraphStore(_FakeDriver())
        paths = store.find_backward_paths("sink-1", project_id="proj-b2")
        self.assertEqual(paths, [["ep-a", "sink-1"], ["ep-b", "sink-1"]])
        self.assertTrue(any("ORDER BY plen, path_node_ids" in q for q in recorded_queries))


class Neo4jSerializationTests(unittest.TestCase):
    def test_chain_roundtrip_preserves_m14_fields_and_legacy_defaults(self) -> None:
        chain = AttackChain(
            chain_id="proj-b2:cj:db:1",
            target_node_id="db-1",
            anchor_node_id="db-1",
            path_node_ids=["ep-1", "db-1"],
            gates=[
                ControlGate(
                    gate_id="gate-p1-edr",
                    layer=ControlLayer.EDR,
                    stage=KillChainStage.EDR_EVASION,
                    description="blind",
                    verdict=GateVerdict.BYPASSED,
                    applicability=GateApplicability.BLIND,
                    detection_coverage=DetectionCoverage.SILENT,
                    requires_all=("cond-1",),
                    evidences=[Evidence(source="matrix", location="db-1", summary="blind")],
                )
            ],
            project_id="proj-b2",
            anchor_mode=AnchorMode.CROWN_JEWEL,
        )
        chain.refresh_status()

        raw = _serialize_chain(chain)
        restored = _deserialize_chain(raw)
        self.assertEqual(restored.anchor_mode, AnchorMode.CROWN_JEWEL)
        self.assertEqual(restored.gates[0].applicability, GateApplicability.BLIND)
        self.assertEqual(restored.gates[0].detection_coverage, DetectionCoverage.SILENT)
        self.assertEqual(restored.gates[0].requires_all, ("cond-1",))

        # Legacy payloads missing M14 keys still deserialize with safe defaults.
        legacy_dict = json.loads(raw)
        legacy_dict.pop("anchor_mode", None)
        legacy_dict["gates"][0].pop("applicability", None)
        legacy_dict["gates"][0].pop("detection_coverage", None)
        legacy_restored = _deserialize_chain(json.dumps(legacy_dict))
        self.assertEqual(legacy_restored.anchor_mode, AnchorMode.CODE_SINK)
        self.assertEqual(legacy_restored.gates[0].applicability, GateApplicability.APPLICABLE)
        self.assertEqual(legacy_restored.gates[0].detection_coverage, DetectionCoverage.UNKNOWN)


if __name__ == "__main__":
    unittest.main()
