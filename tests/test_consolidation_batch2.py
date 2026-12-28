"""Batch 2 consolidation regression tests: M13/M14 deduction & state-machine correctness."""

from __future__ import annotations

import json
import unittest

from wallfacer.deduction.engine_gates import (
    evaluate_identity_pivot_gates,
    evaluate_non_sink_p2_gates,
    evaluate_p2_gates,
)
from wallfacer.deduction.engine_paths import collect_path_control_nodes
from wallfacer.graph import SecurityGraph
from wallfacer.graph.neo4j_store import Neo4jGraphStore, _deserialize_chain, _serialize_chain
from wallfacer.models import (
    AnchorMode,
    AttackChain,
    ChainStatus,
    ControlGate,
    ControlLayer,
    DetectionCoverage,
    Evidence,
    GateApplicability,
    GateVerdict,
    KillChainStage,
    NodeType,
    RelationType,
    SecurityEdge,
    SecurityNode,
)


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
