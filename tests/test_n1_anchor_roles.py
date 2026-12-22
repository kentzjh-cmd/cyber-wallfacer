"""Zero-token tests for N1-1a: explicit anchor roles, corridor confluence, graded impact, Crown Jewel candidates.

These tests pin the four anchor-role correctness consequences from PRD §6.1 /
ARCH §4.3 and PRD §7.2 item 8:

1. an unrecognized anchor node type never falls back to `code_sink`;
2. exposure/control anchors stay in the Choke-Point controllable-node set;
3. control-gap signals never form a chain on their own;
4. a defect-free topological corridor stays a corridor, not an `EXPLOITABLE` chain.
"""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from wallfacer.closure import rank_choke_points
from wallfacer.deduction import WallbreakerDeductionEngine
from wallfacer.deduction.engine import resolve_anchor_role
from wallfacer.deduction.engine_impact import assess_impact
from wallfacer.graph import SecurityGraph
from wallfacer.models import (
    AnchorMode,
    AnchorRole,
    AttackChain,
    ChainStatus,
    ControlGate,
    ControlLayer,
    GateVerdict,
    ImpactLevel,
    KillChainStage,
    NodeType,
    RelationType,
    SecurityEdge,
    SecurityNode,
)
from wallfacer.workspace import LocalWorkspaceManager, discover_workspace


def _node(
    node_id: str,
    node_type: NodeType,
    layer: ControlLayer,
    **attrs: object,
) -> SecurityNode:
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


class AnchorRoleClassificationTests(unittest.TestCase):
    def test_every_anchor_type_declares_an_explicit_role(self) -> None:
        cases = {
            NodeType.CROWN_JEWEL: AnchorRole.TERMINAL_HIGH_VALUE,
            NodeType.IAM_ROLE: AnchorRole.TERMINAL_HIGH_VALUE,
            NodeType.HOST: AnchorRole.TERMINAL_HIGH_VALUE,
            NodeType.CONTAINER: AnchorRole.TERMINAL_HIGH_VALUE,
            NodeType.CLOUD_RESOURCE: AnchorRole.TERMINAL_HIGH_VALUE,
            NodeType.CODE_SINK: AnchorRole.EXPOSURE_DEFECT,
            NodeType.VULNERABILITY: AnchorRole.EXPOSURE_DEFECT,
            NodeType.NETWORK_ENTRY: AnchorRole.EXPOSURE_DEFECT,
            NodeType.INGRESS_ROUTE: AnchorRole.EXPOSURE_DEFECT,
            NodeType.WAF_POLICY: AnchorRole.CONTROL_CONTEXT_MODIFIER,
            NodeType.WAF_RULE: AnchorRole.CONTROL_CONTEXT_MODIFIER,
            NodeType.EDR_POLICY: AnchorRole.CONTROL_CONTEXT_MODIFIER,
            NodeType.EDR_AGENT: AnchorRole.CONTROL_CONTEXT_MODIFIER,
            NodeType.BASELINE_CONTROL: AnchorRole.CONTROL_CONTEXT_MODIFIER,
            NodeType.AUTH_MIDDLEWARE: AnchorRole.CONTROL_CONTEXT_MODIFIER,
        }
        for node_type, expected in cases.items():
            with self.subTest(node_type=node_type.value):
                node = _node("anchor", node_type, ControlLayer.CODE)
                self.assertEqual(resolve_anchor_role(node), expected)
        for unknown_type in (NodeType.CODE_ENDPOINT, NodeType.RUNTIME_OBSERVATION):
            with self.subTest(unknown_type=unknown_type.value):
                self.assertIsNone(
                    resolve_anchor_role(_node("unknown", unknown_type, ControlLayer.CODE))
                )

    def test_unrecognized_anchor_does_not_fall_back_to_code_sink(self) -> None:
        graph = SecurityGraph()
        graph.upsert_node(_node("ep-1", NodeType.CODE_ENDPOINT, ControlLayer.CODE))
        graph.upsert_node(_node("cj-1", NodeType.CROWN_JEWEL, ControlLayer.CLOUD))
        graph.upsert_edge(_edge("ep-1", "cj-1", RelationType.CAN_ACCESS))

        engine = WallbreakerDeductionEngine()
        chains = engine.deduce_chains(graph, "ep-1", project_id="p")
        self.assertEqual(chains, [])

    def test_control_gap_signal_never_forms_a_chain_alone(self) -> None:
        engine = WallbreakerDeductionEngine()
        for node_type, attrs in (
            (NodeType.WAF_POLICY, {"mode": "detection_only"}),
            (NodeType.EDR_POLICY, {"policy_mode": "detect_only"}),
            (NodeType.BASELINE_CONTROL, {"status": "failing"}),
        ):
            with self.subTest(node_type=node_type.value):
                graph = SecurityGraph()
                graph.upsert_node(_node("control", node_type, ControlLayer.WAF, **attrs))
                graph.upsert_node(_node("cj-1", NodeType.CROWN_JEWEL, ControlLayer.CLOUD))
                graph.upsert_edge(_edge("control", "cj-1", RelationType.CAN_ACCESS))
                self.assertEqual(
                    engine.deduce_chains(graph, "control", project_id="p"), []
                )


class CorridorConfluenceTests(unittest.TestCase):
    def _build_corridor_graph(self, *, public_entry: bool = False) -> SecurityGraph:
        graph = SecurityGraph()
        graph.upsert_node(
            _node(
                "net-internal",
                NodeType.NETWORK_ENTRY,
                ControlLayer.CLOUD,
                public_exposed=public_entry,
                cidr="0.0.0.0/0" if public_entry else "10.20.0.0/16",
            )
        )
        graph.upsert_node(
            _node(
                "iam-scoped",
                NodeType.IAM_ROLE,
                ControlLayer.IDENTITY,
                is_admin=False,
                permissions=["s3:GetObject"],
                mfa_required=True,
                trust_policy_restricted=True,
            )
        )
        graph.upsert_node(_node("cj-vault", NodeType.CROWN_JEWEL, ControlLayer.CLOUD))
        graph.upsert_edge(
            _edge("net-internal", "iam-scoped", RelationType.ALLOWS_TRAFFIC)
        )
        graph.upsert_edge(_edge("iam-scoped", "cj-vault", RelationType.CAN_ACCESS))
        return graph

    def test_defect_free_corridor_stays_corridor_and_does_not_enter_choke_points(self) -> None:
        graph = self._build_corridor_graph(public_entry=False)
        engine = WallbreakerDeductionEngine()
        corridors = engine.deduce_exposure_corridors(graph, project_id="p")
        self.assertEqual(len(corridors), 1)
        corridor = corridors[0]
        self.assertEqual(corridor.anchor_role, AnchorRole.TERMINAL_HIGH_VALUE)
        self.assertEqual(corridor.path_node_ids, ["net-internal", "iam-scoped", "cj-vault"])
        self.assertFalse(corridor.is_confluent)
        self.assertEqual(corridor.defect_signal_ids, [])

        chains = engine.deduce_from_crown_jewels(graph, project_id="p")
        self.assertEqual(chains, [])
        self.assertEqual(rank_choke_points(chains, store=graph, top_n=5), [])

    def test_corridor_confluent_with_exposure_defect_instantiates_attack_chain(self) -> None:
        graph = self._build_corridor_graph(public_entry=True)
        engine = WallbreakerDeductionEngine()
        corridors = engine.deduce_exposure_corridors(graph, project_id="p")
        self.assertEqual(len(corridors), 1)
        self.assertTrue(corridors[0].is_confluent)
        self.assertEqual(corridors[0].defect_signal_ids, ["net-internal"])

        chains = engine.deduce_from_crown_jewels(graph, project_id="p")
        self.assertEqual(len(chains), 1)
        chain = chains[0]
        self.assertEqual(chain.anchor_mode, AnchorMode.CROWN_JEWEL)
        self.assertEqual(chain.anchor_role, AnchorRole.TERMINAL_HIGH_VALUE)
        self.assertEqual(chain.path_node_ids, ["net-internal", "iam-scoped", "cj-vault"])
        self.assertEqual(chain.crown_jewel_ids, ["cj-vault"])

    def test_control_gap_on_corridor_is_modifier_not_defect_primitive(self) -> None:
        graph = SecurityGraph()
        graph.upsert_node(
            _node(
                "net-internal",
                NodeType.NETWORK_ENTRY,
                ControlLayer.CLOUD,
                public_exposed=False,
                cidr="10.20.0.0/16",
            )
        )
        graph.upsert_node(
            _node(
                "base-gap",
                NodeType.BASELINE_CONTROL,
                ControlLayer.HOST,
                status="failing",
            )
        )
        graph.upsert_node(_node("cj-vault", NodeType.CROWN_JEWEL, ControlLayer.CLOUD))
        graph.upsert_edge(_edge("net-internal", "base-gap", RelationType.HAS_BASELINE))
        graph.upsert_edge(_edge("base-gap", "cj-vault", RelationType.CAN_ACCESS))

        engine = WallbreakerDeductionEngine()
        corridors = engine.deduce_exposure_corridors(graph, project_id="p")
        self.assertEqual(len(corridors), 1)
        self.assertFalse(corridors[0].is_confluent)
        self.assertEqual(engine.deduce_from_crown_jewels(graph, project_id="p"), [])


class ChokePointCandidateSetTests(unittest.TestCase):
    def test_exposure_and_control_anchors_remain_in_controllable_set(self) -> None:
        anchors = (
            ("net-pub", ControlLayer.CLOUD, KillChainStage.PERIMETER_EXPOSURE),
            ("waf-policy", ControlLayer.WAF, KillChainStage.WAF_BYPASS),
            ("edr-policy", ControlLayer.EDR, KillChainStage.EDR_EVASION),
            ("baseline-control", ControlLayer.HOST, KillChainStage.PRIVILEGE_ESCALATION),
            ("iam-role", ControlLayer.IDENTITY, KillChainStage.LATERAL_MOVEMENT),
        )
        chains: list[AttackChain] = []
        for index, (node_id, layer, stage) in enumerate(anchors):
            chain = AttackChain(
                chain_id=f"chain-anchor-role-{index}",
                target_node_id=node_id,
                anchor_node_id=node_id,
                # Simulate a misclassified legacy anchor mode; the anchor role
                # must still keep exposure/control nodes in the candidate set.
                anchor_mode=AnchorMode.CODE_SINK,
                anchor_role=AnchorRole.EXPOSURE_DEFECT,
                path_node_ids=[node_id],
                gates=[
                    ControlGate(
                        gate_id=f"gate-{index}",
                        layer=layer,
                        stage=stage,
                        description=f"Control anchor {node_id}",
                        verdict=GateVerdict.BYPASSED,
                        node_id=node_id,
                    )
                ],
            )
            self.assertEqual(chain.refresh_status(), ChainStatus.EXPLOITABLE)
            chains.append(chain)

        ranked = rank_choke_points(chains, store=None, top_n=10)
        candidate_ids = {rec.node_id for rec in ranked}
        for node_id, _layer, _stage in anchors:
            self.assertIn(node_id, candidate_ids)
        by_id = {rec.node_id: rec for rec in ranked}
        self.assertEqual(by_id["net-pub"].node_type, NodeType.NETWORK_ENTRY)
        self.assertEqual(by_id["waf-policy"].node_type, NodeType.WAF_POLICY)
        self.assertEqual(by_id["edr-policy"].node_type, NodeType.EDR_POLICY)
        self.assertEqual(by_id["baseline-control"].node_type, NodeType.BASELINE_CONTROL)
        self.assertEqual(by_id["iam-role"].node_type, NodeType.IAM_ROLE)


class CrownJewelDiscoveryAndImpactTests(unittest.TestCase):
    def test_discovery_proposes_crown_jewel_candidates_for_confirmation(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir) / "cloud-proj"
            (root / "sources" / "cloud").mkdir(parents=True)
            (root / "sources" / "cloud" / "infra.json").write_text(
                json.dumps(
                    {
                        "network_entries": [],
                        "resources": [
                            {
                                "node_id": "res-vault",
                                "sensitivity": "critical",
                            },
                            {
                                "node_id": "res-plain",
                                "sensitivity": "low",
                            },
                        ],
                        "crown_jewels": [
                            {"node_id": "rds-prod", "name": "Production RDS"},
                            {"node_id": "res-vault", "name": "Vault"},
                        ],
                    }
                ),
                encoding="utf-8",
            )
            ws = discover_workspace(root)
            self.assertEqual(ws.crown_jewel_candidates, ["rds-prod", "res-vault"])
            self.assertEqual(ws.crown_jewel_ids, [])

            manager = LocalWorkspaceManager()
            manager.init_auto_workspace(root)
            reloaded = manager.load_workspace(str(root))
            self.assertEqual(reloaded.crown_jewel_candidates, ["rds-prod", "res-vault"])
            self.assertEqual(reloaded.crown_jewel_ids, [])

    def test_impact_assessment_grades_high_value_targets_beyond_binary_crown_jewel(self) -> None:
        critical_resource = _node(
            "res-critical",
            NodeType.CLOUD_RESOURCE,
            ControlLayer.CLOUD,
            sensitivity="critical",
        )
        self.assertEqual(
            assess_impact([critical_resource]), (ImpactLevel.CRITICAL, [])
        )

        plain_resource = _node("res-plain", NodeType.CLOUD_RESOURCE, ControlLayer.CLOUD)
        self.assertEqual(assess_impact([plain_resource]), (ImpactLevel.HIGH, []))

        privileged_runtime = _node(
            "ctr-priv", NodeType.CONTAINER, ControlLayer.HOST, privileged=True
        )
        self.assertEqual(assess_impact([privileged_runtime]), (ImpactLevel.MEDIUM, []))

        scoped_iam = _node(
            "iam-scoped",
            NodeType.IAM_ROLE,
            ControlLayer.IDENTITY,
            is_admin=False,
            permissions=["s3:GetObject"],
        )
        self.assertEqual(assess_impact([scoped_iam]), (ImpactLevel.LOW, []))

        declared = _node("res-declared", NodeType.CLOUD_RESOURCE, ControlLayer.CLOUD)
        self.assertEqual(
            assess_impact([declared], high_value_ids=("res-declared",)),
            (ImpactLevel.CRITICAL, ["res-declared"]),
        )


if __name__ == "__main__":
    unittest.main()
