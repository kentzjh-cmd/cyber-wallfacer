"""Unit tests for M11-3: multi-anchor modes, Crown-Jewel reverse deduction, and Assume Breach."""

from __future__ import annotations

import io
import json
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from wallfacer.cli import main as cli_main
from wallfacer.deduction import WallbreakerDeductionEngine
from wallfacer.graph import SecurityGraph
from wallfacer.models import (
    AnchorMode,
    ChainStatus,
    ControlLayer,
    DetectionCoverage,
    GateApplicability,
    GateVerdict,
    ImpactLevel,
    NodeType,
    RelationType,
    SecurityEdge,
    SecurityNode,
)
from wallfacer.service import WorkspacePipelineService
from wallfacer.workspace import LocalWorkspaceManager

_ORDERS_BENCHMARK = Path(__file__).resolve().parent.parent / "examples" / "orders-benchmark"


def _add_node(
    graph: SecurityGraph,
    node_id: str,
    node_type: NodeType,
    layer: ControlLayer,
    **attrs: object,
) -> SecurityNode:
    node = SecurityNode(
        node_id=node_id,
        node_type=node_type,
        layer=layer,
        name=node_id,
        attributes=dict(attrs),
        project_id="p",
    )
    graph.upsert_node(node)
    return node


def _add_edge(
    graph: SecurityGraph,
    src: str,
    dst: str,
    rel: RelationType,
) -> None:
    graph.upsert_edge(
        SecurityEdge(source_id=src, target_id=dst, relation=rel, project_id="p")
    )


class CrownJewelReverseDeductionTests(unittest.TestCase):
    def test_sinkless_iam_path_to_crown_jewel_is_exploitable_and_edr_blind(self) -> None:
        graph = SecurityGraph()
        _add_node(
            graph,
            "net-public",
            NodeType.NETWORK_ENTRY,
            ControlLayer.CLOUD,
            public_exposed=True,
            cidr="0.0.0.0/0",
        )
        _add_node(
            graph,
            "iam-admin",
            NodeType.IAM_ROLE,
            ControlLayer.IDENTITY,
            is_admin=True,
            permissions=["*"],
        )
        _add_node(graph, "cj-prod-db", NodeType.CROWN_JEWEL, ControlLayer.CLOUD)
        _add_edge(graph, "net-public", "iam-admin", RelationType.ALLOWS_TRAFFIC)
        _add_edge(graph, "iam-admin", "cj-prod-db", RelationType.CAN_ACCESS)

        engine = WallbreakerDeductionEngine()
        chains = engine.deduce_from_crown_jewels(graph, project_id="p")
        self.assertEqual(len(chains), 1)
        chain = chains[0]
        self.assertEqual(chain.anchor_mode, AnchorMode.CROWN_JEWEL)
        self.assertEqual(chain.impact_level, ImpactLevel.CRITICAL)
        self.assertEqual(chain.crown_jewel_ids, ["cj-prod-db"])
        self.assertEqual(chain.path_node_ids, ["net-public", "iam-admin", "cj-prod-db"])
        self.assertEqual(chain.status, ChainStatus.EXPLOITABLE)

        gates = {g.gate_id: g for g in chain.gates}
        self.assertEqual(gates["gate-p1-edr"].applicability, GateApplicability.BLIND)
        self.assertEqual(gates["gate-p1-edr"].detection_coverage, DetectionCoverage.SILENT)
        self.assertEqual(gates["gate-p3-waf"].applicability, GateApplicability.BLIND)
        self.assertEqual(gates["gate-p2-iam"].verdict, GateVerdict.BYPASSED)
        self.assertEqual(gates["gate-p3-perimeter"].verdict, GateVerdict.BYPASSED)

    def test_mfa_least_privilege_iam_mitigates_crown_jewel_path(self) -> None:
        graph = SecurityGraph()
        _add_node(
            graph,
            "net-public",
            NodeType.NETWORK_ENTRY,
            ControlLayer.CLOUD,
            public_exposed=True,
            cidr="0.0.0.0/0",
        )
        _add_node(
            graph,
            "iam-scoped",
            NodeType.IAM_ROLE,
            ControlLayer.IDENTITY,
            is_admin=False,
            mfa_required=True,
            permissions=["s3:GetObject"],
        )
        _add_node(graph, "cj-vault", NodeType.CROWN_JEWEL, ControlLayer.CLOUD)
        _add_edge(graph, "net-public", "iam-scoped", RelationType.ALLOWS_TRAFFIC)
        _add_edge(graph, "iam-scoped", "cj-vault", RelationType.CAN_ACCESS)

        chains = WallbreakerDeductionEngine().deduce_from_crown_jewels(graph, project_id="p")
        self.assertEqual(len(chains), 1)
        self.assertEqual(chains[0].status, ChainStatus.MITIGATED)
        gates = {g.gate_id: g for g in chains[0].gates}
        self.assertEqual(gates["gate-p2-iam"].verdict, GateVerdict.BLOCKED)

    def test_isolated_crown_jewel_skipped_and_declared_cloud_resource_supported(self) -> None:
        graph = SecurityGraph()
        _add_node(graph, "cj-isolated", NodeType.CROWN_JEWEL, ControlLayer.CLOUD)
        _add_node(
            graph,
            "iam-kms",
            NodeType.IAM_ROLE,
            ControlLayer.IDENTITY,
            is_admin=True,
            mfa_required=False,
        )
        _add_node(graph, "res-kms", NodeType.CLOUD_RESOURCE, ControlLayer.CLOUD)
        _add_edge(graph, "iam-kms", "res-kms", RelationType.CAN_ACCESS)

        chains = WallbreakerDeductionEngine().deduce_from_crown_jewels(
            graph,
            project_id="p",
            crown_jewel_ids=("res-kms",),
        )
        self.assertEqual(len(chains), 1)
        self.assertEqual(chains[0].target_node_id, "res-kms")
        self.assertEqual(chains[0].path_node_ids, ["iam-kms", "res-kms"])


class MultiAnchorAndAssumeBreachTests(unittest.TestCase):
    def test_workload_and_identity_anchors_in_deduce_chains(self) -> None:
        graph = SecurityGraph()
        _add_node(
            graph,
            "ctr-app",
            NodeType.CONTAINER,
            ControlLayer.HOST,
            privileged=True,
        )
        _add_node(
            graph,
            "iam-role",
            NodeType.IAM_ROLE,
            ControlLayer.IDENTITY,
            is_admin=True,
            permissions=["*"],
        )
        _add_node(graph, "cj-db", NodeType.CROWN_JEWEL, ControlLayer.CLOUD)
        _add_edge(graph, "ctr-app", "iam-role", RelationType.ASSUMES_ROLE)
        _add_edge(graph, "iam-role", "cj-db", RelationType.CAN_ACCESS)

        engine = WallbreakerDeductionEngine()
        workload_chains = engine.deduce_chains(graph, "ctr-app", project_id="p")
        self.assertEqual(len(workload_chains), 1)
        self.assertEqual(workload_chains[0].anchor_mode, AnchorMode.WORKLOAD)
        self.assertEqual(workload_chains[0].impact_level, ImpactLevel.CRITICAL)

        identity_chains = engine.deduce_chains(graph, "iam-role", project_id="p")
        self.assertEqual(len(identity_chains), 1)
        self.assertEqual(identity_chains[0].anchor_mode, AnchorMode.IDENTITY)
        self.assertIsNotNone(identity_chains[0].exploit_hypothesis)
        assert identity_chains[0].exploit_hypothesis is not None
        self.assertEqual(identity_chains[0].exploit_hypothesis.vuln_type, "AUTH_BYPASS")

        cj_chains = engine.deduce_chains(graph, "cj-db", project_id="p")
        self.assertEqual(len(cj_chains), 1)
        self.assertEqual(cj_chains[0].anchor_mode, AnchorMode.CROWN_JEWEL)

    def test_assume_breach_from_workload_and_identity(self) -> None:
        graph = SecurityGraph()
        _add_node(graph, "ctr-api", NodeType.CONTAINER, ControlLayer.HOST, egress_open=True)
        _add_node(graph, "edr-agent", NodeType.EDR_AGENT, ControlLayer.EDR, agent_status="online")
        _add_node(
            graph,
            "edr-pol",
            NodeType.EDR_POLICY,
            ControlLayer.EDR,
            policy_mode="detect_only",
        )
        _add_node(
            graph,
            "iam-ci",
            NodeType.IAM_ROLE,
            ControlLayer.IDENTITY,
            is_admin=True,
            permissions=["*"],
        )
        _add_node(graph, "cj-secrets", NodeType.CROWN_JEWEL, ControlLayer.CLOUD)

        _add_edge(graph, "ctr-api", "edr-agent", RelationType.MONITORED_BY)
        _add_edge(graph, "edr-agent", "edr-pol", RelationType.DETECTED_BY)
        _add_edge(graph, "ctr-api", "iam-ci", RelationType.ASSUMES_ROLE)
        _add_edge(graph, "iam-ci", "cj-secrets", RelationType.CAN_ACCESS)

        engine = WallbreakerDeductionEngine()
        chains = engine.assume_breach(graph, "ctr-api", project_id="p")
        self.assertEqual(len(chains), 1)
        chain = chains[0]
        self.assertEqual(chain.anchor_mode, AnchorMode.ASSUME_BREACH)
        self.assertEqual(chain.anchor_node_id, "ctr-api")
        self.assertEqual(chain.target_node_id, "cj-secrets")
        self.assertEqual(chain.path_node_ids, ["ctr-api", "iam-ci", "cj-secrets"])
        self.assertEqual(chain.impact_level, ImpactLevel.CRITICAL)
        self.assertEqual(chain.status, ChainStatus.EXPLOITABLE)

        gates = {g.gate_id: g for g in chain.gates}
        self.assertIn("gate-p3-assumed-breach", gates)
        self.assertEqual(gates["gate-p3-assumed-breach"].verdict, GateVerdict.BYPASSED)
        self.assertEqual(gates["gate-p1-edr"].detection_coverage, DetectionCoverage.ALERTING)

        # Pure identity assume-breach: EDR must be BLIND / SILENT
        id_chains = engine.assume_breach(graph, "iam-ci", project_id="p")
        self.assertEqual(len(id_chains), 1)
        id_gates = {g.gate_id: g for g in id_chains[0].gates}
        self.assertEqual(id_gates["gate-p1-edr"].applicability, GateApplicability.BLIND)
        self.assertEqual(id_gates["gate-p1-edr"].detection_coverage, DetectionCoverage.SILENT)

        # Missing node returns empty list at engine level
        self.assertEqual(engine.assume_breach(graph, "does-not-exist", project_id="p"), [])

    def test_pipeline_and_cli_assume_breach_and_crown_jewels(self) -> None:
        manager = LocalWorkspaceManager()
        ws = manager.load_workspace(str(_ORDERS_BENCHMARK))
        store = SecurityGraph()
        service = WorkspacePipelineService(manager=manager)
        service.sync_and_align(ws, store)

        with self.assertRaises(KeyError):
            service.deduce(ws, store, assume_breach_node_id="nonexistent-node")

        # Pick a container or IAM role from orders-benchmark for CLI assume-breach
        container = next(
            n for n in store.list_nodes(project_id=ws.project_id) if n.node_type == NodeType.CONTAINER
        )
        stdout = io.StringIO()
        with redirect_stdout(stdout):
            rc = cli_main(
                [
                    "deduce",
                    "--workspace",
                    str(_ORDERS_BENCHMARK),
                    "--assume-breach",
                    container.node_id,
                    "--no-record-run",
                    "--format",
                    "json",
                ]
            )
        self.assertEqual(rc, 0)
        payload = json.loads(stdout.getvalue())
        self.assertGreaterEqual(len(payload["chains"]), 1)
        self.assertTrue(all(c["anchor_mode"] == "assume_breach" for c in payload["chains"]))

        # Unknown assume-breach node returns exit code 2
        stderr = io.StringIO()
        with redirect_stderr(stderr):
            rc_err = cli_main(
                [
                    "deduce",
                    "--workspace",
                    str(_ORDERS_BENCHMARK),
                    "--assume-breach",
                    "nonexistent-node",
                    "--no-record-run",
                ]
            )
        self.assertEqual(rc_err, 2)

        # CLI --include-crown-jewels adds crown_jewel chains alongside code_sink chains
        stdout_cj = io.StringIO()
        with redirect_stdout(stdout_cj):
            rc_cj = cli_main(
                [
                    "deduce",
                    "--workspace",
                    str(_ORDERS_BENCHMARK),
                    "--include-crown-jewels",
                    "--no-record-run",
                    "--format",
                    "json",
                ]
            )
        self.assertEqual(rc_cj, 0)
        payload_cj = json.loads(stdout_cj.getvalue())
        modes = {c["anchor_mode"] for c in payload_cj["chains"]}
        self.assertIn("code_sink", modes)
        self.assertIn("crown_jewel", modes)


if __name__ == "__main__":
    unittest.main()
