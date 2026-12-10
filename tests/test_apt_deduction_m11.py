"""Deterministic 0-Token APT deduction & Choke-Point convergence regression suite (M11-4, M11-5)."""

from __future__ import annotations

import json
import unittest
from pathlib import Path
from typing import Any

from wallfacer.cli.render import _render_report
from wallfacer.closure import (
    MinimalCostClosurePlanner,
    rank_choke_points,
    render_choke_points_markdown,
)
from wallfacer.deduction import WallbreakerDeductionEngine
from wallfacer.graph import SecurityGraph
from wallfacer.models import (
    ControlLayer,
    NodeType,
    RelationType,
    SecurityEdge,
    SecurityNode,
)
from wallfacer.workspace import WorkspaceStatus

_EVAL_FIXTURE = Path(__file__).resolve().parent.parent / "benchmarks" / "eval" / "apt_m11_cases.json"


def _build_graph_from_case(case: dict[str, Any], project_id: str) -> SecurityGraph:
    graph = SecurityGraph()
    for raw in case["nodes"]:
        graph.upsert_node(
            SecurityNode(
                node_id=str(raw["node_id"]),
                node_type=NodeType(raw["node_type"]),
                layer=ControlLayer(raw["layer"]),
                name=str(raw["name"]),
                attributes=dict(raw.get("attributes", {})),
                project_id=project_id,
            )
        )
    for raw_edge in case["edges"]:
        graph.upsert_edge(
            SecurityEdge(
                source_id=str(raw_edge["source_id"]),
                target_id=str(raw_edge["target_id"]),
                relation=RelationType(raw_edge["relation"]),
                project_id=project_id,
            )
        )
    return graph


class AptM11EvalFixtureTests(unittest.TestCase):
    def test_m11_zero_token_apt_and_choke_point_eval_suite(self) -> None:
        suite = json.loads(_EVAL_FIXTURE.read_text(encoding="utf-8"))
        self.assertEqual(suite["suite_id"], "wallfacer-apt-m11-eval-v1")
        engine = WallbreakerDeductionEngine()
        planner = MinimalCostClosurePlanner()

        for case in suite["cases"]:
            case_id = str(case["case_id"])
            with self.subTest(case_id=case_id):
                graph = _build_graph_from_case(case, project_id=case_id)
                mode = str(case["mode"])
                expected = case["expected"]

                if mode == "deduce_all_sinks":
                    chains = engine.deduce_all_sinks(graph, project_id=case_id)
                elif mode == "deduce_from_crown_jewels":
                    chains = engine.deduce_from_crown_jewels(graph, project_id=case_id)
                elif mode == "choke_points":
                    chains = engine.deduce_all_sinks(graph, project_id=case_id)
                else:
                    self.fail(f"Unknown eval mode: {mode}")

                self.assertEqual(len(chains), int(expected["chain_count"]))

                if "status" in expected:
                    self.assertEqual(chains[0].status.value, expected["status"])
                if expected.get("not_pruned"):
                    self.assertFalse(chains[0].chain_id.endswith(":pruned-p1"))
                if "anchor_mode" in expected:
                    self.assertEqual(chains[0].anchor_mode.value, expected["anchor_mode"])
                if "impact_level" in expected:
                    self.assertEqual(chains[0].impact_level.value, expected["impact_level"])
                if "path_node_ids" in expected:
                    self.assertEqual(chains[0].path_node_ids, expected["path_node_ids"])

                gate_checks = expected.get("gate_checks", {})
                if gate_checks:
                    by_id = {g.gate_id: g for g in chains[0].gates}
                    for gate_id, checks in gate_checks.items():
                        self.assertIn(gate_id, by_id)
                        gate = by_id[gate_id]
                        if "verdict" in checks:
                            self.assertEqual(gate.verdict.value, checks["verdict"])
                        if "applicability" in checks:
                            self.assertEqual(gate.applicability.value, checks["applicability"])
                        if "detection_coverage" in checks:
                            self.assertEqual(
                                gate.detection_coverage.value, checks["detection_coverage"]
                            )

                if mode == "choke_points":
                    cps = planner.plan_choke_points(chains, store=graph, top_n=3)
                    self.assertGreaterEqual(len(cps), 1)
                    self.assertEqual(cps[0].node_id, expected["top_choke_point_id"])
                    self.assertGreaterEqual(cps[0].cut_ratio, float(expected["min_top_cut_ratio"]))
                    self.assertEqual(
                        cps[-1].cumulative_cut_ratio,
                        float(expected["final_cumulative_cut_ratio"]),
                    )


class ChokePointGreedySetCoverTests(unittest.TestCase):
    def test_multi_step_greedy_set_cover_and_blind_control_exclusion(self) -> None:
        graph = SecurityGraph()
        # Group A: 2 SQLi chains sharing waf-a (cost 1.0) and edr-blind (must be excluded!)
        # Group B: 1 IAM crown-jewel chain through iam-admin (cost 2.0, WAF/EDR blind)
        for node in (
            SecurityNode("net-a", NodeType.NETWORK_ENTRY, ControlLayer.CLOUD, "net-a", {"public_exposed": True}, "p"),
            SecurityNode("waf-a", NodeType.WAF_POLICY, ControlLayer.WAF, "waf-a", {"mode": "detection_only"}, "p"),
            SecurityNode("ep-1", NodeType.CODE_ENDPOINT, ControlLayer.CODE, "GET /1", {"path": "/1"}, "p"),
            SecurityNode("ep-2", NodeType.CODE_ENDPOINT, ControlLayer.CODE, "GET /2", {"path": "/2"}, "p"),
            SecurityNode("sink-1", NodeType.CODE_SINK, ControlLayer.CODE, "sql-1", {"vuln_type": "SQLi"}, "p"),
            SecurityNode("sink-2", NodeType.CODE_SINK, ControlLayer.CODE, "sql-2", {"vuln_type": "SQLi"}, "p"),
            SecurityNode("ctr-a", NodeType.CONTAINER, ControlLayer.HOST, "ctr-a", {"egress_open": True}, "p"),
            SecurityNode("edr-a", NodeType.EDR_AGENT, ControlLayer.EDR, "edr-a", {"agent_status": "online"}, "p"),
            SecurityNode("edr-pol", NodeType.EDR_POLICY, ControlLayer.EDR, "edr-pol", {"policy_mode": "detect_only"}, "p"),
            SecurityNode("net-iam", NodeType.NETWORK_ENTRY, ControlLayer.CLOUD, "net-iam", {"public_exposed": True}, "p"),
            SecurityNode("iam-admin", NodeType.IAM_ROLE, ControlLayer.IDENTITY, "iam-admin", {"is_admin": True, "permissions": ["*"]}, "p"),
            SecurityNode("cj-vault", NodeType.CROWN_JEWEL, ControlLayer.CLOUD, "cj-vault", {}, "p"),
        ):
            graph.upsert_node(node)

        for src, dst, rel in (
            ("net-a", "ep-1", RelationType.EXPOSES),
            ("net-a", "ep-2", RelationType.EXPOSES),
            ("ep-1", "waf-a", RelationType.PROTECTED_BY),
            ("ep-2", "waf-a", RelationType.PROTECTED_BY),
            ("ep-1", "sink-1", RelationType.CALLS),
            ("ep-2", "sink-2", RelationType.CALLS),
            ("sink-1", "ctr-a", RelationType.DEPLOYED_ON),
            ("sink-2", "ctr-a", RelationType.DEPLOYED_ON),
            ("ctr-a", "edr-a", RelationType.MONITORED_BY),
            ("edr-a", "edr-pol", RelationType.DETECTED_BY),
            ("net-iam", "iam-admin", RelationType.ALLOWS_TRAFFIC),
            ("iam-admin", "cj-vault", RelationType.CAN_ACCESS),
        ):
            graph.upsert_edge(SecurityEdge(src, dst, rel, project_id="p"))

        engine = WallbreakerDeductionEngine()
        chains = [
            *engine.deduce_all_sinks(graph, project_id="p"),
            *engine.deduce_from_crown_jewels(graph, project_id="p"),
        ]
        self.assertEqual(len(chains), 3)

        cps = rank_choke_points(chains, store=graph, top_n=5)
        self.assertEqual(len(cps), 2)
        # Step 1: net-iam (cost 1.2, critical=4.0 -> leverage 3.3333) beats waf-a (cost 1.0, 2x low=2.0 -> leverage 2.0)
        self.assertEqual(cps[0].node_id, "net-iam")
        self.assertEqual(cps[1].node_id, "waf-a")
        self.assertEqual(cps[1].cumulative_cut_ratio, 1.0)
        # Blind EDR policy must never appear as a recommended choke point for SQLi/IAM chains
        self.assertNotIn("edr-pol", [cp.node_id for cp in cps])

        # Verify Markdown, JSON, and Text rendering of choke points
        md_table = render_choke_points_markdown(cps)
        self.assertIn("Global Choke Points", md_table)
        self.assertIn("`net-iam`", md_table)
        self.assertIn("100.0%", md_table)

        status = WorkspaceStatus(
            project_id="p",
            workspace_name="test-ws",
            source_statuses={},
            node_count=12,
            edge_count=12,
            unaligned_node_ids=[],
            chain_counts_by_status={},
        )
        json_out = json.loads(_render_report(status, chains, "json", choke_points=cps))
        self.assertEqual(len(json_out["choke_points"]), 2)
        self.assertEqual(json_out["choke_points"][0]["node_id"], "net-iam")

        md_out = _render_report(status, chains, "markdown", choke_points=cps)
        self.assertIn("## Global Choke Points", md_out)

        txt_out = _render_report(status, chains, "text", choke_points=cps)
        self.assertIn("Top Choke Points:", txt_out)

        # Edge cases: empty / top_n=0
        self.assertEqual(rank_choke_points([], store=graph), [])
        self.assertEqual(rank_choke_points(chains, store=graph, top_n=0), [])


if __name__ == "__main__":
    unittest.main()
