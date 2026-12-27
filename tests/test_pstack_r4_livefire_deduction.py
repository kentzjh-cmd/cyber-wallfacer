"""Regression tests for Round 4 live-fire and deduction/closure/tools fixes."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from wallfacer.agentcore import RegexRedactor
from wallfacer.agentcore.code_tools import ListWorkspaceFilesTool
from wallfacer.agentcore.code_write_tools import RecordCodeFindingTool
from wallfacer.agentcore.config_tools import RecordAlignmentEdgeTool, RecordConfigFindingTool
from wallfacer.closure.brief import build_remediation_brief
from wallfacer.deduction.context_brief import _extract_host_posture_weaknesses
from wallfacer.deduction.cve_verifier import check_package_code_reachability
from wallfacer.deduction.signals import _reachable_high_value
from wallfacer.graph import SecurityGraph
from wallfacer.models import (
    AttackChain,
    ControlLayer,
    GraphProvenance,
    NodeType,
    RelationType,
    RemediationOption,
    ReviewStatus,
    SecurityEdge,
    SecurityNode,
)
from wallfacer.service.decision_report import build_decision_report
from wallfacer.service.review_queue import build_review_queue


class PstackR4LiveFireAndDeductionTests(unittest.TestCase):
    def test_review_queue_flags_unknown_auth_express_endpoints(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            store = SecurityGraph()
            store.upsert_node(
                SecurityNode(
                    node_id="ep:get:/ghost/api/admin/users",
                    node_type=NodeType.CODE_ENDPOINT,
                    layer=ControlLayer.CODE,
                    name="GET /ghost/api/admin/users",
                    attributes={"method": "GET", "path": "/ghost/api/admin/users"},
                    project_id="ghost",
                )
            )
            rq = build_review_queue(ws, store=store, project_id="ghost", revalidate_anchors=False)
            self.assertFalse(rq["review_complete"])
            self.assertEqual(rq["counts_by_kind"].get("public_entrypoint"), 1)

    def test_decision_report_includes_rank_on_top_choke_points(self) -> None:
        cp_dict = {"node_id": "waf:1", "node_type": "waf_policy", "layer": "waf", "name": "waf"}
        report = build_decision_report([], choke_points=[cp_dict])  # type: ignore[list-item]
        self.assertEqual(report["top_choke_points"][0]["rank"], 1)

    def test_record_code_finding_sets_evidence_grade_code_anchored(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "app.py").write_text("cursor.execute(q)\n", encoding="utf-8")
            store = SecurityGraph()
            tool = RecordCodeFindingTool(store, "p", root, RegexRedactor())
            res = tool.execute(
                {
                    "sink_name": "sql sink",
                    "file_path": "app.py",
                    "start_line": 1,
                    "end_line": 1,
                    "vuln_type": "sqli",
                    "summary": "unparameterized sql",
                    "evidence_refs": ["app.py:1-1"],
                }
            )
            node = store.get_node(res["sink_id"], project_id="p")
            assert node is not None
            self.assertEqual(node.attributes.get("evidence_grade"), "code_anchored")

    def test_config_tools_persist_agent_anchored_confirmed_and_evidence(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "nginx.conf").write_text("location /admin { proxy_pass http://app; }\n", encoding="utf-8")
            store = SecurityGraph()
            store.upsert_node(
                SecurityNode(
                    node_id="ep:get:/admin",
                    node_type=NodeType.CODE_ENDPOINT,
                    layer=ControlLayer.CODE,
                    name="GET /admin",
                    project_id="p",
                )
            )
            rec = RecordConfigFindingTool(store, "p", root, RegexRedactor())
            out = rec.execute(
                {
                    "node_id": "ing:admin",
                    "node_type": "ingress_route",
                    "layer": "waf",
                    "name": "Nginx /admin",
                    "file_path": "nginx.conf",
                    "start_line": 1,
                    "end_line": 1,
                    "summary": "Exposed admin route",
                    "link_to_node_id": "ep:get:/admin",
                    "link_relation": "EXPOSES",
                    "link_direction": "outgoing",
                }
            )
            node = store.get_node(out["node_id"], project_id="p")
            assert node is not None
            self.assertEqual(node.provenance, GraphProvenance.AGENT_ANCHORED)
            self.assertEqual(node.review_status, ReviewStatus.CONFIRMED)
            self.assertTrue(node.evidence)

            align = RecordAlignmentEdgeTool(store, "p", root, RegexRedactor())
            align.execute(
                {
                    "source_id": "ing:admin",
                    "target_id": "ep:get:/admin",
                    "relation": "EXPOSES",
                    "file_path": "nginx.conf",
                    "start_line": 1,
                    "end_line": 1,
                    "summary": "Verified route mapping",
                }
            )
            edges = store.outgoing("ing:admin", project_id="p")
            self.assertTrue(edges)
            self.assertEqual(edges[0].provenance, GraphProvenance.AGENT_ANCHORED)
            self.assertEqual(edges[0].review_status, ReviewStatus.CONFIRMED)

    def test_cve_reachability_inconclusive_when_no_supported_source_files(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "index.php").write_text("<?php echo 1;\n", encoding="utf-8")
            reachable, evs = check_package_code_reachability("guzzlehttp/guzzle", [root])
            self.assertIsNone(reachable)
            self.assertEqual(evs, ())

    def test_context_brief_reads_edr_policy_mode(self) -> None:
        store = SecurityGraph()
        store.upsert_node(
            SecurityNode(
                node_id="edr:1",
                node_type=NodeType.EDR_POLICY,
                layer=ControlLayer.EDR,
                name="Wazuh Agent",
                attributes={"policy_mode": "detect_only"},
                project_id="p",
            )
        )
        items = _extract_host_posture_weaknesses(store.list_nodes(project_id="p"), 10)
        self.assertTrue(any(i["node_id"] == "edr:1" for i in items))

    def test_signals_skips_refuted_edges(self) -> None:
        store = SecurityGraph()
        store.upsert_node(
            SecurityNode(
                node_id="ep:1",
                node_type=NodeType.CODE_ENDPOINT,
                layer=ControlLayer.CODE,
                name="ep",
                project_id="p",
            )
        )
        store.upsert_node(
            SecurityNode(
                node_id="cj:db",
                node_type=NodeType.CROWN_JEWEL,
                layer=ControlLayer.CLOUD,
                name="prod-db",
                project_id="p",
            )
        )
        store.upsert_edge(
            SecurityEdge(
                source_id="ep:1",
                target_id="cj:db",
                relation=RelationType.CAN_ACCESS,
                project_id="p",
                review_status=ReviewStatus.REFUTED,
            )
        )
        score, _impact, targets = _reachable_high_value(store, "ep:1", "p", min_confidence=0.0)
        self.assertEqual(score, 0)
        self.assertEqual(targets, ())

    def test_remediation_brief_prefers_closable_option_over_advisory(self) -> None:
        advisory = RemediationOption(
            layer=ControlLayer.CLOUD,
            title="Tighten SG",
            action_type="sg_tighten",
            estimated_cost="low",
        )
        closable = RemediationOption(
            layer=ControlLayer.WAF,
            title="WAF virtual patch",
            action_type="waf_virtual_patch",
            estimated_cost="medium",
        )
        chain = AttackChain(chain_id="c1", target_node_id="s1", path_node_ids=["e1", "s1"])
        brief = build_remediation_brief(chain, options=[advisory, closable])
        self.assertEqual(brief["recommended_remediation"]["action_type"], "waf_virtual_patch")

    def test_list_workspace_files_handles_root_prefixed_subdir_depth(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "ws"
            (root / "repos" / "app" / "src").mkdir(parents=True)
            (root / "repos" / "app" / "main.py").write_text("x = 1\n", encoding="utf-8")
            (root / "repos" / "app" / "src" / "a.py").write_text("y = 2\n", encoding="utf-8")
            tool = ListWorkspaceFilesTool(workspace_root=root)
            out = tool.execute({"subdir": "repos/app", "max_depth": 1})
            joined = " ".join(out.get("files", []))
            self.assertIn("main.py", joined)


if __name__ == "__main__":
    unittest.main()
