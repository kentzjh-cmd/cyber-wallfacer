"""Regression tests for defects discovered in blind Java (Teedy) & PHP (Kanboard) runs."""

from __future__ import annotations

import http.client
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from wallfacer.agentcore import RegexRedactor, ToolInputError
from wallfacer.agentcore.code_tools import ListWorkspaceFilesTool
from wallfacer.agentcore.config_tools import RecordAlignmentEdgeTool, RecordConfigFindingTool
from wallfacer.agentcore.confinement import _SKIP_DIRS, is_workspace_control_file
from wallfacer.agentcore.session_tools import RecordStatefulFindingTool
from wallfacer.cli.render import _render_report
from wallfacer.deduction.cve_verifier import deduce_cve_chains
from wallfacer.graph import SecurityGraph
from wallfacer.models import (
    AttackChain,
    ChainStatus,
    ControlLayer,
    GraphProvenance,
    NodeType,
    Reachability,
    RelationType,
    ReviewStatus,
    SecurityEdge,
    SecurityNode,
    VerificationLevel,
)
from wallfacer.sandbox.live_transport import perform_request
from wallfacer.sandbox.probe_profile import _validate_entry_path
from wallfacer.service.decision_report import build_decision_report
from wallfacer.workspace.runs import WorkspaceStatus, save_run_audit


class BlindLabRegressionTests(unittest.TestCase):
    def test_noise_reduction_is_not_inverted_and_excludes_static_cves_from_confirmed(self) -> None:
        chains = [
            AttackChain(
                "c:static",
                "cve-1",
                ["net", "wl", "cve-1"],
                status=ChainStatus.EXPLOITABLE,
                reachability=Reachability.REACHABLE,
                verification_level=VerificationLevel.STATIC_ANALYSIS,
            ),
            AttackChain(
                "c:live",
                "sink-1",
                ["net", "ep", "sink-1"],
                status=ChainStatus.EXPLOITABLE,
                reachability=Reachability.REACHABLE,
                verification_level=VerificationLevel.SANDBOX_CONFIRMED,
            ),
            AttackChain(
                "c:nr",
                "sink-2",
                [],
                status=ChainStatus.NEEDS_SANDBOX_CHECK,
                reachability=Reachability.NO_ROUTE,
            ),
            AttackChain(
                "c:nr2",
                "sink-3",
                [],
                status=ChainStatus.NEEDS_SANDBOX_CHECK,
                reachability=Reachability.NO_ROUTE,
            ),
            AttackChain(
                "c:ok",
                "sink-4",
                ["net", "ep", "sink-4"],
                status=ChainStatus.MITIGATED,
                reachability=Reachability.REACHABLE,
            ),
        ]
        # 2 noise out of 5 -> 0.40 noise_reduction (NOT 0.60!)
        report = build_decision_report(chains)
        self.assertEqual(report["noise_reduction"]["total_chains"], 5)
        self.assertEqual(report["noise_reduction"]["noise_chains"], 2)
        self.assertEqual(report["noise_reduction"]["signal_chains"], 3)
        self.assertAlmostEqual(report["noise_reduction"]["noise_reduction"], 0.4)
        self.assertAlmostEqual(report["noise_reduction"]["signal_ratio"], 0.6)
        self.assertEqual(report["confirmed_chains"]["count"], 1)
        self.assertEqual(report["confirmed_chains"]["chain_ids"], ["c:live"])
        self.assertEqual(report["confirmed_chains"]["static_analysis_candidates"], 1)

    def test_agent_stateful_findings_surface_in_markdown_and_saved_report(self) -> None:
        confirmed_node = SecurityNode(
            node_id="sink:stateful:rcpt-aaa",
            node_type=NodeType.CODE_SINK,
            layer=ControlLayer.CODE,
            name="Nginx regex precedence bypasses /data/ deny",
            attributes={
                "entry_point": "/data/../app/Core/Http/Router.php",
                "file": "kanboard.conf",
                "line": 13,
                "receipt_ids": ["rcpt-aaa", "rcpt-bbb"],
            },
            provenance=GraphProvenance.AGENT_ANCHORED,
            review_status=ReviewStatus.CONFIRMED,
        )
        refuted_node = SecurityNode(
            node_id="sink:stateful:rcpt-ccc",
            node_type=NodeType.CODE_SINK,
            layer=ControlLayer.CODE,
            name="Refuted: multi-role RBAC holds",
            attributes={"entry_point": "/?controller=ConfigController", "receipt_ids": ["rcpt-ccc"]},
            provenance=GraphProvenance.AGENT_ANCHORED,
            review_status=ReviewStatus.CONFIRMED,
        )
        status = WorkspaceStatus(
            project_id="blind-php",
            workspace_name="Blind PHP",
            node_count=2,
            edge_count=0,
            source_statuses={},
            unaligned_node_ids=(),
            chain_counts_by_status={},
        )
        md = _render_report(status, [], fmt="markdown", nodes=[confirmed_node, refuted_node])
        self.assertIn("## Agent-Anchored & Stateful Findings", md)
        self.assertIn("Nginx regex precedence bypasses /data/ deny", md)
        self.assertIn("refuted/corrected", md)
        self.assertIn("1 confirmed, 1 refuted/corrected", md)

        with tempfile.TemporaryDirectory() as tmp:
            run_dir = save_run_audit(
                tmp,
                status=status,
                chains=[],
                run_id="test-run-01",
                nodes=[confirmed_node, refuted_node],
            )
            saved_md = (run_dir / "report.md").read_text(encoding="utf-8")
            self.assertIn("## Agent-Anchored & Stateful Findings", saved_md)
            self.assertIn("sink:stateful:rcpt-aaa", saved_md)

    def test_static_cve_import_match_does_not_claim_exploitable_without_runtime(self) -> None:
        graph = SecurityGraph()
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            (repo / "App.java").write_text("import org.apache.log4j.Logger;\n", encoding="utf-8")
            wl = SecurityNode("wl-1", NodeType.CONTAINER, ControlLayer.CLOUD, "app")
            cve = SecurityNode(
                "cve-log4j",
                NodeType.VULNERABILITY,
                ControlLayer.HOST,
                "CVE-2019-17571",
                {
                    "cve_id": "CVE-2019-17571",
                    "pkg_name": "log4j:log4j",
                    "pkg_class": "lang-pkgs",
                    "severity": "CRITICAL",
                    "installed_version": "1.2.17",
                },
            )
            net = SecurityNode("net-1", NodeType.NETWORK_ENTRY, ControlLayer.CLOUD, "public")
            for n in (wl, cve, net):
                graph.upsert_node(n)
            graph.upsert_edge(SecurityEdge("net-1", "wl-1", RelationType.EXPOSES))
            graph.upsert_edge(SecurityEdge("wl-1", "cve-log4j", RelationType.HAS_VULNERABILITY))
            chains = deduce_cve_chains(graph, project_id="default", code_roots=[repo])
            self.assertEqual(len(chains), 1)
            self.assertNotEqual(chains[0].status, ChainStatus.EXPLOITABLE)
            self.assertEqual(chains[0].status, ChainStatus.NEEDS_SANDBOX_CHECK)

    def test_live_transport_catches_invalid_url_and_validator_rejects_spaces(self) -> None:
        err = _validate_entry_path("/CMD_INJECTION (java.lang.security.audit.foo)")
        self.assertIsNotNone(err)
        assert err is not None
        self.assertIn("whitespace", err)

        with patch(
            "wallfacer.sandbox.live_transport.urllib.request.build_opener"
        ) as mock_builder:
            mock_builder.return_value.open.side_effect = http.client.InvalidURL(
                "URL can't contain control characters"
            )
            resp = perform_request(
                "GET",
                "http://127.0.0.1:18096",
                "/CMD_INJECTION (rule)",
                {},
                {},
                None,
                allow_remote=False,
                verify_tls=False,
            )
            self.assertEqual(resp.status, 0)
            self.assertIn("control characters", resp.error or "")

    def test_runs_dir_skipped_and_config_recon_rejects_wallfacer_yaml(self) -> None:
        self.assertIn("runs", _SKIP_DIRS)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            manifest = root / "wallfacer.yaml"
            manifest.write_text("disabled_layers:\n- edr\n", encoding="utf-8")
            (root / "runs" / "r1").mkdir(parents=True)
            (root / "runs" / "r1" / "exploration.jsonl").write_text("{}\n", encoding="utf-8")
            self.assertTrue(is_workspace_control_file(manifest, root))
            self.assertTrue(
                is_workspace_control_file(root / "runs" / "r1" / "exploration.jsonl", root)
            )
            tool = RecordConfigFindingTool(
                store=SecurityGraph(),
                project_id="p",
                workspace_root=root,
                redactor=RegexRedactor(),
            )
            with self.assertRaises(ToolInputError) as ctx:
                tool.execute(
                    {
                        "node_type": "edr_policy",
                        "layer": "edr",
                        "name": "fake edr",
                        "file_path": "wallfacer.yaml",
                        "start_line": 1,
                        "summary": "should reject manifest",
                    }
                )
            self.assertIn("control/run artifact", str(ctx.exception))

            edge_graph = SecurityGraph()
            edge_graph.upsert_node(
                SecurityNode("n1", NodeType.HOST, ControlLayer.CLOUD, "host", project_id="p")
            )
            edge_graph.upsert_node(
                SecurityNode(
                    "n2", NodeType.INGRESS_ROUTE, ControlLayer.CLOUD, "ing", project_id="p"
                )
            )
            edge_tool = RecordAlignmentEdgeTool(
                store=edge_graph,
                project_id="p",
                workspace_root=root,
                redactor=RegexRedactor(),
            )
            with self.assertRaises(ToolInputError) as edge_ctx:
                edge_tool.execute(
                    {
                        "source_id": "n1",
                        "target_id": "n2",
                        "relation": "ALLOWS_TRAFFIC",
                        "file_path": "wallfacer.yaml",
                        "start_line": 1,
                        "summary": "should reject manifest edge",
                    }
                )
            self.assertIn("control/run artifact", str(edge_ctx.exception))

    def test_list_workspace_files_measures_max_depth_relative_to_subdir(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            deep = root / "repos" / "docs" / "src" / "main" / "java" / "rest"
            deep.mkdir(parents=True)
            (deep / "DocumentResource.java").write_text("class DocumentResource {}\n", encoding="utf-8")
            tool = ListWorkspaceFilesTool(root)
            subdir = f"{root.name}/repos/docs/src/main/java/rest"
            res = tool.execute({"subdir": subdir, "extensions": [".java"], "max_depth": 2})
            self.assertEqual(res["count"], 1)
            self.assertIn("DocumentResource.java", res["files"][0])

    def test_record_stateful_finding_marks_refuted_notes_as_refuted(self) -> None:
        from types import SimpleNamespace

        fake_rcpt = SimpleNamespace(
            receipt_id="rcpt-ref-1",
            method="GET",
            url="http://127.0.0.1:18082/?controller=ConfigController",
            status_code=403,
            raw_ref="receipts/rcpt-ref-1.json",
            searchable_response_text=lambda: "Access Forbidden",
        )
        fake_session = SimpleNamespace(
            receipt_resolver=lambda: (lambda rid: fake_rcpt if rid == "rcpt-ref-1" else None)
        )
        graph = SecurityGraph()
        tool = RecordStatefulFindingTool(fake_session, store=graph, project_id="p")  # type: ignore[arg-type]
        res = tool.execute(
            {
                "title": "Refuted: RBAC holds on ConfigController",
                "vuln_type": "IDOR",
                "summary": "Low-priv roles receive 403.",
                "receipt_ids": ["rcpt-ref-1"],
            }
        )
        self.assertTrue(res["recorded"])
        node = graph.get_node(res["node_id"], project_id="p")
        self.assertIsNotNone(node)
        assert node is not None
        self.assertEqual(node.review_status, ReviewStatus.REFUTED)
        self.assertEqual(node.attributes.get("evidence_grade"), "refuted")


if __name__ == "__main__":
    unittest.main()
