"""Regression tests for reporting, stateful findings, and convergence edge cases.

Each test captures a defect class first observed on a real target run: noise
reduction and report rendering, static-CVE claims, confinement/workspace path
handling, stateful finding wiring, and progressive convergence warnings.
"""

from __future__ import annotations

import http.client
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from wallfacer.agentcore import RegexRedactor, ToolInputError
from wallfacer.agentcore.code_tools import ListWorkspaceFilesTool
from wallfacer.agentcore.config_tools import RecordAlignmentEdgeTool, RecordConfigFindingTool
from wallfacer.agentcore.session_tools import RecordStatefulFindingTool
from wallfacer.cli.render import render_report
from wallfacer.deduction.cve_verifier import deduce_cve_chains
from wallfacer.graph import SecurityGraph
from wallfacer.guardrails.confinement import SKIP_DIRS, is_workspace_control_file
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
from wallfacer.sandbox.probe_profile import validate_entry_path
from wallfacer.sandbox.receipt import HttpReceipt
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
        md = render_report(status, [], fmt="markdown", nodes=[confirmed_node, refuted_node])
        self.assertIn("## Agent-Anchored & Stateful Findings", md)
        self.assertIn("Nginx regex precedence bypasses /data/ deny", md)
        self.assertIn("refuted/corrected", md)
        self.assertIn("1 confirmed (1 runtime-proven), 1 refuted/corrected", md)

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
        err = validate_entry_path("/CMD_INJECTION (java.lang.security.audit.foo)")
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
        self.assertIn("runs", SKIP_DIRS)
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

    def test_backward_paths_skip_suppressed_and_code_sink_origins(self) -> None:
        graph = SecurityGraph()
        graph.upsert_node(
            SecurityNode("net-pub", NodeType.NETWORK_ENTRY, ControlLayer.CLOUD, "pub", project_id="p")
        )
        graph.upsert_node(
            SecurityNode(
                "sink:refuted:cmd",
                NodeType.CODE_SINK,
                ControlLayer.CODE,
                "refuted cmd",
                attributes={"suppressed": True, "false_positive": True},
                review_status=ReviewStatus.REFUTED,
                project_id="p",
            )
        )
        graph.upsert_node(
            SecurityNode(
                "sink:other:sqli",
                NodeType.CODE_SINK,
                ControlLayer.CODE,
                "other active sink",
                project_id="p",
            )
        )
        graph.upsert_node(
            SecurityNode("ctr:app", NodeType.CONTAINER, ControlLayer.CLOUD, "app", project_id="p")
        )
        graph.upsert_node(
            SecurityNode(
                "sink:target:secret",
                NodeType.CODE_SINK,
                ControlLayer.CODE,
                "target sink",
                project_id="p",
            )
        )
        for src, dst, rel in (
            ("sink:refuted:cmd", "ctr:app", RelationType.DEPLOYED_ON),
            ("sink:other:sqli", "ctr:app", RelationType.DEPLOYED_ON),
            ("net-pub", "ctr:app", RelationType.ALLOWS_TRAFFIC),
            ("ctr:app", "sink:target:secret", RelationType.EXPOSES),
        ):
            graph.upsert_edge(
                SecurityEdge(
                    source_id=src,
                    target_id=dst,
                    relation=rel,
                    confidence=0.9,
                    project_id="p",
                )
            )
        paths = graph.find_backward_paths("sink:target:secret", project_id="p")
        self.assertEqual(paths, [["net-pub", "ctr:app", "sink:target:secret"]])

    def test_redactor_preserves_colon_delimited_chain_id_and_redacts_real_secrets(self) -> None:
        redactor = RegexRedactor()
        header = "### Chain `blind-java-teedy:sink:ed3b0bb9353abd5e:hardcoded_secret:1`"
        self.assertEqual(redactor.redact_text(header), header)
        self.assertEqual(
            redactor.redact_text('secret: "mySuperSecret123"'),
            'secret: "[REDACTED_SECRET]"',
        )
        self.assertEqual(
            redactor.redact_text("api_key=realkey999"),
            "api_key=[REDACTED_SECRET]",
        )

    def test_decision_report_anchoring_rate_counts_stateful_sinks(self) -> None:
        confirmed_sink = SecurityNode(
            node_id="sink:stateful:rcpt-1",
            node_type=NodeType.CODE_SINK,
            layer=ControlLayer.CODE,
            name="Default password oracle",
            attributes={
                "verified_by_stateful_session": True,
                "evidence_grade": "code_anchored",
                "receipt_ids": ["rcpt-1"],
                "file": "UserResource.java",
                "line": 585,
            },
            provenance=GraphProvenance.AGENT_ANCHORED,
            review_status=ReviewStatus.CONFIRMED,
            project_id="p",
        )
        refuted_sink = SecurityNode(
            node_id="sink:stateful:rcpt-2",
            node_type=NodeType.CODE_SINK,
            layer=ControlLayer.CODE,
            name="Refuted: RBAC holds",
            attributes={
                "verified_by_stateful_session": True,
                "evidence_grade": "refuted",
                "receipt_ids": ["rcpt-2"],
            },
            provenance=GraphProvenance.AGENT_ANCHORED,
            review_status=ReviewStatus.REFUTED,
            project_id="p",
        )
        report = build_decision_report([], nodes=[confirmed_sink, refuted_sink])
        self.assertEqual(report["anchoring_rate"]["white_box_anchoring_rate"], 1.0)
        self.assertEqual(report["anchoring_rate"]["observations_by_grade"]["code_anchored"], 1)
        self.assertEqual(report["anchoring_rate"]["observations_by_grade"]["refuted"], 1)

    def test_code_audit_default_budget_and_config_recon_reviewed_skip(self) -> None:
        from wallfacer.agentcore.llm import ScriptedLLMClient
        from wallfacer.deduction.code_audit import DEFAULT_CODE_AUDIT_BUDGET, CodeAuditAgent
        from wallfacer.graph.config_recon import ConfigReconAgent

        agent = CodeAuditAgent()
        self.assertEqual(agent.budget, DEFAULT_CODE_AUDIT_BUDGET)
        self.assertEqual(agent.budget.max_steps, 200)
        self.assertIsNone(agent.budget.max_tokens)

        graph = SecurityGraph()
        graph.upsert_node(
            SecurityNode(
                "ing-done",
                NodeType.INGRESS_ROUTE,
                ControlLayer.CLOUD,
                "done",
                attributes={
                    "config_recon_reviewed": True,
                    "config_recon_batch_fp": "fp-done-batch-2",
                    "config_recon_batch_key": "p:config-recon:batch-2",
                    "config_recon_file_fp": "",
                },
                project_id="p",
            )
        )
        graph.upsert_node(
            SecurityNode(
                "ing-todo",
                NodeType.INGRESS_ROUTE,
                ControlLayer.CLOUD,
                "todo",
                project_id="p",
            )
        )
        mock_llm = ScriptedLLMClient([{"content": "Done inspecting ing-todo."}])
        recon_agent = ConfigReconAgent(
            llm_client=mock_llm,
            batch_size=1,
            max_batch_concurrency=1,
            run_deterministic=False,
        )
        rep = recon_agent.recon(
            graph,
            project_id="p",
            completed_batch_fingerprints={"p:config-recon:batch-2": "fp-done-batch-2"},
        )
        self.assertEqual(rep.skipped_batches, ("p:config-recon:batch-2",))
        self.assertEqual(len(mock_llm.recorded_messages), 1)

    def test_stateful_finding_wires_topology_and_synthesizes_sandbox_confirmed_chain(self) -> None:
        from types import SimpleNamespace

        from wallfacer.deduction.engine import WallbreakerDeductionEngine

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src = root / "repos" / "docs" / "UserResource.java"
            src.parent.mkdir(parents=True)
            src.write_text("public Response check() {\n    return ok(isDefaultPassword);\n}\n", encoding="utf-8")

            graph = SecurityGraph()
            graph.upsert_node(
                SecurityNode(
                    "net-public",
                    NodeType.NETWORK_ENTRY,
                    ControlLayer.CLOUD,
                    "Public WAF entry",
                    attributes={"public_exposed": True, "cidr": "0.0.0.0/0"},
                    project_id="p",
                )
            )
            graph.upsert_node(
                SecurityNode(
                    "waf-crs",
                    NodeType.WAF_POLICY,
                    ControlLayer.WAF,
                    "OWASP CRS v4",
                    attributes={"mode": "block"},
                    project_id="p",
                )
            )
            graph.upsert_node(
                SecurityNode(
                    "ctr:/workspace/repos/docs",
                    NodeType.CONTAINER,
                    ControlLayer.CLOUD,
                    "teedy-app",
                    project_id="p",
                )
            )
            graph.upsert_node(
                SecurityNode(
                    "db-h2",
                    NodeType.CROWN_JEWEL,
                    ControlLayer.CLOUD,
                    "Teedy H2 DB",
                    project_id="p",
                )
            )
            graph.upsert_edge(
                SecurityEdge(
                    source_id="ctr:/workspace/repos/docs",
                    target_id="db-h2",
                    relation=RelationType.CAN_ACCESS,
                    confidence=0.95,
                    project_id="p",
                )
            )

            fake_rcpt = SimpleNamespace(
                receipt_id="rcpt-teedy-1",
                method="GET",
                url="https://127.0.0.1:15087/api/user",
                status_code=200,
                raw_ref="receipts/rcpt-teedy-1.json",
                searchable_response_text=lambda: '{"anonymous":true,"is_default_password":false}',
            )
            fake_session = SimpleNamespace(
                receipt_resolver=lambda: (lambda rid: fake_rcpt if rid == "rcpt-teedy-1" else None)
            )
            tool = RecordStatefulFindingTool(
                fake_session,  # type: ignore[arg-type]
                store=graph,
                project_id="p",
                code_roots=(root,),
            )
            res = tool.execute(
                {
                    "title": "Unauthenticated default-admin-password oracle on GET /api/user",
                    "vuln_type": "AUTH_BYPASS",
                    "summary": "Anonymous GET /api/user discloses is_default_password.",
                    "entry_point": "GET /api/user",
                    "receipt_ids": ["rcpt-teedy-1"],
                    "evidence_refs": ["repos/docs/UserResource.java:1-3"],
                    "code_quotes": {"repos/docs/UserResource.java:1-3": "isDefaultPassword"},
                }
            )
            self.assertFalse(res["endpoint_unresolved"])
            self.assertTrue(str(res["endpoint_node_id"]).startswith("ep:agent:"))

            engine = WallbreakerDeductionEngine()
            chains = engine.deduce_all_signals(graph, project_id="p")
            confirmed = [
                c
                for c in chains
                if c.anchor_node_id == res["node_id"]
                and c.verification_level == VerificationLevel.SANDBOX_CONFIRMED
                and c.status == ChainStatus.EXPLOITABLE
            ]
            self.assertEqual(len(confirmed), 1)
            self.assertIn("db-h2", confirmed[0].crown_jewel_ids)
            self.assertIn("net-public", confirmed[0].path_node_ids)

            decision = build_decision_report(chains, nodes=graph.list_nodes(project_id="p"))
            self.assertEqual(decision["confirmed_chains"]["count"], 1)
            self.assertEqual(decision["anchoring_rate"]["white_box_anchoring_rate"], 1.0)

    def test_proxy_config_stateful_finding_surfaces_ingress_route_as_top_choke_point(self) -> None:
        from types import SimpleNamespace

        from wallfacer.closure.planner import rank_choke_points
        from wallfacer.deduction.engine import WallbreakerDeductionEngine

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cfg = root / "sources" / "proxy" / "kanboard.conf"
            cfg.parent.mkdir(parents=True)
            cfg.write_text(
                "location ~ \\.php$ { fastcgi_pass php; }\nlocation ~ ^/data/ { deny all; }\n",
                encoding="utf-8",
            )

            graph = SecurityGraph()
            graph.upsert_node(
                SecurityNode(
                    "net-public",
                    NodeType.NETWORK_ENTRY,
                    ControlLayer.CLOUD,
                    "Public WAF entry",
                    attributes={"public_exposed": True, "cidr": "0.0.0.0/0"},
                    project_id="p",
                )
            )
            graph.upsert_node(
                SecurityNode(
                    "waf-crs",
                    NodeType.WAF_POLICY,
                    ControlLayer.WAF,
                    "OWASP CRS v4",
                    attributes={"mode": "block"},
                    project_id="p",
                )
            )
            graph.upsert_node(
                SecurityNode(
                    "ctr:/workspace/repos/kanboard",
                    NodeType.CONTAINER,
                    ControlLayer.CLOUD,
                    "kanboard-app",
                    project_id="p",
                )
            )
            graph.upsert_node(
                SecurityNode(
                    "db-mariadb",
                    NodeType.CROWN_JEWEL,
                    ControlLayer.CLOUD,
                    "Kanboard MariaDB",
                    project_id="p",
                )
            )
            graph.upsert_edge(
                SecurityEdge(
                    source_id="ctr:/workspace/repos/kanboard",
                    target_id="db-mariadb",
                    relation=RelationType.CAN_ACCESS,
                    confidence=0.95,
                    project_id="p",
                )
            )

            fake_rcpt = SimpleNamespace(
                receipt_id="rcpt-kb-1",
                method="GET",
                url="https://127.0.0.1:15089/data/foo.php",
                status_code=404,
                raw_ref="receipts/rcpt-kb-1.json",
                searchable_response_text=lambda: "File not found.",
            )
            fake_session = SimpleNamespace(
                receipt_resolver=lambda: (lambda rid: fake_rcpt if rid == "rcpt-kb-1" else None)
            )
            tool = RecordStatefulFindingTool(
                fake_session,  # type: ignore[arg-type]
                store=graph,
                project_id="p",
                code_roots=(root,),
            )
            res = tool.execute(
                {
                    "title": "Nginx regex location precedence bypass allows /data/*.php execution",
                    "vuln_type": "CONFIG_MISCONFIG",
                    "summary": "location ~ \\.php$ precedes location ~ ^/data/ { deny all; }.",
                    "entry_point": "GET /data/foo.php",
                    "receipt_ids": ["rcpt-kb-1"],
                    "evidence_refs": ["sources/proxy/kanboard.conf:1-2"],
                    "code_quotes": {"sources/proxy/kanboard.conf:1-2": "deny all"},
                }
            )
            engine = WallbreakerDeductionEngine()
            chains = engine.deduce_all_signals(graph, project_id="p")
            confirmed = [
                c
                for c in chains
                if c.anchor_node_id == res["node_id"]
                and c.verification_level == VerificationLevel.SANDBOX_CONFIRMED
                and c.status == ChainStatus.EXPLOITABLE
            ]
            self.assertEqual(len(confirmed), 1)
            chokes = rank_choke_points(confirmed, store=graph, top_n=3)
            self.assertTrue(chokes)
            self.assertEqual(chokes[0].node_type, NodeType.INGRESS_ROUTE)
            self.assertEqual(chokes[0].recommended_action, "ingress_restrict")
            self.assertIn("kanboard.conf", chokes[0].target_summary)

    def test_refuted_stateful_finding_never_wires_or_synthesizes_chain(self) -> None:
        from types import SimpleNamespace

        from wallfacer.deduction.engine import WallbreakerDeductionEngine

        fake_rcpt = SimpleNamespace(
            receipt_id="rcpt-ref-2",
            method="GET",
            url="https://127.0.0.1:15089/admin",
            status_code=403,
            raw_ref="receipts/rcpt-ref-2.json",
            searchable_response_text=lambda: "Forbidden",
        )
        fake_session = SimpleNamespace(
            receipt_resolver=lambda: (lambda rid: fake_rcpt if rid == "rcpt-ref-2" else None)
        )
        graph = SecurityGraph()
        tool = RecordStatefulFindingTool(fake_session, store=graph, project_id="p")  # type: ignore[arg-type]
        tool.execute(
            {
                "title": "Admin access check",
                "vuln_type": "AUTH_BYPASS",
                "summary": "Admin endpoint returns 403 for user1.",
                "entry_point": "GET /admin",
                "receipt_ids": ["rcpt-ref-2"],
                "verdict": "refuted",
            }
        )
        engine = WallbreakerDeductionEngine()
        chains = engine.synthesize_stateful_chains(graph, project_id="p")
        self.assertEqual(chains, [])
        self.assertEqual(
            [n for n in graph.list_nodes(project_id="p") if n.node_type == NodeType.CODE_ENDPOINT],
            [],
        )


class StatefulFindingAgentAnchorTests(unittest.TestCase):
    """Regression tests for this domain."""

    def test_record_stateful_finding_sets_agent_anchored_confirmed(self) -> None:
        rcpt = HttpReceipt(
            receipt_id="rcpt-test-1",
            channel="waf",
            method="GET",
            url="http://127.0.0.1:18080/admin/test_buttons.php",
            status_code=200,
            request_headers={},
            request_body="",
            response_headers={},
            response_body_snippet="DEBUG_BUTTONS_EXPOSED",
        )
        class _FakeSession:
            def receipt_resolver(self) -> object:
                return lambda receipt_id: rcpt if receipt_id == rcpt.receipt_id else None

            def get_receipt(self, receipt_id: str) -> HttpReceipt | None:
                return rcpt if receipt_id == rcpt.receipt_id else None

            def request(self, *args: object, **kwargs: object) -> HttpReceipt:
                return rcpt

            def reset(self) -> None:
                pass

            def list_receipts(self) -> list[HttpReceipt]:
                return [rcpt]

        store = SecurityGraph()
        tool = RecordStatefulFindingTool(
            session=_FakeSession(),  # type: ignore[arg-type]
            store=store,
            project_id="proj",
        )
        out = tool.execute(
            {
                "title": "Unauthenticated admin debug page",
                "vuln_type": "AUTH_BYPASS",
                "summary": "Exposed anonymously with HTTP 200.",
                "entry_point": "/admin/test_buttons.php",
                "receipt_ids": [rcpt.receipt_id],
                "verbatim_quotes": {rcpt.receipt_id: "DEBUG_BUTTONS_EXPOSED"},
            }
        )
        node = store.get_node(out["node_id"], project_id="proj")
        assert node is not None
        self.assertEqual(node.provenance, GraphProvenance.AGENT_ANCHORED)
        self.assertEqual(node.review_status, ReviewStatus.CONFIRMED)

    def test_record_code_finding_materializes_code_endpoint_and_skips_refuted(self) -> None:
        from wallfacer.graph.aligner import DeterministicEntityAligner
        from wallfacer.guardrails.confinement import CodeAuditSessionState
        from wallfacer.service.actions.graph_write_actions import action_record_code_finding

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            routes = root / "routes"
            routes.mkdir()
            for fname in ("search.ts", "login.ts", "fp.ts"):
                (routes / fname).write_text("line1\nline2\nline3\n", encoding="utf-8")

            store = SecurityGraph()
            store.upsert_node(
                SecurityNode(
                    "ing-products",
                    NodeType.INGRESS_ROUTE,
                    ControlLayer.CLOUD,
                    "/rest/products",
                    {"path_prefix": "/rest/products", "upstream_target": "app"},
                    project_id="p",
                )
            )
            session = CodeAuditSessionState()
            for fname in ("search.ts", "login.ts", "fp.ts"):
                session.mark_read((routes / fname).resolve(), 1, 3)

            res1 = action_record_code_finding(
                store, "p", root,
                {
                    "file_path": "routes/search.ts",
                    "start_line": 1,
                    "end_line": 2,
                    "vuln_type": "SQLi",
                    "sink_name": "sequelize.query",
                    "summary": "Unauthenticated SQL injection on product search.",
                    "entry_point": "/rest/products/search?q=1",
                    "method": "GET",
                    "evidence_refs": ["routes/search.ts:1-2"],
                },
                session=session,
            ).data
            self.assertEqual(res1["endpoint_node_id"], "ep:get:/rest/products/search")
            ep1 = store.get_node("ep:get:/rest/products/search", project_id="p")
            assert ep1 is not None
            self.assertEqual(ep1.node_type, NodeType.CODE_ENDPOINT)
            self.assertEqual(ep1.provenance, GraphProvenance.AGENT_ANCHORED)
            self.assertTrue(
                any(e.target_id == res1["sink_id"] and e.relation == RelationType.CALLS for e in store.outgoing(ep1.node_id, project_id="p"))
            )
            aligned = DeterministicEntityAligner().align(store, project_id="p")
            self.assertTrue(any(e.source_id == "ing-products" and e.target_id == ep1.node_id for e in aligned))

            res2 = action_record_code_finding(
                store, "p", root,
                {
                    "file_path": "routes/login.ts",
                    "start_line": 1,
                    "end_line": 2,
                    "vuln_type": "SQLi",
                    "sink_name": "sequelize.query",
                    "summary": "SQLi login bypass.",
                    "call_chain": ["POST /rest/user/login -> routes/login.ts:1"],
                    "evidence_refs": ["routes/login.ts:1-2"],
                },
                session=session,
            ).data
            self.assertEqual(res2["endpoint_node_id"], "ep:post:/rest/user/login")
            self.assertIsNotNone(store.get_node("ep:post:/rest/user/login", project_id="p"))

            res_fp = action_record_code_finding(
                store, "p", root,
                {
                    "file_path": "routes/fp.ts",
                    "start_line": 1,
                    "end_line": 2,
                    "vuln_type": "SQLi",
                    "sink_name": "REFUTED query",
                    "summary": "REFUTED: not reachable false positive.",
                    "entry_point": "/rest/fp",
                    "method": "GET",
                    "evidence_refs": ["routes/fp.ts:1-2"],
                },
                session=session,
            ).data
            self.assertIsNone(res_fp["endpoint_node_id"])
            self.assertIsNone(store.get_node("ep:get:/rest/fp", project_id="p"))

            # (a) Inherit merged_attrs["service"] from an existing SARIF CODE_SINK when args["service"] is omitted.
            (routes / "inherit.ts").write_text("line1\nline2\nline3\n", encoding="utf-8")
            session.mark_read((routes / "inherit.ts").resolve(), 1, 3)
            store.upsert_node(
                SecurityNode(
                    "sink:sarif:inherit",
                    NodeType.CODE_SINK,
                    ControlLayer.CODE,
                    "sequelize.query",
                    {"file": "routes/inherit.ts", "line": 1, "vuln_type": "SQLi", "service": "juice-shop"},
                    project_id="p",
                )
            )
            res_inh = action_record_code_finding(
                store, "p", root,
                {
                    "sink_id": "sink:sarif:inherit",
                    "file_path": "routes/inherit.ts",
                    "start_line": 1,
                    "end_line": 2,
                    "vuln_type": "SQLi",
                    "sink_name": "sequelize.query",
                    "summary": "Inherits service from SARIF sink.",
                    "entry_point": "(GET /rest/inherit/items),",
                    "evidence_refs": ["routes/inherit.ts:1-2"],
                },
                session=session,
            ).data
            self.assertEqual(res_inh["endpoint_node_id"], "ep:get:/rest/inherit/items")
            ep_inh = store.get_node("ep:get:/rest/inherit/items", project_id="p")
            assert ep_inh is not None
            self.assertEqual(ep_inh.attributes.get("service"), "juice-shop")

            # (b) Strip trailing punctuation ),.;:] from call_chain and bare entry_point paths.
            (routes / "punct.ts").write_text("line1\nline2\nline3\n", encoding="utf-8")
            session.mark_read((routes / "punct.ts").resolve(), 1, 3)
            res_punct = action_record_code_finding(
                store, "p", root,
                {
                    "file_path": "routes/punct.ts",
                    "start_line": 1,
                    "end_line": 2,
                    "vuln_type": "SQLi",
                    "sink_name": "query",
                    "summary": "Punctuation stripped.",
                    "call_chain": ["handler (POST /rest/punct/check);"],
                    "evidence_refs": ["routes/punct.ts:1-2"],
                },
                session=session,
            ).data
            self.assertEqual(res_punct["endpoint_node_id"], "ep:post:/rest/punct/check")


if __name__ == "__main__":
    unittest.main()
