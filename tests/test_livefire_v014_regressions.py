"""Regression tests for defects discovered during v0.14.0 live-fire on Dolibarr & Teedy."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from typing import Any

from wallfacer.agentcore.code_tools import CodeAuditSessionState
from wallfacer.agentcore.harness import AgentHarness, AgentTool, ToolInputError
from wallfacer.agentcore.llm import ScriptedLLMClient
from wallfacer.graph import SecurityGraph
from wallfacer.guardrails.finding_confidence import is_refuted_text, normalize_finding_path
from wallfacer.models import (
    ConnectorMode,
    ControlLayer,
    DataSourceConfig,
    GraphProvenance,
    NodeType,
    RelationType,
    ReviewStatus,
    SecurityEdge,
    SecurityNode,
    WorkspaceConfig,
)
from wallfacer.service.actions.graph_write_actions import action_review_ast_finding
from wallfacer.workspace.manager import LocalWorkspaceManager
from wallfacer.workspace.manifest import build_asset_manifest


class LivefireV014RegressionTests(unittest.TestCase):
    def test_asset_manifest_excludes_all_non_collector_rule_nodes(self) -> None:
        """BUG-1: agent-created edr/iam/waf/cfg rule nodes must not drift AssetManifest.rules."""
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            ws = WorkspaceConfig(
                project_id="dolibarr-reg",
                name="Dolibarr Regression",
                root_dir=str(tmp_path),
                sources=[],
            )
            graph = SecurityGraph()
            graph.upsert_node(
                SecurityNode(
                    node_id="waf-collector-rule",
                    project_id=ws.project_id,
                    layer=ControlLayer.WAF,
                    node_type=NodeType.WAF_RULE,
                    name="collector rule",
                    provenance=GraphProvenance.COLLECTOR,
                )
            )
            graph.upsert_node(
                SecurityNode(
                    node_id="waf-43-backend-nginx",
                    project_id=ws.project_id,
                    layer=ControlLayer.WAF,
                    node_type=NodeType.WAF_POLICY,
                    name="collector policy enriched by agent",
                    provenance=GraphProvenance.AGENT_ANCHORED,
                    attributes={
                        "detector": "deterministic-collector",
                        "collection_mode": "offline_snapshot",
                        "collected_at": "2026-12-30T15:55:01+00:00",
                        "agent_reviewed": True,
                    },
                )
            )
            for nid, layer, ntype, prov in [
                ("edr:ctr:app:none", ControlLayer.EDR, NodeType.EDR_POLICY, GraphProvenance.AGENT_ANCHORED),
                ("iam:node:www-data", ControlLayer.CLOUD, NodeType.IAM_ROLE, GraphProvenance.AGENT_ANCHORED),
                ("waf-origin-18081-unprotected", ControlLayer.WAF, NodeType.WAF_RULE, GraphProvenance.AGENT_ANCHORED),
                ("cfg:inferred-rule", ControlLayer.WAF, NodeType.WAF_RULE, GraphProvenance.AGENT_ANCHORED),
            ]:
                graph.upsert_node(
                    SecurityNode(
                        node_id=nid,
                        project_id=ws.project_id,
                        layer=layer,
                        node_type=ntype,
                        name=nid,
                        provenance=prov,
                    )
                )

            manifest = build_asset_manifest(ws, graph, run_id="r1")
            self.assertEqual(sorted(manifest.rules.keys()), ["waf-43-backend-nginx", "waf-collector-rule"])

    def test_harness_counts_consecutive_tool_errors_per_step(self) -> None:
        """BUG-2b: a single parallel burst of malformed tool calls must allow recovery."""

        class _FailOnceTool(AgentTool):
            name = "flaky"
            description = "fails when bad=True"
            input_schema: dict[str, Any] = {"type": "object", "properties": {"bad": {"type": "boolean"}}}

            def execute(self, args: dict[str, Any]) -> dict[str, Any]:
                if args.get("bad"):
                    raise ToolInputError("start_line must be an integer, got None.")
                return {"ok": True}

        client = ScriptedLLMClient(
            [
                {
                    "content": "",
                    "tool_calls": [
                        {"id": f"c{i}", "function": {"name": "flaky", "arguments": {"bad": True}}}
                        for i in range(8)
                    ],
                    "usage": {"total_tokens": 10},
                },
                {
                    "content": "",
                    "tool_calls": [{"id": "ok1", "function": {"name": "flaky", "arguments": {"bad": False}}}],
                    "usage": {"total_tokens": 10},
                },
                {"content": "Recovered after parallel burst.", "tool_calls": [], "usage": {"total_tokens": 10}},
            ]
        )
        res = AgentHarness(client, [_FailOnceTool()], max_consecutive_tool_errors=8).run("sys", "usr")
        self.assertEqual(res.final_answer, "Recovered after parallel burst.")
        self.assertEqual(res.tool_calls_used, 9)

    def test_review_ast_finding_falls_back_to_sink_line_when_start_line_none(self) -> None:
        """BUG-2a: start_line=None falls back to the target CODE_SINK's recorded line."""
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            src = tmp_path / "app.php"
            src.write_text("<?php\n$a = 1;\necho $_GET['x'];\n$b = 2;\n", encoding="utf-8")
            graph = SecurityGraph()
            graph.upsert_node(
                SecurityNode(
                    node_id="sink:test:xss",
                    project_id="p1",
                    layer=ControlLayer.CODE,
                    node_type=NodeType.CODE_SINK,
                    name="xss sink",
                    attributes={"file": f"{tmp_path.name}/app.php", "line": 3, "end_line": 3},
                )
            )
            session = CodeAuditSessionState()
            session.mark_read(src, 1, 4)

            res = action_review_ast_finding(
                graph,
                "p1",
                tmp_path,
                {
                    "sink_id": "sink:test:xss",
                    "verdict": "false_positive",
                    "file_path": "app.php",
                    "start_line": None,
                    "reason": "Escaped upstream.",
                    "evidence_refs": ["app.php:3-3"],
                },
                session=session,
            )
            self.assertEqual(res.data["verdict"], "false_positive")
            node = graph.get_node("sink:test:xss", project_id="p1")
            self.assertIsNotNone(node)
            assert node is not None
            self.assertTrue(node.attributes["review_location"].endswith("app.php:3"))

    def test_review_ast_finding_propagates_refuted_to_companion_vuln_sink_and_maps_needs_review(self) -> None:
        """BUG-5: false_positive suppresses companion vuln:sink:* node; needs_review maps to UNREVIEWED."""
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            src = tmp_path / "FileUtil.java"
            src.write_text("class FileUtil {\n  void ocr() {\n    new ProcessBuilder();\n  }\n}\n", encoding="utf-8")
            graph = SecurityGraph()
            sink_id = "sink:abc:cmd_injection"
            vuln_id = f"vuln:{sink_id}"
            graph.upsert_node(
                SecurityNode(
                    node_id=sink_id,
                    project_id="p1",
                    layer=ControlLayer.CODE,
                    node_type=NodeType.CODE_SINK,
                    name="cmd sink",
                    attributes={"file": f"{tmp_path.name}/FileUtil.java", "line": 3, "end_line": 3},
                )
            )
            graph.upsert_node(
                SecurityNode(
                    node_id=vuln_id,
                    project_id="p1",
                    layer=ControlLayer.CODE,
                    node_type=NodeType.VULNERABILITY,
                    name="cmd vuln",
                )
            )
            graph.upsert_edge(
                SecurityEdge(
                    source_id=sink_id,
                    target_id=vuln_id,
                    relation=RelationType.HAS_VULNERABILITY,
                    project_id="p1",
                )
            )
            session = CodeAuditSessionState()
            session.mark_read(src, 1, 5)

            action_review_ast_finding(
                graph,
                "p1",
                tmp_path,
                {
                    "sink_id": sink_id,
                    "verdict": "needs_review",
                    "file_path": "FileUtil.java",
                    "start_line": 3,
                    "reason": "Needs manual check.",
                    "evidence_refs": ["FileUtil.java:3-3"],
                },
                session=session,
            )
            snode = graph.get_node(sink_id, project_id="p1")
            self.assertIsNotNone(snode)
            assert snode is not None
            self.assertEqual(snode.review_status, ReviewStatus.UNREVIEWED)
            vnode_nr = graph.get_node(vuln_id, project_id="p1")
            self.assertIsNotNone(vnode_nr)
            assert vnode_nr is not None
            self.assertEqual(vnode_nr.review_status, ReviewStatus.UNREVIEWED)
            self.assertFalse(vnode_nr.attributes["suppressed"])

            action_review_ast_finding(
                graph,
                "p1",
                tmp_path,
                {
                    "sink_id": sink_id,
                    "verdict": "false_positive",
                    "file_path": "FileUtil.java",
                    "start_line": 3,
                    "reason": "Allowlisted argv list.",
                    "evidence_refs": ["FileUtil.java:3-3"],
                },
                session=session,
            )
            vnode = graph.get_node(vuln_id, project_id="p1")
            self.assertIsNotNone(vnode)
            assert vnode is not None
            self.assertEqual(vnode.review_status, ReviewStatus.REFUTED)
            self.assertTrue(vnode.attributes["suppressed"])
            self.assertTrue(vnode.attributes["false_positive"])

    def test_is_refuted_text_runtime_mitigation_and_negative_controls(self) -> None:
        """BUG-3: catch unambiguous runtime-mitigated/unreachable wording without false refutations."""
        cases = [
            ("WebDAV endpoint", "Module disabled in this deployment; unreachable at runtime.", True),
            ("REST API object routes", "Unreachable via perimeter due to nginx config.", True),
            ("Command injection (MITIGATED)", "Blocked by upstream allowlist.", True),
            ("XSS [False Positive]", "Escaped before rendering.", True),
            ("Auth bypass", "Authentication disabled on admin endpoint.", False),
            ("SQL injection", "WAF disabled on /api/search allowing UNION SELECT.", False),
        ]
        for title, summary, expected in cases:
            with self.subTest(title=title):
                self.assertIs(is_refuted_text(title, summary), expected)

    def test_normalize_finding_path_and_sibling_code_repo_resolution(self) -> None:
        """BUG-4: canonicalize sources/code/ paths and resolve sibling CODE dir as repo_root."""
        self.assertEqual(normalize_finding_path("home/user/ws/sources/code/dolibarr/htdocs/a.php"), "dolibarr/htdocs/a.php")
        self.assertEqual(normalize_finding_path("sources/code/dolibarr/htdocs/a.php"), "dolibarr/htdocs/a.php")
        self.assertEqual(normalize_finding_path("/app/repos/teedy/src/Main.java"), "teedy/src/Main.java")

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            code_dir = tmp_path / "sources" / "code" / "dolibarr"
            code_dir.mkdir(parents=True)
            sarif_file = tmp_path / "sources" / "code" / "scan.sarif"
            sarif_file.write_text("{}", encoding="utf-8")
            ws = WorkspaceConfig(
                project_id="p-code",
                name="Code WS",
                root_dir=str(tmp_path),
                repo_paths=[],
                sources=[
                    DataSourceConfig(
                        source_id="src-code",
                        layer=ControlLayer.CODE,
                        provider="local_repo",
                        mode=ConnectorMode.OFFLINE_SNAPSHOT,
                        location="sources/code/dolibarr",
                    ),
                    DataSourceConfig(
                        source_id="src-sast",
                        layer=ControlLayer.CODE,
                        provider="semgrep",
                        mode=ConnectorMode.OFFLINE_SNAPSHOT,
                        location="sources/code/scan.sarif",
                    ),
                ],
            )
            mgr = LocalWorkspaceManager()
            resolved = mgr._resolve_source_config(ws, ws.sources[1])
            self.assertIn(str(code_dir.resolve()), resolved.options.get("repo_paths", []))


if __name__ == "__main__":
    unittest.main()
