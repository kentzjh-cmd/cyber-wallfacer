"""Tests for the Phase 0 L5 LLM-block contract (issue #18, task P0-8).

The contract has four moving parts, each pinned by a test here:

1. **Diversified entry points** — an audit batch may be opened by an endpoint, an
   unadjudicated static sink, an explicitly changed file, or a high-risk directory
   that still holds uninstrumented code.
2. **No request without work** — a workspace with no audit targets must not burn a
   single LLM request.
3. **Machine-verifiable write-back** — ``record_code_finding`` and
   ``review_ast_finding`` require ``evidence_refs`` that resolve to real, in-range
   source lines and cover the range being written.
4. **Strict "read" definition** — only ``read_code_context`` unlocks a write-back;
   a ``search_code`` hit never does, and the cited range must actually be covered.
"""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from typing import Any

from wallfacer.agentcore import (
    CodeAuditSessionState,
    ReadCodeContextTool,
    RecordCodeFindingTool,
    RegexRedactor,
    ReviewAstFindingTool,
    SearchCodeTool,
    ToolInputError,
)
from wallfacer.deduction import CodeAuditAgent
from wallfacer.deduction.context_brief import build_cross_layer_brief
from wallfacer.graph import SecurityGraph
from wallfacer.models import ControlLayer, GraphProvenance, NodeType, ReviewStatus, SecurityNode


class _CountingLLMClient:
    """LLM double that fails the test if it is ever asked to complete a turn."""

    def __init__(self) -> None:
        self.calls = 0

    def complete(
        self,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        """Record the call and refuse to answer: the contract forbids the request."""
        self.calls += 1
        raise AssertionError("LLM request issued while no audit target existed.")


class LlmBlockContractTests(unittest.TestCase):
    """Pin the L5 LLM-block contract of the code-audit agent."""

    def _workspace(self, tmp: str) -> tuple[Path, Path]:
        """Create a workspace with one instrumented file and one uninstrumented file."""
        root = Path(tmp)
        repo = root / "orders-api"
        repo.mkdir(parents=True, exist_ok=True)
        sink_file = repo / "app.py"
        sink_file.write_text(
            "import subprocess\n\n\ndef handler(cmd):\n    subprocess.run(cmd, shell=True)\n",
            encoding="utf-8",
        )
        (repo / "helper.py").write_text("def helper():\n    return 1\n", encoding="utf-8")
        return root, repo

    def test_search_hit_does_not_unlock_write_back(self) -> None:
        """A search_code match must not be mistaken for having read the lines."""
        with tempfile.TemporaryDirectory() as tmp:
            root, repo = self._workspace(tmp)
            session = CodeAuditSessionState()
            redactor = RegexRedactor()

            search = SearchCodeTool(repo, redactor, session=session).execute(
                {"pattern": "subprocess.run"}
            )
            self.assertEqual(search["count"], 1)
            self.assertFalse(session.has_read(repo / "app.py"))
            self.assertTrue(session.has_searched(repo / "app.py"))

            tool = RecordCodeFindingTool(SecurityGraph(), "p", repo, redactor, session=session)
            with self.assertRaises(ToolInputError) as ctx:
                tool.execute(
                    {
                        "file_path": "app.py",
                        "start_line": 5,
                        "vuln_type": "CMD_INJECTION",
                        "sink_name": "subprocess.run",
                        "summary": "Search hit alone must not authorize a write",
                        "evidence_refs": ["app.py:5-5"],
                    }
                )
            self.assertIn("read_code_context", str(ctx.exception))

    def test_write_back_requires_the_cited_range_to_be_read(self) -> None:
        """Reading a neighbouring range does not authorize writing an unread line."""
        with tempfile.TemporaryDirectory() as tmp:
            root, repo = self._workspace(tmp)
            session = CodeAuditSessionState()
            redactor = RegexRedactor()
            ReadCodeContextTool(repo, redactor, session=session).execute(
                {"path": "app.py", "start_line": 1, "end_line": 2}
            )

            tool = RecordCodeFindingTool(SecurityGraph(), "p", repo, redactor, session=session)
            with self.assertRaises(ToolInputError) as ctx:
                tool.execute(
                    {
                        "file_path": "app.py",
                        "start_line": 5,
                        "vuln_type": "CMD_INJECTION",
                        "sink_name": "subprocess.run",
                        "summary": "Line 5 was never read",
                        "evidence_refs": ["app.py:5-5"],
                    }
                )
            self.assertIn("read_code_context", str(ctx.exception))

            # Reading the exact range unlocks the write-back.
            ReadCodeContextTool(repo, redactor, session=session).execute(
                {"path": "app.py", "start_line": 4, "end_line": 5}
            )
            result = tool.execute(
                {
                    "file_path": "app.py",
                    "start_line": 5,
                    "vuln_type": "CMD_INJECTION",
                    "sink_name": "subprocess.run",
                    "summary": "Shell command built from request data",
                    "evidence_refs": ["app.py:5-5"],
                }
            )
            self.assertEqual(result["evidence_refs"], [f"{repo.name}/app.py:5-5"])

    def test_evidence_refs_are_required_and_machine_verifiable(self) -> None:
        """Bad evidence refs are rejected; a good one lands on the node."""
        with tempfile.TemporaryDirectory() as tmp:
            root, repo = self._workspace(tmp)
            session = CodeAuditSessionState()
            redactor = RegexRedactor()
            ReadCodeContextTool(repo, redactor, session=session).execute(
                {"path": "app.py", "start_line": 1, "end_line": 5}
            )
            graph = SecurityGraph()
            tool = RecordCodeFindingTool(graph, "p", repo, redactor, session=session)
            base_args: dict[str, Any] = {
                "file_path": "app.py",
                "start_line": 5,
                "vuln_type": "CMD_INJECTION",
                "sink_name": "subprocess.run",
                "summary": "Shell command built from request data",
            }

            with self.assertRaises(ToolInputError) as ctx:
                tool.execute(dict(base_args))
            self.assertIn("evidence_refs", str(ctx.exception))

            with self.assertRaises(ToolInputError):
                tool.execute({**base_args, "evidence_refs": ["app.py:5-999"]})
            with self.assertRaises(ToolInputError):
                tool.execute({**base_args, "evidence_refs": ["missing.py:1-1"]})
            with self.assertRaises(ToolInputError):
                tool.execute({**base_args, "evidence_refs": ["../../etc/passwd:1-1"]})
            # A ref that exists but does not cover the written range is not evidence for it.
            with self.assertRaises(ToolInputError):
                tool.execute({**base_args, "evidence_refs": ["app.py:1-2"]})

            result = tool.execute({**base_args, "evidence_refs": ["app.py:5-5"]})
            sink = graph.get_node(result["sink_id"], project_id="p")
            assert sink is not None
            self.assertEqual(sink.attributes["evidence_refs"], [f"{repo.name}/app.py:5-5"])
            self.assertTrue(
                any(item.source == "code-audit-read" for item in sink.evidence),
                "node must carry the machine-verifiable read evidence",
            )

    def test_review_verdict_requires_evidence_refs_too(self) -> None:
        """review_ast_finding follows the same evidence contract as record_code_finding."""
        with tempfile.TemporaryDirectory() as tmp:
            root, repo = self._workspace(tmp)
            session = CodeAuditSessionState()
            redactor = RegexRedactor()
            graph = SecurityGraph()
            graph.upsert_node(
                SecurityNode(
                    "sink:cmd:5",
                    NodeType.CODE_SINK,
                    ControlLayer.CODE,
                    "subprocess.run",
                    {"file": f"{repo.name}/app.py", "line": 5, "vuln_type": "CMD_INJECTION"},
                    "p",
                )
            )
            ReadCodeContextTool(repo, redactor, session=session).execute(
                {"path": "app.py", "start_line": 5, "end_line": 5}
            )
            tool = ReviewAstFindingTool(graph, "p", repo, redactor, session=session)
            with self.assertRaises(ToolInputError):
                tool.execute(
                    {
                        "sink_id": "sink:cmd:5",
                        "verdict": "false_positive",
                        "file_path": "app.py",
                        "start_line": 5,
                        "reason": "constant allow-list",
                    }
                )
            result = tool.execute(
                {
                    "sink_id": "sink:cmd:5",
                    "verdict": "false_positive",
                    "file_path": "app.py",
                    "start_line": 5,
                    "reason": "constant allow-list",
                    "evidence_refs": ["app.py:5-5"],
                }
            )
            self.assertEqual(result["evidence_refs"], [f"{repo.name}/app.py:5-5"])

    def test_no_audit_targets_issues_no_llm_request(self) -> None:
        """An empty workspace must not turn into one empty LLM request."""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "README.md").write_text("nothing to audit\n", encoding="utf-8")
            graph = SecurityGraph()
            llm = _CountingLLMClient()

            report = CodeAuditAgent(llm_client=llm, workspace_root=root).audit(graph, project_id="p")

            self.assertEqual(llm.calls, 0)
            self.assertTrue(report.llm_skipped)
            self.assertEqual(report.skip_reason, "no audit targets")
            self.assertEqual(report.agent_runs, {})
            self.assertEqual(report.batch_errors, {})
            self.assertEqual(report.audited_targets, ())
            self.assertEqual(
                report.target_counts,
                {"changed_file": 0, "endpoint": 0, "sink": 0, "high_risk_dir": 0},
            )

    def test_missing_llm_client_is_reported_as_a_skip(self) -> None:
        """Without an LLM client the audit still runs deterministically and says so."""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            graph = SecurityGraph()
            report = CodeAuditAgent(llm_client=None, workspace_root=root).audit(graph, project_id="p")
            self.assertTrue(report.llm_skipped)
            self.assertEqual(report.skip_reason, "no llm client configured")

    def test_entry_points_cover_sinks_changed_files_and_high_risk_dirs(self) -> None:
        """Sinks, changed files, and high-risk directories all open an audit batch."""
        with tempfile.TemporaryDirectory() as tmp:
            root, repo = self._workspace(tmp)
            graph = SecurityGraph()
            graph.upsert_node(
                SecurityNode(
                    "sink:cmd:5",
                    NodeType.CODE_SINK,
                    ControlLayer.CODE,
                    "subprocess.run",
                    {"file": f"{repo.name}/app.py", "line": 5, "vuln_type": "CMD_INJECTION"},
                    "p",
                )
            )

            report = CodeAuditAgent(llm_client=None, workspace_root=root).audit(
                graph,
                project_id="p",
                target_files=[f"{repo.name}/app.py"],
            )

            self.assertEqual(report.target_counts["sink"], 1)
            self.assertEqual(report.target_counts["changed_file"], 1)
            # helper.py sits in the sink directory without any endpoint or sink of its own.
            self.assertEqual(report.target_counts["high_risk_dir"], 1)
            self.assertIn(f"file:{root.name}/{repo.name}/app.py", report.audited_targets)
            self.assertIn("sink:cmd:5", report.audited_targets)
            self.assertIn(f"dir:{root.name}/{repo.name}", report.audited_targets)

    def test_reviewed_sinks_are_not_queued_again(self) -> None:
        """A sink that already carries a review verdict is not re-audited."""
        with tempfile.TemporaryDirectory() as tmp:
            root, repo = self._workspace(tmp)
            graph = SecurityGraph()
            graph.upsert_node(
                SecurityNode(
                    "sink:cmd:5",
                    NodeType.CODE_SINK,
                    ControlLayer.CODE,
                    "subprocess.run",
                    {
                        "file": f"{repo.name}/app.py",
                        "line": 5,
                        "vuln_type": "CMD_INJECTION",
                        "review_status": "false_positive",
                        "suppressed": True,
                    },
                    "p",
                )
            )

            report = CodeAuditAgent(llm_client=None, workspace_root=root).audit(graph, project_id="p")

            self.assertEqual(report.target_counts["sink"], 0)
            self.assertEqual(report.audited_targets, ())


class CodeFindingAgentAnchorTests(unittest.TestCase):
    """Regression tests for this domain."""

    def test_record_code_finding_sets_agent_anchored_and_surfaces_in_brief(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target = root / "app.php"
            target.write_text("<?php\n$x = $_GET['id'];\neval($x);\n", encoding="utf-8")

            store = SecurityGraph()
            tool = RecordCodeFindingTool(
                store=store,
                project_id="proj",
                workspace_root=root,
                redactor=RegexRedactor(),
            )
            res = tool.execute(
                {
                    "file_path": "app.php",
                    "start_line": 2,
                    "end_line": 3,
                    "vuln_type": "CODE_EXEC",
                    "sink_name": "eval($x)",
                    "summary": "Unsanitized GET parameter passed to eval().",
                    "evidence_refs": ["app.php:2-3"],
                }
            )
            sink = store.get_node(res["sink_id"], project_id="proj")
            assert sink is not None
            self.assertEqual(sink.provenance, GraphProvenance.AGENT_ANCHORED)
            self.assertEqual(sink.review_status, ReviewStatus.CONFIRMED)

            brief = build_cross_layer_brief(store, "proj")
            self.assertTrue(
                any(item["node_id"] == res["sink_id"] for item in brief.code_audit_highlights)
            )


class ReviewAstFindingContractTests(unittest.TestCase):
    """Regression tests for this domain."""

    def test_review_ast_finding_updates_node_review_status(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target = root / "safe.php"
            target.write_text("<?php\n$id = (int)$_GET['id'];\n", encoding="utf-8")

            store = SecurityGraph()
            store.upsert_node(
                SecurityNode(
                    node_id="sink:ast:1",
                    node_type=NodeType.CODE_SINK,
                    layer=ControlLayer.CODE,
                    name="casted sqli",
                    attributes={"file": f"{root.name}/safe.php", "line": 2, "end_line": 2},
                    project_id="proj",
                    provenance=GraphProvenance.COLLECTOR,
                    review_status=ReviewStatus.UNREVIEWED,
                )
            )
            tool = ReviewAstFindingTool(
                store=store,
                project_id="proj",
                workspace_root=root,
                redactor=RegexRedactor(),
            )
            tool.execute(
                {
                    "sink_id": "sink:ast:1",
                    "verdict": "false_positive",
                    "file_path": "safe.php",
                    "start_line": 2,
                    "reason": "Explicit (int) cast prevents SQL injection.",
                    "evidence_refs": ["safe.php:2-2"],
                }
            )
            updated = store.get_node("sink:ast:1", project_id="proj")
            assert updated is not None
            self.assertEqual(updated.provenance, GraphProvenance.COLLECTOR)
            self.assertEqual(updated.review_status, ReviewStatus.REFUTED)


if __name__ == "__main__":
    unittest.main()
