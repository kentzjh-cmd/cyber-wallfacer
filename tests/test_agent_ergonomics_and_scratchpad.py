"""Regression tests for PR A: confinement root resolution, scratchpad working memory, and honest reports."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from wallfacer.agentcore import AgentBudget, AgentHarness, RegexRedactor, ScriptedLLMClient
from wallfacer.agentcore.confinement import (
    CodeAuditSessionState,
    build_workspace_map,
    format_read_ranges_hint,
    resolve_confined_path,
    verify_evidence_refs,
)
from wallfacer.agentcore.harness import _compact_to_checkpoint
from wallfacer.agentcore.scratchpad import AgentScratchpad, UpdatePlanTool
from wallfacer.closure.brief import render_choke_points_markdown
from wallfacer.models import (
    ChokePointRecommendation,
    ControlLayer,
    GraphProvenance,
    NodeType,
    ReviewStatus,
    SecurityNode,
)
from wallfacer.service.decision_report import build_decision_report


class TestConfinementErgonomics(unittest.TestCase):
    def test_bare_root_name_and_nested_workspace_repo_prefix_resolve(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp) / "blind-php-kanboard"
            repo = ws / "repos" / "kanboard"
            htaccess = repo / ".htaccess"
            htaccess.parent.mkdir(parents=True)
            htaccess.write_text("Options -Indexes\n", encoding="utf-8")
            (ws / "wallfacer.yaml").write_text("project_id: p\n", encoding="utf-8")
            (ws / ".env.local").write_text("SECRET=should-block\n", encoding="utf-8")

            roots = (ws.resolve(), repo.resolve())

            # Bare workspace root name and bare sub-repo root name resolve cleanly.
            res_ws, root_ws = resolve_confined_path(roots, "blind-php-kanboard")
            self.assertEqual(res_ws, ws.resolve())
            self.assertEqual(root_ws, ws.resolve())

            res_repo, root_repo = resolve_confined_path(roots, "kanboard")
            self.assertEqual(res_repo, repo.resolve())
            self.assertEqual(root_repo, repo.resolve())

            # Nested '<workspace_name>/<repo_name>/<rel>' resolves cleanly to the repo file.
            res_nested, root_nested = resolve_confined_path(
                roots, "blind-php-kanboard/kanboard/.htaccess"
            )
            self.assertEqual(res_nested, htaccess.resolve())
            self.assertEqual(root_nested, repo.resolve())

            # Control files are excluded from build_workspace_map.
            wmap = build_workspace_map(roots, max_depth=3, max_entries=30)
            self.assertFalse(any("wallfacer.yaml" in entry for entry in wmap))
            self.assertFalse(any(".env.local" in entry for entry in wmap))

    def test_read_range_hint_guides_self_healing_without_weakening_guard(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp) / "ws"
            ws.mkdir()
            app = ws / "app.py"
            app.write_text("l1\nl2\nl3\nl4\nl5\nl6\n", encoding="utf-8")
            session = CodeAuditSessionState()
            session.mark_read(app, 1, 3)

            hint = format_read_ranges_hint(session, app, "ws/app.py")
            self.assertIn("1-3", hint)
            self.assertIn("ws/app.py", hint)

            with self.assertRaisesRegex(Exception, r"1-3"):
                verify_evidence_refs(
                    ["ws/app.py:4-6"],
                    roots=(ws.resolve(),),
                    session=session,
                    max_file_bytes=4096,
                    anchor_path=app,
                    anchor_display="ws/app.py",
                    anchor_start=4,
                    anchor_end=6,
                    tool_name="record_code_finding",
                )


class TestAgentScratchpad(unittest.TestCase):
    def test_update_plan_and_l2_checkpoint_rehydration(self) -> None:
        pad = AgentScratchpad()
        tool = UpdatePlanTool(pad, RegexRedactor())
        out = tool.execute(
            {
                "items": [
                    {
                        "id": "lead-1",
                        "title": "Check /api/export ownership guard",
                        "status": "in_progress",
                        "evidence_ref": "app.py:40-55",
                        "note": "anonymous returns 200 JSON",
                    },
                    {
                        "id": "lead-2",
                        "title": "Check /healthz SSTI hypothesis",
                        "status": "dead_end",
                        "note": "static response",
                    },
                ]
            }
        )
        self.assertEqual(out["updated"], 2)
        self.assertEqual(out["status_counts"]["in_progress"], 1)
        self.assertEqual(out["status_counts"]["dead_end"], 1)

        # Partial update by existing id inherits title and maps 'completed' -> 'confirmed'.
        out2 = tool.execute({"items": [{"id": "lead-1", "status": "completed"}]})
        self.assertEqual(out2["status_counts"]["confirmed"], 1)
        self.assertEqual(
            next(it for it in out2["items"] if it["id"] == "lead-1")["title"],
            "Check /api/export ownership guard",
        )

        messages = [
            {"role": "system", "content": "sys"},
            {"role": "user", "content": "usr"},
        ]
        for idx in range(6):
            messages.append({"role": "assistant", "content": f"step {idx}"})
            messages.append({"role": "tool", "name": "search_code", "tool_call_id": f"c{idx}", "content": "{}"})

        compacted = _compact_to_checkpoint(
            messages,
            llm_client=ScriptedLLMClient([]),
            redactor=RegexRedactor(),
            keep_recent_turns=2,
            allow_llm_summary=False,
            scratchpad=pad,
        )
        checkpoint_msg = compacted[2]["content"]
        self.assertIn("Active investigation plan", checkpoint_msg)
        self.assertIn("lead-1", checkpoint_msg)
        self.assertIn("dead_end", checkpoint_msg)

    def test_harness_accepts_scratchpad_and_marks_update_plan_persistent(self) -> None:
        pad = AgentScratchpad()
        tool = UpdatePlanTool(pad, RegexRedactor())
        llm = ScriptedLLMClient(
            [
                {
                    "content": "tracking",
                    "tool_calls": [
                        {
                            "id": "call_1",
                            "function": {
                                "name": "update_plan",
                                "arguments": '{"items":[{"id":"h1","title":"Check auth","status":"confirmed"}]}',
                            },
                        }
                    ],
                    "usage": {"prompt_tokens": 10, "completion_tokens": 10},
                },
                {
                    "content": "done",
                    "tool_calls": [],
                    "usage": {"prompt_tokens": 10, "completion_tokens": 5},
                },
            ]
        )
        harness = AgentHarness(llm, [tool], budget=AgentBudget(max_steps=5), scratchpad=pad)
        res = harness.run("sys", "usr")
        self.assertEqual(res.steps_used, 2)
        self.assertEqual(pad.snapshot()[0].status, "confirmed")


class TestHonestReporting(unittest.TestCase):
    def test_suppressed_false_positive_agent_sink_counts_as_refuted(self) -> None:
        fp_sink = SecurityNode(
            node_id="sink:abc:cmd_injection",
            node_type=NodeType.CODE_SINK,
            layer=ControlLayer.CODE,
            name="cmd_injection",
            attributes={
                "file": "FileUtil.java",
                "line": 73,
                "review_status": "false_positive",
                "suppressed": True,
            },
            project_id="p",
            provenance=GraphProvenance.AGENT_ANCHORED,
            review_status=ReviewStatus.CONFIRMED,
        )
        real_sink = SecurityNode(
            node_id="sink:stateful:rcpt-1234",
            node_type=NodeType.CODE_SINK,
            layer=ControlLayer.CODE,
            name="Unauthenticated default password oracle",
            attributes={
                "file": "UserResource.java",
                "line": 585,
                "receipt_ids": ["rcpt-1234"],
            },
            project_id="p",
            provenance=GraphProvenance.AGENT_ANCHORED,
            review_status=ReviewStatus.CONFIRMED,
        )
        report = build_decision_report([], nodes=[fp_sink, real_sink])
        ad = report["agent_discoveries"]
        self.assertEqual(ad["confirmed_count"], 1)
        self.assertEqual(ad["refuted_count"], 1)
        self.assertEqual(ad["confirmed"][0]["node_id"], "sink:stateful:rcpt-1234")
        self.assertEqual(ad["refuted"][0]["node_id"], "sink:abc:cmd_injection")

    def test_choke_point_table_distinguishes_marginal_and_total_cut(self) -> None:
        cp = ChokePointRecommendation(
            node_id="iam-admin",
            node_type=NodeType.IAM_ROLE,
            layer=ControlLayer.IDENTITY,
            name="Admin Role",
            covered_chain_ids=tuple(f"c{i}" for i in range(96)),
            newly_cut_chain_ids=tuple(f"c{i}" for i in range(11)),
            total_active_chains=117,
            cut_ratio=0.8205,
            cumulative_cut_ratio=1.0,
            weighted_cut_risk=234.65,
            remediation_cost=2.0,
            leverage_score=117.32,
            recommended_action="iam_least_privilege",
            rationale="test",
            advisory=True,
        )
        md = render_choke_points_markdown([cp])
        self.assertIn("Marginal Cut", md)
        self.assertIn("Total Cut %", md)
        self.assertIn("11/117", md)
        self.assertIn("82.0%", md)


if __name__ == "__main__":
    unittest.main()
