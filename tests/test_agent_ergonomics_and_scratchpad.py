"""Regression tests for PR A: confinement root resolution, scratchpad working memory, and honest reports."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from typing import Any

from wallfacer.agentcore import AgentBudget, AgentHarness, RegexRedactor, ScriptedLLMClient
from wallfacer.agentcore.scratchpad import AgentScratchpad, UpdatePlanTool
from wallfacer.closure.brief import render_choke_points_markdown
from wallfacer.guardrails.confinement import (
    CodeAuditSessionState,
    build_workspace_map,
    format_read_ranges_hint,
    resolve_confined_path,
    verify_evidence_refs,
)
from wallfacer.models import (
    ChokePointRecommendation,
    ControlLayer,
    GraphProvenance,
    NodeType,
    ReviewStatus,
    SecurityNode,
)
from wallfacer.service.decision_report import build_decision_report


class _SequencedReadTool:
    """Read-only tool returning a scripted sequence of payloads."""

    name = "read_file"
    description = "Return a scripted payload"
    input_schema = {"type": "object", "properties": {}}

    def __init__(self, payloads: list[str]) -> None:
        self._payloads = payloads
        self._index = 0

    def execute(self, _args: dict[str, Any]) -> dict[str, Any]:
        payload = self._payloads[min(self._index, len(self._payloads) - 1)]
        self._index += 1
        return {"data": payload}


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
                        "intent_type": "input_sink",
                        "title": "Check /healthz SSTI hypothesis",
                        "status": "dead_end",
                        "evidence_ref": "app.py:12-18",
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

        # A long harness run over an oversized context replaces the compacted-away
        # history with a working-memory checkpoint that rehydrates the tracked plan.
        responses: list[dict[str, Any]] = []
        for idx in range(7):
            responses.append(
                {
                    "content": "",
                    "tool_calls": [
                        {
                            "id": f"c{idx}",
                            "type": "function",
                            "function": {"name": "read_file", "arguments": "{}"},
                        }
                    ],
                    "usage": {"prompt_tokens": 0, "completion_tokens": 1},
                }
            )
        responses.append(
            {
                "content": "done",
                "tool_calls": [],
                "usage": {"prompt_tokens": 0, "completion_tokens": 1},
            }
        )
        client = ScriptedLLMClient(responses)
        harness = AgentHarness(
            client,
            [_SequencedReadTool([f"call{idx}-" + ("z" * 4_000) for idx in range(7)])],
            budget=AgentBudget(
                max_steps=12,
                max_tool_calls=12,
                max_tokens=None,
                max_context_tokens=1_000,
            ),
            compact_keep_recent_tools=1,
            scratchpad=pad,
        )
        result = harness.run("sys", "usr")
        self.assertEqual(result.final_answer, "done")

        final_request = client.recorded_messages[-1]
        self.assertEqual(final_request[2]["role"], "user")
        checkpoint_msg = str(final_request[2].get("content"))
        self.assertIn("[Working-Memory Checkpoint", checkpoint_msg)
        self.assertIn("Active investigation plan", checkpoint_msg)
        self.assertIn("lead-1", checkpoint_msg)
        self.assertIn("dead_end", checkpoint_msg)
        # The checkpoint replaced the oldest turns while the recent tail is kept.
        self.assertFalse(any("call0-" in str(m.get("content")) for m in final_request))
        self.assertTrue(any("call6-" in str(m.get("content")) for m in final_request))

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
                                "arguments": '{"active_id":"h1","items":[{"id":"h1","intent_type":"auth_bypass","title":"Check auth","status":"confirmed","evidence_ref":"auth.py:10-20","target_hint":"auth.py"}]}',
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
