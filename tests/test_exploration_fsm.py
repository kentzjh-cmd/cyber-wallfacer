"""Unit tests for the deterministic ExplorationFSM and upgraded update_plan protocol."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from typing import Any

from wallfacer.agentcore import (
    AgentBudget,
    AgentHarness,
    AgentRunResult,
    ExplorationFSM,
    ExplorationFSMConfig,
    ExplorationState,
    RegexRedactor,
    ScriptedLLMClient,
    TerminationReason,
    ToolInputError,
)
from wallfacer.agentcore.exploration_fsm import (
    append_note_to_last_tool_message,
    strip_fsm_notes,
)
from wallfacer.agentcore.harness import _compact_tool_messages
from wallfacer.agentcore.scratchpad import AgentScratchpad, PlanItem, UpdatePlanTool
from wallfacer.workspace import WorkspaceStatus
from wallfacer.workspace.runs import save_run_audit


class _DummyTool:
    """Minimal scripted tool for harness integration tests."""

    def __init__(self, name: str, payload: dict[str, Any] | None = None) -> None:
        self.name = name
        self.description = f"Dummy {name}"
        self.input_schema: dict[str, Any] = {"type": "object", "properties": {}}
        self._payload = payload if payload is not None else {"ok": True}

    def execute(self, args: dict[str, Any]) -> dict[str, Any]:
        return {**self._payload, "echo": args}


class TestUpdatePlanProtocol(unittest.TestCase):
    def test_requires_evidence_ref_for_confirmed_and_dead_end(self) -> None:
        pad = AgentScratchpad()
        tool = UpdatePlanTool(pad, RegexRedactor())

        with self.assertRaises(ToolInputError):
            tool.execute({"items": [{"id": "H1", "title": "Check auth", "status": "confirmed"}]})
        with self.assertRaises(ToolInputError):
            tool.execute({"items": [{"id": "H2", "title": "Check ssti", "status": "dead_end"}]})

        # Non-terminal and blocked statuses do not require evidence_ref.
        out = tool.execute(
            {
                "active_id": "H1",
                "items": [
                    {
                        "id": "H1",
                        "intent_type": "auth_bypass",
                        "title": "Check /api/admin filter",
                        "status": "in_progress",
                        "target_hint": "web.xml",
                    },
                    {
                        "id": "H2",
                        "intent_type": "token_lifecycle",
                        "title": "Check password change revocation",
                        "status": "blocked",
                    },
                ],
            }
        )
        self.assertEqual(out["active_id"], "H1")
        self.assertEqual(pad.active_id, "H1")
        h1 = pad.get_item("H1")
        assert h1 is not None
        self.assertEqual(h1.intent_type, "auth_bypass")
        self.assertEqual(h1.target_hint, "web.xml")

        # Partial update inherits intent_type and target_hint; dead_end with evidence_ref succeeds.
        out2 = tool.execute(
            {
                "items": [
                    {
                        "id": "H1",
                        "status": "dead_end",
                        "evidence_ref": "web.xml:40-52",
                        "note": "wildcard covers /api/*",
                    }
                ]
            }
        )
        self.assertEqual(out2["active_id"], "")
        h1_after = pad.get_item("H1")
        assert h1_after is not None
        self.assertEqual(h1_after.intent_type, "auth_bypass")
        self.assertEqual(h1_after.target_hint, "web.xml")
        self.assertEqual(h1_after.evidence_ref, "web.xml:40-52")

    def test_validates_intent_type_and_active_id(self) -> None:
        pad = AgentScratchpad()
        tool = UpdatePlanTool(pad, RegexRedactor())
        with self.assertRaises(ToolInputError):
            tool.execute(
                {
                    "items": [
                        {
                            "id": "H1",
                            "intent_type": "bogus_intent",
                            "title": "Bad intent",
                            "status": "pending",
                        }
                    ]
                }
            )
        with self.assertRaises(ToolInputError):
            tool.execute(
                {
                    "active_id": "DOES_NOT_EXIST",
                    "items": [{"id": "H1", "title": "Valid", "status": "pending"}],
                }
            )


class TestExplorationFSM(unittest.TestCase):
    def test_unfocused_detection_and_recovery(self) -> None:
        pad = AgentScratchpad()
        fsm = ExplorationFSM(pad, config=ExplorationFSMConfig(unfocused_step_threshold=3))

        d1 = fsm.observe_step(1, [("read_code_context", {"path": "a.py"})], [{"ok": True}])
        d2 = fsm.observe_step(2, [("read_code_context", {"path": "b.py"})], [{"ok": True}])
        self.assertEqual(d1.state, ExplorationState.EXPLORING)
        self.assertEqual(d1.injection_text, "")
        self.assertEqual(d2.state, ExplorationState.EXPLORING)

        d3 = fsm.observe_step(3, [("read_code_context", {"path": "c.py"})], [{"ok": True}])
        self.assertEqual(d3.state, ExplorationState.UNFOCUSED)
        self.assertIn("[FSM:UNFOCUSED]", d3.injection_text)

        # Declaring active_id immediately returns to silent EXPLORING.
        pad.replace(
            [PlanItem("H1", "Check auth", "in_progress", intent_type="auth_bypass")],
            active_id="H1",
        )
        d4 = fsm.observe_step(4, [("update_plan", {})], [{"ok": True}])
        self.assertEqual(d4.state, ExplorationState.EXPLORING)
        self.assertEqual(d4.injection_text, "")

    def test_dup_read_resets_across_active_id_switch(self) -> None:
        pad = AgentScratchpad()
        pad.replace(
            [
                PlanItem("H1", "First auth check", "in_progress", intent_type="auth_bypass"),
                PlanItem("H2", "Second auth check", "pending", intent_type="auth_bypass"),
            ],
            active_id="H1",
        )
        fsm = ExplorationFSM(pad, config=ExplorationFSMConfig(same_item_dup_read_threshold=2))

        shared_call = [("read_code_context", {"path": "auth.py", "start_line": 1})]
        self.assertEqual(fsm.observe_step(1, shared_call, [{"ok": True}]).state, ExplorationState.EXPLORING)
        # Second read under H1 records 1 dup read (below threshold 2).
        self.assertEqual(fsm.observe_step(2, shared_call, [{"ok": True}]).state, ExplorationState.EXPLORING)

        # Switching active_id to H2 resets dup-read counter so cross-hypothesis reads do not stall.
        pad.set_active_id("H2")
        self.assertEqual(fsm.observe_step(3, shared_call, [{"ok": True}]).state, ExplorationState.EXPLORING)
        self.assertEqual(fsm.observe_step(4, shared_call, [{"ok": True}]).state, ExplorationState.EXPLORING)

        # Third identical read under H2 hits threshold 2 -> HYPOTHESIS_STALLED.
        d5 = fsm.observe_step(5, shared_call, [{"ok": True}])
        self.assertEqual(d5.state, ExplorationState.HYPOTHESIS_STALLED)
        self.assertIn("[FSM:STALLED]", d5.injection_text)

    def test_intent_specific_budgets_and_two_stage_force_switch(self) -> None:
        pad = AgentScratchpad()
        pad.replace(
            [
                PlanItem("C1", "Align nginx proxy", "in_progress", intent_type="config_alignment"),
                PlanItem("H2", "Inspect auth filter", "pending", intent_type="auth_bypass"),
            ],
            active_id="C1",
        )
        cfg = ExplorationFSMConfig(
            intent_step_budgets=(("config_alignment", 2), ("auth_bypass", 5)),
            wind_down_idle_steps=20,
            no_new_info_wind_down_steps=20,
            stalled_force_switch_grace_steps=2,
        )
        fsm = ExplorationFSM(pad, config=cfg)

        self.assertEqual(
            fsm.observe_step(1, [("inspect_config_section", {"i": 1})], [{"ok": True}]).state,
            ExplorationState.EXPLORING,
        )
        # Step 2 hits config_alignment budget (2): 1st soft nudge.
        d2 = fsm.observe_step(2, [("inspect_config_section", {"i": 2})], [{"ok": True}])
        self.assertEqual(d2.state, ExplorationState.HYPOTHESIS_STALLED)
        self.assertIn("[FSM:STALLED]", d2.injection_text)
        self.assertIn("C1", d2.injection_text)

        # Step 3 is within the 2-step grace buffer: silent HYPOTHESIS_STALLED, no force-switch yet.
        d_grace = fsm.observe_step(3, [("inspect_config_section", {"i": 3})], [{"ok": True}])
        self.assertEqual(d_grace.state, ExplorationState.HYPOTHESIS_STALLED)
        self.assertEqual(d_grace.injection_text, "")
        self.assertEqual(pad.get_item("C1").status, "in_progress")  # type: ignore[union-attr]

        # Step 4 exits grace buffer still on C1: auto-blocks C1 and switches focus to H2.
        d4 = fsm.observe_step(4, [("inspect_config_section", {"i": 4})], [{"ok": True}])
        self.assertIn("[FSM:FORCE_SWITCH]", d4.injection_text)
        self.assertIn("H2", d4.injection_text)
        c1 = pad.get_item("C1")
        assert c1 is not None
        self.assertEqual(c1.status, "blocked")
        self.assertEqual(pad.active_id, "H2")

    def test_scope_drift_and_wind_down_to_converged(self) -> None:
        pad = AgentScratchpad()
        pad.replace(
            [PlanItem(f"H{i}", f"Lead {i}", "pending", intent_type="other") for i in range(6)],
            active_id="H0",
        )
        cfg = ExplorationFSMConfig(
            scope_drift_open_limit=5,
            scope_drift_idle_steps=2,
            wind_down_idle_steps=4,
            wind_down_window_steps=2,
            default_stalled_steps=10,
            intent_step_budgets=(("other", 10),),
        )
        fsm = ExplorationFSM(pad, config=cfg)

        self.assertEqual(
            fsm.observe_step(1, [("read_code_context", {"p": 1})], [{"ok": True}]).state,
            ExplorationState.EXPLORING,
        )
        d2 = fsm.observe_step(2, [("read_code_context", {"p": 2})], [{"ok": True}])
        self.assertEqual(d2.state, ExplorationState.SCOPE_DRIFT)
        self.assertIn("[FSM:SCOPE_DRIFT]", d2.injection_text)

        fsm.observe_step(3, [("read_code_context", {"p": 3})], [{"ok": True}])
        d4 = fsm.observe_step(4, [("read_code_context", {"p": 4})], [{"ok": True}])
        self.assertEqual(d4.state, ExplorationState.WIND_DOWN)
        self.assertIn("[FSM:WIND_DOWN]", d4.injection_text)

        # Tool narrowing keeps only persistent write / plan tools during WIND_DOWN.
        schemas = [
            {"type": "function", "function": {"name": "read_code_context"}},
            {"type": "function", "function": {"name": "update_plan"}},
            {"type": "function", "function": {"name": "record_code_finding"}},
        ]
        filtered_names = [s["function"]["name"] for s in fsm.filter_tools(schemas)]
        self.assertEqual(filtered_names, ["update_plan", "record_code_finding"])

        d5 = fsm.observe_step(5, [("update_plan", {})], [{"ok": True}])
        self.assertEqual(d5.state, ExplorationState.WIND_DOWN)
        d6 = fsm.observe_step(6, [("update_plan", {})], [{"ok": True}])
        self.assertEqual(d6.state, ExplorationState.CONVERGED)
        self.assertTrue(d6.should_stop)
        self.assertEqual(d6.stop_reason, "fsm_converged")

    def test_natural_convergence_respects_pending_review_queue(self) -> None:
        pad = AgentScratchpad()
        pad.replace(
            [
                PlanItem(
                    "H1",
                    "Verified flaw",
                    "confirmed",
                    intent_type="input_sink",
                    evidence_ref="a.py:10-12",
                )
            ]
        )
        queue_pending = [True]
        fsm = ExplorationFSM(pad, has_pending_review_queue=lambda: queue_pending[0])

        d1 = fsm.observe_step(1, [("update_plan", {})], [{"ok": True}])
        self.assertEqual(d1.state, ExplorationState.EXPLORING)
        self.assertFalse(d1.should_stop)

        queue_pending[0] = False
        d2 = fsm.observe_step(2, [("record_code_finding", {})], [{"ok": True}])
        self.assertEqual(d2.state, ExplorationState.CONVERGED)
        self.assertTrue(d2.should_stop)
        self.assertEqual(d2.stop_reason, "fsm_converged")

    def test_force_switch_does_not_reset_idle_counter(self) -> None:
        pad = AgentScratchpad()
        pad.replace(
            [
                PlanItem("C1", "Stalled config", "in_progress", intent_type="config_alignment"),
                PlanItem("H2", "Next hypothesis", "pending", intent_type="auth_bypass"),
            ],
            active_id="C1",
        )
        cfg = ExplorationFSMConfig(
            intent_step_budgets=(("config_alignment", 1), ("auth_bypass", 10)),
            checkpoint_idle_steps=0,
            wind_down_idle_steps=4,
            no_new_info_wind_down_steps=20,
            stalled_force_switch_grace_steps=1,
            wind_down_window_steps=2,
        )
        fsm = ExplorationFSM(pad, config=cfg)

        # Step 1 hits config_alignment budget (1) -> soft stall (idle=1).
        d1 = fsm.observe_step(1, [("inspect_config_section", {"i": 1})], [{"ok": True}])
        self.assertIn("[FSM:STALLED]", d1.injection_text)
        # Step 2 triggers FORCE_SWITCH auto-blocking C1 -> idle=2.
        d2 = fsm.observe_step(2, [("inspect_config_section", {"i": 2})], [{"ok": True}])
        self.assertIn("[FSM:FORCE_SWITCH]", d2.injection_text)
        # Step 3 idle must continue incrementing (3), NOT reset to 0 from auto-block.
        d3 = fsm.observe_step(3, [("read_code_context", {"p": 1})], [{"ok": True}])
        self.assertEqual(d3.state, ExplorationState.EXPLORING)
        # Step 4 hits wind_down_idle_steps=4 -> WIND_DOWN without "output final summary".
        d4 = fsm.observe_step(4, [("read_code_context", {"p": 2})], [{"ok": True}])
        self.assertEqual(d4.state, ExplorationState.WIND_DOWN)
        self.assertIn("[FSM:WIND_DOWN]", d4.injection_text)
        self.assertNotIn("output final summary", d4.injection_text)

    def test_explicit_terminal_active_id_does_not_bypass_unfocused(self) -> None:
        pad = AgentScratchpad()
        tool = UpdatePlanTool(pad, RegexRedactor())
        out = tool.execute(
            {
                "active_id": "H1",
                "items": [
                    {
                        "id": "H1",
                        "intent_type": "auth_bypass",
                        "title": "Done item",
                        "status": "confirmed",
                        "evidence_ref": "a.py:1",
                    }
                ],
            }
        )
        self.assertEqual(out["active_id"], "")
        self.assertEqual(pad.active_id, "")

        # Defense-in-depth: even if active_id is forced directly onto a terminal item,
        # ExplorationFSM treats it as unfocused and triggers UNFOCUSED.
        pad.set_active_id("H1")
        pad.replace([PlanItem("H2", "Open lead", "pending", intent_type="other")], active_id="H1")
        fsm = ExplorationFSM(pad, config=ExplorationFSMConfig(unfocused_step_threshold=2))
        fsm.observe_step(1, [("read_code_context", {"p": 1})], [{"ok": True}])
        d2 = fsm.observe_step(2, [("read_code_context", {"p": 2})], [{"ok": True}])
        self.assertEqual(d2.state, ExplorationState.UNFOCUSED)
        self.assertIn("[FSM:UNFOCUSED]", d2.injection_text)

    def test_code_audit_review_queue_defers_convergence(self) -> None:
        from wallfacer.graph import SecurityGraph
        from wallfacer.models import ControlLayer, NodeType, ReviewStatus, SecurityNode

        store = SecurityGraph()
        sink_id = "sink:ast:1"
        store.upsert_node(
            SecurityNode(
                node_id=sink_id,
                node_type=NodeType.CODE_SINK,
                layer=ControlLayer.CODE,
                name="ast_candidate",
                project_id="p",
                review_status=ReviewStatus.UNREVIEWED,
            )
        )
        pad = AgentScratchpad()
        pad.replace(
            [PlanItem("H1", "First lead", "confirmed", evidence_ref="a.py:10-12")]
        )
        batch_sink_ids = (sink_id,)
        fsm = ExplorationFSM(
            pad,
            has_pending_review_queue=lambda: any(
                (n := store.get_node(sid, project_id="p")) is not None
                and n.review_status == ReviewStatus.UNREVIEWED
                for sid in batch_sink_ids
            ),
        )
        d1 = fsm.observe_step(1, [("update_plan", {})], [{"ok": True}])
        self.assertFalse(d1.should_stop)
        self.assertEqual(d1.state, ExplorationState.EXPLORING)

        store.upsert_node(
            SecurityNode(
                node_id=sink_id,
                node_type=NodeType.CODE_SINK,
                layer=ControlLayer.CODE,
                name="ast_candidate",
                project_id="p",
                review_status=ReviewStatus.CONFIRMED,
            )
        )
        d2 = fsm.observe_step(2, [("review_ast_finding", {})], [{"ok": True}])
        self.assertTrue(d2.should_stop)
        self.assertEqual(d2.state, ExplorationState.CONVERGED)

    def test_soft_checkpoint_and_recoverable_wind_down_and_no_new_info(self) -> None:
        pad = AgentScratchpad()
        pad.replace(
            [PlanItem("H1", "Open lead", "in_progress", intent_type="auth_bypass")],
            active_id="H1",
        )
        cfg = ExplorationFSMConfig(
            checkpoint_idle_steps=2,
            wind_down_idle_steps=4,
            no_new_info_wind_down_steps=10,
            max_wind_down_recoveries=1,
            wind_down_window_steps=2,
            default_stalled_steps=20,
            intent_step_budgets=(("auth_bypass", 20),),
        )
        fsm = ExplorationFSM(pad, config=cfg)
        self.assertEqual(
            fsm.observe_step(1, [("read_code_context", {"p": 1})], [{"ok": True}]).injection_text,
            "",
        )
        # Step 2 triggers non-blocking soft [FSM:CHECKPOINT] while staying in EXPLORING.
        d2 = fsm.observe_step(2, [("read_code_context", {"p": 2})], [{"ok": True}])
        self.assertEqual(d2.state, ExplorationState.EXPLORING)
        self.assertIn("[FSM:CHECKPOINT]", d2.injection_text)
        schemas = [
            {"type": "function", "function": {"name": "read_code_context"}},
            {"type": "function", "function": {"name": "record_code_finding"}},
        ]
        self.assertEqual(len(fsm.filter_tools(schemas)), 2)

        fsm.observe_step(3, [("read_code_context", {"p": 3})], [{"ok": True}])
        d4 = fsm.observe_step(4, [("read_code_context", {"p": 4})], [{"ok": True}])
        self.assertEqual(d4.state, ExplorationState.WIND_DOWN)
        self.assertEqual(len(fsm.filter_tools(schemas)), 1)

        # Real write-back with open items recovers from WIND_DOWN back to EXPLORING (1st recovery).
        d5 = fsm.observe_step(5, [("record_code_finding", {})], [{"ok": True}])
        self.assertEqual(d5.state, ExplorationState.EXPLORING)
        self.assertEqual(len(fsm.filter_tools(schemas)), 2)

        # Repeat idle reads -> second WIND_DOWN; recovery cap (1) is exhausted so write does not recover.
        for s in range(6, 10):
            d_idle = fsm.observe_step(s, [("read_code_context", {"p": s})], [{"ok": True}])
        self.assertEqual(d_idle.state, ExplorationState.WIND_DOWN)
        d10 = fsm.observe_step(10, [("record_code_finding", {})], [{"ok": True}])
        self.assertEqual(d10.state, ExplorationState.WIND_DOWN)
        d11 = fsm.observe_step(11, [("update_plan", {})], [{"ok": True}])
        self.assertTrue(d11.should_stop)
        self.assertEqual(d11.state, ExplorationState.CONVERGED)

        # Pure spinning (repeated identical read with zero new info) triggers fast WIND_DOWN.
        pad2 = AgentScratchpad()
        pad2.replace([PlanItem("S1", "Spin", "in_progress")], active_id="S1")
        fsm2 = ExplorationFSM(
            pad2,
            config=ExplorationFSMConfig(
                no_new_info_wind_down_steps=2,
                wind_down_idle_steps=30,
                checkpoint_idle_steps=0,
                same_item_dup_read_threshold=99,
            ),
        )
        fsm2.observe_step(1, [("read_code_context", {"p": "same"})], [{"ok": True}])
        fsm2.observe_step(2, [("read_code_context", {"p": "same"})], [{"ok": True}])
        d_spin = fsm2.observe_step(3, [("read_code_context", {"p": "same"})], [{"ok": True}])
        self.assertEqual(d_spin.state, ExplorationState.WIND_DOWN)
        self.assertEqual(fsm2.transitions[-1].reason, "no_new_info")


class TestHarnessFSMIntegration(unittest.TestCase):
    def test_harness_wind_down_narrows_tools_and_converges_gracefully(self) -> None:
        pad = AgentScratchpad()
        cfg = ExplorationFSMConfig(
            unfocused_step_threshold=1,
            wind_down_idle_steps=2,
            wind_down_window_steps=2,
        )
        fsm = ExplorationFSM(pad, config=cfg)
        llm = ScriptedLLMClient(
            [
                {
                    "content": "",
                    "tool_calls": [
                        {"id": "c1", "function": {"name": "read_code_context", "arguments": "{}"}}
                    ],
                },
                {
                    "content": "",
                    "tool_calls": [
                        {"id": "c2", "function": {"name": "read_code_context", "arguments": "{}"}}
                    ],
                },
                {
                    "content": "",
                    "tool_calls": [
                        {"id": "c3", "function": {"name": "record_code_finding", "arguments": "{}"}}
                    ],
                },
                {
                    "content": "wrapping up",
                    "tool_calls": [
                        {"id": "c4", "function": {"name": "record_code_finding", "arguments": "{}"}}
                    ],
                },
            ]
        )
        harness = AgentHarness(
            llm,
            [
                _DummyTool("read_code_context"),
                _DummyTool("record_code_finding"),
                UpdatePlanTool(pad, RegexRedactor()),
            ],
            budget=AgentBudget(max_steps=10),
            scratchpad=pad,
            exploration_fsm=fsm,
        )
        result = harness.run("sys", "usr")
        self.assertEqual(result.termination_reason, TerminationReason.FSM_CONVERGED)
        self.assertEqual(result.termination_detail, "fsm_converged")
        self.assertTrue(result.fsm_transitions)

        # Turn 2 saw [FSM:UNFOCUSED] appended to the last tool message.
        self.assertIn("[FSM:UNFOCUSED]", str(llm.recorded_messages[1][-1]["content"]))
        # Turn 3 (after WIND_DOWN started) only received persistent write/plan tools.
        turn3_tools = {t["function"]["name"] for t in (llm.recorded_tools[2] or [])}
        self.assertEqual(turn3_tools, {"record_code_finding", "update_plan"})

    def test_compaction_strips_fsm_notes_and_summary_persists_transitions(self) -> None:
        raw = '{"ok": true}\n[FSM:UNFOCUSED] Declare your current investigation goal.'
        self.assertEqual(strip_fsm_notes(raw), '{"ok": true}')

        messages: list[dict[str, Any]] = [
            {"role": "system", "content": "sys"},
            {"role": "user", "content": "usr"},
            {"role": "assistant", "content": ""},
            {"role": "tool", "tool_call_id": "1", "name": "record_code_finding", "content": '{"ok": true}'},
            {"role": "assistant", "content": ""},
            {"role": "tool", "tool_call_id": "2", "name": "read_code_context", "content": '{"ok": true}'},
        ]
        self.assertTrue(append_note_to_last_tool_message(messages[:4], "[FSM:STALLED] test"))
        self.assertIn("[FSM:STALLED]", messages[3]["content"])

        compacted = _compact_tool_messages(
            messages,
            keep_recent=1,
            max_context_tokens=100,
            force=True,
        )
        self.assertNotIn("[FSM:STALLED]", compacted[3]["content"])
        self.assertEqual(compacted[3]["content"], '{"ok": true}')

        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            status = WorkspaceStatus(project_id="proj-fsm", workspace_name="fsm-ws")
            res = AgentRunResult(
                final_answer="done",
                steps_used=3,
                tool_calls_used=3,
                tokens_used=50,
                audit_log=(),
                termination_reason=TerminationReason.FSM_CONVERGED,
                termination_detail="fsm_converged",
                fsm_transitions=(
                    {"step": 3, "from": "EXPLORING", "to": "CONVERGED", "reason": "all_terminal"},
                ),
            )
            run_dir = save_run_audit(
                ws,
                status=status,
                chains=[],
                agent_runs={"wallbreaker:stage3": res},
                run_id="fsm-test-run",
            )
            summary = json.loads((run_dir / "summary.json").read_text(encoding="utf-8"))
            self.assertEqual(summary["termination_reason"], "fsm_converged")
            self.assertEqual(
                summary["fsm_transitions"]["wallbreaker:stage3"][0]["to"],
                "CONVERGED",
            )

    def test_harness_mechanically_refuses_read_probe_tools_during_wind_down(self) -> None:
        read_calls = 0
        write_calls = 0

        class _CountingReadTool:
            name = "search_code"
            description = "Read-only search."
            input_schema: dict[str, Any] = {"type": "object", "properties": {"query": {"type": "string"}}}

            def execute(self, args: dict[str, Any]) -> dict[str, Any]:
                nonlocal read_calls
                read_calls += 1
                return {"matches": [args.get("query", "")]}

        class _CountingWriteTool:
            name = "record_gate_verdict"
            description = "Persist gate verdict."
            input_schema: dict[str, Any] = {"type": "object", "properties": {"gate_id": {"type": "string"}}}

            def execute(self, args: dict[str, Any]) -> dict[str, Any]:
                nonlocal write_calls
                write_calls += 1
                return {"recorded": True, "gate_id": args.get("gate_id", "")}

        scratchpad = AgentScratchpad()
        fsm = ExplorationFSM(
            scratchpad,
            config=ExplorationFSMConfig(
                checkpoint_idle_steps=1,
                wind_down_idle_steps=1,
                no_new_info_wind_down_steps=10,
                wind_down_window_steps=3,
            ),
        )
        llm = ScriptedLLMClient(
            [
                {
                    "content": "",
                    "tool_calls": [
                        {"id": "c1", "name": "search_code", "arguments": {"query": "a"}},
                    ],
                },
                {
                    "content": "",
                    "tool_calls": [
                        {"id": "c2", "name": "search_code", "arguments": {"query": "b"}},
                        {"id": "c3", "name": "record_gate_verdict", "arguments": {"gate_id": "g1"}},
                    ],
                },
                {"content": "done", "tool_calls": []},
            ]
        )
        harness = AgentHarness(
            llm_client=llm,
            tools=[_CountingReadTool(), _CountingWriteTool()],
            budget=AgentBudget(max_steps=6, max_tool_calls=10, max_tokens=50000),
            redactor=RegexRedactor(),
            scratchpad=scratchpad,
            exploration_fsm=fsm,
        )
        res = harness.run("sys", "user", raise_on_budget=False)
        self.assertEqual(read_calls, 1)
        self.assertEqual(write_calls, 1)
        refused = [r for r in res.audit_log if r.step == 2 and r.tool_name == "search_code"]
        self.assertEqual(len(refused), 1)
        self.assertIn("WIND_DOWN active", str(refused[0].result_summary))


class TestSoftConvergenceAndExtensions(unittest.TestCase):
    def test_partial_read_grants_bounded_wind_down_grace(self) -> None:
        pad = AgentScratchpad()
        pad.replace(
            [PlanItem(item_id="H1", intent_type="auth_bypass", title="Read base", status="in_progress")],
            active_id="H1",
        )
        cfg = ExplorationFSMConfig(
            wind_down_idle_steps=2,
            no_new_info_wind_down_steps=20,
            max_wind_down_delay_steps=2,
            checkpoint_idle_steps=0,
        )
        fsm = ExplorationFSM(pad, config=cfg)

        # Step 1: partial read (idle=1)
        d1 = fsm.observe_step(
            1,
            [("read_code_context", {"path": "Base.java", "start_line": 1, "end_line": 80})],
            [{"path": "Base.java", "start_line": 1, "end_line": 80, "total_lines": 200, "remaining_range": "81-200"}],
        )
        self.assertEqual(d1.state, ExplorationState.EXPLORING)

        # Step 2: idle_hit triggers grace #1 instead of immediate WIND_DOWN
        d2 = fsm.observe_step(
            2,
            [("read_code_context", {"path": "Base.java", "start_line": 81, "end_line": 160})],
            [{"path": "Base.java", "start_line": 81, "end_line": 160, "total_lines": 200, "remaining_range": "161-200"}],
        )
        self.assertEqual(d2.state, ExplorationState.EXPLORING)
        self.assertIn("[FSM:HALF_READ_GRACE]", d2.injection_text)

        # Step 3: grace #2 (hard cap hit after this)
        d3 = fsm.observe_step(
            3,
            [("read_code_context", {"path": "Base.java", "start_line": 161, "end_line": 200})],
            [{"path": "Base.java", "start_line": 161, "end_line": 200, "total_lines": 200}],
        )
        self.assertEqual(d3.state, ExplorationState.WIND_DOWN)
        self.assertIn("[FSM:WIND_DOWN]", d3.injection_text)

    def test_new_file_extensions_hard_capped_at_six(self) -> None:
        pad = AgentScratchpad()
        pad.replace(
            [PlanItem(item_id="H1", intent_type="auth_bypass", title="Trace chain", status="in_progress")],
            active_id="H1",
        )
        cfg = ExplorationFSMConfig(
            intent_step_budgets=(("auth_bypass", 4),),
            new_file_extension_steps=2,
            max_item_extension_steps=6,
            wind_down_idle_steps=50,
            no_new_info_wind_down_steps=50,
            checkpoint_idle_steps=0,
        )
        fsm = ExplorationFSM(pad, config=cfg)

        # Open 6 distinct new files; extension must cap at 6 (effective budget = 4 + 6 = 10)
        for step in range(1, 10):
            fname = f"File{step}.java"
            d = fsm.observe_step(
                step,
                [("read_code_context", {"path": fname, "start_line": 1, "end_line": 40})],
                [{"path": fname, "start_line": 1, "end_line": 40, "total_lines": 40}],
            )
            self.assertEqual(d.state, ExplorationState.EXPLORING, f"Unexpected stall at step {step}")

        d10 = fsm.observe_step(
            10,
            [("read_code_context", {"path": "File10.java", "start_line": 1, "end_line": 40})],
            [{"path": "File10.java", "start_line": 1, "end_line": 40, "total_lines": 40}],
        )
        self.assertEqual(d10.state, ExplorationState.HYPOTHESIS_STALLED)
        self.assertIn("[FSM:STALLED]", d10.injection_text)

    def test_duplicate_reads_receive_zero_extension(self) -> None:
        pad = AgentScratchpad()
        pad.replace(
            [PlanItem(item_id="H1", intent_type="other", title="Spin", status="in_progress")],
            active_id="H1",
        )
        cfg = ExplorationFSMConfig(
            intent_step_budgets=(("other", 5),),
            same_item_dup_read_threshold=2,
            wind_down_idle_steps=50,
            no_new_info_wind_down_steps=50,
            checkpoint_idle_steps=0,
        )
        fsm = ExplorationFSM(pad, config=cfg)
        args = {"path": "Same.java", "start_line": 1, "end_line": 20}
        res = {"path": "Same.java", "start_line": 1, "end_line": 20, "total_lines": 20}
        fsm.observe_step(1, [("read_code_context", args)], [res])
        fsm.observe_step(2, [("read_code_context", args)], [res])
        d3 = fsm.observe_step(3, [("read_code_context", args)], [res])
        self.assertEqual(d3.state, ExplorationState.HYPOTHESIS_STALLED)
        self.assertIn("[FSM:STALLED]", d3.injection_text)


if __name__ == "__main__":
    unittest.main()
