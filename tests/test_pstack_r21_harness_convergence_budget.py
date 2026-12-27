"""Regression tests for pstack Round 21: proportional call-budget convergence & final synthesis turn."""

from __future__ import annotations

import unittest
from typing import Any

from wallfacer.agentcore import AgentBudget, AgentGuardrailError, AgentHarness, TerminationReason
from wallfacer.deduction.code_audit import DEFAULT_CODE_AUDIT_BUDGET


class _DummyReadTool:
    name = "read_code_context"
    description = "Dummy read tool"
    input_schema: dict[str, Any] = {"type": "object", "properties": {}}
    parallel_safe = True

    def execute(self, arguments: dict[str, Any]) -> dict[str, Any]:
        return {"ok": True}


class _RecordingToolsLLM:
    def __init__(self, responses: list[dict[str, Any]]) -> None:
        self._responses = list(responses)
        self.recorded_messages: list[list[dict[str, Any]]] = []
        self.recorded_tools: list[Any] = []

    def complete(
        self,
        messages: list[dict[str, Any]],
        tools: Any = None,
    ) -> dict[str, Any]:
        self.recorded_messages.append(list(messages))
        self.recorded_tools.append(tools)
        if not self._responses:
            return {"content": "done", "tool_calls": [], "usage": {"total_tokens": 1}}
        return self._responses.pop(0)


class TestHarnessProportionalConvergence(unittest.TestCase):
    def test_default_code_audit_budget_has_300_tool_calls(self) -> None:
        self.assertEqual(DEFAULT_CODE_AUDIT_BUDGET.max_tool_calls, 300)

    def test_proportional_three_tier_call_warnings_on_300_call_budget(self) -> None:
        # 50 steps * 6 calls/step = 300 calls. Thresholds: warn=75, urgent=36, final=12.
        responses: list[dict[str, Any]] = []
        for step in range(49):
            responses.append(
                {
                    "content": "",
                    "tool_calls": [
                        {"id": f"s{step}c{j}", "name": "read_code_context", "arguments": {}}
                        for j in range(6)
                    ],
                    "usage": {"total_tokens": 10},
                }
            )
        responses.append({"content": "final summary", "tool_calls": [], "usage": {"total_tokens": 5}})

        llm = _RecordingToolsLLM(responses)
        harness = AgentHarness(
            llm_client=llm,
            tools=[_DummyReadTool()],  # type: ignore[list-item]
            budget=AgentBudget(max_steps=100, max_tool_calls=300, max_tokens=None),
            readonly_nudge_steps=0,
            loop_detection_threshold=0,
            convergence_warning_steps=20,
        )
        res = harness.run_bounded("sys", "usr")
        self.assertEqual(res.termination_reason, TerminationReason.COMPLETED)

        final_msgs = [str(m.get("content") or "") for m in llm.recorded_messages[-1]]
        warns = [c for c in final_msgs if c.startswith("[Budget convergence] ")]
        urgents = [c for c in final_msgs if c.startswith("[Budget convergence URGENT] ")]
        finals = [c for c in final_msgs if c.startswith("[Budget convergence FINAL] ")]
        self.assertEqual(len(warns), 1)
        self.assertEqual(len(urgents), 1)
        self.assertEqual(len(finals), 1)

        # Verify warn fired well before 20 remaining calls (at 228 used => 72 remaining <= 75).
        warn_step = next(
            idx
            for idx, msgs in enumerate(llm.recorded_messages)
            if any(str(m.get("content") or "").startswith("[Budget convergence] ") for m in msgs)
        )
        self.assertLessEqual(warn_step, 40)

    def test_zero_remaining_calls_disables_tools_for_final_synthesis_turn(self) -> None:
        responses: list[dict[str, Any]] = [
            {
                "content": "",
                "tool_calls": [
                    {"id": f"c{i}", "name": "read_code_context", "arguments": {}}
                    for i in range(6)
                ],
                "usage": {"total_tokens": 10},
            }
            for _ in range(4)
        ]
        # 24 calls used out of 24; next turn must receive tools=None and FINAL notice.
        responses.append({"content": "synthesized cleanly", "tool_calls": [], "usage": {"total_tokens": 5}})

        llm = _RecordingToolsLLM(responses)
        harness = AgentHarness(
            llm_client=llm,
            tools=[_DummyReadTool()],  # type: ignore[list-item]
            budget=AgentBudget(max_steps=10, max_tool_calls=24, max_tokens=None),
            readonly_nudge_steps=0,
            loop_detection_threshold=0,
            convergence_warning_steps=20,
        )
        res = harness.run_bounded("sys", "usr")
        self.assertEqual(res.termination_reason, TerminationReason.COMPLETED)
        self.assertEqual(res.final_answer, "synthesized cleanly")
        self.assertIsNone(llm.recorded_tools[-1])
        self.assertTrue(
            any(
                "0 tool calls remain" in str(m.get("content") or "")
                for m in llm.recorded_messages[-1]
            )
        )

    def test_hard_call_budget_still_enforced_if_llm_ignores_tools_none(self) -> None:
        responses = [
            {
                "content": "",
                "tool_calls": [
                    {"id": "1", "name": "read_code_context", "arguments": {}},
                    {"id": "2", "name": "read_code_context", "arguments": {}},
                ],
                "usage": {"total_tokens": 10},
            }
        ]
        with self.assertRaises(AgentGuardrailError):
            AgentHarness(
                llm_client=_RecordingToolsLLM(responses),
                tools=[_DummyReadTool()],  # type: ignore[list-item]
                budget=AgentBudget(max_steps=5, max_tool_calls=1, max_tokens=None),
            ).run("sys", "usr", raise_on_budget=True)

        bounded = AgentHarness(
            llm_client=_RecordingToolsLLM(responses),
            tools=[_DummyReadTool()],  # type: ignore[list-item]
            budget=AgentBudget(max_steps=5, max_tool_calls=1, max_tokens=None),
        ).run_bounded("sys", "usr")
        self.assertEqual(bounded.termination_reason, TerminationReason.TRUNCATED_BUDGET)


if __name__ == "__main__":
    unittest.main()
