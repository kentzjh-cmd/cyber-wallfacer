"""Regression tests for Round 5 pstack fixes: context compaction, auth tiers, Go scoping, tools."""

from __future__ import annotations

import json
import unittest
from typing import Any
from unittest import mock

from wallfacer.agentcore import AgentBudget, AgentHarness, ScriptedLLMClient
from wallfacer.agentcore.exploration_tools import GetWorkerTraceTool
from wallfacer.agentcore.probe_tools import PollSandboxProbesTool
from wallfacer.collectors.code_go import (
    _extract_go_route_records,
    _GroupScope,
    _seed_delegate_scopes,
)
from wallfacer.deduction.composition import _blocked
from wallfacer.deduction.context_brief import build_cross_layer_brief
from wallfacer.graph import SecurityGraph
from wallfacer.models import (
    AttackChain,
    ChainStatus,
    ControlGate,
    ControlLayer,
    Evidence,
    ExecutionObservation,
    GateVerdict,
    ObservationOutcome,
    VerificationLevel,
    VerificationTaskStatus,
)
from wallfacer.sandbox.probe_dispatcher import ProbeJob


class _StubTraceProvider:
    def __init__(self, traces: list[dict[str, Any]]) -> None:
        self._traces = traces

    def get_trace(
        self, intent_id: str, step_ids: list[str] | None = None
    ) -> list[dict[str, Any]]:
        if step_ids is None:
            return list(self._traces)
        wanted = set(step_ids)
        return [t for t in self._traces if str(t.get("step_id")) in wanted]


class _StubDispatcher:
    def __init__(self, jobs: list[ProbeJob]) -> None:
        self._jobs = jobs

    def poll(
        self,
        *,
        job_ids: list[str] | None = None,
        chain_id: str | None = None,
        timeout: float = 0.5,
        only_completed: bool = False,
    ) -> list[ProbeJob]:
        return list(self._jobs)

    def pending_count(self, *, chain_id: str | None = None) -> int:
        return 0


class PstackRound5Tests(unittest.TestCase):
    def test_composition_blocked_returns_bool(self) -> None:
        chain_blocked = AttackChain(
            chain_id="c1",
            target_node_id="tgt",
            path_node_ids=["a", "tgt"],
            project_id="p",
            gates=[
                ControlGate(
                    gate_id="g1",
                    layer=ControlLayer.WAF,
                    description="waf",
                    verdict=GateVerdict.BLOCKED,
                    verification_level=VerificationLevel.SANDBOX_CONFIRMED,
                    evidences=[Evidence(source="waf-sandbox", location="rule:942100", summary="blocked")],
                )
            ],
        )
        chain_open = AttackChain(
            chain_id="c2",
            target_node_id="tgt",
            path_node_ids=["a", "tgt"],
            project_id="p",
            status=ChainStatus.NEEDS_SANDBOX_CHECK,
        )
        self.assertIs(_blocked(chain_blocked), True)
        self.assertIs(_blocked(chain_open), False)

    def test_get_worker_trace_paginates_and_caps_limit(self) -> None:
        traces = [{"step_id": f"s{i}", "output": f"out-{i}"} for i in range(60)]
        tool = GetWorkerTraceTool(_StubTraceProvider(traces))

        page1 = tool.execute({"intent_id": "i1"})
        self.assertEqual(page1["total"], 60)
        self.assertEqual(page1["offset"], 0)
        self.assertEqual(page1["count"], 20)
        self.assertTrue(page1["truncated"])
        self.assertEqual(page1["next_offset"], 20)

        capped = tool.execute({"intent_id": "i1", "limit": 999, "offset": 5})
        self.assertEqual(capped["count"], 50)
        self.assertEqual(capped["offset"], 5)
        self.assertTrue(capped["truncated"])
        self.assertEqual(capped["next_offset"], 55)

        tail = tool.execute({"intent_id": "i1", "limit": 20, "offset": 55})
        self.assertEqual(tail["count"], 5)
        self.assertFalse(tail["truncated"])
        self.assertNotIn("next_offset", tail)

    def test_poll_sandbox_probes_warns_on_unpersisted_terminal_results(self) -> None:
        obs = ExecutionObservation(
            task_id="t1",
            chain_id="c1",
            gate_id="gate-waf",
            outcome=ObservationOutcome.TRIGGERED,
        )
        job = ProbeJob(
            job_id="job-1",
            task_id="t1",
            chain_id="c1",
            gate_id="gate-waf",
            status=VerificationTaskStatus.COMPLETED,
            observation=obs,
        )
        store = SecurityGraph()
        tool = PollSandboxProbesTool(
            dispatcher=_StubDispatcher([job]),
            store=store,
            project_id="p",
        )
        res = tool.execute({"persist_to_graph": False})
        self.assertEqual(res["unpersisted_terminal_count"], 1)
        self.assertIn("persist_to_graph=true", res["hint"])
        self.assertEqual(res["persisted_chains"], [])

        res_persist = tool.execute({"persist_to_graph": True, "include_delivered": True})
        self.assertNotIn("unpersisted_terminal_count", res_persist)
        self.assertNotIn("hint", res_persist)

    def test_go_chi_route_records_start_line_and_blocks_cross_pkg_delegate_leak(self) -> None:
        src = "\n".join(
            [
                "package main",
                "func routes() {",
                "  r := chi.NewRouter()",
                '  r.Get("/top", topHandler)',
                '  r.Route("/api", func(r chi.Router) {',
                '    r.Get("/items", listItems)',
                "  })",
                "}",
            ]
        )
        records = _extract_go_route_records(src, "routes.go")
        by_path = {rec.route.path: rec for rec in records}
        self.assertIn("/top", by_path)
        self.assertIn("/api/items", by_path)

        # Cross-package fallback ("", fn_name) must not leak into named packages.
        delegate_src = "package admin\nfunc Register(r chi.Router) {}\n"
        main_src = "package main\nfunc Register(r chi.Router) {}\n"
        anon_bindings = {("", "Register"): _GroupScope(prefix="/anon", middlewares=("auth",))}
        self.assertEqual(_seed_delegate_scopes(delegate_src, anon_bindings), {})
        self.assertEqual(_seed_delegate_scopes(main_src, anon_bindings), {})

        # Same-package binding ("main", "Register") matches only package main.
        main_bindings = {("main", "Register"): _GroupScope(prefix="/v1", middlewares=("auth",))}
        self.assertEqual(_seed_delegate_scopes(delegate_src, main_bindings), {})
        seeded = _seed_delegate_scopes(main_src, main_bindings)
        self.assertIn("r", seeded)
        self.assertEqual(seeded["r"][0].prefix, "/v1")

    def test_harness_caps_default_l1_soft_trigger_without_affecting_explicit_budget(self) -> None:
        class _InferredClient(ScriptedLLMClient):
            context_window = 400_000
            _explicit_context_window = False

        class _ExplicitClient(ScriptedLLMClient):
            context_window = 400_000
            _explicit_context_window = True

        class _BigTool:
            name = "read_code_context"
            description = "read"
            input_schema = {"type": "object", "properties": {}}

            def execute(self, args: dict[str, object]) -> dict[str, object]:
                return {"path": "app.py", "snippet": "X" * 3000}

        def _script() -> list[dict[str, Any]]:
            return [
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
                {"content": "done"},
            ]

        with mock.patch("wallfacer.agentcore.harness.DEFAULT_L1_COMPACT_TOKENS", 1000):
            inferred = _InferredClient(_script())
            AgentHarness(
                llm_client=inferred,
                tools=[_BigTool()],
                budget=AgentBudget(),
                compact_keep_recent_tools=1,
            ).run("sys", "usr")
            t3_inferred = [m for m in inferred.recorded_messages[2] if m.get("role") == "tool"]
            self.assertIn("[compacted earlier tool result: read_code_context", t3_inferred[0]["content"])
            self.assertNotIn("[compacted earlier tool result:", t3_inferred[1]["content"])

            explicit_client = _ExplicitClient(_script())
            AgentHarness(
                llm_client=explicit_client,
                tools=[_BigTool()],
                budget=AgentBudget(),
                compact_keep_recent_tools=1,
            ).run("sys", "usr")
            t3_explicit = [m for m in explicit_client.recorded_messages[2] if m.get("role") == "tool"]
            self.assertNotIn("[compacted earlier tool result:", t3_explicit[0]["content"])

            explicit_budget = _InferredClient(_script())
            AgentHarness(
                llm_client=explicit_budget,
                tools=[_BigTool()],
                budget=AgentBudget(max_context_tokens=200_000),
                compact_keep_recent_tools=1,
            ).run("sys", "usr")
            t3_budget = [m for m in explicit_budget.recorded_messages[2] if m.get("role") == "tool"]
            self.assertNotIn("[compacted earlier tool result:", t3_budget[0]["content"])

    def test_context_brief_uses_explicit_auth_profile_tiers_for_parity(self) -> None:
        store = SecurityGraph()
        auth_matrix = {
            "results": [
                {"path": "/api/config", "role": "staff", "status": 200, "verdict": "ALLOWED"},
                {"path": "/api/config", "role": "nonadmin", "status": 200, "verdict": "ALLOWED"},
            ],
            "role_login_status": {"staff": "ok", "nonadmin": "ok"},
        }
        auth_profiles = {
            "staff": {"tier": "privileged"},
            "nonadmin": {"tier": "low_priv"},
        }
        brief = build_cross_layer_brief(
            store,
            project_id="default",
            auth_matrix=auth_matrix,
            auth_profiles=auth_profiles,
        )
        self.assertEqual(len(brief.auth_matrix_anomalies), 1)
        anomaly = brief.auth_matrix_anomalies[0]
        self.assertEqual(anomaly["kind"], "cross_role_parity")
        self.assertEqual(anomaly["admin_roles"], ["staff"])
        self.assertEqual(anomaly["non_admin_roles"], ["nonadmin"])
        self.assertIn("staff", json.dumps(anomaly))


if __name__ == "__main__":
    unittest.main()
