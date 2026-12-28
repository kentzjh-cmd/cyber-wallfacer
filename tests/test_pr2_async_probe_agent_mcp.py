"""PR 2 tests: single-agent AgentHarness + AsyncProbeDispatcher + MCP async probe tools."""

from __future__ import annotations

import os
import shutil
import tempfile
import threading
import time
import unittest
from pathlib import Path
from typing import Any

from wallfacer.agentcore import (
    AgentBudget,
    AgentGuardrailError,
    ScriptedLLMClient,
    TerminationReason,
)
from wallfacer.agentcore.graph_tools import RecordGateVerdictTool
from wallfacer.agentcore.probe_tools import (
    CancelChainProbesTool,
    PollSandboxProbesTool,
    SubmitSandboxProbeTool,
)
from wallfacer.cli.mcp import get_tool_family
from wallfacer.cli.mcp_server import TOOL_DEFINITIONS, WallfacerMcpServer
from wallfacer.deduction import WallbreakerAgentEngine, WallbreakerDeductionEngine
from wallfacer.graph import DeterministicEntityAligner, SecurityGraph
from wallfacer.models import (
    AttackChain,
    ChainStatus,
    ControlGate,
    ControlLayer,
    Evidence,
    ExecutionObservation,
    ExploitHypothesis,
    GateVerdict,
    KillChainStage,
    NodeType,
    ObservationOutcome,
    ProofOfClosureResult,
    RemediationOption,
    SandboxReplayResult,
    SandboxTier,
    SecurityNode,
    VerificationTask,
)
from wallfacer.sandbox import AsyncProbeDispatcher, LocalRuleSandbox
from wallfacer.workspace import LocalWorkspaceManager

_BENCHMARK_DIR = Path(__file__).resolve().parent.parent / "examples" / "orders-benchmark"


class _LiveTierStubSandbox:
    """Stub sandbox emitting L2_LIVE_HTTP observations to test sandbox_confirmed guardrails."""

    def __init__(self, *, blocked: bool = False) -> None:
        self.blocked = blocked

    def verify_gate(self, chain: AttackChain, gate: ControlGate) -> ControlGate:
        return gate

    def replay_chain(self, chain: AttackChain) -> SandboxReplayResult:
        return SandboxReplayResult(
            chain_id=chain.chain_id,
            gate_id="gate-p3-waf",
            probe_executed=True,
            waf_blocked=self.blocked,
            sink_triggered=not self.blocked,
            http_status=403 if self.blocked else 200,
            sandbox_tier=SandboxTier.LAB,
            evidences=(
                Evidence(
                    source="live-stub",
                    location="/api/orders",
                    summary="sandbox replay evidence",
                ),
            ),
        )

    def verify_closure(
        self,
        chain: AttackChain,
        remediation: RemediationOption,
    ) -> ProofOfClosureResult:
        return ProofOfClosureResult(
            chain_id=chain.chain_id,
            remediation=remediation,
            closed=True,
            control_passed=True,
        )


class _SlowCancellableSandbox(_LiveTierStubSandbox):
    def __init__(self, started: threading.Event) -> None:
        super().__init__()
        self._started = started

    def replay_task(
        self,
        chain: AttackChain,
        task: VerificationTask,
        cancel_event: threading.Event | None = None,
    ) -> ExecutionObservation:
        self._started.set()
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline:
            if cancel_event is not None and cancel_event.is_set():
                return AsyncProbeDispatcher.cancelled_observation(task)
            time.sleep(0.01)
        return ExecutionObservation(
            task_id=task.task_id,
            chain_id=chain.chain_id,
            gate_id=task.gate_id,
            outcome=ObservationOutcome.TRIGGERED,
            round_index=task.round_index,
            project_id=task.project_id,
        )


class AsyncProbeToolsAndGuardrailTests(unittest.TestCase):
    """Verify submit/poll/cancel tools enforce anti-hallucination guardrails on GraphStore."""

    def _seed_store(self) -> tuple[SecurityGraph, AttackChain]:
        store = SecurityGraph()
        chain = AttackChain(
            chain_id="demo:chain:1",
            target_node_id="sink-1",
            path_node_ids=["ep-1", "sink-1"],
            gates=[
                ControlGate(
                    gate_id="gate-p3-waf",
                    layer=ControlLayer.WAF,
                    stage=KillChainStage.WAF_BYPASS,
                    description="WAF SQLi check",
                    verdict=GateVerdict.UNKNOWN,
                )
            ],
            exploit_hypothesis=ExploitHypothesis(
                vuln_type="SQLi",
                vector="GET /api/orders",
                entry_point="/api/orders",
                minimal_payload="1' OR 1=1--",
            ),
            project_id="demo",
        )
        store.save_chain(chain)
        return store, chain

    def test_poll_unlocks_record_gate_verdict_guardrail(self) -> None:
        store, _ = self._seed_store()
        verified: dict[tuple[str, str], set[GateVerdict]] = {}
        verdict_tool = RecordGateVerdictTool(
            store, "demo", verified_sandbox_gates=verified
        )
        # Before polling any sandbox observation, sandbox_confirmed MUST be rejected.
        with self.assertRaises(AgentGuardrailError):
            verdict_tool.execute(
                {
                    "chain_id": "demo:chain:1",
                    "gate_id": "gate-p3-waf",
                    "layer": "waf",
                    "description": "WAF SQLi check",
                    "stage": "waf_bypass",
                    "verdict": "bypassed",
                    "verification_level": "sandbox_confirmed",
                    "evidences": [{"source": "sandbox", "location": "/api/orders", "summary": "ok"}],
                }
            )

        with AsyncProbeDispatcher(_LiveTierStubSandbox(blocked=False), max_workers=2) as disp:
            submit_tool = SubmitSandboxProbeTool(store, "demo", disp)
            poll_tool = PollSandboxProbesTool(
                store, "demo", disp, verified_sandbox_gates=verified
            )
            submitted = submit_tool.execute(
                {"chain_id": "demo:chain:1", "gate_id": "gate-p3-waf"}
            )
            polled = poll_tool.execute(
                {"job_ids": [submitted["job_id"]], "timeout": 3.0, "only_completed": True}
            )
            self.assertEqual(len(polled["jobs"]), 1)
            self.assertEqual(polled["jobs"][0]["observation"]["outcome"], "triggered")

        # After polling the matching observation, RecordGateVerdictTool accepts & persists it.
        recorded = verdict_tool.execute(
            {
                "chain_id": "demo:chain:1",
                "gate_id": "gate-p3-waf",
                "layer": "waf",
                "description": "WAF SQLi check",
                "stage": "waf_bypass",
                "verdict": "bypassed",
                "verification_level": "sandbox_confirmed",
                "evidences": [{"source": "live-stub", "location": "/api/orders", "summary": "ok"}],
            }
        )
        self.assertEqual(recorded["verdict"], "bypassed")
        self.assertEqual(recorded["chain_status"], ChainStatus.EXPLOITABLE.value)

    def test_cancel_chain_probes_stops_in_flight_job(self) -> None:
        store, _ = self._seed_store()
        started = threading.Event()
        with AsyncProbeDispatcher(_SlowCancellableSandbox(started), max_workers=2) as disp:
            submit_tool = SubmitSandboxProbeTool(store, "demo", disp)
            cancel_tool = CancelChainProbesTool(disp)
            submitted = submit_tool.execute(
                {"chain_id": "demo:chain:1", "gate_id": "gate-p3-waf"}
            )
            self.assertTrue(started.wait(timeout=2.0))
            res = cancel_tool.execute(
                {"chain_id": "demo:chain:1", "reason": "p1_mitigated"}
            )
            self.assertEqual(res["cancelled_count"], 1)
            self.assertEqual(res["cancelled_job_ids"], [submitted["job_id"]])

    def test_wallbreaker_agent_engine_has_zero_blackboard_dependency(self) -> None:
        agent_engine_src = (
            Path(__file__).resolve().parent.parent
            / "src"
            / "wallfacer"
            / "deduction"
            / "agent_engine.py"
        ).read_text(encoding="utf-8")
        self.assertNotIn("AsyncCollaborationCoordinator", agent_engine_src)
        self.assertNotIn("CollaborationBlackboard", agent_engine_src)

        manager = LocalWorkspaceManager()
        ws = manager.load_workspace(str(_BENCHMARK_DIR))
        graph = SecurityGraph()
        manager.sync_sources(ws, store=graph, persist=False)
        DeterministicEntityAligner().align(graph, project_id=ws.project_id)

        llm = ScriptedLLMClient(
            [
                {
                    "tool_calls": [
                        {
                            "id": "call-submit",
                            "name": "submit_sandbox_probe",
                            "arguments": {
                                "chain_id": "orders-benchmark:sink-sqli-orders:2",
                                "gate_id": "gate-p3-waf",
                                "hypothesis": {
                                    "vuln_type": "SQLi",
                                    "entry_point": "/api/v1/orders/export",
                                    "minimal_payload": '{"id":"1\\u0027 OR 1=1--"}',
                                },
                            },
                        }
                    ],
                },
                {
                    "tool_calls": [
                        {
                            "id": "call-poll",
                            "name": "poll_sandbox_probes",
                            "arguments": {
                                "chain_id": "orders-benchmark:sink-sqli-orders:2",
                                "timeout": 3.0,
                                "only_completed": True,
                                "persist_to_graph": True,
                            },
                        }
                    ],
                },
                {"content": "Verified async probe.", "tool_calls": []},
            ]
        )
        engine = WallbreakerAgentEngine(
            llm_client=llm,
            sandbox=LocalRuleSandbox(graph, project_id=ws.project_id),
            workspace_root=_BENCHMARK_DIR,
        )
        report = engine.deduce_with_report(graph, project_id=ws.project_id)
        statuses = {c.chain_id: c.status for c in report.chains}
        self.assertEqual(statuses["orders-benchmark:sink-sqli-orders:2"], ChainStatus.EXPLOITABLE)

    def test_agent_engine_skips_gateless_chains_and_preserves_budget_truncation(self) -> None:
        store = SecurityGraph()
        gateless = AttackChain(
            chain_id="demo:sink-1:no-route",
            target_node_id="sink-1",
            path_node_ids=[],
            gates=[],
            project_id="demo",
        )
        actionable = AttackChain(
            chain_id="demo:chain:actionable",
            target_node_id="sink-2",
            path_node_ids=["ep-1", "sink-2"],
            gates=[
                ControlGate(
                    gate_id="gate-p3-waf",
                    layer=ControlLayer.WAF,
                    stage=KillChainStage.WAF_BYPASS,
                    description="WAF check",
                    verdict=GateVerdict.UNKNOWN,
                )
            ],
            exploit_hypothesis=ExploitHypothesis(
                vuln_type="SQLi",
                vector="GET /api/orders",
                entry_point="/api/orders",
                minimal_payload="1' OR 1=1--",
            ),
            project_id="demo",
        )
        # First verify only-gateless chains skip the LLM entirely.
        noop_llm = ScriptedLLMClient([])
        noop_engine = WallbreakerAgentEngine(
            llm_client=noop_llm,
            sandbox=_LiveTierStubSandbox(),
        )
        noop_report = noop_engine.deduce_with_report(
            store, project_id="demo", initial_chains=[gateless]
        )
        self.assertEqual(noop_report.agent_runs, {})
        self.assertEqual(noop_report.termination_reason, TerminationReason.COMPLETED)

        # Next verify budget truncation preserves agent_runs, tokens, and detail.
        busy_llm = ScriptedLLMClient(
            [
                {
                    "tool_calls": [
                        {
                            "id": "call-1",
                            "name": "submit_sandbox_probe",
                            "arguments": {
                                "chain_id": "demo:chain:actionable",
                                "gate_id": "gate-p3-waf",
                            },
                        },
                        {
                            "id": "call-2",
                            "name": "submit_sandbox_probe",
                            "arguments": {
                                "chain_id": "demo:chain:actionable",
                                "gate_id": "gate-p3-waf",
                            },
                        },
                    ],
                    "usage": {"prompt_tokens": 120, "completion_tokens": 30, "total_tokens": 150},
                }
            ]
        )
        budgeted_engine = WallbreakerAgentEngine(
            llm_client=busy_llm,
            sandbox=_LiveTierStubSandbox(),
            budget=AgentBudget(max_steps=5, max_tool_calls=1),
        )
        report = budgeted_engine.deduce_with_report(
            store, project_id="demo", initial_chains=[gateless, actionable]
        )
        self.assertEqual(report.termination_reason, TerminationReason.TRUNCATED_BUDGET)
        self.assertIn("wallbreaker:stage3", report.agent_runs)
        self.assertEqual(report.agent_runs["wallbreaker:stage3"].tokens_used, 150)
        self.assertIn("tool-call budget exceeded", report.budget_exhausted_reason or "")
        # Confirm gateless noise chain was filtered out of the LLM prompt.
        seen_prompt = busy_llm.recorded_messages[0][1]["content"]
        self.assertIn("demo:chain:actionable", seen_prompt)
        self.assertNotIn("demo:sink-1:no-route", seen_prompt)


class McpAsyncProbeToolsTests(unittest.TestCase):
    """Verify MCP exposes and executes async sandbox probe tools over persistent snapshots."""

    def test_mcp_submit_poll_and_cancel_workflow(self) -> None:
        self.assertEqual(get_tool_family("wallfacer_submit_sandbox_probe"), "converge")
        self.assertEqual(get_tool_family("wallfacer_poll_sandbox_probes"), "converge")
        self.assertEqual(get_tool_family("wallfacer_cancel_chain_probes"), "converge")

        with tempfile.TemporaryDirectory() as tmp:
            ws_dir = Path(tmp) / "orders-benchmark"
            shutil.copytree(
                _BENCHMARK_DIR,
                ws_dir,
                ignore=shutil.ignore_patterns("runs", ".env*", "graph_snapshot.json"),
            )
            server = WallfacerMcpServer()
            by_name = {t["name"]: t for t in TOOL_DEFINITIONS}
            self.assertIn("wallfacer_sandbox_probe", by_name)
            actions = set(by_name["wallfacer_sandbox_probe"]["inputSchema"]["properties"]["action"]["enum"])
            self.assertTrue({"submit", "poll", "cancel"}.issubset(actions))

            # Warmup & align graph first so chains exist
            manager = LocalWorkspaceManager()
            ws = manager.load_workspace(str(ws_dir))
            graph = SecurityGraph()
            manager.sync_sources(ws, store=graph, persist=False)
            DeterministicEntityAligner().align(graph, project_id=ws.project_id)
            for c in WallbreakerDeductionEngine().deduce_all_sinks(
                graph, project_id=ws.project_id
            ):
                graph.save_chain(c)
            from wallfacer.graph import default_graph_snapshot_path, save_graph_snapshot

            save_graph_snapshot(graph, default_graph_snapshot_path(ws_dir), project_id=ws.project_id)

            submitted = server.call_tool(
                "wallfacer_submit_sandbox_probe",
                {
                    "workspace": str(ws_dir),
                    "chain_id": "orders-benchmark:sink-sqli-orders:2",
                    "gate_id": "gate-p3-waf",
                    "hypothesis": {
                        "vuln_type": "SQLi",
                        "entry_point": "/api/v1/orders/export",
                        "minimal_payload": '{"id":"1\\u0027 OR 1=1--"}',
                    },
                },
            )
            self.assertTrue(submitted["job_id"].startswith("probe-"))

            polled = server.call_tool(
                "wallfacer_poll_sandbox_probes",
                {
                    "workspace": str(ws_dir),
                    "job_ids": [submitted["job_id"]],
                    "timeout": 3.0,
                    "only_completed": True,
                },
            )
            self.assertEqual(len(polled["jobs"]), 1)
            self.assertEqual(polled["jobs"][0]["status"], "completed")
            self.assertIn("orders-benchmark:sink-sqli-orders:2", polled["persisted_chains"])

            cancelled = server.call_tool(
                "wallfacer_cancel_chain_probes",
                {
                    "workspace": str(ws_dir),
                    "chain_id": "orders-benchmark:sink-sqli-orders:2",
                },
            )
            self.assertEqual(cancelled["cancelled_count"], 0)

    def test_cached_dispatcher_refreshes_sandbox_after_snapshot_change_and_closes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws_dir = Path(tmp) / "orders-benchmark"
            shutil.copytree(
                _BENCHMARK_DIR,
                ws_dir,
                ignore=shutil.ignore_patterns("runs", ".env*", "graph_snapshot.json"),
            )
            server = WallfacerMcpServer()
            try:
                manager = LocalWorkspaceManager()
                ws = manager.load_workspace(str(ws_dir))
                graph = SecurityGraph()
                manager.sync_sources(ws, store=graph, persist=False)
                DeterministicEntityAligner().align(graph, project_id=ws.project_id)
                for chain in WallbreakerDeductionEngine().deduce_all_sinks(
                    graph, project_id=ws.project_id
                ):
                    graph.save_chain(chain)
                from wallfacer.graph import (
                    default_graph_snapshot_path,
                    load_graph_snapshot,
                    save_graph_snapshot,
                )

                snap_path = default_graph_snapshot_path(ws_dir)
                save_graph_snapshot(graph, snap_path, project_id=ws.project_id)
                submit_args = {
                    "workspace": str(ws_dir),
                    "chain_id": "orders-benchmark:sink-sqli-orders:2",
                    "gate_id": "gate-p3-waf",
                    "hypothesis": {
                        "vuln_type": "SQLi",
                        "entry_point": "/api/v1/orders/export",
                        "minimal_payload": '{"id":"1\\u0027 OR 1=1--"}',
                    },
                }
                submitted = server.call_tool("wallfacer_submit_sandbox_probe", submit_args)
                server.call_tool(
                    "wallfacer_poll_sandbox_probes",
                    {
                        "workspace": str(ws_dir),
                        "job_ids": [submitted["job_id"]],
                        "timeout": 3.0,
                        "only_completed": True,
                    },
                )
                key = str(ws_dir)
                old_dispatcher = server._probe_dispatchers[key]
                old_sandbox = old_dispatcher.sandbox

                updated = load_graph_snapshot(snap_path, project_id=ws.project_id)
                updated.upsert_node(
                    SecurityNode(
                        node_id="node:probe-refresh",
                        node_type=NodeType.RUNTIME_OBSERVATION,
                        layer=ControlLayer.CODE,
                        name="probe refresh marker",
                        project_id=ws.project_id,
                    )
                )
                save_graph_snapshot(updated, snap_path, project_id=ws.project_id)
                new_mtime = snap_path.stat().st_mtime_ns + 1_000_000_000
                os.utime(snap_path, ns=(new_mtime, new_mtime))

                server.call_tool("wallfacer_submit_sandbox_probe", submit_args)
                new_dispatcher = server._probe_dispatchers[key]
                self.assertIs(new_dispatcher, old_dispatcher)
                self.assertIsNot(new_dispatcher.sandbox, old_sandbox)
                self.assertIsNotNone(
                    new_dispatcher.sandbox._store.get_node(
                        "node:probe-refresh", project_id=ws.project_id
                    )
                )
            finally:
                server.close()
            self.assertEqual(server._probe_dispatchers, {})

    def test_mcp_submit_finds_chains_from_prior_run_pipeline_with_chainless_snapshot(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws_dir = Path(tmp) / "orders-benchmark"
            shutil.copytree(
                _BENCHMARK_DIR,
                ws_dir,
                ignore=shutil.ignore_patterns("runs", ".env*", "graph_snapshot.json"),
            )
            server = WallfacerMcpServer()
            try:
                from wallfacer.graph import default_graph_snapshot_path, save_graph_snapshot

                # Write an agent-only chainless snapshot (matches real Dolibarr workspace layout).
                snap_path = default_graph_snapshot_path(ws_dir)
                empty_graph = SecurityGraph()
                empty_graph.upsert_node(
                    SecurityNode(
                        node_id="agent:note-1",
                        node_type=NodeType.INGRESS_ROUTE,
                        layer=ControlLayer.WAF,
                        name="agent anchored note",
                        project_id="orders-benchmark",
                    )
                )
                save_graph_snapshot(empty_graph, snap_path, project_id="orders-benchmark")

                pipeline_res = server.call_tool(
                    "wallfacer_run_pipeline",
                    {
                        "workspace": str(ws_dir),
                        "verify": False,
                        "save_run": False,
                    },
                )
                self.assertGreater(pipeline_res["chain_count"], 0)
                target_chain_id = pipeline_res["chains"][0]["chain_id"]
                gate_id = "gate-p3-waf"

                submitted = server.call_tool(
                    "wallfacer_submit_sandbox_probe",
                    {
                        "workspace": str(ws_dir),
                        "chain_id": target_chain_id,
                        "gate_id": gate_id,
                    },
                )
                self.assertTrue(submitted["job_id"].startswith("probe-"))
                cancelled = server.call_tool(
                    "wallfacer_cancel_chain_probes",
                    {"workspace": str(ws_dir), "chain_id": target_chain_id},
                )
                self.assertIn("cancelled_count", cancelled)
            finally:
                server.close()
            self.assertEqual(getattr(server, "_pipeline_stores", {}), {})


class _DummySandbox:
    """Minimal sandbox stub for AsyncProbeDispatcher tests."""

    def replay_task(self, chain: AttackChain, task: Any, cancel_event: Any = None) -> ExecutionObservation:
        _ = (chain, cancel_event)
        return ExecutionObservation(
            task_id=task.task_id,
            chain_id=task.chain_id,
            gate_id=task.gate_id,
            outcome=ObservationOutcome.BLOCKED,
            replay_result=SandboxReplayResult(
                chain_id=task.chain_id,
                gate_id=task.gate_id,
                waf_blocked=True,
                sink_triggered=False,
                http_status=403,
                probe_executed=True,
                sandbox_tier=SandboxTier.LAB,
            ),
            evidences=(
                Evidence(
                    source="live-target-probe:waf",
                    location="http://127.0.0.1:18080/test",
                    summary="blocked 403",
                ),
            ),
            project_id=task.project_id,
        )


class Stage3PromptBoundsTests(unittest.TestCase):
    """Regression tests for this domain."""

    def test_stage3_prompt_bounds_chain_count(self) -> None:
        chains = [
            AttackChain(
                chain_id=f"p:sink:{i}",
                target_node_id=f"sink:{i}",
                anchor_node_id=f"sink:{i}",
                path_node_ids=["entry", f"sink:{i}"],
                gates=[
                    ControlGate(
                        gate_id="gate-p3-waf",
                        layer=ControlLayer.WAF,
                        stage=KillChainStage.WAF_BYPASS,
                        description="test",
                        verdict=GateVerdict.UNKNOWN,
                        evidences=[Evidence(source="t", location="l", summary="s")],
                    )
                ],
                project_id="p",
            )
            for i in range(60)
        ]
        prompt = WallbreakerAgentEngine._build_stage3_prompt(
            "p", chains, max_prompt_chains=10
        )
        self.assertIn("showing top 10 prioritized chains; 50 additional chain(s) omitted", prompt)
        self.assertIn("query_graph", prompt)


class SubmitProbeStageEnumTests(unittest.TestCase):
    """Regression tests for this domain."""

    def test_submit_sandbox_probe_stage_enum(self) -> None:
        props = SubmitSandboxProbeTool.input_schema["properties"]
        self.assertEqual(props["stage"]["enum"], [e.value for e in KillChainStage])


class PollProbeDedupTests(unittest.TestCase):
    """Regression tests for this domain."""

    def test_poll_sandbox_probes_deduplicates_delivered_terminal_jobs(self) -> None:
        store = SecurityGraph()
        chain = AttackChain(
            chain_id="p:c:poll",
            target_node_id="sink:1",
            anchor_node_id="sink:1",
            path_node_ids=["ep:1", "sink:1"],
            project_id="p",
            exploit_hypothesis=ExploitHypothesis("SQLi", "HTTP", "/test", "1'"),
            status=ChainStatus.NEEDS_SANDBOX_CHECK,
        )
        store.save_chain(chain)
        verified: dict[tuple[str, str], set[GateVerdict]] = {}
        with AsyncProbeDispatcher(_DummySandbox(), max_workers=2) as dispatcher:  # type: ignore[arg-type]
            submit_tool = SubmitSandboxProbeTool(store, "p", dispatcher)
            poll_tool = PollSandboxProbesTool(store, "p", dispatcher, verified_sandbox_gates=verified)

            self.assertIn("waf_bypass", submit_tool.input_schema["properties"]["stage"]["description"])
            sub = submit_tool.execute({"chain_id": "p:c:poll", "gate_id": "gate-p3-waf"})
            job_id = sub["job_id"]

            first = poll_tool.execute({"timeout": 5.0})
            self.assertEqual(len(first["jobs"]), 1)
            self.assertEqual(first["jobs"][0]["job_id"], job_id)

            # Second poll without job_ids skips already-delivered terminal job
            second = poll_tool.execute({"timeout": 0.1})
            self.assertEqual(second["jobs"], [])

            # Explicit job_ids or include_delivered=True still retrieves it
            explicit = poll_tool.execute({"job_ids": [job_id], "timeout": 0.1})
            self.assertEqual(len(explicit["jobs"]), 1)
            reinclude = poll_tool.execute({"include_delivered": True, "timeout": 0.1})
            self.assertEqual(len(reinclude["jobs"]), 1)


if __name__ == "__main__":
    unittest.main()
