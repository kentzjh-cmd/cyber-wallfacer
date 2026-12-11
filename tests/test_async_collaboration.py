"""Unit and integration tests for Blackboard + Async Dual-Agent Collaboration."""

from __future__ import annotations

import contextlib
import io
import json
import threading
import time
import unittest
import urllib.request
from pathlib import Path
from typing import Any

from wallfacer.agentcore import (
    AgentGuardrailError,
    ScriptedLLMClient,
    ToolInputError,
    build_strategist_tools,
)
from wallfacer.cli import main as cli_main
from wallfacer.deduction import (
    AsyncCollaborationCoordinator,
    CollaborationBlackboard,
    DeterministicStrategist,
    VerificationExecutorAgent,
)
from wallfacer.graph import DeterministicEntityAligner, SecurityGraph
from wallfacer.models import (
    AttackChain,
    ChainStatus,
    CollaborationBudget,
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
    RelationType,
    RemediationOption,
    SandboxReplayResult,
    SecurityEdge,
    SecurityNode,
    VerificationLevel,
    VerificationTask,
    VerificationTaskKind,
    VerificationTaskStatus,
)
from wallfacer.sandbox import LocalRuleSandbox
from wallfacer.web import WebServerConfig, WorkbenchState, create_workbench_server
from wallfacer.workspace import LocalWorkspaceManager

_BENCHMARK_DIR = Path(__file__).resolve().parent.parent / "examples" / "orders-benchmark"


def _http_json(url: str, method: str = "GET", payload: dict[str, Any] | None = None) -> tuple[int, dict[str, Any]]:
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    headers = {"Content-Type": "application/json"} if payload is not None else {}
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    with urllib.request.urlopen(req, timeout=5.0) as resp:
        return resp.status, json.loads(resp.read().decode("utf-8"))


class _BarrierConcurrencySandbox:
    """Thread-safe mock sandbox proving true concurrent execution & early strategist wakeup."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.in_flight = 0
        self.max_in_flight = 0
        self.slow_started = 0
        self.slow_completed = 0
        self.both_slow_started = threading.Event()
        self.release_slow = threading.Event()

    def replay_task(self, chain: AttackChain, task: VerificationTask) -> ExecutionObservation:
        is_slow = chain.chain_id != "chain-fast"
        with self._lock:
            self.in_flight += 1
            self.max_in_flight = max(self.max_in_flight, self.in_flight)
            if is_slow:
                self.slow_started += 1
                if self.slow_started >= 2:
                    self.both_slow_started.set()
        try:
            if is_slow:
                self.release_slow.wait(timeout=5.0)
            else:
                self.both_slow_started.wait(timeout=5.0)
            return ExecutionObservation(
                task_id=task.task_id,
                chain_id=chain.chain_id,
                gate_id=task.gate_id,
                outcome=ObservationOutcome.BLOCKED,
                runtime_artifacts={"http_status": 403, "matched_rule_ids": ["942100"]},
                evidences=(
                    Evidence(
                        source="barrier-sandbox",
                        location=f"rule:942100:{chain.chain_id}",
                        summary=f"Blocked {chain.chain_id}",
                    ),
                ),
                round_index=task.round_index,
                project_id=task.project_id,
            )
        finally:
            with self._lock:
                self.in_flight -= 1
                if is_slow:
                    self.slow_completed += 1

    def verify_gate(self, chain: AttackChain, gate: ControlGate) -> ControlGate:
        return gate

    def replay_chain(self, chain: AttackChain) -> SandboxReplayResult:
        return SandboxReplayResult(chain.chain_id, "gate-p3-waf", True, False, 403)

    def verify_closure(
        self, chain: AttackChain, remediation: RemediationOption
    ) -> ProofOfClosureResult:
        return ProofOfClosureResult(chain.chain_id, remediation, True)


class _ConcurrencyObservingLLM:
    """Wrapper over ScriptedLLMClient triggering an unblocking barrier during reaction turn."""

    def __init__(self, responses: list[dict[str, Any]], sandbox: _BarrierConcurrencySandbox) -> None:
        self._inner = ScriptedLLMClient(responses)
        self._sandbox = sandbox
        self.slow_still_in_flight_during_react = False

    def complete(
        self,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        joined = "\n".join(str(m.get("content") or "") for m in messages)
        if '"phase": "observation_reaction"' in joined:
            with self._sandbox._lock:
                if self._sandbox.slow_started >= 2 and self._sandbox.slow_completed == 0:
                    self.slow_still_in_flight_during_react = True
            self._sandbox.release_slow.set()
        return self._inner.complete(messages, tools=tools)


class _PriorityPruningSandbox:
    """Mock sandbox returning BLOCKED on P2 and tracking whether P3 was ever invoked."""

    def __init__(self) -> None:
        self.executed_gate_ids: list[str] = []

    def replay_task(self, chain: AttackChain, task: VerificationTask) -> ExecutionObservation:
        self.executed_gate_ids.append(task.gate_id)
        return ExecutionObservation(
            task_id=task.task_id,
            chain_id=chain.chain_id,
            gate_id=task.gate_id,
            outcome=ObservationOutcome.BLOCKED,
            runtime_artifacts={"http_status": 403},
            evidences=(
                Evidence(
                    source="priority-sandbox",
                    location=task.gate_id,
                    summary=f"{task.gate_id} enforced block",
                ),
            ),
            round_index=task.round_index,
            project_id=task.project_id,
        )

    def verify_gate(self, chain: AttackChain, gate: ControlGate) -> ControlGate:
        return gate

    def replay_chain(self, chain: AttackChain) -> SandboxReplayResult:
        return SandboxReplayResult(chain.chain_id, "gate-p2-priv", True, False, 403)

    def verify_closure(
        self, chain: AttackChain, remediation: RemediationOption
    ) -> ProofOfClosureResult:
        return ProofOfClosureResult(chain.chain_id, remediation, True)


class _InconclusiveSandbox:
    """Mock sandbox consistently returning INCONCLUSIVE outcomes."""

    def __init__(self) -> None:
        self.calls = 0

    def replay_task(self, chain: AttackChain, task: VerificationTask) -> ExecutionObservation:
        self.calls += 1
        return ExecutionObservation(
            task_id=task.task_id,
            chain_id=chain.chain_id,
            gate_id=task.gate_id,
            outcome=ObservationOutcome.INCONCLUSIVE,
            runtime_artifacts={"reason": "ambiguous_target_response"},
            evidences=(
                Evidence(
                    source="inconclusive-sandbox",
                    location=f"task:{task.task_id}",
                    summary="Target container returned ambiguous 502 status",
                ),
            ),
            round_index=task.round_index,
            project_id=task.project_id,
        )

    def verify_gate(self, chain: AttackChain, gate: ControlGate) -> ControlGate:
        return gate

    def replay_chain(self, chain: AttackChain) -> SandboxReplayResult:
        return SandboxReplayResult(chain.chain_id, "gate-p3-waf", False, False, 502)

    def verify_closure(
        self, chain: AttackChain, remediation: RemediationOption
    ) -> ProofOfClosureResult:
        return ProofOfClosureResult(chain.chain_id, remediation, False)


class _TransientFlakySandbox:
    """Mock sandbox raising TimeoutError once before succeeding locally."""

    def __init__(self) -> None:
        self.attempts = 0

    def replay_task(self, chain: AttackChain, task: VerificationTask) -> ExecutionObservation:
        self.attempts += 1
        if self.attempts == 1:
            raise TimeoutError("transient container startup timeout")
        return ExecutionObservation(
            task_id=task.task_id,
            chain_id=chain.chain_id,
            gate_id=task.gate_id,
            outcome=ObservationOutcome.TRIGGERED,
            runtime_artifacts={"http_status": 200, "sink_triggered": True},
            evidences=(
                Evidence(
                    source="flaky-sandbox",
                    location="app:/search",
                    summary="Recovered after transient retry; sink triggered",
                ),
            ),
            round_index=task.round_index,
            project_id=task.project_id,
        )

    def verify_gate(self, chain: AttackChain, gate: ControlGate) -> ControlGate:
        return gate

    def replay_chain(self, chain: AttackChain) -> SandboxReplayResult:
        return SandboxReplayResult(chain.chain_id, "gate-p3-waf", False, True, 200)

    def verify_closure(
        self, chain: AttackChain, remediation: RemediationOption
    ) -> ProofOfClosureResult:
        return ProofOfClosureResult(chain.chain_id, remediation, True)


class AsyncCollaborationTests(unittest.TestCase):
    def test_models_budget_validation_and_task_priority_defaults(self) -> None:
        t_p1 = VerificationTask("t1", "c1", "g1", stage=KillChainStage.LATERAL_MOVEMENT)
        t_p2 = VerificationTask("t2", "c1", "g2", stage=KillChainStage.PRIVILEGE_ESCALATION)
        t_p3 = VerificationTask("t3", "c1", "g3", stage=KillChainStage.WAF_BYPASS)
        self.assertEqual(t_p1.priority, 1)
        self.assertEqual(t_p2.priority, 2)
        self.assertEqual(t_p3.priority, 3)

        with self.assertRaises(ValueError):
            VerificationTask("bad", "c1", "g1", priority=0)
        with self.assertRaises(ValueError):
            VerificationTask("bad", "c1", "g1", round_index=0)
        with self.assertRaises(ValueError):
            CollaborationBudget(max_rounds_per_gate=0)
        with self.assertRaises(ValueError):
            CollaborationBudget(max_total_tasks=0)
        with self.assertRaises(ValueError):
            CollaborationBudget(max_concurrent_verifications=0)
        with self.assertRaises(ValueError):
            CollaborationBudget(max_consecutive_inconclusive=0)
        with self.assertRaises(ValueError):
            CollaborationBudget(max_wall_clock_seconds=0)

    def test_multi_round_waf_feedback_loop_and_p1_skip(self) -> None:
        manager = LocalWorkspaceManager()
        ws = manager.load_workspace(str(_BENCHMARK_DIR))
        graph = SecurityGraph()
        manager.sync_sources(ws, store=graph, persist=False)
        DeterministicEntityAligner().align(graph, project_id=ws.project_id)

        llm = ScriptedLLMClient(
            [
                # Initial planning: test plain SQLi payload first
                {
                    "content": "",
                    "tool_calls": [
                        {
                            "id": "call-init-1",
                            "name": "dispatch_verification_task",
                            "arguments": {
                                "chain_id": "orders-benchmark:sink-sqli-orders:2",
                                "gate_id": "gate-p3-waf",
                                "stage": "waf_bypass",
                                "hypothesis": {
                                    "vuln_type": "SQLi",
                                    "entry_point": "/api/v1/orders/export",
                                    "minimal_payload": "{\"id\":\"1' OR 1=1--\"}",
                                },
                                "rationale": "Baseline plain SQLi probe",
                            },
                        }
                    ],
                    "usage": {"total_tokens": 90},
                },
                {"content": "Dispatched Round 1 SQLi probe.", "tool_calls": [], "usage": {"total_tokens": 30}},
                # Observation reaction: Rule 942100 blocked Round 1 -> inspect WAF rules -> send Unicode bypass
                {
                    "content": "",
                    "tool_calls": [
                        {
                            "id": "call-react-1",
                            "name": "inspect_waf_rules",
                            "arguments": {"policy_id": "waf-orders"},
                        }
                    ],
                    "usage": {"total_tokens": 70},
                },
                {
                    "content": "",
                    "tool_calls": [
                        {
                            "id": "call-react-2",
                            "name": "dispatch_verification_task",
                            "arguments": {
                                "chain_id": "orders-benchmark:sink-sqli-orders:2",
                                "gate_id": "gate-p3-waf",
                                "stage": "waf_bypass",
                                "hypothesis": {
                                    "vuln_type": "SQLi",
                                    "entry_point": "/api/v1/orders/export",
                                    "minimal_payload": "{\"id\":\"1\\u0027 OR 1=1--\"}",
                                },
                                "rationale": "Rule 942100 lacks jsDecode/utf8toUnicode normalization",
                            },
                        }
                    ],
                    "usage": {"total_tokens": 110},
                },
                {"content": "Dispatched Round 2 Unicode bypass probe.", "tool_calls": [], "usage": {"total_tokens": 40}},
            ]
        )

        report = AsyncCollaborationCoordinator(
            store=graph,
            project_id=ws.project_id,
            sandbox=LocalRuleSandbox(graph, project_id=ws.project_id),
            llm_client=llm,
            workspace_root=_BENCHMARK_DIR,
        ).run_sync()

        self.assertEqual(report.errors, ())
        self.assertEqual(len(report.tasks), 2)
        self.assertEqual([t.round_index for t in report.tasks], [1, 2])
        self.assertEqual(len(report.observations), 2)
        self.assertEqual(
            [o.outcome for o in report.observations],
            [ObservationOutcome.BLOCKED, ObservationOutcome.TRIGGERED],
        )
        self.assertEqual(report.observations[0].runtime_artifacts["http_status"], 403)
        self.assertIn("942100", report.observations[0].runtime_artifacts["matched_rule_ids"])
        self.assertEqual(report.observations[1].runtime_artifacts["http_status"], 200)

        statuses = {c.chain_id: c.status for c in report.chains}
        self.assertEqual(statuses["orders-benchmark:sink-diag-cmd:pruned-p1"], ChainStatus.MITIGATED)
        self.assertEqual(statuses["orders-benchmark:sink-sqli-orders:1"], ChainStatus.EXPLOITABLE)
        self.assertEqual(statuses["orders-benchmark:sink-sqli-orders:2"], ChainStatus.EXPLOITABLE)

        chain2 = next(c for c in report.chains if c.chain_id == "orders-benchmark:sink-sqli-orders:2")
        waf_gate = next(g for g in chain2.gates if g.gate_id == "gate-p3-waf")
        self.assertEqual(waf_gate.verdict, GateVerdict.BYPASSED)
        # S5-3: LocalRuleSandbox (L0) MUST NOT emit SANDBOX_CONFIRMED.
        self.assertEqual(waf_gate.verification_level, VerificationLevel.STATIC_ANALYSIS)
        self.assertIn("strategist:initial", report.agent_runs)
        self.assertIn("strategist:react:1", report.agent_runs)

    def test_privilege_separation_and_anti_hallucination(self) -> None:
        graph = SecurityGraph()
        chain = AttackChain("c1", "sink-1", ["waf-1", "sink-1"])
        graph.save_chain(chain)
        blackboard = CollaborationBlackboard(store=graph, project_id="default")
        blackboard.register_chain(chain)

        tools = build_strategist_tools(blackboard, workspace_root=".")
        tool_map = {t.name: t for t in tools}
        self.assertNotIn("replay_in_sandbox", tool_map)
        self.assertNotIn("record_gate_verdict", tool_map)
        for expected in (
            "dispatch_verification_task",
            "cancel_chain_tasks",
            "record_verified_gate_verdict",
            "expand_chain_anchor",
        ):
            self.assertIn(expected, tool_map)

        verdict_tool = tool_map["record_verified_gate_verdict"]
        # 1. Rejects sandbox_confirmed without any ExecutionObservation
        with self.assertRaises(AgentGuardrailError):
            verdict_tool.execute(
                {
                    "chain_id": "c1",
                    "gate_id": "gate-p3-waf",
                    "layer": "waf",
                    "stage": "waf_bypass",
                    "verdict": "bypassed",
                    "verification_level": "sandbox_confirmed",
                    "description": "Hallucinated bypass",
                    "evidences": [{"source": "llm", "location": "guess", "summary": "fake"}],
                }
            )

        # 2. Record a BLOCKED observation and verify BYPASSED is rejected while BLOCKED is accepted
        task = blackboard.enqueue_task("c1", "gate-p3-waf", stage=KillChainStage.WAF_BYPASS)
        blackboard.record_observation(
            ExecutionObservation(
                task_id=task.task_id,
                chain_id="c1",
                gate_id="gate-p3-waf",
                outcome=ObservationOutcome.BLOCKED,
                evidences=(
                    Evidence(source="sandbox", location="coraza:942100", summary="403 Forbidden"),
                ),
            )
        )
        with self.assertRaises(AgentGuardrailError):
            verdict_tool.execute(
                {
                    "chain_id": "c1",
                    "gate_id": "gate-p3-waf",
                    "layer": "waf",
                    "stage": "waf_bypass",
                    "verdict": "bypassed",
                    "verification_level": "sandbox_confirmed",
                    "description": "Contradicts observation",
                    "evidences": [{"source": "llm", "location": "guess", "summary": "wrong"}],
                }
            )

        res = verdict_tool.execute(
            {
                "chain_id": "c1",
                "gate_id": "gate-p3-waf",
                "layer": "waf",
                "stage": "waf_bypass",
                "verdict": "blocked",
                "verification_level": "sandbox_confirmed",
                "description": "Confirmed blocked by Rule 942100",
                "evidences": [{"source": "strategist", "location": "obs", "summary": "Reviewed"}],
            }
        )
        self.assertEqual(res["verdict"], "blocked")
        self.assertEqual(res["chain_status"], ChainStatus.MITIGATED.value)
        self.assertEqual(res["evidence_count"], 2)

    def test_true_async_concurrency_and_early_strategist_reaction(self) -> None:
        graph = SecurityGraph()
        chains = [
            AttackChain(
                chain_id=cid,
                target_node_id=f"sink-{cid}",
                path_node_ids=[f"sink-{cid}"],
                gates=[
                    ControlGate(
                        gate_id="gate-p3-waf",
                        layer=ControlLayer.WAF,
                        description="Candidate WAF rules require sandbox replay",
                        stage=KillChainStage.WAF_BYPASS,
                        verdict=GateVerdict.PARTIAL,
                    )
                ],
                status=ChainStatus.NEEDS_SANDBOX_CHECK,
            )
            for cid in ("chain-fast", "chain-slow-1", "chain-slow-2")
        ]
        for c in chains:
            graph.save_chain(c)

        sandbox = _BarrierConcurrencySandbox()
        llm = _ConcurrencyObservingLLM(
            responses=[
                # initial planning: dispatch all 3 chains
                {
                    "content": "",
                    "tool_calls": [
                        {
                            "id": f"c-{idx}",
                            "name": "dispatch_verification_task",
                            "arguments": {
                                "chain_id": cid,
                                "gate_id": "gate-p3-waf",
                                "stage": "waf_bypass",
                            },
                        }
                        for idx, cid in enumerate(("chain-fast", "chain-slow-1", "chain-slow-2"), start=1)
                    ],
                    "usage": {"total_tokens": 80},
                },
                {"content": "Dispatched all 3 chains concurrently.", "tool_calls": [], "usage": {"total_tokens": 20}},
                # reaction turns after chain-fast finishes (and later slow chains, 1 or 2 turns)
                {"content": "Accepted early block.", "tool_calls": [], "usage": {"total_tokens": 20}},
                {"content": "Accepted slow block 1.", "tool_calls": [], "usage": {"total_tokens": 20}},
                {"content": "Accepted slow block 2.", "tool_calls": [], "usage": {"total_tokens": 20}},
            ],
            sandbox=sandbox,
        )

        report = AsyncCollaborationCoordinator(
            store=graph,
            sandbox=sandbox,
            llm_client=llm,
            budget=CollaborationBudget(max_concurrent_verifications=3, max_rounds_per_gate=2),
        ).run_sync(initial_chains=chains)

        self.assertEqual(report.errors, ())
        self.assertGreaterEqual(sandbox.max_in_flight, 2)
        self.assertTrue(llm.slow_still_in_flight_during_react)
        self.assertEqual(len(report.observations), 3)
        self.assertTrue(all(c.status == ChainStatus.MITIGATED for c in report.chains))

    def test_p1_p2_p3_async_early_cancellation(self) -> None:
        graph = SecurityGraph()
        chain = AttackChain(
            chain_id="chain-prune",
            target_node_id="sink-1",
            path_node_ids=["waf-1", "sink-1"],
            gates=[
                ControlGate(
                    gate_id="gate-p2-priv",
                    layer=ControlLayer.HOST,
                    description="Container privilege escalation control requires verification",
                    stage=KillChainStage.PRIVILEGE_ESCALATION,
                    verdict=GateVerdict.UNKNOWN,
                ),
                ControlGate(
                    gate_id="gate-p3-waf",
                    layer=ControlLayer.WAF,
                    description="WAF rules require sandbox replay",
                    stage=KillChainStage.WAF_BYPASS,
                    verdict=GateVerdict.PARTIAL,
                ),
            ],
            status=ChainStatus.NEEDS_SANDBOX_CHECK,
        )
        graph.save_chain(chain)

        sandbox = _PriorityPruningSandbox()
        report = AsyncCollaborationCoordinator(
            store=graph,
            sandbox=sandbox,
            llm_client=None,
            budget=CollaborationBudget(max_concurrent_verifications=1),
        ).run_sync(initial_chains=[chain])

        self.assertEqual(sandbox.executed_gate_ids, ["gate-p2-priv"])
        self.assertEqual(len(report.tasks), 2)
        self.assertEqual(len(report.cancelled_task_ids), 1)
        p3_task = next(t for t in report.tasks if t.gate_id == "gate-p3-waf")
        self.assertEqual(p3_task.status, VerificationTaskStatus.CANCELLED)
        self.assertEqual(report.chains[0].status, ChainStatus.MITIGATED)
        self.assertEqual(report.chains[0].broken_stage, KillChainStage.PRIVILEGE_ESCALATION)

    def test_anti_ping_pong_budgets_deferred_block_and_local_retry(self) -> None:
        # Part A: max_rounds_per_gate=2 blocks Round 3 with ToolInputError & auto-finalizes Round 2 BLOCKED
        graph_a = SecurityGraph()
        chain_a = AttackChain(
            chain_id="chain-rounds",
            target_node_id="sink-a",
            path_node_ids=["waf-a", "sink-a"],
            gates=[
                ControlGate(
                    gate_id="gate-p3-waf",
                    layer=ControlLayer.WAF,
                    description="WAF rules require sandbox replay",
                    stage=KillChainStage.WAF_BYPASS,
                    verdict=GateVerdict.PARTIAL,
                )
            ],
            status=ChainStatus.NEEDS_SANDBOX_CHECK,
        )
        graph_a.save_chain(chain_a)

        sandbox_a = _PriorityPruningSandbox()
        llm_a = ScriptedLLMClient(
            [
                # initial -> round 1
                {
                    "content": "",
                    "tool_calls": [
                        {
                            "id": "r1",
                            "name": "dispatch_verification_task",
                            "arguments": {"chain_id": "chain-rounds", "gate_id": "gate-p3-waf"},
                        }
                    ],
                    "usage": {"total_tokens": 20},
                },
                {"content": "Round 1 sent.", "tool_calls": [], "usage": {"total_tokens": 10}},
                # reaction 1 -> dispatch round 2 AND attempt illegal round 3 (recoverable ToolInputError)
                {
                    "content": "",
                    "tool_calls": [
                        {
                            "id": "r2",
                            "name": "dispatch_verification_task",
                            "arguments": {"chain_id": "chain-rounds", "gate_id": "gate-p3-waf"},
                        },
                        {
                            "id": "r3",
                            "name": "dispatch_verification_task",
                            "arguments": {"chain_id": "chain-rounds", "gate_id": "gate-p3-waf"},
                        },
                    ],
                    "usage": {"total_tokens": 30},
                },
                {"content": "Stopped at round budget.", "tool_calls": [], "usage": {"total_tokens": 10}},
            ]
        )
        report_a = AsyncCollaborationCoordinator(
            store=graph_a,
            sandbox=sandbox_a,
            llm_client=llm_a,
            budget=CollaborationBudget(max_rounds_per_gate=2),
        ).run_sync(initial_chains=[chain_a])

        self.assertEqual(report_a.errors, ())
        self.assertEqual(report_a.rounds_by_gate["chain-rounds::gate-p3-waf"], 2)
        self.assertIn("Per-gate round budget exhausted", report_a.agent_runs["strategist:react:1"].audit_log[1].result_summary)
        self.assertEqual(report_a.chains[0].status, ChainStatus.MITIGATED)
        # S5-3: LocalRuleSandbox (L0) MUST NOT emit SANDBOX_CONFIRMED.
        self.assertEqual(report_a.chains[0].verification_level, VerificationLevel.STATIC_ANALYSIS)

        # Also check ToolInputError directly on Blackboard round exhaustion
        bb_direct = CollaborationBlackboard(
            store=graph_a, budget=CollaborationBudget(max_rounds_per_gate=1)
        )
        bb_direct.register_chain(AttackChain("c-raw", "sink", ["sink"]))
        bb_direct.enqueue_task("c-raw", "g1")
        with self.assertRaises(ToolInputError):
            bb_direct.enqueue_task("c-raw", "g1")

        # Part B: max_consecutive_inconclusive=2 stops retrying INCONCLUSIVE
        graph_b = SecurityGraph()
        chain_b = AttackChain(
            chain_id="chain-inconc",
            target_node_id="sink-b",
            path_node_ids=["sink-b"],
            gates=[
                ControlGate(
                    gate_id="gate-p3-waf",
                    layer=ControlLayer.WAF,
                    description="WAF rules require verification",
                    stage=KillChainStage.WAF_BYPASS,
                    verdict=GateVerdict.UNKNOWN,
                )
            ],
            status=ChainStatus.NEEDS_SANDBOX_CHECK,
        )
        graph_b.save_chain(chain_b)
        sandbox_b = _InconclusiveSandbox()
        llm_b = ScriptedLLMClient(
            [
                {
                    "content": "",
                    "tool_calls": [
                        {
                            "id": "i1",
                            "name": "dispatch_verification_task",
                            "arguments": {"chain_id": "chain-inconc", "gate_id": "gate-p3-waf"},
                        }
                    ],
                    "usage": {"total_tokens": 20},
                },
                {"content": "Round 1 sent.", "tool_calls": [], "usage": {"total_tokens": 10}},
                {
                    "content": "",
                    "tool_calls": [
                        {
                            "id": "i2",
                            "name": "dispatch_verification_task",
                            "arguments": {"chain_id": "chain-inconc", "gate_id": "gate-p3-waf"},
                        }
                    ],
                    "usage": {"total_tokens": 20},
                },
                {"content": "Round 2 sent.", "tool_calls": [], "usage": {"total_tokens": 10}},
            ]
        )
        report_b = AsyncCollaborationCoordinator(
            store=graph_b,
            sandbox=sandbox_b,
            llm_client=llm_b,
            budget=CollaborationBudget(max_rounds_per_gate=5, max_consecutive_inconclusive=2),
        ).run_sync(initial_chains=[chain_b])

        self.assertEqual(sandbox_b.calls, 2)
        self.assertEqual(len(report_b.observations), 2)
        self.assertEqual(report_b.chains[0].gates[0].verdict, GateVerdict.UNKNOWN)
        self.assertEqual(report_b.chains[0].status, ChainStatus.NEEDS_SANDBOX_CHECK)

        # Part C: VerificationExecutorAgent local retry recovers from transient TimeoutError
        flaky_sandbox = _TransientFlakySandbox()
        executor = VerificationExecutorAgent(sandbox=flaky_sandbox, max_local_retries=1)
        obs = executor.execute_task(chain_b, VerificationTask("t-flaky", "chain-inconc", "gate-p3-waf"))
        self.assertEqual(flaky_sandbox.attempts, 2)
        self.assertEqual(obs.outcome, ObservationOutcome.TRIGGERED)

    def test_dynamic_anchor_expansion(self) -> None:
        graph = SecurityGraph()
        # Non-sink node topology: cont-1 exposes pivot path to jewel-1 without CODE_SINKs
        graph.upsert_node(
            SecurityNode(
                "net-ext",
                NodeType.NETWORK_ENTRY,
                ControlLayer.CLOUD,
                "internet",
                attributes={"public_exposed": True, "cidr": "0.0.0.0/0"},
            )
        )
        graph.upsert_node(
            SecurityNode(
                "waf-pivot",
                NodeType.WAF_POLICY,
                ControlLayer.WAF,
                "waf-pivot",
                attributes={"mode": "block"},
            )
        )
        graph.upsert_node(
            SecurityNode(
                "waf-rule:ssrf",
                NodeType.WAF_RULE,
                ControlLayer.WAF,
                "SecRule SSRF",
                attributes={"rule_id": "931100", "action": "deny", "tags": ["ssrf"]},
            )
        )
        graph.upsert_edge(SecurityEdge("waf-pivot", "waf-rule:ssrf", RelationType.HAS_RULE))
        graph.upsert_node(
            SecurityNode(
                "vuln-ssrf",
                NodeType.VULNERABILITY,
                ControlLayer.CODE,
                "Non-sink SSRF",
                attributes={"vuln_type": "SSRF"},
            )
        )
        graph.upsert_node(
            SecurityNode(
                "cont-1",
                NodeType.CONTAINER,
                ControlLayer.HOST,
                "app-container",
                attributes={"privileged": True, "egress_open": True},
            )
        )
        graph.upsert_node(
            SecurityNode("jewel-1", NodeType.CROWN_JEWEL, ControlLayer.CLOUD, "Customer DB")
        )
        graph.upsert_edge(SecurityEdge("net-ext", "waf-pivot", RelationType.ALLOWS_TRAFFIC))
        graph.upsert_edge(SecurityEdge("waf-pivot", "vuln-ssrf", RelationType.ALLOWS_TRAFFIC))
        graph.upsert_edge(SecurityEdge("cont-1", "vuln-ssrf", RelationType.HAS_VULNERABILITY))
        graph.upsert_edge(SecurityEdge("vuln-ssrf", "jewel-1", RelationType.CAN_ACCESS))
        graph.upsert_edge(SecurityEdge("cont-1", "jewel-1", RelationType.CAN_ACCESS))

        llm = ScriptedLLMClient(
            [
                # initial_chains is empty (0 CODE_SINKs) -> Strategist discovers vuln-ssrf & expands it
                {
                    "content": "",
                    "tool_calls": [
                        {
                            "id": "exp-1",
                            "name": "expand_chain_anchor",
                            "arguments": {"anchor_node_id": "vuln-ssrf", "rationale": "Pivot anchor"},
                        }
                    ],
                    "usage": {"total_tokens": 40},
                },
                {
                    "content": "",
                    "tool_calls": [
                        {
                            "id": "disp-1",
                            "name": "dispatch_verification_task",
                            "arguments": {
                                "chain_id": "default:vuln-ssrf:1",
                                "gate_id": "gate-p3-waf",
                                "stage": "waf_bypass",
                                "hypothesis": {
                                    "vuln_type": "SSRF",
                                    "entry_point": "/fetch",
                                    "minimal_payload": "http://169.254.169.254\\u002flatest",
                                },
                            },
                        }
                    ],
                    "usage": {"total_tokens": 40},
                },
                {"content": "Expanded pivot anchor and dispatched WAF check.", "tool_calls": [], "usage": {"total_tokens": 20}},
            ]
        )

        report = AsyncCollaborationCoordinator(
            store=graph,
            sandbox=LocalRuleSandbox(graph, project_id="default"),
            llm_client=llm,
        ).run_sync()

        self.assertEqual(report.errors, ())
        expanded = next(c for c in report.chains if c.chain_id == "default:vuln-ssrf:1")
        self.assertEqual(expanded.status, ChainStatus.EXPLOITABLE)

    def test_deterministic_collab_cli_and_web_endpoint(self) -> None:
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            code = cli_main(
                [
                    "deduce",
                    "--workspace",
                    str(_BENCHMARK_DIR),
                    "--collaborate",
                    "--max-rounds",
                    "2",
                    "--max-concurrency",
                    "2",
                    "--format",
                    "json",
                ]
            )
        self.assertEqual(code, 0)
        cli_payload = json.loads(buf.getvalue())
        self.assertIn("collaboration", cli_payload)
        self.assertGreaterEqual(cli_payload["collaboration"]["tasks_count"], 1)
        cli_statuses = {c["chain_id"]: c["status"] for c in cli_payload["chains"]}
        self.assertEqual(cli_statuses["orders-benchmark:sink-diag-cmd:pruned-p1"], "mitigated")
        self.assertEqual(cli_statuses["orders-benchmark:sink-sqli-orders:2"], "exploitable")

        server = create_workbench_server(
            [str(_BENCHMARK_DIR)],
            WebServerConfig(host="127.0.0.1", port=0, open_browser=False),
        )
        host_raw, port = server.server_address[:2]
        host = host_raw.decode("utf-8") if isinstance(host_raw, bytes) else host_raw
        base = f"http://{host}:{port}"
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            code, _ = _http_json(f"{base}/api/workspaces/orders-benchmark/sync", method="POST", payload={})
            self.assertEqual(code, 200)
            code, resp = _http_json(
                f"{base}/api/workspaces/orders-benchmark/collaborate",
                method="POST",
                payload={"max_rounds_per_gate": 2, "max_concurrent_verifications": 2},
            )
            self.assertEqual(code, 200)
            self.assertEqual(len(resp["chains"]), 3)
            self.assertGreaterEqual(len(resp["tasks"]), 1)
            self.assertGreaterEqual(len(resp["observations"]), 1)
            web_statuses = {c["chain_id"]: c["status"] for c in resp["chains"]}
            self.assertEqual(web_statuses["orders-benchmark:sink-sqli-orders:2"], "exploitable")
        finally:
            server.shutdown()
            server.server_close()

    def test_round2_bypass_hypothesis_persisted_for_closure(self) -> None:
        manager = LocalWorkspaceManager()
        ws = manager.load_workspace(str(_BENCHMARK_DIR))
        graph = SecurityGraph()
        manager.sync_sources(ws, store=graph, persist=False)
        DeterministicEntityAligner().align(graph, project_id=ws.project_id)

        bypass_payload = '{"id":"1\\u0027 OR 1=1--"}'
        llm = ScriptedLLMClient(
            [
                {
                    "content": "",
                    "tool_calls": [
                        {
                            "id": "r1",
                            "name": "dispatch_verification_task",
                            "arguments": {
                                "chain_id": "orders-benchmark:sink-sqli-orders:2",
                                "gate_id": "gate-p3-waf",
                                "stage": "waf_bypass",
                                "hypothesis": {
                                    "vuln_type": "SQLi",
                                    "entry_point": "/api/v1/orders/export",
                                    "minimal_payload": '{"id":"1\' OR 1=1--"}',
                                },
                            },
                        }
                    ],
                    "usage": {"total_tokens": 40},
                },
                {"content": "Round 1 dispatched.", "tool_calls": [], "usage": {"total_tokens": 10}},
                {
                    "content": "",
                    "tool_calls": [
                        {
                            "id": "r2",
                            "name": "dispatch_verification_task",
                            "arguments": {
                                "chain_id": "orders-benchmark:sink-sqli-orders:2",
                                "gate_id": "gate-p3-waf",
                                "stage": "waf_bypass",
                                "hypothesis": {
                                    "vuln_type": "SQLi",
                                    "entry_point": "/api/v1/orders/export",
                                    "minimal_payload": bypass_payload,
                                },
                            },
                        }
                    ],
                    "usage": {"total_tokens": 50},
                },
                {"content": "Round 2 bypass dispatched.", "tool_calls": [], "usage": {"total_tokens": 10}},
            ]
        )

        report = AsyncCollaborationCoordinator(
            store=graph,
            project_id=ws.project_id,
            sandbox=LocalRuleSandbox(graph, project_id=ws.project_id),
            llm_client=llm,
            workspace_root=_BENCHMARK_DIR,
            auto_close=True,
        ).run_sync()

        self.assertEqual(report.errors, ())
        chain2 = next(c for c in report.chains if c.chain_id == "orders-benchmark:sink-sqli-orders:2")
        self.assertEqual(chain2.status, ChainStatus.CLOSED)
        self.assertIsNotNone(chain2.exploit_hypothesis)
        assert chain2.exploit_hypothesis is not None
        self.assertEqual(chain2.exploit_hypothesis.minimal_payload, bypass_payload)

        persisted = graph.get_chain("orders-benchmark:sink-sqli-orders:2", project_id=ws.project_id)
        self.assertIsNotNone(persisted)
        assert persisted is not None
        assert persisted.exploit_hypothesis is not None
        self.assertEqual(persisted.exploit_hypothesis.minimal_payload, bypass_payload)

        closure_obs = [
            o for o in report.observations if o.chain_id == chain2.chain_id and o.gate_id.startswith("closure:")
        ]
        self.assertEqual(len(closure_obs), 1)
        self.assertEqual(closure_obs[0].runtime_artifacts["payload_tested"], bypass_payload)

    def test_cross_layer_stage_guard_and_probe_overrides(self) -> None:
        graph = SecurityGraph()
        graph.upsert_node(
            SecurityNode(
                "waf-strict",
                NodeType.WAF_POLICY,
                ControlLayer.WAF,
                "waf-strict",
                attributes={"mode": "block"},
            )
        )
        graph.upsert_node(
            SecurityNode(
                "waf-rule:sqli",
                NodeType.WAF_RULE,
                ControlLayer.WAF,
                "SecRule SQLi",
                attributes={"rule_id": "942100", "action": "deny", "tags": ["attack-sqli"]},
            )
        )
        graph.upsert_edge(SecurityEdge("waf-strict", "waf-rule:sqli", RelationType.HAS_RULE))

        chain = AttackChain(
            chain_id="c-layers",
            target_node_id="sink-1",
            path_node_ids=["waf-strict", "sink-1"],
            gates=[
                ControlGate(
                    gate_id="gate-p2-priv",
                    layer=ControlLayer.HOST,
                    description="Privilege check",
                    stage=KillChainStage.PRIVILEGE_ESCALATION,
                    verdict=GateVerdict.UNKNOWN,
                ),
                ControlGate(
                    gate_id="gate-p3-perimeter",
                    layer=ControlLayer.CLOUD,
                    description="Perimeter exposure check",
                    stage=KillChainStage.PERIMETER_EXPOSURE,
                    verdict=GateVerdict.UNKNOWN,
                ),
                ControlGate(
                    gate_id="gate-p3-waf",
                    layer=ControlLayer.WAF,
                    description="WAF check",
                    stage=KillChainStage.WAF_BYPASS,
                    verdict=GateVerdict.PARTIAL,
                ),
            ],
            status=ChainStatus.NEEDS_SANDBOX_CHECK,
            exploit_hypothesis=ExploitHypothesis("SQLi", "HTTP", "/api/orders", "1' OR 1=1--"),
        )
        sandbox = LocalRuleSandbox(graph)

        for unsupported_stage, gid in (
            (KillChainStage.PERIMETER_EXPOSURE, "gate-p3-perimeter"),
            (KillChainStage.PRIVILEGE_ESCALATION, "gate-p2-priv"),
        ):
            obs = sandbox.replay_task(
                chain,
                VerificationTask(
                    intent_id=f"t-{gid}",
                    chain_id=chain.chain_id,
                    gate_id=gid,
                    stage=unsupported_stage,
                ),
            )
            self.assertEqual(obs.outcome, ObservationOutcome.INCONCLUSIVE)
            self.assertEqual(
                obs.runtime_artifacts["reason"], "unsupported_stage_for_local_rule_sandbox"
            )

        override_obs = sandbox.replay_task(
            chain,
            VerificationTask(
                intent_id="t-waf-override",
                chain_id=chain.chain_id,
                gate_id="gate-p3-waf",
                stage=KillChainStage.WAF_BYPASS,
                probe_overrides={
                    "payload": "1' OR 1=1--",
                    "encoding": "unicode",
                    "headers": {"X-Probe": "waf-test"},
                },
            ),
        )
        self.assertEqual(override_obs.outcome, ObservationOutcome.TRIGGERED)
        self.assertEqual(override_obs.runtime_artifacts["encoding"], "unicode")
        self.assertEqual(override_obs.runtime_artifacts["headers"], {"X-Probe": "waf-test"})
        self.assertIn("\\u0027", override_obs.runtime_artifacts["payload_tested"])

        bb = CollaborationBlackboard(store=graph)
        bb.register_chain(chain)
        det = DeterministicStrategist(bb, supported_stages=sandbox.supported_stages)
        det.plan_initial([chain])
        queued_gates = [t.gate_id for t in bb.snapshot_tasks()]
        self.assertEqual(queued_gates, ["gate-p3-waf"])

    def test_thread_safe_graph_and_chain_snapshot_isolation(self) -> None:
        graph = SecurityGraph()
        chain = AttackChain(
            chain_id="c-race",
            target_node_id="sink-1",
            path_node_ids=["waf-1", "sink-1"],
            gates=[
                ControlGate(
                    gate_id="gate-p3-waf",
                    layer=ControlLayer.WAF,
                    description="WAF",
                    stage=KillChainStage.WAF_BYPASS,
                    verdict=GateVerdict.PARTIAL,
                )
            ],
            status=ChainStatus.NEEDS_SANDBOX_CHECK,
        )
        graph.save_chain(chain)
        bb = CollaborationBlackboard(store=graph)
        bb.register_chain(chain)

        snap = bb.get_chain("c-race")
        self.assertIsNotNone(snap)
        assert snap is not None
        snap.gates.append(
            ControlGate(
                gate_id="injected",
                layer=ControlLayer.CODE,
                description="External mutation",
            )
        )
        snap.path_node_ids.append("tampered")
        fresh = bb.get_chain("c-race")
        assert fresh is not None
        self.assertEqual(len(fresh.gates), 1)
        self.assertEqual(fresh.path_node_ids, ["waf-1", "sink-1"])

        race_errors: list[Exception] = []

        def _worker(idx: int) -> None:
            try:
                for step in range(25):
                    node_id = f"node-{idx}-{step}"
                    graph.upsert_node(
                        SecurityNode(node_id, NodeType.CONTAINER, ControlLayer.HOST, node_id)
                    )
                    graph.list_nodes()
                    c = bb.get_chain("c-race")
                    if c is not None:
                        _ = list(c.gates)
            except Exception as exc:  # pragma: no cover - test failure diagnostic
                race_errors.append(exc)

        threads = [threading.Thread(target=_worker, args=(i,)) for i in range(6)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(race_errors, [])
        self.assertEqual(len(graph.list_nodes()), 150)

    def test_same_priority_sibling_task_cancellation(self) -> None:
        graph = SecurityGraph()
        chain = AttackChain(
            chain_id="chain-same-pri",
            target_node_id="sink-1",
            path_node_ids=["edr-1", "sink-1"],
            gates=[
                ControlGate(
                    gate_id="gate-p1-lateral",
                    layer=ControlLayer.IDENTITY,
                    description="P1 lateral check",
                    stage=KillChainStage.LATERAL_MOVEMENT,
                    priority=1,
                    verdict=GateVerdict.PARTIAL,
                ),
                ControlGate(
                    gate_id="gate-p1-edr",
                    layer=ControlLayer.EDR,
                    description="P1 EDR check",
                    stage=KillChainStage.EDR_EVASION,
                    priority=1,
                    verdict=GateVerdict.UNKNOWN,
                ),
                ControlGate(
                    gate_id="gate-p3-waf",
                    layer=ControlLayer.WAF,
                    description="P3 WAF check",
                    stage=KillChainStage.WAF_BYPASS,
                    priority=3,
                    verdict=GateVerdict.PARTIAL,
                ),
            ],
            status=ChainStatus.NEEDS_SANDBOX_CHECK,
        )
        graph.save_chain(chain)
        sandbox = _PriorityPruningSandbox()
        report = AsyncCollaborationCoordinator(
            store=graph,
            sandbox=sandbox,
            llm_client=None,
            budget=CollaborationBudget(max_concurrent_verifications=1),
        ).run_sync(initial_chains=[chain])

        self.assertEqual(sandbox.executed_gate_ids, ["gate-p1-lateral"])
        self.assertEqual(len(report.tasks), 3)
        self.assertEqual(len(report.cancelled_task_ids), 2)
        cancelled_gates = {
            t.gate_id for t in report.tasks if t.status == VerificationTaskStatus.CANCELLED
        }
        self.assertEqual(cancelled_gates, {"gate-p1-edr", "gate-p3-waf"})
        self.assertEqual(report.chains[0].status, ChainStatus.MITIGATED)

    def test_stale_observation_cannot_revert_bypass_and_gate_metadata_preserved(self) -> None:
        graph = SecurityGraph()
        initial_ev = Evidence(source="waf-secrule", location="waf-orders", summary="Static rule 942100")
        chain = AttackChain(
            chain_id="c-stale",
            target_node_id="sink-1",
            path_node_ids=["waf-orders", "sink-1"],
            gates=[
                ControlGate(
                    gate_id="gate-p3-waf",
                    layer=ControlLayer.WAF,
                    node_id="waf-orders",
                    description="Static candidate rule",
                    stage=KillChainStage.WAF_BYPASS,
                    verdict=GateVerdict.PARTIAL,
                    evidences=[initial_ev],
                )
            ],
            status=ChainStatus.NEEDS_SANDBOX_CHECK,
        )
        bb = CollaborationBlackboard(store=graph)
        bb.register_chain(chain)

        t1 = bb.enqueue_task("c-stale", "gate-p3-waf")
        bb.record_observation(
            ExecutionObservation(
                task_id=t1.task_id,
                chain_id="c-stale",
                gate_id="gate-p3-waf",
                outcome=ObservationOutcome.BLOCKED,
                evidences=(Evidence("sandbox", "rule:942100", "Round 1 blocked"),),
                round_index=1,
            )
        )
        t2 = bb.enqueue_task("c-stale", "gate-p3-waf")
        bb.record_observation(
            ExecutionObservation(
                task_id=t2.task_id,
                chain_id="c-stale",
                gate_id="gate-p3-waf",
                outcome=ObservationOutcome.TRIGGERED,
                evidences=(Evidence("sandbox", "bypass", "Round 2 triggered"),),
                round_index=2,
            )
        )

        # Round 1 BLOCKED must NEVER justify reverting Round 2 TRIGGERED back to BLOCKED
        self.assertIsNone(
            bb.has_matching_sandbox_observation("c-stale", "gate-p3-waf", GateVerdict.BLOCKED)
        )
        bypass_obs = bb.has_matching_sandbox_observation("c-stale", "gate-p3-waf", GateVerdict.BYPASSED)
        self.assertIsNotNone(bypass_obs)
        assert bypass_obs is not None
        self.assertEqual(bypass_obs.task_id, t2.task_id)

        updated, _ = bb.apply_verified_gate(
            "c-stale",
            ControlGate(
                gate_id="gate-p3-waf",
                layer=ControlLayer.WAF,
                stage=KillChainStage.WAF_BYPASS,
                node_id=None,
                description="Verified bypass",
                verdict=GateVerdict.BYPASSED,
                verification_level=VerificationLevel.SANDBOX_CONFIRMED,
                evidences=[Evidence("sandbox", "bypass", "Round 2 triggered")],
            ),
        )
        gate = next(g for g in updated.gates if g.gate_id == "gate-p3-waf")
        self.assertEqual(gate.node_id, "waf-orders")
        self.assertEqual(len(gate.evidences), 2)

    def test_deferred_blocked_obs_not_clobbering_inconclusive_or_explicit_verdict(self) -> None:
        class _BlockedThenInconclusiveSandbox:
            def __init__(self) -> None:
                self.calls = 0

            def replay_task(self, chain: AttackChain, task: VerificationTask) -> ExecutionObservation:
                self.calls += 1
                if self.calls == 1:
                    return ExecutionObservation(
                        task_id=task.task_id,
                        chain_id=chain.chain_id,
                        gate_id=task.gate_id,
                        outcome=ObservationOutcome.BLOCKED,
                        evidences=(Evidence("sb", "r1", "Blocked in round 1"),),
                        round_index=task.round_index,
                    )
                return ExecutionObservation(
                    task_id=task.task_id,
                    chain_id=chain.chain_id,
                    gate_id=task.gate_id,
                    outcome=ObservationOutcome.INCONCLUSIVE,
                    error_message="Ambiguous round 2 backend state",
                    evidences=(Evidence("sb", "r2", "Inconclusive round 2"),),
                    round_index=task.round_index,
                )

            def verify_gate(self, chain: AttackChain, gate: ControlGate) -> ControlGate:
                return gate

            def replay_chain(self, chain: AttackChain) -> SandboxReplayResult:
                return SandboxReplayResult(chain.chain_id, "gate-p3-waf", False, False, 502)

            def verify_closure(
                self, chain: AttackChain, remediation: RemediationOption
            ) -> ProofOfClosureResult:
                return ProofOfClosureResult(chain.chain_id, remediation, False)

        # Part A: Round 1 BLOCKED -> Round 2 INCONCLUSIVE stays UNKNOWN (not overwritten by R1 BLOCKED)
        graph_a = SecurityGraph()
        chain_a = AttackChain(
            chain_id="c-inconc-after-block",
            target_node_id="sink-a",
            path_node_ids=["waf-a", "sink-a"],
            gates=[
                ControlGate(
                    gate_id="gate-p3-waf",
                    layer=ControlLayer.WAF,
                    description="WAF",
                    stage=KillChainStage.WAF_BYPASS,
                    verdict=GateVerdict.PARTIAL,
                )
            ],
            status=ChainStatus.NEEDS_SANDBOX_CHECK,
        )
        llm_a = ScriptedLLMClient(
            [
                {
                    "content": "",
                    "tool_calls": [
                        {
                            "id": "a1",
                            "name": "dispatch_verification_task",
                            "arguments": {"chain_id": "c-inconc-after-block", "gate_id": "gate-p3-waf"},
                        }
                    ],
                    "usage": {"total_tokens": 20},
                },
                {"content": "R1 sent", "tool_calls": [], "usage": {"total_tokens": 10}},
                {
                    "content": "",
                    "tool_calls": [
                        {
                            "id": "a2",
                            "name": "dispatch_verification_task",
                            "arguments": {"chain_id": "c-inconc-after-block", "gate_id": "gate-p3-waf"},
                        }
                    ],
                    "usage": {"total_tokens": 20},
                },
                {"content": "R2 sent", "tool_calls": [], "usage": {"total_tokens": 10}},
            ]
        )
        report_a = AsyncCollaborationCoordinator(
            store=graph_a,
            sandbox=_BlockedThenInconclusiveSandbox(),
            llm_client=llm_a,
            budget=CollaborationBudget(max_rounds_per_gate=2, max_consecutive_inconclusive=2),
        ).run_sync(initial_chains=[chain_a])
        self.assertEqual(report_a.chains[0].gates[0].verdict, GateVerdict.UNKNOWN)
        self.assertEqual(report_a.chains[0].status, ChainStatus.NEEDS_SANDBOX_CHECK)

        # Part B: Strategist explicitly marks PARTIAL after Round 1 BLOCKED -> deferred BLOCKED must NOT overwrite
        graph_b = SecurityGraph()
        chain_b = AttackChain(
            chain_id="c-explicit-partial",
            target_node_id="sink-b",
            path_node_ids=["waf-b", "sink-b"],
            gates=[
                ControlGate(
                    gate_id="gate-p3-waf",
                    layer=ControlLayer.WAF,
                    description="WAF",
                    stage=KillChainStage.WAF_BYPASS,
                    verdict=GateVerdict.PARTIAL,
                )
            ],
            status=ChainStatus.NEEDS_SANDBOX_CHECK,
        )
        llm_b = ScriptedLLMClient(
            [
                {
                    "content": "",
                    "tool_calls": [
                        {
                            "id": "b1",
                            "name": "dispatch_verification_task",
                            "arguments": {"chain_id": "c-explicit-partial", "gate_id": "gate-p3-waf"},
                        }
                    ],
                    "usage": {"total_tokens": 20},
                },
                {"content": "R1 sent", "tool_calls": [], "usage": {"total_tokens": 10}},
                {
                    "content": "",
                    "tool_calls": [
                        {
                            "id": "b2",
                            "name": "record_verified_gate_verdict",
                            "arguments": {
                                "chain_id": "c-explicit-partial",
                                "gate_id": "gate-p3-waf",
                                "layer": "waf",
                                "stage": "waf_bypass",
                                "verdict": "partial",
                                "verification_level": "static_analysis",
                                "description": "Strategist downgraded back to PARTIAL pending manual review",
                                "evidences": [
                                    {
                                        "source": "strategist",
                                        "location": "waf-b",
                                        "summary": "Rule coverage still partial",
                                    }
                                ],
                            },
                        }
                    ],
                    "usage": {"total_tokens": 30},
                },
                {"content": "Explicitly recorded partial.", "tool_calls": [], "usage": {"total_tokens": 10}},
            ]
        )
        report_b = AsyncCollaborationCoordinator(
            store=graph_b,
            sandbox=_PriorityPruningSandbox(),
            llm_client=llm_b,
            budget=CollaborationBudget(max_rounds_per_gate=2),
        ).run_sync(initial_chains=[chain_b])
        self.assertEqual(report_b.errors, ())
        self.assertEqual(report_b.chains[0].gates[0].verdict, GateVerdict.PARTIAL)
        self.assertEqual(report_b.chains[0].status, ChainStatus.NEEDS_SANDBOX_CHECK)

    def test_batched_initial_planning_and_nonblocking_web_collaborate(self) -> None:
        # Part A: plan_initial splits 5 chains into 3 prioritized batches (P1 first)
        graph_a = SecurityGraph()
        chains_a = [
            AttackChain(
                chain_id=f"c-{idx}-p3",
                target_node_id=f"sink-{idx}",
                path_node_ids=[f"sink-{idx}"],
                gates=[
                    ControlGate(
                        gate_id="gate-p3-waf",
                        layer=ControlLayer.WAF,
                        description="WAF",
                        stage=KillChainStage.WAF_BYPASS,
                        priority=3,
                        verdict=GateVerdict.PARTIAL,
                    )
                ],
                status=ChainStatus.NEEDS_SANDBOX_CHECK,
            )
            for idx in range(4)
        ]
        chains_a.append(
            AttackChain(
                chain_id="c-top-p1",
                target_node_id="sink-top",
                path_node_ids=["sink-top"],
                gates=[
                    ControlGate(
                        gate_id="gate-p1-edr",
                        layer=ControlLayer.EDR,
                        description="EDR",
                        stage=KillChainStage.EDR_EVASION,
                        priority=1,
                        verdict=GateVerdict.UNKNOWN,
                    )
                ],
                status=ChainStatus.NEEDS_SANDBOX_CHECK,
            )
        )

        class _BatchCapturingLLM:
            def __init__(self) -> None:
                self.batch_chain_ids: list[list[str]] = []

            def complete(
                self,
                messages: list[dict[str, Any]],
                tools: list[dict[str, Any]] | None = None,
            ) -> dict[str, Any]:
                _ = tools
                for m in messages:
                    content = str(m.get("content") or "")
                    if '"phase": "initial_planning"' in content:
                        payload = json.loads(content.split("\n", 1)[1])
                        self.batch_chain_ids.append([c["chain_id"] for c in payload["chains"]])
                return {"content": "Batch reviewed.", "tool_calls": [], "usage": {"total_tokens": 10}}

        batch_llm = _BatchCapturingLLM()
        report_a = AsyncCollaborationCoordinator(
            store=graph_a,
            sandbox=_PriorityPruningSandbox(),
            llm_client=batch_llm,
            max_chains_per_batch=2,
        ).run_sync(initial_chains=chains_a)
        self.assertEqual(len(batch_llm.batch_chain_ids), 3)
        self.assertEqual(batch_llm.batch_chain_ids[0][0], "c-top-p1")
        self.assertIn("strategist:initial:1", report_a.agent_runs)
        self.assertIn("strategist:initial:2", report_a.agent_runs)
        self.assertIn("strategist:initial:3", report_a.agent_runs)

        # Part B: WorkbenchState.collaborate does NOT hold _lock while coordinator runs
        state = WorkbenchState([str(_BENCHMARK_DIR)])
        state.sync("orders-benchmark")
        real_sb = state.sandboxes["orders-benchmark"]

        class _GateBlockingSandbox:
            def __init__(self, inner: LocalRuleSandbox) -> None:
                self._inner = inner
                self.supported_stages = inner.supported_stages
                self.started = threading.Event()
                self.release = threading.Event()

            def replay_task(
                self,
                chain: AttackChain,
                task: VerificationTask,
                cancel_event: threading.Event | None = None,
            ) -> ExecutionObservation:
                self.started.set()
                self.release.wait(timeout=5.0)
                return self._inner.replay_task(chain, task, cancel_event=cancel_event)

            def verify_gate(self, chain: AttackChain, gate: ControlGate) -> ControlGate:
                return self._inner.verify_gate(chain, gate)

            def replay_chain(self, chain: AttackChain) -> SandboxReplayResult:
                return self._inner.replay_chain(chain)

            def verify_closure(
                self, chain: AttackChain, remediation: RemediationOption
            ) -> ProofOfClosureResult:
                return self._inner.verify_closure(chain, remediation)

        blocking_sb = _GateBlockingSandbox(real_sb)
        state.sandboxes["orders-benchmark"] = blocking_sb  # type: ignore[assignment]
        collab_holder: dict[str, Any] = {}

        def _run_collab() -> None:
            collab_holder["res"] = state.collaborate("orders-benchmark")

        t_collab = threading.Thread(target=_run_collab, daemon=True)
        t_collab.start()
        self.assertTrue(blocking_sb.started.wait(timeout=5.0))
        # get_status requires state._lock -> returns immediately while collaborate is blocked
        status_during_run = state.get_status("orders-benchmark")
        self.assertEqual(status_during_run["workspace"]["project_id"], "orders-benchmark")
        blocking_sb.release.set()
        t_collab.join(timeout=5.0)
        self.assertEqual(len(collab_holder["res"]["chains"]), 3)

    def test_streaming_stage4_closure_cost_fallback_and_stateless_sandbox(self) -> None:
        # Part A: Chain A enters CLOSURE_REGRESSION while Chain B still runs Stage 3,
        # P1-P3 preempts priority-4 closure, failed options[0] falls back to options[1],
        # and verify_closure stays stateless.
        graph = SecurityGraph()
        chain_a = AttackChain(
            chain_id="chain-a-fast",
            target_node_id="sink-a",
            path_node_ids=["waf-a", "sink-a"],
            gates=[
                ControlGate(
                    gate_id="gate-p3-waf",
                    layer=ControlLayer.WAF,
                    node_id="waf-a",
                    description="WAF bypassed",
                    stage=KillChainStage.WAF_BYPASS,
                    verdict=GateVerdict.BYPASSED,
                ),
                ControlGate(
                    gate_id="gate-p3-auth",
                    layer=ControlLayer.CODE,
                    node_id="ep-a",
                    description="Auth missing",
                    stage=KillChainStage.INITIAL_ACCESS,
                    verdict=GateVerdict.BYPASSED,
                ),
            ],
            status=ChainStatus.EXPLOITABLE,
            exploit_hypothesis=ExploitHypothesis("SQLi", "HTTP", "/orders", "1' OR 1=1--"),
        )
        chain_b = AttackChain(
            chain_id="chain-b-slow",
            target_node_id="sink-b",
            path_node_ids=["waf-b", "sink-b"],
            gates=[
                ControlGate(
                    gate_id="gate-p3-waf",
                    layer=ControlLayer.WAF,
                    node_id="waf-b",
                    description="Candidate WAF",
                    stage=KillChainStage.WAF_BYPASS,
                    verdict=GateVerdict.PARTIAL,
                )
            ],
            status=ChainStatus.NEEDS_SANDBOX_CHECK,
            exploit_hypothesis=ExploitHypothesis("SQLi", "HTTP", "/items", "1' OR 1=1--"),
        )
        graph.save_chain(chain_a)
        graph.save_chain(chain_b)

        class _StreamingClosureSandbox:
            supported_stages = frozenset({KillChainStage.WAF_BYPASS, KillChainStage.INITIAL_ACCESS})

            def __init__(self) -> None:
                self._lock = threading.Lock()
                self.order: list[str] = []
                self.chain_b_started = threading.Event()
                self.closure_started_during_b = False
                self.release_b = threading.Event()

            def replay_task(self, chain: AttackChain, task: VerificationTask) -> ExecutionObservation:
                with self._lock:
                    self.order.append(f"{chain.chain_id}:{task.kind.value}:{task.gate_id}")
                if (
                    chain.chain_id == "chain-b-slow"
                    and task.kind != VerificationTaskKind.CLOSURE_REGRESSION
                ):
                    self.chain_b_started.set()
                    self.release_b.wait(timeout=5.0)
                    return ExecutionObservation(
                        task_id=task.task_id,
                        chain_id=chain.chain_id,
                        gate_id=task.gate_id,
                        outcome=ObservationOutcome.TRIGGERED,
                        evidences=(Evidence("sb", "ep-b", "Chain B bypassed"),),
                        round_index=task.round_index,
                    )

                if task.kind == VerificationTaskKind.CLOSURE_REGRESSION:
                    if self.chain_b_started.is_set() and not self.release_b.is_set():
                        self.closure_started_during_b = True
                        self.release_b.set()
                    rem = task.probe_overrides.get("remediation", {})
                    action_type = rem.get("action_type")
                    if chain.chain_id == "chain-a-fast" and action_type == "waf_virtual_patch":
                        # Options[0] fails -> triggers cost-ranked fallback to code_patch!
                        return ExecutionObservation(
                            task_id=task.task_id,
                            chain_id=chain.chain_id,
                            gate_id=task.gate_id,
                            outcome=ObservationOutcome.TRIGGERED,
                            runtime_artifacts={"action_type": action_type, "closure_verified": False},
                            evidences=(Evidence("sb", "waf-vp", "Virtual patch bypassed"),),
                            round_index=task.round_index,
                        )
                    return ExecutionObservation(
                        task_id=task.task_id,
                        chain_id=chain.chain_id,
                        gate_id=task.gate_id,
                        outcome=ObservationOutcome.BLOCKED,
                        runtime_artifacts={"action_type": action_type, "closure_verified": True},
                        evidences=(Evidence("sb", f"patch:{action_type}", f"{action_type} blocked exploit"),),
                        round_index=task.round_index,
                    )
                return ExecutionObservation(
                    task_id=task.task_id,
                    chain_id=chain.chain_id,
                    gate_id=task.gate_id,
                    outcome=ObservationOutcome.BLOCKED,
                    evidences=(Evidence("sb", "ok", "Blocked"),),
                    round_index=task.round_index,
                )

            def verify_gate(self, chain: AttackChain, gate: ControlGate) -> ControlGate:
                return gate

            def replay_chain(self, chain: AttackChain) -> SandboxReplayResult:
                return SandboxReplayResult(chain.chain_id, "gate-p3-waf", False, True, 200)

            def verify_closure(
                self, chain: AttackChain, remediation: RemediationOption
            ) -> ProofOfClosureResult:
                return ProofOfClosureResult(chain.chain_id, remediation, True)

        stream_sb = _StreamingClosureSandbox()
        report = AsyncCollaborationCoordinator(
            store=graph,
            sandbox=stream_sb,
            llm_client=None,
            auto_close=True,
            budget=CollaborationBudget(max_concurrent_verifications=2),
        ).run_sync(initial_chains=[chain_a, chain_b])

        # Stage 3 priority-3 task ran before priority-4 CLOSURE_REGRESSION,
        # AND Chain A streamed into closure concurrently while Chain B was still in Stage 3!
        self.assertTrue(stream_sb.order[0].startswith("chain-b-slow:gate_verify:"))
        self.assertTrue(stream_sb.closure_started_during_b)
        by_id = {c.chain_id: c for c in report.chains}
        self.assertEqual(by_id["chain-a-fast"].status, ChainStatus.CLOSED)
        self.assertEqual(by_id["chain-b-slow"].status, ChainStatus.CLOSED)
        a_proofs = [p for p in report.closure_proofs if p.chain_id == "chain-a-fast"]
        self.assertEqual([p.remediation.action_type for p in a_proofs], ["waf_virtual_patch", "code_patch"])
        self.assertEqual([p.closed for p in a_proofs], [False, True])

        # Stateless LocalRuleSandbox.verify_closure must not pollute subsequent replay_chain
        local_sb = LocalRuleSandbox(graph)
        code_patch = RemediationOption(
            layer=ControlLayer.CODE,
            title="Parameterize SQL",
            action_type="code_patch",
            estimated_cost="medium",
        )
        proof_local = local_sb.verify_closure(chain_a, code_patch)
        self.assertTrue(proof_local.closed)
        unpatched_replay = local_sb.replay_chain(chain_a)
        self.assertTrue(unpatched_replay.sink_triggered)

        # Part B: CLI run --collaborate --close closes both exploitable benchmark chains
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            code = cli_main(
                [
                    "run",
                    "--workspace",
                    str(_BENCHMARK_DIR),
                    "--collaborate",
                    "--close",
                    "--format",
                    "json",
                ]
            )
        self.assertEqual(code, 0)
        cli_out = json.loads(buf.getvalue())
        self.assertGreaterEqual(cli_out["collaboration"]["closed_chains_count"], 2)
        cli_statuses = {c["chain_id"]: c["status"] for c in cli_out["chains"]}
        self.assertEqual(cli_statuses["orders-benchmark:sink-diag-cmd:pruned-p1"], "mitigated")
        self.assertEqual(cli_statuses["orders-benchmark:sink-sqli-orders:1"], "closed")
        self.assertEqual(cli_statuses["orders-benchmark:sink-sqli-orders:2"], "closed")

    def test_cooperative_cancel_event_and_web_async_job_polling(self) -> None:
        # Part A: cancel_event prevents transient retry loops inside VerificationExecutorAgent
        flaky = _TransientFlakySandbox()
        cancel_ev = threading.Event()
        cancel_ev.set()
        executor = VerificationExecutorAgent(sandbox=flaky, max_local_retries=2)
        obs = executor.execute_task(
            AttackChain("c-cancel", "sink-1", ["sink-1"]),
            VerificationTask("t-cancel", "c-cancel", "gate-p3-waf"),
            cancel_event=cancel_ev,
        )
        self.assertEqual(flaky.attempts, 0)
        self.assertEqual(obs.outcome, ObservationOutcome.INCONCLUSIVE)
        self.assertTrue(obs.runtime_artifacts["cancelled"])

        class _CancelDuringRetrySandbox:
            def __init__(self, event: threading.Event) -> None:
                self.attempts = 0
                self._event = event

            def replay_task(self, chain: AttackChain, task: VerificationTask) -> ExecutionObservation:
                self.attempts += 1
                self._event.set()
                raise TimeoutError("timed out before cancel")

            def verify_gate(self, chain: AttackChain, gate: ControlGate) -> ControlGate:
                return gate

            def replay_chain(self, chain: AttackChain) -> SandboxReplayResult:
                return SandboxReplayResult(chain.chain_id, "gate-p3-waf", False, False, 504)

            def verify_closure(
                self, chain: AttackChain, remediation: RemediationOption
            ) -> ProofOfClosureResult:
                return ProofOfClosureResult(chain.chain_id, remediation, False)

        cancel_mid = threading.Event()
        mid_sb = _CancelDuringRetrySandbox(cancel_mid)
        obs_mid = VerificationExecutorAgent(sandbox=mid_sb, max_local_retries=2).execute_task(
            AttackChain("c-mid", "sink-1", ["sink-1"]),
            VerificationTask("t-mid", "c-mid", "gate-p3-waf"),
            cancel_event=cancel_mid,
        )
        self.assertEqual(mid_sb.attempts, 1)
        self.assertEqual(obs_mid.outcome, ObservationOutcome.INCONCLUSIVE)
        self.assertTrue(obs_mid.runtime_artifacts["cancelled"])

        # Part B: Web POST /collaborate with async=true & auto_close=true -> 202 Accepted + /runs polling
        server = create_workbench_server(
            [str(_BENCHMARK_DIR)],
            WebServerConfig(host="127.0.0.1", port=0, open_browser=False),
        )
        host_raw, port = server.server_address[:2]
        host = host_raw.decode("utf-8") if isinstance(host_raw, bytes) else host_raw
        base = f"http://{host}:{port}"
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            code, _ = _http_json(f"{base}/api/workspaces/orders-benchmark/sync", method="POST", payload={})
            self.assertEqual(code, 200)
            code, job = _http_json(
                f"{base}/api/workspaces/orders-benchmark/collaborate",
                method="POST",
                payload={"async": True, "auto_close": True},
            )
            self.assertEqual(code, 202)
            self.assertIn("run_id", job)
            poll_url = f"{base}{job['poll_url']}"

            final_run: dict[str, Any] = {}
            deadline = time.monotonic() + 10.0
            while time.monotonic() < deadline:
                r_code, r_data = _http_json(poll_url)
                self.assertEqual(r_code, 200)
                if r_data["status"] == "completed":
                    final_run = r_data
                    break
                time.sleep(0.05)

            self.assertEqual(final_run.get("status"), "completed")
            result = final_run["result"]
            web_statuses = {c["chain_id"]: c["status"] for c in result["chains"]}
            self.assertEqual(web_statuses["orders-benchmark:sink-diag-cmd:pruned-p1"], "mitigated")
            self.assertEqual(web_statuses["orders-benchmark:sink-sqli-orders:1"], "closed")
            self.assertEqual(web_statuses["orders-benchmark:sink-sqli-orders:2"], "closed")

            runs_code, runs_list = _http_json(f"{base}/api/workspaces/orders-benchmark/runs")
            self.assertEqual(runs_code, 200)
            self.assertGreaterEqual(len(runs_list["runs"]), 1)
        finally:
            server.shutdown()
            server.server_close()

    def test_custom_minimal_sandbox_uses_verify_closure_fallback(self) -> None:
        from wallfacer.models import ProofOfClosureResult, SandboxReplayResult

        class _MinimalCustomSandbox:
            def __init__(self) -> None:
                self.closure_calls: list[str] = []

            def verify_gate(self, chain: AttackChain, gate: ControlGate) -> ControlGate:
                gate.verdict = GateVerdict.BYPASSED
                gate.verification_level = VerificationLevel.SANDBOX_CONFIRMED
                gate.evidences.append(Evidence("custom", "gate", "bypassed"))
                chain.refresh_status()
                return gate

            def replay_chain(self, chain: AttackChain) -> SandboxReplayResult:
                return SandboxReplayResult(
                    chain_id=chain.chain_id,
                    gate_id="gate-p3-waf",
                    waf_blocked=False,
                    sink_triggered=True,
                    http_status=200,
                    evidences=(Evidence("custom", "replay", "sink triggered"),),
                )

            def verify_closure(
                self, chain: AttackChain, remediation: RemediationOption
            ) -> ProofOfClosureResult:
                self.closure_calls.append(remediation.action_type)
                replay = SandboxReplayResult(
                    chain_id=chain.chain_id,
                    gate_id=f"closure:{remediation.action_type}",
                    waf_blocked=True,
                    sink_triggered=False,
                    http_status=403,
                    evidences=(Evidence("custom", "closure", "blocked after patch"),),
                )
                return ProofOfClosureResult(
                    chain_id=chain.chain_id,
                    remediation=remediation,
                    closed=True,
                    replay_result=replay,
                    evidences=replay.evidences,
                )

        graph = SecurityGraph()
        chain = AttackChain(
            chain_id="custom:chain:1",
            target_node_id="sink-1",
            path_node_ids=["net", "waf", "ep", "sink-1"],
            gates=[
                ControlGate(
                    gate_id="gate-p3-waf",
                    layer=ControlLayer.WAF,
                    stage=KillChainStage.WAF_BYPASS,
                    description="Custom sandbox check",
                    verdict=GateVerdict.UNKNOWN,
                )
            ],
            project_id="custom-proj",
            exploit_hypothesis=ExploitHypothesis(
                vuln_type="SQLi",
                vector="GET",
                entry_point="/search",
            ),
        )
        graph.save_chain(chain)
        custom_sb = _MinimalCustomSandbox()

        report = AsyncCollaborationCoordinator(
            store=graph,
            project_id="custom-proj",
            sandbox=custom_sb,  # type: ignore[arg-type]
            auto_close=True,
        ).run_sync(initial_chains=[chain])

        self.assertGreaterEqual(len(custom_sb.closure_calls), 1)
        self.assertEqual(len(report.closure_proofs), 1)
        self.assertTrue(report.closure_proofs[0].closed)
        self.assertEqual(report.chains[0].status, ChainStatus.CLOSED)


if __name__ == "__main__":
    unittest.main()
