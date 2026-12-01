"""Unit and integration tests for Blackboard + Async Dual-Agent Collaboration."""

from __future__ import annotations

import contextlib
import io
import json
import threading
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
    VerificationTaskStatus,
)
from wallfacer.sandbox import LocalRuleSandbox
from wallfacer.web import WebServerConfig, create_workbench_server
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
                                    "entry_point": "/api/v1/orders",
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
                                    "entry_point": "/api/v1/orders",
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
        self.assertEqual(waf_gate.verification_level, VerificationLevel.SANDBOX_CONFIRMED)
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
        self.assertEqual(report_a.chains[0].verification_level, VerificationLevel.SANDBOX_CONFIRMED)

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
            SecurityNode("vuln-ssrf", NodeType.VULNERABILITY, ControlLayer.CODE, "Non-sink SSRF")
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
                                "gate_id": "gate-p3-perimeter",
                                "stage": "perimeter_exposure",
                            },
                        }
                    ],
                    "usage": {"total_tokens": 40},
                },
                {"content": "Expanded pivot anchor and dispatched check.", "tool_calls": [], "usage": {"total_tokens": 20}},
            ]
        )

        report = AsyncCollaborationCoordinator(
            store=graph,
            sandbox=LocalRuleSandbox(graph, project_id="default"),
            llm_client=llm,
        ).run_sync()

        self.assertEqual(report.errors, ())
        self.assertEqual(len(report.chains), 1)
        self.assertEqual(report.chains[0].chain_id, "default:vuln-ssrf:1")
        self.assertEqual(report.chains[0].status, ChainStatus.EXPLOITABLE)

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


if __name__ == "__main__":
    unittest.main()
