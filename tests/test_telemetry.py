"""Tests for fine-grained LLM token, latency, probe, and WAF telemetry."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from typing import Any
from unittest.mock import patch

from wallfacer.agentcore import AgentBudget, AgentHarness, AgentRunResult, AgentTool
from wallfacer.agentcore.llm import OpenAICompatibleClient, ScriptedLLMClient
from wallfacer.cli.render import _serialize_collaboration_report
from wallfacer.deduction.collaboration import (
    AsyncCollaborationCoordinator,
    CollaborationReport,
    _compute_collaboration_telemetry,
)
from wallfacer.graph import SecurityGraph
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
    ObservationOutcome,
    ProofOfClosureResult,
    RemediationOption,
    SandboxReplayResult,
)
from wallfacer.workspace import WorkspaceStatus
from wallfacer.workspace.runs import save_run_audit


class _EchoTool:
    name = "echo_tool"
    description = "Echo test tool."
    input_schema: dict[str, Any] = {
        "type": "object",
        "properties": {"value": {"type": "string"}},
        "required": ["value"],
    }

    def execute(self, args: dict[str, Any]) -> dict[str, Any]:
        return {"echo": str(args["value"]), "evidence_count": 1}


class _FakeHTTPResponse:
    def __init__(self, payload: dict[str, Any]) -> None:
        self._body = json.dumps(payload).encode("utf-8")

    def read(self) -> bytes:
        return self._body

    def __enter__(self) -> _FakeHTTPResponse:
        return self

    def __exit__(self, *args: Any) -> None:
        return None


class _MultiOutcomeSandbox:
    """Minimal VerificationSandbox returning deterministic probe outcomes."""

    def __init__(self) -> None:
        self._calls = 0

    def verify_gate(self, chain: AttackChain, gate: ControlGate) -> ControlGate:
        return gate

    def replay_chain(self, chain: AttackChain) -> SandboxReplayResult:
        self._calls += 1
        return SandboxReplayResult(
            chain_id=chain.chain_id,
            gate_id="gate-p3-waf",
            waf_blocked=True,
            sink_triggered=False,
            http_status=403,
            matched_rule_ids=("942100",),
            evidences=(
                Evidence(
                    source="test-sandbox",
                    location="coraza:942100",
                    summary="Blocked by rule 942100",
                ),
            ),
            probe_executed=True,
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
            evidences=(
                Evidence(
                    source="test-sandbox",
                    location="closure",
                    summary="Closed",
                ),
            ),
        )


class TestTelemetry(unittest.TestCase):
    def test_openai_client_normalizes_token_split_and_elapsed_ms(self) -> None:
        client = OpenAICompatibleClient(
            base_url="http://127.0.0.1:8000",
            model="test-model",
        )
        fake_resp = _FakeHTTPResponse(
            {
                "choices": [{"message": {"content": "ok", "tool_calls": []}}],
                "usage": {"prompt_tokens": 120, "completion_tokens": 35},
            }
        )
        with patch("urllib.request.urlopen", return_value=fake_resp):
            result = client.complete([{"role": "user", "content": "hi"}])

        self.assertEqual(
            result["usage"],
            {"prompt_tokens": 120, "completion_tokens": 35, "total_tokens": 155},
        )
        self.assertGreaterEqual(result["elapsed_ms"], 0.0)

    def test_openai_client_rejects_non_http_scheme(self) -> None:
        client = OpenAICompatibleClient(base_url="file:///etc/passwd", model="bad")
        with self.assertRaises(ValueError):
            client.complete([{"role": "user", "content": "hi"}])

    def test_agent_harness_accumulates_token_split_and_elapsed_ms(self) -> None:
        tool: AgentTool = _EchoTool()
        llm = ScriptedLLMClient(
            [
                {
                    "content": "",
                    "tool_calls": [
                        {"id": "c1", "name": "echo_tool", "arguments": {"value": "hello"}}
                    ],
                    "usage": {"prompt_tokens": 100, "completion_tokens": 25},
                },
                {
                    "content": "done",
                    "tool_calls": [],
                    "usage": {"prompt_tokens": 140, "completion_tokens": 30, "total_tokens": 170},
                },
            ]
        )
        harness = AgentHarness(llm, [tool], budget=AgentBudget(max_steps=5, max_tokens=1000))
        res = harness.run("sys", "usr")

        self.assertEqual(res.prompt_tokens, 240)
        self.assertEqual(res.completion_tokens, 55)
        self.assertEqual(res.tokens_used, 295)
        self.assertGreaterEqual(res.elapsed_ms, 0.0)

    def test_agent_harness_backward_compat_total_tokens_only(self) -> None:
        llm = ScriptedLLMClient([{"content": "ok", "tool_calls": [], "usage": {"total_tokens": 80}}])
        res = AgentHarness(llm, []).run("sys", "usr")

        self.assertEqual(res.prompt_tokens, 0)
        self.assertEqual(res.completion_tokens, 0)
        self.assertEqual(res.tokens_used, 80)

    def test_compute_collaboration_telemetry_counts_probes_waf_and_wasted(self) -> None:
        agent_runs = {
            "batch-1": AgentRunResult(
                final_answer="ok",
                steps_used=2,
                tool_calls_used=1,
                tokens_used=200,
                audit_log=(),
                prompt_tokens=150,
                completion_tokens=50,
                elapsed_ms=12.5,
            )
        }
        ev = (Evidence(source="test", location="x", summary="s"),)
        observations = (
            ExecutionObservation(
                task_id="t1",
                chain_id="c1",
                gate_id="gate-p3-waf",
                outcome=ObservationOutcome.BLOCKED,
                runtime_artifacts={"http_status": 403, "waf_blocked": True},
                evidences=ev,
            ),
            ExecutionObservation(
                task_id="t2",
                chain_id="c1",
                gate_id="gate-p3-waf",
                outcome=ObservationOutcome.TRIGGERED,
                runtime_artifacts={"http_status": 200, "waf_blocked": False},
                evidences=ev,
            ),
            ExecutionObservation(
                task_id="t3",
                chain_id="c1",
                gate_id="gate-p3-waf",
                outcome=ObservationOutcome.INCONCLUSIVE,
                runtime_artifacts={"http_status": 404},
                evidences=ev,
            ),
            ExecutionObservation(
                task_id="t4",
                chain_id="c1",
                gate_id="gate-p3-waf",
                outcome=ObservationOutcome.INCONCLUSIVE,
                runtime_artifacts={"reason": "no_probe_match"},
                evidences=ev,
            ),
            ExecutionObservation(
                task_id="t5",
                chain_id="c1",
                gate_id="gate-p3-waf",
                outcome=ObservationOutcome.INCONCLUSIVE,
                runtime_artifacts={"cancelled": True},
                evidences=ev,
            ),
            ExecutionObservation(
                task_id="t6",
                chain_id="c1",
                gate_id="gate-p3-waf",
                outcome=ObservationOutcome.INCONCLUSIVE,
                replay_result=SandboxReplayResult(
                    chain_id="c1",
                    gate_id="gate-p3-waf",
                    waf_blocked=False,
                    sink_triggered=False,
                    probe_executed=False,
                ),
                evidences=ev,
            ),
            ExecutionObservation(
                task_id="t7",
                chain_id="c1",
                gate_id="gate-p3-waf",
                outcome=ObservationOutcome.BLOCKED,
                replay_result=SandboxReplayResult(
                    chain_id="c1",
                    gate_id="gate-p3-waf",
                    waf_blocked=False,
                    sink_triggered=False,
                    http_status=200,
                    probe_executed=True,
                ),
                evidences=ev,
            ),
        )

        telemetry = _compute_collaboration_telemetry(45.678, agent_runs, observations)
        self.assertEqual(telemetry.elapsed_ms, 45.68)
        self.assertEqual(telemetry.prompt_tokens, 150)
        self.assertEqual(telemetry.completion_tokens, 50)
        self.assertEqual(telemetry.total_tokens, 200)
        self.assertEqual(telemetry.probes_sent, 4)  # t1, t2, t3, t7 (t4/t6 unexecuted, t5 cancelled)
        self.assertEqual(telemetry.waf_triggered, 1)  # t1 only (t7 has waf_blocked=False)
        self.assertEqual(telemetry.wasted_probes, 1)  # t3 only (inconclusive+404)
        self.assertEqual(telemetry.unexecuted_probes, 2)  # t4 (no_probe_match), t6 (probe_executed=False)
        self.assertLessEqual(telemetry.wasted_probes, telemetry.probes_sent)

    def test_coordinator_populates_report_telemetry_and_save_run_persists_it(self) -> None:
        store = SecurityGraph()
        chain = AttackChain(
            chain_id="chain-1",
            target_node_id="sink-1",
            path_node_ids=["entry-1", "waf-1", "sink-1"],
            gates=[
                ControlGate(
                    gate_id="gate-p3-waf",
                    layer=ControlLayer.WAF,
                    description="WAF check",
                    verdict=GateVerdict.PARTIAL,
                    stage=KillChainStage.WAF_BYPASS,
                    priority=3,
                )
            ],
            status=ChainStatus.NEEDS_SANDBOX_CHECK,
            exploit_hypothesis=ExploitHypothesis(
                vuln_type="SQLi",
                vector="query",
                entry_point="/search",
                minimal_payload="' OR 1=1--",
            ),
        )
        coordinator = AsyncCollaborationCoordinator(
            store=store,
            sandbox=_MultiOutcomeSandbox(),
            llm_client=None,
        )
        report: CollaborationReport = coordinator.run_sync(initial_chains=[chain])

        self.assertEqual(report.telemetry.probes_sent, 1)
        self.assertEqual(report.telemetry.waf_triggered, 1)
        self.assertEqual(report.telemetry.wasted_probes, 0)
        self.assertGreaterEqual(report.telemetry.elapsed_ms, 0.0)

        serialized = _serialize_collaboration_report(report)
        self.assertEqual(serialized["telemetry"]["probes_sent"], 1)
        self.assertEqual(serialized["telemetry"]["waf_triggered"], 1)

        with tempfile.TemporaryDirectory() as tmp:
            status = WorkspaceStatus(
                project_id="proj",
                workspace_name="demo",
                source_statuses={},
                node_count=3,
                edge_count=2,
                unaligned_node_ids=[],
                chain_counts_by_status={ChainStatus.MITIGATED: 1},
            )
            runs = {
                "batch-1": AgentRunResult(
                    final_answer="ok",
                    steps_used=1,
                    tool_calls_used=0,
                    tokens_used=90,
                    audit_log=(),
                    prompt_tokens=70,
                    completion_tokens=20,
                    elapsed_ms=8.5,
                )
            }
            run_dir = save_run_audit(
                tmp,
                status=status,
                chains=list(report.chains),
                agent_runs=runs,
                run_id="r1",
                telemetry=serialized["telemetry"],
            )
            summary = json.loads((Path(run_dir) / "summary.json").read_text(encoding="utf-8"))
            audit_log = json.loads((Path(run_dir) / "audit_log.json").read_text(encoding="utf-8"))
            self.assertEqual(summary["telemetry"]["probes_sent"], 1)
            self.assertEqual(audit_log["agent_runs"]["batch-1"]["prompt_tokens"], 70)
            self.assertEqual(audit_log["agent_runs"]["batch-1"]["completion_tokens"], 20)
            self.assertEqual(audit_log["agent_runs"]["batch-1"]["elapsed_ms"], 8.5)

            run_dir_fallback = save_run_audit(
                tmp,
                status=status,
                chains=list(report.chains),
                agent_runs=runs,
                run_id="r2",
            )
            summary_fallback = json.loads(
                (Path(run_dir_fallback) / "summary.json").read_text(encoding="utf-8")
            )
            self.assertEqual(summary_fallback["telemetry"]["prompt_tokens"], 70)
            self.assertEqual(summary_fallback["telemetry"]["completion_tokens"], 20)
            self.assertEqual(summary_fallback["telemetry"]["total_tokens"], 90)
            self.assertEqual(summary_fallback["telemetry"]["elapsed_ms"], 8.5)


if __name__ == "__main__":
    unittest.main()
