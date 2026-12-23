"""Unit tests for stateless AsyncProbeDispatcher and PR 1 blackboard decoupling."""

from __future__ import annotations

import contextlib
import io
import json
import threading
import time
import unittest
from pathlib import Path
from typing import Any
from unittest.mock import patch

from wallfacer.cli import main as cli_main
from wallfacer.deduction.collab_agents import VerificationExecutorAgent
from wallfacer.models import (
    AttackChain,
    ControlGate,
    Evidence,
    ExecutionObservation,
    ExploitHypothesis,
    KillChainStage,
    ObservationOutcome,
    ProofOfClosureResult,
    RemediationOption,
    SandboxReplayResult,
    VerificationTask,
    VerificationTaskStatus,
)
from wallfacer.sandbox import AsyncProbeDispatcher

_BENCHMARK_DIR = Path(__file__).resolve().parent.parent / "examples" / "orders-benchmark"


class _StubSandbox:
    """Minimal sandbox stub for testing AsyncProbeDispatcher concurrency & retries."""

    def __init__(
        self,
        *,
        waf_blocked: bool = False,
        sink_triggered: bool = True,
        fail_times: int = 0,
        delay_sec: float = 0.0,
        secret_leak: str = "",
    ) -> None:
        self.waf_blocked = waf_blocked
        self.sink_triggered = sink_triggered
        self.fail_times = fail_times
        self.delay_sec = delay_sec
        self.secret_leak = secret_leak
        self.calls = 0

    def verify_gate(self, chain: AttackChain, gate: ControlGate) -> ControlGate:
        return gate

    def replay_chain(self, chain: AttackChain) -> SandboxReplayResult:
        self.calls += 1
        if self.calls <= self.fail_times:
            raise ConnectionError("transient sandbox socket drop")
        if self.delay_sec > 0:
            time.sleep(self.delay_sec)
        return SandboxReplayResult(
            chain_id=chain.chain_id,
            gate_id="gate-p3-waf",
            probe_executed=True,
            waf_blocked=self.waf_blocked,
            sink_triggered=self.sink_triggered,
            http_status=403 if self.waf_blocked else 200,
            matched_rule_ids=("RULE-942100",) if self.waf_blocked else (),
            evidences=(
                Evidence(
                    source="stub-sandbox",
                    location="/api/orders",
                    summary=f"replayed {self.secret_leak}".strip(),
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


class _CancellableTaskSandbox(_StubSandbox):
    """Sandbox supporting cooperative ``replay_task(..., cancel_event=...)``."""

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


class _NoopLLMClient:
    def complete(
        self,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        return {"content": "No tool calls.", "tool_calls": [], "usage": {}}


def _sample_chain(chain_id: str = "chain-1") -> AttackChain:
    return AttackChain(
        chain_id=chain_id,
        target_node_id="sink-1",
        path_node_ids=["entry-1", "sink-1"],
        exploit_hypothesis=ExploitHypothesis(
            vuln_type="SQLi",
            vector="GET /api/orders",
            entry_point="/api/orders",
            minimal_payload="1' OR 1=1--",
            expected_indicator="sql_canary",
        ),
    )


def _sample_task(chain_id: str = "chain-1", task_id: str = "task-1") -> VerificationTask:
    return VerificationTask(
        intent_id=task_id,
        chain_id=chain_id,
        gate_id="gate-p3-waf",
        stage=KillChainStage.INITIAL_ACCESS,
        round_index=1,
    )


class AsyncProbeDispatcherTests(unittest.TestCase):
    """Verify stateless AsyncProbeDispatcher execution, concurrency, and cancellation."""

    def test_execute_task_retries_transient_error_and_returns_triggered(self) -> None:
        sandbox = _StubSandbox(waf_blocked=False, sink_triggered=True, fail_times=1)
        dispatcher = AsyncProbeDispatcher(sandbox, max_local_retries=1)
        obs = dispatcher.execute_task(_sample_chain(), _sample_task())
        self.assertEqual(obs.outcome, ObservationOutcome.TRIGGERED)
        self.assertEqual(sandbox.calls, 2)
        self.assertEqual(obs.runtime_artifacts.get("http_status"), 200)

    def test_execute_task_without_sandbox_returns_env_error(self) -> None:
        dispatcher = AsyncProbeDispatcher(None)
        obs = dispatcher.execute_task(_sample_chain(), _sample_task())
        self.assertEqual(obs.outcome, ObservationOutcome.ENV_ERROR)
        self.assertIn("No VerificationSandbox", obs.error_message)

    def test_submit_and_poll_concurrent_jobs(self) -> None:
        sandbox = _StubSandbox(waf_blocked=True, sink_triggered=False, delay_sec=0.02)
        with AsyncProbeDispatcher(sandbox, max_workers=2) as dispatcher:
            j1 = dispatcher.submit(_sample_chain("c1"), _sample_task("c1", "t1"))
            j2 = dispatcher.submit(_sample_chain("c2"), _sample_task("c2", "t2"))
            jobs = dispatcher.poll(job_ids=[j1.job_id, j2.job_id], timeout=5.0, only_completed=True)
            self.assertEqual(len(jobs), 2)
            for job in jobs:
                self.assertEqual(job.status, VerificationTaskStatus.COMPLETED)
                self.assertIsNotNone(job.observation)
                assert job.observation is not None
                self.assertEqual(job.observation.outcome, ObservationOutcome.BLOCKED)
            self.assertEqual(dispatcher.pending_count(), 0)

    def test_cancel_chain_cooperatively_stops_in_flight_probe(self) -> None:
        started = threading.Event()
        sandbox = _CancellableTaskSandbox(started)
        with AsyncProbeDispatcher(sandbox, max_workers=2) as dispatcher:
            job = dispatcher.submit(_sample_chain("c-cancel"), _sample_task("c-cancel", "t-cancel"))
            self.assertTrue(started.wait(timeout=2.0))
            cancelled = dispatcher.cancel_chain("c-cancel", reason="gate_mitigated")
            self.assertEqual(cancelled, [job.job_id])
            polled = dispatcher.poll(job_ids=[job.job_id], timeout=2.0)
            self.assertEqual(len(polled), 1)
            self.assertEqual(polled[0].status, VerificationTaskStatus.CANCELLED)
            self.assertEqual(polled[0].cancelled_reason, "gate_mitigated")

    def test_verification_executor_agent_delegates_to_probe_dispatcher(self) -> None:
        sandbox = _StubSandbox(waf_blocked=False, sink_triggered=True)
        executor = VerificationExecutorAgent(sandbox)
        receipt = executor.execute_intent(_sample_chain(), _sample_task(), leased_version=3)
        self.assertEqual(receipt.status, VerificationTaskStatus.COMPLETED)
        self.assertEqual(receipt.intent_version, 3)
        self.assertIsNotNone(receipt.observation)
        assert receipt.observation is not None
        self.assertEqual(receipt.observation.outcome, ObservationOutcome.TRIGGERED)

    def test_cli_run_use_llm_without_collaborate_skips_legacy_blackboard(self) -> None:
        buf = io.StringIO()
        with (
            patch(
                "wallfacer.cli.commands.run._build_llm_client",
                return_value=_NoopLLMClient(),
            ),
            contextlib.redirect_stdout(buf),
        ):
            code = cli_main(
                [
                    "run",
                    "--workspace",
                    str(_BENCHMARK_DIR),
                    "--use-llm",
                    "--verify",
                    "--format",
                    "json",
                ]
            )
        self.assertEqual(code, 0)
        payload = json.loads(buf.getvalue())
        self.assertNotIn("collaboration", payload)
        self.assertGreaterEqual(len(payload["chains"]), 1)


if __name__ == "__main__":
    unittest.main()
