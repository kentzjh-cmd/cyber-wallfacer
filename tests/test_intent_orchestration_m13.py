"""Zero-LLM tests for the M13-1 intent-driven collaboration loop.

The M13-1 slice introduces the intent contract (``AuditIntent`` /
``WorkerReceipt``), the intent lease with its timeout reclamation, the
graph-change wake-up and the programmatic "0 new intents = done" transition.
Every case below runs without a single LLM call.
"""

from __future__ import annotations

import asyncio
import time
import unittest
from typing import Any

from wallfacer.graph import SecurityGraph
from wallfacer.legacy import (
    AsyncCollaborationCoordinator,
    CollaborationBlackboard,
)
from wallfacer.legacy.collaboration import _CoordinatorSession
from wallfacer.models import (
    AttackChain,
    AuditIntent,
    ChainStatus,
    CollaborationBudget,
    ControlGate,
    ControlLayer,
    Evidence,
    ExecutionObservation,
    GateVerdict,
    KillChainStage,
    ObservationOutcome,
    SandboxReplayResult,
    VerificationTask,
    VerificationTaskStatus,
    WorkerReceipt,
)


def _gate(gate_id: str = "gate-p3-waf", verdict: GateVerdict = GateVerdict.UNKNOWN) -> ControlGate:
    return ControlGate(
        gate_id=gate_id,
        layer=ControlLayer.WAF,
        stage=KillChainStage.WAF_BYPASS,
        description=f"Gate {gate_id}",
        verdict=verdict,
    )


def _chain(chain_id: str = "chain-1", gate_id: str = "gate-p3-waf") -> AttackChain:
    return AttackChain(
        chain_id=chain_id,
        target_node_id=f"sink-{chain_id}",
        path_node_ids=[f"sink-{chain_id}"],
        gates=[_gate(gate_id)],
        status=ChainStatus.NEEDS_SANDBOX_CHECK,
    )


class _RecordingSandbox:
    """Minimal read-only sandbox that records every replayed verification task."""

    def __init__(self) -> None:
        self.replayed: list[str] = []

    def replay_task(self, chain: AttackChain, task: VerificationTask) -> ExecutionObservation:
        self.replayed.append(task.task_id)
        return ExecutionObservation(
            task_id=task.task_id,
            chain_id=chain.chain_id,
            gate_id=task.gate_id,
            outcome=ObservationOutcome.BLOCKED,
            runtime_artifacts={"http_status": 403, "matched_rule_ids": ["942100"]},
            evidences=[
                Evidence(
                    source="recording-sandbox",
                    location=f"task:{task.task_id}",
                    summary=f"Blocked {chain.chain_id}",
                )
            ],
            round_index=task.round_index,
            project_id=task.project_id,
        )

    def verify_gate(self, chain: AttackChain, gate: ControlGate) -> ControlGate:
        return gate

    def replay_chain(self, chain: AttackChain) -> SandboxReplayResult:
        return SandboxReplayResult(chain.chain_id, "gate-p3-waf", True, False, 403)


def _observation(
    task: VerificationTask,
    outcome: ObservationOutcome = ObservationOutcome.BLOCKED,
) -> ExecutionObservation:
    """Return one sandbox observation attributed to the given task."""
    return ExecutionObservation(
        task_id=task.task_id,
        chain_id=task.chain_id,
        gate_id=task.gate_id,
        outcome=outcome,
        runtime_artifacts={"http_status": 403, "matched_rule_ids": ["942100"]},
        evidences=[
            Evidence(
                source="recording-sandbox",
                location=f"task:{task.task_id}",
                summary=f"Blocked {task.chain_id}",
            )
        ],
        round_index=task.round_index,
        project_id=task.project_id,
    )


def _deliver_receipt(
    session: _CoordinatorSession,
    task: VerificationTask,
    receipt: WorkerReceipt,
) -> None:
    """Deliver one worker receipt to the session as a completed verifier future."""

    async def _drive() -> None:
        async def _produce() -> WorkerReceipt:
            return receipt

        fut: asyncio.Task[WorkerReceipt] = asyncio.create_task(_produce())
        await fut
        session.verifier_futures[fut] = task
        session.handle_verifier_completion(fut)

    asyncio.run(_drive())


def _deliver_failure(
    session: _CoordinatorSession,
    task: VerificationTask,
    error: Exception,
) -> None:
    """Deliver a verifier future that raised instead of returning a receipt."""

    async def _drive() -> None:
        async def _boom() -> WorkerReceipt:
            raise error

        fut: asyncio.Task[WorkerReceipt] = asyncio.create_task(_boom())
        await asyncio.gather(fut, return_exceptions=True)
        session.verifier_futures[fut] = task
        session.handle_verifier_completion(fut)

    asyncio.run(_drive())


class AuditIntentModelTests(unittest.TestCase):
    """The intent contract and its compatibility with the existing task shape."""

    def test_verification_task_is_a_compatible_audit_intent(self) -> None:
        task = VerificationTask("task-1", "chain-1", "gate-1")
        self.assertIsInstance(task, AuditIntent)
        self.assertEqual(task.intent_id, "task-1")
        self.assertEqual(task.task_id, task.intent_id)
        self.assertEqual(task.status, VerificationTaskStatus.PENDING)
        self.assertIsNone(task.lease_expires_at)
        self.assertEqual(task.version, 1)
        self.assertEqual(task.attempts, 0)

    def test_audit_intent_rejects_an_empty_identifier_and_bad_version(self) -> None:
        with self.assertRaises(ValueError):
            AuditIntent(intent_id="")
        with self.assertRaises(ValueError):
            AuditIntent(intent_id="intent-1", version=0)
        with self.assertRaises(ValueError):
            AuditIntent(intent_id="intent-1", attempts=-1)

    def test_verification_task_still_requires_a_chain_and_a_gate(self) -> None:
        with self.assertRaises(ValueError):
            VerificationTask("task-1")

    def test_worker_receipt_defaults_to_a_completed_verification(self) -> None:
        receipt = WorkerReceipt(intent_id="intent-1", worker_id="verification-executor")
        self.assertEqual(receipt.status, VerificationTaskStatus.COMPLETED)
        self.assertEqual(receipt.intent_version, 1)
        self.assertIsNone(receipt.observation)

    def test_budget_rejects_a_non_positive_lease(self) -> None:
        with self.assertRaises(ValueError):
            CollaborationBudget(intent_lease_seconds=0.0)
        with self.assertRaises(ValueError):
            CollaborationBudget(max_intent_attempts=0)


class IntentLeaseTests(unittest.TestCase):
    """Intent registration, lease stamping, timeout reclamation and receipt versioning."""

    def setUp(self) -> None:
        self.now = [1000.0]
        self.budget = CollaborationBudget(
            intent_lease_seconds=30.0,
            max_intent_attempts=2,
            max_rounds_per_gate=3,
        )
        self.blackboard = CollaborationBlackboard(
            store=SecurityGraph(),
            project_id="default",
            budget=self.budget,
            clock=lambda: self.now[0],
        )
        self.blackboard.register_chain(_chain())

    def test_enqueue_registers_the_intent_and_counts_the_dispatch(self) -> None:
        task = self.blackboard.enqueue_task("chain-1", "gate-p3-waf")
        self.assertEqual(self.blackboard.intents_dispatched(), 1)
        intents = self.blackboard.snapshot_intents()
        self.assertEqual(len(intents), 1)
        self.assertIs(intents[0], task)
        self.assertEqual(self.blackboard.get_intent(task.intent_id), task)

    def test_claiming_a_task_stamps_the_lease_and_bumps_the_version(self) -> None:
        task = self.blackboard.enqueue_task("chain-1", "gate-p3-waf")
        claimed = self.blackboard.pop_next_pending_tasks(1)
        self.assertEqual([t.task_id for t in claimed], [task.task_id])
        self.assertEqual(task.status, VerificationTaskStatus.RUNNING)
        self.assertEqual(task.lease_expires_at, 1030.0)
        self.assertEqual(task.version, 2)
        self.assertEqual(task.attempts, 1)

    def test_expired_lease_is_reclaimed_and_dispatched_again(self) -> None:
        task = self.blackboard.enqueue_task("chain-1", "gate-p3-waf")
        self.blackboard.pop_next_pending_tasks(1)
        self.now[0] = 1031.0
        reclaimed = self.blackboard.reclaim_expired_leases()
        self.assertEqual([i.intent_id for i in reclaimed], [task.intent_id])
        self.assertEqual(task.status, VerificationTaskStatus.PENDING)
        self.assertIsNone(task.lease_expires_at)
        # The reclaimed intent is dispatchable again without burning a gate round.
        self.assertEqual(self.blackboard.snapshot_rounds_by_gate(), {"chain-1::gate-p3-waf": 1})
        claimed = self.blackboard.pop_next_pending_tasks(1)
        self.assertEqual([t.task_id for t in claimed], [task.task_id])
        self.assertEqual(task.version, 3)
        self.assertEqual(task.attempts, 2)
        self.assertEqual(self.blackboard.snapshot_rounds_by_gate(), {"chain-1::gate-p3-waf": 1})

    def test_lease_is_cancelled_after_the_attempt_budget_is_exhausted(self) -> None:
        task = self.blackboard.enqueue_task("chain-1", "gate-p3-waf")
        self.blackboard.pop_next_pending_tasks(1)
        self.now[0] = 1031.0
        self.blackboard.reclaim_expired_leases()
        self.blackboard.pop_next_pending_tasks(1)
        self.now[0] = 1062.0
        self.blackboard.reclaim_expired_leases()
        self.assertEqual(task.status, VerificationTaskStatus.CANCELLED)
        self.assertEqual(task.attempts, 2)
        self.assertEqual(self.blackboard.pop_next_pending_tasks(1), [])

    def test_a_running_intent_is_protected_from_reclamation(self) -> None:
        task = self.blackboard.enqueue_task("chain-1", "gate-p3-waf")
        self.blackboard.pop_next_pending_tasks(1)
        self.now[0] = 1031.0
        reclaimed = self.blackboard.reclaim_expired_leases(protected={task.intent_id})
        self.assertEqual(reclaimed, ())
        self.assertEqual(task.status, VerificationTaskStatus.RUNNING)

    def test_a_cancelled_task_is_not_reclaimed(self) -> None:
        task = self.blackboard.enqueue_task("chain-1", "gate-p3-waf")
        self.blackboard.pop_next_pending_tasks(1)
        self.blackboard.cancel_chain_tasks("chain-1", reason="operator stop", min_priority=1)
        self.now[0] = 1031.0
        self.assertEqual(self.blackboard.reclaim_expired_leases(), ())
        self.assertEqual(task.status, VerificationTaskStatus.CANCELLED)

    def test_a_stale_worker_receipt_is_rejected(self) -> None:
        task = self.blackboard.enqueue_task("chain-1", "gate-p3-waf")
        self.blackboard.pop_next_pending_tasks(1)
        stale = WorkerReceipt(
            intent_id=task.intent_id,
            worker_id="verification-executor",
            intent_version=task.version,
        )
        self.now[0] = 1031.0
        self.blackboard.reclaim_expired_leases()
        self.blackboard.pop_next_pending_tasks(1)
        self.assertGreater(task.version, stale.intent_version)
        self.assertFalse(self.blackboard.apply_worker_receipt(stale))
        self.assertEqual(self.blackboard.rejected_receipts(), 1)
        self.assertEqual(task.status, VerificationTaskStatus.RUNNING)

    def test_the_current_worker_receipt_is_applied(self) -> None:
        task = self.blackboard.enqueue_task("chain-1", "gate-p3-waf")
        self.blackboard.pop_next_pending_tasks(1)
        receipt = WorkerReceipt(
            intent_id=task.intent_id,
            worker_id="verification-executor",
            intent_version=task.version,
        )
        self.assertTrue(self.blackboard.apply_worker_receipt(receipt))
        self.assertEqual(task.status, VerificationTaskStatus.COMPLETED)
        self.assertIsNone(task.lease_expires_at)
        self.assertEqual(self.blackboard.rejected_receipts(), 0)


class IntentLoopCompletionTests(unittest.TestCase):
    """The programmatic end of the intent loop and the graph-change wake-up."""

    def test_a_run_without_any_new_intent_records_the_zero_intent_completion(self) -> None:
        coordinator = AsyncCollaborationCoordinator(store=SecurityGraph(), sandbox=_RecordingSandbox())
        report = coordinator.run_sync()
        self.assertEqual(report.completion_reason, "zero_intents")
        self.assertEqual(report.errors, ())

    def test_a_run_that_verifies_a_chain_completes_with_its_intent_receipt(self) -> None:
        sandbox = _RecordingSandbox()
        coordinator = AsyncCollaborationCoordinator(store=SecurityGraph(), sandbox=sandbox)
        report = coordinator.run_sync(initial_chains=[_chain()])
        self.assertEqual(report.errors, ())
        self.assertTrue(sandbox.replayed)
        task = report.tasks[0]
        self.assertEqual(task.status, VerificationTaskStatus.COMPLETED)
        self.assertIsNone(task.lease_expires_at)
        self.assertEqual(task.version, 2)

    def test_a_graph_change_outside_a_planning_turn_wakes_the_loop_up(self) -> None:
        coordinator = AsyncCollaborationCoordinator(
            store=SecurityGraph(), sandbox=_RecordingSandbox()
        )
        session = coordinator._create_session()
        self.assertIsInstance(session, _CoordinatorSession)
        session.blackboard.register_chain(_chain("chain-seeded"))
        session.last_graph_change_count = session.blackboard.graph_change_count()
        self.assertFalse(session.plan_graph_wakeup())
        # A chain registered after the planning round is new work worth planning.
        session.blackboard.register_chain(_chain("chain-new"))
        self.assertTrue(session.plan_graph_wakeup())
        self.assertEqual(session.graph_wakeups, 1)
        # The wake-up replanned the still-open chains instead of idling out.
        self.assertGreater(session.blackboard.intents_dispatched(), 0)

    def test_the_graph_wakeup_is_bounded(self) -> None:
        coordinator = AsyncCollaborationCoordinator(
            store=SecurityGraph(), sandbox=_RecordingSandbox()
        )
        session = coordinator._create_session()
        session.max_graph_wakeups = 1
        session.blackboard.register_chain(_chain("chain-seeded"))
        session.last_graph_change_count = session.blackboard.graph_change_count()
        session.blackboard.register_chain(_chain("chain-new-0"))
        self.assertTrue(session.plan_graph_wakeup())
        session.blackboard.register_chain(_chain("chain-new-1"))
        self.assertFalse(session.plan_graph_wakeup())
        self.assertEqual(session.graph_wakeups, 1)

    def test_the_completion_reason_reaches_the_cli_report_and_the_run_bundle(self) -> None:
        import json
        import tempfile
        from pathlib import Path

        from wallfacer.cli.render import _render_report
        from wallfacer.models import ConnectorStatus
        from wallfacer.workspace import WorkspaceStatus, save_run_audit

        report = AsyncCollaborationCoordinator(
            store=SecurityGraph(), sandbox=_RecordingSandbox()
        ).run_sync()
        self.assertEqual(report.completion_reason, "zero_intents")

        status = WorkspaceStatus(
            project_id="default",
            workspace_name="intent-lab",
            source_statuses={"src-code": ConnectorStatus.SYNCED},
            node_count=0,
            edge_count=0,
            unaligned_node_ids=[],
            chain_counts_by_status={},
        )
        payload = json.loads(
            _render_report(status, [], "json", collaboration_report=report)
        )
        self.assertEqual(payload["completion_reason"], "zero_intents")
        self.assertEqual(payload["collaboration"]["completion_reason"], "zero_intents")
        markdown = _render_report(status, [], "markdown", collaboration_report=report)
        self.assertIn("| Completion Reason | `zero_intents` |", markdown)

        with tempfile.TemporaryDirectory() as tmpdir:
            run_dir = save_run_audit(
                tmpdir,
                status=status,
                chains=[],
                run_id="run-intent-001",
                completion_reason="zero_intents",
            )
            summary = json.loads((Path(run_dir) / "summary.json").read_text(encoding="utf-8"))
            audit = json.loads((Path(run_dir) / "audit_log.json").read_text(encoding="utf-8"))
            self.assertEqual(summary["completion_reason"], "zero_intents")
            self.assertEqual(audit["completion_reason"], "zero_intents")

    def test_the_completion_reason_distinguishes_the_budget_exhaustion(self) -> None:
        session = AsyncCollaborationCoordinator(store=SecurityGraph())._create_session()
        session.budget_exhausted_reason = "Wall-clock budget of 1.0s exceeded."
        self.assertEqual(session.resolve_completion_reason(), "budget_exhausted")
        session.budget_exhausted_reason = None
        session.zero_intent_rounds = 1
        self.assertEqual(session.resolve_completion_reason(), "zero_intents")
        session.zero_intent_rounds = 0
        self.assertEqual(session.resolve_completion_reason(), "idle")


class IntentReceiptGuardTests(unittest.TestCase):
    """A stale, cancelled or crashed worker must never write to the blackboard."""

    def setUp(self) -> None:
        self.coordinator = AsyncCollaborationCoordinator(
            store=SecurityGraph(), sandbox=_RecordingSandbox()
        )
        self.session = self.coordinator._create_session()
        self.session.blackboard.register_chain(_chain())

    def _leased_task(self) -> VerificationTask:
        task = self.session.blackboard.enqueue_task("chain-1", "gate-p3-waf")
        self.session.blackboard.pop_next_pending_tasks(1)
        self.assertEqual(task.status, VerificationTaskStatus.RUNNING)
        return task

    def test_a_reclaimed_intent_rejects_the_late_receipt(self) -> None:
        task = self._leased_task()
        stale_receipt = WorkerReceipt(
            intent_id=task.intent_id,
            worker_id="verification-executor",
            intent_version=task.version,
            observation=_observation(task),
        )
        # The lease expires: the intent is reclaimed and leased again, so the
        # late answer belongs to a superseded attempt.
        self.session.blackboard.reclaim_expired_leases(now=time.monotonic() + 31.0)
        self.session.blackboard.pop_next_pending_tasks(1)
        self.assertGreater(task.version, stale_receipt.intent_version)

        _deliver_receipt(self.session, task, stale_receipt)

        self.assertEqual(self.session.blackboard.rejected_receipts(), 1)
        self.assertEqual(self.session.blackboard.snapshot_observations(), ())
        chain = self.session.blackboard.get_chain("chain-1")
        self.assertIsNotNone(chain)
        self.assertEqual(chain.gates[0].verdict, GateVerdict.UNKNOWN)

    def test_a_reclaimed_but_not_released_intent_rejects_the_late_receipt(self) -> None:
        task = self._leased_task()
        late_receipt = WorkerReceipt(
            intent_id=task.intent_id,
            worker_id="verification-executor",
            intent_version=task.version,
            observation=_observation(task),
        )
        # The intent is reclaimed and waits for a free slot: its version token
        # still matches, so only the running state can reject the late answer.
        self.session.blackboard.reclaim_expired_leases(now=time.monotonic() + 31.0)
        self.assertEqual(task.status, VerificationTaskStatus.PENDING)

        self.assertFalse(self.session.blackboard.apply_worker_receipt(late_receipt))
        self.assertEqual(self.session.blackboard.rejected_receipts(), 1)
        self.assertEqual(task.status, VerificationTaskStatus.PENDING)

    def test_a_cancelled_intent_is_not_revived_by_a_late_receipt(self) -> None:
        task = self._leased_task()
        late_receipt = WorkerReceipt(
            intent_id=task.intent_id,
            worker_id="verification-executor",
            intent_version=task.version,
            observation=_observation(task),
        )
        self.session.blackboard.cancel_chain_tasks(
            "chain-1", reason="operator stop", min_priority=1
        )
        self.assertEqual(task.status, VerificationTaskStatus.CANCELLED)
        self.assertIsNone(task.lease_expires_at)

        self.assertFalse(self.session.blackboard.apply_worker_receipt(late_receipt))
        self.assertEqual(self.session.blackboard.rejected_receipts(), 1)
        self.assertEqual(task.status, VerificationTaskStatus.CANCELLED)

        _deliver_receipt(self.session, task, late_receipt)
        self.assertEqual(task.status, VerificationTaskStatus.CANCELLED)
        self.assertEqual(self.session.blackboard.snapshot_observations(), ())

    def test_a_crashed_verifier_releases_its_lease(self) -> None:
        task = self._leased_task()
        _deliver_failure(self.session, task, RuntimeError("sandbox crashed"))
        self.assertEqual(task.status, VerificationTaskStatus.FAILED)
        self.assertIsNone(task.lease_expires_at)
        self.assertEqual(self.session.blackboard.pop_next_pending_tasks(1), [])
        self.assertTrue(self.session.errors)
        self.assertIn("sandbox crashed", self.session.errors[0])

    def test_a_single_graph_wakeup_that_converges_is_reported_as_idle(self) -> None:
        session = self.session
        session.blackboard.register_chain(_chain("chain-2"))
        session.last_graph_change_count = session.blackboard.graph_change_count()
        # An earlier planning round dispatched nothing, but the graph changed.
        session.zero_intent_rounds = 1
        session.blackboard.register_chain(_chain("chain-3"))

        self.assertTrue(session.plan_graph_wakeup())
        self.assertEqual(session.graph_wakeups, 1)
        # The wake-up dispatched new intents, so the zero-intent streak is gone.
        self.assertEqual(session.zero_intent_rounds, 0)
        self.assertFalse(session.graph_wakeup_exhausted)
        # Nothing is waiting any more, so the loop converged normally.
        self.assertFalse(session.plan_graph_wakeup())
        self.assertEqual(session.resolve_completion_reason(), "idle")

    def test_the_graph_wakeup_exhaustion_is_reported_when_work_stays_pending(self) -> None:
        session = self.session
        session.max_graph_wakeups = 1
        session.blackboard.register_chain(_chain("chain-2"))
        session.last_graph_change_count = session.blackboard.graph_change_count()
        session.blackboard.register_chain(_chain("chain-3"))

        self.assertTrue(session.plan_graph_wakeup())
        self.assertEqual(session.graph_wakeups, 1)
        # New work arrives while the wake-up budget is already exhausted.
        session.blackboard.register_chain(_chain("chain-4"))
        self.assertFalse(session.plan_graph_wakeup())
        self.assertTrue(session.graph_wakeup_exhausted)
        self.assertEqual(session.resolve_completion_reason(), "graph_wakeup_exhausted")


class CoverageStallAndOrchestrationEvalTests(unittest.TestCase):
    """M13-5: Coverage Delta stall brake and 0-Token orchestration eval suite."""

    def test_stall_brake_rejects_invalid_budget_and_triggers_after_k_rounds(self) -> None:
        with self.assertRaises(ValueError):
            CollaborationBudget(stall_round_limit=0)

        coordinator = AsyncCollaborationCoordinator(
            store=SecurityGraph(),
            project_id="proj-stall",
            sandbox=_RecordingSandbox(),
            budget=CollaborationBudget(stall_round_limit=2),
        )
        session = coordinator._create_session()
        blackboard = session.blackboard
        self.assertFalse(session.check_coverage_delta())
        self.assertEqual(session.stall_rounds, 1)
        self.assertFalse(session.coverage_stalled)

        # Expanding an anchor increases coverage_signature and resets stall_rounds.
        self.assertTrue(blackboard.try_mark_anchor_expanded("anchor-1"))
        self.assertFalse(session.check_coverage_delta())
        self.assertEqual(session.stall_rounds, 0)

        # Two consecutive zero-delta rounds trip the stall brake.
        self.assertFalse(session.check_coverage_delta())
        self.assertTrue(session.check_coverage_delta())
        self.assertTrue(session.coverage_stalled)
        self.assertEqual(session.resolve_completion_reason(), "coverage_stall")

    def test_consecutive_inconclusive_observations_trigger_stall_and_cancel_in_flight(self) -> None:
        """Real INCONCLUSIVE record_observation() calls must not reset coverage_signature,
        and tripping coverage_stall must cancel in-flight futures and release leases."""
        coordinator = AsyncCollaborationCoordinator(
            store=SecurityGraph(),
            project_id="proj-stall-real",
            sandbox=_RecordingSandbox(),
            budget=CollaborationBudget(stall_round_limit=2),
        )
        session = coordinator._create_session()
        chain = _chain("chain-stall")
        session.blackboard.register_chain(chain)
        session.last_coverage_signature = session.blackboard.coverage_signature()

        # Enqueue and lease a second task to simulate an in-flight worker on another chain.
        other_chain = _chain("chain-inflight")
        session.blackboard.register_chain(other_chain)
        inflight_task = session.blackboard.enqueue_task("chain-inflight", "gate-p3-waf")
        session.blackboard.pop_next_pending_tasks(1)
        self.assertEqual(inflight_task.status, VerificationTaskStatus.RUNNING)
        self.assertIsNotNone(inflight_task.lease_expires_at)

        async def _verify_stall_and_cancel() -> None:
            pending_future: asyncio.Task[WorkerReceipt] = asyncio.create_task(asyncio.sleep(30))  # type: ignore[arg-type]
            session.verifier_futures[pending_future] = inflight_task

            # Round 1 & 2: real INCONCLUSIVE observations recorded via blackboard.record_observation().
            for round_idx in (1, 2):
                task = session.blackboard.enqueue_task("chain-stall", "gate-p3-waf")
                obs = ExecutionObservation(
                    task_id=task.task_id,
                    chain_id="chain-stall",
                    gate_id="gate-p3-waf",
                    outcome=ObservationOutcome.INCONCLUSIVE,
                    round_index=round_idx,
                    evidences=(
                        Evidence(
                            source="sandbox:test",
                            location=f"round-{round_idx}",
                            summary="inconclusive probe",
                        ),
                    ),
                )
                self.assertTrue(session.blackboard.record_observation(obs))
                stalled = session.check_coverage_delta()
                if round_idx == 1:
                    self.assertFalse(stalled)
                    self.assertEqual(session.stall_rounds, 1)
                else:
                    self.assertTrue(stalled)
                    self.assertTrue(session.coverage_stalled)

            session.cancel_in_flight_work("Coverage stall brake triggered.")
            await asyncio.sleep(0)
            self.assertTrue(pending_future.cancelled())
            self.assertEqual(inflight_task.status, VerificationTaskStatus.CANCELLED)
            self.assertIsNone(inflight_task.lease_expires_at)
            for t in session.blackboard.snapshot_tasks():
                self.assertNotEqual(t.status, VerificationTaskStatus.RUNNING)

        asyncio.run(_verify_stall_and_cancel())

    def test_full_coordinator_run_trips_coverage_stall_on_repeated_inconclusive(self) -> None:
        """End-to-end AsyncCollaborationCoordinator.run() stops with coverage_stall
        when consecutive verifier rounds return INCONCLUSIVE without new knowledge."""

        class _InconclusiveSandbox(_RecordingSandbox):
            def replay_task(
                self,
                chain: AttackChain,
                task: VerificationTask,
                cancel_event: Any = None,
            ) -> ExecutionObservation:
                self.replayed.append(task.task_id)
                return ExecutionObservation(
                    task_id=task.task_id,
                    chain_id=chain.chain_id,
                    gate_id=task.gate_id,
                    outcome=ObservationOutcome.INCONCLUSIVE,
                    round_index=task.round_index,
                    evidences=(
                        Evidence(
                            source="sandbox:inconclusive",
                            location=f"{chain.chain_id}::{task.gate_id}",
                            summary="probe returned inconclusive",
                        ),
                    ),
                )

        sandbox = _InconclusiveSandbox()
        chains = [_chain("chain-inc-1"), _chain("chain-inc-2"), _chain("chain-inc-3")]
        coordinator = AsyncCollaborationCoordinator(
            store=SecurityGraph(),
            project_id="proj-stall-e2e",
            sandbox=sandbox,
            budget=CollaborationBudget(
                max_concurrent_verifications=1,
                stall_round_limit=2,
            ),
        )
        report = asyncio.run(coordinator.run(initial_chains=chains))
        self.assertEqual(report.completion_reason, "coverage_stall")
        self.assertEqual(len(sandbox.replayed), 2)
        for task in report.tasks:
            self.assertNotEqual(task.status, VerificationTaskStatus.RUNNING)

    def test_m13_orchestration_eval_suite_zero_token(self) -> None:
        import json
        from pathlib import Path

        from wallfacer.workers.policy import frame_untrusted_output, verify_framed_output

        suite_path = (
            Path(__file__).resolve().parents[1]
            / "benchmarks"
            / "eval"
            / "m13_orchestration_cases.json"
        )
        suite = json.loads(suite_path.read_text(encoding="utf-8"))
        self.assertEqual(suite["suite_id"], "wallfacer-m13-orchestration-eval-v1")
        for case in suite["cases"]:
            cat = case["category"]
            if cat in ("stall_brake", "hint_handoff"):
                budget = CollaborationBudget(stall_round_limit=int(case["stall_round_limit"]))
                coordinator = AsyncCollaborationCoordinator(
                    store=SecurityGraph(),
                    project_id=case["case_id"],
                    sandbox=_RecordingSandbox(),
                    budget=budget,
                )
                session = coordinator._create_session()
                blackboard = session.blackboard
                stalled = False
                for idx, rnd in enumerate(case["rounds"]):
                    if rnd.get("new_anchor"):
                        blackboard.try_mark_anchor_expanded(f"anchor-{idx}")
                    stalled = session.check_coverage_delta()
                exp = case["expected"]
                self.assertEqual(stalled, exp["stalled"], case["case_id"])
                self.assertEqual(session.stall_rounds, exp["stall_rounds"], case["case_id"])
                self.assertEqual(
                    session.resolve_completion_reason(),
                    exp["completion_reason"],
                    case["case_id"],
                )
            elif cat == "prompt_injection_framing":
                from dataclasses import replace

                framed = frame_untrusted_output(
                    case["payload"],
                    worker_id=case["source"],
                )
                self.assertTrue(verify_framed_output(framed))
                self.assertFalse(verify_framed_output(replace(framed, nonce="deadbeef")))
                self.assertFalse(
                    verify_framed_output(replace(framed, framed_text=framed.framed_text + "\nextra"))
                )
            else:
                self.fail(f"Unknown eval case category: {cat!r}")


if __name__ == "__main__":
    unittest.main()
