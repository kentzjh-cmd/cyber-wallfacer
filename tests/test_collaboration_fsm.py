"""Table-driven FSM, version, priority-pruning, and concurrency invariant tests."""

from __future__ import annotations

import concurrent.futures
import time
import unittest

from wallfacer.deduction import (
    COLLABORATION_TRANSITIONS,
    AsyncCollaborationCoordinator,
    CollaborationBlackboard,
    CollaborationPhase,
)
from wallfacer.deduction.collaboration import _CoordinatorSession
from wallfacer.graph import SecurityGraph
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
    ObservationOutcome,
    ProofOfClosureResult,
    RemediationOption,
    SandboxReplayResult,
    VerificationLevel,
    VerificationTask,
    VerificationTaskStatus,
)


def _ev(summary: str, source: str = "sandbox") -> Evidence:
    return Evidence(source=source, location="test-loc", summary=summary)


def _gate(
    gate_id: str,
    stage: KillChainStage,
    priority: int,
    verdict: GateVerdict = GateVerdict.PARTIAL,
    *,
    layer: ControlLayer = ControlLayer.WAF,
    evidences: list[Evidence] | None = None,
) -> ControlGate:
    return ControlGate(
        gate_id=gate_id,
        layer=layer,
        stage=stage,
        priority=priority,
        description=f"Gate {gate_id}",
        verdict=verdict,
        evidences=list(evidences) if evidences else [],
    )


def _multi_gate_chain(chain_id: str) -> AttackChain:
    return AttackChain(
        chain_id=chain_id,
        target_node_id=f"sink-{chain_id}",
        path_node_ids=[f"waf-{chain_id}", f"sink-{chain_id}"],
        gates=[
            _gate("g-p1-lat", KillChainStage.LATERAL_MOVEMENT, 1, layer=ControlLayer.IDENTITY),
            _gate("g-p1-edr", KillChainStage.EDR_EVASION, 1, GateVerdict.UNKNOWN, layer=ControlLayer.EDR),
            _gate("g-p2-priv", KillChainStage.PRIVILEGE_ESCALATION, 2, layer=ControlLayer.HOST),
            _gate("g-p3-waf", KillChainStage.WAF_BYPASS, 3, layer=ControlLayer.WAF),
        ],
        status=ChainStatus.NEEDS_SANDBOX_CHECK,
        exploit_hypothesis=ExploitHypothesis(
            vuln_type="SQLi",
            vector="GET /api/orders?q=1",
            entry_point="/api/orders",
            minimal_payload="' OR 1=1--",
            expected_indicator="rows>=1",
        ),
    )


class CollaborationFSMTransitionTests(unittest.TestCase):
    def test_transition_table_completeness_and_terminal_phase(self) -> None:
        self.assertEqual(set(COLLABORATION_TRANSITIONS.keys()), set(CollaborationPhase))
        self.assertEqual(COLLABORATION_TRANSITIONS[CollaborationPhase.COMPLETED], frozenset())
        for phase, targets in COLLABORATION_TRANSITIONS.items():
            self.assertTrue(
                all(isinstance(target, CollaborationPhase) for target in targets),
                f"Invalid targets for {phase}",
            )

    def test_illegal_fsm_transitions_raise_runtime_error(self) -> None:
        session = AsyncCollaborationCoordinator(store=SecurityGraph())._create_session()
        illegal_cases = [
            (CollaborationPhase.SEEDING, CollaborationPhase.COMPLETED),
            (CollaborationPhase.SEEDING, CollaborationPhase.DISPATCHING),
            (CollaborationPhase.INITIAL_PLANNING, CollaborationPhase.WAITING),
            (CollaborationPhase.DISPATCHING, CollaborationPhase.PROCESSING_EVENTS),
            (CollaborationPhase.WAITING, CollaborationPhase.INITIAL_PLANNING),
            (CollaborationPhase.PROCESSING_EVENTS, CollaborationPhase.COMPLETED),
            (CollaborationPhase.HANDLING_BUDGET, CollaborationPhase.DISPATCHING),
            (CollaborationPhase.COMPLETED, CollaborationPhase.SEEDING),
        ]
        for start_phase, bad_next in illegal_cases:
            with self.subTest(start=start_phase, bad_next=bad_next):
                self.assertIsInstance(session, _CoordinatorSession)
                session.phase = start_phase
                with self.assertRaises(RuntimeError):
                    session.transition(bad_next)


class StaleObservationAndGateVersionTests(unittest.TestCase):
    def test_table_driven_observation_precedence_invariants(self) -> None:
        cases: list[tuple[str, list[tuple[ObservationOutcome, int, bool]], GateVerdict, bool]] = [
            (
                "blocked_then_triggered_allows_bypass_forbids_blocked",
                [
                    (ObservationOutcome.BLOCKED, 1, True),
                    (ObservationOutcome.TRIGGERED, 2, True),
                ],
                GateVerdict.BYPASSED,
                False,
            ),
            (
                "triggered_then_stale_blocked_never_reverts",
                [
                    (ObservationOutcome.TRIGGERED, 1, True),
                    (ObservationOutcome.BLOCKED, 2, True),
                ],
                GateVerdict.BYPASSED,
                False,
            ),
            (
                "consecutive_blocked_justifies_blocked_only",
                [
                    (ObservationOutcome.BLOCKED, 1, True),
                    (ObservationOutcome.BLOCKED, 2, True),
                ],
                GateVerdict.BLOCKED,
                True,
            ),
            (
                "inconclusive_only_justifies_neither",
                [
                    (ObservationOutcome.INCONCLUSIVE, 1, True),
                ],
                GateVerdict.UNKNOWN,
                False,
            ),
            (
                "evidence_less_blocked_rejected",
                [
                    (ObservationOutcome.BLOCKED, 1, False),
                ],
                GateVerdict.UNKNOWN,
                False,
            ),
        ]
        for name, obs_specs, expected_bypass_or_block, allow_blocked in cases:
            with self.subTest(case=name):
                graph = SecurityGraph()
                bb = CollaborationBlackboard(store=graph)
                chain = _multi_gate_chain("c-obs")
                bb.register_chain(chain)
                for idx, (outcome, rnd, has_ev) in enumerate(obs_specs, start=1):
                    task = bb.enqueue_task("c-obs", "g-p3-waf")
                    ev = (_ev(f"obs-{idx}"),) if has_ev else ()
                    bb.record_observation(
                        ExecutionObservation(
                            task_id=task.task_id,
                            chain_id="c-obs",
                            gate_id="g-p3-waf",
                            outcome=outcome,
                            evidences=ev,
                            round_index=rnd,
                        )
                    )
                blocked_match = bb.has_matching_sandbox_observation(
                    "c-obs", "g-p3-waf", GateVerdict.BLOCKED
                )
                bypass_match = bb.has_matching_sandbox_observation(
                    "c-obs", "g-p3-waf", GateVerdict.BYPASSED
                )
                if allow_blocked:
                    self.assertIsNotNone(blocked_match)
                    self.assertIsNone(bypass_match)
                elif expected_bypass_or_block == GateVerdict.BYPASSED:
                    self.assertIsNotNone(bypass_match)
                    self.assertIsNone(blocked_match)
                else:
                    self.assertIsNone(blocked_match)
                    self.assertIsNone(bypass_match)

    def test_monotonic_gate_version_prevents_stale_deferred_block_flush(self) -> None:
        graph = SecurityGraph()
        chain = _multi_gate_chain("c-ver")
        graph.save_chain(chain)
        session = AsyncCollaborationCoordinator(store=graph)._create_session()
        session.blackboard.register_chain(chain)

        v0 = session.blackboard.gate_version("c-ver", "g-p3-waf")
        self.assertEqual(v0, 0)

        t1 = session.blackboard.enqueue_task("c-ver", "g-p3-waf")
        deferred_blocked = ExecutionObservation(
            task_id=t1.task_id,
            chain_id="c-ver",
            gate_id="g-p3-waf",
            outcome=ObservationOutcome.BLOCKED,
            evidences=(_ev("round 1 blocked"),),
            round_index=1,
        )
        session.deferred_blocked_obs[("c-ver", "g-p3-waf")] = (deferred_blocked, v0)

        # Explicit update advances version to v1 (e.g., BYPASSED or explicit UNKNOWN)
        session.blackboard.apply_verified_gate(
            "c-ver",
            ControlGate(
                gate_id="g-p3-waf",
                layer=ControlLayer.WAF,
                stage=KillChainStage.WAF_BYPASS,
                description="Explicit bypass update",
                verdict=GateVerdict.BYPASSED,
                verification_level=VerificationLevel.SANDBOX_CONFIRMED,
                evidences=[_ev("explicit bypass")],
            ),
        )
        v1 = session.blackboard.gate_version("c-ver", "g-p3-waf")
        self.assertEqual(v1, 1)

        # Flushing deferred BLOCKED stamped at v0 must NOT overwrite the v1 verdict
        session.flush_deferred_blocked_observations()
        updated = session.blackboard.get_chain("c-ver")
        assert updated is not None
        g_waf = next(g for g in updated.gates if g.gate_id == "g-p3-waf")
        self.assertEqual(g_waf.verdict, GateVerdict.BYPASSED)


class PriorityPruningAndSiblingTests(unittest.TestCase):
    def test_table_driven_pruning_and_sibling_isolation(self) -> None:
        # Each tuple: (action, target_chain, target_gate, expected_cancelled_on_A, expected_cancelled_on_B)
        cases: list[tuple[str, str, str, set[str], set[str]]] = [
            (
                "p1_blocked_cancels_same_chain_p1_and_lower_only",
                "chain-A",
                "g-p1-lat",
                {"g-p1-edr", "g-p2-priv", "g-p3-waf"},
                set(),
            ),
            (
                "p3_blocked_does_not_cancel_same_chain_p1_or_p2",
                "chain-A",
                "g-p3-waf",
                set(),
                set(),
            ),
            (
                "p1_bypassed_does_not_cancel_siblings",
                "chain-A",
                "g-p1-lat",
                set(),
                set(),
            ),
            (
                "close_chain_A_cancels_all_A_only",
                "chain-A",
                "g-p1-lat",
                {"g-p1-lat", "g-p1-edr", "g-p2-priv", "g-p3-waf"},
                set(),
            ),
        ]

        for name, target_cid, target_gid, exp_a, exp_b in cases:
            with self.subTest(case=name):
                graph = SecurityGraph()
                bb = CollaborationBlackboard(store=graph)
                chain_a = _multi_gate_chain("chain-A")
                chain_b = _multi_gate_chain("chain-B")
                bb.register_chain(chain_a)
                bb.register_chain(chain_b)

                tasks_a = {
                    g.gate_id: bb.enqueue_task(
                        "chain-A", g.gate_id, stage=g.stage, priority=g.priority
                    )
                    for g in chain_a.gates
                }
                tasks_b = {
                    g.gate_id: bb.enqueue_task(
                        "chain-B", g.gate_id, stage=g.stage, priority=g.priority
                    )
                    for g in chain_b.gates
                }

                if name == "close_chain_A_cancels_all_A_only":
                    rem = RemediationOption(
                        layer=ControlLayer.WAF,
                        title="Enable blocking WAF policy",
                        action_type="waf_enable_block",
                        estimated_cost="low",
                        target_stage=KillChainStage.WAF_BYPASS,
                    )
                    bb.mark_chain_closed(target_cid, rem, [_ev("closure proof")])
                else:
                    verdict = (
                        GateVerdict.BYPASSED
                        if name == "p1_bypassed_does_not_cancel_siblings"
                        else GateVerdict.BLOCKED
                    )
                    outcome = (
                        ObservationOutcome.TRIGGERED
                        if verdict == GateVerdict.BYPASSED
                        else ObservationOutcome.BLOCKED
                    )
                    target_task = tasks_a[target_gid]
                    bb.record_observation(
                        ExecutionObservation(
                            task_id=target_task.task_id,
                            chain_id=target_cid,
                            gate_id=target_gid,
                            outcome=outcome,
                            evidences=(_ev(f"obs-{verdict.value}"),),
                            round_index=target_task.round_index,
                        )
                    )
                    gate_meta = next(g for g in chain_a.gates if g.gate_id == target_gid)
                    bb.apply_verified_gate(
                        target_cid,
                        ControlGate(
                            gate_id=target_gid,
                            layer=gate_meta.layer,
                            stage=gate_meta.stage,
                            priority=gate_meta.priority,
                            description=f"Verified {verdict.value}",
                            verdict=verdict,
                            verification_level=VerificationLevel.SANDBOX_CONFIRMED,
                            evidences=[_ev(f"verified-{verdict.value}")],
                        ),
                    )

                cancelled_a: set[str] = set()
                for gid, t in tasks_a.items():
                    task_obj = bb.get_task(t.task_id)
                    if task_obj is not None and task_obj.status == VerificationTaskStatus.CANCELLED:
                        cancelled_a.add(gid)
                cancelled_b: set[str] = set()
                for gid, t in tasks_b.items():
                    task_obj = bb.get_task(t.task_id)
                    if task_obj is not None and task_obj.status == VerificationTaskStatus.CANCELLED:
                        cancelled_b.add(gid)
                self.assertEqual(cancelled_a, exp_a)
                self.assertEqual(cancelled_b, exp_b)


class BlackboardThreadInterleavingInvariantTests(unittest.TestCase):
    def test_concurrent_workers_preserve_blackboard_invariants(self) -> None:
        graph = SecurityGraph()
        budget = CollaborationBudget(
            max_total_tasks=48,
            max_rounds_per_gate=6,
            max_concurrent_verifications=4,
            max_wall_clock_seconds=30.0,
        )
        bb = CollaborationBlackboard(store=graph, budget=budget)
        chain_ids = ("c-1", "c-2", "c-3")
        for cid in chain_ids:
            bb.register_chain(_multi_gate_chain(cid))

        def _worker(worker_idx: int) -> int:
            updates = 0
            cid = chain_ids[worker_idx % len(chain_ids)]
            for step in range(8):
                try:
                    task = bb.enqueue_task(
                        cid,
                        "g-p3-waf",
                        stage=KillChainStage.WAF_BYPASS,
                        priority=3,
                    )
                except Exception:
                    task = None
                claimed = bb.pop_next_pending_tasks(1)
                for c_task in claimed:
                    if c_task.task_id.endswith(("3", "7")):
                        bb.cancel_chain_tasks(c_task.chain_id, reason="race-cancel", min_priority=3)
                    bb.record_observation(
                        ExecutionObservation(
                            task_id=c_task.task_id,
                            chain_id=c_task.chain_id,
                            gate_id=c_task.gate_id,
                            outcome=ObservationOutcome.TRIGGERED,
                            evidences=(_ev(f"worker-{worker_idx}-step-{step}"),),
                            round_index=c_task.round_index,
                        )
                    )
                if task is not None and step % 3 == 0:
                    bb.apply_verified_gate(
                        cid,
                        ControlGate(
                            gate_id="g-p3-waf",
                            layer=ControlLayer.WAF,
                            stage=KillChainStage.WAF_BYPASS,
                            priority=3,
                            description="Concurrent bypass",
                            verdict=GateVerdict.BYPASSED,
                            verification_level=VerificationLevel.SANDBOX_CONFIRMED,
                            evidences=[_ev(f"gate-w{worker_idx}-s{step}")],
                        ),
                    )
                    updates += 1
            return updates

        with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
            total_updates = sum(pool.map(_worker, range(6)))

        tasks = bb.snapshot_tasks()
        self.assertLessEqual(len(tasks), budget.max_total_tasks)
        for round_count in bb.rounds_by_gate.values():
            self.assertLessEqual(round_count, budget.max_rounds_per_gate)

        obs_task_ids = {o.task_id for o in bb.snapshot_observations()}
        self.assertEqual(obs_task_ids & set(bb.cancelled_task_ids), set())

        total_recorded_versions = sum(
            bb.gate_version(cid, "g-p3-waf") for cid in chain_ids
        )
        self.assertEqual(total_recorded_versions, total_updates)
        for cid in chain_ids:
            ch = bb.get_chain(cid)
            assert ch is not None
            for gate in ch.gates:
                if gate.verdict in (GateVerdict.BLOCKED, GateVerdict.BYPASSED):
                    self.assertGreater(len(gate.evidences), 0)


class _MultiChainInterleavingSandbox:
    def __init__(self, delay_seconds: float = 0.0) -> None:
        self.delay_seconds = delay_seconds

    def replay_task(self, chain: AttackChain, task: VerificationTask) -> ExecutionObservation:
        if self.delay_seconds > 0:
            time.sleep(self.delay_seconds)
        if chain.chain_id == "chain-A" and task.gate_id == "g-p1-lat":
            return ExecutionObservation(
                task_id=task.task_id,
                chain_id=chain.chain_id,
                gate_id=task.gate_id,
                outcome=ObservationOutcome.BLOCKED,
                evidences=(_ev("P1 blocked chain-A"),),
                round_index=task.round_index,
                replay_result=SandboxReplayResult(
                    chain.chain_id, task.gate_id, True, False, 403, probe_executed=True
                ),
            )
        return ExecutionObservation(
            task_id=task.task_id,
            chain_id=chain.chain_id,
            gate_id=task.gate_id,
            outcome=ObservationOutcome.TRIGGERED,
            evidences=(_ev(f"triggered {chain.chain_id}:{task.gate_id}"),),
            round_index=task.round_index,
            replay_result=SandboxReplayResult(
                chain.chain_id, task.gate_id, False, True, 200, probe_executed=True
            ),
        )

    def verify_gate(self, chain: AttackChain, gate: ControlGate) -> ControlGate:
        return gate

    def replay_chain(self, chain: AttackChain) -> SandboxReplayResult:
        return SandboxReplayResult(chain.chain_id, "gate", False, True, 200)

    def verify_closure(
        self, chain: AttackChain, remediation: RemediationOption
    ) -> ProofOfClosureResult:
        return ProofOfClosureResult(chain.chain_id, remediation, True, evidences=[_ev("closed")])


class AsyncCoordinatorFSMIntegrationTests(unittest.TestCase):
    def test_cross_chain_blocking_never_cancels_sibling_chain(self) -> None:
        graph = SecurityGraph()
        # Both chains start with a P1 gate and a P3 gate; with max_concurrent_verifications=2,
        # the P1 tasks run concurrently first so P3 tasks remain deterministically queued until
        # chain-A's P1 BLOCKED cancels chain-A:g-p3-waf while leaving chain-B:g-p3-waf intact.
        chain_a = AttackChain(
            chain_id="chain-A",
            target_node_id="sink-a",
            path_node_ids=["waf-a", "sink-a"],
            gates=[
                _gate("g-p1-lat", KillChainStage.LATERAL_MOVEMENT, 1, layer=ControlLayer.IDENTITY),
                _gate("g-p3-waf", KillChainStage.WAF_BYPASS, 3, layer=ControlLayer.WAF),
            ],
            status=ChainStatus.NEEDS_SANDBOX_CHECK,
        )
        chain_b = AttackChain(
            chain_id="chain-B",
            target_node_id="sink-b",
            path_node_ids=["waf-b", "sink-b"],
            gates=[
                _gate("g-p1-lat", KillChainStage.LATERAL_MOVEMENT, 1, layer=ControlLayer.IDENTITY),
                _gate("g-p3-waf", KillChainStage.WAF_BYPASS, 3, layer=ControlLayer.WAF),
            ],
            status=ChainStatus.NEEDS_SANDBOX_CHECK,
        )
        graph.save_chain(chain_a)
        graph.save_chain(chain_b)

        events: list[str] = []
        report = AsyncCollaborationCoordinator(
            store=graph,
            sandbox=_MultiChainInterleavingSandbox(),
            llm_client=None,
            budget=CollaborationBudget(max_concurrent_verifications=2),
            on_progress=lambda payload: events.append(str(payload["event"])),
        ).run_sync(initial_chains=[chain_a, chain_b])

        by_id = {c.chain_id: c for c in report.chains}
        self.assertEqual(by_id["chain-A"].status, ChainStatus.MITIGATED)
        self.assertEqual(by_id["chain-B"].status, ChainStatus.EXPLOITABLE)
        self.assertEqual(events[0], "initialized")
        cancelled_gates = [
            (t.chain_id, t.gate_id)
            for t in report.tasks
            if t.status == VerificationTaskStatus.CANCELLED
        ]
        self.assertEqual(cancelled_gates, [("chain-A", "g-p3-waf")])

    def test_wall_clock_budget_exhaustion_cancels_in_flight_tasks_cleanly(self) -> None:
        graph = SecurityGraph()
        chain = AttackChain(
            chain_id="chain-slow",
            target_node_id="sink-slow",
            path_node_ids=["waf-slow", "sink-slow"],
            gates=[_gate("g-p3-waf", KillChainStage.WAF_BYPASS, 3)],
            status=ChainStatus.NEEDS_SANDBOX_CHECK,
        )
        graph.save_chain(chain)
        report = AsyncCollaborationCoordinator(
            store=graph,
            sandbox=_MultiChainInterleavingSandbox(delay_seconds=0.35),
            llm_client=None,
            budget=CollaborationBudget(
                max_concurrent_verifications=1,
                max_wall_clock_seconds=0.05,
            ),
        ).run_sync(initial_chains=[chain])

        self.assertIsNotNone(report.budget_exhausted_reason)
        self.assertIn("Wall-clock budget", report.budget_exhausted_reason or "")
        self.assertGreaterEqual(len(report.cancelled_task_ids), 1)
        self.assertEqual(
            report.tasks[0].status,
            VerificationTaskStatus.CANCELLED,
        )
        # Verify telemetry remains consistent even on timeout
        self.assertEqual(report.telemetry.probes_sent, 0)
        self.assertGreaterEqual(report.telemetry.elapsed_ms, 0.0)


if __name__ == "__main__":
    unittest.main()
