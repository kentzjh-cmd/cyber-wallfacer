"""Probe payload provenance tests.

A verification probe may carry a *mutated* payload (an encoding variant, or an
agent-proposed candidate exploit).  A blocked mutation only proves that the
mutation was rejected, so it must never settle a control gate as blocked; only
a probe that replayed the chain's canonical exploit payload may do that.
"""

from __future__ import annotations

import unittest

from wallfacer.graph import SecurityGraph
from wallfacer.legacy import (
    AsyncCollaborationCoordinator,
    CollaborationBlackboard,
)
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
    VerificationTask,
)
from wallfacer.sandbox import LocalRuleSandbox
from wallfacer.sandbox.payload import apply_payload_encoding, canonical_payload_match

_CANONICAL_PAYLOAD = '{"id":"1\\u0027 OR 1=1--"}'
_MUTATED_PAYLOAD = '{"id": "1\' OR 1=1--"}'


def _chain() -> AttackChain:
    """Return a single-gate WAF chain carrying the canonical exploit payload."""
    return AttackChain(
        chain_id="c-payload",
        target_node_id="sink-1",
        path_node_ids=["sink-1"],
        gates=[
            ControlGate(
                gate_id="gate-p3-waf",
                layer=ControlLayer.WAF,
                stage=KillChainStage.WAF_BYPASS,
                description="WAF gate",
                verdict=GateVerdict.PARTIAL,
            )
        ],
        status=ChainStatus.NEEDS_SANDBOX_CHECK,
        exploit_hypothesis=ExploitHypothesis(
            vuln_type="SQLi",
            vector="GET /api/orders",
            entry_point="/api/orders",
            minimal_payload=_CANONICAL_PAYLOAD,
            expected_indicator="sink_execution_canary",
        ),
    )


def _observation(
    outcome: ObservationOutcome,
    *,
    canonical: bool | None,
    task_id: str = "task-0001",
) -> ExecutionObservation:
    """Return a sandbox observation carrying optional payload provenance."""
    artifacts: dict[str, object] = {"http_status": 403}
    if canonical is not None:
        artifacts["canonical_payload_match"] = canonical
    return ExecutionObservation(
        task_id=task_id,
        chain_id="c-payload",
        gate_id="gate-p3-waf",
        outcome=outcome,
        runtime_artifacts=artifacts,
        evidences=(
            Evidence(
                source="local-rule-sandbox",
                location="rule:942100",
                summary="probe rejected by WAF rule 942100",
            ),
        ),
        round_index=1,
    )


class PayloadEncodingTests(unittest.TestCase):
    """The encoding transform must stay identical to the sandbox replay pipeline."""

    def test_unicode_encoding_escapes_quotes(self) -> None:
        self.assertEqual(apply_payload_encoding("1' OR 1=1--", "unicode"), "1\\u0027 OR 1=1--")
        self.assertEqual(apply_payload_encoding("1' OR 1=1--", ""), "1' OR 1=1--")

    def test_canonical_match_detects_mutation_and_encoding_variants(self) -> None:
        self.assertTrue(canonical_payload_match(_CANONICAL_PAYLOAD, _CANONICAL_PAYLOAD))
        self.assertFalse(canonical_payload_match(_MUTATED_PAYLOAD, _CANONICAL_PAYLOAD))
        self.assertTrue(
            canonical_payload_match(
                apply_payload_encoding(_CANONICAL_PAYLOAD, "unicode"),
                _CANONICAL_PAYLOAD,
                "unicode",
            )
        )
        self.assertTrue(canonical_payload_match("anything", None))


class BlockedAttributionTests(unittest.TestCase):
    """Only canonical exploit probes may justify a blocked gate verdict."""

    def test_blocked_mutation_cannot_settle_gate(self) -> None:
        bb = CollaborationBlackboard(store=SecurityGraph())
        bb.register_chain(_chain())
        bb.record_observation(
            _observation(ObservationOutcome.BLOCKED, canonical=False)
        )
        self.assertIsNone(
            bb.has_matching_sandbox_observation("c-payload", "gate-p3-waf", GateVerdict.BLOCKED)
        )

    def test_blocked_canonical_probe_settles_gate(self) -> None:
        bb = CollaborationBlackboard(store=SecurityGraph())
        bb.register_chain(_chain())
        bb.record_observation(
            _observation(ObservationOutcome.BLOCKED, canonical=True)
        )
        match = bb.has_matching_sandbox_observation(
            "c-payload", "gate-p3-waf", GateVerdict.BLOCKED
        )
        self.assertIsNotNone(match)
        assert match is not None
        self.assertTrue(match.evidences)

    def test_blocked_mutation_leaves_gate_verdict_unchanged(self) -> None:
        session = AsyncCollaborationCoordinator(store=SecurityGraph())._create_session()
        chain = _chain()
        session.blackboard.register_chain(chain)
        session.finalize_blocked_observation(
            _observation(ObservationOutcome.BLOCKED, canonical=False)
        )
        gate = next(g for g in session.blackboard.get_chain("c-payload").gates if g.gate_id == "gate-p3-waf")
        self.assertEqual(gate.verdict, GateVerdict.PARTIAL)
        self.assertTrue(any("mutated payload" in err for err in session.errors))


class SandboxProvenanceTests(unittest.TestCase):
    """The local rule sandbox must label each probe with its payload provenance."""

    def _replay(self, payload: str) -> ExecutionObservation:
        chain = _chain()
        task = VerificationTask(
            intent_id="task-0001",
            chain_id=chain.chain_id,
            gate_id="gate-p3-waf",
            hypothesis=ExploitHypothesis(
                vuln_type="SQLi",
                vector="GET /api/orders",
                entry_point="/api/orders",
                minimal_payload=payload,
                expected_indicator="sink_execution_canary",
            ),
        )
        return LocalRuleSandbox(SecurityGraph()).replay_task(chain, task)

    def test_canonical_probe_is_marked_canonical(self) -> None:
        obs = self._replay(_CANONICAL_PAYLOAD)
        self.assertIs(obs.runtime_artifacts.get("canonical_payload_match"), True)

    def test_mutated_probe_is_marked_non_canonical(self) -> None:
        obs = self._replay(_MUTATED_PAYLOAD)
        self.assertIs(obs.runtime_artifacts.get("canonical_payload_match"), False)


if __name__ == "__main__":
    unittest.main()
