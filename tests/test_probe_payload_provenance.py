"""Probe payload provenance tests.

A verification probe may carry a *mutated* payload (an encoding variant, or an
agent-proposed candidate exploit).  A blocked mutation only proves that the
mutation was rejected, so it must never settle a control gate as blocked; only
a probe that replayed the chain's canonical exploit payload may do that.
"""

from __future__ import annotations

import unittest

from wallfacer.graph import SecurityGraph
from wallfacer.models import (
    AttackChain,
    ChainStatus,
    ControlGate,
    ControlLayer,
    ExecutionObservation,
    ExploitHypothesis,
    GateVerdict,
    KillChainStage,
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
