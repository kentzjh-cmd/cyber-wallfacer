"""Zero-token tests for N1-2: three-state gates, scope, evidence grading, pruning invalidation.

Pins the N1-2 contract from PRD §6.2 / ARCH §5.3, §5.7:

1. `ControlGate` reports an epistemic state (`configured`/`effective`/`verified`) and `scope`;
2. a pure `configured` gate never prunes, mitigates, or closes;
3. `effective` requires applicability/bypass-analysis evidence and never closes;
4. only `verified` (empirical sandbox confirmation) closes;
5. a pruning decision records gate/evidence/scope and invalidates when the
   alignment or snapshot fingerprint changes.
"""

from __future__ import annotations

import unittest

from wallfacer.agentcore import AgentGuardrailError, enforce_epistemic_grading
from wallfacer.deduction.engine_gates import build_pruning_decision
from wallfacer.graph import SecurityGraph
from wallfacer.models import (
    AttackChain,
    ChainStatus,
    ControlGate,
    ControlLayer,
    EpistemicState,
    Evidence,
    GateApplicability,
    GateVerdict,
    KillChainStage,
    PruningDecision,
    VerificationLevel,
)
from wallfacer.workspace import invalidate_stale_pruning_decisions


def _gate(**kwargs) -> ControlGate:
    defaults = dict(
        gate_id="gate-test",
        layer=ControlLayer.CLOUD,
        description="test gate",
        stage=KillChainStage.PERIMETER_EXPOSURE,
    )
    defaults.update(kwargs)
    return ControlGate(**defaults)


class EpistemicStateModelTests(unittest.TestCase):
    def test_bare_configured_gate_cannot_prune(self) -> None:
        gate = _gate(verdict=GateVerdict.BLOCKED)  # no evidence, no scope
        self.assertIs(gate.epistemic_state, EpistemicState.CONFIGURED)
        self.assertFalse(gate.epistemic_state.allows_prune)
        self.assertFalse(gate.epistemic_state.allows_closure)
        chain = AttackChain(chain_id="c1", target_node_id="n1", path_node_ids=["n1"], gates=[gate])
        self.assertFalse(chain.is_blocked)
        self.assertIsNone(chain.blocking_gate)
        self.assertIsNone(chain.broken_stage)
        self.assertNotEqual(chain.refresh_status(), ChainStatus.MITIGATED)

    def test_field_asserted_effective_without_evidence_cannot_prune(self) -> None:
        gate = _gate(verdict=GateVerdict.BLOCKED, epistemic_state=EpistemicState.EFFECTIVE)
        self.assertIs(gate.resolved_epistemic_state, EpistemicState.CONFIGURED)
        self.assertFalse(gate.resolved_epistemic_state.allows_prune)
        chain = AttackChain(chain_id="c1", target_node_id="n1", path_node_ids=["n1"], gates=[gate])
        self.assertFalse(chain.is_blocked)
        self.assertIsNone(chain.blocking_gate)
        self.assertIsNone(chain.broken_stage)

    def test_mark_closed_syncs_exploitability_to_closed(self) -> None:
        from wallfacer.models import Exploitability

        gate = _gate(
            verdict=GateVerdict.BYPASSED,
            evidences=[Evidence(source="cloud", location="n1", summary="exposed")],
        )
        chain = AttackChain(chain_id="c-close", target_node_id="n1", path_node_ids=["n1"], gates=[gate])
        chain.refresh_status()
        self.assertEqual(chain.status, ChainStatus.EXPLOITABLE)
        self.assertEqual(chain.exploitability, Exploitability.CONFIRMED)
        chain.mark_closed([Evidence(source="sandbox", location="n1", summary="blocked after fix")])
        self.assertEqual(chain.status, ChainStatus.CLOSED)
        self.assertEqual(chain.exploitability, Exploitability.CLOSED)

    def test_effective_requires_evidence_and_applicability(self) -> None:
        gate = _gate(
            verdict=GateVerdict.BLOCKED,
            evidences=[Evidence(source="cloud", location="n1", summary="cidr isolated")],
            applicability=GateApplicability.APPLICABLE,
        )
        self.assertIs(gate.resolved_epistemic_state, EpistemicState.EFFECTIVE)
        self.assertTrue(gate.resolved_epistemic_state.allows_prune)
        self.assertFalse(gate.resolved_epistemic_state.allows_closure)

        blind = _gate(
            verdict=GateVerdict.BLOCKED,
            evidences=[Evidence(source="cloud", location="n1", summary="blind")],
            applicability=GateApplicability.BLIND,
        )
        self.assertIs(blind.resolved_epistemic_state, EpistemicState.CONFIGURED)

    def test_verified_requires_sandbox_confirmation(self) -> None:
        gate = _gate(
            verdict=GateVerdict.BLOCKED,
            evidences=[Evidence(source="sandbox", location="n1", summary="replay blocked")],
            verification_level=VerificationLevel.SANDBOX_CONFIRMED,
        )
        self.assertIs(gate.resolved_epistemic_state, EpistemicState.VERIFIED)
        self.assertTrue(gate.resolved_epistemic_state.allows_closure)

    def test_effective_gate_prunes_and_mitigates_but_does_not_close(self) -> None:
        gate = _gate(
            verdict=GateVerdict.BLOCKED,
            evidences=[Evidence(source="cloud", location="n1", summary="isolated")],
        )
        chain = AttackChain(chain_id="c1", target_node_id="n1", path_node_ids=["n1"], gates=[gate])
        self.assertTrue(chain.is_blocked)
        self.assertEqual(chain.refresh_status(), ChainStatus.MITIGATED)
        self.assertIsNotNone(chain.blocking_gate)

    def test_enforce_epistemic_grading_rejects_field_asserted_effective(self) -> None:
        gate = _gate(verdict=GateVerdict.BLOCKED, epistemic_state=EpistemicState.EFFECTIVE)
        with self.assertRaises(AgentGuardrailError):
            enforce_epistemic_grading(gate)

    def test_enforce_epistemic_grading_rejects_unbacked_verified(self) -> None:
        gate = _gate(
            verdict=GateVerdict.BLOCKED,
            epistemic_state=EpistemicState.VERIFIED,
            evidences=[Evidence(source="x", location="n1", summary="claimed")],
        )
        with self.assertRaises(AgentGuardrailError):
            enforce_epistemic_grading(gate)

    def test_scope_is_reported_on_gate(self) -> None:
        gate = _gate(
            verdict=GateVerdict.BLOCKED,
            evidences=[Evidence(source="cloud", location="n1", summary="isolated")],
            scope="10.0.0.0/8",
        )
        self.assertEqual(gate.scope, "10.0.0.0/8")


class PruningDecisionTests(unittest.TestCase):
    def test_pruning_decision_records_gate_evidence_scope(self) -> None:
        gate = _gate(
            verdict=GateVerdict.BLOCKED,
            evidences=[Evidence(source="cloud", location="n1", summary="isolated")],
            scope="10.0.0.0/8",
        )
        store = SecurityGraph()
        decision = build_pruning_decision(gate, store=store, project_id="p", reason="test")
        self.assertEqual(decision.gate_id, gate.gate_id)
        self.assertEqual(decision.scope, "10.0.0.0/8")
        self.assertIn("isolated", " ".join(decision.evidence_summary))
        self.assertTrue(decision.alignment_fingerprint)
        self.assertTrue(decision.snapshot_fingerprint)

    def test_pruning_decision_invalidates_on_fingerprint_change(self) -> None:
        decision = PruningDecision(
            gate_id="gate-test",
            epistemic_state=EpistemicState.EFFECTIVE,
            scope="10.0.0.0/8",
            alignment_fingerprint="10:10:2",
            snapshot_fingerprint="10:10",
        )
        self.assertTrue(
            decision.is_valid_for(alignment_fingerprint="10:10:2", snapshot_fingerprint="10:10")
        )
        self.assertFalse(decision.is_valid_for(alignment_fingerprint="11:10:2"))
        self.assertFalse(decision.is_valid_for(snapshot_fingerprint="11:10"))

    def test_stale_pruning_decisions_are_reported(self) -> None:
        payload = [
            {
                "chain_id": "c1",
                "pruning_decision": {
                    "gate_id": "gate-test",
                    "epistemic_state": "effective",
                    "scope": "10.0.0.0/8",
                    "alignment_fingerprint": "10:10:2",
                    "snapshot_fingerprint": "10:10",
                },
            },
            {
                "chain_id": "c2",
                "pruning_decision": {
                    "gate_id": "gate-test",
                    "epistemic_state": "effective",
                    "scope": "10.0.0.0/8",
                    "alignment_fingerprint": "12:12:2",
                    "snapshot_fingerprint": "12:12",
                },
            },
        ]
        stale = invalidate_stale_pruning_decisions(
            payload, alignment_fingerprint="10:10:2", snapshot_fingerprint="10:10"
        )
        self.assertEqual(stale, ["c2"])

    def test_chain_without_pruning_decision_is_never_stale(self) -> None:
        stale = invalidate_stale_pruning_decisions(
            [{"chain_id": "c1"}], alignment_fingerprint="10:10:2"
        )
        self.assertEqual(stale, [])


class PruningInvalidationEndToEndTests(unittest.TestCase):
    """Persist a real run and assert its pruning decision invalidates on a new snapshot."""

    def test_saved_run_records_pruning_decision_and_invalidates(self) -> None:
        import contextlib
        import io
        import json
        import tempfile
        from pathlib import Path

        from wallfacer.cli import main as cli_main

        with tempfile.TemporaryDirectory() as tmp:
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = cli_main(
                    [
                        "run",
                        "--workspace",
                        "examples/orders-benchmark",
                        "--verify",
                        "--close",
                        "--format",
                        "json",
                        "--save-run",
                        "--runs-dir",
                        tmp,
                    ]
                )
            self.assertEqual(rc, 0)
            run_dir = next(Path(tmp).iterdir())
            chains_doc = json.loads((run_dir / "chains.json").read_text())
            chains = chains_doc.get("chains", chains_doc) if isinstance(chains_doc, dict) else chains_doc
            pruned = [c for c in chains if c.get("pruning_decision")]
            self.assertTrue(pruned)
            decision = pruned[0]["pruning_decision"]
            self.assertEqual(decision["epistemic_state"], "effective")
            self.assertTrue(decision["alignment_fingerprint"])

            # Same fingerprint => valid; changed snapshot => invalidated.
            self.assertEqual(
                invalidate_stale_pruning_decisions(
                    chains,
                    alignment_fingerprint=decision["alignment_fingerprint"],
                    snapshot_fingerprint=decision["snapshot_fingerprint"],
                ),
                [],
            )
            stale = invalidate_stale_pruning_decisions(
                chains, snapshot_fingerprint="999:999"
            )
            self.assertIn(pruned[0]["chain_id"], stale)


if __name__ == "__main__":
    unittest.main()
