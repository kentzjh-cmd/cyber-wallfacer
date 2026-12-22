"""Zero-token eval suite for N3-5 stateful multi-step closure.

Consumes `benchmarks/eval/n3_stateful_closure_cases.json` and asserts every
stateful closure contract end to end: a leak -> credential -> privileged
action chain is represented as one `AttackChain` whose `ChainStep` list carries
the capability handoff and bound M15 receipts, and closure requires every step
neutralised plus the benign control preserved.
"""

from __future__ import annotations

import json
import unittest
from pathlib import Path

from wallfacer.closure import evaluate_stateful_closure
from wallfacer.closure.stateful import STATEFUL_CLOSURE_SCHEMA_VERSION
from wallfacer.deduction.chain_steps import derive_chain_steps, step_capability_handoff
from wallfacer.models import (
    AttackChain,
    ControlLayer,
    NodeType,
    SecurityNode,
)

_SUITE_PATH = (
    Path(__file__).resolve().parents[1]
    / "benchmarks"
    / "eval"
    / "n3_stateful_closure_cases.json"
)


def _node(node_id: str, node_type: NodeType, **attrs: object) -> SecurityNode:
    return SecurityNode(
        node_id=node_id,
        node_type=node_type,
        layer=ControlLayer.CODE,
        name=node_id,
        attributes=dict(attrs),
        project_id="p",
    )


def _multi_step_chain() -> AttackChain:
    """Build a leak -> credential -> privileged action chain with bound receipts."""
    nodes = {
        "ep:get:/leak": _node("ep:get:/leak", NodeType.CODE_SINK, receipt_ids=["r-leak"]),
        "auth:guard": _node("auth:guard", NodeType.AUTH_MIDDLEWARE, receipt_ids=["r-cred"]),
        "sink:approve": _node(
            "sink:approve", NodeType.CODE_SINK, receipt_ids=["r-priv"]
        ),
    }
    chain = AttackChain(
        chain_id="p:multi:1",
        target_node_id="sink:approve",
        path_node_ids=["ep:get:/leak", "auth:guard", "sink:approve"],
    )
    chain.steps = derive_chain_steps(chain, nodes)
    return chain


class N3StatefulClosureSuiteTests(unittest.TestCase):
    def setUp(self) -> None:
        self.suite = json.loads(_SUITE_PATH.read_text(encoding="utf-8"))

    def test_suite_metadata(self) -> None:
        self.assertEqual(self.suite["suite_id"], "wallfacer-n3-stateful-closure-v1")
        self.assertGreaterEqual(len(self.suite["cases"]), 4)

    def test_all_cases(self) -> None:
        for case in self.suite["cases"]:
            with self.subTest(case=case["id"]):
                self._run_case(case)

    def _run_case(self, case: dict) -> None:
        kind = case["kind"]
        chain = _multi_step_chain()
        if kind == "chain_steps":
            self.assertEqual(len(chain.steps), case["expected_steps"])
            caps = {c for step in chain.steps for c in step.postcondition}
            for cap in case["expected_capabilities"]:
                self.assertIn(cap, caps)
            return
        if kind == "step_receipts":
            bound = [s for s in chain.steps if s.receipt_ids]
            self.assertEqual(len(bound), case["expected_bound_steps"])
            return
        if kind == "closure_gate":
            if case["id"] == "n3-03-closure-requires-all-steps-blocked":
                # Only the last step blocked; earlier steps unproven -> not closed.
                result = evaluate_stateful_closure(
                    chain,
                    closed_attack=True,
                    control_passed=True,
                    blocked_receipt_ids=["r-priv"],
                )
                self.assertFalse(result["closed"])
                self.assertFalse(result["all_steps_blocked"])
            elif case["id"] == "n3-04-closure-with-benign-preservation":
                result = evaluate_stateful_closure(
                    chain,
                    closed_attack=True,
                    control_passed=True,
                    blocked_receipt_ids=["r-leak", "r-cred", "r-priv"],
                    attack_receipt_ids=["r-leak", "r-cred", "r-priv"],
                )
                self.assertTrue(result["closed"])
                self.assertTrue(result["all_steps_blocked"])
                self.assertEqual(result["schema_version"], STATEFUL_CLOSURE_SCHEMA_VERSION)
            elif case["id"] == "n3-05-closure-without-benign-control":
                result = evaluate_stateful_closure(
                    chain,
                    closed_attack=True,
                    control_passed=False,
                    blocked_receipt_ids=["r-leak", "r-cred", "r-priv"],
                )
                self.assertFalse(result["closed"])
                self.assertIn("control_failed", result["reasons"])
            self.assertEqual(result["closed"], case["expected_closed"])
            return
        if kind == "capability_handoff":
            summary = step_capability_handoff(chain.steps)
            self.assertGreaterEqual(len(summary["handoffs"]), case["expected_handoffs"])
            return
        self.fail(f"unknown case kind {kind!r}")


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
