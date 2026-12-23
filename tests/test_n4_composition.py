"""N4-3: composed multi-vulnerability chaining across layers."""

from __future__ import annotations

import json
import unittest
from pathlib import Path

from wallfacer.closure import evaluate_composed_closure
from wallfacer.closure.composed import COMPOSED_CLOSURE_SCHEMA_VERSION, composed_closure_target
from wallfacer.deduction import (
    COMPOSED_CHAIN_SCHEMA_VERSION,
    ChainComposition,
    WallbreakerDeductionEngine,
    compose_chains,
    composition_summary,
)
from wallfacer.deduction.chain_steps import derive_chain_steps, step_capability_handoff
from wallfacer.models import (
    AttackChain,
    ChainStep,
    ControlGate,
    ControlLayer,
    Evidence,
    GateVerdict,
    KillChainStage,
    NodeType,
    SecurityNode,
)
from wallfacer.service.decision_report import build_decision_report

_SUITE_PATH = (
    Path(__file__).resolve().parents[1] / "benchmarks" / "eval" / "n4_composition_cases.json"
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


def _step(
    step_id: str,
    node_id: str,
    *,
    precondition: tuple[str, ...] = (),
    postcondition: tuple[str, ...] = (),
    receipt_ids: tuple[str, ...] = (),
) -> ChainStep:
    return ChainStep(
        step_id=step_id,
        node_id=node_id,
        precondition=precondition,
        postcondition=postcondition,
        capability_delta=postcondition,
        receipt_ids=receipt_ids,
    )


def _prefix_chain(chain_id: str = "p:prefix") -> AttackChain:
    """A chain that hands a ``credential`` capability over (identity -> credential)."""
    chain = AttackChain(
        chain_id=chain_id,
        target_node_id="cj",
        path_node_ids=["role", "cj"],
    )
    chain.steps = [
        _step(f"{chain_id}:step0", "role", postcondition=("identity",), receipt_ids=("r-role",)),
        _step(
            f"{chain_id}:step1",
            "cj",
            precondition=("identity",),
            postcondition=("credential",),
            receipt_ids=("r-cred",),
        ),
    ]
    return chain


def _suffix_chain(chain_id: str = "p:suffix") -> AttackChain:
    """A chain that needs ``credential`` before it can run (credential -> execution)."""
    chain = AttackChain(
        chain_id=chain_id,
        target_node_id="sink",
        path_node_ids=["api", "sink"],
    )
    chain.steps = [
        _step(
            f"{chain_id}:step0",
            "api",
            precondition=("credential",),
            receipt_ids=("r-api",),
        ),
        _step(f"{chain_id}:step1", "sink", postcondition=("execution",), receipt_ids=("r-exec",)),
    ]
    return chain


class CompositionTests(unittest.TestCase):
    def test_prefix_and_suffix_compose_through_capability_handoff(self) -> None:
        compositions = compose_chains([_prefix_chain(), _suffix_chain()])
        self.assertEqual(len(compositions), 1)
        composition = compositions[0]
        self.assertIsInstance(composition, ChainComposition)
        self.assertEqual(composition.prefix_chain_id, "p:prefix")
        self.assertEqual(composition.suffix_chain_id, "p:suffix")
        self.assertEqual(composition.capability, "credential")

    def test_composed_chain_carries_one_rekeyed_step_list(self) -> None:
        composition = compose_chains([_prefix_chain(), _suffix_chain()])[0]
        self.assertEqual(len(composition.steps), 4)
        step_ids = [step.step_id for step in composition.steps]
        self.assertEqual(len(set(step_ids)), 4)
        for step in composition.steps:
            self.assertEqual(len(step.composed_from), 2)
        # The composition stays one chain: its path merges both source paths.
        self.assertEqual(
            list(composition.path_node_ids), ["role", "cj", "api", "sink"]
        )

    def test_composed_chain_collects_receipts_from_both_sides(self) -> None:
        composition = compose_chains([_prefix_chain(), _suffix_chain()])[0]
        self.assertEqual(
            list(composition.receipt_ids), ["r-api", "r-cred", "r-exec", "r-role"]
        )

    def test_composed_chain_keeps_the_gates_of_both_sides(self) -> None:
        prefix = _prefix_chain()
        suffix = _suffix_chain()
        prefix.gates = [
            ControlGate(
                gate_id="g-prefix",
                layer=ControlLayer.CODE,
                description="auth check",
                verdict=GateVerdict.BYPASSED,
                stage=KillChainStage.INITIAL_ACCESS,
            )
        ]
        suffix.gates = [
            ControlGate(
                gate_id="g-suffix",
                layer=ControlLayer.CLOUD,
                description="iam check",
                verdict=GateVerdict.BYPASSED,
                stage=KillChainStage.PRIVILEGE_ESCALATION,
            )
        ]
        composition = compose_chains([prefix, suffix])[0]
        self.assertEqual([g.gate_id for g in composition.gates], ["g-prefix", "g-suffix"])

    def test_chains_without_handoff_yield_no_composition(self) -> None:
        # Two independent chains that never declare a precondition hand nothing over.
        a = AttackChain(chain_id="p:a", target_node_id="sink-a", path_node_ids=["sink-a"])
        a.steps = [_step("p:a:step0", "sink-a", postcondition=("execution",))]
        b = AttackChain(chain_id="p:b", target_node_id="sink-b", path_node_ids=["sink-b"])
        b.steps = [_step("p:b:step0", "sink-b", postcondition=("execution",))]
        self.assertEqual(compose_chains([a, b]), [])

    def test_blocked_prefix_cannot_hand_a_capability_over(self) -> None:
        prefix = _prefix_chain()
        prefix.gates = [
            ControlGate(
                gate_id="g-block",
                layer=ControlLayer.CODE,
                description="blocking control",
                verdict=GateVerdict.BLOCKED,
                stage=KillChainStage.INITIAL_ACCESS,
                scope="effective-test",
                evidences=[
                    Evidence(
                        source="unit-test",
                        location="test_n4_composition.py",
                        summary="deterministic bypass analysis",
                    )
                ],
            )
        ]
        self.assertTrue(prefix.is_blocked)
        self.assertEqual(compose_chains([prefix, _suffix_chain()]), [])

    def test_no_route_suffix_is_not_composed(self) -> None:
        from wallfacer.models import Reachability

        suffix = _suffix_chain()
        suffix.reachability = Reachability.NO_ROUTE
        self.assertEqual(compose_chains([_prefix_chain(), suffix]), [])

    def test_composition_is_deterministic(self) -> None:
        chains = [_suffix_chain(), _prefix_chain()]
        first = [c.composition_id for c in compose_chains(chains)]
        second = [c.composition_id for c in compose_chains(list(reversed(chains)))]
        self.assertEqual(first, second)

    def test_composition_does_not_mutate_input_chains(self) -> None:
        prefix = _prefix_chain()
        suffix = _suffix_chain()
        before = [s.step_id for s in prefix.steps] + [s.step_id for s in suffix.steps]
        compose_chains([prefix, suffix])
        after = [s.step_id for s in prefix.steps] + [s.step_id for s in suffix.steps]
        self.assertEqual(before, after)

    def test_max_compositions_bounds_the_result(self) -> None:
        compositions = compose_chains(
            [_prefix_chain("p:prefix1"), _prefix_chain("p:prefix2"), _suffix_chain()],
            max_compositions=1,
        )
        self.assertEqual(len(compositions), 1)

    def test_composition_roundtrips_to_a_dict(self) -> None:
        composition = compose_chains([_prefix_chain(), _suffix_chain()])[0]
        payload = composition.to_dict()
        self.assertEqual(payload["capability"], "credential")
        self.assertEqual(payload["prefix_chain_id"], "p:prefix")
        self.assertEqual(payload["steps"][0]["composed_from"][0], "p:prefix")
        json.dumps(payload)  # must be JSON ready


class CompositionSummaryTests(unittest.TestCase):
    def test_summary_names_every_joined_chain(self) -> None:
        compositions = compose_chains([_prefix_chain(), _suffix_chain()])
        summary = composition_summary(compositions)
        self.assertEqual(summary["schema_version"], COMPOSED_CHAIN_SCHEMA_VERSION)
        self.assertEqual(summary["composition_count"], 1)
        self.assertEqual(summary["chain_ids"], ["p:prefix", "p:suffix"])
        self.assertEqual(summary["capabilities"], ["credential"])
        self.assertEqual(summary["receipt_ids"], ["r-api", "r-cred", "r-exec", "r-role"])

    def test_empty_summary_is_stable(self) -> None:
        summary = composition_summary([])
        self.assertEqual(summary["composition_count"], 0)
        self.assertEqual(summary["compositions"], [])


class EngineCompositionTests(unittest.TestCase):
    def test_engine_composes_chains_additively(self) -> None:
        engine = WallbreakerDeductionEngine()
        compositions = engine.compose_multi_vulnerability_chains(
            [_prefix_chain(), _suffix_chain()]
        )
        self.assertEqual(len(compositions), 1)

    def test_engine_returns_nothing_for_plain_chains(self) -> None:
        engine = WallbreakerDeductionEngine()
        chain = AttackChain(chain_id="p:plain", target_node_id="sink", path_node_ids=["sink"])
        self.assertEqual(engine.compose_multi_vulnerability_chains([chain]), [])


class ComposedClosureTests(unittest.TestCase):
    def _composition(self) -> ChainComposition:
        return compose_chains([_prefix_chain(), _suffix_chain()])[0]

    def test_composed_closure_target_exposes_the_composed_steps(self) -> None:
        target = composed_closure_target(self._composition())
        self.assertEqual(target.chain_id, self._composition().composition_id)
        self.assertEqual(len(target.steps), 4)
        self.assertEqual(target.gates, [])

    def test_composed_chain_closes_only_when_every_step_is_blocked(self) -> None:
        composition = self._composition()
        closed = evaluate_composed_closure(
            composition,
            closed_attack=True,
            control_passed=True,
            blocked_receipt_ids=["r-role", "r-cred", "r-api", "r-exec"],
        )
        self.assertTrue(closed["closed"])
        self.assertEqual(closed["schema_version"], COMPOSED_CLOSURE_SCHEMA_VERSION)

    def test_partially_blocked_composition_is_not_closed(self) -> None:
        composition = self._composition()
        result = evaluate_composed_closure(
            composition,
            closed_attack=True,
            control_passed=True,
            blocked_receipt_ids=["r-role", "r-api", "r-exec"],
        )
        self.assertFalse(result["closed"])
        self.assertIn("composition_partially_blocked", result["reasons"])

    def test_composition_with_failed_benign_control_is_not_closed(self) -> None:
        composition = self._composition()
        result = evaluate_composed_closure(
            composition,
            closed_attack=True,
            control_passed=False,
            blocked_receipt_ids=["r-role", "r-cred", "r-api", "r-exec"],
        )
        self.assertFalse(result["closed"])
        self.assertIn("control_failed", result["reasons"])

    def test_composed_closure_identifies_prefix_suffix_and_capability(self) -> None:
        composition = self._composition()
        result = evaluate_composed_closure(
            composition,
            closed_attack=True,
            control_passed=True,
            blocked_receipt_ids=["r-role", "r-cred", "r-api", "r-exec"],
        )
        self.assertEqual(result["prefix_chain_id"], "p:prefix")
        self.assertEqual(result["suffix_chain_id"], "p:suffix")
        self.assertEqual(result["capability"], "credential")


class DecisionReportCompositionTests(unittest.TestCase):
    def test_decision_report_surfaces_composed_chains(self) -> None:
        report = build_decision_report([_prefix_chain(), _suffix_chain()])
        composed = report["composed_chains"]
        self.assertEqual(composed["count"], 1)
        self.assertEqual(composed["capabilities"], ["credential"])
        self.assertEqual(
            composed["composition_ids"], ["p:prefix+p:suffix:credential"]
        )

    def test_decision_report_composition_is_empty_for_plain_chains(self) -> None:
        chain = AttackChain(chain_id="p:plain", target_node_id="sink", path_node_ids=["sink"])
        report = build_decision_report([chain])
        self.assertEqual(report["composed_chains"]["count"], 0)


class CompositionCaseSuiteTests(unittest.TestCase):
    def test_zero_token_composition_cases(self) -> None:
        suite = json.loads(_SUITE_PATH.read_text(encoding="utf-8"))
        self.assertEqual(suite["suite_id"], "wallfacer-n4-composition-v1")
        chains = [_prefix_chain(), _suffix_chain()]
        compositions = compose_chains(chains)
        for case in suite["cases"]:
            kind = case["kind"]
            if kind == "composition_count":
                self.assertEqual(len(compositions), case["expected_count"], case["id"])
            elif kind == "composition_capability":
                self.assertEqual(
                    compositions[0].capability, case["expected_capability"], case["id"]
                )
            elif kind == "composition_chains":
                self.assertEqual(
                    composition_summary(compositions)["chain_ids"],
                    case["expected_chain_ids"],
                    case["id"],
                )
            elif kind == "composed_step_count":
                self.assertEqual(len(compositions[0].steps), case["expected_steps"], case["id"])
            elif kind == "composition_closed":
                result = evaluate_composed_closure(
                    compositions[0],
                    closed_attack=True,
                    control_passed=True,
                    blocked_receipt_ids=case["blocked_receipt_ids"],
                )
                self.assertEqual(result["closed"], case["expected_closed"], case["id"])
            else:  # pragma: no cover - guards the suite against typos
                self.fail(f"Unknown composition case kind: {kind}")


class DeriveStepsCompatibilityTests(unittest.TestCase):
    def test_derived_steps_still_report_handoffs(self) -> None:
        nodes = {
            "role": _node("role", NodeType.IAM_ROLE),
            "cj": _node("cj", NodeType.CROWN_JEWEL),
        }
        chain = AttackChain(
            chain_id="p:derived", target_node_id="cj", path_node_ids=["role", "cj"]
        )
        chain.steps = derive_chain_steps(chain, nodes)
        handoff = step_capability_handoff(chain.steps)
        self.assertEqual(handoff["unresolved_preconditions"], [])
        self.assertEqual(len(handoff["handoffs"]), 1)


if __name__ == "__main__":
    unittest.main()
