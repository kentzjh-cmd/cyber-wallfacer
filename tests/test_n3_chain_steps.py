"""N3-2 ChainStep capability model tests (zero-token, pure stdlib)."""

from __future__ import annotations

import unittest

from wallfacer.deduction.chain_steps import (
    CHAIN_STEP_SCHEMA_VERSION,
    derive_chain_steps,
    step_capability_handoff,
)
from wallfacer.models import (
    AttackChain,
    CapabilityKind,
    ChainStep,
    ControlGate,
    ControlLayer,
    GateVerdict,
    KillChainStage,
    NodeType,
    SecurityNode,
)


def _node(node_id: str, node_type: NodeType) -> SecurityNode:
    return SecurityNode(
        node_id=node_id,
        node_type=node_type,
        layer=ControlLayer.CODE,
        name=node_id,
    )


class ChainStepModelTests(unittest.TestCase):
    def test_chain_step_roundtrips_through_dict(self) -> None:
        step = ChainStep(
            step_id="c:step0",
            node_id="ep:get:/x",
            stage=KillChainStage.INITIAL_ACCESS,
            primitive="code_endpoint",
            precondition=("token",),
            controls=("gate-p3-auth",),
            postcondition=("execution",),
            capability_delta=("execution",),
        )
        data = step.to_dict()
        self.assertEqual(data["stage"], "initial_access")
        roundtrip = ChainStep.from_dict(data)
        self.assertEqual(roundtrip, step)

    def test_chain_step_from_dict_tolerates_unknown_stage(self) -> None:
        step = ChainStep.from_dict({"step_id": "s", "node_id": "n", "stage": "not_a_stage"})
        self.assertIsNone(step.stage)

    def test_legacy_chain_defaults_to_empty_steps(self) -> None:
        chain = AttackChain(chain_id="p:1", target_node_id="sink", path_node_ids=["sink"])
        self.assertEqual(chain.steps, [])

    def test_derive_chain_steps_assigns_stage_and_capabilities(self) -> None:
        nodes = {
            "net-internet": _node("net-internet", NodeType.NETWORK_ENTRY),
            "ep:get:/x": _node("ep:get:/x", NodeType.CODE_ENDPOINT),
            "auth1": _node("auth1", NodeType.AUTH_MIDDLEWARE),
            "sink1": _node("sink1", NodeType.CODE_SINK),
        }
        gate = ControlGate(
            gate_id="gate-p3-auth",
            layer=ControlLayer.CODE,
            description="auth check",
            verdict=GateVerdict.BYPASSED,
            stage=KillChainStage.INITIAL_ACCESS,
            node_id="ep:get:/x",
        )
        chain = AttackChain(
            chain_id="p:1",
            target_node_id="sink1",
            path_node_ids=["net-internet", "ep:get:/x", "auth1", "sink1"],
            gates=[gate],
        )
        steps = derive_chain_steps(chain, nodes)
        self.assertEqual(len(steps), 4)
        self.assertEqual(steps[0].stage, KillChainStage.PERIMETER_EXPOSURE)
        self.assertEqual(steps[1].stage, KillChainStage.INITIAL_ACCESS)
        self.assertEqual(steps[1].controls, ("gate-p3-auth",))
        # auth middleware grants token; the sink then requires it.
        self.assertEqual(steps[2].postcondition, (CapabilityKind.TOKEN.value,))
        self.assertEqual(steps[3].precondition, (CapabilityKind.TOKEN.value,))
        self.assertIn(CapabilityKind.EXECUTION.value, steps[3].postcondition)

    def test_derive_chain_steps_empty_for_no_path_chain(self) -> None:
        chain = AttackChain(chain_id="p:1", target_node_id="sink", path_node_ids=[])
        self.assertEqual(derive_chain_steps(chain, {}), [])

    def test_step_capability_handoff_summarizes_preconditions(self) -> None:
        steps = [
            ChainStep(step_id="s0", node_id="a", postcondition=("token",), capability_delta=("token",)),
            ChainStep(step_id="s1", node_id="b", precondition=("token",), postcondition=("execution",)),
            ChainStep(step_id="s2", node_id="c", precondition=("identity",)),
        ]
        summary = step_capability_handoff(steps)
        self.assertEqual(summary["schema_version"], CHAIN_STEP_SCHEMA_VERSION)
        self.assertEqual(summary["step_count"], 3)
        self.assertEqual(summary["handoffs"], [{"step_id": "s1", "capability": "token"}])
        self.assertEqual(summary["unresolved_preconditions"], ["s2:identity"])


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
