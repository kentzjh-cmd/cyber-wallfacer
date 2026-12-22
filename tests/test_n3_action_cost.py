"""N3-6 tests: action-instance cut cost, K8s advisory action types, AND/OR cut leverage.

Pins the N3-6 contract from PRD §6.11 / ARCH §6.6:

1. the cost of acting on a controllable node is an *action-instance* cost, not
   a bare node-type constant: a WAF policy with many rules costs more than a
   WAF policy with a few, a NetworkPolicy that selects all pods costs more than
   a narrow one;
2. Kubernetes NetworkPolicy and RBAC bindings get their own advisory action
   types (``k8s_network_policy_deny``, ``k8s_rbac_least_privilege``) which are
   in ``ADVISORY_ACTION_TYPES`` and therefore never closable by the HTTP-only
   benign-control contract;
3. cross-layer set-cover honours ``ChainStep`` preconditions: a node behind an
   AND precondition the chain never produces is not counted as single-point
   cut leverage.
"""

from __future__ import annotations

import unittest
from pathlib import Path

from wallfacer.closure import MinimalCostClosurePlanner, rank_choke_points
from wallfacer.closure.planner import (
    _CHOKE_POINT_SPEC,
    _action_instance_cost,
    _chain_step_cut_eligible,
    _k8s_action_type,
)
from wallfacer.deduction import WallbreakerDeductionEngine
from wallfacer.graph import DeterministicEntityAligner, SecurityGraph
from wallfacer.models import (
    ADVISORY_ACTION_TYPES,
    AttackChain,
    ChainStatus,
    ChainStep,
    ControlLayer,
    NodeType,
    RelationType,
    RemediationOption,
    SecurityEdge,
    SecurityNode,
)
from wallfacer.workspace import LocalWorkspaceManager

_K8S_LAB = Path(__file__).resolve().parent.parent / "examples" / "k8s-iam-ci-lab"


def _node(node_id: str, node_type: NodeType, layer: ControlLayer, **attrs: object) -> SecurityNode:
    return SecurityNode(
        node_id=node_id,
        node_type=node_type,
        layer=layer,
        name=node_id,
        attributes=dict(attrs),
        project_id="p",
    )


def _edge(src: str, dst: str, rel: RelationType) -> SecurityEdge:
    return SecurityEdge(source_id=src, target_id=dst, relation=rel, confidence=1.0, project_id="p")


class ActionInstanceCostTests(unittest.TestCase):
    def test_waf_policy_cost_scales_with_rule_count(self) -> None:
        small = _node("waf-small", NodeType.WAF_POLICY, ControlLayer.WAF, rule_count=2)
        large = _node("waf-large", NodeType.WAF_POLICY, ControlLayer.WAF, rule_count=60)
        small_cost = _action_instance_cost(small, NodeType.WAF_POLICY)
        large_cost = _action_instance_cost(large, NodeType.WAF_POLICY)
        self.assertGreater(large_cost, small_cost)
        # Baseline is the node-type constant; the extra is capped at 2.0.
        self.assertEqual(_CHOKE_POINT_SPEC[NodeType.WAF_POLICY][0], 1.0)
        self.assertLessEqual(large_cost, 1.0 + 2.0)

    def test_network_policy_selecting_all_pods_costs_more(self) -> None:
        narrow = _node("np-narrow", NodeType.CLOUD_RESOURCE, ControlLayer.CLOUD, kind="NetworkPolicy")
        wide = _node(
            "np-wide",
            NodeType.CLOUD_RESOURCE,
            ControlLayer.CLOUD,
            kind="NetworkPolicy",
            pod_selector_selects_all=True,
        )
        self.assertGreater(
            _action_instance_cost(wide, NodeType.CLOUD_RESOURCE),
            _action_instance_cost(narrow, NodeType.CLOUD_RESOURCE),
        )

    def test_cost_without_node_falls_back_to_node_type_constant(self) -> None:
        self.assertEqual(
            _action_instance_cost(None, NodeType.IAM_ROLE),
            _CHOKE_POINT_SPEC[NodeType.IAM_ROLE][0],
        )


class KubernetesAdvisoryActionTypeTests(unittest.TestCase):
    def test_k8s_action_types_are_explicitly_advisory(self) -> None:
        self.assertIn("k8s_network_policy_deny", ADVISORY_ACTION_TYPES)
        self.assertIn("k8s_rbac_least_privilege", ADVISORY_ACTION_TYPES)
        for action in ("k8s_network_policy_deny", "k8s_rbac_least_privilege"):
            option = RemediationOption(
                layer=ControlLayer.CLOUD,
                title=action,
                action_type=action,
                estimated_cost="low",
            )
            self.assertTrue(option.advisory)
            self.assertFalse(option.closable)
            self.assertIn("Advisory only", option.closure_note)

    def test_k8s_action_type_mapping(self) -> None:
        self.assertEqual(
            _k8s_action_type(_node("n1", NodeType.CLOUD_RESOURCE, ControlLayer.CLOUD, kind="NetworkPolicy")),
            "k8s_network_policy_deny",
        )
        for kind in ("RoleBinding", "ClusterRoleBinding", "Role", "ClusterRole"):
            self.assertEqual(
                _k8s_action_type(_node("r1", NodeType.IAM_ROLE, ControlLayer.IDENTITY, kind=kind)),
                "k8s_rbac_least_privilege",
                kind,
            )
        self.assertIsNone(_k8s_action_type(_node("x", NodeType.IAM_ROLE, ControlLayer.IDENTITY, kind="AWS::IAM::Role")))

    def test_k8s_lab_plan_emits_k8s_rbac_action_and_choke_point(self) -> None:
        manager = LocalWorkspaceManager()
        ws = manager.load_workspace(str(_K8S_LAB))
        graph = SecurityGraph()
        manager.sync_sources(ws, store=graph, persist=False)
        DeterministicEntityAligner().align(
            graph, project_id=ws.project_id, bindings=ws.deployment_bindings
        )
        chains = WallbreakerDeductionEngine().deduce_from_crown_jewels(
            graph, project_id=ws.project_id
        )
        k8s_chains = [
            c for c in chains if any(n.startswith("k8s-") for n in c.path_node_ids)
        ]
        self.assertTrue(k8s_chains)
        chain = k8s_chains[0]
        options = MinimalCostClosurePlanner().plan_remediations(chain, store=graph)
        actions = {opt.action_type for opt in options}
        self.assertIn("k8s_rbac_least_privilege", actions)
        # The K8s action type is advisory.
        k8s_opt = next(opt for opt in options if opt.action_type == "k8s_rbac_least_privilege")
        self.assertTrue(k8s_opt.advisory)
        self.assertFalse(k8s_opt.closable)

        ranking = rank_choke_points(chains, store=graph, top_n=5)
        self.assertTrue(any(rec.recommended_action == "k8s_rbac_least_privilege" for rec in ranking))
        for rec in ranking:
            if rec.recommended_action.startswith("k8s_"):
                self.assertTrue(rec.advisory)


class AndOrCutLeverageTests(unittest.TestCase):
    def test_legacy_chain_without_steps_is_always_eligible(self) -> None:
        chain = AttackChain(chain_id="c", target_node_id="t", path_node_ids=["a", "b"], project_id="p")
        self.assertTrue(_chain_step_cut_eligible(chain, "a"))

    def test_step_behind_unmet_precondition_is_not_cut_leverage(self) -> None:
        chain = AttackChain(
            chain_id="c", target_node_id="t", path_node_ids=["a", "b"], project_id="p"
        )
        chain.steps = [
            ChainStep(
                step_id="s0",
                node_id="a",
                precondition=("token",),
                postcondition=(),
                capability_delta=(),
            ),
            ChainStep(
                step_id="s1",
                node_id="b",
                precondition=(),
                postcondition=("execution",),
                capability_delta=("execution",),
            ),
        ]
        # "token" is never produced by an earlier step, so step s0 is unreachable
        # and so is every step after it.
        self.assertFalse(_chain_step_cut_eligible(chain, "a"))
        self.assertFalse(_chain_step_cut_eligible(chain, "b"))

    def test_step_with_met_precondition_stays_eligible(self) -> None:
        chain = AttackChain(
            chain_id="c", target_node_id="t", path_node_ids=["a", "b"], project_id="p"
        )
        chain.steps = [
            ChainStep(
                step_id="s0",
                node_id="a",
                precondition=(),
                postcondition=("token",),
                capability_delta=("token",),
            ),
            ChainStep(
                step_id="s1",
                node_id="b",
                precondition=("token",),
                postcondition=("execution",),
                capability_delta=("execution",),
            ),
        ]
        self.assertTrue(_chain_step_cut_eligible(chain, "a"))
        self.assertTrue(_chain_step_cut_eligible(chain, "b"))

    def test_unreachable_node_is_excluded_from_choke_point_candidates(self) -> None:
        store = SecurityGraph()
        store.upsert_node(_node("entry", NodeType.NETWORK_ENTRY, ControlLayer.CLOUD, public_exposed=True))
        store.upsert_node(_node("ep", NodeType.CODE_ENDPOINT, ControlLayer.CODE))
        store.upsert_node(_node("sink", NodeType.CODE_SINK, ControlLayer.CODE, active=True))
        store.upsert_edge(_edge("entry", "ep", RelationType.EXPOSES))
        store.upsert_edge(_edge("ep", "sink", RelationType.CALLS))
        chains = WallbreakerDeductionEngine().deduce_chains(store, "sink", project_id="p")
        self.assertTrue(chains)
        chain = chains[0]
        # Attach a step-level precondition the chain never produces: the entry
        # node is then behind an unmet AND condition and must not be counted.
        chain.steps = [
            ChainStep(
                step_id="s0",
                node_id="entry",
                precondition=("token",),
                postcondition=(),
                capability_delta=(),
            ),
            *(
                ChainStep(step_id=f"s{i+1}", node_id=nid, precondition=(), postcondition=(), capability_delta=())
                for i, nid in enumerate(chain.path_node_ids[1:])
            ),
        ]
        ranking = rank_choke_points([chain], store=store, top_n=5)
        self.assertNotIn("entry", {rec.node_id for rec in ranking})


if __name__ == "__main__":
    unittest.main()
