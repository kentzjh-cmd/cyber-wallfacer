"""N3-6 tests: action-instance cut cost, K8s advisory action types, AND/OR cut leverage.

Pins the N3-6 contract from PRD §6.11 / ARCH §6.6 through the public closure
surface (:class:`MinimalCostClosurePlanner` and :func:`rank_choke_points`):

1. the cost of acting on a controllable node is an *action-instance* cost, not
   a bare node-type constant: a WAF policy with many rules costs more than a
   WAF policy with a few;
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
from wallfacer.deduction import WallbreakerDeductionEngine
from wallfacer.graph import DeterministicEntityAligner, SecurityGraph
from wallfacer.models import (
    ADVISORY_ACTION_TYPES,
    AttackChain,
    ChainStep,
    ControlGate,
    ControlLayer,
    GateVerdict,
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


def _gate(gate_id: str, layer: ControlLayer, node_id: str) -> ControlGate:
    return ControlGate(
        gate_id=gate_id,
        layer=layer,
        description=f"control {node_id}",
        verdict=GateVerdict.BYPASSED,
        node_id=node_id,
    )


class ActionInstanceCostTests(unittest.TestCase):
    def test_waf_policy_cost_scales_with_rule_count(self) -> None:
        store = SecurityGraph()
        chains: list[AttackChain] = []
        for node_id, rule_count in (("waf-base", None), ("waf-small", 2), ("waf-large", 60)):
            attrs: dict[str, object] = {} if rule_count is None else {"rule_count": rule_count}
            store.upsert_node(_node(node_id, NodeType.WAF_POLICY, ControlLayer.WAF, **attrs))
            chain = AttackChain(
                chain_id=f"c:{node_id}",
                target_node_id="sink:x",
                path_node_ids=[node_id],
                project_id="p",
            )
            chain.gates = [_gate(f"g:{node_id}", ControlLayer.WAF, node_id)]
            chains.append(chain)

        ranking = rank_choke_points(chains, store=store, top_n=5)
        costs = {rec.node_id: rec.remediation_cost for rec in ranking}
        self.assertEqual(set(costs), {"waf-base", "waf-small", "waf-large"})
        # The node-type constant is the baseline cost of acting on a WAF policy.
        self.assertEqual(costs["waf-base"], 1.0)
        # More rules to patch means a more expensive action instance.
        self.assertGreater(costs["waf-large"], costs["waf-small"])
        # The extra cost of the rule count is capped at 2.0.
        self.assertLessEqual(costs["waf-large"], 1.0 + 2.0)
        self.assertEqual({rec.recommended_action for rec in ranking}, {"waf_virtual_patch"})

    def test_network_policy_nodes_only_expose_the_advisory_action_type(self) -> None:
        # A Kubernetes NetworkPolicy is surfaced through the public planner as the
        # advisory k8s_network_policy_deny action.  The numeric action-instance
        # cost of a wide ("selects all pods") versus narrow NetworkPolicy is not
        # part of the public closure surface.
        planner = MinimalCostClosurePlanner()
        for node_id, selects_all in (("np-narrow", False), ("np-wide", True)):
            attrs: dict[str, object] = {"kind": "NetworkPolicy"}
            if selects_all:
                attrs["pod_selector_selects_all"] = True
            store = SecurityGraph()
            store.upsert_node(_node(node_id, NodeType.CLOUD_RESOURCE, ControlLayer.CLOUD, **attrs))
            chain = AttackChain(
                chain_id=f"c:{node_id}",
                target_node_id=node_id,
                path_node_ids=[node_id],
                project_id="p",
            )
            options = planner.plan_remediations(chain, store=store)
            actions = {opt.action_type for opt in options}
            self.assertIn("k8s_network_policy_deny", actions, node_id)
            option = next(opt for opt in options if opt.action_type == "k8s_network_policy_deny")
            self.assertTrue(option.advisory)
            self.assertFalse(option.closable)

    def test_cost_without_node_falls_back_to_node_type_constant(self) -> None:
        store = SecurityGraph()
        present = _node("iam:present", NodeType.IAM_ROLE, ControlLayer.IDENTITY)
        store.upsert_node(present)
        chains: list[AttackChain] = []
        for node_id in ("iam:present", "iam:missing"):
            chain = AttackChain(
                chain_id=f"c:{node_id}",
                target_node_id="sink:x",
                path_node_ids=[node_id],
                project_id="p",
            )
            chain.gates = [_gate(f"g:{node_id}", ControlLayer.IDENTITY, node_id)]
            chains.append(chain)

        ranking = rank_choke_points(chains, store=store, top_n=5)
        recs = {rec.node_id: rec for rec in ranking}
        # An IAM role that is not in the graph still gets the IAM node-type
        # default cost, identical to the cost of a role that is in the graph.
        self.assertEqual(recs["iam:missing"].node_type, NodeType.IAM_ROLE)
        self.assertEqual(recs["iam:missing"].remediation_cost, 2.0)
        self.assertEqual(recs["iam:missing"].recommended_action, "iam_least_privilege")
        self.assertEqual(
            recs["iam:missing"].remediation_cost,
            recs["iam:present"].remediation_cost,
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
        planner = MinimalCostClosurePlanner()
        mapping = {
            "NetworkPolicy": "k8s_network_policy_deny",
            "RoleBinding": "k8s_rbac_least_privilege",
            "ClusterRoleBinding": "k8s_rbac_least_privilege",
            "Role": "k8s_rbac_least_privilege",
            "ClusterRole": "k8s_rbac_least_privilege",
        }
        for kind, expected in mapping.items():
            node_type = NodeType.CLOUD_RESOURCE if kind == "NetworkPolicy" else NodeType.IAM_ROLE
            layer = ControlLayer.CLOUD if kind == "NetworkPolicy" else ControlLayer.IDENTITY
            store = SecurityGraph()
            store.upsert_node(_node("k8s-node", node_type, layer, kind=kind))
            chain = AttackChain(
                chain_id="c",
                target_node_id="k8s-node",
                path_node_ids=["k8s-node"],
                project_id="p",
            )
            actions = {opt.action_type for opt in planner.plan_remediations(chain, store=store)}
            self.assertIn(expected, actions, kind)

        # A non-Kubernetes IAM resource keeps the generic identity mapping.
        store = SecurityGraph()
        store.upsert_node(_node("aws-role", NodeType.IAM_ROLE, ControlLayer.IDENTITY, kind="AWS::IAM::Role"))
        chain = AttackChain(
            chain_id="c",
            target_node_id="aws-role",
            path_node_ids=["aws-role"],
            project_id="p",
        )
        actions = {opt.action_type for opt in planner.plan_remediations(chain, store=store)}
        self.assertFalse({action for action in actions if action.startswith("k8s_")})

    def test_k8s_advisory_action_overrides_generic_iam_mapping(self) -> None:
        store = SecurityGraph()
        store.upsert_node(_node("iam:k8s", NodeType.IAM_ROLE, ControlLayer.IDENTITY, kind="Role"))
        store.upsert_node(_node("iam:aws", NodeType.IAM_ROLE, ControlLayer.IDENTITY))
        chains: list[AttackChain] = []
        for node_id in ("iam:k8s", "iam:aws"):
            chain = AttackChain(
                chain_id=f"c:{node_id}",
                target_node_id="sink:x",
                path_node_ids=[node_id],
                project_id="p",
            )
            chain.gates = [_gate(f"g:{node_id}", ControlLayer.IDENTITY, node_id)]
            chains.append(chain)

        ranking = rank_choke_points(chains, store=store, top_n=5)
        actions = {rec.node_id: rec.recommended_action for rec in ranking}
        self.assertEqual(actions["iam:k8s"], "k8s_rbac_least_privilege")
        self.assertEqual(actions["iam:aws"], "iam_least_privilege")
        for rec in ranking:
            self.assertTrue(rec.advisory)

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
    @staticmethod
    def _entry_chain() -> tuple[SecurityGraph, AttackChain]:
        store = SecurityGraph()
        store.upsert_node(_node("entry", NodeType.NETWORK_ENTRY, ControlLayer.CLOUD, public_exposed=True))
        store.upsert_node(_node("ep", NodeType.CODE_ENDPOINT, ControlLayer.CODE))
        store.upsert_node(_node("sink", NodeType.CODE_SINK, ControlLayer.CODE, active=True))
        store.upsert_edge(_edge("entry", "ep", RelationType.EXPOSES))
        store.upsert_edge(_edge("ep", "sink", RelationType.CALLS))
        chains = WallbreakerDeductionEngine().deduce_chains(store, "sink", project_id="p")
        return store, chains[0]

    def test_legacy_chain_without_steps_is_always_eligible(self) -> None:
        store, chain = self._entry_chain()
        ranking = rank_choke_points([chain], store=store, top_n=5)
        self.assertIn("entry", {rec.node_id for rec in ranking})

    def test_step_behind_unmet_precondition_is_not_cut_leverage(self) -> None:
        store, chain = self._entry_chain()
        # "token" is never produced by an earlier step, so step s0 is unreachable
        # and so is every step after it.
        chain.steps = [
            ChainStep(
                step_id="s0",
                node_id="entry",
                precondition=("token",),
                postcondition=(),
                capability_delta=(),
            ),
            *(
                ChainStep(
                    step_id=f"s{i+1}",
                    node_id=nid,
                    precondition=(),
                    postcondition=(),
                    capability_delta=(),
                )
                for i, nid in enumerate(chain.path_node_ids[1:])
            ),
        ]
        ranking = rank_choke_points([chain], store=store, top_n=5)
        self.assertNotIn("entry", {rec.node_id for rec in ranking})

    def test_step_with_met_precondition_stays_eligible(self) -> None:
        store, chain = self._entry_chain()
        chain.steps = [
            ChainStep(
                step_id="s0",
                node_id="entry",
                precondition=(),
                postcondition=("token",),
                capability_delta=("token",),
            ),
            *(
                ChainStep(
                    step_id=f"s{i+1}",
                    node_id=nid,
                    precondition=("token",),
                    postcondition=(),
                    capability_delta=(),
                )
                for i, nid in enumerate(chain.path_node_ids[1:])
            ),
        ]
        ranking = rank_choke_points([chain], store=store, top_n=5)
        self.assertIn("entry", {rec.node_id for rec in ranking})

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
