"""Zero-token tests for N1-4: typed attack-transition table and a sound Choke-Point candidate set.

Pins the N1-4 contract from PRD §6.7 / ARCH §4.4:

1. traversal uses an explicit allowlist per relation type — control/context
   edges are never traversed;
2. paths are deterministically ranked by transition weight;
3. the Choke-Point controllable-node candidate set is derived from typed
   attack-transition paths only, so blast-radius over-approximation no longer
   inflates `cut_ratio` / `cumulative_cut_ratio`.
"""

from __future__ import annotations

import unittest

from wallfacer.closure import rank_choke_points
from wallfacer.deduction import WallbreakerDeductionEngine
from wallfacer.deduction.engine_impact import collect_typed_blast_radius
from wallfacer.graph import SecurityGraph
from wallfacer.graph.transitions import (
    is_backward_traversable,
    is_forward_traversable,
    path_transition_weight,
    rank_paths_by_transition_weight,
    transition_for,
    transition_weight,
    typed_blast_radius_nodes,
)
from wallfacer.models import (
    AttackChain,
    ChainStatus,
    ControlLayer,
    GateVerdict,
    NodeType,
    RelationType,
    SecurityEdge,
    SecurityNode,
)


def _node(node_id: str, node_type: NodeType, layer: ControlLayer, **attrs: object) -> SecurityNode:
    return SecurityNode(
        node_id=node_id,
        node_type=node_type,
        layer=layer,
        name=node_id,
        attributes=dict(attrs),
        project_id="p",
    )


def _edge(src: str, dst: str, rel: RelationType, confidence: float = 1.0) -> SecurityEdge:
    return SecurityEdge(
        source_id=src, target_id=dst, relation=rel, confidence=confidence, project_id="p"
    )


class TypedTransitionTableTests(unittest.TestCase):
    def test_control_context_edges_are_not_traversable(self) -> None:
        for rel in (
            RelationType.MONITORED_BY,
            RelationType.DETECTED_BY,
            RelationType.HAS_BASELINE,
            RelationType.PROTECTED_BY,
            RelationType.HAS_RULE,
            RelationType.GUARDED_BY_AUTH,
            RelationType.OBSERVED_AS,
        ):
            rule = transition_for(rel)
            self.assertFalse(rule.forward, rel)
            self.assertFalse(rule.backward, rel)
            self.assertEqual(rule.weight, 0, rel)
            self.assertFalse(is_forward_traversable(rel))
            self.assertFalse(is_backward_traversable(rel))

    def test_attack_transitions_are_allowlisted_with_weight(self) -> None:
        for rel in (
            RelationType.EXPOSES,
            RelationType.CALLS,
            RelationType.CAN_ACCESS,
            RelationType.HAS_VULNERABILITY,
        ):
            rule = transition_for(rel)
            self.assertTrue(rule.forward, rel)
            self.assertTrue(rule.backward, rel)
            self.assertGreater(rule.weight, 0, rel)

    def test_unknown_relation_is_not_traversable(self) -> None:
        rule = transition_for("SOME_NEW_RELATION")
        self.assertFalse(rule.traversable)
        self.assertEqual(rule.weight, 0)

    def test_paths_are_ranked_deterministically_by_weight(self) -> None:
        paths = [["a", "b"], ["c", "d"]]
        relations = [
            [RelationType.MONITORED_BY, RelationType.MONITORED_BY],
            [RelationType.EXPOSES, RelationType.CALLS],
        ]
        ranked = rank_paths_by_transition_weight(paths, relations)
        self.assertEqual(ranked[0][0], ["c", "d"])
        self.assertEqual(ranked[0][1], 6)
        self.assertEqual(ranked[1][1], 0)

    def test_path_transition_weight_sums_edges(self) -> None:
        self.assertEqual(
            path_transition_weight([RelationType.EXPOSES, RelationType.CALLS]),
            transition_weight(RelationType.EXPOSES) + transition_weight(RelationType.CALLS),
        )


class TypedTraversalTests(unittest.TestCase):
    def _store_with_context_edge(self) -> SecurityGraph:
        store = SecurityGraph()
        store.upsert_node(_node("entry", NodeType.NETWORK_ENTRY, ControlLayer.CLOUD, public_exposed=True))
        store.upsert_node(_node("ep", NodeType.CODE_ENDPOINT, ControlLayer.CODE))
        store.upsert_node(_node("sink", NodeType.CODE_SINK, ControlLayer.CODE, active=True))
        store.upsert_node(_node("waf", NodeType.WAF_POLICY, ControlLayer.WAF))
        store.upsert_node(_node("baseline", NodeType.BASELINE_CONTROL, ControlLayer.HOST))
        store.upsert_edge(_edge("entry", "ep", RelationType.EXPOSES))
        store.upsert_edge(_edge("ep", "sink", RelationType.CALLS))
        # Control-context edges that must never be traversed as transitions.
        store.upsert_edge(_edge("ep", "waf", RelationType.PROTECTED_BY))
        store.upsert_edge(_edge("ep", "baseline", RelationType.HAS_BASELINE))
        return store

    def test_typed_blast_radius_skips_control_context_edges(self) -> None:
        store = self._store_with_context_edge()
        typed = typed_blast_radius_nodes(store, "entry", "p")
        self.assertIn("ep", typed)
        self.assertIn("sink", typed)
        self.assertNotIn("waf", typed)
        self.assertNotIn("baseline", typed)

    def test_collect_typed_blast_radius_returns_typed_nodes(self) -> None:
        store = self._store_with_context_edge()
        nodes = collect_typed_blast_radius(store, "entry", "p", min_confidence=0.0)
        ids = {n.node_id for n in nodes}
        self.assertIn("sink", ids)
        self.assertNotIn("waf", ids)


class SoundChokePointCandidateSetTests(unittest.TestCase):
    def _store_with_blast_radius_only_node(self) -> SecurityGraph:
        """A node reachable only via a control-context edge is in the
        over-approximated blast radius but is not an attack transition."""
        store = SecurityGraph()
        store.upsert_node(_node("entry", NodeType.NETWORK_ENTRY, ControlLayer.CLOUD, public_exposed=True))
        store.upsert_node(_node("ep", NodeType.CODE_ENDPOINT, ControlLayer.CODE))
        store.upsert_node(_node("sink", NodeType.CODE_SINK, ControlLayer.CODE, active=True))
        store.upsert_node(_node("host", NodeType.HOST, ControlLayer.HOST, privileged=True))
        store.upsert_edge(_edge("entry", "ep", RelationType.EXPOSES))
        store.upsert_edge(_edge("ep", "sink", RelationType.CALLS))
        # The host is only reachable over a CONTROL-context edge (HAS_BASELINE),
        # so a typed-transition candidate set must not use it as a cut point.
        store.upsert_edge(_edge("ep", "host", RelationType.HAS_BASELINE))
        return store

    def test_blast_radius_only_node_is_not_a_choke_point_candidate(self) -> None:
        store = self._store_with_blast_radius_only_node()
        chains = WallbreakerDeductionEngine().deduce_chains(store, "sink", project_id="p")
        self.assertTrue(chains)
        ranking = rank_choke_points(chains, store, top_n=5)
        ranked_ids = {r.node_id for r in ranking}
        # The host lies only in the over-approximated blast radius, not on a
        # typed transition path, so it must not be counted as cutting a chain.
        self.assertNotIn("host", ranked_ids)

    def test_typed_candidate_set_limits_cut_ratio(self) -> None:
        store = self._store_with_blast_radius_only_node()
        chains = WallbreakerDeductionEngine().deduce_chains(store, "sink", project_id="p")
        ranking = rank_choke_points(chains, store, top_n=5)
        for rec in ranking:
            self.assertNotIn("host", rec.covered_chain_ids)
            self.assertGreaterEqual(rec.cut_ratio, 0.0)


if __name__ == "__main__":
    unittest.main()
