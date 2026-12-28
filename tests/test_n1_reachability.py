"""Zero-token tests for N1-3: orthogonal reachability x exploitability, no single-node chain.

Pins the N1-3 contract from PRD §6.3 / ARCH §5.4:

1. a chain reports `reachability` separately from `exploitability`;
2. an anchor with no backward path is never a fabricated single-node chain: it
   yields `reachability = no_route` plus a coverage gap;
3. a `no_route` chain is never `exploitable` and does not contribute to
   Choke-Point risk weights;
4. legacy `ChainStatus` maps cleanly onto the exploitability axis.
"""

from __future__ import annotations

import unittest

from wallfacer.closure import rank_choke_points
from wallfacer.deduction import WallbreakerDeductionEngine
from wallfacer.deduction.engine_paths import find_forward_paths
from wallfacer.graph import SecurityGraph
from wallfacer.models import (
    AttackChain,
    ChainStatus,
    ControlLayer,
    Exploitability,
    NodeType,
    Reachability,
    RelationType,
    SecurityEdge,
    SecurityNode,
)
from wallfacer.service.gaps import analyze_workspace_gaps


def _node(node_id: str, node_type: NodeType, layer: ControlLayer, **attrs: object) -> SecurityNode:
    return SecurityNode(
        node_id=node_id,
        node_type=node_type,
        layer=layer,
        name=node_id,
        attributes=dict(attrs),
        project_id="p",
    )


def _orphan_sink_store() -> SecurityGraph:
    store = SecurityGraph()
    store.upsert_node(
        _node("orphan", NodeType.CODE_SINK, ControlLayer.CODE, active=True, vuln_type="SQLi")
    )
    return store


def _reachable_sink_store() -> SecurityGraph:
    store = SecurityGraph()
    store.upsert_node(_node("entry", NodeType.NETWORK_ENTRY, ControlLayer.CLOUD, public_exposed=True))
    store.upsert_node(_node("ep", NodeType.CODE_ENDPOINT, ControlLayer.CODE))
    store.upsert_node(_node("sink", NodeType.CODE_SINK, ControlLayer.CODE, active=True))
    store.upsert_edge(SecurityEdge("entry", "ep", RelationType.EXPOSES, project_id="p"))
    store.upsert_edge(SecurityEdge("ep", "sink", RelationType.CALLS, project_id="p"))
    return store


class OrthogonalAxesTests(unittest.TestCase):
    def test_status_maps_to_exploitability_axis(self) -> None:
        mapping = {
            ChainStatus.EXPLOITABLE: Exploitability.CONFIRMED,
            ChainStatus.MITIGATED: Exploitability.PARTIAL,
            ChainStatus.NEEDS_SANDBOX_CHECK: Exploitability.PARTIAL,
            ChainStatus.CLOSED: Exploitability.CLOSED,
        }
        for status, expected in mapping.items():
            self.assertIs(Exploitability.from_chain_status(status), expected)

    def test_chain_carries_both_axes(self) -> None:
        chain = AttackChain(
            chain_id="c1",
            target_node_id="sink",
            path_node_ids=["entry", "sink"],
            reachability=Reachability.REACHABLE,
        )
        chain.refresh_status()
        self.assertIs(chain.reachability, Reachability.REACHABLE)
        self.assertIsNotNone(chain.exploitability)

    def test_no_route_chain_is_never_exploitable(self) -> None:
        chain = AttackChain(
            chain_id="c1",
            target_node_id="orphan",
            path_node_ids=[],
            gates=[],
            reachability=Reachability.NO_ROUTE,
        )
        status = chain.refresh_status()
        self.assertNotEqual(status, ChainStatus.EXPLOITABLE)
        self.assertIsNot(chain.exploitability, Exploitability.CONFIRMED)


class NoSingleNodeChainTests(unittest.TestCase):
    def test_orphan_anchor_yields_no_route_instead_of_single_node_chain(self) -> None:
        store = _orphan_sink_store()
        chains = WallbreakerDeductionEngine().deduce_chains(store, "orphan", project_id="p")
        self.assertTrue(chains)
        for chain in chains:
            self.assertIs(chain.reachability, Reachability.NO_ROUTE)
            # No fabricated single-node [anchor] path.
            self.assertEqual(chain.path_node_ids, [])
            self.assertNotEqual(chain.status, ChainStatus.EXPLOITABLE)

    def test_reachable_anchor_still_instantiates_chain(self) -> None:
        store = _reachable_sink_store()
        chains = WallbreakerDeductionEngine().deduce_chains(store, "sink", project_id="p")
        self.assertTrue(chains)
        self.assertTrue(all(c.reachability is Reachability.REACHABLE for c in chains))

    def test_no_route_chain_is_excluded_from_choke_point_ranking(self) -> None:
        store = _reachable_sink_store()
        chains = WallbreakerDeductionEngine().deduce_chains(store, "sink", project_id="p")
        self.assertTrue(chains)
        reachable_ranking = rank_choke_points(chains, store, top_n=5)
        self.assertTrue(reachable_ranking)

        no_route_chain = AttackChain(
            chain_id="p:orphan:no-route",
            target_node_id="orphan",
            anchor_node_id="orphan",
            path_node_ids=[],
            gates=[],
            reachability=Reachability.NO_ROUTE,
        )
        no_route_chain.refresh_status()
        with_no_route = rank_choke_points([*chains, no_route_chain], store, top_n=5)
        self.assertEqual(
            [r.node_id for r in with_no_route],
            [r.node_id for r in reachable_ranking],
        )
        self.assertTrue(
            all(
                "p:orphan:no-route" not in rec.covered_chain_ids
                for rec in with_no_route
            )
        )

    def test_no_route_reports_a_coverage_gap(self) -> None:
        store = _orphan_sink_store()
        chains = WallbreakerDeductionEngine().deduce_chains(store, "orphan", project_id="p")

        from wallfacer.workspace import LocalWorkspaceManager

        ws = LocalWorkspaceManager().load_workspace("examples/orders-benchmark")
        report = analyze_workspace_gaps(LocalWorkspaceManager(), store, ws, chains=chains)
        gap_ids = [g["gap_id"] for g in report["gaps"]]
        self.assertTrue(any(gid.startswith("gap-no-route-") for gid in gap_ids))


class ForwardPathDedupTests(unittest.TestCase):
    """Regression tests for this domain."""

    def test_find_forward_paths_deduplicates_parallel_edges_and_caps_paths(self) -> None:
        graph = SecurityGraph()
        for nid in ("a", "b", "c"):
            graph.upsert_node(SecurityNode(nid, NodeType.HOST, ControlLayer.HOST, nid))
        graph.upsert_edge(SecurityEdge("a", "b", RelationType.CAN_ACCESS))
        graph.upsert_edge(SecurityEdge("a", "b", RelationType.ALLOWS_TRAFFIC))
        graph.upsert_edge(SecurityEdge("b", "c", RelationType.CAN_ACCESS))
        paths = find_forward_paths(graph, "a", "default", min_confidence=0.75, max_paths=10)
        self.assertEqual(paths, [["a", "b", "c"]])


if __name__ == "__main__":
    unittest.main()
