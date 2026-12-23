"""Unit tests for N5-1 dual-source persistent graph contract and stale invalidation."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from wallfacer.agentcore.layered_anchors import verify_layered_anchor
from wallfacer.graph import (
    SecurityGraph,
    default_graph_snapshot_path,
    load_graph_snapshot,
    save_graph_snapshot,
)
from wallfacer.graph.attributes import is_active_sink, is_suppressed
from wallfacer.models import (
    AttrLayer,
    ControlLayer,
    EdgeOrigin,
    GraphProvenance,
    NodeType,
    RelationType,
    ReviewStatus,
    SecurityEdge,
    SecurityNode,
)
from wallfacer.service.review_queue import invalidate_stale_reviews


class TestN5DualSourceGraph(unittest.TestCase):
    def test_edge_origin_and_provenance_reconcile(self) -> None:
        edge_a = SecurityEdge(
            source_id="a",
            target_id="b",
            relation=RelationType.EXPOSES,
            origin=EdgeOrigin.AGENT_ANCHORED,
        )
        self.assertIs(edge_a.provenance, GraphProvenance.AGENT_ANCHORED)

        edge_b = SecurityEdge(
            source_id="a",
            target_id="b",
            relation=RelationType.CALLS,
            provenance=GraphProvenance.AGENT_ANCHORED,
        )
        self.assertIs(edge_b.origin, EdgeOrigin.AGENT_ANCHORED)
        self.assertIs(GraphProvenance.AGENT_ANCHORED.to_attr_layer(), AttrLayer.AGENT)
        self.assertIs(GraphProvenance.COLLECTOR.to_attr_layer(), AttrLayer.DETERMINISTIC)

    def test_collector_resync_preserves_agent_review_and_anchors(self) -> None:
        store = SecurityGraph()
        anchor = {"layer": "config", "kind": "config_quote", "ref": "httpd.conf:1-2", "fingerprint": "abc123"}
        store.upsert_node(
            SecurityNode(
                node_id="sink:1",
                node_type=NodeType.CODE_SINK,
                layer=ControlLayer.CODE,
                name="exec",
                project_id="proj",
                provenance=GraphProvenance.AGENT_ANCHORED,
                review_status=ReviewStatus.REFUTED,
                layered_anchors=(anchor,),
            )
        )
        # Subsequent collector warmup must not wipe review_status or downgrade provenance.
        store.upsert_node(
            SecurityNode(
                node_id="sink:1",
                node_type=NodeType.CODE_SINK,
                layer=ControlLayer.CODE,
                name="exec",
                project_id="proj",
                provenance=GraphProvenance.COLLECTOR,
                review_status=ReviewStatus.UNREVIEWED,
            )
        )
        stored = store.get_node("sink:1", project_id="proj")
        assert stored is not None
        self.assertIs(stored.provenance, GraphProvenance.AGENT_ANCHORED)
        self.assertIs(stored.review_status, ReviewStatus.REFUTED)
        self.assertEqual(len(stored.layered_anchors), 1)
        self.assertTrue(is_suppressed(stored))
        self.assertFalse(is_active_sink(stored))

    def test_snapshot_roundtrip_and_stale_hash_invalidation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cfg = root / "httpd.conf"
            cfg.write_text("ProxyPass /admin http://127.0.0.1:8080/admin\n", encoding="utf-8")

            anchor = verify_layered_anchor(
                {
                    "layer": "config",
                    "ref": "httpd.conf:1-1",
                    "quote": "ProxyPass /admin http://127.0.0.1:8080/admin",
                },
                roots=(root,),
            )
            anchor_dict = anchor.to_dict()

            store = SecurityGraph()
            store.upsert_node(
                SecurityNode(
                    node_id="proxy:admin",
                    node_type=NodeType.INGRESS_ROUTE,
                    layer=ControlLayer.WAF,
                    name="/admin",
                    project_id="demo",
                    provenance=GraphProvenance.AGENT_ANCHORED,
                    review_status=ReviewStatus.REFUTED,
                    layered_anchors=(anchor_dict,),
                )
            )
            store.upsert_node(
                SecurityNode(
                    node_id="svc:admin",
                    node_type=NodeType.CODE_ENDPOINT,
                    layer=ControlLayer.CODE,
                    name="/admin",
                    project_id="demo",
                )
            )
            store.upsert_edge(
                SecurityEdge(
                    source_id="proxy:admin",
                    target_id="svc:admin",
                    relation=RelationType.EXPOSES,
                    project_id="demo",
                    provenance=GraphProvenance.AGENT_ANCHORED,
                    review_status=ReviewStatus.CONFIRMED,
                    layered_anchors=(anchor_dict,),
                )
            )

            snap = default_graph_snapshot_path(root)
            save_graph_snapshot(store, snap, project_id="demo")
            self.assertTrue(snap.is_file())

            reloaded = load_graph_snapshot(snap, project_id="demo")
            node = reloaded.get_node("proxy:admin", project_id="demo")
            assert node is not None
            self.assertIs(node.provenance, GraphProvenance.AGENT_ANCHORED)
            self.assertIs(node.review_status, ReviewStatus.REFUTED)
            self.assertEqual(len(node.layered_anchors), 1)

            edges = reloaded.list_edges(project_id="demo")
            self.assertEqual(len(edges), 1)
            self.assertIs(edges[0].provenance, GraphProvenance.AGENT_ANCHORED)
            self.assertIs(edges[0].review_status, ReviewStatus.CONFIRMED)

            # Still valid before editing the file.
            res_clean = invalidate_stale_reviews(reloaded, root, project_id="demo")
            self.assertEqual(res_clean["reverted_node_count"], 0)
            self.assertEqual(res_clean["reverted_edge_count"], 0)

            # Modify file: both refuted node and confirmed edge must revert to unreviewed.
            cfg.write_text("ProxyPass /admin http://10.0.0.99:9090/admin\n", encoding="utf-8")
            res_stale = invalidate_stale_reviews(reloaded, root, project_id="demo")
            self.assertEqual(res_stale["reverted_node_count"], 1)
            self.assertEqual(res_stale["reverted_edge_count"], 1)

            node_after = reloaded.get_node("proxy:admin", project_id="demo")
            assert node_after is not None
            self.assertIs(node_after.review_status, ReviewStatus.UNREVIEWED)
            self.assertFalse(is_suppressed(node_after))
            self.assertEqual(
                reloaded.list_edges(project_id="demo")[0].review_status,
                ReviewStatus.UNREVIEWED,
            )


if __name__ == "__main__":
    unittest.main()
