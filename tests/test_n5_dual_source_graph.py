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


    def test_multi_root_invalidation_does_not_falsely_revert_external_source(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            ws_root = base / "workspace"
            ext_root = base / "external_repo"
            ws_root.mkdir()
            ext_root.mkdir()
            ext_cfg = ext_root / "Caddyfile"
            ext_cfg.write_text(":80 {\n    reverse_proxy /api 127.0.0.1:9000\n}\n", encoding="utf-8")

            anchor = verify_layered_anchor(
                {
                    "layer": "config",
                    "ref": "Caddyfile:1-3",
                    "quote": "reverse_proxy /api 127.0.0.1:9000",
                },
                roots=(ws_root, ext_root),
            )
            store = SecurityGraph()
            store.upsert_node(
                SecurityNode(
                    node_id="proxy:ext:/api",
                    node_type=NodeType.INGRESS_ROUTE,
                    layer=ControlLayer.WAF,
                    name="/api",
                    project_id="demo",
                    provenance=GraphProvenance.AGENT_ANCHORED,
                    review_status=ReviewStatus.CONFIRMED,
                    layered_anchors=(anchor.to_dict(),),
                )
            )

            # Passing both roots at once must keep the valid anchor CONFIRMED.
            res = invalidate_stale_reviews(store, (ws_root, ext_root), project_id="demo")
            self.assertEqual(res["reverted_node_count"], 0)
            node = store.get_node("proxy:ext:/api", project_id="demo")
            assert node is not None
            self.assertIs(node.review_status, ReviewStatus.CONFIRMED)

    def test_refuted_non_sink_nodes_and_edges_excluded_from_deduction(self) -> None:
        from wallfacer.deduction.engine import _has_exposure_defect
        from wallfacer.deduction.engine_paths import collect_path_edges, find_forward_paths
        from wallfacer.deduction.signals import enumerate_risk_signals

        store = SecurityGraph()
        entry = SecurityNode(
            node_id="entry:pub",
            node_type=NodeType.INGRESS_ROUTE,
            layer=ControlLayer.WAF,
            name="/public",
            attributes={"public": True, "public_exposed": True},
            project_id="demo",
            review_status=ReviewStatus.REFUTED,
        )
        vuln = SecurityNode(
            node_id="vuln:fp",
            node_type=NodeType.VULNERABILITY,
            layer=ControlLayer.HOST,
            name="CVE-FAKE-1",
            attributes={"severity": "HIGH"},
            project_id="demo",
            review_status=ReviewStatus.REFUTED,
        )
        target = SecurityNode(
            node_id="cj:db",
            node_type=NodeType.CROWN_JEWEL,
            layer=ControlLayer.CLOUD,
            name="prod-db",
            project_id="demo",
        )
        store.upsert_node(entry)
        store.upsert_node(vuln)
        store.upsert_node(target)
        store.upsert_edge(
            SecurityEdge(
                source_id="entry:pub",
                target_id="cj:db",
                relation=RelationType.CAN_ACCESS,
                project_id="demo",
                review_status=ReviewStatus.REFUTED,
            )
        )

        # Non-sink REFUTED nodes must not produce signals or exposure defects.
        self.assertFalse(_has_exposure_defect(entry))
        self.assertFalse(_has_exposure_defect(vuln))
        signals = enumerate_risk_signals(store, project_id="demo")
        signal_nodes = {s.node_id for s in signals}
        self.assertNotIn("entry:pub", signal_nodes)
        self.assertNotIn("vuln:fp", signal_nodes)

        # REFUTED edges must not be traversed backward, forward, or in blast radius.
        self.assertEqual(store.find_backward_paths("cj:db", project_id="demo"), [])
        self.assertEqual(store.find_blast_radius("entry:pub", project_id="demo"), [])
        self.assertEqual(
            find_forward_paths(store, "entry:pub", "demo", min_confidence=0.0), []
        )
        self.assertEqual(
            collect_path_edges(store, ["entry:pub", "cj:db"], "demo", min_confidence=0.0), []
        )


if __name__ == "__main__":
    unittest.main()
