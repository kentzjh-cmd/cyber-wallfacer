"""Unit tests for N5-1 dual-source persistent graph contract and stale invalidation."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from wallfacer.graph import (
    SecurityGraph,
    default_graph_snapshot_path,
    load_graph_snapshot,
    save_graph_snapshot,
)
from wallfacer.graph.attributes import is_active_sink, is_suppressed
from wallfacer.guardrails.layered_anchors import verify_layered_anchor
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
        from wallfacer.deduction.engine import WallbreakerDeductionEngine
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

        # The exposure-vs-defect distinction stays observable through the public
        # deduction engine: only unreviewed primitives become defect signals and
        # therefore only they make a corridor confluent.
        engine = WallbreakerDeductionEngine()
        live_store = SecurityGraph()
        live_store.upsert_node(
            SecurityNode(
                node_id="entry:live",
                node_type=NodeType.INGRESS_ROUTE,
                layer=ControlLayer.WAF,
                name="/public",
                attributes={"public": True, "public_exposed": True},
                project_id="demo",
            )
        )
        live_store.upsert_node(
            SecurityNode(
                node_id="vuln:live",
                node_type=NodeType.VULNERABILITY,
                layer=ControlLayer.HOST,
                name="CVE-FAKE-1",
                attributes={"severity": "HIGH"},
                project_id="demo",
            )
        )
        for target_id, target_name in (("cj:live", "prod-db"), ("cj:live-vuln", "prod-db-vuln")):
            live_store.upsert_node(
                SecurityNode(
                    node_id=target_id,
                    node_type=NodeType.CROWN_JEWEL,
                    layer=ControlLayer.CLOUD,
                    name=target_name,
                    project_id="demo",
                )
            )
        live_store.upsert_edge(
            SecurityEdge(
                source_id="entry:live",
                target_id="cj:live",
                relation=RelationType.CAN_ACCESS,
                project_id="demo",
            )
        )
        live_store.upsert_edge(
            SecurityEdge(
                source_id="vuln:live",
                target_id="cj:live-vuln",
                relation=RelationType.CAN_ACCESS,
                project_id="demo",
            )
        )
        corridors = engine.deduce_exposure_corridors(live_store, project_id="demo")
        by_target = {corridor.target_node_id: corridor for corridor in corridors}
        self.assertEqual(by_target["cj:live"].defect_signal_ids, ["entry:live"])
        self.assertEqual(by_target["cj:live-vuln"].defect_signal_ids, ["vuln:live"])
        self.assertTrue(by_target["cj:live"].is_confluent)
        self.assertTrue(by_target["cj:live-vuln"].is_confluent)
        chains = engine.deduce_from_crown_jewels(live_store, project_id="demo")
        self.assertEqual([chain.target_node_id for chain in chains], ["cj:live", "cj:live-vuln"])

        # The REFUTED counterparts are dismissed: they contribute neither a
        # corridor nor a defect signal, hence no attack chain either.
        refuted_store = SecurityGraph()
        refuted_store.upsert_node(
            SecurityNode(
                node_id="entry:pub",
                node_type=NodeType.INGRESS_ROUTE,
                layer=ControlLayer.WAF,
                name="/public",
                attributes={"public": True, "public_exposed": True},
                project_id="demo",
                review_status=ReviewStatus.REFUTED,
            )
        )
        refuted_store.upsert_node(
            SecurityNode(
                node_id="vuln:fp",
                node_type=NodeType.VULNERABILITY,
                layer=ControlLayer.HOST,
                name="CVE-FAKE-1",
                attributes={"severity": "HIGH"},
                project_id="demo",
                review_status=ReviewStatus.REFUTED,
            )
        )
        for target_id, target_name in (("cj:db", "prod-db"), ("cj:db-vuln", "prod-db-vuln")):
            refuted_store.upsert_node(
                SecurityNode(
                    node_id=target_id,
                    node_type=NodeType.CROWN_JEWEL,
                    layer=ControlLayer.CLOUD,
                    name=target_name,
                    project_id="demo",
                )
            )
        refuted_store.upsert_edge(
            SecurityEdge(
                source_id="entry:pub",
                target_id="cj:db",
                relation=RelationType.CAN_ACCESS,
                project_id="demo",
            )
        )
        refuted_store.upsert_edge(
            SecurityEdge(
                source_id="vuln:fp",
                target_id="cj:db-vuln",
                relation=RelationType.CAN_ACCESS,
                project_id="demo",
            )
        )
        self.assertEqual(engine.deduce_exposure_corridors(refuted_store, project_id="demo"), [])
        self.assertEqual(engine.deduce_from_crown_jewels(refuted_store, project_id="demo"), [])

    def test_refute_and_assert_replace_stale_anchors_without_loop(self) -> None:
        from wallfacer.cli.mcp.assert_refute import (
            handle_assert_finding,
            handle_refute_item,
        )
        from wallfacer.cli.mcp_server import WallfacerMcpServer
        from wallfacer.service.review_queue import build_review_queue

        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            (ws / "wallfacer.yaml").write_text(
                "schema_version: 1\nproject_id: demo\nname: Demo\nsources: []\n",
                encoding="utf-8",
            )
            cfg_dir = ws / "sources" / "waf" / "proxy"
            cfg_dir.mkdir(parents=True)
            old_cfg = cfg_dir / "nginx.conf"
            new_cfg = cfg_dir / "Caddyfile"
            old_cfg.write_text("location /admin/ {}\n", encoding="utf-8")
            new_cfg.write_text("http://127.0.0.1:18080 {\n", encoding="utf-8")

            server = WallfacerMcpServer(allowed_roots=(ws,))
            handle_assert_finding(
                server,
                {
                    "workspace": str(ws),
                    "node_id": "proxy:old:/admin",
                    "node_type": "ingress_route",
                    "layer": "waf",
                    "name": "Old Nginx /admin",
                    "anchor": {
                        "kind": "config_quote",
                        "ref": "sources/waf/proxy/nginx.conf:1-1",
                        "quote": "location /admin/ {}",
                    },
                },
            )
            # Remove old config -> invalidation reverts node to UNREVIEWED.
            old_cfg.unlink()
            queue = build_review_queue(ws, project_id="demo")
            self.assertEqual(queue["stale_reversions"]["reverted_node_count"], 1)
            snap_path = default_graph_snapshot_path(ws)
            reverted = load_graph_snapshot(snap_path, project_id="demo")
            reverted.set_node_review_status("proxy:old:/admin", ReviewStatus.UNREVIEWED, project_id="demo")
            save_graph_snapshot(reverted, snap_path, project_id="demo")

            # Refute using the new active config anchor: must replace stale anchor.
            handle_refute_item(
                server,
                {
                    "workspace": str(ws),
                    "target_kind": "node",
                    "node_id": "proxy:old:/admin",
                    "reason": "Old Nginx config removed; Caddyfile is active.",
                    "anchor": {
                        "kind": "config_quote",
                        "ref": "sources/waf/proxy/Caddyfile:1-1",
                        "quote": "http://127.0.0.1:18080 {",
                    },
                },
            )
            after_refute = build_review_queue(ws, project_id="demo")
            self.assertEqual(after_refute["stale_reversions"]["reverted_node_count"], 0)
            self.assertEqual(after_refute["total_unreviewed"], 0)

            # Edit active config -> re-confirming via assert_finding must replace old anchor.
            caddy_node_cfg = cfg_dir / "envoy.yaml"
            caddy_node_cfg.write_text("listeners:\n  - name: http\n", encoding="utf-8")
            handle_assert_finding(
                server,
                {
                    "workspace": str(ws),
                    "node_id": "proxy:envoy:/admin",
                    "node_type": "ingress_route",
                    "layer": "waf",
                    "name": "Envoy /admin",
                    "anchor": {
                        "kind": "config_quote",
                        "ref": "sources/waf/proxy/envoy.yaml:1-1",
                        "quote": "listeners:",
                    },
                },
            )
            caddy_node_cfg.write_text("listeners:\n  - name: http_v2\n", encoding="utf-8")
            handle_assert_finding(
                server,
                {
                    "workspace": str(ws),
                    "node_id": "proxy:envoy:/admin",
                    "node_type": "ingress_route",
                    "layer": "waf",
                    "name": "Envoy /admin",
                    "anchor": {
                        "kind": "config_quote",
                        "ref": "sources/waf/proxy/envoy.yaml:1-1",
                        "quote": "listeners:",
                    },
                },
            )
            after_reassert = build_review_queue(ws, project_id="demo")
            self.assertEqual(after_reassert["stale_reversions"]["reverted_node_count"], 0)
            self.assertEqual(after_reassert["total_unreviewed"], 0)


class BackwardPathTraversalTests(unittest.TestCase):
    """Regression tests for this domain."""

    def test_find_backward_paths_skips_baseline_dedupes_and_caps_shortest_first(self) -> None:
        store = SecurityGraph()
        for nid in ("entry", "mid", "sink", "host", "baseline"):
            store.upsert_node(
                SecurityNode(nid, NodeType.HOST, ControlLayer.HOST, nid, project_id="p")
            )
        # Parallel edges between entry -> mid must produce one deduplicated path.
        store.upsert_edge(SecurityEdge("entry", "mid", RelationType.EXPOSES, project_id="p"))
        store.upsert_edge(SecurityEdge("entry", "mid", RelationType.ALLOWS_TRAFFIC, project_id="p"))
        store.upsert_edge(SecurityEdge("mid", "sink", RelationType.CALLS, project_id="p"))
        # Passive HAS_BASELINE hop must never be walked backward.
        store.upsert_edge(SecurityEdge("host", "baseline", RelationType.HAS_BASELINE, project_id="p"))
        store.upsert_edge(SecurityEdge("baseline", "mid", RelationType.HAS_BASELINE, project_id="p"))
        # Direct shorter path entry -> sink must arrive before 3-hop path.
        store.upsert_edge(SecurityEdge("entry", "sink", RelationType.EXPOSES, project_id="p"))

        paths = store.find_backward_paths("sink", project_id="p", max_paths=10)
        self.assertEqual(paths, [["entry", "sink"], ["entry", "mid", "sink"]])

    def test_find_backward_paths_bounds_bfs_expansions(self) -> None:
        store = SecurityGraph()
        # Wide layered DAG with branching factor 4 and depth 4 (256 terminal paths).
        store.upsert_node(
            SecurityNode("sink", NodeType.CODE_SINK, ControlLayer.CODE, "sink", project_id="p")
        )
        frontier = ["sink"]
        for depth in range(1, 5):
            next_frontier: list[str] = []
            for parent in frontier:
                for b in range(4):
                    nid = f"n_{depth}_{parent}_{b}"
                    store.upsert_node(
                        SecurityNode(nid, NodeType.HOST, ControlLayer.HOST, nid, project_id="p")
                    )
                    store.upsert_edge(
                        SecurityEdge(nid, parent, RelationType.CALLS, project_id="p")
                    )
                    next_frontier.append(nid)
            frontier = next_frontier

        # With max_expansions=5, loop pops at most 5 nodes (sink + 4 depth-1 nodes)
        # and terminates immediately without discovering any depth-4 terminal.
        bounded = store.find_backward_paths(
            "sink", project_id="p", max_depth=8, max_paths=64, max_expansions=5
        )
        self.assertEqual(bounded, [])

        # With sufficient expansions, all max_paths=10 terminals are found.
        full = store.find_backward_paths(
            "sink", project_id="p", max_depth=8, max_paths=10, max_expansions=1000
        )
        self.assertEqual(len(full), 10)
        self.assertTrue(all(len(p) == 5 for p in full))


if __name__ == "__main__":
    unittest.main()
