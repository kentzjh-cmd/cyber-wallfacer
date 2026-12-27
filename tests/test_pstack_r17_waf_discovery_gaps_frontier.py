"""Regression tests for pstack Round 17: WAF/proxy discovery, gaps confinement & frontier."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from wallfacer.collectors.waf import WafCollector
from wallfacer.deduction.frontier import (
    chain_root_key,
    derive_frontier_feedback,
    rank_frontier_chains,
)
from wallfacer.graph import SecurityGraph
from wallfacer.models import (
    AttackChain,
    ChainStatus,
    ControlGate,
    ControlLayer,
    DataSourceConfig,
    ExploitHypothesis,
    GateVerdict,
    ImpactLevel,
    KillChainStage,
    NodeType,
    RelationType,
    SecurityEdge,
    SecurityNode,
    VerificationLevel,
    WorkspaceConfig,
)
from wallfacer.service.gaps import analyze_workspace_gaps
from wallfacer.workspace import LocalWorkspaceManager, discover_workspace


class PstackRound17Tests(unittest.TestCase):
    """Ensure WAF/proxy swap, gap confinement, and frontier ranking remain honest."""

    def test_plain_nginx_conf_routes_to_cloud_nginx_and_never_fabricates_blocking_waf(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "swap"
            root.mkdir()
            (root / "nginx.conf").write_text(
                "server {\n  listen 80;\n  server_name app.local;\n"
                "  location / { proxy_pass http://backend:8080; }\n}\n",
                encoding="utf-8",
            )
            ws = discover_workspace(root)
            self.assertEqual(len(ws.sources), 1)
            src = ws.sources[0]
            self.assertEqual(src.source_id, "src-proxy")
            self.assertEqual(src.layer, ControlLayer.CLOUD)
            self.assertEqual(src.provider, "nginx")

            # Even if WafCollector is pointed directly at plain nginx.conf, it must not invent a block policy.
            nodes, _edges = WafCollector().collect(
                DataSourceConfig(
                    source_id="raw",
                    layer=ControlLayer.WAF,
                    provider="coraza",
                    location=str(root / "nginx.conf"),
                ),
                project_id="swap",
            )
            self.assertEqual(nodes, [])

    def test_modsec_and_nginx_same_dir_emits_both_without_sweeping_nginx(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "both"
            root.mkdir()
            (root / "nginx.conf").write_text(
                "server {\n  listen 80;\n  location / { proxy_pass http://backend:8080; }\n}\n",
                encoding="utf-8",
            )
            (root / "modsec.conf").write_text(
                'SecRule ARGS "@detectSQLi" "id:942100,phase:2,deny,status:403"\n',
                encoding="utf-8",
            )
            ws = discover_workspace(root)
            by_id = {s.source_id: s for s in ws.sources}
            self.assertIn("src-waf", by_id)
            self.assertIn("src-proxy", by_id)
            self.assertEqual(by_id["src-waf"].location, "modsec.conf")
            self.assertEqual(by_id["src-proxy"].layer, ControlLayer.CLOUD)
            self.assertEqual(by_id["src-proxy"].provider, "nginx")

    def test_gaps_confines_review_roots_and_surfaces_unconsumed_signals(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            outside = base / "outside"
            outside.mkdir()
            (outside / "nginx.conf").write_text("server { listen 80; }\n", encoding="utf-8")

            ws_dir = base / "ws"
            ws_dir.mkdir()
            ws = WorkspaceConfig(
                project_id="gaps-test",
                name="Gaps Test",
                root_dir=str(ws_dir),
                sources=[
                    DataSourceConfig(
                        source_id="src-escape",
                        layer=ControlLayer.WAF,
                        provider="nginx",
                        location="../outside",
                    )
                ],
            )
            store = SecurityGraph()
            store.upsert_node(
                SecurityNode(
                    node_id="cj:db",
                    node_type=NodeType.CROWN_JEWEL,
                    layer=ControlLayer.CLOUD,
                    name="DB",
                    project_id="gaps-test",
                )
            )
            # Exceed DEFAULT_SIGNAL_CAPS["code"] (200) to trigger unconsumed_signals.
            for idx in range(205):
                sid = f"sink:{idx}"
                store.upsert_node(
                    SecurityNode(
                        node_id=sid,
                        node_type=NodeType.CODE_SINK,
                        layer=ControlLayer.CODE,
                        name=f"Sink {idx}",
                        project_id="gaps-test",
                        attributes={"vuln_type": "SQLi"},
                    )
                )
                store.upsert_edge(
                    SecurityEdge(
                        source_id=sid,
                        target_id="cj:db",
                        relation=RelationType.CALLS,
                        project_id="gaps-test",
                    )
                )

            report = analyze_workspace_gaps(LocalWorkspaceManager(), store, ws)
            rq_gap = next(g for g in report["gaps"] if g["gap_id"] == "gap-review-queue-incomplete")
            counts = rq_gap["details"]["counts_by_kind"]
            self.assertNotIn("web_proxy_config", counts)
            self.assertEqual(counts.get("unconsumed_signal"), 5)

    def test_frontier_checks_endpoint_auth_behind_network_entry_and_scopes_dead_end_pruning(self) -> None:
        store = SecurityGraph()
        store.upsert_node(
            SecurityNode(
                node_id="net:public",
                node_type=NodeType.NETWORK_ENTRY,
                layer=ControlLayer.CLOUD,
                name="Internet",
                project_id="p",
            )
        )
        store.upsert_node(
            SecurityNode(
                node_id="ingress:proxy:/",
                node_type=NodeType.INGRESS_ROUTE,
                layer=ControlLayer.CLOUD,
                name="Proxy",
                project_id="p",
            )
        )
        store.upsert_node(
            SecurityNode(
                node_id="ep:admin",
                node_type=NodeType.CODE_ENDPOINT,
                layer=ControlLayer.CODE,
                name="Admin API",
                project_id="p",
                attributes={"auth_required": True, "auth_level": "admin"},
            )
        )
        store.upsert_node(
            SecurityNode(
                node_id="ep:open",
                node_type=NodeType.CODE_ENDPOINT,
                layer=ControlLayer.CODE,
                name="Open API",
                project_id="p",
            )
        )
        store.upsert_node(
            SecurityNode(
                node_id="sink:sqli",
                node_type=NodeType.CODE_SINK,
                layer=ControlLayer.CODE,
                name="SQLi",
                project_id="p",
                attributes={"file": "app/views.py", "vuln_type": "SQLi"},
            )
        )
        store.upsert_node(
            SecurityNode(
                node_id="sink:idor",
                node_type=NodeType.CODE_SINK,
                layer=ControlLayer.CODE,
                name="IDOR",
                project_id="p",
                attributes={"file": "app/views.py", "vuln_type": "IDOR"},
            )
        )

        # 1. Auth barrier behind NETWORK_ENTRY must be scored as privileged_oracle_only.
        c_behind = AttackChain(
            chain_id="c:behind",
            project_id="p",
            target_node_id="sink:sqli",
            path_node_ids=("net:public", "ep:admin", "sink:sqli"),
            gates=(),
            impact_level=ImpactLevel.HIGH,
            status=ChainStatus.EXPLOITABLE,
        )
        ranked_auth = rank_frontier_chains([c_behind], store, project_id="p")
        self.assertIn("privileged_oracle_only", ranked_auth[0].resistance_tags)
        self.assertGreater(ranked_auth[0].resistance, 2.0)

        # 2. Blocked SQLi must NOT prune an unrelated IDOR sharing the same file and ingress.
        c_sqli_blocked = AttackChain(
            chain_id="c:sqli-blocked",
            project_id="p",
            target_node_id="sink:sqli",
            path_node_ids=("net:public", "ingress:proxy:/", "ep:open", "sink:sqli"),
            gates=(
                ControlGate(
                    gate_id="waf",
                    stage=KillChainStage.INITIAL_ACCESS,
                    layer=ControlLayer.WAF,
                    description="Blocked SQLi",
                    verdict=GateVerdict.BLOCKED,
                    verification_level=VerificationLevel.SANDBOX_CONFIRMED,
                ),
            ),
            exploit_hypothesis=ExploitHypothesis(
                vuln_type="SQLi",
                vector="query",
                entry_point="/open",
            ),
            status=ChainStatus.MITIGATED,
        )
        c_idor_open = AttackChain(
            chain_id="c:idor-open",
            project_id="p",
            target_node_id="sink:idor",
            path_node_ids=("net:public", "ingress:proxy:/", "ep:open", "sink:idor"),
            gates=(),
            exploit_hypothesis=ExploitHypothesis(
                vuln_type="IDOR",
                vector="path",
                entry_point="/open",
            ),
            status=ChainStatus.EXPLOITABLE,
        )
        # chain_root_key must prefer ep:open over shared ingress:proxy:/
        self.assertEqual(
            chain_root_key(c_idor_open, store, "p"),
            "net:public/ep:open->app/views.py",
        )
        fb = derive_frontier_feedback(store, "p", [c_sqli_blocked, c_idor_open])
        ranked_sibling = rank_frontier_chains(
            [c_sqli_blocked, c_idor_open], store, project_id="p", feedback=fb
        )
        self.assertEqual(len(ranked_sibling), 1)
        self.assertNotIn("pruned_sibling_dead_end", ranked_sibling[0].resistance_tags)


if __name__ == "__main__":
    unittest.main()
