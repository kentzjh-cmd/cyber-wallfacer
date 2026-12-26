"""Regression tests for component-swap MCP persistence, review_queue exclusions, and provider detection."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from wallfacer.cli.mcp_server import WallfacerMcpServer
from wallfacer.workspace.discovery import discover_workspace


def _call_tool(server: WallfacerMcpServer, name: str, args: dict[str, object]) -> dict[str, object]:
    return server.call_tool(name, args)  # type: ignore[no-any-return]


class TestComponentSwapAndPersistence(unittest.TestCase):
    def test_discover_labels_go_repo_honestly(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp) / "go-lab"
            repo = ws / "repos" / "svc"
            repo.mkdir(parents=True)
            (repo / "go.mod").write_text("module example.com/svc\n", encoding="utf-8")
            (repo / "main.go").write_text(
                'package main\nimport "net/http"\nfunc main() { http.HandleFunc("/api/ping", nil) }\n',
                encoding="utf-8",
            )
            cfg = discover_workspace(ws)
            code_src = next(s for s in cfg.sources if s.layer.value == "code")
            self.assertEqual(code_src.provider, "go-ast")

    def test_run_pipeline_persists_snapshot_and_skips_inactive_proxy_profiles(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp) / "swap-lab"
            repo = ws / "repos" / "app"
            active_proxy = ws / "sources" / "waf" / "proxy"
            inactive_caddy = ws / "proxy-profiles" / "caddy"
            repo.mkdir(parents=True)
            active_proxy.mkdir(parents=True)
            inactive_caddy.mkdir(parents=True)

            (repo / "app.py").write_text(
                'from flask import Flask\napp = Flask(__name__)\n@app.get("/api/items")\ndef items(): return "ok"\n',
                encoding="utf-8",
            )
            nginx_conf = active_proxy / "nginx.conf"
            nginx_conf.write_text("server {\n  proxy_pass http://app:5000;\n}\n", encoding="utf-8")
            (inactive_caddy / "Caddyfile").write_text(":8080 {\n  reverse_proxy app:5000\n}\n", encoding="utf-8")

            # Server 1: init, assert Nginx finding, run pipeline with save_run=True.
            s1 = WallfacerMcpServer(allowed_roots=[ws])
            _call_tool(
                s1,
                "wallfacer_init_workspace",
                {
                    "directory": str(ws),
                    "project_id": "swap-lab",
                    "name": "Swap Lab",
                    "disabled_layers": ["edr", "host", "cloud"],
                },
            )
            _call_tool(
                s1,
                "wallfacer_assert_finding",
                {
                    "workspace": str(ws),
                    "node_id": "ingress-nginx",
                    "node_type": "ingress_route",
                    "layer": "waf",
                    "name": "Active Nginx ingress",
                    "anchor": {
                        "layer": "config",
                        "ref": "sources/waf/proxy/nginx.conf:2-2",
                        "quote": "proxy_pass http://app:5000;",
                    },
                },
            )
            _call_tool(
                s1,
                "wallfacer_run_pipeline",
                {"workspace": str(ws), "verify": False, "save_run": True},
            )

            # Server 2 (fresh instance): MUST see persisted endpoint in graph snapshot AND preserved agent node.
            from wallfacer.graph import default_graph_snapshot_path, load_graph_snapshot

            persisted = load_graph_snapshot(default_graph_snapshot_path(ws), project_id="swap-lab")
            persisted_ids = {n.node_id for n in persisted.list_nodes(project_id="swap-lab")}
            self.assertIn("ep:get:/api/items", persisted_ids)
            self.assertIn("ingress-nginx", persisted_ids)

            s2 = WallfacerMcpServer(allowed_roots=[ws])
            q1 = _call_tool(s2, "wallfacer_get_review_queue", {"workspace": str(ws)})
            proxy_items = [it["item_id"] for it in q1["items"] if it.get("kind") == "web_proxy_config"]  # type: ignore[index]
            # Inactive proxy-profiles/Caddyfile must NOT appear; reviewed active nginx.conf must NOT appear.
            self.assertEqual(proxy_items, [])

            # Swap Nginx -> Caddy on disk.
            nginx_conf.unlink()
            caddyfile = active_proxy / "Caddyfile"
            caddyfile.write_text(":8443 {\n  reverse_proxy app:5000\n}\n", encoding="utf-8")

            s3 = WallfacerMcpServer(allowed_roots=[ws])
            q2 = _call_tool(s3, "wallfacer_get_review_queue", {"workspace": str(ws)})
            self.assertEqual(q2["stale_reversions"]["reverted_node_count"], 1)  # type: ignore[index]
            proxy_after_swap = [it["item_id"] for it in q2["items"] if it.get("kind") == "web_proxy_config"]  # type: ignore[index]
            self.assertEqual(proxy_after_swap, ["proxy_config:sources/waf/proxy/Caddyfile"])

            # Assert real Caddy finding and link directly to the persisted endpoint from run_pipeline.
            _call_tool(
                s3,
                "wallfacer_assert_finding",
                {
                    "workspace": str(ws),
                    "node_id": "ingress-caddy",
                    "node_type": "ingress_route",
                    "layer": "waf",
                    "name": "Swapped Caddy ingress",
                    "anchor": {
                        "layer": "config",
                        "ref": "sources/waf/proxy/Caddyfile:2-2",
                        "quote": "reverse_proxy app:5000",
                    },
                },
            )
            link_res = _call_tool(
                s3,
                "wallfacer_assert_link",
                {
                    "workspace": str(ws),
                    "source_id": "ingress-caddy",
                    "target_id": "ep:get:/api/items",
                    "relation": "ROUTES_TO",
                    "anchor": {
                        "layer": "config",
                        "ref": "sources/waf/proxy/Caddyfile:2-2",
                        "quote": "reverse_proxy app:5000",
                    },
                },
            )
            self.assertEqual(link_res["review_status"], "confirmed")

            # Caddyfile must now be cleared from the review queue.
            q3 = _call_tool(s3, "wallfacer_get_review_queue", {"workspace": str(ws)})
            self.assertEqual(
                [it["item_id"] for it in q3["items"] if it.get("kind") == "web_proxy_config"],  # type: ignore[index]
                [],
            )


if __name__ == "__main__":
    unittest.main()
