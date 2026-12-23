"""N5-5 zero-new-collector end-to-end validation suite.

Exercises the full Agent-first organic fusion workflow over ``WallfacerMcpServer``
against a workspace using **unsupported** web proxies (Apache ``httpd.conf`` and
Caddy ``Caddyfile``) plus application code — with zero new hardcoded regex
collectors:

1. Orient: ``wallfacer_get_review_queue`` discovers ``httpd.conf`` and
   ``Caddyfile`` strictly via filename/path patterns and marks
   ``review_complete=False``.
2. Anti-hallucination: ``wallfacer_assert_finding``, ``wallfacer_assert_link``,
   and ``wallfacer_refute_item`` reject missing anchors, path traversal,
   out-of-range line numbers, and mismatched quotes (100% rejection).
3. Assert & fuse: verified Agent-anchored findings and cross-layer links are
   persisted to ``runs/graph_snapshot.json`` with ``provenance='agent_anchored'``
   and survive reload across a fresh ``WallfacerMcpServer`` instance.
4. Refute & stale reversion: refuting an item marks ``review_status='refuted'``;
   editing the referenced config file automatically reverts it to
   ``review_status='unreviewed'`` and re-opens it in ``review_queue``.
5. Workflow taxonomy: every registered MCP tool maps to one of the four
   ``cli/mcp/`` families (orient / inspect / assert_refute / converge).
"""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from wallfacer.agentcore import ToolInputError
from wallfacer.cli.mcp import TOOL_FAMILIES, get_tool_family
from wallfacer.cli.mcp_server import TOOL_DEFINITIONS, WallfacerMcpServer
from wallfacer.graph import default_graph_snapshot_path, load_graph_snapshot
from wallfacer.graph.attributes import is_suppressed
from wallfacer.models import GraphProvenance, ReviewStatus


class N5AgentFirstE2ETests(unittest.TestCase):
    def _create_unsupported_proxy_workspace(self, root: Path) -> dict[str, Path]:
        proxy_dir = root / "proxy"
        proxy_dir.mkdir(parents=True, exist_ok=True)
        app_dir = root / "app"
        app_dir.mkdir(parents=True, exist_ok=True)

        httpd = proxy_dir / "httpd.conf"
        httpd.write_text(
            "<VirtualHost *:80>\n"
            "    ProxyPass /admin http://127.0.0.1:8080/admin\n"
            "    ProxyPassReverse /admin http://127.0.0.1:8080/admin\n"
            "</VirtualHost>\n",
            encoding="utf-8",
        )
        caddy = proxy_dir / "Caddyfile"
        caddy.write_text(
            ":443 {\n"
            "    reverse_proxy /api/* 127.0.0.1:8080\n"
            "}\n",
            encoding="utf-8",
        )
        app_py = app_dir / "server.py"
        app_py.write_text(
            "def admin_exec(cmd):\n"
            "    return cmd\n",
            encoding="utf-8",
        )
        manifest = root / "wallfacer.yaml"
        manifest.write_text(
            "schema_version: 1\n"
            "project_id: n5-proxy-demo\n"
            "name: N5 Proxy Demo\n"
            "sources: []\n",
            encoding="utf-8",
        )
        return {"httpd": httpd, "caddy": caddy, "app": app_py}

    def test_all_registered_tools_belong_to_a_workflow_family(self) -> None:
        self.assertEqual(
            set(TOOL_FAMILIES.keys()),
            {"orient", "inspect", "assert_refute", "converge"},
        )
        for tool in TOOL_DEFINITIONS:
            name = tool["name"]
            self.assertIsNotNone(
                get_tool_family(name),
                f"MCP tool {name!r} is missing from cli/mcp workflow families",
            )

    def test_unsupported_proxy_end_to_end_fusion_tamper_and_stale_reversion(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._create_unsupported_proxy_workspace(root)
            server = WallfacerMcpServer(allowed_roots=(root,))

            # 1. Orient: review_queue finds Apache httpd.conf and Caddyfile without any parser.
            queue_initial = server.call_tool(
                "wallfacer_get_review_queue", {"workspace": str(root)}
            )
            self.assertFalse(queue_initial["review_complete"])
            locations = {
                item["location"]
                for item in queue_initial["items"]
                if item["kind"] == "web_proxy_config"
            }
            self.assertIn("proxy/httpd.conf", locations)
            self.assertIn("proxy/Caddyfile", locations)

            # 2. Anti-hallucination: 100% rejection of tampered / missing / escaping anchors.
            bad_cases = [
                # Missing anchor completely
                {},
                # Mismatched quote
                {
                    "anchor": {
                        "layer": "config",
                        "ref": "proxy/httpd.conf:2-2",
                        "quote": "ProxyPass /nonexistent http://evil.example",
                    }
                },
                # Out-of-range line numbers
                {
                    "anchor": {
                        "layer": "config",
                        "ref": "proxy/httpd.conf:99-120",
                        "quote": "ProxyPass /admin",
                    }
                },
                # Path traversal escaping workspace root
                {
                    "anchor": {
                        "layer": "config",
                        "ref": "../../etc/passwd:1-1",
                        "quote": "root:x:0:0",
                    }
                },
                # Mutating cloud receipt
                {
                    "anchor": {
                        "layer": "cloud_k8s",
                        "call": "delete SecurityGroup sg-123",
                        "digest": "sha256:abc",
                    }
                },
            ]
            for extra in bad_cases:
                with self.assertRaises(ToolInputError):
                    server.call_tool(
                        "wallfacer_assert_finding",
                        {
                            "workspace": str(root),
                            "node_id": "proxy:bad",
                            "node_type": "ingress_route",
                            "layer": "waf",
                            "name": "/bad",
                            **extra,
                        },
                    )
            # Snapshot must not exist after all writes were rejected.
            self.assertFalse(default_graph_snapshot_path(root).is_file())

            # 3. Assert valid findings & cross-layer link for httpd.conf, Caddyfile, and app.
            res_httpd = server.call_tool(
                "wallfacer_assert_finding",
                {
                    "workspace": str(root),
                    "node_id": "proxy:httpd:/admin",
                    "node_type": "ingress_route",
                    "layer": "waf",
                    "name": "Apache ProxyPass /admin",
                    "anchor": {
                        "layer": "config",
                        "ref": "proxy/httpd.conf:2-3",
                        "quote": "ProxyPass /admin http://127.0.0.1:8080/admin",
                    },
                },
            )
            self.assertEqual(res_httpd["status"], "admitted")
            self.assertEqual(res_httpd["provenance"], GraphProvenance.AGENT_ANCHORED.value)

            res_caddy = server.call_tool(
                "wallfacer_assert_finding",
                {
                    "workspace": str(root),
                    "node_id": "proxy:caddy:/api",
                    "node_type": "ingress_route",
                    "layer": "waf",
                    "name": "Caddy reverse_proxy /api/*",
                    "anchor": {
                        "layer": "config",
                        "ref": "proxy/Caddyfile:1-3",
                        "quote": "reverse_proxy /api/* 127.0.0.1:8080",
                    },
                },
            )
            self.assertEqual(res_caddy["status"], "admitted")

            res_app = server.call_tool(
                "wallfacer_assert_finding",
                {
                    "workspace": str(root),
                    "node_id": "code:admin_exec",
                    "node_type": "code_endpoint",
                    "layer": "code",
                    "name": "admin_exec",
                    "anchor": {
                        "layer": "code",
                        "ref": "app/server.py:1-2",
                        "quote": "def admin_exec(cmd):",
                    },
                },
            )
            self.assertEqual(res_app["status"], "admitted")

            res_link = server.call_tool(
                "wallfacer_assert_link",
                {
                    "workspace": str(root),
                    "source_id": "proxy:httpd:/admin",
                    "target_id": "code:admin_exec",
                    "relation": "EXPOSES",
                    "anchor": {
                        "layer": "config",
                        "ref": "proxy/httpd.conf:2-2",
                        "quote": "ProxyPass /admin http://127.0.0.1:8080/admin",
                    },
                },
            )
            self.assertEqual(res_link["status"], "admitted")
            self.assertEqual(res_link["provenance"], GraphProvenance.AGENT_ANCHORED.value)

            # Both proxy configs are now reviewed -> queue completes!
            queue_done = server.call_tool(
                "wallfacer_get_review_queue", {"workspace": str(root)}
            )
            self.assertTrue(queue_done["review_complete"])
            self.assertEqual(queue_done["high_priority_unreviewed"], 0)

            # 4. Refute an item across a fresh MCP server instance (proves persistence).
            fresh_server = WallfacerMcpServer(allowed_roots=(root,))
            res_refute = fresh_server.call_tool(
                "wallfacer_refute_item",
                {
                    "workspace": str(root),
                    "target_kind": "node",
                    "node_id": "proxy:httpd:/admin",
                    "reason": "Internal mTLS only (verified for current revision).",
                    "anchor": {
                        "layer": "config",
                        "ref": "proxy/httpd.conf:1-4",
                        "quote": "<VirtualHost *:80>",
                    },
                },
            )
            self.assertEqual(res_refute["status"], "refuted")

            loaded = load_graph_snapshot(
                default_graph_snapshot_path(root), project_id="n5-proxy-demo"
            )
            refuted_node = loaded.get_node("proxy:httpd:/admin", project_id="n5-proxy-demo")
            assert refuted_node is not None
            self.assertIs(refuted_node.review_status, ReviewStatus.REFUTED)
            self.assertTrue(is_suppressed(refuted_node))

            # 5. Edit httpd.conf -> refuted node automatically reverts to unreviewed and re-queues!
            (root / "proxy" / "httpd.conf").write_text(
                "<VirtualHost *:80>\n"
                "    ProxyPass /admin http://10.0.0.42:9000/admin\n"
                "</VirtualHost>\n",
                encoding="utf-8",
            )
            queue_after_edit = fresh_server.call_tool(
                "wallfacer_get_review_queue", {"workspace": str(root)}
            )
            self.assertFalse(queue_after_edit["review_complete"])
            self.assertGreaterEqual(
                queue_after_edit["stale_reversions"]["reverted_node_count"], 1
            )
            re_locations = {
                item["location"]
                for item in queue_after_edit["items"]
                if item["kind"] == "web_proxy_config"
            }
            self.assertIn("proxy/httpd.conf", re_locations)
            self.assertNotIn("proxy/Caddyfile", re_locations)

            reloaded_after = load_graph_snapshot(
                default_graph_snapshot_path(root), project_id="n5-proxy-demo"
            )
            reverted = reloaded_after.get_node("proxy:httpd:/admin", project_id="n5-proxy-demo")
            assert reverted is not None
            self.assertIs(reverted.review_status, ReviewStatus.UNREVIEWED)
            self.assertFalse(is_suppressed(reverted))


if __name__ == "__main__":
    unittest.main()
