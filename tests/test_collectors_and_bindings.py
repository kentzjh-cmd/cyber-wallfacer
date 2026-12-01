"""Tests for multi-provider CollectorRegistry, NginxProxyCollector, Canonical Join Keys, and DeploymentBinding."""

from __future__ import annotations

import contextlib
import io
import json
import tempfile
import threading
import unittest
import urllib.request
from pathlib import Path

from wallfacer.cli import main as cli_main
from wallfacer.collectors import (
    CloudCollector,
    NginxProxyCollector,
    default_connector_registry,
)
from wallfacer.deduction import WallbreakerDeductionEngine
from wallfacer.graph import DeterministicEntityAligner, SecurityGraph
from wallfacer.models import (
    ChainStatus,
    ControlLayer,
    DataSourceConfig,
    DeploymentBinding,
    EdgeOrigin,
    NodeType,
    RelationType,
    SecurityEdge,
    SecurityNode,
)
from wallfacer.web import WebServerConfig, create_workbench_server
from wallfacer.workspace import LocalWorkspaceManager


def _http_request(url: str, method: str = "GET", payload: dict | None = None) -> tuple[int, str]:
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    headers = {"Content-Type": "application/json"} if payload is not None else {}
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    with urllib.request.urlopen(req, timeout=5.0) as resp:
        return resp.status, resp.read().decode("utf-8")


class MultiProviderCollectorsAndBindingsTests(unittest.TestCase):
    def test_connector_registry_multi_provider_dispatch_and_catalog(self) -> None:
        reg = default_connector_registry()
        self.assertIsInstance(reg.resolve(ControlLayer.CLOUD, "nginx"), NginxProxyCollector)
        self.assertIsInstance(reg.resolve(ControlLayer.CLOUD, "aws"), CloudCollector)
        self.assertIsInstance(reg.resolve(ControlLayer.CLOUD, "unknown-provider"), CloudCollector)

        specs = reg.list_specs()
        self.assertGreaterEqual(len(specs), 6)
        self.assertTrue(
            any(s.layer == ControlLayer.CLOUD and s.provider == "nginx" for s in specs)
        )

        # Workspace containing BOTH cloud/json AND cloud/nginx dispatches cleanly in one sync
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "cloud.json").write_text(
                json.dumps(
                    {
                        "network_entries": [{"node_id": "net:pub", "cidr": "0.0.0.0/0"}],
                        "hosts": [
                            {
                                "node_id": "host:proxy-vm",
                                "name": "ecs-nginx-01",
                                "private_ips": ["10.0.1.10"],
                            }
                        ],
                    }
                ),
                encoding="utf-8",
            )
            (root / "nginx.conf").write_text(
                "upstream app_pool {\n"
                "  server 10.0.2.18:8080;\n"
                "}\n"
                "server {\n"
                "  listen 80;\n"
                "  location /orders {\n"
                "    proxy_pass http://app_pool/api/orders;\n"
                "  }\n"
                "}\n",
                encoding="utf-8",
            )

            manager = LocalWorkspaceManager()
            ws = manager.init_workspace(str(root), name="Hybrid", project_id="hyb")
            manager.register_source(
                ws,
                DataSourceConfig(
                    source_id="cloud-base",
                    layer=ControlLayer.CLOUD,
                    provider="json",
                    location="cloud.json",
                    options={"network_scope": "aws:vpc-a"},
                ),
            )
            manager.register_source(
                ws,
                DataSourceConfig(
                    source_id="edge-nginx",
                    layer=ControlLayer.CLOUD,
                    provider="nginx",
                    location="nginx.conf",
                    options={
                        "host_id": "host:proxy-vm",
                        "service": "orders-api",
                        "network_scope": "aws:vpc-a",
                        "network_entry_id": "net:pub",
                    },
                ),
            )
            graph = SecurityGraph()
            status = manager.sync_sources(ws, store=graph, persist=False)
            self.assertEqual(status.node_count, 3)
            ing = next(n for n in graph.list_nodes("hyb") if n.node_type == NodeType.INGRESS_ROUTE)
            self.assertEqual(ing.attributes["deployment_kind"], "self_hosted_proxy")
            self.assertEqual(ing.attributes["upstream_targets"], ["10.0.2.18:8080"])
            self.assertEqual(ing.attributes["network_scope"], "aws:vpc-a")
            self.assertTrue(
                any(
                    e.target_id == "host:proxy-vm" and e.relation == RelationType.DEPLOYED_ON
                    for e in graph.outgoing(ing.node_id, "hyb")
                )
            )

    def test_nginx_proxy_collector_and_cross_vpc_upstream_isolation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            conf = root / "proxy.conf"
            conf.write_text(
                "upstream orders_backend {\n"
                "  server 10.0.2.18:8080 weight=5;\n"
                "}\n"
                "server {\n"
                "  listen 443 ssl;\n"
                "  server_name api.example.com;\n"
                "  location /v1/orders {\n"
                "    proxy_pass http://orders_backend/internal/orders;\n"
                "  }\n"
                "}\n",
                encoding="utf-8",
            )
            cfg = DataSourceConfig(
                source_id="nginx",
                layer=ControlLayer.CLOUD,
                provider="nginx",
                location=str(conf),
                options={"host_id": "host:nginx-ecs", "network_scope": "aws:vpc-a"},
            )
            nodes, edges = NginxProxyCollector().collect(cfg, project_id="vpc-test")
            self.assertEqual(len(nodes), 1)
            self.assertEqual(len(edges), 1)
            ing = nodes[0]
            self.assertEqual(ing.attributes["path_prefix"], "/v1/orders")
            self.assertEqual(ing.attributes["rewrite_target"], "/internal/orders")
            self.assertEqual(ing.attributes["listen_ports"], [443])

            # Cross-VPC isolation: BOTH vpc-a and vpc-b have a VM with private IP 10.0.2.18!
            graph = SecurityGraph()
            graph.upsert_node(ing)
            graph.upsert_node(
                SecurityNode(
                    "host:nginx-ecs",
                    NodeType.HOST,
                    ControlLayer.HOST,
                    "nginx-ecs",
                    {"network_scope": "aws:vpc-a"},
                    "vpc-test",
                )
            )
            graph.upsert_node(
                SecurityNode(
                    "host:app-vpc-a",
                    NodeType.HOST,
                    ControlLayer.HOST,
                    "app-a",
                    {"private_ips": ["10.0.2.18"], "listen_ports": [8080], "network_scope": "aws:vpc-a"},
                    "vpc-test",
                )
            )
            graph.upsert_node(
                SecurityNode(
                    "host:app-vpc-b",
                    NodeType.HOST,
                    ControlLayer.HOST,
                    "app-b",
                    {"private_ips": ["10.0.2.18"], "listen_ports": [8080], "network_scope": "aliyun:vpc-b"},
                    "vpc-test",
                )
            )

            DeterministicEntityAligner().align(graph, project_id="vpc-test")
            out_targets = {e.target_id for e in graph.outgoing(ing.node_id, "vpc-test")}
            self.assertIn("host:app-vpc-a", out_targets)
            self.assertNotIn("host:app-vpc-b", out_targets)
            self.assertIn("host:nginx-ecs", out_targets)

    def test_deployment_binding_roundtrip_stitching_and_wallbreaker_e2e(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            manager = LocalWorkspaceManager()
            ws = manager.init_workspace(str(root), name="BindTest", project_id="bind")
            binding = DeploymentBinding(
                binding_id="orders-prod-vm",
                service="orders-code-svc",
                repo_path="repos/orders",
                network_scope="aliyun:vpc-prod",
                deployment_kind="self_hosted_proxy",
                ingress_ids=("ing:nginx:orders",),
                proxy_host="host:ecs-nginx",
                host_ids=("host:ecs-app",),
                iam_role_id="iam:orders-vm-role",
                notes="Code repo deploys to ecs-app behind self-hosted ecs-nginx",
            )
            manager.register_binding(ws, binding)
            reloaded = manager.load_workspace(str(root))
            self.assertEqual(len(reloaded.deployment_bindings), 1)
            self.assertEqual(reloaded.deployment_bindings[0].iam_role_id, "iam:orders-vm-role")

            graph = SecurityGraph()
            # Intentionally mismatched service/path names so only DeploymentBinding stitches them cleanly
            for n in (
                SecurityNode("net:internet", NodeType.NETWORK_ENTRY, ControlLayer.CLOUD, "0.0.0.0/0", {"cidr": "0.0.0.0/0"}, "bind"),
                SecurityNode("ing:nginx:orders", NodeType.INGRESS_ROUTE, ControlLayer.CLOUD, "/shop", {"deployment_kind": "self_hosted_proxy", "path_prefix": "/shop", "public": True}, "bind"),
                SecurityNode("host:ecs-nginx", NodeType.HOST, ControlLayer.HOST, "ecs-nginx", {"network_scope": "aliyun:vpc-prod"}, "bind"),
                SecurityNode("host:ecs-app", NodeType.HOST, ControlLayer.HOST, "ecs-app", {"network_scope": "aliyun:vpc-prod"}, "bind"),
                SecurityNode("ep:legacy", NodeType.CODE_ENDPOINT, ControlLayer.CODE, "GET /checkout", {"service": "orders-code-svc", "file": "repos/orders/app.py"}, "bind"),
                SecurityNode("sink:sqli", NodeType.CODE_SINK, ControlLayer.CODE, "cursor.execute", {"vuln_type": "SQLi", "service": "orders-code-svc", "file": "repos/orders/app.py", "line": 42}, "bind"),
                SecurityNode("iam:orders-vm-role", NodeType.IAM_ROLE, ControlLayer.IDENTITY, "OrdersVMRole", {}, "bind"),
                SecurityNode("jewel:orders-db", NodeType.CROWN_JEWEL, ControlLayer.CLOUD, "OrdersDB", {}, "bind"),
            ):
                graph.upsert_node(n)
            for e in (
                SecurityEdge("net:internet", "ing:nginx:orders", RelationType.EXPOSED_TO, project_id="bind"),
                SecurityEdge("ep:legacy", "sink:sqli", RelationType.CALLS, project_id="bind"),
                SecurityEdge("iam:orders-vm-role", "jewel:orders-db", RelationType.CAN_ACCESS, project_id="bind"),
            ):
                graph.upsert_edge(e)

            created = DeterministicEntityAligner().align(
                graph, project_id="bind", bindings=reloaded.deployment_bindings
            )
            self.assertTrue(
                all(e.origin == EdgeOrigin.MANUAL_OVERRIDE and e.confidence == 1.0 for e in created)
            )
            chains = WallbreakerDeductionEngine().deduce_chains(graph, "sink:sqli", project_id="bind")
            self.assertEqual(len(chains), 1)
            self.assertEqual(chains[0].status, ChainStatus.EXPLOITABLE)
            self.assertIn("jewel:orders-db", chains[0].blast_radius_node_ids)

    def test_cli_and_web_connector_catalog_and_binding_endpoints(self) -> None:
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = cli_main(["source", "catalog", "--layer", "cloud"])
        self.assertEqual(rc, 0)
        cat = json.loads(buf.getvalue())
        self.assertTrue(any(item["provider"] == "nginx" for item in cat["connectors"]))

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(
                    cli_main(["workspace", "init", str(root), "--name", "WebBind", "--project-id", "wb"]),
                    0,
                )
                self.assertEqual(
                    cli_main(
                        [
                            "binding",
                            "add",
                            "--workspace",
                            str(root),
                            "--id",
                            "b-1",
                            "--service",
                            "orders",
                            "--host-id",
                            "host:ecs-1",
                            "--ingress-id",
                            "ing:nginx-1",
                        ]
                    ),
                    0,
                )
            list_buf = io.StringIO()
            with contextlib.redirect_stdout(list_buf):
                self.assertEqual(cli_main(["binding", "list", "--workspace", str(root)]), 0)
            listed = json.loads(list_buf.getvalue())
            self.assertEqual(listed["deployment_bindings"][0]["binding_id"], "b-1")
            self.assertEqual(listed["deployment_bindings"][0]["host_ids"], ["host:ecs-1"])

            server = create_workbench_server(
                [str(root)],
                WebServerConfig(host="127.0.0.1", port=0, open_browser=False),
            )
            host, port = server.server_address[:2]
            base = f"http://{host}:{port}"
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                c_code, c_raw = _http_request(f"{base}/api/connectors/catalog?layer=cloud")
                self.assertEqual(c_code, 200)
                c_data = json.loads(c_raw)
                self.assertTrue(any(item["provider"] == "nginx" for item in c_data["connectors"]))

                b_code, b_raw = _http_request(
                    f"{base}/api/workspaces/wb/bindings",
                    method="POST",
                    payload={
                        "binding_id": "b-web",
                        "service": "payments",
                        "host_ids": ["host:ecs-2"],
                    },
                )
                self.assertEqual(b_code, 200)
                b_data = json.loads(b_raw)
                self.assertEqual(b_data["binding"]["binding_id"], "b-web")
                self.assertEqual(b_data["binding"]["host_ids"], ["host:ecs-2"])
            finally:
                server.shutdown()
                server.server_close()


if __name__ == "__main__":
    unittest.main()
