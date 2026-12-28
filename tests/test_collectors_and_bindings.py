"""Tests for multi-provider CollectorRegistry, NginxProxyCollector, Canonical Join Keys, and DeploymentBinding."""

from __future__ import annotations

import contextlib
import io
import json
import tempfile
import unittest
import urllib.error
import urllib.request
from pathlib import Path

from wallfacer.cli import main as cli_main
from wallfacer.collectors import (
    CloudCollector,
    NginxProxyCollector,
    WafCollector,
    default_connector_registry,
)
from wallfacer.collectors.code_extractors import find_brace_block_end
from wallfacer.deduction import WallbreakerDeductionEngine
from wallfacer.graph import DeterministicEntityAligner, SecurityGraph
from wallfacer.models import (
    ChainStatus,
    ConnectorMode,
    ControlLayer,
    DataSourceConfig,
    DeploymentBinding,
    EdgeOrigin,
    NodeType,
    RelationType,
    SecurityEdge,
    SecurityNode,
)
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

    def test_waf_nginx_fallback_and_nginx_waf_enabled_default_alignment(self) -> None:
        reg = default_connector_registry()
        waf_col = reg.resolve(ControlLayer.WAF, "nginx")
        self.assertIsInstance(waf_col, WafCollector)
        self.assertNotIsInstance(waf_col, NginxProxyCollector)

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            rules_conf = root / "modsec.conf"
            rules_conf.write_text(
                'SecRule ARGS "@rx union\\s+select" "id:1001,phase:2,deny,status:403,msg:\'SQLi\'"\n',
                encoding="utf-8",
            )
            nginx_conf = root / "nginx.conf"
            nginx_conf.write_text(
                "server {\n"
                "  listen 80;\n"
                "  location /orders {\n"
                "    proxy_pass http://orders_upstream;\n"
                "  }\n"
                "}\n",
                encoding="utf-8",
            )

            waf_nodes, waf_edges = waf_col.collect(
                DataSourceConfig(
                    source_id="nginx-waf",
                    layer=ControlLayer.WAF,
                    provider="nginx",
                    location=str(rules_conf),
                    options={"service": "orders", "scope_path": "/orders", "mode": "block"},
                ),
                project_id="waf-align",
            )
            self.assertTrue(any(n.node_type == NodeType.WAF_RULE for n in waf_nodes))

            ing_nodes, _ = NginxProxyCollector().collect(
                DataSourceConfig(
                    source_id="nginx-proxy",
                    layer=ControlLayer.CLOUD,
                    provider="nginx",
                    location=str(nginx_conf),
                    options={"service": "orders"},
                ),
                project_id="waf-align",
            )
            self.assertEqual(len(ing_nodes), 1)
            self.assertIsNone(ing_nodes[0].attributes["waf_enabled"])

            graph = SecurityGraph()
            for n in waf_nodes + ing_nodes:
                graph.upsert_node(n)
            for e in waf_edges:
                graph.upsert_edge(e)
            DeterministicEntityAligner().align(graph, project_id="waf-align")
            waf_policy = next(n for n in waf_nodes if n.node_type == NodeType.WAF_POLICY)
            self.assertTrue(
                any(
                    e.target_id == ing_nodes[0].node_id and e.relation == RelationType.PROTECTED_BY
                    for e in graph.outgoing(waf_policy.node_id, "waf-align")
                )
            )

            # Explicit options["waf_enabled"] = False must still suppress auto WAF alignment
            ing_disabled, _ = NginxProxyCollector().collect(
                DataSourceConfig(
                    source_id="nginx-nowaf",
                    layer=ControlLayer.CLOUD,
                    provider="nginx",
                    location=str(nginx_conf),
                    options={"service": "orders", "waf_enabled": False},
                ),
                project_id="waf-disabled",
            )
            self.assertFalse(ing_disabled[0].attributes["waf_enabled"])
            graph_off = SecurityGraph()
            graph_off.upsert_node(
                SecurityNode(
                    waf_policy.node_id,
                    waf_policy.node_type,
                    waf_policy.layer,
                    waf_policy.name,
                    dict(waf_policy.attributes),
                    "waf-disabled",
                )
            )
            graph_off.upsert_node(
                SecurityNode(
                    ing_disabled[0].node_id,
                    ing_disabled[0].node_type,
                    ing_disabled[0].layer,
                    ing_disabled[0].name,
                    dict(ing_disabled[0].attributes),
                    "waf-disabled",
                )
            )
            DeterministicEntityAligner().align(graph_off, project_id="waf-disabled")
            self.assertEqual(graph_off.outgoing(waf_policy.node_id, "waf-disabled"), [])

    def test_aligner_rules_1_to_4_network_scope_monorepo_and_proxy_host_dedup(self) -> None:
        graph = SecurityGraph()
        pid = "scope-bind"
        for node in (
            SecurityNode("waf:a", NodeType.WAF_POLICY, ControlLayer.WAF, "waf-a", {"service": "orders", "scope_path": "/orders", "network_scope": "aws:vpc-a"}, pid),
            SecurityNode("waf:b", NodeType.WAF_POLICY, ControlLayer.WAF, "waf-b", {"service": "orders", "scope_path": "/orders", "network_scope": "aliyun:vpc-b"}, pid),
            SecurityNode("ing:a", NodeType.INGRESS_ROUTE, ControlLayer.CLOUD, "/orders", {"path_prefix": "/orders", "service": "orders", "network_scope": "aws:vpc-a"}, pid),
            SecurityNode("ing:b", NodeType.INGRESS_ROUTE, ControlLayer.CLOUD, "/orders", {"path_prefix": "/orders", "service": "orders", "network_scope": "aliyun:vpc-b"}, pid),
            SecurityNode("ep:a", NodeType.CODE_ENDPOINT, ControlLayer.CODE, "GET /orders", {"path": "/orders", "service": "orders", "network_scope": "aws:vpc-a"}, pid),
            SecurityNode("ctr:a", NodeType.CONTAINER, ControlLayer.HOST, "ctr-a", {"service": "orders", "host": "vm-shared", "network_scope": "aws:vpc-a"}, pid),
            SecurityNode("ctr:b", NodeType.CONTAINER, ControlLayer.HOST, "ctr-b", {"service": "orders", "host": "vm-shared", "network_scope": "aliyun:vpc-b"}, pid),
            SecurityNode("host:a", NodeType.HOST, ControlLayer.HOST, "vm-shared", {"network_scope": "aws:vpc-a"}, pid),
            SecurityNode("host:b", NodeType.HOST, ControlLayer.HOST, "vm-shared", {"network_scope": "aliyun:vpc-b"}, pid),
            # Monorepo nodes for DeploymentBinding AND semantics
            SecurityNode("ep:mono-orders", NodeType.CODE_ENDPOINT, ControlLayer.CODE, "GET /m/orders", {"service": "orders", "file": "repos/monorepo/orders/app.py"}, pid),
            SecurityNode("ep:mono-billing", NodeType.CODE_ENDPOINT, ControlLayer.CODE, "GET /m/billing", {"service": "billing", "file": "repos/monorepo/billing/app.py"}, pid),
            SecurityNode("ep:other-orders", NodeType.CODE_ENDPOINT, ControlLayer.CODE, "GET /o/orders", {"service": "orders", "file": "repos/other/orders/app.py"}, pid),
            SecurityNode("ing:proxy-only", NodeType.INGRESS_ROUTE, ControlLayer.CLOUD, "/gw", {"path_prefix": "/gw", "network_scope": "aws:vpc-a"}, pid),
            SecurityNode("host:gw", NodeType.HOST, ControlLayer.HOST, "gw-vm", {"network_scope": "aws:vpc-a"}, pid),
            SecurityNode("host:target", NodeType.HOST, ControlLayer.HOST, "target-vm", {"network_scope": "aws:vpc-a"}, pid),
        ):
            graph.upsert_node(node)

        mono_binding = DeploymentBinding(
            binding_id="mono-orders",
            service="orders",
            repo_path="repos/monorepo",
            host_ids=("host:target",),
        )
        # No endpoints matched by path_prefix="/gw" and empty service filter mismatch -> tests proxy_host with 0 eps
        gw_binding = DeploymentBinding(
            binding_id="gw-no-eps",
            service="nonexistent-svc",
            network_scope="aws:vpc-a",
            ingress_ids=("ing:proxy-only",),
            proxy_host="host:gw",
            host_ids=("host:target",),
        )
        # Multiple endpoints bound -> must still emit ALLOWS_TRAFFIC only once, not N times
        multi_ep_binding = DeploymentBinding(
            binding_id="gw-multi-eps",
            service="orders",
            repo_path="repos/monorepo",
            network_scope="aws:vpc-a",
            ingress_ids=("ing:a",),
            proxy_host="host:gw",
            host_ids=("host:target",),
        )
        created = DeterministicEntityAligner().align(
            graph, project_id=pid, bindings=(mono_binding, gw_binding, multi_ep_binding)
        )

        # Rules 1-4 cross-VPC isolation
        self.assertNotIn("ing:b", {e.target_id for e in graph.outgoing("waf:a", pid)})
        self.assertNotIn("ep:a", {e.target_id for e in graph.outgoing("ing:b", pid)})
        self.assertNotIn("ctr:b", {e.target_id for e in graph.outgoing("ep:a", pid)})
        self.assertNotIn("host:b", {e.target_id for e in graph.outgoing("ctr:a", pid)})
        self.assertIn("ing:a", {e.target_id for e in graph.outgoing("waf:a", pid)})
        self.assertIn("ctr:a", {e.target_id for e in graph.outgoing("ep:a", pid)})
        self.assertIn("host:a", {e.target_id for e in graph.outgoing("ctr:a", pid)})

        # Monorepo AND binding: only ep:mono-orders binds to host:target
        self.assertIn("host:target", {e.target_id for e in graph.outgoing("ep:mono-orders", pid)})
        self.assertNotIn("host:target", {e.target_id for e in graph.outgoing("ep:mono-billing", pid)})
        self.assertNotIn("host:target", {e.target_id for e in graph.outgoing("ep:other-orders", pid)})

        # proxy_host works even with 0 matched endpoints
        self.assertTrue(
            any(
                e.target_id == "host:target" and e.relation == RelationType.ALLOWS_TRAFFIC
                for e in graph.outgoing("ing:proxy-only", pid)
            )
        )
        # Multiple endpoints must not duplicate ing:a -> host:target ALLOWS_TRAFFIC
        allows_count = sum(
            1
            for e in created
            if e.source_id == "ing:a"
            and e.target_id == "host:target"
            and e.relation == RelationType.ALLOWS_TRAFFIC
        )
        self.assertEqual(allows_count, 1)

    def test_nginx_rewrite_target_alignment_loopback_public_and_brace_scanning(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            conf = root / "complex.conf"
            conf.write_text(
                "upstream api_pool {\n"
                "  server 10.0.3.20:9000;\n"
                "}\n"
                "server {\n"
                "  listen 127.0.0.1:8080;\n"
                "  location /public/ {\n"
                "    rewrite ^/public/(.*)$ /api/v1/$1 break;\n"
                "    proxy_pass http://api_pool;\n"
                "  }\n"
                "  location ~ ^/v[0-9]{1,4}/local {\n"
                "    return 200 '{\"ok\":1}';\n"
                "    proxy_pass http://127.0.0.1:8000;\n"
                "  }\n"
                "}\n",
                encoding="utf-8",
            )
            nodes, _ = NginxProxyCollector().collect(
                DataSourceConfig(
                    source_id="nginx-complex",
                    layer=ControlLayer.CLOUD,
                    provider="nginx",
                    location=str(conf),
                    options={"host_id": "host:vm-1", "network_scope": "prod"},
                ),
                project_id="complex",
            )
            self.assertEqual(len(nodes), 2)
            pub_ing = next(n for n in nodes if n.attributes["path_prefix"] == "/public/")
            loc_ing = next(n for n in nodes if "/local" in n.attributes["path_prefix"])

            # 127.0.0.1:8080 listen must NOT mark public=True
            self.assertFalse(pub_ing.attributes["public"])
            self.assertFalse(loc_ing.attributes["public"])
            # Quoted JSON / regex quantifiers must not cut off location block before proxy_pass
            self.assertEqual(loc_ing.attributes["upstream_targets"], ["127.0.0.1:8000"])
            self.assertEqual(loc_ing.attributes["service"], "")

            graph = SecurityGraph()
            for n in nodes:
                graph.upsert_node(n)
            for n in (
                SecurityNode("ep:rewritten", NodeType.CODE_ENDPOINT, ControlLayer.CODE, "GET /api/v1/orders", {"path": "/api/v1/orders", "network_scope": "prod"}, "complex"),
                SecurityNode("host:vm-1", NodeType.HOST, ControlLayer.HOST, "vm-1", {"network_scope": "prod"}, "complex"),
                SecurityNode("ctr:local-app", NodeType.CONTAINER, ControlLayer.HOST, "local-app", {"host": "vm-1", "ports": [8000], "network_scope": "prod"}, "complex"),
                SecurityNode("ctr:other-port", NodeType.CONTAINER, ControlLayer.HOST, "other-port", {"host": "vm-1", "ports": [9090], "network_scope": "prod"}, "complex"),
                SecurityNode("host:other-vm", NodeType.HOST, ControlLayer.HOST, "other-vm", {"network_scope": "prod"}, "complex"),
            ):
                graph.upsert_node(n)

            DeterministicEntityAligner().align(graph, project_id="complex")

            # rewrite_target /api/v1/$1 aligns deterministically to /api/v1/orders
            self.assertTrue(
                any(
                    e.target_id == "ep:rewritten" and e.relation == RelationType.EXPOSES
                    for e in graph.outgoing(pub_ing.node_id, "complex")
                )
            )
            # Loopback 127.0.0.1:8000 resolves to co-located container on port 8000, not unrelated port or host
            loc_targets = {e.target_id for e in graph.outgoing(loc_ing.node_id, "complex")}
            self.assertIn("ctr:local-app", loc_targets)
            self.assertNotIn("ctr:other-port", loc_targets)
            self.assertNotIn("host:other-vm", loc_targets)

    def test_connector_catalog_includes_aliases(self) -> None:
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = cli_main(["source", "catalog"])
        self.assertEqual(rc, 0)
        cat = json.loads(buf.getvalue())
        by_key = {(item["layer"], item["provider"]): item for item in cat["connectors"]}
        self.assertIn("semgrep", by_key[("code", "*")]["aliases"])
        self.assertIn("coraza", by_key[("waf", "*")]["aliases"])
        self.assertIn("trivy", by_key[("host", "*")]["aliases"])
        self.assertIn("terraform", by_key[("cloud", "*")]["aliases"])
        self.assertIn("nginx-proxy", by_key[("cloud", "nginx")]["aliases"])


class CloudCollectorHardeningTests(unittest.TestCase):
    """Regression tests for this domain."""

    def test_cloud_k8s_netpol_and_aws_iam_hardening(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            # 1. K8s NetworkPolicy with 0.0.0.0/0 egress and matchExpressions + null securityContext
            k8s_path = root / "k8s.json"
            k8s_docs = [
                {
                    "apiVersion": "networking.k8s.io/v1",
                    "kind": "NetworkPolicy",
                    "metadata": {"name": "open-egress", "namespace": "prod"},
                    "spec": {
                        "podSelector": {
                            "matchExpressions": [
                                {"key": "tier", "operator": "In", "values": ["api"]}
                            ]
                        },
                        "policyTypes": ["Egress"],
                        "egress": [{"to": [{"ipBlock": {"cidr": "0.0.0.0/0"}}]}],
                    },
                },
                {
                    "apiVersion": "v1",
                    "kind": "Pod",
                    "metadata": {"name": "worker", "namespace": "prod", "labels": {"tier": "batch"}},
                    "spec": {
                        "containers": [
                            {"name": "app", "image": "app:1", "securityContext": None}
                        ]
                    },
                },
            ]
            k8s_path.write_text(json.dumps(k8s_docs), encoding="utf-8")

            # 2. AWS IAM role with MultiFactorAuthPresent: "false" and wildcard principal
            iam_path = root / "iam.json"
            iam_doc = {
                "Roles": [
                    {
                        "RoleName": "weak-role",
                        "Arn": "arn:aws:iam::123456789012:role/weak-role",
                        "AssumeRolePolicyDocument": {
                            "Version": "2012-10-17",
                            "Statement": [
                                {
                                    "Effect": "Allow",
                                    "Principal": "*",
                                    "Action": "sts:AssumeRole",
                                    "Condition": {
                                        "Bool": {"aws:MultiFactorAuthPresent": "false"}
                                    },
                                }
                            ],
                        },
                    }
                ]
            }
            iam_path.write_text(json.dumps(iam_doc), encoding="utf-8")

            collector = CloudCollector()
            nodes, _ = collector.collect(
                DataSourceConfig(
                    source_id="cloud-1",
                    layer=ControlLayer.CLOUD,
                    provider="k8s",
                    mode=ConnectorMode.OFFLINE_SNAPSHOT,
                    location=str(root),
                ),
                project_id="p-cloud",
            )
            by_id = {n.node_id: n for n in nodes}
            netpol = by_id["netpol:prod:open-egress"]
            self.assertFalse(netpol.attributes["egress_restricted"])
            self.assertFalse(netpol.attributes["pod_selector_selects_all"])
            self.assertIn("ctr:worker:app", by_id)

            role = by_id["iam:weak-role"]
            self.assertFalse(role.attributes["mfa_required"])
            self.assertFalse(role.attributes["trust_policy_restricted"])

            # Verify aligner respects matchExpressions and does NOT attach netpol to tier=batch pod
            store = SecurityGraph()
            store.upsert_nodes_batch(nodes)
            edges = DeterministicEntityAligner().align(store, project_id="p-cloud")
            self.assertFalse(
                any(
                    e.source_id == "ctr:worker:app" and e.target_id == "netpol:prod:open-egress"
                    for e in edges
                )
            )

    def test_network_policy_open_egress_and_match_expressions_not_collapsed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            k8s_path = Path(td) / "netpol.yaml"
            k8s_path.write_text(
                """\
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: open-cidr-egress
  namespace: prod
spec:
  podSelector:
    matchExpressions:
      - key: tier
        operator: In
        values:
          - payments
  policyTypes:
    - Egress
  egress:
    - to:
        - ipBlock:
            cidr: 0.0.0.0/0
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: missing-to-egress
  namespace: prod
spec:
  podSelector: {}
  policyTypes:
    - Egress
  egress:
    - ports:
        - protocol: TCP
          port: 443
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: strict-egress
  namespace: prod
spec:
  podSelector:
    matchExpressions:
      - key: tier
        operator: In
        values:
          - payments
  policyTypes:
    - Egress
  egress:
    - to:
        - ipBlock:
            cidr: 10.0.0.0/8
""",
                encoding="utf-8",
            )
            collector = CloudCollector()
            cfg = DataSourceConfig(
                source_id="k8s",
                layer=ControlLayer.CLOUD,
                provider="k8s",
                mode=ConnectorMode.OFFLINE_SNAPSHOT,
                location=str(k8s_path),
            )
            collected_nodes, _ = collector.collect(cfg, project_id="p1")
            nodes = {n.node_id: n for n in collected_nodes}

            self.assertFalse(nodes["netpol:prod:open-cidr-egress"].attributes["egress_restricted"])
            self.assertFalse(nodes["netpol:prod:missing-to-egress"].attributes["egress_restricted"])
            self.assertTrue(nodes["netpol:prod:strict-egress"].attributes["egress_restricted"])
            self.assertEqual(
                len(nodes["netpol:prod:strict-egress"].attributes["pod_selector_match_expressions"]),
                1,
            )

            # Verify alignment:
            # 1) CI runner with no namespace must NOT match K8s NetworkPolicy
            # 2) Pod in prod without tier=payments must NOT match strict-egress
            # 3) Pod in prod with tier=payments MUST match strict-egress
            store = SecurityGraph()
            for n in collected_nodes:
                store.upsert_node(n)
            for n in (
                SecurityNode(
                    node_id="ci:runner-1",
                    node_type=NodeType.CONTAINER,
                    layer=ControlLayer.HOST,
                    name="ci-runner",
                    attributes={"plane": "ci_runner"},
                    project_id="p1",
                ),
                SecurityNode(
                    node_id="ctr:frontend",
                    node_type=NodeType.CONTAINER,
                    layer=ControlLayer.HOST,
                    name="frontend",
                    attributes={"namespace": "prod", "labels": {"tier": "web"}},
                    project_id="p1",
                ),
                SecurityNode(
                    node_id="ctr:payments",
                    node_type=NodeType.CONTAINER,
                    layer=ControlLayer.HOST,
                    name="payments",
                    attributes={"namespace": "prod", "labels": {"tier": "payments"}},
                    project_id="p1",
                ),
            ):
                store.upsert_node(n)
            edges = DeterministicEntityAligner().align(store, project_id="p1")
            strict_targets = {
                e.source_id
                for e in edges
                if e.relation == RelationType.PROTECTED_BY
                and e.target_id == "netpol:prod:strict-egress"
            }
            self.assertEqual(strict_targets, {"ctr:payments"})
            ci_netpol_edges = [
                e
                for e in edges
                if e.source_id == "ci:runner-1" and e.relation == RelationType.PROTECTED_BY
            ]
            self.assertEqual(ci_netpol_edges, [])

    def test_aws_iam_trust_policy_requires_all_allow_statements_and_truthy_mfa(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            iam_path = Path(td) / "iam.json"
            iam_path.write_text(
                json.dumps(
                    {
                        "Roles": [
                            {
                                "RoleName": "mixed-statements",
                                "Arn": "arn:aws:iam::111122223333:role/mixed-statements",
                                "AssumeRolePolicyDocument": {
                                    "Version": "2012-10-17",
                                    "Statement": [
                                        {
                                            "Effect": "Allow",
                                            "Principal": {"AWS": "arn:aws:iam::111122223333:root"},
                                            "Action": "sts:AssumeRole",
                                            "Condition": {
                                                "Bool": {"aws:MultiFactorAuthPresent": "true"},
                                                "StringEquals": {"sts:ExternalId": "ext-123"},
                                            },
                                        },
                                        {
                                            "Effect": "Allow",
                                            "Principal": {"AWS": "*"},
                                            "Action": "sts:AssumeRole",
                                        },
                                    ],
                                },
                            },
                            {
                                "RoleName": "mfa-false-role",
                                "Arn": "arn:aws:iam::111122223333:role/mfa-false-role",
                                "AssumeRolePolicyDocument": {
                                    "Version": "2012-10-17",
                                    "Statement": [
                                        {
                                            "Effect": "Allow",
                                            "Principal": {"AWS": "arn:aws:iam::111122223333:root"},
                                            "Action": "sts:AssumeRole",
                                            "Condition": {
                                                "Bool": {"aws:MultiFactorAuthPresent": "false"}
                                            },
                                        }
                                    ],
                                },
                            },
                            {
                                "RoleName": "strict-mfa-role",
                                "Arn": "arn:aws:iam::111122223333:role/strict-mfa-role",
                                "AssumeRolePolicyDocument": {
                                    "Version": "2012-10-17",
                                    "Statement": [
                                        {
                                            "Effect": "Allow",
                                            "Principal": {"AWS": "arn:aws:iam::111122223333:root"},
                                            "Action": "sts:AssumeRole",
                                            "Condition": {
                                                "Bool": {"aws:MultiFactorAuthPresent": True},
                                                "StringEquals": {"sts:ExternalId": "ext-999"},
                                            },
                                        }
                                    ],
                                },
                            },
                        ]
                    }
                ),
                encoding="utf-8",
            )
            collected_nodes, _ = CloudCollector().collect(
                DataSourceConfig(
                    source_id="aws-iam",
                    layer=ControlLayer.IDENTITY,
                    provider="aws",
                    mode=ConnectorMode.OFFLINE_SNAPSHOT,
                    location=str(iam_path),
                ),
                project_id="p1",
            )
            nodes = {n.node_id: n for n in collected_nodes}
            self.assertFalse(nodes["iam:mixed-statements"].attributes["mfa_required"])
            self.assertFalse(nodes["iam:mixed-statements"].attributes["external_id_required"])
            self.assertFalse(nodes["iam:mixed-statements"].attributes["trust_policy_restricted"])

            self.assertFalse(nodes["iam:mfa-false-role"].attributes["mfa_required"])

            self.assertTrue(nodes["iam:strict-mfa-role"].attributes["mfa_required"])
            self.assertTrue(nodes["iam:strict-mfa-role"].attributes["external_id_required"])
            self.assertTrue(nodes["iam:strict-mfa-role"].attributes["trust_policy_restricted"])

    def test_ci_runner_assumes_roles_arn_alignment_and_namespace_disambiguation(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ci_path = Path(td) / "ci.json"
            ci_path.write_text(
                json.dumps(
                    {
                        "ci_runners": [
                            {
                                "node_id": "ci:deploy",
                                "name": "deploy-runner",
                                "assumes_roles": ["arn:aws:iam::111122223333:role/deploy-prod"],
                            }
                        ]
                    }
                ),
                encoding="utf-8",
            )
            ci_nodes, _ = CloudCollector().collect(
                DataSourceConfig(
                    source_id="ci",
                    layer=ControlLayer.CLOUD,
                    provider="ci",
                    mode=ConnectorMode.OFFLINE_SNAPSHOT,
                    location=str(ci_path),
                ),
                project_id="p1",
            )
            store = SecurityGraph()
            for n in ci_nodes:
                store.upsert_node(n)
            for n in (
                SecurityNode(
                    node_id="iam:deploy-prod",
                    node_type=NodeType.IAM_ROLE,
                    layer=ControlLayer.IDENTITY,
                    name="deploy-prod",
                    attributes={"arn": "arn:aws:iam::111122223333:role/deploy-prod"},
                    project_id="p1",
                ),
                # Two roles sharing short name "app-role" in different namespaces
                SecurityNode(
                    node_id="iam:dev-app-role",
                    node_type=NodeType.IAM_ROLE,
                    layer=ControlLayer.IDENTITY,
                    name="app-role",
                    attributes={"role_name": "app-role", "namespace": "dev"},
                    project_id="p1",
                ),
                SecurityNode(
                    node_id="iam:prod-app-role",
                    node_type=NodeType.IAM_ROLE,
                    layer=ControlLayer.IDENTITY,
                    name="app-role",
                    attributes={"role_name": "app-role", "namespace": "prod"},
                    project_id="p1",
                ),
                SecurityNode(
                    node_id="ctr:prod-worker",
                    node_type=NodeType.CONTAINER,
                    layer=ControlLayer.HOST,
                    name="prod-worker",
                    attributes={"namespace": "prod", "assumes_role": "app-role"},
                    project_id="p1",
                ),
            ):
                store.upsert_node(n)
            edges = DeterministicEntityAligner().align(store, project_id="p1")
            assumed_by_ci = {
                e.target_id
                for e in edges
                if e.source_id == "ci:deploy" and e.relation == RelationType.ASSUMES_ROLE
            }
            self.assertIn("iam:deploy-prod", assumed_by_ci)

            assumed_by_prod = {
                e.target_id
                for e in edges
                if e.source_id == "ctr:prod-worker" and e.relation == RelationType.ASSUMES_ROLE
            }
            self.assertEqual(assumed_by_prod, {"iam:prod-app-role"})


class NginxCollectorEdgeCaseTests(unittest.TestCase):
    """Regression tests for this domain."""

    def test_nginx_single_line_location_and_brace_block_return_type(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            conf = Path(tmp) / "site.conf"
            conf.write_text(
                "server {\n"
                "  listen 80;\n"
                "  location /api { proxy_pass http://orders-svc:8080; }\n"
                "}\n",
                encoding="utf-8",
            )
            nodes, _ = NginxProxyCollector().collect(
                DataSourceConfig(
                    source_id="ngx",
                    layer=ControlLayer.CLOUD,
                    provider="nginx",
                    mode=ConnectorMode.OFFLINE_SNAPSHOT,
                    location=str(conf),
                ),
                project_id="p-ngx",
            )
            ingresses = [n for n in nodes if n.node_type == NodeType.INGRESS_ROUTE]
            self.assertEqual(len(ingresses), 1)
            self.assertIn("orders-svc:8080", ingresses[0].attributes.get("upstream_targets", []))

        ts_lines = [
            "async function getOrder(req: Request): Promise<{ id: string }> {",
            "  return { id: req.params.id };",
            "}",
        ]
        self.assertEqual(find_brace_block_end(ts_lines, 0, wait_for_params=True), 3)

        go_lines = [
            "func getOrder(r *http.Request) struct{ ID string } {",
            "  return struct{ ID string }{ID: \"1\"}",
            "}",
        ]
        self.assertEqual(find_brace_block_end(go_lines, 0, wait_for_params=True), 3)


class CloudCollectorTerraformEdgeCaseTests(unittest.TestCase):
    """Terraform snapshots must expose publicly reachable ingress."""

    def test_cloud_collector_flags_ipv6_open_security_group_ingress(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "tf.json").write_text(
                json.dumps(
                    {
                        "values": {
                            "root_module": {
                                "child_modules": [
                                    {
                                        "resources": [
                                            {
                                                "type": "aws_security_group",
                                                "name": "web",
                                                "values": {
                                                    "id": "sg-1",
                                                    "ingress": [
                                                        {
                                                            "from_port": 443,
                                                            "to_port": 443,
                                                            "ipv6_cidr_blocks": ["::/0"],
                                                        }
                                                    ],
                                                },
                                            }
                                        ]
                                    }
                                ]
                            }
                        }
                    }
                ),
                encoding="utf-8",
            )
            cloud_nodes, _ = CloudCollector().collect(
                DataSourceConfig(
                    source_id="cloud-1",
                    layer=ControlLayer.CLOUD,
                    provider="terraform",
                    location=str(root / "tf.json"),
                ),
                project_id="p",
            )
            self.assertTrue(any(n.attributes.get("public_exposed") for n in cloud_nodes))


class NginxCollectorUpstreamEdgeCaseTests(unittest.TestCase):
    """Nginx upstreams must resolve across separate configuration files."""

    def test_nginx_collector_resolves_upstream_blocks_across_files(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            nx = root / "nginx"
            nx.mkdir()
            (nx / "00-upstreams.conf").write_text(
                "upstream app_backend {\n  server 10.0.0.9:3000;\n}\n", encoding="utf-8"
            )
            (nx / "10-site.conf").write_text(
                "server {\n  listen 80;\n  location /api {\n"
                "    location /api/admin {\n      proxy_pass http://app_backend;\n    }\n"
                "  }\n}\n",
                encoding="utf-8",
            )
            nx_nodes, _ = NginxProxyCollector().collect(
                DataSourceConfig(
                    source_id="nx-1",
                    layer=ControlLayer.CLOUD,
                    provider="nginx",
                    location=str(nx),
                ),
                project_id="p",
            )
            self.assertTrue(
                any(n.attributes.get("upstream_targets") == ["10.0.0.9:3000"] for n in nx_nodes)
            )


if __name__ == "__main__":
    unittest.main()
