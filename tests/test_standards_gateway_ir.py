"""Unit tests for the universal Gateway & Policy IR adapter (N7-2b)."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from wallfacer.collectors import default_connector_registry
from wallfacer.collectors.standards.gateway_ir import GatewayIrCollector
from wallfacer.graph import SecurityGraph
from wallfacer.models import (
    ConnectorMode,
    ControlLayer,
    DataSourceConfig,
    NodeType,
    RelationType,
    WorkspaceConfig,
)
from wallfacer.service.risk_delta import compute_risk_delta
from wallfacer.workspace.manifest import build_asset_manifest, diff_manifests

_HTTPROUTE_YAML = """\
apiVersion: gateway.networking.k8s.io/v1
kind: HTTPRoute
metadata:
  name: orders-http
  namespace: prod
spec:
  parentRefs:
    - name: envoy-gateway
  hostnames:
    - api.orders.example
  rules:
    - matches:
        - path:
            type: PathPrefix
            value: /api/v1/orders
          method: POST
      backendRefs:
        - name: orders-api
          port: 8080
"""

_WAF_EXPORT_JSON = {
    "policy_id": "waf-orders-gw",
    "mode": "block",
    "service": "orders-api",
    "scope_path": "/api/v1/orders",
    "rules": [
        {
            "id": "rule-sqli-942100",
            "action": "block",
            "enabled": True,
            "pattern": "(?i)union\\s+select",
            "severity": "HIGH",
            "tags": ["attack-sqli"],
            "description": "Block SQLi payloads",
        }
    ],
}

_NATIVE_GATEWAY_IR = {
    "policy_id": "gw-native-1",
    "service": "orders-api",
    "routes": [
        {
            "route_id": "gw-route-1",
            "match_host": "shop.example",
            "match_path": "/checkout",
            "methods": ["GET", "POST"],
            "upstream_target": "http://orders-api:8080",
            "tls": True,
        }
    ],
}


class GatewayIrStandardAdapterTests(unittest.TestCase):
    def test_registry_registers_cloud_and_waf_gateway_ir(self) -> None:
        reg = default_connector_registry()
        self.assertIsInstance(reg.resolve(ControlLayer.CLOUD, "gateway_ir"), GatewayIrCollector)
        self.assertIsInstance(reg.resolve(ControlLayer.WAF, "gateway_ir"), GatewayIrCollector)

    def test_normalizes_native_httproute_and_waf_rules(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "httproute.yaml").write_text(_HTTPROUTE_YAML, encoding="utf-8")
            (root / "waf_rules.json").write_text(json.dumps(_WAF_EXPORT_JSON), encoding="utf-8")
            (root / "native.json").write_text(json.dumps(_NATIVE_GATEWAY_IR), encoding="utf-8")

            cfg = DataSourceConfig(
                source_id="src-gw",
                layer=ControlLayer.WAF,
                provider="gateway_ir",
                location=str(root),
                mode=ConnectorMode.OFFLINE_SNAPSHOT,
                options={"service": "orders-api", "network_scope": "edge"},
            )
            col = GatewayIrCollector()
            self.assertTrue(col.health_check(cfg).ok)
            nodes, edges = col.collect(cfg, project_id="proj-gw")

            routes = [n for n in nodes if n.node_type == NodeType.INGRESS_ROUTE]
            policies = [n for n in nodes if n.node_type == NodeType.WAF_POLICY]
            rules = [n for n in nodes if n.node_type == NodeType.WAF_RULE]
            self.assertEqual(len(routes), 2)
            self.assertEqual(len(policies), 1)
            self.assertEqual(len(rules), 1)
            self.assertTrue(any(e.relation == RelationType.HAS_RULE for e in edges))

            rule = rules[0]
            self.assertEqual(rule.attributes["action"], "block")
            self.assertEqual(rule.attributes["rule_id"], "rule-sqli-942100")
            self.assertEqual(rule.attributes["scope_path"], "/api/v1/orders")

    def test_waf_rule_block_to_allow_triggers_rules_axis_and_revived_chain(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            waf_path = Path(tmp) / "waf_rules.json"
            waf_path.write_text(json.dumps(_WAF_EXPORT_JSON), encoding="utf-8")
            ws = WorkspaceConfig(
                project_id="proj-gw",
                name="GW Test",
                root_dir=tmp,
                sources=(
                    DataSourceConfig(
                        source_id="src-gw",
                        layer=ControlLayer.WAF,
                        provider="gateway_ir",
                        location=str(waf_path),
                        mode=ConnectorMode.OFFLINE_SNAPSHOT,
                    ),
                ),
            )
            col = GatewayIrCollector()
            n1, e1 = col.collect(ws.sources[0], project_id="proj-gw")
            s1 = SecurityGraph()
            for n in n1:
                s1.upsert_node(n)
            for e in e1:
                s1.upsert_edge(e)
            m1 = build_asset_manifest(ws, s1, run_id="r1")

            mutated = json.loads(json.dumps(_WAF_EXPORT_JSON))
            mutated["rules"][0]["action"] = "allow"
            mutated["rules"][0]["mode"] = "detect_only"
            waf_path.write_text(json.dumps(mutated), encoding="utf-8")
            n2, e2 = col.collect(ws.sources[0], project_id="proj-gw")
            s2 = SecurityGraph()
            for n in n2:
                s2.upsert_node(n)
            for e in e2:
                s2.upsert_edge(e)
            m2 = build_asset_manifest(ws, s2, run_id="r2")

            cs = diff_manifests(m1, m2)
            self.assertTrue(cs.code.is_empty)
            self.assertTrue(cs.config.is_empty)
            self.assertTrue(cs.vulnerabilities.is_empty)
            self.assertIn("waf-rule:waf-orders-gw:rule-sqli-942100", cs.rules.modified)

            base_chain = {
                "chain_id": "chain:orders:sqli",
                "target_node_id": "sink:orders:sqli",
                "status": "mitigated",
            }
            curr_chain = {
                "chain_id": "chain:orders:sqli",
                "target_node_id": "sink:orders:sqli",
                "status": "exploitable",
            }
            delta = compute_risk_delta(
                {"run_id": "r1", "chains": [base_chain], "nodes": n1},
                {"run_id": "r2", "chains": [curr_chain], "nodes": n2},
                change_set=cs,
            )
            self.assertEqual(len(delta.revived_chains), 1)
            self.assertEqual(delta.resolved_items, ())


if __name__ == "__main__":
    unittest.main()
