"""Batch 3 regression tests: collectors, storage, alignment, and resilience reliability."""

from __future__ import annotations

import http.client
import io
import json
import tempfile
import unittest
import urllib.error
from pathlib import Path
from typing import Any
from unittest import mock

from wallfacer._yaml_fallback import load_yaml_or_json
from wallfacer.agentcore.llm import LLMProviderError, OpenAICompatibleClient
from wallfacer.collectors.cloud import CloudCollector
from wallfacer.collectors.code import _is_python_auth_hint
from wallfacer.collectors.code_extractors import find_brace_block_end
from wallfacer.collectors.code_java import (
    _ant_pattern_matches,
    _extract_spring_route_records,
    extract_security_matcher_rules,
)
from wallfacer.collectors.live.safeline import SafeLineClient, SafeLineSnapshotExporter
from wallfacer.collectors.live.wazuh import WazuhClient, WazuhSnapshotExporter
from wallfacer.collectors.nginx import NginxProxyCollector
from wallfacer.graph import SecurityGraph
from wallfacer.graph.aligner import DeterministicEntityAligner, _path_matches_repo
from wallfacer.graph.exploration import ExplorationGraph
from wallfacer.models import (
    ConnectorMode,
    ControlLayer,
    DataSourceConfig,
    EdgeOrigin,
    Evidence,
    NodeType,
    RelationType,
    SecurityEdge,
    SecurityNode,
)
from wallfacer.playbooks.contracts import parse_skill_contracts, validate_skill_contract
from wallfacer.workers.semgrep import _normalize_sarif_workspace_uris
from wallfacer.workspace.manager import LocalWorkspaceManager


class _BytesResp:
    def __init__(self, payload: bytes | dict[str, Any]) -> None:
        raw = payload if isinstance(payload, bytes) else json.dumps(payload).encode("utf-8")
        self._buf = io.BytesIO(raw)

    def read(self, amt: int = -1) -> bytes:
        return self._buf.read(amt)

    def __enter__(self) -> _BytesResp:
        return self

    def __exit__(self, *args: object) -> None:
        return None


class Batch3CollectorsStorageResilienceTests(unittest.TestCase):
    """Regression suite for Batch 3 collector, storage, aligner, and resilience fixes."""

    def test_safeline_transient_error_preserves_existing_snapshots(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp)
            existing = out_dir / "safeline-site-1.json"
            existing.write_text('{"policy_id": "waf-safeline-1"}', encoding="utf-8")

            client = SafeLineClient("https://127.0.0.1:9443", password="pw")
            client.token = "tok"
            with mock.patch(
                "urllib.request.urlopen",
                side_effect=urllib.error.URLError("temporary network outage"),
            ):
                with self.assertRaises(RuntimeError):
                    SafeLineSnapshotExporter(client=client, out_dir=out_dir).export()

            self.assertTrue(existing.exists())

    def test_wazuh_pagination_and_transient_error_preserves_snapshot(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp)
            existing = out_dir / "wazuh-edr.json"
            existing.write_text('{"provider": "wazuh", "agents": []}', encoding="utf-8")

            client = WazuhClient("https://127.0.0.1:55000", password="pw")
            client.token = "tok"
            with mock.patch(
                "urllib.request.urlopen",
                side_effect=http.client.RemoteDisconnected("connection closed"),
            ):
                with self.assertRaises(RuntimeError):
                    WazuhSnapshotExporter(client=client, out_dir=out_dir).export()
            self.assertTrue(existing.exists())

            # Pagination across two pages of enabled_rules
            def _paged_urlopen(req: Any, **kwargs: Any) -> _BytesResp:
                url = req.full_url
                if "offset=2" in url:
                    return _BytesResp(
                        {
                            "data": {
                                "affected_items": [{"id": "31163"}],
                                "total_affected_items": 3,
                            }
                        }
                    )
                return _BytesResp(
                    {
                        "data": {
                            "affected_items": [{"id": "5710"}, {"id": "5712"}],
                            "total_affected_items": 3,
                        }
                    }
                )

            with mock.patch("urllib.request.urlopen", side_effect=_paged_urlopen):
                rules = client.enabled_rules(limit=2)
            self.assertEqual(rules, ["5710", "5712", "31163"])

    def test_semgrep_multi_root_uri_canonicalization(self) -> None:
        sarif = {
            "runs": [
                {
                    "results": [
                        {
                            "locations": [
                                {
                                    "physicalLocation": {
                                        "artifactLocation": {"uri": "src/orders.py"}
                                    }
                                }
                            ]
                        }
                    ]
                }
            ]
        }
        normalized = _normalize_sarif_workspace_uris(
            sarif,
            matched_root=Path("/tmp/repos/backend"),
            repo_ids=("backend", "frontend"),
        )
        uri = normalized["runs"][0]["results"][0]["locations"][0]["physicalLocation"][
            "artifactLocation"
        ]["uri"]
        self.assertEqual(uri, "backend/src/orders.py")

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

    def test_python_auth_hints_and_java_http_method_any_request(self) -> None:
        self.assertFalse(_is_python_auth_hint("get_optional_current_user"))
        self.assertFalse(_is_python_auth_hint("get_author"))
        self.assertTrue(_is_python_auth_hint("get_current_user"))
        self.assertTrue(_is_python_auth_hint("require_auth"))

        sec_java = """
        http.authorizeHttpRequests(auth -> auth
            .requestMatchers(HttpMethod.GET, "/api/items/**").permitAll()
            .anyRequest().authenticated()
        );
        """
        rules = extract_security_matcher_rules(sec_java, "SecurityConfig.java")
        ctrl_java = """
        @RestController
        @RequestMapping("/api/items")
        public class ItemController {
            @GetMapping("/{id}")
            public String getItem() { return "ok"; }

            @DeleteMapping("/{id}")
            public String deleteItem() { return "del"; }
        }
        """
        records = _extract_spring_route_records(ctrl_java, "ItemController.java", rules)
        by_method = {r.route.method: r.route for r in records}
        self.assertFalse(by_method["GET"].auth_required)
        self.assertTrue(by_method["DELETE"].auth_required)

        # Repeated ** segments do not explode
        self.assertFalse(_ant_pattern_matches("/**/**/**/**/**/**/tail", "/a/b/c/d/e/f/g/h/i/j/k"))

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

    def test_yaml_fallback_rejects_trailing_malformed_lines(self) -> None:
        bad_yaml = "name: demo\n  stray_indented: true\n"
        with self.assertRaises(ValueError):
            load_yaml_or_json(bad_yaml)

    def test_graph_aligner_preserves_manual_override_and_path_matches_dotfiles(self) -> None:
        self.assertTrue(_path_matches_repo(".github/workflows/ci.yml", ".github"))
        self.assertTrue(_path_matches_repo("src/app.py", "."))

        store = SecurityGraph()
        ep = SecurityNode(
            node_id="ep-1",
            node_type=NodeType.CODE_ENDPOINT,
            layer=ControlLayer.CODE,
            name="GET /orders",
            attributes={"service": "orders"},
            project_id="proj-a",
        )
        ctr = SecurityNode(
            node_id="ctr-1",
            node_type=NodeType.CONTAINER,
            layer=ControlLayer.HOST,
            name="orders",
            attributes={"service": "orders"},
            project_id="proj-a",
        )
        store.upsert_nodes_batch([ep, ctr])
        # Refreshing a named-project node updates SecurityGraph.nodes view too
        store.upsert_node(
            SecurityNode(
                node_id="ctr-1",
                node_type=NodeType.CONTAINER,
                layer=ControlLayer.HOST,
                name="orders",
                attributes={"service": "orders", "image": "orders:v2"},
                project_id="proj-a",
            )
        )
        self.assertEqual(store.nodes["ctr-1"].attributes.get("image"), "orders:v2")

        manual = SecurityEdge(
            source_id="ep-1",
            target_id="ctr-1",
            relation=RelationType.DEPLOYED_ON,
            origin=EdgeOrigin.MANUAL_OVERRIDE,
            evidence=(Evidence("manual", "override", "pinned"),),
            project_id="proj-a",
        )
        store.upsert_edge(manual)
        DeterministicEntityAligner().align(store, project_id="proj-a")
        out_edges = [
            e
            for e in store.outgoing("ep-1", project_id="proj-a")
            if e.target_id == "ctr-1" and e.relation == RelationType.DEPLOYED_ON
        ]
        self.assertEqual(len(out_edges), 1)
        self.assertEqual(out_edges[0].origin, EdgeOrigin.MANUAL_OVERRIDE)

    def test_exploration_from_records_sanitizes_invalid_status_and_empty_ids(self) -> None:
        graph = ExplorationGraph.from_records(
            [
                {
                    "kind": "node",
                    "node_type": "fact",
                    "title": "bad status",
                    "node_id": "",
                    "status": "not_a_real_status",
                },
                {"kind": "edge", "edge_type": "supports", "source_id": "", "target_id": "x"},
                {"kind": "anchor", "exploration_node_id": "", "asset_node_id": "a"},
            ],
            project_id="p-exp",
        )
        records = graph.to_records()
        self.assertTrue(any(r.get("kind") == "node" and r.get("status") == "open" for r in records))

    def test_workspace_manager_preserves_url_source_locations(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            mgr = LocalWorkspaceManager()
            ws = mgr.init_workspace(tmp, "url-test", project_id="p-url")
            src = DataSourceConfig(
                source_id="sl-live",
                layer=ControlLayer.WAF,
                provider="safeline",
                mode=ConnectorMode.ONLINE_READONLY,
                location="https://waf.internal:9443",
            )
            resolved = mgr._resolve_source_config(ws, src)
            self.assertEqual(resolved.location, "https://waf.internal:9443")

    def test_llm_client_raises_on_http_200_error_payload_and_playbook_bool_strict(self) -> None:
        client = OpenAICompatibleClient(
            base_url="https://api.example.com/v1",
            api_key="sk-secret-1234567890",
            model="gpt-4o-mini",
            max_retries=0,
        )
        with mock.patch(
            "urllib.request.urlopen",
            return_value=_BytesResp({"error": {"message": "rate limit exceeded"}}),
        ):
            with self.assertRaises(LLMProviderError) as ctx:
                client.complete([{"role": "user", "content": "hi"}])
            self.assertIn("rate limit exceeded", str(ctx.exception))

        md = """
<!-- wallfacer-contract: {
  "name": "bad-bool",
  "covers_vuln_types": ["sqli"],
  "touches_gates": ["p3_initial_access"],
  "verification_ceiling": "live",
  "mcp_tools": [],
  "non_destructive_only": "false"
} -->
"""
        with self.assertRaises(ValueError):
            parse_skill_contracts(md)

        md_ok = md.replace('"false"', "true")
        contract = parse_skill_contracts(md_ok)[0]
        errs = validate_skill_contract(contract, max_sandbox_tier="nonexistent_tier")
        self.assertTrue(any("unknown max_sandbox_tier" in e for e in errs))


if __name__ == "__main__":
    unittest.main()
