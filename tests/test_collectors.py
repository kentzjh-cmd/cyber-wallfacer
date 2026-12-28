"""Unit tests for all five read-only offline snapshot collectors."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from wallfacer.collectors import (
    BaselineCollector,
    CloudCollector,
    CodeCollector,
    EdrCollector,
    WafCollector,
)
from wallfacer.models import ControlLayer, DataSourceConfig, NodeType, RelationType


class CollectorTests(unittest.TestCase):
    def test_code_collector_sarif_and_ast_auth_binding(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo_dir = root / "repo"
            repo_dir.mkdir()
            (repo_dir / "routes.py").write_text(
                "def require_auth(fn):\n"
                "    return fn\n\n"
                "@app.get('/open')\n"
                "def open_ep(x):\n"
                "    return sink_call(x)\n\n"
                "@app.get('/closed')\n"
                "@require_auth\n"
                "def closed_ep(x):\n"
                "    return x\n",
                encoding="utf-8",
            )
            sarif_path = root / "semgrep.sarif.json"
            sarif_path.write_text(
                json.dumps(
                    {
                        "runs": [
                            {
                                "results": [
                                    {
                                        "ruleId": "sqli-rule",
                                        "message": {"text": "SQLi sink"},
                                        "locations": [
                                            {
                                                "physicalLocation": {
                                                    "artifactLocation": {"uri": "repo/routes.py"},
                                                    "region": {"startLine": 6},
                                                }
                                            }
                                        ],
                                        "properties": {
                                            "node_id": "sink-open",
                                            "vuln_type": "SQLi",
                                            "service": "demo-svc",
                                        },
                                    }
                                ]
                            }
                        ]
                    }
                ),
                encoding="utf-8",
            )
            cfg = DataSourceConfig(
                source_id="code",
                layer=ControlLayer.CODE,
                provider="semgrep",
                location=str(sarif_path),
                options={"repo_paths": [str(repo_dir)]},
            )
            collector = CodeCollector()
            self.assertTrue(collector.health_check(cfg).ok)
            nodes, edges = collector.collect(cfg, project_id="p1")
            node_map = {n.node_id: n for n in nodes}
            self.assertIn("ep:get:/open", node_map)
            self.assertEqual(node_map["ep:get:/open"].attributes["service"], "demo-svc")
            self.assertIn("ep:get:/closed", node_map)
            self.assertTrue(
                any(
                    e.source_id == "ep:get:/open"
                    and e.target_id == "sink-open"
                    and e.relation == RelationType.CALLS
                    for e in edges
                )
            )
            self.assertTrue(
                any(
                    e.source_id == "ep:get:/closed"
                    and e.relation == RelationType.GUARDED_BY_AUTH
                    for e in edges
                )
            )

    def test_waf_collector_multiline_secrule(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            conf = Path(tmp) / "waf.conf"
            conf.write_text(
                "SecRuleEngine DetectionOnly\n"
                'SecRule ARGS "@detectSQLi" \\\n'
                "  \"id:942100,deny,t:urlDecodeUni,msg:'SQLi',tag:'attack-sqli'\"\n",
                encoding="utf-8",
            )
            cfg = DataSourceConfig(
                source_id="waf",
                layer=ControlLayer.WAF,
                provider="coraza",
                location=str(conf),
                options={"policy_id": "waf-main", "service": "orders"},
            )
            collector = WafCollector()
            nodes, edges = collector.collect(cfg, project_id="p1")
            policy = next(n for n in nodes if n.node_type == NodeType.WAF_POLICY)
            rule = next(n for n in nodes if n.node_type == NodeType.WAF_RULE)
            self.assertEqual(policy.attributes["mode"], "detection_only")
            self.assertEqual(rule.attributes["rule_id"], "942100")
            self.assertEqual(rule.attributes["transforms"], ["urlDecodeUni"])
            self.assertEqual(edges[0].relation, RelationType.HAS_RULE)

    def test_baseline_collector_trivy_and_defender(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            trivy = Path(tmp) / "trivy.json"
            trivy.write_text(
                json.dumps(
                    {
                        "ArtifactName": "orders:1.0",
                        "Results": [
                            {
                                "Target": "os-pkgs",
                                "Vulnerabilities": [
                                    {"VulnerabilityID": "CVE-2024-0001", "PkgName": "openssl", "Severity": "HIGH"}
                                ],
                                "Misconfigurations": [
                                    {"ID": "DS002", "Title": "Root user", "Status": "FAIL", "Severity": "HIGH"}
                                ],
                            }
                        ],
                    }
                ),
                encoding="utf-8",
            )
            cfg = DataSourceConfig("base", ControlLayer.HOST, "trivy", location=str(trivy))
            nodes, edges = BaselineCollector().collect(cfg, project_id="p1")
            self.assertTrue(any(n.node_type == NodeType.VULNERABILITY for n in nodes))
            self.assertTrue(any(n.node_type == NodeType.BASELINE_CONTROL for n in nodes))
            self.assertEqual(len(edges), 2)

    def test_baseline_collector_replaces_temp_trivy_artifact_with_workload_identity(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            trivy = Path(tmp) / "trivy.json"
            trivy.write_text(
                json.dumps(
                    {
                        "ArtifactName": "/tmp/tmp.0qzvKkVpzk",
                        "ArtifactType": "filesystem",
                        "Results": [
                            {
                                "Target": "ubuntu 24.04",
                                "Vulnerabilities": [
                                    {"VulnerabilityID": "CVE-2025-1234", "PkgName": "openssl", "Severity": "HIGH"}
                                ],
                            }
                        ],
                    }
                ),
                encoding="utf-8",
            )
            cfg = DataSourceConfig(
                "base",
                ControlLayer.HOST,
                "trivy",
                location=str(trivy),
                options={"service": "gogs", "host": "wallfacer-gogs.lab.local"},
            )
            nodes, _ = BaselineCollector().collect(cfg, project_id="p1")
            ctrs = [n for n in nodes if n.node_type == NodeType.CONTAINER]
            self.assertEqual(len(ctrs), 1)
            self.assertEqual(ctrs[0].node_id, "ctr:gogs")
            self.assertEqual(ctrs[0].attributes["image"], "gogs")
            self.assertEqual(ctrs[0].attributes["raw_artifact_name"], "/tmp/tmp.0qzvKkVpzk")

            cfg_explicit = DataSourceConfig(
                "base",
                ControlLayer.HOST,
                "trivy",
                location=str(trivy),
                options={"artifact_name": "wallfacer-gogs-target:0.14.4"},
            )
            nodes2, _ = BaselineCollector().collect(cfg_explicit, project_id="p1")
            ctrs2 = [n for n in nodes2 if n.node_type == NodeType.CONTAINER]
            self.assertEqual(ctrs2[0].node_id, "ctr:wallfacer-gogs-target:0.14.4")

    def test_edr_collector_agents_and_policies(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            edr_file = Path(tmp) / "edr.json"
            edr_file.write_text(
                json.dumps(
                    {
                        "provider": "defender-edr",
                        "policies": [{"policy_id": "pol-1", "policy_mode": "block"}],
                        "agents": [
                            {"agent_id": "ag-1", "host": "h1", "agent_status": "online", "policy_id": "pol-1"}
                        ],
                    }
                ),
                encoding="utf-8",
            )
            cfg = DataSourceConfig("edr", ControlLayer.EDR, "defender-edr", location=str(edr_file))
            nodes, edges = EdrCollector().collect(cfg, project_id="p1")
            self.assertEqual(len(nodes), 2)
            self.assertEqual(edges[0].relation, RelationType.DETECTED_BY)

    def test_edr_collector_tunneled_agent_uses_machine_identity(self) -> None:
        """A tunneled agent reports the tunnel endpoint, not its machine.

        Every agent that reaches the manager through an SSH reverse tunnel
        reports 127.0.0.1, so the loopback address cannot identify the
        monitored machine: the collector has to fall back to the registered
        agent name, otherwise one range host's agent is attributed to another.
        """
        with tempfile.TemporaryDirectory() as tmp:
            edr_file = Path(tmp) / "edr.json"
            edr_file.write_text(
                json.dumps(
                    {
                        "provider": "wazuh",
                        "policies": [{"policy_id": "pol-1", "policy_mode": "block"}],
                        "agents": [
                            {
                                "agent_id": "ag-tunnel",
                                "name": "range-node-java",
                                "host": "127.0.0.1",
                                "agent_status": "online",
                                "policy_id": "pol-1",
                            },
                            {
                                "agent_id": "ag-direct",
                                "name": "lab-node",
                                "host": "172.21.0.9",
                                "agent_status": "online",
                                "policy_id": "pol-1",
                            },
                        ],
                    }
                ),
                encoding="utf-8",
            )
            cfg = DataSourceConfig("edr", ControlLayer.EDR, "wazuh", location=str(edr_file))
            nodes, _ = EdrCollector().collect(cfg, project_id="p1")
            agents = {n.node_id: n for n in nodes if n.node_type == NodeType.EDR_AGENT}
            tunneled = agents["ag-tunnel"]
            self.assertEqual(tunneled.attributes["host"], "range-node-java")
            self.assertEqual(tunneled.attributes["reported_host"], "127.0.0.1")
            direct = agents["ag-direct"]
            self.assertEqual(direct.attributes["host"], "172.21.0.9")
            self.assertNotIn("reported_host", direct.attributes)

    def test_cloud_collector_terraform_and_k8s_yaml(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tf = Path(tmp) / "tf.json"
            tf.write_text(
                json.dumps(
                    {
                        "planned_values": {
                            "root_module": {
                                "resources": [
                                    {
                                        "type": "aws_security_group",
                                        "address": "aws_security_group.web",
                                        "values": {"ingress": [{"cidr_blocks": ["0.0.0.0/0"]}], "egress": []},
                                    },
                                    {
                                        "type": "aws_rds_cluster",
                                        "address": "aws_rds_cluster.prod",
                                        "values": {"identifier": "prod-db", "crown_jewel": True},
                                    },
                                ]
                            }
                        }
                    }
                ),
                encoding="utf-8",
            )
            k8s = Path(tmp) / "k8s.yaml"
            k8s.write_text(
                "apiVersion: networking.k8s.io/v1\n"
                "kind: Ingress\n"
                "metadata:\n"
                "  name: orders-ing\n"
                "  annotations:\n"
                "    wallfacer.io/waf-policy: waf-orders\n"
                "spec:\n"
                "  rules:\n"
                "    - http:\n"
                "        paths:\n"
                "          - path: /api/v1/orders\n"
                "            backend:\n"
                "              service:\n"
                "                name: orders-api\n",
                encoding="utf-8",
            )
            cfg = DataSourceConfig("cloud", ControlLayer.CLOUD, "iac", location=tmp)
            nodes, _ = CloudCollector().collect(cfg, project_id="p1")
            types = {n.node_id: n.node_type for n in nodes}
            self.assertEqual(types["aws_security_group.web"], NodeType.NETWORK_ENTRY)
            self.assertEqual(types["aws_rds_cluster.prod"], NodeType.CROWN_JEWEL)
            self.assertEqual(types["ing:orders-ing:1:1"], NodeType.INGRESS_ROUTE)

    def test_waf_collector_aggregates_the_secrule_files_of_one_policy(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "main.conf").write_text(
                "SecRuleEngine DetectionOnly\n"
                "Include /etc/modsecurity/crs/rules/*.conf\n",
                encoding="utf-8",
            )
            (root / "rules.conf").write_text(
                'SecRule ARGS "@rx foo" "id:9001,phase:2,deny,log,msg:\'x\'"\n',
                encoding="utf-8",
            )
            cfg = DataSourceConfig(
                source_id="waf",
                layer=ControlLayer.WAF,
                provider="coraza",
                location=str(root),
                options={"policy_id": "waf-main", "service": "orders"},
            )
            nodes, edges = WafCollector().collect(cfg, project_id="p1")
            policies = [n for n in nodes if n.node_type == NodeType.WAF_POLICY]
            self.assertEqual(len(policies), 1)
            policy = policies[0]
            self.assertEqual(policy.attributes["mode"], "detection_only")
            self.assertEqual(policy.attributes["rule_count"], 1)
            self.assertEqual(len([n for n in nodes if n.node_type == NodeType.WAF_RULE]), 1)
            self.assertEqual(len(edges), 1)
            self.assertEqual(edges[0].relation, RelationType.HAS_RULE)
            self.assertEqual(edges[0].source_id, "waf-main")

    def test_waf_collector_prefers_the_including_configuration_directive(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "main.conf").write_text(
                "SecRuleEngine On\nInclude /etc/modsecurity/crs/rules/*.conf\n",
                encoding="utf-8",
            )
            (root / "exclusion.conf").write_text(
                "SecRuleEngine DetectionOnly\n",
                encoding="utf-8",
            )
            cfg = DataSourceConfig(
                source_id="waf",
                layer=ControlLayer.WAF,
                provider="coraza",
                location=str(root),
                options={"policy_id": "waf-main"},
            )
            nodes, _ = WafCollector().collect(cfg, project_id="p1")
            policy = next(n for n in nodes if n.node_type == NodeType.WAF_POLICY)
            self.assertEqual(policy.attributes["mode"], "block")

    def test_waf_collector_keeps_id_less_rules_of_different_files_apart(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for name in ("a.conf", "b.conf"):
                (root / name).write_text(
                    'SecRule ARGS "@rx foo" "phase:2,deny,log,msg:\'x\'"\n',
                    encoding="utf-8",
                )
            cfg = DataSourceConfig(
                source_id="waf",
                layer=ControlLayer.WAF,
                provider="coraza",
                location=str(root),
                options={"policy_id": "waf-main"},
            )
            nodes, _ = WafCollector().collect(cfg, project_id="p1")
            rules = [n for n in nodes if n.node_type == NodeType.WAF_RULE]
            self.assertEqual(len(rules), 2)
            self.assertEqual(len({n.node_id for n in rules}), 2)
            self.assertTrue(all("--line-" not in n.node_id for n in rules))
            policy = next(n for n in nodes if n.node_type == NodeType.WAF_POLICY)
            self.assertEqual(policy.attributes["rule_count"], 2)


class CollectorEdgeUniquenessTests(unittest.TestCase):
    """The collector must never emit the same (source, target, relation) twice."""

    def test_code_collector_dedupes_repeated_findings_into_one_calls_edge(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo_dir = root / "repo"
            repo_dir.mkdir()
            (repo_dir / "routes.py").write_text(
                "@app.get('/items')\n"
                "def items(x):\n"
                "    a = eval(x)\n"
                "    b = eval(x)\n"
                "    return a + b\n",
                encoding="utf-8",
            )
            # Three findings of the same rule in the same file cluster into one sink
            # node, so the route must link to it exactly once.
            results = [
                {
                    "ruleId": "sqli-rule",
                    "message": {"text": "SQLi sink"},
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {"uri": "repo/routes.py"},
                                "region": {"startLine": line},
                            }
                        }
                    ],
                    "properties": {"vuln_type": "SQLi", "service": "demo-svc"},
                }
                for line in (3, 4, 5)
            ]
            sarif_path = root / "semgrep.sarif.json"
            sarif_path.write_text(
                json.dumps({"runs": [{"results": results}]}),
                encoding="utf-8",
            )
            cfg = DataSourceConfig(
                source_id="code",
                layer=ControlLayer.CODE,
                provider="semgrep",
                location=str(sarif_path),
                options={"repo_paths": [str(repo_dir)]},
            )
            nodes, edges = CodeCollector().collect(cfg, project_id="p1")
            sink_nodes = [n for n in nodes if n.node_type == NodeType.CODE_SINK]
            self.assertEqual(len(sink_nodes), 1)
            self.assertEqual(sink_nodes[0].attributes.get("occurrence_count"), 3)
            calls_edges = [e for e in edges if e.relation == RelationType.CALLS]
            self.assertEqual(len(calls_edges), 1)
            self.assertEqual(calls_edges[0].source_id, "ep:get:/items")
            edge_keys = [(e.source_id, e.target_id, str(e.relation)) for e in edges]
            self.assertEqual(len(edge_keys), len(set(edge_keys)))


class PythonAuthHintTests(unittest.TestCase):
    """Authentication-hint detection for Python dependency names."""

    def test_python_auth_hints_distinguish_current_user_from_optional_helpers(self) -> None:
        # The hint rule is private, so it is exercised through the public
        # collector: only handlers whose dependency names look like mandatory
        # auth guards get an AUTH_MIDDLEWARE node and a GUARDED_BY_AUTH edge.
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "repo"
            repo.mkdir()
            (repo / "routes.py").write_text(
                "from typing import Annotated\n"
                "from fastapi import Depends\n"
                "@app.get('/optional')\n"
                "def optional_ep(user: Annotated[str, Depends(get_optional_current_user)]):\n"
                "    return user\n"
                "@app.get('/author')\n"
                "def author_ep(user: Annotated[str, Depends(get_author)]):\n"
                "    return user\n"
                "@app.get('/current')\n"
                "def current_ep(user: Annotated[str, Depends(get_current_user)]):\n"
                "    return user\n"
                "@app.get('/required')\n"
                "def required_ep(user: Annotated[str, Depends(require_auth)]):\n"
                "    return user\n",
                encoding="utf-8",
            )
            nodes, edges = CodeCollector().collect(
                DataSourceConfig(
                    source_id="code-1",
                    layer=ControlLayer.CODE,
                    provider="python-ast",
                    location=str(repo),
                ),
                project_id="p",
            )
            guarded = {
                e.source_id for e in edges if e.relation == RelationType.GUARDED_BY_AUTH
            }
            self.assertIn("ep:get:/current", guarded)
            self.assertIn("ep:get:/required", guarded)
            self.assertNotIn("ep:get:/optional", guarded)
            self.assertNotIn("ep:get:/author", guarded)
            auth_names = {
                n.name for n in nodes if n.node_type == NodeType.AUTH_MIDDLEWARE
            }
            self.assertEqual(auth_names, {"get_current_user", "require_auth"})


class PythonCollectorEdgeCaseTests(unittest.TestCase):
    """Repository collection edge cases: ignored dirs, route methods, auth binding."""

    def test_code_collector_skips_vendor_dirs_and_binds_auth_dependencies(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo = root / "repo"
            (repo / "node_modules" / "pkg").mkdir(parents=True)
            (repo / "node_modules" / "pkg" / "ignored.py").write_text(
                "@app.get('/bad')\ndef f(): pass\n", encoding="utf-8"
            )
            pkg = repo / "pkg"
            pkg.mkdir(parents=True)
            (pkg / "auth.py").write_text("def get_current_user(): return 'u'\n", encoding="utf-8")
            (pkg / "routes.py").write_text(
                "from typing import Annotated\n"
                "from .auth import get_current_user\n"
                "@app.route('/items', methods=['GET', 'POST'])\n"
                "@app.get('/v2/items', dependencies=[Depends(get_current_user)])\n"
                "def items(user: Annotated[str, Depends(get_current_user)]):\n"
                "    return 'ok'\n",
                encoding="utf-8",
            )
            nodes, edges = CodeCollector().collect(
                DataSourceConfig(
                    source_id="code-1",
                    layer=ControlLayer.CODE,
                    provider="repo",
                    location=str(repo),
                ),
                project_id="p",
            )
            ep_ids = {n.node_id for n in nodes if n.node_type == NodeType.CODE_ENDPOINT}
            self.assertIn("ep:get:/items", ep_ids)
            self.assertIn("ep:post:/items", ep_ids)
            self.assertIn("ep:get:/v2/items", ep_ids)
            self.assertNotIn("ep:get:/bad", ep_ids)
            self.assertTrue(any(e.relation == RelationType.GUARDED_BY_AUTH for e in edges))


class WafCollectorEdgeCaseTests(unittest.TestCase):
    """WAF policy collection edge cases: SecRule parsing and disabled policies."""

    def test_waf_collector_reads_secrule_action_and_disabled_policy_mode(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            waf_dir = root / "waf"
            waf_dir.mkdir()
            (waf_dir / "crs.conf").write_text(
                "# comment above rule\n"
                'SecRule ARGS "@rx foo\\"bar" \\\n'
                '"id:9001,phase:2,log,pass,msg:\'might deny later\'"\n',
                encoding="utf-8",
            )
            (waf_dir / "site.json").write_text(
                json.dumps(
                    {
                        "policy_id": "waf:off",
                        "mode": "block",
                        "attributes": {"is_enabled": False},
                    }
                ),
                encoding="utf-8",
            )
            waf_nodes, _ = WafCollector().collect(
                DataSourceConfig(
                    source_id="waf-1",
                    layer=ControlLayer.WAF,
                    provider="waf",
                    location=str(waf_dir),
                ),
                project_id="p",
            )
            by_id = {n.node_id: n for n in waf_nodes}
            self.assertEqual(by_id["waf:off"].attributes["mode"], "off")
            self.assertEqual(by_id["waf-rule:9001"].attributes["action"], "pass")


if __name__ == "__main__":
    unittest.main()
