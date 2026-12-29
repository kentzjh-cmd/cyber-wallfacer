"""Unit tests for the SARIF 2.1.0 multi-vendor standard adapter (N7-1a)."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from wallfacer.collectors import default_connector_registry
from wallfacer.collectors.code import CodeCollector
from wallfacer.collectors.standards.sarif import SarifCollector, parse_sarif_data
from wallfacer.graph import SecurityGraph
from wallfacer.models import (
    ConnectorMode,
    ControlLayer,
    DataSourceConfig,
    NodeType,
    WorkspaceConfig,
)
from wallfacer.service.risk_delta import compute_risk_delta
from wallfacer.workspace.manifest import build_asset_manifest, diff_manifests

_MIXED_MULTI_TOOL_SARIF = {
    "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
    "version": "2.1.0",
    "runs": [
        {
            "tool": {
                "driver": {
                    "name": "CodeQL",
                    "semanticVersion": "2.18.0",
                    "rules": [
                        {
                            "id": "py/sql-injection",
                            "properties": {
                                "tags": ["security", "external/cwe/cwe-089"],
                            },
                        }
                    ],
                },
                "extensions": [
                    {
                        "name": "snyk-ext",
                        "rules": [
                            {
                                "id": "snyk/path-traversal",
                                "properties": {"tags": ["CWE-22"]},
                            }
                        ],
                    }
                ],
            },
            "results": [
                {
                    "ruleId": "py/sql-injection",
                    "ruleIndex": 0,
                    "message": {"text": "SQL query built from user input"},
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {"uri": "app/htdocs/orders.py"},
                                "region": {"startLine": 42, "endLine": 44},
                            }
                        }
                    ],
                    "partialFingerprints": {
                        "primaryLocationLineHash": "codeql-fp-001",
                    },
                },
                {
                    "ruleId": "snyk/path-traversal",
                    "message": {"text": "Unsanitized path open"},
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {"uri": "app/files.py"},
                                "region": {"startLine": 19},
                            }
                        }
                    ],
                    "partialFingerprints": {
                        "snyk/asset/finding/v1": "snyk-fp-002",
                    },
                },
            ],
        },
        {
            "tool": {
                "driver": {
                    "name": "Semgrep",
                    "version": "1.90.0",
                    "rules": [
                        {
                            "id": "python.lang.security.audit.exec-detected",
                            "properties": {
                                "tags": ["security", "CWE-78: OS Command Injection"],
                            },
                        }
                    ],
                }
            },
            "results": [
                {
                    "ruleId": "python.lang.security.audit.exec-detected",
                    "message": {"text": "Detected subprocess call"},
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {"uri": "app/runner.py"},
                                "region": {"startLine": 88},
                            }
                        }
                    ],
                    "partialFingerprints": {
                        "matchBasedId/v1": "semgrep-fp-003",
                    },
                }
            ],
        },
    ],
}


class SarifStandardAdapterTests(unittest.TestCase):
    def test_registry_resolves_sarif_provider(self) -> None:
        reg = default_connector_registry()
        collector = reg.resolve(ControlLayer.CODE, "sarif")
        self.assertIsInstance(collector, SarifCollector)
        spec_providers = {s.provider for s in reg.list_specs(ControlLayer.CODE)}
        self.assertIn("sarif", spec_providers)

    def test_mixed_multi_tool_sarif_normalizes_cwe_and_fingerprints(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            sarif_path = Path(tmp) / "mixed.sarif.json"
            sarif_path.write_text(json.dumps(_MIXED_MULTI_TOOL_SARIF), encoding="utf-8")

            collector = SarifCollector()
            cfg = DataSourceConfig(
                source_id="src-sarif",
                layer=ControlLayer.CODE,
                provider="sarif",
                location=str(sarif_path),
                mode=ConnectorMode.OFFLINE_SNAPSHOT,
                options={"service": "orders-api"},
            )
            self.assertTrue(collector.health_check(cfg).ok)
            nodes, edges = collector.collect(cfg, project_id="proj-sarif")

            sinks = [n for n in nodes if n.node_type == NodeType.CODE_SINK]
            vulns = [n for n in nodes if n.node_type == NodeType.VULNERABILITY]
            self.assertEqual(len(sinks), 3)
            self.assertEqual(len(vulns), 3)
            self.assertEqual(len(edges), 3)

            by_rule = {s.attributes["rule_id"]: s for s in sinks}
            sqli = by_rule["py/sql-injection"]
            self.assertEqual(sqli.attributes["vuln_type"], "SQLi")
            self.assertIn("CWE-89", sqli.attributes["cwe"])
            self.assertEqual(sqli.attributes["route_hint"], "/orders.py")
            self.assertEqual(
                sqli.attributes["partial_fingerprints"],
                {"primaryLocationLineHash": "codeql-fp-001"},
            )
            self.assertEqual(sqli.attributes["service"], "orders-api")

            snyk = by_rule["snyk/path-traversal"]
            self.assertEqual(snyk.attributes["vuln_type"], "PATH_TRAVERSAL")
            self.assertIn("CWE-22", snyk.attributes["cwe"])
            self.assertEqual(
                snyk.attributes["partial_fingerprints"],
                {"snyk/asset/finding/v1": "snyk-fp-002"},
            )

            semgrep = by_rule["python.lang.security.audit.exec-detected"]
            self.assertEqual(semgrep.attributes["vuln_type"], "CMD_INJECTION")
            self.assertIn("CWE-78", semgrep.attributes["cwe"])
            self.assertEqual(
                semgrep.attributes["partial_fingerprints"],
                {"matchBasedId/v1": "semgrep-fp-003"},
            )

    def test_code_collector_delegation_matches_standard_adapter(self) -> None:
        code_nodes, code_edges, code_sinks = CodeCollector().parse_sarif_data(
            _MIXED_MULTI_TOOL_SARIF, source_name="mixed.sarif", project_id="p1"
        )
        std_nodes, std_edges, std_sinks = parse_sarif_data(
            _MIXED_MULTI_TOOL_SARIF, source_name="mixed.sarif", project_id="p1"
        )
        self.assertEqual([n.node_id for n in code_nodes], [n.node_id for n in std_nodes])
        self.assertEqual(len(code_edges), len(std_edges))
        self.assertEqual(len(code_sinks), len(std_sinks))

    def test_incremental_no_change_produces_empty_risk_delta(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            sarif_path = Path(tmp) / "mixed.sarif.json"
            sarif_path.write_text(json.dumps(_MIXED_MULTI_TOOL_SARIF), encoding="utf-8")
            ws = WorkspaceConfig(
                project_id="proj-sarif",
                name="SARIF Test",
                root_dir=tmp,
                sources=(
                    DataSourceConfig(
                        source_id="src-sarif",
                        layer=ControlLayer.CODE,
                        provider="sarif",
                        location=str(sarif_path),
                        mode=ConnectorMode.OFFLINE_SNAPSHOT,
                    ),
                ),
            )
            nodes, edges = SarifCollector().collect(ws.sources[0], project_id="proj-sarif")
            store = SecurityGraph()
            for n in nodes:
                store.upsert_node(n)
            for e in edges:
                store.upsert_edge(e)

            m1 = build_asset_manifest(ws, store, run_id="run-1")
            m2 = build_asset_manifest(ws, store, run_id="run-2")
            cs = diff_manifests(m1, m2)
            self.assertTrue(cs.is_empty)

            delta = compute_risk_delta(
                {"run_id": "run-1", "chains": [], "nodes": nodes},
                {"run_id": "run-2", "chains": [], "nodes": nodes},
                change_set=cs,
            )
            self.assertTrue(delta.is_empty)


if __name__ == "__main__":
    unittest.main()
