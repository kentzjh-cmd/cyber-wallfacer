"""Unit tests for the CycloneDX 1.5+ SBOM & VEX standard adapter (N7-1b)."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from wallfacer.collectors import default_connector_registry
from wallfacer.collectors.standards.cyclonedx import CycloneDxCollector, _parse_purl
from wallfacer.deduction.cve_verifier import assess_cve_node
from wallfacer.graph import SecurityGraph
from wallfacer.models import (
    ConnectorMode,
    ControlLayer,
    DataSourceConfig,
    NodeType,
    WorkspaceConfig,
)
from wallfacer.workspace.manifest import build_asset_manifest, diff_manifests

_CYCLONEDX_SBOM_VEX = {
    "bomFormat": "CycloneDX",
    "specVersion": "1.5",
    "metadata": {
        "component": {
            "type": "container",
            "name": "billing-api:2.1",
            "version": "2.1",
        }
    },
    "components": [
        {
            "bom-ref": "ref-requests",
            "type": "library",
            "name": "requests",
            "version": "2.28.0",
            "purl": "pkg:pypi/requests@2.28.0",
        },
        {
            "bom-ref": "ref-log4j",
            "type": "library",
            "group": "org.apache.logging.log4j",
            "name": "log4j-core",
            "version": "2.14.1",
            "purl": "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1",
        },
        {
            "bom-ref": "ref-unused",
            "type": "library",
            "name": "unused-helper",
            "version": "1.0.0",
            "purl": "pkg:pypi/unused-helper@1.0.0",
        },
    ],
    "vulnerabilities": [
        {
            "id": "CVE-2023-32681",
            "description": "Unintended leak of Proxy-Authorization header",
            "ratings": [{"severity": "medium"}, {"severity": "high"}],
            "affects": [
                {
                    "ref": "ref-requests",
                    "versions": [{"version": "2.31.0", "status": "unaffected"}],
                }
            ],
            "analysis": {
                "state": "not_affected",
                "justification": "code_not_reachable",
            },
        },
        {
            "id": "CVE-2021-44228",
            "description": "Log4Shell JNDI lookup RCE",
            "ratings": [{"severity": "critical"}],
            "affects": [
                {
                    "ref": "ref-log4j",
                    "versions": [{"version": "2.17.1", "status": "unaffected"}],
                }
            ],
        },
        {
            "id": "CVE-2024-00099",
            "description": "Unused helper issue",
            "ratings": [{"severity": "low"}],
            "affects": [{"ref": "ref-unused"}],
        },
    ],
}


class CycloneDxStandardAdapterTests(unittest.TestCase):
    def test_parse_purl_variants(self) -> None:
        self.assertEqual(
            _parse_purl("pkg:pypi/requests@2.28.0"),
            ("pypi", "requests", "2.28.0"),
        )
        self.assertEqual(
            _parse_purl("pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1?type=jar"),
            ("maven", "org.apache.logging.log4j:log4j-core", "2.14.1"),
        )
        self.assertEqual(
            _parse_purl("pkg:npm/%40scope/pkg@1.0.0#lib"),
            ("npm", "@scope/pkg", "1.0.0"),
        )
        self.assertEqual(
            _parse_purl("pkg:golang/github.com/gin-gonic/gin@v1.9.1"),
            ("golang", "github.com/gin-gonic/gin", "v1.9.1"),
        )
        self.assertEqual(_parse_purl("not-a-purl"), ("", "", ""))

    def test_registry_registers_host_and_code_cyclonedx(self) -> None:
        reg = default_connector_registry()
        self.assertIsInstance(reg.resolve(ControlLayer.HOST, "cyclonedx"), CycloneDxCollector)
        self.assertIsInstance(reg.resolve(ControlLayer.CODE, "cyclonedx"), CycloneDxCollector)

    def test_vex_not_affected_kept_for_local_code_reachability_verification(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            sbom_path = root / "sbom.cdx.json"
            sbom_path.write_text(json.dumps(_CYCLONEDX_SBOM_VEX), encoding="utf-8")
            repo_dir = root / "repo"
            repo_dir.mkdir()
            (repo_dir / "client.py").write_text("import requests\n", encoding="utf-8")
            (repo_dir / "App.java").write_text(
                "import org.apache.logging.log4j.LogManager;\n", encoding="utf-8"
            )

            cfg = DataSourceConfig(
                source_id="src-cdx",
                layer=ControlLayer.HOST,
                provider="cyclonedx",
                location=str(sbom_path),
                mode=ConnectorMode.OFFLINE_SNAPSHOT,
                options={"service": "billing-api"},
            )
            collector = CycloneDxCollector()
            self.assertTrue(collector.health_check(cfg).ok)
            nodes, edges = collector.collect(cfg, project_id="proj-cdx")

            store = SecurityGraph()
            for n in nodes:
                store.upsert_node(n)
            for e in edges:
                store.upsert_edge(e)

            vulns = {
                n.attributes["cve_id"]: n
                for n in nodes
                if n.node_type == NodeType.VULNERABILITY
            }
            self.assertEqual(set(vulns), {"CVE-2023-32681", "CVE-2021-44228", "CVE-2024-00099"})

            req_node = vulns["CVE-2023-32681"]
            self.assertEqual(req_node.attributes["upstream_vex_status"], "not_affected")
            self.assertEqual(req_node.attributes["upstream_vex_justification"], "code_not_reachable")
            self.assertEqual(req_node.attributes["severity"], "HIGH")
            self.assertEqual(req_node.attributes["fixed_version"], "2.31.0")
            self.assertEqual(req_node.attributes["category"], "dependency")

            # Local code reachability MUST still run and catch the actual import.
            req_assess = assess_cve_node(
                store, req_node, project_id="proj-cdx", code_roots=[repo_dir]
            )
            self.assertEqual(req_assess.category, "dependency")
            self.assertEqual(req_assess.reachability_status, "reachable_in_code")

            log4j_assess = assess_cve_node(
                store, vulns["CVE-2021-44228"], project_id="proj-cdx", code_roots=[repo_dir]
            )
            self.assertEqual(log4j_assess.reachability_status, "reachable_in_code")

            unused_assess = assess_cve_node(
                store, vulns["CVE-2024-00099"], project_id="proj-cdx", code_roots=[repo_dir]
            )
            self.assertEqual(unused_assess.reachability_status, "unused_in_code")

    def test_four_axis_diff_tracks_added_and_removed_cve_only(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            sbom_path = Path(tmp) / "sbom.cdx.json"
            sbom_path.write_text(json.dumps(_CYCLONEDX_SBOM_VEX), encoding="utf-8")
            ws = WorkspaceConfig(
                project_id="proj-cdx",
                name="CDX Test",
                root_dir=tmp,
                sources=(
                    DataSourceConfig(
                        source_id="src-cdx",
                        layer=ControlLayer.HOST,
                        provider="cyclonedx",
                        location=str(sbom_path),
                        mode=ConnectorMode.OFFLINE_SNAPSHOT,
                    ),
                ),
            )
            col = CycloneDxCollector()
            n1, e1 = col.collect(ws.sources[0], project_id="proj-cdx")
            s1 = SecurityGraph()
            for n in n1:
                s1.upsert_node(n)
            for e in e1:
                s1.upsert_edge(e)
            m1 = build_asset_manifest(ws, s1, run_id="r1")

            mutated = json.loads(json.dumps(_CYCLONEDX_SBOM_VEX))
            mutated["vulnerabilities"] = [
                v for v in mutated["vulnerabilities"] if v["id"] != "CVE-2024-00099"
            ]
            mutated["vulnerabilities"].append(
                {
                    "id": "CVE-2025-11111",
                    "ratings": [{"severity": "high"}],
                    "affects": [{"ref": "ref-requests"}],
                }
            )
            sbom_path.write_text(json.dumps(mutated), encoding="utf-8")
            n2, e2 = col.collect(ws.sources[0], project_id="proj-cdx")
            s2 = SecurityGraph()
            for n in n2:
                s2.upsert_node(n)
            for e in e2:
                s2.upsert_edge(e)
            m2 = build_asset_manifest(ws, s2, run_id="r2")

            cs = diff_manifests(m1, m2)
            self.assertTrue(cs.code.is_empty)
            self.assertTrue(cs.config.is_empty)
            self.assertTrue(cs.rules.is_empty)
            self.assertEqual(len(cs.vulnerabilities.added), 1)
            self.assertEqual(len(cs.vulnerabilities.removed), 1)
            self.assertTrue(cs.vulnerabilities.added[0].startswith("CVE-2025-11111@"))
            self.assertTrue(cs.vulnerabilities.removed[0].startswith("CVE-2024-00099@"))
            self.assertEqual(cs.vulnerabilities.modified, ())


if __name__ == "__main__":
    unittest.main()
