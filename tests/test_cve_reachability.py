"""Unit tests for system/component CVE reachability, runtime preconditions, and upgrade closure."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from wallfacer.cli.mcp_server import WallfacerMcpServer
from wallfacer.closure import MinimalCostClosurePlanner
from wallfacer.collectors.baseline import BaselineCollector
from wallfacer.deduction import WallbreakerDeductionEngine, assess_cve_node
from wallfacer.graph import SecurityGraph
from wallfacer.models import (
    ChainStatus,
    ConnectorMode,
    ControlLayer,
    DataSourceConfig,
    NodeType,
    RelationType,
    SecurityEdge,
    SecurityNode,
)


class CveReachabilityAndPreconditionTests(unittest.TestCase):
    def test_dependency_cve_reachable_vs_unused_in_code_and_upgrade_plan(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "app.py").write_text(
                "import jinja2\n\ndef render(tpl):\n    return jinja2.Template(tpl).render()\n",
                encoding="utf-8",
            )
            trivy_path = root / "trivy.json"
            trivy_path.write_text(
                json.dumps(
                    {
                        "ArtifactName": "demo-app:1.0",
                        "Results": [
                            {
                                "Target": "requirements.txt",
                                "Class": "lang-pkgs",
                                "Type": "pip",
                                "Vulnerabilities": [
                                    {
                                        "VulnerabilityID": "CVE-2024-34064",
                                        "PkgName": "jinja2",
                                        "InstalledVersion": "3.1.2",
                                        "FixedVersion": "3.1.4",
                                        "Severity": "HIGH",
                                        "Title": "Jinja2 XSS",
                                    },
                                    {
                                        "VulnerabilityID": "CVE-2024-99999",
                                        "PkgName": "unusedlib",
                                        "InstalledVersion": "1.0.0",
                                        "FixedVersion": "1.0.1",
                                        "Severity": "CRITICAL",
                                        "Title": "Unused library CVE",
                                    },
                                ],
                            }
                        ],
                    }
                ),
                encoding="utf-8",
            )

            collector = BaselineCollector()
            nodes, edges = collector.collect(
                DataSourceConfig(
                    source_id="src-baseline",
                    layer=ControlLayer.HOST,
                    provider="trivy",
                    mode=ConnectorMode.OFFLINE_SNAPSHOT,
                    location=str(trivy_path),
                ),
                project_id="demo",
            )
            graph = SecurityGraph()
            for n in nodes:
                graph.upsert_node(n)
            for e in edges:
                graph.add_edge(e)

            engine = WallbreakerDeductionEngine()
            chains = engine.deduce_component_cves(graph, project_id="demo", code_roots=(root,))
            by_target = {c.target_node_id: c for c in chains}

            jinja_chain = by_target["cve:demo-app:1.0:CVE-2024-34064"]
            self.assertEqual(jinja_chain.status, ChainStatus.NEEDS_SANDBOX_CHECK)
            self.assertTrue(
                any(
                    ev.source == "cve-code-reachability" and "app.py:1" in ev.location
                    for gate in jinja_chain.gates
                    for ev in gate.evidences
                )
            )

            unused_chain = by_target["cve:demo-app:1.0:CVE-2024-99999"]
            self.assertEqual(unused_chain.status, ChainStatus.MITIGATED)

            planner = MinimalCostClosurePlanner()
            options = planner.plan_remediations(jinja_chain, store=graph)
            self.assertTrue(options)
            action_types = [o.action_type for o in options]
            self.assertIn("dependency_upgrade", action_types)
            self.assertIn("edr_policy_harden", action_types)
            dep_opt = next(o for o in options if o.action_type == "dependency_upgrade")
            self.assertIn("jinja2>=3.1.4", dep_opt.patch_preview)

    def test_system_cve_exposed_privileged_vs_isolated_hardened_runtime(self) -> None:
        graph = SecurityGraph()
        # Workload 1: externally exposed + privileged -> runtime_precondition_met (EXPLOITABLE)
        graph.upsert_node(
            SecurityNode(
                node_id="ing-public",
                node_type=NodeType.INGRESS_ROUTE,
                layer=ControlLayer.CLOUD,
                name="Public Ingress",
                project_id="sys",
            )
        )
        graph.upsert_node(
            SecurityNode(
                node_id="ctr-exposed",
                node_type=NodeType.CONTAINER,
                layer=ControlLayer.HOST,
                name="exposed-app",
                attributes={"privileged": True},
                project_id="sys",
            )
        )
        graph.upsert_node(
            SecurityNode(
                node_id="cve:exposed:CVE-2024-0001",
                node_type=NodeType.VULNERABILITY,
                layer=ControlLayer.HOST,
                name="CVE-2024-0001",
                attributes={
                    "cve_id": "CVE-2024-0001",
                    "pkg": "openssl",
                    "installed_version": "3.0.1",
                    "fixed_version": "3.0.13",
                    "severity": "CRITICAL",
                    "pkg_class": "os-pkgs",
                },
                project_id="sys",
            )
        )
        graph.add_edge(
            SecurityEdge(
                source_id="ing-public",
                target_id="ctr-exposed",
                relation=RelationType.ALLOWS_TRAFFIC,
                project_id="sys",
            )
        )
        graph.add_edge(
            SecurityEdge(
                source_id="ctr-exposed",
                target_id="cve:exposed:CVE-2024-0001",
                relation=RelationType.HAS_VULNERABILITY,
                project_id="sys",
            )
        )

        # Workload 2: internal only + hardened baseline + EDR block -> mitigated_by_runtime (MITIGATED)
        graph.upsert_node(
            SecurityNode(
                node_id="ctr-hardened",
                node_type=NodeType.CONTAINER,
                layer=ControlLayer.HOST,
                name="internal-worker",
                attributes={"privileged": False},
                project_id="sys",
            )
        )
        graph.upsert_node(
            SecurityNode(
                node_id="baseline-ok",
                node_type=NodeType.BASELINE_CONTROL,
                layer=ControlLayer.HOST,
                name="CIS Hardened",
                attributes={"status": "passed"},
                project_id="sys",
            )
        )
        graph.upsert_node(
            SecurityNode(
                node_id="edr-block",
                node_type=NodeType.EDR_POLICY,
                layer=ControlLayer.EDR,
                name="Wazuh Block",
                attributes={"policy_mode": "block"},
                project_id="sys",
            )
        )
        graph.upsert_node(
            SecurityNode(
                node_id="cve:hardened:CVE-2024-0002",
                node_type=NodeType.VULNERABILITY,
                layer=ControlLayer.HOST,
                name="CVE-2024-0002",
                attributes={
                    "cve_id": "CVE-2024-0002",
                    "pkg": "glibc",
                    "installed_version": "2.35",
                    "severity": "HIGH",
                    "pkg_class": "os-pkgs",
                },
                project_id="sys",
            )
        )
        graph.add_edge(
            SecurityEdge(
                source_id="ctr-hardened",
                target_id="baseline-ok",
                relation=RelationType.HAS_BASELINE,
                project_id="sys",
            )
        )
        graph.add_edge(
            SecurityEdge(
                source_id="ctr-hardened",
                target_id="edr-block",
                relation=RelationType.MONITORED_BY,
                project_id="sys",
            )
        )
        graph.add_edge(
            SecurityEdge(
                source_id="ctr-hardened",
                target_id="cve:hardened:CVE-2024-0002",
                relation=RelationType.HAS_VULNERABILITY,
                project_id="sys",
            )
        )

        assessment_exposed = assess_cve_node(
            graph,
            graph.get_node("cve:exposed:CVE-2024-0001", project_id="sys"),  # type: ignore[arg-type]
            project_id="sys",
        )
        self.assertEqual(assessment_exposed.reachability_status, "runtime_precondition_met")
        self.assertTrue(assessment_exposed.exposed)
        self.assertIn("privileged_runtime", assessment_exposed.preconditions_met)

        engine = WallbreakerDeductionEngine()
        chains = engine.deduce_component_cves(graph, project_id="sys")
        by_target = {c.target_node_id: c for c in chains}
        exposed_chain = by_target["cve:exposed:CVE-2024-0001"]
        self.assertEqual(exposed_chain.status, ChainStatus.NEEDS_SANDBOX_CHECK)
        gate_ids = [g.gate_id for g in exposed_chain.gates]
        self.assertIn("gate-p1-edr", gate_ids)
        self.assertIn("gate-p2-persistence", gate_ids)
        self.assertIn("gate-cve-precondition", gate_ids)
        self.assertEqual(by_target["cve:hardened:CVE-2024-0002"].status, ChainStatus.MITIGATED)

        planner = MinimalCostClosurePlanner()
        opts = planner.plan_remediations(exposed_chain, store=graph)
        action_types = [o.action_type for o in opts]
        self.assertIn("package_upgrade", action_types)
        self.assertIn("edr_policy_harden", action_types)
        self.assertIn("baseline_harden", action_types)
        pkg_opt = next(o for o in opts if o.action_type == "package_upgrade")
        self.assertIn("openssl", pkg_opt.patch_preview)

    def test_mcp_run_pipeline_with_include_cves_emits_cve_chains(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "app.py").write_text("import requests\n", encoding="utf-8")
            (root / "requirements.txt").write_text("requests==2.28.0\n", encoding="utf-8")
            trivy_path = root / "sources" / "baseline" / "trivy.json"
            trivy_path.parent.mkdir(parents=True, exist_ok=True)
            trivy_path.write_text(
                json.dumps(
                    {
                        "ArtifactName": "web:1.0",
                        "Results": [
                            {
                                "Target": "requirements.txt",
                                "Class": "lang-pkgs",
                                "Type": "pip",
                                "Vulnerabilities": [
                                    {
                                        "VulnerabilityID": "CVE-2023-32681",
                                        "PkgName": "requests",
                                        "InstalledVersion": "2.28.0",
                                        "FixedVersion": "2.31.0",
                                        "Severity": "HIGH",
                                    }
                                ],
                            }
                        ],
                    }
                ),
                encoding="utf-8",
            )
            server = WallfacerMcpServer(allowed_roots=(root,))
            server.call_tool(
                "wallfacer_init_workspace",
                {"directory": str(root), "disabled_layers": ["waf", "edr", "cloud"]},
            )
            res = server.call_tool(
                "wallfacer_run_pipeline",
                {"workspace": str(root), "include_cves": True},
            )
            chain_ids = [c["chain_id"] for c in res["chains"]]
            self.assertTrue(any("CVE-2023-32681" in cid for cid in chain_ids))


if __name__ == "__main__":
    unittest.main()
