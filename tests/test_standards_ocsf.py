"""Unit tests for the OCSF 2002/2003 standard adapter (N7-1c)."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from wallfacer.collectors import default_connector_registry
from wallfacer.collectors.standards.ocsf import OcsfCollector, _extract_resource_id
from wallfacer.graph import DeterministicEntityAligner, SecurityGraph
from wallfacer.models import (
    ConnectorMode,
    ControlLayer,
    DataSourceConfig,
    NodeType,
    SecurityNode,
    WorkspaceConfig,
)
from wallfacer.service.risk_delta import compute_risk_delta
from wallfacer.workspace.manifest import build_asset_manifest, diff_manifests

_OCSF_EVENTS = [
    {
        "class_uid": 2002,
        "severity": "High",
        "cloud": {
            "provider": "AWS",
            "region": "us-east-1",
            "account": {"uid": "123456789012"},
        },
        "finding_info": {"uid": "finding-vuln-1", "title": "OpenSSL CVE"},
        "resources": [
            {
                "type": "AWS::EC2::Instance",
                "name": "web-01",
                "data": {"arn": "arn:aws:ec2:us-east-1:123456789012:instance/i-abc", "ip": "10.0.1.10"},
            }
        ],
        "vulnerabilities": [
            {
                "cve": {"uid": "CVE-2024-5535", "severity": "HIGH"},
                "affected_packages": [
                    {"name": "openssl", "version": "3.0.11", "fixed_in_version": "3.0.14"}
                ],
            }
        ],
    },
    {
        "class_uid": 2003,
        "severity": "Critical",
        "cloud": {
            "provider": "AWS",
            "region": "us-east-1",
            "account": {"uid": "123456789012"},
        },
        "finding_info": {"uid": "finding-comp-1", "title": "S3 Public Read Blocked"},
        "compliance": {
            "status": "FAIL",
            "control": "CIS-2.1.5",
            "standards": ["CIS AWS Foundations 2.0"],
        },
        "resources": [
            {
                "uid": "bucket-orders-prod",
                "type": "AWS::S3::Bucket",
                "name": "orders-prod",
            }
        ],
    },
    {
        "class_uid": 2003,
        "severity": "Low",
        "cloud": {"provider": "Azure", "region": "eastus"},
        "finding_info": {"uid": "finding-comp-2", "title": "Host Firewall Enabled"},
        "compliance": {"status": "PASS", "control": "DEF-FW-01"},
        "resources": [{"type": "host", "name": "app-node-02"}],
    },
]


class OcsfStandardAdapterTests(unittest.TestCase):
    def test_resource_id_fallback_order(self) -> None:
        self.assertEqual(
            _extract_resource_id({"uid": "u1", "data": {"arn": "arn:1"}, "name": "n1"}),
            "u1",
        )
        self.assertEqual(
            _extract_resource_id({"data": {"arn": "arn:aws:s3:::b"}, "name": "b"}),
            "arn:aws:s3:::b",
        )
        self.assertEqual(_extract_resource_id({"name": "fallback-host"}), "fallback-host")

    def test_registry_registers_host_cloud_edr_ocsf(self) -> None:
        reg = default_connector_registry()
        for layer in (ControlLayer.HOST, ControlLayer.CLOUD, ControlLayer.EDR):
            self.assertIsInstance(reg.resolve(layer, "ocsf"), OcsfCollector)

    def test_mixed_jsonl_ingests_2002_and_2003_and_aligns_cross_layer(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            jsonl_path = Path(tmp) / "events.jsonl"
            jsonl_path.write_text(
                "\n".join(json.dumps(ev) for ev in _OCSF_EVENTS) + "\n", encoding="utf-8"
            )
            cfg = DataSourceConfig(
                source_id="src-ocsf",
                layer=ControlLayer.HOST,
                provider="ocsf",
                location=str(jsonl_path),
                mode=ConnectorMode.OFFLINE_SNAPSHOT,
                options={"service": "orders-api"},
            )
            col = OcsfCollector()
            self.assertTrue(col.health_check(cfg).ok)
            nodes, edges = col.collect(cfg, project_id="proj-ocsf")

            vulns = [n for n in nodes if n.node_type == NodeType.VULNERABILITY]
            baselines = [n for n in nodes if n.node_type == NodeType.BASELINE_CONTROL]
            self.assertEqual(len(vulns), 1)
            self.assertEqual(len(baselines), 2)
            self.assertEqual(len(edges), 3)

            v = vulns[0]
            self.assertEqual(v.attributes["cve_id"], "CVE-2024-5535")
            self.assertEqual(v.attributes["cloud_provider"], "AWS")
            self.assertEqual(v.attributes["account_id"], "123456789012")
            self.assertEqual(v.attributes["region"], "us-east-1")
            self.assertEqual(
                v.attributes["resource_id"],
                "arn:aws:ec2:us-east-1:123456789012:instance/i-abc",
            )

            b_by_ctrl = {b.attributes["control_id"]: b for b in baselines}
            self.assertEqual(b_by_ctrl["CIS-2.1.5"].attributes["status"], "failed")
            self.assertEqual(b_by_ctrl["DEF-FW-01"].attributes["status"], "passed")
            self.assertEqual(b_by_ctrl["DEF-FW-01"].attributes["resource_id"], "app-node-02")

            # Cross-layer alignment: an EDR agent reporting the same IP aligns with the OCSF host.
            store = SecurityGraph()
            for n in nodes:
                store.upsert_node(n)
            for e in edges:
                store.upsert_edge(e)
            store.upsert_node(
                SecurityNode(
                    node_id="edr-agent-web-01",
                    node_type=NodeType.EDR_AGENT,
                    layer=ControlLayer.EDR,
                    name="web-01-agent",
                    attributes={"ip": "10.0.1.10", "agent_status": "online"},
                    project_id="proj-ocsf",
                )
            )
            created = DeterministicEntityAligner().align(store, project_id="proj-ocsf")
            self.assertTrue(
                any(
                    e.target_id == "edr-agent-web-01" or e.source_id == "edr-agent-web-01"
                    for e in created
                )
            )

    def test_risk_delta_add_remove_stability(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            json_path = Path(tmp) / "events.json"
            json_path.write_text(json.dumps(_OCSF_EVENTS), encoding="utf-8")
            ws = WorkspaceConfig(
                project_id="proj-ocsf",
                name="OCSF Test",
                root_dir=tmp,
                sources=(
                    DataSourceConfig(
                        source_id="src-ocsf",
                        layer=ControlLayer.HOST,
                        provider="ocsf",
                        location=str(json_path),
                        mode=ConnectorMode.OFFLINE_SNAPSHOT,
                    ),
                ),
            )
            col = OcsfCollector()
            n1, _ = col.collect(ws.sources[0], project_id="proj-ocsf")
            s1 = SecurityGraph()
            for n in n1:
                s1.upsert_node(n)
            m1 = build_asset_manifest(ws, s1, run_id="r1")

            mutated = list(_OCSF_EVENTS)
            mutated.append(
                {
                    "class_uid": 2002,
                    "severity": "Medium",
                    "finding_info": {"uid": "finding-vuln-2"},
                    "resources": [{"uid": "host-new", "type": "host", "name": "host-new"}],
                    "vulnerabilities": [{"cve": {"uid": "CVE-2025-22222", "severity": "MEDIUM"}}],
                }
            )
            json_path.write_text(json.dumps(mutated), encoding="utf-8")
            n2, _ = col.collect(ws.sources[0], project_id="proj-ocsf")
            s2 = SecurityGraph()
            for n in n2:
                s2.upsert_node(n)
            m2 = build_asset_manifest(ws, s2, run_id="r2")

            cs = diff_manifests(m1, m2)
            self.assertEqual(len(cs.vulnerabilities.added), 1)
            self.assertEqual(cs.vulnerabilities.removed, ())
            self.assertTrue(cs.code.is_empty)
            self.assertTrue(cs.rules.is_empty)
            self.assertTrue(cs.config.is_empty)

            new_cve_node = next(
                n for n in n2 if n.attributes.get("cve_id") == "CVE-2025-22222"
            )
            new_chain = {
                "chain_id": "chain:ocsf:cve:CVE-2025-22222",
                "target_node_id": new_cve_node.node_id,
                "status": "exploitable",
                "reachability": "reachable",
                "impact_level": "medium",
            }
            delta_add = compute_risk_delta(
                {"run_id": "r1", "chains": [], "nodes": n1},
                {"run_id": "r2", "chains": [new_chain], "nodes": n2},
                change_set=cs,
            )
            self.assertFalse(delta_add.is_empty)
            self.assertEqual(len(delta_add.newly_reachable_cves), 1)

            cs_rev = diff_manifests(m2, m1)
            self.assertEqual(cs_rev.vulnerabilities.added, ())
            self.assertEqual(len(cs_rev.vulnerabilities.removed), 1)
            delta_rm = compute_risk_delta(
                {"run_id": "r2", "chains": [new_chain], "nodes": n2},
                {"run_id": "r3", "chains": [], "nodes": n1},
                change_set=cs_rev,
            )
            self.assertFalse(delta_rm.is_empty)
            self.assertEqual(len(delta_rm.resolved_items), 1)


if __name__ == "__main__":
    unittest.main()
