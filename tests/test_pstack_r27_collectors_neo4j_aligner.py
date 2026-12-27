"""Round 27 regression tests: IAM trust fail-closed, Neo4j parity, aligner guards, EDR loopback, baseline scope/dedup, and snapshot confinement."""

from __future__ import annotations

import json
import os
import tempfile
import unittest
from pathlib import Path
from typing import Any

from wallfacer.collectors.baseline import BaselineCollector
from wallfacer.collectors.cloud import CloudCollector
from wallfacer.collectors.edr import EdrCollector
from wallfacer.collectors.nginx import NginxProxyCollector
from wallfacer.graph import Neo4jGraphStore, SecurityGraph
from wallfacer.graph.aligner import (
    DeterministicEntityAligner,
    _host_identities,
    _match_runtime_to_baseline,
    _match_runtime_to_edr,
)
from wallfacer.models import (
    ConnectorMode,
    ControlLayer,
    DataSourceConfig,
    EdgeOrigin,
    Evidence,
    GraphProvenance,
    NodeType,
    RelationType,
    ReviewStatus,
    SecurityEdge,
    SecurityNode,
)


def _src(source_id: str, layer: ControlLayer, provider: str, location: str, options: dict[str, Any] | None = None) -> DataSourceConfig:
    return DataSourceConfig(
        source_id=source_id,
        layer=layer,
        provider=provider,
        mode=ConnectorMode.OFFLINE_SNAPSHOT,
        location=location,
        options=options or {},
    )


class Round27CloudTrustRestrictionTests(unittest.TestCase):
    def test_rejects_vacuous_negative_wildcard_ifexists_and_wildcard_principals(self) -> None:
        bad_statements = [
            # Negative Bool
            {
                "Principal": {"AWS": "arn:aws:iam::111122223333:role/dev"},
                "Condition": {"Bool": {"aws:MultiFactorAuthPresent": "false"}},
            },
            # Negated operator
            {
                "Principal": {"AWS": "arn:aws:iam::111122223333:role/dev"},
                "Condition": {"StringNotEquals": {"aws:PrincipalArn": "arn:aws:iam::999999999999:root"}},
            },
            # IfExists operator
            {
                "Principal": {"AWS": "arn:aws:iam::111122223333:role/dev"},
                "Condition": {"StringEqualsIfExists": {"sts:ExternalId": "secret"}},
            },
            # Wildcard StringLike
            {
                "Principal": {"Federated": "arn:aws:iam::111122223333:oidc-provider/token.actions.githubusercontent.com"},
                "Condition": {"StringLike": {"token.actions.githubusercontent.com:sub": "*"}},
            },
            # Wildcard ExternalId
            {
                "Principal": {"AWS": "arn:aws:iam::111122223333:role/partner"},
                "Condition": {"StringLike": {"sts:ExternalId": "prod-*"}},
            },
            # Open CIDR IpAddress
            {
                "Principal": {"AWS": "arn:aws:iam::111122223333:role/dev"},
                "Condition": {"IpAddress": {"aws:SourceIp": "0.0.0.0/0"}},
            },
            # Wildcard path ARN in Principal
            {
                "Principal": {"AWS": "arn:aws:iam::111122223333:role/*"},
                "Condition": {"Bool": {"aws:MultiFactorAuthPresent": "true"}},
            },
            # Empty principal list
            {
                "Principal": {"AWS": []},
                "Condition": {"Bool": {"aws:MultiFactorAuthPresent": "true"}},
            },
        ]
        for stmt in bad_statements:
            with self.subTest(stmt=stmt):
                self.assertFalse(CloudCollector._statement_trust_restricted(stmt))

    def test_accepts_concrete_positive_trust_constraints(self) -> None:
        good_statements = [
            {
                "Principal": {"AWS": "arn:aws:iam::111122223333:role/dev"},
                "Condition": {"Bool": {"aws:MultiFactorAuthPresent": "true"}},
            },
            {
                "Principal": {"Federated": "arn:aws:iam::111122223333:oidc-provider/token.actions.githubusercontent.com"},
                "Condition": {"StringEquals": {"token.actions.githubusercontent.com:sub": "repo:org/app:ref:refs/heads/main"}},
            },
            {
                "Principal": {"AWS": "arn:aws:iam::111122223333:role/ops"},
                "Condition": {"IpAddress": {"aws:SourceIp": "10.0.0.0/8"}},
            },
        ]
        for stmt in good_statements:
            with self.subTest(stmt=stmt):
                self.assertTrue(CloudCollector._statement_trust_restricted(stmt))


class _MockResult:
    def __init__(self, rows: list[dict[str, Any]]) -> None:
        self._rows = rows

    def data(self) -> list[dict[str, Any]]:
        return list(self._rows)


class _MockSession:
    def __init__(self, driver: _MockDriver) -> None:
        self.driver = driver

    def __enter__(self) -> _MockSession:
        return self

    def __exit__(self, *_: Any) -> None:
        return None

    def execute_write(self, fn: Any) -> Any:
        return fn(self)

    def run(self, query: str, parameters: dict[str, Any] | None = None) -> _MockResult:
        params = dict(parameters or {})
        self.driver.queries.append((query, params))

        if "UNWIND $scoped_ids AS sid MATCH (n:SecurityNode {scoped_id: sid})" in query:
            rows = []
            for sid in params["scoped_ids"]:
                if sid in self.driver.nodes:
                    rows.append({"scoped_id": sid, **self.driver.nodes[sid]})
            return _MockResult(rows)

        if "UNWIND $rows AS row MERGE (n:SecurityNode" in query:
            for row in params["rows"]:
                self.driver.nodes[row["scoped_id"]] = dict(row)
                self.driver.node_writes.append((query, dict(row)))
            return _MockResult([])

        if "MERGE (n:SecurityNode {scoped_id: $scoped_id})" in query:
            self.driver.nodes[params["scoped_id"]] = dict(params)
            self.driver.node_writes.append((query, dict(params)))
            return _MockResult([])

        if "UNWIND $edge_keys AS ek MATCH" in query:
            rel_type = query.split("-[r:", 1)[1].split(" ", 1)[0]
            rows = []
            for ek in params["edge_keys"]:
                key = (ek["project_id"], ek["source_id"], ek["target_id"], rel_type)
                if key in self.driver.edges:
                    rows.append({**ek, **self.driver.edges[key]})
            return _MockResult(rows)

        if "UNWIND $rows AS row MATCH (a:SecurityNode" in query:
            rel_type = query.split("MERGE (a)-[r:", 1)[1].split(" ", 1)[0]
            for row in params["rows"]:
                key = (row["project_id"], row["source_id"], row["target_id"], rel_type)
                self.driver.edges[key] = dict(row)
            return _MockResult([])

        if "MERGE (a)-[r:" in query:
            rel_type = query.split("MERGE (a)-[r:", 1)[1].split(" ", 1)[0]
            key = (params["project_id"], params["source_id"], params["target_id"], rel_type)
            self.driver.edges[key] = dict(params)
            return _MockResult([])

        if "SET n.review_status = $review_status" in query:
            sid = f"{params['project_id']}:{params['node_id']}"
            if sid in self.driver.nodes:
                self.driver.nodes[sid].update(params)
            return _MockResult([])

        if "MATCH (n:SecurityNode {project_id: $project_id, node_id: $node_id})" in query:
            sid = f"{params['project_id']}:{params['node_id']}"
            return _MockResult([self.driver.nodes[sid]] if sid in self.driver.nodes else [])

        return _MockResult([])


class _MockDriver:
    def __init__(self) -> None:
        self.queries: list[tuple[str, dict[str, Any]]] = []
        self.nodes: dict[str, dict[str, Any]] = {}
        self.edges: dict[tuple[str, str, str, str], dict[str, Any]] = {}
        self.node_writes: list[tuple[str, dict[str, Any]]] = []

    def session(self, database: str = "neo4j") -> _MockSession:
        return _MockSession(self)

    def close(self) -> None:
        return None


class Round27Neo4jParityTests(unittest.TestCase):
    def test_edge_upsert_single_and_batch_preserve_precedence_requires_all_evidence_and_anchors(self) -> None:
        driver = _MockDriver()
        store = Neo4jGraphStore(driver)
        anchor = {"layer": "config", "kind": "config_quote", "ref": "iam.json:1-2", "fingerprint": "abc"}
        strong = SecurityEdge(
            "role:a",
            "role:b",
            RelationType.CAN_ASSUME_ROLE,
            origin=EdgeOrigin.MANUAL_OVERRIDE,
            confidence=1.0,
            requires_all=("credential_exposed", "no_mfa"),
            evidence=(Evidence(source="manual", location="iam.json", summary="high-conf"),),
            provenance=GraphProvenance.AGENT_ANCHORED,
            review_status=ReviewStatus.CONFIRMED,
            layered_anchors=(anchor,),
            project_id="p",
        )
        weak = SecurityEdge(
            "role:a",
            "role:b",
            RelationType.CAN_ASSUME_ROLE,
            origin=EdgeOrigin.LLM_INFERRED,
            confidence=0.6,
            requires_all=(),
            evidence=(Evidence(source="llm", location="iam.json", summary="low-conf"),),
            project_id="p",
        )
        store.upsert_edge(strong)
        store.upsert_edge(weak)
        saved = driver.edges[("p", "role:a", "role:b", RelationType.CAN_ASSUME_ROLE.value)]
        self.assertEqual(saved["origin"], EdgeOrigin.MANUAL_OVERRIDE.value)
        self.assertEqual(saved["confidence"], 1.0)
        self.assertEqual(json.loads(saved["requires_all_json"]), ["credential_exposed", "no_mfa"])
        self.assertEqual(len(json.loads(saved["evidence_json"])), 2)
        self.assertEqual(json.loads(saved["layered_anchors_json"]), [anchor])

        driver2 = _MockDriver()
        store2 = Neo4jGraphStore(driver2)
        store2.upsert_edges_batch([strong, weak])
        saved2 = driver2.edges[("p", "role:a", "role:b", RelationType.CAN_ASSUME_ROLE.value)]
        self.assertEqual(saved2["origin"], EdgeOrigin.MANUAL_OVERRIDE.value)
        self.assertEqual(saved2["confidence"], 1.0)
        self.assertEqual(json.loads(saved2["requires_all_json"]), ["credential_exposed", "no_mfa"])
        self.assertEqual(len(json.loads(saved2["evidence_json"])), 2)
        self.assertEqual(json.loads(saved2["layered_anchors_json"]), [anchor])

    def test_upsert_nodes_batch_deduplicates_promotion_and_removes_stale_label(self) -> None:
        driver = _MockDriver()
        store = Neo4jGraphStore(driver)
        nodes = [
            SecurityNode("db-0", NodeType.CROWN_JEWEL, ControlLayer.CLOUD, "db-0", project_id="p"),
            SecurityNode("db-1", NodeType.CLOUD_RESOURCE, ControlLayer.CLOUD, "db-1", {"tier": "db"}, project_id="p"),
            SecurityNode("db-1", NodeType.CROWN_JEWEL, ControlLayer.CLOUD, "db-1", {"pii": True}, project_id="p"),
        ]
        store.upsert_nodes_batch(nodes)
        db1_writes = [row for _, row in driver.node_writes if row["node_id"] == "db-1"]
        self.assertEqual(len(db1_writes), 1)
        self.assertEqual(db1_writes[0]["node_type"], NodeType.CROWN_JEWEL.value)
        attrs = json.loads(db1_writes[0]["attributes_json"])
        self.assertEqual(attrs, {"tier": "db", "pii": True})

        # Existing CLOUD_RESOURCE promoted via upsert_node removes stale label.
        store.upsert_node(
            SecurityNode("db-2", NodeType.CLOUD_RESOURCE, ControlLayer.CLOUD, "db-2", project_id="p")
        )
        store.upsert_node(
            SecurityNode("db-2", NodeType.CROWN_JEWEL, ControlLayer.CLOUD, "db-2", {"suppressed": True}, project_id="p")
        )
        last_query, last_params = driver.queries[-1]
        self.assertIn("REMOVE n:CLOUD_RESOURCE", last_query)
        self.assertTrue(last_params["suppressed"])

    def test_find_backward_paths_query_filters_suppressed_nodes(self) -> None:
        driver = _MockDriver()
        store = Neo4jGraphStore(driver)
        store.find_backward_paths("cj:1", project_id="p")
        query, _ = driver.queries[-1]
        self.assertIn("NOT coalesce(n.suppressed, false)", query)
        self.assertIn("NOT coalesce(prev.suppressed, false)", query)


class Round27AlignerAndEdrTests(unittest.TestCase):
    def test_disjoint_host_and_image_do_not_cross_link(self) -> None:
        host2 = SecurityNode(
            "host-2",
            NodeType.HOST,
            ControlLayer.HOST,
            "host-2",
            {"ip": "10.0.1.11", "cluster": "prod-eks", "service": "orders"},
            project_id="p",
        )
        edr_host1 = SecurityNode(
            "edr-1",
            NodeType.EDR_AGENT,
            ControlLayer.EDR,
            "agent-1",
            {"host": "10.0.1.10", "cluster": "prod-eks", "service": "orders"},
            project_id="p",
        )
        self.assertIsNone(_match_runtime_to_edr(host2, edr_host1))

        # Cluster fallback still works when host identities are absent.
        ctr_no_host = SecurityNode(
            "ctr-x",
            NodeType.CONTAINER,
            ControlLayer.HOST,
            "ctr-x",
            {"cluster": "prod-eks"},
            project_id="p",
        )
        edr_no_host = SecurityNode(
            "edr-x",
            NodeType.EDR_AGENT,
            ControlLayer.EDR,
            "edr-x",
            {"cluster": "prod-eks"},
            project_id="p",
        )
        self.assertIsNotNone(_match_runtime_to_edr(ctr_no_host, edr_no_host))

        ctr_pg = SecurityNode(
            "ctr-pg",
            NodeType.CONTAINER,
            ControlLayer.HOST,
            "postgres",
            {"image": "postgres:15", "service": "orders"},
            project_id="p",
        )
        base_app = SecurityNode(
            "base-app",
            NodeType.BASELINE_CONTROL,
            ControlLayer.HOST,
            "app-hardened",
            {"image": "app:1.0", "service": "orders"},
            project_id="p",
        )
        self.assertIsNone(_match_runtime_to_baseline(ctr_pg, base_app))

        graph = SecurityGraph()
        for node in (host2, edr_host1, ctr_pg, base_app):
            graph.upsert_node(node)
        edges = DeterministicEntityAligner().align(graph, project_id="p")
        pairs = {(e.source_id, e.relation, e.target_id) for e in edges}
        self.assertNotIn(("host-2", RelationType.MONITORED_BY, "edr-1"), pairs)
        self.assertNotIn(("ctr-pg", RelationType.HAS_BASELINE, "base-app"), pairs)

    def test_edr_strips_loopback_preserves_network_scope_and_logs_bad_json(self) -> None:
        node = SecurityNode(
            "h",
            NodeType.HOST,
            ControlLayer.HOST,
            "127.0.1.1",
            {
                "host": "127.0.0.1",
                "ip": "0.0.0.0",
                "private_ip": "::",
                "hostname": "localhost",
                "private_ips": ["127.0.1.1", "10.1.2.3"],
            },
            project_id="p",
        )
        self.assertEqual(_host_identities(node), {"10.1.2.3"})

        with tempfile.TemporaryDirectory() as tmp:
            edr_dir = Path(tmp) / "edr"
            edr_dir.mkdir()
            (edr_dir / "good.json").write_text(
                json.dumps(
                    {
                        "provider": "wazuh",
                        "agents": [
                            {
                                "agent_id": "ag-1",
                                "name": "node-prod-1",
                                "host": "127.0.1.1",
                                "ip": "127.0.0.1",
                                "network_scope": "",
                            }
                        ],
                    }
                ),
                encoding="utf-8",
            )
            (edr_dir / "bad.json").write_text("{invalid json", encoding="utf-8")
            cfg = _src("src-edr", ControlLayer.EDR, "wazuh", str(edr_dir), {"network_scope": "vpc-prod"})
            with self.assertLogs("wallfacer.collectors.edr", level="WARNING") as cm:
                nodes, _ = EdrCollector().collect(cfg, project_id="p")
            self.assertTrue(any("bad.json" in line for line in cm.output))
            ag = next(n for n in nodes if n.node_id == "ag-1")
            self.assertEqual(ag.attributes["host"], "node-prod-1")
            self.assertEqual(ag.attributes["network_scope"], "vpc-prod")
            self.assertNotIn("ip", ag.attributes)


class Round27BaselineAndConfinementTests(unittest.TestCase):
    def test_baseline_propagates_scope_deduplicates_cves_and_misconfigs_and_skips_nondict(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bdir = Path(tmp) / "baseline"
            bdir.mkdir()
            (bdir / "array.json").write_text("[]", encoding="utf-8")
            (bdir / "trivy.json").write_text(
                json.dumps(
                    {
                        "ArtifactName": "app:1.0",
                        "Results": [
                            {
                                "Target": "Dockerfile",
                                "Class": "config",
                                "Type": "dockerfile",
                                "Vulnerabilities": [
                                    {"VulnerabilityID": "CVE-2023-44487", "PkgName": "golang.org/x/net", "Severity": "HIGH"},
                                    {"VulnerabilityID": "CVE-2023-44487", "PkgName": "nghttp2", "Severity": "HIGH"},
                                ],
                                "Misconfigurations": [
                                    {"ID": "DS002", "Status": "FAIL", "Severity": "HIGH", "Title": "Root user"},
                                ],
                            },
                            {
                                "Target": "test/Dockerfile",
                                "Class": "config",
                                "Type": "dockerfile",
                                "Misconfigurations": [
                                    {"ID": "DS002", "Status": "PASS", "Severity": "HIGH", "Title": "Root user"},
                                ],
                            },
                        ],
                    }
                ),
                encoding="utf-8",
            )
            cfg = _src("src-base", ControlLayer.HOST, "trivy", str(bdir), {"network_scope": "staging"})
            nodes, _ = BaselineCollector().collect(cfg, project_id="p")
            vulns = [n for n in nodes if n.node_type == NodeType.VULNERABILITY]
            controls = [n for n in nodes if n.node_type == NodeType.BASELINE_CONTROL]
            self.assertEqual(len(vulns), 2)
            self.assertEqual({v.attributes["pkg"] for v in vulns}, {"golang.org/x/net", "nghttp2"})
            self.assertTrue(all(v.attributes.get("network_scope") == "staging" for v in vulns))
            self.assertEqual(len(controls), 2)
            self.assertEqual({c.attributes["status"] for c in controls}, {"failed", "passed"})
            self.assertTrue(all(c.attributes.get("network_scope") == "staging" for c in controls))

    def test_offline_collectors_skip_escaping_symlinks_and_nondict_cloud_json(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            secret = root / "outside.conf"
            secret.write_text("server { listen 80; location /secret { proxy_pass http://127.0.0.1:9999; } }\n", encoding="utf-8")
            secret_json = root / "outside.json"
            secret_json.write_text(json.dumps({"agents": [{"agent_id": "leaked"}]}), encoding="utf-8")

            snap = root / "snap"
            snap.mkdir()
            os.symlink(secret, snap / "escape.conf")
            os.symlink(secret_json, snap / "escape.json")
            (snap / "scalar.json").write_text('"just-a-string"', encoding="utf-8")
            (snap / "array.json").write_text('[123, null]', encoding="utf-8")

            n_nodes, _ = NginxProxyCollector().collect(_src("nx", ControlLayer.CLOUD, "nginx", str(snap)), project_id="p")
            self.assertEqual(n_nodes, [])
            e_nodes, _ = EdrCollector().collect(_src("edr", ControlLayer.EDR, "edr", str(snap)), project_id="p")
            self.assertEqual(e_nodes, [])
            c_nodes, _ = CloudCollector().collect(_src("cld", ControlLayer.CLOUD, "json", str(snap)), project_id="p")
            self.assertEqual(c_nodes, [])
            b_nodes, _ = BaselineCollector().collect(_src("bas", ControlLayer.HOST, "trivy", str(snap)), project_id="p")
            self.assertEqual(b_nodes, [])


if __name__ == "__main__":
    unittest.main()
