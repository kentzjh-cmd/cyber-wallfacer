"""Unit tests for Neo4jGraphStore using an in-process mock Neo4j driver."""

from __future__ import annotations

import json
import sys
import types
import unittest
from typing import Any

from wallfacer.graph import Neo4jConfig, Neo4jGraphStore, resolve_neo4j_config
from wallfacer.graph.neo4j_store import deserialize_chain, serialize_chain
from wallfacer.models import (
    AnchorMode,
    AttackChain,
    ChainStatus,
    ControlGate,
    ControlLayer,
    DetectionCoverage,
    EdgeOrigin,
    EpistemicState,
    Evidence,
    GateApplicability,
    GateVerdict,
    KillChainStage,
    NodeType,
    RelationType,
    SecurityEdge,
    SecurityNode,
)


class _FakeResult:
    def __init__(self, rows: list[dict[str, Any]]) -> None:
        self._rows = rows

    def data(self) -> list[dict[str, Any]]:
        return list(self._rows)


class _FakeSession:
    def __init__(self, state: _FakeNeo4jDriver) -> None:
        self._state = state

    def __enter__(self) -> _FakeSession:
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        return None

    def execute_write(self, fn: Any) -> Any:
        return fn(self)

    def run(self, query: str, parameters: dict[str, Any] | None = None) -> _FakeResult:
        params = dict(parameters or {})
        self._state.executed.append((query, params))

        if query.strip() == "RETURN 1 AS ok":
            return _FakeResult([{"ok": 1}])

        if "UNWIND $scoped_ids AS sid MATCH (n:SecurityNode {scoped_id: sid})" in query:
            rows = []
            for sid in params["scoped_ids"]:
                for node in self._state.nodes.values():
                    if node.get("scoped_id", f"{node['project_id']}:{node['node_id']}") == sid:
                        rows.append(
                            {
                                "scoped_id": sid,
                                "attributes_json": node.get("attributes_json"),
                                "attr_owners_json": node.get("attr_owners_json"),
                                "evidence_json": node.get("evidence_json"),
                            }
                        )
            return _FakeResult(rows)

        if "UNWIND $rows AS row MERGE (n:SecurityNode" in query:
            for row in params["rows"]:
                key = (row["project_id"], row["node_id"])
                self._state.nodes[key] = {
                    "scoped_id": row["scoped_id"],
                    "project_id": row["project_id"],
                    "node_id": row["node_id"],
                    "name": row["name"],
                    "node_type": row["node_type"],
                    "layer": row["layer"],
                    "attributes_json": row["attributes_json"],
                    "attr_owners_json": row.get("attr_owners_json"),
                    "evidence_json": row.get("evidence_json"),
                }
            return _FakeResult([])

        if "UNWIND $rows AS row MATCH (a:SecurityNode" in query:
            rel_type = query.split("MERGE (a)-[r:", 1)[1].split(" ", 1)[0]
            for row in params["rows"]:
                key = (row["project_id"], row["source_id"], row["target_id"], rel_type)
                self._state.edges[key] = {
                    "project_id": row["project_id"],
                    "source_id": row["source_id"],
                    "target_id": row["target_id"],
                    "relation": rel_type,
                    "origin": row["origin"],
                    "confidence": row["confidence"],
                    "evidence_json": row["evidence_json"],
                    "requires_all_json": row.get("requires_all_json"),
                }
            return _FakeResult([])

        if "MERGE (n:SecurityNode {scoped_id: $scoped_id})" in query:
            key = (params["project_id"], params["node_id"])
            self._state.nodes[key] = {
                "scoped_id": params["scoped_id"],
                "project_id": params["project_id"],
                "node_id": params["node_id"],
                "name": params["name"],
                "node_type": params["node_type"],
                "layer": params["layer"],
                "attributes_json": params["attributes_json"],
                "attr_owners_json": params.get("attr_owners_json"),
                "evidence_json": params.get("evidence_json"),
            }
            return _FakeResult([])

        if "MERGE (a)-[r:" in query:
            rel_type = query.split("MERGE (a)-[r:", 1)[1].split(" ", 1)[0]
            key = (params["project_id"], params["source_id"], params["target_id"], rel_type)
            self._state.edges[key] = {
                "project_id": params["project_id"],
                "source_id": params["source_id"],
                "target_id": params["target_id"],
                "relation": rel_type,
                "origin": params["origin"],
                "confidence": params["confidence"],
                "evidence_json": params["evidence_json"],
                "requires_all_json": params.get("requires_all_json"),
            }
            return _FakeResult([])

        if "MATCH (n:SecurityNode {project_id: $project_id, node_id: $node_id})" in query:
            node = self._state.nodes.get((params["project_id"], params["node_id"]))
            return _FakeResult([node] if node else [])

        if "MATCH (n:SecurityNode {project_id: $project_id}) RETURN n.node_id" in query:
            rows = [
                n for (pid, _), n in self._state.nodes.items() if pid == params["project_id"]
            ]
            return _FakeResult(rows)

        if "MATCH (s:SecurityNode {project_id: $project_id})-[r {project_id: $project_id}]->(t:SecurityNode {project_id: $project_id}) RETURN s.node_id" in query:
            rows = [
                e for (pid, _, _, _), e in self._state.edges.items() if pid == params["project_id"]
            ]
            return _FakeResult(rows)

        if "node_id: $target_id}) RETURN s.node_id AS source_id" in query:
            rows = [
                e
                for (pid, _, tid, _), e in self._state.edges.items()
                if pid == params["project_id"] and tid == params["target_id"]
            ]
            return _FakeResult(rows)

        if "node_id: $source_id})-[r" in query:
            rows = [
                e
                for (pid, sid, _, _), e in self._state.edges.items()
                if pid == params["project_id"] and sid == params["source_id"]
            ]
            return _FakeResult(rows)

        if "AS path_node_ids" in query:
            return _FakeResult(self._state.canned_backward_paths)

        if "WHERE n.node_id <> $anchor_id" in query:
            return _FakeResult(self._state.canned_blast_nodes)

        if "MERGE (c:AttackChain" in query:
            self._state.chains[(params["project_id"], params["chain_id"])] = params["payload_json"]
            return _FakeResult([])

        if "MATCH (c:AttackChain {project_id: $project_id, chain_id: $chain_id}) WITH c DETACH DELETE c" in query:
            key = (params["project_id"], params["chain_id"])
            if key in self._state.chains:
                del self._state.chains[key]
                return _FakeResult([{"deleted_count": 1}])
            return _FakeResult([])

        if "MATCH (c:AttackChain {project_id: $project_id, chain_id: $chain_id})" in query:
            raw = self._state.chains.get((params["project_id"], params["chain_id"]))
            return _FakeResult([{"payload_json": raw}] if raw else [])

        if "MATCH (c:AttackChain {project_id: $project_id}) RETURN c.payload_json" in query:
            rows = [
                {"payload_json": raw}
                for (pid, _), raw in self._state.chains.items()
                if pid == params["project_id"]
            ]
            return _FakeResult(rows)

        if "WHERE (n:SecurityNode OR n:AttackChain) AND n.project_id = $project_id" in query:
            pid = params["project_id"]
            node_keys = [k for k in self._state.nodes if k[0] == pid]
            edge_keys = [k for k in self._state.edges if k[0] == pid]
            chain_keys = [k for k in self._state.chains if k[0] == pid]
            for k in node_keys:
                del self._state.nodes[k]
            for k in edge_keys:
                del self._state.edges[k]
            for k in chain_keys:
                del self._state.chains[k]
            total = len(node_keys) + len(chain_keys)
            return _FakeResult([{"deleted_count": total}] if total else [])

        if "MATCH (n:SecurityNode {project_id: $project_id}) RETURN count(n) AS cnt" in query:
            cnt = sum(1 for (pid, _) in self._state.nodes if pid == params["project_id"])
            return _FakeResult([{"cnt": cnt}])

        if "RETURN count(r) AS cnt" in query:
            cnt = sum(1 for (pid, _, _, _) in self._state.edges if pid == params["project_id"])
            return _FakeResult([{"cnt": cnt}])

        if "MATCH (c:AttackChain {project_id: $project_id}) RETURN count(c) AS cnt" in query:
            cnt = sum(1 for (pid, _) in self._state.chains if pid == params["project_id"])
            return _FakeResult([{"cnt": cnt}])

        return _FakeResult([])


class _FakeNeo4jDriver:
    def __init__(self) -> None:
        self.executed: list[tuple[str, dict[str, Any]]] = []
        self.nodes: dict[tuple[str, str], dict[str, Any]] = {}
        self.edges: dict[tuple[str, str, str, str], dict[str, Any]] = {}
        self.chains: dict[tuple[str, str], str] = {}
        self.canned_backward_paths: list[dict[str, Any]] = []
        self.canned_blast_nodes: list[dict[str, Any]] = []
        self.closed = False

    def session(self, database: str = "neo4j") -> _FakeSession:
        return _FakeSession(self)

    def close(self) -> None:
        self.closed = True


class Neo4jGraphStoreTests(unittest.TestCase):
    def test_crud_constraints_queries_and_chains(self) -> None:
        driver = _FakeNeo4jDriver()
        with Neo4jGraphStore(driver) as store:
            store.ensure_constraints()
            self.assertEqual(len(driver.executed), 4)
            self.assertIn("REQUIRE n.scoped_id IS UNIQUE", driver.executed[0][0])
            self.assertIn("REQUIRE c.scoped_id IS UNIQUE", driver.executed[1][0])
            self.assertIn("wallfacer_node_project_node_idx", driver.executed[2][0])
            self.assertIn("wallfacer_chain_project_chain_idx", driver.executed[3][0])

            ep = SecurityNode(
                node_id="ep-1",
                node_type=NodeType.CODE_ENDPOINT,
                layer=ControlLayer.CODE,
                name="/orders",
                attributes={"path": "/orders"},
                project_id="proj-1",
            )
            sink = SecurityNode(
                node_id="sink-1",
                node_type=NodeType.CODE_SINK,
                layer=ControlLayer.CODE,
                name="cursor.execute",
                project_id="proj-1",
            )
            store.upsert_node(ep)
            self.assertIn("MERGE (n:SecurityNode {scoped_id: $scoped_id})", driver.executed[-1][0])
            self.assertIn("SET n:CODE_ENDPOINT", driver.executed[-1][0])
            self.assertEqual(driver.executed[-1][1]["scoped_id"], "proj-1:ep-1")
            store.upsert_node(sink)
            self.assertEqual(store.get_node("ep-1", project_id="proj-1").name, "/orders")  # type: ignore[union-attr]

            edge = SecurityEdge(
                source_id="ep-1",
                target_id="sink-1",
                relation=RelationType.CALLS,
                evidence=(Evidence("ast", "app.py:10", "calls sink"),),
                origin=EdgeOrigin.DETERMINISTIC,
                confidence=1.0,
                project_id="proj-1",
            )
            store.upsert_edge(edge)
            self.assertEqual(len(store.incoming("sink-1", project_id="proj-1")), 1)
            self.assertEqual(len(store.outgoing("ep-1", project_id="proj-1")), 1)
            self.assertEqual(len(store.list_edges(project_id="proj-1")), 1)

            driver.canned_backward_paths = [{"path_node_ids": ["ep-1", "sink-1"]}]
            self.assertEqual(
                store.find_backward_paths("sink-1", project_id="proj-1", min_confidence=0.75),
                [["ep-1", "sink-1"]],
            )
            backward_query, backward_params = driver.executed[-1]
            self.assertIn("EXISTS {", backward_query)
            self.assertIn("NOT prev IN nodes(p)", backward_query)
            self.assertIn("nodes(p)[i + 1..]", backward_query)
            self.assertIn("coalesce(rel.review_status, '') <> 'refuted'", backward_query)
            self.assertIn("coalesce(inRel.review_status, '') <> 'refuted'", backward_query)
            self.assertEqual(backward_params["max_depth"], 8)

            driver.canned_blast_nodes = [
                {
                    "node_id": "rds-1",
                    "node_type": NodeType.CROWN_JEWEL.value,
                    "layer": ControlLayer.CLOUD.value,
                    "name": "prod-rds",
                    "attributes_json": json.dumps({"tier": "critical"}),
                    "project_id": "proj-1",
                }
            ]
            blast = store.find_blast_radius("sink-1", project_id="proj-1")
            self.assertEqual([n.node_id for n in blast], ["rds-1"])

            chain = AttackChain(
                chain_id="chain-1",
                target_node_id="sink-1",
                path_node_ids=["ep-1", "sink-1"],
                gates=[
                    ControlGate(
                        gate_id="g1",
                        layer=ControlLayer.CODE,
                        stage=KillChainStage.INITIAL_ACCESS,
                        description="No auth",
                        verdict=GateVerdict.BYPASSED,
                        evidences=[Evidence("ast", "app.py:10", "open")],
                    )
                ],
                status=ChainStatus.EXPLOITABLE,
                project_id="proj-1",
            )
            store.save_chain(chain)
            chain_query, chain_params = driver.executed[-1]
            self.assertIn("c.payload_json = $payload_json", chain_query)
            self.assertIn("c.anchor_node_id = $anchor_node_id", chain_query)
            self.assertIn("MERGE (c)-[:TARGETS", chain_query)
            self.assertEqual(chain_params["scoped_id"], "proj-1:chain-1")
            loaded = store.get_chain("chain-1", project_id="proj-1")
            self.assertIsNotNone(loaded)
            assert loaded is not None
            self.assertEqual(loaded.status, ChainStatus.EXPLOITABLE)
            self.assertEqual(len(store.list_chains("proj-1")), 1)

            stats = store.get_project_stats("proj-1")
            self.assertEqual(stats, {"node_count": 2, "edge_count": 1, "chain_count": 1})

            self.assertTrue(store.delete_chain("chain-1", project_id="proj-1"))
            self.assertFalse(store.delete_chain("chain-1", project_id="proj-1"))
            self.assertEqual(store.clear_project("proj-1"), 2)
            self.assertEqual(store.get_project_stats("proj-1"), {"node_count": 0, "edge_count": 0, "chain_count": 0})
        self.assertTrue(driver.closed)

    def test_batch_upserts_and_validation(self) -> None:
        driver = _FakeNeo4jDriver()
        store = Neo4jGraphStore(driver)
        self.assertEqual(store.upsert_nodes_batch([]), 0)
        self.assertEqual(store.upsert_edges_batch([]), 0)
        self.assertEqual(driver.executed, [])

        nodes = [
            SecurityNode("ep-1", NodeType.CODE_ENDPOINT, ControlLayer.CODE, "/a", project_id="p1"),
            SecurityNode("ep-2", NodeType.CODE_ENDPOINT, ControlLayer.CODE, "/b", project_id="p1"),
            SecurityNode("sink-1", NodeType.CODE_SINK, ControlLayer.CODE, "exec", project_id="p1"),
        ]
        self.assertEqual(store.upsert_nodes_batch(nodes), 3)
        # one read (merge base) + one grouped write per node label
        self.assertEqual(len(driver.executed), 3)
        self.assertEqual(len(store.list_nodes("p1")), 3)

        edges = [
            SecurityEdge("ep-1", "sink-1", RelationType.CALLS, project_id="p1"),
            SecurityEdge("ep-2", "sink-1", RelationType.CALLS, project_id="p1"),
            SecurityEdge("ep-1", "ep-2", RelationType.EXPOSES, project_id="p1"),
        ]
        self.assertEqual(store.upsert_edges_batch(edges), 3)
        self.assertEqual(len(store.list_edges("p1")), 3)

        with self.assertRaises(ValueError):
            store.upsert_edges_batch(
                [SecurityEdge("ep-1", "sink-1", "CALLS}]->(x) DETACH DELETE x //", project_id="p1")]
            )

    def test_resolve_neo4j_config_and_from_env(self) -> None:
        cfg = resolve_neo4j_config(
            {
                "NEO4J_URI": "bolt://127.0.0.1:17687",
                "NEO4J_USER": "alice",
                "NEO4J_PASSWORD": "dev_secret_value",
                "NEO4J_DATABASE": "wallfacer",
            }
        )
        self.assertEqual(
            cfg,
            Neo4jConfig(
                uri="bolt://127.0.0.1:17687",
                user="alice",
                password="dev_secret_value",
                database="wallfacer",
            ),
        )

        auth_cfg = resolve_neo4j_config({"NEO4J_AUTH": "custom_user/custom_pass"})
        self.assertEqual(auth_cfg.user, "custom_user")
        self.assertEqual(auth_cfg.password, "custom_pass")

        explicit_user_cfg = resolve_neo4j_config(
            {"NEO4J_USER": "override_user", "NEO4J_AUTH": "ignored/auth_pass"}
        )
        self.assertEqual(explicit_user_cfg.user, "override_user")
        self.assertEqual(explicit_user_cfg.password, "auth_pass")

        none_cfg = resolve_neo4j_config({"NEO4J_AUTH": "none"})
        self.assertIsNone(none_cfg.user)
        self.assertIsNone(none_cfg.password)

        with self.assertRaises(RuntimeError):
            resolve_neo4j_config({})

        class _FailingDriver(_FakeNeo4jDriver):
            def verify_connectivity(self) -> None:
                raise OSError("connection refused")

        failing_driver = _FailingDriver()
        fake_neo4j_mod = types.ModuleType("neo4j")

        class _FakeGraphDatabase:
            @staticmethod
            def driver(uri: str, auth: Any = None) -> _FailingDriver:
                return failing_driver

        fake_neo4j_mod.GraphDatabase = _FakeGraphDatabase  # type: ignore[attr-defined]
        previous = sys.modules.get("neo4j")
        sys.modules["neo4j"] = fake_neo4j_mod
        try:
            with self.assertRaises(RuntimeError) as ctx:
                Neo4jGraphStore.from_env(
                    {"NEO4J_URI": "bolt://127.0.0.1:7687", "NEO4J_PASSWORD": "dev"},
                    verify_connectivity=True,
                )
            self.assertIn("Failed to connect to Neo4j", str(ctx.exception))
            self.assertTrue(failing_driver.closed)
        finally:
            if previous is None:
                sys.modules.pop("neo4j", None)
            else:
                sys.modules["neo4j"] = previous

    def test_rejects_unsafe_labels_relations_and_depth(self) -> None:
        driver = _FakeNeo4jDriver()
        store = Neo4jGraphStore(driver)
        with self.assertRaises(ValueError):
            store.upsert_edge(SecurityEdge("a", "b", "CALLS}]->(x) DETACH DELETE x //"))
        with self.assertRaises(ValueError):
            store.find_backward_paths("sink-1", max_depth=99)
        with self.assertRaises(ValueError):
            store.find_blast_radius("sink-1", max_depth=0)

    def test_node_reads_deserialize_attr_owners_and_evidence_with_raw_ref(self) -> None:
        driver = _FakeNeo4jDriver()
        store = Neo4jGraphStore(driver)
        sink = SecurityNode(
            "sink-1",
            NodeType.CODE_SINK,
            ControlLayer.CODE,
            "exec",
            attributes={"file": "orders/app.py", "line": 10, "review_status": "confirmed"},
            project_id="p1",
            attr_owners={"file": "deterministic", "line": "deterministic", "review_status": "agent"},
            evidence=(
                Evidence(
                    source="code-audit-read",
                    location="orders/app.py:8-12",
                    summary="read snippet",
                    raw_ref="orders/app.py:8-12",
                ),
            ),
        )
        store.upsert_node(sink)

        fetched = store.get_node("sink-1", project_id="p1")
        assert fetched is not None
        self.assertEqual(fetched.attr_owners, sink.attr_owners)
        self.assertEqual(fetched.evidence, sink.evidence)
        self.assertEqual(fetched.evidence[0].raw_ref, "orders/app.py:8-12")

        listed = store.list_nodes("p1")
        self.assertEqual(len(listed), 1)
        self.assertEqual(listed[0].attr_owners, sink.attr_owners)
        self.assertEqual(listed[0].evidence[0].raw_ref, "orders/app.py:8-12")

        driver.canned_blast_nodes = [driver.nodes[("p1", "sink-1")]]
        blast = store.find_blast_radius("ep-1", project_id="p1")
        self.assertEqual(len(blast), 1)
        self.assertEqual(blast[0].attr_owners, sink.attr_owners)
        self.assertEqual(blast[0].evidence[0].raw_ref, "orders/app.py:8-12")

        read_queries = [q for q, _ in driver.executed if "RETURN" in q and "n.node_id AS node_id" in q]
        self.assertEqual(len(read_queries), 3)
        for q in read_queries:
            self.assertIn("n.attr_owners_json AS attr_owners_json", q)
            self.assertIn("n.evidence_json AS evidence_json", q)

    def test_merge_preserves_and_backfills_raw_ref_on_secondary_upsert(self) -> None:
        driver = _FakeNeo4jDriver()
        store = Neo4jGraphStore(driver)
        first = SecurityNode(
            "sink-1",
            NodeType.CODE_SINK,
            ControlLayer.CODE,
            "exec",
            attributes={"file": "orders/app.py"},
            project_id="p1",
            evidence=(
                Evidence("code-audit-read", "orders/app.py:1-5", "read", raw_ref="orders/app.py:1-5"),
                Evidence("sarif", "orders/app.py:3", "sql"),
            ),
        )
        store.upsert_node(first)
        second = SecurityNode(
            "sink-1",
            NodeType.CODE_SINK,
            ControlLayer.CODE,
            "exec",
            attributes={"line": 3},
            project_id="p1",
            evidence=(
                Evidence("sarif", "orders/app.py:3", "sql", raw_ref="sarif:0"),
                Evidence("code-audit-agent", "orders/app.py:3", "confirmed", raw_ref="orders/app.py:1-5"),
            ),
        )
        store.upsert_node(second)

        fetched = store.get_node("sink-1", project_id="p1")
        assert fetched is not None
        by_src = {ev.source: ev for ev in fetched.evidence}
        self.assertEqual(by_src["code-audit-read"].raw_ref, "orders/app.py:1-5")
        self.assertEqual(by_src["sarif"].raw_ref, "sarif:0")
        self.assertEqual(by_src["code-audit-agent"].raw_ref, "orders/app.py:1-5")

    def test_upsert_nodes_batch_accumulates_duplicate_scoped_ids(self) -> None:
        driver = _FakeNeo4jDriver()
        store = Neo4jGraphStore(driver)
        first = SecurityNode(
            "sink-dup",
            NodeType.CODE_SINK,
            ControlLayer.CODE,
            "exec",
            attributes={"file": "orders/app.py", "review_status": "confirmed"},
            project_id="p1",
            attr_owners={"file": "deterministic", "review_status": "agent"},
            evidence=(Evidence("code-audit-read", "orders/app.py:1-5", "read", raw_ref="orders/app.py:1-5"),),
        )
        second = SecurityNode(
            "sink-dup",
            NodeType.CODE_SINK,
            ControlLayer.CODE,
            "exec",
            attributes={"file": "orders/app.py", "line": 4, "review_status": "overwritten"},
            project_id="p1",
            attr_owners={"file": "deterministic", "line": "deterministic", "review_status": "deterministic"},
            evidence=(Evidence("sarif", "orders/app.py:4", "sql"),),
        )
        store.upsert_nodes_batch([first, second])
        fetched = store.get_node("sink-dup", project_id="p1")
        assert fetched is not None
        self.assertEqual(fetched.attributes["review_status"], "confirmed")
        self.assertEqual(fetched.attributes["line"], 4)
        self.assertEqual(fetched.attr_owners["review_status"], "agent")
        self.assertEqual(
            {ev.source for ev in fetched.evidence},
            {"code-audit-read", "sarif"},
        )

    def test_requires_all_round_trip_on_edges_and_chains(self) -> None:
        driver = _FakeNeo4jDriver()
        store = Neo4jGraphStore(driver)
        src = SecurityNode("host:10.0.0.5", NodeType.HOST, ControlLayer.HOST, "host-5", project_id="p1")
        dst = SecurityNode("role:deploy", NodeType.IAM_ROLE, ControlLayer.IDENTITY, "deploy", project_id="p1")
        store.upsert_nodes_batch([src, dst])
        edge = SecurityEdge(
            "host:10.0.0.5",
            "role:deploy",
            RelationType.ASSUMES_ROLE,
            project_id="p1",
            requires_all=("credential_exposed", "host:10.0.0.5.privileged=true"),
        )
        store.upsert_edge(edge)
        fetched_edges = store.list_edges(project_id="p1")
        self.assertEqual(len(fetched_edges), 1)
        self.assertEqual(
            fetched_edges[0].requires_all,
            ("credential_exposed", "host:10.0.0.5.privileged=true"),
        )

        # Also test batch edge upsert round-trip
        edge2 = SecurityEdge(
            "role:deploy",
            "host:10.0.0.5",
            RelationType.CAN_ACCESS,
            project_id="p1",
            requires_all=("network_reachable",),
        )
        store.upsert_edges_batch([edge2])
        incoming = store.incoming("host:10.0.0.5", project_id="p1")
        self.assertEqual(len(incoming), 1)
        self.assertEqual(incoming[0].requires_all, ("network_reachable",))

        # Chain gate requires_all round-trip
        gate = ControlGate(
            gate_id="gate-precond-1",
            layer=ControlLayer.IDENTITY,
            stage=KillChainStage.PRIVILEGE_ESCALATION,
            description="Precondition check",
            verdict=GateVerdict.BLOCKED,
            requires_all=("credential_exposed",),
            evidences=[Evidence("edge-precondition", "host:10.0.0.5->role:deploy", "missing")],
        )
        chain = AttackChain(
            chain_id="p1:chain-req",
            target_node_id="role:deploy",
            anchor_node_id="host:10.0.0.5",
            path_node_ids=["host:10.0.0.5", "role:deploy"],
            gates=[gate],
            project_id="p1",
            status=ChainStatus.MITIGATED,
        )
        store.save_chain(chain)
        loaded = store.get_chain("p1:chain-req", project_id="p1")
        assert loaded is not None
        self.assertEqual(loaded.gates[0].requires_all, ("credential_exposed",))

    def test_freshness_degraded_and_scope_round_trip_on_chains(self) -> None:
        driver = _FakeNeo4jDriver()
        store = Neo4jGraphStore(driver)
        gate = ControlGate(
            gate_id="gate-edr-skewed",
            layer=ControlLayer.EDR,
            stage=KillChainStage.LATERAL_MOVEMENT,
            description="EDR block mode on skewed snapshot",
            verdict=GateVerdict.BLOCKED,
            applicability=GateApplicability.APPLICABLE,
            scope="10.0.0.0/24",
            freshness_degraded=True,
            evidences=[Evidence("edr", "edr-policy", "mode=block")],
        )
        self.assertEqual(gate.resolved_epistemic_state, EpistemicState.CONFIGURED)
        self.assertEqual(gate.epistemic_state, EpistemicState.CONFIGURED)
        self.assertFalse(gate.resolved_epistemic_state.allows_prune)

        chain = AttackChain(
            chain_id="p1:chain-skewed",
            target_node_id="sink-1",
            anchor_node_id="sink-1",
            path_node_ids=["ep-1", "sink-1"],
            gates=[gate],
            project_id="p1",
        )
        chain.refresh_status()
        self.assertNotEqual(chain.status, ChainStatus.MITIGATED)
        self.assertFalse(chain.is_blocked)

        store.save_chain(chain)
        loaded = store.get_chain("p1:chain-skewed", project_id="p1")
        assert loaded is not None
        loaded_gate = loaded.gates[0]
        self.assertTrue(loaded_gate.freshness_degraded)
        self.assertEqual(loaded_gate.scope, "10.0.0.0/24")
        self.assertEqual(loaded_gate.resolved_epistemic_state, EpistemicState.CONFIGURED)
        self.assertEqual(loaded_gate.epistemic_state, EpistemicState.CONFIGURED)
        self.assertFalse(loaded_gate.resolved_epistemic_state.allows_prune)
        loaded.refresh_status()
        self.assertNotEqual(loaded.status, ChainStatus.MITIGATED)
        self.assertFalse(loaded.is_blocked)


def _ev(loc: str = "test:1", summary: str = "evidence") -> Evidence:
    return Evidence(source="unit-test", location=loc, summary=summary)


class Neo4jBackwardPathOrderTests(unittest.TestCase):
    """Regression tests for this domain."""

    def test_neo4j_find_backward_paths_is_deterministically_ordered(self) -> None:
        recorded_queries: list[str] = []

        class _FakeResult:
            def __init__(self, rows: list[dict[str, object]]) -> None:
                self._rows = rows

            def data(self) -> list[dict[str, object]]:
                return list(self._rows)

        class _FakeSession:
            def __enter__(self) -> _FakeSession:
                return self

            def __exit__(self, *args: object) -> None:
                return None

            def run(self, query: str, **params: object) -> _FakeResult:
                recorded_queries.append(query)
                return _FakeResult(
                    [
                        {"path_node_ids": ["ep-b", "sink-1"]},
                        {"path_node_ids": ["ep-a", "sink-1"]},
                    ]
                )

        class _FakeDriver:
            def session(self, database: str = "neo4j") -> _FakeSession:
                return _FakeSession()

        store = Neo4jGraphStore(_FakeDriver())
        paths = store.find_backward_paths("sink-1", project_id="proj-b2")
        self.assertEqual(paths, [["ep-a", "sink-1"], ["ep-b", "sink-1"]])
        self.assertTrue(any("ORDER BY plen, path_node_ids" in q for q in recorded_queries))


class Neo4jChainRoundTripTests(unittest.TestCase):
    """Regression tests for this domain."""

    def test_chain_roundtrip_preserves_m14_fields_and_legacy_defaults(self) -> None:
        chain = AttackChain(
            chain_id="proj-b2:cj:db:1",
            target_node_id="db-1",
            anchor_node_id="db-1",
            path_node_ids=["ep-1", "db-1"],
            gates=[
                ControlGate(
                    gate_id="gate-p1-edr",
                    layer=ControlLayer.EDR,
                    stage=KillChainStage.EDR_EVASION,
                    description="blind",
                    verdict=GateVerdict.BYPASSED,
                    applicability=GateApplicability.BLIND,
                    detection_coverage=DetectionCoverage.SILENT,
                    requires_all=("cond-1",),
                    evidences=[Evidence(source="matrix", location="db-1", summary="blind")],
                )
            ],
            project_id="proj-b2",
            anchor_mode=AnchorMode.CROWN_JEWEL,
        )
        chain.refresh_status()

        raw = serialize_chain(chain)
        restored = deserialize_chain(raw)
        self.assertEqual(restored.anchor_mode, AnchorMode.CROWN_JEWEL)
        self.assertEqual(restored.gates[0].applicability, GateApplicability.BLIND)
        self.assertEqual(restored.gates[0].detection_coverage, DetectionCoverage.SILENT)
        self.assertEqual(restored.gates[0].requires_all, ("cond-1",))

        # Legacy payloads missing M14 keys still deserialize with safe defaults.
        legacy_dict = json.loads(raw)
        legacy_dict.pop("anchor_mode", None)
        legacy_dict["gates"][0].pop("applicability", None)
        legacy_dict["gates"][0].pop("detection_coverage", None)
        legacy_restored = deserialize_chain(json.dumps(legacy_dict))
        self.assertEqual(legacy_restored.anchor_mode, AnchorMode.CODE_SINK)
        self.assertEqual(legacy_restored.gates[0].applicability, GateApplicability.APPLICABLE)
        self.assertEqual(legacy_restored.gates[0].detection_coverage, DetectionCoverage.UNKNOWN)

    def test_neo4j_chain_serialization_round_trip_preserves_anchor_and_gate_fields(self) -> None:
        gate = ControlGate(
            gate_id="gate-p1-edr",
            layer=ControlLayer.EDR,
            stage=KillChainStage.EDR_EVASION,
            description="EDR blind to identity abuse",
            verdict=GateVerdict.BYPASSED,
            applicability=GateApplicability.BLIND,
            detection_coverage=DetectionCoverage.SILENT,
            requires_all=("credential_exposed",),
            evidences=[_ev("edr:1", "blind")],
        )
        chain = AttackChain(
            chain_id="p:c1",
            project_id="p",
            target_node_id="role-admin",
            path_node_ids=["role-admin"],
            gates=[gate],
            status=ChainStatus.EXPLOITABLE,
            anchor_mode=AnchorMode.IDENTITY,
        )
        raw = serialize_chain(chain)
        restored = deserialize_chain(raw)
        self.assertEqual(restored.anchor_mode, AnchorMode.IDENTITY)
        self.assertEqual(restored.gates[0].applicability, GateApplicability.BLIND)
        self.assertEqual(restored.gates[0].detection_coverage, DetectionCoverage.SILENT)
        self.assertEqual(restored.gates[0].requires_all, ("credential_exposed",))


class Neo4jScopedIdTests(unittest.TestCase):
    """Regression tests for this domain."""

    def test_neo4j_scoped_id_prevents_colon_tenant_collision_and_uses_execute_write(self) -> None:
        write_calls = 0
        stored_nodes: dict[str, dict[str, Any]] = {}

        class _FakeResult:
            def __init__(self, rows: list[dict[str, Any]]) -> None:
                self._rows = rows

            def data(self) -> list[dict[str, Any]]:
                return list(self._rows)

        class _CountingSession:
            def __enter__(self) -> _CountingSession:
                return self

            def __exit__(self, *args: Any) -> None:
                return None

            def execute_write(self, fn: Any) -> Any:
                nonlocal write_calls
                write_calls += 1
                return fn(self)

            def run(self, query: str, parameters: dict[str, Any] | None = None) -> _FakeResult:
                params = dict(parameters or {})
                if "UNWIND $scoped_ids AS sid MATCH (n:SecurityNode {scoped_id: sid})" in query:
                    rows = []
                    for sid in params["scoped_ids"]:
                        row = stored_nodes.get(sid)
                        if row is not None:
                            rows.append(
                                {
                                    "scoped_id": sid,
                                    "attributes_json": row["attributes_json"],
                                    "attr_owners_json": row["attr_owners_json"],
                                    "evidence_json": row["evidence_json"],
                                }
                            )
                    return _FakeResult(rows)
                if "MERGE (n:SecurityNode {scoped_id: $scoped_id})" in query:
                    stored_nodes[params["scoped_id"]] = dict(params)
                    return _FakeResult([])
                if "MATCH (n:SecurityNode {project_id: $project_id, node_id: $node_id})" in query:
                    matches = [
                        row
                        for row in stored_nodes.values()
                        if row["project_id"] == params["project_id"]
                        and row["node_id"] == params["node_id"]
                    ]
                    return _FakeResult(matches)
                return _FakeResult([])

        class _Driver:
            def session(self, database: str = "neo4j") -> _CountingSession:
                return _CountingSession()

        store = Neo4jGraphStore(_Driver())
        store.upsert_node(
            SecurityNode("c", NodeType.CODE_SINK, ControlLayer.CODE, "sink-ab", project_id="a:b", attributes={"k": 1})
        )
        store.upsert_node(
            SecurityNode("b:c", NodeType.CODE_SINK, ControlLayer.CODE, "sink-a", project_id="a", attributes={"k": 2})
        )
        self.assertEqual(write_calls, 2)
        self.assertEqual(len(stored_nodes), 2)
        n1 = store.get_node("c", project_id="a:b")
        n2 = store.get_node("b:c", project_id="a")
        assert n1 is not None and n2 is not None
        self.assertEqual(n1.name, "sink-ab")
        self.assertEqual(n2.name, "sink-a")


if __name__ == "__main__":
    unittest.main()
