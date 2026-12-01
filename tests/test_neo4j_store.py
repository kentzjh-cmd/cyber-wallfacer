"""Unit tests for Neo4jGraphStore using an in-process mock Neo4j driver."""

from __future__ import annotations

import json
import unittest
from typing import Any

from wallfacer.graph import Neo4jGraphStore
from wallfacer.models import (
    AttackChain,
    ChainStatus,
    ControlGate,
    ControlLayer,
    EdgeOrigin,
    Evidence,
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

    def run(self, query: str, parameters: dict[str, Any] | None = None) -> _FakeResult:
        params = dict(parameters or {})
        self._state.executed.append((query, params))

        if "MERGE (n:SecurityNode:" in query:
            key = (params["project_id"], params["node_id"])
            self._state.nodes[key] = {
                "project_id": params["project_id"],
                "node_id": params["node_id"],
                "name": params["name"],
                "node_type": params["node_type"],
                "layer": params["layer"],
                "attributes_json": params["attributes_json"],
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
            }
            return _FakeResult([])

        if "MATCH (n:SecurityNode {project_id: $project_id, node_id: $node_id})" in query:
            node = self._state.nodes.get((params["project_id"], params["node_id"]))
            return _FakeResult([node] if node else [])

        if "MATCH (n:SecurityNode {project_id: $project_id}) RETURN" in query:
            rows = [
                n for (pid, _), n in self._state.nodes.items() if pid == params["project_id"]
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

        if "MATCH (c:AttackChain {project_id: $project_id, chain_id: $chain_id})" in query:
            raw = self._state.chains.get((params["project_id"], params["chain_id"]))
            return _FakeResult([{"payload_json": raw}] if raw else [])

        if "MATCH (c:AttackChain {project_id: $project_id}) RETURN" in query:
            rows = [
                {"payload_json": raw}
                for (pid, _), raw in self._state.chains.items()
                if pid == params["project_id"]
            ]
            return _FakeResult(rows)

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
            self.assertEqual(len(driver.executed), 2)
            self.assertIn("REQUIRE n.scoped_id IS UNIQUE", driver.executed[0][0])
            self.assertIn("REQUIRE c.scoped_id IS UNIQUE", driver.executed[1][0])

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

            driver.canned_backward_paths = [{"path_node_ids": ["ep-1", "sink-1"]}]
            self.assertEqual(
                store.find_backward_paths("sink-1", project_id="proj-1", min_confidence=0.75),
                [["ep-1", "sink-1"]],
            )
            self.assertIn("EXISTS {", driver.executed[-1][0])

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
            self.assertIn("c.payload_json = $payload_json", driver.executed[-1][0])
            self.assertEqual(driver.executed[-1][1]["scoped_id"], "proj-1:chain-1")
            loaded = store.get_chain("chain-1", project_id="proj-1")
            self.assertIsNotNone(loaded)
            assert loaded is not None
            self.assertEqual(loaded.status, ChainStatus.EXPLOITABLE)
            self.assertEqual(len(store.list_chains("proj-1")), 1)
        self.assertTrue(driver.closed)

    def test_rejects_unsafe_labels_relations_and_depth(self) -> None:
        driver = _FakeNeo4jDriver()
        store = Neo4jGraphStore(driver)
        with self.assertRaises(ValueError):
            store.upsert_edge(SecurityEdge("a", "b", "CALLS}]->(x) DETACH DELETE x //"))
        with self.assertRaises(ValueError):
            store.find_backward_paths("sink-1", max_depth=99)
        with self.assertRaises(ValueError):
            store.find_blast_radius("sink-1", max_depth=0)


if __name__ == "__main__":
    unittest.main()
