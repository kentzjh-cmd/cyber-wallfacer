"""Live Neo4j 5 Community integration tests (executed in CI or locally when NEO4J_URI is set)."""

from __future__ import annotations

import os
import shutil
import tempfile
import unittest
import uuid
from pathlib import Path

from wallfacer.closure import MinimalCostClosurePlanner
from wallfacer.deduction import WallbreakerDeductionEngine
from wallfacer.graph import DeterministicEntityAligner, Neo4jGraphStore, SecurityGraph
from wallfacer.legacy import AsyncCollaborationCoordinator
from wallfacer.models import (
    AttackChain,
    ChainStatus,
    ControlGate,
    ControlLayer,
    Evidence,
    GateVerdict,
    KillChainStage,
    NodeType,
    RelationType,
    SecurityEdge,
    SecurityNode,
    WorkspaceConfig,
)
from wallfacer.sandbox import LocalRuleSandbox
from wallfacer.web import WorkbenchState
from wallfacer.workspace import LocalWorkspaceManager

_BENCHMARK_DIR = Path(__file__).resolve().parent.parent / "examples" / "orders-benchmark"


@unittest.skipUnless(os.environ.get("NEO4J_URI"), "NEO4J_URI not set")
class Neo4jLiveIntegrationTests(unittest.TestCase):
    def _open_store(self) -> Neo4jGraphStore:
        return Neo4jGraphStore.from_env(verify_connectivity=True)

    def test_live_neo4j_five_layer_pipeline_and_cleanup(self) -> None:
        project_id = f"ci-neo4j-{uuid.uuid4().hex[:8]}"

        manager = LocalWorkspaceManager()
        base_ws = manager.load_workspace(str(_BENCHMARK_DIR))
        ws = WorkspaceConfig(
            project_id=project_id,
            name=base_ws.name,
            root_dir=base_ws.root_dir,
            repo_paths=list(base_ws.repo_paths),
            sources=list(base_ws.sources),
            crown_jewel_ids=list(base_ws.crown_jewel_ids),
        )

        store = self._open_store()
        try:
            store.ensure_constraints()
            status = manager.sync_sources(ws, store=store, persist=False)
            self.assertEqual(status.node_count, 25)

            aligned = DeterministicEntityAligner().align(store, project_id=project_id)
            self.assertGreaterEqual(len(aligned), 6)

            paths = store.find_backward_paths("sink-sqli-orders", project_id=project_id, min_confidence=0.75)
            self.assertEqual(len(paths), 2)

            blast = store.find_blast_radius("sink-sqli-orders", project_id=project_id, min_confidence=0.75)
            self.assertIn("rds-orders-prod", {n.node_id for n in blast})

            chains = WallbreakerDeductionEngine().deduce_all_sinks(store, project_id=project_id)
            self.assertEqual(len(chains), 3)

            sandbox = LocalRuleSandbox(store, project_id=project_id)
            planner = MinimalCostClosurePlanner()
            for chain in chains:
                if chain.status in (ChainStatus.MITIGATED, ChainStatus.CLOSED):
                    continue
                waf_gate = next((g for g in chain.gates if g.stage == KillChainStage.WAF_BYPASS), None)
                if waf_gate is not None:
                    sandbox.verify_gate(chain, waf_gate)
                options = planner.plan_remediations(chain)
                # N2-1: advisory (non-HTTP) remediations such as sg_tighten can
                # never be closed by the HTTP-only benign-control contract, so
                # walk the ranked options until a closable control proves out.
                proof = None
                for option in options:
                    proof = planner.close_chain(chain, option, sandbox)
                    if proof.closed:
                        break
                self.assertIsNotNone(proof)
                assert proof is not None
                self.assertTrue(proof.closed)
                store.save_chain(chain)

            persisted = store.list_chains(project_id=project_id)
            self.assertEqual(len(persisted), 3)
            statuses = {c.chain_id: c.status for c in persisted}
            self.assertEqual(statuses[f"{project_id}:sink-diag-cmd:pruned-p1"], ChainStatus.MITIGATED)
            self.assertEqual(statuses[f"{project_id}:sink-sqli-orders:1"], ChainStatus.CLOSED)
            self.assertEqual(statuses[f"{project_id}:sink-sqli-orders:2"], ChainStatus.CLOSED)

            stats = store.get_project_stats(project_id)
            self.assertEqual(stats["node_count"], 25)
            self.assertEqual(stats["chain_count"], 3)
            self.assertGreater(stats["edge_count"], 0)
        finally:
            deleted = store.clear_project(project_id)
            self.assertGreaterEqual(deleted, 28)
            self.assertEqual(store.get_project_stats(project_id), {"node_count": 0, "edge_count": 0, "chain_count": 0})
            store.close()

    def test_live_neo4j_parity_with_security_graph_cycles_confidence_and_depth(self) -> None:
        project_id = f"ci-parity-{uuid.uuid4().hex[:8]}"
        mem = SecurityGraph()
        neo = self._open_store()
        try:
            neo.ensure_constraints()
            nodes = [
                SecurityNode("low", NodeType.NETWORK_ENTRY, ControlLayer.CLOUD, "low-entry", project_id=project_id),
                SecurityNode("entry", NodeType.INGRESS_ROUTE, ControlLayer.CLOUD, "entry", project_id=project_id),
                SecurityNode("n-a", NodeType.CODE_ENDPOINT, ControlLayer.CODE, "a", project_id=project_id),
                SecurityNode("n-b", NodeType.AUTH_MIDDLEWARE, ControlLayer.CODE, "b", project_id=project_id),
                SecurityNode("target", NodeType.CODE_SINK, ControlLayer.CODE, "sink", project_id=project_id),
            ]
            edges = [
                SecurityEdge("low", "entry", RelationType.ALLOWS_TRAFFIC, confidence=0.2, project_id=project_id),
                SecurityEdge("entry", "target", RelationType.EXPOSES, confidence=1.0, project_id=project_id),
                SecurityEdge("n-a", "n-b", RelationType.CALLS, confidence=0.9, project_id=project_id),
                SecurityEdge("n-b", "n-a", RelationType.CALLS, confidence=0.9, project_id=project_id),
                SecurityEdge("n-a", "target", RelationType.CALLS, confidence=0.9, project_id=project_id),
            ]
            mem.upsert_nodes_batch(nodes)
            mem.upsert_edges_batch(edges)
            neo.upsert_nodes_batch(nodes)
            neo.upsert_edges_batch(edges)

            # Re-upserting an existing scoped_id with a new NodeType must succeed without constraint errors.
            updated = SecurityNode(
                "low",
                NodeType.CLOUD_RESOURCE,
                ControlLayer.CLOUD,
                "upgraded",
                project_id=project_id,
            )
            mem.upsert_node(updated)
            neo.upsert_node(updated)
            loaded = neo.get_node("low", project_id=project_id)
            self.assertIsNotNone(loaded)
            assert loaded is not None
            self.assertEqual(loaded.node_type, NodeType.CLOUD_RESOURCE)

            for max_depth, min_conf in ((2, 0.75), (4, 0.75), (2, 0.1), (4, 0.1)):
                mem_paths = sorted(tuple(p) for p in mem.find_backward_paths("target", project_id=project_id, max_depth=max_depth, min_confidence=min_conf))
                neo_paths = sorted(tuple(p) for p in neo.find_backward_paths("target", project_id=project_id, max_depth=max_depth, min_confidence=min_conf))
                self.assertEqual(neo_paths, mem_paths, msg=f"mismatch for depth={max_depth}, min_conf={min_conf}")
        finally:
            neo.clear_project(project_id)
            neo.close()

    def test_live_neo4j_project_isolation_and_clear_project(self) -> None:
        proj_a = f"ci-iso-a-{uuid.uuid4().hex[:8]}"
        proj_b = f"ci-iso-b-{uuid.uuid4().hex[:8]}"
        store = self._open_store()
        try:
            store.ensure_constraints()
            for pid, label in ((proj_a, "alpha"), (proj_b, "beta")):
                store.upsert_nodes_batch(
                    [
                        SecurityNode("ep-1", NodeType.CODE_ENDPOINT, ControlLayer.CODE, f"ep-{label}", project_id=pid),
                        SecurityNode("sink-1", NodeType.CODE_SINK, ControlLayer.CODE, f"sink-{label}", project_id=pid),
                    ]
                )
                store.upsert_edges_batch(
                    [SecurityEdge("ep-1", "sink-1", RelationType.CALLS, project_id=pid)]
                )
                store.save_chain(
                    AttackChain(
                        chain_id="chain-1",
                        target_node_id="sink-1",
                        path_node_ids=["ep-1", "sink-1"],
                        gates=[
                            ControlGate(
                                gate_id="g1",
                                layer=ControlLayer.CODE,
                                stage=KillChainStage.INITIAL_ACCESS,
                                description=label,
                                verdict=GateVerdict.BYPASSED,
                                evidences=[Evidence("ast", "app.py:1", label)],
                            )
                        ],
                        status=ChainStatus.EXPLOITABLE,
                        project_id=pid,
                    )
                )

            self.assertEqual(store.get_node("ep-1", project_id=proj_a).name, "ep-alpha")  # type: ignore[union-attr]
            self.assertEqual(store.get_node("ep-1", project_id=proj_b).name, "ep-beta")  # type: ignore[union-attr]
            self.assertEqual(len(store.list_edges(proj_a)), 1)
            self.assertEqual(len(store.list_edges(proj_b)), 1)

            store.clear_project(proj_a)
            self.assertEqual(store.get_project_stats(proj_a), {"node_count": 0, "edge_count": 0, "chain_count": 0})
            self.assertEqual(store.get_project_stats(proj_b), {"node_count": 2, "edge_count": 1, "chain_count": 1})
            self.assertEqual(store.get_node("ep-1", project_id=proj_b).name, "ep-beta")  # type: ignore[union-attr]
            self.assertTrue(store.delete_chain("chain-1", project_id=proj_b))
            self.assertEqual(store.list_chains(proj_b), [])
        finally:
            store.clear_project(proj_a)
            store.clear_project(proj_b)
            store.close()

    def test_live_neo4j_web_workbench_and_collaboration(self) -> None:
        project_id = f"ci-web-{uuid.uuid4().hex[:8]}"
        store = self._open_store()
        try:
            store.ensure_constraints()
            with tempfile.TemporaryDirectory() as tmpdir:
                ws_dir = Path(tmpdir) / "ws"
                shutil.copytree(_BENCHMARK_DIR, ws_dir)
                manifest = ws_dir / "wallfacer.yaml"
                manifest.write_text(
                    manifest.read_text(encoding="utf-8").replace(
                        "project_id: orders-benchmark",
                        f"project_id: {project_id}",
                        1,
                    ),
                    encoding="utf-8",
                )

                state = WorkbenchState([str(ws_dir)], store=store)
                self.assertEqual(state.store_backend, "neo4j")

                sync_res = state.sync(project_id)
                self.assertEqual(sync_res["workspace"]["node_count"], 25)
                self.assertEqual(sync_res["workspace"]["unaligned_node_ids"], [])

                ded_res = state.deduce(project_id)
                # Signal-first default (N1-1b): code-sink chains stay intact and
                # confluent high-value corridors are instantiated alongside them.
                deduce_ids = {c["chain_id"] for c in ded_res["chains"]}
                self.assertIn(f"{project_id}:sink-sqli-orders:1", deduce_ids)
                self.assertIn(f"{project_id}:sink-sqli-orders:2", deduce_ids)
                self.assertIn(f"{project_id}:sink-diag-cmd:pruned-p1", deduce_ids)
                self.assertGreater(len(deduce_ids), 3)

                ver_res = state.verify(project_id)
                self.assertGreaterEqual(len(ver_res["verified"]), 2)

                close_res = state.close(project_id)
                self.assertGreaterEqual(len(close_res["proofs"]), 2)
                close_statuses = {c["chain_id"]: c["status"] for c in close_res["chains"]}
                self.assertEqual(
                    close_statuses[f"{project_id}:sink-diag-cmd:pruned-p1"], "mitigated"
                )
                self.assertEqual(
                    close_statuses[f"{project_id}:sink-sqli-orders:1"], "closed"
                )
                self.assertEqual(
                    close_statuses[f"{project_id}:sink-sqli-orders:2"], "closed"
                )

                collab_report = AsyncCollaborationCoordinator(
                    store=store,
                    project_id=project_id,
                    sandbox=LocalRuleSandbox(store, project_id=project_id),
                ).run_sync()
                self.assertGreaterEqual(len(collab_report.chains), 3)
                self.assertGreaterEqual(
                    len(store.list_chains(project_id=project_id)), len(deduce_ids)
                )
        finally:
            store.clear_project(project_id)
            store.close()


if __name__ == "__main__":
    unittest.main()
