"""Live Neo4j 5 Community integration tests (executed in CI when NEO4J_URI is set)."""

from __future__ import annotations

import os
import unittest
import uuid
from pathlib import Path

from wallfacer.closure import MinimalCostClosurePlanner
from wallfacer.deduction import WallbreakerDeductionEngine
from wallfacer.graph import DeterministicEntityAligner, Neo4jGraphStore
from wallfacer.models import ChainStatus, KillChainStage, WorkspaceConfig
from wallfacer.sandbox import LocalRuleSandbox
from wallfacer.workspace import LocalWorkspaceManager

_BENCHMARK_DIR = Path(__file__).resolve().parent.parent / "examples" / "orders-benchmark"


@unittest.skipUnless(os.environ.get("NEO4J_URI"), "NEO4J_URI not set")
class Neo4jLiveIntegrationTests(unittest.TestCase):
    def test_live_neo4j_five_layer_pipeline_and_cleanup(self) -> None:
        uri = os.environ["NEO4J_URI"]
        user = os.environ.get("NEO4J_USER", "neo4j")
        password = os.environ["NEO4J_PASSWORD"]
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

        store = Neo4jGraphStore.from_uri(uri=uri, user=user, password=password)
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
                proof = planner.close_chain(chain, options[0], sandbox)
                self.assertTrue(proof.closed)
                store.save_chain(chain)

            persisted = store.list_chains(project_id=project_id)
            self.assertEqual(len(persisted), 3)
            statuses = {c.chain_id: c.status for c in persisted}
            self.assertEqual(statuses[f"{project_id}:sink-diag-cmd:pruned-p1"], ChainStatus.MITIGATED)
            self.assertEqual(statuses[f"{project_id}:sink-sqli-orders:1"], ChainStatus.CLOSED)
            self.assertEqual(statuses[f"{project_id}:sink-sqli-orders:2"], ChainStatus.CLOSED)
        finally:
            store._run("MATCH (n {project_id: $pid}) DETACH DELETE n", pid=project_id)
            store.close()


if __name__ == "__main__":
    unittest.main()
