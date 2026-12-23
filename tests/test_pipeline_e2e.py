"""End-to-end pipeline and CLI tests against the built-in 5-layer benchmark workspace."""

from __future__ import annotations

import contextlib
import io
import json
import unittest
from pathlib import Path

from wallfacer.cli import main as cli_main
from wallfacer.deduction import WallbreakerDeductionEngine
from wallfacer.graph import DeterministicEntityAligner, SecurityGraph
from wallfacer.models import ChainStatus, ConnectorStatus, ImpactLevel, KillChainStage
from wallfacer.workspace import LocalWorkspaceManager

_BENCHMARK_DIR = Path(__file__).resolve().parent.parent / "examples" / "orders-benchmark"


class BenchmarkPipelineE2ETests(unittest.TestCase):
    def test_five_layer_benchmark_sync_align_and_deduce(self) -> None:
        manager = LocalWorkspaceManager()
        ws = manager.load_workspace(str(_BENCHMARK_DIR))

        # Check all 5 sources are healthy without mutating source manifest permanently
        statuses = manager.check_sources(ws, persist=False)
        self.assertEqual(len(statuses), 5)
        self.assertTrue(all(st == ConnectorStatus.CONNECTED for st in statuses.values()))

        graph = SecurityGraph()
        ws_status = manager.sync_sources(ws, store=graph, persist=False)
        self.assertGreaterEqual(ws_status.node_count, 15)

        aligned_edges = DeterministicEntityAligner().align(graph, project_id=ws.project_id)
        self.assertGreaterEqual(len(aligned_edges), 6)

        engine = WallbreakerDeductionEngine()
        chains = engine.deduce_all_sinks(graph, project_id=ws.project_id)
        by_target: dict[str, list] = {}
        for chain in chains:
            by_target.setdefault(chain.target_node_id, []).append(chain)

        # 1. sink-sqli-orders: 2 paths (public WAF NEEDS_SANDBOX_CHECK + VPC bypass EXPLOITABLE)
        sqli_chains = by_target["sink-sqli-orders"]
        self.assertEqual(len(sqli_chains), 2)
        sqli_statuses = {tuple(c.path_node_ids): c.status for c in sqli_chains}
        self.assertEqual(
            sqli_statuses[("net-internet", "waf-orders", "ing-orders", "ep:get:/api/v1/orders/export", "sink-sqli-orders")],
            ChainStatus.NEEDS_SANDBOX_CHECK,
        )
        self.assertEqual(
            sqli_statuses[("net-vpc-bypass", "ep:get:/api/v1/orders/export", "sink-sqli-orders")],
            ChainStatus.EXPLOITABLE,
        )
        for c in sqli_chains:
            self.assertIn("rds-orders-prod", c.blast_radius_node_ids)
            self.assertEqual(c.impact_level, ImpactLevel.CRITICAL)
            self.assertEqual(c.crown_jewel_ids, ["rds-orders-prod"])
            priorities = [g.priority for g in c.ordered_gates()]
            self.assertEqual(priorities, sorted(priorities))

        # 2. sink-diag-cmd: pruned at P1 (low impact + blocking EDR), zero P2/P3 gates evaluated
        diag_chains = by_target["sink-diag-cmd"]
        self.assertEqual(len(diag_chains), 1)
        diag_chain = diag_chains[0]
        self.assertEqual(diag_chain.status, ChainStatus.MITIGATED)
        self.assertEqual(diag_chain.broken_stage, KillChainStage.EDR_EVASION)
        self.assertEqual(diag_chain.impact_level, ImpactLevel.LOW)
        self.assertEqual(diag_chain.crown_jewel_ids, [])
        self.assertTrue(all(g.priority == 1 for g in diag_chain.gates))

    def test_modular_cli_commands_on_benchmark(self) -> None:
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            code = cli_main(["source", "check", "--workspace", str(_BENCHMARK_DIR)])
        self.assertEqual(code, 0)
        check_data = json.loads(buf.getvalue())
        self.assertEqual(len(check_data), 5)

        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            code = cli_main(["run", "--workspace", str(_BENCHMARK_DIR), "--format", "json"])
        self.assertEqual(code, 0)
        report = json.loads(buf.getvalue())
        self.assertEqual(report["workspace"]["project_id"], "orders-benchmark")
        # Signal-first default: code-sink chains stay intact and confluent
        # high-value corridors are instantiated alongside them (N1-1b).
        chain_ids = {c["chain_id"] for c in report["chains"]}
        self.assertIn("orders-benchmark:sink-sqli-orders:1", chain_ids)
        self.assertIn("orders-benchmark:sink-sqli-orders:2", chain_ids)
        self.assertIn("orders-benchmark:sink-diag-cmd:pruned-p1", chain_ids)
        self.assertGreater(len(report["chains"]), 3)

        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            code = cli_main(["run", "--workspace", str(_BENCHMARK_DIR), "--format", "markdown"])
        self.assertEqual(code, 0)
        md = buf.getvalue()
        self.assertIn("orders-benchmark", md)
        self.assertIn("exploitable", md)
        self.assertIn("mitigated", md)

    def test_cli_verify_close_and_run_full_loop(self) -> None:
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            code = cli_main(["verify", "--workspace", str(_BENCHMARK_DIR), "--format", "json"])
        self.assertEqual(code, 0)
        verified = json.loads(buf.getvalue())
        ver_statuses = {c["chain_id"]: c["status"] for c in verified["chains"]}
        self.assertEqual(ver_statuses["orders-benchmark:sink-sqli-orders:2"], "exploitable")

        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            code = cli_main(
                ["close", "--workspace", str(_BENCHMARK_DIR), "--apply-sandbox", "--format", "json"]
            )
        self.assertEqual(code, 0)
        closed = json.loads(buf.getvalue())
        cls_statuses = {c["chain_id"]: c["status"] for c in closed["chains"]}
        self.assertEqual(cls_statuses["orders-benchmark:sink-sqli-orders:1"], "closed")
        self.assertEqual(cls_statuses["orders-benchmark:sink-sqli-orders:2"], "closed")

        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            code = cli_main(
                ["run", "--workspace", str(_BENCHMARK_DIR), "--verify", "--close", "--format", "json"]
            )
        self.assertEqual(code, 0)
        full = json.loads(buf.getvalue())
        # Signal-first default closes the confluent corridor chains as well.
        self.assertGreaterEqual(full["workspace"]["chain_counts_by_status"].get("closed", 0), 2)
        self.assertEqual(full["workspace"]["chain_counts_by_status"].get("mitigated", 0), 1)


if __name__ == "__main__":
    unittest.main()
