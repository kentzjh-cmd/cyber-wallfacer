"""Regression tests for pstack Round 16: SARIF, vulns, planner, CLI & MCP schema."""

from __future__ import annotations

import io
import unittest
from contextlib import redirect_stderr, redirect_stdout
from types import SimpleNamespace

from wallfacer.agentcore import LiteralSecretRedactor
from wallfacer.cli.commands import agent as agent_cmd
from wallfacer.cli.mcp.stateful_tools import STATEFUL_TOOL_DEFINITIONS
from wallfacer.cli.sarif import chains_to_sarif
from wallfacer.closure.planner import rank_choke_points
from wallfacer.graph import SecurityGraph
from wallfacer.models import (
    AttackChain,
    ChainStatus,
    ControlGate,
    ControlLayer,
    Evidence,
    ExploitHypothesis,
    GateVerdict,
    ImpactLevel,
    KillChainStage,
    NodeType,
    SecurityNode,
    VulnType,
)
from wallfacer.vulns import classify_vuln_type
from wallfacer.workspace import WorkspaceStatus


class PstackRound16Tests(unittest.TestCase):
    """Verify Round 16 fixes stay clean and regression-free."""

    def test_sarif_omits_physical_location_for_http_entries_and_accepts_redactor(self) -> None:
        status = WorkspaceStatus(
            project_id="demo",
            workspace_name="Demo",
            source_statuses={},
            node_count=1,
            edge_count=0,
            unaligned_node_ids=(),
            chain_counts_by_status={},
        )
        chain = AttackChain(
            chain_id="demo:c1",
            project_id="demo",
            target_node_id="ep:get:/admin",
            path_node_ids=("ep:get:/admin",),
            gates=(
                ControlGate(
                    gate_id="waf",
                    stage=KillChainStage.INITIAL_ACCESS,
                    layer=ControlLayer.WAF,
                    description="WAF rule bypassed",
                    verdict=GateVerdict.BYPASSED,
                    evidences=(
                        Evidence(
                            source="waf",
                            location="waf:rule-99",
                            summary="Bypassed token=MY_SUPER_SECRET_VALUE",
                        ),
                    ),
                ),
            ),
            exploit_hypothesis=ExploitHypothesis(
                entry_point="GET /admin?token=MY_SUPER_SECRET_VALUE",
                vuln_type="AUTH_BYPASS",
                vector="HTTP entrypoint without file evidence",
            ),
            impact_level=ImpactLevel.HIGH,
            status=ChainStatus.EXPLOITABLE,
        )
        obs = SecurityNode(
            node_id="obs:stateful:1",
            node_type=NodeType.RUNTIME_OBSERVATION,
            layer=ControlLayer.CODE,
            name="Observed auth flaw",
            project_id="demo",
            attributes={
                "evidence_grade": "observed",
                "vuln_type": "IDOR",
                "entry_point": "http://127.0.0.1:8080/api/items",
            },
        )
        redactor = LiteralSecretRedactor(["MY_SUPER_SECRET_VALUE"])
        sarif = chains_to_sarif(status, [chain], runtime_observations=[obs], redactor=redactor)

        results = sarif["runs"][0]["results"]
        self.assertEqual(len(results), 2)
        for res in results:
            loc = res["locations"][0]
            self.assertNotIn("physicalLocation", loc)
            self.assertIn("logicalLocations", loc)
        self.assertNotIn("MY_SUPER_SECRET_VALUE", str(sarif))

    def test_vulns_prefers_specific_multi_word_phrases_over_generic_words(self) -> None:
        cls_sql_cmd, _ = classify_vuln_type("custom.sql-command-injection", "executes sql command")
        self.assertEqual(cls_sql_cmd, VulnType.CMD_INJECTION.value)

        cls_sql_only, _ = classify_vuln_type("custom.sql-helper", "raw sql query builder")
        self.assertEqual(cls_sql_only, VulnType.SQLI.value)

        cls_cmd_only, _ = classify_vuln_type("custom.command-helper", "command runner")
        self.assertEqual(cls_cmd_only, VulnType.CMD_INJECTION.value)

    def test_mcp_record_stateful_finding_exposes_verdict_schema(self) -> None:
        tool_def = next(
            d for d in STATEFUL_TOOL_DEFINITIONS if d["name"] == "wallfacer_record_stateful_finding"
        )
        verdict_prop = tool_def["inputSchema"]["properties"]["verdict"]
        self.assertEqual(verdict_prop["enum"], ["confirmed", "refuted"])
        self.assertEqual(verdict_prop["default"], "confirmed")

    def test_agent_cmd_exports_and_warns_on_write_with_dry_run(self) -> None:
        self.assertIn("handle_gate", agent_cmd.__all__)
        self.assertIn("handle_onboard", agent_cmd.__all__)

        stderr_buf = io.StringIO()
        stdout_buf = io.StringIO()
        args = SimpleNamespace(
            dir="examples/orders-benchmark",
            write=True,
            dry_run=True,
            project_id="",
            name="",
            waf_url="",
            target_url="",
            waf_host_header="",
            edr_url="",
            edr_indexer_url="",
            json=True,
            format="json",
        )
        with redirect_stderr(stderr_buf), redirect_stdout(stdout_buf):
            rc = agent_cmd.handle_discover(SimpleNamespace(), args)
        self.assertEqual(rc, 0)
        self.assertIn("--dry-run overrides --write", stderr_buf.getvalue())

    def test_rank_choke_points_resolves_nodes_per_chain_project(self) -> None:
        store = SecurityGraph()
        ep_b = SecurityNode(
            node_id="ep:b:admin",
            node_type=NodeType.CODE_ENDPOINT,
            layer=ControlLayer.CODE,
            name="Admin Endpoint B",
            project_id="proj-b",
            attributes={"auth_required": True, "path": "/admin"},
        )
        store.upsert_node(ep_b)
        chain_a = AttackChain(
            chain_id="proj-a:c1",
            project_id="proj-a",
            target_node_id="sink:a:1",
            path_node_ids=("ep:a:public", "sink:a:1"),
            gates=(),
            impact_level=ImpactLevel.MEDIUM,
            status=ChainStatus.EXPLOITABLE,
        )
        chain_b = AttackChain(
            chain_id="proj-b:c1",
            project_id="proj-b",
            target_node_id="sink:b:1",
            path_node_ids=("ep:b:admin", "sink:b:1"),
            gates=(),
            impact_level=ImpactLevel.CRITICAL,
            status=ChainStatus.EXPLOITABLE,
        )
        recs = rank_choke_points([chain_a, chain_b], store=store, top_n=5)
        rec_b = next(r for r in recs if r.node_id == "ep:b:admin")
        self.assertEqual(rec_b.name, "Admin Endpoint B")
        self.assertEqual(rec_b.recommended_action, "code_patch")


if __name__ == "__main__":
    unittest.main()
