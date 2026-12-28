"""Regression tests for M14-3 MCP exposure (Assume Breach, Choke Points, incremental resume, coverage)."""

from __future__ import annotations

import shutil
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from wallfacer.agentcore import AgentGuardrailError
from wallfacer.cli.mcp_server import TOOL_DEFINITIONS, WallfacerMcpServer
from wallfacer.models import ControlGate, GateVerdict, KillChainStage

REPO_ROOT = Path(__file__).resolve().parents[1]
ORDERS_FIXTURE = REPO_ROOT / "examples" / "orders-benchmark"
K8S_IAM_CI_FIXTURE = REPO_ROOT / "examples" / "k8s-iam-ci-lab"


class _BrokenEvidenceSandbox:
    """Stub sandbox that mutates a gate to BLOCKED without attaching Evidence."""

    supported_stages = (KillChainStage.WAF_BYPASS, KillChainStage.INITIAL_ACCESS)

    def verify_gate(self, chain: object, gate: ControlGate) -> None:
        del chain
        gate.verdict = GateVerdict.BLOCKED
        gate.evidences.clear()


class McpM14Tests(unittest.TestCase):
    """End-to-end 0-Token verification of M14-3 MCP tools and guardrails."""

    def test_tools_list_exposes_m14_3_tools_and_parameters(self) -> None:
        server = WallfacerMcpServer()
        resp = server.handle_message({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
        self.assertIsNotNone(resp)
        assert resp is not None
        tools = {t["name"]: t for t in resp["result"]["tools"]}
        self.assertIn("wallfacer_plan_choke_points", tools)
        self.assertIn("wallfacer_orient", tools)
        self.assertIn("coverage", tools["wallfacer_orient"]["inputSchema"]["properties"]["view"]["enum"])
        run_props = tools["wallfacer_run_pipeline"]["inputSchema"]["properties"]
        for expected in (
            "assume_breach_node_id",
            "include_crown_jewels",
            "resume_run_id",
            "save_run",
            "run_id",
            "include_choke_points",
            "choke_point_top_n",
        ):
            self.assertIn(expected, run_props)
        self.assertEqual(len(tools), len(TOOL_DEFINITIONS))

    def test_assume_breach_pipeline_and_choke_points_on_k8s_iam_ci_lab(self) -> None:
        server = WallfacerMcpServer(allowed_roots=(K8S_IAM_CI_FIXTURE,))
        result = server.call_tool(
            "wallfacer_run_pipeline",
            {
                "workspace": str(K8S_IAM_CI_FIXTURE),
                "assume_breach_node_id": "ci:github-deploy-runner",
                "include_choke_points": True,
                "choke_point_top_n": 3,
            },
        )
        self.assertEqual(result["project_id"], "k8s-iam-ci-lab")
        self.assertEqual(result["assume_breach_node_id"], "ci:github-deploy-runner")
        self.assertGreaterEqual(result["chain_count"], 1)
        chain = result["chains"][0]
        self.assertEqual(chain["anchor_mode"], "assume_breach")
        self.assertEqual(chain["anchor_node_id"], "ci:github-deploy-runner")
        gate_ids = {g["gate_id"] for g in chain["gates"]}
        self.assertIn("gate-p2-identity-pivot", gate_ids)
        precond_gates = [g for g in chain["gates"] if g.get("requires_all")]
        self.assertGreaterEqual(len(precond_gates), 1)

        # Coverage summary is always returned with per-layer node counts.
        cov = result["coverage"]
        self.assertGreater(cov["total_assets"], 0)
        self.assertGreater(cov["covered_assets"], 0)
        self.assertGreater(cov["coverage_ratio"], 0.0)
        self.assertIn("cloud", cov["nodes_by_layer"])

        # Cross-chain choke points are returned and ranked.
        choke_points = result["choke_points"]
        self.assertGreaterEqual(len(choke_points), 1)
        self.assertLessEqual(len(choke_points), 3)
        self.assertGreater(choke_points[0]["cut_ratio"], 0.0)
        self.assertGreater(choke_points[0]["leverage_score"], 0.0)

        # Dedicated wallfacer_plan_choke_points tool matches.
        cp_resp = server.call_tool(
            "wallfacer_plan_choke_points",
            {
                "workspace": str(K8S_IAM_CI_FIXTURE),
                "assume_breach_node_id": "ci:github-deploy-runner",
                "top_n": 3,
            },
        )
        self.assertEqual(cp_resp["project_id"], "k8s-iam-ci-lab")
        self.assertGreaterEqual(cp_resp["active_chain_count"], 1)
        self.assertEqual(
            [cp["node_id"] for cp in cp_resp["choke_points"]],
            [cp["node_id"] for cp in choke_points],
        )

    def test_assume_breach_unknown_node_returns_jsonrpc_tool_error(self) -> None:
        server = WallfacerMcpServer(allowed_roots=(K8S_IAM_CI_FIXTURE,))
        resp = server.handle_message(
            {
                "jsonrpc": "2.0",
                "id": 7,
                "method": "tools/call",
                "params": {
                    "name": "wallfacer_run_pipeline",
                    "arguments": {
                        "workspace": str(K8S_IAM_CI_FIXTURE),
                        "assume_breach_node_id": "nonexistent:node",
                    },
                },
            }
        )
        self.assertIsNotNone(resp)
        assert resp is not None
        self.assertTrue(resp["result"]["isError"])
        self.assertIn("not found", resp["result"]["content"][0]["text"])

    def test_incremental_run_id_resume_reuses_unchanged_and_invalidates_changed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws_dir = Path(tmp) / "orders-copy"
            shutil.copytree(ORDERS_FIXTURE, ws_dir)
            # Add a strict blocking SecRule for REQUEST_BODY so verify=true produces a BLOCKED (refuted) gate intent.
            waf_path = ws_dir / "sources" / "waf" / "coraza.conf"
            waf_text = waf_path.read_text(encoding="utf-8")
            blocking_waf = (
                waf_text
                + "\n"
                + 'SecRule REQUEST_BODY|ARGS "@detectSQLi" '
                + '"id:942999,phase:2,deny,status:403,t:none,t:urlDecodeUni,t:lowercase,'
                + "msg:'Strict SQLi block',tag:'attack-sqli'\"\n"
            )
            waf_path.write_text(blocking_waf, encoding="utf-8")

            server = WallfacerMcpServer(allowed_roots=(ws_dir,))

            # 1. Initial verified run persisted under run_id="mcp-run-1".
            first = server.call_tool(
                "wallfacer_run_pipeline",
                {
                    "workspace": str(ws_dir),
                    "verify": True,
                    "save_run": True,
                    "run_id": "mcp-run-1",
                },
            )
            self.assertEqual(first["run_id"], "mcp-run-1")
            self.assertTrue((ws_dir / "runs" / "mcp-run-1" / "exploration.jsonl").is_file())
            self.assertGreater(first["coverage"]["covered_assets"], 0)

            # 2. Coverage tool with run_id reports reusable gates and no changed assets.
            cov_before = server.call_tool(
                "wallfacer_get_coverage",
                {"workspace": str(ws_dir), "run_id": "mcp-run-1"},
            )
            self.assertEqual(cov_before["run_id"], "mcp-run-1")
            self.assertIn("mcp-run-1", cov_before["available_exploration_runs"])
            self.assertEqual(cov_before["resume"]["changed_assets"], [])
            self.assertGreaterEqual(len(cov_before["resume"]["reusable_gates"]), 1)

            # 3. Resumed run skips the unchanged reusable gate(s) AND preserves
            # the mitigated verdict / status so downstream choke points ignore it.
            resumed = server.call_tool(
                "wallfacer_run_pipeline",
                {
                    "workspace": str(ws_dir),
                    "verify": True,
                    "resume_run_id": "mcp-run-1",
                },
            )
            self.assertIn("resume", resumed)
            self.assertEqual(resumed["resume"]["invalidated_intents"], [])
            self.assertGreaterEqual(len(resumed["resume"]["skipped_reusable_gates"]), 1)
            first_statuses = {c["chain_id"]: c["status"] for c in first["chains"]}
            resumed_statuses = {c["chain_id"]: c["status"] for c in resumed["chains"]}
            self.assertEqual(resumed_statuses, first_statuses)
            self.assertIn("mitigated", resumed_statuses.values())
            for chain_id, gate_id in resumed["resume"]["skipped_reusable_gates"]:
                chain_obj = next(c for c in resumed["chains"] if c["chain_id"] == chain_id)
                gate_obj = next(g for g in chain_obj["gates"] if g["gate_id"] == gate_id)
                self.assertEqual(gate_obj["verdict"], "blocked")
                self.assertGreaterEqual(gate_obj["evidence_count"], 1)

            # 4. Mutate the WAF policy (SecRuleEngine On -> DetectionOnly) -> invalidates prior refutation.
            waf_path.write_text(
                waf_text.replace("SecRuleEngine On", "SecRuleEngine DetectionOnly"),
                encoding="utf-8",
            )
            cov_after = server.call_tool(
                "wallfacer_get_coverage",
                {"workspace": str(ws_dir), "run_id": "mcp-run-1"},
            )
            self.assertGreaterEqual(len(cov_after["resume"]["changed_assets"]), 1)
            self.assertGreaterEqual(len(cov_after["resume"]["invalidated_intents"]), 1)
            self.assertEqual(cov_after["resume"]["reusable_gates"], [])

            resumed_after = server.call_tool(
                "wallfacer_run_pipeline",
                {
                    "workspace": str(ws_dir),
                    "verify": True,
                    "resume_run_id": "mcp-run-1",
                },
            )
            self.assertEqual(resumed_after["resume"]["skipped_reusable_gates"], [])
            self.assertGreaterEqual(len(resumed_after["resume"]["invalidated_intents"]), 1)

    def test_get_coverage_without_run_id_and_rejects_traversal_run_id(self) -> None:
        server = WallfacerMcpServer(allowed_roots=(ORDERS_FIXTURE,))
        cov = server.call_tool(
            "wallfacer_get_coverage",
            {"workspace": str(ORDERS_FIXTURE)},
        )
        self.assertEqual(cov["project_id"], "orders-benchmark")
        self.assertGreater(cov["coverage"]["total_assets"], 0)
        self.assertGreater(cov["coverage"]["covered_assets"], 0)
        self.assertIn("code", cov["coverage"]["nodes_by_layer"])

        with self.assertRaises(ValueError):
            server.call_tool(
                "wallfacer_get_coverage",
                {"workspace": str(ORDERS_FIXTURE), "run_id": "../escape"},
            )

    def test_enforce_verdict_evidence_guardrail_holds_on_pipeline_verify(self) -> None:
        server = WallfacerMcpServer(allowed_roots=(ORDERS_FIXTURE,))
        with patch(
            "wallfacer.cli.mcp_server.build_workspace_sandbox",
            return_value=_BrokenEvidenceSandbox(),
        ):
            with self.assertRaises(AgentGuardrailError):
                server.call_tool(
                    "wallfacer_run_pipeline",
                    {"workspace": str(ORDERS_FIXTURE), "verify": True},
                )
            rpc_resp = server.handle_message(
                {
                    "jsonrpc": "2.0",
                    "id": 99,
                    "method": "tools/call",
                    "params": {
                        "name": "wallfacer_run_pipeline",
                        "arguments": {"workspace": str(ORDERS_FIXTURE), "verify": True},
                    },
                }
            )
            self.assertIsNotNone(rpc_resp)
            assert rpc_resp is not None
            self.assertTrue(rpc_resp["result"]["isError"])
            self.assertIn("requires at least one Evidence", rpc_resp["result"]["content"][0]["text"])


if __name__ == "__main__":
    unittest.main()
