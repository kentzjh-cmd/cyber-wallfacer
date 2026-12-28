"""Tests for WallbreakerAgentEngine, SARIF 2.1.0 export, redacted run audits, and Web overrides."""

from __future__ import annotations

import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from wallfacer.agentcore import AgentRunResult, ScriptedLLMClient, ToolCallRecord
from wallfacer.cli import main as cli_main
from wallfacer.cli.sarif import chains_to_sarif
from wallfacer.deduction import WallbreakerAgentEngine, WallbreakerDeductionEngine
from wallfacer.graph import DeterministicEntityAligner, SecurityGraph
from wallfacer.models import (
    AttackChain,
    ChainStatus,
    ControlGate,
    ControlLayer,
    Evidence,
    ExploitHypothesis,
    GateVerdict,
    KillChainStage,
    VerificationLevel,
)
from wallfacer.sandbox import LocalRuleSandbox
from wallfacer.workspace import LocalWorkspaceManager, save_run_audit

_BENCHMARK_DIR = Path(__file__).resolve().parent.parent / "examples" / "orders-benchmark"


class AgentLoopSarifAndAuditTests(unittest.TestCase):
    def test_wallbreaker_agent_engine_skips_p1_pruned_and_verifies_waf_path(self) -> None:
        manager = LocalWorkspaceManager()
        ws = manager.load_workspace(str(_BENCHMARK_DIR))
        graph = SecurityGraph()
        manager.sync_sources(ws, store=graph, persist=False)
        DeterministicEntityAligner().align(graph, project_id=ws.project_id)

        llm = ScriptedLLMClient(
            [
                {
                    "content": "",
                    "tool_calls": [
                        {
                            "id": "call-1",
                            "name": "inspect_waf_rules",
                            "arguments": {"policy_id": "waf-orders"},
                        }
                    ],
                    "usage": {"total_tokens": 60},
                },
                {
                    "content": "",
                    "tool_calls": [
                        {
                            "id": "call-2",
                            "name": "submit_sandbox_probe",
                            "arguments": {
                                "chain_id": "orders-benchmark:sink-sqli-orders:2",
                                "gate_id": "gate-p3-waf",
                                "stage": "waf_bypass",
                                "hypothesis": {
                                    "vuln_type": "SQLi",
                                    "entry_point": "/api/v1/orders/export",
                                    "minimal_payload": "{\"id\":\"1\\u0027 OR 1=1--\"}",
                                },
                                "rationale": "Test Unicode bypass against Rule 942100",
                            },
                        }
                    ],
                    "usage": {"total_tokens": 80},
                },
                {
                    "content": "Dispatched Unicode bypass probe on orders-benchmark:sink-sqli-orders:2.",
                    "tool_calls": [],
                    "usage": {"total_tokens": 40},
                },
            ]
        )

        sandbox = LocalRuleSandbox(graph, project_id=ws.project_id)
        engine = WallbreakerAgentEngine(
            llm_client=llm,
            sandbox=sandbox,
            workspace_root=_BENCHMARK_DIR,
        )
        report = engine.deduce_with_report(graph, project_id=ws.project_id)

        # Single-agent Stage 3/4 engine runs directly on AgentHarness + AsyncProbeDispatcher
        self.assertIn("wallbreaker:stage3", report.agent_runs)
        agent_run = report.agent_runs["wallbreaker:stage3"]
        self.assertEqual(len(agent_run.audit_log), 2)
        self.assertEqual(
            [rec.tool_name for rec in agent_run.audit_log],
            ["inspect_waf_rules", "submit_sandbox_probe"],
        )
        self.assertNotIn("orders-benchmark:sink-diag-cmd:pruned-p1", report.agent_runs)

        statuses = {c.chain_id: c.status for c in report.chains}
        self.assertEqual(statuses["orders-benchmark:sink-diag-cmd:pruned-p1"], ChainStatus.MITIGATED)
        self.assertEqual(statuses["orders-benchmark:sink-sqli-orders:1"], ChainStatus.EXPLOITABLE)
        self.assertEqual(statuses["orders-benchmark:sink-sqli-orders:2"], ChainStatus.EXPLOITABLE)

    def test_cli_run_use_llm_wires_single_agent_engine_and_merges_agent_runs(self) -> None:
        llm = ScriptedLLMClient([{"content": "No probe proposed.", "tool_calls": []}])
        buf = io.StringIO()
        with tempfile.TemporaryDirectory() as tmp:
            runs_dir = Path(tmp) / "runs-out"
            with (
                patch(
                    "wallfacer.cli.commands.run.build_llm_client",
                    return_value=llm,
                ),
                contextlib.redirect_stdout(buf),
            ):
                code = cli_main(
                    [
                        "deduce",
                        "--workspace",
                        str(_BENCHMARK_DIR),
                        "--use-llm",
                        "--no-record-run",
                        "--save-run",
                        "--runs-dir",
                        str(runs_dir),
                        "--format",
                        "json",
                    ]
                )
            self.assertEqual(code, 0)
            payload = json.loads(buf.getvalue())
            self.assertNotIn("collaboration", payload)
            run_dirs = [p for p in runs_dir.iterdir() if p.is_dir()]
            self.assertEqual(len(run_dirs), 1)
            audit = json.loads((run_dirs[0] / "audit_log.json").read_text(encoding="utf-8"))
            self.assertIn("wallbreaker:stage3", audit["agent_runs"])

    def test_sarif_export_schema_and_levels(self) -> None:
        manager = LocalWorkspaceManager()
        ws = manager.load_workspace(str(_BENCHMARK_DIR))
        graph = SecurityGraph()
        status = manager.sync_sources(ws, store=graph, persist=False)
        DeterministicEntityAligner().align(graph, project_id=ws.project_id)
        chains = WallbreakerDeductionEngine().deduce_all_sinks(graph, project_id=ws.project_id)

        sarif = chains_to_sarif(status, chains)
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertTrue(sarif["$schema"].endswith("sarif-2.1.0.json"))
        driver = sarif["runs"][0]["tool"]["driver"]
        self.assertEqual(driver["name"], "Cyber Wallfacer")

        results = sarif["runs"][0]["results"]
        self.assertEqual(len(results), 3)
        levels_by_chain = {r["properties"]["chain_id"]: r["level"] for r in results}
        self.assertEqual(levels_by_chain["orders-benchmark:sink-diag-cmd:pruned-p1"], "note")
        self.assertEqual(levels_by_chain["orders-benchmark:sink-sqli-orders:1"], "error")
        self.assertEqual(levels_by_chain["orders-benchmark:sink-sqli-orders:2"], "warning")

    def test_save_run_audit_redacts_secrets_on_disk(self) -> None:
        manager = LocalWorkspaceManager()
        ws = manager.load_workspace(str(_BENCHMARK_DIR))
        graph = SecurityGraph()
        status = manager.sync_sources(ws, store=graph, persist=False)
        DeterministicEntityAligner().align(graph, project_id=ws.project_id)
        chains = WallbreakerDeductionEngine().deduce_all_sinks(graph, project_id=ws.project_id)

        fake_runs = {
            "c1": AgentRunResult(
                final_answer="Done with key AKIAIOSFODNN7EXAMPLE",
                steps_used=1,
                tool_calls_used=1,
                tokens_used=50,
                audit_log=(
                    ToolCallRecord(
                        step=1,
                        tool_name="read_code_context",
                        args_summary="Bearer raw-secret-token",
                        result_summary="password=SuperSecretValue",
                        evidence_count=1,
                    ),
                ),
            )
        }
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = save_run_audit(
                tmp,
                status=status,
                chains=chains,
                agent_runs=fake_runs,
                run_id="run-test-001",
            )
            for fname in ("summary.json", "chains.json", "audit_log.json", "report.sarif.json"):
                self.assertTrue((out_dir / fname).is_file())
            audit_text = (out_dir / "audit_log.json").read_text(encoding="utf-8")
            self.assertNotIn("AKIAIOSFODNN7EXAMPLE", audit_text)
            self.assertNotIn("raw-secret-token", audit_text)
            self.assertNotIn("SuperSecretValue", audit_text)

    def test_cli_sarif_and_save_run(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                code = cli_main(
                    [
                        "run",
                        "--workspace",
                        str(_BENCHMARK_DIR),
                        "--verify",
                        "--close",
                        "--format",
                        "sarif",
                        "--save-run",
                        "--runs-dir",
                        tmp,
                    ]
                )
            self.assertEqual(code, 0)
            sarif = json.loads(buf.getvalue())
            self.assertEqual(sarif["version"], "2.1.0")
            self.assertGreaterEqual(len(sarif["runs"][0]["results"]), 3)
            run_dirs = list(Path(tmp).iterdir())
            self.assertEqual(len(run_dirs), 1)
            self.assertTrue((run_dirs[0] / "report.sarif.json").is_file())


class SarifRedactionTests(unittest.TestCase):
    """SARIF export must redact evidence secrets while keeping source coordinates."""

    def test_sarif_output_redacts_evidence_secrets_and_keeps_source_coordinates(self) -> None:
        mgr = LocalWorkspaceManager()
        with tempfile.TemporaryDirectory() as tmp:
            cfg = mgr.init_workspace(tmp, "sarif-b3", "sarif-b3")
            status = mgr.sync_sources(cfg, persist=False)
            gate = ControlGate(
                gate_id="gate-p3-waf",
                layer=ControlLayer.WAF,
                stage=KillChainStage.WAF_BYPASS,
                description="WAF inspection",
                verdict=GateVerdict.PARTIAL,
                node_id="waf:1",
                verification_level=VerificationLevel.STATIC_ANALYSIS,
                evidences=[
                    Evidence(source="waf-secrule", location="waf:1", summary="Candidate rule")
                ],
            )
            chain = AttackChain(
                chain_id="chain-b3",
                target_node_id="sink:sqli:1",
                anchor_node_id="sink:sqli:1",
                path_node_ids=["net:public", "ep:get:/rest/products/search", "sink:sqli:1"],
                gates=[gate],
                project_id="proj-b3",
                exploit_hypothesis=ExploitHypothesis(
                    vuln_type="SQLi",
                    vector="HTTP GET query q",
                    entry_point="/rest/products/search",
                    minimal_payload="' OR 1=1--",
                ),
            )
            gate.evidences.append(
                Evidence(
                    source="scanner",
                    location="src/app.py:12",
                    summary="Bearer stub-token-aaa leaked",
                )
            )
            sarif = chains_to_sarif(status, [chain])
            dumped = json.dumps(sarif)
            self.assertNotIn("stub-token-aaa", dumped)
            loc = sarif["runs"][0]["results"][0]["locations"][0]
            self.assertEqual(loc["physicalLocation"]["artifactLocation"]["uri"], "src/app.py")
            self.assertEqual(loc["physicalLocation"]["region"]["startLine"], 12)
            self.assertEqual(loc["logicalLocations"][0]["kind"], "endpoint")


if __name__ == "__main__":
    unittest.main()
