"""Tests for WallbreakerAgentEngine, SARIF 2.1.0 export, redacted run audits, and Web overrides."""

from __future__ import annotations

import contextlib
import io
import json
import tempfile
import threading
import unittest
import urllib.request
from pathlib import Path

from wallfacer.agentcore import AgentRunResult, ScriptedLLMClient, ToolCallRecord
from wallfacer.cli import main as cli_main
from wallfacer.cli.sarif import chains_to_sarif
from wallfacer.deduction import WallbreakerAgentEngine, WallbreakerDeductionEngine
from wallfacer.graph import DeterministicEntityAligner, SecurityGraph
from wallfacer.models import ChainStatus
from wallfacer.sandbox import LocalRuleSandbox
from wallfacer.web import WebServerConfig, create_workbench_server
from wallfacer.workspace import LocalWorkspaceManager, save_run_audit

_BENCHMARK_DIR = Path(__file__).resolve().parent.parent / "examples" / "orders-benchmark"


def _http_json(url: str, method: str = "GET", payload: dict | None = None) -> tuple[int, dict]:
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    headers = {"Content-Type": "application/json"} if payload is not None else {}
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    with urllib.request.urlopen(req, timeout=5.0) as resp:
        return resp.status, json.loads(resp.read().decode("utf-8"))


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
                            "name": "replay_in_sandbox",
                            "arguments": {"chain_id": "orders-benchmark:sink-sqli-orders:2"},
                        }
                    ],
                    "usage": {"total_tokens": 80},
                },
                {
                    "content": "",
                    "tool_calls": [
                        {
                            "id": "call-3",
                            "name": "record_gate_verdict",
                            "arguments": {
                                "chain_id": "orders-benchmark:sink-sqli-orders:2",
                                "gate_id": "gate-p3-waf",
                                "layer": "waf",
                                "stage": "waf_bypass",
                                "verdict": "bypassed",
                                "verification_level": "sandbox_confirmed",
                                "description": "Sandbox confirmed Unicode parser-differential bypass",
                                "evidences": [
                                    {
                                        "source": "local-rule-sandbox",
                                        "location": "waf-orders:parser-diff",
                                        "summary": "Rule 942100 bypassed",
                                    }
                                ],
                            },
                        }
                    ],
                    "usage": {"total_tokens": 70},
                },
                {
                    "content": "Verified WAF bypass on orders-benchmark:sink-sqli-orders:2.",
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

        # Only the NEEDS_SANDBOX_CHECK chain triggered AgentHarness; P1-pruned & WAF-less chains did not
        self.assertEqual(list(report.agent_runs.keys()), ["orders-benchmark:sink-sqli-orders:2"])
        self.assertNotIn("orders-benchmark:sink-diag-cmd:pruned-p1", report.agent_runs)
        agent_run = report.agent_runs["orders-benchmark:sink-sqli-orders:2"]
        self.assertEqual(len(agent_run.audit_log), 3)
        self.assertEqual(
            [rec.tool_name for rec in agent_run.audit_log],
            ["inspect_waf_rules", "replay_in_sandbox", "record_gate_verdict"],
        )

        statuses = {c.chain_id: c.status for c in report.chains}
        self.assertEqual(statuses["orders-benchmark:sink-diag-cmd:pruned-p1"], ChainStatus.MITIGATED)
        self.assertEqual(statuses["orders-benchmark:sink-sqli-orders:1"], ChainStatus.EXPLOITABLE)
        self.assertEqual(statuses["orders-benchmark:sink-sqli-orders:2"], ChainStatus.EXPLOITABLE)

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

    def test_web_workbench_override_and_sarif_endpoints(self) -> None:
        server = create_workbench_server(
            [str(_BENCHMARK_DIR)],
            WebServerConfig(host="127.0.0.1", port=0, open_browser=False),
        )
        host_raw, port = server.server_address[:2]
        host = host_raw.decode("utf-8") if isinstance(host_raw, bytes) else host_raw
        base = f"http://{host}:{port}"
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            code, _ = _http_json(f"{base}/api/workspaces/orders-benchmark/sync", method="POST", payload={})
            self.assertEqual(code, 200)
            code, _ = _http_json(f"{base}/api/workspaces/orders-benchmark/deduce", method="POST", payload={})
            self.assertEqual(code, 200)

            code, override_resp = _http_json(
                f"{base}/api/workspaces/orders-benchmark/edges/override",
                method="POST",
                payload={
                    "source_id": "ing-orders",
                    "target_id": "ep:get:/api/v1/orders/profile",
                    "relation": "EXPOSES",
                    "reason": "Confirmed via workbench review",
                },
            )
            self.assertEqual(code, 200)
            self.assertEqual(override_resp["edge"]["origin"], "manual_override")
            self.assertEqual(override_resp["edge"]["confidence"], 1.0)

            code, sarif_resp = _http_json(f"{base}/api/workspaces/orders-benchmark/sarif")
            self.assertEqual(code, 200)
            self.assertEqual(sarif_resp["version"], "2.1.0")
            self.assertEqual(len(sarif_resp["runs"][0]["results"]), 3)
        finally:
            server.shutdown()
            server.server_close()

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
            self.assertEqual(len(sarif["runs"][0]["results"]), 3)
            run_dirs = list(Path(tmp).iterdir())
            self.assertEqual(len(run_dirs), 1)
            self.assertTrue((run_dirs[0] / "report.sarif.json").is_file())


if __name__ == "__main__":
    unittest.main()
