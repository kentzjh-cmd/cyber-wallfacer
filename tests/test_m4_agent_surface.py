"""Unit tests for M4 lightweight agent surface: gaps, manifest schema, discover dry-run, and MCP."""

from __future__ import annotations

import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from wallfacer.cli import main
from wallfacer.cli.mcp_server import WallfacerMcpServer
from wallfacer.service import GAPS_SCHEMA_VERSION
from wallfacer.workspace import validate_workspace_manifest

_ORDERS_BENCHMARK = Path(__file__).resolve().parent.parent / "examples" / "orders-benchmark"


class ManifestSchemaValidationTests(unittest.TestCase):
    def test_orders_benchmark_manifest_is_valid(self) -> None:
        result = validate_workspace_manifest(_ORDERS_BENCHMARK)
        self.assertTrue(result.valid, msg=f"Unexpected issues: {result.issues}")

    def test_rejects_plaintext_secrets_and_invalid_auth_env(self) -> None:
        result = validate_workspace_manifest(
            {
                "project_id": "demo",
                "name": "Demo",
                "sources": [
                    {
                        "source_id": "src-waf",
                        "layer": "waf",
                        "provider": "safeline-ce",
                        "location": "https://127.0.0.1:9444",
                        "options": {"api_token": "super-secret-value"},
                    }
                ],
                "verification": {
                    "sandbox": "live",
                    "options": {
                        "auth_headers_env": {"Authorization": "Bearer literal-secret-token"}
                    },
                },
            }
        )
        self.assertFalse(result.valid)
        paths = {i.field_path for i in result.issues}
        self.assertIn("$.sources[0].options.api_token", paths)
        self.assertIn("verification.options.auth_headers_env.Authorization", paths)

    def test_rejects_invalid_layer_and_sandbox(self) -> None:
        result = validate_workspace_manifest(
            {
                "project_id": "",
                "name": "Demo",
                "sources": [
                    {
                        "source_id": "s1",
                        "layer": "invalid-layer",
                        "provider": "p",
                        "location": "x",
                    }
                ],
                "verification": {"sandbox": "docker_magic"},
            }
        )
        self.assertFalse(result.valid)
        paths = {i.field_path for i in result.issues}
        self.assertIn("project_id", paths)
        self.assertIn("sources[0].layer", paths)
        self.assertIn("verification.sandbox", paths)


class DiscoverAndGapsCliTests(unittest.TestCase):
    def test_discover_defaults_to_dry_run_and_write_persists(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "app.py").write_text("def hello(): pass\n", encoding="utf-8")
            (root / "requirements.txt").write_text("flask\n", encoding="utf-8")

            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = main(["discover", tmp, "--json"])
            self.assertEqual(rc, 0)
            payload = json.loads(buf.getvalue())
            self.assertTrue(payload["dry_run"])
            self.assertFalse(payload["written"])
            self.assertFalse((root / "wallfacer.yaml").exists())

            buf2 = io.StringIO()
            with redirect_stdout(buf2):
                rc2 = main(["discover", tmp, "--write", "--json"])
            self.assertEqual(rc2, 0)
            payload2 = json.loads(buf2.getvalue())
            self.assertFalse(payload2["dry_run"])
            self.assertTrue(payload2["written"])
            self.assertTrue((root / "wallfacer.yaml").is_file())

    def test_gaps_cli_emits_versioned_json(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = main(["gaps", "--workspace", str(_ORDERS_BENCHMARK), "--json"])
        self.assertEqual(rc, 0)
        report = json.loads(buf.getvalue())
        self.assertEqual(report["schema_version"], GAPS_SCHEMA_VERSION)
        self.assertEqual(report["project_id"], "orders-benchmark")
        self.assertIn("summary", report)
        self.assertIn("gaps", report)
        self.assertGreater(report["summary"]["total_gaps"], 0)
        for item in report["gaps"]:
            self.assertTrue(item["recommended_tool"].startswith("wallfacer_"))
            self.assertTrue(item["recommended_command"].startswith("wallfacer "))


class McpServerTests(unittest.TestCase):
    def test_stdio_initialize_tools_list_and_status_call(self) -> None:
        server = WallfacerMcpServer(allowed_roots=(_ORDERS_BENCHMARK.parent,))
        requests = [
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {
                    "name": "wallfacer_workspace_status",
                    "arguments": {"workspace": str(_ORDERS_BENCHMARK)},
                },
            },
            {
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {
                    "name": "wallfacer_list_gaps",
                    "arguments": {"workspace": str(_ORDERS_BENCHMARK), "sync": True},
                },
            },
        ]
        stdin = io.StringIO("\n".join(json.dumps(r) for r in requests) + "\n")
        stdout = io.StringIO()
        rc = server.serve_stdio(stdin=stdin, stdout=stdout)
        self.assertEqual(rc, 0)
        responses = [json.loads(line) for line in stdout.getvalue().splitlines() if line.strip()]
        self.assertEqual(len(responses), 4)  # notification yields no response
        self.assertEqual(responses[0]["result"]["serverInfo"]["name"], "cyber-wallfacer")
        tool_names = {t["name"] for t in responses[1]["result"]["tools"]}
        self.assertIn("wallfacer_close_chain", tool_names)
        self.assertFalse(responses[2]["result"]["isError"])
        self.assertTrue(
            responses[2]["result"]["structuredContent"]["manifest_validation"]["valid"]
        )
        self.assertEqual(
            responses[3]["result"]["structuredContent"]["schema_version"],
            GAPS_SCHEMA_VERSION,
        )

    def test_mcp_rejects_evidence_less_force_closed_and_root_escape(self) -> None:
        server = WallfacerMcpServer(allowed_roots=(_ORDERS_BENCHMARK,))

        # 1. Negative guardrail test: evidence-less force_closed MUST be rejected.
        resp_force = server.handle_message(
            {
                "jsonrpc": "2.0",
                "id": 10,
                "method": "tools/call",
                "params": {
                    "name": "wallfacer_close_chain",
                    "arguments": {
                        "workspace": str(_ORDERS_BENCHMARK),
                        "chain_id": "any-chain",
                        "force_closed": True,
                    },
                },
            }
        )
        assert resp_force is not None
        self.assertTrue(resp_force["result"]["isError"])
        self.assertIn("Evidence guardrail violation", resp_force["result"]["content"][0]["text"])

        # 2. Negative confinement test: escaping allowed_roots MUST be rejected.
        resp_escape = server.handle_message(
            {
                "jsonrpc": "2.0",
                "id": 11,
                "method": "tools/call",
                "params": {
                    "name": "wallfacer_workspace_status",
                    "arguments": {"workspace": "/etc"},
                },
            }
        )
        assert resp_escape is not None
        self.assertTrue(resp_escape["result"]["isError"])
        self.assertIn("outside allowed MCP roots", resp_escape["result"]["content"][0]["text"])


if __name__ == "__main__":
    unittest.main()
