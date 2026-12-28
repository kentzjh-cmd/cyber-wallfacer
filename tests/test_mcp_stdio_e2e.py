"""True subprocess stdio JSON-RPC 2.0 end-to-end tests for ``wallfacer mcp``.

Launches ``python -m wallfacer.cli mcp --allow-root <tmp>`` as an external child
process and drives the complete blue-team Coding-Agent loop over stdin/stdout:

1. MCP handshake (``initialize`` -> ``notifications/initialized`` -> ``tools/list``).
2. Onboarding & readiness (``discover`` -> ``check_readiness`` -> ``workspace_status``).
3. Pipeline deduction with persisted run & choke-point/coverage parity.
4. Remediation brief -> gate verification -> proof-of-closure with ``pr_proof_block``
   plus safety guardrail rejection of ``force_closed=true``.
5. Incremental ``resume_run_id`` continuity and ``--allow-root`` path confinement.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]


class _McpStdioClient:
    """Line-delimited JSON-RPC 2.0 client talking to a real ``wallfacer mcp`` subprocess."""

    def __init__(self, allow_root: Path) -> None:
        env = dict(os.environ)
        existing_pp = env.get("PYTHONPATH", "")
        src_path = str(REPO_ROOT / "src")
        env["PYTHONPATH"] = f"{src_path}{os.pathsep}{existing_pp}" if existing_pp else src_path
        self._proc = subprocess.Popen(  # noqa: S603
            [
                sys.executable,
                "-m",
                "wallfacer.cli",
                "mcp",
                "--allow-root",
                str(allow_root),
            ],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            env=env,
        )
        self._next_id = 0

    def close(self) -> None:
        if self._proc.stdin:
            try:
                self._proc.stdin.close()
            except OSError:
                pass
        try:
            self._proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            self._proc.kill()
            self._proc.wait(timeout=5)
        for stream in (self._proc.stdout, self._proc.stderr):
            if stream:
                try:
                    stream.close()
                except OSError:
                    pass

    def send_notification(self, method: str, params: dict[str, Any] | None = None) -> None:
        assert self._proc.stdin is not None
        payload: dict[str, Any] = {"jsonrpc": "2.0", "method": method}
        if params is not None:
            payload["params"] = params
        self._proc.stdin.write(json.dumps(payload) + "\n")
        self._proc.stdin.flush()

    def request(self, method: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        assert self._proc.stdin is not None
        assert self._proc.stdout is not None
        self._next_id += 1
        req_id = self._next_id
        payload: dict[str, Any] = {"jsonrpc": "2.0", "id": req_id, "method": method}
        if params is not None:
            payload["params"] = params
        self._proc.stdin.write(json.dumps(payload) + "\n")
        self._proc.stdin.flush()
        raw_line = self._proc.stdout.readline()
        if not raw_line:
            stderr_text = self._proc.stderr.read() if self._proc.stderr else ""
            raise AssertionError(f"MCP subprocess closed stdout prematurely; stderr={stderr_text!r}")
        resp = json.loads(raw_line)
        if resp.get("id") != req_id:
            raise AssertionError(f"Mismatched JSON-RPC id: expected {req_id}, got {resp}")
        return resp

    def call_tool(self, name: str, arguments: dict[str, Any]) -> tuple[dict[str, Any], dict[str, Any] | None]:
        resp = self.request("tools/call", {"name": name, "arguments": arguments})
        if "error" in resp:
            return resp, None
        result = resp.get("result") or {}
        if result.get("isError"):
            return resp, None
        content = result.get("content") or []
        text = str(content[0].get("text") or "") if content else ""
        return resp, json.loads(text) if text else {}


class McpStdioSubprocessE2ETests(unittest.TestCase):
    """Real subprocess stdio E2E verification for the Coding-Agent MCP loop."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp_root = Path(self._tmp.name)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _copy_example(self, name: str) -> Path:
        dst = self.tmp_root / name
        shutil.copytree(
            REPO_ROOT / "examples" / name,
            dst,
            ignore=shutil.ignore_patterns("runs", ".env.local", ".lab"),
        )
        return dst

    def test_full_coding_agent_mcp_stdio_loop_and_incremental_resume(self) -> None:
        ws_dir = self._copy_example("orders-benchmark")
        client = _McpStdioClient(allow_root=self.tmp_root)
        try:
            # 1. Protocol handshake + tools/list
            init_resp = client.request(
                "initialize",
                {
                    "protocolVersion": "2024-11-05",
                    "capabilities": {},
                    "clientInfo": {"name": "e2e-test-agent", "version": "1.0"},
                },
            )
            self.assertIn("result", init_resp)
            self.assertEqual(init_resp["result"]["serverInfo"]["name"], "cyber-wallfacer")
            client.send_notification("notifications/initialized")

            tools_resp = client.request("tools/list")
            tool_names = {t["name"] for t in tools_resp["result"]["tools"]}
            for required_tool in (
                "wallfacer_workspace",
                "wallfacer_orient",
                "wallfacer_graph_query",
                "wallfacer_verify_anchor",
                "wallfacer_graph_write",
                "wallfacer_run_pipeline",
                "wallfacer_plan_choke_points",
                "wallfacer_sandbox_http",
                "wallfacer_sandbox_probe",
                "wallfacer_closure",
            ):
                self.assertIn(required_tool, tool_names)

            # 2. Onboarding discovery -> readiness -> status
            _, disc = client.call_tool("wallfacer_discover_workspace", {"directory": str(ws_dir)})
            assert disc is not None
            self.assertTrue(disc.get("dry_run"))
            self.assertGreaterEqual(len(disc.get("sources") or []), 1)

            _, readiness = client.call_tool("wallfacer_check_readiness", {"workspace": str(ws_dir)})
            assert readiness is not None
            self.assertTrue(readiness.get("ready"))

            _, status = client.call_tool("wallfacer_workspace_status", {"workspace": str(ws_dir)})
            assert status is not None
            self.assertEqual(status.get("project_id"), "orders-benchmark")

            # 3. Full pipeline with persisted run + choke points + coverage
            _, pipe = client.call_tool(
                "wallfacer_run_pipeline",
                {
                    "workspace": str(ws_dir),
                    "save_run": True,
                    "include_choke_points": True,
                    "choke_point_top_n": 3,
                },
            )
            assert pipe is not None
            run_id = str(pipe.get("run_id") or "")
            self.assertTrue(run_id)
            chains = pipe.get("chains") or []
            chain_ids = {c["chain_id"] for c in chains}
            self.assertIn("orders-benchmark:sink-sqli-orders:1", chain_ids)
            self.assertIn("orders-benchmark:sink-sqli-orders:2", chain_ids)
            self.assertGreater(len(chains), 3)
            self.assertGreater(pipe["coverage"]["total_assets"], 0)

            # Parity with standalone choke-point and coverage tools
            _, cp_data = client.call_tool(
                "wallfacer_plan_choke_points",
                {"workspace": str(ws_dir), "top_n": 3},
            )
            assert cp_data is not None
            self.assertEqual(
                [c["node_id"] for c in cp_data.get("choke_points") or []],
                [c["node_id"] for c in pipe.get("choke_points") or []],
            )
            _, cov_data = client.call_tool(
                "wallfacer_get_coverage",
                {"workspace": str(ws_dir)},
            )
            assert cov_data is not None
            cov_obj = cov_data.get("coverage") if isinstance(cov_data.get("coverage"), dict) else cov_data
            self.assertEqual(cov_obj["total_assets"], pipe["coverage"]["total_assets"])

            # Locate an exploitable / actionable chain for brief -> verify -> close
            target_chain = next(
                c for c in chains if c.get("status") in ("exploitable", "needs_sandbox_check")
            )
            chain_id = str(target_chain["chain_id"])

            # 4. Remediation brief
            _, brief = client.call_tool(
                "wallfacer_get_remediation_brief",
                {"workspace": str(ws_dir), "chain_id": chain_id, "verify": True},
            )
            assert brief is not None
            self.assertEqual(brief.get("chain_id"), chain_id)
            self.assertGreaterEqual(len(brief.get("all_remediations") or []), 1)
            self.assertIsNotNone(brief.get("recommended_remediation"))
            self.assertIsNotNone(brief.get("regression_contract"))

            # 5. Sandbox gate verification (must attach verifiable evidence)
            _, verify_resp = client.call_tool(
                "wallfacer_verify_gate",
                {"workspace": str(ws_dir), "chain_id": chain_id},
            )
            assert verify_resp is not None
            verified_gates = verify_resp.get("verified_gates") or []
            self.assertTrue(
                any(int(g.get("evidence_count") or 0) >= 1 for g in verified_gates),
                f"Expected evidence-backed gate verification: {verify_resp}",
            )

            # 6. Safety guardrail: force_closed=True MUST be rejected
            force_raw, force_parsed = client.call_tool(
                "wallfacer_close_chain",
                {
                    "workspace": str(ws_dir),
                    "chain_id": chain_id,
                    "apply_sandbox": False,
                    "force_closed": True,
                },
            )
            self.assertIsNone(force_parsed, f"force_closed=True should have been rejected: {force_raw}")

            # 7. Proof-of-closure with sandbox replay -> CLOSED + PR proof block
            _, closed_resp = client.call_tool(
                "wallfacer_close_chain",
                {
                    "workspace": str(ws_dir),
                    "chain_id": chain_id,
                    "apply_sandbox": True,
                },
            )
            assert closed_resp is not None
            self.assertTrue(closed_resp.get("closed"), f"Expected verified closure: {closed_resp}")
            self.assertEqual((closed_resp.get("chain") or {}).get("status"), "closed")
            self.assertGreaterEqual(int(closed_resp.get("evidence_count") or 0), 1)
            self.assertIn("Proof", str(closed_resp.get("closure_proof_markdown") or ""))

            # 8. Incremental resume_run_id continuity
            _, resumed = client.call_tool(
                "wallfacer_run_pipeline",
                {
                    "workspace": str(ws_dir),
                    "resume_run_id": run_id,
                    "save_run": True,
                },
            )
            assert resumed is not None
            self.assertEqual(resumed.get("project_id"), "orders-benchmark")
            self.assertGreaterEqual(len(resumed.get("chains") or []), 3)
            self.assertIsNotNone(resumed.get("resume"))

            # 9. Path confinement: workspace outside --allow-root must be rejected
            outside_raw, outside_parsed = client.call_tool(
                "wallfacer_workspace_status",
                {"workspace": str(REPO_ROOT / "examples" / "orders-benchmark")},
            )
            self.assertIsNone(
                outside_parsed,
                f"Path outside --allow-root should be rejected: {outside_raw}",
            )
        finally:
            client.close()


if __name__ == "__main__":
    unittest.main()
