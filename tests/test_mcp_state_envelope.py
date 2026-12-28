"""Anti-pollution server-driven ``_state`` envelope & zero-trust MCP E2E tests."""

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
from unittest.mock import patch

from wallfacer.cli.mcp.state_envelope import attach_state_envelope
from wallfacer.cli.mcp_server import WallfacerMcpServer
from wallfacer.graph import SecurityGraph
from wallfacer.models import ControlLayer, NodeType, ReviewStatus, SecurityNode
from wallfacer.sandbox.http_session import SandboxHttpSession
from wallfacer.sandbox.probe_profile import ProbeResponse

REPO_ROOT = Path(__file__).resolve().parents[1]
EXPECTED_STATE_KEYS = {
    "pending_review_count",
    "top_frontier_chain",
    "epistemic_status",
    "missing_for_closure",
    "next_tool",
}


class _StdioClient:
    def __init__(self, allow_root: Path) -> None:
        env = dict(os.environ)
        src_path = str(REPO_ROOT / "src")
        env["PYTHONPATH"] = f"{src_path}{os.pathsep}{env['PYTHONPATH']}" if env.get("PYTHONPATH") else src_path
        self._proc = subprocess.Popen(  # noqa: S603
            [sys.executable, "-m", "wallfacer.cli", "mcp", "--allow-root", str(allow_root)],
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
            self._proc.stdin.close()
        try:
            self._proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            self._proc.kill()
            self._proc.wait(timeout=5)
        for s in (self._proc.stdout, self._proc.stderr):
            if s:
                s.close()

    def call_raw(self, name: str, arguments: dict[str, Any]) -> dict[str, Any]:
        assert self._proc.stdin is not None and self._proc.stdout is not None
        self._next_id += 1
        req = {"jsonrpc": "2.0", "id": self._next_id, "method": "tools/call", "params": {"name": name, "arguments": arguments}}
        self._proc.stdin.write(json.dumps(req) + "\n")
        self._proc.stdin.flush()
        line = self._proc.stdout.readline()
        if not line:
            raise AssertionError("MCP subprocess exited unexpectedly")
        return json.loads(line)


class McpStateEnvelopeTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp_root = Path(self._tmp.name)
        self.ws_dir = self.tmp_root / "orders-benchmark"
        shutil.copytree(
            REPO_ROOT / "examples" / "orders-benchmark",
            self.ws_dir,
            ignore=shutil.ignore_patterns("runs", ".env.local", ".lab"),
        )
        self.sample_file = self.ws_dir / "sources" / "code" / "app.py"
        if not self.sample_file.is_file():
            self.sample_file.parent.mkdir(parents=True, exist_ok=True)
            self.sample_file.write_text("def handle_order(req):\n    return req['id']\n", encoding="utf-8")
        self.sample_quote = self.sample_file.read_text(encoding="utf-8").splitlines()[0]

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _stub_session(self, ws: Any) -> SandboxHttpSession:
        def _requester(
            method: str,
            base_url: str,
            path: str,
            params: Any,
            headers: Any,
            body: Any,
            *,
            host_header: str = "",
            timeout: int = 15,
        ) -> ProbeResponse:
            return ProbeResponse(url=f"{base_url}{path}", status=200, headers={"content-type": "application/json"}, body='{"ok": true}')

        return SandboxHttpSession(
            direct_base_url="http://127.0.0.1:18080",
            requester=_requester,
        )

    def _assert_state_envelope(self, payload: dict[str, Any]) -> dict[str, Any]:
        self.assertIn("_state", payload)
        state = payload["_state"]
        self.assertEqual(set(state.keys()), EXPECTED_STATE_KEYS)
        self.assertIsInstance(state["pending_review_count"], int)
        self.assertIn(state["epistemic_status"], ("configured", "effective", "verified"))
        self.assertIsInstance(state["missing_for_closure"], list)
        self.assertTrue(str(state["next_tool"]).startswith("wallfacer_"))
        self.assertLessEqual(len(json.dumps(state, ensure_ascii=False)), 260)
        return state

    def test_all_10_canonical_tools_emit_compact_state_envelope(self) -> None:
        server = WallfacerMcpServer(allowed_roots=(self.tmp_root,), http_session_factory=self._stub_session)
        try:
            ws_str = str(self.ws_dir)
            self._assert_state_envelope(server.call_tool("wallfacer_workspace", {"action": "status", "workspace": ws_str}))
            self._assert_state_envelope(server.call_tool("wallfacer_orient", {"view": "review_queue", "workspace": ws_str}))
            pipe = server.call_tool("wallfacer_run_pipeline", {"workspace": ws_str, "save_run": True})
            self._assert_state_envelope(pipe)
            chain_id = str(pipe["chains"][0]["chain_id"])
            self._assert_state_envelope(server.call_tool("wallfacer_plan_choke_points", {"workspace": ws_str, "top_n": 2}))
            self._assert_state_envelope(server.call_tool("wallfacer_graph_query", {"view": "priority_frontier", "workspace": ws_str}))
            rel = self.sample_file.relative_to(self.ws_dir).as_posix()
            anchor = {"layer": "code", "ref": f"{rel}:1-1", "quote": self.sample_quote}
            self._assert_state_envelope(server.call_tool("wallfacer_verify_anchor", {"workspace": ws_str, "anchor": anchor}))
            self._assert_state_envelope(
                server.call_tool(
                    "wallfacer_graph_write",
                    {
                        "action": "assert_finding", "workspace": ws_str, "node_id": "sink:envelope-test",
                        "name": "Envelope test sink", "node_type": "code_sink", "layer": "code", "anchor": anchor,
                    },
                )
            )
            self._assert_state_envelope(server.call_tool("wallfacer_sandbox_http", {"action": "request", "workspace": ws_str, "path": "/health"}))
            self._assert_state_envelope(server.call_tool("wallfacer_sandbox_probe", {"action": "verify_gate", "workspace": ws_str, "chain_id": chain_id}))
            closed = server.call_tool("wallfacer_closure", {"action": "close_chain", "workspace": ws_str, "chain_id": chain_id, "apply_sandbox": True})
            state = self._assert_state_envelope(closed)
            self.assertEqual(state["epistemic_status"], "verified")
            self.assertEqual(state["missing_for_closure"], [])
        finally:
            server.close()

    def test_polluted_context_stdio_e2e_guided_solely_by_state_envelope(self) -> None:
        client = _StdioClient(allow_root=self.tmp_root)
        try:
            ws_str = str(self.ws_dir)
            rel = self.sample_file.relative_to(self.ws_dir).as_posix()
            anchor = {"layer": "code", "ref": f"{rel}:1-1", "quote": self.sample_quote}

            # Zero-trust rejection: unanchored write MUST return structured rejection
            rej_resp = client.call_raw(
                "wallfacer_graph_write",
                {"action": "assert_finding", "workspace": ws_str, "node_id": "bad", "name": "Bad", "node_type": "code_sink", "layer": "code"},
            )
            self.assertTrue(rej_resp["result"]["isError"])
            sc = rej_resp["result"]["structuredContent"]
            self.assertTrue(sc["rejected"])
            self.assertIn("LayeredAnchor", sc["reason"])

            # Zero-trust rejection: force_closed=True MUST return structured rejection
            rej_close = client.call_raw(
                "wallfacer_closure",
                {"action": "close_chain", "workspace": ws_str, "chain_id": "orders-benchmark:sink-sqli-orders:1", "force_closed": True},
            )
            self.assertTrue(rej_close["result"]["isError"])
            self.assertTrue(rej_close["result"]["structuredContent"]["rejected"])

            # Follow _state.next_tool strictly from orient -> verify_anchor -> graph_write -> sandbox_http -> closure
            r1 = client.call_raw("wallfacer_orient", {"view": "review_queue", "workspace": ws_str})
            s1 = self._assert_state_envelope(r1["result"]["structuredContent"])
            self.assertIn(s1["next_tool"], ("wallfacer_verify_anchor", "wallfacer_graph_query"))

            r2 = client.call_raw("wallfacer_verify_anchor", {"workspace": ws_str, "anchor": anchor})
            s2 = self._assert_state_envelope(r2["result"]["structuredContent"])
            self.assertEqual(s2["next_tool"], "wallfacer_graph_write")

            r3 = client.call_raw(
                s2["next_tool"],
                {
                    "action": "assert_finding", "workspace": ws_str, "node_id": "sink:polluted-e2e",
                    "name": "Polluted E2E finding", "node_type": "code_sink", "layer": "code", "anchor": anchor,
                },
            )
            s3 = self._assert_state_envelope(r3["result"]["structuredContent"])
            self.assertEqual(s3["next_tool"], "wallfacer_sandbox_http")

            # Seed a verified chain via run_pipeline, then drive closure guided by _state
            r_pipe = client.call_raw("wallfacer_run_pipeline", {"workspace": ws_str, "save_run": True})
            pipe_data = r_pipe["result"]["structuredContent"]
            target_cid = str(pipe_data["chains"][0]["chain_id"])
            r_close = client.call_raw(
                "wallfacer_closure",
                {"action": "close_chain", "workspace": ws_str, "chain_id": target_cid, "apply_sandbox": True},
            )
            s_close = self._assert_state_envelope(r_close["result"]["structuredContent"])
            self.assertEqual(s_close["epistemic_status"], "verified")
            self.assertEqual(s_close["missing_for_closure"], [])
            self.assertEqual(s_close["next_tool"], "wallfacer_orient")
        finally:
            client.close()

    def test_verify_anchor_fail_closed_and_loop_breaking_and_lazy_snapshot_io(self) -> None:
        server = WallfacerMcpServer(allowed_roots=(self.tmp_root,))
        try:
            ws_str = str(self.ws_dir)
            # P1: missing 'valid' / zero verified_count must stay 'configured' (never default True)
            e1 = attach_state_envelope(server, "wallfacer_verify_anchor", {"workspace": ws_str}, {})
            self.assertEqual(e1["_state"]["epistemic_status"], "configured")
            e2 = attach_state_envelope(
                server, "wallfacer_verify_anchor", {"workspace": ws_str}, {"verified_count": 0}
            )
            self.assertEqual(e2["_state"]["epistemic_status"], "configured")
            e3 = attach_state_envelope(
                server, "wallfacer_verify_anchor", {"workspace": ws_str}, {"valid": True}
            )
            self.assertEqual(e3["_state"]["epistemic_status"], "effective")

            # P2: empty sandbox_probe poll with pending_count=0 and failed closure must break loops
            p_empty = attach_state_envelope(
                server,
                "wallfacer_sandbox_probe",
                {"action": "poll", "workspace": ws_str, "chain_id": "proj:c1"},
                {"jobs": [], "pending_count": 0, "persisted_chains": []},
            )
            self.assertEqual(p_empty["_state"]["next_tool"], "wallfacer_sandbox_http")
            p_inflight = attach_state_envelope(
                server,
                "wallfacer_sandbox_probe",
                {"action": "poll", "workspace": ws_str},
                {"jobs": [], "pending_count": 2, "persisted_chains": []},
            )
            self.assertEqual(p_inflight["_state"]["next_tool"], "wallfacer_sandbox_probe")
            p_no_chain = attach_state_envelope(
                server,
                "wallfacer_sandbox_probe",
                {"action": "poll", "workspace": ws_str},
                {"jobs": [], "pending_count": 0, "persisted_chains": []},
            )
            self.assertIn(p_no_chain["_state"]["next_tool"], ("wallfacer_sandbox_http", "wallfacer_orient"))

            c_fail_attack = attach_state_envelope(
                server,
                "wallfacer_closure",
                {"action": "replay_stateful", "workspace": ws_str, "chain_id": "proj:c1"},
                {"attack_blocked": False, "control_passed": True, "closure_eligible": False},
            )
            self.assertEqual(c_fail_attack["_state"]["next_tool"], "wallfacer_sandbox_http")
            c_fail_ctrl = attach_state_envelope(
                server,
                "wallfacer_closure",
                {"action": "close_chain", "workspace": ws_str, "chain_id": "proj:c1"},
                {"closed": False, "control_passed": False},
            )
            self.assertEqual(c_fail_ctrl["_state"]["next_tool"], "wallfacer_sandbox_http")
            c_brief = attach_state_envelope(
                server,
                "wallfacer_closure",
                {"action": "brief", "workspace": ws_str, "chain_id": "proj:c1"},
                {"chain_id": "proj:c1"},
            )
            self.assertEqual(c_brief["_state"]["next_tool"], "wallfacer_closure")

            # P2: skip load_graph_snapshot when result+args already supply pending_count and chain_id
            with patch("wallfacer.cli.mcp.state_envelope.load_graph_snapshot") as mock_load:
                attach_state_envelope(
                    server,
                    "wallfacer_sandbox_probe",
                    {"action": "poll", "workspace": ws_str, "chain_id": "proj:c1"},
                    {"pending_count": 1, "jobs": []},
                )
                mock_load.assert_not_called()

            # P2: reuse server._pipeline_stores in-memory store before touching disk
            cached_store = SecurityGraph()
            cached_store.upsert_node(
                SecurityNode(
                    node_id="unrev-1",
                    node_type=NodeType.CODE_SINK,
                    layer=ControlLayer.CODE,
                    name="unrev",
                    project_id="orders-benchmark",
                    review_status=ReviewStatus.UNREVIEWED,
                )
            )
            server._pipeline_stores = {str(self.ws_dir.resolve()): (cached_store, (None, None))}
            with patch("wallfacer.cli.mcp.state_envelope.load_graph_snapshot") as mock_load:
                cached_res = attach_state_envelope(
                    server, "wallfacer_workspace", {"action": "status", "workspace": ws_str}, {}
                )
                mock_load.assert_not_called()
                self.assertEqual(cached_res["_state"]["pending_review_count"], 1)
        finally:
            server.close()


if __name__ == "__main__":
    unittest.main()
