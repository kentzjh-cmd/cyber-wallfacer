"""P4-B tests: modular cli/mcp split (<700 LOC per file) and N6 MCP end-to-end loop."""

from __future__ import annotations

import shutil
import tempfile
import unittest
from pathlib import Path
from typing import Any

from wallfacer.cli.mcp_server import TOOL_DEFINITIONS, WallfacerMcpServer
from wallfacer.sandbox import HttpReceipt, SessionStepRecord

_REPO_ROOT = Path(__file__).resolve().parents[1]


class _FakeDiffHttpSession:
    """In-memory multi-role HTTP session proving Tier 0/1/2 differential verification."""

    def __init__(self, *, patched: bool = False) -> None:
        self.patched = patched
        self.steps_used = 0
        self.max_steps = 200
        self._receipts: dict[str, HttpReceipt] = {}

    def request(
        self,
        *,
        method: str = "GET",
        path: str = "/",
        params: dict[str, str] | None = None,
        headers: dict[str, str] | None = None,
        body: str | None = None,
        json_body: Any = None,
        auth_profile: str = "",
        channel: str = "",
        session_id: str = "default",
        chain_id: str = "",
        gate_id: str = "",
    ) -> SessionStepRecord:
        self.steps_used += 1
        profile = (auth_profile or "anonymous").strip().lower()
        if profile == "admin-console":
            status, payload = 200, '{"code":200,"data":{"noticeTitle":"Secret Notice"}}'
        elif not self.patched and profile == "operator-console":
            status, payload = 200, '{"code":200,"data":{"noticeTitle":"Secret Notice"}}'
        elif profile == "operator-console":
            status, payload = 200, '{"code":403,"msg":"Forbidden"}'
        else:
            status, payload = 401, '{"code":401,"msg":"Unauthorized"}'

        receipt_id = f"rcpt-p4b-{self.steps_used:03d}"
        self._receipts[receipt_id] = HttpReceipt(
            receipt_id=receipt_id,
            method=method,
            url=f"http://127.0.0.1:18095{path}",
            request_headers={},
            request_body="",
            status_code=status,
            response_headers=(("content-type", "application/json"),),
            response_body_snippet=payload,
            channel=channel or "direct",
            recorded_at="2026-12-25T00:00:00Z",
        )
        return SessionStepRecord(
            step_index=self.steps_used,
            session_id=session_id,
            auth_profile=profile,
            channel=channel or "direct",
            method=method,
            path=path,
            url=f"http://127.0.0.1:18095{path}",
            status_code=status,
            response_headers=(("content-type", "application/json"),),
            body_snippet=payload,
            receipt_id=receipt_id,
            raw_ref=f"receipt:{receipt_id}",
            response_length=len(payload),
            body_sha256=f"sha256-{profile}-{status}-{int(self.patched)}",
        )

    def get_receipt(self, receipt_id: str) -> HttpReceipt | None:
        return self._receipts.get(receipt_id)

    def get_receipt_text(self, receipt_id: str) -> str | None:
        rec = self._receipts.get(receipt_id)
        return rec.response_body_snippet if rec is not None else None

    def receipt_resolver(self) -> Any:
        return self.get_receipt

    def get_step(self, step_index: int) -> SessionStepRecord | None:
        return None

    def list_steps(self, session_id: str | None = None) -> list[SessionStepRecord]:
        return []

    def reset(self, *, session_id: str | None = None, clear_history: bool = False) -> dict[str, Any]:
        return {"session_id": session_id or "*", "cleared_cookie_jars": 1, "cleared_steps": 0}


class TestP4BMcpModularAndN6Tools(unittest.TestCase):
    """Verify P4-B file-size budget (<700 LOC) and N6 external MCP closure loop."""

    def test_every_mcp_module_is_under_700_loc(self) -> None:
        mcp_dir = _REPO_ROOT / "src" / "wallfacer" / "cli" / "mcp"
        shim = _REPO_ROOT / "src" / "wallfacer" / "cli" / "mcp_server.py"
        files = [shim, *sorted(mcp_dir.glob("*.py"))]
        self.assertGreaterEqual(len(files), 8)
        for path in files:
            line_count = len(path.read_text(encoding="utf-8").splitlines())
            with self.subTest(module=str(path.relative_to(_REPO_ROOT)), loc=line_count):
                self.assertLess(
                    line_count,
                    700,
                    f"{path.relative_to(_REPO_ROOT)} has {line_count} LOC (must be < 700)",
                )

    def test_n6_tools_registered_in_tool_definitions(self) -> None:
        by_name = {str(tool["name"]): tool for tool in TOOL_DEFINITIONS}
        self.assertIn("wallfacer_graph_query", by_name)
        self.assertIn(
            "priority_frontier",
            by_name["wallfacer_graph_query"]["inputSchema"]["properties"]["view"]["enum"],
        )
        self.assertIn("wallfacer_sandbox_http", by_name)
        self.assertIn(
            "diff",
            by_name["wallfacer_sandbox_http"]["inputSchema"]["properties"]["action"]["enum"],
        )

    def test_canonical_tool_dispatch_and_selector_validation(self) -> None:
        from unittest import mock

        server = WallfacerMcpServer()
        with mock.patch(
            "wallfacer.cli.mcp.canonical.handle_configure_source",
            return_value={"ok": True},
        ) as mocked:
            res = server.call_tool(
                "wallfacer_workspace",
                {
                    "action": "configure_source",
                    "source_action": "disable_layer",
                    "workspace": "examples/orders-benchmark",
                    "layer": "edr",
                },
            )
            self.assertEqual(res, {"ok": True})
            forwarded = mocked.call_args[0][1]
            self.assertEqual(forwarded["action"], "disable_layer")
            self.assertNotIn("source_action", forwarded)

        with self.assertRaises(ValueError):
            server.call_tool("wallfacer_orient", {"view": "bogus", "workspace": "."})
        with self.assertRaises(ValueError):
            server.call_tool("wallfacer_closure", {"action": "invalid", "workspace": "."})

    def test_external_mcp_end_to_end_frontier_choke_brief_diff_close(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            ws_copy = Path(tmpdir) / "orders-benchmark"
            shutil.copytree(_REPO_ROOT / "examples" / "orders-benchmark", ws_copy)

            fake_session = _FakeDiffHttpSession(patched=False)
            server = WallfacerMcpServer(
                allowed_roots=(Path(tmpdir),),
                http_session_factory=lambda _ws: fake_session,
            )
            try:
                # 1. Pull N6 least-resistance frontier
                frontier = server.call_tool(
                    "wallfacer_get_priority_frontier",
                    {"workspace": str(ws_copy), "limit": 5},
                )
                self.assertGreater(frontier["returned"], 0)
                top_chain = frontier["frontier"][0]
                self.assertIn("frontier_score", top_chain)
                self.assertIn("resistance_tags", top_chain)
                chain_id = top_chain["chain_id"]

                # 2. Plan Choke Points with P4-A frontier risk reduction fields
                cps = server.call_tool(
                    "wallfacer_plan_choke_points",
                    {"workspace": str(ws_copy), "top_n": 3},
                )
                self.assertGreater(len(cps["choke_points"]), 0)
                first_cp = cps["choke_points"][0]
                self.assertIn("frontier_risk_reduction", first_cp)
                self.assertIn("top_frontier_chains_cut", first_cp)
                self.assertGreater(first_cp["frontier_risk_reduction"], 0.0)

                # 3. Fetch remediation brief for the top frontier chain
                brief = server.call_tool(
                    "wallfacer_get_remediation_brief",
                    {"workspace": str(ws_copy), "chain_id": chain_id},
                )
                self.assertEqual(brief["chain_id"], chain_id)
                self.assertTrue(brief["all_remediations"])

                # 4. Run multi-role Tier 0/1/2 differential probe before & after simulated patch
                pre_diff = server.call_tool(
                    "wallfacer_sandbox_diff_request",
                    {
                        "workspace": str(ws_copy),
                        "path": "/system/notice/1",
                        "profiles": ["anonymous", "operator-console", "admin-console"],
                    },
                )
                self.assertEqual(pre_diff["profile_tiers"]["anonymous"], "anonymous")
                self.assertEqual(pre_diff["profile_tiers"]["operator-console"], "low_priv")
                self.assertEqual(pre_diff["profile_tiers"]["admin-console"], "privileged")
                self.assertTrue(pre_diff["body_diverged"])
                self.assertEqual(len(pre_diff["receipt_ids"]), 3)

                fake_session.patched = True
                post_diff = server.call_tool(
                    "wallfacer_sandbox_diff_request",
                    {
                        "workspace": str(ws_copy),
                        "path": "/system/notice/1",
                        "profiles": ["anonymous", "operator-console", "admin-console"],
                    },
                )
                self.assertTrue(post_diff["body_diverged"])
                op_entry = post_diff["per_profile"]["operator-console"]
                self.assertIn("403", op_entry["body_snippet"])

                # 5. Close chain with deterministic proof-of-closure using brief's recommended action
                recommended_action = brief["recommended_remediation"]["action_type"]
                closed = server.call_tool(
                    "wallfacer_close_chain",
                    {
                        "workspace": str(ws_copy),
                        "chain_id": chain_id,
                        "action_type": recommended_action,
                        "apply_sandbox": True,
                    },
                )
                self.assertTrue(closed["closed"])
                self.assertIn("Proof-of-Closure", closed["closure_proof_markdown"])
            finally:
                server.close()

    def test_get_priority_frontier_invalidates_cache_on_stateful_finding_and_snapshot_drift(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            ws_copy = Path(tmpdir) / "orders-benchmark"
            shutil.copytree(_REPO_ROOT / "examples" / "orders-benchmark", ws_copy)

            fake_session = _FakeDiffHttpSession(patched=False)
            server = WallfacerMcpServer(
                allowed_roots=(Path(tmpdir),),
                http_session_factory=lambda _ws: fake_session,
            )
            try:
                # 1. Warm the pipeline cache
                server.call_tool(
                    "wallfacer_run_pipeline",
                    {"workspace": str(ws_copy), "verify": False},
                )
                before = server.call_tool(
                    "wallfacer_get_priority_frontier",
                    {"workspace": str(ws_copy), "limit": 5},
                )
                self.assertEqual(before["unlocked_foothold_count"], 0)

                # 2. Issue a sandbox request and record a stateful finding -> must invalidate cache
                req = server.call_tool(
                    "wallfacer_sandbox_request",
                    {
                        "workspace": str(ws_copy),
                        "path": "/system/notice/1",
                        "auth_profile": "operator-console",
                    },
                )
                server.call_tool(
                    "wallfacer_record_stateful_finding",
                    {
                        "workspace": str(ws_copy),
                        "title": "Notice IDOR foothold",
                        "vuln_type": "IDOR",
                        "summary": "Low-priv user read secret notice",
                        "receipt_ids": [req["receipt_id"]],
                        "verbatim_quotes": {req["receipt_id"]: "Secret Notice"},
                        "entry_point": "/system/notice/1",
                    },
                )
                after = server.call_tool(
                    "wallfacer_get_priority_frontier",
                    {"workspace": str(ws_copy), "limit": 5},
                )
                self.assertGreater(after["unlocked_foothold_count"], 0)

                # 3. External snapshot modification on disk must also drop stale cache
                snap_path = ws_copy / "runs" / "graph_snapshot.json"
                snap_path.parent.mkdir(parents=True, exist_ok=True)
                server.call_tool(
                    "wallfacer_run_pipeline",
                    {"workspace": str(ws_copy), "verify": False},
                )
                from wallfacer.cli.mcp.converge import _get_fresh_pipeline_store

                self.assertIsNotNone(
                    _get_fresh_pipeline_store(server, ws_copy, "orders-benchmark")
                )
                snap_path.write_text('{"project_id":"orders-benchmark","nodes":[],"edges":[]}\n', encoding="utf-8")
                self.assertIsNone(
                    _get_fresh_pipeline_store(server, ws_copy, "orders-benchmark")
                )
            finally:
                server.close()


if __name__ == "__main__":
    unittest.main()
