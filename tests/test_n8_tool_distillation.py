"""Unit tests for N8-1 tool output distillation and token efficiency ledger."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from wallfacer.agentcore import AgentBudget, RegexRedactor
from wallfacer.agentcore.code_tools import ReadCodeContextTool, SearchCodeTool
from wallfacer.agentcore.harness import AgentHarness, AgentRunResult
from wallfacer.agentcore.llm import ScriptedLLMClient
from wallfacer.agentcore.session_tools import ExpandReceiptTool
from wallfacer.guardrails import ToolInputError
from wallfacer.models import AttackChain, VerificationLevel
from wallfacer.sandbox.http_session import SandboxHttpSession
from wallfacer.sandbox.probe_profile import ProbeResponse
from wallfacer.service.actions.session_http_actions import (
    action_expand_receipt,
    action_sandbox_diff_request,
    action_sandbox_request,
)
from wallfacer.workspace import WorkspaceStatus
from wallfacer.workspace.runs import save_run_audit


def _make_session(bodies: dict[str, str]) -> SandboxHttpSession:
    calls: dict[str, int] = {}

    def _requester(
        method: str,
        base_url: str,
        entry_point: str,
        params: dict[str, str],
        headers: dict[str, str],
        body: str | None,
        host_header: str = "",
        timeout: int = 15,
    ) -> ProbeResponse:
        key = headers.get("X-Profile", "default")
        idx = calls.get(key, 0)
        calls[key] = idx + 1
        resp_body = bodies.get(f"{key}:{idx}", bodies.get(key, bodies.get("default", "")))
        return ProbeResponse(
            url=f"{base_url}{entry_point}",
            status=200,
            body=resp_body,
            headers={
                "Content-Type": "application/json",
                "X-Noisy-Header": "x" * 200,
                "X-Waf-Action": "pass",
            },
        )

    return SandboxHttpSession(
        direct_base_url="http://127.0.0.1:8080",
        requester=_requester,
    )


class TestHttpToolDistillation(unittest.TestCase):
    def test_sandbox_request_distills_large_body_and_expands_receipt(self) -> None:
        large_body = (
            '{"items":[' + ",".join(f'{{"id":{i},"name":"item-{i}"}}' for i in range(40))
            + '],"error":"SQLITE_ERROR: near OR syntax","pad":"' + ("z" * 2400) + '"}'
        )
        session = _make_session({"default:0": '{"items":[]}', "default:1": large_body})

        base = action_sandbox_request(session, {"path": "/rest/products/search"}).data
        self.assertEqual(base["baseline_diff"], "baseline")
        self.assertFalse(base["body_truncated"])

        distilled = action_sandbox_request(
            session, {"path": "/rest/products/search", "params": {"q": "a' OR '1'='1"}}
        ).data
        self.assertEqual(distilled["status_code"], 200)
        self.assertTrue(distilled["body_truncated"])
        self.assertLessEqual(len(distilled["oracle_excerpt"]), 200)
        self.assertIn("SQLITE_ERROR", distilled["oracle_excerpt"])
        self.assertIn("bytes", distilled["baseline_diff"])
        self.assertGreater(distilled["body_bytes"], 3000)
        self.assertIn("expand_hint", distilled)
        self.assertIn("X-Waf-Action", distilled["response_headers"])
        self.assertNotIn("X-Noisy-Header", distilled["response_headers"])

        # Serialized distilled payload is >60% smaller than raw 4KB response.
        self.assertLess(len(json.dumps(distilled)), int(len(large_body) * 0.4))

        raw_ref = distilled["raw_ref"]
        page1 = action_expand_receipt(session, {"raw_ref": raw_ref, "offset": 0, "limit": 500}).data
        self.assertTrue(page1["truncated"])
        self.assertEqual(page1["returned_chars"], 500)
        self.assertEqual(page1["next_offset"], 500)

        tool = ExpandReceiptTool(session)
        page2 = tool.execute({"raw_ref": raw_ref, "offset": 500, "limit": 8000})
        self.assertFalse(page2["truncated"])
        self.assertIn("item-0", page1["content"] + page2["content"])

        with self.assertRaises(ToolInputError):
            action_expand_receipt(session, {"raw_ref": "receipt:rcpt-missing"})

    def test_sandbox_diff_request_returns_distilled_per_profile(self) -> None:
        session = _make_session({"default": '{"email":"alice@example.com",' + '"x":"1",' * 120 + '}'})
        diff = action_sandbox_diff_request(
            session, {"path": "/api/users/1", "profiles": ["anonymous", "user"]}
        ).data
        self.assertIn("baseline_diff", diff)
        for profile in ("anonymous", "user"):
            entry = diff["per_profile"][profile]
            self.assertIn("body_bytes", entry)
            self.assertIn("oracle_excerpt", entry)
            self.assertNotIn("body_snippet", entry)
            self.assertLessEqual(len(entry["oracle_excerpt"]), 200)


class TestCodeToolSlimming(unittest.TestCase):
    def test_read_code_context_caps_at_80_and_reports_remaining_range(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "sample.py").write_text(
                "\n".join(f"line_{i} = {i}" for i in range(1, 201)),
                encoding="utf-8",
            )
            tool = ReadCodeContextTool(root, RegexRedactor())
            res = tool.execute({"path": "sample.py"})
            self.assertEqual(res["start_line"], 1)
            self.assertEqual(res["end_line"], 80)
            self.assertEqual(res["next_start_line"], 81)
            self.assertEqual(res["remaining_range"], "81-200")

            res_capped = tool.execute({"path": "sample.py", "start_line": 10, "end_line": 180})
            self.assertEqual(res_capped["end_line"], 89)
            self.assertTrue(res_capped["truncated"])
            self.assertEqual(res_capped["remaining_range"], "90-200")

    def test_search_code_emits_loc_signature_and_default_context_3(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "app.py").write_text(
                "\n".join(
                    [
                        "def run_query(user_id):",
                        "    sql = f'SELECT * FROM users WHERE id={user_id}'",
                        "    # note 1",
                        "    # note 2",
                        "    return db.execute(sql)",
                        "    # note 3",
                        "    # note 4",
                    ]
                ),
                encoding="utf-8",
            )
            tool = SearchCodeTool(root, RegexRedactor(), rg_executable=None, grep_executable=None)
            res = tool.execute({"pattern": "db.execute"})
            self.assertEqual(res["count"], 1)
            match = res["matches"][0]
            self.assertEqual(match["loc"], f"{match['path']}:5")
            self.assertEqual(match["signature"], "def run_query(user_id):")
            self.assertIn("context", match)
            self.assertEqual(len(match["context"]), 6)  # lines 2..7 (±3 clamped at EOF)


class TestTokenEfficiencyLedger(unittest.TestCase):
    def test_harness_and_save_run_audit_record_cached_tokens_and_tool_bytes(self) -> None:
        class _EchoTool:
            name = "echo_data"
            description = "Echo test payload"
            input_schema = {"type": "object", "properties": {}}

            def execute(self, args: dict[str, object]) -> dict[str, object]:
                return {"payload": "abc" * 50}

        llm = ScriptedLLMClient(
            [
                {
                    "content": "",
                    "tool_calls": [
                        {"id": "c1", "function": {"name": "echo_data", "arguments": "{}"}}
                    ],
                    "usage": {
                        "prompt_tokens": 1000,
                        "prompt_tokens_details": {"cached_tokens": 600},
                        "completion_tokens": 50,
                        "total_tokens": 1050,
                    },
                },
                {
                    "content": "done",
                    "tool_calls": [],
                    "usage": {
                        "prompt_tokens": 1200,
                        "cached_tokens": 800,
                        "completion_tokens": 30,
                        "total_tokens": 1230,
                    },
                },
            ]
        )
        harness = AgentHarness(llm, [_EchoTool()], budget=AgentBudget(max_steps=4))
        result: AgentRunResult = harness.run("sys", "user")
        self.assertEqual(result.prompt_tokens, 2200)
        self.assertEqual(result.cached_tokens, 1400)
        self.assertEqual(result.completion_tokens, 80)
        self.assertEqual(result.tokens_used, 2280)
        self.assertGreater(result.tool_output_bytes, 150)

        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            chain = AttackChain(
                chain_id="chain-1",
                project_id="demo",
                target_node_id="sink-1",
                path_node_ids=["entry-1", "sink-1"],
                verification_level=VerificationLevel.SANDBOX_CONFIRMED,
            )
            status = WorkspaceStatus(
                project_id="demo",
                workspace_name="demo",
                source_statuses={},
                node_count=1,
                edge_count=0,
                unaligned_node_ids=(),
                chain_counts_by_status={},
            )
            run_dir = save_run_audit(
                ws,
                status=status,
                chains=[chain],
                agent_runs={"stage3": result},
                run_id="test-ledger-01",
            )
            summary = json.loads((run_dir / "summary.json").read_text(encoding="utf-8"))
            tel = summary["telemetry"]
            self.assertEqual(tel["prompt_tokens"], 2200)
            self.assertEqual(tel["cached_tokens"], 1400)
            self.assertEqual(tel["completion_tokens"], 80)
            self.assertEqual(tel["tool_output_bytes"], result.tool_output_bytes)
            self.assertEqual(tel["sandbox_confirmed_chains"], 1)
            self.assertAlmostEqual(
                tel["sandbox_confirmed_per_1m_tokens"],
                round(1 / (2280 / 1_000_000.0), 3),
                places=3,
            )
            audit = json.loads((run_dir / "audit_log.json").read_text(encoding="utf-8"))
            self.assertEqual(audit["agent_runs"]["stage3"]["cached_tokens"], 1400)
            self.assertEqual(audit["agent_runs"]["stage3"]["tool_output_bytes"], result.tool_output_bytes)


if __name__ == "__main__":
    unittest.main()
