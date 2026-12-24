"""Tests for Coding-Agent-grade code tools, Prefix-Cache harness compaction, and parallel execution."""

from __future__ import annotations

import tempfile
import threading
import time
import unittest
from pathlib import Path
from typing import Any
from unittest.mock import patch

from wallfacer.agentcore import (
    AgentBudget,
    AgentHarness,
    AgentTool,
    CodeAuditSessionState,
    ListWorkspaceFilesTool,
    ReadCodeContextTool,
    RegexRedactor,
    ScriptedLLMClient,
    SearchCodeTool,
)
from wallfacer.agentcore import code_tools as code_tools_mod
from wallfacer.deduction import CodeAuditAgent
from wallfacer.graph import ConfigReconAgent, SecurityGraph
from wallfacer.models import ControlLayer, NodeType, SecurityNode


class CodingAgentCodeToolsTests(unittest.TestCase):
    """P0/P1/P2: larger read windows, glob/max_depth listing, context_lines/files_only search, slim outputs."""

    def test_read_code_context_200_default_600_cap_and_slim_output(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target = root / "big.php"
            target.write_text("\n".join(f"// line {i}" for i in range(1, 701)), encoding="utf-8")

            session = CodeAuditSessionState()
            tool = ReadCodeContextTool(root, RegexRedactor(), session=session)

            # Default window is 200 lines (was 50)
            res_default = tool.execute({"path": "big.php"})
            self.assertEqual(res_default["start_line"], 1)
            self.assertEqual(res_default["end_line"], 200)
            self.assertEqual(res_default["total_lines"], 700)
            self.assertFalse(res_default["truncated"])
            self.assertNotIn("evidences", res_default)
            self.assertEqual(res_default["evidence_count"], 1)
            self.assertTrue(session.has_read_range(target, 1, 200))

            # Explicit range caps at 600 lines
            res_wide = tool.execute({"path": "big.php", "start_line": 1, "end_line": 700})
            self.assertEqual(res_wide["end_line"], 600)
            self.assertTrue(res_wide["truncated"])

    def test_list_workspace_files_glob_and_max_depth_tree_summary(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "Caddyfile").write_text(":80 {}", encoding="utf-8")
            (root / "htdocs" / "admin").mkdir(parents=True)
            (root / "htdocs" / "admin" / "index.php").write_text("<?php", encoding="utf-8")
            (root / "htdocs" / "admin" / "export.php").write_text("<?php", encoding="utf-8")
            (root / "htdocs" / "public").mkdir(parents=True)
            (root / "htdocs" / "public" / "readme.txt").write_text("hi", encoding="utf-8")

            tool = ListWorkspaceFilesTool(root)

            glob_res = tool.execute({"pattern": "*.php"})
            self.assertEqual(glob_res["count"], 2)
            self.assertTrue(all(p.endswith(".php") for p in glob_res["files"]))

            depth_res = tool.execute({"max_depth": 1})
            self.assertEqual(depth_res["total_matching_files"], 4)
            self.assertTrue(any(f.endswith("/Caddyfile") for f in depth_res["files"]))
            dirs = {d["dir"]: d["file_count"] for d in depth_res["directories"]}
            self.assertEqual(len(dirs), 1)
            self.assertEqual(next(iter(dirs.values())), 3)

    def test_search_code_modes_glob_context_and_python_fallback(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / ".env").write_text("SECRET_NEEDLE=1\n", encoding="utf-8")
            (root / "a.php").write_text(
                "<?php\n$x = 1;\n// NEEDLE_TOKEN here\n$y = 2;\n// NEEDLE_TOKEN again\n",
                encoding="utf-8",
            )
            (root / "b.txt").write_text("NEEDLE_TOKEN in txt\n", encoding="utf-8")

            session = CodeAuditSessionState()
            tool = SearchCodeTool(root, RegexRedactor(), session=session)

            # Test pure-Python backend explicitly (works identically whether rg is installed or not)
            with patch.object(code_tools_mod, "_RG_EXECUTABLE", None):
                files_res = tool.execute(
                    {"pattern": "NEEDLE_TOKEN", "output_mode": "files_with_matches"}
                )
                self.assertEqual(files_res["output_mode"], "files_with_matches")
                self.assertEqual(files_res["file_count"], 2)
                self.assertEqual(files_res["total_matches"], 3)
                # .env must never appear
                self.assertFalse(any(".env" in f["path"] for f in files_res["files"]))
                self.assertNotIn("evidences", files_res)

                ctx_res = tool.execute(
                    {
                        "pattern": "NEEDLE_TOKEN",
                        "glob": "*.php",
                        "context_lines": 1,
                    }
                )
                self.assertEqual(ctx_res["count"], 2)
                self.assertIn("context", ctx_res["matches"][0])
                self.assertTrue(any("$x = 1;" in ln for ln in ctx_res["matches"][0]["context"]))
                self.assertNotIn("evidences", ctx_res)


class HarnessPrefixCacheAndParallelTests(unittest.TestCase):
    """P0/P1: stepped Prefix-Cache-friendly compaction and intra-step parallel read-only tools."""

    def test_stepped_compaction_commits_prefix_so_next_turn_is_cache_stable(self) -> None:
        large = "A" * 1200

        class _EchoTool(AgentTool):
            name = "echo"
            description = "echo"
            input_schema: dict[str, Any] = {"type": "object", "properties": {"id": {"type": "string"}}}

            def execute(self, args: dict[str, Any]) -> dict[str, Any]:
                return {"id": args.get("id"), "data": large}

        client = ScriptedLLMClient(
            [
                {
                    "content": "",
                    "tool_calls": [
                        {"id": "c1", "function": {"name": "echo", "arguments": '{"id":"1"}'}},
                        {"id": "c2", "function": {"name": "echo", "arguments": '{"id":"2"}'}},
                    ],
                    # Crosses 0.7 * 400_000 (280_000) -> triggers stepped compaction before turn 2
                    "usage": {"prompt_tokens": 300_000, "completion_tokens": 10, "total_tokens": 300_010},
                },
                {
                    "content": "",
                    "tool_calls": [
                        {"id": "c3", "function": {"name": "echo", "arguments": '{"id":"3"}'}},
                    ],
                    # Below trigger after compaction -> prefix must stay byte-identical on turn 3!
                    "usage": {"prompt_tokens": 20_000, "completion_tokens": 10, "total_tokens": 20_010},
                },
                {
                    "content": "done",
                    "tool_calls": [],
                    "usage": {"prompt_tokens": 22_000, "completion_tokens": 5, "total_tokens": 22_005},
                },
            ]
        )
        harness = AgentHarness(
            client,
            [_EchoTool()],
            budget=AgentBudget(max_steps=5, max_tool_calls=5),
            compact_keep_recent_tools=1,
        )
        res = harness.run("sys", "usr")
        self.assertEqual(res.final_answer, "done")

        # Turn 2 compacted c1, kept c2
        turn2_msgs = client.recorded_messages[1]
        turn3_msgs = client.recorded_messages[2]
        # Exact prefix sent on turn 2 must remain byte-for-byte identical on turn 3 (KV Prefix Cache hit!)
        self.assertEqual(turn3_msgs[: len(turn2_msgs)], turn2_msgs)
        self.assertIn("[compacted earlier tool result: echo", turn3_msgs[3]["content"])
        self.assertNotIn("[compacted earlier tool result:", turn3_msgs[4]["content"])

    def test_parallel_read_only_tools_run_concurrently_and_preserve_order(self) -> None:
        active = {"cur": 0, "peak": 0}
        lock = threading.Lock()

        class _SlowReadTool(AgentTool):
            name = "read_code_context"
            description = "slow read stub"
            input_schema: dict[str, Any] = {"type": "object", "properties": {"n": {"type": "integer"}}}

            def execute(self, args: dict[str, Any]) -> dict[str, Any]:
                with lock:
                    active["cur"] += 1
                    active["peak"] = max(active["peak"], active["cur"])
                time.sleep(0.12)
                with lock:
                    active["cur"] -= 1
                return {"n": args["n"], "evidence_count": 1}

        client = ScriptedLLMClient(
            [
                {
                    "content": "",
                    "tool_calls": [
                        {"id": "c1", "function": {"name": "read_code_context", "arguments": '{"n":1}'}},
                        {"id": "c2", "function": {"name": "read_code_context", "arguments": '{"n":2}'}},
                        {"id": "c3", "function": {"name": "read_code_context", "arguments": '{"n":3}'}},
                    ],
                },
                {"content": "ok", "tool_calls": []},
            ]
        )
        t0 = time.perf_counter()
        res = AgentHarness(client, [_SlowReadTool()], max_parallel_tool_calls=4).run("sys", "usr")
        elapsed = time.perf_counter() - t0
        self.assertEqual(res.final_answer, "ok")
        self.assertGreaterEqual(active["peak"], 2)
        self.assertLess(elapsed, 0.34)
        # Deterministic ordering preserved
        self.assertEqual([r.args_summary for r in res.audit_log], ['{"n": 1}', '{"n": 2}', '{"n": 3}'])


class ParallelBatchExecutionTests(unittest.TestCase):
    """P2: thread-safe parallel batch execution for ConfigReconAgent & CodeAuditAgent."""

    def test_config_recon_and_code_audit_parallel_batches(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for idx in range(1, 5):
                (root / f"mod_{idx}.py").write_text(f"def fn_{idx}():\n    return {idx}\n", encoding="utf-8")

            graph = SecurityGraph()
            for idx in range(1, 5):
                graph.upsert_node(
                    SecurityNode(
                        node_id=f"ep:{idx}",
                        node_type=NodeType.CODE_ENDPOINT,
                        layer=ControlLayer.CODE,
                        name=f"/ep/{idx}",
                        attributes={"file": f"mod_{idx}.py", "public": True},
                        project_id="par",
                    )
                )

            active = {"cur": 0, "peak": 0}
            lock = threading.Lock()

            class _ThreadSafeSlowLLM:
                def complete(
                    self,
                    messages: list[dict[str, Any]],
                    tools: list[dict[str, Any]] | None = None,
                ) -> dict[str, Any]:
                    del messages, tools
                    with lock:
                        active["cur"] += 1
                        active["peak"] = max(active["peak"], active["cur"])
                    time.sleep(0.1)
                    with lock:
                        active["cur"] -= 1
                    return {"content": "done", "tool_calls": []}

            recon_report = ConfigReconAgent(
                llm_client=_ThreadSafeSlowLLM(),
                workspace_root=root,
                batch_size=2,
                run_deterministic=False,
                max_batch_concurrency=2,
            ).recon(graph, project_id="par")
            self.assertEqual(list(recon_report.agent_runs.keys()), ["par:config-recon:batch-1", "par:config-recon:batch-2"])
            self.assertGreaterEqual(active["peak"], 2)

            active["cur"] = 0
            active["peak"] = 0
            audit_report = CodeAuditAgent(
                llm_client=_ThreadSafeSlowLLM(),
                workspace_root=root,
                batch_size=2,
                max_batch_concurrency=2,
            ).audit(graph, project_id="par")
            self.assertEqual(list(audit_report.agent_runs.keys()), ["par:code-audit:batch-1", "par:code-audit:batch-2"])
            self.assertGreaterEqual(active["peak"], 2)


if __name__ == "__main__":
    unittest.main()
