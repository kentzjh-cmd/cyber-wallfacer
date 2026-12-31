"""Tests for Coding-Agent-grade code tools, Prefix-Cache harness compaction, and parallel execution."""

from __future__ import annotations

import shutil
import subprocess
import tempfile
import threading
import time
import unittest
from pathlib import Path
from typing import Any
from unittest.mock import patch

from wallfacer.agentcore import (
    AgentBudget,
    AgentGuardrailError,
    AgentHarness,
    AgentTool,
    CodeAuditSessionState,
    ListWorkspaceFilesTool,
    ModelPool,
    ModelProvider,
    OpenAICompatibleClient,
    ReadCodeContextTool,
    RegexRedactor,
    ScriptedLLMClient,
    SearchCodeTool,
    TerminationReason,
    ToolInputError,
    is_live_network_llm_client,
)
from wallfacer.agentcore.code_write_tools import RecordCodeFindingTool, ReviewAstFindingTool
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

            # Default window is 80 lines (hard-capped at 80)
            res_default = tool.execute({"path": "big.php"})
            self.assertEqual(res_default["start_line"], 1)
            self.assertEqual(res_default["end_line"], 80)
            self.assertEqual(res_default["total_lines"], 700)
            self.assertFalse(res_default["truncated"])
            self.assertEqual(res_default["remaining_range"], "81-700")
            self.assertEqual(res_default["next_start_line"], 81)
            self.assertNotIn("evidences", res_default)
            self.assertEqual(res_default["evidence_count"], 1)
            self.assertTrue(session.has_read_range(target, 1, 80))

            # Explicit range hard-caps at 80 lines
            res_wide = tool.execute({"path": "big.php", "start_line": 1, "end_line": 700})
            self.assertEqual(res_wide["end_line"], 80)
            self.assertTrue(res_wide["truncated"])
            self.assertEqual(res_wide["remaining_range"], "81-700")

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
            # The pure-Python backend is selected through the public constructor, so the
            # assertions hold identically whether ripgrep or grep is installed.
            tool = SearchCodeTool(
                root,
                RegexRedactor(),
                session=session,
                rg_executable=None,
                grep_executable=None,
            )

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

            # Exact max_matches boundary must NOT falsely report truncated=True
            exact_res = tool.execute({"pattern": "NEEDLE_TOKEN", "glob": "*.php", "max_matches": 2})
            self.assertEqual(exact_res["count"], 2)
            self.assertFalse(exact_res["truncated"])

            capped_res = tool.execute({"pattern": "NEEDLE_TOKEN", "glob": "*.php", "max_matches": 1})
            self.assertEqual(capped_res["count"], 1)
            self.assertTrue(capped_res["truncated"])

    def test_search_code_rg_null_parsing_flags_windows_paths_and_truncation_boundary(self) -> None:
        """The ripgrep backend parses NUL-delimited output with drive letters and colons."""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            htaccess = root / ".htaccess"
            htaccess.write_text("RewriteRule ^admin - [L]\n", encoding="utf-8")
            (root / ".git").mkdir()
            git_cfg = root / ".git" / "config"
            git_cfg.write_text("RewriteRule leaked\n", encoding="utf-8")
            env_file = root / ".env.local"
            env_file.write_text("RewriteRule secret\n", encoding="utf-8")
            app_file = root / "app.conf"
            app_file.write_text("RewriteRule ^api - [L]\n", encoding="utf-8")
            # A file whose name carries a Windows drive letter and separators.
            win_file = root / "C:\\repo\\app.py"
            win_file.write_text("url = 'http://example.com:8080'\n", encoding="utf-8")

            captured_cmds: list[list[str]] = []

            def _fake_run(cmd: list[str], **_kwargs: Any) -> subprocess.CompletedProcess[str]:
                captured_cmds.append(list(cmd))
                if "--count" in cmd:
                    stdout = "\n".join(
                        [
                            f"{htaccess}\x003",
                            f"{app_file}\x002",
                        ]
                    )
                else:
                    stdout = "\n".join(
                        [
                            f"{htaccess}\x001:RewriteRule ^admin - [L]",
                            f"{git_cfg}\x001:RewriteRule leaked",
                            f"{env_file}\x001:RewriteRule secret",
                            f"{app_file}\x001:RewriteRule ^api - [L]",
                        ]
                    )
                return subprocess.CompletedProcess(cmd, 0, stdout=stdout, stderr="")

            tool = SearchCodeTool(root, RegexRedactor(), rg_executable="/usr/bin/rg")
            with patch.object(subprocess, "run", side_effect=_fake_run):
                exact = tool.execute({"pattern": "RewriteRule", "max_matches": 2})
                capped = tool.execute({"pattern": "RewriteRule", "max_matches": 1})
                counted = tool.execute(
                    {"pattern": "RewriteRule", "output_mode": "files_with_matches"}
                )

            self.assertTrue(captured_cmds)
            self.assertIn("--no-ignore", captured_cmds[0])
            self.assertIn("--hidden", captured_cmds[0])
            self.assertIn("--null", captured_cmds[0])

            # .htaccess and app.conf matched; .git/config and .env.local excluded;
            # exact limit -> truncated=False
            self.assertEqual(exact["count"], 2)
            self.assertFalse(exact["truncated"])
            matched_paths = [m["path"] for m in exact["matches"]]
            self.assertTrue(any(p.endswith("/.htaccess") for p in matched_paths))
            self.assertFalse(any(".git" in p or ".env" in p for p in matched_paths))

            self.assertEqual(capped["count"], 1)
            self.assertTrue(capped["truncated"])

            # Count mode parses the NUL-delimited "<path>\0<count>" form.
            self.assertEqual(counted["file_count"], 2)
            self.assertEqual(counted["total_matches"], 5)
            self.assertFalse(
                any(".git" in f["path"] or ".env" in f["path"] for f in counted["files"])
            )

            # Windows drive letters and colons survive the NUL-delimited parsing.
            def _fake_win_run(cmd: list[str], **_kwargs: Any) -> subprocess.CompletedProcess[str]:
                stdout = f"{win_file}\x0042:url = 'http://example.com:8080'"
                return subprocess.CompletedProcess(cmd, 0, stdout=stdout, stderr="")

            with patch.object(subprocess, "run", side_effect=_fake_win_run):
                windows = tool.execute({"pattern": "url", "max_matches": 5})
            win_matches = [
                m
                for m in windows["matches"]
                if m["path"].replace("\\", "/").endswith("C:/repo/app.py")
            ]
            self.assertEqual(len(win_matches), 1)
            self.assertEqual(win_matches[0]["line"], 42)
            self.assertEqual(win_matches[0]["snippet"], "url = 'http://example.com:8080'")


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
                    # Crosses 0.8 * 400_000 (320_000) -> triggers stepped compaction before turn 2
                    "usage": {"prompt_tokens": 350_000, "completion_tokens": 10, "total_tokens": 350_010},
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

    def test_stateful_http_and_probe_poll_tools_are_never_parallelized(self) -> None:
        """Stateful tools must never be executed concurrently, whatever the allow-list says."""
        active = {"cur": 0, "peak": 0}
        order: list[int] = []
        lock = threading.Lock()

        class _StatefulHttpStub(AgentTool):
            name = "sandbox_http_request"
            description = "stateful http stub"
            input_schema: dict[str, Any] = {"type": "object", "properties": {"seq": {"type": "integer"}}}

            def execute(self, args: dict[str, Any]) -> dict[str, Any]:
                with lock:
                    active["cur"] += 1
                    active["peak"] = max(active["peak"], active["cur"])
                time.sleep(0.05)
                order.append(int(args["seq"]))
                with lock:
                    active["cur"] -= 1
                return {"seq": args["seq"], "evidence_count": 1}

        client = ScriptedLLMClient(
            [
                {
                    "content": "",
                    "tool_calls": [
                        {"id": "h1", "function": {"name": "sandbox_http_request", "arguments": '{"seq":1}'}},
                        {"id": "h2", "function": {"name": "sandbox_http_request", "arguments": '{"seq":2}'}},
                    ],
                },
                {"content": "ok", "tool_calls": []},
            ]
        )
        res = AgentHarness(client, [_StatefulHttpStub()], max_parallel_tool_calls=4).run("sys", "usr")
        self.assertEqual(res.final_answer, "ok")
        self.assertEqual(active["peak"], 1)
        self.assertEqual(order, [1, 2])

    def test_parallel_non_recoverable_exception_respects_call_order_and_preceding_records(self) -> None:
        class _RecoverableFailTool(AgentTool):
            name = "read_code_context"
            description = "recoverable fail"
            input_schema: dict[str, Any] = {"type": "object", "properties": {}}

            def execute(self, args: dict[str, Any]) -> dict[str, Any]:
                del args
                raise ToolInputError("bad path")

        class _FatalTool(AgentTool):
            name = "search_code"
            description = "fatal error"
            input_schema: dict[str, Any] = {"type": "object", "properties": {}}

            def execute(self, args: dict[str, Any]) -> dict[str, Any]:
                del args
                raise AgentGuardrailError("hard security boundary")

        # Case 1: idx=0 fails recoverably, idx=1 hits fatal error -> fatal error surfaces cleanly
        client1 = ScriptedLLMClient(
            [
                {
                    "content": "",
                    "tool_calls": [
                        {"id": "c1", "function": {"name": "read_code_context", "arguments": "{}"}},
                        {"id": "c2", "function": {"name": "search_code", "arguments": "{}"}},
                    ],
                }
            ]
        )
        res = AgentHarness(
            client1,
            [_RecoverableFailTool(), _FatalTool()],
            max_consecutive_tool_errors=1,
            max_parallel_tool_calls=4,
            raise_on_budget=False,
        ).run("sys", "usr")
        self.assertEqual(res.termination_reason, TerminationReason.ERROR)
        self.assertIn("Guardrail blocked tool 'search_code'", res.termination_detail)

        # Case 2: idx=0 succeeds and idx=1 raises AgentGuardrailError -> idx=0 is audited before raise
        class _OkReadTool(AgentTool):
            name = "read_code_context"
            description = "ok read"
            input_schema: dict[str, Any] = {"type": "object", "properties": {}}

            def execute(self, args: dict[str, Any]) -> dict[str, Any]:
                del args
                return {"ok": True, "evidence_count": 1}

        audited_payloads: list[str] = []

        class _SpyRedactor(RegexRedactor):
            def redact_text(self, text: str) -> str:
                if '"ok": true' in text:
                    audited_payloads.append(text)
                return super().redact_text(text)

        client2 = ScriptedLLMClient(
            [
                {
                    "content": "",
                    "tool_calls": [
                        {"id": "c1", "function": {"name": "read_code_context", "arguments": "{}"}},
                        {"id": "c2", "function": {"name": "search_code", "arguments": "{}"}},
                    ],
                }
            ]
        )
        with self.assertRaises(AgentGuardrailError):
            AgentHarness(
                client2,
                [_OkReadTool(), _FatalTool()],
                redactor=_SpyRedactor(),
                max_parallel_tool_calls=4,
            ).run("sys", "usr")
        self.assertTrue(audited_payloads)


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

    def test_config_recon_parallel_budget_truncation_preserves_run_result(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "a.conf").write_text("listen 80;\n", encoding="utf-8")
            (root / "b.conf").write_text("listen 443;\n", encoding="utf-8")
            graph = SecurityGraph()
            for idx, fname in enumerate(("a.conf", "b.conf"), start=1):
                graph.upsert_node(
                    SecurityNode(
                        node_id=f"waf:{idx}",
                        node_type=NodeType.WAF_POLICY,
                        layer=ControlLayer.WAF,
                        name=f"waf-{idx}",
                        attributes={"file": fname},
                        project_id="p",
                    )
                )

            class _BudgetExhaustingLLM:
                def complete(
                    self,
                    messages: list[dict[str, Any]],
                    tools: list[dict[str, Any]] | None = None,
                ) -> dict[str, Any]:
                    del messages, tools
                    return {
                        "content": "",
                        "tool_calls": [
                            {"id": "t1", "function": {"name": "list_workspace_files", "arguments": "{}"}},
                            {"id": "t2", "function": {"name": "list_workspace_files", "arguments": "{}"}},
                        ],
                        "usage": {"prompt_tokens": 20, "completion_tokens": 5, "total_tokens": 25},
                    }

            report = ConfigReconAgent(
                llm_client=_BudgetExhaustingLLM(),
                workspace_root=root,
                budget=AgentBudget(max_steps=3, max_tool_calls=1, max_tokens=1000),
                batch_size=1,
                max_batches=2,
                run_deterministic=False,
                max_batch_concurrency=2,
            ).recon(graph, project_id="p")

            self.assertEqual(
                list(report.agent_runs.keys()),
                ["p:config-recon:batch-1", "p:config-recon:batch-2"],
            )
            for bkey in ("p:config-recon:batch-1", "p:config-recon:batch-2"):
                self.assertIn(bkey, report.batch_errors)
                self.assertEqual(
                    report.agent_runs[bkey].termination_reason,
                    TerminationReason.TRUNCATED_BUDGET,
                )
                self.assertEqual(report.agent_runs[bkey].tokens_used, 25)

    def test_auto_batch_concurrency_only_parallelizes_live_network_providers(self) -> None:
        scripted_pool = ModelPool(
            [
                ModelProvider(
                    provider_id="mock",
                    client=ScriptedLLMClient([]),
                    priority=1,
                )
            ]
        )
        live_pool = ModelPool(
            [
                ModelProvider(
                    provider_id="live",
                    client=OpenAICompatibleClient(
                        base_url="http://127.0.0.1:9999/v1",
                        model="test-model",
                    ),
                    priority=1,
                )
            ]
        )
        self.assertFalse(is_live_network_llm_client(scripted_pool))
        self.assertFalse(is_live_network_llm_client(scripted_pool.for_role("planner")))
        self.assertTrue(is_live_network_llm_client(live_pool))
        self.assertTrue(is_live_network_llm_client(live_pool.for_role("worker")))

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for idx in (1, 2):
                (root / f"mod_{idx}.py").write_text(
                    f"def fn_{idx}():\n    return {idx}\n",
                    encoding="utf-8",
                )
            graph = SecurityGraph()
            for idx in (1, 2):
                graph.upsert_node(
                    SecurityNode(
                        node_id=f"ep:{idx}",
                        node_type=NodeType.CODE_ENDPOINT,
                        layer=ControlLayer.CODE,
                        name=f"/ep/{idx}",
                        attributes={"file": f"mod_{idx}.py"},
                        project_id="par",
                    )
                )

            class _CountingClient:
                """Non-live client recording how many batch sessions overlap."""

                def __init__(self) -> None:
                    self.active = {"cur": 0, "peak": 0}
                    self._lock = threading.Lock()

                def complete(
                    self,
                    messages: list[dict[str, Any]],
                    tools: list[dict[str, Any]] | None = None,
                ) -> dict[str, Any]:
                    del messages, tools
                    with self._lock:
                        self.active["cur"] += 1
                        self.active["peak"] = max(self.active["peak"], self.active["cur"])
                    time.sleep(0.05)
                    with self._lock:
                        self.active["cur"] -= 1
                    return {
                        "content": "done",
                        "tool_calls": [],
                        "usage": {"prompt_tokens": 1, "completion_tokens": 1},
                    }

            class _LiveNetworkClient(OpenAICompatibleClient):
                """Live-network client that never issues HTTP calls but keeps live semantics."""

                def __init__(self) -> None:
                    super().__init__("http://127.0.0.1:9999/v1", "test-model")
                    self.active = {"cur": 0, "peak": 0}
                    self._lock = threading.Lock()

                def complete(
                    self,
                    messages: list[dict[str, Any]],
                    tools: list[dict[str, Any]] | None = None,
                ) -> dict[str, Any]:
                    del messages, tools
                    with self._lock:
                        self.active["cur"] += 1
                        self.active["peak"] = max(self.active["peak"], self.active["cur"])
                    time.sleep(0.05)
                    with self._lock:
                        self.active["cur"] -= 1
                    return {
                        "content": "done",
                        "tool_calls": [],
                        "usage": {"prompt_tokens": 1, "completion_tokens": 1},
                    }

            # A non-live provider keeps the audit batches serial.
            scripted_client = _CountingClient()
            CodeAuditAgent(
                llm_client=scripted_client,  # type: ignore[arg-type]
                workspace_root=root,
                batch_size=1,
            ).audit(graph, project_id="par")
            self.assertEqual(scripted_client.active["peak"], 1)

            # A live-network provider parallelizes the audit batches.
            live_client = _LiveNetworkClient()
            CodeAuditAgent(llm_client=live_client, workspace_root=root, batch_size=1).audit(
                graph, project_id="par"
            )
            self.assertGreaterEqual(live_client.active["peak"], 2)

    def test_modernized_code_and_config_tools(self) -> None:
        from wallfacer.agentcore import RegexRedactor
        from wallfacer.agentcore.code_tools import (
            FindCallersTool,
            GetFileOutlineTool,
            ListWorkspaceFilesTool,
            ReadCodeContextTool,
            SearchCodeTool,
        )
        from wallfacer.agentcore.config_tools import FindConfigReferencesTool

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "htdocs" / "admin").mkdir(parents=True)
            (root / "htdocs" / "includes").mkdir(parents=True)
            (root / "htdocs" / "admin" / "user.php").write_text(
                "<?php\n"
                "abstract class UserService {\n"
                "    public static function fetchAdmin($id) {\n"
                "        return queryDb($id);\n"
                "    }\n"
                "    protected function checkPerm() {}\n"
                "}\n"
                "SELECT * FROM users;\n"
                "select * from orders;\n",
                encoding="utf-8",
            )
            (root / "htdocs" / "admin" / "noisy.php").write_text(
                "\n".join(f"select row_{i};" for i in range(10)) + "\n" + ("M" * 3000) + " select_min\n",
                encoding="utf-8",
            )
            (root / "htdocs" / "includes" / "vendor.php").write_text(
                "select * from vendor;\nqueryDb(1);\n",
                encoding="utf-8",
            )
            (root / "service.go").write_text(
                "package main\nfunc (s *Server) HandleAdmin(w int) {}\n",
                encoding="utf-8",
            )
            (root / "handler.ts").write_text(
                "export interface AuthCtx { role: string }\n"
                "export const checkAuth = async (req: AuthCtx) => true;\n",
                encoding="utf-8",
            )
            (root / "Caddyfile").write_text(
                "handle /admin/* {\n  reverse_proxy dolibarr-backend:18081\n}\n",
                encoding="utf-8",
            )

            redactor = RegexRedactor()

            # 1) ReadCodeContextTool: offset/limit + minified line clipping + next_start_line
            reader = ReadCodeContextTool(root, redactor)
            r_res = reader.execute({"path": "htdocs/admin/noisy.php", "offset": 10, "limit": 2})
            self.assertEqual(r_res["start_line"], 10)
            self.assertEqual(r_res["end_line"], 11)
            self.assertIn("[+", r_res["content"])  # 3000-char line clipped at 2000 chars
            r_trunc = reader.execute({"path": "htdocs/admin/noisy.php", "offset": 1, "limit": 1000})
            self.assertTrue(r_trunc["truncated"] or r_trunc["end_line"] == 11)

            # 2) ListWorkspaceFilesTool: exclude_pattern removes vendor/includes noise
            lister = ListWorkspaceFilesTool(root)
            listed = lister.execute({"exclude_pattern": "**/includes/**"})
            self.assertFalse(any("includes/" in p for p in listed["files"]))
            self.assertTrue(any(p.endswith("user.php") for p in listed["files"]))

            # 3) GetFileOutlineTool: PHP modifiers, Go receivers, TS interfaces/arrow funcs
            outliner = GetFileOutlineTool(root, redactor)
            php_syms = [s["name"] for s in outliner.execute({"path": "htdocs/admin/user.php"})["symbols"]]
            self.assertEqual(php_syms, ["UserService", "fetchAdmin", "checkPerm"])
            go_syms = [s["name"] for s in outliner.execute({"path": "service.go"})["symbols"]]
            self.assertEqual(go_syms, ["HandleAdmin"])
            ts_syms = [s["name"] for s in outliner.execute({"path": "handler.ts"})["symbols"]]
            self.assertEqual(ts_syms, ["AuthCtx", "checkAuth"])

            # 4) SearchCodeTool: case_sensitive=False, exclude_glob, max_matches_per_file,
            # offset, line clip. The GNU grep backend and the pure-Python backend must
            # expose the same behaviour, so both are exercised through the public
            # constructor.
            python_searcher = SearchCodeTool(
                root,
                redactor,
                rg_executable=None,
                grep_executable=None,
            )
            grep_searcher = SearchCodeTool(
                root,
                redactor,
                rg_executable=None,
                grep_executable=shutil.which("grep") or "grep",
            )
            for searcher in (grep_searcher, python_searcher):
                s1 = searcher.execute(
                    {
                        "pattern": "SELECT",
                        "case_sensitive": False,
                        "exclude_glob": "**/includes/**",
                        "max_matches_per_file": 2,
                        "max_matches": 3,
                        "offset": 0,
                    }
                )
                s2 = searcher.execute(
                    {
                        "pattern": "SELECT",
                        "case_sensitive": False,
                        "exclude_glob": "**/includes/**",
                        "max_matches_per_file": 2,
                        "max_matches": 3,
                        "offset": 3,
                    }
                )
                self.assertEqual(s1["count"], 3)
                self.assertTrue(s1["truncated"])
                self.assertEqual(s1["next_offset"], 3)
                self.assertFalse(any("includes/" in m["path"] for m in s1["matches"]))
                # 2 matches from noisy.php + 2 from user.php = 4 total -> page 2 has 1 hit
                self.assertEqual(s2["count"], 1)
                self.assertFalse(s2["truncated"])

                # Verify minified match line clipping in search_code
                clipped_search = searcher.execute({"pattern": "select_min"})
                self.assertEqual(clipped_search["count"], 1)
                self.assertIn("[+", clipped_search["matches"][0]["snippet"])

            # 5) FindCallersTool with fast pre-filter + exclude_glob
            callers_tool = FindCallersTool(root, redactor)
            c_res = callers_tool.execute({"symbol": "queryDb", "exclude_glob": "**/includes/**"})
            self.assertEqual(c_res["count"], 1)
            self.assertTrue(c_res["callers"][0]["path"].endswith("user.php"))

            # 6) FindConfigReferencesTool with fast pre-filter + context_lines
            cfg_refs = FindConfigReferencesTool(root, redactor)
            ref_res = cfg_refs.execute({"identifier": "dolibarr-backend", "context_lines": 1})
            self.assertEqual(ref_res["count"], 1)
            self.assertTrue(ref_res["matches"][0]["path"].endswith("Caddyfile"))
            self.assertEqual(len(ref_res["matches"][0]["context"]), 3)


class CodeToolSpanCapGuardrailTests(unittest.TestCase):
    """Regression tests for this domain."""

    def test_code_tools_span_cap_and_write_guardrails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            app = root / "app.py"
            app.write_text("\n".join(f"line_{i} = {i}" for i in range(1, 701)), encoding="utf-8")
            session = CodeAuditSessionState()
            redactor = RegexRedactor()
            reader = ReadCodeContextTool(root, redactor, session=session)
            res = reader.execute({"path": "app.py", "start_line": 1, "end_line": 700})
            self.assertTrue(res["truncated"])
            self.assertLessEqual(res["end_line"], 80)
            self.assertTrue(session.has_read_range(app, 1, res["end_line"]))
            self.assertFalse(session.has_read_range(app, 650, 650))

            graph = SecurityGraph()
            graph.upsert_node(
                SecurityNode("waf-node", NodeType.WAF_POLICY, ControlLayer.WAF, "waf")
            )
            graph.upsert_node(
                SecurityNode(
                    "sink-1",
                    NodeType.CODE_SINK,
                    ControlLayer.CODE,
                    "sink",
                    {"file": "app.py", "line": 50, "end_line": 52, "vuln_type": "SQLi"},
                )
            )
            writer = RecordCodeFindingTool(graph, "default", root, redactor, session=session)
            with self.assertRaises(ToolInputError):
                writer.execute(
                    {
                        "file_path": "app.py",
                        "start_line": 5,
                        "end_line": None,
                        "vuln_type": "SQLi",
                        "sink_name": "exec",
                        "summary": "bad",
                        "sink_id": "waf-node",
                        "evidence_refs": ["app.py:5-5"],
                    }
                )

            reviewer = ReviewAstFindingTool(graph, "default", root, redactor, session=session)
            with self.assertRaises(ToolInputError):
                reviewer.execute(
                    {
                        "sink_id": "sink-1",
                        "verdict": "false_positive",
                        "file_path": "app.py",
                        "start_line": 5,
                        "reason": "wrong line cited",
                        "evidence_refs": ["app.py:5-5"],
                    }
                )


class ReviewAstFindingContractTests(unittest.TestCase):
    """AST review verdicts must be validated before touching the graph."""

    def test_review_ast_finding_rejects_invalid_confidence_without_writing(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "app.py").write_text("eval(x)\n", encoding="utf-8")
            store = SecurityGraph()
            store.upsert_node(
                SecurityNode(
                    "sink:ast:1",
                    NodeType.CODE_SINK,
                    ControlLayer.CODE,
                    "eval",
                    {"file": "app.py", "line": 1},
                    "p",
                )
            )
            session = CodeAuditSessionState()
            session.mark_read(root / "app.py", 1, 1)
            tool = ReviewAstFindingTool(
                store=store,
                project_id="p",
                workspace_root=root,
                redactor=RegexRedactor(),
                session=session,
            )
            with self.assertRaises(ToolInputError):
                tool.execute(
                    {
                        "sink_id": "sink:ast:1",
                        "verdict": "confirmed",
                        "confidence": "not-a-float",
                        "reason": "test",
                        "file_path": "app.py",
                        "start_line": 1,
                        "evidence_refs": ["app.py:1"],
                    }
                )
            node = store.get_node("sink:ast:1", project_id="p")
            assert node is not None
            self.assertNotIn("review_status", node.attributes)


if __name__ == "__main__":
    unittest.main()
