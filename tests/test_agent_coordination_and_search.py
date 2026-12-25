"""Tests for grep search fallback, model-aware compaction, disjoint batching, and SharedWorkLedger."""

from __future__ import annotations

import json
import os
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

from wallfacer.agentcore import (
    DEFAULT_MAX_CONTEXT_TOKENS,
    AgentBudget,
    AgentHarness,
    CodeAuditSessionState,
    ModelPool,
    ModelProvider,
    OpenAICompatibleClient,
    RegexRedactor,
    ScriptedLLMClient,
    SharedWorkLedger,
    build_code_audit_tools,
    build_config_recon_tools,
    build_workspace_map,
    infer_model_context_window,
    resolve_client_context_window,
)
from wallfacer.agentcore import code_tools as code_tools_mod
from wallfacer.agentcore.harness import _compact_tool_messages
from wallfacer.deduction.code_audit import CodeAuditAgent, _partition_audit_batches
from wallfacer.graph import SecurityGraph
from wallfacer.graph.config_recon import ConfigReconAgent, _partition_recon_batches
from wallfacer.graph.exploration import ExplorationGraph
from wallfacer.models import ControlLayer, NodeType, SecurityNode


class SearchCodeGrepFallbackTests(unittest.TestCase):
    """Verify GNU grep fallback matches pure-Python search semantics and confinement."""

    def test_grep_fallback_parity_hidden_files_secret_exclusion_and_boundaries(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / ".git").mkdir()
            (root / ".git" / "config").write_text("GETPOST inside git\n", encoding="utf-8")
            (root / ".env").write_text("API_KEY=GETPOST_SECRET\n", encoding="utf-8")
            (root / ".htaccess").write_text("RewriteRule GETPOST_HIDDEN /index.php\n", encoding="utf-8")
            (root / "app").mkdir()
            (root / "app" / "one.php").write_text(
                "<?php\n$a = GETPOST('id', 123);\n$b = GETPOST('name', 456);\n",
                encoding="utf-8",
            )
            (root / "app" / "two.php").write_text(
                "<?php\n// GETPOST match 3\n",
                encoding="utf-8",
            )

            tool = code_tools_mod.SearchCodeTool(root, RegexRedactor())
            with mock.patch.object(code_tools_mod, "_RG_EXECUTABLE", None):
                grep_content = tool.execute({"pattern": "GETPOST", "max_matches": 4})
                grep_files = tool.execute(
                    {"pattern": "GETPOST", "output_mode": "files_with_matches", "max_matches": 10}
                )
                grep_pcre = tool.execute(
                    {"pattern": r"GETPOST\('[^']+',\s*\d+\)", "is_regex": True, "max_matches": 10}
                )
                grep_exact = tool.execute({"pattern": "GETPOST", "max_matches": 4})
                grep_trunc = tool.execute({"pattern": "GETPOST", "max_matches": 2})

            with (
                mock.patch.object(code_tools_mod, "_RG_EXECUTABLE", None),
                mock.patch.object(code_tools_mod, "_GREP_EXECUTABLE", None),
            ):
                py_content = tool.execute({"pattern": "GETPOST", "max_matches": 4})
                py_files = tool.execute(
                    {"pattern": "GETPOST", "output_mode": "files_with_matches", "max_matches": 10}
                )

            grep_paths = {m["path"] for m in grep_content["matches"]}
            py_paths = {m["path"] for m in py_content["matches"]}
            self.assertEqual(grep_paths, py_paths)
            self.assertTrue(any(p.endswith("/.htaccess") for p in grep_paths))
            self.assertFalse(any(p.endswith("/.env") for p in grep_paths))
            self.assertFalse(any(".git" in p for p in grep_paths))
            self.assertEqual(grep_files["file_count"], py_files["file_count"])
            self.assertEqual(grep_files["total_matches"], py_files["total_matches"])
            self.assertEqual(grep_pcre["count"], 2)
            # Exact max_matches (4 hits == max_matches 4) must not report truncated=True.
            self.assertEqual(grep_exact["count"], 4)
            self.assertFalse(grep_exact["truncated"])
            # 2 < 4 must report truncated=True.
            self.assertEqual(grep_trunc["count"], 2)
            self.assertTrue(grep_trunc["truncated"])


class ContextWindowAndSmartCompactionTests(unittest.TestCase):
    """Verify model-aware context window inference and structured head/tail compaction."""

    def test_default_budget_and_model_window_resolution(self) -> None:
        self.assertEqual(DEFAULT_MAX_CONTEXT_TOKENS, 400_000)
        self.assertEqual(AgentBudget().max_context_tokens, 400_000)
        self.assertEqual(AgentBudget().compact_trigger_ratio, 0.8)
        self.assertEqual(infer_model_context_window("claude-sonnet-4"), 400_000)
        self.assertEqual(infer_model_context_window("MiniMax-M3.1-Flash"), 400_000)
        self.assertEqual(infer_model_context_window("gemini-2.5-pro"), 1_000_000)
        self.assertEqual(infer_model_context_window("gpt-4-0613"), 32_000)
        self.assertEqual(infer_model_context_window("unknown-custom-model"), 400_000)

        with mock.patch.dict(os.environ, {"WALLFACER_LLM_CONTEXT_WINDOW": ""}, clear=False):
            c_small = OpenAICompatibleClient("https://example.invalid/v1", "gpt-4-0613")
            c_big = OpenAICompatibleClient("https://example.invalid/v1", "gemini-2.5-pro")
            c_explicit = OpenAICompatibleClient(
                "https://example.invalid/v1",
                "custom-model",
                context_window=256_000,
            )
            self.assertEqual(resolve_client_context_window(c_small), (32_000, False))
            self.assertEqual(resolve_client_context_window(c_big), (1_000_000, False))
            self.assertEqual(resolve_client_context_window(c_explicit), (256_000, True))
            pool = ModelPool(
                [
                    ModelProvider("p1", c_big, priority=1),
                    ModelProvider("p2", c_small, priority=2),
                ]
            )
            self.assertEqual(resolve_client_context_window(pool), (32_000, False))

        with mock.patch.dict(os.environ, {"WALLFACER_LLM_CONTEXT_WINDOW": "512000"}, clear=False):
            c_env = OpenAICompatibleClient("https://example.invalid/v1", "MiniMax-M3.1-Flash")
            self.assertEqual(resolve_client_context_window(c_env), (512_000, True))

    def test_structured_head_tail_compaction_and_idempotence(self) -> None:
        read_payload = json.dumps(
            {
                "path": "htdocs/admin/user.php",
                "start_line": 10,
                "end_line": 210,
                "snippet": "HEAD_MARKER " + ("x" * 600) + " TAIL_MARKER",
            }
        )
        search_payload = json.dumps(
            {
                "pattern": "restrictedArea",
                "output_mode": "files_with_matches",
                "files": [
                    {"path": "htdocs/admin/user.php", "matches": 3},
                    {"path": "htdocs/api/index.php", "matches": 1},
                ],
                "padding": "y" * 500,
            }
        )
        msgs = [
            {"role": "system", "content": "sys"},
            {"role": "user", "content": "go"},
            {"role": "tool", "name": "read_code_context", "content": read_payload},
            {"role": "tool", "name": "search_code", "content": search_payload},
            {"role": "tool", "name": "read_code_context", "content": "recent intact output"},
        ]
        compacted = _compact_tool_messages(
            msgs,
            keep_recent=1,
            max_context_tokens=500,
            compact_trigger_ratio=0.5,
        )
        self.assertIsNot(compacted, msgs)
        self.assertIn("[compacted earlier tool result: read_code_context", compacted[2]["content"])
        self.assertIn("loc=htdocs/admin/user.php:10-210", compacted[2]["content"])
        self.assertIn("HEAD_MARKER", compacted[2]["content"])
        self.assertIn("TAIL_MARKER", compacted[2]["content"])
        self.assertIn("pattern='restrictedArea'", compacted[3]["content"])
        self.assertIn("htdocs/admin/user.php", compacted[3]["content"])
        self.assertEqual(compacted[4]["content"], "recent intact output")

        # Calling compaction again on already-compacted history returns the exact same object.
        second_pass = _compact_tool_messages(
            compacted,
            keep_recent=1,
            max_context_tokens=500,
            compact_trigger_ratio=0.5,
        )
        self.assertIs(second_pass, compacted)

    def test_harness_respects_smaller_client_context_window(self) -> None:
        class _WindowedScriptedClient(ScriptedLLMClient):
            context_window = 1000
            _explicit_context_window = False

        class _BigTool:
            name = "echo"
            description = "echo"
            input_schema = {"type": "object", "properties": {}}

            def execute(self, args: dict[str, object]) -> dict[str, object]:
                return {"data": "A" * 2500}

        client = _WindowedScriptedClient(
            [
                {
                    "content": "",
                    "tool_calls": [{"id": "c1", "function": {"name": "echo", "arguments": "{}"}}],
                    "usage": {"prompt_tokens": 200, "completion_tokens": 10},
                },
                {
                    "content": "",
                    "tool_calls": [{"id": "c2", "function": {"name": "echo", "arguments": "{}"}}],
                    "usage": {"prompt_tokens": 800, "completion_tokens": 10},
                },
                {"content": "done", "usage": {"prompt_tokens": 300, "completion_tokens": 10}},
            ]
        )
        harness = AgentHarness(
            llm_client=client,
            tools=[_BigTool()],
            budget=AgentBudget(max_context_tokens=128_000, compact_trigger_ratio=0.7),
            compact_keep_recent_tools=1,
        )
        res = harness.run("sys", "usr")
        self.assertEqual(res.final_answer, "done")
        # Third LLM turn must have compacted tool message #1 due to client window 1000 * 0.7 = 700.
        turn3_tools = [m for m in client.recorded_messages[2] if m.get("role") == "tool"]
        self.assertIn("[compacted earlier tool result: echo", turn3_tools[0]["content"])
        self.assertNotIn("[compacted earlier tool result:", turn3_tools[1]["content"])


class SharedWorkLedgerAndWorkspaceMapTests(unittest.TestCase):
    """Verify peer duplicate hints on SharedWorkLedger and bounded workspace maps."""

    def test_shared_work_ledger_flags_peer_duplicates_across_tools(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cfg = root / "Caddyfile"
            cfg.write_text("handle /admin/* {\n  reverse_proxy 127.0.0.1:8080\n}\n", encoding="utf-8")
            src = root / "app.php"
            src.write_text("<?php\n$id = $_GET['id'];\nquery($id);\n", encoding="utf-8")

            store = SecurityGraph()
            store.upsert_node(
                SecurityNode("ingress:admin", NodeType.INGRESS_ROUTE, ControlLayer.WAF, "/admin", project_id="p")
            )
            store.upsert_node(
                SecurityNode("ep:admin", NodeType.CODE_ENDPOINT, ControlLayer.CODE, "admin", project_id="p")
            )
            exp = ExplorationGraph()
            ledger = SharedWorkLedger()

            sess1 = CodeAuditSessionState()
            sess2 = CodeAuditSessionState()
            tools1 = {
                t.name: t
                for t in build_config_recon_tools(
                    store, "p", root, session=sess1, exploration=exp, work_ledger=ledger, worker_id="batch-1"
                )
            }
            tools2 = {
                t.name: t
                for t in build_config_recon_tools(
                    store, "p", root, session=sess2, exploration=exp, work_ledger=ledger, worker_id="batch-2"
                )
            }
            tools1["read_code_context"].execute({"path": "Caddyfile", "start_line": 1, "end_line": 3})
            tools2["read_code_context"].execute({"path": "Caddyfile", "start_line": 1, "end_line": 3})

            r1 = tools1["record_alignment_edge"].execute(
                {
                    "source_id": "ingress:admin",
                    "target_id": "ep:admin",
                    "relation": "EXPOSES",
                    "file_path": "Caddyfile",
                    "start_line": 1,
                    "end_line": 3,
                    "summary": "Caddy exposes admin",
                }
            )
            self.assertNotIn("peer_duplicate", r1)

            # Same worker updating its own claim is NOT flagged as peer_duplicate.
            r1_again = tools1["record_alignment_edge"].execute(
                {
                    "source_id": "ingress:admin",
                    "target_id": "ep:admin",
                    "relation": "EXPOSES",
                    "file_path": "Caddyfile",
                    "start_line": 1,
                    "end_line": 3,
                    "summary": "Caddy exposes admin refined",
                }
            )
            self.assertNotIn("peer_duplicate", r1_again)

            # Sibling worker writing the same edge receives peer_duplicate hint.
            r2 = tools2["record_alignment_edge"].execute(
                {
                    "source_id": "ingress:admin",
                    "target_id": "ep:admin",
                    "relation": "EXPOSES",
                    "file_path": "Caddyfile",
                    "start_line": 1,
                    "end_line": 3,
                    "summary": "Caddy exposes admin duplicate",
                }
            )
            self.assertTrue(r2.get("peer_duplicate"))
            self.assertEqual(r2.get("recorded_by"), "batch-1")

            # CodeAudit tools share the same mechanism.
            c_sess1 = CodeAuditSessionState()
            c_sess2 = CodeAuditSessionState()
            ctools1 = {
                t.name: t
                for t in build_code_audit_tools(
                    store, "p", root, session=c_sess1, work_ledger=ledger, worker_id="audit-1"
                )
            }
            ctools2 = {
                t.name: t
                for t in build_code_audit_tools(
                    store, "p", root, session=c_sess2, work_ledger=ledger, worker_id="audit-2"
                )
            }
            ctools1["read_code_context"].execute({"path": "app.php", "start_line": 1, "end_line": 3})
            ctools2["read_code_context"].execute({"path": "app.php", "start_line": 1, "end_line": 3})
            cf1 = ctools1["record_code_finding"].execute(
                {
                    "file_path": "app.php",
                    "start_line": 2,
                    "end_line": 3,
                    "vuln_type": "SQLi",
                    "sink_name": "query",
                    "summary": "unsanitized query",
                    "evidence_refs": ["app.php:2-3"],
                }
            )
            self.assertNotIn("peer_duplicate", cf1)
            cf2 = ctools2["record_code_finding"].execute(
                {
                    "file_path": "app.php",
                    "start_line": 2,
                    "end_line": 3,
                    "vuln_type": "SQLi",
                    "sink_name": "query",
                    "summary": "unsanitized query duplicate",
                    "evidence_refs": ["app.php:2-3"],
                }
            )
            self.assertTrue(cf2.get("peer_duplicate"))
            self.assertEqual(cf2.get("recorded_by"), "audit-1")

            # review_ast_finding must also deduplicate across sibling workers via work_ledger.
            sink_id = cf1["sink_id"]
            rv1 = ctools1["review_ast_finding"].execute(
                {
                    "sink_id": sink_id,
                    "verdict": "confirmed",
                    "file_path": "app.php",
                    "start_line": 2,
                    "reason": "verified unsanitized input",
                    "evidence_refs": ["app.php:2-3"],
                }
            )
            self.assertNotIn("peer_duplicate", rv1)
            rv1_again = ctools1["review_ast_finding"].execute(
                {
                    "sink_id": sink_id,
                    "verdict": "confirmed",
                    "file_path": "app.php",
                    "start_line": 2,
                    "reason": "refined confirmation",
                    "evidence_refs": ["app.php:2-3"],
                }
            )
            self.assertNotIn("peer_duplicate", rv1_again)
            rv2 = ctools2["review_ast_finding"].execute(
                {
                    "sink_id": sink_id,
                    "verdict": "confirmed",
                    "file_path": "app.php",
                    "start_line": 2,
                    "reason": "duplicate review",
                    "evidence_refs": ["app.php:2-3"],
                }
            )
            self.assertTrue(rv2.get("peer_duplicate"))
            self.assertEqual(rv2.get("recorded_by"), "audit-1")
            self.assertIn("audit-1", str(rv2.get("coordination_hint")))

    def test_workspace_map_skips_secrets_and_skip_dirs(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / ".git").mkdir()
            (root / ".git" / "HEAD").write_text("ref: main\n", encoding="utf-8")
            (root / ".env.local").write_text("SECRET=1\n", encoding="utf-8")
            (root / "sources").mkdir()
            (root / "sources" / "Caddyfile").write_text(":80 {}\n", encoding="utf-8")
            wmap = build_workspace_map([root], max_depth=2, max_entries=20)
            self.assertTrue(any("Caddyfile" in entry for entry in wmap))
            self.assertFalse(any(".env.local" in entry for entry in wmap))
            self.assertFalse(any(".git" in entry for entry in wmap))


class DisjointBatchPartitionAndHandoffTests(unittest.TestCase):
    """Verify disjoint domain batching in ConfigReconAgent and CodeAuditAgent."""

    def test_recon_disjoint_domain_partitioning(self) -> None:
        targets = [
            {"node_id": f"ingress:{i}", "node_type": "ingress_route", "layer": "waf", "file": "Caddyfile"}
            for i in range(6)
        ] + [
            {"node_id": f"host:{i}", "node_type": "host", "layer": "host", "file": "host.json"}
            for i in range(6)
        ] + [
            {"node_id": f"iam:{i}", "node_type": "iam_role", "layer": "identity", "file": "iam.json"}
            for i in range(6)
        ]
        # Concurrent mode splits cleanly into 3 disjoint domain batches instead of 4 straggler chunks.
        conc_batches = _partition_recon_batches(targets, batch_size=5, max_batches=6, concurrency=3)
        self.assertEqual(len(conc_batches), 3)
        self.assertEqual([d for d, _ in conc_batches], ["perimeter_waf", "host_runtime_edr", "app_iam_infra"])
        self.assertEqual([len(items) for _, items in conc_batches], [6, 6, 6])

        # Serial mode preserves deterministic fixed batch_size slicing.
        serial_batches = _partition_recon_batches(targets, batch_size=5, max_batches=6, concurrency=1)
        self.assertEqual([len(items) for _, items in serial_batches], [5, 5, 5, 3])

    def test_code_audit_concurrent_sharding_and_recon_context_brief(self) -> None:
        targets = [
            {"kind": "config_handoff", "target_id": f"h:{i}", "route_or_path": f"/mod{i}/index.php", "risk_score": 85}
            for i in range(6)
        ] + [
            {"kind": "high_risk_dir", "target_id": "dir:api", "directory": "htdocs/api", "risk_score": 60},
            {"kind": "high_risk_dir", "target_id": "dir:user", "directory": "htdocs/user", "risk_score": 60},
        ]
        # Serial mode keeps adaptive single batch when batch_size=None.
        serial = _partition_audit_batches(targets, batch_size=None, max_batches=6, group_by_resource=False, concurrency=1)
        self.assertEqual(len(serial), 1)

        # Concurrent mode shards PHP/non-AST targets across 3 balanced batches.
        parallel = _partition_audit_batches(targets, batch_size=None, max_batches=6, group_by_resource=False, concurrency=3)
        self.assertEqual(len(parallel), 3)
        self.assertEqual(sum(len(b) for b in parallel), len(targets))

        # End-to-end CodeAuditAgent injects workspace_map, recon_context_summary, peer_batch_scopes,
        # and batch-scoped config_recon_audit_requests.
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "htdocs").mkdir()
            (root / "htdocs" / "index.php").write_text("<?php echo 1;\n", encoding="utf-8")

            store = SecurityGraph()
            store.upsert_node(
                SecurityNode(
                    node_id="cfg:ingress_route:Caddyfile:1",
                    node_type=NodeType.INGRESS_ROUTE,
                    layer=ControlLayer.WAF,
                    name="Caddy /dav exposure",
                    attributes={
                        "detector": "config-recon-agent",
                        "file": "Caddyfile",
                        "line": 1,
                        "path": "/dav/*",
                        "summary": "WebDAV exposed without WAF",
                    },
                    project_id="p",
                )
            )
            exp = ExplorationGraph()
            for i in range(6):
                exp.record_hint(
                    f"Audit mod{i}",
                    node_id=f"hint:p:code-audit-req:{i}",
                    summary=f"Exposed route /mod{i}",
                    attributes={
                        "handoff_target": "code_audit",
                        "target_area": f"mod{i}",
                        "route_or_path": f"/mod{i}/index.php",
                        "priority": "high",
                    },
                )

            prompts_seen: list[dict[str, object]] = []
            lock = threading.Lock()

            class _CapturingClient:
                def complete(self, messages: list[dict[str, object]], tools: object = None) -> dict[str, object]:
                    user_msg = str(messages[1]["content"])
                    payload = json.loads(user_msg.split(":\n", 1)[1])
                    with lock:
                        prompts_seen.append(payload)
                    return {"content": "audited", "usage": {"prompt_tokens": 100, "completion_tokens": 10}}

            agent = CodeAuditAgent(
                llm_client=_CapturingClient(),  # type: ignore[arg-type]
                workspace_root=root,
                exploration=exp,
                max_batch_concurrency=3,
            )
            report = agent.audit(store, project_id="p")
            self.assertEqual(len(report.agent_runs), 3)
            self.assertEqual(len(prompts_seen), 3)
            all_handoff_ids: list[str] = []
            for p in prompts_seen:
                self.assertIn("workspace_map", p)
                self.assertIn("recon_context_summary", p)
                self.assertIn("peer_batch_scopes", p)
                reqs = p["config_recon_audit_requests"]
                self.assertIsInstance(reqs, list)
                assert isinstance(reqs, list)
                all_handoff_ids.extend(str(r["node_id"]) for r in reqs)
            # Every handoff was assigned to exactly one batch (zero duplication across batches).
            self.assertEqual(len(all_handoff_ids), 6)
            self.assertEqual(len(set(all_handoff_ids)), 6)

    def test_config_recon_injects_owned_domain_peer_domains_and_workspace_map(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "Caddyfile").write_text(":80 {}\n", encoding="utf-8")
            store = SecurityGraph()
            store.upsert_node(
                SecurityNode("ingress:a", NodeType.INGRESS_ROUTE, ControlLayer.WAF, "/a", project_id="p")
            )
            store.upsert_node(
                SecurityNode("host:a", NodeType.HOST, ControlLayer.HOST, "node-a", project_id="p")
            )
            prompts_seen: list[dict[str, object]] = []
            lock = threading.Lock()

            class _CapturingClient:
                def complete(self, messages: list[dict[str, object]], tools: object = None) -> dict[str, object]:
                    user_msg = str(messages[1]["content"])
                    payload = json.loads(user_msg.split(":\n", 1)[1])
                    with lock:
                        prompts_seen.append(payload)
                    return {"content": "recon done", "usage": {"prompt_tokens": 100, "completion_tokens": 10}}

            agent = ConfigReconAgent(
                llm_client=_CapturingClient(),  # type: ignore[arg-type]
                workspace_root=root,
                max_batch_concurrency=3,
            )
            report = agent.recon(store, project_id="p")
            self.assertEqual(len(report.agent_runs), 2)
            domains = {p["owned_domain"] for p in prompts_seen}
            self.assertEqual(domains, {"perimeter_waf", "host_runtime_edr"})
            for p in prompts_seen:
                self.assertIn("workspace_map", p)
                self.assertIn("peer_domains", p)
                self.assertEqual(len(p["peer_domains"]), 1)  # type: ignore[arg-type]

    def test_l1_preserves_write_tools_folds_assistant_prose_and_l2_l3_recover_overflow(self) -> None:
        from wallfacer.agentcore.harness import _compact_to_checkpoint
        from wallfacer.agentcore.llm import LLMProviderError

        write_payload = json.dumps(
            {
                "source_id": "proxy:caddy:/admin",
                "target_id": "host:app-1",
                "relation": "DEPLOYED_ON",
                "note": "W" * 400,
            }
        )
        read_payload = json.dumps(
            {"path": "htdocs/a.php", "start_line": 1, "end_line": 50, "snippet": "R" * 600}
        )
        verbose_asst = "LONG_REASONING_HEAD " + ("T" * 500) + " LONG_REASONING_TAIL"
        msgs = [
            {"role": "system", "content": "sys"},
            {"role": "user", "content": "start"},
            {"role": "assistant", "content": verbose_asst, "tool_calls": []},
            {"role": "tool", "name": "read_code_context", "content": read_payload},
            {"role": "tool", "name": "record_alignment_edge", "content": write_payload},
            {"role": "assistant", "content": "recent1", "tool_calls": []},
            {"role": "tool", "name": "read_code_context", "content": "latest"},
        ]
        compacted = _compact_tool_messages(
            msgs,
            keep_recent=1,
            max_context_tokens=500,
            compact_trigger_ratio=0.5,
            keep_recent_assistants=1,
        )
        # Older assistant prose folded; read_code_context folded; write tool preserved verbatim!
        self.assertIn("[compacted earlier reasoning", compacted[2]["content"])
        self.assertIn("[compacted earlier tool result: read_code_context", compacted[3]["content"])
        self.assertEqual(compacted[4]["content"], write_payload)

        # L2 checkpoint replaces older turns while rehydrating inspected files and persisted writes.
        long_msgs: list[dict[str, object]] = [
            {"role": "system", "content": "sys"},
            {"role": "user", "content": "goal"},
        ]
        for i in range(6):
            long_msgs.append({"role": "assistant", "content": f"step {i} analysis", "tool_calls": []})
            long_msgs.append(
                {
                    "role": "tool",
                    "name": "record_alignment_edge" if i == 1 else "read_code_context",
                    "content": write_payload if i == 1 else read_payload,
                }
            )
        checkpointed = _compact_to_checkpoint(
            long_msgs,  # type: ignore[arg-type]
            llm_client=ScriptedLLMClient([]),
            redactor=RegexRedactor(),
            keep_recent_turns=2,
            allow_llm_summary=False,
        )
        self.assertLess(len(checkpointed), len(long_msgs))
        self.assertIn("[Working-Memory Checkpoint", str(checkpointed[2]["content"]))
        self.assertIn("record_alignment_edge", str(checkpointed[2]["content"]))
        self.assertIn("htdocs/a.php:1-50", str(checkpointed[2]["content"]))

        # L3 reactive overflow recovery: API raises context_length_exceeded once, harness compacts & retries.
        class _OverflowOnceClient:
            def __init__(self) -> None:
                self.calls = 0
                self.recorded: list[list[dict[str, object]]] = []

            def complete(
                self,
                messages: list[dict[str, object]],
                tools: object = None,
            ) -> dict[str, object]:
                self.calls += 1
                self.recorded.append([dict(m) for m in messages])
                if self.calls <= 5:
                    return {
                        "content": f"turn {self.calls} " + ("Z" * 400),
                        "tool_calls": [
                            {
                                "id": f"c{self.calls}",
                                "function": {"name": "read_code_context", "arguments": json.dumps({"n": self.calls})},
                            }
                        ],
                        "usage": {"prompt_tokens": 500, "completion_tokens": 20},
                    }
                if self.calls == 6:
                    raise LLMProviderError(
                        "HTTP 400: maximum context length exceeded",
                        status_code=400,
                        failure_kind="request",
                        is_context_overflow=True,
                    )
                return {
                    "content": "recovered after overflow",
                    "tool_calls": [],
                    "usage": {"prompt_tokens": 200, "completion_tokens": 10},
                }

        class _DummyReadTool:
            name = "read_code_context"
            description = "read"
            input_schema = {"type": "object", "properties": {"n": {"type": "integer"}}}

            def execute(self, args: dict[str, object]) -> dict[str, object]:
                return {"path": f"file_{args.get('n')}.php", "snippet": "X" * 800}

        overflow_client = _OverflowOnceClient()
        harness = AgentHarness(
            llm_client=overflow_client,  # type: ignore[arg-type]
            tools=[_DummyReadTool()],
            budget=AgentBudget(max_steps=10, max_tool_calls=10),
        )
        res = harness.run("sys", "usr")
        self.assertEqual(res.final_answer, "recovered after overflow")
        self.assertEqual(overflow_client.calls, 7)
        # Retry turn (#7) must contain the rehydrated Working-Memory Checkpoint.
        self.assertTrue(
            any("[Working-Memory Checkpoint" in str(m.get("content") or "") for m in overflow_client.recorded[6])
        )

    def test_loop_detection_gentle_nudge_and_recon_three_domain_cap(self) -> None:
        from wallfacer.graph.config_recon import _partition_recon_batches

        # 1) Recon concurrent partitioning never spawns a 4th straggler batch when 3 domains exist.
        targets = (
            [{"node_id": f"waf-{i}", "node_type": "waf_policy", "layer": "waf"} for i in range(3)]
            + [{"node_id": f"host-{i}", "node_type": "host", "layer": "host"} for i in range(10)]
            + [{"node_id": f"app-{i}", "node_type": "code_endpoint", "layer": "code"} for i in range(5)]
        )
        batches = _partition_recon_batches(targets, batch_size=4, max_batches=8, concurrency=3)
        self.assertEqual(len(batches), 3)
        self.assertEqual([dom for dom, _ in batches], ["perimeter_waf", "host_runtime_edr", "app_iam_infra"])
        self.assertEqual(sum(len(items) for _, items in batches), 18)

        # 2) Loop detection hint on 3rd identical read-only call + gentle checkpoint nudge.
        class _ReadTool:
            name = "search_code"
            description = "search"
            input_schema = {"type": "object", "properties": {"pattern": {"type": "string"}}}

            def execute(self, args: dict[str, object]) -> dict[str, object]:
                return {"pattern": args.get("pattern"), "matches": []}

        class _WriteTool:
            name = "record_config_finding"
            description = "record"
            input_schema = {"type": "object", "properties": {}}

            def execute(self, _args: dict[str, object]) -> dict[str, object]:
                return {"node_id": "cfg:1"}

        client = ScriptedLLMClient(
            [
                {
                    "content": "",
                    "tool_calls": [{"id": "c1", "function": {"name": "search_code", "arguments": '{"pattern":"foo"}'}}],
                    "usage": {"prompt_tokens": 50, "completion_tokens": 5},
                },
                {
                    "content": "",
                    "tool_calls": [{"id": "c2", "function": {"name": "search_code", "arguments": '{"pattern":"foo"}'}}],
                    "usage": {"prompt_tokens": 60, "completion_tokens": 5},
                },
                {
                    "content": "",
                    "tool_calls": [{"id": "c3", "function": {"name": "search_code", "arguments": '{"pattern":"foo"}'}}],
                    "usage": {"prompt_tokens": 70, "completion_tokens": 5},
                },
                {"content": "finished", "tool_calls": [], "usage": {"prompt_tokens": 80, "completion_tokens": 5}},
            ]
        )
        harness = AgentHarness(
            llm_client=client,
            tools=[_ReadTool(), _WriteTool()],
            budget=AgentBudget(max_steps=10, max_tool_calls=10),
            readonly_nudge_steps=3,
            loop_detection_threshold=3,
        )
        res = harness.run("sys", "usr")
        self.assertEqual(res.final_answer, "finished")
        last_msgs = client.recorded_messages[-1]
        tool_msgs = [m for m in last_msgs if m.get("role") == "tool"]
        self.assertNotIn("loop_hint", str(tool_msgs[0]["content"]))
        self.assertNotIn("loop_hint", str(tool_msgs[1]["content"]))
        self.assertIn("loop_hint", str(tool_msgs[2]["content"]))
        self.assertTrue(
            any("[Checkpoint reminder]" in str(m.get("content") or "") for m in last_msgs if m.get("role") == "user")
        )


if __name__ == "__main__":
    unittest.main()
