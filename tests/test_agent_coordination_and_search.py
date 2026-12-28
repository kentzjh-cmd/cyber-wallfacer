"""Tests for model-aware compaction, disjoint batching, handoff, and SharedWorkLedger."""

from __future__ import annotations

import json
import os
import tempfile
import threading
import unittest
from pathlib import Path
from typing import Any
from unittest import mock

from wallfacer.agentcore import (
    DEFAULT_MAX_CONTEXT_TOKENS,
    AgentBudget,
    AgentHarness,
    CodeAuditSessionState,
    ModelPool,
    ModelProvider,
    OpenAICompatibleClient,
    ScriptedLLMClient,
    SharedWorkLedger,
    build_code_audit_tools,
    build_config_recon_tools,
    build_workspace_map,
    infer_model_context_window,
    resolve_client_context_window,
)
from wallfacer.deduction.code_audit import CodeAuditAgent, CodeAuditReport
from wallfacer.graph import SecurityGraph
from wallfacer.graph.config_recon import ConfigReconAgent, ConfigReconReport
from wallfacer.graph.exploration import ExplorationGraph
from wallfacer.models import ControlLayer, NodeType, SecurityNode


class _ScriptedPayloadTool:
    """Tool that returns a scripted sequence of payload mappings under a fixed name."""

    def __init__(self, name: str, payloads: list[dict[str, Any]]) -> None:
        self.name = name
        self.description = f"scripted {name}"
        self.input_schema: dict[str, Any] = {"type": "object", "properties": {}}
        self._payloads = list(payloads)
        self._index = 0

    def execute(self, _args: dict[str, Any]) -> dict[str, Any]:
        payload = self._payloads[min(self._index, len(self._payloads) - 1)]
        self._index += 1
        return dict(payload)


def _tool_messages(request: list[dict[str, Any]]) -> list[tuple[str, str]]:
    """Return the (tool_name, content) pairs carried by one model request."""
    return [
        (str(msg.get("name") or ""), str(msg.get("content") or ""))
        for msg in request
        if msg.get("role") == "tool"
    ]


def _run_recon_batches(
    store: SecurityGraph,
    root: Path,
    *,
    batch_size: int,
    max_batches: int,
    concurrency: int,
) -> tuple[ConfigReconReport, list[dict[str, Any]]]:
    """Drive ConfigReconAgent.recon and return its report plus the batch payloads sent."""
    payloads: list[dict[str, Any]] = []
    lock = threading.Lock()

    class _CapturingClient:
        def complete(
            self,
            messages: list[dict[str, Any]],
            tools: list[dict[str, Any]] | None = None,
        ) -> dict[str, Any]:
            del tools
            user_msg = str(messages[1]["content"])
            payload = json.loads(user_msg.split(":\n", 1)[1])
            with lock:
                payloads.append(payload)
            return {"content": "recon done", "usage": {"prompt_tokens": 100, "completion_tokens": 10}}

    agent = ConfigReconAgent(
        llm_client=_CapturingClient(),
        workspace_root=root,
        batch_size=batch_size,
        max_batches=max_batches,
        run_deterministic=False,
        max_batch_concurrency=concurrency,
    )
    report = agent.recon(store, project_id="p")
    return report, sorted(payloads, key=lambda item: int(item["batch_index"]))


def _run_code_audit_batches(
    store: SecurityGraph,
    root: Path,
    exploration: ExplorationGraph,
    *,
    concurrency: int,
) -> tuple[CodeAuditReport, list[dict[str, Any]]]:
    """Drive CodeAuditAgent.audit and return its report plus the batch payloads sent."""
    payloads: list[dict[str, Any]] = []
    lock = threading.Lock()

    class _CapturingClient:
        def complete(
            self,
            messages: list[dict[str, Any]],
            tools: list[dict[str, Any]] | None = None,
        ) -> dict[str, Any]:
            del tools
            user_msg = str(messages[1]["content"])
            payload = json.loads(user_msg.split(":\n", 1)[1])
            with lock:
                payloads.append(payload)
            return {"content": "audited", "usage": {"prompt_tokens": 100, "completion_tokens": 10}}

    agent = CodeAuditAgent(
        llm_client=_CapturingClient(),
        workspace_root=root,
        exploration=exploration,
        max_batch_concurrency=concurrency,
    )
    report = agent.audit(store, project_id="p")
    return report, sorted(payloads, key=lambda item: int(item["batch_index"]))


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
        """The harness folds stale tool output into a head/tail summary and stays idempotent."""
        read_payload = {
            "path": "htdocs/admin/user.php",
            "start_line": 10,
            "end_line": 210,
            "snippet": "HEAD_MARKER " + ("x" * 600) + " TAIL_MARKER",
        }
        search_payload = {
            "pattern": "restrictedArea",
            "output_mode": "files_with_matches",
            "files": [
                {"path": "htdocs/admin/user.php", "matches": 3},
                {"path": "htdocs/api/index.php", "matches": 1},
            ],
            "padding": "y" * 500,
        }
        later_payload = {
            "path": "htdocs/other.php",
            "start_line": 1,
            "end_line": 9,
            "snippet": "z" * 400,
        }
        newest_payload = {
            "path": "htdocs/newest.php",
            "start_line": 2,
            "end_line": 3,
            "snippet": "q" * 400,
        }
        client = ScriptedLLMClient(
            [
                {
                    "content": "",
                    "tool_calls": [
                        {"id": "c1", "function": {"name": "read_code_context", "arguments": "{}"}}
                    ],
                    "usage": {"prompt_tokens": 0, "completion_tokens": 1},
                },
                {
                    "content": "",
                    "tool_calls": [
                        {"id": "c2", "function": {"name": "search_code", "arguments": "{}"}}
                    ],
                    "usage": {"prompt_tokens": 0, "completion_tokens": 1},
                },
                {
                    "content": "",
                    "tool_calls": [
                        {"id": "c3", "function": {"name": "read_code_context", "arguments": "{}"}}
                    ],
                    # The model reports a prompt above the trigger, so the next request
                    # is compacted.
                    "usage": {"prompt_tokens": 5000, "completion_tokens": 1},
                },
                {
                    "content": "",
                    "tool_calls": [
                        {"id": "c4", "function": {"name": "read_code_context", "arguments": "{}"}}
                    ],
                    "usage": {"prompt_tokens": 5000, "completion_tokens": 1},
                },
                {
                    "content": "",
                    "tool_calls": [
                        {"id": "c5", "function": {"name": "read_code_context", "arguments": "{}"}}
                    ],
                    "usage": {"prompt_tokens": 5000, "completion_tokens": 1},
                },
                {
                    "content": "done",
                    "tool_calls": [],
                    "usage": {"prompt_tokens": 0, "completion_tokens": 1},
                },
            ]
        )
        harness = AgentHarness(
            client,
            [
                _ScriptedPayloadTool(
                    "read_code_context",
                    [
                        read_payload,
                        {"content": "recent intact output"},
                        later_payload,
                        newest_payload,
                    ],
                ),
                _ScriptedPayloadTool("search_code", [search_payload]),
            ],
            budget=AgentBudget(
                max_steps=8,
                max_tool_calls=8,
                max_tokens=None,
                max_context_tokens=4000,
                compact_trigger_ratio=0.5,
            ),
            compact_keep_recent_tools=1,
            loop_detection_threshold=0,
        )
        result = harness.run("sys", "usr")
        self.assertEqual(result.final_answer, "done")

        compacted = _tool_messages(client.recorded_messages[3])
        self.assertEqual(
            [name for name, _ in compacted],
            ["read_code_context", "search_code", "read_code_context"],
        )
        self.assertIn("[compacted earlier tool result: read_code_context", compacted[0][1])
        self.assertIn("loc=htdocs/admin/user.php:10-210", compacted[0][1])
        self.assertIn("HEAD_MARKER", compacted[0][1])
        self.assertIn("TAIL_MARKER", compacted[0][1])
        self.assertIn("[compacted earlier tool result: search_code", compacted[1][1])
        self.assertIn("pattern='restrictedArea'", compacted[1][1])
        self.assertIn("htdocs/admin/user.php", compacted[1][1])
        # The most recent tool output is still delivered verbatim.
        self.assertIn("recent intact output", compacted[2][1])
        self.assertNotIn("[compacted earlier tool result", compacted[2][1])

        # Compacting an already-compacted history again changes nothing.
        compacted_again = _tool_messages(client.recorded_messages[4])
        self.assertEqual(compacted_again[:3], compacted)
        # The newest tool output is still delivered verbatim on the next turn.
        self.assertIn("htdocs/other.php", compacted_again[3][1])
        self.assertNotIn("[compacted earlier tool result", compacted_again[3][1])

        # Once that output ages out it is folded, while the folded history stays put.
        final = _tool_messages(client.recorded_messages[5])
        self.assertEqual(final[:3], compacted)
        self.assertIn("[compacted earlier tool result: read_code_context", final[3][1])
        self.assertIn("loc=htdocs/other.php:1-9", final[3][1])
        self.assertIn("htdocs/newest.php", final[4][1])

    def test_harness_respects_smaller_client_context_window(self) -> None:
        class _WindowedScriptedClient(ScriptedLLMClient):
            context_window = 1000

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

    @staticmethod
    def _recon_store() -> SecurityGraph:
        """Build a graph whose gap nodes span the three disjoint recon domains."""
        store = SecurityGraph()
        for i in range(6):
            store.upsert_node(
                SecurityNode(
                    f"ingress:{i}",
                    NodeType.INGRESS_ROUTE,
                    ControlLayer.WAF,
                    f"/route{i}",
                    attributes={"file": "Caddyfile"},
                    project_id="p",
                )
            )
        for i in range(6):
            store.upsert_node(
                SecurityNode(
                    f"host:{i}",
                    NodeType.HOST,
                    ControlLayer.HOST,
                    f"host-{i}",
                    attributes={"file": "host.json"},
                    project_id="p",
                )
            )
        for i in range(6):
            store.upsert_node(
                SecurityNode(
                    f"iam:{i}",
                    NodeType.IAM_ROLE,
                    ControlLayer.IDENTITY,
                    f"role-{i}",
                    attributes={"file": "iam.json"},
                    project_id="p",
                )
            )
        return store

    def test_recon_disjoint_domain_partitioning(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)

            # Concurrent mode splits cleanly into 3 disjoint domain batches
            # instead of 4 straggler chunks.
            report, payloads = _run_recon_batches(
                self._recon_store(),
                root,
                batch_size=5,
                max_batches=6,
                concurrency=3,
            )
            self.assertEqual(len(report.agent_runs), 3)
            self.assertEqual(
                [p["owned_domain"] for p in payloads],
                ["perimeter_waf", "host_runtime_edr", "app_iam_infra"],
            )
            self.assertEqual([len(p["prioritized_targets"]) for p in payloads], [6, 6, 6])

            # Serial mode preserves deterministic fixed batch_size slicing.
            serial_report, serial_payloads = _run_recon_batches(
                self._recon_store(),
                root,
                batch_size=5,
                max_batches=6,
                concurrency=1,
            )
            self.assertEqual(len(serial_report.agent_runs), 4)
            self.assertEqual([len(p["prioritized_targets"]) for p in serial_payloads], [5, 5, 5, 3])

    def test_code_audit_concurrent_sharding_and_recon_context_brief(self) -> None:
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

            def _handoff_exploration() -> ExplorationGraph:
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
                return exp

            # Serial mode keeps the adaptive single batch.
            serial_report, serial_payloads = _run_code_audit_batches(
                store,
                root,
                _handoff_exploration(),
                concurrency=1,
            )
            self.assertEqual(len(serial_report.agent_runs), 1)
            self.assertEqual(len(serial_payloads), 1)

            # Concurrent mode shards PHP/non-AST targets across 3 balanced batches.
            report, payloads = _run_code_audit_batches(
                store,
                root,
                _handoff_exploration(),
                concurrency=3,
            )
            self.assertEqual(len(report.agent_runs), 3)
            self.assertEqual(len(payloads), 3)

            all_handoff_ids: list[str] = []
            all_target_ids: list[str] = []
            for p in payloads:
                self.assertIn("workspace_map", p)
                self.assertIn("recon_context_summary", p)
                self.assertIn("peer_batch_scopes", p)
                reqs = p["config_recon_audit_requests"]
                self.assertIsInstance(reqs, list)
                assert isinstance(reqs, list)
                all_handoff_ids.extend(str(r["node_id"]) for r in reqs)
                targets = p["audit_targets"]
                self.assertIsInstance(targets, list)
                assert isinstance(targets, list)
                all_target_ids.extend(str(t["target_id"]) for t in targets)
            # Every handoff was assigned to exactly one batch (zero duplication across batches).
            self.assertEqual(len(all_handoff_ids), 6)
            self.assertEqual(len(set(all_handoff_ids)), 6)
            # The batches stay disjoint: no audit target is handed to two workers.
            self.assertEqual(len(all_target_ids), len(set(all_target_ids)))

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
        from wallfacer.agentcore.llm import LLMProviderError

        write_payload = {
            "source_id": "proxy:caddy:/admin",
            "target_id": "host:app-1",
            "relation": "DEPLOYED_ON",
            "note": "W" * 400,
        }
        read_payload = {
            "path": "htdocs/a.php",
            "start_line": 1,
            "end_line": 50,
            "snippet": "R" * 600,
        }
        verbose_asst = "LONG_REASONING_HEAD " + ("T" * 500) + " LONG_REASONING_TAIL"

        def _turn(tool_name: str, content: str = "") -> dict[str, Any]:
            return {
                "content": content,
                "tool_calls": [
                    {"id": f"c-{tool_name}", "function": {"name": tool_name, "arguments": "{}"}}
                ],
                "usage": {"prompt_tokens": 5000, "completion_tokens": 20},
            }

        client = ScriptedLLMClient(
            [
                _turn("read_code_context", verbose_asst),
                _turn("record_alignment_edge"),
                _turn("read_code_context"),
                _turn("read_code_context"),
                _turn("read_code_context"),
                {"content": "done", "tool_calls": [], "usage": {"prompt_tokens": 0, "completion_tokens": 1}},
            ]
        )
        harness = AgentHarness(
            client,
            [
                _ScriptedPayloadTool("read_code_context", [read_payload] * 4),
                _ScriptedPayloadTool("record_alignment_edge", [write_payload] * 4),
            ],
            budget=AgentBudget(
                max_steps=8,
                max_tool_calls=8,
                max_tokens=None,
                max_context_tokens=4000,
                compact_trigger_ratio=0.5,
            ),
            compact_keep_recent_tools=1,
            loop_detection_threshold=0,
        )
        res = harness.run("sys", "usr")
        self.assertEqual(res.final_answer, "done")

        final_request = client.recorded_messages[-1]
        assistant_msgs = [m for m in final_request if m.get("role") == "assistant"]
        tools = _tool_messages(final_request)
        names = [name for name, _ in tools]
        # Older assistant prose folded.
        self.assertIn("[compacted earlier reasoning", str(assistant_msgs[0].get("content")))
        self.assertIn("LONG_REASONING_HEAD", str(assistant_msgs[0].get("content")))
        self.assertIn("LONG_REASONING_TAIL", str(assistant_msgs[0].get("content")))
        # read_code_context folded.
        self.assertIn("read_code_context", names)
        read_contents = [c for n, c in tools if n == "read_code_context"]
        self.assertTrue(any("[compacted earlier tool result: read_code_context" in c for c in read_contents))
        # Write tool preserved verbatim!
        write_contents = [c for n, c in tools if n == "record_alignment_edge"]
        self.assertTrue(write_contents)
        for content in write_contents:
            self.assertNotIn("[compacted earlier tool result", content)
            self.assertIn("W" * 400, content)

        # L2 checkpoint replaces older turns while rehydrating inspected files and persisted writes.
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
                    tool_name = "record_alignment_edge" if self.calls == 1 else "read_code_context"
                    return {
                        "content": f"turn {self.calls} " + ("Z" * 400),
                        "tool_calls": [
                            {
                                "id": f"c{self.calls}",
                                "function": {"name": tool_name, "arguments": json.dumps({"n": self.calls})},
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

        overflow_client = _OverflowOnceClient()
        overflow_harness = AgentHarness(
            llm_client=overflow_client,  # type: ignore[arg-type]
            tools=[
                _ScriptedPayloadTool("read_code_context", [read_payload] * 6),
                _ScriptedPayloadTool("record_alignment_edge", [write_payload] * 6),
            ],
            budget=AgentBudget(max_steps=10, max_tool_calls=10),
            loop_detection_threshold=0,
        )
        overflow_res = overflow_harness.run("sys", "usr")
        self.assertEqual(overflow_res.final_answer, "recovered after overflow")
        self.assertEqual(overflow_client.calls, 7)
        # Retry turn (#7) must contain the rehydrated Working-Memory Checkpoint.
        retry_request = overflow_client.recorded[6]
        checkpoints = [
            str(m.get("content") or "")
            for m in retry_request
            if "[Working-Memory Checkpoint" in str(m.get("content") or "")
        ]
        self.assertTrue(checkpoints)
        checkpoint = checkpoints[0]
        self.assertIn("record_alignment_edge", checkpoint)
        self.assertIn("htdocs/a.php:1-50", checkpoint)
        # The checkpoint replaced the older turns instead of extending the history.
        self.assertLess(len(retry_request), len(overflow_client.recorded[5]))

    def test_loop_detection_gentle_nudge_and_recon_three_domain_cap(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            store = SecurityGraph()
            for i in range(3):
                store.upsert_node(
                    SecurityNode(
                        f"waf-{i}",
                        NodeType.WAF_POLICY,
                        ControlLayer.WAF,
                        f"waf-{i}",
                        attributes={"file": "waf.conf"},
                        project_id="p",
                    )
                )
            for i in range(10):
                store.upsert_node(
                    SecurityNode(
                        f"host-{i}",
                        NodeType.HOST,
                        ControlLayer.HOST,
                        f"host-{i}",
                        attributes={"file": "host.json"},
                        project_id="p",
                    )
                )
            for i in range(5):
                store.upsert_node(
                    SecurityNode(
                        f"app-{i}",
                        NodeType.CODE_ENDPOINT,
                        ControlLayer.CODE,
                        f"/app/{i}",
                        attributes={"file": f"app{i}.php"},
                        project_id="p",
                    )
                )

            # 1) Recon concurrent partitioning never spawns a 4th straggler batch
            # when 3 domains exist.
            report, payloads = _run_recon_batches(
                store,
                root,
                batch_size=4,
                max_batches=8,
                concurrency=3,
            )
            self.assertEqual(len(report.agent_runs), 3)
            self.assertEqual(
                [p["owned_domain"] for p in payloads],
                ["perimeter_waf", "host_runtime_edr", "app_iam_infra"],
            )
            self.assertEqual(sum(len(p["prioritized_targets"]) for p in payloads), 18)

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
                    "tool_calls": [
                        {"id": "c1", "function": {"name": "search_code", "arguments": '{"pattern":"foo"}'}}
                    ],
                    "usage": {"prompt_tokens": 50, "completion_tokens": 5},
                },
                {
                    "content": "",
                    "tool_calls": [
                        {"id": "c2", "function": {"name": "search_code", "arguments": '{"pattern":"foo"}'}}
                    ],
                    "usage": {"prompt_tokens": 60, "completion_tokens": 5},
                },
                {
                    "content": "",
                    "tool_calls": [
                        {"id": "c3", "function": {"name": "search_code", "arguments": '{"pattern":"foo"}'}}
                    ],
                    "usage": {"prompt_tokens": 70, "completion_tokens": 5},
                },
                {
                    "content": "finished",
                    "tool_calls": [],
                    "usage": {"prompt_tokens": 80, "completion_tokens": 5},
                },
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
            any(
                "[Checkpoint reminder]" in str(m.get("content") or "")
                for m in last_msgs
                if m.get("role") == "user"
            )
        )


if __name__ == "__main__":
    unittest.main()
