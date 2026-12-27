"""Regression tests for pstack Round 20: canonical chain serializer, literal redaction, Web lock isolation & SSE freshness."""

from __future__ import annotations

import json
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

from wallfacer.agentcore import LiteralSecretRedactor
from wallfacer.cli import render as cli_render
from wallfacer.cli.mcp.server import WallfacerMcpServer
from wallfacer.graph import SecurityGraph
from wallfacer.models import (
    AttackChain,
    ChainStatus,
    ChainStep,
    ControlGate,
    ControlLayer,
    EpistemicState,
    Evidence,
    ExploitHypothesis,
    GateVerdict,
    GraphProvenance,
    ImpactLevel,
    KillChainStage,
    NodeType,
    PruningDecision,
    Reachability,
    SecurityNode,
    WorkspaceConfig,
)
from wallfacer.web import server as web_server
from wallfacer.workspace import WorkspaceStatus
from wallfacer.workspace import runs as ws_runs


class TestCanonicalSerializeChain(unittest.TestCase):
    def test_cli_web_and_runs_share_canonical_serialize_chain_superset(self) -> None:
        self.assertIs(cli_render._serialize_chain, ws_runs.serialize_chain)
        self.assertIs(web_server._serialize_chain, ws_runs.serialize_chain)

        chain = AttackChain(
            chain_id="p:canon:1",
            project_id="p",
            target_node_id="sink:1",
            path_node_ids=["ep:1", "sink:1"],
            status=ChainStatus.EXPLOITABLE,
            reachability=Reachability.REACHABLE,
            impact_level=ImpactLevel.HIGH,
            exploit_hypothesis=ExploitHypothesis(
                vuln_type="SQLi",
                vector="query:id",
                entry_point="/api/items",
                minimal_payload="' OR 1=1--",
            ),
            gates=[
                ControlGate(
                    gate_id="g-waf",
                    layer=ControlLayer.WAF,
                    stage=KillChainStage.WAF_BYPASS,
                    node_id="waf:1",
                    description="WAF",
                    verdict=GateVerdict.BYPASSED,
                    freshness_degraded=True,
                    evidences=[
                        Evidence(
                            source="sandbox",
                            location="/api/items",
                            summary="bypassed",
                            raw_ref="rcpt:abc",
                        )
                    ],
                )
            ],
            closure_evidences=[
                Evidence(
                    source="closure",
                    location="waf:1",
                    summary="closed",
                    raw_ref="rcpt:def",
                )
            ],
            pruning_decision=PruningDecision(
                gate_id="g-waf",
                epistemic_state=EpistemicState.EFFECTIVE,
                scope="sandbox",
                reason="not pruned",
            ),
            steps=[ChainStep(step_id="s0", node_id="ep:1")],
        )
        data = ws_runs.serialize_chain(chain)
        self.assertIsNotNone(data["exploit_hypothesis"])
        gate = data["gates"][0]
        self.assertIn("detection_coverage", gate)
        self.assertIn("stage_attack", gate)
        self.assertTrue(gate["freshness_degraded"])
        self.assertEqual(gate["node_id"], "waf:1")
        self.assertEqual(gate["evidences"][0]["raw_ref"], "rcpt:abc")
        self.assertEqual(data["closure_evidences"][0]["raw_ref"], "rcpt:def")
        self.assertIsNotNone(data["pruning_decision"])
        self.assertEqual(len(data["steps"]), 1)


class TestMcpLiteralRedactorAndSessionClose(unittest.TestCase):
    def test_call_tool_redacts_opaque_env_local_secret(self) -> None:
        secret = "zq9x_opaque_cookie_val_7788"
        with tempfile.TemporaryDirectory() as tmp:
            ws_dir = Path(tmp) / "ws"
            ws_dir.mkdir()
            (ws_dir / ".env.local").write_text(f"APP_COOKIE={secret}\n", encoding="utf-8")

            server = WallfacerMcpServer()
            with mock.patch.object(
                server,
                "_dispatch_tool",
                return_value={"ok": True, "echo": f"value={secret}"},
            ):
                res = server.call_tool("wallfacer_workspace_status", {"workspace": str(ws_dir)})

            self.assertNotIn(secret, json.dumps(res))

    def test_close_closes_and_clears_http_sessions(self) -> None:
        server = WallfacerMcpServer()
        fake_session = mock.Mock()
        server._http_sessions["/tmp/ws"] = fake_session
        server.close()
        fake_session.close.assert_called_once()
        self.assertEqual(server._http_sessions, {})


class TestRunsRedactorAndSignature(unittest.TestCase):
    def test_runs_persistence_accepts_literal_secret_redactor(self) -> None:
        secret = "opaque_run_secret_987654321"
        redactor = LiteralSecretRedactor([secret], min_length=8)
        with tempfile.TemporaryDirectory() as tmp:
            ws_root = Path(tmp)
            tracker = ws_runs.RunProgressTracker(
                ws_root,
                project_id="p",
                command="run",
                run_id="r-red",
                redactor=redactor,
            )
            status = WorkspaceStatus(
                project_id="p",
                workspace_name="P",
                source_statuses={},
                node_count=1,
                edge_count=0,
                unaligned_node_ids=[],
                chain_counts_by_status={},
            )
            tracker.start_stage("sync", f"detail {secret}")
            tracker.complete(status)
            self.assertNotIn(secret, (ws_root / "runs" / "r-red" / "progress.json").read_text())

            cp = ws_runs.RunCheckpointStore(
                ws_root,
                run_id="r-red",
                project_id="p",
                redactor=redactor,
            )
            cp.mark_stage_completed("sync", detail=f"cp {secret}")
            self.assertNotIn(secret, (ws_root / "runs" / "r-red" / "checkpoint.json").read_text())
            chain = AttackChain(
                chain_id="p:1",
                project_id="p",
                target_node_id=f"sink:{secret}",
                path_node_ids=[f"sink:{secret}"],
            )
            run_dir = ws_runs.save_run_audit(
                ws_root,
                status,
                [chain],
                run_id="r-red",
                redactor=redactor,
            )
            for fname in ("summary.json", "chains.json", "report.sarif.json", "report.md"):
                self.assertNotIn(secret, (run_dir / fname).read_text(encoding="utf-8"), fname)

    def test_runs_directory_signature_tracks_exploration_and_checkpoint(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws_root = Path(tmp)
            run_dir = ws_root / "runs" / "r1"
            run_dir.mkdir(parents=True)
            (run_dir / "progress.json").write_text("{}", encoding="utf-8")
            sig0 = ws_runs.runs_directory_signature(ws_root)

            (run_dir / "exploration.jsonl").write_text('{"a":1}\n', encoding="utf-8")
            sig1 = ws_runs.runs_directory_signature(ws_root)
            self.assertNotEqual(sig0, sig1)

            (run_dir / "checkpoint.json").write_text('{"b":2}\n', encoding="utf-8")
            sig2 = ws_runs.runs_directory_signature(ws_root)
            self.assertNotEqual(sig1, sig2)


class TestWebStateParityAndLockIsolation(unittest.TestCase):
    def test_get_run_includes_agent_discoveries_from_store_nodes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws_root = Path(tmp)
            store = SecurityGraph()
            store.upsert_node(
                SecurityNode(
                    node_id="sink:stateful:r1",
                    node_type=NodeType.CODE_SINK,
                    layer=ControlLayer.CODE,
                    name="agent finding",
                    project_id="p-web",
                    provenance=GraphProvenance.AGENT_ANCHORED,
                    attributes={"review_status": "confirmed", "title": "IDOR"},
                )
            )
            status = WorkspaceStatus(
                project_id="p-web",
                workspace_name="P",
                source_statuses={},
                node_count=1,
                edge_count=0,
                unaligned_node_ids=[],
                chain_counts_by_status={},
            )
            ws_runs.save_run_audit(ws_root, status, [], run_id="run-1")

            ws = WorkspaceConfig(project_id="p-web", name="P", root_dir=str(ws_root))
            state = web_server.WorkbenchState(store=store)
            state.workspaces["p-web"] = ws
            try:
                rec = state.get_run("p-web", "run-1")
                ad = rec["result"]["decision_report"]["agent_discoveries"]
                self.assertEqual(ad["confirmed_count"], 1)
            finally:
                state.shutdown()

    def test_verify_does_not_hold_global_lock_during_sandbox_io(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store = SecurityGraph()
            ws = WorkspaceConfig(project_id="p-lock", name="P", root_dir=tmp)
            state = web_server.WorkbenchState(store=store)
            state.workspaces["p-lock"] = ws
            state.sandboxes["p-lock"] = mock.Mock()
            acquired_inside = False

            def fake_verify(*_args: object, **_kwargs: object) -> tuple[list[object], list[object]]:
                nonlocal acquired_inside
                # Must succeed immediately if global _lock is NOT held during verify_chains().
                done = threading.Event()

                def grab() -> None:
                    with state._lock:
                        done.set()

                t = threading.Thread(target=grab)
                t.start()
                t.join(timeout=1.0)
                acquired_inside = done.is_set()
                return [], []

            try:
                with mock.patch.object(state.service, "verify_chains", side_effect=fake_verify):
                    state.verify("p-lock")
                self.assertTrue(acquired_inside)
            finally:
                state.shutdown()


class TestRenderMarkdownEscaping(unittest.TestCase):
    def test_agent_discovery_table_escapes_embedded_newlines(self) -> None:
        status = WorkspaceStatus(
            project_id="p",
            workspace_name="P",
            source_statuses={},
            node_count=1,
            edge_count=0,
            unaligned_node_ids=[],
            chain_counts_by_status={},
        )
        node = SecurityNode(
            node_id="sink:stateful:nl",
            node_type=NodeType.CODE_SINK,
            layer=ControlLayer.CODE,
            name="Line1\nLine2|Pipe",
            project_id="p",
            provenance=GraphProvenance.AGENT_ANCHORED,
            attributes={
                "review_status": "confirmed",
                "title": "Line1\nLine2|Pipe",
                "entry_point": "/api/a\n/b",
            },
        )
        md = cli_render._render_report(status, [], fmt="markdown", nodes=[node])
        row = next(line for line in md.splitlines() if "sink:stateful:nl" in line)
        self.assertIn("Line1", row)
        self.assertIn("Line2", row)
        self.assertNotIn("\nLine2", md)


if __name__ == "__main__":
    unittest.main()
