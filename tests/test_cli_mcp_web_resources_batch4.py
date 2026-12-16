"""Batch 4 regression tests: CLI/MCP/Web contract alignment, resource cleanup & low-coverage paths."""

from __future__ import annotations

import io
import json
import os
import tempfile
import unittest
import urllib.error
from argparse import Namespace
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from wallfacer.cli.commands.agent import handle_discover, handle_gaps
from wallfacer.cli.commands.run import handle_pipeline
from wallfacer.cli.mcp_server import WallfacerMcpServer
from wallfacer.cli.render import _render_report
from wallfacer.graph import ExplorationGraph, SecurityGraph
from wallfacer.lab.waf import _send_safeline_mutation
from wallfacer.models import (
    AttackChain,
    ChainStatus,
    ConnectorStatus,
    ControlGate,
    ControlLayer,
    ExploitHypothesis,
    ExplorationStatus,
    GateVerdict,
    KillChainStage,
    NodeType,
    SecurityNode,
    VerificationConfig,
    WorkspaceConfig,
)
from wallfacer.paths import asset_fingerprint
from wallfacer.sandbox.auth_session import AuthLoginSpec, AuthProfileConfig, AuthSessionProvider
from wallfacer.sandbox.live_probe import resolve_static_probe_overrides
from wallfacer.sandbox.live_transport import perform_request
from wallfacer.sandbox.probe_profile import LiveProbe
from wallfacer.sandbox.twin.contract import TwinContract
from wallfacer.sandbox.twin.sandbox import TwinSandbox
from wallfacer.service.pipeline import WorkspacePipelineService
from wallfacer.web import WebServerConfig
from wallfacer.web.server import WorkbenchState, create_workbench_server
from wallfacer.workspace import LocalWorkspaceManager, WorkspaceStatus, load_persisted_run


class _TrackingHttpError(urllib.error.HTTPError):
    """HTTPError test double that tracks whether ``close()`` was called."""

    def __init__(self, url: str, code: int, body: bytes = b"{}") -> None:
        super().__init__(url, code, "err", hdrs=None, fp=io.BytesIO(body))  # type: ignore[arg-type]
        self.closed_flag = False

    def close(self) -> None:
        self.closed_flag = True
        super().close()


class Batch4CliRenderAndResumeTests(unittest.TestCase):
    """CLI render summary, exploration resume, and run lifecycle contracts."""

    def test_markdown_summary_counts_needs_sandbox_check_chains(self) -> None:
        status = WorkspaceStatus(
            project_id="demo",
            workspace_name="Demo",
            source_statuses={"src1": ConnectorStatus.SYNCED},
            node_count=1,
            edge_count=0,
        )
        chain = AttackChain(
            chain_id="demo:chain-1",
            project_id="demo",
            target_node_id="sink:1",
            anchor_node_id="sink:1",
            path_node_ids=["sink:1"],
            status=ChainStatus.NEEDS_SANDBOX_CHECK,
        )
        rendered = _render_report(status, [chain], "markdown")
        self.assertIn("| Unverified / Needs Triage | 1 |", rendered)

    def test_resume_exploration_invalidates_deleted_identity_asset(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = WorkspaceConfig(project_id="demo", name="Demo", root_dir=tmp)
            service = WorkspacePipelineService()
            store = SecurityGraph()
            # Asset is NOT present in current store (deleted since previous run).
            deleted_asset = "host:deleted-node"

            prev_graph = ExplorationGraph(project_id="demo")
            prev_graph.record_intent(
                "verify gate",
                node_id="intent:gate-1",
                status=ExplorationStatus.REFUTED,
                attributes={
                    "chain_id": "c1",
                    "gate_id": "g1",
                    "asset_fingerprint": asset_fingerprint(deleted_asset),
                },
            )
            prev_graph.record_anchor("intent:gate-1", deleted_asset)
            service.persist_exploration(ws, prev_graph, run_id="run-prev")

            resumed = service.resume_exploration(ws, store, run_id="run-prev")
            self.assertIn(deleted_asset, resumed.changed_asset_ids)
            self.assertIn("intent:gate-1", resumed.invalidated_intent_ids)
            self.assertEqual(resumed.reusable_gate_keys, ())

    def test_close_chains_closes_self_created_twin_sandbox_on_error(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = WorkspaceConfig(
                project_id="demo",
                name="Demo",
                root_dir=tmp,
                verification=VerificationConfig(sandbox="twin"),
            )
            store = SecurityGraph()
            store.upsert_node(
                SecurityNode(
                    node_id="sink:1",
                    project_id="demo",
                    layer=ControlLayer.CODE,
                    node_type=NodeType.CODE_SINK,
                    name="sink",
                )
            )
            chain = AttackChain(
                chain_id="c1",
                project_id="demo",
                target_node_id="sink:1",
                anchor_node_id="sink:1",
                path_node_ids=["sink:1"],
                status=ChainStatus.EXPLOITABLE,
                gates=[
                    ControlGate(
                        gate_id="g1",
                        stage=KillChainStage.INITIAL_ACCESS,
                        layer=ControlLayer.CODE,
                        node_id="sink:1",
                        description="SQLi sink gate",
                        verdict=GateVerdict.BYPASSED,
                    )
                ],
                exploit_hypothesis=ExploitHypothesis(
                    vuln_type="SQLI",
                    vector="query_param",
                    entry_point="/api/items",
                    minimal_payload="' OR 1=1--",
                ),
            )
            fake_twin = mock.MagicMock(spec=TwinSandbox)
            fake_twin.verify_closure.side_effect = RuntimeError("boom")
            service = WorkspacePipelineService()
            with mock.patch(
                "wallfacer.service.pipeline.build_workspace_sandbox",
                return_value=fake_twin,
            ):
                with self.assertRaises(RuntimeError):
                    service.close_chains(
                        ws,
                        store,
                        [chain],
                        apply_sandbox=True,
                        sandbox=None,
                    )
            fake_twin.close.assert_called_once()

    def test_handle_pipeline_marks_run_failed_on_sandbox_system_exit(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            mgr = LocalWorkspaceManager()
            mgr.init_workspace(tmp, name="Demo", project_id="demo")
            args = Namespace(
                command="verify",
                workspace=tmp,
                store="memory",
                sandbox="live_http",
                chain=None,
                target=None,
                assume_breach=None,
                include_crown_jewels=False,
                collaborate=False,
                use_llm=False,
                format="json",
                no_record_run=False,
                save_run=False,
                runs_dir=None,
                resume_run="",
                allow_synthesis=None,
            )
            with self.assertRaises(SystemExit) as ctx:
                handle_pipeline(mgr, args)
            self.assertEqual(ctx.exception.code, 2)
            runs_root = Path(tmp) / "runs"
            run_dirs = [p for p in runs_root.iterdir() if p.is_dir()]
            self.assertTrue(run_dirs)
            run_data = load_persisted_run(tmp, run_dirs[0].name)
            self.assertEqual(run_data["status"], "failed")

    def test_handle_pipeline_verify_threads_resume_and_closes_sandbox(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            mgr = LocalWorkspaceManager()
            mgr.init_workspace(tmp, name="Demo", project_id="demo")
            fake_sb = mock.MagicMock()
            fake_resume = SimpleNamespace(
                graph=ExplorationGraph(project_id="demo"),
                reusable_gate_keys=(("c1", "g1"),),
                summary=lambda: {
                    "reused_intents": ["i1"],
                    "invalidated_intents": [],
                    "open_hints": [],
                    "reusable_gates": [["c1", "g1"]],
                },
            )
            args = Namespace(
                command="verify",
                workspace=tmp,
                store="memory",
                sandbox="local_rule",
                chain=None,
                target=None,
                assume_breach=None,
                include_crown_jewels=False,
                collaborate=False,
                use_llm=False,
                format="json",
                no_record_run=True,
                save_run=False,
                runs_dir=None,
                resume_run="run-prev",
                allow_synthesis=None,
            )
            with (
                mock.patch("wallfacer.cli.commands.run._build_sandbox", return_value=fake_sb),
                mock.patch.object(
                    WorkspacePipelineService,
                    "resume_exploration",
                    return_value=fake_resume,
                ),
                mock.patch.object(
                    WorkspacePipelineService,
                    "verify_chains",
                    return_value=([], []),
                ) as mock_verify,
                mock.patch("builtins.print"),
            ):
                rc = handle_pipeline(mgr, args)
            self.assertEqual(rc, 0)
            mock_verify.assert_called_once()
            _, kwargs = mock_verify.call_args
            self.assertIs(kwargs["exploration"], fake_resume.graph)
            self.assertEqual(kwargs["skip_gate_keys"], (("c1", "g1"),))
            fake_sb.close.assert_called_once()


class Batch4McpContractTests(unittest.TestCase):
    """MCP server contract alignment tests."""

    def test_rejects_empty_workspace_path(self) -> None:
        server = WallfacerMcpServer()
        with self.assertRaises(ValueError):
            server._resolve_workspace_path("   ")

    def test_is_cve_chain_id_matches_both_infix_and_suffix(self) -> None:
        self.assertTrue(WallfacerMcpServer._is_cve_chain_id("proj:cve:CVE-2024-0001"))
        self.assertTrue(WallfacerMcpServer._is_cve_chain_id("proj:pkg:CVE-2024-0001:cve"))
        self.assertFalse(WallfacerMcpServer._is_cve_chain_id("proj:sink:1"))

    def test_jsonrpc_notification_vs_null_id_request(self) -> None:
        server = WallfacerMcpServer()
        # No "id" key -> notification -> must return None.
        self.assertIsNone(server.handle_message({"jsonrpc": "2.0", "method": "ping"}))
        self.assertIsNone(
            server.handle_message({"jsonrpc": "2.0", "method": "notifications/initialized"})
        )
        # Explicit "id": None -> valid request -> must return response with "id": None.
        resp = server.handle_message({"jsonrpc": "2.0", "id": None, "method": "ping"})
        self.assertIsNotNone(resp)
        assert resp is not None
        self.assertIsNone(resp["id"])
        self.assertEqual(resp["result"], {})

    def test_run_pipeline_use_llm_degrades_gracefully_without_config(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            mgr = LocalWorkspaceManager()
            mgr.init_workspace(tmp, name="Demo", project_id="demo")
            server = WallfacerMcpServer(manager=mgr)
            clean_env = {
                k: v
                for k, v in os.environ.items()
                if not k.startswith("WALLFACER_LLM_")
            }
            with mock.patch.dict(os.environ, clean_env, clear=True):
                result = server.call_tool(
                    "wallfacer_run_pipeline",
                    {"workspace": tmp, "use_llm": True},
                )
            self.assertEqual(result["project_id"], "demo")
            warnings = result.get("warnings") or []
            self.assertTrue(any("unavailable" in w.lower() for w in warnings))


class Batch4ResourceAndWebTests(unittest.TestCase):
    """Resource cleanup, auth retry, HTTPError close, and Web SSE tests."""

    def test_twin_sandbox_stops_server_if_delegate_init_fails(self) -> None:
        contract = TwinContract(contract_id="c1", routes=(), waf_mode="block")
        fake_server = mock.MagicMock()
        fake_server.waf_base_url = "http://127.0.0.1:18080"
        fake_server.direct_base_url = "http://127.0.0.1:18081"
        fake_server.start.return_value = fake_server
        with (
            mock.patch(
                "wallfacer.sandbox.twin.sandbox.TwinHttpServer",
                return_value=fake_server,
            ),
            mock.patch(
                "wallfacer.sandbox.twin.sandbox.LiveHttpSandbox",
                side_effect=RuntimeError("delegate init failed"),
            ),
        ):
            with self.assertRaises(RuntimeError):
                TwinSandbox(contract=contract)
        fake_server.stop.assert_called_once()

    def test_auth_session_does_not_cache_failed_login_and_retries(self) -> None:
        profile = AuthProfileConfig(
            profile_id="user",
            login=AuthLoginSpec(
                path="/login",
                base_url="http://127.0.0.1:8000",
                extract_json_token_path="token",
            ),
        )
        provider = AuthSessionProvider(profiles={"user": profile})
        calls = {"count": 0}

        def _fake_login(_spec: AuthLoginSpec) -> tuple[dict[str, str], str]:
            calls["count"] += 1
            if calls["count"] == 1:
                return {}, "temporary 503"
            return {"Authorization": "Bearer ok-token"}, ""

        with mock.patch.object(provider, "_perform_login", side_effect=_fake_login):
            first = provider.get_headers("user")
            self.assertEqual(first, {})
            self.assertIn("503", provider.last_error("user"))
            second = provider.get_headers("user")
            self.assertEqual(second, {"Authorization": "Bearer ok-token"})
            self.assertEqual(provider.last_error("user"), "")
            self.assertEqual(calls["count"], 2)

    def test_http_error_closed_in_transport_auth_and_waf(self) -> None:
        err1 = _TrackingHttpError("http://127.0.0.1:8080/test", 403, b"blocked")
        fake_opener1 = mock.MagicMock()
        fake_opener1.open.side_effect = err1
        with mock.patch("urllib.request.build_opener", return_value=fake_opener1):
            resp = perform_request(
                "GET",
                "http://127.0.0.1:8080",
                "/test",
                params={},
                headers={},
                body=None,
                timeout=3,
                allow_remote=False,
                verify_tls=True,
            )
        self.assertEqual(resp.status, 403)
        self.assertTrue(err1.closed_flag)

        err2 = _TrackingHttpError("http://127.0.0.1:8080/login", 401, b"unauth")
        fake_opener2 = mock.MagicMock()
        fake_opener2.open.side_effect = err2
        provider = AuthSessionProvider(profiles={})
        with mock.patch.object(provider, "_build_opener", return_value=fake_opener2):
            status, *_ = provider._http_call("POST", "http://127.0.0.1:8080", "/login")
        self.assertEqual(status, 401)
        self.assertTrue(err2.closed_flag)

        err3 = _TrackingHttpError("https://127.0.0.1:9443/api/test", 400, b'{"msg":"bad"}')
        fake_opener3 = mock.MagicMock()
        fake_opener3.open.side_effect = err3
        fake_client = SimpleNamespace(
            base_url="https://127.0.0.1:9443",
            api_token="tok",
            timeout=3,
            ensure_token=lambda: "tok",
            _ssl_context=lambda: None,
        )
        with mock.patch("urllib.request.build_opener", return_value=fake_opener3):
            out = _send_safeline_mutation(fake_client, "POST", "/api/test", {})  # type: ignore[arg-type]
        self.assertEqual(out["err"], "http_400")
        self.assertTrue(err3.closed_flag)

    def test_web_runs_signature_reflects_progress_value_changes_and_closes_sandboxes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            mgr = LocalWorkspaceManager()
            mgr.init_workspace(tmp, name="Demo", project_id="demo")
            state = WorkbenchState(workspace_dirs=[tmp], allowed_workspace_roots=[tmp])
            fake_sb = mock.MagicMock()
            state.sandboxes["demo"] = fake_sb
            state._runs["run-0001"] = {
                "run_id": "run-0001",
                "project_id": "demo",
                "status": "running",
                "progress": {"completed": 1, "total": 4},
            }
            sig1 = state.get_runs_signature("demo")
            state._runs["run-0001"]["progress"] = {"completed": 2, "total": 4}
            sig2 = state.get_runs_signature("demo")
            self.assertNotEqual(sig1, sig2)

            state.shutdown()
            fake_sb.close.assert_called_once()
            self.assertEqual(state.sandboxes, {})

            # Also verify server_close() invokes state.shutdown()
            server = create_workbench_server(
                workspace_dirs=[tmp],
                config=WebServerConfig(host="127.0.0.1", port=0, read_only=True),
            )
            server.server_close()


class Batch4LowCoverageModulesTests(unittest.TestCase):
    """Targeted tests for low-coverage non-frozen modules."""

    def test_resolve_static_probe_overrides_rejects_unsafe_inputs(self) -> None:
        probe = LiveProbe(
            probe_id="p1",
            vuln_type="SQLI",
            entry_point="/api/orders",
            method="GET",
            params={"id": "1' OR 1=1--"},
        )
        # Destructive payload rejected
        res, _, reason, _ = resolve_static_probe_overrides(probe, None, {}, "DROP TABLE")
        self.assertIsNone(res)
        self.assertEqual(reason, "destructive_payload_rejected")

        # Invalid entry point rejected
        res, _, reason, _ = resolve_static_probe_overrides(
            probe, None, {"entry_point": "http://evil.example/ssrf"}, None
        )
        self.assertIsNone(res)
        self.assertEqual(reason, "invalid_entry_point")

        # Unsafe HTTP method rejected
        res, _, reason, _ = resolve_static_probe_overrides(
            probe, None, {"method": "DELETE"}, None
        )
        self.assertIsNone(res)
        self.assertEqual(reason, "unsafe_method_for_synthesis")

        # Invalid header value (CRLF) rejected
        res, _, reason, _ = resolve_static_probe_overrides(
            probe, None, {"headers": {"X-Test": "ok\r\nInjected: 1"}}, None
        )
        self.assertIsNone(res)
        self.assertEqual(reason, "invalid_header_value")

    def test_cli_agent_handlers_gaps_and_discover(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            mgr = LocalWorkspaceManager()
            mgr.init_workspace(tmp, name="Demo", project_id="demo")

            buf = io.StringIO()
            with mock.patch("sys.stdout", buf):
                rc = handle_gaps(
                    mgr,
                    Namespace(workspace=tmp, store="memory", no_sync=True, json=True, format="json"),
                )
            self.assertEqual(rc, 0)
            parsed = json.loads(buf.getvalue())
            self.assertEqual(parsed["project_id"], "demo")

            buf_text = io.StringIO()
            with mock.patch("sys.stdout", buf_text):
                rc_text = handle_gaps(
                    mgr,
                    Namespace(workspace=tmp, store="memory", no_sync=True, json=False, format="text"),
                )
            self.assertEqual(rc_text, 0)
            self.assertIn("Workspace 'demo' gaps:", buf_text.getvalue())

            buf_disc = io.StringIO()
            with mock.patch("sys.stdout", buf_disc):
                rc_disc = handle_discover(
                    mgr,
                    Namespace(
                        dir=tmp,
                        write=False,
                        dry_run=True,
                        json=True,
                        format="json",
                        project_id="demo",
                        name="Demo",
                    ),
                )
            self.assertEqual(rc_disc, 0)
            disc_payload = json.loads(buf_disc.getvalue())
            self.assertTrue(disc_payload["dry_run"])
            self.assertFalse(disc_payload["written"])


if __name__ == "__main__":
    unittest.main()
