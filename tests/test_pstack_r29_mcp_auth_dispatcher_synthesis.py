"""Round 29 regression tests: AuthSession, AsyncProbeDispatcher, ProbeSynthesis & MCP contracts."""

from __future__ import annotations

import http.client
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

from wallfacer.agentcore import RegexRedactor, ToolInputError
from wallfacer.cli.mcp.graph_tools import handle_context_query, handle_verify_layered_anchor
from wallfacer.cli.mcp.stateful_tools import (
    handle_record_stateful_finding,
    handle_refute_runtime_observation,
    handle_replay_stateful_closure,
    handle_sandbox_diff_request,
    handle_sandbox_request,
)
from wallfacer.cli.mcp.verification_tools import handle_verify_gate
from wallfacer.graph import SecurityGraph
from wallfacer.models import (
    AttackChain,
    ControlGate,
    ControlLayer,
    EdrProfile,
    EntryContract,
    Evidence,
    GateVerdict,
    KillChainStage,
    NodeType,
    ObservationOutcome,
    RelationType,
    ReviewStatus,
    SecurityEdge,
    SecurityNode,
    SinkCriteria,
    VerificationConfig,
    VerificationContext,
    VerificationTask,
    VerificationTaskKind,
    WafProfile,
    WorkspaceConfig,
)
from wallfacer.sandbox.auth_session import (
    AuthLoginSpec,
    AuthProfileConfig,
    AuthSessionProvider,
    _parse_set_cookie_headers_with_deletions,
    _sanitize_redirect_location,
)
from wallfacer.sandbox.probe_dispatcher import AsyncProbeDispatcher
from wallfacer.sandbox.probe_profile import LiveProbeProfile
from wallfacer.sandbox.probe_synthesis import synthesize_live_probe
from wallfacer.workspace.manager import LocalWorkspaceManager


class Round29AuthSessionTests(unittest.TestCase):
    def test_cookie_deletions_preflight_redaction_redirect_sanitization_and_http_exception(self) -> None:
        parsed, deleted = _parse_set_cookie_headers_with_deletions(
            [
                "sid=; Max-Age=0; Path=/",
                "keep=abc123; Path=/",
                "drop=other; Path=/",
            ],
            cookie_names=("keep",),
        )
        self.assertEqual(parsed, {"keep": "abc123"})
        self.assertIn("sid", deleted)
        self.assertEqual(
            _sanitize_redirect_location("https://user:pass@sso.local/login?code=SECRET#frag"),
            "https://sso.local/login",
        )

        # Preflight cookie registered in secret_values even with extract_cookies=False
        spec = AuthLoginSpec(
            path="/login",
            csrf_preflight_path="/csrf",
            extract_cookies=False,
            extract_json_token_path="token",
        )
        provider = AuthSessionProvider(
            profiles={"u": AuthProfileConfig(profile_id="u", login=spec)},
            base_url="http://127.0.0.1:9999",
        )
        with mock.patch.object(
            provider,
            "_http_call",
            side_effect=[
                (200, "", ["PHPSESSID=preflight_secret_99"], {}, ""),
                (302, "", [], {"location": "http://127.0.0.1:9999/sso?access_token=TOK_LEAK"}, ""),
            ],
        ):
            headers = provider.get_headers("u")
        self.assertEqual(headers, {})
        self.assertIn("preflight_secret_99", provider.secret_values())
        self.assertNotIn("TOK_LEAK", provider.last_error("u"))

        # _http_call catches http.client.HTTPException cleanly
        fake_opener = mock.Mock()
        fake_opener.open.side_effect = http.client.RemoteDisconnected("closed")
        with mock.patch.object(provider, "_build_opener", return_value=fake_opener):
            status, _body, _sc, _hdrs, err = provider._http_call(
                "GET", "http://127.0.0.1:9999", "/health"
            )
        self.assertEqual(status, 0)
        self.assertIn("closed", err)

    def test_refresh_coalescing_stale_eviction_and_unknown_profile_error(self) -> None:
        spec = AuthLoginSpec(path="/login", extract_cookies=False, extract_json_token_path="token")
        provider = AuthSessionProvider(
            profiles={"u": AuthProfileConfig(profile_id="u", login=spec, max_refreshes=2)},
            base_url="http://127.0.0.1:9999",
        )
        provider.get_headers("missing-role")
        self.assertIn("missing-role", provider.last_error("missing-role"))

        login_calls = 0

        def fake_login(_spec: AuthLoginSpec) -> tuple[dict[str, str], str]:
            nonlocal login_calls
            login_calls += 1
            return {"Authorization": f"Bearer tok-{login_calls}"}, ""

        with mock.patch.object(provider, "_perform_login", side_effect=fake_login):
            h1 = provider.get_headers("u")
            h2 = provider.get_headers("u", force_refresh=True, stale_headers=h1)
            # Second concurrent caller with same stale h1 reuses h2 without another login!
            h3 = provider.get_headers("u", force_refresh=True, stale_headers=h1)
        self.assertEqual(h1["Authorization"], "Bearer tok-1")
        self.assertEqual(h2["Authorization"], "Bearer tok-2")
        self.assertEqual(h3["Authorization"], "Bearer tok-2")
        self.assertEqual(login_calls, 2)

        # Failed force_refresh evicts stale cached headers
        with mock.patch.object(provider, "_perform_login", return_value=({}, "boom")):
            provider.get_headers("u", force_refresh=True)
        self.assertNotIn("u", provider._cached_headers)


class Round29ProbeDispatcherTests(unittest.TestCase):
    def test_pending_count_evidence_redaction_and_close_sandbox_on_shutdown(self) -> None:
        started = threading.Event()
        release = threading.Event()

        class _SlowSandbox:
            def __init__(self) -> None:
                self.closed = False

            def replay_task(self, chain, task, cancel_event=None):
                from wallfacer.models import ExecutionObservation

                started.set()
                release.wait(timeout=2.0)
                return ExecutionObservation(
                    task_id=task.task_id,
                    chain_id=chain.chain_id,
                    gate_id=task.gate_id,
                    outcome=ObservationOutcome.TRIGGERED,
                    evidences=(
                        Evidence(
                            source="sandbox",
                            location="http://127.0.0.1:8080/a",
                            summary="Bearer sk-testsecret1234567890",
                        ),
                    ),
                )

            def close(self) -> None:
                self.closed = True

        sb = _SlowSandbox()
        chain = AttackChain(chain_id="c1", target_node_id="s1", path_node_ids=["s1"])
        task = VerificationTask(
            intent_id="t1",
            chain_id="c1",
            gate_id="g1",
            kind=VerificationTaskKind.GATE_VERIFY,
        )
        with AsyncProbeDispatcher(
            sb,  # type: ignore[arg-type]
            redactor=RegexRedactor(),
            close_sandbox_on_shutdown=True,
        ) as disp:
            job = disp.submit(chain, task)
            self.assertTrue(started.wait(timeout=2.0))
            disp.cancel_job(job.job_id, reason="stop")
            # Worker is still running -> pending_count must remain >= 1 and only_completed empty!
            self.assertGreaterEqual(disp.pending_count(), 1)
            self.assertEqual(disp.poll(job_ids=[job.job_id], only_completed=True), [])
            release.set()
            done = disp.poll(job_ids=[job.job_id], timeout=2.0, only_completed=True)
            self.assertEqual(len(done), 1)
            assert done[0].observation is not None
            self.assertNotIn("sk-testsecret1234567890", done[0].observation.evidences[0].summary)
            self.assertEqual(disp.pending_count(), 0)
        self.assertTrue(sb.closed)

        # Failed submit leaves no orphan PENDING job
        dead = AsyncProbeDispatcher(None)
        dead.shutdown(wait=True)
        with mock.patch.object(dead, "_ensure_executor") as mock_exec:
            mock_exec.return_value.submit.side_effect = RuntimeError("executor shutdown")
            with self.assertRaises(RuntimeError):
                dead.submit(chain, task)
        self.assertEqual(dead.pending_count(), 0)


class Round29ProbeSynthesisTests(unittest.TestCase):
    def test_rejects_destructive_param_override_and_entry_query(self) -> None:
        profile = LiveProbeProfile(
            profile_id="p",
            waf_base_url="http://127.0.0.1:15000",
            direct_base_url="http://127.0.0.1:18000",
            allow_synthesis=True,
        )
        ctx = VerificationContext(
            chain_id="c1",
            project_id="p",
            entry=EntryContract(
                external_path="/search",
                backend_path="/search",
                allowed_methods=("GET",),
                parameter_hints=("query:q",),
            ),
            waf=WafProfile(),
            edr=EdrProfile(enforcement_mode="none"),
            sink=SinkCriteria(sink_node_id="s1", vuln_type="SQLi"),
        )
        res_override = synthesize_live_probe(
            context=ctx,
            profile=profile,
            overrides={"param": "DROP TABLE users"},
        )
        self.assertIsNone(res_override.probe)
        self.assertEqual(res_override.reason, "destructive_payload_rejected")

        ctx_query = VerificationContext(
            chain_id="c2",
            project_id="p",
            entry=EntryContract(
                external_path="/search?other=DROP+TABLE+users",
                backend_path="/search",
                allowed_methods=("GET",),
                parameter_hints=("query:q",),
            ),
            waf=WafProfile(),
            edr=EdrProfile(enforcement_mode="none"),
            sink=SinkCriteria(sink_node_id="s2", vuln_type="SQLi"),
        )
        res_query = synthesize_live_probe(context=ctx_query, profile=profile)
        self.assertIsNone(res_query.probe)
        self.assertEqual(res_query.reason, "destructive_payload_rejected")


class Round29McpContractsTests(unittest.TestCase):
    def test_stateful_tools_topology_closure_diff_and_budget_contracts(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws_dir = Path(tmp) / "ws"
            ws_dir.mkdir()
            (ws_dir / "app.py").write_text("def handler():\n    return 'ok'\n", encoding="utf-8")
            mgr = LocalWorkspaceManager()
            ws = WorkspaceConfig(
                project_id="p-r29",
                name="R29",
                root_dir=str(ws_dir),
                sources=[],
                verification=VerificationConfig(
                    sandbox="live",
                    options={
                        "auth": {"login": {"path": "/login"}},
                    },
                ),
            )
            mgr.save_workspace(ws)

            fake_server = mock.Mock()
            fake_server._resolve_workspace_path.return_value = ws_dir
            fake_server._manager = mgr
            fake_server._redactor = RegexRedactor()
            fake_server._http_sessions = {}
            fake_server._pipeline_stores = {}

            # 1. SessionBudgetError (RuntimeError) -> ToolInputError
            fake_session = mock.Mock()
            fake_session.request.side_effect = RuntimeError("budget exceeded")
            fake_server._get_or_create_http_session.return_value = fake_session
            with self.assertRaises(ToolInputError):
                handle_sandbox_request(fake_server, {"workspace": str(ws_dir), "path": "/"})

            # 2. handle_sandbox_diff_request falls back to ["anonymous", "default"] when auth configured
            with mock.patch("wallfacer.cli.mcp.stateful_tools.SandboxDiffRequestTool") as mock_diff:
                mock_diff.return_value.execute.return_value = {"per_profile": {}}
                out = handle_sandbox_diff_request(fake_server, {"workspace": str(ws_dir), "path": "/"})
            self.assertEqual(list(out["profile_tiers"].keys()), ["anonymous", "default"])

            # 3. handle_refute_runtime_observation tries _get_or_create_http_session when session absent
            fake_server._overlay_stateful_findings.side_effect = lambda _ws, _st: None
            with mock.patch("wallfacer.cli.mcp.stateful_tools.RefuteRuntimeObservationTool") as mock_ref:
                mock_ref.return_value.execute.return_value = {"observation_id": "obs:1"}
                handle_refute_runtime_observation(
                    fake_server,
                    {"workspace": str(ws_dir), "observation_id": "obs:1", "receipt_ids": ["r1"]},
                )
                self.assertIs(mock_ref.call_args.args[0], fake_session)

            # 4. handle_record_stateful_finding persists synthesized ep:agent:* & edges
            def fake_record_exec(_args):
                tool_store = mock_rec.call_args.kwargs["store"]
                ep = SecurityNode("ep:agent:get:1", NodeType.CODE_ENDPOINT, ControlLayer.CODE, "GET /x", project_id="p-r29")
                sink = SecurityNode("sink:stateful:1", NodeType.CODE_SINK, ControlLayer.CODE, "s", project_id="p-r29")
                tool_store.upsert_node(ep)
                tool_store.upsert_node(sink)
                tool_store.upsert_edge(SecurityEdge(ep.node_id, sink.node_id, RelationType.CALLS, project_id="p-r29"))
                return {"node_id": "sink:stateful:1"}

            persisted: list[tuple[list[str], list[str]]] = []
            fake_server._persist_stateful_state.side_effect = (
                lambda _ws, nodes, edges=(): persisted.append(
                    ([n.node_id for n in nodes], [e.source_id for e in edges])
                ) or ws_dir / "runs" / "mcp-stateful-findings.json"
            )
            with mock.patch("wallfacer.cli.mcp.stateful_tools.RecordStatefulFindingTool") as mock_rec:
                mock_rec.return_value.execute.side_effect = fake_record_exec
                handle_record_stateful_finding(fake_server, {"workspace": str(ws_dir)})
            self.assertIn("ep:agent:get:1", persisted[0][0])
            self.assertIn("ep:agent:get:1", persisted[0][1])

            # 5. handle_replay_stateful_closure rejects unknown chain_id
            with mock.patch("wallfacer.cli.mcp.converge._load_workspace_graph_with_chains") as mock_load:
                mock_load.return_value = (ws, SecurityGraph(), ws_dir / "snap.json")
                with mock.patch("wallfacer.cli.mcp.stateful_tools.ReplayStatefulClosureTool") as mock_rep:
                    mock_rep.return_value.execute.return_value = {"attack_blocked": True, "control_passed": True, "attack_receipt_ids": ["r-new"]}
                    with self.assertRaises(KeyError):
                        handle_replay_stateful_closure(
                            fake_server,
                            {"workspace": str(ws_dir), "chain_id": "does-not-exist"},
                        )

    def test_verify_gate_syncs_cache_and_rejects_missing_gate_id(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws_dir = Path(tmp) / "ws"
            ws_dir.mkdir()
            mgr = LocalWorkspaceManager()
            ws = WorkspaceConfig(project_id="p-vg", name="VG", root_dir=str(ws_dir), sources=[])
            mgr.save_workspace(ws)
            cached = SecurityGraph()
            chain = AttackChain(
                chain_id="c1",
                target_node_id="s1",
                path_node_ids=["s1"],
                gates=[
                    ControlGate(
                        gate_id="g-real",
                        layer=ControlLayer.WAF,
                        stage=KillChainStage.WAF_BYPASS,
                        description="waf",
                        verdict=GateVerdict.UNKNOWN,
                    )
                ],
                project_id="p-vg",
            )
            fake_server = mock.Mock()
            fake_server._resolve_workspace_path.return_value = ws_dir
            fake_server._manager = mgr
            fake_server._overlay_stateful_findings.side_effect = lambda _ws, _st: None
            fake_server._pipeline_stores = {str(ws_dir.resolve()): cached}
            fake_server._serialize_chain_summary.return_value = {"chain_id": "c1"}

            fake_sb = mock.Mock()
            fake_sb.verify_gate.side_effect = lambda _c, g: setattr(g, "verdict", GateVerdict.BYPASSED) or g.evidences.append(Evidence("sb", "l", "s"))
            with (
                mock.patch("wallfacer.cli.mcp.verification_tools.WorkspacePipelineService.deduce", return_value=[chain]),
                mock.patch("wallfacer.cli.mcp.verification_tools.resolve_build_workspace_sandbox", return_value=lambda *a, **kw: fake_sb),
            ):
                with self.assertRaises(KeyError):
                    handle_verify_gate(fake_server, {"workspace": str(ws_dir), "chain_id": "c1", "gate_id": "g-nope"})
                handle_verify_gate(fake_server, {"workspace": str(ws_dir), "chain_id": "c1", "gate_id": "g-real"})
            saved = cached.list_chains(project_id="p-vg")
            self.assertEqual(len(saved), 1)

    def test_context_query_and_verify_layered_anchor_validation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws_dir = Path(tmp) / "ws"
            ws_dir.mkdir()
            mgr = LocalWorkspaceManager()
            ws = WorkspaceConfig(project_id="p-gq", name="GQ", root_dir=str(ws_dir), sources=[])
            mgr.save_workspace(ws)
            fake_server = mock.Mock()
            fake_server._resolve_workspace_path.return_value = ws_dir
            fake_server._manager = mgr
            fake_server._asset_coverage_summary.return_value = {"covered_assets": 0, "total_assets": 1, "coverage_ratio": 0.0}
            store = SecurityGraph()
            store.upsert_node(
                SecurityNode("n1", NodeType.CODE_SINK, ControlLayer.CODE, "s", project_id="p-gq", review_status=ReviewStatus.CONFIRMED)
            )
            with mock.patch("wallfacer.cli.mcp.graph_tools._signal_store", return_value=(ws, store)):
                ctx_out = handle_context_query(fake_server, {"workspace": str(ws_dir)})
            self.assertIn("corridor_count", ctx_out)
            self.assertIn("gaps", ctx_out)
            self.assertEqual(ctx_out["coverage"]["covered_assets"], 1)

            for bad in (123, {}, []):
                with self.assertRaises(ToolInputError):
                    handle_verify_layered_anchor(fake_server, {"workspace": str(ws_dir), "anchors": bad})


if __name__ == "__main__":
    unittest.main()
