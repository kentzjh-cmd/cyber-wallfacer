"""Tests for interactive stateful SandboxHttpSession, agentcore tools, and MCP exposure (M15-1)."""

from __future__ import annotations

import hashlib
import http.server
import json
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from unittest import mock

from wallfacer.agentcore import ToolInputError
from wallfacer.agentcore.session_tools import (
    SandboxDiffRequestTool,
    SandboxHttpRequestTool,
    SandboxSessionResetTool,
    build_session_tools,
)
from wallfacer.agentcore.tools import build_wallbreaker_tools
from wallfacer.cli.mcp_server import WallfacerMcpServer
from wallfacer.graph import SecurityGraph
from wallfacer.models import (
    AttackChain,
    ControlGate,
    ControlLayer,
    ExploitHypothesis,
    GateVerdict,
    KillChainStage,
    ObservationOutcome,
    VerificationConfig,
    VerificationLevel,
    VerificationTask,
    VerificationTaskKind,
    WorkspaceConfig,
)
from wallfacer.sandbox import (
    SandboxHttpSession,
    SessionBudgetError,
    build_workspace_http_session,
    verify_verbatim_quote,
)
from wallfacer.sandbox.factory import build_workspace_sandbox
from wallfacer.sandbox.http_session import DEFAULT_SESSION_MAX_STEPS
from wallfacer.sandbox.live import LiveHttpSandbox, LiveProbe, LiveProbeProfile
from wallfacer.sandbox.probe_profile import ProbeResponse, UnsafeTargetURLError
from wallfacer.workspace import LocalWorkspaceManager


class _StatefulOrderApp:
    """Minimal in-process stateful loopback app for multi-step workflow verification."""

    def __init__(self) -> None:
        self.orders: dict[str, dict[str, str]] = {}
        self.seen_cookies: list[tuple[str, str]] = []
        self._server: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None
        self.base_url: str = ""

    def start(self) -> str:
        app = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: object) -> None:  # noqa: A002
                return

            def _send_json(
                self,
                status: int,
                payload: dict[str, Any],
                extra_headers: dict[str, str] | None = None,
            ) -> None:
                raw = json.dumps(payload).encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                for k, v in (extra_headers or {}).items():
                    self.send_header(k, v)
                self.end_headers()
                self.wfile.write(raw)

            def do_GET(self) -> None:  # noqa: N802
                cookie = self.headers.get("Cookie", "")
                app.seen_cookies.append((self.path, cookie))
                if self.path == "/whoami":
                    self._send_json(200, {"cookie_present": bool(cookie), "cookie": cookie})
                    return
                if self.path.startswith("/orders/"):
                    oid = self.path.split("/orders/", 1)[1]
                    order = app.orders.get(oid)
                    if order is None:
                        self._send_json(404, {"error": "not_found"})
                        return
                    self._send_json(200, order)
                    return
                self._send_json(404, {"error": "unknown"})

            def do_POST(self) -> None:  # noqa: N802
                length = int(self.headers.get("Content-Length") or 0)
                raw = self.rfile.read(length).decode("utf-8") if length else "{}"
                cookie = self.headers.get("Cookie", "")
                app.seen_cookies.append((self.path, cookie))

                if self.path == "/login":
                    data = json.loads(raw or "{}")
                    role = str(data.get("role") or "owner")
                    token = f"{role}-super-secret-cookie-value-123456"
                    self._send_json(
                        200,
                        {"role": role, "ok": True},
                        extra_headers={"Set-Cookie": f"sid={token}; Path=/; HttpOnly"},
                    )
                    return

                if self.path == "/orders":
                    if "owner-super-secret-cookie-value-123456" not in cookie:
                        self._send_json(401, {"error": "login_required"})
                        return
                    oid = f"ord-{len(app.orders) + 1}"
                    app.orders[oid] = {"order_id": oid, "owner": "alice", "status": "PENDING"}
                    self._send_json(201, app.orders[oid])
                    return

                if self.path.startswith("/orders/") and self.path.endswith("/approve"):
                    oid = self.path[len("/orders/") : -len("/approve")]
                    order = app.orders.get(oid)
                    if order is None:
                        self._send_json(404, {"error": "not_found"})
                        return
                    # Deliberate business-logic flaw: missing owner/admin role check.
                    order["status"] = "APPROVED"
                    self._send_json(200, order)
                    return

                self._send_json(404, {"error": "unknown"})

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        host, port = self._server.server_address
        self.base_url = f"http://{host}:{port}"
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()
        return self.base_url

    def stop(self) -> None:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
            self._server = None
        if self._thread is not None:
            self._thread.join(timeout=2)
            self._thread = None


class SandboxHttpSessionTests(unittest.TestCase):
    """End-to-end stateful session, redaction, guardrail, tool, and MCP tests."""

    def test_multi_step_workflow_cookie_isolation_and_receipt_redaction(self) -> None:
        app = _StatefulOrderApp()
        base_url = app.start()
        try:
            with tempfile.TemporaryDirectory() as tmp:
                session = SandboxHttpSession(
                    direct_base_url=base_url,
                    receipt_store=None,
                    max_steps=10,
                )
                # Step 1: owner logs in -> Set-Cookie stored under ('default', 'owner')
                s1 = session.request(
                    method="POST",
                    path="/login",
                    json_body={"role": "owner"},
                    auth_profile="owner",
                )
                self.assertEqual(s1.status_code, 200)
                self.assertEqual(s1.cookie_names, ("sid",))
                # Secret cookie value must be redacted in response headers & receipt.
                for _, hdr_val in s1.response_headers:
                    self.assertNotIn("owner-super-secret-cookie-value-123456", hdr_val)

                # Step 2: owner creates draft order using persisted cookie jar
                s2 = session.request(
                    method="POST",
                    path="/orders",
                    json_body={"item": "widget"},
                    auth_profile="owner",
                )
                self.assertEqual(s2.status_code, 201)
                self.assertIn('"order_id": "ord-1"', s2.body_snippet)
                self.assertIn('"status": "PENDING"', s2.body_snippet)

                # Step 3: attacker approves order -> MUST NOT receive owner's cookie!
                s3 = session.request(
                    method="POST",
                    path="/orders/{oid}/approve",
                    params={"oid": "ord-1"},
                    auth_profile="attacker",
                )
                self.assertEqual(s3.status_code, 200)
                self.assertIn('"status": "APPROVED"', s3.body_snippet)
                approve_path, approve_cookie = app.seen_cookies[-1]
                self.assertEqual(approve_path, "/orders/ord-1/approve")
                self.assertEqual(approve_cookie, "")

                # Step 4: owner reads order -> confirms cross-role state transition
                s4 = session.request(
                    method="GET",
                    path="/orders/ord-1",
                    auth_profile="owner",
                )
                self.assertEqual(s4.status_code, 200)
                self.assertIn('"status": "APPROVED"', s4.body_snippet)

                # Every step has a verifiable HttpReceipt in the resolver.
                resolver = session.receipt_resolver()
                for step in (s1, s2, s3, s4):
                    receipt = resolver(step.raw_ref)
                    self.assertIsNotNone(receipt)
                    assert receipt is not None
                    self.assertEqual(receipt.receipt_id, step.receipt_id)
                approved_receipt = resolver(s4.raw_ref)
                assert approved_receipt is not None
                self.assertTrue(verify_verbatim_quote('"status": "APPROVED"', approved_receipt))

                # Reset clears owner's cookies so /whoami sees no cookie.
                reset_info = session.reset(session_id="default")
                self.assertEqual(reset_info["cleared_cookie_jars"], 1)
                s5 = session.request(method="GET", path="/whoami", auth_profile="owner")
                self.assertIn('"cookie_present": false', s5.body_snippet)
                self.assertEqual(len(session.history()), 5)
                _ = tmp
        finally:
            app.stop()

    def test_security_guardrails_reject_unsafe_targets_methods_payloads_and_budget(self) -> None:
        with self.assertRaises(UnsafeTargetURLError):
            SandboxHttpSession(direct_base_url="http://169.254.169.254/latest/meta-data")
        with self.assertRaises(UnsafeTargetURLError):
            SandboxHttpSession(direct_base_url="https://example.com", allow_remote=False)

        calls: list[tuple[str, str]] = []

        def stub_requester(
            method: str,
            base_url: str,
            entry_point: str,
            params: dict[str, str],
            headers: dict[str, str],
            body: str | None,
            host_header: str = "",
            timeout: int = 15,
        ) -> ProbeResponse:
            calls.append((method, entry_point))
            return ProbeResponse(url=f"{base_url}{entry_point}", status=200, body="ok")

        session = SandboxHttpSession(
            direct_base_url="http://127.0.0.1:9999",
            max_steps=2,
            requester=stub_requester,
        )

        # Path authority escape
        with self.assertRaises(ValueError):
            session.request(path="//evil.example/steal")
        with self.assertRaises(ValueError):
            session.request(path="http://evil.example/steal")

        # Header CRLF injection
        with self.assertRaises(ValueError):
            session.request(path="/ok", headers={"X-Test": "a\r\nInjected: 1"})

        # Disallowed methods (DELETE requires opt-in; TRACE always rejected)
        with self.assertRaises(ValueError):
            session.request(method="DELETE", path="/orders/1")
        with self.assertRaises(ValueError):
            session.request(method="TRACE", path="/orders/1")

        # Destructive payloads
        with self.assertRaises(ValueError):
            session.request(method="POST", path="/orders", body="1; DROP TABLE orders--")
        with self.assertRaises(ValueError):
            session.request(method="GET", path="/search", params={"q": "$(rm -rf /)"})

        # None of the rejected attempts should have executed or consumed budget.
        self.assertEqual(calls, [])
        self.assertEqual(session.steps_used, 0)

        # Step budget enforcement
        session.request(path="/step1")
        session.request(path="/step2")
        with self.assertRaises(SessionBudgetError):
            session.request(path="/step3")

    def test_agentcore_session_tools_and_wallbreaker_registration(self) -> None:
        def stub_requester(
            method: str,
            base_url: str,
            entry_point: str,
            params: dict[str, str],
            headers: dict[str, str],
            body: str | None,
            host_header: str = "",
            timeout: int = 15,
        ) -> ProbeResponse:
            return ProbeResponse(
                url=f"{base_url}{entry_point}",
                status=200,
                body='{"ok": true}',
                headers={"set-cookie": "tok=secret-token-abcdef123456; Path=/"},
            )

        session = SandboxHttpSession(
            direct_base_url="http://127.0.0.1:8080",
            max_steps=2,
            requester=stub_requester,
        )
        req_tool = SandboxHttpRequestTool(session)
        reset_tool = SandboxSessionResetTool(session)

        out = req_tool.execute({"method": "GET", "path": "/health"})
        self.assertEqual(out["status_code"], 200)
        self.assertEqual(out["steps_used"], 1)
        self.assertEqual(out["steps_remaining"], 1)
        self.assertTrue(out["raw_ref"].startswith("receipt:"))

        with self.assertRaises(ToolInputError):
            req_tool.execute({"method": "DELETE", "path": "/orders/1"})

        reset_out = reset_tool.execute({"session_id": "default"})
        self.assertEqual(reset_out["cleared_cookie_jars"], 1)

        tools = build_wallbreaker_tools(
            SecurityGraph(),
            "proj",
            Path.cwd(),
            http_session=session,
        )
        tool_names = {t.name for t in tools}
        self.assertIn("sandbox_http_request", tool_names)
        self.assertIn("sandbox_diff_request", tool_names)
        self.assertIn("expand_receipt", tool_names)
        self.assertIn("sandbox_session_reset", tool_names)
        self.assertEqual(len(build_session_tools(session)), 8)

    def test_mcp_sandbox_request_and_reset_without_probes_json(self) -> None:
        app = _StatefulOrderApp()
        base_url = app.start()
        try:
            with tempfile.TemporaryDirectory() as tmp:
                ws_dir = Path(tmp) / "ws"
                ws_dir.mkdir()
                manager = LocalWorkspaceManager()
                ws = WorkspaceConfig(
                    project_id="m15-demo",
                    name="M15 Demo",
                    root_dir=str(ws_dir),
                    verification=VerificationConfig(
                        sandbox="live",
                        probe_profile="",
                        options={"target_base_url": base_url},
                    ),
                )
                manager.save_workspace(ws)

                # build_workspace_http_session works without probes.json.
                built = build_workspace_http_session(ws)
                self.assertEqual(built.steps_used, 0)

                server = WallfacerMcpServer(manager=manager, allowed_roots=(ws_dir,))
                r1 = server.call_tool(
                    "wallfacer_sandbox_request",
                    {
                        "workspace": str(ws_dir),
                        "method": "POST",
                        "path": "/login",
                        "json_body": {"role": "owner"},
                        "auth_profile": "owner",
                    },
                )
                self.assertEqual(r1["status_code"], 200)
                self.assertEqual(r1["cookie_names"], ["sid"])

                # Second MCP call reuses the persisted session cookie jar.
                r2 = server.call_tool(
                    "wallfacer_sandbox_request",
                    {
                        "workspace": str(ws_dir),
                        "method": "POST",
                        "path": "/orders",
                        "json_body": {"item": "book"},
                        "auth_profile": "owner",
                    },
                )
                self.assertEqual(r2["status_code"], 201)
                self.assertIn("ord-1", r2["body_snippet"])
                self.assertEqual(r2["steps_used"], 2)

                # Receipt file persisted under runs/mcp-receipts/.
                receipt_files = list((ws_dir / "runs" / "mcp-receipts").glob("*.json"))
                self.assertEqual(len(receipt_files), 2)

                # Reset via MCP clears cookies.
                r_reset = server.call_tool(
                    "wallfacer_sandbox_session_reset",
                    {"workspace": str(ws_dir), "session_id": "default"},
                )
                self.assertEqual(r_reset["cleared_cookie_jars"], 1)
                r3 = server.call_tool(
                    "wallfacer_sandbox_request",
                    {
                        "workspace": str(ws_dir),
                        "method": "GET",
                        "path": "/whoami",
                        "auth_profile": "owner",
                    },
                )
                self.assertIn('"cookie_present": false', r3["body_snippet"])
        finally:
            app.stop()

    def test_static_auth_headers_do_not_bleed_into_anonymous_profile(self) -> None:
        from wallfacer.agentcore import LiteralSecretRedactor
        from wallfacer.sandbox.live_transport import resolve_request_headers

        resolved = resolve_request_headers(
            {},
            "anonymous",
            auth_headers={"Authorization": "Bearer static-secret-token"},
            auth_provider=None,
            redactor=LiteralSecretRedactor(),
        )
        self.assertNotIn("Authorization", resolved)

    def test_allow_write_prefixes_restricts_write_methods(self) -> None:
        from wallfacer.sandbox.probe_profile import ProbeResponse

        def _fake_req(
            method: str,
            base_url: str,
            entry_point: str,
            params: dict[str, str],
            headers: dict[str, str],
            body: str | None,
            host_header: str = "",
            timeout: int = 15,
        ) -> ProbeResponse:
            return ProbeResponse(url=f"{base_url}{entry_point}", status=200, body="ok", headers={})

        ro_session = SandboxHttpSession(
            direct_base_url="http://127.0.0.1:8080",
            allow_write_prefixes=(),
            requester=_fake_req,
        )
        self.assertEqual(ro_session.request(method="GET", path="/api/items").status_code, 200)
        for method in ("POST", "PUT", "PATCH"):
            with self.subTest(method=method):
                with self.assertRaises(ValueError):
                    ro_session.request(method=method, path="/api/items")

        login_session = SandboxHttpSession(
            direct_base_url="http://127.0.0.1:8080",
            allow_write_prefixes=("/api/login",),
            requester=_fake_req,
        )
        for allowed_path in ("/api/login", "/api/login/", "/api/login/step2", "/api/login?next=1"):
            with self.subTest(allowed_path=allowed_path):
                self.assertEqual(
                    login_session.request(method="POST", path=allowed_path).status_code, 200
                )
        for blocked_path in (
            "/api/BasketItems/",
            "/api/login_admin_reset",
            "/api/login-delete",
            "/api/login/../admin",
        ):
            with self.subTest(blocked_path=blocked_path):
                with self.assertRaises(ValueError):
                    login_session.request(method="POST", path=blocked_path)

        with self.assertRaisesRegex(ValueError, "must not override scheme or authority"):
            login_session.request(method="POST", path="//evil.com/api/login")

        root_session = SandboxHttpSession(
            direct_base_url="http://127.0.0.1:8080",
            allow_write_prefixes=("/",),
            requester=_fake_req,
        )
        self.assertEqual(root_session.request(method="POST", path="/api/anything").status_code, 200)

    def test_replay_closure_rejects_404_without_benign_control(self) -> None:
        from wallfacer.sandbox.probe_profile import ProbeResponse

        def _req(
            method: str,
            base_url: str,
            entry_point: str,
            params: dict[str, str],
            headers: dict[str, str],
            body: str | None,
            host_header: str = "",
            timeout: int = 15,
        ) -> ProbeResponse:
            status = 404 if entry_point == "/api/target" else 200
            return ProbeResponse(url=f"{base_url}{entry_point}", status=status, body="{}", headers={})

        session = SandboxHttpSession(direct_base_url="http://127.0.0.1:8080", requester=_req)
        no_control = session.replay_closure(attack_steps=[{"method": "GET", "path": "/api/target"}])
        self.assertFalse(no_control.closed)
        self.assertFalse(no_control.attack_blocked)
        self.assertIn("404", no_control.summary)

        no_control_quote = session.replay_closure(
            attack_steps=[{"method": "GET", "path": "/api/target"}],
            attack_indicator_quote="secret_leak",
        )
        self.assertFalse(no_control_quote.closed)
        self.assertFalse(no_control_quote.attack_blocked)
        self.assertIn("404", no_control_quote.summary)

        with_control = session.replay_closure(
            attack_steps=[{"method": "GET", "path": "/api/target"}],
            benign_steps=[{"method": "GET", "path": "/api/health"}],
        )
        self.assertTrue(with_control.closed)
        self.assertTrue(with_control.attack_blocked)
        self.assertTrue(with_control.control_passed)

        with_control_quote = session.replay_closure(
            attack_steps=[{"method": "GET", "path": "/api/target"}],
            attack_indicator_quote="secret_leak",
            benign_steps=[{"method": "GET", "path": "/api/health"}],
        )
        self.assertTrue(with_control_quote.closed)
        self.assertTrue(with_control_quote.attack_blocked)
        self.assertTrue(with_control_quote.control_passed)

    def test_factory_forwards_allow_write_prefixes_option(self) -> None:
        from types import SimpleNamespace

        from wallfacer.sandbox.factory import build_workspace_http_session
        from wallfacer.sandbox.probe_profile import ProbeResponse

        def _fake_req(
            method: str,
            base_url: str,
            entry_point: str,
            params: dict[str, str],
            headers: dict[str, str],
            body: str | None,
            host_header: str = "",
            timeout: int = 15,
        ) -> ProbeResponse:
            return ProbeResponse(url=f"{base_url}{entry_point}", status=200, body="ok", headers={})

        ws = SimpleNamespace(
            root_dir=None,
            verification=SimpleNamespace(
                probe_profile="",
                options={
                    "direct_base_url": "http://127.0.0.1:8080",
                    "allow_write_prefixes": [],
                },
            ),
        )
        session = build_workspace_http_session(ws, requester=_fake_req)  # type: ignore[arg-type]
        self.assertEqual(session.request(method="GET", path="/api/items").status_code, 200)
        with self.assertRaises(ValueError):
            session.request(method="POST", path="/api/BasketItems/")


def _make_chain(chain_id: str = "c-1") -> AttackChain:
    return AttackChain(
        chain_id,
        "sink-1",
        ["net-1", "ing-1", "ep-1", "sink-1"],
        gates=[
            ControlGate(
                gate_id="gate-p3-waf",
                layer=ControlLayer.WAF,
                stage=KillChainStage.WAF_BYPASS,
                description="WAF control",
                verdict=GateVerdict.PARTIAL,
                verification_level=VerificationLevel.STATIC_ANALYSIS,
            )
        ],
        exploit_hypothesis=ExploitHypothesis(
            vuln_type="SQLi",
            vector="query",
            entry_point="/api/items",
            minimal_payload="' OR '1'='1",
            expected_indicator="SQLITE_ERROR",
        ),
    )


class HttpRedirectAndSecretTests(unittest.TestCase):
    """Regression tests for this domain."""

    def test_redirects_are_not_followed_and_url_secrets_are_redacted(self) -> None:
        secondary_hits: list[str] = []

        class _SecondaryHandler(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802
                secondary_hits.append(self.path)
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b"internal secret")

            def log_message(self, format: str, *args: Any) -> None:
                _ = (format, args)

        secondary = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _SecondaryHandler)
        sec_port = secondary.server_address[1]
        sec_thread = threading.Thread(target=secondary.serve_forever, daemon=True)
        sec_thread.start()

        class _TargetHandler(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802
                # Always respond with 302 redirect targeting the internal secondary port
                self.send_response(302)
                self.send_header("Location", f"http://127.0.0.1:{sec_port}/internal")
                self.end_headers()

            def log_message(self, format: str, *args: Any) -> None:
                _ = (format, args)

        primary = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _TargetHandler)
        pri_port = primary.server_address[1]
        pri_thread = threading.Thread(target=primary.serve_forever, daemon=True)
        pri_thread.start()

        try:
            graph = SecurityGraph()
            chain = _make_chain()
            graph.save_chain(chain)
            profile = LiveProbeProfile(
                profile_id="redir",
                waf_base_url=f"http://127.0.0.1:{pri_port}",
                direct_base_url=f"http://127.0.0.1:{pri_port}",
                probes=(
                    LiveProbe(
                        probe_id="redir-1",
                        vuln_type="SQLi",
                        entry_point="/api/items",
                        params={"api_key": "stub-query-secret-aaa", "q": "'"},
                        sink={"type": "status_in", "value": [302]},
                    ),
                ),
            )
            sb = LiveHttpSandbox(profile=profile, store=graph)
            task = VerificationTask(
                intent_id="t-redir",
                chain_id="c-1",
                gate_id="gate-p3-waf",
                kind=VerificationTaskKind.GATE_VERIFY,
            )
            obs = sb.replay_task(chain, task)
            self.assertEqual(secondary_hits, [])
            self.assertEqual(obs.runtime_artifacts["http_status"], 302)
            self.assertEqual(obs.outcome, ObservationOutcome.BLOCKED)
            # Redacted in payload_tested and Evidence.location
            self.assertNotIn("stub-query-secret-aaa", json.dumps(obs.runtime_artifacts["payload_tested"]))
            for ev in obs.evidences:
                self.assertNotIn("stub-query-secret-aaa", ev.location)
        finally:
            primary.shutdown()
            primary.server_close()
            secondary.shutdown()
            secondary.server_close()


class SandboxFactoryOptionCoercionTests(unittest.TestCase):
    """Regression tests for this domain."""

    def test_factory_coerces_allow_remote_false_string(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            profile_path = Path(tmp) / "probes.json"
            profile_path.write_text(
                '{"waf_entry_url": "https://example.com", "direct_target_url": "http://127.0.0.1:8080", "probes": []}',
                encoding="utf-8",
            )
            ws = WorkspaceConfig(
                project_id="p1",
                name="P1",
                root_dir=tmp,
                verification=VerificationConfig(
                    sandbox="live",
                    probe_profile="probes.json",
                    options={"allow_remote": "false"},
                ),
            )
            with self.assertRaises(UnsafeTargetURLError):
                build_workspace_sandbox(mock.MagicMock(), ws)


class HttpSessionBudgetTests(unittest.TestCase):
    """Regression tests for this domain."""

    def test_default_session_max_steps_aligned_with_agent_budget(self) -> None:
        self.assertGreaterEqual(DEFAULT_SESSION_MAX_STEPS, 200)

    def test_session_record_captures_true_length_and_hash_for_large_html(self) -> None:
        prefix = "<html><head>" + ("x" * 5000) + "</head><body>"
        bodies = {
            "anonymous": prefix + "<form>Login Form</form></body></html>",
            "admin": prefix + "<section>Admin Security Controls " + ("y" * 4000) + "</section></body></html>",
        }

        def fake_requester(
            method: str,
            base_url: str,
            entry_point: str,
            params: dict[str, str],
            headers: dict[str, str],
            body: str | None,
            host_header: str = "",
            timeout: int = 15,
        ) -> ProbeResponse:
            _ = (method, params, body, host_header, timeout)
            role = "admin" if "X-Role" in headers and headers["X-Role"] == "admin" else "anonymous"
            return ProbeResponse(
                status=200,
                headers={"Content-Type": "text/html"},
                body=bodies[role],
                url=f"{base_url}{entry_point}",
            )

        class _RoleHeaderProvider:
            def get_headers(self, profile: str | None = None, *, force_refresh: bool = False) -> dict[str, str]:
                _ = force_refresh
                return {"X-Role": str(profile or "anonymous")}

            def can_refresh(self, profile: str | None = None) -> bool:
                _ = profile
                return False

            def secret_values(self) -> tuple[str, ...]:
                return ()

        session = SandboxHttpSession(
            waf_base_url="http://127.0.0.1:18080",
            auth_provider=_RoleHeaderProvider(),  # type: ignore[arg-type]
            requester=fake_requester,
        )
        diff_tool = SandboxDiffRequestTool(session)
        out = diff_tool.execute(
            {"path": "/admin/security.php", "profiles": ["anonymous", "admin"]}
        )
        self.assertEqual(out["status_codes"], {"anonymous": 200, "admin": 200})
        self.assertFalse(out["status_diverged"])
        self.assertTrue(out["body_diverged"])
        self.assertEqual(out["content_lengths"]["anonymous"], len(bodies["anonymous"]))
        self.assertEqual(out["content_lengths"]["admin"], len(bodies["admin"]))
        self.assertGreater(out["length_spread"], 3000)
        self.assertTrue(out["diff_beyond_snippet"])
        self.assertIsNone(out["first_diff_offset"])

        # Also test divergence past 400 chars but inside 4096-byte snippet.
        short_prefix = "<html><head>" + ("a" * 600) + "</head><body>"
        bodies["anonymous"] = short_prefix + "LOGIN_REQUIRED</body></html>"
        bodies["admin"] = short_prefix + "ADMIN_DASHBOARD_OK</body></html>"
        out2 = diff_tool.execute(
            {"path": "/admin/panel.php", "profiles": ["anonymous", "admin"]}
        )
        self.assertTrue(out2["body_diverged"])
        self.assertFalse(out2["diff_beyond_snippet"])
        self.assertIsNotNone(out2["first_diff_offset"])
        self.assertGreaterEqual(out2["first_diff_offset"], 600)
        self.assertIn("LOGIN_REQUIRED", out2["diff_excerpts"]["anonymous"])
        self.assertIn("ADMIN_DASHBOARD_OK", out2["diff_excerpts"]["admin"])
        expected_hash = hashlib.sha256(bodies["admin"].encode("utf-8")).hexdigest()[:16]
        self.assertEqual(out2["per_profile"]["admin"]["body_sha256"], expected_hash)


if __name__ == "__main__":
    unittest.main()
