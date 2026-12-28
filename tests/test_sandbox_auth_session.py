"""Unit tests for declarative HTTP login flows, 401 refresh, multi-role auth, CSRF."""

from __future__ import annotations

import io
import json
import tempfile
import threading
import unittest
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from unittest import mock

from wallfacer.graph import SecurityGraph
from wallfacer.models import (
    AttackChain,
    ControlGate,
    ControlLayer,
    ExploitHypothesis,
    GateVerdict,
    KillChainStage,
    NodeType,
    SecurityNode,
    VerificationConfig,
    VerificationLevel,
    WorkspaceConfig,
)
from wallfacer.sandbox.auth_session import (
    AuthLoginSpec,
    AuthProfileConfig,
    AuthSessionProvider,
    build_auth_session_provider,
)
from wallfacer.sandbox.live import (
    BenignControlSpec,
    LiveHttpSandbox,
    LiveProbe,
    LiveProbeProfile,
)
from wallfacer.sandbox.live_transport import perform_request


def _secret_workspace(root: Path, options: dict[str, Any]) -> WorkspaceConfig:
    """Build a minimal workspace whose verification options carry the given secrets."""
    return WorkspaceConfig(
        project_id="pilot-auth",
        name="Pilot Auth",
        root_dir=str(root),
        verification=VerificationConfig(sandbox="live", options=options),
    )


class _AuthStubState:
    def __init__(self) -> None:
        self.login_count: int = 0
        self.csrf_token: str = "csrf-tok-987654"
        self.active_cookie: str = "sess-v1-secret-token"
        self.active_jwt: str = "jwt-v1-secret-payload"
        self.admin_jwt: str = "jwt-admin-super-secret"
        self.expire_first_token: bool = False
        self.served_first_probe: bool = False


def _make_handler(state: _AuthStubState) -> type[BaseHTTPRequestHandler]:
    class _Handler(BaseHTTPRequestHandler):
        def log_message(self, fmt: str, *args: Any) -> None:
            return

        def do_GET(self) -> None:
            if self.path == "/csrf":
                self.send_response(200)
                self.send_header("Set-Cookie", f"csrf_cookie={state.csrf_token}; Path=/")
                self.end_headers()
                self.wfile.write(b"ok")
                return

            if self.path.startswith("/api/v1/protected"):
                cookie = self.headers.get("Cookie", "")
                auth = self.headers.get("Authorization", "")
                if state.expire_first_token and not state.served_first_probe:
                    state.served_first_probe = True
                    self.send_response(401)
                    self.send_header("WWW-Authenticate", "Bearer")
                    self.end_headers()
                    self.wfile.write(b'{"error":"token expired"}')
                    return
                if (
                    f"memos.access-token={state.active_cookie}" in cookie
                    or auth == f"Bearer {state.active_jwt}"
                    or auth == f"Bearer {state.admin_jwt}"
                ):
                    role = "admin" if auth == f"Bearer {state.admin_jwt}" else "user"
                    body = json.dumps(
                        {
                            "ok": True,
                            "role": role,
                            "leaked_echo": state.active_cookie,
                            "canary": "AUTH-SINK-TRIGGERED",
                        }
                    ).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.end_headers()
                    self.wfile.write(body)
                    return
                self.send_response(401)
                self.send_header("WWW-Authenticate", "Bearer")
                self.end_headers()
                self.wfile.write(b'{"error":"unauthorized"}')
                return

            self.send_response(404)
            self.end_headers()

        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length") or "0")
            raw = self.rfile.read(length).decode("utf-8", "replace")
            try:
                data = json.loads(raw) if raw else {}
            except json.JSONDecodeError:
                data = {}

            if self.path == "/api/v1/auth/signin":
                state.login_count += 1
                if data.get("require_csrf"):
                    if self.headers.get("X-CSRF-Token") != state.csrf_token:
                        self.send_response(403)
                        self.end_headers()
                        self.wfile.write(b'{"error":"missing csrf"}')
                        return
                user = data.get("username")
                pwd = data.get("password")
                if user == "pilot_user" and pwd == "Sup3rS3cretPass!":
                    if state.login_count > 1:
                        state.active_cookie = f"sess-v{state.login_count}-secret-token"
                        state.active_jwt = f"jwt-v{state.login_count}-secret-payload"
                    self.send_response(200)
                    self.send_header(
                        "Set-Cookie",
                        f"memos.access-token={state.active_cookie}; Path=/; HttpOnly",
                    )
                    self.send_header("Content-Type", "application/json")
                    self.end_headers()
                    self.wfile.write(
                        json.dumps({"data": {"token": state.active_jwt}}).encode("utf-8")
                    )
                    return
                if user == "pilot_admin" and pwd == "Adm1nS3cretPass!":
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.end_headers()
                    self.wfile.write(
                        json.dumps({"data": {"token": state.admin_jwt}}).encode("utf-8")
                    )
                    return
                self.send_response(401)
                self.end_headers()
                self.wfile.write(b'{"error":"bad credentials"}')
                return

            self.send_response(404)
            self.end_headers()

    return _Handler


def _start_stub_server(
    handler_cls: type[BaseHTTPRequestHandler],
) -> tuple[ThreadingHTTPServer, str]:
    """Start a threaded stub HTTP server and return it with its base URL."""
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, f"http://127.0.0.1:{port}"


class AuthSessionFlowTests(unittest.TestCase):
    def setUp(self) -> None:
        self.state = _AuthStubState()
        self.server = HTTPServer(("127.0.0.1", 0), _make_handler(self.state))
        self.port = self.server.server_address[1]
        self.base_url = f"http://127.0.0.1:{self.port}"
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()

    def _build_chain(self) -> tuple[SecurityGraph, AttackChain]:
        graph = SecurityGraph()
        graph.upsert_node(
            SecurityNode(
                node_id="ep-auth-1",
                node_type=NodeType.CODE_ENDPOINT,
                layer=ControlLayer.CODE,
                name="GET /api/v1/protected",
                attributes={"path": "/api/v1/protected", "method": "GET"},
            )
        )
        graph.upsert_node(
            SecurityNode(
                node_id="sink-auth-1",
                node_type=NodeType.CODE_SINK,
                layer=ControlLayer.CODE,
                name="ProtectedSink",
                attributes={"vuln_type": "ssrf", "endpoint": "/api/v1/protected"},
            )
        )
        chain = AttackChain(
            chain_id="chain-auth-1",
            anchor_node_id="sink-auth-1",
            target_node_id="sink-auth-1",
            path_node_ids=["ep-auth-1", "sink-auth-1"],
            exploit_hypothesis=ExploitHypothesis(
                vuln_type="ssrf",
                entry_point="/api/v1/protected",
                vector="query",
                minimal_payload="http://127.0.0.1:19999/canary.svg",
            ),
            gates=[
                ControlGate(
                    gate_id="gate-p3-initial",
                    stage=KillChainStage.INITIAL_ACCESS,
                    layer=ControlLayer.CODE,
                    description="Initial access check",
                    verdict=GateVerdict.UNKNOWN,
                    verification_level=VerificationLevel.STATIC_ANALYSIS,
                ),
                ControlGate(
                    gate_id="gate-p3-waf",
                    stage=KillChainStage.WAF_BYPASS,
                    layer=ControlLayer.WAF,
                    description="WAF bypass check",
                    verdict=GateVerdict.UNKNOWN,
                    verification_level=VerificationLevel.STATIC_ANALYSIS,
                ),
            ],
        )
        return graph, chain

    def test_cookie_and_jwt_login_flow_with_literal_redaction(self) -> None:
        provider = build_auth_session_provider(
            options={
                "auth": {
                    "path": "/api/v1/auth/signin",
                    "json_body": {
                        "username": "${PILOT_USER}",
                        "password": "${PILOT_PASS}",
                    },
                    "extract_cookies": True,
                    "cookie_names": ["memos.access-token"],
                    "extract_json_token_path": "data.token",
                }
            },
            secrets={"PILOT_USER": "pilot_user", "PILOT_PASS": "Sup3rS3cretPass!"},
            base_url=self.base_url,
        )
        self.assertIsNotNone(provider)
        assert provider is not None

        graph, chain = self._build_chain()
        profile = LiveProbeProfile(
            profile_id="auth-pilot",
            waf_base_url=self.base_url,
            direct_base_url=self.base_url,
            probes=(
                LiveProbe(
                    probe_id="probe-auth",
                    vuln_type="ssrf",
                    entry_point="/api/v1/protected",
                    method="GET",
                    sink={"type": "body_regex", "value": "AUTH-SINK-TRIGGERED"},
                    control=BenignControlSpec(
                        method="GET",
                        entry_point="/api/v1/protected",
                        expected_status=(200,),
                    ),
                ),
            ),
        )
        sandbox = LiveHttpSandbox(
            graph,
            profile=profile,
            auth_provider=provider,
        )
        result = sandbox.replay_chain(chain)
        self.assertTrue(result.sink_triggered)
        self.assertFalse(result.waf_blocked)
        self.assertEqual(self.state.login_count, 1)

        # Ensure neither password nor acquired cookie/JWT leaks into any evidence.
        all_text = " ".join(
            f"{ev.summary} {ev.location} {ev.raw_ref}" for ev in result.evidences
        )
        self.assertNotIn("Sup3rS3cretPass!", all_text)
        self.assertNotIn(self.state.active_cookie, all_text)
        self.assertNotIn(self.state.active_jwt, all_text)

        # Benign control reuses cached session without re-logging in.
        ctrl_ok, _ = sandbox.verify_benign_control(chain)
        self.assertTrue(ctrl_ok)
        self.assertEqual(self.state.login_count, 1)

    def test_401_auto_refresh_retries_once_and_succeeds(self) -> None:
        self.state.expire_first_token = True
        provider = AuthSessionProvider(
            profiles={
                "default": AuthProfileConfig(
                    profile_id="default",
                    login=AuthLoginSpec(
                        path="/api/v1/auth/signin",
                        json_body={
                            "username": "pilot_user",
                            "password": "Sup3rS3cretPass!",
                        },
                        extract_cookies=True,
                        extract_json_token_path="data.token",
                    ),
                    max_refreshes=1,
                )
            },
            base_url=self.base_url,
        )
        graph, chain = self._build_chain()
        profile = LiveProbeProfile(
            profile_id="refresh-test",
            waf_base_url=self.base_url,
            direct_base_url=self.base_url,
            probes=(
                LiveProbe(
                    probe_id="probe-refresh",
                    vuln_type="ssrf",
                    entry_point="/api/v1/protected",
                    method="GET",
                    sink={"type": "body_regex", "value": "AUTH-SINK-TRIGGERED"},
                ),
            ),
        )
        sandbox = LiveHttpSandbox(graph, profile=profile, auth_provider=provider)
        result = sandbox.replay_chain(chain)
        self.assertTrue(result.sink_triggered)
        self.assertEqual(self.state.login_count, 2)
        self.assertFalse(provider.can_refresh())

    def test_csrf_preflight_and_multi_role_profiles(self) -> None:
        provider = build_auth_session_provider(
            options={
                "auth_profiles": {
                    "user": {
                        "login": {
                            "path": "/api/v1/auth/signin",
                            "csrf_preflight_path": "/csrf",
                            "csrf_cookie_name": "csrf_cookie",
                            "csrf_header": "X-CSRF-Token",
                            "json_body": {
                                "username": "${U_USER}",
                                "password": "${U_PASS}",
                                "require_csrf": True,
                            },
                            "extract_json_token_path": "data.token",
                        }
                    },
                    "admin": {
                        "login": {
                            "path": "/api/v1/auth/signin",
                            "json_body": {
                                "username": "${A_USER}",
                                "password": "${A_PASS}",
                            },
                            "extract_cookies": False,
                            "extract_json_token_path": "data.token",
                        }
                    },
                }
            },
            secrets={
                "U_USER": "pilot_user",
                "U_PASS": "Sup3rS3cretPass!",
                "A_USER": "pilot_admin",
                "A_PASS": "Adm1nS3cretPass!",
            },
            base_url=self.base_url,
        )
        assert provider is not None
        user_hdrs = provider.get_headers("user")
        self.assertIn("Authorization", user_hdrs)
        self.assertEqual(user_hdrs.get("X-CSRF-Token"), self.state.csrf_token)

        admin_hdrs = provider.get_headers("admin")
        self.assertEqual(admin_hdrs.get("Authorization"), f"Bearer {self.state.admin_jwt}")

        # Explicit anonymous profile returns no auth headers.
        self.assertEqual(provider.get_headers("anonymous"), {})

    def test_unresolved_secret_placeholder_raises_value_error(self) -> None:
        with self.assertRaises(ValueError):
            build_auth_session_provider(
                options={
                    "auth": {
                        "path": "/api/v1/auth/signin",
                        "json_body": {"password": "${MISSING_SECRET_VAR}"},
                    }
                },
                secrets={},
                base_url=self.base_url,
            )

    def test_manifest_secret_hygiene_allows_env_placeholders_and_blocks_plaintext(self) -> None:
        from wallfacer.workspace import LocalWorkspaceManager
        from wallfacer.workspace.schema import validate_workspace_manifest

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            manager = LocalWorkspaceManager()

            # Exact ${UPPER_SNAKE} placeholder is allowed by the manager write path.
            manager.save_workspace(
                _secret_workspace(root, {"auth": {"json_body": {"password": "${MEMOS_PILOT_PASS}"}}})
            )
            reloaded = manager.load_workspace(str(root))
            self.assertEqual(
                reloaded.verification.options["auth"]["json_body"]["password"],
                "${MEMOS_PILOT_PASS}",
            )
            valid_manifest = {
                "project_id": "pilot-auth",
                "name": "Pilot Auth",
                "sources": [],
                "verification": {
                    "sandbox": "live",
                    "options": {
                        "auth": {
                            "path": "/api/v1/auth/signin",
                            "json_body": {"password": "${MEMOS_PILOT_PASS}"},
                        }
                    },
                },
            }
            result = validate_workspace_manifest(valid_manifest)
            self.assertTrue(result.valid, result.issues)

            # Plaintext and partially interpolated values are still rejected.
            for bad_val in ("SuperSecret123!", "${MEMOS_PILOT_PASS}extra", "${lower_case}"):
                with self.assertRaises(ValueError) as ctx:
                    manager.save_workspace(_secret_workspace(root, {"password": bad_val}))
                self.assertIn("Plaintext credential option", str(ctx.exception))
                self.assertIn("verification.options.password", str(ctx.exception))
                bad_manifest = {
                    "project_id": "pilot-auth",
                    "name": "Pilot Auth",
                    "sources": [],
                    "verification": {"sandbox": "live", "options": {"password": bad_val}},
                }
                bad_res = validate_workspace_manifest(bad_manifest)
                self.assertFalse(bad_res.valid)

    def test_self_hosted_nginx_host_remediation_avoids_aws_hcl(self) -> None:
        from wallfacer.closure.planner import MinimalCostClosurePlanner

        graph = SecurityGraph()
        graph.upsert_node(
            SecurityNode(
                node_id="ing-nginx-range",
                node_type=NodeType.INGRESS_ROUTE,
                layer=ControlLayer.CLOUD,
                name="Nginx ModSecurity CRS",
                attributes={"proxy_engine": "nginx", "deployment_kind": "self_hosted_proxy"},
            )
        )
        graph.upsert_node(
            SecurityNode(
                node_id="host-range",
                node_type=NodeType.HOST,
                layer=ControlLayer.HOST,
                name="range-host-memos",
            )
        )
        graph.upsert_node(
            SecurityNode(
                node_id="sink-ssrf",
                node_type=NodeType.CODE_SINK,
                layer=ControlLayer.CODE,
                name="GetImage",
            )
        )
        chain = AttackChain(
            chain_id="chain-self-hosted",
            anchor_node_id="sink-ssrf",
            target_node_id="sink-ssrf",
            path_node_ids=["ing-nginx-range", "sink-ssrf"],
            blast_radius_node_ids=["host-range"],
            gates=[
                ControlGate(
                    gate_id="gate-p3-perimeter",
                    stage=KillChainStage.PERIMETER_EXPOSURE,
                    layer=ControlLayer.CLOUD,
                    description="Public exposure",
                    verdict=GateVerdict.BYPASSED,
                    verification_level=VerificationLevel.STATIC_ANALYSIS,
                ),
            ],
        )
        planner = MinimalCostClosurePlanner()
        options = planner.plan_remediations(chain, store=graph)
        self.assertTrue(options)
        perim = options[0]
        self.assertEqual(perim.action_type, "sg_tighten")
        self.assertNotIn("aws_security_group_rule", perim.patch_preview)
        self.assertIn("deny all;", perim.patch_preview)

    def test_flat_auth_matrix_profile_normalization_and_html_csrf(self) -> None:
        from urllib.parse import parse_qs

        captured: dict[str, object] = {}

        class _FakeResp:
            def __init__(self, body: bytes, cookies: list[str] | None = None) -> None:
                self._body = body
                self.status = 200
                self.headers = _FakeHeaders(cookies or [])

            def read(self, _n: int = -1) -> bytes:
                return self._body

            def __enter__(self) -> _FakeResp:
                return self

            def __exit__(self, *_args: object) -> bool:
                return False

        class _FakeHeaders:
            def __init__(self, cookies: list[str]) -> None:
                self._cookies = cookies

            def get_all(self, name: str) -> list[str]:
                return list(self._cookies) if name.lower() == "set-cookie" else []

            def items(self) -> list[tuple[str, str]]:
                return [("Set-Cookie", c) for c in self._cookies]

        class _FakeOpener:
            def open(self, req: Any, timeout: float = 0) -> _FakeResp:
                del timeout
                method = req.get_method()
                if method == "GET":
                    return _FakeResp(
                        b'<form><input type="hidden" name="token" value="csrf-html-12345" /></form>',
                        cookies=["DOLSESSID=pre123; Path=/"],
                    )
                if str(req.full_url).endswith("/api/login"):
                    return _FakeResp(b'{"token":"tok-12345"}')
                captured["body"] = parse_qs((req.data or b"").decode("utf-8"))
                return _FakeResp(b"ok", cookies=["DOLSESSID=auth999; Path=/"])

        provider = build_auth_session_provider(
            options={
                "auth_profiles": {
                    "admin": {
                        "login_url": "/index.php?mainmenu=home",
                        "method": "POST",
                        "content_type": "form",
                        "body": {
                            "username": "${APP_USER}",
                            "password": "${APP_PASS}",
                        },
                    },
                    "api_user": {
                        "login_url": "/api/login",
                        "content_type": "json",
                        "body": {"user": "${APP_USER}", "pass": "${APP_PASS}"},
                        "extract_json_token_path": "token",
                    },
                }
            },
            secrets={"APP_USER": "alice", "APP_PASS": "s3cret!"},
            base_url="http://127.0.0.1:18080",
        )
        assert provider is not None
        from unittest.mock import patch

        with patch("urllib.request.build_opener", return_value=_FakeOpener()):
            hdrs = provider.get_headers("admin")
            admin_body = dict(captured["body"])  # type: ignore[arg-type]
            api_hdrs = provider.get_headers("api_user")
        self.assertIn("DOLSESSID=auth999", hdrs.get("Cookie", ""))
        self.assertEqual(
            admin_body,
            {"username": ["alice"], "password": ["s3cret!"], "token": ["csrf-html-12345"]},
        )
        self.assertIn("csrf-html-12345", provider.secret_values())
        self.assertEqual(api_hdrs.get("Authorization"), "Bearer tok-12345")


class _TrackingHttpError(urllib.error.HTTPError):
    """HTTPError test double that tracks whether ``close()`` was called."""

    def __init__(self, url: str, code: int, body: bytes = b"{}") -> None:
        super().__init__(url, code, "err", hdrs=None, fp=io.BytesIO(body))  # type: ignore[arg-type]
        self.closed_flag = False

    def close(self) -> None:
        self.closed_flag = True
        super().close()


class AuthSessionRetryContractTests(unittest.TestCase):
    """Regression tests for this domain."""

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

        class _Headers:
            def get_all(self, name: str) -> list[str]:
                return []

            def items(self) -> list[tuple[str, str]]:
                return []

        class _Resp:
            def __init__(self, status: int, body: bytes) -> None:
                self.status = status
                self.headers = _Headers()
                self._body = body

            def read(self, _n: int = -1) -> bytes:
                return self._body

            def __enter__(self) -> _Resp:
                return self

            def __exit__(self, *_args: object) -> bool:
                return False

        class _Opener:
            def open(self, req: urllib.request.Request, timeout: float = 0) -> _Resp:
                del req, timeout
                calls["count"] += 1
                if calls["count"] == 1:
                    return _Resp(503, b"busy")
                return _Resp(200, b'{"token":"ok-token-12345"}')

        with mock.patch("urllib.request.build_opener", return_value=_Opener()):
            first = provider.get_headers("user")
            self.assertEqual(first, {})
            self.assertIn("503", provider.last_error("user"))
            second = provider.get_headers("user")
            self.assertEqual(second, {"Authorization": "Bearer ok-token-12345"})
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
        profile = AuthProfileConfig(
            profile_id="user",
            login=AuthLoginSpec(
                path="/login",
                base_url="http://127.0.0.1:8080",
                extract_json_token_path="token",
            ),
        )
        provider = AuthSessionProvider(profiles={"user": profile})
        with mock.patch("urllib.request.build_opener", return_value=fake_opener2):
            self.assertEqual(provider.get_headers("user"), {})
        self.assertIn("401", provider.last_error("user"))
        self.assertTrue(err2.closed_flag)


class HtmlCsrfFieldExtractionTests(unittest.TestCase):
    """Acceptance criterion 4: Non-'token' HTML CSRF field extraction & form injection."""

    def test_html_csrf_field_extraction_drives_login_form_injection(self) -> None:
        cases = (
            (
                '<input type="hidden" name="_csrf" value="abc123">',
                "",
                ("_csrf", "abc123"),
            ),
            (
                '<input value="rails_tok_9" name="authenticity_token" type="hidden">',
                "",
                ("authenticity_token", "rails_tok_9"),
            ),
            (
                '<input name="csrf_token" value="dj_777">',
                "",
                ("csrf_token", "dj_777"),
            ),
            (
                '<input name="custom_xsrf" value="x9">',
                "custom_xsrf",
                ("custom_xsrf", "x9"),
            ),
            (
                "<html>no input</html>",
                "",
                ("", ""),
            ),
        )
        for html, configured_field, expected in cases:
            with self.subTest(expected=expected):
                received_forms: list[dict[str, list[str]]] = []

                def _make_handler(
                    field_html: str,
                    sink: list[dict[str, list[str]]],
                ) -> type[BaseHTTPRequestHandler]:
                    class _CsrfLoginHandler(BaseHTTPRequestHandler):
                        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                            del format, args

                        def do_GET(self) -> None:
                            body = field_html.encode()
                            self.send_response(200)
                            self.send_header("Content-Type", "text/html")
                            self.send_header("Content-Length", str(len(body)))
                            self.end_headers()
                            self.wfile.write(body)

                        def do_POST(self) -> None:
                            length = int(self.headers.get("Content-Length", "0"))
                            raw = self.rfile.read(length).decode("utf-8", "replace")
                            sink.append(urllib.parse.parse_qs(raw))
                            self.send_response(200)
                            self.send_header("Set-Cookie", "sess=ok; Path=/")
                            self.send_header("Content-Length", "0")
                            self.end_headers()

                    return _CsrfLoginHandler

                server, base_url = _start_stub_server(_make_handler(html, received_forms))
                try:
                    profile: dict[str, Any] = {
                        "login_url": "/login",
                        "body": {"username": "alice", "password": "${PASS}"},
                    }
                    if configured_field:
                        profile["csrf_form_field"] = configured_field
                    provider = build_auth_session_provider(
                        {"auth_profiles": {"viewer": profile}},
                        {"PASS": "s3cr3t_pass"},
                        base_url=base_url,
                    )
                    self.assertIsNotNone(provider)
                    assert provider is not None
                    headers = provider.get_headers("viewer")
                    self.assertEqual(provider.last_error("viewer"), "")
                    self.assertIn("sess=ok", headers.get("Cookie", ""))
                    self.assertEqual(len(received_forms), 1)
                    submitted = received_forms[0]
                    # The token is never submitted under a generic "token" field name.
                    self.assertNotIn("token", submitted)
                    if expected[0]:
                        self.assertEqual(submitted.get(expected[0]), [expected[1]])
                    else:
                        self.assertEqual(
                            sorted(k for k in submitted if "csrf" in k or "token" in k),
                            [],
                        )
                finally:
                    server.shutdown()
                    server.server_close()

    def test_auth_session_provider_injects_matched_non_token_csrf_field(self) -> None:
        for expected_field in ("_csrf", "authenticity_token"):
            received_forms: list[dict[str, list[str]]] = []

            def _make_handler(
                field_name: str,
                sink: list[dict[str, list[str]]],
            ) -> type[BaseHTTPRequestHandler]:
                class _CsrfLoginHandler(BaseHTTPRequestHandler):
                    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                        del format, args

                    def do_GET(self) -> None:
                        html = (
                            f'<form><input type="hidden" name="{field_name}" '
                            f'value="tok_for_{field_name}"></form>'
                        ).encode()
                        self.send_response(200)
                        self.send_header("Content-Type", "text/html")
                        self.send_header("Content-Length", str(len(html)))
                        self.end_headers()
                        self.wfile.write(html)

                    def do_POST(self) -> None:
                        length = int(self.headers.get("Content-Length", "0"))
                        raw = self.rfile.read(length).decode("utf-8", "replace")
                        parsed = urllib.parse.parse_qs(raw)
                        sink.append(parsed)
                        if (
                            "token" in parsed
                            or parsed.get(field_name, [""])[0] != f"tok_for_{field_name}"
                        ):
                            self.send_response(403)
                            self.end_headers()
                            self.wfile.write(b"Invalid CSRF field")
                            return
                        self.send_response(200)
                        self.send_header("Set-Cookie", f"sess=ok_{field_name}; Path=/")
                        self.end_headers()
                        self.wfile.write(b"OK")

                return _CsrfLoginHandler

            server, base_url = _start_stub_server(_make_handler(expected_field, received_forms))
            try:
                provider = build_auth_session_provider(
                    {
                        "auth_profiles": {
                            "viewer": {
                                "login_url": "/login",
                                "body": {"username": "alice", "password": "${PASS}"},
                            }
                        }
                    },
                    {"PASS": "s3cr3t_pass"},
                    base_url=base_url,
                )
                self.assertIsNotNone(provider)
                assert provider is not None
                headers = provider.get_headers("viewer")
                self.assertEqual(provider.last_error("viewer"), "")
                self.assertIn(f"sess=ok_{expected_field}", headers.get("Cookie", ""))
                self.assertEqual(len(received_forms), 1)
                self.assertIn(expected_field, received_forms[0])
                self.assertNotIn("token", received_forms[0])
            finally:
                server.shutdown()
                server.server_close()

if __name__ == "__main__":
    unittest.main()
