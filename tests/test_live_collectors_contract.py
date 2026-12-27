"""HTTP-level read-only contract unit tests for SafeLine CE and Wazuh live adapters (S3-5)."""

from __future__ import annotations

import ast
import io
import json
import logging
import tempfile
import unittest
import urllib.error
import urllib.request
from email.message import Message
from pathlib import Path
from typing import Any
from unittest import mock

from wallfacer.collectors.edr import EdrCollector
from wallfacer.collectors.live import (
    SafeLineClient,
    SafeLineSnapshotExporter,
    WazuhClient,
    WazuhSnapshotExporter,
)
from wallfacer.collectors.waf import WafCollector
from wallfacer.models import ConnectorMode, ControlLayer, DataSourceConfig, NodeType, RelationType


class _FakeHttpResponse:
    def __init__(self, payload: dict[str, Any] | str, status: int = 200) -> None:
        raw = payload if isinstance(payload, str) else json.dumps(payload)
        self._buf = io.BytesIO(raw.encode("utf-8"))
        self.status = status
        self.headers = Message()

    def read(self) -> bytes:
        return self._buf.read()

    def __enter__(self) -> _FakeHttpResponse:
        return self

    def __exit__(self, *args: object) -> None:
        return None


def _http_error(url: str, code: int, body: str) -> urllib.error.HTTPError:
    return urllib.error.HTTPError(
        url=url,
        code=code,
        msg="err",
        hdrs=Message(),
        fp=io.BytesIO(body.encode("utf-8")),
    )


class SafeLineReadOnlyContractTests(unittest.TestCase):
    """Verify HTTP method discipline, auth handshake, redaction, and snapshot output."""

    def test_full_export_issues_single_post_login_then_get_only(self) -> None:
        recorded_requests: list[tuple[str, str, dict[str, str], bytes | None]] = []

        def fake_urlopen(request: urllib.request.Request, **kwargs: Any) -> _FakeHttpResponse:
            method = request.get_method()
            headers = {k.lower(): v for k, v in request.header_items()}
            data = request.data if isinstance(request.data, bytes) else None
            recorded_requests.append((method, request.full_url, headers, data))

            url = request.full_url
            if url.endswith("/api/open/system/key"):
                return _FakeHttpResponse({"data": "0123456789abcdef"})
            if url.endswith("/api/open/auth/csrf"):
                return _FakeHttpResponse({"data": {"csrf_token": "csrf-123"}})
            if url.endswith("/api/open/auth/login"):
                return _FakeHttpResponse({"data": {"jwt": "stub-token-aaa"}})
            if url.endswith("/api/open/global/mode"):
                return _FakeHttpResponse({"data": {"semantics": {"m_sqli": "default"}}})
            if url.endswith("/api/open/site"):
                return _FakeHttpResponse(
                    {
                        "data": {
                            "data": [
                                {
                                    "id": "1",
                                    "comment": "orders",
                                    "server_names": ["orders.local"],
                                    "ports": ["80"],
                                    "upstreams": ["http://127.0.0.1:8000"],
                                    "mode": 0,
                                }
                            ]
                        }
                    }
                )
            if url.endswith("/api/open/skynet/rule"):
                return _FakeHttpResponse(
                    {
                        "data": {
                            "rules": {
                                "70001": {
                                    "id": "70001",
                                    "name": "SQLi rule",
                                    "attack_type": 1,
                                    "risk_level": 3,
                                    "mode": "deny",
                                }
                            }
                        }
                    }
                )
            if "/api/open/records" in url:
                return _FakeHttpResponse(
                    {
                        "data": {
                            "data": [
                                {
                                    "event_id": "abc12345",
                                    "module": "m_sqli",
                                    "rule_id": "m_sqli",
                                    "action": 1,
                                    "risk_level": 3,
                                    "url_path": "/orders/search",
                                }
                            ]
                        }
                    }
                )
            if url.endswith("/api/open/system/license/status"):
                return _FakeHttpResponse({"data": {"edition": "community"}})
            raise AssertionError(f"Unexpected URL: {url}")

        client = SafeLineClient(
            base_url="https://127.0.0.1:9444",
            username="admin",
            password="stub-password-aaa",
        )
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp)
            with mock.patch("urllib.request.urlopen", side_effect=fake_urlopen):
                written = SafeLineSnapshotExporter(client=client, out_dir=out_dir).export()
                lic = client.license_status()

            self.assertEqual(lic["edition"], "community")
            self.assertEqual(len(written), 3)

            # Read-only HTTP verb audit: zero PUT/PATCH/DELETE and exactly ONE POST (login)
            methods = [m for m, _, _, _ in recorded_requests]
            self.assertNotIn("PUT", methods)
            self.assertNotIn("PATCH", methods)
            self.assertNotIn("DELETE", methods)
            posts = [(m, u, h, d) for m, u, h, d in recorded_requests if m == "POST"]
            self.assertEqual(len(posts), 1)
            self.assertTrue(posts[0][1].endswith("/api/open/auth/login"))
            login_payload = json.loads((posts[0][3] or b"{}").decode("utf-8"))
            self.assertEqual(login_payload["csrf_token"], "csrf-123")
            self.assertNotEqual(login_payload["password"], "stub-password-aaa")
            self.assertNotIn("stub-password-aaa", json.dumps(login_payload))

            # Every post-login GET carries Bearer JWT
            post_login = recorded_requests[3:]
            self.assertTrue(all(m == "GET" for m, _, _, _ in post_login))
            self.assertTrue(
                all(
                    h.get("authorization") == "Bearer stub-token-aaa"
                    for _, _, h, _ in post_login
                )
            )

            # Exported files load cleanly into WafCollector
            nodes, edges = WafCollector().collect(
                DataSourceConfig(
                    source_id="sl-live",
                    layer=ControlLayer.WAF,
                    provider="safeline",
                    mode=ConnectorMode.ONLINE_READONLY,
                    location=str(out_dir),
                ),
                project_id="test-sl",
            )
            self.assertTrue(any(n.node_type == NodeType.WAF_POLICY for n in nodes))
            self.assertTrue(any(n.node_type == NodeType.WAF_RULE for n in nodes))
            self.assertTrue(any(e.relation == RelationType.HAS_RULE for e in edges))

    def test_error_handling_and_secret_free_logs(self) -> None:
        from wallfacer.collectors.live.safeline import encrypt_safeline_password

        with self.assertRaises(ValueError):
            encrypt_safeline_password("pw", "short-key")

        client = SafeLineClient(
            base_url="https://127.0.0.1:9444",
            username="admin",
            password="stub-password-bbb",
        )
        client.token = "stub-token-bbb"

        with self.assertLogs("wallfacer.collectors.live.safeline", level=logging.WARNING) as captured:
            with mock.patch(
                "urllib.request.urlopen",
                side_effect=_http_error(
                    "https://127.0.0.1:9444/api/open/site",
                    500,
                    json.dumps({"msg": "internal"}),
                ),
            ):
                err_json = client.request("GET", "site")
            self.assertEqual(err_json["err"], "http_500")

            with mock.patch(
                "urllib.request.urlopen",
                side_effect=_http_error("https://127.0.0.1:9444/api/open/site", 502, "bad gateway"),
            ):
                err_txt = client.request("GET", "site")
            self.assertEqual(err_txt["err"], "http_502")

            with mock.patch("urllib.request.urlopen", return_value=_FakeHttpResponse("not-json")):
                bad_json = client.request("GET", "site")
            self.assertEqual(bad_json["err"], "invalid_json")

        joined_logs = "\n".join(captured.output)
        self.assertNotIn("stub-password-bbb", joined_logs)
        self.assertNotIn("stub-token-bbb", joined_logs)

        fresh_client = SafeLineClient(base_url="https://127.0.0.1:9444", password="pw")
        with mock.patch("urllib.request.urlopen", return_value=_FakeHttpResponse({"err": "no_key"})):
            with self.assertRaises(RuntimeError):
                fresh_client.login()

        responses = [
            _FakeHttpResponse({"data": "0123456789abcdef"}),
            _FakeHttpResponse({"data": {"csrf_token": "c1"}}),
            _FakeHttpResponse({"err": "bad_creds", "msg": "denied"}),
        ]
        with mock.patch("urllib.request.urlopen", side_effect=responses):
            with self.assertRaises(RuntimeError):
                fresh_client.login()


class WazuhReadOnlyContractTests(unittest.TestCase):
    """Verify HTTP method discipline, Basic->JWT exchange, error resilience, and EdrCollector compatibility."""

    def test_full_export_issues_single_post_auth_then_get_only(self) -> None:
        recorded_requests: list[tuple[str, str, dict[str, str]]] = []

        def fake_urlopen(request: urllib.request.Request, **kwargs: Any) -> _FakeHttpResponse:
            method = request.get_method()
            headers = {k.lower(): v for k, v in request.header_items()}
            recorded_requests.append((method, request.full_url, headers))
            url = request.full_url

            if url.endswith("/security/user/authenticate"):
                return _FakeHttpResponse({"data": {"token": "stub-token-ccc"}})
            if "/agents?" in url:
                return _FakeHttpResponse(
                    {
                        "data": {
                            "affected_items": [
                                {
                                    "id": "000",
                                    "name": "wazuh.manager",
                                    "status": "active",
                                    "type": "server",
                                },
                                {
                                    "id": "001",
                                    "name": "app-node-1",
                                    "ip": "192.168.56.10",
                                    "status": "active",
                                    "group": ["web"],
                                    "node_name": "node01",
                                    "version": "v4.14.1",
                                },
                                {
                                    "id": "002",
                                    "name": "app-node-2",
                                    "ip": "192.168.56.11",
                                    "status": "disconnected",
                                    "group": ["web"],
                                    "node_name": "node01",
                                    "version": "v4.14.1",
                                },
                            ]
                        }
                    }
                )
            if "/rules?status=enabled" in url:
                return _FakeHttpResponse(
                    {"data": {"affected_items": [{"id": "5710"}, {"id": "31163"}]}}
                )
            if "/agents/001/config/agent/client" in url:
                return _FakeHttpResponse({"data": {"nested": {"client": {"disabled": "no"}}}})
            if "/agents/001/config/syscheck/syscheck" in url:
                return _FakeHttpResponse({"data": {"syscheck": {"disabled": "no"}}})
            if "/agents/001/config/com/active-response" in url:
                return _FakeHttpResponse({"data": {"active-response": {"disabled": "no"}}})
            if "/agents/002/config/com/active-response" in url:
                return _FakeHttpResponse({"data": {"active-response": {"disabled": "yes"}}})
            if "/agents/" in url and "/config/" in url:
                return _FakeHttpResponse({"data": {}})
            if "/groups?limit=" in url:
                return _FakeHttpResponse({"data": {"affected_items": [{"id": "web"}]}})
            raise AssertionError(f"Unexpected URL: {url}")

        client = WazuhClient(
            base_url="https://127.0.0.1:55000",
            username="wazuh-wui",
            password="stub-password-ccc",
        )
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp)
            with mock.patch("urllib.request.urlopen", side_effect=fake_urlopen):
                written = WazuhSnapshotExporter(client=client, out_dir=out_dir).export()
                groups = client.agent_groups()

            self.assertEqual(groups, ["web"])
            self.assertEqual(len(written), 1)

            methods = [m for m, _, _ in recorded_requests]
            self.assertNotIn("PUT", methods)
            self.assertNotIn("PATCH", methods)
            self.assertNotIn("DELETE", methods)
            posts = [(m, u, h) for m, u, h in recorded_requests if m == "POST"]
            self.assertEqual(len(posts), 1)
            self.assertTrue(posts[0][1].endswith("/security/user/authenticate"))
            self.assertTrue(posts[0][2].get("authorization", "").startswith("Basic "))

            post_login = recorded_requests[1:]
            self.assertTrue(all(m == "GET" for m, _, _ in post_login))
            self.assertTrue(
                all(
                    h.get("authorization") == "Bearer stub-token-ccc"
                    for _, _, h in post_login
                )
            )

            # Verify raw snapshot JSON preserves per-agent policy_mode
            raw_snapshot = json.loads(written[0].read_text(encoding="utf-8"))
            raw_agents = {item["agent_id"]: item for item in raw_snapshot["agents"]}
            self.assertEqual(raw_agents["wazuh-agent-001"]["policy_mode"], "block")
            self.assertEqual(raw_agents["wazuh-agent-002"]["policy_mode"], "detect_only")

            # Verify EdrCollector compatibility & semantics
            nodes, edges = EdrCollector().collect(
                DataSourceConfig(
                    source_id="wz-live",
                    layer=ControlLayer.EDR,
                    provider="wazuh",
                    mode=ConnectorMode.ONLINE_READONLY,
                    location=str(written[0]),
                ),
                project_id="test-wz",
            )
            agents = {n.node_id: n for n in nodes if n.node_type == NodeType.EDR_AGENT}
            policies = {n.node_id: n for n in nodes if n.node_type == NodeType.EDR_POLICY}
            self.assertEqual(set(agents), {"wazuh-agent-001", "wazuh-agent-002"})
            self.assertTrue(agents["wazuh-agent-001"].attributes["active_response_enforcing"])
            self.assertEqual(agents["wazuh-agent-001"].attributes["agent_status"], "online")
            self.assertFalse(agents["wazuh-agent-002"].attributes["active_response_enforcing"])
            self.assertEqual(agents["wazuh-agent-002"].attributes["agent_status"], "offline")
            self.assertEqual(policies["edr-wazuh-web"].attributes["policy_mode"], "block")
            covered = set(policies["edr-wazuh-web"].attributes["covered_tactics"])
            self.assertTrue({"execution", "initial_access", "persistence"}.issubset(covered))
            self.assertTrue(any(e.relation == RelationType.DETECTED_BY for e in edges))

    def test_error_resilience_secret_free_logs_and_static_ast_readonly_check(self) -> None:
        client = WazuhClient(
            base_url="https://127.0.0.1:55000",
            username="wazuh-wui",
            password="stub-password-ddd",
        )
        client.token = "stub-token-ddd"

        with self.assertLogs("wallfacer.collectors.live.wazuh", level=logging.WARNING) as captured:
            with mock.patch(
                "urllib.request.urlopen",
                side_effect=urllib.error.URLError("connection refused"),
            ):
                unreachable = client.request("GET", "agents")
            self.assertEqual(unreachable["err"], "unreachable")

            with mock.patch(
                "urllib.request.urlopen",
                side_effect=_http_error("https://127.0.0.1:55000/agents", 401, "unauthorized"),
            ):
                err_txt = client.request("GET", "agents")
            self.assertEqual(err_txt["err"], "http_401")

            with mock.patch("urllib.request.urlopen", return_value=_FakeHttpResponse("{invalid")):
                bad_json = client.request("GET", "agents")
            self.assertEqual(bad_json["err"], "invalid_json")

        joined_logs = "\n".join(captured.output)
        self.assertNotIn("stub-password-ddd", joined_logs)
        self.assertNotIn("stub-token-ddd", joined_logs)

        fresh = WazuhClient(base_url="https://127.0.0.1:55000", password="pw")
        with mock.patch("urllib.request.urlopen", return_value=_FakeHttpResponse({"err": "denied"})):
            with self.assertRaises(RuntimeError):
                fresh.login()

        # Static AST contract: neither SafeLine nor Wazuh live collectors issue PUT/PATCH/DELETE,
        # and only login() methods may call POST.
        live_dir = Path(__file__).resolve().parent.parent / "src" / "wallfacer" / "collectors" / "live"
        for filename in ("safeline.py", "wazuh.py"):
            tree = ast.parse((live_dir / filename).read_text(encoding="utf-8"), filename=filename)
            for node in ast.walk(tree):
                if isinstance(node, ast.FunctionDef):
                    for inner in ast.walk(node):
                        if (
                            isinstance(inner, ast.Call)
                            and isinstance(inner.func, ast.Attribute)
                            and inner.func.attr == "request"
                            and inner.args
                            and isinstance(inner.args[0], ast.Constant)
                            and isinstance(inner.args[0].value, str)
                        ):
                            verb = inner.args[0].value.upper()
                            self.assertNotIn(verb, {"PUT", "PATCH", "DELETE"}, filename)
                            if verb == "POST":
                                self.assertEqual(node.name, "login", filename)

    def test_shared_live_http_helpers_bound_reads_and_build_ssl(self) -> None:
        from wallfacer.collectors.live._http import build_ssl_context, read_bounded

        ctx = build_ssl_context(verify_tls=False)
        self.assertFalse(ctx.check_hostname)
        self.assertEqual(read_bounded(io.BytesIO(b"hello"), 10, label="test"), b"hello")
        with self.assertRaises(ValueError):
            read_bounded(io.BytesIO(b"0123456789X"), 10, label="test")


if __name__ == "__main__":
    unittest.main()
