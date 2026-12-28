"""HTTP-level read-only contract unit tests for SafeLine CE and Wazuh live adapters (S3-5)."""

from __future__ import annotations

import ast
import http.client
import io
import json
import logging
import ssl
import tempfile
import unittest
import urllib.error
import urllib.request
from email.message import Message
from pathlib import Path
from typing import Any
from unittest import mock
from unittest.mock import patch

from wallfacer.collectors.edr import EdrCollector
from wallfacer.collectors.live import (
    SafeLineClient,
    SafeLineSnapshotExporter,
    WazuhClient,
    WazuhSnapshotExporter,
)
from wallfacer.collectors.live.wazuh import WazuhIndexerClient
from wallfacer.collectors.waf import WafCollector
from wallfacer.graph.neo4j_store import Neo4jConfig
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


class _StubWazuhClient:
    """Read-only client double exposing the public Wazuh exporter surface."""

    def __init__(self, bundles: dict[str, dict[str, Any]]) -> None:
        self._bundles = bundles

    def list_agents(self, limit: int = 500) -> list[dict[str, Any]]:
        return [
            {
                "id": agent_id,
                "name": f"host-{agent_id}",
                "ip": "10.0.0.1",
                "status": "active",
                "group": ["web"],
            }
            for agent_id in self._bundles
        ]

    def enabled_rules(self, limit: int = 500) -> list[str]:
        return ["5710"]

    def agent_config_bundle(self, agent_id: str) -> dict[str, Any]:
        return self._bundles.get(agent_id, {})


def _export_wazuh_snapshot(active_response: dict[str, Any]) -> dict[str, Any]:
    """Export a Wazuh EDR snapshot for one agent and return the written JSON."""
    client = _StubWazuhClient({"001": {"active-response": active_response}})
    with tempfile.TemporaryDirectory() as tmp:
        exporter = WazuhSnapshotExporter(client=client, out_dir=Path(tmp))  # type: ignore[arg-type]
        written = exporter.export()
        return json.loads(written[0].read_text(encoding="utf-8"))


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

    def test_wazuh_client_tls_context_and_bounded_response_reads(self) -> None:
        captured_contexts: list[Any] = []

        def _capture_context(
            request: urllib.request.Request, **kwargs: Any
        ) -> _FakeHttpResponse:
            captured_contexts.append(kwargs.get("context"))
            return _FakeHttpResponse({"data": {"affected_items": []}})

        insecure = WazuhClient(
            base_url="https://127.0.0.1:55000", password="pw", verify_tls=False
        )
        insecure.token = "tok"
        with mock.patch("urllib.request.urlopen", side_effect=_capture_context):
            insecure.request("GET", "agents")
        self.assertEqual(len(captured_contexts), 1)
        context = captured_contexts[0]
        self.assertIsNotNone(context)
        self.assertFalse(context.check_hostname)
        self.assertEqual(context.verify_mode, ssl.CERT_NONE)

        # TLS verification stays enabled by default.
        secure = WazuhClient(base_url="https://127.0.0.1:55000", password="pw")
        secure.token = "tok"
        captured_contexts.clear()
        with mock.patch("urllib.request.urlopen", side_effect=_capture_context):
            secure.request("GET", "agents")
        self.assertTrue(captured_contexts[0].check_hostname)

        # A missing CA bundle is refused before any request leaves the client.
        missing_ca = WazuhClient(
            base_url="https://127.0.0.1:55000",
            password="pw",
            ca_bundle="/nonexistent/ca.pem",
        )
        missing_ca.token = "tok"
        with self.assertRaises(FileNotFoundError):
            missing_ca.request("GET", "agents")

        # Bounded reads keep a small error body verbatim ...
        with mock.patch(
            "urllib.request.urlopen",
            side_effect=_http_error(
                "https://127.0.0.1:55000/agents", 500, json.dumps({"msg": "internal"})
            ),
        ):
            err_json = insecure.request("GET", "agents")
        self.assertEqual(err_json["err"], "http_500")
        self.assertEqual(err_json["msg"], "internal")

        # ... and refuse an oversized body instead of buffering it.
        with mock.patch(
            "urllib.request.urlopen",
            side_effect=_http_error(
                "https://127.0.0.1:55000/agents", 500, "x" * (65536 + 1)
            ),
        ):
            err_oversized = insecure.request("GET", "agents")
        self.assertEqual(err_oversized["err"], "http_500")
        self.assertEqual(err_oversized["msg"], "")


class _BytesResp:
    def __init__(self, payload: bytes | dict[str, Any]) -> None:
        raw = payload if isinstance(payload, bytes) else json.dumps(payload).encode("utf-8")
        self._buf = io.BytesIO(raw)

    def read(self, amt: int = -1) -> bytes:
        return self._buf.read(amt)

    def __enter__(self) -> _BytesResp:
        return self

    def __exit__(self, *args: object) -> None:
        return None


class LiveCollectorSnapshotResilienceTests(unittest.TestCase):
    """Regression tests for this domain."""

    def test_safeline_transient_error_preserves_existing_snapshots(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp)
            existing = out_dir / "safeline-site-1.json"
            existing.write_text('{"policy_id": "waf-safeline-1"}', encoding="utf-8")

            client = SafeLineClient("https://127.0.0.1:9443", password="pw")
            client.token = "tok"
            with mock.patch(
                "urllib.request.urlopen",
                side_effect=urllib.error.URLError("temporary network outage"),
            ):
                with self.assertRaises(RuntimeError):
                    SafeLineSnapshotExporter(client=client, out_dir=out_dir).export()

            self.assertTrue(existing.exists())

    def test_wazuh_pagination_and_transient_error_preserves_snapshot(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp)
            existing = out_dir / "wazuh-edr.json"
            existing.write_text('{"provider": "wazuh", "agents": []}', encoding="utf-8")

            client = WazuhClient("https://127.0.0.1:55000", password="pw")
            client.token = "tok"
            with mock.patch(
                "urllib.request.urlopen",
                side_effect=http.client.RemoteDisconnected("connection closed"),
            ):
                with self.assertRaises(RuntimeError):
                    WazuhSnapshotExporter(client=client, out_dir=out_dir).export()
            self.assertTrue(existing.exists())

            # Pagination across two pages of enabled_rules
            def _paged_urlopen(req: Any, **kwargs: Any) -> _BytesResp:
                url = req.full_url
                if "offset=2" in url:
                    return _BytesResp(
                        {
                            "data": {
                                "affected_items": [{"id": "31163"}],
                                "total_affected_items": 3,
                            }
                        }
                    )
                return _BytesResp(
                    {
                        "data": {
                            "affected_items": [{"id": "5710"}, {"id": "5712"}],
                            "total_affected_items": 3,
                        }
                    }
                )

            with mock.patch("urllib.request.urlopen", side_effect=_paged_urlopen):
                rules = client.enabled_rules(limit=2)
            self.assertEqual(rules, ["5710", "5712", "31163"])


class WazuhGroupFilterTests(unittest.TestCase):
    """Regression tests for this domain."""

    def test_wazuh_mixed_group_and_enforcing_command_filter(self) -> None:
        # A non-enforcing active response command keeps the agent in detect-only mode.
        detect_only = _export_wazuh_snapshot(
            {"disabled": "no", "command": "restart-wazuh"}
        )
        detect_agent = detect_only["agents"][0]
        self.assertFalse(detect_agent["active_response_enforcing"])
        self.assertEqual(detect_agent["policy_mode"], "detect_only")
        detect_policies = {p["policy_id"]: p for p in detect_only["policies"]}
        self.assertEqual(detect_policies["edr-wazuh-web"]["policy_mode"], "detect_only")

        # An enforcing active response command promotes the agent to block mode.
        enforcing = _export_wazuh_snapshot(
            {"disabled": "no", "command": "firewall-drop"}
        )
        enforcing_agent = enforcing["agents"][0]
        self.assertTrue(enforcing_agent["active_response_enforcing"])
        self.assertEqual(enforcing_agent["policy_mode"], "block")
        enforcing_policies = {p["policy_id"]: p for p in enforcing["policies"]}
        self.assertEqual(enforcing_policies["edr-wazuh-web"]["policy_mode"], "block")

        # A disabled enforcing entry is skipped while an enabled one is honoured.
        mixed = _export_wazuh_snapshot(
            [
                {"disabled": "yes", "command": "firewall-drop"},
                {"disabled": "no", "command": "iptables-block"},
            ]
        )
        mixed_agent = mixed["agents"][0]
        self.assertTrue(mixed_agent["active_response_enforcing"])
        self.assertEqual(mixed_agent["policy_mode"], "block")

        class _MixedClient:
            def list_agents(self, limit: int = 500) -> list[dict[str, Any]]:
                return [
                    {"id": "001", "name": "host-a", "ip": "10.0.0.1", "status": "active", "group": ["web"]},
                    {"id": "002", "name": "host-b", "ip": "10.0.0.2", "status": "active", "group": ["web"]},
                ]

            def enabled_rules(self, limit: int = 500) -> list[str]:
                return ["5710"]

            def agent_config_bundle(self, agent_id: str) -> dict[str, Any]:
                if agent_id == "001":
                    return {"active-response": {"disabled": "no", "command": "firewall-drop"}}
                return {"active-response": {"disabled": "no", "command": "restart-wazuh"}}

        with tempfile.TemporaryDirectory() as tmp:
            written = WazuhSnapshotExporter(client=_MixedClient(), out_dir=Path(tmp)).export()  # type: ignore[arg-type]
            nodes, edges = EdrCollector().collect(
                DataSourceConfig(
                    source_id="wz",
                    layer=ControlLayer.EDR,
                    provider="wazuh",
                    mode=ConnectorMode.ONLINE_READONLY,
                    location=str(written[0]),
                ),
                project_id="p",
            )
        policies = {n.node_id: n for n in nodes if n.node_type == NodeType.EDR_POLICY}
        agents = {n.node_id: n for n in nodes if n.node_type == NodeType.EDR_AGENT}
        self.assertEqual(policies["edr-wazuh-web"].attributes["policy_mode"], "block")
        self.assertEqual(policies["edr-wazuh-web:detect_only"].attributes["policy_mode"], "detect_only")
        self.assertEqual(agents["wazuh-agent-001"].attributes["policy_mode"], "block")
        self.assertEqual(agents["wazuh-agent-002"].attributes["policy_mode"], "detect_only")

        edge_map = {e.source_id: e.target_id for e in edges}
        self.assertEqual(edge_map["wazuh-agent-001"], "edr-wazuh-web")
        self.assertEqual(edge_map["wazuh-agent-002"], "edr-wazuh-web:detect_only")


class LiveClientSecretRedactionTests(unittest.TestCase):
    """Regression tests for this domain."""

    def test_live_clients_and_neo4j_hide_secrets_and_enforce_read_only(self) -> None:
        sl = SafeLineClient("https://127.0.0.1:9443", username="admin", password="stub-password-aaa")
        sl.token = "stub-token-aaa"
        wz = WazuhClient(
            "https://127.0.0.1:55000", username="wazuh-wui", password="stub-password-aaa"
        )
        wz.token = "stub-token-aaa"
        n4 = Neo4jConfig(
            uri="bolt://127.0.0.1:7687", user="neo4j", password="stub-password-aaa"
        )

        for secret in ("stub-password-aaa", "stub-token-aaa"):
            self.assertNotIn(secret, repr(sl))
            self.assertNotIn(secret, repr(wz))
            self.assertNotIn(secret, repr(n4))

        with self.assertRaises(ValueError):
            SafeLineClient("ftp://127.0.0.1:9443").request("GET", "/api/open/site")

        with self.assertRaises(PermissionError):
            sl.request("DELETE", "/api/open/site/1")

        with self.assertRaises(PermissionError):
            wz.request("POST", "/agents")

        seen_paths: list[str] = []

        def _fake_wz_request(
            method: str, path: str, payload: Any = None, **kwargs: Any
        ) -> dict[str, Any]:
            seen_paths.append(path)
            return {"data": {}}

        with (
            patch.object(wz, "ensure_token", return_value="stub-token-aaa"),
            patch.object(wz, "request", side_effect=_fake_wz_request),
        ):
            wz.agent_config("001/../agents", "logcollector", "localfile")
        self.assertEqual(seen_paths, ["agents/001%2F..%2Fagents/config/logcollector/localfile"])


class LiveClientTraversalGuardTests(unittest.TestCase):
    """Regression tests for this domain."""

    def test_safeline_site_id_traversal_and_base_url_guard(self) -> None:
        client = SafeLineClient("https://127.0.0.1:9443/api/open/site/delete?x=")
        with self.assertRaises(ValueError):
            client.request("POST", "auth/login", body={})

        wz = WazuhClient("https://127.0.0.1:55000/agents/delete?x=")
        with self.assertRaises(ValueError):
            wz.request("POST", "security/user/authenticate")

        idx = WazuhIndexerClient("https://127.0.0.1:9200/_delete?x=")
        obs = idx.query_alerts("2026-01-01T00:00:00Z", "2026-01-01T00:05:00Z")
        self.assertTrue(obs.query_error)

        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp) / "waf"
            fake_client = mock.MagicMock()
            fake_client.global_modes.return_value = {}
            fake_client.list_sites.return_value = [{"id": "../../escaped", "server_names": ["app"]}]
            fake_client.list_rule_library.return_value = {}
            fake_client.list_attack_events.return_value = []
            exporter = SafeLineSnapshotExporter(client=fake_client, out_dir=out_dir)
            written = exporter.export()
            self.assertGreaterEqual(len(written), 1)
            for path in written:
                self.assertTrue(path.resolve().is_relative_to(out_dir.resolve()))
            self.assertFalse((Path(tmp) / "escaped.json").exists())


if __name__ == "__main__":
    unittest.main()
