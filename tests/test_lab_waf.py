"""Unit tests for the SafeLine WAF protection-app provisioning boundary (src/wallfacer/lab/waf.py)."""

from __future__ import annotations

import unittest
from typing import Any, cast

from wallfacer.collectors.live.safeline import SafeLineClient
from wallfacer.lab.waf import WafProvisioningError, ensure_protection_app


class _FakeSafeLineClient:
    """In-memory SafeLine console double recording every read/write call."""

    def __init__(
        self,
        *,
        sites_payload: dict[str, Any] | None = None,
        write_response: dict[str, Any] | None = None,
    ) -> None:
        self.sites_payload = sites_payload if sites_payload is not None else {"data": []}
        self.write_response = (
            write_response if write_response is not None else {"data": {"id": 42}}
        )
        self.get_calls: list[str] = []
        self.requests: list[tuple[str, str, dict[str, Any]]] = []

    def get_data(self, path: str) -> dict[str, Any]:
        self.get_calls.append(path)
        return self.sites_payload

    def request(
        self,
        method: str,
        path: str,
        body: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        self.requests.append((method, path, dict(body or {})))
        return self.write_response


class TestLabWafProvisioning(unittest.TestCase):
    def test_rejects_empty_server_names_without_touching_console(self) -> None:
        fake = _FakeSafeLineClient()
        with self.assertRaises(WafProvisioningError):
            ensure_protection_app(
                cast(SafeLineClient, fake),
                server_names=[],
                upstream="http://127.0.0.1:18080",
            )
        self.assertEqual(fake.get_calls, [])
        self.assertEqual(fake.requests, [])

    def test_creates_declared_protection_app_when_absent(self) -> None:
        fake = _FakeSafeLineClient(
            sites_payload={
                "data": [
                    "malformed-entry",
                    {"id": 7, "server_names": ["other.lab.local"]},
                ]
            },
            write_response={"data": {"id": 99}},
        )

        app_id = ensure_protection_app(
            cast(SafeLineClient, fake),
            server_names=["juice.lab.local"],
            upstream="http://127.0.0.1:18080",
            comment="lab protection app",
        )

        self.assertEqual(app_id, "99")
        self.assertEqual(fake.get_calls, ["site"])
        self.assertEqual(len(fake.requests), 1)
        method, path, body = fake.requests[0]
        self.assertEqual(method, "POST")
        self.assertEqual(path, "site")
        self.assertEqual(body["server_names"], ["juice.lab.local"])
        self.assertEqual(body["ports"], ["80"])
        self.assertEqual(body["upstreams"], ["http://127.0.0.1:18080"])
        self.assertEqual(body["comment"], "lab protection app")
        self.assertNotIn("id", body)

    def test_updates_only_matching_declared_app_and_preserves_ports(self) -> None:
        fake = _FakeSafeLineClient(
            sites_payload={
                "data": [
                    {"id": 10, "server_names": ["unrelated.lab.local"]},
                    {"id": 22, "server_names": ["juice.lab.local", "alias.lab.local"]},
                ]
            },
            write_response={"data": {}},
        )

        app_id = ensure_protection_app(
            cast(SafeLineClient, fake),
            server_names=["juice.lab.local"],
            upstream="http://127.0.0.1:28080",
            ports=["8080", "8443"],
        )

        self.assertEqual(app_id, "22")
        self.assertEqual(len(fake.requests), 1)
        method, path, body = fake.requests[0]
        self.assertEqual(method, "PUT")
        self.assertEqual(path, "site")
        self.assertEqual(body["id"], 22)
        self.assertEqual(body["ports"], ["8080", "8443"])
        self.assertEqual(body["upstreams"], ["http://127.0.0.1:28080"])

    def test_raises_on_console_error_response(self) -> None:
        fake = _FakeSafeLineClient(
            sites_payload={"data": None},
            write_response={"err": "forbidden", "msg": "scope denied"},
        )

        with self.assertRaises(WafProvisioningError) as ctx:
            ensure_protection_app(
                cast(SafeLineClient, fake),
                server_names=["juice.lab.local"],
                upstream="http://127.0.0.1:18080",
            )
        self.assertIn("created failed", str(ctx.exception))
        self.assertIn("forbidden", str(ctx.exception))


if __name__ == "__main__":
    unittest.main()
