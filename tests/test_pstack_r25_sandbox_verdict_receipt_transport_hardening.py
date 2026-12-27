"""Regression tests for pstack Round 25: WAF block signals, receipt integrity, bounded transport & redactor locking."""

from __future__ import annotations

import json
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

from wallfacer.agentcore import LiteralSecretRedactor
from wallfacer.sandbox.live_execution import execute_probe
from wallfacer.sandbox.live_probe import resolve_static_probe_overrides
from wallfacer.sandbox.live_transport import perform_request
from wallfacer.sandbox.live_verdict import extract_event_id
from wallfacer.sandbox.probe_profile import LiveProbe, LiveProbeProfile, ProbeResponse
from wallfacer.sandbox.receipt import HttpReceiptStore, build_http_receipt
from wallfacer.sandbox.waf_criteria import WafBackendCriteria


class TestWafVerdictAndBaselineAuthIsolation(unittest.TestCase):
    def test_execute_probe_keeps_waf_block_on_profile_criteria_header(self) -> None:
        criteria = WafBackendCriteria(
            backend="custom",
            block_headers={"x-waf-blocked": "1"},
            block_markers=("waf denied",),
        )
        profile = LiveProbeProfile(
            profile_id="p1",
            waf_base_url="http://127.0.0.1:8080",
            direct_base_url="http://127.0.0.1:18080",
            waf_criteria=criteria,
        )
        probe = LiveProbe(
            probe_id="probe-1",
            vuln_type="auth_bypass",
            entry_point="/api/admin",
            method="GET",
            blocked_status=(403,),
            block_markers=(),
        )

        def fake_request(
            method: str,
            base_url: str,
            entry_point: str,
            params: object,
            headers: dict[str, str],
            body: object,
            timeout: float = 10.0,
            **_kw: object,
        ) -> ProbeResponse:
            if base_url == profile.waf_base_url:
                return ProbeResponse(
                    url=f"{base_url}{entry_point}",
                    status=403,
                    body="forbidden",
                    headers={"x-waf-blocked": "1"},
                )
            return ProbeResponse(
                url=f"{base_url}{entry_point}",
                status=403,
                body="auth required",
                headers={"www-authenticate": "Bearer"},
            )

        res = execute_probe(
            probe,
            profile,
            request=fake_request,
            resolve_headers=lambda h, _prof="", **_kw: dict(h),
            auth_provider=None,
            redactor=LiteralSecretRedactor(),
        )
        self.assertTrue(res["waf_blocked"])

    def test_execute_probe_strips_attacker_auth_headers_from_baseline_role_request(self) -> None:
        profile = LiveProbeProfile(
            profile_id="idor",
            waf_base_url="http://127.0.0.1:8080",
            direct_base_url="http://127.0.0.1:18080",
        )
        probe = LiveProbe(
            probe_id="probe-idor",
            vuln_type="idor",
            entry_point="/api/orders/1",
            method="GET",
            headers={"Authorization": "Bearer attacker-tok", "Cookie": "sid=attacker", "X-Test": "1"},
            auth_profile="low_priv",
            baseline_auth_profile="owner",
        )
        seen_baseline_headers: list[dict[str, str]] = []

        def fake_resolve(
            probe_headers: dict[str, str],
            auth_profile: str = "",
            **_kw: object,
        ) -> dict[str, str]:
            if auth_profile == "owner":
                seen_baseline_headers.append(dict(probe_headers))
                return {**probe_headers, "Authorization": "Bearer owner-tok"}
            return dict(probe_headers)

        def fake_request(
            method: str,
            base_url: str,
            entry_point: str,
            params: object,
            headers: dict[str, str],
            body: object,
            timeout: float = 10.0,
            **_kw: object,
        ) -> ProbeResponse:
            return ProbeResponse(
                url=f"{base_url}{entry_point}",
                status=200,
                body='{"order": 1}',
                headers={},
            )

        execute_probe(
            probe,
            profile,
            request=fake_request,
            resolve_headers=fake_resolve,
            auth_provider=None,
            redactor=LiteralSecretRedactor(),
        )
        self.assertEqual(len(seen_baseline_headers), 1)
        self.assertNotIn("Authorization", seen_baseline_headers[0])
        self.assertNotIn("Cookie", seen_baseline_headers[0])
        self.assertEqual(seen_baseline_headers[0].get("X-Test"), "1")


class TestReceiptIntegrityAndUrlRedaction(unittest.TestCase):
    def test_build_http_receipt_redacts_sensitive_query_params(self) -> None:
        rcpt = build_http_receipt(
            method="GET",
            url="https://user:pass@example.test/api?session_id=opaque123&credential=xyz&page=1",
            status_code=200,
        )
        self.assertNotIn("opaque123", rcpt.url)
        self.assertNotIn("xyz", rcpt.url)
        self.assertNotIn("user:pass", rcpt.url)
        self.assertIn("page=1", rcpt.url)

    def test_receipt_store_rejects_traversal_save_and_tampered_load(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store = HttpReceiptStore(tmp)
            rcpt = build_http_receipt(
                method="GET",
                url="http://127.0.0.1:8080/ok",
                status_code=200,
                response_body_snippet="original",
            )
            bad = type(rcpt)(**{**rcpt.to_dict(), "receipt_id": "../escape"})
            with self.assertRaises(ValueError):
                store.save(bad)

            store.save(rcpt)
            path = Path(tmp) / f"{rcpt.receipt_id}.json"
            tampered = json.loads(path.read_text(encoding="utf-8"))
            tampered["response_body_snippet"] = "forged"
            path.write_text(json.dumps(tampered), encoding="utf-8")

            fresh_store = HttpReceiptStore(tmp)
            self.assertIsNone(fresh_store.load(rcpt.raw_ref))


class TestTransportEventIdCookieAndRedactorLock(unittest.TestCase):
    def test_perform_request_caps_oversized_response_body(self) -> None:
        huge = b"A" * (3 * 1024 * 1024)
        fake_resp = mock.MagicMock()
        fake_resp.__enter__.return_value = fake_resp
        fake_resp.__exit__.return_value = False
        fake_resp.status = 200
        fake_resp.headers = {}
        fake_resp.read.side_effect = lambda n=-1: huge[:n] if n >= 0 else huge

        fake_opener = mock.Mock()
        fake_opener.open.return_value = fake_resp
        with mock.patch("urllib.request.build_opener", return_value=fake_opener):
            resp = perform_request(
                "GET",
                "http://127.0.0.1:18080",
                "/big",
                {},
                {},
                None,
                timeout=5.0,
                allow_remote=False,
                verify_tls=True,
            )
        self.assertEqual(len(resp.body), 2 * 1024 * 1024)

    def test_extract_event_id_handles_invalid_and_captureless_regex(self) -> None:
        resp = ProbeResponse(url="http://x", status=403, body="blocked event-42", headers={})
        bad_probe = LiveProbe(
            probe_id="p1", vuln_type="sqli", entry_point="/", event_id_pattern="[unclosed"
        )
        self.assertEqual(extract_event_id(bad_probe, resp), "")

        no_group_probe = LiveProbe(
            probe_id="p2", vuln_type="sqli", entry_point="/", event_id_pattern=r"event-\d+"
        )
        self.assertEqual(extract_event_id(no_group_probe, resp), "event-42")

    def test_resolve_static_probe_overrides_merges_lowercase_cookie_header(self) -> None:
        static_probe = LiveProbe(
            probe_id="p1", vuln_type="sqli", entry_point="/api/items", method="GET"
        )
        effective, skipped, reason, _meta = resolve_static_probe_overrides(
            static_probe,
            None,
            {"headers": {"cookie": "a=1"}, "cookies": {"b": "2"}},
            None,
        )
        self.assertFalse(skipped, reason)
        assert effective is not None
        cookie_keys = [k for k in effective.headers if k.lower() == "cookie"]
        self.assertEqual(cookie_keys, ["Cookie"])
        self.assertIn("a=1", effective.headers["Cookie"])
        self.assertIn("b=2", effective.headers["Cookie"])

    def test_literal_secret_redactor_add_secrets_is_thread_safe(self) -> None:
        redactor = LiteralSecretRedactor(min_length=8)
        secrets = [f"opaque_thread_tok_{i:04d}" for i in range(40)]

        def add_slice(chunk: list[str]) -> None:
            for item in chunk:
                redactor.add_secrets([item])

        threads = [
            threading.Thread(target=add_slice, args=(secrets[i : i + 10],))
            for i in range(0, 40, 10)
        ]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        for s in secrets:
            self.assertNotIn(s, redactor.redact_text(f"leak={s}"))


if __name__ == "__main__":
    unittest.main()
