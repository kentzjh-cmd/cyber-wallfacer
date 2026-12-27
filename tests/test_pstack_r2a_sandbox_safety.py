"""Regression tests for Round 2A pstack sandbox safety and epistemic honesty fixes."""

from __future__ import annotations

import http.server
import tempfile
import threading
import unittest
from pathlib import Path
from typing import Any

from wallfacer.agentcore import LiteralSecretRedactor
from wallfacer.models import (
    Evidence,
    KillChainStage,
    VerificationTask,
    VerificationTaskStatus,
)
from wallfacer.sandbox.auth_matrix import run_auth_matrix, run_workspace_auth_matrix
from wallfacer.sandbox.http_session import SandboxHttpSession
from wallfacer.sandbox.live_evidence import attach_receipt_refs
from wallfacer.sandbox.live_execution import execute_probe
from wallfacer.sandbox.live_transport import resolve_request_headers
from wallfacer.sandbox.probe_dispatcher import AsyncProbeDispatcher
from wallfacer.sandbox.probe_profile import LiveProbe, LiveProbeProfile, ProbeResponse
from wallfacer.sandbox.receipt import HttpReceiptStore
from wallfacer.sandbox.runtime_cve import CommandResult, CveRuntimeVerifier


class _FakeAuthProvider:
    def get_headers(self, profile: str | None = None, *, force_refresh: bool = False) -> dict[str, str]:
        if profile == "low_priv":
            return {"Cookie": "sid=low"}
        return {"Authorization": "Bearer default-tok"}

    def secret_values(self) -> tuple[str, ...]:
        return ("sid=low",)

    def can_refresh(self, profile: str | None = None) -> bool:
        return False


class _RedirectHandler(http.server.BaseHTTPRequestHandler):
    def do_GET(self) -> None:  # noqa: N802
        if self.path == "/redir":
            self.send_response(302)
            self.send_header("Location", "http://169.254.169.254/latest/meta-data/")
            self.end_headers()
            return
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"ok")

    def log_message(self, _fmt: str, *_args: Any) -> None:
        return


class PstackR2ASandboxSafetyTests(unittest.TestCase):
    def test_auth_matrix_does_not_follow_redirects_and_coerces_string_bools(self) -> None:
        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _RedirectHandler)
        port = server.server_address[1]
        t = threading.Thread(target=server.serve_forever, daemon=True)
        t.start()
        try:
            report = run_auth_matrix(
                f"http://127.0.0.1:{port}",
                ["/redir"],
                {},
                {},
                timeout=3.0,
            )
            self.assertEqual(report.results[0].status, 302)
            with self.assertRaises(ValueError):
                run_workspace_auth_matrix(
                    {"direct_base_url": "https://example.com", "allow_remote": "false"},
                    ["/"],
                    {},
                )
        finally:
            server.shutdown()
            server.server_close()

    def test_resolve_request_headers_prevents_static_auth_bleed(self) -> None:
        red = LiteralSecretRedactor()
        static_admin = {"Authorization": "Bearer ADMIN_SECRET"}
        # Anonymous without auth_provider must NOT inherit static_admin
        anon = resolve_request_headers(
            {"X-Test": "1"},
            "anonymous",
            auth_headers=static_admin,
            auth_provider=None,
            redactor=red,
        )
        self.assertEqual(anon, {"X-Test": "1"})
        # Named non-default profile must NOT inherit static_admin
        low = resolve_request_headers(
            {"X-Test": "1"},
            "low_priv",
            auth_headers=static_admin,
            auth_provider=_FakeAuthProvider(),  # type: ignore[arg-type]
            redactor=red,
        )
        self.assertNotIn("Authorization", low)
        self.assertEqual(low["Cookie"], "sid=low")

    def test_runtime_cve_no_early_absent_when_pkg_type_empty_and_no_false_edr_block(self) -> None:
        class _Runner:
            target_label = "ctr-test"

            def __init__(self) -> None:
                self.calls: list[list[str]] = []

            def run(self, argv: list[str], *, timeout: int = 10) -> CommandResult:
                self.calls.append(list(argv))
                if argv[0] == "dpkg-query":
                    return CommandResult(tuple(argv), 1, "", "dpkg-query: no packages found matching requests")
                if argv[0] == "apk":
                    return CommandResult(tuple(argv), 1, "", "requests: is not installed")
                return CommandResult(tuple(argv), 1, "", "package requests is not installed")

        runner = _Runner()
        verifier = CveRuntimeVerifier(runner)
        ver, absent, _res = verifier._query_live_package_version("requests", "")
        self.assertEqual(ver, "")
        self.assertFalse(absent)
        self.assertEqual(len(runner.calls), 3)

    def test_live_execution_treats_unexpected_500_as_inconclusive(self) -> None:
        probe = LiveProbe(
            probe_id="p1",
            vuln_type="sqli",
            entry_point="/api/items",
            method="GET",
            sink={"body_contains": "sql syntax"},
        )

        def _req(_method: str, base: str, *_args: Any, **_kwargs: Any) -> ProbeResponse:
            return ProbeResponse(url=f"{base}/api/items", status=500, body="Internal Server Error")

        profile = LiveProbeProfile(
            profile_id="prof1",
            waf_base_url="http://127.0.0.1:8080",
            direct_base_url="http://127.0.0.1:9000",
            default_blocked_status=(403,),
        )
        outcome = execute_probe(
            probe,
            profile,
            request=_req,  # type: ignore[arg-type]
            resolve_headers=lambda h, _p, _f=False: dict(h),
            auth_provider=None,
            redactor=LiteralSecretRedactor(),
        )
        self.assertFalse(outcome["sink_evaluated"])
        self.assertFalse(outcome["sink_triggered"])

    def test_http_session_replay_closure_checks_full_body_past_4kb_and_5xx(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            body_over_4k = ("A" * 5000) + "VULN_MARKER_DEEP"
            status_box = {"code": 200, "body": body_over_4k}

            def _req(
                method: str,
                base_url: str,
                path: str,
                *_args: Any,
                **_kwargs: Any,
            ) -> ProbeResponse:
                return ProbeResponse(
                    url=f"{base_url}{path}",
                    status=status_box["code"],
                    body=status_box["body"],
                    headers={},
                )

            sess = SandboxHttpSession(
                direct_base_url="http://127.0.0.1:18080",
                waf_base_url="http://127.0.0.1:18081",
                receipt_store=HttpReceiptStore(Path(tmp) / "receipts"),
                requester=_req,  # type: ignore[arg-type]
            )
            res = sess.replay_closure(
                attack_steps=[{"method": "GET", "path": "/item"}],
                attack_indicator_quote="VULN_MARKER_DEEP",
            )
            self.assertFalse(res.closed)
            self.assertFalse(res.attack_blocked)

            status_box["code"] = 500
            status_box["body"] = "boom"
            res500 = sess.replay_closure(
                attack_steps=[{"method": "GET", "path": "/item"}],
                attack_indicator_quote="VULN_MARKER_DEEP",
            )
            self.assertFalse(res500.closed)
            self.assertFalse(res500.attack_blocked)

    def test_dispatcher_worker_marks_unexpected_exception_failed(self) -> None:
        class _BoomSandbox:
            def replay_task(self, _chain: Any, _task: Any) -> Any:
                raise TypeError("unexpected signature mismatch")

        from wallfacer.models import AttackChain

        disp = AsyncProbeDispatcher(_BoomSandbox())  # type: ignore[arg-type]
        chain = AttackChain(chain_id="c1", target_node_id="s1", path_node_ids=["e1", "s1"])
        task = VerificationTask(
            intent_id="t1",
            chain_id="c1",
            gate_id="g1",
            stage=KillChainStage.WAF_BYPASS,
        )
        job = disp.submit(chain, task)
        results = disp.poll(job_ids=[job.job_id], timeout=5.0, only_completed=True)
        self.assertTrue(any(r.job_id == job.job_id for r in results))
        self.assertEqual(results[0].status, VerificationTaskStatus.FAILED)

    def test_attach_receipt_refs_overrides_event_id_and_preserves_it_in_summary(self) -> None:
        evs = [
            Evidence(
                source="live-target-probe:waf",
                location="/api/x",
                summary="WAF 403 blocked",
                raw_ref="evt-12345",
            )
        ]
        updated = attach_receipt_refs(evs, "receipt:waf-abc", None)
        self.assertEqual(updated[0].raw_ref, "receipt:waf-abc")
        self.assertIn("evt-12345", updated[0].summary)


if __name__ == "__main__":
    unittest.main()
