"""Unit tests for S2-5 pluggable WAF backend criteria and matched_rule_ids normalization."""

from __future__ import annotations

import json
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from wallfacer.graph import SecurityGraph
from wallfacer.models import AttackChain, ExploitHypothesis
from wallfacer.sandbox import (
    WAF_BACKEND_PRESETS,
    LiveHttpSandbox,
    LiveProbe,
    LiveProbeProfile,
    WafBackendCriteria,
    load_probe_profile,
    normalize_matched_rule_ids,
    resolve_waf_criteria,
)


class _DualStubServer:
    """In-process loopback HTTP server exposing /waf/* and /direct/* with configurable responses."""

    def __init__(self) -> None:
        self.waf_status = 200
        self.waf_body = "ok"
        self.waf_headers: dict[str, str] = {}
        self.direct_status = 200
        self.direct_body = json.dumps({"data": [1, 2, 3, 4, 5, 6]})
        self.direct_headers: dict[str, str] = {"Content-Type": "application/json"}
        outer = self

        class _Handler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                path = urlsplit(self.path).path
                if path.startswith("/waf"):
                    status, body, headers = outer.waf_status, outer.waf_body, outer.waf_headers
                else:
                    status, body, headers = (
                        outer.direct_status,
                        outer.direct_body,
                        outer.direct_headers,
                    )
                raw = body.encode("utf-8")
                self.send_response(status)
                for k, v in headers.items():
                    self.send_header(k, v)
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        self._port = int(self._server.server_address[1])
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)

    @property
    def waf_base_url(self) -> str:
        return f"http://127.0.0.1:{self._port}/waf"

    @property
    def direct_base_url(self) -> str:
        return f"http://127.0.0.1:{self._port}/direct"

    def __enter__(self) -> _DualStubServer:
        self._thread.start()
        return self

    def __exit__(self, *args: Any) -> None:
        self._server.shutdown()
        self._server.server_close()


class WafCriteriaPluggableTests(unittest.TestCase):
    """Verify S2-5 pluggable WAF criteria switching and rule-ID normalization."""

    def test_normalize_matched_rule_ids_across_backends(self) -> None:
        self.assertEqual(
            normalize_matched_rule_ids(["942100, 942190", "942100"], prefix="crs"),
            ("crs:942100", "crs:942190"),
        )
        self.assertEqual(
            normalize_matched_rule_ids(["44b7f9b43b38434cb"], prefix="safeline"),
            ("safeline:44b7f9b43b38434cb",),
        )
        self.assertEqual(
            normalize_matched_rule_ids(["crs:942100", "safeline:abc12345"], prefix="crs"),
            ("crs:942100", "safeline:abc12345"),
        )
        self.assertEqual(
            normalize_matched_rule_ids(["", "  "], prefix="crs"),
            (),
        )

    def test_same_profile_switches_verdict_and_rule_ids_between_crs_and_safeline(self) -> None:
        with _DualStubServer() as stub:
            base_probe = LiveProbe(
                probe_id="sqli-search",
                vuln_type="SQLi",
                entry_point="/rest/products/search",
                method="GET",
                params={"q": "' OR '1'='1"},
                sink={"type": "json_min_items", "path": "data", "value": 5},
            )
            base_profile = LiveProbeProfile(
                profile_id="juice-shop-shared",
                waf_base_url=stub.waf_base_url,
                direct_base_url=stub.direct_base_url,
                probes=(base_probe,),
            )
            chain = AttackChain(
                chain_id="chain-sqli",
                target_node_id="sink-sqli",
                path_node_ids=["ep-search", "sink-sqli"],
                exploit_hypothesis=ExploitHypothesis(
                    vuln_type="SQLi",
                    vector="GET /rest/products/search",
                    entry_point="/rest/products/search",
                    minimal_payload="' OR '1'='1",
                ),
            )
            store = SecurityGraph()

            # Scenario A: WAF returns a CRS-style block (status 403 + X-CRS-Rule-Id header + ModSecurity body)
            stub.waf_status = 403
            stub.waf_headers = {"X-CRS-Rule-Id": "942100, 942190", "X-CRS-Blocked": "1"}
            stub.waf_body = 'ModSecurity: Access denied [id "942100"]'

            crs_strict = WafBackendCriteria(
                backend="crs",
                blocked_status=(403, 406),
                block_markers=("modsecurity", "coraza"),
                block_headers={"x-crs-blocked": ""},
                rule_id_headers=("x-crs-rule-id",),
                rule_id_patterns=(r'\[id\s+"([0-9]{4,8})"\]',),
                rule_id_prefix="crs",
                require_marker_or_header=True,
            )
            safeline_strict = WafBackendCriteria(
                backend="safeline",
                blocked_status=(403, 406, 302),
                block_markers=("safeline", "slg-title"),
                block_headers={"x-safeline-event-id": ""},
                rule_id_headers=("x-safeline-event-id",),
                rule_id_patterns=(r"event_id:\s*([a-f0-9]{8,})",),
                rule_id_prefix="safeline",
                require_marker_or_header=True,
            )

            # Same profile with CRS criteria -> BLOCKED with normalized crs:* rule IDs
            res_crs = LiveHttpSandbox(
                store, profile=base_profile.with_waf_criteria(crs_strict)
            ).replay_chain(chain)
            self.assertTrue(res_crs.waf_blocked)
            self.assertEqual(res_crs.matched_rule_ids, ("crs:942100", "crs:942190"))

            # Same profile switched to strict SafeLine criteria -> NOT blocked (no SafeLine marker/header)
            res_sl_mismatch = LiveHttpSandbox(
                store, profile=base_profile.with_waf_criteria(safeline_strict)
            ).replay_chain(chain)
            self.assertFalse(res_sl_mismatch.waf_blocked)
            self.assertTrue(res_sl_mismatch.sink_triggered)
            self.assertEqual(res_sl_mismatch.matched_rule_ids, ())

            # Scenario B: Stub now serves a SafeLine block page (no SafeLine container needed)
            stub.waf_status = 403
            stub.waf_headers = {}
            stub.waf_body = '<div class="slg-title">Blocked by SafeLine</div> event_id: 44b7f9b43b38434cb'

            res_sl_match = LiveHttpSandbox(
                store, profile=base_profile.with_waf_criteria(safeline_strict)
            ).replay_chain(chain)
            self.assertTrue(res_sl_match.waf_blocked)
            self.assertEqual(res_sl_match.matched_rule_ids, ("safeline:44b7f9b43b38434cb",))

    def test_load_probe_profile_parses_waf_backend_and_header_criteria(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            prof_path = Path(tmp) / "crs.probes.json"
            prof_path.write_text(
                json.dumps(
                    {
                        "profile_id": "crs-demo",
                        "waf": {
                            "base_url": "http://127.0.0.1:8081",
                            "backend": "crs",
                            "require_marker_or_header": True,
                        },
                        "direct": {"base_url": "http://127.0.0.1:18080"},
                        "probes": [
                            {
                                "probe_id": "p1",
                                "vuln_type": "SQLi",
                                "entry_point": "/search",
                                "params": {"q": "' OR 1=1"},
                                "sink": {"type": "body_regex", "value": "SQLITE_ERROR"},
                            }
                        ],
                    }
                ),
                encoding="utf-8",
            )
            profile = load_probe_profile(prof_path)
            self.assertIsNotNone(profile.waf_criteria)
            assert profile.waf_criteria is not None
            self.assertEqual(profile.waf_criteria.backend, "crs")
            self.assertEqual(profile.waf_criteria.rule_id_prefix, "crs")
            self.assertTrue(profile.waf_criteria.require_marker_or_header)
            self.assertIn("x-crs-rule-id", profile.waf_criteria.rule_id_headers)

    def test_resolve_waf_criteria_presets_and_overrides(self) -> None:
        for name in ("safeline", "crs", "modsecurity", "coraza", "aws_waf", "cloudflare"):
            self.assertIn(name, WAF_BACKEND_PRESETS)
            crit = resolve_waf_criteria(backend=name)
            self.assertTrue(crit.blocked_status)
            self.assertTrue(crit.rule_id_prefix)

        custom = resolve_waf_criteria(
            backend="aws_waf",
            raw={"blocked_status": [403, 418], "rule_id_prefix": "custom_waf"},
        )
        self.assertEqual(custom.blocked_status, (403, 418))
        self.assertEqual(custom.rule_id_prefix, "custom_waf")


if __name__ == "__main__":
    unittest.main()
