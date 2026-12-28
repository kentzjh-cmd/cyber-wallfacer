"""Unit tests for PR #119 host_posture, auth_matrix, SARIF clustering, and CVE verifier updates."""

from __future__ import annotations

import http.server
import io
import json
import tempfile
import threading
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs

from wallfacer.cli.app import main as cli_main
from wallfacer.collectors.code import CodeCollector
from wallfacer.collectors.host_posture import assess_host_posture, load_host_posture
from wallfacer.deduction.cve_verifier import (
    assess_cve_node,
    deduce_cve_chains,
)
from wallfacer.graph import SecurityGraph
from wallfacer.models import (
    ControlLayer,
    DataSourceConfig,
    NodeType,
    RelationType,
    SecurityEdge,
    SecurityNode,
    VerificationLevel,
)
from wallfacer.sandbox.auth_matrix import (
    run_auth_matrix,
    run_workspace_auth_matrix,
)

_REPO_ROOT = Path(__file__).resolve().parent.parent


class HostPostureTests(unittest.TestCase):
    def test_assess_host_posture_emits_all_categories_as_configured(self) -> None:
        posture = {
            "host_id": "node-test",
            "os": "Ubuntu 24.04",
            "kernel": "6.8.0",
            "service": "app-worker",
            "edr_mode": "none",
            "sudo_granted": True,
            "systemd_sandbox": {
                "no_new_privileges": False,
                "protect_system": "no",
                "capability_bounding_set": ["CAP_SYS_ADMIN", "CAP_NET_BIND_SERVICE", "CAP_BPF"],
            },
            "runtime_config": {
                "disable_functions": [],
                "open_basedir": "",
            },
            "filesystem_permissions": {
                "writable_config_files": ["/etc/app/conf.php"],
                "readable_config_files": ["/etc/app/conf.php"],
                "webroot_writable": True,
            },
            "network": {
                "local_db_reachable": True,
            },
        }
        assessment = assess_host_posture(posture, source_ref="test.json")
        self.assertEqual(assessment.epistemic_grade, "configured")
        self.assertEqual(assessment.verification_level, VerificationLevel.STATIC_ANALYSIS)
        by_cat = assessment.by_category
        self.assertGreaterEqual(len(by_cat["privesc"]), 5)
        self.assertGreaterEqual(len(by_cat["persistence"]), 2)
        self.assertEqual(len(by_cat["lateral"]), 1)
        self.assertEqual(len(by_cat["edr_silencing"]), 2)
        ids = {h.hypothesis_id for h in assessment.hypotheses}
        self.assertIn("posture:node-test:sudo_granted", ids)
        self.assertIn("posture:node-test:writable_webroot", ids)
        self.assertIn("posture:node-test:broad_capabilities", ids)
        self.assertIn("posture:node-test:edr_absent_silent", ids)
        for hyp in assessment.hypotheses:
            self.assertEqual(hyp.epistemic_grade, "configured")
            self.assertEqual(hyp.verification_level, VerificationLevel.STATIC_ANALYSIS)
            self.assertTrue(hyp.evidence)
        serialized = assessment.to_dict()
        self.assertEqual(serialized["schema_version"], "wallfacer.host_posture.v1")
        self.assertEqual(serialized["summary"]["total_hypotheses"], len(assessment.hypotheses))

    def test_assess_host_posture_detect_only_and_hardened(self) -> None:
        assessment = assess_host_posture(
            {
                "host": "hardened-1",
                "edr_mode": "detect_only",
                "systemd_sandbox": {
                    "no_new_privileges": True,
                    "protect_system": "strict",
                    "capability_bounding_set": ["CAP_NET_BIND_SERVICE"],
                },
            }
        )
        ids = {h.hypothesis_id for h in assessment.hypotheses}
        self.assertEqual(ids, {"posture:hardened-1:edr_detect_only"})

    def test_load_host_posture_from_dolibarr_benchmark_and_invalid_json(self) -> None:
        fixture = _REPO_ROOT / "examples" / "dolibarr-benchmark" / "sources" / "host" / "host-posture.json"
        assessment = load_host_posture(fixture)
        self.assertEqual(assessment.host_id, "node-workload")
        self.assertGreater(len(assessment.hypotheses), 0)

        with tempfile.TemporaryDirectory() as tmp:
            bad = Path(tmp) / "bad.json"
            bad.write_text('["not", "an", "object"]', encoding="utf-8")
            with self.assertRaises(ValueError):
                load_host_posture(bad)


class _MatrixHandler(http.server.BaseHTTPRequestHandler):
    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        return

    def _role_from_cookie(self) -> str:
        cookie = self.headers.get("Cookie") or ""
        if "sid=admin" in cookie:
            return "admin"
        if "sid=viewer" in cookie:
            return "viewer"
        return "anon"

    def do_GET(self) -> None:  # noqa: N802
        role = self._role_from_cookie()
        if self.path == "/login":
            body = '<form><input type="hidden" name="csrf_token" value="tok123"><input type="password" name="password"></form>'
            self._send(200, body)
            return
        if self.path == "/public/health":
            self._send(200, '{"status":"ok"}')
            return
        if self.path == "/generic/login.php":
            self._send(200, '<form><input type="password" name="password"></form>')
            return
        if self.path == "/vendor/app.php":
            self._send(200, "<script>function loginFunction(){return true;}</script>")
            return
        if self.path == "/admin/settings":
            if role == "anon":
                self._send(200, '<form><input type="password" name="password">Please sign in</form>')
            elif role == "viewer":
                self._send(200, "<div>Access refused for viewer role</div>")
            else:
                self._send(200, "<h1>Admin Settings</h1>")
            return
        if self.path == "/api/secret":
            if role == "admin":
                self._send(200, '{"secret":"ok"}')
            else:
                self._send(403, "Forbidden")
            return
        self._send(404, "Not found")

    def do_POST(self) -> None:  # noqa: N802
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length).decode("utf-8")
        form = parse_qs(raw)
        user = (form.get("username") or [""])[0]
        pwd = (form.get("password") or [""])[0]
        token = (form.get("token") or [""])[0]
        if token == "tok123" and user == "admin" and pwd == "adm-secret":
            self.send_response(200)
            self.send_header("Set-Cookie", "sid=admin; Path=/")
            self.send_header("Content-Type", "text/html")
            self.end_headers()
            self.wfile.write(b"<div>Welcome admin <a href='/logout'>Sign out</a></div>")
            return
        if token == "tok123" and user == "viewer" and pwd == "view-secret":
            self.send_response(200)
            self.send_header("Set-Cookie", "sid=viewer; Path=/")
            self.send_header("Content-Type", "text/html")
            self.end_headers()
            self.wfile.write(b"<div>Welcome viewer <a href='/logout'>Sign out</a></div>")
            return
        self._send(200, '<form><input type="password" name="password">Invalid login</form>')

    def _send(self, status: int, body: str) -> None:
        data = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


class AuthMatrixTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls._server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _MatrixHandler)
        cls._port = cls._server.server_address[1]
        cls._thread = threading.Thread(target=cls._server.serve_forever, daemon=True)
        cls._thread.start()

    @classmethod
    def tearDownClass(cls) -> None:
        cls._server.shutdown()
        cls._server.server_close()

    def test_default_login_markers_are_generic_not_target_specific(self) -> None:
        base_url = f"http://127.0.0.1:{self._port}"
        report = run_auth_matrix(
            base_url,
            ["/generic/login.php", "/vendor/app.php"],
            {},
            {},
        )
        rows = {(r.role, r.path): r for r in report.results}
        generic = rows[("anon", "/generic/login.php")]
        self.assertEqual(generic.verdict, "LOGIN")
        marker = generic.matched_marker.lower()
        self.assertIn("password", marker)
        self.assertTrue(marker.startswith("type=") or marker.startswith("name="))
        self.assertNotIn("loginfunction", marker)
        self.assertNotIn("actionlogin", marker)
        vendor = rows[("anon", "/vendor/app.php")]
        self.assertEqual(vendor.verdict, "ALLOWED")
        self.assertEqual(vendor.matched_marker, "")

    def test_run_auth_matrix_classifies_http_200_login_denied_and_allowed(self) -> None:
        base_url = f"http://127.0.0.1:{self._port}"
        profiles = {
            "admin": {
                "login_url": "/login",
                "logged_in_markers": ["/logout"],
                "body": {"username": "${ADMIN_USER}", "password": "${ADMIN_PASS}"},
            },
            "viewer": {
                "login_url": "/login",
                "logged_in_markers": ["/logout"],
                "body": {"username": "${VIEWER_USER}", "password": "${VIEWER_PASS}"},
            },
        }
        secrets = {
            "ADMIN_USER": "admin",
            "ADMIN_PASS": "adm-secret",
            "VIEWER_USER": "viewer",
            "VIEWER_PASS": "view-secret",
        }
        report = run_auth_matrix(
            base_url,
            ["/public/health", "/admin/settings", "/api/secret"],
            profiles,
            secrets,
        )
        self.assertEqual(report.role_login_status, {"admin": True, "viewer": True})
        self.assertEqual(report.anon_exposures, ("/public/health",))
        verdicts = {(r.role, r.path): r.verdict for r in report.results}
        self.assertEqual(verdicts[("anon", "/public/health")], "ALLOWED")
        self.assertEqual(verdicts[("anon", "/admin/settings")], "LOGIN")
        self.assertEqual(verdicts[("anon", "/api/secret")], "DENIED")
        self.assertEqual(verdicts[("viewer", "/admin/settings")], "DENIED")
        self.assertEqual(verdicts[("admin", "/admin/settings")], "ALLOWED")
        self.assertEqual(verdicts[("admin", "/api/secret")], "ALLOWED")
        serialized = report.to_dict()
        self.assertEqual(serialized["schema_version"], "wallfacer.auth_matrix.v1")

    def test_run_auth_matrix_rejects_remote_url_by_default(self) -> None:
        with self.assertRaises(ValueError):
            run_auth_matrix("https://prod.example.com", ["/"], {}, {})

    def test_run_workspace_auth_matrix_and_cli_integration(self) -> None:
        base_url = f"http://127.0.0.1:{self._port}"
        with tempfile.TemporaryDirectory() as tmp:
            ws_dir = Path(tmp)
            (ws_dir / "wallfacer.yaml").write_text(
                "\n".join(
                    [
                        "schema_version: 1",
                        "project_id: auth-matrix-test",
                        "name: Auth Matrix CLI Test",
                        "verification:",
                        "  sandbox: live",
                        "  options:",
                        f"    direct_base_url: {base_url}",
                        "    auth_matrix:",
                        "      login_markers:",
                        '        - \'name="password"\'',
                        "    auth_profiles:",
                        "      admin:",
                        "        login_url: /login",
                        "        body:",
                        '          username: "${ADMIN_USER}"',
                        '          password: "${ADMIN_PASS}"',
                    ]
                ),
                encoding="utf-8",
            )
            (ws_dir / ".env.local").write_text(
                "ADMIN_USER=admin\nADMIN_PASS=adm-secret\n",
                encoding="utf-8",
            )
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = cli_main(
                    [
                        "auth-matrix",
                        "--workspace",
                        str(ws_dir),
                        "--path",
                        "/public/health",
                        "--path",
                        "/admin/settings",
                        "--format",
                        "json",
                    ]
                )
            self.assertEqual(rc, 0)
            payload = json.loads(buf.getvalue())
            self.assertEqual(payload["role_login_status"], {"admin": True})
            self.assertEqual(payload["anon_exposures"], ["/public/health"])

        # Missing base_url raises ValueError
        with self.assertRaises(ValueError):
            run_workspace_auth_matrix({}, ["/"], {})


class SarifClusteringTests(unittest.TestCase):
    def test_sarif_clusters_same_file_and_rule_into_single_sink_with_lines(self) -> None:
        sarif = {
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {"driver": {"name": "semgrep", "rules": []}},
                    "results": [
                        {
                            "ruleId": "php.lang.security.injection.sql",
                            "message": {"text": "SQL injection"},
                            "locations": [
                                {
                                    "physicalLocation": {
                                        "artifactLocation": {"uri": "htdocs/api/index.php"},
                                        "region": {"startLine": 42},
                                    }
                                }
                            ],
                        },
                        {
                            "ruleId": "php.lang.security.injection.sql",
                            "message": {"text": "SQL injection"},
                            "locations": [
                                {
                                    "physicalLocation": {
                                        "artifactLocation": {"uri": "htdocs/api/index.php"},
                                        "region": {"startLine": 99},
                                    }
                                }
                            ],
                        },
                        {
                            "ruleId": "php.lang.security.xss",
                            "message": {"text": "XSS"},
                            "locations": [
                                {
                                    "physicalLocation": {
                                        "artifactLocation": {"uri": "htdocs/templates/card.php"},
                                        "region": {"startLine": 12},
                                    }
                                }
                            ],
                        },
                    ],
                }
            ],
        }
        with tempfile.TemporaryDirectory() as tmp:
            sarif_path = Path(tmp) / "findings.sarif.json"
            sarif_path.write_text(json.dumps(sarif), encoding="utf-8")
            src = DataSourceConfig(
                source_id="src-sarif",
                layer=ControlLayer.CODE,
                provider="semgrep-sarif",
                location=str(sarif_path),
            )
            nodes, _edges = CodeCollector().collect(src, "proj-sarif")

        sinks = [n for n in nodes if n.node_type == NodeType.CODE_SINK]
        self.assertEqual(len(sinks), 2)
        sql_sink = next(s for s in sinks if s.attributes["rule_id"] == "php.lang.security.injection.sql")
        self.assertEqual(sql_sink.attributes["occurrence_count"], 2)
        self.assertEqual(sql_sink.attributes["lines"], [42, 99])
        self.assertEqual(sql_sink.attributes["route_hint"], "/api/index.php")
        xss_sink = next(s for s in sinks if s.attributes["rule_id"] == "php.lang.security.xss")
        self.assertTrue(xss_sink.attributes.get("is_template_noise"))

    def test_sarif_route_hints_and_template_noise_via_collector(self) -> None:
        def _result(uri: str, rule_id: str, line: int) -> dict[str, Any]:
            return {
                "ruleId": rule_id,
                "message": {"text": rule_id},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": uri},
                            "region": {"startLine": line},
                        }
                    }
                ],
            }

        sarif = {
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {"driver": {"name": "semgrep", "rules": []}},
                    "results": [
                        _result(
                            "htdocs/dav/fileserver.php",
                            "php.lang.security.injection.sql",
                            11,
                        ),
                        _result(
                            "htdocs/core/foo.class.php",
                            "php.lang.security.injection.sql",
                            12,
                        ),
                        _result(
                            "htdocs/modulebuilder/template/page.php",
                            "php.lang.security.xss",
                            13,
                        ),
                    ],
                }
            ],
        }
        with tempfile.TemporaryDirectory() as tmp:
            sarif_path = Path(tmp) / "route-hints.sarif.json"
            sarif_path.write_text(json.dumps(sarif), encoding="utf-8")
            src = DataSourceConfig(
                source_id="src-sarif-routes",
                layer=ControlLayer.CODE,
                provider="semgrep-sarif",
                location=str(sarif_path),
            )
            nodes, _edges = CodeCollector().collect(src, "proj-sarif-routes")

        sinks = [n for n in nodes if n.node_type == NodeType.CODE_SINK]
        by_file = {str(n.attributes.get("file")): n for n in sinks}
        self.assertEqual(len(by_file), 3)

        route_sink = by_file["htdocs/dav/fileserver.php"]
        self.assertEqual(route_sink.attributes["route_hint"], "/dav/fileserver.php")
        self.assertNotIn("is_template_noise", route_sink.attributes)

        class_sink = by_file["htdocs/core/foo.class.php"]
        self.assertNotIn("route_hint", class_sink.attributes)
        self.assertNotIn("is_template_noise", class_sink.attributes)

        template_sink = by_file["htdocs/modulebuilder/template/page.php"]
        self.assertNotIn("route_hint", template_sink.attributes)
        self.assertTrue(template_sink.attributes["is_template_noise"])


class CveVerifierFirstPartyTests(unittest.TestCase):
    def test_first_party_target_and_entry_point_via_public_api(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target_file = root / "htdocs" / "dav" / "fileserver.php"
            target_file.parent.mkdir(parents=True)
            target_file.write_text("<?php echo 'ok';", encoding="utf-8")
            lockfile = root / "composer.lock"
            lockfile.write_text("{}", encoding="utf-8")

            store = SecurityGraph()
            store.upsert_node(
                SecurityNode(
                    node_id="ctr:app",
                    node_type=NodeType.CONTAINER,
                    layer=ControlLayer.HOST,
                    name="app",
                    attributes={"service": "app"},
                    project_id="p",
                )
            )

            def _cve_node(node_id: str, target: str) -> SecurityNode:
                node = SecurityNode(
                    node_id=node_id,
                    node_type=NodeType.VULNERABILITY,
                    layer=ControlLayer.HOST,
                    name=node_id,
                    attributes={
                        "cve_id": node_id,
                        "severity": "HIGH",
                        "target": target,
                    },
                    project_id="p",
                )
                store.upsert_node(node)
                store.upsert_edge(
                    SecurityEdge(
                        source_id="ctr:app",
                        target_id=node_id,
                        relation=RelationType.HAS_VULNERABILITY,
                        project_id="p",
                    )
                )
                return node

            web = _cve_node("cve:web", "htdocs/dav/fileserver.php")
            lock = _cve_node("cve:lock", "composer.lock")
            traversal = _cve_node("cve:traversal", "../etc/passwd")
            absolute = _cve_node("cve:absolute", "/etc/passwd")

            web_assessment = assess_cve_node(store, web, project_id="p", code_roots=[root])
            self.assertEqual(web_assessment.reachability_status, "reachable_in_code")
            self.assertIn("target_file_present_in_source", web_assessment.preconditions_met)
            self.assertTrue(
                any(
                    ev.location == "htdocs/dav/fileserver.php"
                    for ev in web_assessment.evidences
                )
            )

            for rejected in (lock, traversal, absolute):
                assessment = assess_cve_node(store, rejected, project_id="p", code_roots=[root])
                self.assertNotEqual(assessment.reachability_status, "reachable_in_code")
                self.assertNotIn("target_file_present_in_source", assessment.preconditions_met)

            chains = {
                chain.chain_id: chain
                for chain in deduce_cve_chains(store, project_id="p", code_roots=[root])
            }
            web_chain = chains["p:cve:web:cve"]
            self.assertIsNotNone(web_chain.exploit_hypothesis)
            assert web_chain.exploit_hypothesis is not None
            self.assertEqual(web_chain.exploit_hypothesis.entry_point, "/dav/fileserver.php")

            lock_chain = chains["p:cve:lock:cve"]
            self.assertIsNotNone(lock_chain.exploit_hypothesis)
            assert lock_chain.exploit_hypothesis is not None
            self.assertEqual(lock_chain.exploit_hypothesis.entry_point, "ctr:app")

    def test_assess_cve_node_marks_first_party_target_reachable_in_code(self) -> None:
        store = SecurityGraph()
        workload = SecurityNode(
            node_id="ctr:app",
            node_type=NodeType.CONTAINER,
            layer=ControlLayer.HOST,
            name="app",
            attributes={"service": "app"},
            project_id="p",
        )
        cve = SecurityNode(
            node_id="cve:app:CVE-2026-99999",
            node_type=NodeType.VULNERABILITY,
            layer=ControlLayer.HOST,
            name="CVE-2026-99999",
            attributes={
                "cve_id": "CVE-2026-99999",
                "pkg": "vendor/app",
                "pkg_class": "lang-pkgs",
                "target": "htdocs/api/index.php",
            },
            project_id="p",
        )
        store.upsert_node(workload)
        store.upsert_node(cve)
        store.upsert_edge(
            SecurityEdge(
                source_id="ctr:app",
                target_id="cve:app:CVE-2026-99999",
                relation=RelationType.HAS_VULNERABILITY,
                project_id="p",
            )
        )
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            api_file = root / "htdocs" / "api" / "index.php"
            api_file.parent.mkdir(parents=True)
            api_file.write_text("<?php // api", encoding="utf-8")
            assessment = assess_cve_node(store, cve, project_id="p", code_roots=[root])

        self.assertEqual(assessment.reachability_status, "reachable_in_code")
        self.assertIn("target_file_present_in_source", assessment.preconditions_met)


if __name__ == "__main__":
    unittest.main()
