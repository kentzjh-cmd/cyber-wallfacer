"""Unit tests for guided agent onboarding MCP tools, optional layers, and readiness checks."""

from __future__ import annotations

import http.server
import json
import tempfile
import threading
import unittest
from pathlib import Path

from wallfacer.cli.mcp_server import WallfacerMcpServer
from wallfacer.service import READINESS_SCHEMA_VERSION
from wallfacer.workspace import validate_workspace_manifest


class _MockLoginHandler(http.server.BaseHTTPRequestHandler):
    def do_POST(self) -> None:  # noqa: N802
        length = int(self.headers.get("Content-Length", "0"))
        body = json.loads(self.rfile.read(length).decode("utf-8")) if length else {}
        if self.path == "/api/login" and body.get("password") == "S3cr3tLoginPass!":
            payload = json.dumps({"token": "eyJ.secret.jwt.token"}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Set-Cookie", "sid=super-secret-cookie-value; HttpOnly; Path=/")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)
            return
        self.send_response(401)
        self.end_headers()

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        return


class GuidedOnboardingMcpTests(unittest.TestCase):
    def test_schema_allows_optional_disabled_layers_and_rejects_code_disable(self) -> None:
        ok = validate_workspace_manifest(
            {
                "project_id": "demo",
                "name": "Demo",
                "disabled_layers": ["waf", "edr"],
                "sources": [],
            }
        )
        self.assertTrue(ok.valid, msg=f"Unexpected issues: {ok.issues}")

        bad_code = validate_workspace_manifest(
            {
                "project_id": "demo",
                "name": "Demo",
                "disabled_layers": ["code"],
                "sources": [],
            }
        )
        self.assertFalse(bad_code.valid)
        self.assertTrue(any(i.field_path == "disabled_layers[0]" for i in bad_code.issues))

    def test_init_workspace_optional_layers_suppresses_missing_layer_gaps(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "app.py").write_text("def index():\n    return 'ok'\n", encoding="utf-8")
            (root / "requirements.txt").write_text("flask\n", encoding="utf-8")
            server = WallfacerMcpServer(allowed_roots=(root,))

            init_res = server.call_tool(
                "wallfacer_init_workspace",
                {
                    "directory": str(root),
                    "project_id": "pilot-demo",
                    "name": "Pilot Demo",
                    "disabled_layers": ["waf", "edr", "host", "cloud"],
                    "auth_profiles": {
                        "user": {
                            "login": {
                                "path": "/api/login",
                                "method": "POST",
                                "json_body": {
                                    "username": "alice",
                                    "password": "${APP_USER_PASSWORD}",
                                },
                                "extract_json_token_path": "token",
                            }
                        }
                    },
                },
            )
            self.assertTrue(init_res["written"])
            self.assertEqual(init_res["disabled_layers"], ["waf", "edr", "host", "cloud"])
            self.assertEqual(init_res["required_env_keys"], ["APP_USER_PASSWORD"])
            self.assertTrue((root / "wallfacer.yaml").is_file())
            env_example = (root / ".env.local.example").read_text(encoding="utf-8")
            self.assertIn("APP_USER_PASSWORD=", env_example)

            # Second init without overwrite must fail safely.
            with self.assertRaises(ValueError):
                server.call_tool("wallfacer_init_workspace", {"directory": str(root)})

            # Gaps should not complain about explicitly disabled optional layers.
            gaps = server.call_tool("wallfacer_list_gaps", {"workspace": str(root), "sync": False})
            self.assertEqual(gaps["disabled_layers"], ["cloud", "edr", "host", "waf"])
            missing_layer_gaps = [g for g in gaps["gaps"] if g["category"] == "missing_layer"]
            self.assertEqual(missing_layer_gaps, [])

    def test_init_workspace_rejects_plaintext_password_in_auth_profiles(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "app.py").write_text("def index():\n    return 'ok'\n", encoding="utf-8")
            (root / "requirements.txt").write_text("flask\n", encoding="utf-8")
            server = WallfacerMcpServer(allowed_roots=(root,))
            with self.assertRaises(ValueError):
                server.call_tool(
                    "wallfacer_init_workspace",
                    {
                        "directory": str(root),
                        "auth_profiles": {
                            "user": {
                                "login": {
                                    "path": "/api/login",
                                    "json_body": {
                                        "username": "alice",
                                        "password": "plaintext-secret-not-allowed",
                                    },
                                }
                            }
                        },
                    },
                )
            self.assertFalse((root / "wallfacer.yaml").exists())

    def test_configure_source_disable_enable_upsert_remove_and_secret_guard(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "app.py").write_text("def index():\n    return 'ok'\n", encoding="utf-8")
            waf_rules = root / "sources" / "waf" / "rules.conf"
            waf_rules.parent.mkdir(parents=True, exist_ok=True)
            waf_rules.write_text('SecRule ARGS "@rx union" "id:1001,deny"\n', encoding="utf-8")
            server = WallfacerMcpServer(allowed_roots=(root,))
            server.call_tool(
                "wallfacer_init_workspace",
                {"directory": str(root), "disabled_layers": ["waf", "edr"]},
            )

            # Reject plaintext secret passed in secret_env_keys.
            with self.assertRaises(ValueError):
                server.call_tool(
                    "wallfacer_configure_source",
                    {
                        "workspace": str(root),
                        "action": "upsert",
                        "source_id": "src-edr",
                        "layer": "edr",
                        "provider": "wazuh",
                        "mode": "online_readonly",
                        "location": "sources/edr",
                        "secret_env_keys": ["not-an-env-var-secret"],
                    },
                )

            # Upserting a WAF source automatically re-enables the WAF layer.
            upserted = server.call_tool(
                "wallfacer_configure_source",
                {
                    "workspace": str(root),
                    "action": "upsert",
                    "source_id": "src-waf-local",
                    "layer": "waf",
                    "provider": "modsecurity",
                    "location": "sources/waf/rules.conf",
                },
            )
            self.assertEqual(upserted["disabled_layers"], ["edr"])

            # Removing the source and re-disabling WAF works cleanly.
            removed = server.call_tool(
                "wallfacer_configure_source",
                {"workspace": str(root), "action": "remove", "source_id": "src-waf-local"},
            )
            self.assertTrue(removed["removed"])

            disabled = server.call_tool(
                "wallfacer_configure_source",
                {"workspace": str(root), "action": "disable_layer", "layer": "waf"},
            )
            self.assertEqual(sorted(disabled["disabled_layers"]), ["edr", "waf"])

    def test_check_readiness_env_presence_no_secret_echo_and_live_auth_test(self) -> None:
        httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _MockLoginHandler)
        port = httpd.server_address[1]
        thread = threading.Thread(target=httpd.serve_forever, daemon=True)
        thread.start()
        try:
            with tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                (root / "app.py").write_text("def index():\n    return 'ok'\n", encoding="utf-8")
                (root / "requirements.txt").write_text("flask\n", encoding="utf-8")
                server = WallfacerMcpServer(allowed_roots=(root,))
                server.call_tool(
                    "wallfacer_init_workspace",
                    {
                        "directory": str(root),
                        "disabled_layers": ["waf", "edr", "host", "cloud"],
                        "sandbox": "live",
                        "target_url": f"http://127.0.0.1:{port}",
                        "auth_profiles": {
                            "user": {
                                "login": {
                                    "path": "/api/login",
                                    "method": "POST",
                                    "json_body": {
                                        "username": "alice",
                                        "password": "${APP_USER_PASSWORD}",
                                    },
                                    "extract_json_token_path": "token",
                                }
                            },
                            "anonymous": {},
                        },
                    },
                )

                # Before .env.local is populated: ready must be False with missing key guidance.
                before = server.call_tool(
                    "wallfacer_check_readiness",
                    {"workspace": str(root), "store": "memory"},
                )
                self.assertEqual(before["schema_version"], READINESS_SCHEMA_VERSION)
                self.assertFalse(before["ready"])
                self.assertTrue(before["graph_store"]["ready"])
                self.assertEqual(before["layers"]["waf"]["status"], "disabled")
                self.assertEqual(before["layers"]["code"]["status"], "configured")
                self.assertEqual(
                    before["env_keys"],
                    [{"key": "APP_USER_PASSWORD", "present": False, "source": "missing"}],
                )

                # Populate .env.local and run readiness with live auth_profiles verification.
                (root / ".env.local").write_text(
                    "APP_USER_PASSWORD=S3cr3tLoginPass!\n", encoding="utf-8"
                )
                after = server.call_tool(
                    "wallfacer_check_readiness",
                    {"workspace": str(root), "store": "memory", "test_auth_profiles": True},
                )
                self.assertTrue(after["ready"])
                self.assertEqual(
                    after["env_keys"],
                    [{"key": "APP_USER_PASSWORD", "present": True, "source": ".env.local"}],
                )
                auth_by_name = {item["profile"]: item for item in after["auth_profiles"]}
                self.assertTrue(auth_by_name["user"]["ok"])
                self.assertTrue(auth_by_name["user"]["has_cookies"])
                self.assertTrue(auth_by_name["user"]["has_headers"])
                self.assertTrue(auth_by_name["anonymous"]["ok"])

                # Security invariant: neither password nor token nor cookie value may leak.
                serialized = json.dumps(after)
                self.assertNotIn("S3cr3tLoginPass!", serialized)
                self.assertNotIn("eyJ.secret.jwt.token", serialized)
                self.assertNotIn("super-secret-cookie-value", serialized)
        finally:
            httpd.shutdown()
            httpd.server_close()


if __name__ == "__main__":
    unittest.main()
