"""Regression tests for Batch 1 consolidation: path confinement, redaction, and MCP LLM fallback."""

from __future__ import annotations

import json
import tempfile
import threading
import unittest
import urllib.request
from pathlib import Path
from unittest.mock import patch

from wallfacer.cli.mcp_server import WallfacerMcpServer
from wallfacer.service.onboarding import (
    configure_workspace_source,
    init_guided_workspace,
)
from wallfacer.web.server import WebServerConfig, create_workbench_server
from wallfacer.workspace import LocalWorkspaceManager


def _make_minimal_workspace(tmp: str) -> Path:
    root = Path(tmp) / "ws"
    (root / "app").mkdir(parents=True)
    (root / "app" / "main.py").write_text("def ok():\n    return 1\n", encoding="utf-8")
    return root


class OnboardingPathConfinementTests(unittest.TestCase):
    """Ensure configure_workspace_source confines non-URL locations and options.repo_paths."""

    def test_online_readonly_rejects_escaping_filesystem_location(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = _make_minimal_workspace(tmp)
            manager = LocalWorkspaceManager()
            init_guided_workspace(manager, root)

            for bad in ("/etc/passwd", "../../etc/passwd", "../outside/repo", "~/secret"):
                with self.subTest(location=bad):
                    with self.assertRaises(ValueError):
                        configure_workspace_source(
                            manager,
                            root,
                            action="upsert",
                            source_id="src-escape",
                            layer="code",
                            provider="local_repo",
                            location=bad,
                            mode="online_readonly",
                        )

            ws = manager.load_workspace(str(root))
            self.assertNotIn("src-escape", [s.source_id for s in ws.sources])

    def test_online_readonly_accepts_remote_uris_and_contained_paths(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = _make_minimal_workspace(tmp)
            manager = LocalWorkspaceManager()
            init_guided_workspace(manager, root)

            res_http = configure_workspace_source(
                manager,
                root,
                action="upsert",
                source_id="src-waf-http",
                layer="waf",
                provider="safeline",
                location="https://waf.example.internal/api",
                mode="online_readonly",
            )
            self.assertEqual(res_http["source"]["location"], "https://waf.example.internal/api")

            res_arn = configure_workspace_source(
                manager,
                root,
                action="upsert",
                source_id="src-cloud-arn",
                layer="cloud",
                provider="aws_iam",
                location="arn:aws:iam::123456789012:role/SecurityAudit",
                mode="online_readonly",
            )
            self.assertTrue(res_arn["source"]["location"].startswith("arn:aws:"))

            res_local = configure_workspace_source(
                manager,
                root,
                action="upsert",
                source_id="src-edr-local",
                layer="edr",
                provider="wazuh",
                location="sources/edr",
                mode="online_readonly",
            )
            self.assertEqual(res_local["source"]["location"], "sources/edr")

    def test_configure_workspace_source_confines_options_repo_paths(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = _make_minimal_workspace(tmp)
            manager = LocalWorkspaceManager()
            init_guided_workspace(manager, root)

            for bad_paths in (["../outside"], ["/etc"], ["~/elsewhere"], "../escape", 123):
                with self.subTest(repo_paths=bad_paths):
                    with self.assertRaises(ValueError):
                        configure_workspace_source(
                            manager,
                            root,
                            action="upsert",
                            source_id="src-code-opt",
                            layer="code",
                            provider="local_repo",
                            location="app",
                            mode="offline_snapshot",
                            options={"repo_paths": bad_paths},
                        )

            ok = configure_workspace_source(
                manager,
                root,
                action="upsert",
                source_id="src-code-opt",
                layer="code",
                provider="local_repo",
                location="app",
                mode="offline_snapshot",
                options={"repo_paths": ["./app/"]},
            )
            self.assertEqual(ok["source"]["source_id"], "src-code-opt")
            ws = manager.load_workspace(str(root))
            saved = next(s for s in ws.sources if s.source_id == "src-code-opt")
            self.assertEqual(saved.options["repo_paths"], ["app"])


class McpCentralRedactionAndFallbackTests(unittest.TestCase):
    """Ensure MCP tool responses are centrally redacted and missing LLM degrades gracefully."""

    def test_mcp_tools_call_redacts_secrets_while_preserving_env_key_names(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = _make_minimal_workspace(tmp)
            manager = LocalWorkspaceManager()
            init_guided_workspace(manager, root)
            server = WallfacerMcpServer(manager=manager, allowed_roots=(root,))

            fake_secret = "AKIAIOSFODNN7EXAMPLE"
            fake_bearer = "Bearer super-secret-jwt-token-12345"

            def _leaky_dispatch(name: str, arguments: dict[str, object]) -> dict[str, object]:
                return {
                    "secret_env_keys": ["WAZUH_API_PASSWORD", "SAFELINE_API_TOKEN"],
                    "required_env_keys": ["WAZUH_API_PASSWORD"],
                    "pull": {"ok": False, "message": f"Upstream failed with {fake_bearer} and {fake_secret}"},
                    "collaboration": {"errors": [f"password=topsecret123 {fake_secret}"]},
                    "nested": {"api_token": "raw-token-value"},
                }

            with patch.object(server, "_dispatch_tool", side_effect=_leaky_dispatch):
                resp = server.handle_message(
                    {
                        "jsonrpc": "2.0",
                        "id": 42,
                        "method": "tools/call",
                        "params": {"name": "wallfacer_workspace_status", "arguments": {}},
                    }
                )

            assert resp is not None
            structured = resp["result"]["structuredContent"]
            raw_text = resp["result"]["content"][0]["text"]
            self.assertNotIn(fake_secret, raw_text)
            self.assertNotIn("super-secret-jwt-token-12345", raw_text)
            self.assertNotIn("topsecret123", raw_text)
            self.assertNotIn("raw-token-value", raw_text)
            self.assertEqual(
                structured["secret_env_keys"],
                ["WAZUH_API_PASSWORD", "SAFELINE_API_TOKEN"],
            )
            self.assertEqual(structured["nested"]["api_token"], "[REDACTED_SECRET]")

    def test_mcp_run_pipeline_degrades_gracefully_when_llm_unconfigured(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = _make_minimal_workspace(tmp)
            manager = LocalWorkspaceManager()
            init_guided_workspace(manager, root)
            server = WallfacerMcpServer(manager=manager, allowed_roots=(root,))

            with patch(
                "wallfacer.cli.commands.common._build_llm_client",
                side_effect=ValueError("Missing WALLFACER_LLM_BASE_URL for Bearer secret-xyz"),
            ):
                payload = server.call_tool(
                    "wallfacer_run_pipeline",
                    {
                        "workspace": str(root),
                        "use_llm": True,
                        "audit_code": True,
                        "verify": False,
                    },
                )

            warnings = payload.get("warnings") or []
            joined = "\n".join(warnings)
            self.assertIn("llm_client: unavailable", joined)
            self.assertIn("configuration reconnaissance was skipped", joined)
            self.assertIn("code audit was skipped", joined)
            self.assertNotIn("secret-xyz", joined)
            self.assertIn("[REDACTED_TOKEN]", joined)


class WebSseRedactionTests(unittest.TestCase):
    """Ensure Web SSE snapshots redact secrets in run progress payloads."""

    def test_sse_snapshot_redacts_secrets_in_progress(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = _make_minimal_workspace(tmp)
            manager = LocalWorkspaceManager()
            ws = init_guided_workspace(manager, root)
            project_id = ws["project_id"]

            # Seed a persisted run bundle containing secrets in progress/error fields.
            run_dir = root / "runs" / "run-sse-secret"
            run_dir.mkdir(parents=True, exist_ok=True)
            (run_dir / "progress.json").write_text(
                json.dumps(
                    {
                        "run_id": "run-sse-secret",
                        "project_id": project_id,
                        "status": "running",
                        "progress": {
                            "message": "Authorization: Bearer live-sse-token-99999",
                            "api_key": "plaintext-api-key-value",
                        },
                        "error": "AKIAIOSFODNN7EXAMPLE",
                    }
                ),
                encoding="utf-8",
            )

            httpd = create_workbench_server(
                workspace_dirs=(str(root),),
                config=WebServerConfig(host="127.0.0.1", port=0),
            )
            port = httpd.server_address[1]
            thread = threading.Thread(target=httpd.serve_forever, daemon=True)
            thread.start()
            try:
                url = f"http://127.0.0.1:{port}/api/workspaces/{project_id}/events?once=1"
                with urllib.request.urlopen(url, timeout=5) as resp:
                    body = resp.read().decode("utf-8")
            finally:
                httpd.shutdown()
                httpd.server_close()
                thread.join(timeout=2)

            self.assertIn("event: snapshot", body)
            self.assertNotIn("live-sse-token-99999", body)
            self.assertNotIn("plaintext-api-key-value", body)
            self.assertNotIn("AKIAIOSFODNN7EXAMPLE", body)
            data_line = next(line for line in body.splitlines() if line.startswith("data: "))
            parsed = json.loads(data_line[len("data: ") :])
            run_item = parsed["runs"][0]
            self.assertIn("[REDACTED_TOKEN]", run_item["progress"]["message"])
            self.assertEqual(run_item["progress"]["api_key"], "[REDACTED_SECRET]")
            self.assertEqual(run_item["error"], "[REDACTED_AWS_ACCESS_KEY]")


if __name__ == "__main__":
    unittest.main()
