"""Regression tests for Batch 1 security-boundary & secret-hygiene hardening."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from unittest import mock

from wallfacer.agentcore import LiteralSecretRedactor, RegexRedactor
from wallfacer.agentcore.confinement import _is_secret_env_file
from wallfacer.agentcore.llm import OpenAICompatibleClient
from wallfacer.cli.commands.source import _pull_live_source, _resolve_tls_options
from wallfacer.cli.mcp_server import WallfacerMcpServer
from wallfacer.collectors.live.safeline import SafeLineClient, SafeLineSnapshotExporter
from wallfacer.collectors.live.wazuh import WazuhClient, WazuhIndexerClient
from wallfacer.lab.builder import LabBuilder
from wallfacer.lab.render import render_qemu_args
from wallfacer.lab.template import validate_document
from wallfacer.lab.waf import _validate_upstream
from wallfacer.models import (
    ConnectorMode,
    ControlLayer,
    DataSourceConfig,
    VerificationConfig,
    WorkspaceConfig,
)
from wallfacer.paths import canonical_path, normalize_rel_path
from wallfacer.sandbox.factory import build_workspace_sandbox
from wallfacer.sandbox.probe_profile import UnsafeTargetURLError, validate_target_url
from wallfacer.sandbox.probe_synthesis import is_destructive_payload
from wallfacer.sandbox.receipt import build_http_receipt
from wallfacer.sandbox.runtime_cve import CommandResult, CveRuntimeVerifier
from wallfacer.service.onboarding import configure_workspace_source
from wallfacer.workers.policy import (
    WorkerCommandPolicyError,
    validate_simple_command_argv,
)
from wallfacer.workers.trivy import TRIVY_COMMAND_POLICY
from wallfacer.workspace.manager import LocalWorkspaceManager
from wallfacer.workspace.schema import validate_workspace_manifest


class Batch1SecurityHardeningTests(unittest.TestCase):
    """Verify Batch 1 fixes across sandbox, lab, collectors, workers, redactor, and MCP."""

    def test_factory_coerces_allow_remote_false_string(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            profile_path = Path(tmp) / "probes.json"
            profile_path.write_text(
                '{"waf_entry_url": "https://example.com", "direct_target_url": "http://127.0.0.1:8080", "probes": []}',
                encoding="utf-8",
            )
            ws = WorkspaceConfig(
                project_id="p1",
                name="P1",
                root_dir=tmp,
                verification=VerificationConfig(
                    sandbox="live",
                    probe_profile="probes.json",
                    options={"allow_remote": "false"},
                ),
            )
            with self.assertRaises(UnsafeTargetURLError):
                build_workspace_sandbox(mock.MagicMock(), ws)

    def test_validate_target_url_blocks_metadata_and_non_canonical_ips_even_when_remote(self) -> None:
        bad_urls = [
            "http://metadata.google.internal/computeMetadata/v1/",
            "http://169.254.169.254/latest/meta-data/",
            "http://100.100.100.200/latest/meta-data/",
            "http://[fd00:ec2::254]/latest/meta-data/",
            "http://2852039166/latest/meta-data/",
            "http://0x7f000001/",
            "http://0251.0376.0251.0376/",
        ]
        for url in bad_urls:
            with self.subTest(url=url):
                with self.assertRaises(UnsafeTargetURLError):
                    validate_target_url(url, allow_remote=True)

    def test_lab_waf_and_template_reject_link_local_and_double_slash_mounts(self) -> None:
        from wallfacer.lab.errors import WafProvisioningError

        for bad_upstream in (
            "http://169.254.169.254/",
            "http://100.100.100.200/",
            "http://[fd00:ec2::254]/",
            "http://[fe80::1]/",
        ):
            with self.subTest(upstream=bad_upstream):
                with self.assertRaises(WafProvisioningError):
                    _validate_upstream(bad_upstream, allowed_hosts=set())

        doc = {
            "apiVersion": "wallfacer.dev/v1",
            "kind": "VerificationEnvironment",
            "metadata": {"name": "test-lab"},
            "spec": {
                "network": {"gateway": "169.254.169.254", "subnet": "169.254.0.0/16"},
                "target": {
                    "kind": "container",
                    "name": "app",
                    "app": {"port": 8080, "host_port": 18080},
                    "health": {"path": "@169.254.169.254/latest"},
                    "container": {
                        "image": "nginx:1.25",
                        "volumes": ["//etc:/mnt/etc:ro", "///var/run:/mnt/run:ro"],
                    },
                },
            },
        }
        errors = validate_document(doc)
        joined = "\n".join(errors)
        self.assertIn("spec.network.gateway", joined)
        self.assertIn("spec.target.health.path", joined)
        self.assertIn("volumes[0]", joined)
        self.assertIn("volumes[1]", joined)

        with self.assertRaises(ValueError):
            render_qemu_args(
                {"spec": {"network": {"gateway": "169.254.169.254"}, "target": {"name": "vm"}}},
                {"disk": Path("/tmp/a"), "seed": Path("/tmp/b"), "pid": Path("/tmp/c"), "log": Path("/tmp/d")},
            )

    def test_lab_builder_rejects_bad_health_path_and_non_positive_pid(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            builder = LabBuilder(
                document={
                    "metadata": {"name": "demo"},
                    "spec": {
                        "target": {
                            "kind": "kvm",
                            "name": "demo-vm",
                            "app": {"host_port": 18080},
                            "health": {"path": "@169.254.169.254/"},
                        }
                    },
                },
                workspace_dir=Path(tmp),
                state_dir=Path(tmp),
            )
            with self.assertRaises(ValueError):
                builder.health_url()

            pid_file = builder.target_paths()["pid"]
            pid_file.parent.mkdir(parents=True, exist_ok=True)
            pid_file.write_text("-1", encoding="utf-8")
            with mock.patch("os.kill") as mock_kill:
                builder.stop_target()
            mock_kill.assert_not_called()
            self.assertFalse(pid_file.exists())

    def test_is_destructive_payload_blocks_mysql_exec_comments_and_unicode(self) -> None:
        for payload in (
            "/*!50000DROP*/ TABLE users",
            "DR/**/OP TABLE users",
            r"\u0044ROP TABLE users",
            r"dr\u006fp table users",
        ):
            with self.subTest(payload=payload):
                self.assertIsNotNone(is_destructive_payload(payload))

    def test_runtime_cve_blocks_option_injection_and_path_traversal(self) -> None:
        runner = mock.MagicMock()
        runner.run.return_value = CommandResult(command=(), exit_code=0, stdout="1.0.0", stderr="")
        verifier = CveRuntimeVerifier(runner)
        for bad_pkg in ("-rf", "--help", "../../etc/passwd"):
            ver, absent, res = verifier._query_live_package_version(bad_pkg, "debian")
            self.assertEqual((ver, absent, res), ("", False, None))
        runner.run.assert_not_called()

        verifier._query_live_package_version("openssl", "debian")
        called_argv = runner.run.call_args[0][0]
        self.assertIn("--", called_argv)
        self.assertEqual(called_argv[-2:], ["--", "openssl"])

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

    def test_worker_policy_rejects_relative_executable_path(self) -> None:
        for bad_exe in ("./trivy", "../trivy", "bin/trivy", "/tmp/../usr/bin/trivy"):
            with self.subTest(exe=bad_exe):
                with self.assertRaises(WorkerCommandPolicyError):
                    validate_simple_command_argv([bad_exe, "fs", "."], TRIVY_COMMAND_POLICY)
        self.assertEqual(
            validate_simple_command_argv(["trivy", "fs", "."], TRIVY_COMMAND_POLICY),
            ("trivy", "fs", "."),
        )

    def test_paths_reject_traversal_segments(self) -> None:
        self.assertEqual(normalize_rel_path("../../etc/passwd"), "")
        self.assertEqual(normalize_rel_path("%2e%2e/%2e%2e/etc/passwd"), "")
        self.assertEqual(canonical_path("myrepo", "../../etc/passwd"), "myrepo")

    def test_redactor_and_confinement_hardening(self) -> None:
        redactor = RegexRedactor()
        truncated_pem = "-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEAsecretbody"
        self.assertEqual(redactor.redact_text(truncated_pem), "[REDACTED_PRIVATE_KEY]")
        self.assertNotIn("dXNlcjpwYXNz", redactor.redact_text("Authorization: Basic dXNlcjpwYXNz"))
        self.assertNotIn("s3cr3t", redactor.redact_text("postgres://admin:s3cr3t@db.local/prod"))
        self.assertNotIn("mysecret", redactor.redact_text("token=mysecret"))

        mapped = redactor.redact_mapping(
            {
                "Authorization": "Basic dXNlcjpwYXNz",
                "Cookie": "session=xyz123",
                "api_key": "AKIA1234567890123456:tail_secret",
            }
        )
        self.assertNotIn("dXNlcjpwYXNz", mapped["Authorization"])
        self.assertEqual(mapped["Cookie"], "[REDACTED_SECRET]")
        self.assertEqual(mapped["api_key"], "[REDACTED_SECRET]")

        lit = LiteralSecretRedactor(["secret123", "secret123_prod_key"])
        self.assertEqual(lit.redact_text("val=secret123_prod_key"), "val=[REDACTED_SECRET]")

        client = OpenAICompatibleClient(
            base_url="http://127.0.0.1:9999/v1",
            model="test",
            api_key="opaque-provider-key-xyz",
        )
        self.assertNotIn(
            "opaque-provider-key-xyz",
            client._redactor.redact_text("echo opaque-provider-key-xyz"),
        )

        for secret_file in (".ENV", ".envrc", "server.pem", "tls.key", "id_rsa", ".netrc", ".aws/credentials"):
            with self.subTest(path=secret_file):
                self.assertTrue(_is_secret_env_file(Path(secret_file)))
        self.assertFalse(_is_secret_env_file(Path(".env.example")))

    def test_receipt_redacts_url_userinfo(self) -> None:
        rcpt = build_http_receipt(
            method="GET",
            url="http://admin:superpass@127.0.0.1:8080/api?token=abc123",
            status_code=200,
        )
        self.assertNotIn("superpass", rcpt.url)
        self.assertNotIn("abc123", rcpt.url)

    def test_workspace_secret_hygiene_and_onboarding_confinement(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            manager = LocalWorkspaceManager()
            ws = manager.init_workspace(root, project_id="sec-test", name="Sec Test")

            with self.assertRaises(ValueError):
                configure_workspace_source(
                    manager,
                    root,
                    source_id="sl",
                    layer="waf",
                    provider="safeline",
                    mode="online_readonly",
                    location="/tmp/outside-dir",
                )

            with self.assertRaises(ValueError):
                configure_workspace_source(
                    manager,
                    root,
                    source_id="sl2",
                    layer="waf",
                    provider="safeline",
                    mode="offline_snapshot",
                    location="snapshots/waf",
                    options={"ca_bundle": "/etc/passwd"},
                )

            bad_src = DataSourceConfig(
                source_id="sl-esc",
                layer=ControlLayer.WAF,
                provider="safeline",
                mode=ConnectorMode.ONLINE_READONLY,
                location="../outside",
            )
            with self.assertRaises(ValueError):
                _pull_live_source(ws, bad_src, {})

            verify_tls, _ = _resolve_tls_options(ws, {})
            self.assertTrue(verify_tls)

            report = validate_workspace_manifest(
                {
                    "project_id": "sec-test",
                    "sources": [
                        {
                            "source_id": "s1",
                            "layer": "code",
                            "provider": "local",
                            "location": "https://user:pass@example.com/repo.git",
                            "secret_env_keys": ["not-an-env-key"],
                        }
                    ],
                }
            )
            self.assertFalse(report.valid)

    def test_mcp_redacts_success_payload(self) -> None:
        server = WallfacerMcpServer()
        with mock.patch.object(
            server,
            "call_tool",
            return_value={"status": "ok", "debug": "Bearer supersecrettoken123"},
        ):
            resp = server.handle_message(
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "tools/call",
                    "params": {"name": "wallfacer_workspace_status", "arguments": {}},
                }
            )
        assert resp is not None
        self.assertNotIn("supersecrettoken123", resp["result"]["content"][0]["text"])
        self.assertNotIn("supersecrettoken123", resp["result"]["structuredContent"]["debug"])


if __name__ == "__main__":
    unittest.main()
