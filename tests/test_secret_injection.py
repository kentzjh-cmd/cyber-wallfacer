"""Unit tests for the secret injection paths of the platform.

Two generic capabilities are covered:

* a verification environment may declare the secret environment of its target
  by variable name only; the values are resolved from the workspace
  .env.local and handed to docker through a 0600 env file, so they never
  appear in a process argument or in an error message,
* a probe profile may refer to a secret by name; the value is resolved when
  the profile is loaded and masked from every evidence artefact.
"""

from __future__ import annotations

import json
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path

from wallfacer.cli.commands.source import pull_live_source, resolve_tls_options
from wallfacer.graph import SecurityGraph
from wallfacer.models import (
    ConnectorMode,
    ControlLayer,
    DataSourceConfig,
    LabEnvironmentRef,
    VerificationConfig,
)
from wallfacer.sandbox.live import LiveHttpSandbox, load_probe_profile
from wallfacer.service.onboarding import configure_workspace_source
from wallfacer.workspace.manager import LocalWorkspaceManager, load_env_local
from wallfacer.workspace.schema import validate_workspace_manifest

_SECRET_VALUE = "s3cr3t-value-do-not-leak"


def _probe_document() -> dict:
    """Return a probe profile that refers to one secret in every carrier."""
    return {
        "profile_id": "secret-probe",
        "waf": {"base_url": "http://127.0.0.1:8081"},
        "direct": {"base_url": "http://127.0.0.1:18081"},
        "probes": [
            {
                "probe_id": "signed-request",
                "vuln_type": "SSRF",
                "entry_point": "/image",
                "method": "GET",
                "params": {"url": "http://target:8888/icon.svg", "h": "${TOKEN}"},
                "headers": {"X-Signature": "${TOKEN}"},
                "body": "signature=${TOKEN}",
                "sink": {"type": "body_regex", "value": "<svg"},
            }
        ],
    }


class ProbeSecretInterpolationTests(unittest.TestCase):
    """A probe refers to a secret by name and the value stays out of sight."""

    def _write_profile(self, tmp: str) -> Path:
        path = Path(tmp) / "probes.json"
        path.write_text(json.dumps(_probe_document()), encoding="utf-8")
        return path

    def test_placeholders_are_resolved_in_every_carrier(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            profile = load_probe_profile(
                self._write_profile(tmp),
                secrets={"TOKEN": "deadbeef"},
            )
            probe = profile.probes[0]
            self.assertEqual(probe.params["h"], "deadbeef")
            self.assertEqual(probe.headers["X-Signature"], "deadbeef")
            self.assertEqual(probe.body, "signature=deadbeef")
            self.assertEqual(profile.secret_values, ("deadbeef",))

    def test_unknown_secret_is_reported_with_probe_and_variable(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(ValueError) as ctx:
                load_probe_profile(self._write_profile(tmp), secrets={})
            message = str(ctx.exception)
            self.assertIn("signed-request", message)
            self.assertIn("TOKEN", message)

    def test_resolved_secret_is_masked_in_evidence(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            profile = load_probe_profile(
                self._write_profile(tmp),
                secrets={"TOKEN": "deadbeef"},
            )
            sandbox = LiveHttpSandbox(SecurityGraph(), profile=profile)
            redacted = sandbox._redactor.redact_text(
                "http://127.0.0.1:8081/image?url=http://target/icon.svg&h=deadbeef"
            )
            self.assertNotIn("deadbeef", redacted)
            self.assertIn("[REDACTED_SECRET]", redacted)


class WorkspaceSecretEnvExportTests(unittest.TestCase):
    """Regression tests for this domain."""

    def test_workspace_nested_secret_env_export_scoped_stale_and_manifest_preservation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / ".env.local").write_text('export API_KEY="stub-secret-aaa"\n', encoding="utf-8")
            self.assertEqual(load_env_local(root), {"API_KEY": "stub-secret-aaa"})

            mgr = LocalWorkspaceManager()
            cfg = mgr.init_workspace(root, "ws-b3", "ws-b3")
            cfg.verification = VerificationConfig(
                sandbox="live",
                options={"custom_flag": True},
                environment=LabEnvironmentRef(template="tpl.yaml", state_dir="/tmp/state"),
            )
            cfg.sources.append(
                DataSourceConfig(
                    source_id="src-bad",
                    layer=ControlLayer.CLOUD,
                    provider="aws",
                    location=str(root),
                    options={"nested": {"aws_secret_access_key": "stub-secret-aaa"}},
                )
            )
            with self.assertRaises(ValueError):
                mgr._save_manifest(cfg)

            cfg.sources.pop()
            src_a = DataSourceConfig(
                source_id="waf-a",
                layer=ControlLayer.WAF,
                provider="waf_json",
                location=str(root / "a.json"),
            )
            src_b = DataSourceConfig(
                source_id="waf-b",
                layer=ControlLayer.WAF,
                provider="waf_json",
                location=str(root / "b.json"),
            )
            (root / "a.json").write_text(
                json.dumps({"policy_id": "waf:a", "mode": "block"}), encoding="utf-8"
            )
            (root / "b.json").write_text(
                json.dumps({"policy_id": "waf:b", "mode": "block"}), encoding="utf-8"
            )
            cfg.sources.extend([src_a, src_b])
            mgr._save_manifest(cfg)

            reloaded = mgr.load_workspace(root)
            self.assertEqual(reloaded.verification.options, {"custom_flag": True})
            self.assertEqual(reloaded.verification.environment.state_dir, "/tmp/state")

            store = SecurityGraph()
            mgr.sync_sources(reloaded, store=store, persist=False)
            (root / "a.json").write_text(
                json.dumps({"policy_id": "waf:a2", "mode": "block"}), encoding="utf-8"
            )
            only_a = replace(reloaded, sources=[src_a])
            mgr.sync_sources(only_a, store=store, persist=False)
            node_a = store.get_node("waf:a", project_id="ws-b3")
            node_b = store.get_node("waf:b", project_id="ws-b3")
            assert node_a is not None and node_b is not None
            self.assertTrue(node_a.attributes.get("stale_snapshot"))
            self.assertFalse(node_b.attributes.get("stale_snapshot"))


class WorkspaceSecretHygieneTests(unittest.TestCase):
    """Regression tests for this domain."""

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
                pull_live_source(ws, bad_src, {})

            verify_tls, _ = resolve_tls_options(ws, {})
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


if __name__ == "__main__":
    unittest.main()
