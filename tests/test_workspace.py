"""Unit tests for LocalWorkspaceManager, manifest persistence, and secret isolation."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from wallfacer.models import ConnectorMode, ConnectorStatus, ControlLayer, DataSourceConfig
from wallfacer.workspace import LocalWorkspaceManager, load_env_local


class WorkspaceManagerTests(unittest.TestCase):
    def test_init_load_register_and_check_sources(self) -> None:
        manager = LocalWorkspaceManager()
        with tempfile.TemporaryDirectory() as tmp:
            ws = manager.init_workspace(tmp, name="Demo App", project_id="demo-proj")
            root = Path(tmp)
            self.assertTrue((root / "wallfacer.yaml").is_file())
            self.assertTrue((root / ".env.local.example").is_file())
            self.assertTrue((root / "sources/waf").is_dir())
            self.assertIn(".env.local", (root / ".gitignore").read_text(encoding="utf-8"))

            waf_conf = root / "sources/waf/rules.conf"
            waf_conf.write_text("SecRuleEngine On\n", encoding="utf-8")

            src = DataSourceConfig(
                source_id="src-waf",
                layer=ControlLayer.WAF,
                provider="coraza",
                mode=ConnectorMode.OFFLINE_SNAPSHOT,
                location="sources/waf/rules.conf",
                secret_env_keys=("WAF_READONLY_TOKEN",),
            )
            manager.register_source(ws, src)

            reloaded = manager.load_workspace(tmp)
            self.assertEqual(reloaded.project_id, "demo-proj")
            self.assertEqual(len(reloaded.sources), 1)
            self.assertEqual(reloaded.sources[0].secret_env_keys, ("WAF_READONLY_TOKEN",))

            env_example = (root / ".env.local.example").read_text(encoding="utf-8")
            self.assertIn("WAF_READONLY_TOKEN=", env_example)

            statuses = manager.check_sources(reloaded)
            self.assertEqual(statuses["src-waf"], ConnectorStatus.CONNECTED)

    def test_rejects_plaintext_secrets_in_manifest_and_parses_env_local(self) -> None:
        manager = LocalWorkspaceManager()
        with tempfile.TemporaryDirectory() as tmp:
            ws = manager.init_workspace(tmp, name="Secret Guard", project_id="sec-proj")
            with self.assertRaises(ValueError):
                manager.register_source(
                    ws,
                    DataSourceConfig(
                        source_id="bad-1",
                        layer=ControlLayer.CLOUD,
                        provider="aws",
                        mode=ConnectorMode.ONLINE_READONLY,
                        secret_env_keys=("AKIAIOSFODNN7EXAMPLE-not-env-name",),
                    ),
                )

            with self.assertRaises(ValueError):
                manager.register_source(
                    ws,
                    DataSourceConfig(
                        source_id="bad-2",
                        layer=ControlLayer.CLOUD,
                        provider="aws",
                        options={"api_key": "plaintext-leak"},
                    ),
                )

            (Path(tmp) / ".env.local").write_text(
                "# comment\nAWS_ACCESS_KEY_ID='test_key_placeholder'\n",
                encoding="utf-8",
            )
            env_map = load_env_local(tmp)
            self.assertEqual(env_map["AWS_ACCESS_KEY_ID"], "test_key_placeholder")

            # Online source referencing missing env key fails health check cleanly
            manager.register_source(
                ws,
                DataSourceConfig(
                    source_id="cloud-online",
                    layer=ControlLayer.CLOUD,
                    provider="aws",
                    mode=ConnectorMode.ONLINE_READONLY,
                    secret_env_keys=("MISSING_CLOUD_KEY",),
                ),
            )
            statuses = manager.check_sources(ws)
            self.assertEqual(statuses["cloud-online"], ConnectorStatus.ERROR)


if __name__ == "__main__":
    unittest.main()
