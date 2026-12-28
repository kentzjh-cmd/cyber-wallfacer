"""Unit tests for dynamic workspace auto-discovery and ``wallfacer workspace init --auto``."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from wallfacer.cli.app import main as cli_main
from wallfacer.models import ConnectorMode, ControlLayer, DataSourceConfig
from wallfacer.workspace import LocalWorkspaceManager, discover_workspace


class WorkspaceDiscoveryTests(unittest.TestCase):
    def test_discover_workspace_detects_five_layers_and_live_options_without_secrets(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir) / "my-blue-app"
            (root / "repos" / "api").mkdir(parents=True)
            (root / "repos" / "api" / "package.json").write_text('{"name":"api"}', encoding="utf-8")
            (root / "sources" / "code").mkdir(parents=True)
            (root / "sources" / "code" / "semgrep.sarif.json").write_text('{"runs":[]}', encoding="utf-8")
            (root / "sources" / "waf").mkdir(parents=True)
            (root / "sources" / "waf" / "crs.conf").write_text(
                'SecRule ARGS "@detectSQLi" "id:1,deny"',
                encoding="utf-8",
            )
            (root / "sources" / "baseline").mkdir(parents=True)
            (root / "sources" / "baseline" / "trivy.json").write_text('{"Results":[]}', encoding="utf-8")
            (root / "sources" / "cloud").mkdir(parents=True)
            (root / "sources" / "cloud" / "infra.json").write_text(
                json.dumps({"resources": [], "ingresses": []}),
                encoding="utf-8",
            )

            ws = discover_workspace(
                root,
                waf_url="http://127.0.0.1:8080",
                target_url="http://127.0.0.1:18080",
                waf_host_header="app.local",
                edr_url="https://127.0.0.1:55000",
                edr_indexer_url="https://127.0.0.1:9200",
            )
            self.assertEqual(ws.project_id, "my-blue-app")
            self.assertEqual(ws.repo_paths, ["repos/api"])
            layers = {s.layer for s in ws.sources}
            self.assertEqual(
                layers,
                {
                    ControlLayer.CODE,
                    ControlLayer.WAF,
                    ControlLayer.HOST,
                    ControlLayer.CLOUD,
                    ControlLayer.EDR,
                },
            )
            edr_src = next(s for s in ws.sources if s.layer == ControlLayer.EDR)
            self.assertEqual(edr_src.secret_env_keys, ("WAZUH_API_PASSWORD",))
            self.assertEqual(ws.verification.sandbox, "live")
            self.assertTrue(ws.verification.options["allow_synthesis"])
            self.assertEqual(ws.verification.options["waf_base_url"], "http://127.0.0.1:8080")
            self.assertEqual(ws.verification.options["target_base_url"], "http://127.0.0.1:18080")
            self.assertEqual(ws.verification.options["waf_host_header"], "app.local")
            self.assertEqual(ws.verification.options["edr_indexer_url"], "https://127.0.0.1:9200")

    def test_cli_workspace_init_auto_writes_reloadable_manifest(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir) / "auto-proj"
            (root / "src").mkdir(parents=True)
            (root / "pyproject.toml").write_text('[project]\nname="auto"\n', encoding="utf-8")
            (root / "rules.conf").write_text('SecRule ARGS "@rx test" "id:10,deny"', encoding="utf-8")

            rc = cli_main(
                [
                    "workspace",
                    "init",
                    str(root),
                    "--auto",
                    "--waf-url",
                    "http://127.0.0.1:8080",
                    "--target-url",
                    "http://127.0.0.1:18080",
                ]
            )
            self.assertEqual(rc, 0)
            loaded = LocalWorkspaceManager().load_workspace(str(root))
            self.assertEqual(loaded.project_id, "auto-proj")
            self.assertEqual(loaded.verification.sandbox, "live")
            manifest_text = (root / "wallfacer.yaml").read_text(encoding="utf-8")
            self.assertNotIn("password", manifest_text.lower())

    def test_cli_workspace_init_without_auto_still_requires_name_and_project_id(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            rc = cli_main(["workspace", "init", str(Path(tmpdir) / "x")])
            self.assertEqual(rc, 2)


class WorkspaceSourceLocationTests(unittest.TestCase):
    """Regression tests for this domain."""

    def test_workspace_manager_preserves_url_source_locations(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            mgr = LocalWorkspaceManager()
            ws = mgr.init_workspace(tmp, "url-test", project_id="p-url")
            src = DataSourceConfig(
                source_id="sl-live",
                layer=ControlLayer.WAF,
                provider="safeline",
                mode=ConnectorMode.ONLINE_READONLY,
                location="https://waf.internal:9443",
            )
            resolved = mgr._resolve_source_config(ws, src)
            self.assertEqual(resolved.location, "https://waf.internal:9443")


if __name__ == "__main__":
    unittest.main()
