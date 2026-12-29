"""Unit tests for the ``wallfacer.collectors`` entry_points plugin boundary (N7-4)."""

from __future__ import annotations

import io
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from wallfacer.cli.app import main as cli_main
from wallfacer.collectors import CollectorHealth, ConnectorSpec, default_connector_registry
from wallfacer.collectors.registry import PLUGIN_ENTRY_POINT_GROUP
from wallfacer.graph import SecurityGraph
from wallfacer.models import (
    ConnectorMode,
    ControlLayer,
    DataSourceConfig,
    NodeType,
    SecurityNode,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
SAMPLE_PLUGIN_DIR = REPO_ROOT / "examples" / "plugins" / "sample-offline-adapter"


def _fake_ep(name: str, factory: object) -> SimpleNamespace:
    return SimpleNamespace(name=name, load=lambda: factory)


class CollectorPluginBoundaryTests(unittest.TestCase):
    def test_sample_offline_plugin_discovered_and_syncs_via_catalog_and_graph(self) -> None:
        if str(SAMPLE_PLUGIN_DIR) not in sys.path:
            sys.path.insert(0, str(SAMPLE_PLUGIN_DIR))
        import sample_offline_adapter

        ep = _fake_ep("sample-offline", sample_offline_adapter.register)
        with patch(
            "wallfacer.collectors.registry.importlib.metadata.entry_points",
            return_value=[ep],
        ) as mock_eps:
            reg = default_connector_registry(load_plugins=True)
            mock_eps.assert_called_once_with(group=PLUGIN_ENTRY_POINT_GROUP)
            col = reg.resolve(ControlLayer.CLOUD, "sample-offline")
            self.assertIsInstance(col, sample_offline_adapter.SampleOfflineCollector)

            # Verify CLI source catalog introspects the plugin.
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = cli_main(["source", "catalog", "--layer", "cloud"])
            self.assertEqual(rc, 0)
            self.assertIn("sample-offline", buf.getvalue())

            # Verify sync into SecurityGraph.
            with tempfile.TemporaryDirectory() as tmp:
                inv = Path(tmp) / "assets.json"
                inv.write_text(
                    json.dumps({"assets": [{"id": "asset-1", "name": "Demo Asset"}]}),
                    encoding="utf-8",
                )
                cfg = DataSourceConfig(
                    source_id="src-sample",
                    layer=ControlLayer.CLOUD,
                    provider="sample-offline",
                    location=str(inv),
                    mode=ConnectorMode.OFFLINE_SNAPSHOT,
                )
                self.assertTrue(col.health_check(cfg).ok)
                nodes, _edges = col.collect(cfg, project_id="proj-plugin")
                store = SecurityGraph()
                for n in nodes:
                    store.upsert_node(n)
                self.assertIsNotNone(store.get_node("sample:asset-1", project_id="proj-plugin"))

    def test_load_plugins_false_isolates_builtin_registry(self) -> None:
        with patch("wallfacer.collectors.registry.importlib.metadata.entry_points") as mock_eps:
            reg = default_connector_registry(load_plugins=False)
            mock_eps.assert_not_called()
            self.assertNotIn("sample-offline", {s.provider for s in reg.list_specs()})

    def test_rejects_wildcard_and_builtin_override_and_plaintext_secret(self) -> None:
        class DummyCollector:
            layer = ControlLayer.CLOUD
            secret_env_keys: tuple[str, ...] = ()

            def health_check(self, config: DataSourceConfig) -> CollectorHealth:
                return CollectorHealth(config.source_id, True, "ok", ConnectorMode.OFFLINE_SNAPSHOT)

            def collect(
                self, config: DataSourceConfig, project_id: str = "default"
            ) -> tuple[list[SecurityNode], list[object]]:
                return [
                    SecurityNode(
                        node_id="x",
                        node_type=NodeType.CLOUD_RESOURCE,
                        layer=ControlLayer.CLOUD,
                        name="x",
                        project_id=project_id,
                    )
                ], []

        class BadEnvKeyCollector(DummyCollector):
            secret_env_keys = ("not-valid-key",)

        bad_eps = [
            _fake_ep(
                "wildcard",
                lambda: (
                    DummyCollector(),
                    ConnectorSpec(layer=ControlLayer.CLOUD, provider="*", description="bad"),
                ),
            ),
            _fake_ep(
                "override-builtin",
                lambda: (
                    DummyCollector(),
                    ConnectorSpec(layer=ControlLayer.CLOUD, provider="iac_ir", description="bad"),
                ),
            ),
            _fake_ep(
                "plaintext-secret",
                lambda: (
                    DummyCollector(),
                    ConnectorSpec(
                        layer=ControlLayer.CLOUD,
                        provider="leaky-vendor",
                        description="Uses Bearer super-secret-token-value",
                    ),
                ),
            ),
            _fake_ep(
                "bad-env-key",
                lambda: (
                    BadEnvKeyCollector(),
                    ConnectorSpec(
                        layer=ControlLayer.CLOUD,
                        provider="bad-env-vendor",
                        description="Invalid env key",
                    ),
                ),
            ),
        ]
        with patch(
            "wallfacer.collectors.registry.importlib.metadata.entry_points",
            return_value=bad_eps,
        ):
            reg = default_connector_registry(load_plugins=True)
            providers = {s.provider for s in reg.list_specs(ControlLayer.CLOUD)}
            self.assertNotIn("leaky-vendor", providers)
            self.assertNotIn("bad-env-vendor", providers)
            # Built-in iac_ir must remain the real EvaluatedIacCollector.
            self.assertNotIsInstance(reg.resolve(ControlLayer.CLOUD, "iac_ir"), DummyCollector)
            self.assertNotIsInstance(reg.resolve(ControlLayer.CLOUD, "*"), DummyCollector)


if __name__ == "__main__":
    unittest.main()
