"""Unit tests for LocalWorkspaceManager, manifest persistence, and secret isolation."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from wallfacer.models import ConnectorMode, ConnectorStatus, ControlLayer, DataSourceConfig
from wallfacer.workspace import (
    CHECKPOINT_SCHEMA_VERSION,
    LocalWorkspaceManager,
    RunCheckpointStore,
    list_persisted_runs,
    load_env_local,
    load_persisted_run,
    load_run_checkpoint,
)
from wallfacer.workspace.runs import save_run_audit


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


class RunAuditTraversalGuardTests(unittest.TestCase):
    """Regression tests for this domain."""

    def test_save_run_audit_rejects_traversal_run_id(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            mgr = LocalWorkspaceManager()
            cfg = mgr.init_workspace(tmp, "p-run", "p-run")
            status = mgr.sync_sources(cfg, persist=False)
            with self.assertRaises(ValueError):
                save_run_audit(tmp, status, [], run_id="../escape")


class CheckpointStoreRoundTripTests(unittest.TestCase):
    """Regression tests for this domain."""

    def test_checkpoint_store_roundtrip_inheritance_and_redaction(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws_root = Path(tmp)
            store = RunCheckpointStore(
                ws_root,
                run_id="run-1",
                project_id="proj-a",
            )
            store.mark_batch_failed(
                "audit",
                "proj-a:code-audit:batch-2",
                "quota failed with Bearer sk-secret-token-1234567890",
            )
            store.mark_batch_completed("audit", "proj-a:code-audit:batch-1", "fp-batch-1")
            store.mark_stage_completed(
                "recon",
                fingerprint="fp-recon",
                detail="Recon done",
                meta={"used_llm": True, "edges": 5},
            )

            loaded = load_run_checkpoint(ws_root, "run-1")
            self.assertIsNotNone(loaded)
            assert loaded is not None
            self.assertEqual(loaded["schema_version"], CHECKPOINT_SCHEMA_VERSION)
            self.assertEqual(
                loaded["completed_batches"]["audit"]["proj-a:code-audit:batch-1"],
                "fp-batch-1",
            )
            self.assertIn("recon", loaded["completed_stages"])
            self.assertNotIn(
                "sk-secret-token-1234567890",
                loaded["failed_batches"]["audit"]["proj-a:code-audit:batch-2"],
            )

            resumed = RunCheckpointStore(
                ws_root,
                run_id="run-2",
                project_id="proj-a",
                resumed_from_run_id="run-1",
                inherited=loaded,
            )
            resumed.mark_batch_completed("audit", "proj-a:code-audit:batch-2", "fp-batch-2")
            loaded_2 = load_run_checkpoint(ws_root, "run-2")
            assert loaded_2 is not None
            self.assertEqual(loaded_2["resumed_from_run_id"], "run-1")
            self.assertEqual(
                set(loaded_2["completed_batches"]["audit"].keys()),
                {"proj-a:code-audit:batch-1", "proj-a:code-audit:batch-2"},
            )
            self.assertIn("recon", loaded_2["completed_stages"])

            (ws_root / "runs" / "run-2" / "progress.json").write_text(
                json.dumps({"run_id": "run-2", "project_id": "proj-a", "status": "running"}),
                encoding="utf-8",
            )
            listed = list_persisted_runs(ws_root)
            rec = next(item for item in listed if item["run_id"] == "run-2")
            self.assertTrue(rec["has_checkpoint"])
            self.assertEqual(rec["checkpoint"]["completed_stages"], ["recon"])
            full = load_persisted_run(ws_root, "run-2")
            self.assertEqual(full["checkpoint"]["resumed_from_run_id"], "run-1")


if __name__ == "__main__":
    unittest.main()
