"""Regression tests for Round 3 pstack CLI, service, and workspace fixes."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from wallfacer.cli.commands.agent import _load_gate_baseline_keys
from wallfacer.cli.mcp.orient import handle_get_review_queue
from wallfacer.cli.mcp.server import WallfacerMcpServer
from wallfacer.models import (
    AttackChain,
    ChainStatus,
    ControlLayer,
    DataSourceConfig,
    NodeType,
    Reachability,
    SecurityNode,
    WorkspaceConfig,
)
from wallfacer.service.diff_gate import evaluate_pr_gate
from wallfacer.service.review_queue import resolve_workspace_review_roots
from wallfacer.workspace.runs import _find_persisted_run_dir
from wallfacer.workspace.schema import validate_workspace_manifest


class PstackR3CliServiceWorkspaceTests(unittest.TestCase):
    def test_find_persisted_run_dir_rejects_symlink_escape(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp) / "ws"
            outside = Path(tmp) / "outside"
            (ws / "runs").mkdir(parents=True)
            outside.mkdir()
            (ws / "runs" / "r1").symlink_to(outside)
            self.assertIsNone(_find_persisted_run_dir(ws, "r1"))

    def test_resolve_workspace_review_roots_confines_to_workspace_root(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws_dir = Path(tmp) / "ws"
            outside = Path(tmp) / "outside"
            ws_dir.mkdir()
            outside.mkdir()
            ws = WorkspaceConfig(
                project_id="p",
                name="P",
                root_dir=str(ws_dir),
                repo_paths=(str(outside),),
                sources=[
                    DataSourceConfig(
                        source_id="src-bad",
                        layer=ControlLayer.CODE,
                        provider="code",
                        location="../outside",
                    )
                ],
            )
            roots = resolve_workspace_review_roots(ws_dir, ws)
            self.assertEqual(roots, [ws_dir.resolve()])

    def test_diff_gate_keeps_fileless_chains_as_new_when_unbaselined(self) -> None:
        chain = AttackChain(
            chain_id="p:iam:wildcard:1",
            target_node_id="iam:role:admin",
            path_node_ids=["net:public", "iam:role:admin"],
            project_id="p",
            status=ChainStatus.EXPLOITABLE,
            reachability=Reachability.REACHABLE,
        )
        report = evaluate_pr_gate([chain], changed_paths=["src/app.py"])
        self.assertFalse(report.passed)
        self.assertEqual([f.chain_id for f in report.new_findings], ["p:iam:wildcard:1"])
        self.assertEqual(report.excluded_findings, [])

    def test_manifest_schema_rejects_plaintext_in_env_ref_and_numeric_secret(self) -> None:
        raw = {
            "project_id": "demo",
            "name": "Demo",
            "sources": [
                {
                    "source_id": "src-code",
                    "layer": "code",
                    "provider": "code",
                    "location": "repos/app",
                    "options": {"password_env": "MyP@ssw0rd!", "api_token": 123456},
                }
            ],
        }
        val = validate_workspace_manifest(raw)
        self.assertFalse(val.valid)
        fields = {i.field_path for i in val.issues if i.severity == "error"}
        self.assertTrue(any("password_env" in f for f in fields), fields)
        self.assertTrue(any("api_token" in f for f in fields), fields)

    def test_gate_baseline_missing_file_raises(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(FileNotFoundError):
                _load_gate_baseline_keys(str(Path(tmp) / "missing.json"))

    def test_review_queue_surfaces_malformed_manifest_instead_of_swallowing(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            (ws / "wallfacer.yaml").write_text("project_id: [\ninvalid", encoding="utf-8")
            server = WallfacerMcpServer(allowed_roots=(ws,))
            with self.assertRaises(ValueError):
                handle_get_review_queue(server, {"workspace": str(ws)})

    def test_review_queue_still_loads_without_manifest(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            (ws / "sources" / "waf").mkdir(parents=True)
            server = WallfacerMcpServer(allowed_roots=(ws,))
            out = handle_get_review_queue(server, {"workspace": str(ws)})
            self.assertEqual(out["project_id"], "default")
            _ = json.dumps(out)
            _ = SecurityNode(
                node_id="n", node_type=NodeType.CODE_SINK, layer=ControlLayer.CODE, name="n"
            )


if __name__ == "__main__":
    unittest.main()
