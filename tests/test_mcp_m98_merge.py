"""Regression tests for the PR #98 / #100 merge resolution of `wallfacer_run_pipeline`.

PR #98 (`feat/m14-3-mcp-assume-breach-chokepoints`) rewrote the inline
`wallfacer_run_pipeline` body into the split `_handle_run_pipeline` handler,
which dropped the `use_llm` / `audit_code` / `collaborate` / `target` options
introduced by PR #100. The merged handler must keep both feature sets:

* from PR #100 - `target`, `use_llm`, `audit_code`, `collaborate`,
  `include_cves` / `min_cve_severity` and the caller-visible `warnings` list;
* from PR #98 - `assume_breach_node_id`, `include_crown_jewels`,
  `resume_run_id` / `save_run`, Choke Point ranking and asset coverage.
"""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from wallfacer.cli.mcp_server import WallfacerMcpServer
from wallfacer.graph import SecurityGraph
from wallfacer.service.pipeline import WorkspacePipelineService
from wallfacer.workspace import LocalWorkspaceManager

_TRIVY_FIXTURE: dict[str, object] = {
    "ArtifactName": "web:1.0",
    "Results": [
        {
            "Target": "requirements.txt",
            "Class": "lang-pkgs",
            "Type": "pip",
            "Vulnerabilities": [
                {
                    "VulnerabilityID": "CVE-2023-32681",
                    "PkgName": "requests",
                    "InstalledVersion": "2.28.0",
                    "FixedVersion": "2.31.0",
                    "Severity": "HIGH",
                }
            ],
        }
    ],
}


def _seed_workspace(root: Path) -> None:
    """Create a minimal workspace exposing one reachable HIGH-severity component CVE."""
    (root / "app.py").write_text("import requests\n", encoding="utf-8")
    (root / "requirements.txt").write_text("requests==2.28.0\n", encoding="utf-8")
    trivy_path = root / "sources" / "baseline" / "trivy.json"
    trivy_path.parent.mkdir(parents=True, exist_ok=True)
    trivy_path.write_text(json.dumps(_TRIVY_FIXTURE), encoding="utf-8")


def _container_node_id(root: Path) -> str:
    """Return the node id of the single seeded container workload."""
    manager = LocalWorkspaceManager()
    ws = manager.load_workspace(str(root))
    store = SecurityGraph()
    WorkspacePipelineService(manager).sync_and_align(ws, store)
    containers = [
        node.node_id
        for node in store.list_nodes(project_id=ws.project_id)
        if node.node_type.value == "container"
    ]
    assert containers, "expected the seeded workspace to expose a container node"
    return str(containers[0])


class MergedRunPipelineTests(unittest.TestCase):
    """The merged `_handle_run_pipeline` must serve both PR #98 and PR #100."""

    def _server(self, root: Path) -> WallfacerMcpServer:
        server = WallfacerMcpServer(allowed_roots=(root,))
        server.call_tool(
            "wallfacer_init_workspace",
            {"directory": str(root), "disabled_layers": ["waf", "edr", "cloud"]},
        )
        return server

    def test_target_anchor_survives_the_split_handler(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _seed_workspace(root)
            server = self._server(root)
            node_id = _container_node_id(root)
            res = server.call_tool(
                "wallfacer_run_pipeline",
                {"workspace": str(root), "target": node_id},
            )
            chain_ids = [str(c["chain_id"]) for c in res["chains"]]
            self.assertTrue(
                any(node_id in cid for cid in chain_ids),
                f"expected a target-anchored chain, got {chain_ids}",
            )

    def test_pr98_features_survive_the_split_handler(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _seed_workspace(root)
            server = self._server(root)
            node_id = _container_node_id(root)
            res = server.call_tool(
                "wallfacer_run_pipeline",
                {"workspace": str(root), "assume_breach_node_id": node_id},
            )
            self.assertIn("coverage", res)
            self.assertIn("choke_points", res)
            self.assertEqual(res["assume_breach_node_id"], node_id)
            chain_ids = [str(c["chain_id"]) for c in res["chains"]]
            self.assertTrue(
                any("assume-breach" in cid for cid in chain_ids),
                f"expected an assume-breach chain, got {chain_ids}",
            )

    def test_include_cves_is_forwarded_in_the_deduce_branch(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _seed_workspace(root)
            server = self._server(root)
            res = server.call_tool(
                "wallfacer_run_pipeline",
                {"workspace": str(root), "include_cves": True},
            )
            chain_ids = [str(c["chain_id"]) for c in res["chains"]]
            self.assertTrue(
                any("CVE-2023-32681" in cid for cid in chain_ids),
                f"expected a CVE chain, got {chain_ids}",
            )
            self.assertIn("coverage", res)

    def test_include_cves_is_forwarded_in_the_collaborate_branch(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _seed_workspace(root)
            server = self._server(root)
            res = server.call_tool(
                "wallfacer_run_pipeline",
                {"workspace": str(root), "collaborate": True, "include_cves": True},
            )
            chain_ids = [str(c["chain_id"]) for c in res["chains"]]
            self.assertTrue(
                any("CVE-2023-32681" in cid for cid in chain_ids),
                f"expected a CVE chain in the collaborate branch, got {chain_ids}",
            )
            self.assertIn("collaboration", res)


if __name__ == "__main__":  # pragma: no cover - manual execution helper
    unittest.main()
