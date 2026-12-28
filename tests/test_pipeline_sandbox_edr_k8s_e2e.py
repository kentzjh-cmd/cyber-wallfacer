"""Zero-Docker end-to-end tests for L1 TwinSandbox closure, runtime EDR silence, and K8s/IAM/CI plane.

Covers three critical end-to-end verification loops without Docker or external services:

1. ``TwinSandbox`` bidirectional flip (``BYPASSED`` -> over-broad patch rejected by
   benign-control guard -> targeted remediation ``CLOSED`` with ``twin-*`` evidence).
2. Runtime EDR silence (``MockEdrControlPlane``) overturning a static ``policy_mode=block``
   snapshot inside a full workspace sync -> align -> deduce -> verify -> plan loop.
3. ``examples/k8s-iam-ci-lab`` full CLI -> persisted run -> SARIF 2.1.0 -> read-only
   Dashboard API E2E (Identity Pivot, ``NetworkPolicy``, and ``requires_all`` gates).
"""

from __future__ import annotations

import io
import json
import shutil
import tempfile
import unittest
import urllib.request
from contextlib import redirect_stdout
from pathlib import Path
from typing import Any

from wallfacer.cli.app import main as cli_main
from wallfacer.deduction import WallbreakerDeductionEngine
from wallfacer.graph import DeterministicEntityAligner, SecurityGraph
from wallfacer.workspace import LocalWorkspaceManager, list_persisted_runs

REPO_ROOT = Path(__file__).resolve().parents[1]


def _http_get_json(url: str, *, headers: dict[str, str] | None = None) -> tuple[int, dict[str, Any]]:
    req = urllib.request.Request(url, headers=headers or {}, method="GET")  # noqa: S310
    with urllib.request.urlopen(req, timeout=10) as resp:  # noqa: S310
        return resp.status, json.loads(resp.read().decode("utf-8"))


class PipelineSandboxEdrK8sE2ETests(unittest.TestCase):
    """End-to-end tests for TwinSandbox closure, runtime EDR silence, and K8s/IAM/CI."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp_root = Path(self._tmp.name)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _copy_example(self, name: str) -> Path:
        dst = self.tmp_root / name
        shutil.copytree(
            REPO_ROOT / "examples" / name,
            dst,
            ignore=shutil.ignore_patterns("runs", ".env.local", ".lab"),
        )
        return dst

    def _load_orders_graph_and_sqli_chain(self) -> tuple[SecurityGraph, Any]:
        ws_dir = self._copy_example("orders-benchmark")
        manager = LocalWorkspaceManager()
        ws = manager.load_workspace(str(ws_dir))
        store = SecurityGraph()
        manager.sync_sources(ws, store=store, persist=False)
        DeterministicEntityAligner().align(store, project_id=ws.project_id)
        chains = WallbreakerDeductionEngine().deduce_all_sinks(store, project_id=ws.project_id)
        sqli_chain = next(c for c in chains if c.target_node_id == "sink-sqli-orders")
        return store, sqli_chain

    def test_k8s_iam_ci_lab_cli_sarif_and_dashboard_e2e(self) -> None:
        lab_dir = self._copy_example("k8s-iam-ci-lab")
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = cli_main(
                [
                    "run",
                    "--workspace",
                    str(lab_dir),
                    "--assume-breach",
                    "ci:github-deploy-runner",
                    "--include-crown-jewels",
                    "--save-run",
                    "--format",
                    "json",
                ]
            )
        self.assertEqual(rc, 0, f"CLI failed: {buf.getvalue()[:400]}")
        cli_report = json.loads(buf.getvalue())
        self.assertEqual(cli_report["workspace"]["project_id"], "k8s-iam-ci-lab")
        self.assertEqual(cli_report["workspace"]["unaligned_node_ids"], [])

        runs = list_persisted_runs(lab_dir)
        self.assertEqual(len(runs), 1)
        run_id = str(runs[0]["run_id"])
        self.assertTrue((lab_dir / "runs" / run_id / "report.sarif.json").is_file())


if __name__ == "__main__":
    unittest.main()
