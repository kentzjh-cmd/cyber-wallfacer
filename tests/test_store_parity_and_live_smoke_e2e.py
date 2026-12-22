"""Cross-backend (Memory vs. Neo4j) parity E2E and env-gated live-range smoke E2E.

1. ``test_memory_vs_neo4j_pipeline_and_dashboard_parity`` (enabled when ``NEO4J_URI``
   is set, including the ``neo4j-integration`` CI job): runs the exact same workspace
   through both ``--store memory`` and ``--store neo4j`` and verifies identical graph
   counts, deduced chains, choke points, and read-only Dashboard API responses.
2. ``test_live_java_range_smoke_e2e`` (enabled when ``WALLFACER_LIVE_E2E=1``):
   performs a fast, 0-Token live-sandbox smoke check against ``examples/java-lab``
   over the active SSH tunnel, asserting WAF/target reachability, sandbox-confirmed
   verdicts, and content-addressed HTTP receipts.
"""

from __future__ import annotations

import io
import json
import os
import shutil
import ssl
import tempfile
import threading
import unittest
import urllib.request
import uuid
from contextlib import redirect_stdout
from pathlib import Path
from typing import Any

from wallfacer.cli.app import main as cli_main
from wallfacer.graph import Neo4jGraphStore, SecurityGraph
from wallfacer.models import (
    AttackChain,
    ControlGate,
    ControlLayer,
    ExploitHypothesis,
    GateVerdict,
    KillChainStage,
)
from wallfacer.sandbox import build_workspace_sandbox, load_probe_profile
from wallfacer.web import WebServerConfig, create_workbench_server
from wallfacer.workspace import LocalWorkspaceManager, list_persisted_runs

REPO_ROOT = Path(__file__).resolve().parents[1]


def _http_get_json(url: str, *, headers: dict[str, str] | None = None) -> tuple[int, dict[str, Any]]:
    req = urllib.request.Request(url, headers=headers or {}, method="GET")  # noqa: S310
    with urllib.request.urlopen(req, timeout=10) as resp:  # noqa: S310
        return resp.status, json.loads(resp.read().decode("utf-8"))


def _run_cli_json(argv: list[str]) -> dict[str, Any]:
    buf = io.StringIO()
    with redirect_stdout(buf):
        rc = cli_main(argv)
    if rc != 0:
        raise AssertionError(f"CLI exited with {rc} for {argv}: {buf.getvalue()[:400]}")
    return json.loads(buf.getvalue())


def _canonical_chain_signatures(chains: list[dict[str, Any]]) -> list[tuple[str, str, str, str]]:
    sigs = [
        (
            str(c.get("target_node_id") or ""),
            str(c.get("status") or ""),
            str(c.get("broken_stage") or ""),
            str(c.get("impact_level") or ""),
        )
        for c in chains
    ]
    return sorted(sigs)


@unittest.skipUnless(os.environ.get("NEO4J_URI"), "NEO4J_URI not set")
class MemoryVsNeo4jParityE2ETests(unittest.TestCase):
    """Verify 100% behavioral parity between ``--store memory`` and ``--store neo4j``."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp_root = Path(self._tmp.name)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _prepare_isolated_orders_workspace(self, project_id: str, dirname: str) -> Path:
        dst = self.tmp_root / dirname
        shutil.copytree(
            REPO_ROOT / "examples" / "orders-benchmark",
            dst,
            ignore=shutil.ignore_patterns("runs", ".env.local", ".lab"),
        )
        manifest_path = dst / "wallfacer.yaml"
        raw = manifest_path.read_text(encoding="utf-8")
        manifest_path.write_text(
            raw.replace("project_id: orders-benchmark", f"project_id: {project_id}", 1),
            encoding="utf-8",
        )
        return dst

    def test_memory_vs_neo4j_pipeline_and_dashboard_parity(self) -> None:
        project_id = f"e2e-parity-{uuid.uuid4().hex[:8]}"
        mem_dir = self._prepare_isolated_orders_workspace(project_id, "ws-memory")
        neo_dir = self._prepare_isolated_orders_workspace(project_id, "ws-neo4j")

        neo_store = Neo4jGraphStore.from_env(verify_connectivity=True)
        try:
            neo_store.ensure_constraints()
            mem_report = _run_cli_json(
                [
                    "run",
                    "--workspace",
                    str(mem_dir),
                    "--store",
                    "memory",
                    "--verify",
                    "--close",
                    "--save-run",
                    "--format",
                    "json",
                ]
            )
            neo_report = _run_cli_json(
                [
                    "run",
                    "--workspace",
                    str(neo_dir),
                    "--store",
                    "neo4j",
                    "--verify",
                    "--close",
                    "--save-run",
                    "--format",
                    "json",
                ]
            )

            # 1. Graph and status count parity
            self.assertEqual(
                mem_report["workspace"]["node_count"],
                neo_report["workspace"]["node_count"],
            )
            self.assertEqual(
                mem_report["workspace"]["edge_count"],
                neo_report["workspace"]["edge_count"],
            )
            self.assertEqual(
                mem_report["workspace"]["unaligned_node_ids"],
                neo_report["workspace"]["unaligned_node_ids"],
            )
            self.assertEqual(
                mem_report["workspace"]["chain_counts_by_status"],
                neo_report["workspace"]["chain_counts_by_status"],
            )

            # 2. Chain verdict parity
            self.assertEqual(
                _canonical_chain_signatures(mem_report.get("chains") or []),
                _canonical_chain_signatures(neo_report.get("chains") or []),
            )

            # 3. Read-only Dashboard API parity on persisted runs from both backends
            mem_run_id = str(list_persisted_runs(mem_dir)[0]["run_id"])
            neo_run_id = str(list_persisted_runs(neo_dir)[0]["run_id"])
            for ws_path, rid, expected_chains in (
                (mem_dir, mem_run_id, mem_report.get("chains") or []),
                (neo_dir, neo_run_id, neo_report.get("chains") or []),
            ):
                server = create_workbench_server(
                    [str(ws_path)],
                    config=WebServerConfig(host="127.0.0.1", port=0, open_browser=False, read_only=True),
                )
                port = server.server_address[1]
                thread = threading.Thread(target=server.serve_forever, daemon=True)
                thread.start()
                try:
                    base = f"http://127.0.0.1:{port}"
                    headers = {"Origin": base}
                    code, detail = _http_get_json(
                        f"{base}/api/workspaces/{project_id}/runs/{rid}",
                        headers=headers,
                    )
                    self.assertEqual(code, 200)
                    self.assertEqual(
                        _canonical_chain_signatures(detail.get("chains") or []),
                        _canonical_chain_signatures(expected_chains),
                    )
                    code, cp = _http_get_json(
                        f"{base}/api/workspaces/{project_id}/choke-points?run_id={rid}&top_n=5",
                        headers=headers,
                    )
                    self.assertEqual(code, 200)
                    self.assertEqual(cp["total_chains"], len(expected_chains))
                finally:
                    server.shutdown()
                    server.server_close()
        finally:
            try:
                neo_store.clear_project(project_id)
            finally:
                neo_store.close()


@unittest.skipUnless(
    os.environ.get("WALLFACER_LIVE_E2E") == "1",
    "Set WALLFACER_LIVE_E2E=1 with active lab tunnel to run live-range smoke E2E",
)
class LiveJavaRangeSmokeE2ETests(unittest.TestCase):
    """Env-gated 0-Token live-sandbox smoke check against ``examples/java-lab``."""

    def test_live_java_range_smoke_e2e(self) -> None:
        java_dir = REPO_ROOT / "examples" / "java-lab"
        self.assertTrue((java_dir / "wallfacer.yaml").is_file())

        # Quick tunnel pre-check so failures diagnose transport vs. platform cleanly.
        profile = load_probe_profile(java_dir / "probes" / "java-lab.probes.json")
        waf_base = str(profile.waf_base_url or "").rstrip("/")
        self.assertTrue(waf_base, "java-lab probe profile missing waf_base_url")
        ctx = ssl._create_unverified_context() if waf_base.startswith("https://") else None  # noqa: S323
        with urllib.request.urlopen(f"{waf_base}/captchaImage", timeout=8, context=ctx) as resp:  # noqa: S310
            self.assertEqual(resp.status, 200)

        report = _run_cli_json(
            [
                "run",
                "--workspace",
                str(java_dir),
                "--verify",
                "--sandbox",
                "live",
                "--save-run",
                "--format",
                "json",
            ]
        )
        self.assertEqual(report["workspace"]["project_id"], "java-lab")
        self.assertEqual(report["workspace"]["unaligned_node_ids"], [])
        self.assertGreaterEqual(len(report.get("chains") or []), 1)

        latest_run = list_persisted_runs(java_dir)[0]
        self.assertEqual((latest_run.get("telemetry") or {}).get("sandbox_backend"), "live")

        # Execute one real 0-Token read-only live probe through the workspace's
        # AuthSessionProvider + WAF + Direct tunnel and verify HTTP receipt capture.
        ws = LocalWorkspaceManager().load_workspace(str(java_dir))
        with tempfile.TemporaryDirectory() as receipt_tmp:
            receipts_dir = Path(receipt_tmp) / "receipts"
            sandbox = build_workspace_sandbox(
                SecurityGraph(),
                ws,
                "live",
                receipt_dir=receipts_dir,
            )
            smoke_chain = AttackChain(
                chain_id="java-lab:smoke-live-readonly",
                project_id=ws.project_id,
                target_node_id="sink:smoke-test-user",
                path_node_ids=["ep:get:/test/user/{userId}", "sink:smoke-test-user"],
                gates=[
                    ControlGate(
                        gate_id="gate-p3-waf",
                        priority=3,
                        layer=ControlLayer.WAF,
                        stage=KillChainStage.WAF_BYPASS,
                        node_id="waf-ruoyi",
                        description="Live smoke WAF gate",
                        verdict=GateVerdict.UNKNOWN,
                    )
                ],
                exploit_hypothesis=ExploitHypothesis(
                    vuln_type="IDOR",
                    vector="path:userId",
                    entry_point="/test/user/{userId}",
                    minimal_payload="1",
                ),
            )
            replay = sandbox.replay_chain(smoke_chain)
            self.assertTrue(replay.probe_executed, f"Live smoke probe did not execute: {replay}")
            self.assertGreaterEqual(len(replay.evidences), 1)
            self.assertTrue(receipts_dir.is_dir())
            self.assertGreaterEqual(len(list(receipts_dir.glob("*.json"))), 1)


if __name__ == "__main__":
    unittest.main()
