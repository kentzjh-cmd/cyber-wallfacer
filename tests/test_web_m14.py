"""M14-4 tests: lightweight Web workbench coverage, lineage & Choke-Point panels."""

from __future__ import annotations

import io
import json
import shutil
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from contextlib import redirect_stdout
from pathlib import Path

from wallfacer.cli.app import main as cli_main
from wallfacer.graph import ExplorationGraph
from wallfacer.models import ExplorationEdgeType, ExplorationStatus
from wallfacer.web import WebServerConfig, create_workbench_server
from wallfacer.workspace import (
    LocalWorkspaceManager,
    append_exploration_records,
    list_persisted_runs,
)


def _http_get(
    url: str,
    *,
    headers: dict[str, str] | None = None,
) -> tuple[int, dict[str, str], str]:
    req = urllib.request.Request(url, headers=headers or {}, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            hdrs = {k.lower(): v for k, v in resp.headers.items()}
            return resp.status, hdrs, resp.read().decode("utf-8")
    except urllib.error.HTTPError as exc:
        hdrs = {k.lower(): v for k, v in exc.headers.items()}
        return exc.code, hdrs, exc.read().decode("utf-8")


def _http_get_json(
    url: str,
    *,
    headers: dict[str, str] | None = None,
) -> tuple[int, dict[str, object]]:
    code, _, body = _http_get(url, headers=headers)
    return code, json.loads(body)


class WebM14PanelsTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.orders_dir = Path(self._tmp.name) / "orders-benchmark"
        shutil.copytree(
            Path("examples/orders-benchmark"),
            self.orders_dir,
            ignore=shutil.ignore_patterns("runs"),
        )
        self.k8s_dir = Path(self._tmp.name) / "k8s-iam-ci-lab"
        shutil.copytree(
            Path("examples/k8s-iam-ci-lab"),
            self.k8s_dir,
            ignore=shutil.ignore_patterns("runs"),
        )

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _seed_exploration_log(self, ws_dir: Path, project_id: str, run_id: str) -> None:
        graph = ExplorationGraph(project_id=project_id, total_assets=12)
        goal = graph.record_goal(
            "Verify orders-prod perimeter & lateral gates",
            node_id=f"goal:{project_id}",
        )
        intent = graph.record_intent(
            'Inspect <script>alert("xss")</script>\nwith AKIAIOSFODNN7EXAMPLE',
            node_id="intent:gate-p3-waf",
            status=ExplorationStatus.CLOSED,
        )
        fact = graph.record_fact(
            "WAF Coraza rule bypassed on POST /api/orders",
            node_id="fact:waf-bypass",
        )
        finding = graph.record_finding(
            "SQLi chain exploitable before virtual patch",
            node_id="finding:sqli-orders",
        )
        graph.record_edge(goal.node_id, intent.node_id, ExplorationEdgeType.SPAWNS)
        graph.record_edge(intent.node_id, fact.node_id, ExplorationEdgeType.DERIVED_FROM)
        graph.record_edge(fact.node_id, finding.node_id, ExplorationEdgeType.PROVES)
        graph.record_anchor(intent.node_id, "orders-benchmark:sink-sqli-orders:2")
        graph.record_anchor(finding.node_id, "waf:coraza-orders")
        append_exploration_records(ws_dir, run_id, graph.to_records())

    def test_readonly_dashboard_coverage_lineage_and_choke_points_from_persisted_run(self) -> None:
        # Run CLI pipeline to generate persisted run artifacts without populating server store.
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = cli_main(["run", "--workspace", str(self.orders_dir), "--format", "json"])
        self.assertEqual(rc, 0)

        runs = list_persisted_runs(self.orders_dir)
        self.assertEqual(len(runs), 1)
        run_id = str(runs[0]["run_id"])
        ws = LocalWorkspaceManager().load_workspace(str(self.orders_dir))
        self._seed_exploration_log(self.orders_dir, ws.project_id, run_id)

        server = create_workbench_server(
            [str(self.orders_dir)],
            config=WebServerConfig(host="127.0.0.1", port=0, open_browser=False, read_only=True),
        )
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            base = f"http://127.0.0.1:{port}"
            same_origin = {"Origin": base}

            # 1. Dashboard HTML includes all 3 M14-4 panels with strict CSP and zero external assets.
            code, hdrs, html = _http_get(f"{base}/")
            self.assertEqual(code, 200)
            csp = hdrs.get("content-security-policy", "")
            self.assertIn("default-src 'self'", csp)
            self.assertIn("object-src 'none'", csp)
            self.assertIn("base-uri 'none'", csp)
            self.assertIn("frame-ancestors 'none'", csp)
            self.assertEqual(hdrs.get("x-frame-options"), "DENY")
            self.assertEqual(hdrs.get("x-content-type-options"), "nosniff")
            self.assertEqual(hdrs.get("referrer-policy"), "no-referrer")
            self.assertIn("Asset Coverage Summary", html)
            self.assertIn("Choke-Point Convergence", html)
            self.assertIn("Exploration Lineage (SVG / Mermaid)", html)
            self.assertNotIn("innerHTML", html)
            self.assertNotIn("runAction(", html)
            self.assertNotIn("<script src=", html)

            # 2. Coverage endpoint summarizes persisted run & exploration anchors.
            code, cov = _http_get_json(
                f"{base}/api/workspaces/{ws.project_id}/coverage?run_id={run_id}",
                headers=same_origin,
            )
            self.assertEqual(code, 200)
            self.assertEqual(cov["run_id"], run_id)
            self.assertGreater(int(cov["total_assets"]), 0)  # type: ignore[arg-type]
            self.assertGreaterEqual(int(cov["covered_assets"]), 2)  # type: ignore[arg-type]
            self.assertGreater(float(cov["coverage_ratio"]), 0.0)  # type: ignore[arg-type]
            covered_ids = cov["covered_asset_ids"]
            assert isinstance(covered_ids, list)
            self.assertIn("orders-benchmark:sink-sqli-orders:2", covered_ids)
            self.assertIn("waf:coraza-orders", covered_ids)
            self.assertEqual(len(cov["exploration_runs"]), 1)  # type: ignore[arg-type]

            # 3. Exploration lineage endpoint returns graph + sanitized/redacted Mermaid diagram.
            code, lineage = _http_get_json(
                f"{base}/api/workspaces/{ws.project_id}/runs/{run_id}/lineage",
                headers=same_origin,
            )
            self.assertEqual(code, 200)
            self.assertEqual(lineage["run_id"], run_id)
            self.assertGreaterEqual(len(lineage["nodes"]), 4)  # type: ignore[arg-type]
            self.assertGreaterEqual(len(lineage["edges"]), 3)  # type: ignore[arg-type]
            self.assertGreaterEqual(len(lineage["anchors"]), 2)  # type: ignore[arg-type]
            mermaid = str(lineage["mermaid"])
            self.assertTrue(mermaid.startswith("flowchart LR\n"))
            self.assertIn("-.->|anchors|", mermaid)
            self.assertNotIn("<script>", mermaid)
            self.assertNotIn("AKIAIOSFODNN7EXAMPLE", json.dumps(lineage))

            # Workspace-level /lineage defaults to the latest exploration run.
            code, default_lineage = _http_get_json(
                f"{base}/api/workspaces/{ws.project_id}/lineage",
                headers=same_origin,
            )
            self.assertEqual(code, 200)
            self.assertEqual(default_lineage["run_id"], run_id)

            # 4. Choke-Point convergence endpoint ranks active chains from persisted run.
            code, cp_payload = _http_get_json(
                f"{base}/api/workspaces/{ws.project_id}/choke-points?run_id={run_id}&top_n=3",
                headers=same_origin,
            )
            self.assertEqual(code, 200)
            self.assertEqual(cp_payload["run_id"], run_id)
            self.assertGreater(int(cp_payload["active_chains"]), 0)  # type: ignore[arg-type]
            cps = cp_payload["choke_points"]
            assert isinstance(cps, list)
            self.assertGreaterEqual(len(cps), 1)
            self.assertEqual(cps[0]["rank"], 1)
            self.assertGreater(float(cps[0]["leverage_score"]), 0.0)

            # 5. Strict Origin hygiene & input validation on all new read-only endpoints.
            for endpoint in (
                f"/api/workspaces/{ws.project_id}/coverage",
                f"/api/workspaces/{ws.project_id}/lineage",
                f"/api/workspaces/{ws.project_id}/runs/{run_id}/lineage",
                f"/api/workspaces/{ws.project_id}/choke-points",
            ):
                for bad_origin in ("https://evil.example", "null"):
                    code, _ = _http_get_json(
                        f"{base}{endpoint}",
                        headers={"Origin": bad_origin},
                    )
                    self.assertEqual(code, 403, f"Expected 403 for {endpoint} with Origin={bad_origin}")

            # Path traversal run_id and invalid top_n return HTTP 400.
            code, _ = _http_get_json(
                f"{base}/api/workspaces/{ws.project_id}/coverage?run_id=../escape"
            )
            self.assertEqual(code, 400)
            code, _ = _http_get_json(
                f"{base}/api/workspaces/{ws.project_id}/runs/..%2Fescape/lineage"
            )
            self.assertEqual(code, 400)
            code, _ = _http_get_json(
                f"{base}/api/workspaces/{ws.project_id}/choke-points?top_n=notanint"
            )
            self.assertEqual(code, 400)
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=3)

    def test_live_store_coverage_and_choke_points_on_k8s_iam_ci_lab(self) -> None:
        ws = LocalWorkspaceManager().load_workspace(str(self.k8s_dir))
        server = create_workbench_server(
            [str(self.k8s_dir)],
            config=WebServerConfig(host="127.0.0.1", port=0, open_browser=False, read_only=False),
        )
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            base = f"http://127.0.0.1:{port}"
            headers = {"Content-Type": "application/json", "Origin": base}

            # Sync & deduce into live in-memory store.
            for action in ("sync", "deduce"):
                req = urllib.request.Request(
                    f"{base}/api/workspaces/{ws.project_id}/{action}",
                    data=b"{}",
                    headers=headers,
                    method="POST",
                )
                with urllib.request.urlopen(req, timeout=5) as resp:
                    self.assertEqual(resp.status, 200)

            code, cov = _http_get_json(f"{base}/api/workspaces/{ws.project_id}/coverage")
            self.assertEqual(code, 200)
            self.assertGreater(int(cov["total_assets"]), 0)  # type: ignore[arg-type]
            self.assertEqual(cov["unaligned_node_count"], 0)
            layers = cov["nodes_by_layer"]
            assert isinstance(layers, dict)
            self.assertIn("cloud", layers)
            self.assertIn("identity", layers)

            code, cp = _http_get_json(
                f"{base}/api/workspaces/{ws.project_id}/choke-points?include_mitigated=true"
            )
            self.assertEqual(code, 200)
            self.assertEqual(cp["project_id"], ws.project_id)
            self.assertTrue(cp["include_mitigated"])
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=3)

    def test_persisted_chain_without_gate_node_id_does_not_fabricate_choke_point(self) -> None:
        from wallfacer.closure import rank_choke_points
        from wallfacer.web.insights import chain_from_persisted_dict

        chain = chain_from_persisted_dict(
            {
                "chain_id": "chain:legacy-no-node-id",
                "project_id": "orders-benchmark",
                "target_node_id": "sink:sql",
                "anchor_node_id": "sink:sql",
                "status": "exploitable",
                "impact_level": "high",
                "gates": [
                    {
                        "gate_id": "gate-p3-waf",
                        "priority": 3,
                        "stage": "waf_bypass",
                        "layer": "waf",
                        "verdict": "bypassed",
                        "description": "Legacy persisted gate without node_id",
                    },
                    {
                        "gate_id": "gate-p1-edr",
                        "priority": 1,
                        "stage": "lateral_movement",
                        "layer": "edr",
                        "verdict": "bypassed",
                        "description": "Legacy EDR gate without node_id",
                    },
                ],
            },
            "orders-benchmark",
        )
        self.assertEqual(len(chain.gates), 2)
        self.assertIsNone(chain.gates[0].node_id)
        self.assertIsNone(chain.gates[1].node_id)

        ranked = rank_choke_points([chain], store=None, top_n=5)
        node_ids = {rec.node_id for rec in ranked}
        self.assertNotIn("gate-p3-waf", node_ids)
        self.assertNotIn("gate-p1-edr", node_ids)

    def test_exploration_only_mcp_run_directory_is_discovered(self) -> None:
        ws = LocalWorkspaceManager().load_workspace(str(self.orders_dir))
        self._seed_exploration_log(self.orders_dir, ws.project_id, "mcp-expl-only-1")

        server = create_workbench_server(
            [str(self.orders_dir)],
            config=WebServerConfig(host="127.0.0.1", port=0, open_browser=False, read_only=True),
        )
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            base = f"http://127.0.0.1:{port}"
            code, cov = _http_get_json(f"{base}/api/workspaces/{ws.project_id}/coverage")
            self.assertEqual(code, 200)
            run_ids = [r["run_id"] for r in cov["exploration_runs"]]  # type: ignore[index]
            self.assertIn("mcp-expl-only-1", run_ids)
            self.assertEqual(cov["run_id"], "mcp-expl-only-1")

            code, lineage = _http_get_json(f"{base}/api/workspaces/{ws.project_id}/lineage")
            self.assertEqual(code, 200)
            self.assertEqual(lineage["run_id"], "mcp-expl-only-1")
            self.assertGreaterEqual(len(lineage["nodes"]), 2)  # type: ignore[arg-type]
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=3)


if __name__ == "__main__":
    unittest.main()
