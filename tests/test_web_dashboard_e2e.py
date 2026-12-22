"""End-to-end verification tests for the Cyber Wallfacer read-only Web Dashboard.

Exercises the full pipeline-to-dashboard loop without mocking the CLI pipeline,
run persistence, or loopback HTTP workbench server:

1. ``examples/java-lab`` CLI run (including CWE-mapped Java Semgrep sinks and
   high-severity CVEs) -> persisted ``runs/<run_id>/`` -> ``wallfacer serve``
   HTTP API, SARIF export, coverage/choke-points/lineage panels, SSE snapshot
   streaming, and read-only/Origin security guardrails.
2. Multi-run isolation on ``examples/orders-benchmark`` (full run vs.
   ``--assume-breach`` subset run) verifying per-run KPI counts never mix.
3. Real headless Chrome/Chromium DOM execution check against the live loopback
   workbench (skipped cleanly when no browser binary is installed).
"""

from __future__ import annotations

import io
import json
import re
import shutil
import subprocess
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from contextlib import redirect_stdout
from pathlib import Path
from typing import Any

from wallfacer.cli.app import main as cli_main
from wallfacer.web import WebServerConfig, create_workbench_server
from wallfacer.workspace import list_persisted_runs

REPO_ROOT = Path(__file__).resolve().parents[1]


def _http_request(
    url: str,
    *,
    method: str = "GET",
    headers: dict[str, str] | None = None,
    data: bytes | None = None,
) -> tuple[int, dict[str, str], str]:
    req = urllib.request.Request(url, headers=headers or {}, method=method, data=data)  # noqa: S310
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:  # noqa: S310
            hdrs = {k.lower(): v for k, v in resp.headers.items()}
            return resp.status, hdrs, resp.read().decode("utf-8")
    except urllib.error.HTTPError as exc:
        hdrs = {k.lower(): v for k, v in exc.headers.items()}
        body = exc.read().decode("utf-8", errors="replace")
        exc.close()
        return exc.code, hdrs, body


def _http_get_json(
    url: str,
    *,
    headers: dict[str, str] | None = None,
) -> tuple[int, dict[str, Any]]:
    code, _, body = _http_request(url, headers=headers)
    return code, json.loads(body)


def _read_first_sse_event(url: str, *, headers: dict[str, str] | None = None) -> tuple[str, dict[str, Any]]:
    req = urllib.request.Request(url, headers=headers or {}, method="GET")  # noqa: S310
    with urllib.request.urlopen(req, timeout=5) as resp:  # noqa: S310
        event_name = ""
        data_lines: list[str] = []
        for _ in range(32):
            raw = resp.readline()
            if not raw:
                break
            line = raw.decode("utf-8", errors="replace").rstrip("\r\n")
            if line.startswith("event:"):
                event_name = line.split(":", 1)[1].strip()
            elif line.startswith("data:"):
                data_lines.append(line.split(":", 1)[1].strip())
            elif line == "" and data_lines:
                break
    return event_name, json.loads("\n".join(data_lines))


def _find_headless_browser() -> str | None:
    for candidate in ("google-chrome", "chromium", "chromium-browser"):
        found = shutil.which(candidate)
        if found:
            return found
    return None


class WebDashboardE2ETests(unittest.TestCase):
    """Full pipeline -> persisted run -> loopback workbench E2E verification."""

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

    def _run_cli_json(self, argv: list[str]) -> dict[str, Any]:
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = cli_main(argv)
        self.assertEqual(rc, 0, f"CLI failed for {argv}: {buf.getvalue()[:400]}")
        return json.loads(buf.getvalue())

    def test_java_lab_full_pipeline_to_dashboard_api_and_sse(self) -> None:
        java_dir = self._copy_example("java-lab")
        cli_report = self._run_cli_json(
            [
                "run",
                "--workspace",
                str(java_dir),
                "--include-crown-jewels",
                "--save-run",
                "--format",
                "json",
            ]
        )
        cli_chains = cli_report.get("chains") or []
        self.assertGreaterEqual(len(cli_chains), 13)

        runs = list_persisted_runs(java_dir)
        self.assertEqual(len(runs), 1)
        run_id = str(runs[0]["run_id"])

        server = create_workbench_server(
            [str(java_dir)],
            config=WebServerConfig(host="127.0.0.1", port=0, open_browser=False, read_only=True),
        )
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            base = f"http://127.0.0.1:{port}"
            same_origin = {"Origin": base}

            # 1. HTML dashboard & strict security headers
            code, hdrs, html = _http_request(f"{base}/")
            self.assertEqual(code, 200)
            self.assertIn("default-src 'self'", hdrs.get("content-security-policy", ""))
            self.assertEqual(hdrs.get("x-frame-options"), "DENY")
            self.assertEqual(hdrs.get("x-content-type-options"), "nosniff")
            self.assertNotIn("innerHTML", html)
            self.assertIn("Asset Coverage Summary", html)
            self.assertIn("Choke-Point Convergence", html)
            self.assertIn("Exploration Lineage (SVG / Mermaid)", html)

            # 2. Workspace & runs listing
            code, ws_list = _http_get_json(f"{base}/api/workspaces", headers=same_origin)
            self.assertEqual(code, 200)
            project_ids = [w["project_id"] for w in ws_list.get("workspaces", [])]
            self.assertIn("java-lab", project_ids)

            code, runs_resp = _http_get_json(f"{base}/api/workspaces/java-lab/runs", headers=same_origin)
            self.assertEqual(code, 200)
            self.assertEqual(len(runs_resp.get("runs", [])), 1)
            self.assertEqual(runs_resp["runs"][0]["run_id"], run_id)

            # 3. Persisted run detail & KPI / chain parity with CLI
            code, run_detail = _http_get_json(
                f"{base}/api/workspaces/java-lab/runs/{run_id}",
                headers=same_origin,
            )
            self.assertEqual(code, 200)
            run_chains = run_detail.get("chains") or []
            self.assertEqual(len(run_chains), len(cli_chains))

            status_counts: dict[str, int] = {}
            for chain in run_chains:
                st = str(chain.get("status", ""))
                status_counts[st] = status_counts.get(st, 0) + 1
            self.assertEqual(sum(status_counts.values()), len(run_chains))

            # Verify CWE-mapped Java sinks are no longer UNKNOWN in persisted chains
            chain_ids = {str(c.get("chain_id", "")) for c in run_chains}
            self.assertTrue(any(":code_exec:" in cid for cid in chain_ids))
            self.assertTrue(any(":weak_crypto:" in cid for cid in chain_ids))
            self.assertTrue(any(":misconfig:" in cid for cid in chain_ids))
            self.assertFalse(any(":unknown:" in cid for cid in chain_ids))

            # 4. Per-run SARIF 2.1.0 export
            code, sarif = _http_get_json(
                f"{base}/api/workspaces/java-lab/runs/{run_id}/sarif",
                headers=same_origin,
            )
            self.assertEqual(code, 200)
            self.assertEqual(sarif.get("version"), "2.1.0")
            self.assertGreater(len(sarif["runs"][0]["results"]), 0)

            # 5. M14-4 Coverage, Choke-Points, and Lineage panels
            code, coverage = _http_get_json(
                f"{base}/api/workspaces/java-lab/coverage?run_id={run_id}",
                headers=same_origin,
            )
            self.assertEqual(code, 200)
            self.assertEqual(coverage.get("run_id"), run_id)
            self.assertGreater(int(coverage.get("total_assets", 0)), 0)

            code, choke = _http_get_json(
                f"{base}/api/workspaces/java-lab/choke-points?run_id={run_id}",
                headers=same_origin,
            )
            self.assertEqual(code, 200)
            self.assertIn("choke_points", choke)
            cli_cp_ids = [cp["node_id"] for cp in (cli_report.get("choke_points") or [])]
            web_cp_ids = [cp["node_id"] for cp in (choke.get("choke_points") or [])]
            self.assertEqual(web_cp_ids, cli_cp_ids)
            self.assertNotIn("ry-vue-db", web_cp_ids)
            self.assertNotIn("ruoyi-session-store", web_cp_ids)

            # Verify persisted report.md carries the true aligned edge count (not 0)
            report_md = (java_dir / "runs" / run_id / "report.md").read_text(encoding="utf-8")
            aligned_count = int(cli_report.get("aligned_edges_count") or 0)
            self.assertGreater(aligned_count, 0)
            self.assertIn(f"Aligned Cross-Layer Edges: **{aligned_count}**", report_md)

            # Verify roleMenuTreeselect probe regex does not false-trigger on empty menus array
            probes_doc = json.loads(
                (java_dir / "probes" / "java-lab.probes.json").read_text(encoding="utf-8")
            )
            menu_probe = next(
                p for p in probes_doc["probes"] if p["probe_id"] == "ruoyi-role-menu-treeselect-idor"
            )
            sink_re = re.compile(menu_probe["sink"]["value"])
            self.assertIsNone(
                sink_re.search('{"msg":"操作成功","code":200,"menus":[],"checkedKeys":[]}')
            )
            self.assertIsNotNone(
                sink_re.search('{"msg":"操作成功","code":200,"menus":[{"id":1,"label":"Sys"}]}')
            )

            code, lineage = _http_get_json(
                f"{base}/api/workspaces/java-lab/runs/{run_id}/lineage",
                headers=same_origin,
            )
            self.assertEqual(code, 200)
            self.assertEqual(lineage.get("run_id"), run_id)
            self.assertIn("mermaid", lineage)

            # 6. SSE snapshot stream delivers the persisted run immediately
            ev_name, ev_payload = _read_first_sse_event(
                f"{base}/api/workspaces/java-lab/events?once=1",
                headers=same_origin,
            )
            self.assertEqual(ev_name, "snapshot")
            sse_run_ids = [r.get("run_id") for r in ev_payload.get("runs", [])]
            self.assertIn(run_id, sse_run_ids)

            # 7. Read-only & Origin security guardrails
            post_code, _, _ = _http_request(
                f"{base}/api/workspaces/java-lab/sync",
                method="POST",
                headers={**same_origin, "Content-Type": "application/json"},
                data=b"{}",
            )
            self.assertEqual(post_code, 405)

            evil_code, _, _ = _http_request(
                f"{base}/api/workspaces",
                headers={"Origin": "https://evil.example"},
            )
            self.assertEqual(evil_code, 403)
        finally:
            server.shutdown()
            server.server_close()

    def test_multi_run_switching_and_assume_breach_kpi_isolation(self) -> None:
        java_dir = self._copy_example("java-lab")
        full_report = self._run_cli_json(
            ["run", "--workspace", str(java_dir), "--save-run", "--format", "json"]
        )
        ab_report = self._run_cli_json(
            [
                "run",
                "--workspace",
                str(java_dir),
                "--assume-breach",
                "host-range-ruoyi",
                "--include-crown-jewels",
                "--save-run",
                "--format",
                "json",
            ]
        )

        runs = list_persisted_runs(java_dir)
        self.assertEqual(len(runs), 2)

        server = create_workbench_server(
            [str(java_dir)],
            config=WebServerConfig(host="127.0.0.1", port=0, open_browser=False, read_only=True),
        )
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            base = f"http://127.0.0.1:{port}"
            same_origin = {"Origin": base}
            code, runs_resp = _http_get_json(
                f"{base}/api/workspaces/java-lab/runs",
                headers=same_origin,
            )
            self.assertEqual(code, 200)
            self.assertEqual(len(runs_resp["runs"]), 2)

            seen_counts: list[int] = []
            for item in runs_resp["runs"]:
                rid = item["run_id"]
                code, detail = _http_get_json(
                    f"{base}/api/workspaces/java-lab/runs/{rid}",
                    headers=same_origin,
                )
                self.assertEqual(code, 200)
                chains = detail.get("chains") or []
                seen_counts.append(len(chains))
                mitigated = sum(1 for c in chains if c.get("status") in ("mitigated", "closed"))
                if chains:
                    pct = round((mitigated / len(chains)) * 100)
                    self.assertLessEqual(pct, 100)

            self.assertEqual(
                sorted(seen_counts),
                sorted([len(full_report.get("chains") or []), len(ab_report.get("chains") or [])]),
            )
            self.assertNotEqual(seen_counts[0], seen_counts[1])
        finally:
            server.shutdown()
            server.server_close()

    def test_headless_chrome_renders_live_dashboard_dom(self) -> None:
        browser = _find_headless_browser()
        if browser is None:
            self.skipTest("No headless Chrome/Chromium binary installed")

        java_dir = self._copy_example("java-lab")
        self._run_cli_json(
            [
                "run",
                "--workspace",
                str(java_dir),
                "--include-crown-jewels",
                "--save-run",
                "--format",
                "json",
            ]
        )

        server = create_workbench_server(
            [str(java_dir)],
            config=WebServerConfig(host="127.0.0.1", port=0, open_browser=False, read_only=True),
        )
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            url = f"http://127.0.0.1:{port}/"
            proc = subprocess.run(  # noqa: S603
                [
                    browser,
                    "--headless=new",
                    "--disable-gpu",
                    "--no-sandbox",
                    "--no-proxy-server",
                    "--enable-logging=stderr",
                    "--timeout=10000",
                    "--dump-dom",
                    url,
                ],
                capture_output=True,
                text=True,
                timeout=25,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, f"Chrome stderr: {proc.stderr[:400]}")
            self.assertNotIn("Uncaught SyntaxError", proc.stderr)
            self.assertNotIn("Dashboard init failed", proc.stderr)
            dom = proc.stdout

            # JS hydrated the workspace selector, live SSE indicator, and M14 panels
            self.assertIn("java-lab", dom)
            self.assertIn("SSE Live", dom)
            self.assertIn("Asset Coverage Summary", dom)
            self.assertIn("Choke-Point Convergence", dom)
            self.assertIn("Exploration Lineage (SVG / Mermaid)", dom)
            self.assertNotIn("NaN%", dom)
            # Ensure no closure percentage > 100% (guards against the historical 800% KPI bug)
            for match in re.finditer(r"(\d{3,})%", dom):
                pct = int(match.group(1))
                self.assertLessEqual(pct, 100, f"Unexpected >100% metric in rendered DOM: {match.group(0)}")
        finally:
            server.shutdown()
            server.server_close()


if __name__ == "__main__":
    unittest.main()
