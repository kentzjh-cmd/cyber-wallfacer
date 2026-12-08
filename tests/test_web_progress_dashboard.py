"""Tests for persistent run progress tracking and the read-only Web progress dashboard."""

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
from wallfacer.web import WebServerConfig, create_workbench_server
from wallfacer.workspace import (
    LocalWorkspaceManager,
    RunProgressTracker,
    list_persisted_runs,
    load_persisted_run,
    load_persisted_run_sarif,
    runs_directory_signature,
)


def _http_get_text(url: str) -> tuple[int, str, str]:
    with urllib.request.urlopen(url, timeout=5) as resp:
        return resp.status, resp.headers.get("Content-Type", ""), resp.read().decode("utf-8")


def _http_get_json(url: str) -> tuple[int, dict[str, object]]:
    status, _, body = _http_get_text(url)
    return status, json.loads(body)


def _http_post_json(url: str, payload: dict[str, object]) -> tuple[int, dict[str, object]]:
    req = urllib.request.Request(
        url,
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read().decode("utf-8"))


class WebProgressDashboardTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.ws_dir = Path(self._tmp.name) / "orders-benchmark"
        shutil.copytree(
            Path("examples/orders-benchmark"),
            self.ws_dir,
            ignore=shutil.ignore_patterns("runs"),
        )

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_run_progress_tracker_lifecycle_redaction_and_traversal_guard(self) -> None:
        tracker = RunProgressTracker(
            self.ws_dir,
            project_id="orders-prod",
            command="run",
            source="cli",
            run_id="20261208T100000Z-abc123",
            enabled_stages=("sync", "deduce"),
        )
        tracker.start_stage("sync", "Syncing with Authorization: Bearer secret-token-1234567890abcdef")
        tracker.complete_stage("sync", "Synced 10 nodes")
        tracker.start_stage("deduce", "Running P1->P3")
        tracker.record_event("deduce", "Round 1 completed", progress={"round": 1})
        tracker.fail("Failed with AKIAIOSFODNN7EXAMPLE")

        runs = list_persisted_runs(self.ws_dir)
        self.assertEqual(len(runs), 1)
        self.assertEqual(runs[0]["run_id"], "20261208T100000Z-abc123")
        self.assertEqual(runs[0]["status"], "failed")

        detail = load_persisted_run(self.ws_dir, "20261208T100000Z-abc123")
        raw_text = json.dumps(detail)
        self.assertNotIn("secret-token-1234567890abcdef", raw_text)
        self.assertNotIn("AKIAIOSFODNN7EXAMPLE", raw_text)
        self.assertEqual(detail["progress"], {"round": 1})
        self.assertGreaterEqual(len(detail["events"]), 4)
        self.assertTrue(runs_directory_signature(self.ws_dir))

        with self.assertRaises(ValueError):
            load_persisted_run(self.ws_dir, "../escape")
        with self.assertRaises(ValueError):
            load_persisted_run_sarif(self.ws_dir, "..")

    def test_cli_runs_create_history_and_readonly_dashboard_serves_them(self) -> None:
        # Execute two distinct CLI runs so history has multiple records.
        buf1 = io.StringIO()
        with redirect_stdout(buf1):
            rc1 = cli_main(
                ["run", "--workspace", str(self.ws_dir), "--verify", "--format", "json"]
            )
        self.assertEqual(rc1, 0)

        buf2 = io.StringIO()
        with redirect_stdout(buf2):
            rc2 = cli_main(
                ["run", "--workspace", str(self.ws_dir), "--verify", "--close", "--format", "json"]
            )
        self.assertEqual(rc2, 0)

        ws = LocalWorkspaceManager().load_workspace(str(self.ws_dir))
        server = create_workbench_server(
            [str(self.ws_dir)],
            config=WebServerConfig(host="127.0.0.1", port=0, open_browser=False, read_only=True),
        )
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            base = f"http://127.0.0.1:{port}"

            # 1. HTML dashboard is read-only and has no mutating action triggers.
            code, ctype, html = _http_get_text(f"{base}/")
            self.assertEqual(code, 200)
            self.assertIn("text/html", ctype)
            self.assertIn("Run History", html)
            self.assertIn("READ-ONLY", html)
            self.assertNotIn("runAction(", html)

            # 2. /api/workspaces advertises read_only=True.
            code, ws_payload = _http_get_json(f"{base}/api/workspaces")
            self.assertEqual(code, 200)
            self.assertTrue(ws_payload["read_only"])

            # 3. Mutating POST endpoints are rejected with 405 in read-only mode.
            code, err_payload = _http_post_json(
                f"{base}/api/workspaces/{ws.project_id}/sync",
                {},
            )
            self.assertEqual(code, 405)
            self.assertIn("read-only", str(err_payload["error"]).lower())

            # 4. Run history lists both CLI runs newest-first.
            code, runs_payload = _http_get_json(f"{base}/api/workspaces/{ws.project_id}/runs")
            self.assertEqual(code, 200)
            runs = runs_payload["runs"]
            assert isinstance(runs, list)
            self.assertEqual(len(runs), 2)
            latest_id = str(runs[0]["run_id"])
            older_id = str(runs[1]["run_id"])
            self.assertNotEqual(latest_id, older_id)
            self.assertEqual(runs[0]["status"], "completed")
            self.assertEqual(runs[0]["progress_pct"], 100)

            # 5. Historical run detail includes stages, timeline events, and attack chains.
            code, detail = _http_get_json(
                f"{base}/api/workspaces/{ws.project_id}/runs/{latest_id}"
            )
            self.assertEqual(code, 200)
            self.assertEqual(detail["run_id"], latest_id)
            self.assertTrue(detail["stages"])
            self.assertTrue(detail["events"])
            self.assertTrue(detail["chains"])

            # 6. Historical run SARIF export works per run_id.
            code, sarif = _http_get_json(
                f"{base}/api/workspaces/{ws.project_id}/runs/{older_id}/sarif"
            )
            self.assertEqual(code, 200)
            self.assertEqual(sarif["version"], "2.1.0")

            # 7. SSE events endpoint emits initial snapshot frame.
            code, ctype, sse_body = _http_get_text(
                f"{base}/api/workspaces/{ws.project_id}/events?once=1"
            )
            self.assertEqual(code, 200)
            self.assertIn("text/event-stream", ctype)
            self.assertIn("event: snapshot", sse_body)
            self.assertIn(latest_id, sse_body)
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=3)


if __name__ == "__main__":
    unittest.main()
