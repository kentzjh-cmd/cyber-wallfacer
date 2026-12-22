"""Integration tests for the localhost (127.0.0.1) Project Workspace Web workbench."""

from __future__ import annotations

import json
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from wallfacer.graph import SecurityGraph
from wallfacer.models import (
    ControlLayer,
    ExploitHypothesis,
    NodeType,
    RelationType,
    SecurityEdge,
    SecurityNode,
)
from wallfacer.sandbox import LiveHttpSandbox
from wallfacer.web import WebServerConfig, WorkbenchState, create_workbench_server

_BENCHMARK_DIR = Path(__file__).resolve().parent.parent / "examples" / "orders-benchmark"


def _http_request(
    url: str,
    method: str = "GET",
    payload: dict | None = None,
    extra_headers: dict[str, str] | None = None,
) -> tuple[int, dict[str, str], str]:
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    headers = {"Content-Type": "application/json"} if payload is not None else {}
    if extra_headers:
        headers.update(extra_headers)
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=5.0) as resp:
            return resp.status, {k.lower(): v for k, v in resp.headers.items()}, resp.read().decode("utf-8")
    except urllib.error.HTTPError as exc:
        return exc.code, {k.lower(): v for k, v in exc.headers.items()}, exc.read().decode("utf-8")


class WebWorkbenchTests(unittest.TestCase):
    def test_refuses_non_loopback_by_default(self) -> None:
        with self.assertRaises(ValueError):
            create_workbench_server(
                [str(_BENCHMARK_DIR)],
                WebServerConfig(host="0.0.0.0", port=0, open_browser=False),
            )

    def test_workbench_full_api_lifecycle(self) -> None:
        server = create_workbench_server(
            [str(_BENCHMARK_DIR)],
            WebServerConfig(host="127.0.0.1", port=0, open_browser=False),
        )
        host, port = server.server_address[:2]
        base = f"http://{host}:{port}"
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            code, headers, html = _http_request(f"{base}/")
            self.assertEqual(code, 200)
            self.assertIn("Cyber Wallfacer", html)
            self.assertNotIn("innerHTML", html)
            self.assertIn("textContent", html)
            self.assertEqual(headers.get("x-content-type-options"), "nosniff")
            self.assertEqual(headers.get("x-frame-options"), "DENY")

            code, _, raw = _http_request(f"{base}/api/workspaces")
            self.assertEqual(code, 200)
            ws_payload = json.loads(raw)
            self.assertEqual(ws_payload["store_backend"], "memory")
            workspaces = ws_payload["workspaces"]
            self.assertEqual(workspaces[0]["project_id"], "orders-benchmark")

            code, _, raw = _http_request(
                f"{base}/api/workspaces/orders-benchmark/sources/check",
                method="POST",
                payload={},
            )
            self.assertEqual(code, 200)
            self.assertEqual(len(json.loads(raw)["source_statuses"]), 5)

            code, _, raw = _http_request(
                f"{base}/api/workspaces/orders-benchmark/sync",
                method="POST",
                payload={},
            )
            self.assertEqual(code, 200)
            sync_data = json.loads(raw)
            self.assertEqual(sync_data["workspace"]["node_count"], 25)
            self.assertEqual(sync_data["workspace"]["unaligned_node_ids"], [])

            code, _, raw = _http_request(
                f"{base}/api/workspaces/orders-benchmark/deduce",
                method="POST",
                payload={},
            )
            self.assertEqual(code, 200)
            deduce_payload = json.loads(raw)
            deduce_ids = {c["chain_id"] for c in deduce_payload["chains"]}
            self.assertIn("orders-benchmark:sink-sqli-orders:1", deduce_ids)
            self.assertIn("orders-benchmark:sink-sqli-orders:2", deduce_ids)
            self.assertGreater(len(deduce_payload["chains"]), 3)

            code, _, raw = _http_request(
                f"{base}/api/workspaces/orders-benchmark/verify",
                method="POST",
                payload={},
            )
            self.assertEqual(code, 200)
            verify_data = json.loads(raw)
            self.assertGreaterEqual(len(verify_data["verified"]), 2)

            code, _, raw = _http_request(
                f"{base}/api/workspaces/orders-benchmark/close",
                method="POST",
                payload={},
            )
            self.assertEqual(code, 200)
            close_data = json.loads(raw)
            self.assertGreaterEqual(len(close_data["proofs"]), 2)
            statuses = {c["chain_id"]: c["status"] for c in close_data["chains"]}
            self.assertEqual(statuses["orders-benchmark:sink-diag-cmd:pruned-p1"], "mitigated")
            self.assertEqual(statuses["orders-benchmark:sink-sqli-orders:1"], "closed")
            self.assertEqual(statuses["orders-benchmark:sink-sqli-orders:2"], "closed")
        finally:
            server.shutdown()
            server.server_close()

    def test_workbench_accepts_injected_store(self) -> None:
        custom_store = SecurityGraph()
        server = create_workbench_server(
            [str(_BENCHMARK_DIR)],
            WebServerConfig(host="127.0.0.1", port=0, open_browser=False),
            store=custom_store,
        )
        host, port = server.server_address[:2]
        base = f"http://{host}:{port}"
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            code, _, raw = _http_request(f"{base}/api/workspaces")
            self.assertEqual(code, 200)
            self.assertEqual(json.loads(raw)["store_backend"], "memory")

            code, _, _ = _http_request(
                f"{base}/api/workspaces/orders-benchmark/sync",
                method="POST",
                payload={},
            )
            self.assertEqual(code, 200)
            self.assertEqual(len(custom_store.list_nodes(project_id="orders-benchmark")), 25)
        finally:
            server.shutdown()
            server.server_close()

    def test_host_origin_and_csrf_header_enforcement(self) -> None:
        server = create_workbench_server(
            [str(_BENCHMARK_DIR)],
            WebServerConfig(host="127.0.0.1", port=0, open_browser=False),
        )
        host, port = server.server_address[:2]
        base = f"http://{host}:{port}"
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            code, _, _ = _http_request(
                f"{base}/api/workspaces",
                extra_headers={"Host": "evil.example:8765"},
            )
            self.assertEqual(code, 403)

            for bad_headers in (
                {"Origin": "https://evil.example"},
                {"Origin": "null"},
                {"Origin": "http://127.0.0.1:1"},
                {"Sec-Fetch-Site": "cross-site"},
                {"Referer": "https://evil.example/page"},
            ):
                code, _, _ = _http_request(
                    f"{base}/api/workspaces/orders-benchmark/sources/check",
                    method="POST",
                    payload={},
                    extra_headers=bad_headers,
                )
                self.assertEqual(code, 403, f"Expected 403 for headers {bad_headers}")

            code, _, _ = _http_request(
                f"{base}/api/workspaces/orders-benchmark/sources/check",
                method="POST",
                payload={},
                extra_headers={"Origin": f"http://127.0.0.1:{port}"},
            )
            self.assertEqual(code, 200)
        finally:
            server.shutdown()
            server.server_close()

    def test_workbench_uses_live_http_sandbox_and_handles_missing_profile(self) -> None:
        seen_paths: list[str] = []

        class _MockTarget(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: object) -> None:
                return None

            def do_GET(self) -> None:
                seen_paths.append(self.path)
                if self.headers.get("Host") == "waf.lab.local":
                    body = b"<title id='slg-title'>blocked</title>"
                    self.send_response(403)
                    self.send_header("Content-Type", "text/html")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
                body = json.dumps({"data": [1, 2, 3]}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        target_srv = ThreadingHTTPServer(("127.0.0.1", 0), _MockTarget)
        t_host, t_port = target_srv.server_address[:2]
        t_thread = threading.Thread(target=target_srv.serve_forever, daemon=True)
        t_thread.start()

        try:
            with tempfile.TemporaryDirectory() as tmp:
                ws_dir = Path(tmp) / "live-ws"
                ws_dir.mkdir()
                probe_path = ws_dir / "probes.json"
                probe_path.write_text(
                    json.dumps(
                        {
                            "profile_id": "live-test",
                            "waf": {
                                "base_url": f"http://{t_host}:{t_port}",
                                "host_header": "waf.lab.local",
                            },
                            "direct": {
                                "base_url": f"http://{t_host}:{t_port}",
                            },
                            "probes": [
                                {
                                    "probe_id": "sqli-search",
                                    "vuln_type": "SQLi",
                                    "entry_point": "/rest/products/search",
                                    "params": {"q": "' OR '1'='1"},
                                    "block_markers": ["slg-title"],
                                    "sink": {"type": "json_min_items", "path": "data", "value": 2},
                                }
                            ],
                        }
                    ),
                    encoding="utf-8",
                )
                (ws_dir / "wallfacer.yaml").write_text(
                    json.dumps(
                        {
                            "project_id": "live-ws",
                            "name": "Live WS",
                            "verification": {
                                "sandbox": "live",
                                "probe_profile": "probes.json",
                            },
                        }
                    ),
                    encoding="utf-8",
                )

                state = WorkbenchState([str(ws_dir)])
                self.assertIsInstance(state.sandboxes["live-ws"], LiveHttpSandbox)

                store = state.store
                for n in [
                    SecurityNode("net", NodeType.NETWORK_ENTRY, ControlLayer.CLOUD, "internet", {"public_exposed": True}, "live-ws"),
                    SecurityNode("waf", NodeType.WAF_POLICY, ControlLayer.WAF, "waf", {"enabled": True}, "live-ws"),
                    SecurityNode("ing", NodeType.INGRESS_ROUTE, ControlLayer.CLOUD, "ing", {"path_prefix": "/rest"}, "live-ws"),
                    SecurityNode("ep", NodeType.CODE_ENDPOINT, ControlLayer.CODE, "/rest/products/search", {"path": "/rest/products/search", "auth_required": False}, "live-ws"),
                    SecurityNode("sink", NodeType.CODE_SINK, ControlLayer.CODE, "sequelize.query", {"vuln_type": "sqli", "file_path": "search.ts", "line": 10}, "live-ws"),
                ]:
                    store.upsert_node(n)
                for e in [
                    SecurityEdge("net", "waf", RelationType.ALLOWS_TRAFFIC, project_id="live-ws"),
                    SecurityEdge("waf", "ing", RelationType.PROTECTED_BY, project_id="live-ws"),
                    SecurityEdge("ing", "ep", RelationType.EXPOSES, project_id="live-ws"),
                    SecurityEdge("ep", "sink", RelationType.CALLS, project_id="live-ws"),
                ]:
                    store.upsert_edge(e)

                state.deduce("live-ws")
                chains = store.list_chains(project_id="live-ws")
                self.assertEqual(len(chains), 1)
                chains[0].exploit_hypothesis = ExploitHypothesis(
                    vuln_type="SQLi",
                    vector="GET query",
                    entry_point="/rest/products/search",
                )
                store.save_chain(chains[0])

                verified = state.verify("live-ws")
                self.assertEqual(len(verified["verified"]), 1)
                self.assertEqual(verified["verified"][0]["verdict"], "blocked")
                self.assertGreaterEqual(len(seen_paths), 2)

                # Unready live workspace (missing probe profile) must not crash startup,
                # and POST /verify returns HTTP 400.
                broken_dir = Path(tmp) / "broken-live"
                broken_dir.mkdir()
                (broken_dir / "wallfacer.yaml").write_text(
                    json.dumps(
                        {
                            "project_id": "broken-live",
                            "name": "Broken Live",
                            "verification": {
                                "sandbox": "live",
                                "probe_profile": "missing.json",
                            },
                        }
                    ),
                    encoding="utf-8",
                )
                srv = create_workbench_server(
                    [str(broken_dir)],
                    WebServerConfig(host="127.0.0.1", port=0, open_browser=False),
                )
                s_host, s_port = srv.server_address[:2]
                s_thread = threading.Thread(target=srv.serve_forever, daemon=True)
                s_thread.start()
                try:
                    code, _, _ = _http_request(
                        f"http://{s_host}:{s_port}/api/workspaces/broken-live/verify",
                        method="POST",
                        payload={},
                    )
                    self.assertEqual(code, 400)
                finally:
                    srv.shutdown()
                    srv.server_close()
        finally:
            target_srv.shutdown()
            target_srv.server_close()

    def test_list_runs_does_not_nest_locks(self) -> None:
        state = WorkbenchState([str(_BENCHMARK_DIR)])
        real_lock = state._lock
        real_runs_lock = state._runs_lock
        nested_violations: list[str] = []

        class _CheckingLock:
            def __init__(self, lock: threading.RLock, other: threading.RLock, label: str) -> None:
                self._lock = lock
                self._other = other
                self._label = label

            def __enter__(self) -> _CheckingLock:
                if self._other._is_owned():  # type: ignore[attr-defined]
                    nested_violations.append(self._label)
                self._lock.acquire()
                return self

            def __exit__(self, *args: object) -> None:
                self._lock.release()

        state._lock = _CheckingLock(real_lock, real_runs_lock, "_lock_inside_runs_lock")  # type: ignore[assignment]
        state._runs_lock = _CheckingLock(real_runs_lock, real_lock, "_runs_lock_inside_lock")  # type: ignore[assignment]

        with real_runs_lock:
            state._runs["run-0001"] = {
                "run_id": "run-0001",
                "project_id": "orders-benchmark",
                "status": "completed",
                "target_node_id": None,
                "auto_close": False,
                "progress": {"round": 1},
                "result": {"ok": True},
                "error": None,
            }

        runs = state.list_runs("orders-benchmark")
        self.assertTrue(any(r["run_id"] == "run-0001" for r in runs))
        self.assertEqual(nested_violations, [])


if __name__ == "__main__":
    unittest.main()
