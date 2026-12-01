"""Integration tests for the localhost (127.0.0.1) Project Workspace Web workbench."""

from __future__ import annotations

import json
import threading
import unittest
import urllib.request
from pathlib import Path

from wallfacer.graph import SecurityGraph
from wallfacer.web import WebServerConfig, create_workbench_server

_BENCHMARK_DIR = Path(__file__).resolve().parent.parent / "examples" / "orders-benchmark"


def _http_request(url: str, method: str = "GET", payload: dict | None = None) -> tuple[int, str]:
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    headers = {"Content-Type": "application/json"} if payload is not None else {}
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    with urllib.request.urlopen(req, timeout=5.0) as resp:
        return resp.status, resp.read().decode("utf-8")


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
            code, html = _http_request(f"{base}/")
            self.assertEqual(code, 200)
            self.assertIn("Cyber Wallfacer", html)

            code, raw = _http_request(f"{base}/api/workspaces")
            self.assertEqual(code, 200)
            ws_payload = json.loads(raw)
            self.assertEqual(ws_payload["store_backend"], "memory")
            workspaces = ws_payload["workspaces"]
            self.assertEqual(workspaces[0]["project_id"], "orders-benchmark")

            code, raw = _http_request(
                f"{base}/api/workspaces/orders-benchmark/sources/check",
                method="POST",
                payload={},
            )
            self.assertEqual(code, 200)
            self.assertEqual(len(json.loads(raw)["source_statuses"]), 5)

            code, raw = _http_request(
                f"{base}/api/workspaces/orders-benchmark/sync",
                method="POST",
                payload={},
            )
            self.assertEqual(code, 200)
            sync_data = json.loads(raw)
            self.assertEqual(sync_data["workspace"]["node_count"], 25)
            self.assertEqual(sync_data["workspace"]["unaligned_node_ids"], [])

            code, raw = _http_request(
                f"{base}/api/workspaces/orders-benchmark/deduce",
                method="POST",
                payload={},
            )
            self.assertEqual(code, 200)
            self.assertEqual(len(json.loads(raw)["chains"]), 3)

            code, raw = _http_request(
                f"{base}/api/workspaces/orders-benchmark/verify",
                method="POST",
                payload={},
            )
            self.assertEqual(code, 200)
            verify_data = json.loads(raw)
            self.assertEqual(len(verify_data["verified"]), 2)

            code, raw = _http_request(
                f"{base}/api/workspaces/orders-benchmark/close",
                method="POST",
                payload={},
            )
            self.assertEqual(code, 200)
            close_data = json.loads(raw)
            self.assertEqual(len(close_data["proofs"]), 2)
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
            code, raw = _http_request(f"{base}/api/workspaces")
            self.assertEqual(code, 200)
            self.assertEqual(json.loads(raw)["store_backend"], "memory")

            code, _ = _http_request(
                f"{base}/api/workspaces/orders-benchmark/sync",
                method="POST",
                payload={},
            )
            self.assertEqual(code, 200)
            self.assertEqual(len(custom_store.list_nodes(project_id="orders-benchmark")), 25)
        finally:
            server.shutdown()
            server.server_close()


if __name__ == "__main__":
    unittest.main()
