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

import base64
import hashlib
import http.client
import io
import json
import os
import re
import shutil
import socket
import struct
import subprocess
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.parse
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


class _MinimalCdpClient:
    """Tiny stdlib-only RFC6455 client for loopback Chrome DevTools Protocol."""

    def __init__(self, ws_url: str, *, timeout: float = 10.0) -> None:
        parsed = urllib.parse.urlparse(ws_url)
        host = parsed.hostname or "127.0.0.1"
        port = parsed.port or 80
        path = parsed.path or "/"
        if parsed.query:
            path = f"{path}?{parsed.query}"
        self._sock = socket.create_connection((host, port), timeout=timeout)
        self._sock.settimeout(timeout)
        key = base64.b64encode(os.urandom(16)).decode("ascii")
        handshake = (
            f"GET {path} HTTP/1.1\r\n"
            f"Host: {host}:{port}\r\n"
            "Upgrade: websocket\r\n"
            "Connection: Upgrade\r\n"
            f"Sec-WebSocket-Key: {key}\r\n"
            "Sec-WebSocket-Version: 13\r\n\r\n"
        )
        self._sock.sendall(handshake.encode("ascii"))
        buf = b""
        while b"\r\n\r\n" not in buf:
            chunk = self._sock.recv(4096)
            if not chunk:
                raise RuntimeError("CDP websocket handshake closed prematurely")
            buf += chunk
        header_bytes, self._leftover = buf.split(b"\r\n\r\n", 1)
        expected_accept = base64.b64encode(
            hashlib.sha1((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode("ascii")).digest()  # noqa: S324
        ).decode("ascii")
        if expected_accept.encode("ascii") not in header_bytes:
            raise RuntimeError(f"Unexpected CDP handshake response: {header_bytes!r}")
        self._msg_id = 0
        self.events: list[dict[str, Any]] = []

    def close(self) -> None:
        try:
            self._sock.close()
        except OSError:
            pass

    def _recv_exact(self, n: int) -> bytes:
        chunks: list[bytes] = []
        remaining = n
        if self._leftover:
            take = min(remaining, len(self._leftover))
            chunks.append(self._leftover[:take])
            self._leftover = self._leftover[take:]
            remaining -= take
        while remaining > 0:
            chunk = self._sock.recv(remaining)
            if not chunk:
                raise EOFError("CDP websocket closed")
            chunks.append(chunk)
            remaining -= len(chunk)
        return b"".join(chunks)

    def _send_text(self, text: str) -> None:
        payload = text.encode("utf-8")
        mask_key = os.urandom(4)
        header = bytearray([0x81])
        length = len(payload)
        if length < 126:
            header.append(0x80 | length)
        elif length < 65536:
            header.append(0x80 | 126)
            header.extend(struct.pack("!H", length))
        else:
            header.append(0x80 | 127)
            header.extend(struct.pack("!Q", length))
        header.extend(mask_key)
        masked = bytes(b ^ mask_key[i % 4] for i, b in enumerate(payload))
        self._sock.sendall(bytes(header) + masked)

    def _recv_frame(self) -> tuple[int, bytes]:
        b1, b2 = self._recv_exact(2)
        opcode = b1 & 0x0F
        masked = bool(b2 & 0x80)
        length = b2 & 0x7F
        if length == 126:
            length = struct.unpack("!H", self._recv_exact(2))[0]
        elif length == 127:
            length = struct.unpack("!Q", self._recv_exact(8))[0]
        mask_key = self._recv_exact(4) if masked else b""
        data = self._recv_exact(length)
        if masked:
            data = bytes(b ^ mask_key[i % 4] for i, b in enumerate(data))
        return opcode, data

    def send(self, method: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        self._msg_id += 1
        req_id = self._msg_id
        self._send_text(json.dumps({"id": req_id, "method": method, "params": params or {}}))
        while True:
            opcode, data = self._recv_frame()
            if opcode == 0x9:  # ping -> pong
                continue
            if opcode == 0x8:  # close
                raise EOFError("CDP server closed websocket")
            if opcode != 0x1:
                continue
            msg = json.loads(data.decode("utf-8"))
            if msg.get("id") == req_id:
                return msg
            if "method" in msg:
                self.events.append(msg)

    def eval_js(self, expression: str) -> Any:
        resp = self.send(
            "Runtime.evaluate",
            {
                "expression": expression,
                "returnByValue": True,
                "awaitPromise": True,
            },
        )
        result = resp.get("result", {}).get("result", {})
        if resp.get("result", {}).get("exceptionDetails"):
            raise AssertionError(f"JS exception: {resp['result']['exceptionDetails']}")
        return result.get("value")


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
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe_sock:
            probe_sock.bind(("127.0.0.1", 0))
            cdp_port = probe_sock.getsockname()[1]

        user_data_dir = self.tmp_root / "chrome-dom-profile"
        chrome_proc = subprocess.Popen(  # noqa: S603
            [
                browser,
                "--headless=new",
                "--disable-gpu",
                "--disable-dev-shm-usage",
                "--no-sandbox",
                "--no-first-run",
                "--no-default-browser-check",
                "--disable-background-networking",
                "--no-proxy-server",
                f"--remote-debugging-port={cdp_port}",
                f"--user-data-dir={user_data_dir}",
                f"http://127.0.0.1:{port}/",
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            text=True,
        )
        cdp: _MinimalCdpClient | None = None
        try:
            ws_url = ""
            deadline = time.monotonic() + 25.0
            while time.monotonic() < deadline:
                if chrome_proc.poll() is not None:
                    break
                try:
                    code, targets = _http_get_json(f"http://127.0.0.1:{cdp_port}/json/list")
                    if code == 200 and isinstance(targets, list):
                        for item in targets:
                            if item.get("type") == "page" and item.get("webSocketDebuggerUrl"):
                                ws_url = str(item["webSocketDebuggerUrl"])
                                break
                    if ws_url:
                        break
                except Exception:
                    pass
                time.sleep(0.2)
            self.assertTrue(ws_url, "Chrome CDP endpoint did not come up in time")

            cdp = _MinimalCdpClient(ws_url, timeout=15.0)
            cdp.send("Runtime.enable")
            dom = ""
            deadline = time.monotonic() + 15.0
            while time.monotonic() < deadline:
                dom = str(
                    cdp.eval_js(
                        "document.documentElement ? document.documentElement.outerHTML : ''"
                    )
                    or ""
                )
                if (
                    "java-lab" in dom
                    and "SSE Live" in dom
                    and "Exploration Lineage (SVG / Mermaid)" in dom
                ):
                    break
                time.sleep(0.25)

            exceptions = [
                ev for ev in cdp.events if ev.get("method") == "Runtime.exceptionThrown"
            ]
            self.assertEqual(exceptions, [], f"Uncaught JS exceptions in Chrome: {exceptions}")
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
            if cdp is not None:
                cdp.close()
            chrome_proc.terminate()
            try:
                chrome_proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                chrome_proc.kill()
            if chrome_proc.stderr:
                chrome_proc.stderr.close()
            server.shutdown()
            server.server_close()

    def test_live_sse_stream_pushes_updates_while_cli_run_executes(self) -> None:
        """Keep a real /events SSE stream open while a CLI run executes and persists."""
        bench_dir = self._copy_example("orders-benchmark")
        server = create_workbench_server(
            [str(bench_dir)],
            config=WebServerConfig(host="127.0.0.1", port=0, open_browser=False, read_only=True),
        )
        port = server.server_address[1]
        srv_thread = threading.Thread(target=server.serve_forever, daemon=True)
        srv_thread.start()

        received_frames: list[tuple[str, dict[str, Any]]] = []
        first_frame_ready = threading.Event()
        completed_frame_ready = threading.Event()
        stream_errors: list[BaseException] = []
        response_holder: list[Any] = []

        def _consume_sse() -> None:
            url = f"http://127.0.0.1:{port}/api/workspaces/orders-benchmark/events"
            req = urllib.request.Request(url, headers={"Origin": f"http://127.0.0.1:{port}"})  # noqa: S310
            try:
                resp = urllib.request.urlopen(req, timeout=15)  # noqa: S310
                response_holder.append(resp)
                event_name = ""
                data_lines: list[str] = []
                while True:
                    raw = resp.readline()
                    if not raw:
                        break
                    line = raw.decode("utf-8", errors="replace").rstrip("\r\n")
                    if line.startswith("event:"):
                        event_name = line.split(":", 1)[1].strip()
                    elif line.startswith("data:"):
                        data_lines.append(line.split(":", 1)[1].strip())
                    elif line == "" and data_lines:
                        payload = json.loads("\n".join(data_lines))
                        received_frames.append((event_name, payload))
                        first_frame_ready.set()
                        runs = payload.get("runs") or []
                        if any(
                            r.get("status") == "completed"
                            and sum(
                                int(v)
                                for v in (
                                    (r.get("workspace") or {}).get("chain_counts_by_status") or {}
                                ).values()
                            )
                            >= 3
                            for r in runs
                        ):
                            completed_frame_ready.set()
                            break
                        event_name = ""
                        data_lines = []
            except BaseException as exc:  # pragma: no cover - surfaced in assertion
                stream_errors.append(exc)
            finally:
                for resp in response_holder:
                    try:
                        resp.close()
                    except Exception:
                        pass

        sse_thread = threading.Thread(target=_consume_sse, daemon=True)
        sse_thread.start()
        try:
            self.assertTrue(first_frame_ready.wait(timeout=5.0), f"No initial SSE frame: {stream_errors}")
            self.assertEqual(received_frames[0][0], "snapshot")
            self.assertEqual(received_frames[0][1].get("runs"), [])

            # Run the real CLI pipeline while the SSE connection stays open.
            self._run_cli_json(
                [
                    "run",
                    "--workspace",
                    str(bench_dir),
                    "--verify",
                    "--close",
                    "--save-run",
                    "--format",
                    "json",
                ]
            )

            self.assertTrue(
                completed_frame_ready.wait(timeout=8.0),
                f"SSE stream did not push completed run snapshot; frames={received_frames}, errors={stream_errors}",
            )
            self.assertGreaterEqual(len(received_frames), 2)
            latest_runs = received_frames[-1][1].get("runs") or []
            self.assertEqual(len(latest_runs), 1)
            self.assertEqual(latest_runs[0].get("status"), "completed")
            counts = (latest_runs[0].get("workspace") or {}).get("chain_counts_by_status") or {}
            self.assertGreaterEqual(sum(counts.values()), 3)
            self.assertGreaterEqual(counts.get("closed", 0), 2)
            self.assertEqual(counts.get("mitigated", 0), 1)
            stages = {s["id"]: s["status"] for s in latest_runs[0].get("stages") or []}
            for stage_id in ("sync", "align", "deduce", "verify", "close"):
                self.assertEqual(stages.get(stage_id), "completed")
        finally:
            for resp in response_holder:
                try:
                    resp.close()
                except Exception:
                    pass
            sse_thread.join(timeout=3.0)
            server.shutdown()
            server.server_close()

    def test_headless_chrome_interactive_clicks_and_zero_console_errors(self) -> None:
        """Drive real Chrome over loopback CDP to exercise UI interactions and assert 0 JS errors."""
        browser = _find_headless_browser()
        if browser is None:
            self.skipTest("No headless Chrome/Chromium binary installed")

        bench_dir = self._copy_example("orders-benchmark")
        self._run_cli_json(
            [
                "run",
                "--workspace",
                str(bench_dir),
                "--verify",
                "--close",
                "--save-run",
                "--format",
                "json",
            ]
        )
        self._run_cli_json(
            [
                "run",
                "--workspace",
                str(bench_dir),
                "--save-run",
                "--format",
                "json",
            ]
        )

        server = create_workbench_server(
            [str(bench_dir)],
            config=WebServerConfig(host="127.0.0.1", port=0, open_browser=False, read_only=True),
        )
        port = server.server_address[1]
        srv_thread = threading.Thread(target=server.serve_forever, daemon=True)
        srv_thread.start()

        # Pick an ephemeral loopback port for Chrome DevTools Protocol.
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe_sock:
            probe_sock.bind(("127.0.0.1", 0))
            cdp_port = probe_sock.getsockname()[1]

        user_data_dir = self.tmp_root / "chrome-profile"
        chrome_proc = subprocess.Popen(  # noqa: S603
            [
                browser,
                "--headless=new",
                "--disable-gpu",
                "--disable-dev-shm-usage",
                "--no-sandbox",
                "--no-first-run",
                "--no-default-browser-check",
                "--disable-background-networking",
                "--no-proxy-server",
                f"--remote-debugging-port={cdp_port}",
                f"--user-data-dir={user_data_dir}",
                f"http://127.0.0.1:{port}/",
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            text=True,
        )
        cdp: _MinimalCdpClient | None = None
        try:
            # Wait for DevTools target list to become reachable.
            ws_url = ""
            deadline = time.monotonic() + 25.0
            while time.monotonic() < deadline:
                if chrome_proc.poll() is not None:
                    break
                try:
                    code, targets = _http_get_json(f"http://127.0.0.1:{cdp_port}/json/list")
                    if code == 200 and isinstance(targets, list):
                        for item in targets:
                            if item.get("type") == "page" and item.get("webSocketDebuggerUrl"):
                                ws_url = str(item["webSocketDebuggerUrl"])
                                break
                    if ws_url:
                        break
                except Exception:
                    pass
                time.sleep(0.2)
            self.assertTrue(ws_url, "Chrome CDP endpoint did not come up in time")

            cdp = _MinimalCdpClient(ws_url, timeout=10.0)
            cdp.send("Runtime.enable")
            cdp.send("Page.enable")

            # Wait for dashboard JS to hydrate both persisted runs and finish selectRun().
            hydrated = False
            last_state: Any = None
            deadline = time.monotonic() + 10.0
            while time.monotonic() < deadline:
                last_state = cdp.eval_js(
                    """
                    (() => {
                        const items = document.querySelectorAll('#runsList .run-item').length;
                        const btn = document.getElementById('exportSarifBtn');
                        const mainText = (document.getElementById('mainContent') || {}).textContent || '';
                        return {
                            items,
                            btnDisabled: btn ? btn.disabled : null,
                            hasCoverage: mainText.includes('Asset Coverage Summary')
                        };
                    })()
                    """
                )
                if (
                    isinstance(last_state, dict)
                    and (last_state.get("items") or 0) >= 2
                    and last_state.get("btnDisabled") is False
                    and last_state.get("hasCoverage") is True
                ):
                    hydrated = True
                    break
                time.sleep(0.2)
            self.assertTrue(hydrated, f"Dashboard did not finish hydrating both runs: {last_state}")

            # Verify Export SARIF button became enabled once a run is active.
            sarif_disabled = cdp.eval_js("document.getElementById('exportSarifBtn').disabled")
            self.assertFalse(sarif_disabled)

            # Click the second persisted run item and verify active selection updates.
            clicked_ok = cdp.eval_js(
                """
                (() => {
                    const items = Array.from(document.querySelectorAll('#runsList .run-item'));
                    if (items.length < 2) return false;
                    items[1].click();
                    return true;
                })()
                """
            )
            self.assertTrue(clicked_ok)
            time.sleep(0.6)

            # Click the first run item back and expand a chain row/details element if present.
            interaction_summary = cdp.eval_js(
                """
                (() => {
                    const items = Array.from(document.querySelectorAll('#runsList .run-item'));
                    if (items.length >= 1) items[0].click();
                    const details = Array.from(document.querySelectorAll('details'));
                    details.slice(0, 2).forEach(d => { d.open = true; });
                    const mainText = (document.getElementById('mainContent') || {}).textContent || '';
                    return {
                        runCount: document.getElementById('runCount')?.textContent || '',
                        hasCoverage: mainText.includes('Asset Coverage Summary'),
                        hasChokePoints: mainText.includes('Choke-Point Convergence'),
                        hasLineage: mainText.includes('Exploration Lineage'),
                        detailsCount: details.length
                    };
                })()
                """
            )
            self.assertIsInstance(interaction_summary, dict)
            self.assertEqual(interaction_summary["runCount"], "2")
            self.assertTrue(interaction_summary["hasCoverage"])
            self.assertTrue(interaction_summary["hasChokePoints"])
            self.assertTrue(interaction_summary["hasLineage"])

            # Assert zero uncaught JS exceptions captured over CDP.
            exceptions = [
                ev for ev in cdp.events if ev.get("method") == "Runtime.exceptionThrown"
            ]
            self.assertEqual(exceptions, [], f"Uncaught JS exceptions in Chrome: {exceptions}")
        finally:
            if cdp is not None:
                cdp.close()
            chrome_proc.terminate()
            try:
                chrome_proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                chrome_proc.kill()
            if chrome_proc.stderr:
                chrome_proc.stderr.close()
            server.shutdown()
            server.server_close()

    def test_web_workbench_security_boundaries_secret_redaction_and_m16a_api_e2e(self) -> None:
        """Verify Host/Origin/Sec-Fetch-Site/path-traversal/method/413/415 guardrails & secret redaction."""
        bench_dir = self._copy_example("orders-benchmark")
        secret_token = "wf_web_workbench_secret_do_not_leak_999"
        (bench_dir / ".env.local").write_text(
            f"WALLFACER_LLM_API_KEY={secret_token}\n"
            f"AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY\n",
            encoding="utf-8",
        )
        self._run_cli_json(
            [
                "run",
                "--workspace",
                str(bench_dir),
                "--verify",
                "--save-run",
                "--format",
                "json",
            ]
        )
        persisted = list_persisted_runs(str(bench_dir))
        self.assertGreaterEqual(len(persisted), 1)
        run_id = persisted[0]["run_id"]

        # Part A: Read-only workbench guardrails
        ro_server = create_workbench_server(
            [str(bench_dir)],
            config=WebServerConfig(host="127.0.0.1", port=0, open_browser=False, read_only=True),
        )
        ro_port = ro_server.server_address[1]
        ro_thread = threading.Thread(target=ro_server.serve_forever, daemon=True)
        ro_thread.start()
        try:
            base = f"http://127.0.0.1:{ro_port}"
            same_origin = {"Origin": base}

            # 1. DNS-rebinding Host header rejected with 403 (use http.client so Host is not overwritten).
            conn = http.client.HTTPConnection("127.0.0.1", ro_port, timeout=5)
            try:
                conn.putrequest("GET", "/api/workspaces", skip_host=True)
                conn.putheader("Host", "evil.attacker.invalid")
                conn.endheaders()
                resp = conn.getresponse()
                resp.read()
                self.assertEqual(resp.status, 403)
            finally:
                conn.close()

            # 2. Cross-Origin GET rejected with 403.
            code, _, _ = _http_request(
                f"{base}/api/workspaces",
                headers={"Origin": "https://evil.attacker.invalid"},
            )
            self.assertEqual(code, 403)

            # 3. Path-traversal run_id and project_id rejected with 400/404.
            code, _, _ = _http_request(
                f"{base}/api/workspaces/orders-benchmark/runs/..%2F..%2F.env.local",
                headers=same_origin,
            )
            self.assertIn(code, (400, 404))
            code, _, _ = _http_request(
                f"{base}/api/workspaces/..%2Fetc/runs",
                headers=same_origin,
            )
            self.assertIn(code, (400, 404))

            # 4. Mutating HTTP methods rejected in read-only mode.
            code, _, _ = _http_request(
                f"{base}/api/workspaces/orders-benchmark/deduce",
                method="POST",
                headers={**same_origin, "Content-Type": "application/json"},
                data=b"{}",
            )
            self.assertEqual(code, 405)
            for verb in ("PUT", "DELETE"):
                code, _, _ = _http_request(
                    f"{base}/api/workspaces/orders-benchmark/runs/{run_id}",
                    method=verb,
                    headers=same_origin,
                )
                self.assertIn(code, (405, 501))

            # 5. Secret redaction + M16-A run detail fields across API & SSE.
            endpoints = [
                f"{base}/api/workspaces",
                f"{base}/api/workspaces/orders-benchmark/runs",
                f"{base}/api/workspaces/orders-benchmark/runs/{run_id}",
                f"{base}/api/workspaces/orders-benchmark/runs/{run_id}/sarif",
                f"{base}/api/workspaces/orders-benchmark/runs/{run_id}/lineage",
            ]
            run_detail_payload: dict[str, Any] = {}
            for url in endpoints:
                code, _, body = _http_request(url, headers=same_origin)
                self.assertEqual(code, 200, f"Unexpected status {code} for {url}: {body[:200]}")
                self.assertNotIn(secret_token, body)
                self.assertNotIn("wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", body)
                if url.endswith(f"/runs/{run_id}"):
                    run_detail_payload = json.loads(body)

            self.assertIn("chains", run_detail_payload)
            self.assertTrue(run_detail_payload.get("has_sarif"))

            ev_name, sse_data = _read_first_sse_event(
                f"{base}/api/workspaces/orders-benchmark/events",
                headers=same_origin,
            )
            self.assertTrue(ev_name)
            sse_text = json.dumps(sse_data)
            self.assertNotIn(secret_token, sse_text)
            self.assertNotIn("wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", sse_text)
        finally:
            ro_server.shutdown()
            ro_server.server_close()

        # Part B: Writable workbench 413 Payload Too Large & 415 Unsupported Media Type.
        rw_server = create_workbench_server(
            [str(bench_dir)],
            config=WebServerConfig(
                host="127.0.0.1",
                port=0,
                open_browser=False,
                read_only=False,
                max_body_bytes=1024,
            ),
        )
        rw_port = rw_server.server_address[1]
        rw_thread = threading.Thread(target=rw_server.serve_forever, daemon=True)
        rw_thread.start()
        try:
            rw_base = f"http://127.0.0.1:{rw_port}"
            rw_origin = {"Origin": rw_base}

            # Cross-site Sec-Fetch-Site and cross-origin Referer on mutating POST rejected with 403.
            code, _, _ = _http_request(
                f"{rw_base}/api/workspaces/orders-benchmark/deduce",
                method="POST",
                headers={"Sec-Fetch-Site": "cross-site", "Content-Type": "application/json"},
                data=b"{}",
            )
            self.assertEqual(code, 403)
            code, _, _ = _http_request(
                f"{rw_base}/api/workspaces/orders-benchmark/deduce",
                method="POST",
                headers={"Referer": "https://evil.attacker.invalid/pwn", "Content-Type": "application/json"},
                data=b"{}",
            )
            self.assertEqual(code, 403)

            code, _, _ = _http_request(
                f"{rw_base}/api/workspaces/orders-benchmark/deduce",
                method="POST",
                headers={**rw_origin, "Content-Type": "text/plain"},
                data=b"not-json",
            )
            self.assertEqual(code, 415)

            code, _, _ = _http_request(
                f"{rw_base}/api/workspaces/orders-benchmark/deduce",
                method="POST",
                headers={**rw_origin, "Content-Type": "application/json"},
                data=b'{"pad": "' + (b"x" * 2048) + b'"}',
            )
            self.assertEqual(code, 413)
        finally:
            rw_server.shutdown()
            rw_server.server_close()


if __name__ == "__main__":
    unittest.main()
