"""True subprocess stdio MCP end-to-end tests for M15 stateful verification,
M16-A evidence grading & code anchoring, zero-config onboarding, and CVE runtime guardrails.

Covers all remaining MCP tools not exercised by ``tests/test_mcp_stdio_e2e.py`` so that
every single tool exposed by ``wallfacer mcp`` has real stdio JSON-RPC 2.0 E2E coverage:

- Zero-config onboarding: ``wallfacer_init_workspace``, ``wallfacer_configure_source``,
  ``wallfacer_list_gaps``, ``wallfacer_check_readiness``, ``wallfacer_run_pipeline``.
- CVE runtime safety boundary: ``wallfacer_verify_cve_runtime``.
- M15 + M16-A interactive stateful loop against a real loopback HTTP target:
  ``wallfacer_sandbox_request``, ``wallfacer_record_stateful_finding``,
  ``wallfacer_anchor_runtime_observation``, ``wallfacer_refute_runtime_observation``,
  ``wallfacer_sandbox_session_reset``, ``wallfacer_replay_stateful_closure``,
  plus SARIF / run-artifact / Web Dashboard parity verification.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any
from urllib import request as urllib_request

from wallfacer.cli.sarif import chains_to_sarif
from wallfacer.models import (
    ChainStatus,
    ConnectorMode,
    ControlLayer,
    DataSourceConfig,
    VerificationConfig,
    WorkspaceConfig,
)
from wallfacer.web.server import WebServerConfig, create_workbench_server
from wallfacer.workspace import LocalWorkspaceManager, WorkspaceStatus
from wallfacer.workspace.runs import save_run_audit

REPO_ROOT = Path(__file__).resolve().parents[1]


class _McpStdioClient:
    """Line-delimited JSON-RPC 2.0 client talking to a real ``wallfacer mcp`` subprocess."""

    def __init__(self, allow_root: Path) -> None:
        env = dict(os.environ)
        existing_pp = env.get("PYTHONPATH", "")
        src_path = str(REPO_ROOT / "src")
        env["PYTHONPATH"] = f"{src_path}{os.pathsep}{existing_pp}" if existing_pp else src_path
        self._proc = subprocess.Popen(  # noqa: S603
            [
                sys.executable,
                "-m",
                "wallfacer.cli",
                "mcp",
                "--allow-root",
                str(allow_root),
            ],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            env=env,
        )
        self._next_id = 0

    def close(self) -> None:
        if self._proc.stdin:
            try:
                self._proc.stdin.close()
            except OSError:
                pass
        try:
            self._proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            self._proc.kill()
            self._proc.wait(timeout=5)
        for stream in (self._proc.stdout, self._proc.stderr):
            if stream:
                try:
                    stream.close()
                except OSError:
                    pass

    def handshake(self) -> set[str]:
        init_resp = self.request(
            "initialize",
            {
                "protocolVersion": "2024-11-05",
                "capabilities": {},
                "clientInfo": {"name": "m15-m16-e2e-agent", "version": "1.0"},
            },
        )
        if "result" not in init_resp:
            raise AssertionError(f"MCP initialize failed: {init_resp}")
        self.send_notification("notifications/initialized")
        tools_resp = self.request("tools/list")
        return {str(t["name"]) for t in tools_resp["result"]["tools"]}

    def send_notification(self, method: str, params: dict[str, Any] | None = None) -> None:
        assert self._proc.stdin is not None
        payload: dict[str, Any] = {"jsonrpc": "2.0", "method": method}
        if params is not None:
            payload["params"] = params
        self._proc.stdin.write(json.dumps(payload) + "\n")
        self._proc.stdin.flush()

    def request(self, method: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        assert self._proc.stdin is not None
        assert self._proc.stdout is not None
        self._next_id += 1
        req_id = self._next_id
        payload: dict[str, Any] = {"jsonrpc": "2.0", "id": req_id, "method": method}
        if params is not None:
            payload["params"] = params
        self._proc.stdin.write(json.dumps(payload) + "\n")
        self._proc.stdin.flush()
        raw_line = self._proc.stdout.readline()
        if not raw_line:
            stderr_text = self._proc.stderr.read() if self._proc.stderr else ""
            raise AssertionError(f"MCP subprocess closed stdout prematurely; stderr={stderr_text!r}")
        resp = json.loads(raw_line)
        if resp.get("id") != req_id:
            raise AssertionError(f"Mismatched JSON-RPC id: expected {req_id}, got {resp}")
        return resp

    def call_tool(
        self, name: str, arguments: dict[str, Any]
    ) -> tuple[dict[str, Any], dict[str, Any] | None]:
        resp = self.request("tools/call", {"name": name, "arguments": arguments})
        if "error" in resp:
            return resp, None
        result = resp.get("result") or {}
        if result.get("isError"):
            return resp, None
        content = result.get("content") or []
        text = str(content[0].get("text") or "") if content else ""
        return resp, json.loads(text) if text else {}


class _StatefulOrdersTargetState:
    """Mutable state for the loopback HTTP stateful-workflow target."""

    def __init__(self) -> None:
        self.patched: bool = False
        self.orders: dict[str, dict[str, str]] = {}
        self.next_order_num: int = 1
        self.valid_cookie: str = "sid=e2e-user-session-001"
        self.login_hits: int = 0


def _make_stateful_target_handler(
    state: _StatefulOrdersTargetState,
) -> type[BaseHTTPRequestHandler]:
    class _Handler(BaseHTTPRequestHandler):
        def log_message(self, fmt: str, *args: Any) -> None:
            return

        def _write_json(
            self,
            status: int,
            payload: dict[str, Any],
            extra_headers: dict[str, str] | None = None,
        ) -> None:
            raw = json.dumps(payload).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            for k, v in (extra_headers or {}).items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(raw)

        def _is_authenticated(self) -> bool:
            return state.valid_cookie in (self.headers.get("Cookie") or "")

        def do_GET(self) -> None:
            if self.path == "/api/health":
                self._write_json(200, {"ok": True, "service": "orders-stateful"})
                return
            if self.path.startswith("/api/orders/"):
                if not self._is_authenticated():
                    self._write_json(401, {"error": "login required"})
                    return
                order_id = self.path.removeprefix("/api/orders/").strip("/")
                order = state.orders.get(order_id)
                if order is None:
                    self._write_json(404, {"error": "not found"})
                    return
                self._write_json(200, order)
                return
            self._write_json(404, {"error": "unknown route"})

        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length") or "0")
            raw = self.rfile.read(length).decode("utf-8", "replace") if length else ""
            try:
                body = json.loads(raw) if raw else {}
            except json.JSONDecodeError:
                body = {}

            if self.path == "/api/login":
                state.login_hits += 1
                self._write_json(
                    200,
                    {"ok": True, "user": body.get("username", "operator")},
                    extra_headers={"Set-Cookie": f"{state.valid_cookie}; Path=/; HttpOnly"},
                )
                return

            if self.path == "/api/orders":
                if not self._is_authenticated():
                    self._write_json(401, {"error": "login required"})
                    return
                order_id = f"ord-{state.next_order_num}"
                state.next_order_num += 1
                order = {"id": order_id, "owner": "operator", "status": "PENDING"}
                state.orders[order_id] = order
                self._write_json(201, order)
                return

            if self.path.startswith("/api/orders/") and self.path.endswith("/approve"):
                if not self._is_authenticated():
                    self._write_json(401, {"error": "login required"})
                    return
                order_id = self.path.removeprefix("/api/orders/").removesuffix("/approve").strip("/")
                order = state.orders.get(order_id) or {
                    "id": order_id,
                    "owner": "operator",
                    "status": "PENDING",
                }
                if state.patched:
                    self._write_json(403, {"error": "admin role required to approve order"})
                    return
                order["status"] = "APPROVED"
                state.orders[order_id] = order
                self._write_json(200, order)
                return

            self._write_json(404, {"error": "unknown route"})

    return _Handler


class M15M16McpStatefulAndOnboardingE2ETests(unittest.TestCase):
    """Real subprocess MCP stdio E2E for onboarding, CVE guardrails, and M15/M16-A closure."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp_root = Path(self._tmp.name)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_zero_config_onboarding_disabled_layers_and_cve_guardrail_stdio_e2e(self) -> None:
        ws_dir = self.tmp_root / "fresh-app"
        app_dir = ws_dir / "app"
        waf_dir = ws_dir / "waf"
        app_dir.mkdir(parents=True)
        waf_dir.mkdir(parents=True)

        # Minimal FastAPI-style Python app with a clear SQLi sink and SARIF finding
        (app_dir / "main.py").write_text(
            "from fastapi import FastAPI\n"
            "app = FastAPI()\n\n"
            "@app.get('/api/items')\n"
            "def list_items(q: str = ''):\n"
            "    cursor.execute('SELECT * FROM items WHERE name = ' + q)\n"
            "    return {'items': []}\n",
            encoding="utf-8",
        )
        (ws_dir / "sast.sarif").write_text(
            json.dumps(
                {
                    "version": "2.1.0",
                    "runs": [
                        {
                            "tool": {"driver": {"name": "semgrep"}},
                            "results": [
                                {
                                    "ruleId": "python.lang.security.audit.formatted-sql-query",
                                    "message": {"text": "SQL injection in list_items"},
                                    "properties": {"cwe": ["CWE-89"]},
                                    "locations": [
                                        {
                                            "physicalLocation": {
                                                "artifactLocation": {"uri": "app/main.py"},
                                                "region": {"startLine": 6},
                                            }
                                        }
                                    ],
                                }
                            ],
                        }
                    ],
                }
            ),
            encoding="utf-8",
        )
        (waf_dir / "rules.conf").write_text(
            'SecRule ARGS "@detectSQLi" "id:942100,phase:2,deny,status:403,msg:\'SQLi\'"\n',
            encoding="utf-8",
        )

        client = _McpStdioClient(allow_root=self.tmp_root)
        try:
            tool_names = client.handshake()
            for required in (
                "wallfacer_init_workspace",
                "wallfacer_configure_source",
                "wallfacer_list_gaps",
                "wallfacer_verify_cve_runtime",
                "wallfacer_sandbox_request",
                "wallfacer_sandbox_session_reset",
                "wallfacer_record_stateful_finding",
                "wallfacer_anchor_runtime_observation",
                "wallfacer_refute_runtime_observation",
                "wallfacer_replay_stateful_closure",
            ):
                self.assertIn(required, tool_names)

            # 1. Cold-start init with disabled optional layers
            _, init_res = client.call_tool(
                "wallfacer_init_workspace",
                {
                    "directory": str(ws_dir),
                    "project_id": "fresh-app",
                    "name": "Fresh App Onboarding",
                    "disabled_layers": ["edr", "host", "cloud"],
                    "sandbox": "local_rule",
                },
            )
            assert init_res is not None
            self.assertTrue((ws_dir / "wallfacer.yaml").is_file())
            self.assertTrue((ws_dir / ".env.local.example").is_file())
            self.assertEqual(sorted(init_res.get("disabled_layers") or []), ["cloud", "edr", "host"])

            # 2. Attach WAF rule snapshot via wallfacer_configure_source (upsert)
            _, cfg_res = client.call_tool(
                "wallfacer_configure_source",
                {
                    "workspace": str(ws_dir),
                    "action": "upsert",
                    "source_id": "src-waf-coraza",
                    "layer": "waf",
                    "provider": "coraza",
                    "location": "waf/rules.conf",
                    "mode": "offline_snapshot",
                },
            )
            assert cfg_res is not None
            self.assertEqual(cfg_res.get("action"), "upsert")

            # Toggle optional layer off & back on via configure_source
            _, dis_res = client.call_tool(
                "wallfacer_configure_source",
                {"workspace": str(ws_dir), "action": "enable_layer", "layer": "cloud"},
            )
            assert dis_res is not None
            self.assertNotIn("cloud", dis_res.get("disabled_layers") or [])
            _, re_dis = client.call_tool(
                "wallfacer_configure_source",
                {"workspace": str(ws_dir), "action": "disable_layer", "layer": "cloud"},
            )
            assert re_dis is not None
            self.assertIn("cloud", re_dis.get("disabled_layers") or [])

            # 3. Check readiness + gaps
            _, readiness = client.call_tool("wallfacer_check_readiness", {"workspace": str(ws_dir)})
            assert readiness is not None
            self.assertTrue(readiness.get("ready"), f"Expected ready workspace: {readiness}")

            _, gaps = client.call_tool(
                "wallfacer_list_gaps", {"workspace": str(ws_dir), "sync": True}
            )
            assert gaps is not None
            self.assertEqual(gaps.get("schema_version"), "wallfacer.gaps.v1")
            missing_layer_gaps = [
                g for g in (gaps.get("gaps") or []) if g.get("category") == "missing_layer"
            ]
            # Disabled layers (edr/host/cloud) must not be flagged as missing_layer gaps.
            self.assertEqual(missing_layer_gaps, [])

            # 4. Run pipeline on newly onboarded workspace
            _, pipe = client.call_tool(
                "wallfacer_run_pipeline",
                {"workspace": str(ws_dir), "verify": True, "save_run": True},
            )
            assert pipe is not None
            self.assertGreaterEqual(int(pipe.get("chain_count") or 0), 1)

            # 5. CVE runtime guardrail: undeclared container MUST be rejected over MCP stdio
            cve_raw, cve_parsed = client.call_tool(
                "wallfacer_verify_cve_runtime",
                {"workspace": str(ws_dir), "container": "undeclared-host-container"},
            )
            self.assertIsNone(
                cve_parsed,
                f"Undeclared container should be rejected by MCP guardrail: {cve_raw}",
            )
        finally:
            client.close()

    def test_m15_m16_stateful_chaining_grading_anchoring_refutation_and_closure_e2e(self) -> None:
        target_state = _StatefulOrdersTargetState()
        target_srv = HTTPServer(("127.0.0.1", 0), _make_stateful_target_handler(target_state))
        target_port = target_srv.server_address[1]
        target_url = f"http://127.0.0.1:{target_port}"
        target_thread = threading.Thread(target=target_srv.serve_forever, daemon=True)
        target_thread.start()

        ws_dir = self.tmp_root / "stateful-orders-ws"
        app_dir = ws_dir / "app"
        app_dir.mkdir(parents=True)
        (app_dir / "orders.py").write_text(
            "from fastapi import FastAPI\n"
            "app = FastAPI()\n\n"
            "@app.post('/api/orders/{id}/approve')\n"
            "def approve_order(order_id: str):\n"
            "    return {'id': order_id, 'status': 'APPROVED'}\n\n"
            "@app.get('/api/health')\n"
            "def healthcheck():\n"
            "    return {'ok': True}\n",
            encoding="utf-8",
        )

        manager = LocalWorkspaceManager()
        ws = WorkspaceConfig(
            project_id="stateful-orders",
            name="Stateful Orders E2E",
            root_dir=str(ws_dir),
            disabled_layers=[
                ControlLayer.WAF,
                ControlLayer.EDR,
                ControlLayer.HOST,
                ControlLayer.CLOUD,
            ],
            sources=[
                DataSourceConfig(
                    source_id="src-code",
                    layer=ControlLayer.CODE,
                    provider="local_code",
                    location="app",
                    mode=ConnectorMode.OFFLINE_SNAPSHOT,
                )
            ],
            verification=VerificationConfig(
                sandbox="live",
                options={"target_base_url": target_url},
            ),
        )
        manager.save_workspace(ws)

        client = _McpStdioClient(allow_root=self.tmp_root)
        try:
            client.handshake()

            # 1. Multi-step stateful exploit over real loopback HTTP via MCP stdio
            _, login_res = client.call_tool(
                "wallfacer_sandbox_request",
                {
                    "workspace": str(ws_dir),
                    "method": "POST",
                    "path": "/api/login",
                    "json_body": {"username": "operator"},
                    "session_id": "atk-sess",
                },
            )
            assert login_res is not None
            self.assertEqual(login_res["status_code"], 200)
            self.assertIn("sid", login_res.get("cookie_names") or [])
            login_receipt = str(login_res["receipt_id"])

            _, create_res = client.call_tool(
                "wallfacer_sandbox_request",
                {
                    "workspace": str(ws_dir),
                    "method": "POST",
                    "path": "/api/orders",
                    "json_body": {"item": "laptop"},
                    "session_id": "atk-sess",
                },
            )
            assert create_res is not None
            self.assertEqual(create_res["status_code"], 201)
            create_receipt = str(create_res["receipt_id"])
            self.assertIn("ord-1", str(create_res.get("body_snippet") or ""))

            _, approve_res = client.call_tool(
                "wallfacer_sandbox_request",
                {
                    "workspace": str(ws_dir),
                    "method": "POST",
                    "path": "/api/orders/ord-1/approve",
                    "session_id": "atk-sess",
                },
            )
            assert approve_res is not None
            self.assertEqual(approve_res["status_code"], 200)
            self.assertIn("APPROVED", str(approve_res.get("body_snippet") or ""))
            approve_receipt = str(approve_res["receipt_id"])

            # 2. Record stateful finding WITHOUT code anchor -> M16-A grades as 'observed'
            _, obs_res = client.call_tool(
                "wallfacer_record_stateful_finding",
                {
                    "workspace": str(ws_dir),
                    "title": "Unprivileged order approval workflow bypass",
                    "vuln_type": "workflow_bypass",
                    "summary": "Operator approved PENDING order without admin role",
                    "receipt_ids": [login_receipt, create_receipt, approve_receipt],
                    "verbatim_quotes": {approve_receipt: '"status": "APPROVED"'},
                    "entry_point": "/api/orders/ord-1/approve",
                },
            )
            assert obs_res is not None
            self.assertEqual(obs_res["evidence_grade"], "observed")
            self.assertEqual(obs_res["node_type"], "runtime_observation")
            self.assertEqual(obs_res["next_action"], "anchor_runtime_observation")
            obs_id = str(obs_res["node_id"])

            # 3. Pipeline & gaps before anchoring: 0 deduced chains, 1 unanchored observation gap
            _, pipe_before = client.call_tool(
                "wallfacer_run_pipeline",
                {"workspace": str(ws_dir), "save_run": True},
            )
            assert pipe_before is not None
            self.assertEqual(pipe_before["chain_count"], 0)
            self.assertEqual(pipe_before["observations_by_grade"]["observed"], 1)
            self.assertEqual(pipe_before["white_box_anchoring_rate"], 0.0)

            _, gaps_before = client.call_tool(
                "wallfacer_list_gaps", {"workspace": str(ws_dir), "sync": True}
            )
            assert gaps_before is not None
            obs_gaps = [
                g
                for g in (gaps_before.get("gaps") or [])
                if g.get("category") == "unanchored_runtime_observation"
            ]
            self.assertEqual(len(obs_gaps), 1)
            self.assertEqual(obs_gaps[0]["recommended_tool"], "wallfacer_anchor_runtime_observation")

            # 4. Closure replay against unanchored observation MUST NOT be closure_eligible
            _, unanchored_closure = client.call_tool(
                "wallfacer_replay_stateful_closure",
                {
                    "workspace": str(ws_dir),
                    "finding_id": obs_id,
                    "attack_receipt_ids": [login_receipt, create_receipt, approve_receipt],
                    "attack_indicator_quote": '"status": "APPROVED"',
                },
            )
            assert unanchored_closure is not None
            self.assertFalse(unanchored_closure["closure_eligible"])
            self.assertEqual(unanchored_closure["closure_reason"], "no_code_anchor")

            # 5. Anchor guardrail: forged verbatim quote MUST be rejected
            forged_raw, forged_parsed = client.call_tool(
                "wallfacer_anchor_runtime_observation",
                {
                    "workspace": str(ws_dir),
                    "observation_id": obs_id,
                    "evidence_refs": ["app/orders.py:4-6"],
                    "code_quotes": {"app/orders.py:4-6": "if current_user.role != 'admin':"},
                    "rationale": "Forged quote should fail",
                },
            )
            self.assertIsNone(
                forged_parsed,
                f"Forged code_quote should have been rejected: {forged_raw}",
            )

            # 6. Genuine white-box code anchoring promotes observation -> code_anchored CODE_SINK
            _, anchored = client.call_tool(
                "wallfacer_anchor_runtime_observation",
                {
                    "workspace": str(ws_dir),
                    "observation_id": obs_id,
                    "evidence_refs": ["app/orders.py:4-6"],
                    "code_quotes": {"app/orders.py:4-6": "def approve_order(order_id: str):"},
                    "rationale": "Missing admin authorization check in approve_order handler.",
                },
            )
            assert anchored is not None
            self.assertTrue(anchored["anchored"])
            self.assertEqual(anchored["evidence_grade"], "code_anchored")
            sink_node_id = str(anchored["sink_node_id"])
            self.assertFalse(anchored["endpoint_unresolved"])

            # 7. Record a second benign observation on /api/health and refute it with code evidence
            _, health_res = client.call_tool(
                "wallfacer_sandbox_request",
                {
                    "workspace": str(ws_dir),
                    "method": "GET",
                    "path": "/api/health",
                    "session_id": "health-sess",
                },
            )
            assert health_res is not None
            health_receipt = str(health_res["receipt_id"])
            _, fp_obs = client.call_tool(
                "wallfacer_record_stateful_finding",
                {
                    "workspace": str(ws_dir),
                    "title": "Public health endpoint accessible",
                    "vuln_type": "auth_bypass",
                    "summary": "Healthcheck returned 200 without auth",
                    "receipt_ids": [health_receipt],
                    "entry_point": "/api/health",
                },
            )
            assert fp_obs is not None
            fp_obs_id = str(fp_obs["node_id"])

            _, refuted = client.call_tool(
                "wallfacer_refute_runtime_observation",
                {
                    "workspace": str(ws_dir),
                    "observation_id": fp_obs_id,
                    "rationale": "Intentional unauthenticated liveness endpoint.",
                    "evidence_refs": ["app/orders.py:8-10"],
                    "code_quotes": {"app/orders.py:8-10": "def healthcheck():"},
                },
            )
            assert refuted is not None
            self.assertTrue(refuted["refuted"])
            self.assertEqual(refuted["evidence_grade"], "refuted")

            # 8. Pipeline after anchoring + refutation -> 1 deduced chain, 100% anchoring rate
            _, pipe_after = client.call_tool(
                "wallfacer_run_pipeline",
                {"workspace": str(ws_dir), "save_run": True},
            )
            assert pipe_after is not None
            self.assertEqual(pipe_after["chain_count"], 1)
            self.assertEqual(pipe_after["white_box_anchoring_rate"], 1.0)
            after_run_id = str(pipe_after["run_id"])
            exploration_path = ws_dir / "runs" / after_run_id / "exploration.jsonl"
            self.assertTrue(exploration_path.is_file())
            self.assertTrue((ws_dir / "runs" / "mcp-stateful-findings.json").is_file())

            # Verify SARIF export & Web Dashboard API stay consistent with M16-A anchoring metrics
            status_obj = WorkspaceStatus(
                project_id=ws.project_id,
                workspace_name=ws.name,
                source_statuses={},
                node_count=1,
                edge_count=1,
                unaligned_node_ids=(),
                chain_counts_by_status={ChainStatus.EXPLOITABLE: 1},
            )
            sarif_doc = chains_to_sarif(status_obj, [])
            self.assertEqual(sarif_doc["version"], "2.1.0")

            anchoring_metrics = {
                "observations_by_grade": pipe_after["observations_by_grade"],
                "white_box_anchoring_rate": pipe_after["white_box_anchoring_rate"],
            }
            audit_run_dir = save_run_audit(
                ws_dir,
                status_obj,
                [],
                run_id=after_run_id,
                anchoring_metrics=anchoring_metrics,
            )
            self.assertTrue((audit_run_dir / "summary.json").is_file())

            web_srv = create_workbench_server(
                [str(ws_dir)], config=WebServerConfig(host="127.0.0.1", port=0)
            )
            web_port = web_srv.server_address[1]
            web_thread = threading.Thread(target=web_srv.serve_forever, daemon=True)
            web_thread.start()
            try:
                with urllib_request.urlopen(
                    f"http://127.0.0.1:{web_port}/api/workspaces/{ws.project_id}/runs/{after_run_id}",
                    timeout=5,
                ) as resp:
                    run_payload = json.loads(resp.read().decode("utf-8"))
                self.assertEqual(run_payload["white_box_anchoring_rate"], 1.0)
                with urllib_request.urlopen(
                    f"http://127.0.0.1:{web_port}/api/workspaces/{ws.project_id}/runs/{after_run_id}/lineage",
                    timeout=5,
                ) as resp:
                    lineage_payload = json.loads(resp.read().decode("utf-8"))
                self.assertEqual(lineage_payload.get("run_id"), after_run_id)
            finally:
                web_srv.shutdown()
                web_srv.server_close()

            # 9. Reset stateful session, apply code fix on target, and prove stateful closure
            _, reset_res = client.call_tool(
                "wallfacer_sandbox_session_reset",
                {"workspace": str(ws_dir), "session_id": "atk-sess"},
            )
            assert reset_res is not None
            self.assertGreaterEqual(int(reset_res.get("cleared_cookie_jars") or 0), 1)

            # Simulate deploying the authorization fix on the sandbox target
            target_state.patched = True

            _, closed_res = client.call_tool(
                "wallfacer_replay_stateful_closure",
                {
                    "workspace": str(ws_dir),
                    "finding_id": sink_node_id,
                    "attack_steps": [
                        {
                            "method": "POST",
                            "path": "/api/login",
                            "json_body": {"username": "operator"},
                        },
                        {
                            "method": "POST",
                            "path": "/api/orders",
                            "json_body": {"item": "laptop"},
                        },
                        {
                            "method": "POST",
                            "path": "/api/orders/ord-1/approve",
                        },
                    ],
                    "attack_indicator_quote": '"status": "APPROVED"',
                    "benign_steps": [
                        {
                            "method": "POST",
                            "path": "/api/login",
                            "json_body": {"username": "operator"},
                        },
                        {
                            "method": "GET",
                            "path": "/api/orders/ord-1",
                            "expect_status": 200,
                        },
                    ],
                },
            )
            assert closed_res is not None
            self.assertTrue(closed_res["closed"], f"Expected stateful closure: {closed_res}")
            self.assertTrue(closed_res["closure_eligible"])
            self.assertEqual(closed_res["closure_reason"], "verified_closed")
            self.assertTrue(closed_res["attack_blocked"])
            self.assertTrue(closed_res["control_passed"])
        finally:
            client.close()
            target_srv.shutdown()
            target_srv.server_close()


if __name__ == "__main__":
    unittest.main()
