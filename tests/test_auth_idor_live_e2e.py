"""End-to-end tests for multi-role AuthSessionProvider, 401 token refresh,
IDOR differential live verification, credential redaction, and benign-control closure.

Spawns real CLI subprocesses (``wallfacer run --verify --save-run`` and
``wallfacer close --apply-sandbox``) against an in-process loopback HTTP target
backed by ``LiveHttpSandbox`` and declarative ``auth_profiles`` with ``${ENV_VAR}``
placeholders resolved from ``.env.local``.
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

from wallfacer.models import (
    ConnectorMode,
    ControlLayer,
    DataSourceConfig,
    VerificationConfig,
    WorkspaceConfig,
)
from wallfacer.service.onboarding import check_workspace_readiness
from wallfacer.workspace import LocalWorkspaceManager

REPO_ROOT = Path(__file__).resolve().parents[1]

ADMIN_USER = "e2e_admin"
ADMIN_PASS = "e2e-admin-pass-123"
OPERATOR_USER = "e2e_operator"
OPERATOR_PASS = "e2e-operator-pass-456"
ADMIN_TOKEN = "tok-admin-omega-999"
OP_TOKEN_V1 = "tok-op-v1-alpha-111"
OP_TOKEN_V2 = "tok-op-v2-beta-222"


class _IdorTargetState:
    def __init__(self) -> None:
        self.patched: bool = False
        self.break_benign: bool = False
        self.expire_operator_v1: bool = True
        self.operator_login_count: int = 0
        self.admin_login_count: int = 0
        self.v1_rejected_count: int = 0


def _make_idor_target_handler(state: _IdorTargetState) -> type[BaseHTTPRequestHandler]:
    class _Handler(BaseHTTPRequestHandler):
        def log_message(self, fmt: str, *args: Any) -> None:
            return

        def _write_json(self, status: int, payload: dict[str, Any]) -> None:
            raw = json.dumps(payload).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def _resolve_role(self) -> tuple[str | None, int]:
            auth = self.headers.get("Authorization") or ""
            if auth == f"Bearer {ADMIN_TOKEN}":
                return "admin", 200
            if auth == f"Bearer {OP_TOKEN_V1}":
                if state.expire_operator_v1:
                    state.v1_rejected_count += 1
                    return None, 401
                return "operator", 200
            if auth == f"Bearer {OP_TOKEN_V2}":
                return "operator", 200
            return None, 401

        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length") or "0")
            raw = self.rfile.read(length).decode("utf-8", "replace") if length else ""
            try:
                body = json.loads(raw) if raw else {}
            except json.JSONDecodeError:
                body = {}

            if self.path == "/api/auth/login":
                user = body.get("username")
                pwd = body.get("password")
                if user == ADMIN_USER and pwd == ADMIN_PASS:
                    state.admin_login_count += 1
                    self._write_json(200, {"token": ADMIN_TOKEN, "role": "admin"})
                    return
                if user == OPERATOR_USER and pwd == OPERATOR_PASS:
                    state.operator_login_count += 1
                    token = OP_TOKEN_V1 if state.operator_login_count == 1 else OP_TOKEN_V2
                    self._write_json(200, {"token": token, "role": "operator"})
                    return
                self._write_json(401, {"error": "invalid credentials"})
                return

            self._write_json(404, {"error": "not found"})

        def do_GET(self) -> None:
            role, auth_status = self._resolve_role()
            if role is None:
                self._write_json(auth_status, {"error": "token expired or missing"})
                return

            if self.path.startswith("/api/admin/records/"):
                if state.patched and role != "admin":
                    self._write_json(403, {"error": "admin role required"})
                    return
                record_id = self.path.removeprefix("/api/admin/records/").strip("/")
                self._write_json(
                    200,
                    {
                        "id": record_id,
                        "role": role,
                        "secretRecordData": "payroll-export-2026",
                        "echoAuth": self.headers.get("Authorization") or "",
                    },
                )
                return

            if self.path == "/api/records/my":
                if state.break_benign:
                    self._write_json(403, {"error": "overbroad fix blocked benign traffic"})
                    return
                self._write_json(200, {"items": [{"id": "self-1", "owner": role}]})
                return

            self._write_json(404, {"error": "not found"})

    return _Handler


def _run_cli(*args: str) -> subprocess.CompletedProcess[str]:
    env = dict(os.environ)
    existing_pp = env.get("PYTHONPATH", "")
    src_path = str(REPO_ROOT / "src")
    env["PYTHONPATH"] = f"{src_path}{os.pathsep}{existing_pp}" if existing_pp else src_path
    return subprocess.run(  # noqa: S603
        [sys.executable, "-m", "wallfacer.cli", *args],
        capture_output=True,
        text=True,
        encoding="utf-8",
        env=env,
        timeout=60,
        check=False,
    )


class MultiRoleAuthIdorLiveE2ETests(unittest.TestCase):
    """End-to-end verification of multi-role login, 401 refresh, IDOR diff, and closure."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp_root = Path(self._tmp.name)
        self.state = _IdorTargetState()
        self.server = HTTPServer(("127.0.0.1", 0), _make_idor_target_handler(self.state))
        self.port = self.server.server_address[1]
        self.base_url = f"http://127.0.0.1:{self.port}"
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self._tmp.cleanup()

    def _build_workspace(self) -> Path:
        ws_dir = self.tmp_root / "idor-live-ws"
        app_dir = ws_dir / "app"
        probes_dir = ws_dir / "probes"
        app_dir.mkdir(parents=True)
        probes_dir.mkdir(parents=True)

        (app_dir / "records.py").write_text(
            "from fastapi import FastAPI\n"
            "app = FastAPI()\n\n"
            "@app.get('/api/admin/records/{recordId}')\n"
            "def get_admin_record(recordId: str):\n"
            "    return fetch_record_without_role_check(recordId)\n",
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
                                    "ruleId": "python.auth.idor.missing-role-check",
                                    "message": {"text": "IDOR: missing role check on admin record"},
                                    "properties": {"cwe": ["CWE-639"]},
                                    "locations": [
                                        {
                                            "physicalLocation": {
                                                "artifactLocation": {"uri": "records.py"},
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

        probe_profile = {
            "profile_id": "idor-live-e2e",
            "timeout": 10,
            "waf": {"base_url": self.base_url},
            "direct": {"base_url": self.base_url},
            "probes": [
                {
                    "probe_id": "admin-record-idor",
                    "vuln_type": "IDOR",
                    "entry_point": "/api/admin/records/{recordId}",
                    "method": "GET",
                    "params": {"recordId": "42"},
                    "auth_profile": "operator-console",
                    "baseline_auth_profile": "admin-console",
                    "blocked_status": [403],
                    "block_markers": ["admin role required"],
                    "sink": {"type": "body_regex", "value": '"secretRecordData"'},
                    "control": {
                        "method": "GET",
                        "entry_point": "/api/records/my",
                        "expected_status": [200],
                        "auth_profile": "operator-console",
                    },
                }
            ],
        }
        (probes_dir / "idor.probes.json").write_text(
            json.dumps(probe_profile, indent=2), encoding="utf-8"
        )

        # Store credentials strictly in .env.local; wallfacer.yaml only uses ${ENV_VAR}
        (ws_dir / ".env.local").write_text(
            f"E2E_ADMIN_USER={ADMIN_USER}\n"
            f"E2E_ADMIN_PASS={ADMIN_PASS}\n"
            f"E2E_OPERATOR_USER={OPERATOR_USER}\n"
            f"E2E_OPERATOR_PASS={OPERATOR_PASS}\n",
            encoding="utf-8",
        )

        manager = LocalWorkspaceManager()
        ws = WorkspaceConfig(
            project_id="idor-live-e2e",
            name="IDOR Multi-Role Live E2E",
            root_dir=str(ws_dir),
            repo_paths=["app"],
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
                    provider="semgrep-sarif",
                    location="sast.sarif",
                    mode=ConnectorMode.OFFLINE_SNAPSHOT,
                ),
            ],
            verification=VerificationConfig(
                sandbox="live",
                probe_profile="probes/idor.probes.json",
                options={
                    "auth_profiles": {
                        "admin-console": {
                            "login": {
                                "path": "/api/auth/login",
                                "method": "POST",
                                "json_body": {
                                    "username": "${E2E_ADMIN_USER}",
                                    "password": "${E2E_ADMIN_PASS}",
                                },
                                "extract_json_token_path": "token",
                                "token_header": "Authorization",
                                "token_prefix": "Bearer ",
                            }
                        },
                        "operator-console": {
                            "login": {
                                "path": "/api/auth/login",
                                "method": "POST",
                                "json_body": {
                                    "username": "${E2E_OPERATOR_USER}",
                                    "password": "${E2E_OPERATOR_PASS}",
                                },
                                "extract_json_token_path": "token",
                                "token_header": "Authorization",
                                "token_prefix": "Bearer ",
                            }
                        },
                    }
                },
            ),
        )
        manager.save_workspace(ws)
        return ws_dir

    def test_multi_role_auth_401_refresh_idor_diff_redaction_and_benign_control_closure(
        self,
    ) -> None:
        ws_dir = self._build_workspace()
        manager = LocalWorkspaceManager()

        # 1. Readiness check with live auth_profiles login test (no plaintext leaks)
        readiness = check_workspace_readiness(
            manager,
            str(ws_dir),
            store_mode="memory",
            check_sources=True,
            test_auth_profiles=True,
        )
        self.assertTrue(readiness["ready"], f"Expected ready workspace: {readiness}")
        auth_results = {
            str(item.get("profile") or ""): item
            for item in (readiness.get("auth_profiles") or [])
            if isinstance(item, dict)
        }
        self.assertTrue(auth_results["admin-console"]["ok"])
        self.assertTrue(auth_results["operator-console"]["ok"])
        readiness_text = json.dumps(readiness)
        for secret in (ADMIN_PASS, OPERATOR_PASS, ADMIN_TOKEN, OP_TOKEN_V1, OP_TOKEN_V2):
            self.assertNotIn(secret, readiness_text)

        # Reset login counters so the CLI run exercises fresh v1 -> 401 -> v2 refresh
        self.state.operator_login_count = 0
        self.state.admin_login_count = 0
        self.state.v1_rejected_count = 0

        # 2. Pre-patch live CLI run: confirms IDOR via role-diff + 401 refresh + gate-p3-auth attribution
        run_proc = _run_cli(
            "run",
            "--workspace",
            str(ws_dir),
            "--verify",
            "--save-run",
            "--format",
            "json",
        )
        self.assertEqual(
            run_proc.returncode,
            0,
            f"CLI run failed: stdout={run_proc.stdout}\nstderr={run_proc.stderr}",
        )
        report = json.loads(run_proc.stdout)
        chains = report.get("chains") or []
        self.assertEqual(len(chains), 1)
        chain = chains[0]
        chain_id = str(chain["chain_id"])
        self.assertIn(chain["status"], ("exploitable", "needs_sandbox_check"))

        # Confirm 401 token refresh occurred for operator-console
        self.assertGreaterEqual(self.state.v1_rejected_count, 1)
        self.assertGreaterEqual(self.state.operator_login_count, 2)
        self.assertGreaterEqual(self.state.admin_login_count, 1)

        # Confirm gate-p3-auth attribution (G5 invariant)
        auth_gates = [g for g in chain["gates"] if g.get("gate_id") == "gate-p3-auth"]
        self.assertEqual(len(auth_gates), 1)
        self.assertEqual(auth_gates[0]["verdict"], "bypassed")
        self.assertEqual(auth_gates[0]["verification_level"], "sandbox_confirmed")

        # Confirm zero plaintext credential/token leakage in CLI output and persisted run artifacts
        for secret in (ADMIN_PASS, OPERATOR_PASS, ADMIN_TOKEN, OP_TOKEN_V1, OP_TOKEN_V2):
            self.assertNotIn(secret, run_proc.stdout)
        runs_root = ws_dir / "runs"
        self.assertTrue(runs_root.is_dir())
        for artifact_file in runs_root.rglob("*"):
            if artifact_file.is_file():
                text = artifact_file.read_text(encoding="utf-8", errors="replace")
                for secret in (ADMIN_PASS, OPERATOR_PASS, ADMIN_TOKEN, OP_TOKEN_V1, OP_TOKEN_V2):
                    self.assertNotIn(
                        secret,
                        text,
                        f"Secret leaked into persisted artifact {artifact_file}",
                    )

        # 3. Overbroad fix (breaks benign control /api/records/my) MUST be rejected by closure guard
        self.state.patched = True
        self.state.break_benign = True
        self.state.expire_operator_v1 = False

        bad_close = _run_cli(
            "close",
            "--workspace",
            str(ws_dir),
            "--chain",
            chain_id,
            "--apply-sandbox",
            "--format",
            "json",
        )
        self.assertEqual(bad_close.returncode, 0, f"CLI close stderr={bad_close.stderr}")
        bad_payload = json.loads(bad_close.stdout)
        bad_chain = (bad_payload.get("chains") or [{}])[0]
        self.assertNotEqual(
            bad_chain.get("status"),
            "closed",
            f"Overbroad fix breaking benign control must NOT close chain: {bad_payload}",
        )

        # 4. Proper fix (blocks operator on admin record, preserves benign control) -> CLOSED
        self.state.break_benign = False
        good_close = _run_cli(
            "close",
            "--workspace",
            str(ws_dir),
            "--chain",
            chain_id,
            "--apply-sandbox",
            "--format",
            "json",
        )
        self.assertEqual(good_close.returncode, 0, f"CLI close stderr={good_close.stderr}")
        good_payload = json.loads(good_close.stdout)
        good_chain = (good_payload.get("chains") or [{}])[0]
        self.assertEqual(
            good_chain.get("status"),
            "closed",
            f"Valid fix with passing benign control should close chain: {good_payload}",
        )
        self.assertEqual(good_chain.get("broken_stage"), "initial_access")
        self.assertEqual(good_chain.get("verification_level"), "sandbox_confirmed")
        closure_summaries = " ".join(
            str(ev.get("summary") or "") for ev in (good_chain.get("closure_evidences") or [])
        )
        self.assertIn("control_passed=True", closure_summaries)
        self.assertIn("closure_verified=True", closure_summaries)
        self.assertIn("bypass_confirmed=False", closure_summaries)
        for secret in (ADMIN_PASS, OPERATOR_PASS, ADMIN_TOKEN, OP_TOKEN_V1, OP_TOKEN_V2):
            self.assertNotIn(secret, good_close.stdout)


if __name__ == "__main__":
    unittest.main()
