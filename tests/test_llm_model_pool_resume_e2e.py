"""P1 E2E tests: ModelPool HTTP failover, role routing, tool-calling collaboration,
secret redaction, incremental --resume-run, and Coverage Delta stall brake.

Uses real loopback OpenAI-compatible ``ThreadingHTTPServer`` endpoints and the
real ``wallfacer`` CLI subprocess (zero external API keys or network access).
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from wallfacer.models import (
    LLM_ROLE_PLANNER,
    LLMPoolConfig,
    LLMProviderConfig,
)
from wallfacer.workspace import LocalWorkspaceManager

REPO_ROOT = Path(__file__).resolve().parents[1]
ORDERS_BENCHMARK = REPO_ROOT / "examples" / "orders-benchmark"

_CHAIN_ID_RE = re.compile(r"\b(orders-benchmark:sink-sqli-orders:[0-9]+)\b")


def _run_cli(args: list[str], *, env_extra: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    env = dict(os.environ)
    src_path = str(REPO_ROOT / "src")
    existing = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = f"{src_path}{os.pathsep}{existing}" if existing else src_path
    if env_extra:
        env.update(env_extra)
    return subprocess.run(
        [sys.executable, "-m", "wallfacer.cli", *args],
        cwd=str(REPO_ROOT),
        env=env,
        capture_output=True,
        text=True,
        timeout=90,
        check=False,
    )


class _LoopbackOpenAIServer:
    """Thread-safe loopback OpenAI-compatible ``/v1/chat/completions`` HTTP server."""

    def __init__(
        self,
        *,
        mode: str,
        expected_api_key: str = "",
    ) -> None:
        self.mode = mode
        self.expected_api_key = expected_api_key
        self._lock = threading.Lock()
        self.requests: list[dict[str, Any]] = []
        self.auth_headers: list[str] = []
        self.tool_calls_emitted = 0
        self.tool_results_seen = 0
        self._scheduled_chains: set[str] = set()
        self._server = ThreadingHTTPServer(("127.0.0.1", 0), self._make_handler())
        self.port = int(self._server.server_address[1])
        self.base_url = f"http://127.0.0.1:{self.port}/v1"
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()

    def close(self) -> None:
        self._server.shutdown()
        self._server.server_close()
        self._thread.join(timeout=5.0)

    def _make_handler(self) -> type[BaseHTTPRequestHandler]:
        parent = self

        class _Handler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: object) -> None:  # noqa: A002
                return None

            def do_POST(self) -> None:  # noqa: N802
                length = int(self.headers.get("Content-Length", "0"))
                raw = self.rfile.read(length) if length > 0 else b"{}"
                payload = json.loads(raw.decode("utf-8"))
                auth_header = self.headers.get("Authorization", "")

                with parent._lock:
                    parent.requests.append(payload)
                    parent.auth_headers.append(auth_header)

                if parent.mode == "always_429":
                    body = json.dumps({"error": {"message": "rate limit exceeded"}}).encode("utf-8")
                    self.send_response(429)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Retry-After", "0")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return

                messages = payload.get("messages") or []
                tools = payload.get("tools") or []
                tool_names = {
                    str((t.get("function") or {}).get("name") or "")
                    for t in tools
                    if isinstance(t, dict)
                }
                has_tool_result = any(
                    isinstance(m, dict) and m.get("role") == "tool"
                    for m in messages
                )
                if has_tool_result:
                    with parent._lock:
                        parent.tool_results_seen += 1

                if parent.mode == "stall_noop":
                    # Never schedules a new verification task; tests Coverage Delta brake.
                    resp_msg: dict[str, Any] = {
                        "role": "assistant",
                        "content": "No additional verification task needed.",
                        "tool_calls": [],
                    }
                else:
                    # Collaborative strategist / worker responder:
                    # If schedule_gate_verification is exposed and we haven't scheduled
                    # this chain yet (and no tool result yet in this turn), emit a real
                    # OpenAI tool_call.
                    resp_msg = parent._build_collab_message(
                        messages=messages,
                        tool_names=tool_names,
                        has_tool_result=has_tool_result,
                    )

                body = json.dumps(
                    {
                        "id": "chatcmpl-e2e",
                        "object": "chat.completion",
                        "model": payload.get("model", "e2e-model"),
                        "choices": [{"index": 0, "message": resp_msg, "finish_reason": "stop"}],
                        "usage": {"prompt_tokens": 42, "completion_tokens": 18, "total_tokens": 60},
                    }
                ).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        return _Handler

    def _build_collab_message(
        self,
        *,
        messages: list[dict[str, Any]],
        tool_names: set[str],
        has_tool_result: bool,
    ) -> dict[str, Any]:
        if "dispatch_verification_task" in tool_names and not has_tool_result:
            joined = "\n".join(str(m.get("content") or "") for m in messages)
            match = _CHAIN_ID_RE.search(joined)
            if match is not None:
                chain_id = match.group(1)
                with self._lock:
                    already = chain_id in self._scheduled_chains
                    if not already:
                        self._scheduled_chains.add(chain_id)
                        self.tool_calls_emitted += 1
                        call_idx = self.tool_calls_emitted
                if not already:
                    return {
                        "role": "assistant",
                        "content": "",
                        "tool_calls": [
                            {
                                "id": f"call_sched_{call_idx}",
                                "type": "function",
                                "function": {
                                    "name": "dispatch_verification_task",
                                    "arguments": json.dumps(
                                        {
                                            "chain_id": chain_id,
                                            "gate_id": "gate-p3-waf",
                                            "stage": "waf_bypass",
                                            "rationale": "Verify WAF gate via loopback ModelPool E2E",
                                        }
                                    ),
                                },
                            }
                        ],
                    }

        return {
            "role": "assistant",
            "content": "Analysis complete; gate verification results recorded.",
            "tool_calls": [],
        }


def _scan_dir_for_secrets(root: Path, forbidden: tuple[str, ...]) -> list[str]:
    leaks: list[str] = []
    if not root.exists():
        return leaks
    for path in root.rglob("*"):
        if path.is_file():
            try:
                text = path.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
            for secret in forbidden:
                if secret and secret in text:
                    leaks.append(f"{path}: leaked {secret!r}")
    return leaks


class LlmModelPoolResumeE2ETests(unittest.TestCase):
    """True loopback HTTP + CLI subprocess E2E for ModelPool, redaction, and --resume-run."""

    def test_model_pool_429_failover_tool_calling_redaction_and_resume_run_e2e(self) -> None:
        primary_secret = "wf_primary_pool_secret_value_001"
        fallback_secret = "wf_fallback_pool_secret_value_002"

        primary_srv = _LoopbackOpenAIServer(mode="always_429", expected_api_key=primary_secret)
        fallback_srv = _LoopbackOpenAIServer(mode="collab", expected_api_key=fallback_secret)
        try:
            with tempfile.TemporaryDirectory() as tmp:
                ws_dir = Path(tmp) / "orders-pool-e2e"
                shutil.copytree(
                    ORDERS_BENCHMARK,
                    ws_dir,
                    ignore=shutil.ignore_patterns("runs", ".env.local", ".env*"),
                )

                # Write workspace-scoped secrets into .env.local (never in wallfacer.yaml).
                (ws_dir / ".env.local").write_text(
                    f"PRIMARY_POOL_KEY={primary_secret}\n"
                    f"FALLBACK_POOL_KEY={fallback_secret}\n",
                    encoding="utf-8",
                )

                manager = LocalWorkspaceManager()
                ws = manager.load_workspace(str(ws_dir))
                ws.llm_pool = LLMPoolConfig(
                    default_role=LLM_ROLE_PLANNER,
                    providers=[
                        LLMProviderConfig(
                            provider_id="primary-planner",
                            base_url=primary_srv.base_url,
                            model="e2e-primary-planner",
                            api_key_env="PRIMARY_POOL_KEY",
                            priority=1,
                            roles=(LLM_ROLE_PLANNER,),
                            cooldown_seconds=60.0,
                            timeout_seconds=10.0,
                            max_retries=0,
                        ),
                        LLMProviderConfig(
                            provider_id="skipped-unconfigured",
                            base_url="http://127.0.0.1:9/v1",
                            model="never-called",
                            api_key_env="UNSET_POOL_KEY_E2E",
                            priority=2,
                            roles=(),
                            cooldown_seconds=30.0,
                            timeout_seconds=5.0,
                            max_retries=0,
                        ),
                        LLMProviderConfig(
                            provider_id="fallback-all",
                            base_url=fallback_srv.base_url,
                            model="e2e-fallback-model",
                            api_key_env="FALLBACK_POOL_KEY",
                            priority=3,
                            roles=(),
                            cooldown_seconds=30.0,
                            timeout_seconds=10.0,
                            max_retries=0,
                        ),
                    ],
                )
                manager.save_workspace(ws)

                # Run 1: Real CLI with --use-llm --fast-align --verify --save-run
                proc1 = _run_cli(
                    [
                        "run",
                        "--workspace",
                        str(ws_dir),
                        "--use-llm",
                        "--fast-align",
                        "--collaborate",
                        "--verify",
                        "--save-run",
                        "--max-rounds",
                        "2",
                        "--format",
                        "json",
                    ]
                )
                self.assertEqual(
                    proc1.returncode,
                    0,
                    f"CLI run 1 failed:\nSTDOUT:\n{proc1.stdout}\nSTDERR:\n{proc1.stderr}",
                )

                # Unconfigured provider was gracefully skipped with stderr warning.
                self.assertIn("skipped-unconfigured", proc1.stderr)

                report1 = json.loads(proc1.stdout)
                self.assertGreaterEqual(len(report1["chains"]), 1)
                self.assertIn("collaboration", report1)

                # Primary planner was hit once, returned 429, and cooled down so
                # subsequent planner calls routed directly to fallback-all.
                self.assertEqual(len(primary_srv.requests), 1)
                self.assertEqual(primary_srv.auth_headers[0], f"Bearer {primary_secret}")
                self.assertGreaterEqual(len(fallback_srv.requests), 2)
                self.assertTrue(
                    all(h == f"Bearer {fallback_secret}" for h in fallback_srv.auth_headers),
                    f"Unexpected fallback auth headers: {fallback_srv.auth_headers}",
                )
                # Real OpenAI tool_calls -> tool execution -> tool result roundtrip occurred.
                self.assertGreaterEqual(fallback_srv.tool_calls_emitted, 1)
                self.assertGreaterEqual(fallback_srv.tool_results_seen, 1)

                # Verify persisted run bundle and exploration.jsonl.
                runs_dir = ws_dir / "runs"
                run_dirs = sorted(p for p in runs_dir.iterdir() if p.is_dir())
                self.assertEqual(len(run_dirs), 1)
                run1_id = run_dirs[0].name
                exploration_path = run_dirs[0] / "exploration.jsonl"
                self.assertTrue(exploration_path.is_file())
                lineage_lines = [
                    line for line in exploration_path.read_text(encoding="utf-8").splitlines() if line.strip()
                ]
                self.assertGreater(len(lineage_lines), 0)

                # Secret hygiene: zero plaintext pool secrets in stdout, stderr, or runs/.
                forbidden = (primary_secret, fallback_secret)
                for secret in forbidden:
                    self.assertNotIn(secret, proc1.stdout)
                    self.assertNotIn(secret, proc1.stderr)
                self.assertEqual(_scan_dir_for_secrets(runs_dir, forbidden), [])

                # Run 2: Incremental --resume-run <run1_id> reuses completed gates.
                proc2 = _run_cli(
                    [
                        "run",
                        "--workspace",
                        str(ws_dir),
                        "--use-llm",
                        "--fast-align",
                        "--collaborate",
                        "--verify",
                        "--resume-run",
                        run1_id,
                        "--save-run",
                        "--max-rounds",
                        "2",
                        "--format",
                        "json",
                    ]
                )
                self.assertEqual(
                    proc2.returncode,
                    0,
                    f"CLI run 2 (--resume-run) failed:\nSTDOUT:\n{proc2.stdout}\nSTDERR:\n{proc2.stderr}",
                )
                self.assertIn(f"Resumed exploration from run {run1_id}:", proc2.stderr)

                report2 = json.loads(proc2.stdout)
                self.assertEqual(len(report2["chains"]), len(report1["chains"]))
                # Verify secret hygiene on run 2 as well.
                for secret in forbidden:
                    self.assertNotIn(secret, proc2.stdout)
                    self.assertNotIn(secret, proc2.stderr)
                self.assertEqual(_scan_dir_for_secrets(runs_dir, forbidden), [])
        finally:
            primary_srv.close()
            fallback_srv.close()

    def test_coverage_delta_brake_terminates_stalled_llm_strategist_e2e(self) -> None:
        stall_srv = _LoopbackOpenAIServer(mode="stall_noop")
        try:
            with tempfile.TemporaryDirectory() as tmp:
                ws_dir = Path(tmp) / "orders-stall-e2e"
                shutil.copytree(
                    ORDERS_BENCHMARK,
                    ws_dir,
                    ignore=shutil.ignore_patterns("runs", ".env.local", ".env*"),
                )

                proc = _run_cli(
                    [
                        "run",
                        "--workspace",
                        str(ws_dir),
                        "--use-llm",
                        "--fast-align",
                        "--collaborate",
                        "--max-rounds",
                        "2",
                        "--save-run",
                        "--format",
                        "json",
                    ],
                    env_extra={
                        "WALLFACER_LLM_BASE_URL": stall_srv.base_url,
                        "WALLFACER_LLM_MODEL": "e2e-stall-model",
                        "WALLFACER_LLM_API_KEY": "wf_stall_test_key_003",
                    },
                )
                self.assertEqual(
                    proc.returncode,
                    0,
                    f"CLI stall brake run failed:\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}",
                )
                report = json.loads(proc.stdout)
                collab = report.get("collaboration") or {}
                self.assertTrue(collab, f"Missing collaboration section: {report.keys()}")
                self.assertGreaterEqual(len(stall_srv.requests), 1)
                self.assertLessEqual(
                    len(stall_srv.requests),
                    20,
                    "Stalled LLM strategist should converge/brake quickly instead of looping",
                )
                self.assertNotIn("wf_stall_test_key_003", proc.stdout)
                self.assertNotIn("wf_stall_test_key_003", proc.stderr)
        finally:
            stall_srv.close()


if __name__ == "__main__":
    unittest.main()
