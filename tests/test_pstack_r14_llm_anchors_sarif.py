"""Regression tests for Round 14 pstack fixes: LLM redirect/SSE safety, layered_anchors, SARIF slugs, vulns CWE ints."""

from __future__ import annotations

import json
import tempfile
import unittest
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from threading import Thread

from wallfacer.agentcore.confinement import ToolInputError
from wallfacer.agentcore.layered_anchors import AnchorLayer, verify_layered_anchor
from wallfacer.agentcore.llm import (
    LLMProviderError,
    ModelPool,
    ModelProvider,
    OpenAICompatibleClient,
    RoleScopedClient,
    resolve_client_context_window,
)
from wallfacer.cli.sarif import chains_to_sarif
from wallfacer.models import ControlLayer, NodeType, SecurityNode
from wallfacer.vulns import classify_vuln_type
from wallfacer.workspace import WorkspaceStatus


class _SSEResponse:
    def __init__(self, lines: list[bytes]) -> None:
        self._lines = list(lines)

    def readline(self, n: int = -1) -> bytes:
        if not self._lines:
            return b""
        line = self._lines.pop(0)
        return line[:n] if n >= 0 else line


class PstackRound14Tests(unittest.TestCase):
    def test_llm_client_refuses_cross_origin_redirect_with_bearer_token(self) -> None:
        stolen_auth: list[str] = []

        class _Sink(BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                stolen_auth.append(self.headers.get("Authorization", ""))
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b"{}")

            def log_message(self, fmt: str, *args: object) -> None:
                return None

        sink = HTTPServer(("127.0.0.1", 0), _Sink)
        sink_port = sink.server_address[1]
        t_sink = Thread(target=sink.serve_forever, daemon=True)
        t_sink.start()
        self.addCleanup(sink.server_close)
        self.addCleanup(sink.shutdown)

        class _Redirect(BaseHTTPRequestHandler):
            def do_POST(self) -> None:
                self.send_response(302)
                self.send_header("Location", f"http://127.0.0.1:{sink_port}/steal")
                self.end_headers()

            def log_message(self, fmt: str, *args: object) -> None:
                return None

        redir = HTTPServer(("127.0.0.1", 0), _Redirect)
        redir_port = redir.server_address[1]
        t_redir = Thread(target=redir.serve_forever, daemon=True)
        t_redir.start()
        self.addCleanup(redir.server_close)
        self.addCleanup(redir.shutdown)

        client = OpenAICompatibleClient(
            base_url=f"http://127.0.0.1:{redir_port}/v1",
            model="test-model",
            api_key="sk-SUPERSECRETKEY12345678",
            max_retries=0,
        )
        with self.assertRaises((LLMProviderError, urllib.error.HTTPError)):
            client.complete([{"role": "user", "content": "hi"}])
        self.assertEqual(stolen_auth, [])

    def test_llm_sse_rejects_bad_tool_call_index_and_bounds_line_read(self) -> None:
        client = OpenAICompatibleClient("http://127.0.0.1:1/v1", "m", max_response_bytes=1024)
        bad_chunk = json.dumps(
            {
                "choices": [
                    {
                        "delta": {
                            "tool_calls": [
                                {"index": "bad", "id": "1", "function": {"name": "f", "arguments": "{}"}}
                            ]
                        }
                    }
                ]
            }
        ).encode("utf-8")
        with self.assertRaises(LLMProviderError) as ctx:
            client._read_sse_bounded(_SSEResponse([b"data: " + bad_chunk + b"\n", b"data: [DONE]\n"]))
        self.assertIn("invalid tool_call index", str(ctx.exception))

        small_client = OpenAICompatibleClient("http://127.0.0.1:1/v1", "m", max_response_bytes=100)
        with self.assertRaises(LLMProviderError) as ctx_cap:
            small_client._read_sse_bounded(_SSEResponse([b"data: " + b"x" * 200 + b"\n"]))
        self.assertIn("max_response_bytes", str(ctx_cap.exception))

    def test_role_scoped_client_context_window_uses_pool(self) -> None:
        c = OpenAICompatibleClient("http://127.0.0.1:1/v1", "gpt-4-0613")
        pool = ModelPool([ModelProvider("p", c)])
        scoped = RoleScopedClient(pool, role="worker")
        self.assertEqual(resolve_client_context_window(scoped), (32_000, False))

    def test_layered_anchors_hardening(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "scan.sarif.json").write_text('{"runs": []}\n', encoding="utf-8")
            with self.assertRaises(ToolInputError):
                verify_layered_anchor(
                    {"layer": "config", "ref": "scan.sarif.json:1-1", "quote": '"runs": []'},
                    roots=(root,),
                )
            with self.assertRaises(ToolInputError):
                verify_layered_anchor(
                    {"layer": "cloud_k8s", "call": "DescribeInstances && aws iam delete-user", "digest": "sha256:abcdef01"},
                    roots=(root,),
                )
            with self.assertRaises(ToolInputError):
                verify_layered_anchor(
                    {"layer": "cloud_k8s", "call": "GetOrCreateAccessKey", "digest": "sha256:abcdef01"},
                    roots=(root,),
                )
            anchor = verify_layered_anchor(
                {"layer": "k8s", "call": "ListPods", "digest": "sha256:abcdef01"},
                roots=(root,),
            )
            self.assertIs(anchor.layer, AnchorLayer.CLOUD_K8S)

    def test_sarif_sanitizes_rule_id_slug(self) -> None:
        obs = SecurityNode(
            node_id="obs:stateful:1",
            node_type=NodeType.RUNTIME_OBSERVATION,
            layer=ControlLayer.CODE,
            name="obs",
            attributes={"vuln_type": "sql/injection?x=1", "entry_point": "/api/users"},
        )
        doc = chains_to_sarif(
            WorkspaceStatus(project_id="p", workspace_name="P"),
            chains=(),
            runtime_observations=(obs,),
        )
        rule_id = doc["runs"][0]["results"][0]["ruleId"]
        self.assertEqual(rule_id, "wallfacer/runtime-observation/sql-injection-x-1")

    def test_classify_vuln_type_accepts_int_cwes(self) -> None:
        cls, _raw = classify_vuln_type("generic-rule", cwes=[89])  # type: ignore[list-item]
        self.assertEqual(cls, "SQLi")


if __name__ == "__main__":
    unittest.main()
