#!/usr/bin/env python3
"""Drive the Wallfacer MCP server the way a coding agent drives it.

The script is a minimal stdio JSON-RPC client: it opens the MCP server as a
subprocess, performs the handshake, lists the tools and then walks the agent
tool-chain of the Wallfacer playbook against one workspace:

    check_readiness -> list_gaps -> run_pipeline -> get_remediation_brief
    -> close_chain

It is the deterministic half of the "MCP + coding agent" regression: the tool
surface, the argument contracts and the evidence flow are exercised exactly as
a coding agent would exercise them, without an LLM in the loop.

    examples/gogs-lab/scripts/mcp-agent-chain.py [workspace]
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import time
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent.parent.parent
sys.path.insert(0, str(REPO_ROOT / "src"))

from wallfacer.cli.mcp_server import TOOL_DEFINITIONS  # noqa: E402


class McpStdioClient:
    """A minimal MCP stdio client (one JSON-RPC message per line)."""

    def __init__(self, command: list[str], cwd: Path) -> None:
        env = dict(os.environ)
        env["PYTHONPATH"] = str(REPO_ROOT / "src")
        self._proc = subprocess.Popen(
            command,
            cwd=str(cwd),
            env=env,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            bufsize=1,
        )
        self._next_id = 0

    def request(self, method: str, params: dict | None = None) -> dict:
        self._next_id += 1
        message = {
            "jsonrpc": "2.0",
            "id": self._next_id,
            "method": method,
            "params": params or {},
        }
        assert self._proc.stdin is not None
        self._proc.stdin.write(json.dumps(message) + "\n")
        self._proc.stdin.flush()
        assert self._proc.stdout is not None
        line = self._proc.stdout.readline()
        if not line:
            raise RuntimeError("the MCP server closed the stream")
        return json.loads(line)

    def notify(self, method: str, params: dict | None = None) -> None:
        message = {"jsonrpc": "2.0", "method": method, "params": params or {}}
        assert self._proc.stdin is not None
        self._proc.stdin.write(json.dumps(message) + "\n")
        self._proc.stdin.flush()

    def call(self, name: str, arguments: dict) -> dict:
        result = self.request("tools/call", {"name": name, "arguments": arguments})
        if "error" in result:
            raise RuntimeError(f"{name} failed: {result['error']}")
        return result.get("result", {})

    def close(self) -> None:
        try:
            if self._proc.stdin:
                self._proc.stdin.close()
            self._proc.wait(timeout=10)
        except Exception:
            self._proc.kill()


def text_of(result: dict) -> str:
    parts = []
    for block in result.get("content", []):
        if isinstance(block, dict) and block.get("type") == "text":
            parts.append(str(block.get("text", "")))
    return "\n".join(parts)


def main(argv: list[str]) -> int:
    workspace = argv[1] if len(argv) > 1 else "examples/gogs-lab"
    client = McpStdioClient(
        ["python3", "-m", "wallfacer.cli", "mcp", "--allow-root", str(REPO_ROOT)],
        REPO_ROOT,
    )
    started = time.time()
    try:
        client.request(
            "initialize",
            {
                "protocolVersion": "2024-11-05",
                "capabilities": {},
                "clientInfo": {"name": "wallfacer-lab-agent", "version": "1.0"},
            },
        )
        client.notify("notifications/initialized")

        tools = client.request("tools/list").get("result", {}).get("tools", [])
        print(f"[mcp] handshake done, {len(tools)} tools exposed "
              f"({len(TOOL_DEFINITIONS)} declared)")

        steps = [
            ("wallfacer_check_readiness", {
                "workspace": workspace,
                "store": "neo4j",
                "check_sources": True,
                "test_auth_profiles": True,
            }),
            ("wallfacer_list_gaps", {"workspace": workspace, "sync": True}),
            ("wallfacer_run_pipeline", {
                "workspace": workspace,
                "verify": True,
                "save_run": True,
                "include_cves": True,
            }),
        ]
        for name, arguments in steps:
            began = time.time()
            result = client.call(name, arguments)
            body = text_of(result)
            is_error = bool(result.get("isError"))
            print(f"[mcp] {name}: {'ERROR' if is_error else 'ok'} "
                  f"in {time.time() - began:.1f}s, {len(body)} chars")
            if is_error:
                print(body[:800])
                return 1

        pipeline = client.call("wallfacer_run_pipeline", {
            "workspace": workspace, "verify": True, "save_run": True,
        })
        chain_id = "gogs-lab:sink:ba56c361a797c980:xss:1"
        for name, arguments in [
            ("wallfacer_get_remediation_brief", {
                "workspace": workspace, "chain_id": chain_id, "verify": True,
            }),
            ("wallfacer_close_chain", {
                "workspace": workspace, "chain_id": chain_id,
                "apply_sandbox": True, "include_pr_evidence": True,
            }),
        ]:
            began = time.time()
            result = client.call(name, arguments)
            body = text_of(result)
            is_error = bool(result.get("isError"))
            print(f"[mcp] {name}: {'ERROR' if is_error else 'ok'} "
                  f"in {time.time() - began:.1f}s, {len(body)} chars")
            if is_error:
                print(body[:800])
                return 1
        print(f"[mcp] the agent tool-chain completed in {time.time() - started:.1f}s")
        return 0
    finally:
        client.close()


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
