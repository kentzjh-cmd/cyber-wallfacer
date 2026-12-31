"""JSON-RPC 2.0 protocol transport, redaction, and sandbox hook helpers for MCP."""

from __future__ import annotations

import json
import sys
from collections.abc import Callable
from typing import Any, TextIO

from wallfacer import __version__
from wallfacer.guardrails import AgentGuardrailError, RegexRedactor
from wallfacer.sandbox import build_workspace_sandbox as _default_build_workspace_sandbox

MCP_SUPPORTED_PROTOCOL_VERSIONS: tuple[str, ...] = ("2024-11-05", "2025-03-26", "2025-06-18")
MCP_PROTOCOL_VERSION = MCP_SUPPORTED_PROTOCOL_VERSIONS[-1]
SERVER_NAME = "cyber-wallfacer"
SERVER_VERSION = __version__

_NON_SECRET_METADATA_KEYS: frozenset[str] = frozenset(
    {
        "secret_env_keys",
        "required_env_keys",
        "missing_env_keys",
        "present_env_keys",
        "cookie_names",
    }
)


def is_cve_chain_id(chain_id: str) -> bool:
    """Return True if ``chain_id`` names a system/component CVE chain."""
    return ":cve:" in chain_id or chain_id.endswith(":cve")


def resolve_build_workspace_sandbox() -> Callable[..., Any]:
    """Return ``build_workspace_sandbox`` honoring monkeypatches on ``wallfacer.cli.mcp_server``."""
    shim = sys.modules.get("wallfacer.cli.mcp_server")
    patched = getattr(shim, "build_workspace_sandbox", None) if shim is not None else None
    return patched if callable(patched) else _default_build_workspace_sandbox


def redact_mapping_payload(
    redactor: RegexRedactor,
    mapping: dict[str, Any],
) -> dict[str, Any]:
    """Recursively redact secrets in a dict payload while preserving env-key metadata."""
    redacted: dict[str, Any] = {}
    for key, item in mapping.items():
        key_str = str(key)
        cleaned = redact_payload(redactor, item)
        if key_str not in _NON_SECRET_METADATA_KEYS and redactor._SENSITIVE_KEY_PATTERN.search(
            key_str
        ):
            if isinstance(cleaned, str) and not cleaned.startswith("[REDACTED_"):
                cleaned = "[REDACTED_SECRET]"
            elif isinstance(cleaned, list):
                cleaned = [
                    "[REDACTED_SECRET]"
                    if isinstance(elem, str) and not elem.startswith("[REDACTED_")
                    else elem
                    for elem in cleaned
                ]
            elif isinstance(cleaned, tuple):
                cleaned = tuple(
                    "[REDACTED_SECRET]"
                    if isinstance(elem, str) and not elem.startswith("[REDACTED_")
                    else elem
                    for elem in cleaned
                )
        redacted[key] = cleaned
    return redacted


def redact_payload(redactor: RegexRedactor, value: Any) -> Any:
    """Recursively redact secrets in MCP tool responses while preserving env-key metadata."""
    if isinstance(value, str):
        return redactor.redact_text(value)
    if isinstance(value, list):
        return [redact_payload(redactor, item) for item in value]
    if isinstance(value, tuple):
        return tuple(redact_payload(redactor, item) for item in value)
    if isinstance(value, dict):
        return redact_mapping_payload(redactor, value)
    return value


def handle_mcp_message(
    server: Any,
    request: dict[str, Any],
    *,
    tool_definitions: tuple[dict[str, Any], ...],
) -> dict[str, Any] | None:
    """Process one JSON-RPC 2.0 request and return a response dict (or None for notifications)."""
    if "id" not in request:
        return None
    req_id = request["id"]
    method = str(request.get("method") or "")
    params = request.get("params") or {}
    if not isinstance(params, dict):
        params = {}

    try:
        if method == "initialize":
            requested = params.get("protocolVersion")
            negotiated = (
                requested
                if isinstance(requested, str) and requested in MCP_SUPPORTED_PROTOCOL_VERSIONS
                else MCP_PROTOCOL_VERSION
            )
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocolVersion": negotiated,
                    "capabilities": {"tools": {}},
                    "serverInfo": {"name": SERVER_NAME, "version": SERVER_VERSION},
                },
            }
        if method == "ping":
            return {"jsonrpc": "2.0", "id": req_id, "result": {}}
        if method == "resources/list":
            return {"jsonrpc": "2.0", "id": req_id, "result": {"resources": []}}
        if method == "prompts/list":
            return {"jsonrpc": "2.0", "id": req_id, "result": {"prompts": []}}
        if method == "tools/list":
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {"tools": list(tool_definitions)},
            }
        if method == "tools/call":
            tool_name = str(params.get("name") or "")
            tool_args = params.get("arguments") or {}
            if not isinstance(tool_args, dict):
                raise ValueError("tools/call arguments must be a JSON object")
            payload = server._redact_mapping_payload(server.call_tool(tool_name, tool_args))
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "content": [
                        {
                            "type": "text",
                            "text": json.dumps(payload, ensure_ascii=False, indent=2),
                        }
                    ],
                    "structuredContent": payload,
                    "isError": False,
                },
            }
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {"code": -32601, "message": f"Method not found: {method}"},
        }
    except (PermissionError, ValueError, KeyError, FileNotFoundError, AgentGuardrailError) as exc:
        reason = server._redactor.redact_text(str(exc))
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "content": [{"type": "text", "text": f"Error: {reason}"}],
                "structuredContent": {
                    "rejected": True,
                    "error_type": type(exc).__name__,
                    "reason": reason,
                },
                "isError": True,
            },
        }
    except Exception as exc:  # pragma: no cover - defensive boundary
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {"code": -32603, "message": server._redactor.redact_text(str(exc))},
        }


def serve_mcp_stdio(
    server: Any,
    stdin: TextIO | None = None,
    stdout: TextIO | None = None,
) -> int:
    """Run the newline-delimited JSON-RPC 2.0 loop over stdio."""
    in_stream = stdin if stdin is not None else sys.stdin
    out_stream = stdout if stdout is not None else sys.stdout
    for raw_line in in_stream:
        line = raw_line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except json.JSONDecodeError as exc:
            err = {
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": -32700, "message": f"Parse error: {exc}"},
            }
            out_stream.write(json.dumps(err, ensure_ascii=False) + "\n")
            out_stream.flush()
            continue
        if not isinstance(msg, dict):
            continue
        response = server.handle_message(msg)
        if response is not None:
            out_stream.write(json.dumps(response, ensure_ascii=False) + "\n")
            out_stream.flush()
    return 0


__all__ = [
    "MCP_PROTOCOL_VERSION",
    "MCP_SUPPORTED_PROTOCOL_VERSIONS",
    "SERVER_NAME",
    "SERVER_VERSION",
    "handle_mcp_message",
    "is_cve_chain_id",
    "redact_mapping_payload",
    "redact_payload",
    "resolve_build_workspace_sandbox",
    "serve_mcp_stdio",
]
