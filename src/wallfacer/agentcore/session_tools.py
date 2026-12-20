"""Controlled interactive sandbox HTTP session tools for Agents (M15-1).

Uses a structural :class:`HttpSessionRunner` protocol so ``agentcore`` never
introduces an eager import dependency on ``wallfacer.sandbox``.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any, Protocol

from wallfacer.agentcore import AgentTool, ToolInputError


class HttpSessionRunner(Protocol):
    """Minimal protocol satisfied by ``wallfacer.sandbox.SandboxHttpSession``."""

    @property
    def max_steps(self) -> int: ...

    @property
    def steps_used(self) -> int: ...

    def request(
        self,
        *,
        method: str = "GET",
        path: str = "/",
        params: Mapping[str, str] | None = None,
        headers: Mapping[str, str] | None = None,
        body: str | None = None,
        json_body: Any = None,
        auth_profile: str = "",
        channel: str = "",
        session_id: str = "default",
        chain_id: str = "",
        gate_id: str = "",
    ) -> Any: ...

    def reset(
        self,
        session_id: str | None = None,
        *,
        clear_history: bool = False,
    ) -> dict[str, Any]: ...


class SandboxHttpRequestTool(AgentTool):
    """Send one stateful, sandbox-confined HTTP request and return a redacted receipt."""

    name = "sandbox_http_request"
    description = (
        "Execute one stateful HTTP request inside the isolated verification sandbox. "
        "Maintains per-(session_id, auth_profile) cookies, supports multi-role auth_profile "
        "switching (e.g. 'owner', 'attacker', 'anonymous'), enforces SSRF/non-destructive "
        "guardrails, redacts all secrets, and returns a verifiable HttpReceipt ID."
    )
    input_schema: dict[str, Any] = {
        "type": "object",
        "properties": {
            "method": {
                "type": "string",
                "enum": ["GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"],
                "default": "GET",
            },
            "path": {
                "type": "string",
                "description": "Relative request path starting with '/' (e.g. '/api/orders/123').",
            },
            "params": {
                "type": "object",
                "additionalProperties": {"type": "string"},
                "description": "Optional path template or query parameters.",
            },
            "headers": {
                "type": "object",
                "additionalProperties": {"type": "string"},
                "description": "Optional additional HTTP headers.",
            },
            "body": {
                "type": "string",
                "description": "Optional raw request body (mutually exclusive with json_body).",
            },
            "json_body": {
                "description": "Optional JSON request payload (sets Content-Type: application/json).",
            },
            "auth_profile": {
                "type": "string",
                "description": (
                    "Optional workspace auth_profile name (or 'anonymous' for unauthenticated). "
                    "Cookies are isolated per (session_id, auth_profile)."
                ),
            },
            "channel": {
                "type": "string",
                "enum": ["waf", "direct"],
                "description": "Target channel ('waf' or 'direct'; defaults to waf when configured).",
            },
            "session_id": {
                "type": "string",
                "default": "default",
                "description": "Logical session identifier for cookie jar isolation.",
            },
            "chain_id": {"type": "string"},
            "gate_id": {"type": "string"},
        },
        "required": ["path"],
    }

    def __init__(self, session: HttpSessionRunner) -> None:
        self._session = session

    def execute(self, args: dict[str, Any]) -> dict[str, Any]:
        path = str(args.get("path") or "").strip()
        if not path:
            raise ToolInputError("'path' must be a non-empty string starting with '/'.")
        raw_params = args.get("params")
        if raw_params is not None and not isinstance(raw_params, Mapping):
            raise ToolInputError("'params' must be an object mapping strings to strings.")
        raw_headers = args.get("headers")
        if raw_headers is not None and not isinstance(raw_headers, Mapping):
            raise ToolInputError("'headers' must be an object mapping strings to strings.")
        raw_body = args.get("body")
        if raw_body is not None and not isinstance(raw_body, str):
            raise ToolInputError("'body' must be a string.")
        json_body = args.get("json_body")

        try:
            record = self._session.request(
                method=str(args.get("method") or "GET"),
                path=path,
                params=raw_params,
                headers=raw_headers,
                body=raw_body,
                json_body=json_body,
                auth_profile=str(args.get("auth_profile") or ""),
                channel=str(args.get("channel") or ""),
                session_id=str(args.get("session_id") or "default"),
                chain_id=str(args.get("chain_id") or ""),
                gate_id=str(args.get("gate_id") or ""),
            )
        except (ValueError, RuntimeError) as exc:
            raise ToolInputError(str(exc)) from exc

        payload = record.to_dict() if hasattr(record, "to_dict") else dict(record)
        payload["steps_used"] = self._session.steps_used
        payload["steps_remaining"] = max(0, self._session.max_steps - self._session.steps_used)
        return payload


class SandboxSessionResetTool(AgentTool):
    """Reset stored cookies for a sandbox HTTP session (or all sessions)."""

    name = "sandbox_session_reset"
    description = (
        "Clear stored cookies in the interactive sandbox HTTP session so the Agent can "
        "start a clean multi-step verification sequence."
    )
    input_schema: dict[str, Any] = {
        "type": "object",
        "properties": {
            "session_id": {
                "type": "string",
                "description": "Specific session_id to reset; omit to reset all sessions.",
            },
            "clear_history": {
                "type": "boolean",
                "default": False,
                "description": "If true, also clear the in-memory step history counter.",
            },
        },
    }

    def __init__(self, session: HttpSessionRunner) -> None:
        self._session = session

    def execute(self, args: dict[str, Any]) -> dict[str, Any]:
        raw_sid = args.get("session_id")
        session_id = str(raw_sid).strip() if raw_sid is not None and str(raw_sid).strip() else None
        clear_history = bool(args.get("clear_history", False))
        return self._session.reset(session_id=session_id, clear_history=clear_history)


def build_session_tools(session: HttpSessionRunner) -> list[AgentTool]:
    """Return the interactive sandbox HTTP session tool pair for an Agent."""
    return [
        SandboxHttpRequestTool(session),
        SandboxSessionResetTool(session),
    ]


__all__ = [
    "HttpSessionRunner",
    "SandboxHttpRequestTool",
    "SandboxSessionResetTool",
    "build_session_tools",
]
