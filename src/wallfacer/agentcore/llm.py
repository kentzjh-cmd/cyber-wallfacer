"""Zero-dependency LLM client implementations (OpenAI-compatible HTTP + deterministic scripted mock)."""

from __future__ import annotations

import json
import time
import urllib.request
from collections.abc import Sequence
from typing import Any

from wallfacer.agentcore import AgentGuardrailError


class ScriptedLLMClient:
    """Deterministic ``LLMClient`` test double returning pre-scripted turns and recording prompts."""

    def __init__(self, responses: Sequence[dict[str, Any]]) -> None:
        self._responses = list(responses)
        self._cursor = 0
        self.recorded_messages: list[list[dict[str, Any]]] = []
        self.recorded_tools: list[list[dict[str, Any]] | None] = []

    def complete(
        self,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        """Record sanitized messages and return the next scripted model response."""
        self.recorded_messages.append([dict(m) for m in messages])
        self.recorded_tools.append(list(tools) if tools is not None else None)
        if self._cursor >= len(self._responses):
            raise AgentGuardrailError("ScriptedLLMClient exhausted all scripted responses.")
        resp = dict(self._responses[self._cursor])
        self._cursor += 1
        return resp


class OpenAICompatibleClient:
    """Stdlib ``urllib.request`` client for OpenAI-compatible ``/v1/chat/completions`` APIs."""

    def __init__(
        self,
        base_url: str,
        model: str,
        api_key: str | None = None,
        timeout_seconds: float = 30.0,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.model = model
        self.api_key = api_key
        self.timeout_seconds = timeout_seconds

    def _endpoint(self) -> str:
        if self.base_url.endswith("/chat/completions"):
            return self.base_url
        if self.base_url.endswith("/v1"):
            return f"{self.base_url}/chat/completions"
        return f"{self.base_url}/v1/chat/completions"

    def complete(
        self,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        """Send chat completion request and normalize message, tool_calls, and token usage."""
        payload: dict[str, Any] = {
            "model": self.model,
            "messages": messages,
        }
        if tools:
            payload["tools"] = tools

        headers = {"Content-Type": "application/json"}
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"

        endpoint = self._endpoint()
        if not endpoint.startswith(("http://", "https://")):
            raise ValueError(f"Unsupported LLM endpoint scheme: {endpoint!r}")

        started_at = time.perf_counter()
        req = urllib.request.Request(  # noqa: S310
            endpoint,
            data=json.dumps(payload).encode("utf-8"),
            headers=headers,
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=self.timeout_seconds) as resp:  # noqa: S310
            raw = json.loads(resp.read().decode("utf-8"))
        elapsed_ms = round((time.perf_counter() - started_at) * 1000.0, 2)

        choice = (raw.get("choices") or [{}])[0]
        message = choice.get("message") or {}
        usage = raw.get("usage") or {}
        prompt_tokens = int(usage.get("prompt_tokens") or 0)
        completion_tokens = int(usage.get("completion_tokens") or 0)
        raw_total = usage.get("total_tokens")
        total_tokens = (
            int(raw_total) if raw_total is not None else (prompt_tokens + completion_tokens)
        )
        return {
            "content": message.get("content") or "",
            "tool_calls": list(message.get("tool_calls") or []),
            "usage": {
                "prompt_tokens": prompt_tokens,
                "completion_tokens": completion_tokens,
                "total_tokens": total_tokens,
            },
            "elapsed_ms": elapsed_ms,
        }


__all__ = ["OpenAICompatibleClient", "ScriptedLLMClient"]
