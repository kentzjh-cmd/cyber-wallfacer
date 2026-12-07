"""Zero-dependency LLM client implementations (OpenAI-compatible HTTP + deterministic scripted mock)."""

from __future__ import annotations

import json
import time
import urllib.error
import urllib.request
from collections.abc import Sequence
from typing import Any

from wallfacer.agentcore import AgentGuardrailError, LLMClientError, Redactor, RegexRedactor

_RETRYABLE_STATUS_CODES = frozenset({429, 500, 502, 503, 504})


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
        *,
        max_response_bytes: int = 4 * 1024 * 1024,
        max_retries: int = 2,
        retry_backoff_seconds: float = 0.5,
        redactor: Redactor | None = None,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.model = model
        self.api_key = api_key
        self.timeout_seconds = timeout_seconds
        self.max_response_bytes = max(1, max_response_bytes)
        self.max_retries = max(0, max_retries)
        self.retry_backoff_seconds = max(0.0, retry_backoff_seconds)
        self._redactor: Redactor = redactor if redactor is not None else RegexRedactor()

    def _endpoint(self) -> str:
        if self.base_url.endswith("/chat/completions"):
            return self.base_url
        if self.base_url.endswith("/v1"):
            return f"{self.base_url}/chat/completions"
        return f"{self.base_url}/v1/chat/completions"

    def _sleep_before_retry(
        self,
        attempt: int,
        retry_after_header: str | None = None,
    ) -> None:
        if self.retry_backoff_seconds <= 0.0:
            return
        delay = min(self.retry_backoff_seconds * (2**attempt), 10.0)
        if retry_after_header is not None:
            try:
                parsed = float(retry_after_header.strip())
                if parsed > 0:
                    delay = min(parsed, 10.0)
            except ValueError:
                pass
        time.sleep(delay)

    def _read_bounded(self, resp: Any) -> bytes:
        try:
            raw_bytes = resp.read(self.max_response_bytes + 1)
        except TypeError:
            raw_bytes = resp.read()
        if not isinstance(raw_bytes, (bytes, bytearray)):
            raise LLMClientError("LLM response body must be bytes.")
        data = bytes(raw_bytes)
        if len(data) > self.max_response_bytes:
            raise LLMClientError(
                f"LLM response exceeded max_response_bytes={self.max_response_bytes}."
            )
        return data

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

        body_bytes = json.dumps(payload).encode("utf-8")
        started_at = time.perf_counter()
        raw_bytes: bytes | None = None
        last_error_msg = ""

        for attempt in range(self.max_retries + 1):
            req = urllib.request.Request(  # noqa: S310
                endpoint,
                data=body_bytes,
                headers=headers,
                method="POST",
            )
            try:
                with urllib.request.urlopen(req, timeout=self.timeout_seconds) as resp:  # noqa: S310
                    raw_bytes = self._read_bounded(resp)
                break
            except LLMClientError:
                raise
            except urllib.error.HTTPError as exc:
                retry_after = exc.headers.get("Retry-After") if exc.headers else None
                try:
                    err_snippet = exc.read(512).decode("utf-8", "replace")
                except Exception:
                    err_snippet = ""
                finally:
                    exc.close()
                detail = self._redactor.redact_text(
                    f"HTTP {exc.code} from {endpoint}: {err_snippet or exc.reason}"
                )
                if exc.code in _RETRYABLE_STATUS_CODES and attempt < self.max_retries:
                    last_error_msg = detail
                    self._sleep_before_retry(attempt, retry_after)
                    continue
                raise LLMClientError(f"LLM request failed ({detail})") from exc
            except (urllib.error.URLError, TimeoutError, OSError) as exc:
                detail = self._redactor.redact_text(str(exc))
                if attempt < self.max_retries:
                    last_error_msg = detail
                    self._sleep_before_retry(attempt)
                    continue
                raise LLMClientError(
                    f"LLM transport failed for {self._redactor.redact_text(endpoint)}: {detail}"
                ) from exc

        if raw_bytes is None:
            raise LLMClientError(
                f"LLM request exhausted retries: {self._redactor.redact_text(last_error_msg)}"
            )

        try:
            raw = json.loads(raw_bytes.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise LLMClientError(
                f"Invalid JSON in LLM response: {self._redactor.redact_text(str(exc))}"
            ) from exc
        if not isinstance(raw, dict):
            raise LLMClientError("LLM response JSON root must be an object.")

        elapsed_ms = round((time.perf_counter() - started_at) * 1000.0, 2)

        choice = (raw.get("choices") or [{}])[0]
        message = choice.get("message") or {}
        usage = raw.get("usage") or {}
        prompt_tokens = max(0, int(usage.get("prompt_tokens") or 0))
        completion_tokens = max(0, int(usage.get("completion_tokens") or 0))
        computed_tokens = prompt_tokens + completion_tokens
        raw_total = usage.get("total_tokens")
        total_tokens = (
            max(int(raw_total), computed_tokens)
            if raw_total is not None
            else computed_tokens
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


__all__ = ["LLMClientError", "OpenAICompatibleClient", "ScriptedLLMClient"]
