"""Zero-dependency LLM client implementations (OpenAI-compatible HTTP, scripted mock, model pool)."""

from __future__ import annotations

import http.client
import json
import os
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any, cast, overload

from wallfacer.agentcore import (
    DEFAULT_MAX_CONTEXT_TOKENS,
    AgentGuardrailError,
    LiteralSecretRedactor,
    LLMClient,
    LLMClientError,
    Redactor,
    RegexRedactor,
)
from wallfacer.models import (
    LLM_ROLE_PLANNER,
    LLM_ROLE_WORKER,
    LLMPoolConfig,
)

_STDLIB_URLOPEN = urllib.request.urlopen


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Refuse HTTP redirects so LLM Bearer API keys are never sent cross-origin."""

    def redirect_request(
        self,
        req: urllib.request.Request,
        fp: Any,
        code: int,
        msg: str,
        headers: Any,
        newurl: str,
    ) -> None:
        return None


_NO_REDIRECT_OPENER = urllib.request.build_opener(_NoRedirectHandler())


def _read_next_sse_line(resp: Any, remaining: int) -> bytes | None:
    """Read one SSE line bounded by ``remaining + 1`` bytes when ``readline`` is available."""
    readline_fn = getattr(resp, "readline", None)
    if callable(readline_fn):
        try:
            raw = readline_fn(remaining + 1)
        except TypeError:
            raw = readline_fn()
        if not raw:
            return None
        return bytes(raw) if isinstance(raw, (bytes, bytearray)) else b""
    return None


def _open_llm_request(req: urllib.request.Request, *, timeout: float) -> Any:
    """Open an LLM HTTP request without following credential-leaking redirects."""
    if urllib.request.urlopen is not _STDLIB_URLOPEN:
        return urllib.request.urlopen(req, timeout=timeout)  # noqa: S310
    return _NO_REDIRECT_OPENER.open(req, timeout=timeout)


# The provider rejected the request on its own terms: the request itself is
# wrong, so failing over to another provider would only repeat the mistake.
_REQUEST_ERROR_STATUS_CODES = frozenset({400, 422})
# A transient provider-side failure (rate limit or server error): fail over
# and cool the provider down for the ordinary cooldown window.
_TRANSIENT_STATUS_CODES = frozenset({408, 429, 500, 502, 503, 504})
# The provider is reachable but unusable right now (expired or revoked key,
# suspended or unpaid account, withdrawn model): fail over as well, but park
# the provider for a much longer cooldown so the pool stops hammering it.
_PROVIDER_FAULT_STATUS_CODES = frozenset({401, 402, 403, 404})
_FAULT_COOLDOWN_FACTOR = 10.0
# A literal credential shorter than this would rewrite unrelated text, so it
# is not masked literally; the value matches the workspace secret redactor.
_LITERAL_SECRET_MIN_LENGTH = 8


# Hard quota / billing exhaustion phrases that providers sometimes return with
# HTTP 429 (or HTTP 200 error payloads). Unlike transient RPM/TPM throttling,
# retrying after short backoff cannot succeed, so treat them as a provider fault
# to fail fast and trigger immediate ModelPool failover + long cooldown.
_QUOTA_EXHAUSTED_MARKERS: tuple[str, ...] = (
    "insufficient_quota",
    "insufficient_balance",
    "insufficient balance",
    "exceeded your current quota",
    "quota exceeded",
    "quota_exceeded",
    "billing hard limit",
    "credit balance is too low",
    "out of credits",
    "token plan",
    "用量上限",
    "余额不足",
    "额度已用完",
    "配额已用完",
    "配额不足",
)


_CONTEXT_OVERFLOW_MARKERS: tuple[str, ...] = (
    "context_length_exceeded",
    "maximum context length",
    "context window",
    "context length",
    "prompt is too long",
    "input is too long",
    "input length exceeds",
    "too many tokens",
    "token limit exceeded",
    "exceeds the model",
    "exceeds maximum",
    "max_context_length",
)


def is_context_overflow_error(error_text: str) -> bool:
    """Return True when *error_text* indicates prompt/context length exceeded the model limit."""
    if not error_text:
        return False
    lower = error_text.lower()
    return any(marker in lower for marker in _CONTEXT_OVERFLOW_MARKERS)


def _is_quota_exhausted_error(error_text: str) -> bool:
    """Return True when *error_text* indicates hard account/plan quota exhaustion."""
    if not error_text:
        return False
    lower = error_text.lower()
    return any(marker in lower for marker in _QUOTA_EXHAUSTED_MARKERS)


def _classify_status(status_code: int | None, error_text: str = "") -> str:
    """Return the failure kind implied by an HTTP *status_code* (and optional body).

    The kind decides the pool reaction: ``request`` fails fast, ``transient``
    fails over with the ordinary cooldown, and ``provider_fault`` fails over
    with a long circuit-breaker cooldown without burning per-request retries.
    """
    if status_code is None:
        return "transient"
    if status_code in _REQUEST_ERROR_STATUS_CODES:
        return "request"
    if status_code in _PROVIDER_FAULT_STATUS_CODES:
        return "provider_fault"
    if 300 <= status_code < 400:
        return "provider_fault"
    if status_code == 429 and _is_quota_exhausted_error(error_text):
        return "provider_fault"
    if status_code in _TRANSIENT_STATUS_CODES:
        return "transient"
    if 400 <= status_code < 500:
        return "request"
    return "transient"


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


class LLMProviderError(LLMClientError):
    """Raised when one provider fails, carrying the signal the pool needs to fail over.

    The HTTP status and the failure kind are preserved on the exception so a
    ``ModelPool`` can tell three situations apart:

    * ``request`` — the provider rejected the request itself (400/422); the
      request is wrong, so failing over would only repeat the mistake.
    * ``transient`` — a rate limit or server error (429/5xx/timeout); fail
      over to the next provider and cool this one down for the ordinary window.
    * ``provider_fault`` — the provider is reachable but unusable right now
      (401 revoked key, 403 suspended account, 404 withdrawn model); fail over
      as well, but park the provider for a much longer cooldown.
    """

    def __init__(
        self,
        message: str,
        *,
        status_code: int | None = None,
        retryable: bool | None = None,
        provider_id: str = "",
        failure_kind: str = "",
        is_context_overflow: bool = False,
    ) -> None:
        """Store the provider status metadata next to the redacted failure message.

        The failure kind is derived from the status code when it is not given,
        and the retryability is derived from the resolved kind when it is not
        given, so a caller that only knows the status code still gets the right
        pool reaction.
        """
        super().__init__(message)
        self.status_code = status_code
        if failure_kind:
            resolved_kind = failure_kind
        elif status_code is None:
            # Without a status code the kind follows the retryability, and a
            # failure that states neither is treated as transient — the same
            # default ``_classify_status(None)`` uses — so an unknown provider
            # error still fails over instead of aborting the whole pool.
            resolved_kind = "request" if retryable is False else "transient"
        else:
            resolved_kind = _classify_status(status_code)
        self.failure_kind = resolved_kind
        if retryable is None:
            # The retryability follows the resolved kind, not the presence of a
            # status code: a kind stated without one (a transport timeout, for
            # instance) still has to fail over to the next provider.
            self.retryable = resolved_kind != "request"
        else:
            self.retryable = retryable
        self.provider_id = provider_id
        self.is_context_overflow = bool(
            is_context_overflow or is_context_overflow_error(message)
        )


class OpenAICompatibleClient:
    """Stdlib ``urllib.request`` client for OpenAI-compatible ``/v1/chat/completions`` APIs."""

    def __init__(
        self,
        base_url: str,
        model: str,
        api_key: str | None = None,
        timeout_seconds: float = 180.0,
        *,
        stream: bool = True,
        include_stream_usage: bool = True,
        max_response_bytes: int = 4 * 1024 * 1024,
        max_retries: int = 6,
        retry_backoff_seconds: float = 1.0,
        context_window: int | None = None,
        redactor: Redactor | None = None,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.model = model
        self.api_key = api_key
        self.timeout_seconds = timeout_seconds
        self.stream = stream
        self.include_stream_usage = include_stream_usage
        self.max_response_bytes = max(1, max_response_bytes)
        self.max_retries = max(0, max_retries)
        self.retry_backoff_seconds = max(0.0, retry_backoff_seconds)
        env_window = _parse_env_context_window()
        if context_window is not None:
            self.context_window = max(4_096, int(context_window))
            self._explicit_context_window = True
        elif env_window is not None:
            self.context_window = env_window
            self._explicit_context_window = True
        else:
            self.context_window = infer_model_context_window(model)
            self._explicit_context_window = False
        self._redactor: Redactor = _resolve_pool_redactor(
            redactor, (api_key,) if api_key else ()
        )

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
        delay = min(self.retry_backoff_seconds * (2**attempt), 30.0)
        if retry_after_header is not None:
            try:
                parsed = float(retry_after_header.strip())
                if parsed > 0:
                    delay = min(parsed, 30.0)
            except ValueError:
                pass
        time.sleep(delay)

    def _read_bounded(self, resp: Any) -> bytes:
        try:
            raw_bytes = resp.read(self.max_response_bytes + 1)
        except TypeError:
            raw_bytes = resp.read()
        if not isinstance(raw_bytes, (bytes, bytearray)):
            raise LLMProviderError("LLM response body must be bytes.", retryable=True)
        data = bytes(raw_bytes)
        if len(data) > self.max_response_bytes:
            raise LLMProviderError(
                f"LLM response exceeded max_response_bytes={self.max_response_bytes}.",
                retryable=False,
            )
        return data

    def _read_sse_bounded(self, resp: Any) -> dict[str, Any]:
        """Parse an OpenAI-compatible SSE stream into a single chat-completion object."""
        content_parts: list[str] = []
        tool_calls_by_idx: dict[int, dict[str, Any]] = {}
        usage: dict[str, Any] = {}
        error_payload: Any = None
        total_bytes = 0
        saw_chunk = False
        saw_done = False
        finish_reason: str | None = None

        def _iter_sse_lines() -> Any:
            if callable(getattr(resp, "readline", None)):
                while True:
                    remaining = max(0, self.max_response_bytes - total_bytes)
                    chunk_line = _read_next_sse_line(resp, remaining)
                    if chunk_line is None:
                        break
                    yield chunk_line
            else:
                yield from resp

        for raw_line in _iter_sse_lines():
            if not isinstance(raw_line, (bytes, bytearray)):
                continue
            total_bytes += len(raw_line)
            if total_bytes > self.max_response_bytes:
                raise LLMProviderError(
                    f"LLM response exceeded max_response_bytes={self.max_response_bytes}.",
                    retryable=False,
                )
            line = bytes(raw_line).decode("utf-8", "replace").strip()
            if not line or line.startswith(":") or not line.startswith("data:"):
                continue
            data_str = line[5:].strip()
            if not data_str:
                continue
            if data_str == "[DONE]":
                saw_done = True
                break
            try:
                chunk = json.loads(data_str)
            except json.JSONDecodeError:
                continue
            if not isinstance(chunk, dict):
                continue
            if chunk.get("error"):
                error_payload = chunk["error"]
                break
            saw_chunk = True
            if isinstance(chunk.get("usage"), dict) and chunk["usage"]:
                usage = chunk["usage"]
            choices = chunk.get("choices")
            if not isinstance(choices, list) or not choices:
                continue
            first_choice = choices[0] if isinstance(choices[0], dict) else None
            if first_choice is None:
                continue
            raw_finish = first_choice.get("finish_reason")
            if isinstance(raw_finish, str) and raw_finish.strip():
                finish_reason = raw_finish.strip()
            delta = first_choice.get("delta")
            if not isinstance(delta, dict):
                continue
            piece = delta.get("content")
            if isinstance(piece, str) and piece:
                content_parts.append(piece)
            for tc in delta.get("tool_calls") or []:
                if not isinstance(tc, dict):
                    continue
                try:
                    idx = int(tc.get("index", 0) or 0)
                except (TypeError, ValueError) as exc:
                    raise LLMProviderError(
                        f"LLM SSE chunk contained invalid tool_call index: {tc.get('index')!r}",
                        retryable=True,
                    ) from exc
                slot = tool_calls_by_idx.setdefault(
                    idx,
                    {"id": "", "type": "function", "function": {"name": "", "arguments": ""}},
                )
                if tc.get("id"):
                    slot["id"] = str(tc["id"])
                if tc.get("type"):
                    slot["type"] = str(tc["type"])
                fn = tc.get("function")
                if isinstance(fn, dict):
                    if fn.get("name"):
                        slot["function"]["name"] += str(fn["name"])
                    if fn.get("arguments"):
                        slot["function"]["arguments"] += str(fn["arguments"])

        if error_payload is not None:
            return {"error": error_payload}
        if not saw_chunk:
            raise LLMProviderError("LLM SSE stream ended with no valid data chunks.", retryable=True)
        if not saw_done and not finish_reason:
            raise LLMProviderError(
                "LLM SSE stream terminated prematurely without [DONE] or finish_reason.",
                retryable=True,
            )
        return {
            "choices": [
                {
                    "finish_reason": finish_reason,
                    "message": {
                        "content": "".join(content_parts),
                        "tool_calls": [tool_calls_by_idx[i] for i in sorted(tool_calls_by_idx)],
                    },
                }
            ],
            "usage": usage,
        }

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
        sent_stream_options = False
        if self.stream:
            payload["stream"] = True
            if self.include_stream_usage:
                payload["stream_options"] = {"include_usage": True}
                sent_stream_options = True

        headers = {"Content-Type": "application/json"}
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"

        endpoint = self._endpoint()
        parsed_ep = urllib.parse.urlsplit(endpoint)
        if parsed_ep.scheme.lower() not in ("http", "https") or not parsed_ep.hostname:
            raise ValueError(f"Unsupported LLM endpoint URL: {endpoint!r}")

        body_bytes = json.dumps(payload).encode("utf-8")
        started_at = time.perf_counter()
        raw_bytes: bytes | None = None
        raw: dict[str, Any] | None = None
        last_error_msg = ""
        last_status_code: int | None = None
        stream_options_retried = False
        attempt = 0

        while attempt <= self.max_retries:
            req = urllib.request.Request(  # noqa: S310
                endpoint,
                data=body_bytes,
                headers=headers,
                method="POST",
            )
            parsed_sse: dict[str, Any] | None = None
            try:
                with _open_llm_request(req, timeout=self.timeout_seconds) as resp:  # noqa: S310
                    resp_headers = getattr(resp, "headers", None)
                    ctype = (
                        str(resp_headers.get("Content-Type") or "").lower()
                        if resp_headers is not None and hasattr(resp_headers, "get")
                        else ""
                    )
                    if "text/event-stream" in ctype:
                        parsed_sse = self._read_sse_bounded(resp)
                    else:
                        raw_bytes = self._read_bounded(resp)
            except LLMProviderError as exc:
                if exc.retryable and exc.failure_kind == "transient" and attempt < self.max_retries:
                    last_error_msg = str(exc)
                    last_status_code = exc.status_code
                    self._sleep_before_retry(attempt)
                    attempt += 1
                    continue
                raise
            except LLMClientError:
                raise
            except urllib.error.HTTPError as exc:
                retry_after = exc.headers.get("Retry-After") if exc.headers else None
                try:
                    err_snippet = exc.read(4096).decode("utf-8", "replace")
                except Exception:
                    err_snippet = ""
                finally:
                    exc.close()
                if (
                    exc.code in (400, 422)
                    and sent_stream_options
                    and not stream_options_retried
                    and (
                        "stream_options" in err_snippet.lower()
                        or "include_usage" in err_snippet.lower()
                        or "extra_forbidden" in err_snippet.lower()
                        or "unknown field" in err_snippet.lower()
                        or "unrecognized" in err_snippet.lower()
                    )
                ):
                    payload.pop("stream_options", None)
                    body_bytes = json.dumps(payload).encode("utf-8")
                    sent_stream_options = False
                    stream_options_retried = True
                    self.include_stream_usage = False
                    continue
                detail = self._redactor.redact_text(
                    f"HTTP {exc.code} from {endpoint}: {err_snippet or exc.reason}"
                )
                last_status_code = exc.code
                overflow = is_context_overflow_error(err_snippet)
                kind = "request" if overflow else _classify_status(exc.code, err_snippet)
                if not overflow and kind == "transient" and attempt < self.max_retries:
                    last_error_msg = detail
                    self._sleep_before_retry(attempt, retry_after)
                    attempt += 1
                    continue
                raise LLMProviderError(
                    f"LLM request failed ({detail})",
                    status_code=exc.code,
                    failure_kind=kind,
                    retryable=False if overflow else None,
                    is_context_overflow=overflow,
                ) from exc
            except (urllib.error.URLError, TimeoutError, OSError, http.client.HTTPException) as exc:
                detail = self._redactor.redact_text(str(exc))
                if attempt < self.max_retries:
                    last_error_msg = detail
                    self._sleep_before_retry(attempt)
                    attempt += 1
                    continue
                raise LLMProviderError(
                    f"LLM transport failed for {self._redactor.redact_text(endpoint)}: {detail}",
                    retryable=True,
                ) from exc

            if parsed_sse is not None:
                parsed_raw: Any = parsed_sse
            else:
                try:
                    parsed_raw = json.loads((raw_bytes or b"").decode("utf-8"))
                except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                    detail = self._redactor.redact_text(str(exc))
                    if attempt < self.max_retries:
                        last_error_msg = f"Invalid JSON in LLM response: {detail}"
                        raw_bytes = None
                        self._sleep_before_retry(attempt)
                        attempt += 1
                        continue
                    raise LLMProviderError(
                        f"Invalid JSON in LLM response: {detail}",
                        failure_kind="transient",
                        retryable=True,
                    ) from exc
            if not isinstance(parsed_raw, dict):
                raise LLMProviderError("LLM response JSON root must be an object.", retryable=False)
            if parsed_raw.get("error"):
                err_val = parsed_raw["error"]
                err_msg = (
                    str(err_val.get("message") or err_val)
                    if isinstance(err_val, dict)
                    else str(err_val)
                )
                detail = self._redactor.redact_text(
                    f"HTTP 200 error payload from {endpoint}: {err_msg}"
                )
                if is_context_overflow_error(err_msg):
                    raise LLMProviderError(
                        f"LLM request failed ({detail})",
                        status_code=200,
                        failure_kind="request",
                        retryable=False,
                        is_context_overflow=True,
                    )
                if _is_quota_exhausted_error(err_msg):
                    raise LLMProviderError(
                        f"LLM request failed ({detail})",
                        status_code=200,
                        failure_kind="provider_fault",
                        retryable=True,
                    )
                if attempt < self.max_retries:
                    last_error_msg = detail
                    raw_bytes = None
                    self._sleep_before_retry(attempt)
                    attempt += 1
                    continue
                raise LLMProviderError(
                    f"LLM request failed ({detail})",
                    status_code=200,
                    failure_kind="transient",
                    retryable=True,
                )
            choices_check = parsed_raw.get("choices")
            if (
                not isinstance(choices_check, list)
                or not choices_check
                or not isinstance(choices_check[0], dict)
            ):
                if attempt < self.max_retries:
                    last_error_msg = "LLM response contained no valid choices."
                    raw_bytes = None
                    self._sleep_before_retry(attempt)
                    attempt += 1
                    continue
                raise LLMProviderError(
                    "LLM response contained no valid choices.",
                    status_code=200,
                    failure_kind="transient",
                    retryable=True,
                )
            raw = parsed_raw
            break

        if raw is None:
            raise LLMProviderError(
                f"LLM request exhausted retries: {self._redactor.redact_text(last_error_msg)}",
                status_code=last_status_code,
                retryable=True,
            )

        elapsed_ms = round((time.perf_counter() - started_at) * 1000.0, 2)

        choices = raw.get("choices")
        if not isinstance(choices, list) or not choices or not isinstance(choices[0], dict):
            raise LLMProviderError(
                "LLM response contained no valid choices.",
                status_code=200,
                failure_kind="transient",
                retryable=True,
            )
        choice = choices[0]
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


@dataclass(frozen=True, slots=True)
class ModelProvider:
    """One pool member: a concrete client plus its routing and cooldown policy."""

    provider_id: str
    client: LLMClient
    priority: int = 100
    roles: frozenset[str] = frozenset()
    cooldown_seconds: float = 60.0

    def serves_role(self, role: str) -> bool:
        """Return whether this provider may serve *role* (an empty role set serves every role)."""
        return not self.roles or role in self.roles


class ModelPool:
    """Priority-ordered provider pool with role routing, cooldown, and automatic failover.

    The pool is the only component that decides *which* provider answers a
    request: it tries every provider that may serve the requested role in the
    global priority order (a provider that is bound to another role is never
    used), fails over to the next one when a provider reports a transient
    failure (429 / 5xx / timeout), and parks the failing provider in cooldown
    so a rate-limited endpoint is not hammered again immediately.

    A request error (400 / 422) is never failed over: the request itself is
    wrong, so repeating it on another provider would only repeat the mistake.
    A provider fault (401 revoked key, 403 suspended account, 404 withdrawn
    model) *is* failed over, but the provider is then parked for a much
    longer cooldown because it is unlikely to recover on its own.
    """

    def __init__(
        self,
        providers: Sequence[ModelProvider],
        *,
        default_role: str = LLM_ROLE_PLANNER,
        clock: Callable[[], float] | None = None,
        redactor: Redactor | None = None,
        skipped_providers: Sequence[str] = (),
    ) -> None:
        """Store the providers in priority order and initialise the cooldown state.

        *skipped_providers* names the providers that were left out because
        their credential is not configured in this environment; they are
        reported so an operator can see that a declared provider never took
        part in a run.
        """
        ordered = sorted(providers, key=lambda item: (item.priority, item.provider_id))
        seen: set[str] = set()
        for provider in ordered:
            if provider.provider_id in seen:
                raise ValueError(f"Duplicate LLM provider_id: {provider.provider_id!r}")
            seen.add(provider.provider_id)
        self._providers: tuple[ModelProvider, ...] = tuple(ordered)
        self._default_role = default_role
        self._clock: Callable[[], float] = clock if clock is not None else time.monotonic
        self._redactor: Redactor = redactor if redactor is not None else RegexRedactor()
        self._cooldown_until: dict[str, float] = {}
        self._skipped_providers = tuple(skipped_providers)
        # The pool is shared by the concurrent workers of a run, so the
        # cooldown bookkeeping is guarded against concurrent mutation.
        self._lock = threading.RLock()

    @property
    def providers(self) -> tuple[ModelProvider, ...]:
        """Return the pool members in priority order."""
        return self._providers

    @property
    def default_role(self) -> str:
        """Return the role used when a request does not name one."""
        return self._default_role

    @property
    def skipped_providers(self) -> tuple[str, ...]:
        """Return the provider ids that were dropped because they are unconfigured."""
        return self._skipped_providers

    def for_role(self, role: str) -> RoleScopedClient:
        """Return a client view that pins every request to *role*."""
        return RoleScopedClient(self, role)

    def cooldown_state(self) -> dict[str, float]:
        """Return the remaining cooldown seconds of every provider that is cooling down."""
        with self._lock:
            snapshot = dict(self._cooldown_until)
            now = self._clock()
        return {
            provider_id: round(until - now, 3)
            for provider_id, until in snapshot.items()
            if until > now
        }

    def complete(
        self,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]] | None = None,
        *,
        role: str | None = None,
    ) -> dict[str, Any]:
        """Answer one request through the providers of *role*, failing over when needed."""
        effective_role = role or self._default_role
        candidates = self._candidates(effective_role)
        if not candidates:
            raise LLMClientError(f"No LLM provider is configured for role {effective_role!r}.")

        failures: list[str] = []
        for provider in candidates:
            with self._lock:
                now = self._clock()
                cooldown_until = self._cooldown_until.get(provider.provider_id, 0.0)
            if cooldown_until > now:
                failures.append(
                    f"{provider.provider_id}: cooling down for "
                    f"{round(cooldown_until - now, 3)}s"
                )
                continue
            try:
                response = provider.client.complete(messages, tools)
            except LLMProviderError as exc:
                failures.append(self._describe_failure(provider, exc))
                if not exc.retryable:
                    raise
                cooldown = provider.cooldown_seconds
                if exc.failure_kind == "provider_fault":
                    # A revoked key or a withdrawn model does not recover
                    # within the ordinary window, so the provider is parked
                    # for much longer before it is tried again.
                    cooldown *= _FAULT_COOLDOWN_FACTOR
                with self._lock:
                    # The deadline is taken when the failure happened, not
                    # when the request started, so a slow failure cannot
                    # expire its own cooldown immediately.
                    self._cooldown_until[provider.provider_id] = self._clock() + cooldown
                continue
            except LLMClientError:
                # A non-provider failure carries no failover signal, so it
                # is raised unchanged instead of being retried elsewhere.
                raise
            with self._lock:
                self._cooldown_until.pop(provider.provider_id, None)
            return response

        detail = "; ".join(failures) if failures else "no candidate provider"
        raise LLMClientError(
            f"All LLM providers failed for role {effective_role!r}: {detail}"
        )

    def _describe_failure(self, provider: ModelProvider, exc: LLMProviderError) -> str:
        """Return the redacted failure summary of one provider, status code included."""
        status = exc.status_code if exc.status_code is not None else "n/a"
        message = self._redactor.redact_text(str(exc))
        return f"{provider.provider_id}: [{exc.failure_kind}/{status}] {message}"

    def _candidates(self, role: str) -> tuple[ModelProvider, ...]:
        """Return the providers that may serve *role*, in failover order.

        The order is the global priority order of the pool: a provider that
        explicitly declares *role* and an unscoped provider that serves every
        role are tried in the same sequence, so the declared priority decides
        which one answers first. A provider that is explicitly restricted to
        a *different* role is never used, so a Planner request can never
        silently run on the extraction model.
        """
        return tuple(item for item in self._providers if item.serves_role(role))


class RoleScopedClient:
    """``LLMClient`` view that pins every request of one caller to a single role.

    The Planner (strong reasoning model) and the retrieval / extraction workers
    (cheap or local model) therefore reach different tiers of the same pool
    without changing the ``LLMClient`` protocol.
    """

    def __init__(self, pool: ModelPool, role: str) -> None:
        """Bind this view to *role* of *pool*."""
        self._pool = pool
        self.role = role

    def complete(
        self,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        """Answer one request through the pool with the pinned role."""
        return self._pool.complete(messages, tools, role=self.role)


@overload
def resolve_role_client(client: None, role: str) -> None: ...


@overload
def resolve_role_client(client: LLMClient, role: str) -> LLMClient: ...


@overload
def resolve_role_client(client: LLMClient | None, role: str) -> LLMClient | None: ...


def resolve_role_client(client: LLMClient | None, role: str) -> LLMClient | None:
    """Return a role-pinned view of *client* when it supports role routing.

    Clients that do not implement role routing (the scripted mock, a plain
    OpenAI-compatible client) are returned unchanged, so role selection stays
    an opt-in capability instead of a protocol break.
    """
    if client is None:
        return None
    for_role = getattr(client, "for_role", None)
    if callable(for_role):
        return cast(LLMClient, for_role(role))
    return client


class _CompositeRedactor:
    """Redactor that applies a caller-supplied redactor *and* literal secrets.

    A caller may bring a redactor of its own (a custom pattern set, for
    instance). The pool credentials must still be masked literally, so the
    two are composed instead of replacing each other.
    """

    def __init__(self, base: Redactor, literals: LiteralSecretRedactor) -> None:
        """Store the caller-supplied redactor and the literal secret masker."""
        self._base = base
        self._literals = literals

    def redact_text(self, text: str) -> str:
        """Mask the caller patterns first, then every literal secret value."""
        return self._literals.redact_text(self._base.redact_text(text))

    def redact_mapping(self, data: dict[str, Any]) -> dict[str, Any]:
        """Recursively redact a nested mapping with both redactors."""
        return self._literals.redact_mapping(self._base.redact_mapping(data))


def _resolve_pool_redactor(
    redactor: Redactor | None,
    api_keys: Sequence[str],
) -> Redactor:
    """Return the redactor that masks every provider credential of the pool.

    The generic credential patterns cannot recognise an opaque credential of
    a relay or of a self-hosted service, so every resolved key is masked
    literally as well. A caller that already brings a literal redactor keeps
    it and only gains the pool credentials; a caller that brings any other
    redactor keeps its own patterns and gains the literal masking on top.
    """
    if not api_keys:
        return redactor if redactor is not None else RegexRedactor()
    if redactor is None:
        return LiteralSecretRedactor(api_keys, min_length=_LITERAL_SECRET_MIN_LENGTH)
    if isinstance(redactor, LiteralSecretRedactor):
        redactor.add_secrets(api_keys)
        return redactor
    return _CompositeRedactor(
        redactor,
        LiteralSecretRedactor(api_keys, min_length=_LITERAL_SECRET_MIN_LENGTH),
    )


def build_model_pool(
    config: LLMPoolConfig,
    *,
    env: Mapping[str, str] | None = None,
    default_role: str | None = None,
    clock: Callable[[], float] | None = None,
    redactor: Redactor | None = None,
) -> ModelPool:
    """Build a ``ModelPool`` from a workspace manifest pool configuration.

    Every credential is resolved from an environment variable *name* declared
    in the manifest, never from a literal value, so a workspace can declare a
    multi-provider pool without storing a secret.
    """
    resolved_env: Mapping[str, str] = env if env is not None else os.environ
    credentials: dict[str, str] = {}
    api_keys: list[str] = []
    unconfigured: dict[str, str] = {}
    for provider in config.providers:
        api_key_env = provider.api_key_env.strip()
        if not api_key_env:
            # A provider without a credential is a local endpoint, so there
            # is no environment variable to resolve.
            continue
        api_key = resolved_env.get(api_key_env) or None
        if not api_key:
            # The credential of this provider is not configured in this
            # environment. The provider is skipped instead of aborting the
            # whole pool, so the remaining providers keep serving the run.
            unconfigured[provider.provider_id] = api_key_env
            continue
        credentials[provider.provider_id] = api_key
        api_keys.append(api_key)

    resolved_redactor = _resolve_pool_redactor(redactor, api_keys)

    providers: list[ModelProvider] = []
    for provider in config.providers:
        if provider.provider_id in unconfigured:
            continue
        providers.append(
            ModelProvider(
                provider_id=provider.provider_id,
                client=OpenAICompatibleClient(
                    base_url=provider.base_url,
                    model=provider.model,
                    api_key=credentials.get(provider.provider_id),
                    timeout_seconds=provider.timeout_seconds,
                    max_retries=provider.max_retries,
                    context_window=provider.context_window,
                    redactor=resolved_redactor,
                ),
                priority=provider.priority,
                roles=frozenset(provider.roles),
                cooldown_seconds=provider.cooldown_seconds,
            )
        )
    if not providers:
        detail = ", ".join(
            f"{provider_id} ({env_name})" for provider_id, env_name in unconfigured.items()
        )
        raise ValueError(
            "No usable LLM provider: "
            + (
                "every declared provider is missing its credential environment variable "
                f"({detail})."
                if detail
                else "the pool declares no provider."
            )
        )
    return ModelPool(
        providers,
        default_role=default_role if default_role is not None else config.default_role,
        clock=clock,
        redactor=resolved_redactor,
        skipped_providers=tuple(unconfigured),
    )


# Explicit overrides only for ultra-long-context families and legacy small-window
# models. Modern models default to ``DEFAULT_MAX_CONTEXT_TOKENS`` (400,000) unless
# ``LLMProviderConfig.context_window`` or ``WALLFACER_LLM_CONTEXT_WINDOW`` overrides
# it, and ``AgentHarness`` performs reactive overflow compaction if a provider ever
# rejects a prompt for exceeding its true context window.
_MODEL_CONTEXT_WINDOW_HINTS: tuple[tuple[str, int], ...] = (
    ("gemini", 1_000_000),
    ("gpt-4-0613", 32_000),
    ("gpt-3.5", 16_000),
)


def _parse_env_context_window(env: Mapping[str, str] | None = None) -> int | None:
    src = os.environ if env is None else env
    raw = str(src.get("WALLFACER_LLM_CONTEXT_WINDOW") or "").strip()
    if not raw:
        return None
    try:
        parsed = int(raw)
    except ValueError:
        return None
    return max(4_096, parsed) if parsed > 0 else None


def infer_model_context_window(
    model: str,
    *,
    default: int = DEFAULT_MAX_CONTEXT_TOKENS,
) -> int:
    """Infer a practical context window (in tokens) from a model identifier."""
    lower = str(model or "").strip().lower()
    if lower:
        for prefix, window in _MODEL_CONTEXT_WINDOW_HINTS:
            if prefix in lower:
                return window
    return max(4_096, int(default))


def resolve_client_context_window(client: Any) -> tuple[int | None, bool]:
    """Return ``(context_window, is_explicit)`` for an LLM client or pool.

    For pools, picks the smallest provider context window so failover to a
    smaller-window model cannot overflow. Returns ``(None, False)`` for
    non-network test doubles without a declared ``context_window``.
    """
    if isinstance(client, OpenAICompatibleClient):
        return client.context_window, bool(getattr(client, "_explicit_context_window", False))
    if isinstance(client, RoleScopedClient):
        candidates = client._pool._candidates(client.role) or list(client._pool._providers)
        windows_r: list[tuple[int, bool]] = []
        for provider in candidates:
            w, explicit = resolve_client_context_window(provider.client)
            if w is not None:
                windows_r.append((w, explicit))
        if not windows_r:
            return None, False
        return min(w for w, _ in windows_r), any(exp for _, exp in windows_r)
    if isinstance(client, ModelPool):
        windows: list[tuple[int, bool]] = []
        for provider in client._providers:
            w, explicit = resolve_client_context_window(provider.client)
            if w is not None:
                windows.append((w, explicit))
        if not windows:
            return None, False
        min_w = min(w for w, _ in windows)
        any_explicit = any(exp for _, exp in windows)
        return min_w, any_explicit
    raw_w = getattr(client, "context_window", None)
    if isinstance(raw_w, int) and raw_w > 0:
        return raw_w, bool(getattr(client, "_explicit_context_window", False))
    return None, False


def is_live_network_llm_client(client: Any) -> bool:
    """Return True when *client* (or any wrapped provider in a pool) is a live HTTP LLM client."""
    if isinstance(client, OpenAICompatibleClient):
        return True
    if isinstance(client, RoleScopedClient):
        candidates = client._pool._candidates(client.role) or list(client._pool._providers)
        return any(is_live_network_llm_client(p.client) for p in candidates)
    if isinstance(client, ModelPool):
        return any(is_live_network_llm_client(p.client) for p in client._providers)
    return False


__all__ = [
    "LLMClientError",
    "LLMProviderError",
    "LLM_ROLE_PLANNER",
    "LLM_ROLE_WORKER",
    "ModelPool",
    "ModelProvider",
    "OpenAICompatibleClient",
    "RoleScopedClient",
    "ScriptedLLMClient",
    "build_model_pool",
    "infer_model_context_window",
    "is_context_overflow_error",
    "is_live_network_llm_client",
    "resolve_client_context_window",
    "resolve_role_client",
]
