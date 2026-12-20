"""Interactive stateful HTTP session primitive for Agent-driven sandbox verification (M15-1).

Provides a pure-stdlib, sandbox-confined HTTP session that lets an Agent
autonomously execute multi-step workflows (creating resources, switching roles,
replaying or skipping workflow states) without requiring pre-authored
``probes.json`` templates.

Deterministic guardrails stay strictly enforced at the physics boundary:
- Target URL & authority confinement (SSRF/metadata/host allowlist, no redirects, no proxies)
- Non-destructive payload & HTTP method guardrails
- Per-(session, auth_profile) cookie jar isolation so role switches never leak cookies
- Automatic literal secret redaction for auth tokens and response cookies
- Content-addressed ``HttpReceipt`` recording for every executed step
"""

from __future__ import annotations

import http.cookies
import json
import threading
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, Protocol

from wallfacer.agentcore import LiteralSecretRedactor
from wallfacer.sandbox.live_transport import perform_request, resolve_request_headers
from wallfacer.sandbox.probe_profile import (
    ProbeResponse,
    _redact_url,
    _validate_entry_path,
    _validate_headers,
    validate_target_url,
)
from wallfacer.sandbox.probe_synthesis import is_destructive_payload
from wallfacer.sandbox.receipt import HttpReceipt, HttpReceiptStore, build_http_receipt

if TYPE_CHECKING:
    from wallfacer.sandbox.auth_session import AuthSessionProvider

DEFAULT_SESSION_MAX_STEPS = 24
DEFAULT_BODY_SNIPPET_LIMIT = 4096
_ALLOWED_SESSION_METHODS = frozenset({"GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH"})
_ANONYMOUS_PROFILES = frozenset({"anonymous", "none", "unauthenticated"})


class SessionBudgetError(RuntimeError):
    """Raised when an interactive sandbox HTTP session exhausts its step budget."""


class SessionRequester(Protocol):
    """Callable seam for sending one guarded HTTP request."""

    def __call__(
        self,
        method: str,
        base_url: str,
        entry_point: str,
        params: dict[str, str],
        headers: dict[str, str],
        body: str | None,
        host_header: str = "",
        timeout: int = 15,
    ) -> ProbeResponse: ...


@dataclass(frozen=True, slots=True)
class SessionStepRecord:
    """Immutable, redacted record of one interactive sandbox HTTP step."""

    step_index: int
    session_id: str
    auth_profile: str
    channel: str
    method: str
    path: str
    url: str
    status_code: int
    response_headers: tuple[tuple[str, str], ...]
    body_snippet: str
    receipt_id: str
    raw_ref: str
    cookie_names: tuple[str, ...] = ()
    error: str = ""

    def to_dict(self) -> dict[str, Any]:
        """Serialize step record to a JSON-compatible dictionary."""
        return {
            "step_index": self.step_index,
            "session_id": self.session_id,
            "auth_profile": self.auth_profile,
            "channel": self.channel,
            "method": self.method,
            "path": self.path,
            "url": self.url,
            "status_code": self.status_code,
            "response_headers": {k: v for k, v in self.response_headers},
            "body_snippet": self.body_snippet,
            "receipt_id": self.receipt_id,
            "raw_ref": self.raw_ref,
            "cookie_names": list(self.cookie_names),
            "error": self.error,
        }


def _parse_cookie_header(raw_cookie: str) -> dict[str, str]:
    parsed: dict[str, str] = {}
    for chunk in raw_cookie.split(";"):
        part = chunk.strip()
        if not part or "=" not in part:
            continue
        name, value = part.split("=", 1)
        clean_name = name.strip()
        if clean_name:
            parsed[clean_name] = value.strip()
    return parsed


def _extract_set_cookies(headers: Mapping[str, str]) -> list[tuple[str, str, bool]]:
    """Parse Set-Cookie header value(s) into ``(name, value, delete_flag)`` tuples."""
    raw_values: list[str] = []
    for key, value in headers.items():
        if key.lower() == "set-cookie" and value:
            raw_values.extend(line.strip() for line in value.splitlines() if line.strip())
    updates: list[tuple[str, str, bool]] = []
    for raw in raw_values:
        jar = http.cookies.SimpleCookie()
        try:
            jar.load(raw)
        except http.cookies.CookieError:
            # Fallback for non-standard Set-Cookie attributes.
            first = raw.split(";", 1)[0].strip()
            if "=" in first:
                c_name, c_val = first.split("=", 1)
                c_name = c_name.strip()
                if c_name:
                    updates.append((c_name, c_val.strip(), not c_val.strip()))
            continue
        for c_name, morsel in jar.items():
            max_age_raw = str(morsel["max-age"] or "").strip()
            expired = max_age_raw == "0" or (
                max_age_raw.lstrip("-").isdigit() and int(max_age_raw) <= 0
            )
            value = str(morsel.value)
            updates.append((c_name, value, expired or value == ""))
    return updates


class SandboxHttpSession:
    """Thread-safe, sandbox-confined stateful HTTP session for Agent exploration."""

    def __init__(
        self,
        *,
        waf_base_url: str = "",
        direct_base_url: str = "",
        waf_host_header: str = "",
        allow_remote: bool = False,
        verify_tls: bool = True,
        timeout: int = 15,
        max_steps: int = DEFAULT_SESSION_MAX_STEPS,
        allow_delete: bool = False,
        auth_headers: Mapping[str, str] | None = None,
        auth_provider: AuthSessionProvider | None = None,
        secret_values: Sequence[str] | None = None,
        redactor: LiteralSecretRedactor | None = None,
        receipt_store: HttpReceiptStore | None = None,
        requester: SessionRequester | None = None,
        body_snippet_limit: int = DEFAULT_BODY_SNIPPET_LIMIT,
    ) -> None:
        clean_waf = waf_base_url.strip()
        clean_direct = direct_base_url.strip()
        if not clean_waf and not clean_direct:
            raise ValueError(
                "SandboxHttpSession requires at least one of waf_base_url or direct_base_url"
            )
        if clean_waf:
            clean_waf = validate_target_url(
                clean_waf,
                allow_remote=allow_remote,
                label="waf_base_url",
            )
        if clean_direct:
            clean_direct = validate_target_url(
                clean_direct,
                allow_remote=allow_remote,
                label="direct_base_url",
            )

        self._waf_base_url = clean_waf
        self._direct_base_url = clean_direct
        self._waf_host_header = waf_host_header.strip()
        self._allow_remote = allow_remote
        self._verify_tls = verify_tls
        self._timeout = max(1, int(timeout))
        self._max_steps = max(1, int(max_steps))
        self._allow_delete = bool(allow_delete)
        self._auth_headers: dict[str, str] = dict(auth_headers or {})
        self._auth_provider = auth_provider
        self._body_snippet_limit = max(256, int(body_snippet_limit))

        initial_secrets: list[str] = list(secret_values or ())
        initial_secrets.extend(self._auth_headers.values())
        if auth_provider is not None:
            initial_secrets.extend(auth_provider.secret_values())
        self._redactor = (
            redactor
            if redactor is not None
            else LiteralSecretRedactor(initial_secrets)
        )
        if redactor is not None and initial_secrets:
            self._redactor.add_secrets(initial_secrets)

        self._receipt_store = receipt_store if receipt_store is not None else HttpReceiptStore()
        self._requester: SessionRequester = (
            requester
            if requester is not None
            else self._default_request
        )
        self._lock = threading.RLock()
        self._cookie_jars: dict[tuple[str, str], dict[str, str]] = {}
        self._steps: list[SessionStepRecord] = []

    def _default_request(
        self,
        method: str,
        base_url: str,
        entry_point: str,
        params: dict[str, str],
        headers: dict[str, str],
        body: str | None,
        host_header: str = "",
        timeout: int = 15,
    ) -> ProbeResponse:
        return perform_request(
            method,
            base_url,
            entry_point,
            params,
            headers,
            body,
            host_header=host_header,
            timeout=timeout,
            allow_remote=self._allow_remote,
            verify_tls=self._verify_tls,
        )

    @property
    def max_steps(self) -> int:
        return self._max_steps

    @property
    def steps_used(self) -> int:
        with self._lock:
            return len(self._steps)

    @property
    def receipt_store(self) -> HttpReceiptStore:
        return self._receipt_store

    def receipt_resolver(self) -> Callable[[str], HttpReceipt | None]:
        """Return a lookup callable resolving ``receipt_id`` or ``receipt:<id>``."""
        return self._receipt_store.load

    def history(self, session_id: str | None = None) -> tuple[SessionStepRecord, ...]:
        """Return executed step records, optionally filtered by ``session_id``."""
        with self._lock:
            if session_id is None:
                return tuple(self._steps)
            clean_sid = session_id.strip() or "default"
            return tuple(step for step in self._steps if step.session_id == clean_sid)

    def reset(
        self,
        session_id: str | None = None,
        *,
        clear_history: bool = False,
    ) -> dict[str, Any]:
        """Clear stored cookies for ``session_id`` (or all sessions) and optionally step history."""
        with self._lock:
            cleared_jars = 0
            if session_id is None:
                cleared_jars = len(self._cookie_jars)
                self._cookie_jars.clear()
            else:
                clean_sid = session_id.strip() or "default"
                keys = [key for key in self._cookie_jars if key[0] == clean_sid]
                cleared_jars = len(keys)
                for key in keys:
                    del self._cookie_jars[key]
            cleared_steps = 0
            if clear_history:
                if session_id is None:
                    cleared_steps = len(self._steps)
                    self._steps.clear()
                else:
                    clean_sid = session_id.strip() or "default"
                    kept = [step for step in self._steps if step.session_id != clean_sid]
                    cleared_steps = len(self._steps) - len(kept)
                    self._steps = kept
            return {
                "session_id": session_id or "*",
                "cleared_cookie_jars": cleared_jars,
                "cleared_steps": cleared_steps,
                "steps_remaining": max(0, self._max_steps - len(self._steps)),
            }

    def _resolve_channel(self, channel: str) -> tuple[str, str, str]:
        requested = channel.strip().lower()
        if not requested:
            if self._waf_base_url:
                return ("waf", self._waf_base_url, self._waf_host_header)
            return ("direct", self._direct_base_url, "")
        if requested == "waf":
            if not self._waf_base_url:
                raise ValueError("Channel 'waf' requested, but waf_base_url is not configured.")
            return ("waf", self._waf_base_url, self._waf_host_header)
        if requested == "direct":
            if not self._direct_base_url:
                raise ValueError(
                    "Channel 'direct' requested, but direct_base_url is not configured."
                )
            return ("direct", self._direct_base_url, "")
        raise ValueError(f"Unsupported channel {channel!r}: expected 'waf' or 'direct'.")

    def _validate_inputs(
        self,
        *,
        method: str,
        path: str,
        params: dict[str, str],
        headers: dict[str, str],
        body: str | None,
    ) -> str:
        norm_method = method.strip().upper() or "GET"
        allowed_methods = (
            _ALLOWED_SESSION_METHODS | {"DELETE"}
            if self._allow_delete
            else _ALLOWED_SESSION_METHODS
        )
        if norm_method not in allowed_methods:
            raise ValueError(
                f"HTTP method {norm_method!r} is not permitted in sandbox session "
                f"(allowed: {sorted(allowed_methods)})."
            )
        path_err = _validate_entry_path(path)
        if path_err is not None:
            raise ValueError(path_err)
        bad_header = _validate_headers(headers)
        if bad_header is not None:
            raise ValueError(f"Header {bad_header!r} contains illegal CR/LF characters.")

        fragments: list[str] = [path]
        fragments.extend(params.values())
        fragments.extend(headers.values())
        if body:
            fragments.append(body)
        for fragment in fragments:
            if is_destructive_payload(fragment):
                raise ValueError(
                    "Refusing destructive payload in interactive sandbox session."
                )
        return norm_method

    def _merge_cookies(
        self,
        headers: dict[str, str],
        jar: Mapping[str, str],
    ) -> dict[str, str]:
        if not jar:
            return headers
        merged = dict(headers)
        existing_key = next((k for k in merged if k.lower() == "cookie"), None)
        combined = dict(jar)
        if existing_key is not None:
            combined.update(_parse_cookie_header(merged[existing_key]))
            del merged[existing_key]
        merged["Cookie"] = "; ".join(f"{k}={v}" for k, v in combined.items())
        return merged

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
    ) -> SessionStepRecord:
        """Execute one stateful, redacted, receipt-backed HTTP step inside the sandbox."""
        clean_params = {str(k): str(v) for k, v in (params or {}).items()}
        clean_headers = {str(k): str(v) for k, v in (headers or {}).items()}
        effective_body = body
        if json_body is not None:
            if effective_body is not None:
                raise ValueError("Provide either 'body' or 'json_body', not both.")
            effective_body = json.dumps(json_body, ensure_ascii=False)
            if not any(k.lower() == "content-type" for k in clean_headers):
                clean_headers["Content-Type"] = "application/json"

        norm_method = self._validate_inputs(
            method=method,
            path=path,
            params=clean_params,
            headers=clean_headers,
            body=effective_body,
        )
        eff_channel, base_url, host_header = self._resolve_channel(channel)
        clean_sid = session_id.strip() or "default"
        clean_profile = auth_profile.strip()
        jar_key = (clean_sid, clean_profile.lower() or "default")

        with self._lock:
            if len(self._steps) >= self._max_steps:
                raise SessionBudgetError(
                    f"Sandbox HTTP session exceeded max_steps={self._max_steps}."
                )
            jar_snapshot = dict(self._cookie_jars.get(jar_key, {}))

        resolved_headers = resolve_request_headers(
            clean_headers,
            clean_profile,
            auth_headers=self._auth_headers,
            auth_provider=self._auth_provider,
            redactor=self._redactor,
        )
        effective_headers = self._merge_cookies(resolved_headers, jar_snapshot)

        response = self._requester(
            norm_method,
            base_url,
            path,
            clean_params,
            effective_headers,
            effective_body,
            host_header=host_header,
            timeout=self._timeout,
        )
        if (
            self._auth_provider is not None
            and response.status == 401
            and clean_profile.lower() not in _ANONYMOUS_PROFILES
            and self._auth_provider.can_refresh(clean_profile or None)
        ):
            refreshed_headers = resolve_request_headers(
                clean_headers,
                clean_profile,
                force_refresh=True,
                auth_headers=self._auth_headers,
                auth_provider=self._auth_provider,
                redactor=self._redactor,
            )
            effective_headers = self._merge_cookies(refreshed_headers, jar_snapshot)
            response = self._requester(
                norm_method,
                base_url,
                path,
                clean_params,
                effective_headers,
                effective_body,
                host_header=host_header,
                timeout=self._timeout,
            )

        cookie_updates = _extract_set_cookies(response.headers)
        new_cookie_secrets = [val for _, val, deleted in cookie_updates if not deleted and val]
        if new_cookie_secrets:
            self._redactor.add_secrets(new_cookie_secrets)

        receipt = build_http_receipt(
            method=norm_method,
            url=response.url or f"{base_url.rstrip('/')}{path}",
            status_code=response.status,
            request_headers=effective_headers,
            request_body=effective_body,
            response_headers=response.headers,
            response_body_snippet=response.body,
            channel=eff_channel,
            chain_id=chain_id,
            gate_id=gate_id,
            redactor=self._redactor,
        )
        self._receipt_store.save(receipt)

        safe_url = _redact_url(response.url or f"{base_url.rstrip('/')}{path}", self._redactor)
        safe_body = self._redactor.redact_text(response.body)[: self._body_snippet_limit]
        safe_error = self._redactor.redact_text(response.error) if response.error else ""

        with self._lock:
            if len(self._steps) >= self._max_steps:
                raise SessionBudgetError(
                    f"Sandbox HTTP session exceeded max_steps={self._max_steps}."
                )
            if cookie_updates:
                jar = self._cookie_jars.setdefault(jar_key, {})
                for c_name, c_val, deleted in cookie_updates:
                    if deleted:
                        jar.pop(c_name, None)
                    else:
                        jar[c_name] = c_val
                if not jar:
                    self._cookie_jars.pop(jar_key, None)
            active_jar = self._cookie_jars.get(jar_key, {})
            cookie_names = tuple(sorted(active_jar.keys()))
            step_record = SessionStepRecord(
                step_index=len(self._steps) + 1,
                session_id=clean_sid,
                auth_profile=clean_profile or "default",
                channel=eff_channel,
                method=norm_method,
                path=path,
                url=safe_url,
                status_code=response.status,
                response_headers=receipt.response_headers,
                body_snippet=safe_body,
                receipt_id=receipt.receipt_id,
                raw_ref=receipt.raw_ref,
                cookie_names=cookie_names,
                error=safe_error,
            )
            self._steps.append(step_record)
            return step_record


__all__ = [
    "DEFAULT_BODY_SNIPPET_LIMIT",
    "DEFAULT_SESSION_MAX_STEPS",
    "SandboxHttpSession",
    "SessionBudgetError",
    "SessionRequester",
    "SessionStepRecord",
]
