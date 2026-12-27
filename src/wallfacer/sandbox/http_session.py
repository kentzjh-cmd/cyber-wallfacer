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

import hashlib
import http.cookies
import json
import threading
import urllib.parse
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, Protocol

from wallfacer.agentcore import LiteralSecretRedactor
from wallfacer.models import Evidence
from wallfacer.sandbox.live_transport import perform_request, resolve_request_headers
from wallfacer.sandbox.probe_profile import (
    ProbeResponse,
    _redact_url,
    _validate_entry_path,
    _validate_headers,
    validate_target_url,
)
from wallfacer.sandbox.probe_synthesis import is_destructive_payload
from wallfacer.sandbox.receipt import (
    HttpReceipt,
    HttpReceiptStore,
    build_http_receipt,
    verify_verbatim_quote,
)

if TYPE_CHECKING:
    from wallfacer.sandbox.auth_session import AuthSessionProvider

DEFAULT_SESSION_MAX_STEPS = 200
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
    response_length: int = 0
    body_sha256: str = ""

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
            "response_length": self.response_length,
            "body_sha256": self.body_sha256,
            "receipt_id": self.receipt_id,
            "raw_ref": self.raw_ref,
            "cookie_names": list(self.cookie_names),
            "error": self.error,
        }


@dataclass(frozen=True, slots=True)
class StatefulClosureReplayResult:
    """Evidence-backed result of replaying a multi-step attack + benign control sequence."""

    closed: bool
    attack_blocked: bool
    control_passed: bool
    attack_receipt_ids: tuple[str, ...]
    benign_receipt_ids: tuple[str, ...]
    summary: str
    evidences: tuple[Evidence, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "closed": self.closed,
            "attack_blocked": self.attack_blocked,
            "control_passed": self.control_passed,
            "attack_receipt_ids": list(self.attack_receipt_ids),
            "benign_receipt_ids": list(self.benign_receipt_ids),
            "summary": self.summary,
            "evidence_count": len(self.evidences),
            "evidences": [
                {
                    "source": ev.source,
                    "location": ev.location,
                    "summary": ev.summary,
                    "raw_ref": ev.raw_ref,
                }
                for ev in self.evidences
            ],
        }


@dataclass(frozen=True, slots=True)
class _RecordedRequestSpec:
    """Internal replay specification captured per receipt_id."""

    method: str
    path: str
    params: dict[str, str]
    headers: dict[str, str]
    body: str | None
    auth_profile: str
    channel: str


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


_MIN_LITERAL_SECRET_LEN = 8


def _expand_secret_variants(
    values: Sequence[str],
    *,
    min_length: int = _MIN_LITERAL_SECRET_LEN,
) -> list[str]:
    """Return literal secrets >= ``min_length`` plus URL-encoded variants."""
    out: list[str] = []
    seen: set[str] = set()
    for raw in values:
        text = str(raw or "")
        if len(text) < min_length:
            continue
        if text not in seen:
            seen.add(text)
            out.append(text)
        quoted = urllib.parse.quote(text, safe="")
        if quoted != text and len(quoted) >= min_length and quoted not in seen:
            seen.add(quoted)
            out.append(quoted)
    return out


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
        expanded_secrets = _expand_secret_variants(initial_secrets)
        self._redactor = (
            redactor
            if redactor is not None
            else LiteralSecretRedactor(expanded_secrets, min_length=_MIN_LITERAL_SECRET_LEN)
        )
        if redactor is not None and expanded_secrets:
            self._redactor.add_secrets(expanded_secrets)

        self._receipt_store = receipt_store if receipt_store is not None else HttpReceiptStore()
        self._requester: SessionRequester = (
            requester
            if requester is not None
            else self._default_request
        )
        self._lock = threading.RLock()
        self._cookie_jars: dict[tuple[str, str], dict[str, str]] = {}
        self._steps: list[SessionStepRecord] = []
        self._specs_by_receipt: dict[str, _RecordedRequestSpec] = {}
        self._full_redacted_bodies: dict[str, str] = {}
        self._replay_counter = 0
        # Monotonic execution counter backing the step budget. It is deliberately
        # separate from the clearable step history so ``reset(clear_history=True)``
        # can never replenish an exhausted budget.
        self._step_count = 0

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
    def direct_base_url(self) -> str:
        return self._direct_base_url

    @property
    def waf_base_url(self) -> str:
        return self._waf_base_url

    @property
    def max_steps(self) -> int:
        return self._max_steps

    @property
    def steps_used(self) -> int:
        with self._lock:
            return self._step_count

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
        """Clear stored cookies for ``session_id`` (or all sessions) and optionally step history.

        Clearing history never replenishes the monotonic ``max_steps`` execution budget.
        """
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
                "steps_used": self._step_count,
                "steps_remaining": max(0, self._max_steps - self._step_count),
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
        fragments.extend(params.keys())
        fragments.extend(params.values())
        fragments.extend(headers.keys())
        fragments.extend(headers.values())
        # Mirror live_transport.py path-template substitution + query encoding so
        # split payloads across path templates and params cannot evade guardrails.
        assembled_path = path.strip()
        if assembled_path and not assembled_path.startswith("/"):
            assembled_path = f"/{assembled_path}"
        remaining_params = dict(params)
        for name in list(params):
            token = "{" + name + "}"
            if token not in assembled_path:
                continue
            assembled_path = assembled_path.replace(
                token, urllib.parse.quote(str(params[name]), safe="")
            )
            remaining_params.pop(name, None)
        if remaining_params:
            sep = "&" if "?" in assembled_path else "?"
            assembled_path = f"{assembled_path}{sep}{urllib.parse.urlencode(remaining_params)}"
        fragments.append(assembled_path)
        fragments.append(urllib.parse.unquote_plus(assembled_path))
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
        *,
        caller_cookies: Mapping[str, str] | None = None,
        jar_precedence: bool = True,
    ) -> dict[str, str]:
        if not jar and not caller_cookies:
            return headers
        merged = dict(headers)
        header_cookies: dict[str, str] = {}
        for k in [k for k in merged if k.lower() == "cookie"]:
            header_cookies.update(_parse_cookie_header(merged.pop(k)))
        if jar_precedence:
            combined = dict(header_cookies)
            combined.update(jar)
        else:
            combined = dict(jar)
            combined.update(header_cookies)
        if caller_cookies:
            combined.update(caller_cookies)
        if combined:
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
            if self._step_count >= self._max_steps:
                raise SessionBudgetError(
                    f"Sandbox HTTP session exceeded max_steps={self._max_steps}."
                )
            # Reserve the step slot up front so concurrent callers cannot exceed max_steps.
            self._step_count += 1
            my_step_index = self._step_count
            jar_snapshot = dict(self._cookie_jars.get(jar_key, {}))

        caller_cookies: dict[str, str] = {}
        for k, v in clean_headers.items():
            if k.lower() == "cookie":
                caller_cookies.update(_parse_cookie_header(v))
        resolved_headers = resolve_request_headers(
            clean_headers,
            clean_profile,
            auth_headers=self._auth_headers,
            auth_provider=self._auth_provider,
            redactor=self._redactor,
        )
        effective_headers = self._merge_cookies(
            resolved_headers,
            jar_snapshot,
            caller_cookies=caller_cookies,
            jar_precedence=True,
        )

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
            effective_headers = self._merge_cookies(
                refreshed_headers,
                jar_snapshot,
                caller_cookies=caller_cookies,
                jar_precedence=False,
            )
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
        new_cookie_secrets = _expand_secret_variants(
            [val for _, val, deleted in cookie_updates if not deleted and val]
        )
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
        _placeholder_origin = "http://placeholder"
        _path_for_redact = path if path.startswith("/") else f"/{path}"
        safe_path = _redact_url(f"{_placeholder_origin}{_path_for_redact}", self._redactor)
        if safe_path.startswith(_placeholder_origin):
            safe_path = safe_path[len(_placeholder_origin) :]
        redacted_full_body = self._redactor.redact_text(response.body)
        response_length = len(redacted_full_body)
        body_sha256 = hashlib.sha256(
            redacted_full_body.encode("utf-8", errors="replace")
        ).hexdigest()
        safe_body = redacted_full_body[: self._body_snippet_limit]
        safe_error = self._redactor.redact_text(response.error) if response.error else ""

        with self._lock:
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
                step_index=my_step_index,
                session_id=clean_sid,
                auth_profile=clean_profile or "default",
                channel=eff_channel,
                method=norm_method,
                path=safe_path,
                url=safe_url,
                status_code=response.status,
                response_headers=receipt.response_headers,
                body_snippet=safe_body,
                receipt_id=receipt.receipt_id,
                raw_ref=receipt.raw_ref,
                cookie_names=cookie_names,
                error=safe_error,
                response_length=response_length,
                body_sha256=body_sha256,
            )
            self._steps.append(step_record)
            self._specs_by_receipt[receipt.receipt_id] = _RecordedRequestSpec(
                method=norm_method,
                path=path,
                params=dict(clean_params),
                headers=dict(clean_headers),
                body=effective_body,
                auth_profile=clean_profile,
                channel=eff_channel,
            )
            self._full_redacted_bodies[receipt.receipt_id] = redacted_full_body
            if len(self._full_redacted_bodies) > 200:
                oldest = next(iter(self._full_redacted_bodies))
                self._full_redacted_bodies.pop(oldest, None)
            return step_record

    def _resolve_replay_steps(
        self,
        *,
        receipt_ids: Sequence[str] = (),
        steps: Sequence[Mapping[str, Any]] = (),
    ) -> list[dict[str, Any]]:
        if steps:
            return [dict(step) for step in steps]
        resolved: list[dict[str, Any]] = []
        with self._lock:
            for raw_rid in receipt_ids:
                rid = raw_rid[len("receipt:") :] if raw_rid.startswith("receipt:") else raw_rid
                spec = self._specs_by_receipt.get(rid)
                if spec is None:
                    raise ValueError(
                        f"Receipt '{raw_rid}' was not recorded by this sandbox session and cannot be replayed."
                    )
                resolved.append(
                    {
                        "method": spec.method,
                        "path": spec.path,
                        "params": dict(spec.params),
                        "headers": dict(spec.headers),
                        "body": spec.body,
                        "auth_profile": spec.auth_profile,
                        "channel": spec.channel,
                    }
                )
        return resolved

    def replay_closure(
        self,
        *,
        attack_receipt_ids: Sequence[str] = (),
        attack_steps: Sequence[Mapping[str, Any]] = (),
        attack_indicator_quote: str = "",
        attack_blocked_statuses: Sequence[int] = (400, 401, 403, 404, 409, 422),
        benign_steps: Sequence[Mapping[str, Any]] = (),
        benign_expected_statuses: Sequence[int] = (200, 201, 202, 204),
    ) -> StatefulClosureReplayResult:
        """Replay a multi-step attack sequence and optional benign control sequence after a fix.

        Returns ``closed=True`` only when the attack sequence is blocked/neutralized
        AND every benign control step still succeeds (preventing over-broad fixes).
        """
        attack_plan = self._resolve_replay_steps(
            receipt_ids=attack_receipt_ids,
            steps=attack_steps,
        )
        if not attack_plan:
            raise ValueError(
                "replay_closure requires at least one entry in attack_receipt_ids or attack_steps."
            )

        with self._lock:
            self._replay_counter += 1
            replay_tag = f"closure-replay-{self._replay_counter}"

        evidences: list[Evidence] = []
        benign_rids: list[str] = []
        control_passed = True
        allowed_benign = {int(s) for s in benign_expected_statuses}
        if benign_steps:
            benign_sid = f"{replay_tag}-benign"
            try:
                for idx, step in enumerate(benign_steps, start=1):
                    rec = self.request(
                        method=str(step.get("method") or "GET"),
                        path=str(step.get("path") or "/"),
                        params=step.get("params"),
                        headers=step.get("headers"),
                        body=step.get("body"),
                        json_body=step.get("json_body"),
                        auth_profile=str(step.get("auth_profile") or ""),
                        channel=str(step.get("channel") or ""),
                        session_id=benign_sid,
                    )
                    benign_rids.append(rec.receipt_id)
                    step_ok = rec.error == "" and rec.status_code in allowed_benign
                    if not step_ok:
                        control_passed = False
                    evidences.append(
                        Evidence(
                            source="sandbox:stateful-closure-control",
                            location=f"{rec.method} {rec.path}#benign-{idx}",
                            summary=(
                                f"Benign control step {idx} returned HTTP {rec.status_code} "
                                f"({'PASS' if step_ok else 'FAIL'})"
                            ),
                            raw_ref=rec.raw_ref,
                        )
                    )
            finally:
                self.reset(session_id=benign_sid)

        attack_sid = f"{replay_tag}-attack"
        attack_rids: list[str] = []
        attack_records: list[SessionStepRecord] = []
        final_attack_record: SessionStepRecord | None = None
        try:
            for idx, step in enumerate(attack_plan, start=1):
                rec = self.request(
                    method=str(step.get("method") or "GET"),
                    path=str(step.get("path") or "/"),
                    params=step.get("params"),
                    headers=step.get("headers"),
                    body=step.get("body"),
                    json_body=step.get("json_body"),
                    auth_profile=str(step.get("auth_profile") or ""),
                    channel=str(step.get("channel") or ""),
                    session_id=attack_sid,
                )
                attack_rids.append(rec.receipt_id)
                attack_records.append(rec)
                final_attack_record = rec
                evidences.append(
                    Evidence(
                        source="sandbox:stateful-closure-replay",
                        location=f"{rec.method} {rec.path}#attack-{idx}",
                        summary=f"Attack replay step {idx} returned HTTP {rec.status_code}",
                        raw_ref=rec.raw_ref,
                    )
                )
        finally:
            self.reset(session_id=attack_sid)

        if final_attack_record is None:
            raise RuntimeError("replay_closure executed zero attack steps.")
        final_receipt = self._receipt_store.load(final_attack_record.raw_ref)
        any_attack_infra_error = any(
            r.error or r.status_code == 0 or r.status_code >= 500 for r in attack_records
        )
        if any_attack_infra_error:
            attack_blocked = False
        elif attack_indicator_quote.strip():
            with self._lock:
                full_bodies = getattr(self, "_full_redacted_bodies", {})
                full_body = full_bodies.get(final_attack_record.receipt_id)
            if full_body is not None:
                header_lines = "\n".join(
                    f"{k}: {v}" for k, v in final_attack_record.response_headers
                )
                searchable_corpus = (
                    f"HTTP {final_attack_record.status_code}\n{header_lines}\n\n{full_body}"
                )
                attack_blocked = attack_indicator_quote not in searchable_corpus
            elif final_receipt is None:
                attack_blocked = False
            elif final_attack_record.response_length > len(final_receipt.response_body_snippet):
                # Snippet was truncated; do not falsely report closed=True if quote
                # might appear after the 4KB receipt cutoff.
                attack_blocked = False
            else:
                still_vulnerable = verify_verbatim_quote(
                    attack_indicator_quote, final_receipt
                )
                attack_blocked = not still_vulnerable
        else:
            blocked_set = {int(s) for s in attack_blocked_statuses}
            attack_blocked = final_attack_record.status_code in blocked_set

        closed = bool(attack_blocked and control_passed)
        if closed:
            summary = (
                f"Closure verified: multi-step attack neutralized across {len(attack_rids)} step(s) "
                f"and {len(benign_rids)} benign control step(s) passed."
            )
        elif not control_passed:
            summary = (
                "Closure rejected: benign control regression failed after fix "
                f"(attack_blocked={attack_blocked})."
            )
        else:
            summary = (
                f"Closure failed: multi-step attack still succeeded on final step "
                f"(HTTP {final_attack_record.status_code})."
            )
        return StatefulClosureReplayResult(
            closed=closed,
            attack_blocked=attack_blocked,
            control_passed=control_passed,
            attack_receipt_ids=tuple(attack_rids),
            benign_receipt_ids=tuple(benign_rids),
            summary=summary,
            evidences=tuple(evidences),
        )


__all__ = [
    "DEFAULT_BODY_SNIPPET_LIMIT",
    "DEFAULT_SESSION_MAX_STEPS",
    "SandboxHttpSession",
    "SessionBudgetError",
    "SessionRequester",
    "SessionStepRecord",
    "StatefulClosureReplayResult",
]
