"""Declarative authentication and session management for live sandbox verification.

Supports:
- Static header resolution via ``auth_headers_env`` (backwards compatible)
- Declarative HTTP login flows (JSON / form POST with ``${ENV_VAR}`` interpolation)
- Cookie session extraction (``Set-Cookie`` -> ``Cookie`` header)
- Nested JSON token extraction (e.g. ``data.token`` -> ``Authorization: Bearer ...``)
- Optional CSRF preflight ``GET`` before login ``POST``
- Bounded automatic re-authentication on HTTP ``401`` (``max_refreshes``)
- Multi-role ``auth_profiles`` (including explicit ``anonymous`` bypass)
- Literal-value secret tracking so credentials, JWTs, and session cookies are
  always redacted from sandbox evidence and logs.
"""

from __future__ import annotations

import contextlib
import http.client
import json
import os
import re
import ssl
import threading
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Mapping
from dataclasses import dataclass, field
from http.cookies import SimpleCookie
from typing import Any

from wallfacer.sandbox.probe_profile import (
    UnsafeTargetURLError,
    validate_target_url,
)

_ENV_REF_RE = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}")
_SAFE_LOGIN_METHODS = frozenset({"GET", "POST", "PUT"})
_ANONYMOUS_PROFILES = frozenset({"anonymous", "none", "unauthenticated"})


def _extract_html_csrf_token(html: str, field_name: str = "") -> tuple[str, str]:
    """Extract ``(matched_field_name, token_value)`` matching ``field_name`` (or common names)."""
    names = (
        (field_name.strip(),)
        if field_name.strip()
        else ("token", "csrf_token", "_csrf", "authenticity_token")
    )
    for name in names:
        esc = re.escape(name)
        for pattern in (
            rf'<input[^>]*name=["\']{esc}["\'][^>]*value=["\']([^"\']+)["\']',
            rf'<input[^>]*value=["\']([^"\']+)["\'][^>]*name=["\']{esc}["\']',
        ):
            match = re.search(pattern, html, re.IGNORECASE)
            if match:
                return name, match.group(1)
    return "", ""


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Return 3xx responses unchanged instead of following redirects."""

    def redirect_request(
        self,
        req: urllib.request.Request,
        fp: Any,
        code: int,
        msg: str,
        headers: Any,
        newurl: str,
    ) -> urllib.request.Request | None:
        return None


def _interpolate_secret_string(
    template: str,
    secrets: Mapping[str, str],
    collected_values: list[str],
    *,
    label: str,
) -> str:
    """Resolve ``${VAR}`` placeholders from ``secrets``; fail hard if unresolved."""

    def _replace(match: re.Match[str]) -> str:
        var_name = match.group(1)
        val = str(secrets.get(var_name) or "").strip()
        if not val:
            raise ValueError(
                f"Unresolved auth secret placeholder '${{{var_name}}}' in {label}; "
                f"define {var_name} in workspace .env.local or process environment"
            )
        if len(val) >= 4:
            collected_values.append(val)
        return val

    return _ENV_REF_RE.sub(_replace, template)


def _interpolate_secret_object(
    obj: Any,
    secrets: Mapping[str, str],
    collected_values: list[str],
    *,
    label: str,
) -> Any:
    """Recursively resolve ``${VAR}`` placeholders in nested JSON-like structures."""
    if isinstance(obj, str):
        return _interpolate_secret_string(obj, secrets, collected_values, label=label)
    if isinstance(obj, dict):
        return {
            str(k): _interpolate_secret_object(v, secrets, collected_values, label=f"{label}.{k}")
            for k, v in obj.items()
        }
    if isinstance(obj, list):
        return [
            _interpolate_secret_object(v, secrets, collected_values, label=f"{label}[{idx}]")
            for idx, v in enumerate(obj)
        ]
    return obj


def _extract_json_path(payload: Any, dotted_path: str) -> str:
    """Extract a scalar string from a parsed JSON object using dotted keys."""
    cur: Any = payload
    for part in (p.strip() for p in dotted_path.split(".") if p.strip()):
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        else:
            return ""
    if cur is None or isinstance(cur, (dict, list)):
        return ""
    return str(cur).strip()


def _parse_set_cookie_headers_with_deletions(
    raw_headers: list[str],
    cookie_names: tuple[str, ...] = (),
) -> tuple[dict[str, str], set[str]]:
    """Parse ``Set-Cookie`` headers into ``(set_cookies, deleted_cookie_names)``."""
    allowed = {c.strip() for c in cookie_names if c.strip()}
    parsed: dict[str, str] = {}
    deleted: set[str] = set()
    for line in raw_headers:
        jar = SimpleCookie()
        try:
            jar.load(line)
        except Exception:  # noqa: S112
            continue
        for name, morsel in jar.items():
            val = morsel.value.strip()
            max_age_raw = str(morsel.get("max-age") or "").strip()
            is_expired = False
            if max_age_raw:
                try:
                    is_expired = int(max_age_raw) <= 0
                except ValueError:
                    is_expired = False
            if is_expired or not val:
                parsed.pop(name, None)
                deleted.add(name)
                continue
            if allowed and name not in allowed:
                continue
            deleted.discard(name)
            parsed[name] = val
    return parsed, deleted


def _parse_set_cookie_headers(
    raw_headers: list[str],
    cookie_names: tuple[str, ...] = (),
) -> dict[str, str]:
    """Parse one or more ``Set-Cookie`` header lines into ``{name: value}``."""
    parsed, _deleted = _parse_set_cookie_headers_with_deletions(raw_headers, cookie_names)
    return parsed


_MAX_AUTH_RESPONSE_BYTES: int = 2 * 1024 * 1024


def _sanitize_redirect_location(location: str) -> str:
    """Strip query, fragment, and userinfo from a redirect ``Location`` URL."""
    raw = location.strip()
    if not raw:
        return ""
    try:
        parts = urllib.parse.urlsplit(raw)
    except ValueError:
        return raw.split("?", 1)[0].split("#", 1)[0]
    if not parts.scheme and not parts.netloc:
        return parts.path or raw.split("?", 1)[0].split("#", 1)[0]
    netloc = parts.netloc.rsplit("@", 1)[-1]
    return urllib.parse.urlunsplit((parts.scheme, netloc, parts.path, "", ""))


@dataclass(frozen=True)
class AuthLoginSpec:
    """Declarative HTTP login request and credential extraction contract."""

    path: str
    method: str = "POST"
    json_body: dict[str, Any] | None = None
    form_body: dict[str, str] | None = None
    headers: dict[str, str] = field(default_factory=dict)
    extract_json_token_path: str = ""
    token_header: str = "Authorization"  # noqa: S105
    token_prefix: str = "Bearer "  # noqa: S105
    extract_cookies: bool = True
    cookie_names: tuple[str, ...] = ()
    csrf_preflight_path: str = ""
    csrf_header: str = "X-CSRF-Token"
    csrf_cookie_name: str = ""
    csrf_form_field: str = ""
    base_url: str = ""

    def __post_init__(self) -> None:
        method_norm = self.method.strip().upper() or "POST"
        if method_norm not in _SAFE_LOGIN_METHODS:
            raise ValueError(f"Unsupported auth login HTTP method: {self.method!r}")
        object.__setattr__(self, "method", method_norm)
        if not self.path.strip():
            raise ValueError("AuthLoginSpec.path must be non-empty")


@dataclass(frozen=True)
class AuthProfileConfig:
    """Authentication profile combining optional static headers and a login flow."""

    profile_id: str
    static_headers: dict[str, str] = field(default_factory=dict)
    login: AuthLoginSpec | None = None
    max_refreshes: int = 1


class AuthSessionProvider:
    """Thread-safe HTTP authentication session cache for ``LiveHttpSandbox``."""

    def __init__(
        self,
        *,
        profiles: Mapping[str, AuthProfileConfig],
        default_profile: str = "default",
        base_url: str = "",
        allow_remote: bool = False,
        verify_tls: bool = True,
        timeout: int = 15,
        initial_secrets: tuple[str, ...] = (),
    ) -> None:
        self._profiles: dict[str, AuthProfileConfig] = {
            str(k).strip(): v for k, v in profiles.items() if str(k).strip()
        }
        self._default_profile = default_profile.strip() or "default"
        self._base_url = base_url.strip()
        self._allow_remote = allow_remote
        self._verify_tls = verify_tls
        self._timeout = max(1, int(timeout))
        self._meta_lock = threading.RLock()
        self._lock = self._meta_lock
        self._profile_locks: dict[str, threading.Lock] = {}
        self._cached_headers: dict[str, dict[str, str]] = {}
        self._refresh_counts: dict[str, int] = {}
        self._refresh_epochs: dict[str, int] = {}
        self._last_errors: dict[str, str] = {}
        self._secrets: list[str] = [s for s in initial_secrets if len(s) >= 4]

    def _get_profile_lock(self, key: str) -> threading.Lock:
        with self._meta_lock:
            lock = self._profile_locks.get(key)
            if lock is None:
                lock = threading.Lock()
                self._profile_locks[key] = lock
            return lock

    def _record_secret(self, value: str) -> None:
        if len(value) >= 4:
            with self._meta_lock:
                self._secrets.append(value)

    def has_profile(self, profile_name: str | None = None) -> bool:
        """Return True if ``profile_name`` is an anonymous alias or configured profile."""
        key = self._resolve_profile_key(profile_name)
        return key.lower() in _ANONYMOUS_PROFILES or key in self._profiles

    def _resolve_profile_key(self, profile_name: str | None) -> str:
        key = (profile_name or "").strip()
        if not key:
            return self._default_profile
        return key

    def secret_values(self) -> tuple[str, ...]:
        """Return all resolved credentials and dynamically acquired tokens/cookies."""
        with self._meta_lock:
            return tuple(dict.fromkeys(self._secrets))

    def last_error(self, profile_name: str | None = None) -> str:
        """Return the last login error recorded for ``profile_name``, if any."""
        key = self._resolve_profile_key(profile_name)
        with self._meta_lock:
            return self._last_errors.get(key, "")

    def can_refresh(self, profile_name: str | None = None) -> bool:
        """Return whether ``profile_name`` has remaining 401 refresh budget."""
        key = self._resolve_profile_key(profile_name)
        if key.lower() in _ANONYMOUS_PROFILES:
            return False
        profile = self._profiles.get(key)
        if profile is None or profile.login is None:
            return False
        with self._meta_lock:
            return self._refresh_counts.get(key, 0) < max(0, profile.max_refreshes)

    def get_headers(
        self,
        profile_name: str | None = None,
        *,
        force_refresh: bool = False,
        stale_headers: Mapping[str, str] | None = None,
    ) -> dict[str, str]:
        """Return active HTTP headers for ``profile_name``, authenticating on demand."""
        key = self._resolve_profile_key(profile_name)
        if key.lower() in _ANONYMOUS_PROFILES:
            return {}
        profile = self._profiles.get(key)
        if profile is None:
            with self._meta_lock:
                self._last_errors[key] = f"Unknown auth_profile '{key}'"
            return {}

        profile_lock = self._get_profile_lock(key)
        with profile_lock:
            with self._meta_lock:
                cached = self._cached_headers.get(key)
                if not force_refresh and cached is not None:
                    return dict(cached)
                if force_refresh:
                    if (
                        stale_headers is not None
                        and cached is not None
                        and cached != dict(stale_headers)
                    ):
                        # Another concurrent worker already refreshed the token; reuse it.
                        return dict(cached)
                    used = self._refresh_counts.get(key, 0)
                    if used >= max(0, profile.max_refreshes):
                        return dict(cached if cached is not None else profile.static_headers)
                    self._refresh_counts[key] = used + 1

            headers = dict(profile.static_headers)
            login_failed = False
            if profile.login is not None:
                dynamic_headers, err = self._perform_login(profile.login)
                with self._meta_lock:
                    if err:
                        self._last_errors[key] = err
                        login_failed = True
                        if force_refresh:
                            self._cached_headers.pop(key, None)
                    else:
                        self._last_errors.pop(key, None)
                        headers.update(dynamic_headers)
            if not login_failed:
                with self._meta_lock:
                    self._cached_headers[key] = dict(headers)
                    self._refresh_epochs[key] = self._refresh_epochs.get(key, 0) + 1
            return dict(headers)

    def _build_opener(self) -> urllib.request.OpenerDirector:
        handlers: list[urllib.request.BaseHandler] = [
            urllib.request.ProxyHandler({}),
            _NoRedirectHandler(),
        ]
        if not self._verify_tls:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            handlers.append(urllib.request.HTTPSHandler(context=ctx))
        return urllib.request.build_opener(*handlers)

    def _http_call(
        self,
        method: str,
        base_url: str,
        path: str,
        *,
        headers: Mapping[str, str] | None = None,
        body: bytes | None = None,
    ) -> tuple[int, str, list[str], dict[str, str], str]:
        validated_base = validate_target_url(
            base_url,
            allow_remote=self._allow_remote,
            label="auth.base_url",
        )
        norm_path = path if path.startswith("/") else f"/{path}"
        url = f"{validated_base.rstrip('/')}{norm_path}"
        validate_target_url(url, allow_remote=self._allow_remote, label="auth.login_url")
        if urllib.parse.urlsplit(url).netloc != urllib.parse.urlsplit(validated_base).netloc:
            raise UnsafeTargetURLError(
                f"Auth URL {url!r} escaped base authority {validated_base!r}"
            )

        req = urllib.request.Request(url, data=body, method=method)  # noqa: S310
        req.add_header("Accept", "application/json, text/plain, */*")
        req.add_header("User-Agent", "wallfacer-live-sandbox/1.0")
        for k, v in (headers or {}).items():
            req.add_header(k, v)

        opener = self._build_opener()
        try:
            with opener.open(req, timeout=self._timeout) as resp:  # noqa: S310
                text = resp.read(_MAX_AUTH_RESPONSE_BYTES).decode("utf-8", "replace")
                set_cookies = list(resp.headers.get_all("Set-Cookie") or [])
                hdrs = {k.lower(): v for k, v in resp.headers.items()}
                return int(resp.status), text, set_cookies, hdrs, ""
        except urllib.error.HTTPError as exc:
            try:
                text = exc.read(_MAX_AUTH_RESPONSE_BYTES).decode("utf-8", "replace")
                set_cookies = (
                    list(exc.headers.get_all("Set-Cookie") or []) if exc.headers else []
                )
                hdrs = {k.lower(): v for k, v in (exc.headers or {}).items()}
                return int(exc.code), text, set_cookies, hdrs, ""
            finally:
                with contextlib.suppress(Exception):
                    exc.close()
        except (urllib.error.URLError, http.client.HTTPException, OSError, ValueError) as exc:
            return 0, "", [], {}, str(exc)

    def _perform_login(self, spec: AuthLoginSpec) -> tuple[dict[str, str], str]:
        target_base = spec.base_url.strip() or self._base_url
        if not target_base:
            return {}, "auth login requires a base_url"
        if self._base_url and spec.base_url.strip():
            base_parts = urllib.parse.urlsplit(self._base_url)
            target_parts = urllib.parse.urlsplit(target_base)
            if (target_parts.scheme.lower(), target_parts.netloc.lower()) != (
                base_parts.scheme.lower(),
                base_parts.netloc.lower(),
            ):
                return (
                    {},
                    f"auth login base_url {target_base!r} does not match sandbox origin {self._base_url!r}",
                )

        req_headers: dict[str, str] = dict(spec.headers)
        pre_cookies: dict[str, str] = {}
        collected_cookies: dict[str, str] = {}
        form_payload: dict[str, str] | None = dict(spec.form_body) if spec.form_body is not None else None

        if spec.csrf_preflight_path.strip():
            pre_status, pre_body, pre_set_cookies, pre_hdrs, pre_err = self._http_call(
                "GET",
                target_base,
                spec.csrf_preflight_path.strip(),
                headers=req_headers,
            )
            if pre_err or pre_status <= 0:
                return {}, f"csrf preflight failed: {pre_err or pre_status}"
            pre_cookies = _parse_set_cookie_headers(pre_set_cookies)
            for pre_val in pre_cookies.values():
                self._record_secret(pre_val)
            collected_cookies.update(pre_cookies)
            csrf_val = ""
            if spec.csrf_cookie_name and spec.csrf_cookie_name in pre_cookies:
                csrf_val = pre_cookies[spec.csrf_cookie_name]
            elif spec.csrf_header.lower() in pre_hdrs:
                csrf_val = pre_hdrs[spec.csrf_header.lower()].strip()
            if csrf_val:
                req_headers[spec.csrf_header] = csrf_val
                self._record_secret(csrf_val)
            if form_payload is not None and pre_body:
                target_field = spec.csrf_form_field.strip()
                matched_field, html_token = _extract_html_csrf_token(pre_body, target_field)
                inject_key = target_field or matched_field
                if html_token and inject_key and inject_key not in form_payload:
                    form_payload[inject_key] = html_token
                    self._record_secret(html_token)
            if collected_cookies:
                req_headers["Cookie"] = "; ".join(
                    f"{k}={v}" for k, v in collected_cookies.items()
                )

        body_bytes: bytes | None = None
        if spec.json_body is not None:
            body_bytes = json.dumps(spec.json_body).encode("utf-8")
            req_headers.setdefault("Content-Type", "application/json")
        elif form_payload is not None:
            body_bytes = urllib.parse.urlencode(form_payload).encode("utf-8")
            req_headers.setdefault("Content-Type", "application/x-www-form-urlencoded")

        status, body_text, set_cookies, resp_hdrs, err = self._http_call(
            spec.method,
            target_base,
            spec.path,
            headers=req_headers,
            body=body_bytes,
        )
        if err or status <= 0:
            return {}, f"login transport error: {err or status}"
        if status >= 400:
            return {}, f"login rejected with HTTP {status}"

        result_headers: dict[str, str] = {}
        login_cookies: dict[str, str] = {}
        got_token = False

        if spec.extract_cookies:
            login_cookies, deleted_cookies = _parse_set_cookie_headers_with_deletions(
                set_cookies, spec.cookie_names
            )
            if login_cookies:
                allowed = {c.strip() for c in spec.cookie_names if c.strip()}
                merged_cookies = {
                    k: v for k, v in pre_cookies.items() if k not in deleted_cookies
                }
                merged_cookies.update(login_cookies)
                if allowed:
                    merged_cookies = {k: v for k, v in merged_cookies.items() if k in allowed}
                if merged_cookies:
                    cookie_header = "; ".join(f"{k}={v}" for k, v in merged_cookies.items())
                    result_headers["Cookie"] = cookie_header
                    for val in merged_cookies.values():
                        self._record_secret(val)

        if spec.extract_json_token_path.strip():
            try:
                parsed = json.loads(body_text)
            except json.JSONDecodeError as exc:
                return {}, f"login response is not valid JSON: {exc}"
            token = _extract_json_path(parsed, spec.extract_json_token_path.strip())
            if not token:
                return {}, (
                    f"login response missing token at JSON path "
                    f"'{spec.extract_json_token_path}'"
                )
            self._record_secret(token)
            result_headers[spec.token_header] = f"{spec.token_prefix}{token}"
            got_token = True

        if 300 <= status < 400 and not login_cookies and not got_token:
            location = _sanitize_redirect_location(str(resp_hdrs.get("location") or ""))
            return {}, (
                f"login redirected (HTTP {status}"
                + (f" -> {location}" if location else "")
                + ") without issuing a session cookie or token"
            )

        if not result_headers:
            return {}, "login succeeded but yielded neither session cookies nor a token"

        if spec.csrf_preflight_path.strip() and spec.csrf_header in req_headers:
            result_headers[spec.csrf_header] = req_headers[spec.csrf_header]
        return result_headers, ""


def _parse_login_spec(
    raw: Mapping[str, Any],
    secrets: Mapping[str, str],
    collected_secrets: list[str],
    *,
    label: str,
) -> AuthLoginSpec:
    path = str(raw.get("path") or raw.get("login_path") or "").strip()
    if not path:
        raise ValueError(f"{label} requires a non-empty 'path'")
    method = str(raw.get("method") or "POST").strip().upper()
    raw_json = raw.get("json_body")
    json_body = (
        _interpolate_secret_object(raw_json, secrets, collected_secrets, label=f"{label}.json_body")
        if isinstance(raw_json, dict)
        else None
    )
    raw_form = raw.get("form_body")
    form_body: dict[str, str] | None = None
    if isinstance(raw_form, dict):
        form_body = {
            str(k): _interpolate_secret_string(
                str(v), secrets, collected_secrets, label=f"{label}.form_body.{k}"
            )
            for k, v in raw_form.items()
        }
    raw_headers = raw.get("headers")
    headers: dict[str, str] = {}
    if isinstance(raw_headers, dict):
        for k, v in raw_headers.items():
            headers[str(k).strip()] = _interpolate_secret_string(
                str(v), secrets, collected_secrets, label=f"{label}.headers.{k}"
            )
    raw_cookie_names = raw.get("cookie_names") or ()
    cookie_names = (
        tuple(str(c).strip() for c in raw_cookie_names if str(c).strip())
        if isinstance(raw_cookie_names, (list, tuple))
        else ()
    )
    return AuthLoginSpec(
        path=path,
        method=method,
        json_body=json_body,
        form_body=form_body,
        headers=headers,
        extract_json_token_path=str(raw.get("extract_json_token_path") or "").strip(),
        token_header=str(raw.get("token_header") or "Authorization").strip(),
        token_prefix=(
            str(raw["token_prefix"]) if "token_prefix" in raw and raw["token_prefix"] is not None else "Bearer "
        ),
        extract_cookies=bool(raw.get("extract_cookies", True)),
        cookie_names=cookie_names,
        csrf_preflight_path=str(raw.get("csrf_preflight_path") or "").strip(),
        csrf_header=str(raw.get("csrf_header") or "X-CSRF-Token").strip(),
        csrf_cookie_name=str(raw.get("csrf_cookie_name") or "").strip(),
        csrf_form_field=str(raw.get("csrf_form_field") or "").strip(),
        base_url=str(raw.get("base_url") or "").strip(),
    )


def _resolve_static_headers_env(
    raw_map: Any,
    secrets: Mapping[str, str],
    collected_secrets: list[str],
) -> dict[str, str]:
    if not isinstance(raw_map, dict):
        return {}
    resolved: dict[str, str] = {}
    for header_name, env_key in raw_map.items():
        h = str(header_name or "").strip()
        key = str(env_key or "").strip()
        if not h or not key:
            continue
        val = str(secrets.get(key) or os.environ.get(key) or "").strip()
        if val:
            resolved[h] = val
            if len(val) >= 4:
                collected_secrets.append(val)
    return resolved


def _normalize_flat_login_profile(cfg: Mapping[str, Any]) -> dict[str, Any] | None:
    """Adapt flat ``auth_matrix``-style profiles (``login_url``/``body``) into ``login`` dict."""
    raw_path = str(cfg.get("path") or cfg.get("login_path") or cfg.get("login_url") or "").strip()
    if not raw_path:
        return None
    normalized: dict[str, Any] = {
        "path": raw_path,
        "method": cfg.get("method") or "POST",
    }
    if isinstance(cfg.get("json_body"), dict):
        normalized["json_body"] = cfg["json_body"]
    if isinstance(cfg.get("form_body"), dict):
        normalized["form_body"] = cfg["form_body"]
    if (
        "json_body" not in normalized
        and "form_body" not in normalized
        and isinstance(cfg.get("body"), dict)
    ):
        ctype = str(cfg.get("content_type") or "").strip().lower()
        if "json" in ctype:
            normalized["json_body"] = cfg["body"]
        else:
            normalized["form_body"] = cfg["body"]
    for key in (
        "headers",
        "extract_json_token_path",
        "token_header",
        "token_prefix",
        "extract_cookies",
        "cookie_names",
        "csrf_preflight_path",
        "csrf_header",
        "csrf_cookie_name",
        "csrf_form_field",
        "base_url",
    ):
        if key in cfg:
            normalized[key] = cfg[key]
    if "form_body" in normalized and "csrf_preflight_path" not in normalized:
        normalized["csrf_preflight_path"] = raw_path
    return normalized


def build_auth_session_provider(
    options: Mapping[str, Any],
    secrets: Mapping[str, str],
    *,
    base_url: str,
    allow_remote: bool = False,
    verify_tls: bool = True,
    timeout: int = 15,
    fallback_static_headers: Mapping[str, str] | None = None,
) -> AuthSessionProvider | None:
    """Build an ``AuthSessionProvider`` from ``verification.options`` if configured.

    Recognizes:
    - ``options["auth"]``: single default declarative login flow
    - ``options["auth_profiles"]``: named multi-role auth profiles
      (each supporting ``auth_headers_env``, ``login``, and ``max_refreshes``)
    """
    raw_auth = options.get("auth")
    raw_profiles = options.get("auth_profiles")
    if not isinstance(raw_auth, dict) and not isinstance(raw_profiles, dict):
        return None

    collected_secrets: list[str] = [
        v for v in (fallback_static_headers or {}).values() if len(v) >= 4
    ]
    profiles: dict[str, AuthProfileConfig] = {}

    if isinstance(raw_auth, dict):
        login_raw = raw_auth.get("login") if isinstance(raw_auth.get("login"), dict) else raw_auth
        login_spec = (
            _parse_login_spec(login_raw, secrets, collected_secrets, label="verification.options.auth")
            if isinstance(login_raw, dict) and (login_raw.get("path") or login_raw.get("login_path"))
            else None
        )
        static_hdrs = dict(fallback_static_headers or {})
        static_hdrs.update(
            _resolve_static_headers_env(
                raw_auth.get("auth_headers_env"), secrets, collected_secrets
            )
        )
        profiles["default"] = AuthProfileConfig(
            profile_id="default",
            static_headers=static_hdrs,
            login=login_spec,
            max_refreshes=int(raw_auth.get("max_refreshes", 1)),
        )

    if isinstance(raw_profiles, dict):
        for name, cfg in raw_profiles.items():
            prof_id = str(name or "").strip()
            if not prof_id or not isinstance(cfg, dict):
                continue
            static_hdrs = _resolve_static_headers_env(
                cfg.get("auth_headers_env"), secrets, collected_secrets
            )
            login_raw = cfg.get("login")
            if not isinstance(login_raw, dict):
                login_raw = _normalize_flat_login_profile(cfg)
            login_spec = (
                _parse_login_spec(
                    login_raw,
                    secrets,
                    collected_secrets,
                    label=f"verification.options.auth_profiles.{prof_id}.login",
                )
                if isinstance(login_raw, dict)
                else None
            )
            profiles[prof_id] = AuthProfileConfig(
                profile_id=prof_id,
                static_headers=static_hdrs,
                login=login_spec,
                max_refreshes=int(cfg.get("max_refreshes", 1)),
            )

    if not profiles:
        return None

    default_profile = str(options.get("default_auth_profile") or "").strip()
    if not default_profile:
        default_profile = "default" if "default" in profiles else next(iter(profiles))

    return AuthSessionProvider(
        profiles=profiles,
        default_profile=default_profile,
        base_url=base_url,
        allow_remote=allow_remote,
        verify_tls=verify_tls,
        timeout=timeout,
        initial_secrets=tuple(dict.fromkeys(collected_secrets)),
    )


__all__ = [
    "AuthLoginSpec",
    "AuthProfileConfig",
    "AuthSessionProvider",
    "build_auth_session_provider",
]
