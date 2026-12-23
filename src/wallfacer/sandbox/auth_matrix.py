"""Multi-role authenticated HTTP RBAC / IDOR matrix runner (pure stdlib, read-only).

Handles CSRF hidden tokens and body-marker classification so enterprise apps
that return HTTP 200 on login redirects or access-denied banners are classified
accurately without ever echoing credentials or session cookies.
"""

from __future__ import annotations

import http.cookiejar
import re
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

from wallfacer.sandbox.probe_profile import validate_target_url

_DEFAULT_LOGIN_MARKERS = (
    'type="password"',
    "type='password'",
    'name="password"',
    "name='password'",
)
_DEFAULT_DENIED_MARKERS = (
    "access refused",
    "not allowed",
    "do not have permission",
    "permission denied",
    "unauthorized",
    "forbidden",
)
_CSRF_PATTERNS = (
    re.compile(r'name=["\']token["\'][^>]*value=["\']([^"\']+)["\']', re.I),
    re.compile(r'name=["\']csrf[_-]?token["\'][^>]*value=["\']([^"\']+)["\']', re.I),
    re.compile(r'name=["\']_token["\'][^>]*value=["\']([^"\']+)["\']', re.I),
)


@dataclass(frozen=True, slots=True)
class MatrixProbeResult:
    """Outcome of a single role x path read-only HTTP check."""

    role: str
    path: str
    status: int
    verdict: str  # "ALLOWED" | "DENIED" | "LOGIN" | "ERROR"
    body_bytes: int = 0
    matched_marker: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "role": self.role,
            "path": self.path,
            "status": self.status,
            "verdict": self.verdict,
            "body_bytes": self.body_bytes,
            "matched_marker": self.matched_marker,
        }


@dataclass(frozen=True, slots=True)
class AuthMatrixReport:
    """Aggregated multi-role RBAC/IDOR differential report."""

    base_url: str
    results: tuple[MatrixProbeResult, ...] = field(default_factory=tuple)
    anon_exposures: tuple[str, ...] = field(default_factory=tuple)
    role_login_status: dict[str, bool] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": "wallfacer.auth_matrix.v1",
            "base_url": self.base_url,
            "role_login_status": dict(self.role_login_status),
            "anon_exposures": list(self.anon_exposures),
            "results": [r.to_dict() for r in self.results],
        }


def _extract_csrf_token(html: str) -> str:
    for pattern in _CSRF_PATTERNS:
        match = pattern.search(html)
        if match:
            return match.group(1)
    return ""


def _classify_body(
    status: int,
    body: str,
    *,
    login_markers: Sequence[str],
    denied_markers: Sequence[str],
) -> tuple[str, str]:
    lower = body.lower()
    if status in (401, 403):
        return "DENIED", f"http_{status}"
    for marker in login_markers:
        if marker.lower() in lower:
            return "LOGIN", marker
    for marker in denied_markers:
        if marker.lower() in lower:
            return "DENIED", marker
    return "ALLOWED", ""


def _resolve_placeholder(val: Any, secrets: Mapping[str, str]) -> str:
    text = str(val or "")
    match = re.fullmatch(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}", text.strip())
    if match:
        return str(secrets.get(match.group(1)) or "")
    return text


def run_auth_matrix(
    base_url: str,
    paths: Sequence[str],
    auth_profiles: Mapping[str, Mapping[str, Any]],
    secrets: Mapping[str, str],
    *,
    timeout: float = 10.0,
    allow_remote: bool = False,
    login_markers: Sequence[str] = _DEFAULT_LOGIN_MARKERS,
    denied_markers: Sequence[str] = _DEFAULT_DENIED_MARKERS,
) -> AuthMatrixReport:
    """Execute a safe, read-only multi-role HTTP access matrix against an isolated lab target."""
    safe_base = validate_target_url(base_url, allow_remote=allow_remote, label="base_url").rstrip("/")
    results: list[MatrixProbeResult] = []
    login_status: dict[str, bool] = {}
    anon_exposures: list[str] = []

    def _fetch(opener: urllib.request.OpenerDirector, rel_path: str) -> tuple[int, str]:
        path = rel_path if rel_path.startswith("/") else "/" + rel_path
        req = urllib.request.Request(safe_base + path, method="GET")  # noqa: S310
        try:
            with opener.open(req, timeout=timeout) as resp:  # noqa: S310
                raw = resp.read(256 * 1024)
                return int(getattr(resp, "status", 200)), raw.decode("utf-8", "replace")
        except urllib.error.HTTPError as exc:
            try:
                raw = exc.read(64 * 1024)
            except Exception:
                raw = b""
            finally:
                exc.close()
            return int(exc.code), raw.decode("utf-8", "replace")

    # 1. Anonymous baseline
    anon_opener = urllib.request.build_opener()
    for p in paths:
        try:
            st, body = _fetch(anon_opener, p)
            verdict, marker = _classify_body(
                st, body, login_markers=login_markers, denied_markers=denied_markers
            )
            results.append(MatrixProbeResult("anon", p, st, verdict, len(body), marker))
            if verdict == "ALLOWED":
                anon_exposures.append(p)
        except Exception as exc:
            results.append(MatrixProbeResult("anon", p, 0, "ERROR", 0, type(exc).__name__))

    # 2. Each configured role
    for role, profile in auth_profiles.items():
        cj = http.cookiejar.CookieJar()
        opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cj))
        login_url = str(profile.get("login_url") or "/login")
        if not login_url.startswith("/"):
            login_url = "/" + login_url
        role_login_markers = tuple(
            str(m) for m in (profile.get("login_markers") or login_markers) if str(m)
        )
        role_denied_markers = tuple(
            str(m) for m in (profile.get("denied_markers") or denied_markers) if str(m)
        )
        logged_in_markers = tuple(
            str(m) for m in (profile.get("logged_in_markers") or ()) if str(m)
        )
        try:
            _, login_html = _fetch(opener, login_url)
            token = _extract_csrf_token(login_html)
            raw_body = profile.get("body") or {}
            form_data: dict[str, str] = {}
            if isinstance(raw_body, Mapping):
                for k, v in raw_body.items():
                    form_data[str(k)] = _resolve_placeholder(v, secrets)
            if token and "token" not in form_data:
                form_data["token"] = token
            encoded = urllib.parse.urlencode(form_data).encode("utf-8")
            req = urllib.request.Request(  # noqa: S310
                safe_base + login_url, data=encoded, method="POST"
            )
            with opener.open(req, timeout=timeout) as resp:  # noqa: S310
                after_html = resp.read(256 * 1024).decode("utf-8", "replace")
            after_lower = after_html.lower()
            ok = any(m.lower() in after_lower for m in logged_in_markers) or (
                not any(m.lower() in after_lower for m in role_login_markers)
            )
            login_status[role] = ok
        except Exception:
            login_status[role] = False
            continue

        for p in paths:
            try:
                st, body = _fetch(opener, p)
                verdict, marker = _classify_body(
                    st, body, login_markers=role_login_markers, denied_markers=role_denied_markers
                )
                results.append(MatrixProbeResult(role, p, st, verdict, len(body), marker))
            except Exception as exc:
                results.append(MatrixProbeResult(role, p, 0, "ERROR", 0, type(exc).__name__))

    return AuthMatrixReport(
        base_url=safe_base,
        results=tuple(results),
        anon_exposures=tuple(anon_exposures),
        role_login_status=login_status,
    )


def run_workspace_auth_matrix(
    verification_options: Mapping[str, Any],
    paths: Sequence[str],
    secrets: Mapping[str, str],
    *,
    base_url: str | None = None,
    timeout: float = 10.0,
    allow_remote: bool = False,
) -> AuthMatrixReport:
    """Run ``run_auth_matrix`` using target settings from ``wallfacer.yaml`` verification options."""
    resolved_base = (
        base_url
        or str(verification_options.get("direct_base_url") or "")
        or str(verification_options.get("waf_base_url") or "")
    ).strip()
    if not resolved_base:
        raise ValueError(
            "No target base URL provided; pass --base-url or set verification.options.direct_base_url."
        )
    raw_profiles = verification_options.get("auth_profiles") or {}
    if not isinstance(raw_profiles, Mapping):
        raise ValueError("verification.options.auth_profiles must be a mapping.")
    matrix_cfg = verification_options.get("auth_matrix")
    matrix_opts = matrix_cfg if isinstance(matrix_cfg, Mapping) else {}
    login_markers = tuple(
        str(m)
        for m in (matrix_opts.get("login_markers") or _DEFAULT_LOGIN_MARKERS)
        if str(m)
    )
    denied_markers = tuple(
        str(m)
        for m in (matrix_opts.get("denied_markers") or _DEFAULT_DENIED_MARKERS)
        if str(m)
    )
    return run_auth_matrix(
        resolved_base,
        paths,
        raw_profiles,
        secrets,
        timeout=timeout,
        allow_remote=allow_remote or bool(verification_options.get("allow_remote", False)),
        login_markers=login_markers,
        denied_markers=denied_markers,
    )


__all__ = [
    "AuthMatrixReport",
    "MatrixProbeResult",
    "run_auth_matrix",
    "run_workspace_auth_matrix",
]
