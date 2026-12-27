"""Shared zero-dependency HTTP/TLS/URL helpers for read-only live collectors."""

from __future__ import annotations

import ssl
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any


def build_ssl_context(*, verify_tls: bool = True, ca_bundle: str = "") -> ssl.SSLContext:
    """Build an SSL context honoring optional ``ca_bundle`` and ``verify_tls``."""
    if ca_bundle:
        ca_path = Path(ca_bundle)
        if not ca_path.is_file():
            raise FileNotFoundError(f"CA bundle not found: {ca_path}")
        return ssl.create_default_context(cafile=str(ca_path))
    if verify_tls:
        return ssl.create_default_context()
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return ctx


def sanitize_url_for_error(raw_url: str) -> str:
    """Return a credential-free representation of ``raw_url`` safe for errors and logs."""
    text = str(raw_url or "").strip()
    try:
        parsed = urllib.parse.urlsplit(text)
    except ValueError:
        return "<invalid-url>"
    if parsed.scheme and parsed.hostname:
        return f"{parsed.scheme}://{safe_host_label(parsed)}{parsed.path}"
    if "://" in text:
        scheme, rest = text.split("://", 1)
        if "@" in rest.split("/", 1)[0]:
            rest = rest.split("@", 1)[1]
        return f"{scheme}://{rest.split('?', 1)[0].split('#', 1)[0]}"
    return text.split("?", 1)[0].split("#", 1)[0]


def validate_origin_url(base_url: str, *, label: str) -> urllib.parse.SplitResult:
    """Validate that ``base_url`` is a clean http/https origin without query, fragment, or userinfo."""
    parsed = urllib.parse.urlsplit(base_url.strip())
    if (
        parsed.scheme.lower() not in ("http", "https")
        or not parsed.hostname
        or parsed.query
        or parsed.fragment
        or parsed.username is not None
        or parsed.password is not None
    ):
        raise ValueError(
            f"{label} base_url must be a clean http/https origin without query, fragment, "
            f"or userinfo, got {sanitize_url_for_error(base_url)!r}"
        )
    return parsed


def read_bounded(response: Any, max_bytes: int, *, label: str) -> bytes:
    """Read up to ``max_bytes`` from an HTTP response, supporting no-arg test doubles."""
    try:
        raw = response.read(max_bytes + 1)
    except TypeError:
        raw = response.read()
    if len(raw) > max_bytes:
        raise ValueError(f"{label} API response exceeded {max_bytes} byte limit")
    return bytes(raw)


def safe_host_label(parsed: urllib.parse.SplitResult) -> str:
    """Return ``host`` or ``host:port`` without exposing URL userinfo or query."""
    host = parsed.hostname or ""
    return f"{host}:{parsed.port}" if parsed.port is not None else host


class NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Prevent credentialed live-collector requests from following HTTP redirects."""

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
