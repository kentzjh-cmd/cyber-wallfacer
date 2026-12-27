"""Guarded HTTP transport for the live verification sandbox.

This module owns the only socket the live sandbox opens: the resolved URL is
validated against the configured allowlist, redirects and proxies are
disabled, and an unreachable target is reported as a transport error instead of
raising, so a probe verdict is never confused with a network failure.
"""

from __future__ import annotations

import contextlib
import http.client
import ssl
import urllib.error
import urllib.parse
import urllib.request
from typing import TYPE_CHECKING, Any

from wallfacer.agentcore import LiteralSecretRedactor
from wallfacer.sandbox.probe_profile import (
    ProbeResponse,
    UnsafeTargetURLError,
    _NoRedirectHandler,
    validate_target_url,
)

if TYPE_CHECKING:
    from wallfacer.sandbox.auth_session import AuthSessionProvider


def perform_request(
    method: str,
    base_url: str,
    entry_point: str,
    params: dict[str, str],
    headers: dict[str, str],
    body: str | None,
    host_header: str = "",
    timeout: int = 15,
    *,
    allow_remote: bool,
    verify_tls: bool,
) -> ProbeResponse:
    """Send one HTTP request to the validated target and return the response."""
    validated_base = validate_target_url(
        base_url,
        allow_remote=allow_remote,
        label="base_url",
    )
    raw_entry = entry_point.strip()
    if raw_entry.startswith(("//", "@")) or "://" in raw_entry.split("?", 1)[0]:
        raise UnsafeTargetURLError(
            f"Unsafe entry_point {entry_point!r}: must not override scheme or authority"
        )
    normalized_entry = (
        raw_entry if (not raw_entry or raw_entry.startswith("/")) else f"/{raw_entry}"
    )
    # The code extractors emit REST route templates ("/system/notice/{noticeId}"),
    # so a probe parameter that names a path placeholder has to be substituted
    # into the path instead of being sent as a query parameter: the target would
    # otherwise answer the literal template with HTTP 400 and the probe would
    # report a false negative.
    path_params = dict(params)
    for name in list(params):
        token = "{" + name + "}"
        if token not in normalized_entry:
            continue
        normalized_entry = normalized_entry.replace(
            token, urllib.parse.quote(str(params[name]), safe="")
        )
        path_params.pop(name, None)
    url = f"{validated_base.rstrip('/')}{normalized_entry}"
    if path_params:
        sep = "&" if "?" in url else "?"
        url = f"{url}{sep}{urllib.parse.urlencode(path_params)}"
    validate_target_url(url, allow_remote=allow_remote, label="request_url")
    if urllib.parse.urlsplit(url).netloc != urllib.parse.urlsplit(validated_base).netloc:
        raise UnsafeTargetURLError(
            f"Resolved request URL {url!r} escaped base authority {validated_base!r}"
        )

    data = body.encode("utf-8") if body else None
    request = urllib.request.Request(url, data=data, method=method)  # noqa: S310
    request.add_header("Accept", "application/json, text/html;q=0.9")
    request.add_header("User-Agent", "wallfacer-live-sandbox/1.0")
    for key, value in headers.items():
        request.add_header(key, value)
    if host_header:
        request.add_header("Host", host_header)
    def _collect_headers(raw_hdrs: object) -> dict[str, str]:
        if raw_hdrs is None or not hasattr(raw_hdrs, "items"):
            return {}
        out = {str(k).lower(): str(v) for k, v in raw_hdrs.items()}
        get_all = getattr(raw_hdrs, "get_all", None)
        if callable(get_all):
            set_cookies = get_all("Set-Cookie")
            if isinstance(set_cookies, list) and len(set_cookies) > 1:
                out["set-cookie"] = "\n".join(str(c) for c in set_cookies)
        return out

    _MAX_RESPONSE_BYTES = 2 * 1024 * 1024

    def _read_bounded(stream: Any) -> bytes:
        try:
            raw = stream.read(_MAX_RESPONSE_BYTES)
        except TypeError:
            raw = stream.read()
        return bytes(raw[:_MAX_RESPONSE_BYTES])

    try:
        handlers: list[urllib.request.BaseHandler] = [
            urllib.request.ProxyHandler({}),
            _NoRedirectHandler(),
        ]
        if not verify_tls:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            handlers.append(urllib.request.HTTPSHandler(context=ctx))
        opener = urllib.request.build_opener(*handlers)
        with opener.open(request, timeout=timeout) as response:  # noqa: S310
            payload = _read_bounded(response).decode("utf-8", "replace")
            return ProbeResponse(
                url=url,
                status=int(response.status),
                body=payload,
                headers=_collect_headers(response.headers),
            )
    except UnsafeTargetURLError:
        raise
    except urllib.error.HTTPError as exc:
        try:
            payload = _read_bounded(exc).decode("utf-8", "replace")
            return ProbeResponse(
                url=url,
                status=int(exc.code),
                body=payload,
                headers=_collect_headers(exc.headers),
            )
        finally:
            with contextlib.suppress(Exception):
                exc.close()
    except (urllib.error.URLError, http.client.HTTPException, OSError, ValueError) as exc:
        return ProbeResponse(url=url, status=0, body="", error=str(exc))


def resolve_request_headers(
    probe_headers: dict[str, str],
    auth_profile: str = "",
    *,
    force_refresh: bool = False,
    auth_headers: dict[str, str],
    auth_provider: AuthSessionProvider | None,
    redactor: LiteralSecretRedactor,
) -> dict[str, str]:
    """Merge static auth headers, dynamic session headers, and probe headers.

    Anonymous profiles never receive static or session credentials, and named
    non-default profiles do not inherit global static ``auth_headers`` so an
    admin token can never bleed into low-privilege IDOR probes.
    """
    norm_profile = auth_profile.strip().lower()
    if norm_profile in {"anonymous", "none", "unauthenticated"}:
        return dict(probe_headers)
    is_default_profile = norm_profile in {"", "default"}
    base_static = auth_headers if is_default_profile else {}
    if auth_provider is not None:
        session_headers = auth_provider.get_headers(
            auth_profile or None,
            force_refresh=force_refresh,
        )
        redactor.add_secrets(auth_provider.secret_values())
        return {**base_static, **session_headers, **probe_headers}
    return {**base_static, **probe_headers}


__all__ = [
    "perform_request",
    "resolve_request_headers",
]
