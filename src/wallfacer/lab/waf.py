"""Provisioning of the WAF protection app that guards the verification target.

This module is the one place where the Wallfacer is allowed to **change** a
control plane, and it does so only for the lab the project itself declares:
the protection app is created or re-pointed so that its upstream is the
verification target.

The read-only collection path in :mod:`wallfacer.collectors.live.safeline`
stays read-only; the distinction is deliberate and documented.
"""

from __future__ import annotations

import contextlib
import http.client
import ipaddress
import json
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

from wallfacer.collectors.live._http import (
    NoRedirectHandler,
    read_bounded,
    sanitize_url_for_error,
    validate_origin_url,
)
from wallfacer.collectors.live.safeline import SafeLineClient
from wallfacer.lab.errors import WafProvisioningError

_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})
_STDLIB_URLOPEN = urllib.request.urlopen
_MAX_RESPONSE_BYTES = 2 * 1024 * 1024


def _is_lab_host(host: str, allowed_hosts: set[str]) -> bool:
    norm = host.strip().lower().strip("[]")
    if not norm:
        return False
    if norm in _LOOPBACK_HOSTS or norm in {h.lower() for h in allowed_hosts}:
        return True
    try:
        addr = ipaddress.ip_address(norm)
    except ValueError:
        return False
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped
    if (
        addr.is_link_local
        or addr.is_unspecified
        or addr.is_multicast
        or addr.is_reserved
        or str(addr).lower() in {"169.254.169.254", "100.100.100.200", "fd00:ec2::254"}
    ):
        return False
    return bool(addr.is_private or addr.is_loopback)


def _validate_upstream(upstream: str, allowed_hosts: set[str]) -> None:
    parsed = urllib.parse.urlsplit(upstream)
    if parsed.scheme.lower() not in ("http", "https") or not parsed.hostname:
        raise WafProvisioningError(f"upstream must be an http/https URL, got {upstream!r}")
    if not _is_lab_host(parsed.hostname, allowed_hosts):
        raise WafProvisioningError(
            f"refusing to point WAF protection app at non-lab upstream host {parsed.hostname!r}"
        )


def _send_safeline_mutation(
    client: SafeLineClient,
    method: str,
    path: str,
    body: dict[str, Any],
) -> dict[str, Any]:
    try:
        validate_origin_url(client.base_url, label="SafeLine")
    except ValueError as exc:
        raise WafProvisioningError(
            f"invalid SafeLine console URL: {sanitize_url_for_error(client.base_url)!r}"
        ) from exc
    url = f"{client.base_url.rstrip('/')}/api/open/{path.lstrip('/')}"
    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme.lower() not in ("http", "https") or not parsed.hostname:
        raise WafProvisioningError(
            f"invalid SafeLine console URL: {sanitize_url_for_error(url)!r}"
        )
    token = client.ensure_token()
    data = json.dumps(body).encode("utf-8")
    req = urllib.request.Request(url, data=data, method=method.upper())  # noqa: S310
    req.add_header("Content-Type", "application/json")
    req.add_header("Accept", "application/json")
    if token:
        req.add_header("Authorization", f"Bearer {token}")
    ssl_ctx = client._ssl_context()
    try:
        if urllib.request.urlopen is not _STDLIB_URLOPEN:
            with urllib.request.urlopen(  # noqa: S310
                req, timeout=client.timeout, context=ssl_ctx
            ) as resp:
                raw_text = read_bounded(
                    resp, _MAX_RESPONSE_BYTES, label="SafeLine"
                ).decode("utf-8", "replace")
        else:
            opener = urllib.request.build_opener(
                NoRedirectHandler(),
                urllib.request.ProxyHandler({}),
                urllib.request.HTTPSHandler(context=ssl_ctx),
            )
            with opener.open(req, timeout=client.timeout) as resp:
                raw_text = read_bounded(
                    resp, _MAX_RESPONSE_BYTES, label="SafeLine"
                ).decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        try:
            err_text = read_bounded(
                exc, _MAX_RESPONSE_BYTES, label="SafeLine"
            ).decode("utf-8", "replace")
            try:
                decoded = json.loads(err_text)
            except json.JSONDecodeError:
                return {"err": f"http_{exc.code}", "msg": err_text[:400]}
            if isinstance(decoded, dict):
                decoded.setdefault("err", f"http_{exc.code}")
                return dict(decoded)
            return {"err": f"http_{exc.code}", "msg": err_text[:400]}
        except ValueError as read_exc:
            return {"err": f"http_{exc.code}", "msg": str(read_exc)[:400]}
        finally:
            with contextlib.suppress(Exception):
                exc.close()
    except (urllib.error.URLError, TimeoutError, OSError, http.client.HTTPException, ValueError) as exc:
        msg = str(exc.reason) if isinstance(exc, urllib.error.URLError) else str(exc)
        return {"err": "unreachable", "msg": msg[:400]}
    try:
        decoded = json.loads(raw_text)
    except json.JSONDecodeError:
        return {"err": "invalid_json", "msg": raw_text[:400]}
    return decoded if isinstance(decoded, dict) else {"err": "invalid_json"}


def ensure_protection_app(
    client: SafeLineClient,
    *,
    server_names: list[str],
    upstream: str,
    comment: str = "",
    ports: list[str] | None = None,
    allowed_upstream_hosts: set[str] | None = None,
    allow_remote_console: bool = False,
) -> str:
    """Create or re-point the protection app that fronts the target.

    Args:
        client: An authenticated SafeLine console client.
        server_names: Host names the protection app answers for.
        upstream: The upstream the protection app forwards to.
        comment: Human readable description stored in the console.
        ports: Ports the protection app listens on; defaults to ``["80"]``.
        allowed_upstream_hosts: Additional declared container/lab hostnames permitted as upstream.
        allow_remote_console: Set True only when explicitly targeting a non-loopback console.

    Returns:
        The id of the protection app.

    Raises:
        WafProvisioningError: If the console refuses the change.
    """
    if not server_names:
        raise WafProvisioningError("at least one server name is required")
    allowed_hosts = set(allowed_upstream_hosts or ())
    _validate_upstream(upstream, allowed_hosts)

    is_real_client = isinstance(client, SafeLineClient)
    if is_real_client:
        console_parsed = urllib.parse.urlsplit(client.base_url)
        if console_parsed.scheme.lower() not in ("http", "https") or not console_parsed.hostname:
            raise WafProvisioningError(f"invalid SafeLine console base_url: {client.base_url!r}")
        if not allow_remote_console and console_parsed.hostname.lower().strip("[]") not in _LOOPBACK_HOSTS:
            raise WafProvisioningError(
                f"refusing to mutate non-loopback SafeLine console {console_parsed.hostname!r}"
            )
        raw_sites = client.request("GET", "site", token=client.ensure_token())
        if raw_sites.get("err"):
            raise WafProvisioningError(
                f"failed to query existing protection apps: {raw_sites.get('err')} {raw_sites.get('msg', '')}".strip()
            )
        data_obj = raw_sites.get("data")
        if isinstance(data_obj, dict):
            entries = data_obj.get("data") if isinstance(data_obj.get("data"), list) else []
        elif isinstance(data_obj, list):
            entries = data_obj
        else:
            entries = []
    else:
        sites = client.get_data("site")
        if isinstance(sites, dict) and sites.get("err"):
            raise WafProvisioningError(
                f"failed to query existing protection apps: {sites.get('err')} {sites.get('msg', '')}".strip()
            )
        entries = sites.get("data") if isinstance(sites.get("data"), list) else []

    listen_ports = ports or ["80"]
    existing = None
    for site in entries or []:
        if not isinstance(site, dict):
            continue
        names = [str(name) for name in (site.get("server_names") or [])]
        if names and names[0] == server_names[0]:
            existing = site
            break

    body: dict[str, Any] = {
        "server_names": list(server_names),
        "ports": list(listen_ports),
        "upstreams": [upstream],
        "cert_id": existing.get("cert_id", 0) if existing is not None else 0,
        "email": existing.get("email", "") if existing is not None else "",
        "comment": comment or (str(existing.get("comment", "")) if existing is not None else ""),
        "type": existing.get("type", 0) if existing is not None else 0,
    }
    if existing is not None:
        body["id"] = existing.get("id")
        action = "updated"
        response = (
            _send_safeline_mutation(client, "PUT", "site", body)
            if is_real_client
            else client.request("PUT", "site", body)
        )
    else:
        action = "created"
        response = (
            _send_safeline_mutation(client, "POST", "site", body)
            if is_real_client
            else client.request("POST", "site", body)
        )

    if response.get("err"):
        raise WafProvisioningError(
            f"protection app {action} failed: {response.get('err')} {response.get('msg', '')}".strip()
        )
    return str((response.get("data") or {}).get("id") or (existing or {}).get("id", ""))


__all__ = ["WafProvisioningError", "ensure_protection_app"]
