"""Provisioning of the WAF protection app that guards the verification target.

This module is the one place where the Wallfacer is allowed to **change** a
control plane, and it does so only for the lab the project itself declares:
the protection app is created or re-pointed so that its upstream is the
verification target.

The read-only collection path in :mod:`wallfacer.collectors.live.safeline`
stays read-only; the distinction is deliberate and documented.
"""

from __future__ import annotations

from typing import Any

from wallfacer.collectors.live.safeline import SafeLineClient


class WafProvisioningError(RuntimeError):
    """Raised when the protection app cannot be provisioned."""


def ensure_protection_app(
    client: SafeLineClient,
    *,
    server_names: list[str],
    upstream: str,
    comment: str = "",
    ports: list[str] | None = None,
) -> str:
    """Create or re-point the protection app that fronts the target.

    Args:
        client: An authenticated SafeLine console client.
        server_names: Host names the protection app answers for.
        upstream: The upstream the protection app forwards to.
        comment: Human readable description stored in the console.
        ports: Ports the protection app listens on; defaults to ``["80"]``.

    Returns:
        The id of the protection app.

    Raises:
        WafProvisioningError: If the console refuses the change.
    """
    if not server_names:
        raise WafProvisioningError("at least one server name is required")
    listen_ports = ports or ["80"]
    sites = client.get_data("site")
    entries = sites.get("data") if isinstance(sites.get("data"), list) else []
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
        "cert_id": 0,
        "email": "",
        "comment": comment,
        "type": 0,
    }
    if existing is not None:
        body["id"] = existing.get("id")
        response = client.request("PUT", "site", body)
        action = "updated"
    else:
        response = client.request("POST", "site", body)
        action = "created"

    if response.get("err"):
        raise WafProvisioningError(
            f"protection app {action} failed: {response.get('err')} {response.get('msg', '')}".strip()
        )
    return str((response.get("data") or {}).get("id") or (existing or {}).get("id", ""))


__all__ = ["WafProvisioningError", "ensure_protection_app"]
