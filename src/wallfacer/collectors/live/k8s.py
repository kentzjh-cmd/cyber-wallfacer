"""Read-only Kubernetes API adapter producing a K8s snapshot (N4-1, PRD §4, ARCH §3.3).

The adapter only ever issues GET requests against the Kubernetes API server
(listing namespaces, deployments, pods, service accounts, RBAC roles/bindings,
NetworkPolicies, and Ingresses).  Credentials are referenced by **environment
variable name** — the token is read from `options.token_env` (default
`K8S_TOKEN`) at call time and is never persisted, logged, or written to the
snapshot.

The exporter maps the live API responses onto the snapshot contract already
consumed by `wallfacer.collectors.cloud.CloudCollector`: one JSON list of
Kubernetes objects per export.  The collector normalizes them exactly like an
offline manifest, so the graph topology and the aligner see the same nodes the
offline snapshot would have produced.
"""

from __future__ import annotations

import json
import os
import ssl
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from wallfacer.observability import get_logger

_logger = get_logger(__name__)
_STDLIB_URLOPEN = urllib.request.urlopen
_MAX_RESPONSE_BYTES = 16 * 1024 * 1024

#: Read-only resources the adapter knows how to list (group_version, plural).
DEFAULT_K8S_RESOURCES: tuple[tuple[str, str], ...] = (
    ("", "namespaces"),
    ("apps/v1", "deployments"),
    ("", "pods"),
    ("", "serviceaccounts"),
    ("rbac.authorization.k8s.io/v1", "clusterroles"),
    ("rbac.authorization.k8s.io/v1", "clusterrolebindings"),
    ("rbac.authorization.k8s.io/v1", "roles"),
    ("rbac.authorization.k8s.io/v1", "rolebindings"),
    ("networking.k8s.io/v1", "networkpolicies"),
    ("networking.k8s.io/v1", "ingresses"),
)


def _read_bounded(response: Any, max_bytes: int) -> bytes:
    try:
        raw = response.read(max_bytes + 1)
    except TypeError:
        raw = response.read()
    if len(raw) > max_bytes:
        raise ValueError(f"Kubernetes API response exceeded {max_bytes} byte limit")
    return bytes(raw)


def _safe_host_label(parsed: urllib.parse.SplitResult) -> str:
    host = parsed.hostname or ""
    return f"{host}:{parsed.port}" if parsed.port is not None else host


@dataclass
class K8sApiClient:
    """Minimal read-only client for the Kubernetes API server.

    Only GET is ever issued; any other method is refused before a socket is
    opened.  The bearer token is read from the environment variable named by
    ``token_env`` — never stored in the snapshot.
    """

    base_url: str
    token_env: str = "K8S_TOKEN"  # noqa: S105 - env var *name*, not a secret
    timeout: int = 30
    verify_tls: bool = True
    ca_bundle: str = ""
    _token: str | None = field(default=None, init=False, repr=False)

    def _ssl_context(self) -> ssl.SSLContext:
        if self.ca_bundle:
            ca_path = Path(self.ca_bundle)
            if not ca_path.is_file():
                raise FileNotFoundError(f"CA bundle not found: {ca_path}")
            return ssl.create_default_context(cafile=str(ca_path))
        if self.verify_tls:
            return ssl.create_default_context()
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        return ctx

    def _resolve_token(self) -> str:
        if self._token is not None:
            return self._token
        name = (self.token_env or "").strip()
        if not name:
            return ""
        return os.environ.get(name, "")

    def get(self, path: str, *, query: dict[str, str] | None = None) -> dict[str, Any]:
        """Issue one read-only GET request and return decoded JSON."""
        parsed_base = urllib.parse.urlsplit(self.base_url.strip())
        if (
            parsed_base.scheme.lower() not in ("http", "https")
            or not parsed_base.hostname
            or parsed_base.query
            or parsed_base.fragment
            or parsed_base.username is not None
            or parsed_base.password is not None
        ):
            raise ValueError(
                "K8s base_url must be a clean http/https origin without query, fragment "
                f"or userinfo, got {self.base_url!r}"
            )
        clean_path = path.lstrip("/")
        if not clean_path:
            raise ValueError("K8s API path must not be empty")
        url = f"{self.base_url.rstrip('/')}/{clean_path}"
        if query:
            encoded = urllib.parse.urlencode(query)
            url = f"{url}?{encoded}"
        parsed_url = urllib.parse.urlsplit(url)
        if parsed_url.scheme.lower() not in ("http", "https") or not parsed_url.hostname:
            raise ValueError(f"K8s URL must use http or https scheme with host, got {url!r}")
        request = urllib.request.Request(url, method="GET")  # noqa: S310
        request.add_header("Accept", "application/json")
        token = self._resolve_token()
        if token:
            request.add_header("Authorization", f"Bearer {token}")
        ssl_ctx = self._ssl_context()
        host_label = _safe_host_label(parsed_url)
        try:
            if urllib.request.urlopen is not _STDLIB_URLOPEN:
                with urllib.request.urlopen(  # noqa: S310
                    request, timeout=self.timeout, context=ssl_ctx
                ) as response:
                    raw = _read_bounded(response, _MAX_RESPONSE_BYTES)
            else:
                with _STDLIB_URLOPEN(  # noqa: S310
                    request, timeout=self.timeout, context=ssl_ctx
                ) as response:
                    raw = _read_bounded(response, _MAX_RESPONSE_BYTES)
        except urllib.error.HTTPError as exc:
            _logger.warning(
                "Kubernetes API %s %s -> HTTP %s",
                clean_path,
                host_label,
                exc.code,
            )
            raise
        payload = json.loads(raw.decode("utf-8"))
        if not isinstance(payload, dict):
            raise ValueError(
                f"Kubernetes API response for {clean_path!r} was not a JSON object"
            )
        return payload

    def list_objects(self, resource: tuple[str, str]) -> list[dict[str, Any]]:
        """List one resource type from the API server (read-only GET)."""
        group_version, plural = resource
        if not group_version or group_version == "v1":
            path = f"/api/v1/{plural}"
        elif "/" in group_version:
            path = f"/apis/{group_version}/{plural}"
        else:
            path = f"/apis/{group_version}/v1/{plural}"
        payload = self.get(path)
        items = payload.get("items")
        return [item for item in items if isinstance(item, dict)] if isinstance(items, list) else []


#: Map a listed resource item back onto a clean Kubernetes manifest doc.
def _to_manifest(resource: tuple[str, str], item: dict[str, Any]) -> dict[str, Any]:
    kind = str(item.get("kind") or "").strip()
    if not kind:
        kind = {
            "namespaces": "Namespace",
            "deployments": "Deployment",
            "pods": "Pod",
            "serviceaccounts": "ServiceAccount",
            "clusterroles": "ClusterRole",
            "clusterrolebindings": "ClusterRoleBinding",
            "roles": "Role",
            "rolebindings": "RoleBinding",
            "networkpolicies": "NetworkPolicy",
            "ingresses": "Ingress",
        }.get(resource[1], resource[1])
    meta = dict(item.get("metadata") or {})
    doc: dict[str, Any] = {
        "apiVersion": item.get("apiVersion") or resource[0] or "v1",
        "kind": kind,
        "metadata": {
            "name": meta.get("name", ""),
            "namespace": meta.get("namespace", ""),
            "labels": dict(meta.get("labels") or {}),
            "annotations": dict(meta.get("annotations") or {}),
        },
    }
    for key in ("spec", "rules", "roleRef", "subjects"):
        if key in item:
            doc[key] = item[key]
    return doc


@dataclass
class K8sSnapshotExporter:
    """Export a read-only Kubernetes live snapshot into the workspace cloud layer.

    Writes one JSON list of Kubernetes objects into ``out_dir``; the existing
    ``CloudCollector`` turns it into the same nodes an offline manifest yields.
    """

    client: K8sApiClient
    out_dir: Path
    filename: str = "k8s-live-snapshot.json"
    resources: tuple[tuple[str, str], ...] = DEFAULT_K8S_RESOURCES

    def export(self) -> list[Path]:
        docs: list[dict[str, Any]] = []
        for resource in self.resources:
            try:
                items = self.client.list_objects(resource)
            except urllib.error.HTTPError:
                # A forbidden/missing resource type is skipped: read-only best effort.
                continue
            for item in items:
                docs.append(_to_manifest(resource, item))
        self.out_dir.mkdir(parents=True, exist_ok=True)
        target = self.out_dir / self.filename
        target.write_text(
            json.dumps(docs, indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )
        return [target]


__all__ = [
    "DEFAULT_K8S_RESOURCES",
    "K8sApiClient",
    "K8sSnapshotExporter",
]
