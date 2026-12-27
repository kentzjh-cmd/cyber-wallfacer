"""Read-only AWS IAM adapter producing an IAM snapshot (N4-1, PRD §4, ARCH §3.3).

Only AWS read verbs are permitted: ``Get*`` / ``List*`` / ``Describe*``.  Any
write/delete-like verb is refused before a request is built.  Credentials are
referenced by **environment variable name** (``options.credential_env_keys``,
default ``("AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY")``) and never stored in
the produced snapshot.

The exporter normalizes the AWS ``list-roles`` / ``get-account-authorization-details``
JSON shape that :class:`wallfacer.collectors.cloud.CloudCollector._parse_aws_iam_snapshot`
already consumes, so an online pull produces the exact same IAM nodes an offline
snapshot would.
"""

from __future__ import annotations

import json
import os
import ssl
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from wallfacer.observability import get_logger

_logger = get_logger(__name__)
_STDLIB_URLOPEN = urllib.request.urlopen
_MAX_RESPONSE_BYTES = 16 * 1024 * 1024

#: Read-only AWS verbs the adapter permits.
_READ_VERB_PREFIXES: tuple[str, ...] = ("get", "list", "describe")

#: Default credential env-var names (names only — never values).
DEFAULT_IAM_CREDENTIAL_ENV_KEYS: tuple[str, ...] = (
    "AWS_ACCESS_KEY_ID",
    "AWS_SECRET_ACCESS_KEY",
)


def _is_read_only_verb(verb: str) -> bool:
    lowered = verb.strip().lower()
    return any(lowered.startswith(prefix) for prefix in _READ_VERB_PREFIXES)


def _read_bounded(response: Any, max_bytes: int) -> bytes:
    try:
        raw = response.read(max_bytes + 1)
    except TypeError:
        raw = response.read()
    if len(raw) > max_bytes:
        raise ValueError(f"AWS API response exceeded {max_bytes} byte limit")
    return bytes(raw)


@dataclass
class AwsIamApiClient:
    """Minimal read-only AWS IAM client.

    Requests are built around an injectable ``signer`` callable so the concrete
    SigV4 implementation (or an offline mock) can be supplied without shipping
    an AWS SDK.  Credentials are referenced by env-var *name* only.
    """

    base_url: str = "https://iam.amazonaws.com"
    credential_env_keys: tuple[str, ...] = DEFAULT_IAM_CREDENTIAL_ENV_KEYS
    timeout: int = 30
    verify_tls: bool = True
    ca_bundle: str = ""
    signer: Callable[[urllib.request.Request, str], None] | None = None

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

    def credential_present(self) -> bool:
        return all(os.environ.get(key, "") for key in self.credential_env_keys)

    def call(self, verb: str, params: dict[str, str] | None = None) -> dict[str, Any]:
        """Issue one read-only AWS API call and return the decoded JSON."""
        if not _is_read_only_verb(verb):
            raise PermissionError(
                f"AwsIamApiClient is strictly read-only; refused verb {verb!r}"
            )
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
                "AWS base_url must be a clean http/https origin without query, "
                f"fragment or userinfo, got {self.base_url!r}"
            )
        action = verb.strip()
        if "_" in action:
            action = "".join(part[:1].upper() + part[1:] for part in action.split("_") if part)
        query = {"Action": action, "Version": "2010-05-08"}
        if params:
            query.update({str(k): str(v) for k, v in params.items()})
        url = f"{self.base_url.rstrip('/')}/?{urllib.parse.urlencode(query)}"
        request = urllib.request.Request(url, method="GET")  # noqa: S310
        request.add_header("Accept", "application/json")
        if self.signer is not None:
            self.signer(request, verb)
        ssl_ctx = self._ssl_context()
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
            _logger.warning("AWS IAM call %s -> HTTP %s", verb, exc.code)
            raise
        payload = json.loads(raw.decode("utf-8"))
        if not isinstance(payload, dict):
            raise ValueError(f"AWS IAM response for {verb!r} was not a JSON object")
        return payload

    def list_roles(self) -> list[dict[str, Any]]:
        payload = self.call("ListRoles")
        roles = payload.get("Roles")
        if roles is None:
            resp = payload.get("ListRolesResponse")
            if isinstance(resp, dict):
                result = resp.get("ListRolesResult")
                if isinstance(result, dict):
                    roles = result.get("Roles")
        return [role for role in roles if isinstance(role, dict)] if isinstance(roles, list) else []


@dataclass
class AwsIamSnapshotExporter:
    """Export a read-only AWS IAM live snapshot into the workspace cloud layer."""

    client: AwsIamApiClient
    out_dir: Path
    filename: str = "aws-iam-live-snapshot.json"

    def export(self) -> list[Path]:
        roles = self.client.list_roles()
        docs: list[dict[str, Any]] = [
            {
                "Roles": roles,
                "Policies": [],
                "PolicyVersionList": [],
            }
        ]
        self.out_dir.mkdir(parents=True, exist_ok=True)
        target = self.out_dir / self.filename
        target.write_text(
            json.dumps(docs[0], indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )
        return [target]


__all__ = [
    "AwsIamApiClient",
    "AwsIamSnapshotExporter",
    "DEFAULT_IAM_CREDENTIAL_ENV_KEYS",
]
