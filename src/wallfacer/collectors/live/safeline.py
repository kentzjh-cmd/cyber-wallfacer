"""Read-only SafeLine CE (雷池) console adapter producing WAF layer snapshots.

The SafeLine console exposes an ``/api/open/*`` REST API. Read access needs a
short-lived bearer token which is obtained with the same handshake the web
console uses:

1. ``GET  /api/open/system/key``   -> AES key (UTF-8 string)
2. ``GET  /api/open/auth/csrf``    -> CSRF token
3. ``POST /api/open/auth/login``   -> ``{"username", "password", "csrf_token"}``
   where the password is ``base64(iv_hex || AES-CBC-PKCS7(password))``
4. every later call carries ``Authorization: Bearer <jwt>``

The AES step is delegated to the ``openssl`` command line so the project keeps
its zero-third-party-dependency guarantee.

The exporter maps the live control plane onto the snapshot contract already
consumed by :class:`wallfacer.collectors.waf.WafCollector`:

* one file per protection app (site) -> ``WAF_POLICY`` node,
* one file for the SafeLine rule library (``skynet``) -> ``WAF_RULE`` nodes,
* one file for observed attack events -> ``WAF_RULE`` nodes with event facts.
"""

from __future__ import annotations

import base64
import contextlib
import http.client
import json
import os
import re
import shutil
import ssl
import subprocess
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
_MAX_ERROR_BYTES = 65536


def _read_bounded(response: Any, max_bytes: int) -> bytes:
    """Read up to ``max_bytes`` from an HTTP response, supporting no-arg test doubles."""
    try:
        raw = response.read(max_bytes + 1)
    except TypeError:
        raw = response.read()
    if len(raw) > max_bytes:
        raise ValueError(f"SafeLine API response exceeded {max_bytes} byte limit")
    return bytes(raw)


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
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


def _safe_host_label(parsed: urllib.parse.SplitResult) -> str:
    host = parsed.hostname or ""
    if parsed.port is not None:
        return f"{host}:{parsed.port}"
    return host

# SafeLine protection modes as exposed by the console API.
# 0 = 防护 (defense, attacks are blocked), 1 = 观察 (audit, detect only).
SITE_MODE_MAP: dict[int, str] = {0: "block", 1: "detect_only"}
DEFAULT_SITE_MODE = "detect_only"

# SafeLine attack-type keys of the global semantics map.
SEMANTIC_KEYS: dict[str, str] = {
    "m_sqli": "SQL Injection",
    "m_xss": "Cross Site Scripting",
    "m_file_include": "File Inclusion",
    "m_php_code_injection": "PHP Code Injection",
    "m_cmd_injection": "Command Injection",
    "m_ssrf": "Server Side Request Forgery",
    "m_ssti": "Server Side Template Injection",
    "m_csrf": "Cross Site Request Forgery",
    "m_rce": "Remote Code Execution",
    "m_java": "Java Exploit",
    "m_java_unserialize": "Java Deserialization",
    "m_php_unserialize": "PHP Deserialization",
    "m_asp_code_injection": "ASP Code Injection",
    "m_scanner": "Scanner",
    "m_http": "HTTP Attack",
    "m_response": "Response",
    "m_rule": "Custom Rule",
}

_ATTACK_TYPE_NAMES: dict[int, str] = {
    1: "SQL Injection",
    2: "Cross Site Scripting",
    3: "File Inclusion",
    4: "Command Injection",
    5: "Server Side Request Forgery",
    6: "Java Deserialization",
    7: "Framework Vulnerability",
    8: "File Upload",
    9: "Scanner",
    10: "Server Side Template Injection",
    11: "Cross Site Request Forgery",
    12: "XML Entity Injection",
    13: "Java Exploit",
    14: "PHP Object Injection",
    15: "Code Injection",
    16: "HTTP Protocol Attack",
    17: "XML Entity Injection",
    18: "Response Splitting",
}

RISK_LEVEL_NAMES: dict[int, str] = {
    0: "unknown",
    1: "low",
    2: "medium",
    3: "high",
    4: "critical",
}

# Values of the global semantics map that mean "this protection category is off".
DISABLED_SEMANTIC_VALUES: frozenset[str] = frozenset({"disable", "disabled", "off", "false"})

# Reverse lookup: global semantics key -> attack-type name.
_SEMANTIC_NAMES: dict[str, str] = dict(SEMANTIC_KEYS)


def _event_action(raw: object) -> str:
    """Map the numeric action of an attack record onto an action name.

    The console reports ``action: 1`` for a request the protection engine
    rejected (the replayed probe answers 403 in that case); ``0`` marks a
    request that was let through.
    """
    if raw is None:
        return "observed"
    if isinstance(raw, int) and not isinstance(raw, bool):
        return {0: "allow", 1: "deny"}.get(raw, f"action_{raw}")
    return str(raw)


def _semantic_enabled(value: object) -> bool:
    """Return whether a global semantics switch leaves the category enabled."""
    return str(value or "default").strip().lower() not in DISABLED_SEMANTIC_VALUES


def _semantic_rules(modes: dict[str, str]) -> list[dict[str, Any]]:
    """Derive one rule per enabled global protection category.

    SafeLine does not implement its built-in protections (SQLi, XSS, SSRF, ...)
    through the ``skynet`` rule library: the library only carries framework
    exploit signatures. A protection app blocks an attack because the matching
    ``m_*`` semantic switch of the global policy is not disabled. Modelling the
    effective protection surface therefore requires the semantics map, not the
    rule library alone -- otherwise every site would look unprotected even
    though the engine blocks the payload.
    """
    rules: list[dict[str, Any]] = []
    for key, attack_name in SEMANTIC_KEYS.items():
        raw = modes.get(key)
        if raw is None or not _semantic_enabled(raw):
            continue
        rules.append(
            {
                "rule_id": f"safeline-global-{key}",
                "msg": f"SafeLine global protection: {attack_name}",
                "action": "deny",
                "tags": ["safeline", "global_semantics", attack_name],
                "operator": "",
                "attack_type": attack_name,
                "risk_level": "medium",
                "source": "safeline-global-semantics",
                "semantic_key": key,
                "semantic_mode": str(raw),
            }
        )
    return rules


def encrypt_safeline_password(password: str, aes_key: str) -> str:
    """Encrypt a SafeLine console password the way the web frontend does.

    The console sends ``base64(iv_hex || AES-CBC-PKCS7(plaintext))`` where the
    IV is the UTF-8 encoding of 16 random hex characters.

    Args:
        password: Plaintext console password.
        aes_key: AES key returned by ``GET /api/open/system/key``.

    Returns:
        Base64 payload accepted by ``POST /api/open/auth/login``.

    Raises:
        ValueError: If the AES key length is not a valid AES key size.
        RuntimeError: If the ``openssl`` helper is unavailable or fails.
    """
    key_bytes = aes_key.encode("utf-8")
    if len(key_bytes) not in (16, 24, 32):
        raise ValueError(
            f"SafeLine AES key must be 16/24/32 bytes, got {len(key_bytes)}"
        )
    cipher = {16: "aes-128-cbc", 24: "aes-192-cbc", 32: "aes-256-cbc"}[len(key_bytes)]
    iv_hex = os.urandom(8).hex()
    iv_bytes = iv_hex.encode("utf-8")

    openssl = shutil.which("openssl")
    if openssl is None:
        raise RuntimeError("openssl is required to encrypt the SafeLine console password")

    # The plaintext is piped through stdin and the ciphertext comes back on
    # stdout, so the console password never touches the filesystem.
    try:
        proc = subprocess.run(  # noqa: S603
            [
                openssl,
                "enc",
                f"-{cipher}",
                "-K",
                key_bytes.hex(),
                "-iv",
                iv_bytes.hex(),
            ],
            input=password.encode("utf-8"),
            capture_output=True,
            check=False,
            timeout=10,
        )
    except subprocess.TimeoutExpired as exc:
        raise RuntimeError("openssl encryption timed out after 10s") from exc
    if proc.returncode != 0:
        detail = (proc.stderr or b"").decode("utf-8", "replace").strip()
        raise RuntimeError(f"openssl encryption failed: {detail or proc.returncode}")
    return base64.b64encode(iv_bytes + proc.stdout).decode("ascii")


@dataclass
class SafeLineClient:
    """Minimal read-only client for the SafeLine CE console API."""

    base_url: str
    username: str = "admin"
    password: str = field(default="", repr=False)
    timeout: int = 30
    verify_tls: bool = True
    ca_bundle: str = ""
    token: str | None = field(default=None, init=False, repr=False)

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

    def request(
        self,
        method: str,
        path: str,
        body: dict[str, Any] | None = None,
        token: str | None = None,
    ) -> dict[str, Any]:
        """Perform one read-only API call (``GET`` or login ``POST``) and return decoded JSON."""
        upper_method = method.strip().upper()
        norm_path = path.lstrip("/").split("?", 1)[0]
        if upper_method != "GET" and not (upper_method == "POST" and norm_path == "auth/login"):
            raise PermissionError(
                f"SafeLineClient is strictly read-only; refused {upper_method} {norm_path!r}"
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
                f"SafeLine base_url must be a clean http/https origin without query, fragment, or userinfo, got {self.base_url!r}"
            )
        url = f"{self.base_url.rstrip('/')}/api/open/{path.lstrip('/')}"
        parsed_url = urllib.parse.urlsplit(url)
        if parsed_url.scheme.lower() not in ("http", "https") or not parsed_url.hostname:
            raise ValueError(f"SafeLine URL must use http or https scheme with host, got {url!r}")
        if upper_method == "POST" and not parsed_url.path.rstrip("/").endswith("/api/open/auth/login"):
            raise PermissionError(
                f"SafeLineClient is strictly read-only; refused POST to resolved path {parsed_url.path!r}"
            )
        data = json.dumps(body).encode("utf-8") if body is not None else None
        request = urllib.request.Request(url, data=data, method=upper_method)  # noqa: S310
        request.add_header("Content-Type", "application/json")
        request.add_header("Accept", "application/json")
        auth_token = token if token is not None else self.token
        if auth_token:
            request.add_header("Authorization", f"Bearer {auth_token}")
        ssl_ctx = self._ssl_context()
        host_label = _safe_host_label(parsed_url)
        try:
            if urllib.request.urlopen is not _STDLIB_URLOPEN:
                with urllib.request.urlopen(  # noqa: S310
                    request, timeout=self.timeout, context=ssl_ctx
                ) as response:
                    payload = _read_bounded(response, _MAX_RESPONSE_BYTES).decode("utf-8", "replace")
            else:
                opener = urllib.request.build_opener(
                    _NoRedirectHandler(),
                    urllib.request.ProxyHandler({}),
                    urllib.request.HTTPSHandler(context=ssl_ctx),
                )
                with opener.open(request, timeout=self.timeout) as response:
                    payload = _read_bounded(response, _MAX_RESPONSE_BYTES).decode("utf-8", "replace")
        except urllib.error.HTTPError as exc:
            _logger.warning(
                "SafeLine API HTTP error",
                extra={
                    "event": "collectors.safeline.http_error",
                    "fields": {
                        "host": host_label,
                        "path": parsed_url.path,
                        "status": exc.code,
                    },
                },
            )
            try:
                payload = _read_bounded(exc, _MAX_ERROR_BYTES).decode("utf-8", "replace")
            except Exception:
                payload = ""
            finally:
                with contextlib.suppress(Exception):
                    exc.close()
            try:
                decoded = json.loads(payload)
            except json.JSONDecodeError:
                return {"err": f"http_{exc.code}", "msg": payload[:400]}
            if not isinstance(decoded, dict):
                return {"err": f"http_{exc.code}", "msg": payload[:400]}
            decoded.setdefault("err", f"http_{exc.code}")
            return dict(decoded)
        except (urllib.error.URLError, TimeoutError, OSError, http.client.HTTPException) as exc:
            reason = str(exc.reason) if isinstance(exc, urllib.error.URLError) else str(exc)
            _logger.warning(
                "SafeLine API unreachable",
                extra={
                    "event": "collectors.safeline.unreachable",
                    "fields": {
                        "host": host_label,
                        "path": parsed_url.path,
                        "reason": reason,
                    },
                },
            )
            return {"err": "unreachable", "msg": reason}
        except ValueError as exc:
            _logger.warning(
                "SafeLine API response too large",
                extra={
                    "event": "collectors.safeline.response_too_large",
                    "fields": {"host": host_label, "path": parsed_url.path, "error": str(exc)},
                },
            )
            return {"err": "response_too_large", "msg": str(exc)}
        try:
            decoded = json.loads(payload)
        except json.JSONDecodeError:
            _logger.warning(
                "SafeLine API returned invalid JSON",
                extra={
                    "event": "collectors.safeline.invalid_json",
                    "fields": {"host": host_label, "path": parsed_url.path},
                },
            )
            return {"err": "invalid_json", "msg": payload[:400]}
        return decoded if isinstance(decoded, dict) else {"err": "invalid_json"}

    def login(self) -> str:
        """Authenticate against the console and cache the bearer token."""
        key_response = self.request("GET", "system/key")
        aes_key = str(key_response.get("data") or "")
        if not aes_key:
            raise RuntimeError(
                f"SafeLine console did not return an AES key: {key_response.get('err')}"
            )
        csrf_response = self.request("GET", "auth/csrf")
        csrf_token = str((csrf_response.get("data") or {}).get("csrf_token") or "")
        body = {
            "username": self.username,
            "password": encrypt_safeline_password(self.password, aes_key),
            "csrf_token": csrf_token,
        }
        response = self.request("POST", "auth/login", body)
        token = str((response.get("data") or {}).get("jwt") or "")
        if not token:
            raise RuntimeError(
                f"SafeLine login failed: err={response.get('err')} msg={response.get('msg')}"
            )
        self.token = token
        return token

    def ensure_token(self) -> str:
        """Return a cached token, logging in when needed."""
        return self.token if self.token else self.login()

    def get_data(self, path: str) -> dict[str, Any]:
        """GET an endpoint and return its ``data`` object, raising on API/transport errors."""
        response = self.request("GET", path, token=self.ensure_token())
        err = response.get("err")
        if err:
            raise RuntimeError(
                f"SafeLine API error on {path}: err={err} msg={response.get('msg', '')}"
            )
        data = response.get("data")
        return data if isinstance(data, dict) else {}

    def list_sites(self) -> list[dict[str, Any]]:
        """Return every protection app configured in the console."""
        data = self.get_data("site")
        items = data.get("data")
        return [item for item in items if isinstance(item, dict)] if isinstance(items, list) else []

    def list_rule_library(self) -> dict[str, dict[str, Any]]:
        """Return the SafeLine rule library (``skynet``) keyed by rule id."""
        data = self.get_data("skynet/rule")
        rules = data.get("rules")
        return rules if isinstance(rules, dict) else {}

    def global_modes(self) -> dict[str, str]:
        """Return the global per-attack-type enforcement modes."""
        data = self.get_data("global/mode")
        semantics = data.get("semantics")
        return semantics if isinstance(semantics, dict) else {}

    def attack_records(self, limit: int = 100) -> list[dict[str, Any]]:
        """Return recent attack events recorded by SafeLine.

        The console exposes the protection log under ``/api/open/records``;
        ``/api/open/records/rule`` is a different (empty) view of it.
        """
        data = self.get_data(f"records?page=1&size={limit}")
        items = data.get("data")
        return [item for item in items if isinstance(item, dict)] if isinstance(items, list) else []

    def license_status(self) -> dict[str, Any]:
        """Return the community/professional edition status of the instance."""
        data = self.get_data("system/license/status")
        return data


def _site_mode(site: dict[str, Any]) -> str:
    raw = site.get("mode")
    if isinstance(raw, int) and not isinstance(raw, bool):
        return SITE_MODE_MAP.get(raw, DEFAULT_SITE_MODE)
    if isinstance(raw, str) and raw.isdigit():
        return SITE_MODE_MAP.get(int(raw), DEFAULT_SITE_MODE)
    return DEFAULT_SITE_MODE


def _site_rules(site: dict[str, Any]) -> list[dict[str, Any]]:
    """Return the custom protection rules attached to a protection app."""
    rules: list[dict[str, Any]] = []
    raw = site.get("custom_rules") or site.get("custom_rule") or site.get("rules")
    if isinstance(raw, list):
        for index, item in enumerate(raw, start=1):
            if not isinstance(item, dict):
                continue
            rule_id = str(item.get("id") or item.get("rule_id") or f"site-rule-{index}")
            rules.append(
                {
                    "rule_id": f"site-{site.get('id', 'unknown')}-{rule_id}",
                    "msg": str(item.get("name") or item.get("msg") or rule_id),
                    "action": str(item.get("mode") or item.get("action") or "deny"),
                    "tags": ["safeline", "custom_rule"],
                    "source": "safeline-site",
                }
            )
    return rules


@dataclass
class SafeLineSnapshotExporter:
    """Export the live SafeLine control plane into WAF collector snapshots."""

    client: SafeLineClient
    out_dir: Path

    @staticmethod
    def _library_rules(library: dict[str, dict[str, Any]]) -> list[dict[str, Any]]:
        """Normalise the ``skynet`` rule library into snapshot rule dictionaries."""
        rules: list[dict[str, Any]] = []
        for rule_id, rule in library.items():
            if not isinstance(rule, dict):
                continue
            attack_type = rule.get("attack_type")
            attack_name = _ATTACK_TYPE_NAMES.get(
                attack_type if isinstance(attack_type, int) else -1,
                str(attack_type) if attack_type is not None else "unknown",
            )
            risk_level = rule.get("risk_level")
            rules.append(
                {
                    "rule_id": str(rule.get("id") or rule_id),
                    "msg": str(rule.get("name") or rule_id),
                    "action": str(rule.get("mode") or "deny"),
                    "tags": ["safeline", "rule_library", attack_name],
                    "operator": "",
                    "attack_type": attack_name,
                    "risk_level": RISK_LEVEL_NAMES.get(
                        risk_level if isinstance(risk_level, int) else -1, "unknown"
                    ),
                    "raw_risk_level": risk_level,
                }
            )
        return rules

    @staticmethod
    def _enabled_library_rules(
        library_rules: list[dict[str, Any]],
        modes: dict[str, str],
    ) -> list[dict[str, Any]]:
        """Return the library rules that are active for the current semantics.

        A library rule only takes effect when it is not disabled itself and its
        attack category is not switched off by the global semantics map.
        """
        disabled_categories = {
            attack_name
            for key, attack_name in SEMANTIC_KEYS.items()
            if not _semantic_enabled(modes.get(key))
        }
        enabled: list[dict[str, Any]] = []
        for rule in library_rules:
            if str(rule.get("action", "")).lower() == "disable":
                continue
            if str(rule.get("attack_type", "")) in disabled_categories:
                continue
            enabled.append(rule)
        return enabled

    def export(self) -> list[Path]:
        """Write one snapshot file per policy and return the written paths.

        Protection apps that no longer exist on the control plane must not
        linger on disk: a stale ``safeline-site-<id>.json`` keeps being read
        by the WAF collector on every synchronisation and pollutes the graph
        with a policy that protects nothing. The exporter therefore removes
        the snapshot files of the protection apps that disappeared, and only
        those files it owns (the ``safeline-site-*.json`` naming scheme).
        """
        out_dir = Path(self.out_dir)
        out_dir.mkdir(parents=True, exist_ok=True)
        written: list[Path] = []
        _logger.info(
            "Starting SafeLine snapshot export",
            extra={
                "event": "collectors.safeline.export_start",
                "fields": {"out_dir": str(out_dir)},
            },
        )

        modes = self.client.global_modes()
        sites = self.client.list_sites()
        library = self.client.list_rule_library()

        library_rules = self._library_rules(library)
        semantic_rules = _semantic_rules(modes)

        for site in sites:
            site_id = str(site.get("id", "unknown"))
            names = site.get("server_names") or []
            service = str(names[0]) if names else f"safeline-site-{site_id}"
            policy_id = f"waf-safeline-{site_id}"
            upstreams = site.get("upstreams") or []
            policy = {
                "policy_id": policy_id,
                "name": str(site.get("comment") or f"SafeLine protection app {service}"),
                "mode": _site_mode(site),
                "service": service,
                "scope_path": "/",
                "rules": (
                    _site_rules(site)
                    + semantic_rules
                    + self._enabled_library_rules(library_rules, modes)
                ),
                "attributes": {
                    "provider": "safeline",
                    "site_id": site_id,
                    "server_names": list(names),
                    "ports": list(site.get("ports") or []),
                    "upstreams": list(upstreams),
                    "is_enabled": bool(site.get("is_enabled", True)),
                    "raw_mode": site.get("mode"),
                    "global_semantics": modes,
                    "semantic_rule_count": len(semantic_rules),
                    "library_rule_count": len(library_rules),
                },
            }
            raw_site_id = str(site.get("id", "unknown")).strip()
            safe_site_id = re.sub(r"[^A-Za-z0-9_.-]+", "_", raw_site_id).strip("._") or "unknown"
            path = (out_dir / f"safeline-site-{safe_site_id}.json").resolve()
            if not path.is_relative_to(out_dir.resolve()):
                raise ValueError(f"Refusing to write SafeLine snapshot outside output directory: {path}")
            path.write_text(json.dumps(policy, indent=2, ensure_ascii=False), encoding="utf-8")
            written.append(path)

        if library:
            rules = library_rules
            library_policy = {
                "policy_id": "waf-safeline-rule-library",
                "name": "SafeLine rule library (skynet)",
                "mode": "block" if _semantic_enabled(modes.get("m_rule")) else "detect_only",
                "service": "safeline",
                "scope_path": "/",
                "rules": rules,
                "attributes": {
                    "provider": "safeline",
                    "rule_count": len(rules),
                    "global_semantics": modes,
                },
            }
            path = out_dir / "safeline-rule-library.json"
            path.write_text(
                json.dumps(library_policy, indent=2, ensure_ascii=False), encoding="utf-8"
            )
            written.append(path)

        records = self.client.attack_records()
        if records:
            events: list[dict[str, Any]] = []
            for index, record in enumerate(records, start=1):
                event_id = str(record.get("event_id") or record.get("EventId") or f"event-{index}")
                module = str(record.get("module") or "")
                matched_rule_id = str(record.get("rule_id") or module or "")
                attack_name = _SEMANTIC_NAMES.get(matched_rule_id, "")
                if not attack_name:
                    attack_type = record.get("attack_type")
                    attack_name = _ATTACK_TYPE_NAMES.get(
                        attack_type if isinstance(attack_type, int) else -1,
                        str(attack_type) if attack_type is not None else "unknown",
                    )
                risk_level = record.get("risk_level")
                events.append(
                    {
                        "rule_id": f"safeline-event-{event_id}",
                        "msg": str(record.get("reason") or record.get("rule_name") or attack_name),
                        "action": _event_action(record.get("action")),
                        "tags": ["safeline", "attack_event", attack_name],
                        "event_id": event_id,
                        "attack_type": attack_name,
                        "matched_rule_id": matched_rule_id,
                        "matched_module": module,
                        "uri": str(record.get("url_path") or record.get("website") or ""),
                        "source_ip": str(record.get("src_ip") or ""),
                        "host": str(record.get("host") or ""),
                        "created_at": str(record.get("created_at") or ""),
                        "risk_level": RISK_LEVEL_NAMES.get(
                            risk_level if isinstance(risk_level, int) else -1, "unknown"
                        ),
                        "raw_risk_level": risk_level,
                    }
                )
            event_policy = {
                "policy_id": "waf-safeline-attack-events",
                "name": "SafeLine observed attack events",
                "mode": "detect_only",
                "service": "safeline",
                "scope_path": "/",
                "rules": events,
                "attributes": {"provider": "safeline", "event_count": len(events)},
            }
            path = out_dir / "safeline-attack-events.json"
            path.write_text(
                json.dumps(event_policy, indent=2, ensure_ascii=False), encoding="utf-8"
            )
            written.append(path)

        self._prune_vanished_sites(out_dir, written)

        _logger.info(
            "Completed SafeLine snapshot export",
            extra={
                "event": "collectors.safeline.export_complete",
                "fields": {
                    "sites": len(sites),
                    "library_rules": len(library_rules),
                    "attack_events": len(records),
                    "files_written": len(written),
                },
            },
        )
        return written

    @staticmethod
    def _prune_vanished_sites(out_dir: Path, written: list[Path]) -> list[Path]:
        """Delete the site snapshots of protection apps that no longer exist.

        Only the files the exporter itself owns are considered, so unrelated
        snapshots living in the same directory are never touched.
        """
        keep = {path.name for path in written}
        removed: list[Path] = []
        for path in sorted(out_dir.glob("safeline-site-*.json")):
            if path.name in keep:
                continue
            try:
                path.unlink()
            except OSError as exc:
                _logger.warning(
                    "Could not remove the stale SafeLine snapshot",
                    extra={
                        "event": "collectors.safeline.export_prune_failed",
                        "fields": {"path": str(path), "error": str(exc)},
                    },
                )
                continue
            removed.append(path)
        if removed:
            _logger.info(
                "Removed the snapshots of protection apps that no longer exist",
                extra={
                    "event": "collectors.safeline.export_pruned",
                    "fields": {"files": [str(path) for path in removed]},
                },
            )
        return removed


__all__ = [
    "DEFAULT_SITE_MODE",
    "RISK_LEVEL_NAMES",
    "SITE_MODE_MAP",
    "SafeLineClient",
    "SafeLineSnapshotExporter",
    "encrypt_safeline_password",
]
