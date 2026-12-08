"""Live HTTP verification sandbox driving a real target behind a real WAF.

``LocalRuleSandbox`` replays a *simulated* WAF and target pair. This module
implements the same :class:`~wallfacer.sandbox.VerificationSandbox` contract
against the local lab: a KVM target host running the real application, fronted
by a real WAF (SafeLine CE).

Every probe is executed twice:

``waf``
    the request goes through the WAF entry point, so the verdict reflects the
    deployed control;
``direct``
    the same request goes straight to the target, which proves whether the
    vulnerable sink actually fires.

The difference between both answers is the evidence the deduction engine
needs: a blocked request plus a firing sink means the control works, a
pass-through request plus a firing sink means the chain is really open.

The sandbox never mutates the target: remediation is applied out of band by the
operator and ``verify_closure`` only re-runs the probe to observe the effect.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import re
import threading
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import TYPE_CHECKING, Any, Protocol

from wallfacer.agentcore import Redactor, RegexRedactor, enforce_verdict_evidence
from wallfacer.graph import GraphStore
from wallfacer.models import (
    AttackChain,
    ControlGate,
    ControlLayer,
    Evidence,
    ExecutionObservation,
    ExploitHypothesis,
    GateVerdict,
    KillChainStage,
    NodeType,
    ObservationOutcome,
    ProofOfClosureResult,
    RelationType,
    RemediationOption,
    SandboxReplayResult,
    SandboxTier,
    VerificationContext,
    VerificationLevel,
    VerificationTask,
    VerificationTaskKind,
    VulnType,
)
from wallfacer.sandbox.payload import canonical_payload_match
from wallfacer.vulns import normalize_vuln_type

if TYPE_CHECKING:
    from wallfacer.sandbox.edr_plane import EdrAlertObservation, EdrObserver

DEFAULT_BLOCKED_STATUS: tuple[int, ...] = (403, 406, 302)
DEFAULT_EVENT_PATTERN = r"event_id:\s*([a-f0-9]{8,})"
DEFAULT_MAX_SYNTHESIZED_PROBES = 20
BODY_SNIPPET_LIMIT = 400
SYNTHESIS_CANARY_TOKEN = "wallfacer_canary_9f3a2c"  # noqa: S105 - benign canary marker, not a credential
SAFE_SYNTHESIS_METHODS: frozenset[str] = frozenset({"GET", "HEAD", "POST", "PUT", "PATCH"})
_ALLOWED_SCHEMES = frozenset({"http", "https"})
_VALID_SINK_TYPES = frozenset({"status_in", "body_regex", "json_min_items", "json_contains"})
_RFC1918_NETWORKS: tuple[ipaddress.IPv4Network, ...] = (
    ipaddress.IPv4Network("10.0.0.0/8"),
    ipaddress.IPv4Network("172.16.0.0/12"),
    ipaddress.IPv4Network("192.168.0.0/16"),
)

_DESTRUCTIVE_PAYLOAD_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\b(?:drop|truncate)\s+(?:table|database|schema)\b", re.IGNORECASE),
    re.compile(r"\bdelete\s+from\b", re.IGNORECASE),
    re.compile(r"""\bupdate\s+[a-z0-9_."`]+\s+set\b""", re.IGNORECASE),
    re.compile(r"\balter\s+table\b", re.IGNORECASE),
    re.compile(r"\binto\s+outfile\b", re.IGNORECASE),
    re.compile(r"\brm\s+-[a-z]*[rf]", re.IGNORECASE),
    re.compile(r"\bmkfs(?:\.[a-z0-9]+)?\b", re.IGNORECASE),
    re.compile(r"\b(?:shutdown|reboot|poweroff|halt)\b", re.IGNORECASE),
    re.compile(r"\bdd\s+if=", re.IGNORECASE),
    re.compile(r":\(\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;\s*:", re.IGNORECASE),
    re.compile(r"\bkill\s+-9\b", re.IGNORECASE),
    re.compile(r"\bchmod\s+-[a-z]*r", re.IGNORECASE),
    re.compile(r">\s*/dev/sd[a-z]", re.IGNORECASE),
)

_STRICT_PATH_PLACEHOLDER_RE = re.compile(
    r"\{([A-Za-z0-9_.-]+)\}"
    r"|<([A-Za-z0-9_]+:)?([A-Za-z0-9_.-]+)>"
    r"|(?<=/):([A-Za-z0-9_.-]+)(?=/|$)"
)

_SYNTHESIS_TEMPLATES: dict[str, dict[str, Any]] = {
    VulnType.SQLI.value: {
        "payload": "' OR '1'='1",
        "param": "q",
        "carrier": "query",
        "sink": {
            "type": "body_regex",
            "value": (
                r"SQLITE_ERROR|SQL syntax|PG::SyntaxError|mysql_fetch|ORA-\d{4}|sqlstate"
                r'|\"authentication\"\s*:\s*\{|\"token\"\s*:\s*\"eyJ'
            ),
        },
    },
    VulnType.XSS.value: {
        "payload": f"<svg/{SYNTHESIS_CANARY_TOKEN}>",
        "param": "q",
        "carrier": "query",
        "sink": {
            "type": "body_regex",
            "value": rf"<svg/{re.escape(SYNTHESIS_CANARY_TOKEN)}>",
        },
    },
    VulnType.PATH_TRAVERSAL.value: {
        "payload": "../../../etc/passwd",
        "param": "file",
        "carrier": "query",
        "sink": {
            "type": "body_regex",
            "value": r"root:.*:0:0:",
        },
    },
    VulnType.SSRF.value: {
        "payload": "http://127.0.0.1:80/",
        "param": "url",
        "carrier": "query",
        "sink": {
            "type": "body_regex",
            "value": rf"{re.escape(SYNTHESIS_CANARY_TOKEN)}|127\.0\.0\.1",
        },
    },
    VulnType.CMD_INJECTION.value: {
        "payload": f";echo {SYNTHESIS_CANARY_TOKEN}",
        "param": "cmd",
        "carrier": "query",
        "sink": {
            "type": "body_regex",
            "value": re.escape(SYNTHESIS_CANARY_TOKEN),
        },
    },
    VulnType.SSTI.value: {
        "payload": "{{7*7}}",
        "param": "name",
        "carrier": "query",
        "sink": {
            "type": "body_regex",
            "value": r"\b49\b",
        },
    },
    VulnType.CODE_EXEC.value: {
        "payload": f"__import__('builtins').print('{SYNTHESIS_CANARY_TOKEN}')",
        "param": "expr",
        "carrier": "query",
        "sink": {
            "type": "body_regex",
            "value": re.escape(SYNTHESIS_CANARY_TOKEN),
        },
    },
    VulnType.XXE.value: {
        "payload": (
            f'<!DOCTYPE foo [<!ENTITY xxe "{SYNTHESIS_CANARY_TOKEN}">]><foo>&xxe;</foo>'
        ),
        "param": "xml",
        "carrier": "body",
        "content_type": "application/xml",
        "sink": {
            "type": "body_regex",
            "value": re.escape(SYNTHESIS_CANARY_TOKEN),
        },
    },
    VulnType.OPEN_REDIRECT.value: {
        "payload": "http://127.0.0.1/",
        "param": "next",
        "carrier": "query",
        "sink": {
            "type": "status_in",
            "value": [301, 302, 303, 307, 308],
        },
    },
}


def is_destructive_payload(payload: str) -> str | None:
    """Return a rejection reason if ``payload`` contains a destructive pattern."""
    raw = str(payload or "")
    if not raw.strip():
        return None
    once = urllib.parse.unquote_plus(raw)
    twice = urllib.parse.unquote_plus(once)
    candidates: list[str] = []
    for base in dict.fromkeys((raw, once, twice)):
        candidates.append(base)
        normalized_comments = re.sub(r"/\*.*?\*/", " ", base, flags=re.DOTALL)
        if normalized_comments != base:
            candidates.append(normalized_comments)
    for candidate in dict.fromkeys(candidates):
        for pattern in _DESTRUCTIVE_PAYLOAD_PATTERNS:
            if pattern.search(candidate):
                return f"matched destructive pattern {pattern.pattern!r}"
    return None


def _apply_payload_encoding(
    payload: str,
    encoding: str,
    *,
    transport_url_encodes: bool = False,
) -> str:
    """Apply optional evasion encoding for probe execution."""
    enc = encoding.strip().lower()
    if enc == "unicode":
        return payload.replace("'", "\\u0027").replace('"', "\\u0022")
    if enc == "url":
        if transport_url_encodes:
            return payload
        return urllib.parse.quote(payload, safe="")
    if enc == "double_url":
        if transport_url_encodes:
            return urllib.parse.quote(payload, safe="")
        return urllib.parse.quote(urllib.parse.quote(payload, safe=""), safe="")
    return payload


def _iter_strings(value: Any) -> list[str]:
    """Collect leaf string values from nested dicts/lists for safety inspection."""
    if value is None:
        return []
    if isinstance(value, str):
        return [value]
    if isinstance(value, dict):
        collected: list[str] = []
        for k, v in value.items():
            collected.append(str(k))
            collected.extend(_iter_strings(v))
        return collected
    if isinstance(value, (list, tuple, set)):
        collected = []
        for item in value:
            collected.extend(_iter_strings(item))
        return collected
    return [str(value)]


def _check_overrides_destructive(overrides: dict[str, Any]) -> str | None:
    """Check payload-bearing override fields against destructive payload patterns."""
    for key in (
        "entry_point",
        "payload",
        "body",
        "params",
        "json",
        "headers",
        "cookies",
        "path_params",
    ):
        if key not in overrides or overrides[key] is None:
            continue
        for text in _iter_strings(overrides[key]):
            reason = is_destructive_payload(text)
            if reason is not None:
                return f"{key}: {reason}"
    return None


def _check_probe_destructive(probe: LiveProbe) -> str | None:
    """Re-verify the constructed ``LiveProbe`` carries no destructive payload."""
    for field_name, value in (
        ("entry_point", probe.entry_point),
        ("params", probe.params),
        ("body", probe.body),
        ("headers", probe.headers),
    ):
        for text in _iter_strings(value):
            reason = is_destructive_payload(text)
            if reason is not None:
                return f"{field_name}: {reason}"
    return None


def _validate_entry_path(entry_point: str) -> str | None:
    """Validate that an entry path starts with ``/`` and does not inject scheme/authority."""
    cleaned = entry_point.strip()
    if not cleaned or not cleaned.startswith("/"):
        return f"entry_point must start with '/' (got {entry_point!r})"
    if cleaned.startswith(("//", "@")) or "://" in cleaned.split("?", 1)[0]:
        return f"unsafe entry_point {entry_point!r}: must not override scheme or authority"
    return None


def _validate_headers(headers: dict[str, str]) -> str | None:
    """Reject header keys or values containing CR/LF characters."""
    for key, value in headers.items():
        if "\r" in key or "\n" in key:
            return key
        if "\r" in value or "\n" in value:
            return key
    return None


class UnsafeTargetURLError(ValueError):
    """Raised when a live sandbox target URL violates local/private safety guardrails."""


def _parse_remediation_override(raw: Any) -> RemediationOption | None:
    if isinstance(raw, RemediationOption):
        return raw
    if not isinstance(raw, dict):
        return None
    try:
        target_raw = raw.get("target_stage")
        return RemediationOption(
            layer=ControlLayer(str(raw["layer"]).strip()),
            title=str(raw["title"]).strip(),
            action_type=str(raw["action_type"]).strip(),
            estimated_cost=str(raw.get("estimated_cost", "medium")),
            patch_preview=str(raw.get("patch_preview", "")),
            target_stage=KillChainStage(str(target_raw).strip()) if target_raw else None,
            time_to_apply=str(raw.get("time_to_apply", "minutes")),
        )
    except (KeyError, TypeError, ValueError):
        return None


def validate_target_url(
    url: str,
    *,
    allow_remote: bool = False,
    label: str = "target",
) -> str:
    """Validate that a live probe URL uses HTTP(S) and stays within safe targets.

    By default only loopback hosts (``127.0.0.0/8``, ``localhost``, ``::1``) and
    RFC1918 private IPv4 ranges are allowed so misconfigured URLs cannot send live
    attack payloads to production or link-local metadata endpoints. Pass
    ``allow_remote=True`` to explicitly opt in to remote/DNS targets.
    """
    cleaned = str(url or "").strip()
    if not cleaned:
        raise UnsafeTargetURLError(f"{label} URL must not be empty")
    parsed = urllib.parse.urlsplit(cleaned)
    scheme = parsed.scheme.lower()
    if scheme not in _ALLOWED_SCHEMES:
        raise UnsafeTargetURLError(
            f"{label} URL {cleaned!r} must use http or https (got {parsed.scheme!r})"
        )
    hostname = parsed.hostname
    if not hostname:
        raise UnsafeTargetURLError(f"{label} URL {cleaned!r} is missing a host")

    host = hostname.lower().rstrip(".")
    ip_str = host.split("%", 1)[0]
    parsed_ip: ipaddress.IPv4Address | ipaddress.IPv6Address | None = None
    try:
        parsed_ip = ipaddress.ip_address(ip_str)
    except ValueError:
        parsed_ip = None

    if parsed_ip is not None:
        if isinstance(parsed_ip, ipaddress.IPv6Address) and parsed_ip.ipv4_mapped is not None:
            parsed_ip = parsed_ip.ipv4_mapped
        if (
            parsed_ip.is_link_local
            or parsed_ip.is_unspecified
            or str(parsed_ip).lower() == "fd00:ec2::254"
        ):
            raise UnsafeTargetURLError(
                f"{label} URL {cleaned!r} targets disallowed link-local/metadata/unspecified address {str(parsed_ip)!r}"
            )

    if allow_remote:
        return cleaned

    if host == "localhost" or host.endswith(".localhost"):
        return cleaned
    if parsed_ip is None:
        raise UnsafeTargetURLError(
            f"{label} URL {cleaned!r} targets non-local host {hostname!r}; only loopback "
            "or RFC1918 private addresses are allowed unless allow_remote=True"
        )

    if parsed_ip.is_loopback:
        return cleaned
    if isinstance(parsed_ip, ipaddress.IPv4Address) and any(
        parsed_ip in net for net in _RFC1918_NETWORKS
    ):
        return cleaned

    raise UnsafeTargetURLError(
        f"{label} URL {cleaned!r} targets disallowed address {str(parsed_ip)!r}; only http/https "
        "loopback or RFC1918 private addresses are allowed unless allow_remote=True"
    )


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Disable automatic HTTP redirects so 3xx responses return untouched."""

    def redirect_request(
        self,
        req: urllib.request.Request,
        fp: Any,
        code: int,
        msg: str,
        headers: Any,
        newurl: str,
    ) -> urllib.request.Request | None:
        _ = (req, fp, code, msg, headers, newurl)
        return None


def _normalize_entry_point(path: str) -> str:
    """Normalize an HTTP path for deterministic comparison."""
    cleaned = path.strip()
    if len(cleaned) > 1:
        cleaned = cleaned.rstrip("/")
    return cleaned


def _entry_point_prefix_match(probe_path: str, hypothesis_path: str) -> bool:
    """Return True when two concrete non-root paths match by path-segment prefix."""
    p = _normalize_entry_point(probe_path)
    h = _normalize_entry_point(hypothesis_path)
    if not p or not h or p == "/" or h == "/":
        return False
    return h.startswith(p + "/") or p.startswith(h + "/")


@dataclass(frozen=True)
class WafBackendCriteria:
    """Pluggable WAF block and rule-ID extraction criteria declared by a probe profile (S2-5)."""

    backend: str = "generic"
    blocked_status: tuple[int, ...] = DEFAULT_BLOCKED_STATUS
    block_markers: tuple[str, ...] = ()
    block_headers: dict[str, str] = field(default_factory=dict)
    rule_id_headers: tuple[str, ...] = ()
    rule_id_patterns: tuple[str, ...] = ()
    rule_id_prefix: str = ""
    require_marker_or_header: bool = False


WAF_BACKEND_PRESETS: dict[str, WafBackendCriteria] = {
    "generic": WafBackendCriteria(
        backend="generic",
        blocked_status=DEFAULT_BLOCKED_STATUS,
        block_markers=(),
        block_headers={},
        rule_id_headers=("x-waf-rule-id",),
        rule_id_patterns=(DEFAULT_EVENT_PATTERN,),
        rule_id_prefix="event",
        require_marker_or_header=False,
    ),
    "safeline": WafBackendCriteria(
        backend="safeline",
        blocked_status=(403, 406, 302),
        block_markers=("safeline", "slg-title", "slg-box"),
        block_headers={"x-safeline-event-id": ""},
        rule_id_headers=("x-safeline-event-id",),
        rule_id_patterns=(r"event_id:\s*([a-f0-9]{8,})",),
        rule_id_prefix="safeline",
        require_marker_or_header=False,
    ),
    "crs": WafBackendCriteria(
        backend="crs",
        blocked_status=(403, 406),
        block_markers=("403 forbidden", "modsecurity", "coraza"),
        block_headers={
            "x-crs-blocked": "",
            "x-coraza-blocked": "",
            "x-modsecurity-blocked": "",
            "x-waf-action": "block",
        },
        rule_id_headers=(
            "x-crs-rule-id",
            "x-coraza-rule-id",
            "x-modsecurity-rule-id",
            "x-waf-rule-id",
        ),
        rule_id_patterns=(
            r'\[id\s+"([0-9]{4,8})"\]',
            r'(?:rule[_\s-]?id|ModSecurity\s+id)[:=\s]+"?([A-Za-z0-9._-]+)"?',
        ),
        rule_id_prefix="crs",
        require_marker_or_header=False,
    ),
    "aws_waf": WafBackendCriteria(
        backend="aws_waf",
        blocked_status=(403,),
        block_markers=("request blocked", "aws waf"),
        block_headers={"x-amzn-waf-action": "block"},
        rule_id_headers=("x-amzn-waf-rule-id", "x-amzn-requestid"),
        rule_id_patterns=(r"Request ID:\s*([A-Za-z0-9_-]{8,})",),
        rule_id_prefix="aws_waf",
        require_marker_or_header=False,
    ),
    "cloudflare": WafBackendCriteria(
        backend="cloudflare",
        blocked_status=(403, 429),
        block_markers=(
            "attention required! | cloudflare",
            "cf-error-details",
            "sorry, you have been blocked",
        ),
        block_headers={"cf-mitigated": "challenge"},
        rule_id_headers=("cf-ray", "x-waf-rule-id"),
        rule_id_patterns=(r"Ray ID:\s*([a-f0-9-]{8,})",),
        rule_id_prefix="cloudflare",
        require_marker_or_header=False,
    ),
}
WAF_BACKEND_PRESETS["modsecurity"] = WAF_BACKEND_PRESETS["crs"]
WAF_BACKEND_PRESETS["coraza"] = WAF_BACKEND_PRESETS["crs"]


def normalize_matched_rule_ids(
    raw_ids: tuple[str, ...] | list[str],
    *,
    prefix: str = "",
) -> tuple[str, ...]:
    """Normalize extracted WAF rule/event identifiers across backends (CRS/SafeLine/cloud)."""
    norm_prefix = prefix.strip().lower().rstrip(":")
    result: list[str] = []
    seen: set[str] = set()
    for raw in raw_ids:
        for part in re.split(r"[,;\s]+", str(raw or "").strip()):
            token = part.strip().strip('"').strip("'")
            if not token:
                continue
            canonical = token if (":" in token or not norm_prefix) else f"{norm_prefix}:{token}"
            if canonical not in seen:
                seen.add(canonical)
                result.append(canonical)
    return tuple(result)


def resolve_waf_criteria(
    *,
    backend: str = "",
    raw: dict[str, Any] | None = None,
) -> WafBackendCriteria:
    """Resolve a ``WafBackendCriteria`` from a named preset plus explicit profile overrides."""
    cfg = dict(raw or {})
    backend_name = str(backend or cfg.get("backend") or "generic").strip().lower()
    base = WAF_BACKEND_PRESETS.get(backend_name, WAF_BACKEND_PRESETS["generic"])

    blocked_status = (
        tuple(int(v) for v in cfg["blocked_status"])
        if isinstance(cfg.get("blocked_status"), list)
        else base.blocked_status
    )
    block_markers = (
        tuple(str(v) for v in cfg["block_markers"] if str(v).strip())
        if isinstance(cfg.get("block_markers"), list)
        else base.block_markers
    )
    raw_headers = cfg.get("block_headers")
    block_headers = (
        {str(k).strip().lower(): str(v).strip() for k, v in raw_headers.items() if str(k).strip()}
        if isinstance(raw_headers, dict)
        else dict(base.block_headers)
    )
    rule_id_headers = (
        tuple(str(v).strip().lower() for v in cfg["rule_id_headers"] if str(v).strip())
        if isinstance(cfg.get("rule_id_headers"), list)
        else base.rule_id_headers
    )
    rule_id_patterns = (
        tuple(str(v) for v in cfg["rule_id_patterns"] if str(v).strip())
        if isinstance(cfg.get("rule_id_patterns"), list)
        else base.rule_id_patterns
    )
    if cfg.get("event_id_pattern") and str(cfg["event_id_pattern"]) not in rule_id_patterns:
        rule_id_patterns = (*rule_id_patterns, str(cfg["event_id_pattern"]))

    rule_id_prefix = (
        str(cfg["rule_id_prefix"]).strip().lower()
        if "rule_id_prefix" in cfg and cfg["rule_id_prefix"] is not None
        else (base.rule_id_prefix if backend_name in WAF_BACKEND_PRESETS else backend_name or "event")
    )
    require_marker_or_header = (
        bool(cfg["require_marker_or_header"])
        if "require_marker_or_header" in cfg
        else base.require_marker_or_header
    )
    return WafBackendCriteria(
        backend=backend_name or base.backend,
        blocked_status=blocked_status,
        block_markers=block_markers,
        block_headers=block_headers,
        rule_id_headers=rule_id_headers,
        rule_id_patterns=rule_id_patterns,
        rule_id_prefix=rule_id_prefix,
        require_marker_or_header=require_marker_or_header,
    )


@dataclass(frozen=True)
class LiveProbe:
    """One replayable request against the live lab target."""

    probe_id: str
    vuln_type: str
    entry_point: str
    method: str = "GET"
    params: dict[str, str] = field(default_factory=dict)
    headers: dict[str, str] = field(default_factory=dict)
    body: str | None = None
    blocked_status: tuple[int, ...] = DEFAULT_BLOCKED_STATUS
    block_markers: tuple[str, ...] = ()
    event_id_pattern: str = DEFAULT_EVENT_PATTERN
    sink: dict[str, Any] = field(default_factory=dict)
    description: str = ""
    wildcard: bool = False

    @property
    def is_wildcard(self) -> bool:
        """Return whether this probe explicitly opts into cross-endpoint matching."""
        return self.wildcard or self.entry_point.strip() in ("*", "/*")

    def with_overrides(
        self,
        payload: str | None = None,
        entry_point: str | None = None,
        headers: dict[str, str] | None = None,
        *,
        method: str | None = None,
        params: dict[str, str] | None = None,
        body: str | None = None,
        sink: dict[str, Any] | None = None,
    ) -> LiveProbe:
        """Return a copy of this probe with replay overrides applied."""
        merged_params = dict(self.params)
        if params:
            merged_params.update({str(k): str(v) for k, v in params.items()})
        effective_body = body if body is not None else self.body
        if payload is not None:
            if "q" in merged_params:
                merged_params["q"] = payload
            elif len(merged_params) == 1:
                only_key = next(iter(merged_params))
                merged_params[only_key] = payload
            elif not merged_params and effective_body is not None and body is None:
                effective_body = payload
            else:
                merged_params["payload"] = payload
        effective_method = method.strip().upper() if method and method.strip() else self.method
        return LiveProbe(
            probe_id=self.probe_id,
            vuln_type=self.vuln_type,
            entry_point=entry_point or self.entry_point,
            method=effective_method,
            params=merged_params,
            headers={**self.headers, **(headers or {})},
            body=effective_body,
            blocked_status=self.blocked_status,
            block_markers=self.block_markers,
            event_id_pattern=self.event_id_pattern,
            sink=dict(sink) if sink is not None else dict(self.sink),
            description=self.description,
            wildcard=self.wildcard,
        )


@dataclass(frozen=True)
class LiveProbeProfile:
    """Probe profile describing the live lab endpoints and payloads."""

    profile_id: str
    waf_base_url: str
    direct_base_url: str
    waf_host_header: str = ""
    timeout: int = 15
    probes: tuple[LiveProbe, ...] = ()
    default_blocked_status: tuple[int, ...] = DEFAULT_BLOCKED_STATUS
    default_block_markers: tuple[str, ...] = ()
    default_event_id_pattern: str = DEFAULT_EVENT_PATTERN
    allow_synthesis: bool = False
    max_synthesized_probes: int = DEFAULT_MAX_SYNTHESIZED_PROBES
    waf_criteria: WafBackendCriteria | None = None
    secret_values: tuple[str, ...] = ()

    def with_waf_criteria(self, criteria: WafBackendCriteria) -> LiveProbeProfile:
        """Return a copy of this profile bound to ``criteria`` across all probes (S2-5)."""
        rebound_probes = tuple(
            LiveProbe(
                probe_id=p.probe_id,
                vuln_type=p.vuln_type,
                entry_point=p.entry_point,
                method=p.method,
                params=dict(p.params),
                headers=dict(p.headers),
                body=p.body,
                blocked_status=criteria.blocked_status,
                block_markers=criteria.block_markers,
                event_id_pattern=(
                    criteria.rule_id_patterns[0]
                    if criteria.rule_id_patterns
                    else p.event_id_pattern
                ),
                sink=dict(p.sink),
                description=p.description,
                wildcard=p.wildcard,
            )
            for p in self.probes
        )
        return LiveProbeProfile(
            profile_id=self.profile_id,
            waf_base_url=self.waf_base_url,
            direct_base_url=self.direct_base_url,
            waf_host_header=self.waf_host_header,
            timeout=self.timeout,
            probes=rebound_probes,
            default_blocked_status=criteria.blocked_status,
            default_block_markers=criteria.block_markers,
            default_event_id_pattern=(
                criteria.rule_id_patterns[0]
                if criteria.rule_id_patterns
                else self.default_event_id_pattern
            ),
            allow_synthesis=self.allow_synthesis,
            max_synthesized_probes=self.max_synthesized_probes,
            waf_criteria=criteria,
            secret_values=self.secret_values,
        )

    def effective_waf_defaults(self) -> tuple[tuple[int, ...], tuple[str, ...], str]:
        """Return default ``(blocked_status, block_markers, event_id_pattern)`` for synthesized probes."""
        blocked_status = self.default_blocked_status or DEFAULT_BLOCKED_STATUS
        if self.default_block_markers:
            block_markers = self.default_block_markers
        else:
            collected_markers: list[str] = []
            for probe in self.probes:
                collected_markers.extend(probe.block_markers)
            block_markers = tuple(dict.fromkeys(m for m in collected_markers if m))

        event_pattern = self.default_event_id_pattern or DEFAULT_EVENT_PATTERN
        if event_pattern == DEFAULT_EVENT_PATTERN:
            for probe in self.probes:
                if probe.event_id_pattern and probe.event_id_pattern != DEFAULT_EVENT_PATTERN:
                    event_pattern = probe.event_id_pattern
                    break
        return blocked_status, block_markers, event_pattern

    def select(self, hypothesis: ExploitHypothesis | None) -> LiveProbe | None:
        """Pick the probe matching a hypothesis without cross-endpoint misattribution.

        Matches concrete probes by exact entry point or path-segment prefix first
        (requiring compatible ``vuln_type`` when specified). Only explicit wildcard
        probes (``wildcard=True`` or ``entry_point`` in ``("*", "/*")``) may
        match purely by ``vuln_type`` across paths. Otherwise ``None`` is returned.
        """
        if not self.probes or hypothesis is None:
            return None
        entry_point = hypothesis.entry_point.strip()
        vuln_type = normalize_vuln_type(hypothesis.vuln_type)

        def _vuln_compatible(probe: LiveProbe) -> bool:
            probe_vuln = normalize_vuln_type(probe.vuln_type)
            if vuln_type == VulnType.UNKNOWN.value or probe_vuln == VulnType.UNKNOWN.value:
                return True
            return probe_vuln == vuln_type

        if entry_point:
            norm_hyp = _normalize_entry_point(entry_point)
            for probe in self.probes:
                if (
                    not probe.is_wildcard
                    and _normalize_entry_point(probe.entry_point) == norm_hyp
                    and _vuln_compatible(probe)
                ):
                    return probe
            for probe in self.probes:
                if (
                    not probe.is_wildcard
                    and _entry_point_prefix_match(probe.entry_point, entry_point)
                    and _vuln_compatible(probe)
                ):
                    return probe

        if vuln_type != VulnType.UNKNOWN.value:
            for probe in self.probes:
                if probe.is_wildcard and normalize_vuln_type(probe.vuln_type) == vuln_type:
                    return probe
        return None


@dataclass(frozen=True)
class ProbeResponse:
    """Outcome of a single HTTP request issued by the sandbox."""

    url: str
    status: int
    body: str
    headers: dict[str, str] = field(default_factory=dict)
    error: str = ""

    @property
    def ok(self) -> bool:
        """Return whether the request completed with an HTTP status and no transport error."""
        return not self.error and self.status > 0


_SECRET_PLACEHOLDER_RE = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}")


def _interpolate_secret_placeholders(
    text: str,
    secrets: Mapping[str, str],
    probe_id: str,
) -> tuple[str, tuple[str, ...]]:
    """Resolve the secret placeholders of a probe text against the secrets.

    A probe file is committed to the repository and therefore may only name
    the variables it needs. The values are resolved from the workspace
    .env.local (or the process environment) when the profile is loaded.

    Args:
        text: The raw text of a probe parameter, header or body.
        secrets: The available secret values, keyed by variable name.
        probe_id: The identifier of the probe, used in error messages.

    Returns:
        The interpolated text and the names of the variables that were used.
    """
    used: list[str] = []

    def _replace(match: re.Match[str]) -> str:
        name = match.group(1)
        value = secrets.get(name)
        if not value:
            raise ValueError(
                f"probe {probe_id!r} references the secret {name!r}, which is not available "
                "in the workspace environment"
            )
        used.append(name)
        return str(value)

    return _SECRET_PLACEHOLDER_RE.sub(_replace, text), tuple(used)


def load_probe_profile(
    path: str | Path,
    *,
    allow_remote: bool = False,
    secrets: Mapping[str, str] | None = None,
) -> LiveProbeProfile:
    """Load and validate a probe profile from a JSON file.

    Secret placeholders inside the parameters, headers and body of a probe
    are resolved from the secrets mapping. The resolved values are recorded
    in LiveProbeProfile.secret_values so the sandbox can mask them from
    every evidence artefact.
    """
    raw = json.loads(Path(path).read_text(encoding="utf-8"))
    waf = raw.get("waf") or {}
    direct = raw.get("direct") or {}
    waf_base_url = validate_target_url(
        str(waf.get("base_url") or ""),
        allow_remote=allow_remote,
        label="waf.base_url",
    )
    direct_base_url = validate_target_url(
        str(direct.get("base_url") or ""),
        allow_remote=allow_remote,
        label="direct.base_url",
    )
    secret_map = {str(key): str(value) for key, value in (secrets or {}).items()}
    used_names: list[str] = []
    probes: list[LiveProbe] = []
    for item in raw.get("probes", []):
        probe_id = str(item.get("probe_id") or f"probe-{len(probes) + 1}")
        params: dict[str, str] = {}
        for key, value in (item.get("params") or {}).items():
            text, names = _interpolate_secret_placeholders(str(value), secret_map, probe_id)
            params[str(key)] = text
            used_names.extend(names)
        headers: dict[str, str] = {}
        for key, value in (item.get("headers") or {}).items():
            text, names = _interpolate_secret_placeholders(str(value), secret_map, probe_id)
            headers[str(key)] = text
            used_names.extend(names)
        body: str | None = None
        if item.get("body") is not None:
            text, names = _interpolate_secret_placeholders(str(item["body"]), secret_map, probe_id)
            body = text
            used_names.extend(names)
        probes.append(
            LiveProbe(
                probe_id=probe_id,
                vuln_type=str(item.get("vuln_type") or "unknown"),
                entry_point=str(item.get("entry_point") or "/"),
                method=str(item.get("method") or "GET").upper(),
                params=params,
                headers=headers,
                body=body,
                blocked_status=tuple(
                    int(v) for v in item.get("blocked_status", DEFAULT_BLOCKED_STATUS)
                ),
                block_markers=tuple(str(v) for v in item.get("block_markers", [])),
                event_id_pattern=str(item.get("event_id_pattern") or DEFAULT_EVENT_PATTERN),
                sink=dict(item.get("sink") or {}),
                description=str(item.get("description") or ""),
                wildcard=bool(item.get("wildcard", False)),
            )
        )
    secret_values = tuple(
        dict.fromkeys(secret_map[name] for name in used_names if name in secret_map)
    )
    waf_blocked = waf.get("blocked_status") if "blocked_status" in waf else raw.get("blocked_status")
    default_blocked_status = (
        tuple(int(v) for v in waf_blocked) if isinstance(waf_blocked, list) else DEFAULT_BLOCKED_STATUS
    )
    waf_markers = waf.get("block_markers") if "block_markers" in waf else raw.get("block_markers")
    default_block_markers = (
        tuple(str(v) for v in waf_markers) if isinstance(waf_markers, list) else ()
    )
    default_event_pattern = str(
        waf.get("event_id_pattern") or raw.get("event_id_pattern") or DEFAULT_EVENT_PATTERN
    )
    _waf_criteria_keys = (
        "backend",
        "block_headers",
        "rule_id_headers",
        "rule_id_patterns",
        "rule_id_prefix",
        "require_marker_or_header",
    )
    has_explicit_criteria = any(k in waf for k in _waf_criteria_keys)
    waf_criteria = resolve_waf_criteria(raw=waf) if has_explicit_criteria else None
    if waf_criteria is not None:
        if "blocked_status" not in waf and "blocked_status" not in raw:
            default_blocked_status = waf_criteria.blocked_status
        if "block_markers" not in waf and "block_markers" not in raw:
            default_block_markers = waf_criteria.block_markers
        if "event_id_pattern" not in waf and "event_id_pattern" not in raw and waf_criteria.rule_id_patterns:
            default_event_pattern = waf_criteria.rule_id_patterns[0]

    max_synth_raw = raw.get("max_synthesized_probes", DEFAULT_MAX_SYNTHESIZED_PROBES)
    max_synthesized_probes = max(
        0,
        int(DEFAULT_MAX_SYNTHESIZED_PROBES if max_synth_raw is None else max_synth_raw),
    )
    return LiveProbeProfile(
        profile_id=str(raw.get("profile_id") or Path(path).stem),
        waf_base_url=waf_base_url,
        direct_base_url=direct_base_url,
        waf_host_header=str(waf.get("host_header") or ""),
        timeout=int(raw.get("timeout") or 15),
        probes=tuple(probes),
        default_blocked_status=default_blocked_status,
        default_block_markers=default_block_markers,
        default_event_id_pattern=default_event_pattern,
        allow_synthesis=bool(raw.get("allow_synthesis", False)),
        max_synthesized_probes=max_synthesized_probes,
        waf_criteria=waf_criteria,
        secret_values=secret_values,
    )


@dataclass(frozen=True)
class ProbeSynthesisResult:
    """Result of deterministic controlled probe synthesis for an unmatched chain."""

    probe: LiveProbe | None
    reason: str = ""
    details: dict[str, Any] = field(default_factory=dict)


def _normalize_carrier_name(raw: str) -> str:
    cleaned = raw.strip().lower()
    if cleaned in ("params", "param", "query"):
        return "query"
    if cleaned in ("cookies", "cookie"):
        return "cookie"
    if cleaned in ("headers", "header"):
        return "header"
    if cleaned in ("body", "form", "xml"):
        return "body"
    if cleaned == "json":
        return "json"
    if cleaned == "path":
        return "path"
    return cleaned


def _parse_param_hints(hints: tuple[str, ...]) -> list[tuple[str, str]]:
    parsed: list[tuple[str, str]] = []
    for raw in hints:
        text = str(raw or "").strip()
        if not text:
            continue
        if ":" in text:
            prefix, name = text.split(":", 1)
            prefix_clean = prefix.strip().lower()
            name_clean = name.strip()
            if name_clean:
                parsed.append((prefix_clean, name_clean))
        else:
            parsed.append(("param", text))
    return parsed


def _resolve_carrier_and_param(
    hints: list[tuple[str, str]],
    overrides: dict[str, Any],
    template: dict[str, Any] | None,
) -> tuple[str, str]:
    concrete_carriers = ("query", "body", "json", "header", "path", "cookie")
    raw_carrier = str(overrides.get("carrier") or "").strip()
    if raw_carrier:
        carrier = _normalize_carrier_name(raw_carrier)
    elif isinstance(overrides.get("json"), dict):
        carrier = "json"
    elif overrides.get("body") is not None:
        carrier = "body"
    elif overrides.get("cookies"):
        carrier = "cookie"
    else:
        carrier = ""
        for prefix, _name in hints:
            norm_prefix = _normalize_carrier_name(prefix) if prefix != "param" else ""
            if norm_prefix in concrete_carriers:
                carrier = norm_prefix
                break
        if not carrier:
            carrier = str((template or {}).get("carrier") or "query")

    explicit_param = str(overrides.get("param") or overrides.get("parameter") or "").strip()
    if explicit_param:
        param_name = explicit_param
    else:
        param_name = ""
        for prefix, name in hints:
            norm_prefix = _normalize_carrier_name(prefix) if prefix != "param" else "param"
            if norm_prefix in (carrier, "param"):
                param_name = name
                break
        if not param_name and hints:
            param_name = hints[0][1]
        if not param_name:
            param_name = str((template or {}).get("param") or "payload")
    return carrier, param_name


def _resolve_synthesis_method(
    allowed_methods: tuple[str, ...],
    carrier: str,
    overrides: dict[str, Any],
) -> tuple[str, str, dict[str, Any]]:
    allowed = tuple(dict.fromkeys(m.strip().upper() for m in allowed_methods if m.strip()))
    override_method = str(overrides.get("method") or overrides.get("http_method") or "").strip().upper()
    if override_method:
        method = override_method
    elif allowed:
        preferred = "POST" if carrier in ("body", "json") else "GET"
        if preferred in allowed:
            method = preferred
        else:
            safe_allowed = [m for m in allowed if m in SAFE_SYNTHESIS_METHODS]
            method = safe_allowed[0] if safe_allowed else allowed[0]
    else:
        method = "POST" if carrier in ("body", "json") else "GET"

    if method not in SAFE_SYNTHESIS_METHODS:
        return "", "unsafe_method_for_synthesis", {"method": method}
    if allowed and method not in allowed:
        return "", "method_not_allowed", {"method": method, "allowed_methods": list(allowed)}
    return method, "", {}


def _substitute_path_params(
    path_template: str,
    *,
    carrier: str,
    param_name: str,
    encoded_payload: str,
    canonical_vuln: str,
    overrides: dict[str, Any],
) -> tuple[str, bool]:
    matches = list(_STRICT_PATH_PLACEHOLDER_RE.finditer(path_template))
    if not matches:
        return path_template, False

    names: list[str] = []
    for match in matches:
        name = match.group(1) or match.group(3) or match.group(4) or ""
        if name:
            names.append(name)

    raw_path_params = overrides.get("path_params")
    override_path_params: dict[str, Any] = (
        raw_path_params if isinstance(raw_path_params, dict) else {}
    )
    payload_injected = False

    def _replace(match: re.Match[str]) -> str:
        nonlocal payload_injected
        name = match.group(1) or match.group(3) or match.group(4) or ""
        if carrier == "path" and (name == param_name or len(names) == 1):
            payload_injected = True
            if canonical_vuln == VulnType.PATH_TRAVERSAL.value:
                return encoded_payload
            return urllib.parse.quote(encoded_payload, safe="")
        if name in override_path_params:
            return urllib.parse.quote(str(override_path_params[name]), safe="")
        return "1"

    return _STRICT_PATH_PLACEHOLDER_RE.sub(_replace, path_template), payload_injected


def _has_header_ci(headers: dict[str, str], target_key: str) -> bool:
    lowered = target_key.lower()
    return any(key.lower() == lowered for key in headers)


def _merge_cookie_header(
    existing: str,
    cookies_override: Any,
    extra_pair: tuple[str, str] | None = None,
) -> str:
    pairs: dict[str, str] = {}
    if existing.strip():
        for chunk in existing.split(";"):
            part = chunk.strip()
            if "=" in part:
                k, v = part.split("=", 1)
                pairs[k.strip()] = v.strip()
    if isinstance(cookies_override, dict):
        for k, v in cookies_override.items():
            pairs[str(k).strip()] = str(v)
    elif isinstance(cookies_override, str) and cookies_override.strip():
        for chunk in cookies_override.split(";"):
            part = chunk.strip()
            if "=" in part:
                k, v = part.split("=", 1)
                pairs[k.strip()] = v.strip()
    if extra_pair is not None:
        pairs[extra_pair[0]] = extra_pair[1]
    return "; ".join(f"{k}={v}" for k, v in pairs.items() if k)


def _resolve_sink_predicate(
    context: VerificationContext,
    template: dict[str, Any] | None,
    overrides: dict[str, Any],
    raw_payload: str,
    encoded_payload: str,
) -> dict[str, Any]:
    override_sink = overrides.get("sink")
    if isinstance(override_sink, dict) and str(override_sink.get("type") or "") in _VALID_SINK_TYPES:
        return dict(override_sink)
    indicator = context.sink.expected_indicator.strip()
    if indicator and indicator != "sink_execution_canary":
        return {"type": "body_regex", "value": re.escape(indicator)}
    if template is not None and isinstance(template.get("sink"), dict):
        return dict(template["sink"])
    if SYNTHESIS_CANARY_TOKEN in raw_payload or SYNTHESIS_CANARY_TOKEN in encoded_payload:
        return {"type": "body_regex", "value": re.escape(SYNTHESIS_CANARY_TOKEN)}
    return {}


def synthesize_live_probe(
    *,
    context: VerificationContext,
    profile: LiveProbeProfile,
    hypothesis: ExploitHypothesis | None = None,
    overrides: dict[str, Any] | None = None,
) -> ProbeSynthesisResult:
    """Synthesize a controlled, non-destructive ``LiveProbe`` from ``VerificationContext``."""
    eff_overrides = dict(overrides or {})
    raw_entry = str(
        eff_overrides.get("entry_point")
        or context.entry.external_path
        or (hypothesis.entry_point if hypothesis is not None else "")
        or context.entry.backend_path
        or ""
    ).strip()
    entry_err = _validate_entry_path(raw_entry)
    if entry_err is not None:
        return ProbeSynthesisResult(
            probe=None,
            reason="invalid_entry_point",
            details={"entry_point": raw_entry, "detail": entry_err},
        )

    raw_vuln = str(
        eff_overrides.get("vuln_type")
        or (hypothesis.vuln_type if hypothesis is not None else "")
        or context.sink.vuln_type
        or ""
    ).strip()
    canonical_vuln = normalize_vuln_type(raw_vuln)
    template = _SYNTHESIS_TEMPLATES.get(canonical_vuln)

    override_payload = (
        str(eff_overrides.get("payload") or "") if "payload" in eff_overrides else ""
    )
    hyp_payload = str(hypothesis.minimal_payload or "") if hypothesis is not None else ""
    template_payload = str(template.get("payload") or "") if template is not None else ""
    is_generic_sqli_hyp = hyp_payload == '{"id":"1\\u0027 OR 1=1--"}'
    raw_payload = override_payload or ("" if is_generic_sqli_hyp else hyp_payload) or template_payload
    if not raw_payload and is_generic_sqli_hyp:
        raw_payload = hyp_payload
    if not raw_payload:
        return ProbeSynthesisResult(
            probe=None,
            reason="unsupported_vuln_type_for_synthesis",
            details={"vuln_type": raw_vuln or canonical_vuln},
        )

    destructive_reason = is_destructive_payload(raw_payload) or _check_overrides_destructive(
        eff_overrides
    )
    if destructive_reason is not None:
        return ProbeSynthesisResult(
            probe=None,
            reason="destructive_payload_rejected",
            details={"detail": destructive_reason},
        )

    hints = _parse_param_hints(context.entry.parameter_hints)
    carrier, param_name = _resolve_carrier_and_param(hints, eff_overrides, template)
    if (
        not override_payload
        and (not hyp_payload or hyp_payload == template_payload or is_generic_sqli_hyp)
        and canonical_vuln == VulnType.SQLI.value
        and (
            carrier == "body"
            or any(tok in raw_entry.lower() for tok in ("login", "signin", "auth"))
        )
    ):
        raw_payload = "' OR '1'='1'--"
        destructive_reason = is_destructive_payload(raw_payload)
        if destructive_reason is not None:
            return ProbeSynthesisResult(
                probe=None,
                reason="destructive_payload_rejected",
                details={"detail": destructive_reason},
            )
    method, method_err, method_details = _resolve_synthesis_method(
        context.entry.allowed_methods,
        carrier,
        eff_overrides,
    )
    if method_err:
        return ProbeSynthesisResult(probe=None, reason=method_err, details=method_details)

    raw_body = eff_overrides.get("body")
    is_xml = (
        canonical_vuln == VulnType.XXE.value
        or (template is not None and template.get("content_type") == "application/xml")
    )
    is_form_body = carrier == "body" and (isinstance(raw_body, dict) or not is_xml)
    transport_url_encodes = (
        carrier == "query"
        or is_form_body
        or (carrier == "path" and canonical_vuln != VulnType.PATH_TRAVERSAL.value)
        or carrier not in {"json", "body", "header", "cookie", "path"}
    )

    encoding = str(eff_overrides.get("encoding") or "").strip().lower()
    encoded_payload = (
        _apply_payload_encoding(raw_payload, encoding, transport_url_encodes=transport_url_encodes)
        if encoding
        else raw_payload
    )

    path_only, _sep, raw_query = raw_entry.partition("?")
    final_entry_point, path_payload_injected = _substitute_path_params(
        path_only,
        carrier=carrier,
        param_name=param_name,
        encoded_payload=encoded_payload,
        canonical_vuln=canonical_vuln,
        overrides=eff_overrides,
    )
    if carrier == "path" and not path_payload_injected:
        return ProbeSynthesisResult(
            probe=None,
            reason="no_matching_path_placeholder",
            details={"entry_point": path_only, "param": param_name},
        )
    final_entry_err = _validate_entry_path(final_entry_point)
    if final_entry_err is not None:
        return ProbeSynthesisResult(
            probe=None,
            reason="invalid_entry_point",
            details={"entry_point": final_entry_point, "detail": final_entry_err},
        )

    raw_headers = eff_overrides.get("headers")
    headers: dict[str, str] = (
        {str(k): str(v) for k, v in raw_headers.items()}
        if isinstance(raw_headers, dict)
        else {}
    )
    params: dict[str, str] = {}
    if raw_query:
        for k, v in urllib.parse.parse_qsl(raw_query, keep_blank_values=True):
            params[k] = v
    raw_params = eff_overrides.get("params")
    if isinstance(raw_params, dict) and carrier != "body":
        for k, v in raw_params.items():
            params[str(k)] = str(v)

    body: str | None = None
    injected_payload = encoded_payload
    sibling_fields = [
        name
        for prefix, name in hints
        if _normalize_carrier_name(prefix) == carrier and name and name != param_name
    ]
    if carrier == "query":
        params[param_name] = encoded_payload
    elif carrier == "json":
        json_payload: dict[str, Any] = (
            dict(eff_overrides["json"]) if isinstance(eff_overrides.get("json"), dict) else {}
        )
        for field_name in sibling_fields:
            json_payload.setdefault(field_name, "wallfacer_probe")
        if encoding == "unicode":
            marker = f"__WF_UNI_{id(json_payload)}__"
            json_payload[param_name] = marker
            raw_json_str = json.dumps(raw_payload)
            escaped_json_str = (
                '"'
                + raw_json_str[1:-1].replace('\\"', "\\u0022").replace("'", "\\u0027")
                + '"'
            )
            body = json.dumps(json_payload).replace(json.dumps(marker), escaped_json_str, 1)
        else:
            json_payload[param_name] = encoded_payload
            body = json.dumps(json_payload)
        if not _has_header_ci(headers, "Content-Type"):
            headers["Content-Type"] = "application/json"
    elif carrier == "body":
        if isinstance(raw_body, dict):
            form_data = {str(k): str(v) for k, v in raw_body.items()}
            for field_name in sibling_fields:
                form_data.setdefault(field_name, "wallfacer_probe")
            form_data[param_name] = encoded_payload
            body = urllib.parse.urlencode(form_data)
            if not _has_header_ci(headers, "Content-Type"):
                headers["Content-Type"] = "application/x-www-form-urlencoded"
        elif is_xml:
            if isinstance(raw_body, str) and raw_body and "payload" not in eff_overrides:
                body = raw_body
                injected_payload = body
            else:
                body = encoded_payload
            if not _has_header_ci(headers, "Content-Type"):
                headers["Content-Type"] = "application/xml"
        elif isinstance(raw_body, str) and raw_body and "payload" not in eff_overrides:
            body = raw_body
            injected_payload = body
            if not _has_header_ci(headers, "Content-Type"):
                headers["Content-Type"] = "application/x-www-form-urlencoded"
        else:
            form_data = (
                {str(k): str(v) for k, v in raw_params.items()}
                if isinstance(raw_params, dict)
                else {}
            )
            for field_name in sibling_fields:
                form_data.setdefault(field_name, "wallfacer_probe")
            form_data[param_name] = encoded_payload
            body = urllib.parse.urlencode(form_data)
            if not _has_header_ci(headers, "Content-Type"):
                headers["Content-Type"] = "application/x-www-form-urlencoded"
    elif carrier == "header":
        headers[param_name] = encoded_payload
    elif carrier == "cookie":
        existing_cookie = ""
        for k in list(headers):
            if k.lower() == "cookie":
                existing_cookie = headers.pop(k)
        headers["Cookie"] = _merge_cookie_header(
            existing_cookie,
            eff_overrides.get("cookies"),
            extra_pair=(param_name, encoded_payload),
        )
    elif carrier != "path":
        params[param_name] = encoded_payload

    if eff_overrides.get("cookies") and carrier != "cookie":
        existing_cookie = ""
        for k in list(headers):
            if k.lower() == "cookie":
                existing_cookie = headers.pop(k)
        merged_cookie = _merge_cookie_header(existing_cookie, eff_overrides.get("cookies"))
        if merged_cookie:
            headers["Cookie"] = merged_cookie

    bad_header = _validate_headers(headers)
    if bad_header is not None:
        return ProbeSynthesisResult(
            probe=None,
            reason="invalid_header_value",
            details={"header": bad_header},
        )

    if "sink" in eff_overrides and eff_overrides["sink"] is not None:
        raw_override_sink = eff_overrides["sink"]
        if not isinstance(raw_override_sink, dict) or _validate_sink_spec(raw_override_sink) is not None:
            return ProbeSynthesisResult(
                probe=None,
                reason="invalid_sink_predicate",
                details={"sink": raw_override_sink},
            )

    blocked_status, block_markers, event_pattern = profile.effective_waf_defaults()
    sink = _resolve_sink_predicate(context, template, eff_overrides, raw_payload, encoded_payload)
    vuln_label = canonical_vuln if canonical_vuln != VulnType.UNKNOWN.value else (raw_vuln or "unknown")
    slug = re.sub(r"[^a-z0-9]+", "-", vuln_label.lower()).strip("-") or "probe"
    digest_src = f"{context.chain_id}|{method}|{final_entry_point}|{param_name}|{carrier}".encode()
    probe_id = f"synth:{slug}:{hashlib.sha256(digest_src).hexdigest()[:8]}"

    probe = LiveProbe(
        probe_id=probe_id,
        vuln_type=vuln_label,
        entry_point=final_entry_point,
        method=method,
        params=params,
        headers=headers,
        body=body,
        blocked_status=blocked_status,
        block_markers=block_markers,
        event_id_pattern=event_pattern,
        sink=sink,
        description=(
            f"Synthesized controlled probe from VerificationContext "
            f"(carrier={carrier}, param={param_name}, vuln={vuln_label})"
        ),
    )
    return ProbeSynthesisResult(
        probe=probe,
        details={
            "carrier": carrier,
            "param": param_name,
            "method": method,
            "entry_point": final_entry_point,
            "vuln_type": vuln_label,
            "encoding": encoding,
            "injected_payload": injected_payload,
        },
    )


def _walk_path(payload: Any, path: str) -> Any:
    """Resolve a dotted path inside a decoded JSON payload."""
    current = payload
    if not path:
        return current
    for part in path.split("."):
        if isinstance(current, dict):
            current = current.get(part)
        elif isinstance(current, list) and part.isdigit():
            index = int(part)
            current = current[index] if index < len(current) else None
        else:
            return None
        if current is None:
            return None
    return current


def _validate_sink_spec(spec: Any) -> str | None:
    """Validate a probe sink predicate dictionary; return an error reason or ``None``."""
    if not isinstance(spec, dict) or not spec:
        return "sink predicate must be a non-empty dict"
    kind = str(spec.get("type") or "").strip()
    if kind not in _VALID_SINK_TYPES:
        return f"unsupported sink predicate type {kind!r}"
    if kind == "status_in":
        expected = spec.get("value")
        if isinstance(expected, list):
            if not expected or any(isinstance(v, bool) or not isinstance(v, int) for v in expected):
                return "status_in value list must contain integers"
            return None
        if isinstance(expected, bool) or not isinstance(expected, int):
            return "status_in value must be an int or list of ints"
        return None
    if kind == "body_regex":
        pattern = spec.get("value")
        if not isinstance(pattern, str) or not pattern:
            return "body_regex value must be a non-empty string"
        try:
            re.compile(pattern)
        except re.error as exc:
            return f"invalid body_regex pattern: {exc}"
        return None
    if kind == "json_min_items":
        threshold_raw = spec.get("value", 1)
        if isinstance(threshold_raw, bool):
            return "json_min_items threshold must be an integer >= 1"
        try:
            threshold = int(threshold_raw if threshold_raw is not None else 1)
        except (TypeError, ValueError):
            return "json_min_items threshold must be an integer >= 1"
        if threshold < 1:
            return "json_min_items threshold must be >= 1"
        return None
    # json_contains
    needle = spec.get("value")
    if needle is None or str(needle) == "":
        return "json_contains value must be non-empty"
    return None


def _redact_url(url: str, redactor: Redactor) -> str:
    """Redact credentials in URL userinfo, path, query values/keys, and fragment."""
    raw = str(url or "")
    if not raw:
        return raw
    try:
        parsed = urllib.parse.urlsplit(raw)
    except ValueError:
        return redactor.redact_text(raw)
    netloc = parsed.netloc
    if parsed.username is not None or parsed.password is not None:
        hostname = parsed.hostname or ""
        host_part = f"[{hostname}]" if ":" in hostname else hostname
        port_part = f":{parsed.port}" if parsed.port is not None else ""
        netloc = f"[REDACTED_SECRET]@{host_part}{port_part}"
    query = parsed.query
    if query:
        pairs = urllib.parse.parse_qsl(query, keep_blank_values=True)
        redacted_pairs: list[tuple[str, str]] = []
        for k, v in pairs:
            redacted_val = redactor.redact_mapping({k: v}).get(k, v)
            redacted_pairs.append((k, str(redacted_val)))
        query = urllib.parse.urlencode(redacted_pairs)
    path = redactor.redact_text(parsed.path)
    fragment = redactor.redact_text(parsed.fragment)
    return urllib.parse.urlunsplit((parsed.scheme, netloc, path, query, fragment))


def evaluate_sink(spec: dict[str, Any], response: ProbeResponse) -> tuple[bool, str]:
    """Evaluate the sink predicate of a probe against a response.

    Supported predicate types:

    ``json_min_items``
        the JSON value at ``path`` is a list with at least ``value`` items,
    ``json_contains``
        the JSON value at ``path`` contains ``value``,
    ``status_in``
        the HTTP status is one of ``value``,
    ``body_regex``
        the body matches the regular expression ``value``.
    """
    if not isinstance(spec, dict) or not spec:
        return False, "invalid sink predicate: empty or non-dict spec"
    kind = str(spec.get("type") or "status_in")
    try:
        if kind == "status_in":
            expected = spec.get("value")
            if isinstance(expected, list):
                if any(isinstance(v, bool) for v in expected):
                    return False, "invalid sink predicate: boolean status code"
                codes = [int(v) for v in expected]
            elif expected is None or isinstance(expected, bool):
                return False, "invalid sink predicate: invalid status_in value"
            else:
                codes = [int(expected)]
            matched = response.status in codes
            return matched, f"status={response.status} expected_one_of={codes}"
        if kind == "body_regex":
            pattern = str(spec.get("value") or "")
            if not pattern:
                return False, "invalid sink predicate: empty body_regex"
            matched = bool(re.search(pattern, response.body, re.DOTALL))
            return matched, f"body_regex={pattern!r} matched={matched}"
        try:
            payload = json.loads(response.body)
        except (json.JSONDecodeError, ValueError):
            return False, "response body is not valid JSON"
        path = str(spec.get("path") or "")
        value = _walk_path(payload, path)
        if kind == "json_min_items":
            if isinstance(value, list):
                count = len(value)
                raw_threshold = spec.get("value", 1)
                if isinstance(raw_threshold, bool):
                    return False, "invalid sink predicate: boolean threshold"
                threshold = int(raw_threshold if raw_threshold is not None else 1)
                return count >= threshold, f"items={count} threshold={threshold}"
            return False, f"value at {path!r} is not a list"
        if kind == "json_contains":
            needle = str(spec.get("value") or "")
            if isinstance(value, str):
                return needle in value, f"contains={needle in value}"
            if isinstance(value, list):
                return any(needle in str(item) for item in value), f"contains={needle!r}"
            return False, f"value at {path!r} is not a string or list"
        return False, f"unsupported sink predicate '{kind}'"
    except (re.error, ValueError, TypeError) as exc:
        return False, f"invalid sink predicate: {exc}"


class _ContextCompilerProtocol(Protocol):
    """Minimal structural protocol for compiling chain verification contexts."""

    def compile(
        self,
        store: GraphStore,
        chain: AttackChain,
        project_id: str | None = None,
    ) -> VerificationContext: ...


class _SecretRedactor(RegexRedactor):
    """Redactor that also masks the literal secret values injected into probes.

    The generic credential patterns cannot recognise an opaque signature such
    as a hex digest, so every value that was resolved from the workspace
    secret environment is masked literally.
    """

    def __init__(self, secret_values: Sequence[str] = ()) -> None:
        """Store the literal secret values that must never appear in evidence."""
        self._literals: tuple[str, ...] = tuple(
            dict.fromkeys(str(value) for value in secret_values if str(value))
        )

    def redact_text(self, text: str) -> str:
        """Mask the known credential patterns and every literal secret value."""
        redacted = super().redact_text(text)
        for literal in self._literals:
            if literal in redacted:
                redacted = redacted.replace(literal, "[REDACTED_SECRET]")
        return redacted


class LiveHttpSandbox:
    """Verification sandbox that replays probes against the live lab target."""

    SANDBOX_TIER: SandboxTier = SandboxTier.LAB
    SANDBOX_BACKEND: str = "live"
    SUPPORTED_STAGES: frozenset[KillChainStage] = frozenset(
        {KillChainStage.WAF_BYPASS, KillChainStage.INITIAL_ACCESS}
    )

    def __init__(
        self,
        store: GraphStore,
        project_id: str = "default",
        profile: LiveProbeProfile | None = None,
        *,
        allow_remote: bool = False,
        allow_synthesis: bool | None = None,
        max_synthesized_probes: int | None = None,
        context_compiler: _ContextCompilerProtocol | None = None,
        edr_observer: EdrObserver | None = None,
        auth_headers: dict[str, str] | None = None,
        secret_values: Sequence[str] | None = None,
    ) -> None:
        self._store = store
        self._project_id = project_id
        self._allow_remote = allow_remote
        if profile is not None:
            validate_target_url(
                profile.waf_base_url,
                allow_remote=allow_remote,
                label="waf.base_url",
            )
            validate_target_url(
                profile.direct_base_url,
                allow_remote=allow_remote,
                label="direct.base_url",
            )
        self._profile = profile
        self._allow_synthesis = (
            bool(allow_synthesis)
            if allow_synthesis is not None
            else (profile.allow_synthesis if profile is not None else False)
        )
        self._max_synthesized_probes = (
            max(0, int(max_synthesized_probes))
            if max_synthesized_probes is not None
            else (
                max(0, int(profile.max_synthesized_probes))
                if profile is not None
                else DEFAULT_MAX_SYNTHESIZED_PROBES
            )
        )
        self._context_compiler = context_compiler
        self._edr_observer = edr_observer
        self._auth_headers: dict[str, str] = {
            str(k).strip(): str(v) for k, v in (auth_headers or {}).items() if str(k).strip()
        }
        self._lock = threading.RLock()
        self._synthesized_probes_executed = 0
        effective_secrets = tuple(
            secret_values or (profile.secret_values if profile is not None else ())
        )
        self._redactor = _SecretRedactor(effective_secrets)

    @property
    def supported_stages(self) -> frozenset[KillChainStage]:
        """Return Kill Chain stages deterministically evaluable by this sandbox."""
        if self._edr_observer is not None:
            return self.SUPPORTED_STAGES | {KillChainStage.EDR_EVASION}
        return self.SUPPORTED_STAGES

    def _resolve_workload_edr_agent(self, chain: AttackChain) -> tuple[str, str] | None:
        """Resolve the EDR agent that monitors the workload hosting the chain sink.

        A runtime alert store usually serves several agents (other projects,
        other workloads on the same host), so the monitoring agent must be
        derived from the graph relation ``DEPLOYED_ON -> MONITORED_BY`` instead
        of from the blast radius, which may list unrelated agents and would
        attribute another workload's telemetry to this chain (or none at all).

        Candidate nodes are checked closest-to-sink first: ``target_node_id``,
        ``anchor_node_id``, then ``path_node_ids`` in reverse order (so a
        workload binding attached to the endpoint or service node is still
        honoured).
        """
        project_id = chain.project_id
        seen_candidates: set[str] = set()
        candidates: list[str] = []
        for candidate_id in (
            chain.target_node_id,
            chain.anchor_node_id,
            *reversed(chain.path_node_ids),
        ):
            if candidate_id and candidate_id not in seen_candidates:
                seen_candidates.add(candidate_id)
                candidates.append(candidate_id)

        for anchor_id in candidates:
            deploy_edges = sorted(
                (
                    edge
                    for edge in self._store.outgoing(anchor_id, project_id=project_id)
                    if edge.relation == RelationType.DEPLOYED_ON
                ),
                key=lambda item: item.confidence,
                reverse=True,
            )
            for edge in deploy_edges:
                monitor_edges = sorted(
                    (
                        monitor_edge
                        for monitor_edge in self._store.outgoing(
                            edge.target_id, project_id=project_id
                        )
                        if monitor_edge.relation == RelationType.MONITORED_BY
                    ),
                    key=lambda item: item.confidence,
                    reverse=True,
                )
                for monitor_edge in monitor_edges:
                    node = self._store.get_node(monitor_edge.target_id, project_id=project_id)
                    if node is None or node.node_type != NodeType.EDR_AGENT:
                        continue
                    agent_id = str(node.attributes.get("agent_id") or node.node_id)
                    host = str(node.attributes.get("host") or node.name or "")
                    if agent_id:
                        return agent_id, host
        return None

    def _resolve_edr_target(self, chain: AttackChain) -> tuple[str, str]:
        """Resolve ``(agent_id, host)`` for the runtime EDR observation."""
        scoped = self._resolve_workload_edr_agent(chain)
        if scoped is not None:
            return scoped
        agent_id = ""
        host = ""
        for node_id in chain.blast_radius_node_ids:
            node = self._store.get_node(node_id, project_id=chain.project_id)
            if node is None:
                continue
            if node.node_type == NodeType.EDR_AGENT and not agent_id:
                agent_id = str(node.attributes.get("agent_id") or node.node_id)
                if not host:
                    host = str(node.attributes.get("host") or node.name or "")
            elif node.node_type in (NodeType.HOST, NodeType.CONTAINER) and not host:
                host = str(node.attributes.get("ip") or node.attributes.get("host") or node.name or "")
        return agent_id, host

    def observe_edr(
        self,
        chain: AttackChain,
        window_start: datetime | str,
        window_end: datetime | str,
        *,
        sink_triggered: bool = False,
    ) -> tuple[Evidence | None, EdrAlertObservation | None]:
        """Query the attached ``EdrObserver`` for alerts inside the replay window."""
        if self._edr_observer is None:
            return None, None
        agent_id, host = self._resolve_edr_target(chain)
        obs = self._edr_observer.query_alerts(
            window_start,
            window_end,
            agent_id=agent_id,
            host=host,
        )
        loc = agent_id or host or f"chain:{chain.chain_id}"
        if obs.query_error:
            return (
                Evidence(
                    source="lab:live-edr-observer",
                    location=loc,
                    summary=f"edr_query_error: {self._redactor.redact_text(obs.query_error)}",
                ),
                obs,
            )
        if obs.alerts_found == 0:
            if not sink_triggered:
                return None, obs
            return (
                Evidence(
                    source="lab:live-edr-observer",
                    location=loc,
                    summary=(
                        f"edr_silent_observed: sink triggered during [{obs.window_start}, "
                        f"{obs.window_end}] with 0 EDR alerts"
                    ),
                ),
                obs,
            )
        if not obs.enforced:
            return (
                Evidence(
                    source="lab:live-edr-observer",
                    location=loc,
                    summary=(
                        f"edr_detect_only_observed: {obs.alerts_found} alert(s) "
                        f"rules={list(obs.matched_rule_ids)} logged without block enforcement"
                    ),
                ),
                obs,
            )
        return (
            Evidence(
                source="lab:live-edr-observer",
                location=loc,
                summary=(
                    f"edr_block_observed: {obs.alerts_found} enforced alert(s) "
                    f"rules={list(obs.matched_rule_ids)}"
                ),
            ),
            obs,
        )

    def _apply_edr_observation(
        self,
        chain: AttackChain,
        edr_gate: ControlGate,
        window_start: datetime,
        window_end: datetime,
        *,
        sink_triggered: bool,
    ) -> EdrAlertObservation | None:
        ev, obs = self.observe_edr(
            chain,
            window_start,
            window_end,
            sink_triggered=sink_triggered,
        )
        if ev is not None:
            edr_gate.evidences.append(ev)
        if obs is None or obs.query_error:
            enforce_verdict_evidence(edr_gate)
            return obs
        if obs.alerts_found > 0 and obs.enforced:
            edr_gate.verdict = GateVerdict.BLOCKED
            edr_gate.verification_level = VerificationLevel.SANDBOX_CONFIRMED
        elif (obs.alerts_found > 0 and not obs.enforced) or (
            sink_triggered and obs.alerts_found == 0
        ):
            edr_gate.verdict = GateVerdict.BYPASSED
            edr_gate.verification_level = VerificationLevel.SANDBOX_CONFIRMED
        enforce_verdict_evidence(edr_gate)
        return obs

    @property
    def profile(self) -> LiveProbeProfile | None:
        """Return the configured live probe profile."""
        return self._profile

    @property
    def allow_remote(self) -> bool:
        """Return whether non-local/non-RFC1918 probe targets are permitted."""
        return self._allow_remote

    @property
    def allow_synthesis(self) -> bool:
        """Return whether unmatched chains may synthesize controlled probes."""
        return self._allow_synthesis

    @property
    def max_synthesized_probes(self) -> int:
        """Return the maximum number of synthesized probes permitted for this sandbox."""
        return self._max_synthesized_probes

    @property
    def synthesized_probes_executed(self) -> int:
        """Return how many synthesized probes have been dispatched by this sandbox."""
        with self._lock:
            return self._synthesized_probes_executed

    def _compile_context(self, chain: AttackChain) -> VerificationContext:
        if self._context_compiler is not None:
            return self._context_compiler.compile(self._store, chain, self._project_id)
        from wallfacer.deduction.context_compiler import VerificationContextCompiler

        return VerificationContextCompiler().compile(self._store, chain, self._project_id)

    def _summarize_payload_tested(
        self,
        effective: LiveProbe,
        details: dict[str, Any],
    ) -> dict[str, Any] | str:
        """Return redacted payload summary across query and non-query carriers."""
        if effective.params:
            return self._redactor.redact_mapping(effective.params)
        injected = details.get("injected_payload")
        if injected:
            return self._redactor.redact_text(str(injected))
        if effective.body:
            return self._redactor.redact_text(effective.body)
        return ""

    def _resolve_probe(
        self,
        chain: AttackChain,
        hypothesis: ExploitHypothesis | None,
        overrides: dict[str, Any],
    ) -> tuple[LiveProbe | None, bool, str, dict[str, Any]]:
        profile = self._profile
        if profile is None:
            return None, False, "missing_probe_profile", {}

        destructive_reason = _check_overrides_destructive(overrides)
        static_probe = profile.select(hypothesis)
        if static_probe is not None:
            if destructive_reason is not None:
                return (
                    None,
                    False,
                    "destructive_payload_rejected",
                    {"detail": destructive_reason, "probe_id": static_probe.probe_id},
                )
            payload = str(overrides["payload"]) if "payload" in overrides else None
            encoding = str(overrides.get("encoding") or "").strip().lower()
            entry_point: str | None = None
            if "entry_point" in overrides and overrides["entry_point"] is not None:
                entry_point = str(overrides["entry_point"]).strip()
                entry_err = _validate_entry_path(entry_point)
                if entry_err is not None:
                    return (
                        None,
                        False,
                        "invalid_entry_point",
                        {
                            "entry_point": entry_point,
                            "detail": entry_err,
                            "probe_id": static_probe.probe_id,
                        },
                    )
            elif static_probe.is_wildcard and hypothesis is not None:
                hyp_entry = hypothesis.entry_point.strip()
                if hyp_entry:
                    entry_err = _validate_entry_path(hyp_entry)
                    if entry_err is not None:
                        return (
                            None,
                            False,
                            "invalid_entry_point",
                            {
                                "entry_point": hyp_entry,
                                "detail": entry_err,
                                "probe_id": static_probe.probe_id,
                            },
                        )
                    entry_point = hyp_entry
            raw_headers = overrides.get("headers")
            headers = (
                {str(k): str(v) for k, v in raw_headers.items()}
                if isinstance(raw_headers, dict)
                else {}
            )
            if overrides.get("cookies"):
                merged_cookie = _merge_cookie_header(
                    headers.get("Cookie", static_probe.headers.get("Cookie", "")),
                    overrides.get("cookies"),
                )
                if merged_cookie:
                    headers["Cookie"] = merged_cookie
            bad_header = _validate_headers(headers)
            if bad_header is not None:
                return (
                    None,
                    False,
                    "invalid_header_value",
                    {"header": bad_header, "probe_id": static_probe.probe_id},
                )
            raw_params = overrides.get("params")
            params = (
                {str(k): str(v) for k, v in raw_params.items()}
                if isinstance(raw_params, dict)
                else None
            )
            method = (
                str(overrides.get("method") or overrides.get("http_method") or "").strip().upper()
                or None
            )
            if method is not None and method not in SAFE_SYNTHESIS_METHODS:
                return (
                    None,
                    False,
                    "unsafe_method_for_synthesis",
                    {"method": method, "probe_id": static_probe.probe_id},
                )
            raw_body = overrides.get("body")
            raw_json = overrides.get("json")
            body: str | None = None
            if isinstance(raw_json, dict):
                body = json.dumps(raw_json)
                if not _has_header_ci(headers, "Content-Type") and not _has_header_ci(
                    static_probe.headers, "Content-Type"
                ):
                    headers["Content-Type"] = "application/json"
            elif isinstance(raw_body, dict):
                body = json.dumps(raw_body)
                if not _has_header_ci(headers, "Content-Type") and not _has_header_ci(
                    static_probe.headers, "Content-Type"
                ):
                    headers["Content-Type"] = "application/json"
            elif raw_body is not None:
                body = str(raw_body)

            if payload is None and encoding:
                base_params = params if params is not None else static_probe.params
                if "q" in base_params:
                    payload = base_params["q"]
                elif len(base_params) == 1:
                    payload = next(iter(base_params.values()))
                elif body is not None:
                    body = _apply_payload_encoding(body, encoding, transport_url_encodes=True)
                elif static_probe.body is not None:
                    body = _apply_payload_encoding(
                        static_probe.body, encoding, transport_url_encodes=True
                    )
            if payload is not None and encoding:
                payload = _apply_payload_encoding(
                    payload, encoding, transport_url_encodes=True
                )
            sink: dict[str, Any] | None = None
            if "sink" in overrides and overrides["sink"] is not None:
                if static_probe.sink:
                    return (
                        None,
                        False,
                        "static_sink_override_rejected",
                        {"probe_id": static_probe.probe_id},
                    )
                raw_sink = overrides["sink"]
                if not isinstance(raw_sink, dict) or _validate_sink_spec(raw_sink) is not None:
                    return (
                        None,
                        False,
                        "invalid_sink_predicate",
                        {"probe_id": static_probe.probe_id, "sink": raw_sink},
                    )
                sink = dict(raw_sink)
            effective = static_probe.with_overrides(
                payload=payload,
                entry_point=entry_point,
                headers=headers,
                method=method,
                params=params,
                body=body,
                sink=sink,
            )
            post_destructive = _check_probe_destructive(effective)
            if post_destructive is not None:
                return (
                    None,
                    False,
                    "destructive_payload_rejected",
                    {"detail": post_destructive, "probe_id": effective.probe_id},
                )
            return effective, False, "", {"selected_wildcard": static_probe.is_wildcard}

        if not self._allow_synthesis:
            return None, False, "no_probe_match", {}

        with self._lock:
            if self._synthesized_probes_executed >= self._max_synthesized_probes:
                return (
                    None,
                    True,
                    "synthesis_budget_exhausted",
                    {
                        "synthesized_probes_executed": self._synthesized_probes_executed,
                        "max_synthesized_probes": self._max_synthesized_probes,
                    },
                )

        context = self._compile_context(chain)
        synth = synthesize_live_probe(
            context=context,
            profile=profile,
            hypothesis=hypothesis,
            overrides=overrides,
        )
        if synth.probe is None:
            return None, True, synth.reason or "synthesis_failed", dict(synth.details)

        post_destructive = _check_probe_destructive(synth.probe)
        if post_destructive is not None:
            return (
                None,
                True,
                "destructive_payload_rejected",
                {"detail": post_destructive, "probe_id": synth.probe.probe_id},
            )

        with self._lock:
            if self._synthesized_probes_executed >= self._max_synthesized_probes:
                return (
                    None,
                    True,
                    "synthesis_budget_exhausted",
                    {
                        "synthesized_probes_executed": self._synthesized_probes_executed,
                        "max_synthesized_probes": self._max_synthesized_probes,
                    },
                )
            self._synthesized_probes_executed += 1

        return synth.probe, True, "", dict(synth.details)

    # -- HTTP plumbing ---------------------------------------------------------
    def _request(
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
        validated_base = validate_target_url(
            base_url,
            allow_remote=self._allow_remote,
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
        url = f"{validated_base.rstrip('/')}{normalized_entry}"
        if params:
            sep = "&" if "?" in url else "?"
            url = f"{url}{sep}{urllib.parse.urlencode(params)}"
        validate_target_url(url, allow_remote=self._allow_remote, label="request_url")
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
        try:
            opener = urllib.request.build_opener(
                urllib.request.ProxyHandler({}),
                _NoRedirectHandler(),
            )
            with opener.open(request, timeout=timeout) as response:  # noqa: S310
                payload = response.read().decode("utf-8", "replace")
                return ProbeResponse(
                    url=url,
                    status=int(response.status),
                    body=payload,
                    headers={k.lower(): v for k, v in response.headers.items()},
                )
        except UnsafeTargetURLError:
            raise
        except urllib.error.HTTPError as exc:
            payload = exc.read().decode("utf-8", "replace")
            return ProbeResponse(
                url=url,
                status=int(exc.code),
                body=payload,
                headers={k.lower(): v for k, v in (exc.headers or {}).items()},
            )
        except (urllib.error.URLError, OSError, ValueError) as exc:
            return ProbeResponse(url=url, status=0, body="", error=str(exc))

    def _effective_waf_criteria(self, probe: LiveProbe) -> WafBackendCriteria | None:
        """Return profile-level ``WafBackendCriteria`` if configured."""
        return self._profile.waf_criteria if self._profile is not None else None

    def _classify(self, probe: LiveProbe, response: ProbeResponse) -> tuple[bool, str]:
        """Return whether a response was blocked by the WAF."""
        criteria = self._effective_waf_criteria(probe)
        blocked_status = probe.blocked_status
        block_markers = probe.block_markers
        block_headers: dict[str, str] = {}
        require_marker_or_header = False
        if criteria is not None:
            if not block_markers and criteria.block_markers:
                block_markers = criteria.block_markers
            block_headers = criteria.block_headers
            require_marker_or_header = criteria.require_marker_or_header

        matched_header = ""
        for hdr_name, expected_val in block_headers.items():
            actual_val = response.headers.get(hdr_name.lower())
            if actual_val is None:
                continue
            if not expected_val or expected_val.lower() in actual_val.lower():
                matched_header = f"{hdr_name}={actual_val}" if expected_val else hdr_name
                break

        matched_marker = ""
        lowered = response.body.lower()
        for marker in block_markers:
            if marker.lower() in lowered:
                matched_marker = marker
                break

        status_matched = response.status in blocked_status
        if require_marker_or_header:
            if status_matched and (matched_header or matched_marker):
                detail = matched_header or f"marker {matched_marker!r}"
                return True, f"http status {response.status} with WAF {detail}"
            if matched_header:
                return True, f"response header matches WAF block header {matched_header!r}"
            if matched_marker:
                return True, f"body contains WAF block marker {matched_marker!r}"
            return False, (
                f"http status {response.status} without required WAF block marker/header"
            )

        if matched_header:
            return True, f"response header matches WAF block header {matched_header!r}"
        if status_matched:
            return True, f"http status {response.status} is a WAF block status"
        if matched_marker:
            return True, f"body contains WAF block marker {matched_marker!r}"
        return False, f"http status {response.status} without WAF block marker"

    @staticmethod
    def _event_id(probe: LiveProbe, response: ProbeResponse) -> str:
        match = re.search(probe.event_id_pattern, response.body)
        return match.group(1) if match else ""

    def _extract_matched_rule_ids(
        self,
        probe: LiveProbe,
        response: ProbeResponse,
    ) -> tuple[str, tuple[str, ...]]:
        """Extract and normalize WAF rule/event identifiers across backends (S2-5)."""
        criteria = self._effective_waf_criteria(probe)
        raw_ids: list[str] = []
        event_id = self._event_id(probe, response)
        if event_id:
            raw_ids.append(event_id)

        if criteria is not None:
            for hdr_name in criteria.rule_id_headers:
                hdr_val = response.headers.get(hdr_name.lower())
                if hdr_val:
                    raw_ids.append(hdr_val)
            for pattern in criteria.rule_id_patterns:
                try:
                    for match in re.finditer(pattern, response.body):
                        group_val = match.group(1) if match.lastindex else match.group(0)
                        if group_val:
                            raw_ids.append(group_val)
                except re.error:
                    continue
            prefix = criteria.rule_id_prefix or criteria.backend or "event"
            normalized = normalize_matched_rule_ids(raw_ids, prefix=prefix)
            if not event_id and raw_ids:
                first_token = re.split(r"[,;\s]+", raw_ids[0].strip())[0].strip()
                event_id = first_token
            return event_id, normalized

        normalized = (f"event:{event_id}",) if event_id else ()
        return event_id, normalized

    # -- probe execution -------------------------------------------------------
    def _execute(self, probe: LiveProbe) -> dict[str, Any]:
        """Run one probe against the WAF entry and the direct target."""
        profile = self._profile
        if profile is None:
            raise RuntimeError("LiveHttpSandbox requires a probe profile")

        effective_headers = {**self._auth_headers, **probe.headers}
        waf_response = self._request(
            probe.method,
            profile.waf_base_url,
            probe.entry_point,
            probe.params,
            effective_headers,
            probe.body,
            host_header=profile.waf_host_header,
            timeout=profile.timeout,
        )
        direct_response = self._request(
            probe.method,
            profile.direct_base_url,
            probe.entry_point,
            probe.params,
            effective_headers,
            probe.body,
            timeout=profile.timeout,
        )

        transport_errors: list[str] = []
        waf_url_redacted = _redact_url(waf_response.url, self._redactor)
        direct_url_redacted = _redact_url(direct_response.url, self._redactor)
        if not waf_response.ok:
            reason = self._redactor.redact_text(
                waf_response.error or f"status={waf_response.status}"
            )
            transport_errors.append(f"waf request failed ({waf_url_redacted}): {reason}")
            blocked = False
            block_reason = f"transport error: {reason}"
            event_id = ""
            matched_rule_ids: tuple[str, ...] = ()
        else:
            blocked, block_reason = self._classify(probe, waf_response)
            event_id, matched_rule_ids = self._extract_matched_rule_ids(probe, waf_response)

        auth_required_unauthenticated = False
        sink_evaluated = False
        if not direct_response.ok:
            reason = self._redactor.redact_text(
                direct_response.error or f"status={direct_response.status}"
            )
            transport_errors.append(f"direct request failed ({direct_url_redacted}): {reason}")
            sink_triggered = False
            sink_reason = f"transport error: {reason}"
        elif direct_response.status == 401 or (
            direct_response.status == 403
            and (
                "www-authenticate" in direct_response.headers
                or "x-wallfacer-auth-required" in direct_response.headers
            )
        ):
            # Target rejected the request due to missing/invalid authentication.
            # If the WAF entry returned the same auth rejection without any WAF
            # block marker or event ID, do not misclassify it as a WAF block.
            waf_has_marker = any(
                marker.lower() in waf_response.body.lower() for marker in probe.block_markers
            )
            if (
                waf_response.ok
                and waf_response.status == direct_response.status
                and not waf_has_marker
                and not event_id
            ):
                blocked = False
                block_reason = (
                    f"target authentication required (HTTP {direct_response.status} "
                    "without WAF block marker)"
                )
            auth_required_unauthenticated = True
            sink_triggered = False
            sink_evaluated = False
            sink_reason = (
                f"authentication required (target returned HTTP {direct_response.status}; "
                "configure verification.options.auth_headers_env to verify authenticated routes)"
            )
        else:
            sink_triggered = False
            sink_reason = "no sink predicate configured"
            if probe.sink:
                sink_err = _validate_sink_spec(probe.sink)
                if sink_err is not None:
                    sink_reason = f"invalid sink predicate: {sink_err}"
                else:
                    sink_triggered, sink_reason = evaluate_sink(probe.sink, direct_response)
                    sink_evaluated = True

        return {
            "probe": probe,
            "waf_response": waf_response,
            "direct_response": direct_response,
            "transport_ok": not transport_errors,
            "transport_error": "; ".join(transport_errors),
            "waf_blocked": blocked,
            "block_reason": block_reason,
            "sink_triggered": sink_triggered,
            "sink_reason": sink_reason,
            "sink_evaluated": sink_evaluated,
            "auth_required_unauthenticated": auth_required_unauthenticated,
            "event_id": event_id,
            "matched_rule_ids": matched_rule_ids,
        }

    def _evidences(self, result: dict[str, Any]) -> tuple[Evidence, ...]:
        """Build the evidence tuple of a probe execution."""
        probe: LiveProbe = result["probe"]
        waf_response: ProbeResponse = result["waf_response"]
        direct_response: ProbeResponse = result["direct_response"]
        redactor = self._redactor

        waf_snippet = redactor.redact_text(waf_response.body[:BODY_SNIPPET_LIMIT])
        direct_snippet = redactor.redact_text(direct_response.body[:BODY_SNIPPET_LIMIT])
        waf_err = redactor.redact_text(waf_response.error) if waf_response.error else ""
        direct_err = redactor.redact_text(direct_response.error) if direct_response.error else ""
        event_id = result["event_id"]

        waf_summary = (
            f"WAF entry unreachable ({waf_err or 'status=' + str(waf_response.status)}); "
            f"probe={probe.probe_id}"
            if not waf_response.ok
            else (
                f"WAF entry answered {waf_response.status} "
                f"({result['block_reason']}); probe={probe.probe_id}"
                + (f"; event_id={event_id}" if event_id else "")
            )
        )
        direct_summary = (
            f"Direct target unreachable ({direct_err or 'status=' + str(direct_response.status)}); "
            f"probe={probe.probe_id}"
            if not direct_response.ok
            else (
                f"Direct target answered {direct_response.status}; "
                f"sink_triggered={result['sink_triggered']} ({result['sink_reason']})"
            )
        )
        transport_ok = bool(result.get("transport_ok", waf_response.ok and direct_response.ok))
        compare_summary = (
            f"waf_blocked={result['waf_blocked']}, "
            f"sink_triggered={result['sink_triggered']}; "
            + ("" if transport_ok else f"transport_error={redactor.redact_text(str(result.get('transport_error', '')))!r}; ")
            + f"waf_body={waf_snippet!r}; direct_body={direct_snippet!r}"
        )

        return (
            Evidence(
                source="live-target-probe:waf",
                location=_redact_url(waf_response.url, redactor),
                summary=waf_summary,
                raw_ref=event_id or None,
            ),
            Evidence(
                source="live-target-probe:direct",
                location=_redact_url(direct_response.url, redactor),
                summary=direct_summary,
            ),
            Evidence(
                source="live-target-probe:compare",
                location=f"{probe.probe_id}@{probe.entry_point}",
                summary=compare_summary,
            ),
        )

    # -- VerificationSandbox contract ------------------------------------------
    def replay_chain(self, chain: AttackChain) -> SandboxReplayResult:
        """Replay the chain hypothesis against the live WAF and target."""
        hypothesis = chain.exploit_hypothesis
        executed_probe, synthesized, fail_reason, details = self._resolve_probe(
            chain, hypothesis, {}
        )
        if executed_probe is None:
            if fail_reason in ("no_probe_match", "missing_probe_profile"):
                ev = Evidence(
                    source="live-target-probe",
                    location="probe-profile",
                    summary=(
                        "No live probe is configured for this chain; the WAF control "
                        "stays unverified"
                    ),
                )
            else:
                ev = Evidence(
                    source="live-target-probe",
                    location="probe-synthesis",
                    summary=(
                        f"No live probe executed ({fail_reason}): synthesis did not "
                        "produce a replayable probe"
                    ),
                )
            return SandboxReplayResult(
                chain_id=chain.chain_id,
                gate_id="gate-p3-waf",
                waf_blocked=False,
                sink_triggered=False,
                http_status=None,
                matched_rule_ids=(),
                evidences=(ev,),
                probe_executed=False,
                sandbox_tier=self.SANDBOX_TIER,
            )

        selected_wildcard = bool(details.get("selected_wildcard"))
        hypothesis_entry = str(hypothesis.entry_point if hypothesis else "").strip()
        result = self._execute(executed_probe)
        waf_response: ProbeResponse = result["waf_response"]
        matched: tuple[str, ...] = tuple(result.get("matched_rule_ids") or ())
        evidences = list(self._evidences(result))
        if synthesized:
            evidences.append(
                Evidence(
                    source="live-target-probe:synthesized",
                    location=f"{executed_probe.probe_id}@{executed_probe.entry_point}",
                    summary=(
                        f"Synthesized {executed_probe.method} probe '{executed_probe.probe_id}' "
                        f"({executed_probe.vuln_type}) via carrier={details.get('carrier', 'query')} "
                        f"param={details.get('param', 'payload')}"
                    ),
                )
            )
        elif selected_wildcard or (
            hypothesis_entry and hypothesis_entry != executed_probe.entry_point
        ):
            evidences.append(
                Evidence(
                    source="live-target-probe:selection",
                    location=f"{executed_probe.probe_id}@{executed_probe.entry_point}",
                    summary=(
                        f"Probe '{executed_probe.probe_id}' ({executed_probe.vuln_type}) was selected "
                        f"for the hypothesis entry point '{hypothesis_entry}'"
                    ),
                )
            )
        if not result["transport_ok"]:
            return SandboxReplayResult(
                chain_id=chain.chain_id,
                gate_id="gate-p3-waf",
                waf_blocked=False,
                sink_triggered=False,
                http_status=None,
                matched_rule_ids=(),
                evidences=tuple(evidences),
                probe_executed=False,
                sandbox_tier=self.SANDBOX_TIER,
            )
        if not result["waf_blocked"] and not result.get("sink_evaluated"):
            evidences.append(
                Evidence(
                    source="live-target-probe:sink",
                    location=f"{executed_probe.probe_id}@{executed_probe.entry_point}",
                    summary=(
                        "WAF did not block and sink predicate was not evaluated "
                        f"({result['sink_reason']}); probe verdict is inconclusive"
                    ),
                )
            )
            return SandboxReplayResult(
                chain_id=chain.chain_id,
                gate_id="gate-p3-waf",
                waf_blocked=False,
                sink_triggered=False,
                http_status=waf_response.status,
                matched_rule_ids=matched,
                evidences=tuple(evidences),
                probe_executed=False,
                sandbox_tier=self.SANDBOX_TIER,
            )
        return SandboxReplayResult(
            chain_id=chain.chain_id,
            gate_id="gate-p3-waf",
            waf_blocked=bool(result["waf_blocked"]),
            sink_triggered=bool(result["sink_triggered"]),
            http_status=waf_response.status,
            matched_rule_ids=matched,
            evidences=tuple(evidences),
            sandbox_tier=self.SANDBOX_TIER,
        )

    def verify_gate(self, chain: AttackChain, gate: ControlGate) -> ControlGate:
        """Replay the live probe for ``gate`` and record the verdict.

        When an ``edr_observer`` is attached, ``EDR_EVASION`` gates can be
        evaluated directly via empirical alert-window observation, and P3 probe
        replays that trigger the sink also enrich ``gate-p1-edr``.
        """
        if gate.stage == KillChainStage.EDR_EVASION and self._edr_observer is not None:
            t_start = datetime.now(timezone.utc) - timedelta(seconds=2)
            replay = self.replay_chain(chain) if self._profile is not None else None
            t_end = datetime.now(timezone.utc) + timedelta(seconds=2)
            sink_triggered = bool(replay is not None and replay.probe_executed and replay.sink_triggered)
            obs = self._apply_edr_observation(
                chain,
                gate,
                t_start,
                t_end,
                sink_triggered=sink_triggered,
            )
            if obs is not None and not obs.query_error and (obs.alerts_found > 0 or sink_triggered):
                chain.verification_level = VerificationLevel.SANDBOX_CONFIRMED
                chain.refresh_status()
            return gate

        t_start = datetime.now(timezone.utc) - timedelta(seconds=2)
        replay = self.replay_chain(chain)
        t_end = datetime.now(timezone.utc) + timedelta(seconds=2)
        if not replay.probe_executed:
            if (
                gate.verification_level != VerificationLevel.SANDBOX_CONFIRMED
                and gate.verdict not in (GateVerdict.BLOCKED, GateVerdict.BYPASSED)
            ):
                gate.verification_level = VerificationLevel.STATIC_ANALYSIS
                gate.verdict = GateVerdict.UNKNOWN
            gate.evidences.extend(replay.evidences)
            enforce_verdict_evidence(gate)
            return gate
        gate.verification_level = VerificationLevel.SANDBOX_CONFIRMED
        gate.verdict = (
            GateVerdict.BLOCKED
            if (replay.waf_blocked or not replay.sink_triggered)
            else GateVerdict.BYPASSED
        )
        gate.evidences.extend(replay.evidences)
        enforce_verdict_evidence(gate)
        if self._edr_observer is not None and replay.sink_triggered:
            for candidate_gate in chain.gates:
                if candidate_gate.stage == KillChainStage.EDR_EVASION:
                    self._apply_edr_observation(
                        chain,
                        candidate_gate,
                        t_start,
                        t_end,
                        sink_triggered=True,
                    )
                    break
        chain.verification_level = VerificationLevel.SANDBOX_CONFIRMED
        chain.refresh_status()
        return gate

    def replay_task(
        self,
        chain: AttackChain,
        task: VerificationTask,
        cancel_event: Any = None,
    ) -> ExecutionObservation:
        """Execute a verification task against the live lab target."""
        if cancel_event is not None and getattr(cancel_event, "is_set", lambda: False)():
            return ExecutionObservation(
                task_id=task.task_id,
                chain_id=chain.chain_id,
                gate_id=task.gate_id,
                outcome=ObservationOutcome.INCONCLUSIVE,
                runtime_artifacts={
                    "cancelled": True,
                    "stage": task.stage.value,
                    "sandbox_tier": self.SANDBOX_TIER.value,
                },
                error_message="Verification task cancelled before execution.",
                evidences=(
                    Evidence(
                        source="live-target-probe",
                        location=f"task:{task.task_id}",
                        summary="Task cancelled via cooperative cancel_event before replay",
                    ),
                ),
                round_index=task.round_index,
                project_id=self._project_id,
            )

        is_closure = task.kind == VerificationTaskKind.CLOSURE_REGRESSION
        remediation: RemediationOption | None = None
        overrides = dict(task.probe_overrides or {})
        if is_closure:
            remediation = _parse_remediation_override(overrides.get("remediation"))
            if remediation is None:
                return ExecutionObservation(
                    task_id=task.task_id,
                    chain_id=chain.chain_id,
                    gate_id=task.gate_id,
                    outcome=ObservationOutcome.INCONCLUSIVE,
                    runtime_artifacts={
                        "reason": "missing_remediation_override",
                        "sandbox_tier": self.SANDBOX_TIER.value,
                    },
                    error_message="CLOSURE_REGRESSION task missing valid remediation override.",
                    evidences=(
                        Evidence(
                            source="live-target-probe",
                            location=f"task:{task.task_id}",
                            summary="Missing or invalid remediation payload in CLOSURE_REGRESSION task",
                        ),
                    ),
                    round_index=task.round_index,
                    project_id=self._project_id,
                )

        if (
            not is_closure
            and task.stage == KillChainStage.EDR_EVASION
            and self._edr_observer is not None
        ):
            t_start = datetime.now(timezone.utc) - timedelta(seconds=2)
            replay = self.replay_chain(chain) if self._profile is not None else None
            t_end = datetime.now(timezone.utc) + timedelta(seconds=2)
            sink_triggered = bool(replay is not None and replay.probe_executed and replay.sink_triggered)
            ev, obs = self.observe_edr(
                chain,
                t_start,
                t_end,
                sink_triggered=sink_triggered,
            )
            edr_evidences: tuple[Evidence, ...] = (ev,) if ev is not None else (
                Evidence(
                    source="lab:live-edr-observer",
                    location=f"task:{task.task_id}",
                    summary="No EDR alerts and no triggered sink observed inside window",
                ),
            )
            if obs is None or obs.query_error or (obs.alerts_found == 0 and not sink_triggered):
                outcome = ObservationOutcome.INCONCLUSIVE
            elif obs.alerts_found > 0 and obs.enforced:
                outcome = ObservationOutcome.BLOCKED
            else:
                outcome = ObservationOutcome.TRIGGERED
            return ExecutionObservation(
                task_id=task.task_id,
                chain_id=chain.chain_id,
                gate_id=task.gate_id,
                outcome=outcome,
                runtime_artifacts={
                    "stage": task.stage.value,
                    "gate_id": task.gate_id,
                    "sandbox_tier": self.SANDBOX_TIER.value,
                    "alerts_found": obs.alerts_found if obs is not None else 0,
                    "edr_enforced": obs.enforced if obs is not None else False,
                    "matched_rule_ids": list(obs.matched_rule_ids) if obs is not None else [],
                    "sink_triggered": sink_triggered,
                },
                evidences=edr_evidences,
                round_index=task.round_index,
                project_id=self._project_id,
            )

        if not is_closure and task.stage not in self.supported_stages:
            return ExecutionObservation(
                task_id=task.task_id,
                chain_id=chain.chain_id,
                gate_id=task.gate_id,
                outcome=ObservationOutcome.INCONCLUSIVE,
                runtime_artifacts={
                    "stage": task.stage.value,
                    "gate_id": task.gate_id,
                    "reason": "unsupported_stage_for_live_sandbox",
                    "sandbox_tier": self.SANDBOX_TIER.value,
                },
                error_message=(
                    "LiveHttpSandbox verifies WAF and code-entry stages only; stage "
                    f"'{task.stage.value}' requires topology or runtime confirmation."
                ),
                evidences=(
                    Evidence(
                        source="live-target-probe",
                        location=f"task:{task.task_id}/{task.stage.value}",
                        summary=(
                            f"Stage '{task.stage.value}' is outside the live sandbox scope"
                        ),
                    ),
                ),
                round_index=task.round_index,
                project_id=self._project_id,
            )

        profile = self._profile
        if profile is None:
            return ExecutionObservation(
                task_id=task.task_id,
                chain_id=chain.chain_id,
                gate_id=task.gate_id,
                outcome=ObservationOutcome.INCONCLUSIVE,
                runtime_artifacts={
                    "reason": "missing_probe_profile",
                    "sandbox_tier": self.SANDBOX_TIER.value,
                },
                error_message="LiveHttpSandbox requires a probe profile.",
                evidences=(
                    Evidence(
                        source="live-target-probe",
                        location=f"task:{task.task_id}",
                        summary="No probe profile configured for the live sandbox",
                    ),
                ),
                round_index=task.round_index,
                project_id=self._project_id,
            )

        hypothesis = task.hypothesis or chain.exploit_hypothesis
        effective, synthesized, fail_reason, details = self._resolve_probe(
            chain, hypothesis, overrides
        )
        if effective is None:
            reason_code = fail_reason or "no_probe_match"
            fail_evidences = (
                Evidence(
                    source="live-target-probe",
                    location=f"task:{task.task_id}",
                    summary=(
                        "No live probe matches the hypothesis"
                        if reason_code == "no_probe_match"
                        else f"Live probe resolution failed ({reason_code})"
                    ),
                ),
            )
            fail_replay = (
                None
                if reason_code in ("no_probe_match", "missing_probe_profile")
                else SandboxReplayResult(
                    chain_id=chain.chain_id,
                    gate_id=task.gate_id,
                    waf_blocked=False,
                    sink_triggered=False,
                    http_status=None,
                    matched_rule_ids=(),
                    evidences=fail_evidences,
                    probe_executed=False,
                    sandbox_tier=self.SANDBOX_TIER,
                )
            )
            redacted_details = self._redactor.redact_mapping(details) if details else {}
            return ExecutionObservation(
                task_id=task.task_id,
                chain_id=chain.chain_id,
                gate_id=task.gate_id,
                outcome=ObservationOutcome.INCONCLUSIVE,
                replay_result=fail_replay,
                runtime_artifacts={
                    "reason": reason_code,
                    "probe_synthesized": False,
                    "sandbox_tier": self.SANDBOX_TIER.value,
                    **redacted_details,
                },
                error_message=(
                    "No live probe matches the task hypothesis."
                    if reason_code == "no_probe_match"
                    else f"Live probe resolution failed: {reason_code}"
                ),
                evidences=fail_evidences,
                round_index=task.round_index,
                project_id=self._project_id,
            )

        result = self._execute(effective)
        waf_response: ProbeResponse = result["waf_response"]
        direct_response: ProbeResponse = result["direct_response"]
        if not result["transport_ok"]:
            return ExecutionObservation(
                task_id=task.task_id,
                chain_id=chain.chain_id,
                gate_id=task.gate_id,
                outcome=ObservationOutcome.ENV_ERROR,
                runtime_artifacts={
                    "transport_ok": False,
                    "waf_error": self._redactor.redact_text(waf_response.error),
                    "direct_error": self._redactor.redact_text(direct_response.error),
                    "waf_status": waf_response.status,
                    "direct_status": direct_response.status,
                    "entry_point": effective.entry_point,
                    "vuln_type": effective.vuln_type,
                    "profile_id": profile.profile_id,
                    "probe_synthesized": synthesized,
                    "probe_id": effective.probe_id,
                    "method": effective.method,
                    "synthesized_probes_executed": self.synthesized_probes_executed,
                    "sandbox_tier": self.SANDBOX_TIER.value,
                },
                error_message=self._redactor.redact_text(str(result["transport_error"])),
                evidences=self._evidences(result),
                round_index=task.round_index,
                project_id=self._project_id,
            )

        matched: tuple[str, ...] = tuple(result.get("matched_rule_ids") or ())
        base_evidences = self._evidences(result)
        evidences = list(base_evidences)
        if synthesized:
            evidences.append(
                Evidence(
                    source="live-target-probe:synthesized",
                    location=f"{effective.probe_id}@{effective.entry_point}",
                    summary=(
                        f"Synthesized {effective.method} probe '{effective.probe_id}' "
                        f"({effective.vuln_type}) via carrier={details.get('carrier', 'query')} "
                        f"param={details.get('param', 'payload')}"
                    ),
                )
            )
        effective_gate_id = task.gate_id or (
            f"closure:{remediation.action_type}" if is_closure and remediation is not None else "gate-p3-waf"
        )
        unverified_sink = not result["waf_blocked"] and not result.get("sink_evaluated")
        if unverified_sink:
            evidences.append(
                Evidence(
                    source="live-target-probe:sink",
                    location=f"{effective.probe_id}@{effective.entry_point}",
                    summary=(
                        "WAF did not block and sink predicate was not evaluated "
                        f"({result['sink_reason']}); probe verdict is inconclusive"
                    ),
                )
            )
        closure_verified = (
            False if unverified_sink else bool(result["waf_blocked"] or not result["sink_triggered"])
        )
        if is_closure and remediation is not None:
            evidences.append(
                Evidence(
                    source="live-target-probe:closure",
                    location=f"remediation:{remediation.action_type}",
                    summary=(
                        f"Replayed '{remediation.title}' probe after remediation: "
                        f"waf_blocked={bool(result['waf_blocked'])}, "
                        f"sink_triggered={bool(result['sink_triggered'])}, "
                        f"closure_verified={closure_verified}"
                        + ("; sink predicate not evaluated, closure unverified" if unverified_sink else "")
                    ),
                )
            )
        replay = SandboxReplayResult(
            chain_id=chain.chain_id,
            gate_id=effective_gate_id,
            waf_blocked=bool(result["waf_blocked"]),
            sink_triggered=bool(result["sink_triggered"]),
            http_status=waf_response.status,
            matched_rule_ids=matched,
            evidences=tuple(evidences),
            probe_executed=not unverified_sink,
            sandbox_tier=self.SANDBOX_TIER,
        )
        payload_summary = self._summarize_payload_tested(effective, details)
        canonical_payload = (
            chain.exploit_hypothesis.minimal_payload
            if chain.exploit_hypothesis is not None
            else None
        )
        encoding = str(overrides.get("encoding") or "").strip()
        agent_mutated_override = any(
            k in overrides and overrides[k] is not None
            for k in ("payload", "params", "body", "json")
        )
        task_hyp_payload = (
            task.hypothesis.minimal_payload if task.hypothesis is not None else None
        )
        if (
            (bool(result["waf_blocked"]) and bool(result["sink_triggered"]))
            or (
                not synthesized
                and not agent_mutated_override
                and (task_hyp_payload is None or task_hyp_payload == canonical_payload)
            )
        ):
            canonical_match = True
        else:
            if "payload" in overrides and overrides["payload"] is not None:
                tested_raw = str(overrides["payload"])
            elif task_hyp_payload is not None:
                tested_raw = task_hyp_payload
            elif details.get("injected_payload"):
                tested_raw = str(details["injected_payload"])
            else:
                tested_raw = str(payload_summary)
            canonical_match = canonical_payload_match(tested_raw, canonical_payload, encoding)

        artifacts: dict[str, Any] = {
            "http_status": waf_response.status,
            "waf_blocked": result["waf_blocked"],
            "sink_triggered": result["sink_triggered"],
            "sink_evaluated": bool(result.get("sink_evaluated")),
            "block_reason": result["block_reason"],
            "sink_reason": result["sink_reason"],
            "entry_point": effective.entry_point,
            "vuln_type": effective.vuln_type,
            "payload_tested": payload_summary,
            "canonical_payload_match": canonical_match,
            "event_id": result["event_id"],
            "profile_id": profile.profile_id,
            "probe_synthesized": synthesized,
            "probe_id": effective.probe_id,
            "method": effective.method,
            "synthesized_probes_executed": self.synthesized_probes_executed,
            "sandbox_tier": self.SANDBOX_TIER.value,
        }
        if is_closure and remediation is not None:
            artifacts.update(
                {
                    "remediation_action_type": remediation.action_type,
                    "remediation_title": remediation.title,
                    "closure_verified": closure_verified,
                }
            )
        if unverified_sink:
            artifacts["reason"] = "unconfigured_or_invalid_sink_predicate"
            return ExecutionObservation(
                task_id=task.task_id,
                chain_id=chain.chain_id,
                gate_id=effective_gate_id,
                outcome=ObservationOutcome.INCONCLUSIVE,
                replay_result=replay,
                runtime_artifacts=artifacts,
                error_message=(
                    f"WAF did not block and sink predicate was not evaluated: {result['sink_reason']}"
                ),
                evidences=tuple(evidences),
                round_index=task.round_index,
                project_id=self._project_id,
            )

        outcome = (
            ObservationOutcome.BLOCKED
            if (result["waf_blocked"] or not result["sink_triggered"])
            else ObservationOutcome.TRIGGERED
        )
        return ExecutionObservation(
            task_id=task.task_id,
            chain_id=chain.chain_id,
            gate_id=effective_gate_id,
            outcome=outcome,
            replay_result=replay,
            runtime_artifacts=artifacts,
            evidences=tuple(evidences),
            round_index=task.round_index,
            project_id=self._project_id,
        )

    def verify_closure(
        self,
        chain: AttackChain,
        remediation: RemediationOption,
    ) -> ProofOfClosureResult:
        """Re-run the live probe to confirm a remediation broke the chain.

        The remediation itself is applied by the operator (patch in the target
        host, WAF rule in the console, agent policy on the endpoint); this
        sandbox only observes the new behaviour and never mutates the target.
        """
        replay = self.replay_chain(chain)
        closed = (
            bool(replay.waf_blocked or not replay.sink_triggered) if replay.probe_executed else False
        )
        evidences = list(replay.evidences)
        evidences.append(
            Evidence(
                source="live-target-probe:closure",
                location=f"remediation:{remediation.action_type}",
                summary=(
                    f"Replayed '{remediation.title}' probe after remediation: "
                    f"waf_blocked={replay.waf_blocked}, sink_triggered={replay.sink_triggered}, "
                    f"closure_verified={closed}"
                    + ("" if replay.probe_executed else "; no probe executed, closure unverified")
                ),
            )
        )
        return ProofOfClosureResult(
            chain_id=chain.chain_id,
            remediation=remediation,
            closed=closed,
            replay_result=replay,
            evidences=tuple(evidences),
        )


__all__ = [
    "DEFAULT_BLOCKED_STATUS",
    "DEFAULT_EVENT_PATTERN",
    "DEFAULT_MAX_SYNTHESIZED_PROBES",
    "LiveHttpSandbox",
    "LiveProbe",
    "LiveProbeProfile",
    "ProbeResponse",
    "ProbeSynthesisResult",
    "SAFE_SYNTHESIS_METHODS",
    "SYNTHESIS_CANARY_TOKEN",
    "UnsafeTargetURLError",
    "WAF_BACKEND_PRESETS",
    "WafBackendCriteria",
    "evaluate_sink",
    "is_destructive_payload",
    "load_probe_profile",
    "normalize_matched_rule_ids",
    "resolve_waf_criteria",
    "synthesize_live_probe",
    "validate_target_url",
]
