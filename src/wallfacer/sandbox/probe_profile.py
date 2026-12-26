"""Live probe profile contracts, URL/secret validation, and sink predicate evaluation."""

from __future__ import annotations

import ipaddress
import json
import re
import urllib.parse
import urllib.request
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from wallfacer.agentcore import LiteralSecretRedactor, Redactor
from wallfacer.models import (
    ControlLayer,
    ExploitHypothesis,
    KillChainStage,
    RemediationOption,
    VulnType,
)
from wallfacer.sandbox.waf_criteria import (
    DEFAULT_BLOCKED_STATUS,
    DEFAULT_EVENT_PATTERN,
    WafBackendCriteria,
    resolve_waf_criteria,
)
from wallfacer.vulns import normalize_vuln_type

DEFAULT_MAX_SYNTHESIZED_PROBES = 20
BODY_SNIPPET_LIMIT = 400
_ALLOWED_SCHEMES = frozenset({"http", "https"})
_VALID_SINK_TYPES = frozenset({"status_in", "body_regex", "json_min_items", "json_contains"})
_RFC1918_NETWORKS: tuple[ipaddress.IPv4Network, ...] = (
    ipaddress.IPv4Network("10.0.0.0/8"),
    ipaddress.IPv4Network("172.16.0.0/12"),
    ipaddress.IPv4Network("192.168.0.0/16"),
)
_SECRET_PLACEHOLDER_RE = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}")


def _validate_entry_path(entry_point: str) -> str | None:
    """Validate that an entry path starts with ``/`` and does not inject scheme/authority."""
    cleaned = entry_point.strip()
    if not cleaned or not cleaned.startswith("/"):
        return f"entry_point must start with '/' (got {entry_point!r})"
    if cleaned.startswith(("//", "@")) or "://" in cleaned.split("?", 1)[0]:
        return f"unsafe entry_point {entry_point!r}: must not override scheme or authority"
    if any(ord(ch) <= 0x20 or ord(ch) == 0x7F for ch in cleaned):
        return f"invalid entry_point {entry_point!r}: must not contain whitespace or control characters"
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
    _disallowed_metadata_hosts = {
        "metadata.google.internal",
        "metadata.goog",
        "metadata.azure.internal",
        "instance-data",
        "instance-data.ec2.internal",
    }
    _disallowed_metadata_ips = {
        "169.254.169.254",
        "100.100.100.200",
        "fd00:ec2::254",
    }
    if host in _disallowed_metadata_hosts or any(
        host.endswith(f".{blocked}") for blocked in _disallowed_metadata_hosts
    ):
        raise UnsafeTargetURLError(
            f"{label} URL {cleaned!r} targets disallowed cloud metadata hostname {hostname!r}"
        )

    parsed_ip: ipaddress.IPv4Address | ipaddress.IPv6Address | None = None
    try:
        parsed_ip = ipaddress.ip_address(ip_str)
    except ValueError:
        parsed_ip = None

    # Reject non-canonical numeric IP encodings (decimal/hex/octal IPv4 like
    # 2852039166, 0x7f000001, 0251.0376.0251.0376) that bypass literal IP checks.
    if parsed_ip is None and ip_str:
        if ip_str.isdigit() or (ip_str.startswith("0x") and all(c in "0123456789abcdef" for c in ip_str[2:])):
            raise UnsafeTargetURLError(
                f"{label} URL {cleaned!r} uses non-canonical numeric host {hostname!r}"
            )
        if "." in ip_str and all(
            part and (part.isdigit() or part.startswith("0x"))
            for part in ip_str.split(".")
        ):
            raise UnsafeTargetURLError(
                f"{label} URL {cleaned!r} uses non-canonical dotted-numeric host {hostname!r}"
            )

    if parsed_ip is not None:
        if isinstance(parsed_ip, ipaddress.IPv6Address) and parsed_ip.ipv4_mapped is not None:
            parsed_ip = parsed_ip.ipv4_mapped
        if (
            parsed_ip.is_link_local
            or parsed_ip.is_unspecified
            or parsed_ip.is_multicast
            or str(parsed_ip).lower() in _disallowed_metadata_ips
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
    """Normalize an HTTP path for deterministic comparison.

    Also extracts the URL path component when a corridor/config hypothesis
    embeds a descriptive prefix (e.g. ``"Dolibarr /admin/index.php"``).
    """
    cleaned = path.strip()
    if cleaned and not cleaned.startswith("/"):
        match = re.search(r"(?:^|\s)(/[^\s]+)", cleaned)
        if match:
            cleaned = match.group(1)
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


def _entry_point_dir_prefix_match(probe_path: str, hypothesis_path: str) -> bool:
    """Return True when a probe lives under the same directory as a directory-index hypothesis."""
    p = _normalize_entry_point(probe_path)
    h = _normalize_entry_point(hypothesis_path)
    if not p or not h or p == "/" or h == "/":
        return False
    if h.endswith("/index.php") or h.endswith("/index.html") or h.endswith("/index.htm"):
        parent = h.rsplit("/", 1)[0]
        if parent and parent != "/" and (p == parent or p.startswith(parent + "/")):
            return True
    return False


DEFAULT_SELECT_MANY_LIMIT = 3
MAX_SELECT_MANY_PROBES = 5
_ROLE_DIFF_VULN_TYPES = frozenset({VulnType.IDOR.value, VulnType.AUTH_BYPASS.value})


@dataclass(frozen=True, slots=True)
class BenignControlSpec:
    """Benign control request proving a remediation does not break normal endpoint traffic."""

    method: str = ""
    entry_point: str = ""
    params: dict[str, str] = field(default_factory=dict)
    headers: dict[str, str] = field(default_factory=dict)
    body: str | None = None
    expected_status: tuple[int, ...] = (200,)
    auth_profile: str = ""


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
    control: BenignControlSpec | None = None
    auth_profile: str = ""
    baseline_auth_profile: str = ""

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
            control=self.control,
            auth_profile=self.auth_profile,
            baseline_auth_profile=self.baseline_auth_profile,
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
                control=p.control,
                auth_profile=p.auth_profile,
                baseline_auth_profile=p.baseline_auth_profile,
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

    def select_many(
        self,
        hypothesis: ExploitHypothesis | None,
        *,
        max_probes: int = DEFAULT_SELECT_MANY_LIMIT,
    ) -> tuple[LiveProbe, ...]:
        """Select up to ``max_probes`` (bounded to ``1..5``) matching probes.

        Preserves exact -> prefix -> wildcard precedence. For ``IDOR`` and
        ``AUTH_BYPASS``, probes declaring ``baseline_auth_profile`` (role-diff)
        are ranked ahead of non-role-diff probes within the same match tier.
        """
        if not self.probes or hypothesis is None:
            return ()
        limit = max(1, min(int(max_probes), MAX_SELECT_MANY_PROBES))
        entry_point = hypothesis.entry_point.strip()
        vuln_type = normalize_vuln_type(hypothesis.vuln_type)
        raw_vuln_upper = str(hypothesis.vuln_type or "").strip().upper()
        is_cve_hypothesis = raw_vuln_upper.startswith("CVE:")
        is_config_or_unknown = (
            vuln_type == VulnType.UNKNOWN.value or raw_vuln_upper == "CONFIG_MISCONFIG"
        )
        prefer_role_diff = vuln_type in _ROLE_DIFF_VULN_TYPES

        def _vuln_compatible(probe: LiveProbe) -> bool:
            probe_vuln = normalize_vuln_type(probe.vuln_type)
            if is_config_or_unknown or is_cve_hypothesis or probe_vuln == VulnType.UNKNOWN.value:
                return True
            return probe_vuln == vuln_type

        def _order_tier(candidates: list[LiveProbe]) -> list[LiveProbe]:
            if not prefer_role_diff:
                return candidates
            return sorted(
                candidates,
                key=lambda p: (0 if p.baseline_auth_profile else 1),
            )

        selected: list[LiveProbe] = []
        seen_ids: set[str] = set()

        def _extend_from(candidates: list[LiveProbe]) -> None:
            for probe in _order_tier(candidates):
                if probe.probe_id in seen_ids:
                    continue
                seen_ids.add(probe.probe_id)
                selected.append(probe)
                if len(selected) >= limit:
                    return

        if entry_point:
            norm_hyp = _normalize_entry_point(entry_point)
            _extend_from(
                [
                    p
                    for p in self.probes
                    if not p.is_wildcard
                    and _normalize_entry_point(p.entry_point) == norm_hyp
                    and _vuln_compatible(p)
                ]
            )
            if len(selected) < limit:
                _extend_from(
                    [
                        p
                        for p in self.probes
                        if not p.is_wildcard
                        and _entry_point_prefix_match(p.entry_point, entry_point)
                        and _vuln_compatible(p)
                    ]
                )
            if len(selected) < limit and is_config_or_unknown:
                _extend_from(
                    [
                        p
                        for p in self.probes
                        if not p.is_wildcard
                        and _entry_point_dir_prefix_match(p.entry_point, entry_point)
                        and _vuln_compatible(p)
                    ]
                )

        if len(selected) < limit and vuln_type != VulnType.UNKNOWN.value:
            _extend_from(
                [
                    p
                    for p in self.probes
                    if p.is_wildcard and normalize_vuln_type(p.vuln_type) == vuln_type
                ]
            )
        return tuple(selected[:limit])

    def select(self, hypothesis: ExploitHypothesis | None) -> LiveProbe | None:
        """Pick the highest-priority probe matching a hypothesis without cross-endpoint misattribution."""
        matches = self.select_many(hypothesis, max_probes=1)
        return matches[0] if matches else None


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
        control_spec: BenignControlSpec | None = None
        control_raw = item.get("control")
        if isinstance(control_raw, dict):
            ctrl_params: dict[str, str] = {}
            for key, value in (control_raw.get("params") or {}).items():
                text, names = _interpolate_secret_placeholders(
                    str(value), secret_map, f"{probe_id}:control"
                )
                ctrl_params[str(key)] = text
                used_names.extend(names)
            ctrl_headers: dict[str, str] = {}
            for key, value in (control_raw.get("headers") or {}).items():
                text, names = _interpolate_secret_placeholders(
                    str(value), secret_map, f"{probe_id}:control"
                )
                ctrl_headers[str(key)] = text
                used_names.extend(names)
            ctrl_body: str | None = None
            if control_raw.get("body") is not None:
                text, names = _interpolate_secret_placeholders(
                    str(control_raw["body"]), secret_map, f"{probe_id}:control"
                )
                ctrl_body = text
                used_names.extend(names)
            exp_raw = control_raw.get("expected_status")
            if isinstance(exp_raw, list) and exp_raw:
                exp_status = tuple(int(v) for v in exp_raw)
            elif isinstance(exp_raw, int) and not isinstance(exp_raw, bool):
                exp_status = (exp_raw,)
            else:
                exp_status = (200,)
            ctrl_entry = str(control_raw.get("entry_point") or "").strip()
            if ctrl_entry:
                ctrl_entry, names = _interpolate_secret_placeholders(
                    ctrl_entry, secret_map, f"{probe_id}:control"
                )
                used_names.extend(names)
            control_spec = BenignControlSpec(
                method=str(control_raw.get("method") or "").strip().upper(),
                entry_point=ctrl_entry,
                params=ctrl_params,
                headers=ctrl_headers,
                body=ctrl_body,
                expected_status=exp_status,
                auth_profile=str(control_raw.get("auth_profile") or "").strip(),
            )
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
                control=control_spec,
                auth_profile=str(item.get("auth_profile") or "").strip(),
                baseline_auth_profile=str(item.get("baseline_auth_profile") or "").strip(),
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
        pattern = spec.get("value") if spec.get("value") is not None else spec.get("pattern")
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
            raw_pattern = spec.get("value") if spec.get("value") is not None else spec.get("pattern")
            pattern = str(raw_pattern or "")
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


class _SecretRedactor(LiteralSecretRedactor):
    """Redactor that also masks the literal secret values injected into probes.

    The generic credential patterns cannot recognise an opaque signature such
    as a hex digest, so every value that was resolved from the workspace
    secret environment is masked literally. The literal masking itself lives in
    the shared `LiteralSecretRedactor` of the agent kernel.
    """


__all__ = [
    "BODY_SNIPPET_LIMIT",
    "BenignControlSpec",
    "DEFAULT_MAX_SYNTHESIZED_PROBES",
    "LiveProbe",
    "LiveProbeProfile",
    "ProbeResponse",
    "UnsafeTargetURLError",
    "evaluate_sink",
    "load_probe_profile",
    "validate_target_url",
]
