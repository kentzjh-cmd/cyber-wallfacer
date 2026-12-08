"""Pluggable WAF backend block and rule-ID extraction criteria (S2-5).

Decouples WAF response classification from any single vendor (SafeLine CE,
OWASP CRS / ModSecurity / Coraza, AWS WAF, Cloudflare, generic) so the same
probe profile can be replayed across L1 twin, L2 compose, and L3 live tiers.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

DEFAULT_BLOCKED_STATUS: tuple[int, ...] = (403, 406, 302)
DEFAULT_EVENT_PATTERN = r"event_id:\s*([a-f0-9]{8,})"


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


__all__ = [
    "DEFAULT_BLOCKED_STATUS",
    "DEFAULT_EVENT_PATTERN",
    "WAF_BACKEND_PRESETS",
    "WafBackendCriteria",
    "normalize_matched_rule_ids",
    "resolve_waf_criteria",
]
