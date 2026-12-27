"""WAF verdict evaluation for the live verification sandbox.

The verdict of a probe response is decided by the declared WAF backend criteria
(block statuses, block markers, block headers and rule-id extraction), never by
a hard-coded backend assumption.
"""

from __future__ import annotations

import re

from wallfacer.models import GateVerdict
from wallfacer.sandbox.probe_profile import LiveProbe, LiveProbeProfile, ProbeResponse
from wallfacer.sandbox.waf_criteria import WafBackendCriteria, normalize_matched_rule_ids


def effective_waf_criteria(
    profile: LiveProbeProfile | None,
) -> WafBackendCriteria | None:
    """Return profile-level ``WafBackendCriteria`` if configured."""
    return profile.waf_criteria if profile is not None else None


def classify_response(
    probe: LiveProbe,
    response: ProbeResponse,
    profile: LiveProbeProfile | None,
) -> tuple[bool, str]:
    """Return whether a response was blocked by the WAF."""
    criteria = effective_waf_criteria(profile)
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


def has_explicit_waf_block_signal(
    probe: LiveProbe,
    response: ProbeResponse,
    profile: LiveProbeProfile | None,
    *,
    event_id: str = "",
) -> bool:
    """Return True when ``response`` carries an explicit WAF block marker, header, or event ID."""
    if event_id:
        return True
    criteria = effective_waf_criteria(profile)
    block_markers = probe.block_markers
    block_headers: dict[str, str] = {}
    if criteria is not None:
        if not block_markers and criteria.block_markers:
            block_markers = criteria.block_markers
        block_headers = criteria.block_headers
    for hdr_name, expected_val in block_headers.items():
        actual_val = response.headers.get(hdr_name.lower())
        if actual_val is None:
            continue
        if not expected_val or expected_val.lower() in actual_val.lower():
            return True
    lowered = response.body.lower()
    return any(marker.lower() in lowered for marker in block_markers)


def extract_event_id(probe: LiveProbe, response: ProbeResponse) -> str:
    """Extract the backend event identifier from the response body."""
    if not probe.event_id_pattern:
        return ""
    try:
        match = re.search(probe.event_id_pattern, response.body)
    except re.error:
        return ""
    if not match:
        return ""
    return match.group(1) if match.lastindex else match.group(0)


def extract_matched_rule_ids(
    probe: LiveProbe,
    response: ProbeResponse,
    profile: LiveProbeProfile | None,
) -> tuple[str, tuple[str, ...]]:
    """Extract and normalize WAF rule/event identifiers across backends (S2-5)."""
    criteria = effective_waf_criteria(profile)
    raw_ids: list[str] = []
    event_id = extract_event_id(probe, response)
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


def evaluate_variant_probe_verdict(
    primary_verdict: GateVerdict,
    variant_verdict: GateVerdict,
) -> GateVerdict:
    """Combine a primary probe verdict with a variant-payload verdict.

    Variant payloads from ``select_many`` may confirm ``BYPASSED`` (proving a
    WAF/control evasion exists), but may **never** promote an inconclusive or
    unknown primary result to ``BLOCKED``.
    """
    if variant_verdict == GateVerdict.BYPASSED:
        return GateVerdict.BYPASSED
    if primary_verdict == GateVerdict.BYPASSED:
        return GateVerdict.BYPASSED
    if primary_verdict == GateVerdict.BLOCKED:
        return GateVerdict.BLOCKED
    return GateVerdict.UNKNOWN


__all__ = [
    "classify_response",
    "effective_waf_criteria",
    "evaluate_variant_probe_verdict",
    "extract_event_id",
    "extract_matched_rule_ids",
]
