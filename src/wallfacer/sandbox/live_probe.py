"""Static probe selection and payload shaping for the live verification sandbox.

A statically matched probe is only replayed after its task overrides have been
validated: the entry point, the headers, the body, the payload encoding and the
sink predicate are checked, and a destructive payload is rejected before it can
reach the target.
"""

from __future__ import annotations

import json
from typing import Any

from wallfacer.agentcore import LiteralSecretRedactor
from wallfacer.models import ExploitHypothesis
from wallfacer.sandbox.probe_profile import (
    LiveProbe,
    _validate_entry_path,
    _validate_headers,
    _validate_sink_spec,
)
from wallfacer.sandbox.probe_synthesis import (
    SAFE_SYNTHESIS_METHODS,
    _apply_payload_encoding,
    _check_probe_destructive,
    _has_header_ci,
    _merge_cookie_header,
)


def resolve_static_probe_overrides(
    static_probe: LiveProbe,
    hypothesis: ExploitHypothesis | None,
    overrides: dict[str, Any],
    destructive_reason: str | None,
) -> tuple[LiveProbe | None, bool, str, dict[str, Any]]:
    """Validate and apply task overrides onto a statically matched probe."""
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
        existing_cookie = ""
        for k, v in list(headers.items()):
            if k.lower() == "cookie":
                existing_cookie = v
                del headers[k]
        if not existing_cookie:
            for k, v in static_probe.headers.items():
                if k.lower() == "cookie":
                    existing_cookie = v
                    break
        merged_cookie = _merge_cookie_header(
            existing_cookie,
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
        payload = _apply_payload_encoding(payload, encoding, transport_url_encodes=True)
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


def summarize_payload_tested(
    effective: LiveProbe,
    details: dict[str, Any],
    redactor: LiteralSecretRedactor,
) -> dict[str, Any] | str:
    """Return redacted payload summary across query and non-query carriers."""
    if effective.params:
        return redactor.redact_mapping(effective.params)
    injected = details.get("injected_payload")
    if injected:
        return redactor.redact_text(str(injected))
    if effective.body:
        return redactor.redact_text(effective.body)
    return ""


__all__ = [
    "resolve_static_probe_overrides",
    "summarize_payload_tested",
]
