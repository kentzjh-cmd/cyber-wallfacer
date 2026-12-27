"""Controlled, non-destructive live HTTP probe synthesis and payload guardrails (S3-5)."""

from __future__ import annotations

import hashlib
import json
import re
import urllib.parse
from dataclasses import dataclass, field
from typing import Any

from wallfacer.models import ExploitHypothesis, VerificationContext, VulnType
from wallfacer.sandbox.probe_profile import (
    _VALID_SINK_TYPES,
    LiveProbe,
    LiveProbeProfile,
    _validate_entry_path,
    _validate_headers,
    _validate_sink_spec,
)
from wallfacer.vulns import normalize_vuln_type

SYNTHESIS_CANARY_TOKEN = "wallfacer_canary_9f3a2c"  # noqa: S105 - benign canary marker, not a credential
SAFE_SYNTHESIS_METHODS: frozenset[str] = frozenset({"GET", "HEAD", "POST", "PUT", "PATCH"})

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
    unicode_decoded = re.sub(
        r"\\u([0-9a-fA-F]{4})",
        lambda m: chr(int(m.group(1), 16)),
        twice,
    )
    candidates: list[str] = []
    for base in dict.fromkeys((raw, once, twice, unicode_decoded)):
        candidates.append(base)
        # Unwrap MySQL executable comments (/*!50000DROP*/ -> DROP) first so
        # comment stripping cannot hide executable SQL inside versioned comments.
        unwrapped = re.sub(r"/\*!\d*(.*?)\*/", r" \1 ", base, flags=re.DOTALL)
        if unwrapped != base:
            candidates.append(unwrapped)
        for variant in dict.fromkeys((base, unwrapped)):
            spaced_comments = re.sub(r"/\*.*?\*/", " ", variant, flags=re.DOTALL)
            if spaced_comments != variant:
                candidates.append(spaced_comments)
            glued_comments = re.sub(r"/\*.*?\*/", "", variant, flags=re.DOTALL)
            if glued_comments != variant:
                candidates.append(glued_comments)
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
        "param",
        "parameter",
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
    override_method = (
        str(overrides.get("method") or overrides.get("http_method") or "").strip().upper()
    )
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


def _resolve_synthesis_payload(
    canonical_vuln: str,
    raw_vuln: str,
    template: dict[str, Any] | None,
    hypothesis: ExploitHypothesis | None,
    eff_overrides: dict[str, Any],
) -> tuple[str, str, str, str, bool, ProbeSynthesisResult | None]:
    """Select and safety-check the base payload before carrier adaptation."""
    override_payload = (
        str(eff_overrides.get("payload") or "") if "payload" in eff_overrides else ""
    )
    hyp_payload = str(hypothesis.minimal_payload or "") if hypothesis is not None else ""
    template_payload = str(template.get("payload") or "") if template is not None else ""
    is_generic_sqli_hyp = hyp_payload == '{"id":"1\\u0027 OR 1=1--"}'
    raw_payload = (
        override_payload or ("" if is_generic_sqli_hyp else hyp_payload) or template_payload
    )
    if not raw_payload and is_generic_sqli_hyp:
        raw_payload = hyp_payload
    if not raw_payload:
        return (
            "",
            override_payload,
            hyp_payload,
            template_payload,
            is_generic_sqli_hyp,
            ProbeSynthesisResult(
                probe=None,
                reason="unsupported_vuln_type_for_synthesis",
                details={"vuln_type": raw_vuln or canonical_vuln},
            ),
        )
    destructive_reason = is_destructive_payload(raw_payload) or _check_overrides_destructive(
        eff_overrides
    )
    if destructive_reason is not None:
        return (
            "",
            override_payload,
            hyp_payload,
            template_payload,
            is_generic_sqli_hyp,
            ProbeSynthesisResult(
                probe=None,
                reason="destructive_payload_rejected",
                details={"detail": destructive_reason},
            ),
        )
    return raw_payload, override_payload, hyp_payload, template_payload, is_generic_sqli_hyp, None


def _maybe_adapt_sqli_auth_payload(
    raw_payload: str,
    *,
    canonical_vuln: str,
    carrier: str,
    raw_entry: str,
    override_payload: str,
    hyp_payload: str,
    template_payload: str,
    is_generic_sqli_hyp: bool,
) -> tuple[str, ProbeSynthesisResult | None]:
    """Adapt SQLi payload for body/login endpoints and re-verify non-destructiveness."""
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
            return (
                "",
                ProbeSynthesisResult(
                    probe=None,
                    reason="destructive_payload_rejected",
                    details={"detail": destructive_reason},
                ),
            )
    return raw_payload, None


def _inject_json_carrier(
    headers: dict[str, str],
    eff_overrides: dict[str, Any],
    *,
    param_name: str,
    sibling_fields: list[str],
    raw_payload: str,
    encoded_payload: str,
    encoding: str,
) -> str:
    """Serialize a JSON request body with optional unicode-escape encoding."""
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
    return body


def _inject_body_carrier(
    headers: dict[str, str],
    eff_overrides: dict[str, Any],
    *,
    param_name: str,
    sibling_fields: list[str],
    encoded_payload: str,
    is_xml: bool,
) -> tuple[str, str]:
    """Serialize form or XML request body and return ``(body, injected_payload)``."""
    raw_body = eff_overrides.get("body")
    raw_params = eff_overrides.get("params")
    injected_payload = encoded_payload
    if isinstance(raw_body, dict):
        form_data = {str(k): str(v) for k, v in raw_body.items()}
        for field_name in sibling_fields:
            form_data.setdefault(field_name, "wallfacer_probe")
        form_data[param_name] = encoded_payload
        body = urllib.parse.urlencode(form_data)
        if not _has_header_ci(headers, "Content-Type"):
            headers["Content-Type"] = "application/x-www-form-urlencoded"
        return body, injected_payload
    if is_xml:
        if isinstance(raw_body, str) and raw_body and "payload" not in eff_overrides:
            body = raw_body
            injected_payload = body
        else:
            body = encoded_payload
        if not _has_header_ci(headers, "Content-Type"):
            headers["Content-Type"] = "application/xml"
        return body, injected_payload
    if isinstance(raw_body, str) and raw_body and "payload" not in eff_overrides:
        if not _has_header_ci(headers, "Content-Type"):
            headers["Content-Type"] = "application/x-www-form-urlencoded"
        return raw_body, raw_body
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
    return body, injected_payload


def _pop_cookie_header(headers: dict[str, str]) -> str:
    """Pop any case-insensitive ``Cookie`` header from ``headers`` and return its value."""
    existing_cookie = ""
    for key in list(headers):
        if key.lower() == "cookie":
            existing_cookie = headers.pop(key)
    return existing_cookie


def _assemble_carrier_request(
    *,
    carrier: str,
    param_name: str,
    sibling_fields: list[str],
    raw_query: str,
    eff_overrides: dict[str, Any],
    raw_payload: str,
    encoded_payload: str,
    encoding: str,
    is_xml: bool,
) -> tuple[dict[str, str], dict[str, str], str | None, str]:
    """Assemble ``(headers, params, body, injected_payload)`` for the chosen carrier."""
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
    if carrier == "query":
        params[param_name] = encoded_payload
    elif carrier == "json":
        body = _inject_json_carrier(
            headers,
            eff_overrides,
            param_name=param_name,
            sibling_fields=sibling_fields,
            raw_payload=raw_payload,
            encoded_payload=encoded_payload,
            encoding=encoding,
        )
    elif carrier == "body":
        body, injected_payload = _inject_body_carrier(
            headers,
            eff_overrides,
            param_name=param_name,
            sibling_fields=sibling_fields,
            encoded_payload=encoded_payload,
            is_xml=is_xml,
        )
    elif carrier == "header":
        headers[param_name] = encoded_payload
    elif carrier == "cookie":
        headers["Cookie"] = _merge_cookie_header(
            _pop_cookie_header(headers),
            eff_overrides.get("cookies"),
            extra_pair=(param_name, encoded_payload),
        )
    elif carrier != "path":
        params[param_name] = encoded_payload

    if eff_overrides.get("cookies") and carrier != "cookie":
        merged_cookie = _merge_cookie_header(
            _pop_cookie_header(headers),
            eff_overrides.get("cookies"),
        )
        if merged_cookie:
            headers["Cookie"] = merged_cookie
    return headers, params, body, injected_payload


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

    (
        raw_payload,
        override_payload,
        hyp_payload,
        template_payload,
        is_generic_sqli_hyp,
        payload_err,
    ) = _resolve_synthesis_payload(canonical_vuln, raw_vuln, template, hypothesis, eff_overrides)
    if payload_err is not None:
        return payload_err

    hints = _parse_param_hints(context.entry.parameter_hints)
    carrier, param_name = _resolve_carrier_and_param(hints, eff_overrides, template)
    raw_payload, adapt_err = _maybe_adapt_sqli_auth_payload(
        raw_payload,
        canonical_vuln=canonical_vuln,
        carrier=carrier,
        raw_entry=raw_entry,
        override_payload=override_payload,
        hyp_payload=hyp_payload,
        template_payload=template_payload,
        is_generic_sqli_hyp=is_generic_sqli_hyp,
    )
    if adapt_err is not None:
        return adapt_err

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

    sibling_fields = [
        name
        for prefix, name in hints
        if _normalize_carrier_name(prefix) == carrier and name and name != param_name
    ]
    headers, params, body, injected_payload = _assemble_carrier_request(
        carrier=carrier,
        param_name=param_name,
        sibling_fields=sibling_fields,
        raw_query=raw_query,
        eff_overrides=eff_overrides,
        raw_payload=raw_payload,
        encoded_payload=encoded_payload,
        encoding=encoding,
        is_xml=is_xml,
    )

    bad_header = _validate_headers(headers)
    if bad_header is not None:
        return ProbeSynthesisResult(
            probe=None,
            reason="invalid_header_value",
            details={"header": bad_header},
        )

    if "sink" in eff_overrides and eff_overrides["sink"] is not None:
        raw_override_sink = eff_overrides["sink"]
        if (
            not isinstance(raw_override_sink, dict)
            or _validate_sink_spec(raw_override_sink) is not None
        ):
            return ProbeSynthesisResult(
                probe=None,
                reason="invalid_sink_predicate",
                details={"sink": raw_override_sink},
            )

    blocked_status, block_markers, event_pattern = profile.effective_waf_defaults()
    sink = _resolve_sink_predicate(context, template, eff_overrides, raw_payload, encoded_payload)
    vuln_label = (
        canonical_vuln if canonical_vuln != VulnType.UNKNOWN.value else (raw_vuln or "unknown")
    )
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
    post_destructive = _check_probe_destructive(probe)
    if post_destructive is not None:
        return ProbeSynthesisResult(
            probe=None,
            reason="destructive_payload_rejected",
            details={"detail": post_destructive},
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


__all__ = [
    "ProbeSynthesisResult",
    "SAFE_SYNTHESIS_METHODS",
    "SYNTHESIS_CANARY_TOKEN",
    "is_destructive_payload",
    "synthesize_live_probe",
]
