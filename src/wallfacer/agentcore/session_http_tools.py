"""Controlled interactive sandbox HTTP request, diff, and reset tools."""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Callable, Mapping, Sequence
from typing import Any, Protocol

from wallfacer.agentcore import AgentTool, ToolInputError


class HttpSessionRunner(Protocol):
    """Minimal protocol satisfied by ``wallfacer.sandbox.SandboxHttpSession``."""

    @property
    def max_steps(self) -> int: ...

    @property
    def steps_used(self) -> int: ...

    def request(
        self,
        *,
        method: str = "GET",
        path: str = "/",
        params: Mapping[str, str] | None = None,
        headers: Mapping[str, str] | None = None,
        body: str | None = None,
        json_body: Any = None,
        auth_profile: str = "",
        channel: str = "",
        session_id: str = "default",
        chain_id: str = "",
        gate_id: str = "",
    ) -> Any: ...

    def reset(
        self,
        session_id: str | None = None,
        *,
        clear_history: bool = False,
    ) -> dict[str, Any]: ...

    def receipt_resolver(self) -> Callable[[str], Any]: ...

    def replay_closure(
        self,
        *,
        attack_receipt_ids: Sequence[str] = (),
        attack_steps: Sequence[Mapping[str, Any]] = (),
        attack_indicator_quote: str = "",
        attack_blocked_statuses: Sequence[int] = (400, 401, 403, 404, 409, 422),
        benign_steps: Sequence[Mapping[str, Any]] = (),
        benign_expected_statuses: Sequence[int] = (200, 201, 202, 204),
    ) -> Any: ...


class SandboxHttpRequestTool(AgentTool):
    """Send one stateful, sandbox-confined HTTP request and return a redacted receipt."""

    name = "sandbox_http_request"
    description = (
        "Execute one stateful HTTP request inside the isolated verification sandbox. "
        "Maintains per-(session_id, auth_profile) cookies, supports multi-role auth_profile "
        "switching (e.g. 'owner', 'attacker', 'anonymous'), enforces SSRF/non-destructive "
        "guardrails, redacts all secrets, and returns a verifiable HttpReceipt ID."
    )
    input_schema: dict[str, Any] = {
        "type": "object",
        "properties": {
            "method": {
                "type": "string",
                "enum": ["GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"],
                "default": "GET",
            },
            "path": {
                "type": "string",
                "description": "Relative request path starting with '/' (e.g. '/api/orders/123').",
            },
            "params": {
                "type": "object",
                "additionalProperties": {"type": "string"},
                "description": "Optional path template or query parameters.",
            },
            "headers": {
                "type": "object",
                "additionalProperties": {"type": "string"},
                "description": "Optional additional HTTP headers.",
            },
            "body": {
                "type": "string",
                "description": "Optional raw request body (mutually exclusive with json_body).",
            },
            "json_body": {
                "description": "Optional JSON request payload (sets Content-Type: application/json).",
            },
            "auth_profile": {
                "type": "string",
                "description": (
                    "Optional workspace auth_profile name (or 'anonymous' for unauthenticated). "
                    "Cookies are isolated per (session_id, auth_profile)."
                ),
            },
            "channel": {
                "type": "string",
                "enum": ["waf", "direct"],
                "description": "Target channel ('waf' or 'direct'; defaults to waf when configured).",
            },
            "session_id": {
                "type": "string",
                "default": "default",
                "description": "Logical session identifier for cookie jar isolation.",
            },
            "chain_id": {"type": "string"},
            "gate_id": {"type": "string"},
            "extract_fields": {
                "type": "object",
                "additionalProperties": {"type": "string"},
                "description": (
                    "Optional named extractors applied to the redacted response body for "
                    "multi-step chaining: use 'json:a.b.c' for dot-separated JSON keys or "
                    "'regex:<pattern>' (first capture group or full match)."
                ),
            },
        },
        "required": ["path"],
    }

    def __init__(self, session: HttpSessionRunner) -> None:
        self._session = session

    def execute(self, args: dict[str, Any]) -> dict[str, Any]:
        path = str(args.get("path") or "").strip()
        if not path:
            raise ToolInputError("'path' must be a non-empty string starting with '/'.")
        raw_params = args.get("params")
        if raw_params is not None and not isinstance(raw_params, Mapping):
            raise ToolInputError("'params' must be an object mapping strings to strings.")
        raw_headers = args.get("headers")
        if raw_headers is not None and not isinstance(raw_headers, Mapping):
            raise ToolInputError("'headers' must be an object mapping strings to strings.")
        raw_body = args.get("body")
        if raw_body is not None and not isinstance(raw_body, str):
            raise ToolInputError("'body' must be a string.")
        json_body = args.get("json_body")

        try:
            record = self._session.request(
                method=str(args.get("method") or "GET"),
                path=path,
                params=raw_params,
                headers=raw_headers,
                body=raw_body,
                json_body=json_body,
                auth_profile=str(args.get("auth_profile") or ""),
                channel=str(args.get("channel") or ""),
                session_id=str(args.get("session_id") or "default"),
                chain_id=str(args.get("chain_id") or ""),
                gate_id=str(args.get("gate_id") or ""),
            )
        except (ValueError, RuntimeError) as exc:
            raise ToolInputError(str(exc)) from exc

        payload = record.to_dict() if hasattr(record, "to_dict") else dict(record)
        raw_extract = args.get("extract_fields")
        if raw_extract is not None:
            if not isinstance(raw_extract, Mapping):
                raise ToolInputError("'extract_fields' must be an object mapping names to extractor specs.")
            body_text = _extract_body_text(payload)
            payload["extracted_fields"] = _extract_response_fields(body_text, raw_extract)
        payload["steps_used"] = self._session.steps_used
        payload["steps_remaining"] = max(0, self._session.max_steps - self._session.steps_used)
        return payload


def _extract_body_text(payload: Mapping[str, Any]) -> str:
    """Return the redacted response body from a SessionStepRecord or HttpReceipt mapping."""
    for key in ("body_snippet", "response_body_snippet"):
        val = payload.get(key)
        if isinstance(val, str):
            return val
    return ""


def _extract_response_fields(body_text: str, specs: Mapping[str, Any]) -> dict[str, Any]:
    """Extract named fields from a redacted HTTP response body via json: or regex: specs."""
    parsed_json: Any = None
    json_attempted = False
    extracted: dict[str, Any] = {}
    for field_name, raw_spec in specs.items():
        name = str(field_name).strip()
        spec = str(raw_spec or "").strip()
        if not name or not spec:
            continue
        if spec.startswith("json:"):
            if not json_attempted:
                json_attempted = True
                try:
                    parsed_json = json.loads(body_text)
                except ValueError:
                    parsed_json = None
            cur = parsed_json
            for part in spec[5:].split("."):
                if isinstance(cur, Mapping) and part in cur:
                    cur = cur[part]
                elif isinstance(cur, list) and part.isdigit() and int(part) < len(cur):
                    cur = cur[int(part)]
                else:
                    cur = None
                    break
            extracted[name] = cur
        elif spec.startswith("regex:"):
            pattern = spec[6:]
            try:
                match = re.search(pattern, body_text)
            except re.error as exc:
                raise ToolInputError(f"Invalid regex in extract_fields[{name!r}]: {exc}") from exc
            if match is None:
                extracted[name] = None
            elif match.groups():
                extracted[name] = match.group(1)
            else:
                extracted[name] = match.group(0)
        else:
            raise ToolInputError(
                f"Unsupported extractor spec for {name!r}: {spec!r}. Use 'json:<path>' or 'regex:<pattern>'."
            )
    return extracted


def _find_first_diff_offset(excerpts_by_profile: Mapping[str, str]) -> int | None:
    """Return the earliest character offset where any two profile snippets diverge."""
    texts = list(excerpts_by_profile.values())
    if len(texts) < 2:
        return None
    baseline = texts[0]
    earliest: int | None = None
    for other in texts[1:]:
        if other == baseline:
            continue
        limit = min(len(baseline), len(other))
        idx = limit
        for pos in range(limit):
            if baseline[pos] != other[pos]:
                idx = pos
                break
        if earliest is None or idx < earliest:
            earliest = idx
    return earliest


class SandboxDiffRequestTool(AgentTool):
    """Execute one HTTP request template across multiple auth_profiles and diff responses."""

    name = "sandbox_diff_request"
    description = (
        "Send the same HTTP request across 2 to 5 workspace auth_profiles (including 'anonymous') "
        "inside the isolated sandbox, issuing an independent verifiable HttpReceipt per profile "
        "and returning a structured status/length/JSON-key differential matrix to expose "
        "authorization boundary anomalies without domain-specific rules."
    )
    input_schema: dict[str, Any] = {
        "type": "object",
        "properties": {
            "method": {
                "type": "string",
                "enum": ["GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"],
                "default": "GET",
            },
            "path": {
                "type": "string",
                "description": "Relative request path starting with '/'.",
            },
            "profiles": {
                "type": "array",
                "items": {"type": "string"},
                "minItems": 2,
                "maxItems": 5,
                "description": "2 to 5 auth_profile names (e.g. ['admin', 'user_a', 'anonymous']).",
            },
            "params": {
                "type": "object",
                "additionalProperties": {"type": "string"},
            },
            "headers": {
                "type": "object",
                "additionalProperties": {"type": "string"},
            },
            "body": {"type": "string"},
            "json_body": {},
            "channel": {"type": "string", "enum": ["waf", "direct"]},
            "session_id": {"type": "string", "default": "diff"},
            "chain_id": {"type": "string"},
            "gate_id": {"type": "string"},
        },
        "required": ["path", "profiles"],
    }

    def __init__(self, session: HttpSessionRunner) -> None:
        self._session = session

    def execute(self, args: dict[str, Any]) -> dict[str, Any]:
        path = str(args.get("path") or "").strip()
        if not path:
            raise ToolInputError("'path' must be a non-empty string starting with '/'.")
        raw_profiles = args.get("profiles")
        if not isinstance(raw_profiles, list) or len(raw_profiles) < 2 or len(raw_profiles) > 5:
            raise ToolInputError("'profiles' must be a list of 2 to 5 auth_profile names.")
        profiles = list(dict.fromkeys(str(p).strip() for p in raw_profiles if str(p).strip()))
        if len(profiles) < 2:
            raise ToolInputError(
                "'profiles' must contain at least 2 distinct non-empty auth_profile names."
            )

        raw_params = args.get("params")
        if raw_params is not None and not isinstance(raw_params, Mapping):
            raise ToolInputError("'params' must be an object mapping strings to strings.")
        raw_headers = args.get("headers")
        if raw_headers is not None and not isinstance(raw_headers, Mapping):
            raise ToolInputError("'headers' must be an object mapping strings to strings.")
        raw_body = args.get("body")
        if raw_body is not None and not isinstance(raw_body, str):
            raise ToolInputError("'body' must be a string.")

        per_profile: dict[str, dict[str, Any]] = {}
        status_codes: dict[str, int | None] = {}
        content_lengths: dict[str, int] = {}
        body_hashes: dict[str, str] = {}
        excerpts_by_profile: dict[str, str] = {}
        json_keys: dict[str, set[str]] = {}

        for profile in profiles:
            try:
                record = self._session.request(
                    method=str(args.get("method") or "GET"),
                    path=path,
                    params=raw_params,
                    headers=raw_headers,
                    body=raw_body,
                    json_body=args.get("json_body"),
                    auth_profile=profile,
                    channel=str(args.get("channel") or ""),
                    session_id=str(args.get("session_id") or "diff"),
                    chain_id=str(args.get("chain_id") or ""),
                    gate_id=str(args.get("gate_id") or ""),
                )
            except (ValueError, RuntimeError) as exc:
                raise ToolInputError(f"Profile {profile!r} request failed: {exc}") from exc
            rec_dict = record.to_dict() if hasattr(record, "to_dict") else dict(record)
            excerpt = _extract_body_text(rec_dict)
            excerpts_by_profile[profile] = excerpt
            status = rec_dict.get("status_code")
            status_codes[profile] = int(status) if isinstance(status, int) else None
            raw_resp_len = rec_dict.get("response_length")
            true_len = (
                int(raw_resp_len)
                if isinstance(raw_resp_len, int) and raw_resp_len > 0
                else len(excerpt)
            )
            content_lengths[profile] = true_len
            raw_hash = str(rec_dict.get("body_sha256") or "").strip()
            body_hash = (
                raw_hash
                if raw_hash
                else hashlib.sha256(excerpt.encode("utf-8", errors="replace")).hexdigest()
            )
            body_hashes[profile] = body_hash
            per_profile[profile] = {
                "receipt_id": rec_dict.get("receipt_id"),
                "raw_ref": rec_dict.get("raw_ref"),
                "status_code": status_codes[profile],
                "content_length": true_len,
                "body_sha256": body_hash[:16],
                "body_snippet": excerpt[:400],
            }
            try:
                parsed = json.loads(excerpt)
                if isinstance(parsed, dict):
                    json_keys[profile] = set(str(k) for k in parsed.keys())
            except ValueError:
                pass

        unique_statuses = {s for s in status_codes.values() if s is not None}
        unique_hashes = {h for h in body_hashes.values() if h}
        body_diverged = len(unique_hashes) > 1
        lengths = list(content_lengths.values())
        all_keys = set().union(*json_keys.values()) if json_keys else set()
        json_key_diffs = (
            {p: sorted(all_keys - keys) for p, keys in json_keys.items() if all_keys - keys}
            if len(json_keys) >= 2
            else {}
        )
        first_diff_offset: int | None = None
        diff_excerpts: dict[str, str] = {}
        diff_beyond_snippet = False
        if body_diverged:
            first_diff_offset = _find_first_diff_offset(excerpts_by_profile)
            if first_diff_offset is not None:
                start = max(0, first_diff_offset - 40)
                end = start + 280
                diff_excerpts = {p: text[start:end] for p, text in excerpts_by_profile.items()}
            else:
                diff_beyond_snippet = True
        return {
            "method": str(args.get("method") or "GET").upper(),
            "path": path,
            "profiles": profiles,
            "status_codes": status_codes,
            "content_lengths": content_lengths,
            "status_diverged": len(unique_statuses) > 1,
            "body_diverged": body_diverged,
            "length_spread": (max(lengths) - min(lengths)) if lengths else 0,
            "first_diff_offset": first_diff_offset,
            "diff_beyond_snippet": diff_beyond_snippet,
            "diff_excerpts": diff_excerpts,
            "json_missing_keys_by_profile": json_key_diffs,
            "per_profile": per_profile,
            "steps_used": self._session.steps_used,
            "steps_remaining": max(0, self._session.max_steps - self._session.steps_used),
        }


class SandboxSessionResetTool(AgentTool):
    """Reset stored cookies for a sandbox HTTP session (or all sessions).

    Clearing step history never replenishes the monotonic ``max_steps`` budget.
    """

    name = "sandbox_session_reset"
    description = (
        "Clear stored cookies in the interactive sandbox HTTP session so the Agent can "
        "start a clean multi-step verification sequence."
    )
    input_schema: dict[str, Any] = {
        "type": "object",
        "properties": {
            "session_id": {
                "type": "string",
                "description": "Specific session_id to reset; omit to reset all sessions.",
            },
            "clear_history": {
                "type": "boolean",
                "default": False,
                "description": (
                    "If true, also clear recorded step history (does not reset the "
                    "max_steps execution budget)."
                ),
            },
        },
    }

    def __init__(self, session: HttpSessionRunner) -> None:
        self._session = session

    def execute(self, args: dict[str, Any]) -> dict[str, Any]:
        raw_sid = args.get("session_id")
        session_id = str(raw_sid).strip() if raw_sid is not None and str(raw_sid).strip() else None
        clear_history = bool(args.get("clear_history", False))
        return self._session.reset(session_id=session_id, clear_history=clear_history)



__all__ = [
    "HttpSessionRunner",
    "SandboxDiffRequestTool",
    "SandboxHttpRequestTool",
    "SandboxSessionResetTool",
    "_extract_response_fields",
    "_find_first_diff_offset",
]
