"""Controlled interactive sandbox HTTP session tools for Agents (M15-1).

Uses a structural :class:`HttpSessionRunner` protocol so ``agentcore`` never
introduces an eager import dependency on ``wallfacer.sandbox``.
"""

from __future__ import annotations

import hashlib
import json
import re
import urllib.parse
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from typing import Any, Protocol

from wallfacer.agentcore import AgentTool, Redactor, RegexRedactor, ToolInputError
from wallfacer.agentcore.confinement import (
    DEFAULT_MAX_FILE_BYTES,
    CodeAuditSessionState,
    normalize_roots,
    verify_code_anchor,
)
from wallfacer.agentcore.topology import (
    _find_matching_endpoint,
    _split_method_and_path,
    wire_stateful_finding_topology,
)
from wallfacer.models import (
    ControlLayer,
    EdgeOrigin,
    Evidence,
    EvidenceGrade,
    GraphProvenance,
    NodeType,
    RelationType,
    ReviewStatus,
    SecurityEdge,
    SecurityNode,
    VulnType,
)
from wallfacer.vulns import normalize_vuln_type

_TEMPLATE_SEG_RE = re.compile(r"(\{[^/}]+\}|:[A-Za-z_][A-Za-z0-9_]*|<[^/>]+>)")


def _normalize_http_path(raw: str) -> str:
    text = str(raw or "").strip()
    if "://" in text:
        text = urllib.parse.urlsplit(text).path
    else:
        text = text.split("?", 1)[0].split("#", 1)[0]
    cleaned = "/" + text.strip("/") if text.strip("/") else "/"
    return cleaned


def _endpoint_path_matches(template_path: str, observed_path: str) -> bool:
    norm_tpl = _normalize_http_path(template_path)
    norm_obs = _normalize_http_path(observed_path)
    if norm_tpl == norm_obs:
        return True
    if not _TEMPLATE_SEG_RE.search(norm_tpl):
        return False
    parts: list[str] = []
    pos = 0
    for match in _TEMPLATE_SEG_RE.finditer(norm_tpl):
        parts.append(re.escape(norm_tpl[pos : match.start()]))
        parts.append(r"[^/]+")
        pos = match.end()
    parts.append(re.escape(norm_tpl[pos:]))
    pattern = "^" + "".join(parts) + "$"
    return re.match(pattern, norm_obs) is not None


def _match_endpoint_for_observation(
    store: Any,
    project_id: str,
    method: str,
    entry_point: str,
) -> str | None:
    if store is None or not hasattr(store, "list_nodes"):
        return None
    obs_method, obs_path = _split_method_and_path(entry_point, method)
    matched = _find_matching_endpoint(
        list(store.list_nodes(project_id=project_id)),
        obs_method,
        obs_path,
    )
    return str(matched.node_id) if matched is not None else None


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


class RecordStatefulFindingTool(AgentTool):
    """Record an open-ended multi-step / business-logic finding backed by real HttpReceipts."""

    name = "record_stateful_finding"
    description = (
        "Record an evidence-backed multi-step or business-logic finding verified inside the "
        "interactive sandbox session. Mechanically validates that every cited receipt_id was "
        "actually produced by the session and that any verbatim_quotes appear in the real "
        "HTTP receipt corpus (zero hallucinated findings)."
    )
    input_schema: dict[str, Any] = {
        "type": "object",
        "properties": {
            "title": {"type": "string", "description": "Concise finding title"},
            "vuln_type": {
                "type": "string",
                "description": (
                    "Vulnerability class or open-ended business-logic label "
                    "(e.g. 'workflow_bypass', 'business_logic', 'IDOR', 'mass_assignment')"
                ),
            },
            "summary": {"type": "string", "description": "Root cause and impact summary"},
            "receipt_ids": {
                "type": "array",
                "items": {"type": "string"},
                "description": "Ordered list of HttpReceipt IDs (or receipt:<id>) proving the chain",
            },
            "verbatim_quotes": {
                "type": "object",
                "additionalProperties": {"type": "string"},
                "description": "Optional map of receipt_id -> exact substring expected in that receipt",
            },
            "entry_point": {"type": "string", "description": "Primary HTTP entry path"},
            "file_path": {"type": "string", "description": "Optional hint source file path (does not promote without evidence_refs)"},
            "start_line": {"type": "integer", "description": "Optional hint source start line"},
            "evidence_refs": {
                "type": "array",
                "items": {"type": "string"},
                "description": "Optional machine-checked source refs ('path:start-end') to immediately grade as code_anchored",
            },
            "code_quotes": {
                "type": "object",
                "additionalProperties": {"type": "string"},
                "description": (
                    "Optional verbatim code snippet per evidence_ref. OMIT when you have already "
                    "read those exact lines via read_code_context in this session (required only "
                    "when no code-read session is active, e.g. stateless MCP)."
                ),
            },
            "remediation_title": {"type": "string", "description": "Optional code-grounded fix title"},
            "remediation_patch_preview": {
                "type": "string",
                "description": "Optional minimal code patch preview",
            },
            "verdict": {
                "type": "string",
                "enum": ["confirmed", "refuted"],
                "default": "confirmed",
                "description": (
                    "Use 'refuted' when recording a runtime refutation or correction note "
                    "(e.g. confirming an authorization guard holds or superseding a false claim) "
                    "so it does not pollute confirmed findings."
                ),
            },
        },
        "required": ["title", "vuln_type", "summary", "receipt_ids"],
    }

    def __init__(
        self,
        session: HttpSessionRunner,
        *,
        store: Any = None,
        project_id: str = "default",
        redactor: Redactor | None = None,
        code_roots: Sequence[str | Path] | None = None,
        code_session: CodeAuditSessionState | None = None,
        max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
    ) -> None:
        self._session = session
        self._store = store
        self._project_id = project_id
        self._redactor: Redactor = redactor if redactor is not None else RegexRedactor()
        self._code_roots: tuple[Path, ...] = (
            tuple(normalize_roots(code_roots[0], code_roots)) if code_roots else ()
        )
        self._code_session = code_session
        self._max_file_bytes = max_file_bytes

    def execute(self, args: dict[str, Any]) -> dict[str, Any]:
        title = self._redactor.redact_text(str(args.get("title") or "").strip())
        vuln_raw = str(args.get("vuln_type") or "").strip()
        summary = self._redactor.redact_text(str(args.get("summary") or "").strip())
        raw_rids = args.get("receipt_ids")
        if not title or not vuln_raw or not summary:
            raise ToolInputError("'title', 'vuln_type', and 'summary' must all be non-empty.")
        if not isinstance(raw_rids, list) or not raw_rids:
            raise ToolInputError("'receipt_ids' must be a non-empty list of HttpReceipt IDs.")

        resolver = self._session.receipt_resolver()
        resolved_receipts: list[Any] = []
        seen_ids: set[str] = set()
        for item in raw_rids:
            rid = str(item or "").strip()
            if not rid:
                raise ToolInputError("receipt_ids cannot contain empty entries.")
            receipt = resolver(rid)
            if receipt is None:
                raise ToolInputError(
                    f"Receipt '{rid}' not found in sandbox session store; refusing unverified finding."
                )
            if receipt.receipt_id not in seen_ids:
                seen_ids.add(receipt.receipt_id)
                resolved_receipts.append(receipt)

        raw_quotes = args.get("verbatim_quotes")
        if raw_quotes is not None:
            if not isinstance(raw_quotes, Mapping):
                raise ToolInputError("'verbatim_quotes' must be a dict mapping receipt_id to quote.")
            for q_rid, q_text in raw_quotes.items():
                quote = str(q_text or "")
                receipt = resolver(str(q_rid))
                if receipt is None:
                    raise ToolInputError(
                        f"verbatim_quotes references unknown receipt '{q_rid}'."
                    )
                corpus = receipt.searchable_response_text()
                if not quote or quote not in corpus:
                    raise ToolInputError(
                        f"Verbatim quote mismatch for receipt '{receipt.receipt_id}': "
                        "quote does not appear in the recorded sandbox response."
                    )

        raw_code_refs = args.get("evidence_refs")
        canonical_code_refs: tuple[str, ...] = ()
        code_evidences: tuple[Evidence, ...] = ()
        anchored_rel = ""
        anchored_start = 0
        anchored_end = 0
        if raw_code_refs is not None:
            if not self._code_roots:
                raise ToolInputError(
                    "evidence_refs cannot be verified because no confined code roots are configured."
                )
            canonical_code_refs, code_evidences, anchored_rel, anchored_start, anchored_end = (
                verify_code_anchor(
                    raw_code_refs,
                    roots=self._code_roots,
                    session=self._code_session,
                    code_quotes=args.get("code_quotes"),
                    max_file_bytes=self._max_file_bytes,
                    tool_name=self.name,
                )
            )

        is_anchored = bool(canonical_code_refs)
        raw_verdict = str(args.get("verdict") or "").strip().lower()
        title_lower = title.lower()
        inferred_refuted = title_lower.startswith(
            ("refuted:", "refuted -", "refuted —", "corrected:", "correction:", "not exploitable:")
        )
        is_refuted = raw_verdict == "refuted" or (not raw_verdict and inferred_refuted)
        if is_refuted:
            grade = EvidenceGrade.REFUTED
            review_status = ReviewStatus.REFUTED
        else:
            grade = EvidenceGrade.CODE_ANCHORED if is_anchored else EvidenceGrade.OBSERVED
            review_status = ReviewStatus.CONFIRMED
        canonical_vuln = normalize_vuln_type(vuln_raw)
        primitive = (
            "identity_abuse"
            if canonical_vuln in (VulnType.IDOR.value, VulnType.AUTH_BYPASS.value, VulnType.UNKNOWN.value)
            else ""
        )
        last_rcpt = resolved_receipts[-1]
        entry_point = self._redactor.redact_text(
            str(args.get("entry_point") or last_rcpt.url or "/").strip()
        )
        hint_file = str(args.get("file_path") or "").strip()
        raw_line = args.get("start_line")
        hint_line = int(raw_line) if isinstance(raw_line, int) and raw_line > 0 else 0
        rem_title = self._redactor.redact_text(str(args.get("remediation_title") or "").strip())
        rem_patch = self._redactor.redact_text(
            str(args.get("remediation_patch_preview") or "").strip()
        )

        evidences = [
            Evidence(
                source="sandbox:stateful-session",
                location=f"{rcpt.method} {rcpt.url}",
                summary=f"Step receipt {rcpt.receipt_id} returned HTTP {rcpt.status_code}",
                raw_ref=rcpt.raw_ref,
            )
            for rcpt in resolved_receipts
        ]
        evidences.extend(code_evidences)

        node_type = NodeType.CODE_SINK if is_anchored else NodeType.RUNTIME_OBSERVATION
        node_id = (
            f"sink:stateful:{last_rcpt.receipt_id}"
            if is_anchored
            else f"obs:stateful:{last_rcpt.receipt_id}"
        )
        matched_endpoint: str | None = None
        if self._store is not None and hasattr(self._store, "upsert_node"):
            check_ids = [node_id]
            sibling_obs = f"obs:stateful:{last_rcpt.receipt_id}"
            sibling_sink = f"sink:stateful:{last_rcpt.receipt_id}"
            for sib in (sibling_obs, sibling_sink):
                if sib not in check_ids:
                    check_ids.append(sib)
            if hasattr(self._store, "get_node") and not is_refuted:
                for cid in check_ids:
                    existing_node = self._store.get_node(cid, project_id=self._project_id)
                    if existing_node is not None and (
                        existing_node.review_status is ReviewStatus.REFUTED
                        or bool(existing_node.attributes.get("suppressed"))
                    ):
                        raise ToolInputError(
                            f"Node '{cid}' is already marked REFUTED and cannot be overwritten "
                            "as confirmed by record_stateful_finding; record under a new receipt or "
                            "keep verdict='refuted'."
                        )
            rcpt_channel = str(getattr(last_rcpt, "channel", "") or "").strip().lower()
            rcpt_auth_profile = str(getattr(last_rcpt, "auth_profile", "") or "").strip()
            last_status_code = int(getattr(last_rcpt, "status_code", 0) or 0)
            attrs: dict[str, Any] = {
                "vuln_type": canonical_vuln,
                "vuln_type_raw": vuln_raw,
                "summary": summary,
                "entry_point": entry_point,
                "method": str(getattr(last_rcpt, "method", "") or "").upper(),
                "last_status_code": last_status_code,
                "receipt_ids": [r.receipt_id for r in resolved_receipts],
                "verified_by_stateful_session": True,
                "evidence_grade": grade.value,
            }
            if rcpt_channel:
                attrs["channel"] = rcpt_channel
                attrs["waf_traversed"] = rcpt_channel == "waf"
            if rcpt_auth_profile:
                attrs["auth_profile"] = rcpt_auth_profile
            if primitive:
                attrs["primitive_type"] = primitive
            if is_anchored:
                attrs["evidence_refs"] = list(canonical_code_refs)
                attrs["file"] = anchored_rel
                attrs["line"] = anchored_start
                attrs["end_line"] = anchored_end
            else:
                if hint_file:
                    attrs["hint_file"] = hint_file
                if hint_line:
                    attrs["hint_line"] = hint_line
            if rem_title:
                attrs["remediation_title"] = rem_title
            if rem_patch:
                attrs["remediation_patch_preview"] = rem_patch
            if is_anchored:
                matched_endpoint = _match_endpoint_for_observation(
                    self._store,
                    self._project_id,
                    str(getattr(last_rcpt, "method", "") or ""),
                    entry_point,
                )
                if matched_endpoint is not None:
                    attrs["endpoint_node_id"] = matched_endpoint
            node = SecurityNode(
                node_id=node_id,
                node_type=node_type,
                layer=ControlLayer.CODE,
                name=title,
                attributes=attrs,
                evidence=tuple(evidences),
                project_id=self._project_id,
                provenance=GraphProvenance.AGENT_ANCHORED,
                review_status=review_status,
            )
            self._store.upsert_node(node)
            if is_anchored and not is_refuted and matched_endpoint is not None and hasattr(self._store, "upsert_edge"):
                self._store.upsert_edge(
                    SecurityEdge(
                        source_id=matched_endpoint,
                        target_id=node_id,
                        relation=RelationType.CALLS,
                        confidence=0.9,
                        evidence=code_evidences,
                        project_id=self._project_id,
                        origin=EdgeOrigin.AGENT_ANCHORED,
                        provenance=GraphProvenance.AGENT_ANCHORED,
                        review_status=ReviewStatus.CONFIRMED,
                    )
                )
            wiring_info: dict[str, Any] = {}
            if not is_refuted:
                wiring_info = wire_stateful_finding_topology(
                    self._store, self._project_id, node
                )
                if matched_endpoint is None and wiring_info.get("endpoint_node_id"):
                    matched_endpoint = str(wiring_info["endpoint_node_id"])

        out: dict[str, Any] = {
            "recorded": True,
            "node_id": node_id,
            "node_type": node_type.value,
            "evidence_grade": grade.value,
            "title": title,
            "vuln_type": canonical_vuln,
            "vuln_type_raw": vuln_raw,
            "primitive_type": primitive or "code_exec",
            "verified_receipt_ids": [r.receipt_id for r in resolved_receipts],
            "evidence_count": len(evidences),
            "remediation_title": rem_title,
        }
        if is_anchored:
            out["evidence_refs"] = list(canonical_code_refs)
            out["endpoint_node_id"] = matched_endpoint
            out["endpoint_unresolved"] = matched_endpoint is None
        else:
            if matched_endpoint is not None:
                out["endpoint_node_id"] = matched_endpoint
            out["next_action"] = "anchor_runtime_observation"
        return out


class AnchorRuntimeObservationTool(AgentTool):
    """Promote an ``observed`` runtime observation to a ``code_anchored`` ``CODE_SINK``."""

    name = "anchor_runtime_observation"
    description = (
        "Bind an observed runtime finding (obs:stateful:...) to verified source-code lines "
        "(evidence_refs + code_quotes when no read session is active), promoting it to a "
        "code_anchored CODE_SINK linked via OBSERVED_AS and CALLS."
    )
    input_schema: dict[str, Any] = {
        "type": "object",
        "properties": {
            "observation_id": {
                "type": "string",
                "description": "Node ID of the RUNTIME_OBSERVATION to anchor (e.g. obs:stateful:<id>)",
            },
            "evidence_refs": {
                "type": "array",
                "items": {"type": "string"},
                "description": "Verified source-code line references ('path:start-end')",
            },
            "code_quotes": {
                "type": "object",
                "additionalProperties": {"type": "string"},
                "description": (
                    "Optional verbatim code snippet per evidence_ref. OMIT when you have already "
                    "read those exact lines via read_code_context in this session (required only "
                    "when no code-read session is active, e.g. stateless MCP)."
                ),
            },
            "rationale": {
                "type": "string",
                "description": "Explanation of how the referenced code causes the observed behavior",
            },
            "endpoint_node_id": {
                "type": "string",
                "description": "Optional explicit CODE_ENDPOINT node_id to link via CALLS",
            },
            "remediation_title": {"type": "string"},
            "remediation_patch_preview": {"type": "string"},
        },
        "required": ["observation_id", "evidence_refs"],
    }

    def __init__(
        self,
        *,
        store: Any = None,
        project_id: str = "default",
        redactor: Redactor | None = None,
        code_roots: Sequence[str | Path] | None = None,
        code_session: CodeAuditSessionState | None = None,
        max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
    ) -> None:
        self._store = store
        self._project_id = project_id
        self._redactor: Redactor = redactor if redactor is not None else RegexRedactor()
        self._code_roots: tuple[Path, ...] = (
            tuple(normalize_roots(code_roots[0], code_roots)) if code_roots else ()
        )
        self._code_session = code_session
        self._max_file_bytes = max_file_bytes

    def execute(self, args: dict[str, Any]) -> dict[str, Any]:
        if self._store is None or not hasattr(self._store, "get_node"):
            raise ToolInputError("anchor_runtime_observation requires an active graph store.")
        obs_id = str(args.get("observation_id") or "").strip()
        if not obs_id:
            raise ToolInputError("'observation_id' must be non-empty.")
        obs_node = self._store.get_node(obs_id, project_id=self._project_id)
        if obs_node is None or obs_node.node_type != NodeType.RUNTIME_OBSERVATION:
            raise ToolInputError(
                f"Runtime observation '{obs_id}' not found in project '{self._project_id}'."
            )
        if (
            obs_node.review_status is ReviewStatus.REFUTED
            or bool(obs_node.attributes.get("suppressed"))
            or obs_node.attributes.get("evidence_grade") == EvidenceGrade.REFUTED.value
        ):
            raise ToolInputError(
                f"Runtime observation '{obs_id}' has been refuted and cannot be anchored."
            )
        if not self._code_roots:
            raise ToolInputError(
                "anchor_runtime_observation requires confined code roots to verify evidence_refs."
            )

        canonical_refs, code_evidences, primary_rel, primary_start, primary_end = (
            verify_code_anchor(
                args.get("evidence_refs"),
                roots=self._code_roots,
                session=self._code_session,
                code_quotes=args.get("code_quotes"),
                max_file_bytes=self._max_file_bytes,
                tool_name=self.name,
            )
        )

        explicit_ep = str(args.get("endpoint_node_id") or "").strip()
        matched_endpoint: str | None = None
        if explicit_ep:
            ep_node = self._store.get_node(explicit_ep, project_id=self._project_id)
            if ep_node is None or ep_node.node_type != NodeType.CODE_ENDPOINT:
                raise ToolInputError(
                    f"endpoint_node_id '{explicit_ep}' does not refer to a CODE_ENDPOINT."
                )
            matched_endpoint = ep_node.node_id
        else:
            matched_endpoint = _match_endpoint_for_observation(
                self._store,
                self._project_id,
                str(obs_node.attributes.get("method") or ""),
                str(obs_node.attributes.get("entry_point") or ""),
            )

        suffix = obs_id[len("obs:stateful:") :] if obs_id.startswith("obs:stateful:") else obs_id
        sink_id = f"sink:stateful:{suffix}"
        existing_sink = self._store.get_node(sink_id, project_id=self._project_id)
        if existing_sink is not None and (
            existing_sink.review_status is ReviewStatus.REFUTED
            or bool(existing_sink.attributes.get("suppressed"))
        ):
            raise ToolInputError(
                f"Target sink '{sink_id}' is already marked REFUTED and cannot be overwritten "
                "as confirmed by anchor_runtime_observation."
            )
        rationale = self._redactor.redact_text(str(args.get("rationale") or "").strip())
        rem_title = self._redactor.redact_text(
            str(args.get("remediation_title") or obs_node.attributes.get("remediation_title") or "").strip()
        )
        rem_patch = self._redactor.redact_text(
            str(
                args.get("remediation_patch_preview")
                or obs_node.attributes.get("remediation_patch_preview")
                or ""
            ).strip()
        )

        sink_attrs = dict(obs_node.attributes)
        sink_attrs.pop("hint_file", None)
        sink_attrs.pop("hint_line", None)
        sink_attrs["evidence_grade"] = EvidenceGrade.CODE_ANCHORED.value
        sink_attrs["evidence_refs"] = list(canonical_refs)
        sink_attrs["file"] = primary_rel
        sink_attrs["line"] = primary_start
        sink_attrs["end_line"] = primary_end
        sink_attrs["observation_id"] = obs_id
        if matched_endpoint is not None:
            sink_attrs["endpoint_node_id"] = matched_endpoint
        if rationale:
            sink_attrs["anchor_rationale"] = rationale
        if rem_title:
            sink_attrs["remediation_title"] = rem_title
        if rem_patch:
            sink_attrs["remediation_patch_preview"] = rem_patch

        sink_node = SecurityNode(
            node_id=sink_id,
            node_type=NodeType.CODE_SINK,
            layer=ControlLayer.CODE,
            name=obs_node.name,
            attributes=sink_attrs,
            evidence=tuple(obs_node.evidence) + code_evidences,
            project_id=self._project_id,
            provenance=GraphProvenance.AGENT_ANCHORED,
            review_status=ReviewStatus.CONFIRMED,
        )
        self._store.upsert_node(sink_node)

        updated_obs_attrs = dict(obs_node.attributes)
        updated_obs_attrs["evidence_grade"] = EvidenceGrade.CODE_ANCHORED.value
        updated_obs_attrs["promoted_node_id"] = sink_id
        updated_obs_attrs["evidence_refs"] = list(canonical_refs)
        updated_obs = SecurityNode(
            node_id=obs_node.node_id,
            node_type=NodeType.RUNTIME_OBSERVATION,
            layer=obs_node.layer,
            name=obs_node.name,
            attributes=updated_obs_attrs,
            evidence=tuple(obs_node.evidence) + code_evidences,
            project_id=self._project_id,
            provenance=GraphProvenance.AGENT_ANCHORED,
            review_status=ReviewStatus.CONFIRMED,
        )
        self._store.upsert_node(updated_obs)

        created_edges: list[dict[str, str]] = []
        if hasattr(self._store, "upsert_edge"):
            self._store.upsert_edge(
                SecurityEdge(
                    source_id=obs_id,
                    target_id=sink_id,
                    relation=RelationType.OBSERVED_AS,
                    confidence=1.0,
                    evidence=code_evidences,
                    project_id=self._project_id,
                    origin=EdgeOrigin.AGENT_ANCHORED,
                    provenance=GraphProvenance.AGENT_ANCHORED,
                    review_status=ReviewStatus.CONFIRMED,
                )
            )
            created_edges.append(
                {"source_id": obs_id, "target_id": sink_id, "relation": RelationType.OBSERVED_AS.value}
            )
            if matched_endpoint is not None:
                self._store.upsert_edge(
                    SecurityEdge(
                        source_id=matched_endpoint,
                        target_id=sink_id,
                        relation=RelationType.CALLS,
                        confidence=0.9,
                        evidence=code_evidences,
                        project_id=self._project_id,
                        origin=EdgeOrigin.AGENT_ANCHORED,
                        provenance=GraphProvenance.AGENT_ANCHORED,
                        review_status=ReviewStatus.CONFIRMED,
                    )
                )
                created_edges.append(
                    {
                        "source_id": matched_endpoint,
                        "target_id": sink_id,
                        "relation": RelationType.CALLS.value,
                    }
                )
        wiring_info = wire_stateful_finding_topology(self._store, self._project_id, sink_node)
        if matched_endpoint is None and wiring_info.get("endpoint_node_id"):
            matched_endpoint = str(wiring_info["endpoint_node_id"])
        for edge_info in wiring_info.get("created_edges") or ():
            if edge_info not in created_edges:
                created_edges.append(edge_info)

        return {
            "anchored": True,
            "observation_id": obs_id,
            "sink_node_id": sink_id,
            "evidence_grade": EvidenceGrade.CODE_ANCHORED.value,
            "evidence_refs": list(canonical_refs),
            "file": primary_rel,
            "line": primary_start,
            "endpoint_node_id": matched_endpoint,
            "endpoint_unresolved": matched_endpoint is None,
            "created_edges": created_edges,
        }


class RefuteRuntimeObservationTool(AgentTool):
    """Mark an ``observed`` runtime observation as ``refuted`` with verifiable evidence."""

    name = "refute_runtime_observation"
    description = (
        "Mark a RUNTIME_OBSERVATION as refuted/suppressed when code or receipt evidence "
        "proves the observed behavior is expected or non-exploitable."
    )
    input_schema: dict[str, Any] = {
        "type": "object",
        "properties": {
            "observation_id": {"type": "string"},
            "rationale": {"type": "string"},
            "evidence_refs": {"type": "array", "items": {"type": "string"}},
            "code_quotes": {
                "type": "object",
                "additionalProperties": {"type": "string"},
            },
            "receipt_ids": {"type": "array", "items": {"type": "string"}},
        },
        "required": ["observation_id", "rationale"],
    }

    def __init__(
        self,
        session: HttpSessionRunner | None = None,
        *,
        store: Any = None,
        project_id: str = "default",
        redactor: Redactor | None = None,
        code_roots: Sequence[str | Path] | None = None,
        code_session: CodeAuditSessionState | None = None,
        max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
    ) -> None:
        self._session = session
        self._store = store
        self._project_id = project_id
        self._redactor: Redactor = redactor if redactor is not None else RegexRedactor()
        self._code_roots: tuple[Path, ...] = (
            tuple(normalize_roots(code_roots[0], code_roots)) if code_roots else ()
        )
        self._code_session = code_session
        self._max_file_bytes = max_file_bytes

    def execute(self, args: dict[str, Any]) -> dict[str, Any]:
        if self._store is None or not hasattr(self._store, "get_node"):
            raise ToolInputError("refute_runtime_observation requires an active graph store.")
        obs_id = str(args.get("observation_id") or "").strip()
        rationale = self._redactor.redact_text(str(args.get("rationale") or "").strip())
        if not obs_id or not rationale:
            raise ToolInputError("'observation_id' and 'rationale' must both be non-empty.")
        obs_node = self._store.get_node(obs_id, project_id=self._project_id)
        if obs_node is None or obs_node.node_type != NodeType.RUNTIME_OBSERVATION:
            raise ToolInputError(
                f"Runtime observation '{obs_id}' not found in project '{self._project_id}'."
            )

        extra_evidences: list[Evidence] = []
        raw_refs = args.get("evidence_refs")
        if raw_refs:
            if not self._code_roots:
                raise ToolInputError(
                    "evidence_refs cannot be verified without confined code roots."
                )
            _refs, code_ev, *_ = verify_code_anchor(
                raw_refs,
                roots=self._code_roots,
                session=self._code_session,
                code_quotes=args.get("code_quotes"),
                max_file_bytes=self._max_file_bytes,
                tool_name=self.name,
            )
            extra_evidences.extend(code_ev)

        raw_rids = args.get("receipt_ids")
        if raw_rids:
            if self._session is None:
                raise ToolInputError("receipt_ids cannot be verified without an active HTTP session.")
            resolver = self._session.receipt_resolver()
            for item in raw_rids:
                rid = str(item or "").strip()
                rcpt = resolver(rid)
                if rcpt is None:
                    raise ToolInputError(f"Receipt '{rid}' not found in sandbox session store.")
                extra_evidences.append(
                    Evidence(
                        source="sandbox:stateful-refutation",
                        location=f"{rcpt.method} {rcpt.url}",
                        summary=f"Refutation receipt {rcpt.receipt_id} returned HTTP {rcpt.status_code}",
                        raw_ref=rcpt.raw_ref,
                    )
                )

        if not extra_evidences:
            raise ToolInputError(
                "refute_runtime_observation requires verifiable evidence (evidence_refs or receipt_ids)."
            )

        updated_attrs = dict(obs_node.attributes)
        updated_attrs["evidence_grade"] = EvidenceGrade.REFUTED.value
        updated_attrs["review_status"] = "suppressed"
        updated_attrs["suppressed"] = True
        updated_attrs["refutation_rationale"] = rationale

        updated = SecurityNode(
            node_id=obs_node.node_id,
            node_type=NodeType.RUNTIME_OBSERVATION,
            layer=obs_node.layer,
            name=obs_node.name,
            attributes=updated_attrs,
            evidence=tuple(obs_node.evidence) + tuple(extra_evidences),
            project_id=self._project_id,
            provenance=GraphProvenance.AGENT_ANCHORED,
            review_status=ReviewStatus.REFUTED,
            layered_anchors=obs_node.layered_anchors,
        )
        self._store.upsert_node(updated)
        promoted_id = str(obs_node.attributes.get("promoted_node_id") or "").strip()
        if not promoted_id and obs_id.startswith("obs:stateful:"):
            promoted_id = f"sink:stateful:{obs_id[len('obs:stateful:') :]}"
        cascaded_sink_id: str | None = None
        if promoted_id:
            sink_node = self._store.get_node(promoted_id, project_id=self._project_id)
            if sink_node is not None:
                sink_attrs = dict(sink_node.attributes)
                sink_attrs["evidence_grade"] = EvidenceGrade.REFUTED.value
                sink_attrs["review_status"] = "suppressed"
                sink_attrs["suppressed"] = True
                sink_attrs["refutation_rationale"] = rationale
                self._store.upsert_node(
                    SecurityNode(
                        node_id=sink_node.node_id,
                        node_type=sink_node.node_type,
                        layer=sink_node.layer,
                        name=sink_node.name,
                        attributes=sink_attrs,
                        evidence=tuple(sink_node.evidence) + tuple(extra_evidences),
                        project_id=self._project_id,
                        provenance=GraphProvenance.AGENT_ANCHORED,
                        review_status=ReviewStatus.REFUTED,
                        layered_anchors=sink_node.layered_anchors,
                    )
                )
                cascaded_sink_id = sink_node.node_id
        res_out: dict[str, Any] = {
            "refuted": True,
            "observation_id": obs_id,
            "evidence_grade": EvidenceGrade.REFUTED.value,
            "evidence_count": len(updated.evidence),
        }
        if cascaded_sink_id is not None:
            res_out["cascaded_sink_id"] = cascaded_sink_id
        return res_out


class ReplayStatefulClosureTool(AgentTool):
    """Replay a recorded multi-step attack + benign control sequence to prove closure."""

    name = "replay_stateful_closure"
    description = (
        "Replay a multi-step attack sequence (by recorded receipt_ids or explicit steps) and "
        "benign control steps after a code patch. Returns closed=true only when the attack is "
        "neutralized AND every benign control step still succeeds; closure_eligible=true requires "
        "a code_anchored finding_id."
    )
    input_schema: dict[str, Any] = {
        "type": "object",
        "properties": {
            "finding_id": {
                "type": "string",
                "description": "Optional finding/observation node_id to bind closure proof to",
            },
            "attack_receipt_ids": {
                "type": "array",
                "items": {"type": "string"},
                "description": "Ordered receipt IDs from the original attack sequence to replay",
            },
            "attack_steps": {
                "type": "array",
                "items": {"type": "object"},
                "description": "Explicit attack step specs (alternative to attack_receipt_ids)",
            },
            "attack_indicator_quote": {
                "type": "string",
                "description": "Optional response substring that indicates the attack still succeeded",
            },
            "benign_steps": {
                "type": "array",
                "items": {"type": "object"},
                "description": "Benign control workflow steps that must still succeed after the fix",
            },
        },
    }

    def __init__(
        self,
        session: HttpSessionRunner,
        *,
        store: Any = None,
        project_id: str = "default",
    ) -> None:
        self._session = session
        self._store = store
        self._project_id = project_id

    def execute(self, args: dict[str, Any]) -> dict[str, Any]:
        raw_rids = args.get("attack_receipt_ids")
        raw_steps = args.get("attack_steps")
        raw_benign = args.get("benign_steps")
        for field_name, val in (
            ("attack_receipt_ids", raw_rids),
            ("attack_steps", raw_steps),
            ("benign_steps", raw_benign),
        ):
            if val is not None and not isinstance(val, (list, tuple)):
                raise ToolInputError(f"'{field_name}' must be a list.")
        attack_rids = tuple(raw_rids) if raw_rids is not None else ()
        attack_steps = tuple(raw_steps) if raw_steps is not None else ()
        benign_steps = tuple(raw_benign) if raw_benign is not None else ()
        indicator = str(args.get("attack_indicator_quote") or "")
        finding_id = str(args.get("finding_id") or "").strip()

        resolved_node: SecurityNode | None = None
        resolved_finding_id: str | None = None
        if finding_id:
            node = (
                self._store.get_node(finding_id, project_id=self._project_id)
                if self._store is not None and hasattr(self._store, "get_node")
                else None
            )
            if node is not None and node.node_type == NodeType.RUNTIME_OBSERVATION:
                promoted_id = str(node.attributes.get("promoted_node_id") or "").strip()
                if promoted_id and self._store is not None:
                    promoted = self._store.get_node(promoted_id, project_id=self._project_id)
                    if promoted is not None:
                        node = promoted
                        resolved_finding_id = promoted.node_id

            def _early_reject(reason: str) -> dict[str, Any]:
                payload: dict[str, Any] = {
                    "closed": False,
                    "attack_blocked": False,
                    "control_passed": False,
                    "finding_id": finding_id,
                    "closure_eligible": False,
                    "closure_reason": reason,
                    "summary": f"Closure replay skipped: {reason}",
                }
                if resolved_finding_id is not None:
                    payload["resolved_finding_id"] = resolved_finding_id
                return payload

            if node is None:
                return _early_reject("finding_not_found")
            if node.review_status is ReviewStatus.REFUTED or bool(node.attributes.get("suppressed")):
                return _early_reject("finding_refuted")
            if (
                node.node_type == NodeType.RUNTIME_OBSERVATION
                or node.attributes.get("evidence_grade") != EvidenceGrade.CODE_ANCHORED.value
            ):
                return _early_reject("no_code_anchor")

            # Verify attack replay is bound to this finding's receipts or entry_point.
            node_rids_raw = node.attributes.get("receipt_ids") or ()
            node_rids = {
                (str(r)[len("receipt:") :] if str(r).startswith("receipt:") else str(r)).strip()
                for r in node_rids_raw
                if str(r).strip()
            }
            req_rids = {
                (str(r)[len("receipt:") :] if str(r).startswith("receipt:") else str(r)).strip()
                for r in attack_rids
                if str(r).strip()
            }
            if req_rids and node_rids:
                if not (req_rids & node_rids):
                    return _early_reject("attack_mismatch")
            elif attack_steps and str(node.attributes.get("entry_point") or "").strip():
                node_entry = _normalize_http_path(str(node.attributes["entry_point"]))
                matched_step = False
                for step in attack_steps:
                    if not isinstance(step, Mapping):
                        continue
                    step_path = _normalize_http_path(str(step.get("path") or ""))
                    if _endpoint_path_matches(node_entry, step_path) or _endpoint_path_matches(
                        step_path, node_entry
                    ):
                        matched_step = True
                        break
                if not matched_step:
                    return _early_reject("attack_mismatch")
            resolved_node = node

        try:
            result = self._session.replay_closure(
                attack_receipt_ids=attack_rids,
                attack_steps=attack_steps,
                attack_indicator_quote=indicator,
                benign_steps=benign_steps,
            )
        except (ValueError, RuntimeError) as exc:
            raise ToolInputError(str(exc)) from exc
        out = result.to_dict() if hasattr(result, "to_dict") else dict(result)
        replay_closed = bool(out.get("closed"))

        if finding_id and resolved_node is not None:
            out["finding_id"] = finding_id
            if resolved_finding_id is not None:
                out["resolved_finding_id"] = resolved_finding_id
            if replay_closed:
                out["closure_eligible"] = True
                out["closure_reason"] = "verified_closed"
                if self._store is not None and hasattr(self._store, "upsert_node"):
                    updated_attrs = dict(resolved_node.attributes)
                    updated_attrs["closure_verified"] = True
                    updated_attrs["closure_summary"] = str(out.get("summary") or "")
                    closure_ev = Evidence(
                        source="sandbox:stateful-closure",
                        location=resolved_node.node_id,
                        summary=str(out.get("summary") or "Stateful closure replay verified"),
                    )
                    replay_evs = tuple(getattr(result, "evidences", ()) or ())
                    self._store.upsert_node(
                        SecurityNode(
                            node_id=resolved_node.node_id,
                            node_type=resolved_node.node_type,
                            layer=resolved_node.layer,
                            name=resolved_node.name,
                            attributes=updated_attrs,
                            evidence=tuple(resolved_node.evidence) + replay_evs + (closure_ev,),
                            project_id=self._project_id,
                            provenance=GraphProvenance.AGENT_ANCHORED,
                            review_status=resolved_node.review_status,
                            layered_anchors=resolved_node.layered_anchors,
                        )
                    )
            else:
                out["closure_eligible"] = False
                out["closure_reason"] = "replay_not_closed"
        else:
            out["closure_eligible"] = False
            out["closure_reason"] = "unbound_finding"
        return out


def build_session_tools(
    session: HttpSessionRunner,
    *,
    store: Any = None,
    project_id: str = "default",
    redactor: Redactor | None = None,
    code_roots: Sequence[str | Path] | None = None,
    code_session: CodeAuditSessionState | None = None,
    max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
) -> list[AgentTool]:
    """Return the interactive sandbox HTTP session tool suite for an Agent."""
    return [
        SandboxHttpRequestTool(session),
        SandboxDiffRequestTool(session),
        SandboxSessionResetTool(session),
        RecordStatefulFindingTool(
            session,
            store=store,
            project_id=project_id,
            redactor=redactor,
            code_roots=code_roots,
            code_session=code_session,
            max_file_bytes=max_file_bytes,
        ),
        AnchorRuntimeObservationTool(
            store=store,
            project_id=project_id,
            redactor=redactor,
            code_roots=code_roots,
            code_session=code_session,
            max_file_bytes=max_file_bytes,
        ),
        RefuteRuntimeObservationTool(
            session,
            store=store,
            project_id=project_id,
            redactor=redactor,
            code_roots=code_roots,
            code_session=code_session,
            max_file_bytes=max_file_bytes,
        ),
        ReplayStatefulClosureTool(
            session,
            store=store,
            project_id=project_id,
        ),
    ]


__all__ = [
    "AnchorRuntimeObservationTool",
    "HttpSessionRunner",
    "RecordStatefulFindingTool",
    "RefuteRuntimeObservationTool",
    "ReplayStatefulClosureTool",
    "SandboxDiffRequestTool",
    "SandboxHttpRequestTool",
    "SandboxSessionResetTool",
    "build_session_tools",
]
