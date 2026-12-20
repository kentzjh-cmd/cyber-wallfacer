"""Controlled interactive sandbox HTTP session tools for Agents (M15-1).

Uses a structural :class:`HttpSessionRunner` protocol so ``agentcore`` never
introduces an eager import dependency on ``wallfacer.sandbox``.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from typing import Any, Protocol

from wallfacer.agentcore import AgentTool, Redactor, RegexRedactor, ToolInputError
from wallfacer.models import ControlLayer, Evidence, NodeType, SecurityNode, VulnType
from wallfacer.vulns import normalize_vuln_type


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
        payload["steps_used"] = self._session.steps_used
        payload["steps_remaining"] = max(0, self._session.max_steps - self._session.steps_used)
        return payload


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
            "file_path": {"type": "string", "description": "Optional source file path"},
            "start_line": {"type": "integer", "description": "Optional source start line"},
            "remediation_title": {"type": "string", "description": "Optional code-grounded fix title"},
            "remediation_patch_preview": {
                "type": "string",
                "description": "Optional minimal code patch preview",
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
    ) -> None:
        self._session = session
        self._store = store
        self._project_id = project_id
        self._redactor: Redactor = redactor if redactor is not None else RegexRedactor()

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

        canonical_vuln = normalize_vuln_type(vuln_raw)
        primitive = (
            "identity_abuse"
            if canonical_vuln in (VulnType.IDOR.value, VulnType.AUTH_BYPASS.value, VulnType.UNKNOWN.value)
            else ""
        )
        entry_point = str(args.get("entry_point") or resolved_receipts[-1].url or "/").strip()
        file_path = str(args.get("file_path") or "").strip()
        raw_line = args.get("start_line")
        start_line = int(raw_line) if isinstance(raw_line, int) and raw_line > 0 else 0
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
        node_id = f"sink:stateful:{resolved_receipts[-1].receipt_id}"
        if self._store is not None and hasattr(self._store, "upsert_node"):
            attrs: dict[str, Any] = {
                "vuln_type": canonical_vuln,
                "vuln_type_raw": vuln_raw,
                "summary": summary,
                "entry_point": entry_point,
                "receipt_ids": [r.receipt_id for r in resolved_receipts],
                "verified_by_stateful_session": True,
            }
            if primitive:
                attrs["primitive_type"] = primitive
            if file_path:
                attrs["file"] = file_path
            if start_line:
                attrs["line"] = start_line
            if rem_title:
                attrs["remediation_title"] = rem_title
            if rem_patch:
                attrs["remediation_patch_preview"] = rem_patch
            node = SecurityNode(
                node_id=node_id,
                node_type=NodeType.CODE_SINK,
                layer=ControlLayer.CODE,
                name=title,
                attributes=attrs,
                evidence=tuple(evidences),
                project_id=self._project_id,
            )
            self._store.upsert_node(node)

        return {
            "recorded": True,
            "node_id": node_id,
            "title": title,
            "vuln_type": canonical_vuln,
            "vuln_type_raw": vuln_raw,
            "primitive_type": primitive or "code_exec",
            "verified_receipt_ids": [r.receipt_id for r in resolved_receipts],
            "evidence_count": len(evidences),
            "remediation_title": rem_title,
        }


class ReplayStatefulClosureTool(AgentTool):
    """Replay a recorded multi-step attack + benign control sequence to prove closure."""

    name = "replay_stateful_closure"
    description = (
        "Replay a multi-step attack sequence (by recorded receipt_ids or explicit steps) and "
        "benign control steps after a code patch. Returns closed=true only when the attack is "
        "neutralized AND every benign control step still succeeds."
    )
    input_schema: dict[str, Any] = {
        "type": "object",
        "properties": {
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

    def __init__(self, session: HttpSessionRunner) -> None:
        self._session = session

    def execute(self, args: dict[str, Any]) -> dict[str, Any]:
        attack_rids = args.get("attack_receipt_ids") or ()
        attack_steps = args.get("attack_steps") or ()
        benign_steps = args.get("benign_steps") or ()
        indicator = str(args.get("attack_indicator_quote") or "")
        try:
            result = self._session.replay_closure(
                attack_receipt_ids=attack_rids,
                attack_steps=attack_steps,
                attack_indicator_quote=indicator,
                benign_steps=benign_steps,
            )
        except (ValueError, RuntimeError) as exc:
            raise ToolInputError(str(exc)) from exc
        return result.to_dict() if hasattr(result, "to_dict") else dict(result)


def build_session_tools(
    session: HttpSessionRunner,
    *,
    store: Any = None,
    project_id: str = "default",
    redactor: Redactor | None = None,
) -> list[AgentTool]:
    """Return the interactive sandbox HTTP session tool suite for an Agent."""
    return [
        SandboxHttpRequestTool(session),
        SandboxSessionResetTool(session),
        RecordStatefulFindingTool(
            session,
            store=store,
            project_id=project_id,
            redactor=redactor,
        ),
        ReplayStatefulClosureTool(session),
    ]


__all__ = [
    "HttpSessionRunner",
    "RecordStatefulFindingTool",
    "ReplayStatefulClosureTool",
    "SandboxHttpRequestTool",
    "SandboxSessionResetTool",
    "build_session_tools",
]
