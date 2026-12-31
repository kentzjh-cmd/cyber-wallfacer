"""Thin ``agentcore`` adapters for interactive sandbox HTTP session tools (M15-1)."""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from typing import Any, Protocol

from wallfacer.agentcore import AgentTool, Redactor
from wallfacer.guardrails import ToolInputError
from wallfacer.guardrails.confinement import DEFAULT_MAX_FILE_BYTES, CodeAuditSessionState


class HttpSessionRunner(Protocol):
    """Minimal protocol satisfied by ``wallfacer.sandbox.SandboxHttpSession``."""

    @property
    def max_steps(self) -> int: ...

    @property
    def steps_used(self) -> int: ...

    def request(
        self, *, method: str = "GET", path: str = "/", params: Mapping[str, str] | None = None,
        headers: Mapping[str, str] | None = None, body: str | None = None, json_body: Any = None,
        auth_profile: str = "", channel: str = "", session_id: str = "default",
        chain_id: str = "", gate_id: str = "",
    ) -> Any: ...

    def reset(self, session_id: str | None = None, *, clear_history: bool = False) -> dict[str, Any]: ...
    def receipt_resolver(self) -> Callable[[str], Any]: ...

    def replay_closure(
        self, *, attack_receipt_ids: Sequence[str] = (), attack_steps: Sequence[Mapping[str, Any]] = (),
        attack_indicator_quote: str = "", attack_blocked_statuses: Sequence[int] = (400, 401, 403, 404, 409, 422),
        benign_steps: Sequence[Mapping[str, Any]] = (), benign_expected_statuses: Sequence[int] = (200, 201, 202, 204),
    ) -> Any: ...


def _extract_response_fields(body_text: str, specs: Mapping[str, Any]) -> dict[str, Any]:
    from wallfacer.service.actions.session_http_actions import _extract_response_fields as _impl

    return _impl(body_text, specs)


def _find_first_diff_offset(excerpts_by_profile: Mapping[str, str]) -> int | None:
    from wallfacer.service.actions.session_http_actions import _find_first_diff_offset as _impl

    return _impl(excerpts_by_profile)


def _normalize_http_path(raw: str) -> str:
    from wallfacer.service.actions.session_finding_actions import _normalize_http_path as _impl

    return _impl(raw)


def _endpoint_path_matches(template_path: str, observed_path: str) -> bool:
    from wallfacer.service.actions.session_finding_actions import _endpoint_path_matches as _impl

    return _impl(template_path, observed_path)


def _match_endpoint_for_observation(store: Any, project_id: str, method: str, entry_point: str) -> str | None:
    from wallfacer.service.actions.session_finding_actions import (
        _match_endpoint_for_observation as _impl,
    )

    return _impl(store, project_id, method, entry_point)


class SandboxHttpRequestTool(AgentTool):
    name = "sandbox_http_request"
    description = "Execute one stateful HTTP request inside the isolated verification sandbox and return a redacted HttpReceipt ID."
    input_schema: dict[str, Any] = {
        "type": "object",
        "properties": {
            "method": {"type": "string", "enum": ["GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"], "default": "GET"},
            "path": {"type": "string"},
            "params": {"type": "object", "additionalProperties": {"type": "string"}},
            "headers": {"type": "object", "additionalProperties": {"type": "string"}},
            "body": {"type": "string"},
            "json_body": {},
            "auth_profile": {"type": "string"},
            "channel": {"type": "string", "enum": ["waf", "direct"]},
            "session_id": {"type": "string", "default": "default"},
            "chain_id": {"type": "string"},
            "gate_id": {"type": "string"},
            "extract_fields": {"type": "object", "additionalProperties": {"type": "string"}},
        },
        "required": ["path"],
    }

    def __init__(self, session: HttpSessionRunner) -> None:
        self._session = session

    def execute(self, args: dict[str, Any]) -> dict[str, Any]:
        from wallfacer.service.actions.session_http_actions import action_sandbox_request

        return action_sandbox_request(self._session, args).data


class SandboxDiffRequestTool(AgentTool):
    name = "sandbox_diff_request"
    description = "Send the same HTTP request across 2 to 5 workspace auth_profiles (including 'anonymous') and return a differential matrix."
    input_schema: dict[str, Any] = {
        "type": "object",
        "properties": {
            "method": {"type": "string", "enum": ["GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"], "default": "GET"},
            "path": {"type": "string"},
            "profiles": {"type": "array", "items": {"type": "string"}, "minItems": 2, "maxItems": 5},
            "params": {"type": "object", "additionalProperties": {"type": "string"}},
            "headers": {"type": "object", "additionalProperties": {"type": "string"}},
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
        from wallfacer.service.actions.session_http_actions import action_sandbox_diff_request

        return action_sandbox_diff_request(self._session, args).data


class ExpandReceiptTool(AgentTool):
    name = "expand_receipt"
    description = "Read a slice of a stored HttpReceipt response body/headers by raw_ref when the distilled summary is insufficient."
    input_schema: dict[str, Any] = {
        "type": "object",
        "properties": {
            "raw_ref": {"type": "string"},
            "offset": {"type": "integer", "default": 0, "minimum": 0},
            "limit": {"type": "integer", "default": 2000, "minimum": 1, "maximum": 8000},
        },
        "required": ["raw_ref"],
    }

    def __init__(self, session: HttpSessionRunner) -> None:
        self._session = session

    def execute(self, args: dict[str, Any]) -> dict[str, Any]:
        from wallfacer.service.actions.session_http_actions import action_expand_receipt

        return action_expand_receipt(self._session, args).data


class SandboxSessionResetTool(AgentTool):
    name = "sandbox_session_reset"
    description = "Clear stored cookies in the interactive sandbox HTTP session."
    input_schema: dict[str, Any] = {
        "type": "object",
        "properties": {"session_id": {"type": "string"}, "clear_history": {"type": "boolean", "default": False}},
    }

    def __init__(self, session: HttpSessionRunner) -> None:
        self._session = session

    def execute(self, args: dict[str, Any]) -> dict[str, Any]:
        from wallfacer.service.actions.session_http_actions import action_sandbox_session_reset

        return action_sandbox_session_reset(self._session, args).data


class _GraphSessionToolBase(AgentTool):
    def __init__(
        self, session: HttpSessionRunner | None = None, *, store: Any = None, project_id: str = "default",
        redactor: Redactor | None = None, code_roots: Sequence[str | Path] | None = None,
        code_session: CodeAuditSessionState | None = None, max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
    ) -> None:
        self._session = session
        self._store = store
        self._project_id = project_id
        self._redactor = redactor
        self._code_roots = code_roots
        self._code_session = code_session
        self._max_file_bytes = max_file_bytes


class RecordStatefulFindingTool(_GraphSessionToolBase):
    name = "record_stateful_finding"
    description = "Record an evidence-backed multi-step or business-logic finding verified inside the sandbox with HttpReceipt IDs."
    input_schema: dict[str, Any] = {
        "type": "object",
        "properties": {
            "title": {"type": "string"}, "vuln_type": {"type": "string"}, "summary": {"type": "string"},
            "receipt_ids": {"type": "array", "items": {"type": "string"}},
            "verbatim_quotes": {"type": "object", "additionalProperties": {"type": "string"}},
            "entry_point": {"type": "string"}, "file_path": {"type": "string"}, "start_line": {"type": "integer"},
            "evidence_refs": {"type": "array", "items": {"type": "string"}},
            "code_quotes": {
                "type": "object",
                "additionalProperties": {"type": "string"},
                "description": "OMIT when lines were already read via read_code_context in this session.",
            },
            "remediation_title": {"type": "string"}, "remediation_patch_preview": {"type": "string"},
            "verdict": {
                "type": "string",
                "enum": ["confirmed", "refuted"],
                "default": "confirmed",
                "description": (
                    "Use 'confirmed' only for verified exploitable risks; set 'refuted' when receipts "
                    "prove a module/endpoint is disabled, shadowed, or unreachable at runtime."
                ),
            },
        },
        "required": ["title", "vuln_type", "summary", "receipt_ids"],
    }

    def execute(self, args: dict[str, Any]) -> dict[str, Any]:
        from wallfacer.service.actions.session_finding_actions import action_record_stateful_finding

        if self._session is None:
            raise ToolInputError("record_stateful_finding requires an active HTTP session.")
        return action_record_stateful_finding(
            self._session, args, store=self._store, project_id=self._project_id,
            redactor=self._redactor, code_roots=self._code_roots,
            code_session=self._code_session, max_file_bytes=self._max_file_bytes,
        ).data


class AnchorRuntimeObservationTool(_GraphSessionToolBase):
    name = "anchor_runtime_observation"
    description = "Bind an observed runtime finding (obs:stateful:...) to verified source-code lines, promoting it to a CODE_SINK."
    input_schema: dict[str, Any] = {
        "type": "object",
        "properties": {
            "observation_id": {"type": "string"},
            "evidence_refs": {"type": "array", "items": {"type": "string"}},
            "code_quotes": {
                "type": "object",
                "additionalProperties": {"type": "string"},
                "description": "OMIT when lines were already read via read_code_context in this session.",
            },
            "rationale": {"type": "string"}, "endpoint_node_id": {"type": "string"},
            "remediation_title": {"type": "string"}, "remediation_patch_preview": {"type": "string"},
        },
        "required": ["observation_id", "evidence_refs"],
    }

    def execute(self, args: dict[str, Any]) -> dict[str, Any]:
        from wallfacer.service.actions.session_finding_actions import (
            action_anchor_runtime_observation,
        )

        return action_anchor_runtime_observation(
            args, store=self._store, project_id=self._project_id,
            redactor=self._redactor, code_roots=self._code_roots,
            code_session=self._code_session, max_file_bytes=self._max_file_bytes,
        ).data


class RefuteRuntimeObservationTool(_GraphSessionToolBase):
    name = "refute_runtime_observation"
    description = "Mark a RUNTIME_OBSERVATION as refuted/suppressed when code or receipt evidence proves it non-exploitable."
    input_schema: dict[str, Any] = {
        "type": "object",
        "properties": {
            "observation_id": {"type": "string"}, "rationale": {"type": "string"},
            "evidence_refs": {"type": "array", "items": {"type": "string"}},
            "code_quotes": {
                "type": "object",
                "additionalProperties": {"type": "string"},
                "description": "OMIT when lines were already read via read_code_context in this session.",
            },
            "receipt_ids": {"type": "array", "items": {"type": "string"}},
        },
        "required": ["observation_id", "rationale"],
    }

    def execute(self, args: dict[str, Any]) -> dict[str, Any]:
        from wallfacer.service.actions.session_finding_actions import (
            action_refute_runtime_observation,
        )

        return action_refute_runtime_observation(
            self._session, args, store=self._store, project_id=self._project_id,
            redactor=self._redactor, code_roots=self._code_roots,
            code_session=self._code_session, max_file_bytes=self._max_file_bytes,
        ).data


class ReplayStatefulClosureTool(AgentTool):
    name = "replay_stateful_closure"
    description = "Replay a multi-step attack sequence and benign control steps after a code patch to prove closure."
    input_schema: dict[str, Any] = {
        "type": "object",
        "properties": {
            "finding_id": {"type": "string"},
            "attack_receipt_ids": {"type": "array", "items": {"type": "string"}},
            "attack_steps": {"type": "array", "items": {"type": "object"}},
            "attack_indicator_quote": {"type": "string"},
            "benign_steps": {"type": "array", "items": {"type": "object"}},
        },
    }

    def __init__(self, session: HttpSessionRunner, *, store: Any = None, project_id: str = "default") -> None:
        self._session = session
        self._store = store
        self._project_id = project_id

    def execute(self, args: dict[str, Any]) -> dict[str, Any]:
        from wallfacer.service.actions.session_http_actions import action_replay_stateful_closure

        return action_replay_stateful_closure(self._session, args, store=self._store, project_id=self._project_id).data


def build_session_tools(
    session: HttpSessionRunner, *, store: Any = None, project_id: str = "default",
    redactor: Redactor | None = None, code_roots: Sequence[str | Path] | None = None,
    code_session: CodeAuditSessionState | None = None, max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
) -> list[AgentTool]:
    """Return the interactive sandbox HTTP session tool suite for an Agent."""
    kw: dict[str, Any] = dict(
        store=store, project_id=project_id, redactor=redactor,
        code_roots=code_roots, code_session=code_session, max_file_bytes=max_file_bytes,
    )
    return [
        SandboxHttpRequestTool(session), SandboxDiffRequestTool(session), ExpandReceiptTool(session), SandboxSessionResetTool(session),
        RecordStatefulFindingTool(session, **kw), AnchorRuntimeObservationTool(**kw),
        RefuteRuntimeObservationTool(session, **kw), ReplayStatefulClosureTool(session, store=store, project_id=project_id),
    ]


__all__ = [
    "AnchorRuntimeObservationTool", "HttpSessionRunner", "RecordStatefulFindingTool",
    "RefuteRuntimeObservationTool", "ReplayStatefulClosureTool", "SandboxDiffRequestTool",
    "SandboxHttpRequestTool", "SandboxSessionResetTool", "build_session_tools",
]
