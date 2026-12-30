"""Thin ``agentcore`` adapters for code-audit graph write tools."""

from __future__ import annotations

from collections.abc import Sequence
from pathlib import Path
from typing import TYPE_CHECKING, Any

from wallfacer.agentcore import Redactor
from wallfacer.guardrails.confinement import (
    DEFAULT_MAX_FILE_BYTES,
    CodeAuditSessionState,
    SharedWorkLedger,
)

if TYPE_CHECKING:
    from wallfacer.graph import GraphStore

AGENT_OWNED_ATTRIBUTES = frozenset(
    {
        "agent_reviewed", "agent_summary", "agent_confidence", "snippet", "call_chain",
        "auth_bypass_summary", "exploit_hypothesis", "review_status", "review_reason",
        "review_location", "false_positive", "suppressed", "review_evidence", "evidence_refs",
    }
)


class _CodeWriteToolBase:
    def __init__(
        self, store: GraphStore, project_id: str, workspace_root: str | Path, redactor: Redactor,
        allowed_roots: Sequence[str | Path] | None = None,
        session: CodeAuditSessionState | None = None,
        max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
        work_ledger: SharedWorkLedger | None = None,
        worker_id: str = "",
    ) -> None:
        self._store, self._project_id, self._workspace_root = store, project_id, workspace_root
        self._redactor, self._allowed_roots, self._session = redactor, allowed_roots, session
        self._max_file_bytes, self._work_ledger, self._worker_id = max(1, max_file_bytes), work_ledger, worker_id


class RecordCodeFindingTool(_CodeWriteToolBase):
    name = "record_code_finding"
    description = (
        "Persist a verified code defect/exposure finding (CODE_SINK, VULNERABILITY, and optional "
        "endpoint CALLS edge) after verifying file inspection, line range, and node validity."
    )
    input_schema: dict[str, Any] = {
        "type": "object",
        "properties": {
            "file_path": {"type": "string"}, "start_line": {"type": "integer"}, "end_line": {"type": "integer"},
            "vuln_type": {"type": "string"}, "sink_name": {"type": "string"}, "summary": {"type": "string"},
            "service": {"type": "string"},
            "endpoint_node_id": {"type": "string"},
            "sink_id": {"type": "string"},
            "entry_point": {"type": "string"},
            "method": {"type": "string"},
            "confidence": {"type": "number", "default": 0.85},
            "call_chain": {"type": "array", "items": {"type": "string"}},
            "exploit_hypothesis": {"type": "object"}, "auth_bypass_summary": {"type": "string"},
            "evidence_refs": {"type": "array", "items": {"type": "string"}},
        },
        "required": ["file_path", "start_line", "vuln_type", "sink_name", "summary", "evidence_refs"],
    }

    def execute(self, args: dict[str, Any]) -> dict[str, Any]:
        from wallfacer.service.actions.graph_write_actions import action_record_code_finding

        return action_record_code_finding(
            self._store, self._project_id, self._workspace_root, args,
            redactor=self._redactor, allowed_roots=self._allowed_roots, session=self._session,
            max_file_bytes=self._max_file_bytes, work_ledger=self._work_ledger, worker_id=self._worker_id,
        ).data


class ReviewAstFindingTool(_CodeWriteToolBase):
    name = "review_ast_finding"
    description = (
        "Confirm or suppress a static AST/SARIF CODE_SINK after verifying source lines on disk "
        "(marks false positives so Wallbreaker skips noisy candidates)."
    )
    input_schema: dict[str, Any] = {
        "type": "object",
        "properties": {
            "sink_id": {"type": "string"},
            "verdict": {"type": "string", "enum": ["confirmed", "false_positive", "needs_review"]},
            "file_path": {"type": "string"}, "start_line": {"type": "integer"}, "reason": {"type": "string"},
            "confidence": {"type": "number"}, "exploit_hypothesis": {"type": "object"},
            "evidence_refs": {"type": "array", "items": {"type": "string"}},
        },
        "required": ["sink_id", "verdict", "file_path", "start_line", "reason", "evidence_refs"],
    }

    def execute(self, args: dict[str, Any]) -> dict[str, Any]:
        from wallfacer.service.actions.graph_write_actions import action_review_ast_finding

        return action_review_ast_finding(
            self._store, self._project_id, self._workspace_root, args,
            redactor=self._redactor, allowed_roots=self._allowed_roots, session=self._session,
            max_file_bytes=self._max_file_bytes, work_ledger=self._work_ledger, worker_id=self._worker_id,
        ).data


__all__ = ["AGENT_OWNED_ATTRIBUTES", "RecordCodeFindingTool", "ReviewAstFindingTool"]
