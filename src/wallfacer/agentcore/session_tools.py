"""Controlled interactive sandbox HTTP session tools for Agents (M15-1).

Uses a structural :class:`HttpSessionRunner` protocol so ``agentcore`` never
introduces an eager import dependency on ``wallfacer.sandbox``.
"""

from __future__ import annotations

from collections.abc import Sequence
from pathlib import Path
from typing import Any

from wallfacer.agentcore import AgentTool, Redactor
from wallfacer.agentcore.session_closure_tools import (
    RefuteRuntimeObservationTool,
    ReplayStatefulClosureTool,
)
from wallfacer.agentcore.session_finding_tools import (
    AnchorRuntimeObservationTool,
    RecordStatefulFindingTool,
)
from wallfacer.agentcore.session_finding_tools import (
    _endpoint_path_matches as _endpoint_path_matches,
)
from wallfacer.agentcore.session_finding_tools import (
    _match_endpoint_for_observation as _match_endpoint_for_observation,
)
from wallfacer.agentcore.session_finding_tools import (
    _normalize_http_path as _normalize_http_path,
)
from wallfacer.agentcore.session_http_tools import (
    HttpSessionRunner,
    SandboxDiffRequestTool,
    SandboxHttpRequestTool,
    SandboxSessionResetTool,
)
from wallfacer.agentcore.session_http_tools import (
    _extract_response_fields as _extract_response_fields,
)
from wallfacer.agentcore.session_http_tools import (
    _find_first_diff_offset as _find_first_diff_offset,
)
from wallfacer.guardrails.confinement import DEFAULT_MAX_FILE_BYTES, CodeAuditSessionState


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
