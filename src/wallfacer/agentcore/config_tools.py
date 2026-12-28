"""Controlled configuration reconnaissance and cross-layer alignment tools."""

from __future__ import annotations

from collections.abc import Sequence
from pathlib import Path
from typing import TYPE_CHECKING

from wallfacer.agentcore import AgentTool, Redactor, RegexRedactor
from wallfacer.agentcore.config_read_tools import (
    FindConfigReferencesTool,
    InspectConfigSectionTool,
)
from wallfacer.agentcore.config_record_tools import (
    RecordAlignmentEdgeTool,
    RecordConfigFindingTool,
    RequestCodeAuditTool,
)
from wallfacer.agentcore.exploration_tools import (
    ExplorationTraceProvider,
    build_exploration_tools,
)
from wallfacer.agentcore.scratchpad import AgentScratchpad, UpdatePlanTool
from wallfacer.agentcore.tools import (
    DEFAULT_MAX_FILE_BYTES,
    CodeAuditSessionState,
    GetBlastRadiusTool,
    InspectWafRulesTool,
    ListWorkspaceFilesTool,
    QueryGraphTool,
    ReadCodeContextTool,
    SearchCodeTool,
)
from wallfacer.guardrails.confinement import SharedWorkLedger

if TYPE_CHECKING:
    from wallfacer.graph import GraphStore

def build_config_recon_tools(
    store: GraphStore,
    project_id: str,
    workspace_root: str | Path,
    redactor: Redactor | None = None,
    allowed_roots: Sequence[str | Path] | None = None,
    session: CodeAuditSessionState | None = None,
    max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
    exploration: ExplorationTraceProvider | None = None,
    work_ledger: SharedWorkLedger | None = None,
    worker_id: str = "",
    scratchpad: AgentScratchpad | None = None,
) -> list[AgentTool]:
    """Build the 10 controlled configuration reconnaissance tools for a workspace.

    When an exploration lineage is supplied, the two worker-trace lookup tools
    are appended so the recon agent can reuse what another worker already tried.
    """
    active_redactor = redactor if redactor is not None else RegexRedactor()
    active_session = (
        session if session is not None else CodeAuditSessionState(max_file_bytes=max_file_bytes)
    )
    tools: list[AgentTool] = [
        ListWorkspaceFilesTool(workspace_root, allowed_roots=allowed_roots),
        InspectConfigSectionTool(
            workspace_root,
            active_redactor,
            allowed_roots=allowed_roots,
            session=active_session,
            max_file_bytes=max_file_bytes,
        ),
        FindConfigReferencesTool(
            workspace_root,
            active_redactor,
            allowed_roots=allowed_roots,
            session=active_session,
            max_file_bytes=max_file_bytes,
        ),
        SearchCodeTool(
            workspace_root,
            active_redactor,
            allowed_roots=allowed_roots,
            session=active_session,
            max_file_bytes=max_file_bytes,
        ),
        ReadCodeContextTool(
            workspace_root,
            active_redactor,
            allowed_roots=allowed_roots,
            session=active_session,
            max_file_bytes=max_file_bytes,
        ),
        QueryGraphTool(store, project_id, active_redactor),
        GetBlastRadiusTool(store, project_id, active_redactor),
        InspectWafRulesTool(store, project_id, active_redactor),
        RecordAlignmentEdgeTool(
            store,
            project_id,
            workspace_root,
            active_redactor,
            allowed_roots=allowed_roots,
            session=active_session,
            max_file_bytes=max_file_bytes,
            work_ledger=work_ledger,
            worker_id=worker_id,
        ),
        RecordConfigFindingTool(
            store,
            project_id,
            workspace_root,
            active_redactor,
            allowed_roots=allowed_roots,
            session=active_session,
            max_file_bytes=max_file_bytes,
            work_ledger=work_ledger,
            worker_id=worker_id,
        ),
    ]
    if exploration is not None:
        tools.extend(build_exploration_tools(exploration, active_redactor))
        if callable(getattr(exploration, "record_hint", None)):
            tools.append(
                RequestCodeAuditTool(
                    exploration,
                    project_id=project_id,
                    redactor=active_redactor,
                    work_ledger=work_ledger,
                    worker_id=worker_id,
                )
            )
    if scratchpad is not None:
        tools.append(UpdatePlanTool(scratchpad, active_redactor))
    return tools


__all__ = [
    "FindConfigReferencesTool",
    "InspectConfigSectionTool",
    "RecordAlignmentEdgeTool",
    "RecordConfigFindingTool",
    "RequestCodeAuditTool",
    "build_config_recon_tools",
]
