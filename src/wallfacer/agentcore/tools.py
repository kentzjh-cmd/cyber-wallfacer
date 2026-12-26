"""Controlled Wallbreaker and CodeAudit tools composed from code_tools and graph_tools."""

from __future__ import annotations

from collections.abc import Callable, Sequence
from pathlib import Path
from typing import TYPE_CHECKING, Any

from wallfacer.agentcore import AgentTool, Redactor, RegexRedactor
from wallfacer.agentcore.code_tools import (
    DEFAULT_MAX_FILE_BYTES,
    CodeAuditSessionState,
    FindCallersTool,
    GetFileOutlineTool,
    ListWorkspaceFilesTool,
    ReadCodeContextTool,
    RecordCodeFindingTool,
    ReviewAstFindingTool,
    SearchCodeTool,
    _call_dotted_name,
    _display_path,
    _is_secret_env_file,
    _iter_confined_files,
    _normalize_extensions,
    _normalize_roots,
    _paths_match,
    _read_confined_text,
    _resolve_confined_path,
)
from wallfacer.agentcore.confinement import SharedWorkLedger
from wallfacer.agentcore.exploration_tools import (
    ExplorationTraceProvider,
    build_exploration_tools,
)
from wallfacer.agentcore.graph_tools import (
    GetBackwardPathsTool,
    GetBlastRadiusTool,
    GetPriorityFrontierTool,
    InspectWafRulesTool,
    QueryGraphTool,
    RecordGateVerdictTool,
    ReplayInSandboxTool,
    VerifyCveRuntimeTool,
    _edge_relation_name,
    _merge_preserving_authoritative_edge,
)
from wallfacer.agentcore.probe_tools import (
    CancelChainProbesTool,
    PollSandboxProbesTool,
    SubmitSandboxProbeTool,
    apply_observation_to_store,
    build_probe_tools,
)
from wallfacer.agentcore.scratchpad import AgentScratchpad, UpdatePlanTool
from wallfacer.agentcore.session_tools import (
    AnchorRuntimeObservationTool,
    HttpSessionRunner,
    RecordStatefulFindingTool,
    RefuteRuntimeObservationTool,
    ReplayStatefulClosureTool,
    SandboxHttpRequestTool,
    SandboxSessionResetTool,
    build_session_tools,
)

if TYPE_CHECKING:
    from wallfacer.graph import GraphStore
    from wallfacer.models import GateVerdict
    from wallfacer.sandbox import AsyncProbeDispatcher, CveRuntimeVerifier, VerificationSandbox


def build_wallbreaker_tools(
    store: GraphStore,
    project_id: str,
    workspace_root: str | Path,
    sandbox: VerificationSandbox | None = None,
    redactor: Redactor | None = None,
    allowed_roots: Sequence[str | Path] | None = None,
    session: CodeAuditSessionState | None = None,
    max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
    cve_verifier: CveRuntimeVerifier | None = None,
    http_session: HttpSessionRunner | None = None,
    probe_dispatcher: AsyncProbeDispatcher | None = None,
    frontier_provider: Callable[..., dict[str, Any]] | None = None,
    scratchpad: AgentScratchpad | None = None,
) -> list[AgentTool]:
    """Build the controlled Wallbreaker tools for a workspace."""
    active_redactor = redactor if redactor is not None else RegexRedactor()
    active_session = session if session is not None else CodeAuditSessionState(max_file_bytes=max_file_bytes)
    verified_sandbox_gates: dict[tuple[str, str], set[GateVerdict]] = {}
    tools: list[AgentTool] = [
        QueryGraphTool(store, project_id, active_redactor),
        GetBackwardPathsTool(store, project_id),
        GetBlastRadiusTool(store, project_id, active_redactor),
        ListWorkspaceFilesTool(workspace_root, allowed_roots=allowed_roots),
        GetFileOutlineTool(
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
        FindCallersTool(
            workspace_root,
            active_redactor,
            allowed_roots=allowed_roots,
            session=active_session,
            max_file_bytes=max_file_bytes,
        ),
        InspectWafRulesTool(store, project_id, active_redactor),
        ReplayInSandboxTool(store, project_id, sandbox, verified_sandbox_gates=verified_sandbox_gates),
        RecordGateVerdictTool(
            store,
            project_id,
            verified_sandbox_gates=verified_sandbox_gates,
            redactor=active_redactor,
            receipt_resolver=(
                getattr(sandbox, "receipt_resolver")()  # noqa: B009
                if callable(getattr(sandbox, "receipt_resolver", None))
                else None
            ),
        ),
    ]
    if frontier_provider is not None:
        tools.append(GetPriorityFrontierTool(store, project_id, frontier_provider=frontier_provider))
    if cve_verifier is not None:
        tools.append(VerifyCveRuntimeTool(store, project_id, cve_verifier))
    if probe_dispatcher is not None:
        tools.extend(
            build_probe_tools(
                store,
                project_id,
                probe_dispatcher,
                verified_sandbox_gates=verified_sandbox_gates,
            )
        )
    if http_session is not None:
        session_roots = _normalize_roots(workspace_root, allowed_roots)
        tools.extend(
            build_session_tools(
                http_session,
                store=store,
                project_id=project_id,
                redactor=active_redactor,
                code_roots=session_roots,
                code_session=active_session,
                max_file_bytes=max_file_bytes,
            )
        )
    if scratchpad is not None:
        tools.append(UpdatePlanTool(scratchpad, active_redactor))
    return tools


def build_code_audit_tools(
    store: GraphStore,
    project_id: str,
    workspace_root: str | Path,
    redactor: Redactor | None = None,
    allowed_roots: Sequence[str | Path] | None = None,
    session: CodeAuditSessionState | None = None,
    max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
    exploration: ExplorationTraceProvider | None = None,
    http_session: HttpSessionRunner | None = None,
    work_ledger: SharedWorkLedger | None = None,
    worker_id: str = "",
    scratchpad: AgentScratchpad | None = None,
) -> list[AgentTool]:
    """Build the 9 controlled source-code audit tools for a local workspace.

    When an exploration lineage is supplied, the two worker-trace lookup tools
    are appended so the auditor can reuse what another worker already tried.
    """
    active_redactor = redactor if redactor is not None else RegexRedactor()
    active_session = session if session is not None else CodeAuditSessionState(max_file_bytes=max_file_bytes)
    tools: list[AgentTool] = [
        ListWorkspaceFilesTool(workspace_root, allowed_roots=allowed_roots),
        GetFileOutlineTool(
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
        FindCallersTool(
            workspace_root,
            active_redactor,
            allowed_roots=allowed_roots,
            session=active_session,
            max_file_bytes=max_file_bytes,
        ),
        QueryGraphTool(store, project_id, active_redactor),
        GetBackwardPathsTool(store, project_id),
        RecordCodeFindingTool(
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
        ReviewAstFindingTool(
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
    session_roots = _normalize_roots(workspace_root, allowed_roots)
    if http_session is not None:
        tools.extend(
            build_session_tools(
                http_session,
                store=store,
                project_id=project_id,
                redactor=active_redactor,
                code_roots=session_roots,
                code_session=active_session,
                max_file_bytes=max_file_bytes,
            )
        )
    else:
        tools.extend(
            [
                AnchorRuntimeObservationTool(
                    store=store,
                    project_id=project_id,
                    redactor=active_redactor,
                    code_roots=session_roots,
                    code_session=active_session,
                    max_file_bytes=max_file_bytes,
                ),
                RefuteRuntimeObservationTool(
                    store=store,
                    project_id=project_id,
                    redactor=active_redactor,
                    code_roots=session_roots,
                    code_session=active_session,
                    max_file_bytes=max_file_bytes,
                ),
            ]
        )
    if scratchpad is not None:
        tools.append(UpdatePlanTool(scratchpad, active_redactor))
    return tools


__all__ = [
    "DEFAULT_MAX_FILE_BYTES",
    "AnchorRuntimeObservationTool",
    "CodeAuditSessionState",
    "FindCallersTool",
    "GetBackwardPathsTool",
    "GetBlastRadiusTool",
    "GetFileOutlineTool",
    "HttpSessionRunner",
    "InspectWafRulesTool",
    "ListWorkspaceFilesTool",
    "QueryGraphTool",
    "ReadCodeContextTool",
    "RecordCodeFindingTool",
    "RecordGateVerdictTool",
    "RecordStatefulFindingTool",
    "RefuteRuntimeObservationTool",
    "ReplayInSandboxTool",
    "ReplayStatefulClosureTool",
    "ReviewAstFindingTool",
    "SandboxHttpRequestTool",
    "SandboxSessionResetTool",
    "SearchCodeTool",
    "VerifyCveRuntimeTool",
    "build_session_tools",
    "_call_dotted_name",
    "_display_path",
    "_edge_relation_name",
    "_is_secret_env_file",
    "_iter_confined_files",
    "_merge_preserving_authoritative_edge",
    "_normalize_extensions",
    "_normalize_roots",
    "_paths_match",
    "_read_confined_text",
    "_resolve_confined_path",
    "build_code_audit_tools",
    "CancelChainProbesTool",
    "PollSandboxProbesTool",
    "SubmitSandboxProbeTool",
    "apply_observation_to_store",
    "build_probe_tools",
    "build_wallbreaker_tools",
]
