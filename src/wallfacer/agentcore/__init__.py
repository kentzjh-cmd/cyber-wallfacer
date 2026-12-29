"""ARTEX-inspired lightweight agent kernel with redaction, budget, and evidence guardrails."""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Any, Protocol

from wallfacer.guardrails import (
    AgentGuardrailError,
    LiteralSecretRedactor,
    Redactor,
    RegexRedactor,
    SharedWorkLedger,
    ToolInputError,
    build_workspace_map,
    enforce_epistemic_grading,
    enforce_verdict_evidence,
)


class TerminationReason(str, Enum):
    """Programmatic outcome explaining why an agent or collaboration run terminated."""

    COMPLETED = "completed"
    FSM_CONVERGED = "fsm_converged"
    TRUNCATED_BUDGET = "truncated_budget"
    TRUNCATED_WALL_CLOCK = "truncated_wall_clock"
    ERROR = "error"


class LLMClientError(AgentGuardrailError):
    """Raised when an LLM transport, timeout, HTTP, or response-decoding failure occurs."""


DEFAULT_MAX_CONTEXT_TOKENS = 400_000


@dataclass(frozen=True, slots=True)
class AgentBudget:
    """Execution bounds preventing runaway token, tool-call, or wall-clock loops."""

    max_steps: int = 200
    max_tool_calls: int = 400
    max_tokens: int | None = None
    max_wall_clock_seconds: float | None = None
    max_context_tokens: int = DEFAULT_MAX_CONTEXT_TOKENS
    compact_trigger_ratio: float = 0.8


@dataclass(frozen=True, slots=True)
class ToolCallRecord:
    """Immutable audit entry for a single Wallbreaker tool invocation."""

    step: int
    tool_name: str
    args_summary: str
    result_summary: str
    evidence_count: int = 0


class AgentTool(Protocol):
    """Contract for an auditable tool exposed to the Wallbreaker agent harness."""

    name: str
    description: str
    input_schema: dict[str, Any]

    def execute(self, args: dict[str, Any]) -> dict[str, Any]:
        """Execute the tool with validated arguments and return a structured payload."""
        ...


class LLMClient(Protocol):
    """Unified provider interface for OpenAI-compatible, Anthropic, Ollama, or mock clients."""

    def complete(
        self,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        """Request a completion turn with optional tool schemas."""
        ...


from wallfacer.agentcore.config_tools import (  # noqa: E402
    FindConfigReferencesTool,
    InspectConfigSectionTool,
    RecordAlignmentEdgeTool,
    RecordConfigFindingTool,
    RequestCodeAuditTool,
    build_config_recon_tools,
)
from wallfacer.agentcore.exploration_fsm import (  # noqa: E402
    ExplorationFSM,
    ExplorationFSMConfig,
    ExplorationState,
    FSMDirective,
    FSMTransition,
)
from wallfacer.agentcore.exploration_tools import (  # noqa: E402
    ExplorationTraceProvider,
    GetWorkerTraceTool,
    SearchWorkerTracesTool,
    build_exploration_tools,
)
from wallfacer.agentcore.harness import AgentHarness, AgentRunResult  # noqa: E402
from wallfacer.agentcore.llm import (  # noqa: E402
    LLMProviderError,
    ModelPool,
    ModelProvider,
    OpenAICompatibleClient,
    RoleScopedClient,
    ScriptedLLMClient,
    build_model_pool,
    infer_model_context_window,
    is_live_network_llm_client,
    resolve_client_context_window,
    resolve_role_client,
)
from wallfacer.agentcore.tools import (  # noqa: E402
    CodeAuditSessionState,
    FindCallersTool,
    GetBackwardPathsTool,
    GetBlastRadiusTool,
    GetFileOutlineTool,
    InspectWafRulesTool,
    ListWorkspaceFilesTool,
    QueryGraphTool,
    ReadCodeContextTool,
    RecordCodeFindingTool,
    RecordGateVerdictTool,
    ReplayInSandboxTool,
    ReviewAstFindingTool,
    SearchCodeTool,
    VerifyCveRuntimeTool,
    build_code_audit_tools,
    build_wallbreaker_tools,
)

__all__ = [
    "AgentBudget", "AgentGuardrailError", "AgentHarness", "AgentRunResult", "AgentTool",
    "CodeAuditSessionState", "ExplorationFSM", "ExplorationFSMConfig", "ExplorationState",
    "ExplorationTraceProvider", "FSMDirective", "FSMTransition", "GetWorkerTraceTool",
    "FindCallersTool",
    "FindConfigReferencesTool", "GetBackwardPathsTool", "GetBlastRadiusTool",
    "GetFileOutlineTool", "InspectConfigSectionTool", "InspectWafRulesTool", "LLMClient",
    "LLMClientError", "LLMProviderError", "ListWorkspaceFilesTool", "LiteralSecretRedactor",
    "ModelPool", "ModelProvider", "OpenAICompatibleClient", "QueryGraphTool",
    "ReadCodeContextTool", "RecordAlignmentEdgeTool", "RecordCodeFindingTool",
    "RecordConfigFindingTool", "RecordGateVerdictTool", "Redactor", "RegexRedactor",
    "ReplayInSandboxTool", "RequestCodeAuditTool", "RoleScopedClient", "ReviewAstFindingTool",
    "ScriptedLLMClient", "SearchCodeTool", "SearchWorkerTracesTool", "SharedWorkLedger",
    "TerminationReason", "ToolCallRecord", "ToolInputError", "VerifyCveRuntimeTool",
    "build_code_audit_tools", "build_config_recon_tools", "build_model_pool",
    "build_exploration_tools", "build_wallbreaker_tools", "build_workspace_map",
    "DEFAULT_MAX_CONTEXT_TOKENS", "enforce_epistemic_grading", "enforce_verdict_evidence",
    "infer_model_context_window", "is_live_network_llm_client", "resolve_client_context_window",
    "resolve_role_client",
]
