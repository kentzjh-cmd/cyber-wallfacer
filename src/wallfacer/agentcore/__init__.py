"""ARTEX-inspired lightweight agent kernel with redaction, budget, and evidence guardrails."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Protocol

from wallfacer.models import ControlGate, ControlLayer, GateVerdict, VerificationLevel


class AgentGuardrailError(RuntimeError):
    """Raised when an agent action violates evidence, redaction, or budget guardrails."""


class ToolInputError(AgentGuardrailError):
    """Recoverable tool argument or lookup error returned to the LLM for self-correction."""


class LLMClientError(AgentGuardrailError):
    """Raised when an LLM transport, timeout, HTTP, or response-decoding failure occurs."""


@dataclass(frozen=True, slots=True)
class AgentBudget:
    """Execution bounds preventing runaway token or tool-call loops."""

    max_steps: int = 12
    max_tool_calls: int = 24
    max_tokens: int = 64_000


@dataclass(frozen=True, slots=True)
class ToolCallRecord:
    """Immutable audit entry for a single Wallbreaker tool invocation."""

    step: int
    tool_name: str
    args_summary: str
    result_summary: str
    evidence_count: int = 0


class Redactor(Protocol):
    """Contract for stripping secrets and credentials before LLM prompt assembly."""

    def redact_text(self, text: str) -> str:
        """Return ``text`` with detected credentials replaced by deterministic placeholders."""
        ...

    def redact_mapping(self, data: dict[str, Any]) -> dict[str, Any]:
        """Recursively redact sensitive string values inside a nested mapping."""
        ...


class RegexRedactor:
    """Zero-dependency regex redactor for cloud keys, tokens, passwords, and private keys."""

    _PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
        (
            re.compile(
                r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
                re.DOTALL,
            ),
            "[REDACTED_PRIVATE_KEY]",
        ),
        (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "[REDACTED_AWS_ACCESS_KEY]"),
        (re.compile(r"\bLTAI[0-9A-Za-z]{12,24}\b"), "[REDACTED_ALIYUN_ACCESS_KEY]"),
        (
            re.compile(r"(?i)(Bearer\s+)[A-Za-z0-9\-._~+/]+=*"),
            r"\1[REDACTED_TOKEN]",
        ),
        (
            re.compile(
                r"(?i)\b([a-z0-9_]*?(?:api[_-]?key|secret|password|passwd|access[_-]?token|auth[_-]?token|secret[_-]?key))([\"']?\s*[:=]\s*[\"']?)([^\s\"',;}{]+)"
            ),
            r"\1\2[REDACTED_SECRET]",
        ),
    )

    _SENSITIVE_KEY_PATTERN = re.compile(
        r"(?i)(?:api[_-]?key|secret|password|passwd|token|private[_-]?key|access[_-]?key)"
    )

    def redact_text(self, text: str) -> str:
        """Mask known credential patterns in ``text``."""
        redacted = text
        for pattern, replacement in self._PATTERNS:
            redacted = pattern.sub(replacement, redacted)
        return redacted

    def redact_mapping(self, data: dict[str, Any]) -> dict[str, Any]:
        """Recursively mask credentials in nested dictionaries and lists."""
        masked: dict[str, Any] = {}
        for key, val in data.items():
            redacted_val = self._redact_value(val)
            if self._SENSITIVE_KEY_PATTERN.search(key):
                if isinstance(redacted_val, str):
                    if not redacted_val.startswith("[REDACTED_"):
                        redacted_val = "[REDACTED_SECRET]"
                elif isinstance(redacted_val, list):
                    redacted_val = [
                        "[REDACTED_SECRET]"
                        if isinstance(item, str) and not item.startswith("[REDACTED_")
                        else item
                        for item in redacted_val
                    ]
                elif isinstance(redacted_val, tuple):
                    redacted_val = tuple(
                        "[REDACTED_SECRET]"
                        if isinstance(item, str) and not item.startswith("[REDACTED_")
                        else item
                        for item in redacted_val
                    )
            masked[key] = redacted_val
        return masked

    def _redact_value(self, value: Any) -> Any:
        if isinstance(value, str):
            return self.redact_text(value)
        if isinstance(value, dict):
            return self.redact_mapping(value)
        if isinstance(value, list):
            return [self._redact_value(item) for item in value]
        if isinstance(value, tuple):
            return tuple(self._redact_value(item) for item in value)
        return value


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


def enforce_verdict_evidence(gate: ControlGate) -> None:
    """Enforce evidence-backed verdicts and prohibit pure-LLM WAF bypass/block claims."""
    if gate.verdict in (GateVerdict.BLOCKED, GateVerdict.BYPASSED) and not gate.evidences:
        raise AgentGuardrailError(
            f"ControlGate '{gate.gate_id}' verdict '{gate.verdict.value}' requires at least one Evidence."
        )
    if (
        gate.layer == ControlLayer.WAF
        and gate.verdict in (GateVerdict.BLOCKED, GateVerdict.BYPASSED)
        and gate.verification_level == VerificationLevel.LLM_DEDUCED
    ):
        raise AgentGuardrailError(
            f"WAF ControlGate '{gate.gate_id}' cannot be marked '{gate.verdict.value}' solely from LLM deduction; "
            "deterministic rule matching or sandbox replay is required."
        )


from wallfacer.agentcore.config_tools import (  # noqa: E402
    FindConfigReferencesTool,
    InspectConfigSectionTool,
    RecordAlignmentEdgeTool,
    RecordConfigFindingTool,
    build_config_recon_tools,
)
from wallfacer.agentcore.harness import AgentHarness, AgentRunResult  # noqa: E402
from wallfacer.agentcore.llm import OpenAICompatibleClient, ScriptedLLMClient  # noqa: E402
from wallfacer.agentcore.strategist_tools import (  # noqa: E402
    CancelChainTasksTool,
    CollaborationBlackboardProtocol,
    DispatchVerificationTaskTool,
    ExpandChainAnchorTool,
    RecordVerifiedGateVerdictTool,
    build_strategist_tools,
    validate_dispatch_preflight,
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
    "AgentBudget",
    "AgentGuardrailError",
    "AgentHarness",
    "AgentRunResult",
    "AgentTool",
    "CancelChainTasksTool",
    "CodeAuditSessionState",
    "CollaborationBlackboardProtocol",
    "DispatchVerificationTaskTool",
    "ExpandChainAnchorTool",
    "FindCallersTool",
    "FindConfigReferencesTool",
    "GetBackwardPathsTool",
    "GetBlastRadiusTool",
    "GetFileOutlineTool",
    "InspectConfigSectionTool",
    "InspectWafRulesTool",
    "LLMClient",
    "LLMClientError",
    "ListWorkspaceFilesTool",
    "OpenAICompatibleClient",
    "QueryGraphTool",
    "ReadCodeContextTool",
    "RecordAlignmentEdgeTool",
    "RecordCodeFindingTool",
    "RecordConfigFindingTool",
    "RecordGateVerdictTool",
    "RecordVerifiedGateVerdictTool",
    "Redactor",
    "RegexRedactor",
    "ReplayInSandboxTool",
    "ReviewAstFindingTool",
    "ScriptedLLMClient",
    "SearchCodeTool",
    "ToolCallRecord",
    "ToolInputError",
    "VerifyCveRuntimeTool",
    "build_code_audit_tools",
    "build_config_recon_tools",
    "build_strategist_tools",
    "build_wallbreaker_tools",
    "enforce_verdict_evidence",
    "validate_dispatch_preflight",
]
