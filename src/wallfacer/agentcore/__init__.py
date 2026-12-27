"""ARTEX-inspired lightweight agent kernel with redaction, budget, and evidence guardrails."""

from __future__ import annotations

import re
import threading
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from enum import Enum
from typing import Any, Protocol

from wallfacer.models import (
    ControlGate,
    ControlLayer,
    EpistemicState,
    GateVerdict,
    VerificationLevel,
)


class TerminationReason(str, Enum):
    """Programmatic outcome explaining why an agent or collaboration run terminated."""

    COMPLETED = "completed"
    TRUNCATED_BUDGET = "truncated_budget"
    TRUNCATED_WALL_CLOCK = "truncated_wall_clock"
    ERROR = "error"


class AgentGuardrailError(RuntimeError):
    """Raised when an agent action violates evidence, redaction, or budget guardrails."""


class ToolInputError(AgentGuardrailError):
    """Recoverable tool argument or lookup error returned to the LLM for self-correction."""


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
        (
            re.compile(
                r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*",
            ),
            "[REDACTED_PRIVATE_KEY]",
        ),
        (re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"), "[REDACTED_AWS_ACCESS_KEY]"),
        (re.compile(r"\bLTAI[0-9A-Za-z]{12,24}\b"), "[REDACTED_ALIYUN_ACCESS_KEY]"),
        (
            re.compile(r"(?i)(Bearer\s+)[A-Za-z0-9\-._~+/]+=*"),
            r"\1[REDACTED_TOKEN]",
        ),
        (
            re.compile(r"(?i)(Basic\s+)[A-Za-z0-9+/]{8,}={0,2}"),
            r"\1[REDACTED_TOKEN]",
        ),
        (
            re.compile(r"(?im)^((?:Authorization|Proxy-Authorization)\s*:[ \t]*)(?!\[REDACTED_|(?:Bearer|Basic)\s)\S[^\r\n]*"),
            r"\1[REDACTED_SECRET]",
        ),
        (
            re.compile(r"(?im)^((?:Cookie|Set-Cookie)\s*:\s*)([^\r\n]+)"),
            r"\1[REDACTED_SECRET]",
        ),
        (
            re.compile(r"([a-zA-Z][a-zA-Z0-9+.-]*://)([^/\s:@]+:[^/\s@]+)@"),
            r"\1[REDACTED_SECRET]@",
        ),
        (
            re.compile(
                r"\b(?:sk-[A-Za-z0-9_-]{20,}|gh[po]_[A-Za-z0-9]{20,}|glpat-[A-Za-z0-9_-]{20,})\b"
            ),
            "[REDACTED_TOKEN]",
        ),
        (
            re.compile(
                r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"
            ),
            "[REDACTED_TOKEN]",
        ),
        (
            re.compile(
                r"(?i)(?<![a-z0-9_:])([a-z0-9_]*?(?:aws_secret_access_key|private[_-]?key|api[_-]?key|secret|password|passwd|access[_-]?token|auth[_-]?token|secret[_-]?key|token))([\"']?\s*[:=]\s*)([\"'])[^\r\n\"']*\3"
            ),
            r"\1\2\3[REDACTED_SECRET]\3",
        ),
        (
            re.compile(
                r"(?i)(?<![a-z0-9_:])([a-z0-9_]*?(?:aws_secret_access_key|private[_-]?key|api[_-]?key|secret|password|passwd|access[_-]?token|auth[_-]?token|secret[_-]?key|token))([\"']?\s*[:=]\s*)([^\s\"',;}{]+)"
            ),
            r"\1\2[REDACTED_SECRET]",
        ),
    )

    _SENSITIVE_KEY_PATTERN = re.compile(
        r"(?i)(?:api[_-]?key|secret|password|passwd|token|private[_-]?key|access[_-]?key|authorization|cookie|set[_-]?cookie|credential|session[_-]?id)"
    )
    _FULLY_REDACTED_RE = re.compile(r"^\[REDACTED_[A-Z_]+\]$")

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
            if self._SENSITIVE_KEY_PATTERN.search(str(key)):
                if isinstance(redacted_val, str):
                    if not self._FULLY_REDACTED_RE.match(redacted_val):
                        redacted_val = "[REDACTED_SECRET]"
                elif isinstance(redacted_val, list):
                    redacted_val = [
                        "[REDACTED_SECRET]"
                        if isinstance(item, str) and not self._FULLY_REDACTED_RE.match(item)
                        else item
                        for item in redacted_val
                    ]
                elif isinstance(redacted_val, tuple):
                    redacted_val = tuple(
                        "[REDACTED_SECRET]"
                        if isinstance(item, str) and not self._FULLY_REDACTED_RE.match(item)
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


class LiteralSecretRedactor(RegexRedactor):
    """Redactor that also masks literal secret values.

    The generic credential patterns cannot recognise an opaque value such as
    a dynamically acquired login token or a session cookie, so every value that
    was resolved from the workspace secret environment is masked literally.
    """

    def __init__(self, secret_values: Sequence[str] = (), *, min_length: int = 1) -> None:
        """Store the literal secret values that must never appear in output."""
        self._lock = threading.Lock()
        self._min_length = max(1, int(min_length))
        unique = dict.fromkeys(
            str(value)
            for value in secret_values
            if str(value) and len(str(value)) >= self._min_length
        )
        self._literals: tuple[str, ...] = tuple(sorted(unique, key=len, reverse=True))

    def add_secrets(self, secret_values: Sequence[str]) -> None:
        """Append additional literal secret values (e.g. dynamic login tokens)."""
        additions = [
            str(value)
            for value in secret_values
            if str(value) and len(str(value)) >= self._min_length
        ]
        if additions:
            with self._lock:
                merged = dict.fromkeys((*self._literals, *additions))
                self._literals = tuple(sorted(merged, key=len, reverse=True))

    def redact_text(self, text: str) -> str:
        """Mask the known credential patterns and every literal secret value."""
        redacted = super().redact_text(text)
        literals = self._literals
        for literal in literals:
            if literal in redacted:
                redacted = redacted.replace(literal, "[REDACTED_SECRET]")
        return redacted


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


_QUOTE_PATTERN = re.compile(r'quote="([^"]+)"')


def enforce_verdict_evidence(
    gate: ControlGate,
    *,
    receipt_resolver: Callable[[str], str | None] | None = None,
) -> None:
    """Enforce evidence-backed verdicts, prohibit pure-LLM WAF claims, and verify receipt quotes.

    When a receipt resolver is supplied, every evidence that references a
    receipt must resolve to a known receipt and must carry at least one
    verbatim quote marker, so a forged receipt reference can never pass
    silently.
    """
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
    if receipt_resolver is not None:
        for ev in gate.evidences:
            if not ev.raw_ref or not ev.raw_ref.startswith("receipt:"):
                continue
            corpus = receipt_resolver(ev.raw_ref)
            if corpus is None:
                raise AgentGuardrailError(
                    f"ControlGate '{gate.gate_id}' references unknown receipt '{ev.raw_ref}'."
                )
            quotes = _QUOTE_PATTERN.findall(ev.summary)
            if not quotes:
                raise AgentGuardrailError(
                    f"ControlGate '{gate.gate_id}' references receipt '{ev.raw_ref}' but carries "
                    'no verbatim quote="..." evidence, so the receipt cannot be verified.'
                )
            for quote in quotes:
                if quote not in corpus:
                    raise AgentGuardrailError(
                        f"ControlGate '{gate.gate_id}' verbatim quote {quote!r} not found in receipt '{ev.raw_ref}'."
                    )


def enforce_epistemic_grading(gate: ControlGate) -> None:
    """Reject field-asserted epistemic states that the evidence does not support (PRD §6.2).

    The epistemic state is evidence-graded, not field-asserted: an `effective`
    claim must carry applicability/bypass-analysis evidence, a `verified` claim
    must carry empirical sandbox confirmation, and a bare `configured` gate may
    never assert a `blocked`/pruning verdict on its own.
    """
    state = gate.epistemic_state
    if state.allows_prune and gate.verdict in (GateVerdict.BLOCKED, GateVerdict.BYPASSED):
        if not gate.evidences:
            raise AgentGuardrailError(
                f"ControlGate '{gate.gate_id}' claims epistemic_state='{state.value}' "
                "without applicability/bypass-analysis Evidence."
            )
    if state is EpistemicState.VERIFIED and gate.verification_level != VerificationLevel.SANDBOX_CONFIRMED:
        raise AgentGuardrailError(
            f"ControlGate '{gate.gate_id}' claims epistemic_state='verified' but "
            "verification_level is not sandbox_confirmed."
        )


from wallfacer.agentcore.config_tools import (  # noqa: E402
    FindConfigReferencesTool,
    InspectConfigSectionTool,
    RecordAlignmentEdgeTool,
    RecordConfigFindingTool,
    RequestCodeAuditTool,
    build_config_recon_tools,
)
from wallfacer.agentcore.confinement import SharedWorkLedger, build_workspace_map  # noqa: E402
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
    "AgentBudget",
    "AgentGuardrailError",
    "AgentHarness",
    "AgentRunResult",
    "AgentTool",
    "CodeAuditSessionState",
    "ExplorationTraceProvider",
    "GetWorkerTraceTool",
    "FindCallersTool",
    "FindConfigReferencesTool",
    "GetBackwardPathsTool",
    "GetBlastRadiusTool",
    "GetFileOutlineTool",
    "InspectConfigSectionTool",
    "InspectWafRulesTool",
    "LLMClient",
    "LLMClientError",
    "LLMProviderError",
    "ListWorkspaceFilesTool",
    "LiteralSecretRedactor",
    "ModelPool",
    "ModelProvider",
    "OpenAICompatibleClient",
    "QueryGraphTool",
    "ReadCodeContextTool",
    "RecordAlignmentEdgeTool",
    "RecordCodeFindingTool",
    "RecordConfigFindingTool",
    "RecordGateVerdictTool",
    "Redactor",
    "RegexRedactor",
    "ReplayInSandboxTool",
    "RequestCodeAuditTool",
    "RoleScopedClient",
    "ReviewAstFindingTool",
    "ScriptedLLMClient",
    "SearchCodeTool",
    "SearchWorkerTracesTool",
    "SharedWorkLedger",
    "TerminationReason",
    "ToolCallRecord",
    "ToolInputError",
    "VerifyCveRuntimeTool",
    "build_code_audit_tools",
    "build_config_recon_tools",
    "build_model_pool",
    "build_exploration_tools",
    "build_wallbreaker_tools",
    "build_workspace_map",
    "DEFAULT_MAX_CONTEXT_TOKENS",
    "enforce_epistemic_grading",
    "enforce_verdict_evidence",
    "infer_model_context_window",
    "is_live_network_llm_client",
    "resolve_client_context_window",
    "resolve_role_client",
]
