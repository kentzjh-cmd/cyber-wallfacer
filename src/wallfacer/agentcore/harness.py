"""ARTEX-inspired auditable tool-calling harness with redaction and budget enforcement."""

from __future__ import annotations

import json
import time
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any

from wallfacer.agentcore import (
    AgentBudget,
    AgentGuardrailError,
    AgentTool,
    LLMClient,
    Redactor,
    RegexRedactor,
    ToolCallRecord,
    ToolInputError,
)


@dataclass(frozen=True, slots=True)
class AgentRunResult:
    """Outcome and audit trail of a bounded Wallbreaker agent execution."""

    final_answer: str
    steps_used: int
    tool_calls_used: int
    tokens_used: int
    audit_log: tuple[ToolCallRecord, ...]
    prompt_tokens: int = 0
    completion_tokens: int = 0
    elapsed_ms: float = 0.0


def _redact_tool_calls(
    redactor: Redactor,
    raw_calls: Sequence[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Return copies of tool-call dicts with argument payloads redacted."""
    redacted_calls: list[dict[str, Any]] = []
    for raw_call in raw_calls:
        if not isinstance(raw_call, dict):
            continue
        call_copy = redactor.redact_mapping(raw_call)
        fn = call_copy.get("function")
        if isinstance(fn, dict) and isinstance(fn.get("arguments"), str):
            fn["arguments"] = redactor.redact_text(fn["arguments"])
        if isinstance(call_copy.get("arguments"), str):
            call_copy["arguments"] = redactor.redact_text(call_copy["arguments"])
        redacted_calls.append(call_copy)
    return redacted_calls


def _extract_tool_call_header(raw_call: dict[str, Any]) -> tuple[str, str, Any]:
    call_id = str(raw_call.get("id") or "call")
    fn = raw_call.get("function")
    if isinstance(fn, dict):
        name = str(fn.get("name") or "")
        raw_args = fn.get("arguments", {})
    else:
        name = str(raw_call.get("name") or "")
        raw_args = raw_call.get("arguments", {})
    return call_id, name, raw_args


def _parse_tool_args(name: str, raw_args: Any) -> dict[str, Any]:
    if isinstance(raw_args, str):
        try:
            args = json.loads(raw_args) if raw_args.strip() else {}
        except json.JSONDecodeError as exc:
            raise ToolInputError(f"Malformed JSON arguments for tool '{name}': {exc}") from exc
    elif isinstance(raw_args, dict):
        args = dict(raw_args)
    else:
        raise ToolInputError(f"Invalid tool arguments type for '{name}': {type(raw_args)!r}")

    if not isinstance(args, dict):
        raise ToolInputError(f"Tool '{name}' arguments must decode to an object.")
    return args


def _tool_schema(tool: AgentTool) -> dict[str, Any]:
    return {
        "type": "function",
        "function": {
            "name": tool.name,
            "description": tool.description,
            "parameters": tool.input_schema,
        },
    }


class AgentHarness:
    """Bounded tool-calling loop enforcing secret redaction and budget guardrails."""

    def __init__(
        self,
        llm_client: LLMClient,
        tools: Sequence[AgentTool],
        redactor: Redactor | None = None,
        budget: AgentBudget | None = None,
        max_consecutive_tool_errors: int = 3,
        max_tool_result_chars: int = 8000,
    ) -> None:
        self.llm_client = llm_client
        self._tools: dict[str, AgentTool] = {tool.name: tool for tool in tools}
        self.redactor: Redactor = redactor if redactor is not None else RegexRedactor()
        self.budget: AgentBudget = budget if budget is not None else AgentBudget()
        self.max_consecutive_tool_errors = max(1, max_consecutive_tool_errors)
        self.max_tool_result_chars = max(512, max_tool_result_chars)

    def run(self, system_prompt: str, user_prompt: str) -> AgentRunResult:
        """Execute multi-turn tool calling within ``self.budget`` and return audit records."""
        messages: list[dict[str, Any]] = [
            {"role": "system", "content": self.redactor.redact_text(system_prompt)},
            {"role": "user", "content": self.redactor.redact_text(user_prompt)},
        ]
        schemas = [_tool_schema(tool) for tool in self._tools.values()]
        started_at = time.perf_counter()
        audit_log: list[ToolCallRecord] = []
        tool_calls_used = 0
        prompt_tokens = 0
        completion_tokens = 0
        tokens_used = 0
        consecutive_tool_errors = 0

        for step in range(1, self.budget.max_steps + 1):
            response = self.llm_client.complete(messages, tools=schemas)
            usage = response.get("usage") or {}
            step_prompt = max(0, int(usage.get("prompt_tokens") or 0))
            step_completion = max(0, int(usage.get("completion_tokens") or 0))
            computed_tokens = step_prompt + step_completion
            raw_total = usage.get("total_tokens")
            step_total = (
                max(int(raw_total), computed_tokens)
                if raw_total is not None
                else computed_tokens
            )
            prompt_tokens += step_prompt
            completion_tokens += step_completion
            tokens_used += step_total
            if tokens_used > self.budget.max_tokens:
                raise AgentGuardrailError(
                    f"Agent token budget exceeded: {tokens_used} > {self.budget.max_tokens}."
                )

            raw_calls = list(response.get("tool_calls") or [])
            content = str(response.get("content") or "")
            if not raw_calls:
                return AgentRunResult(
                    final_answer=self.redactor.redact_text(content),
                    steps_used=step,
                    tool_calls_used=tool_calls_used,
                    tokens_used=tokens_used,
                    audit_log=tuple(audit_log),
                    prompt_tokens=prompt_tokens,
                    completion_tokens=completion_tokens,
                    elapsed_ms=round((time.perf_counter() - started_at) * 1000.0, 2),
                )

            messages.append(
                {
                    "role": "assistant",
                    "content": self.redactor.redact_text(content),
                    "tool_calls": _redact_tool_calls(self.redactor, raw_calls),
                }
            )

            for raw_call in raw_calls:
                tool_calls_used += 1
                if tool_calls_used > self.budget.max_tool_calls:
                    raise AgentGuardrailError(
                        f"Agent tool-call budget exceeded: {tool_calls_used} > {self.budget.max_tool_calls}."
                    )

                call_id, tool_name, raw_args = _extract_tool_call_header(raw_call)
                tool = self._tools.get(tool_name)
                if tool is None:
                    raise AgentGuardrailError(f"Unknown or unauthorized Wallbreaker tool: {tool_name!r}")

                sanitized_args: dict[str, Any] = {
                    "raw_arguments": self.redactor.redact_text(str(raw_args)[:200])
                }
                try:
                    parsed_args = _parse_tool_args(tool_name, raw_args)
                    sanitized_args = self.redactor.redact_mapping(parsed_args)
                    raw_output = tool.execute(sanitized_args)
                except (ToolInputError, KeyError, TypeError, ValueError) as exc:
                    consecutive_tool_errors += 1
                    err_detail = f"Missing required argument: {exc}" if isinstance(exc, KeyError) else str(exc)
                    if consecutive_tool_errors >= self.max_consecutive_tool_errors:
                        raise AgentGuardrailError(
                            f"Consecutive recoverable tool errors reached limit "
                            f"({consecutive_tool_errors}): {err_detail}"
                        ) from exc
                    redacted_output = self.redactor.redact_mapping(
                        {"error": err_detail, "recoverable": True}
                    )
                    ev_count = 0
                else:
                    consecutive_tool_errors = 0
                    redacted_output = self.redactor.redact_mapping(raw_output)
                    evidences = redacted_output.get("evidences")
                    ev_count = (
                        len(evidences)
                        if isinstance(evidences, list)
                        else int(redacted_output.get("evidence_count") or 0)
                    )

                args_summary = self.redactor.redact_text(json.dumps(sanitized_args, ensure_ascii=False))
                result_summary = self.redactor.redact_text(json.dumps(redacted_output, ensure_ascii=False))[:500]
                audit_log.append(
                    ToolCallRecord(
                        step=step,
                        tool_name=tool_name,
                        args_summary=args_summary,
                        result_summary=result_summary,
                        evidence_count=ev_count,
                    )
                )
                tool_content = json.dumps(redacted_output, ensure_ascii=False)
                if len(tool_content) > self.max_tool_result_chars:
                    keep = max(128, self.max_tool_result_chars - 60)
                    tool_content = (
                        tool_content[:keep] + "... [truncated for token budget]"
                    )
                messages.append(
                    {
                        "role": "tool",
                        "tool_call_id": call_id,
                        "name": tool_name,
                        "content": tool_content,
                    }
                )

        raise AgentGuardrailError(
            f"Agent step budget exceeded after {self.budget.max_steps} steps without completion."
        )


__all__ = ["AgentHarness", "AgentRunResult"]
