"""ARTEX-inspired auditable tool-calling harness with redaction and budget enforcement."""

from __future__ import annotations

import json
import logging
import time
from collections.abc import Callable, Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from typing import Any

from wallfacer.agentcore import (
    DEFAULT_MAX_CONTEXT_TOKENS,
    AgentBudget,
    AgentGuardrailError,
    AgentTool,
    LLMClient,
    Redactor,
    RegexRedactor,
    TerminationReason,
    ToolCallRecord,
    ToolInputError,
)
from wallfacer.agentcore.llm import resolve_client_context_window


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
    termination_reason: TerminationReason = TerminationReason.COMPLETED
    termination_detail: str = ""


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


def _estimate_messages_tokens(messages: list[dict[str, Any]]) -> int:
    """Zero-dependency conservative estimate of single-turn prompt token count (~4 chars/token)."""
    total_chars = 0
    for msg in messages:
        content = msg.get("content")
        if isinstance(content, str):
            total_chars += len(content)
        elif content is not None:
            total_chars += len(json.dumps(content, ensure_ascii=False))
        tool_calls = msg.get("tool_calls")
        if tool_calls:
            total_chars += len(json.dumps(tool_calls, ensure_ascii=False))
    return total_chars // 4


def _summarize_compacted_tool_content(
    name: str,
    raw_content: str,
    *,
    preview_chars: int = 160,
    tail_chars: int = 100,
) -> str:
    """Produce a compact structured head/tail summary preserving key file/search coordinates."""
    meta_parts: list[str] = []
    snippet_source = raw_content
    if raw_content.lstrip().startswith("{"):
        try:
            parsed = json.loads(raw_content)
        except ValueError:
            parsed = None
        if isinstance(parsed, dict):
            path = parsed.get("path") or parsed.get("file_path") or parsed.get("file")
            start_l = parsed.get("start_line")
            end_l = parsed.get("end_line")
            if isinstance(path, str) and path.strip():
                loc = (
                    f"{path}:{start_l}-{end_l}"
                    if start_l is not None and end_l is not None
                    else path
                )
                meta_parts.append(f"loc={loc}")
            pattern = parsed.get("pattern")
            if isinstance(pattern, str) and pattern.strip():
                meta_parts.append(f"pattern={pattern[:60]!r}")
                files = parsed.get("files")
                matches = parsed.get("matches")
                hit_paths: list[str] = []
                if isinstance(files, list):
                    for item in files[:8]:
                        if isinstance(item, dict) and item.get("path"):
                            hit_paths.append(str(item["path"]))
                elif isinstance(matches, list):
                    seen_p: set[str] = set()
                    for item in matches:
                        if isinstance(item, dict) and item.get("path"):
                            p_str = str(item["path"])
                            if p_str not in seen_p:
                                seen_p.add(p_str)
                                hit_paths.append(p_str)
                                if len(hit_paths) >= 8:
                                    break
                if hit_paths:
                    meta_parts.append(f"hits={','.join(hit_paths)}")
            for key in ("snippet", "content"):
                val = parsed.get(key)
                if isinstance(val, str) and val.strip():
                    snippet_source = val
                    break

    compact_head = snippet_source[:preview_chars].replace("\n", " ")
    if len(snippet_source) > preview_chars + tail_chars + 40:
        compact_tail = snippet_source[-tail_chars:].replace("\n", " ")
        body = f"{compact_head} ... {compact_tail}"
    else:
        body = f"{compact_head}..."
    meta_prefix = (" ".join(meta_parts) + " | ") if meta_parts else ""
    return (
        f"[compacted earlier tool result: {name} ({len(raw_content)} chars) -> "
        f"{meta_prefix}{body}]"
    )


def _compact_tool_messages(
    messages: list[dict[str, Any]],
    *,
    keep_recent: int,
    preview_chars: int = 160,
    max_context_tokens: int = DEFAULT_MAX_CONTEXT_TOKENS,
    compact_trigger_ratio: float = 0.7,
    last_prompt_tokens: int = 0,
) -> list[dict[str, Any]]:
    """Fold older ``tool`` messages only when single-turn context reaches the trigger ratio.

    Returns a shallow copy suitable for sending to the LLM without mutating the
    caller's message history or audit log.
    """
    if keep_recent < 0:
        return messages
    trigger_tokens = int(max(1, max_context_tokens) * min(max(compact_trigger_ratio, 0.1), 1.0))
    estimated = max(last_prompt_tokens, _estimate_messages_tokens(messages))
    if estimated < trigger_tokens:
        return messages
    tool_indices = [idx for idx, msg in enumerate(messages) if msg.get("role") == "tool"]
    if len(tool_indices) <= keep_recent:
        return messages
    cutoff = len(tool_indices) - keep_recent
    to_compact = set(tool_indices[:cutoff])
    compacted: list[dict[str, Any]] = []
    changed = False
    for idx, msg in enumerate(messages):
        if idx not in to_compact:
            compacted.append(msg)
            continue
        raw_content = str(msg.get("content") or "")
        if len(raw_content) <= preview_chars + 80 or raw_content.startswith(
            "[compacted earlier tool result:"
        ):
            compacted.append(msg)
            continue
        name = str(msg.get("name") or "tool")
        stub = _summarize_compacted_tool_content(
            name,
            raw_content,
            preview_chars=preview_chars,
        )
        compacted.append({**msg, "content": stub})
        changed = True
    return compacted if changed else messages


_PARALLEL_SAFE_TOOLS: frozenset[str] = frozenset(
    {
        "read_code_context",
        "get_file_outline",
        "list_workspace_files",
        "search_code",
        "find_callers",
        "query_graph",
        "get_backward_paths",
        "get_blast_radius",
        "inspect_waf_rules",
        "inspect_config_section",
        "find_config_references",
        "search_worker_traces",
        "get_worker_trace",
    }
)

_RECOVERABLE_TOOL_ERRORS: tuple[type[Exception], ...] = (
    ToolInputError,
    KeyError,
    TypeError,
    ValueError,
)


class AgentHarness:
    """Bounded tool-calling loop enforcing secret redaction and budget guardrails."""

    def __init__(
        self,
        llm_client: LLMClient,
        tools: Sequence[AgentTool],
        redactor: Redactor | None = None,
        budget: AgentBudget | None = None,
        max_consecutive_tool_errors: int = 3,
        max_tool_result_chars: int = 24_000,
        raise_on_budget: bool = True,
        compact_keep_recent_tools: int = 8,
        max_parallel_tool_calls: int = 6,
    ) -> None:
        self.llm_client = llm_client
        self._tools: dict[str, AgentTool] = {tool.name: tool for tool in tools}
        self.redactor: Redactor = redactor if redactor is not None else RegexRedactor()
        self.budget: AgentBudget = budget if budget is not None else AgentBudget()
        self.max_consecutive_tool_errors = max(1, max_consecutive_tool_errors)
        self.max_tool_result_chars = max(512, max_tool_result_chars)
        self.raise_on_budget = raise_on_budget
        self.compact_keep_recent_tools = compact_keep_recent_tools
        self.max_parallel_tool_calls = max(1, int(max_parallel_tool_calls))

    def run_bounded(self, system_prompt: str, user_prompt: str) -> AgentRunResult:
        """Execute multi-turn tool calling and return structured truncated results on budget exhaustion."""
        return self.run(system_prompt, user_prompt, raise_on_budget=False)

    def run(
        self,
        system_prompt: str,
        user_prompt: str,
        *,
        raise_on_budget: bool | None = None,
        on_step: Callable[[dict[str, Any]], None] | None = None,
    ) -> AgentRunResult:
        """Execute multi-turn tool calling within ``self.budget`` and return audit records."""
        effective_raise = self.raise_on_budget if raise_on_budget is None else raise_on_budget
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
        last_prompt_tokens = 0
        consecutive_tool_errors = 0
        steps_used = 0

        def _truncated_result(reason: TerminationReason, detail: str) -> AgentRunResult:
            safe_detail = self.redactor.redact_text(detail)
            return AgentRunResult(
                final_answer="",
                steps_used=steps_used,
                tool_calls_used=tool_calls_used,
                tokens_used=tokens_used,
                audit_log=tuple(audit_log),
                prompt_tokens=prompt_tokens,
                completion_tokens=completion_tokens,
                elapsed_ms=round((time.perf_counter() - started_at) * 1000.0, 2),
                termination_reason=reason,
                termination_detail=safe_detail,
            )

        for step in range(1, self.budget.max_steps + 1):
            if (
                self.budget.max_wall_clock_seconds is not None
                and (time.perf_counter() - started_at) >= self.budget.max_wall_clock_seconds
            ):
                detail = (
                    f"Agent wall-clock budget exceeded: >= {self.budget.max_wall_clock_seconds}s."
                )
                if effective_raise:
                    raise AgentGuardrailError(detail)
                return _truncated_result(TerminationReason.TRUNCATED_WALL_CLOCK, detail)

            steps_used = step
            client_window, client_explicit = resolve_client_context_window(self.llm_client)
            if client_window is None:
                effective_context_tokens = self.budget.max_context_tokens
            elif client_explicit and self.budget.max_context_tokens == DEFAULT_MAX_CONTEXT_TOKENS:
                effective_context_tokens = client_window
            else:
                effective_context_tokens = min(self.budget.max_context_tokens, client_window)
            request_messages = _compact_tool_messages(
                messages,
                keep_recent=self.compact_keep_recent_tools,
                max_context_tokens=effective_context_tokens,
                compact_trigger_ratio=self.budget.compact_trigger_ratio,
                last_prompt_tokens=last_prompt_tokens,
            )
            if request_messages is not messages:
                # Commit stepped compaction so the new prefix stays byte-stable across
                # subsequent turns, preserving LLM KV prefix caching instead of mutating
                # older tool messages on every turn.
                messages = request_messages
                last_prompt_tokens = 0
            try:
                response = self.llm_client.complete(request_messages, tools=schemas)
            except Exception as exc:
                if effective_raise:
                    raise
                return _truncated_result(
                    TerminationReason.ERROR,
                    f"LLM error at step {step}: {exc}",
                )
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
            last_prompt_tokens = step_prompt
            prompt_tokens += step_prompt
            completion_tokens += step_completion
            tokens_used += step_total
            if self.budget.max_tokens is not None and tokens_used > self.budget.max_tokens:
                detail = (
                    f"Agent token budget exceeded: {tokens_used} > {self.budget.max_tokens}."
                )
                if effective_raise:
                    raise AgentGuardrailError(detail)
                return _truncated_result(TerminationReason.TRUNCATED_BUDGET, detail)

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
                    termination_reason=TerminationReason.COMPLETED,
                )

            messages.append(
                {
                    "role": "assistant",
                    "content": self.redactor.redact_text(content),
                    "tool_calls": _redact_tool_calls(self.redactor, raw_calls),
                }
            )

            prefetched: list[tuple[dict[str, Any], dict[str, Any] | None, Exception | None]] | None = None
            if (
                self.max_parallel_tool_calls > 1
                and len(raw_calls) > 1
                and tool_calls_used + len(raw_calls) <= self.budget.max_tool_calls
                and (
                    self.budget.max_wall_clock_seconds is None
                    or (time.perf_counter() - started_at) < self.budget.max_wall_clock_seconds
                )
            ):
                parsed_headers = [_extract_tool_call_header(rc) for rc in raw_calls]
                if all(
                    tname in self._tools
                    and (
                        tname in _PARALLEL_SAFE_TOOLS
                        or bool(getattr(self._tools[tname], "parallel_safe", False))
                    )
                    for _, tname, _ in parsed_headers
                ):
                    def _run_one(
                        hdr: tuple[str, str, Any],
                    ) -> tuple[dict[str, Any], dict[str, Any] | None, Exception | None]:
                        _, tname, rargs = hdr
                        s_args: dict[str, Any] = {
                            "raw_arguments": self.redactor.redact_text(str(rargs)[:200])
                        }
                        try:
                            p_args = _parse_tool_args(tname, rargs)
                            s_args = self.redactor.redact_mapping(p_args)
                            out = self._tools[tname].execute(s_args)
                            return s_args, out, None
                        except Exception as exc:  # noqa: BLE001
                            return s_args, None, exc

                    workers = min(len(parsed_headers), self.max_parallel_tool_calls)
                    with ThreadPoolExecutor(max_workers=workers) as pool:
                        prefetched = list(pool.map(_run_one, parsed_headers))

            for idx, raw_call in enumerate(raw_calls):
                if (
                    self.budget.max_wall_clock_seconds is not None
                    and (time.perf_counter() - started_at) >= self.budget.max_wall_clock_seconds
                ):
                    detail = (
                        f"Agent wall-clock budget exceeded: >= {self.budget.max_wall_clock_seconds}s."
                    )
                    if effective_raise:
                        raise AgentGuardrailError(detail)
                    return _truncated_result(TerminationReason.TRUNCATED_WALL_CLOCK, detail)
                tool_calls_used += 1
                if tool_calls_used > self.budget.max_tool_calls:
                    detail = (
                        f"Agent tool-call budget exceeded: "
                        f"{tool_calls_used} > {self.budget.max_tool_calls}."
                    )
                    if effective_raise:
                        raise AgentGuardrailError(detail)
                    return _truncated_result(TerminationReason.TRUNCATED_BUDGET, detail)

                call_id, tool_name, raw_args = _extract_tool_call_header(raw_call)
                tool = self._tools.get(tool_name)
                if tool is None:
                    raise AgentGuardrailError(f"Unknown or unauthorized Wallbreaker tool: {tool_name!r}")

                sanitized_args: dict[str, Any] = {
                    "raw_arguments": self.redactor.redact_text(str(raw_args)[:200])
                }
                exec_exc: Exception | None = None
                raw_output: dict[str, Any] = {}
                if prefetched is not None:
                    sanitized_args, p_out, exec_exc = prefetched[idx]
                    if exec_exc is not None and not isinstance(exec_exc, _RECOVERABLE_TOOL_ERRORS):
                        raise exec_exc
                    if p_out is not None:
                        raw_output = p_out
                else:
                    try:
                        parsed_args = _parse_tool_args(tool_name, raw_args)
                        sanitized_args = self.redactor.redact_mapping(parsed_args)
                        raw_output = tool.execute(sanitized_args)
                    except _RECOVERABLE_TOOL_ERRORS as exc:
                        exec_exc = exc

                if exec_exc is not None:
                    consecutive_tool_errors += 1
                    err_detail = (
                        f"Missing required argument: {exec_exc}"
                        if isinstance(exec_exc, KeyError)
                        else str(exec_exc)
                    )
                    if consecutive_tool_errors >= self.max_consecutive_tool_errors:
                        detail = (
                            f"Consecutive recoverable tool errors reached limit "
                            f"({consecutive_tool_errors}): {err_detail}"
                        )
                        if effective_raise:
                            raise AgentGuardrailError(detail) from exec_exc
                        return _truncated_result(TerminationReason.ERROR, detail)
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

            if on_step is not None:
                try:
                    step_tools = [
                        rec.tool_name for rec in audit_log if rec.step == step
                    ]
                    on_step(
                        {
                            "step": step,
                            "max_steps": self.budget.max_steps,
                            "tool_calls_used": tool_calls_used,
                            "tokens_used": tokens_used,
                            "last_prompt_tokens": last_prompt_tokens,
                            "tools": step_tools,
                            "elapsed_ms": round((time.perf_counter() - started_at) * 1000.0, 2),
                        }
                    )
                except Exception as exc:
                    logging.getLogger(__name__).debug("on_step callback failed: %s", exc)

        detail = (
            f"Agent step budget exceeded after {self.budget.max_steps} steps without completion."
        )
        if effective_raise:
            raise AgentGuardrailError(detail)
        return _truncated_result(TerminationReason.TRUNCATED_BUDGET, detail)


__all__ = ["AgentHarness", "AgentRunResult"]
