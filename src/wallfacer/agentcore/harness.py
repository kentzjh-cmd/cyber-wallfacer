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
from wallfacer.agentcore.llm import (
    is_context_overflow_error,
    is_live_network_llm_client,
    resolve_client_context_window,
)
from wallfacer.agentcore.scratchpad import AgentScratchpad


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


# Write/persistence/handoff tools whose compact results serve as durable working
# memory and should not be stripped by L1 tool-result clearing (aligned with
# Anthropic's ``clear_tool_uses.exclude_tools`` pattern).
_PERSISTENT_WRITE_TOOL_PREFIXES: tuple[str, ...] = (
    "record_",
    "request_code_audit",
    "assert_",
    "anchor_",
    "refute_",
    "review_ast_",
)
# Session-local scratchpad tools are preserved across L1 clearing, but do NOT
# count as persistent graph writes for the anti-laziness checkpoint reminder.
_SCRATCHPAD_TOOL_NAMES: frozenset[str] = frozenset({"update_plan"})


def _is_persistent_write_tool(tool_name: str) -> bool:
    return tool_name.startswith(_PERSISTENT_WRITE_TOOL_PREFIXES)


def _is_l1_preserved_tool(tool_name: str) -> bool:
    return _is_persistent_write_tool(tool_name) or tool_name in _SCRATCHPAD_TOOL_NAMES


def _summarize_assistant_text(raw_content: str, *, max_chars: int = 320) -> str:
    """Fold verbose older assistant reasoning into a compact head/tail excerpt."""
    if len(raw_content) <= max_chars + 60 or raw_content.startswith("[compacted earlier reasoning:"):
        return raw_content
    head = raw_content[:200].replace("\n", " ").strip()
    tail = raw_content[-100:].replace("\n", " ").strip()
    return f"[compacted earlier reasoning ({len(raw_content)} chars): {head} ... {tail}]"


DEFAULT_L1_COMPACT_TOKENS = 160_000


def _compact_tool_messages(
    messages: list[dict[str, Any]],
    *,
    keep_recent: int,
    preview_chars: int = 160,
    max_context_tokens: int = DEFAULT_MAX_CONTEXT_TOKENS,
    compact_trigger_ratio: float = 0.8,
    last_prompt_tokens: int = 0,
    keep_recent_assistants: int = 4,
    force: bool = False,
) -> list[dict[str, Any]]:
    """L1 surgical clearing: fold older read-only tool outputs and verbose assistant prose.

    Preserves write/handoff tool receipts (``exclude_tools`` discipline) and the
    most recent verbatim turns. Returns a shallow copy without mutating the
    caller's list or audit log.
    """
    if keep_recent < 0:
        return messages
    trigger_tokens = int(max(1, max_context_tokens) * min(max(compact_trigger_ratio, 0.1), 1.0))
    estimated = max(last_prompt_tokens, _estimate_messages_tokens(messages))
    if not force and estimated < trigger_tokens:
        return messages
    tool_indices = [idx for idx, msg in enumerate(messages) if msg.get("role") == "tool"]
    asst_indices = [idx for idx, msg in enumerate(messages) if msg.get("role") == "assistant"]
    tool_cutoff = max(0, len(tool_indices) - keep_recent)
    asst_cutoff = max(0, len(asst_indices) - max(0, keep_recent_assistants))
    to_compact_tools = set(tool_indices[:tool_cutoff])
    to_compact_assts = set(asst_indices[:asst_cutoff])
    if not to_compact_tools and not to_compact_assts:
        return messages
    compacted: list[dict[str, Any]] = []
    changed = False
    for idx, msg in enumerate(messages):
        if idx in to_compact_tools:
            name = str(msg.get("name") or "tool")
            raw_content = str(msg.get("content") or "")
            if (
                _is_l1_preserved_tool(name)
                or len(raw_content) <= preview_chars + 80
                or raw_content.startswith("[compacted earlier tool result:")
            ):
                compacted.append(msg)
                continue
            stub = _summarize_compacted_tool_content(
                name,
                raw_content,
                preview_chars=preview_chars,
            )
            compacted.append({**msg, "content": stub})
            changed = True
            continue
        if idx in to_compact_assts:
            raw_asst = str(msg.get("content") or "")
            folded = _summarize_assistant_text(raw_asst)
            if folded != raw_asst:
                compacted.append({**msg, "content": folded})
                changed = True
                continue
        compacted.append(msg)
    return compacted if changed else messages


def _find_tail_split_index(
    messages: list[dict[str, Any]],
    *,
    keep_recent_turns: int = 4,
) -> int | None:
    """Return the index where the verbatim recent tail begins (always at an assistant turn)."""
    if len(messages) <= 4:
        return None
    assistant_indices = [
        idx for idx in range(2, len(messages)) if messages[idx].get("role") == "assistant"
    ]
    if len(assistant_indices) <= keep_recent_turns:
        return None
    split_idx = assistant_indices[-keep_recent_turns]
    return split_idx if split_idx > 3 else None


def _build_deterministic_checkpoint(
    older_messages: Sequence[dict[str, Any]],
    *,
    max_items: int = 12,
) -> str:
    """Synthesize a deterministic working-memory handoff note with rehydrated file/write state."""
    inspected_files: list[str] = []
    seen_files: set[str] = set()
    recorded_writes: list[str] = []
    tool_counts: dict[str, int] = {}
    recent_notes: list[str] = []
    prior_checkpoint = ""

    for msg in older_messages:
        role = msg.get("role")
        if role == "tool":
            tname = str(msg.get("name") or "tool")
            tool_counts[tname] = tool_counts.get(tname, 0) + 1
            raw = str(msg.get("content") or "")
            parsed: dict[str, Any] | None = None
            if raw.lstrip().startswith("{"):
                try:
                    obj = json.loads(raw)
                    if isinstance(obj, dict):
                        parsed = obj
                except ValueError:
                    parsed = None
            if parsed is not None:
                fpath = parsed.get("path") or parsed.get("file_path") or parsed.get("file")
                if isinstance(fpath, str) and fpath.strip() and fpath not in seen_files:
                    seen_files.add(fpath)
                    start_l = parsed.get("start_line")
                    end_l = parsed.get("end_line")
                    loc = (
                        f"{fpath}:{start_l}-{end_l}"
                        if start_l is not None and end_l is not None
                        else fpath
                    )
                    inspected_files.append(loc)
                if _is_persistent_write_tool(tname) and not parsed.get("error"):
                    summary_bits = []
                    for key in (
                        "node_id",
                        "sink_id",
                        "finding_id",
                        "hint_id",
                        "source_id",
                        "target_id",
                        "relation",
                    ):
                        val = parsed.get(key)
                        if val:
                            summary_bits.append(f"{key}={val}")
                    if summary_bits:
                        recorded_writes.append(f"{tname}({', '.join(summary_bits[:4])})")
        elif role == "assistant":
            text = str(msg.get("content") or "").strip()
            if text and not text.startswith("[compacted earlier"):
                recent_notes.append(text[:220].replace("\n", " "))
        elif role == "user" and "[Working-Memory Checkpoint" in str(msg.get("content") or ""):
            # Always carry forward the latest prior checkpoint even when prefixed
            # with a scratchpad active-plan header and followed by >=3 assistant turns.
            prior_checkpoint = str(msg.get("content") or "")[:600].replace("\n", " ")

    lines = [
        "[Working-Memory Checkpoint — compacted earlier history; continue without re-reading already inspected sections]",
        "Tool activity summary: "
        + (", ".join(f"{k}={v}" for k, v in sorted(tool_counts.items())) or "none"),
    ]
    if recorded_writes:
        lines.append(
            "Already persisted / handed off (do NOT duplicate): "
            + "; ".join(recorded_writes[-max_items:])
        )
    if inspected_files:
        lines.append(
            "Recently inspected files (rehydrated coordinates): "
            + ", ".join(inspected_files[-max_items:])
        )
    if prior_checkpoint:
        lines.append(f"Prior checkpoint: {prior_checkpoint}")
    if recent_notes:
        lines.append("Key earlier conclusions: " + " | ".join(recent_notes[-3:]))
    return "\n".join(lines)


def _compact_to_checkpoint(
    messages: list[dict[str, Any]],
    *,
    llm_client: LLMClient,
    redactor: Redactor,
    keep_recent_turns: int = 4,
    allow_llm_summary: bool = False,
    scratchpad: AgentScratchpad | None = None,
    usage_out: dict[str, int] | None = None,
) -> list[dict[str, Any]]:
    """L2 persistent auto-compaction: replace older turns with a rehydrated handoff checkpoint."""
    split_idx = _find_tail_split_index(messages, keep_recent_turns=keep_recent_turns)
    if split_idx is None:
        return messages

    prefix = messages[:2]
    older = messages[2:split_idx]
    tail = messages[split_idx:]
    deterministic_summary = _build_deterministic_checkpoint(older)
    plan_block = scratchpad.render_checkpoint() if scratchpad is not None else ""
    if plan_block:
        deterministic_summary = f"{plan_block}\n\n{deterministic_summary}"

    checkpoint_body = deterministic_summary
    if allow_llm_summary:
        # Build a bounded digest of older turns for an LLM handoff note (Codex/Claude pattern).
        digest_lines: list[str] = []
        char_budget = 16_000
        used_chars = 0
        for msg in older:
            role = str(msg.get("role") or "")
            name = str(msg.get("name") or "")
            content = str(msg.get("content") or "").strip()
            if not content:
                continue
            clipped = content[:800].replace("\n", " ")
            entry = f"{role}{f'({name})' if name else ''}: {clipped}"
            if used_chars + len(entry) > char_budget:
                break
            digest_lines.append(entry)
            used_chars += len(entry)
        try:
            summary_resp = llm_client.complete(
                [
                    {
                        "role": "system",
                        "content": (
                            "Produce a concise, structured handoff checkpoint for the continuation "
                            "of this security analysis session. Preserve exact file paths, line "
                            "ranges, node IDs, persisted findings/edges, ruled-out paths, and "
                            "remaining uncompleted targets. Do not invent facts."
                        ),
                    },
                    {
                        "role": "user",
                        "content": (
                            "Deterministic anchor summary:\n"
                            + deterministic_summary
                            + "\n\nOlder session excerpt:\n"
                            + "\n".join(digest_lines)
                        ),
                    },
                ],
                tools=None,
            )
            if usage_out is not None:
                s_usage = summary_resp.get("usage") or {}
                sp = max(0, int(s_usage.get("prompt_tokens") or 0))
                sc = max(0, int(s_usage.get("completion_tokens") or 0))
                raw_st = s_usage.get("total_tokens")
                st = max(int(raw_st), sp + sc) if raw_st is not None else (sp + sc)
                usage_out["prompt_tokens"] = usage_out.get("prompt_tokens", 0) + sp
                usage_out["completion_tokens"] = usage_out.get("completion_tokens", 0) + sc
                usage_out["total_tokens"] = usage_out.get("total_tokens", 0) + st
            llm_text = redactor.redact_text(str(summary_resp.get("content") or "").strip())
            if llm_text:
                checkpoint_body = (
                    "[Working-Memory Checkpoint — compacted earlier history]\n"
                    + llm_text[:4_000]
                    + "\n\n"
                    + deterministic_summary
                )
        except Exception as exc:  # noqa: BLE001
            logging.getLogger(__name__).debug(
                "LLM checkpoint compaction failed; falling back to deterministic checkpoint: %s",
                exc,
            )

    return [*prefix, {"role": "user", "content": checkpoint_body}, *tail]


def _force_shrink_oversized_messages(
    messages: list[dict[str, Any]],
    *,
    per_tool_max_chars: int = 2_000,
) -> list[dict[str, Any]]:
    """Shrink oversized tool/user bodies when <=4 turns already overflow the window."""
    shrunk: list[dict[str, Any]] = []
    changed = False
    for idx, msg in enumerate(messages):
        if idx == 0:
            shrunk.append(msg)
            continue
        role = msg.get("role")
        raw = str(msg.get("content") or "")
        if role == "tool" and len(raw) > per_tool_max_chars:
            keep = max(160, per_tool_max_chars - 80)
            shrunk.append(
                {**msg, "content": raw[:keep] + "... [truncated for context overflow recovery]"}
            )
            changed = True
        else:
            shrunk.append(msg)
    return shrunk if changed else messages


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
        readonly_nudge_steps: int = 25,
        loop_detection_threshold: int = 3,
        convergence_warning_steps: int = 20,
        scratchpad: AgentScratchpad | None = None,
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
        self.readonly_nudge_steps = max(0, int(readonly_nudge_steps))
        self.loop_detection_threshold = max(0, int(loop_detection_threshold))
        self.convergence_warning_steps = max(0, int(convergence_warning_steps))
        self.scratchpad = scratchpad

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
        runtime_context_cap: int | None = None
        write_tools_available = sorted(
            tname for tname in self._tools if _is_persistent_write_tool(tname)
        )
        readonly_steps_without_write = 0
        nudge_sent = False
        convergence_warn_sent = False
        convergence_urgent_sent = False
        convergence_final_sent = False
        recent_readonly_sigs: dict[str, int] = {}
        live_llm = is_live_network_llm_client(self.llm_client)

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
            client_window, _client_explicit = resolve_client_context_window(self.llm_client)
            if client_window is None:
                effective_context_tokens = self.budget.max_context_tokens
            elif self.budget.max_context_tokens == DEFAULT_MAX_CONTEXT_TOKENS:
                # Default budget must never cap a model below its real/inferred window.
                effective_context_tokens = client_window
            else:
                effective_context_tokens = min(self.budget.max_context_tokens, client_window)
            if runtime_context_cap is not None:
                effective_context_tokens = min(effective_context_tokens, runtime_context_cap)

            l1_context_tokens = effective_context_tokens
            if (
                self.budget.max_context_tokens == DEFAULT_MAX_CONTEXT_TOKENS
                and not _client_explicit
                and runtime_context_cap is None
            ):
                # Cap only the default L1 soft trigger so inferred 400k/1M windows
                # fold stale read-only tool dumps before turns balloon, while L2
                # checkpoint compaction and explicit budgets keep full headroom.
                l1_context_tokens = min(effective_context_tokens, DEFAULT_L1_COMPACT_TOKENS)

            request_messages = _compact_tool_messages(
                messages,
                keep_recent=self.compact_keep_recent_tools,
                max_context_tokens=l1_context_tokens,
                compact_trigger_ratio=self.budget.compact_trigger_ratio,
                last_prompt_tokens=last_prompt_tokens,
            )
            if request_messages is not messages:
                # Commit stepped compaction so the new prefix stays byte-stable across
                # subsequent turns, preserving LLM KV prefix caching.
                messages = request_messages
                last_prompt_tokens = 0
                # If L1 tool/prose clearing still leaves context above 65%, escalate
                # to L2 persistent checkpoint compaction to prevent sawtooth thrashing.
                if _estimate_messages_tokens(messages) >= int(effective_context_tokens * 0.65):
                    compact_usage: dict[str, int] = {}
                    checkpointed = _compact_to_checkpoint(
                        messages,
                        llm_client=self.llm_client,
                        redactor=self.redactor,
                        keep_recent_turns=4,
                        allow_llm_summary=live_llm,
                        scratchpad=self.scratchpad,
                        usage_out=compact_usage,
                    )
                    if compact_usage:
                        prompt_tokens += compact_usage.get("prompt_tokens", 0)
                        completion_tokens += compact_usage.get("completion_tokens", 0)
                        tokens_used += compact_usage.get("total_tokens", 0)
                    if checkpointed is not messages:
                        messages = checkpointed
                        request_messages = checkpointed
                        last_prompt_tokens = 0

            active_tools = (
                None
                if (not effective_raise and tool_calls_used >= self.budget.max_tool_calls)
                else schemas
            )
            response: dict[str, Any] | None = None
            overflow_attempts = 0
            while True:
                try:
                    response = self.llm_client.complete(request_messages, tools=active_tools)
                    break
                except Exception as exc:
                    is_overflow = bool(getattr(exc, "is_context_overflow", False)) or (
                        is_context_overflow_error(str(exc))
                    )
                    if is_overflow and overflow_attempts < 2:
                        overflow_attempts += 1
                        observed_est = max(last_prompt_tokens, _estimate_messages_tokens(messages))
                        runtime_context_cap = max(8_192, int(observed_est * 0.7))
                        forced_l1 = _compact_tool_messages(
                            messages,
                            keep_recent=max(0, self.compact_keep_recent_tools // (2 ** overflow_attempts)),
                            max_context_tokens=runtime_context_cap,
                            compact_trigger_ratio=0.5,
                            last_prompt_tokens=observed_est,
                            keep_recent_assistants=max(0, 3 - overflow_attempts),
                            force=True,
                        )
                        forced_l2 = _compact_to_checkpoint(
                            forced_l1,
                            llm_client=self.llm_client,
                            redactor=self.redactor,
                            keep_recent_turns=max(1, 5 - overflow_attempts * 2),
                            allow_llm_summary=False,
                            scratchpad=self.scratchpad,
                        )
                        if forced_l2 is messages or _estimate_messages_tokens(forced_l2) >= int(
                            runtime_context_cap * 0.9
                        ):
                            forced_l2 = _force_shrink_oversized_messages(
                                forced_l2,
                                per_tool_max_chars=max(512, 3_000 // overflow_attempts),
                            )
                        if forced_l2 is not messages:
                            messages = forced_l2
                            request_messages = forced_l2
                            last_prompt_tokens = 0
                            continue
                    if effective_raise:
                        raise
                    return _truncated_result(
                        TerminationReason.ERROR,
                        f"LLM error at step {step}: {exc}",
                    )
            if response is None:
                return _truncated_result(
                    TerminationReason.ERROR,
                    f"LLM returned no response at step {step}.",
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
                            # Pass unredacted arguments to the tool so session IDs, request
                            # bodies, and verbatim quotes are preserved; keep s_args strictly
                            # for audit logging, loop signatures, and error messages.
                            out = self._tools[tname].execute(p_args)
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
                sanitized_args: dict[str, Any] = {
                    "raw_arguments": self.redactor.redact_text(str(raw_args)[:200])
                }
                exec_exc: Exception | None = None
                raw_output: dict[str, Any] = {}
                if tool is None:
                    exec_exc = ToolInputError(
                        f"Unknown or unauthorized tool: {tool_name!r}. "
                        f"Available tools: {', '.join(sorted(self._tools))}."
                    )
                elif prefetched is not None:
                    sanitized_args, p_out, exec_exc = prefetched[idx]
                    if exec_exc is not None and not isinstance(exec_exc, _RECOVERABLE_TOOL_ERRORS):
                        if isinstance(exec_exc, AgentGuardrailError) and not effective_raise:
                            return _truncated_result(
                                TerminationReason.ERROR,
                                f"Guardrail blocked tool {tool_name!r}: {exec_exc}",
                            )
                        raise exec_exc
                    if p_out is not None:
                        raw_output = p_out
                else:
                    try:
                        parsed_args = _parse_tool_args(tool_name, raw_args)
                        sanitized_args = self.redactor.redact_mapping(parsed_args)
                        # Execute with unredacted args; redacted sanitized_args is strictly
                        # for audit logs, loop-detection signatures, and error summaries.
                        raw_output = tool.execute(parsed_args)
                    except _RECOVERABLE_TOOL_ERRORS as exc:
                        exec_exc = exc
                    except AgentGuardrailError as exc:
                        if effective_raise:
                            raise
                        return _truncated_result(
                            TerminationReason.ERROR,
                            f"Guardrail blocked tool {tool_name!r}: {exc}",
                        )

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
                    if (
                        self.loop_detection_threshold > 0
                        and tool_name in _PARALLEL_SAFE_TOOLS
                    ):
                        sig = (
                            f"{tool_name}:"
                            f"{json.dumps(sanitized_args, sort_keys=True, ensure_ascii=False)}"
                        )
                        seen_count = recent_readonly_sigs.get(sig, 0) + 1
                        recent_readonly_sigs[sig] = seen_count
                        if seen_count >= self.loop_detection_threshold:
                            redacted_output = {
                                **redacted_output,
                                "loop_hint": (
                                    f"Identical read-only call to '{tool_name}' repeated "
                                    f"{seen_count} times; avoid re-fetching unchanged data and "
                                    "persist confirmed findings or move to remaining targets."
                                ),
                            }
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

            step_tool_names = [rec.tool_name for rec in audit_log if rec.step == step]
            if write_tools_available and self.readonly_nudge_steps > 0:
                if any(_is_persistent_write_tool(tn) for tn in step_tool_names):
                    readonly_steps_without_write = 0
                else:
                    readonly_steps_without_write += 1
                    if not nudge_sent and readonly_steps_without_write >= self.readonly_nudge_steps:
                        nudge_sent = True
                        messages.append(
                            {
                                "role": "user",
                                "content": (
                                    f"[Checkpoint reminder] You have completed "
                                    f"{readonly_steps_without_write} consecutive read-only steps "
                                    "without persisting any findings or handoffs. Please record "
                                    f"confirmed items now using {', '.join(write_tools_available)} "
                                    "(or finish if no further findings remain) before continuing."
                                ),
                            }
                        )

            if self.convergence_warning_steps > 0:
                steps_remaining = self.budget.max_steps - step
                calls_remaining = self.budget.max_tool_calls - tool_calls_used
                call_warn_threshold = max(
                    self.convergence_warning_steps, int(self.budget.max_tool_calls * 0.25)
                )
                call_urgent_threshold = max(10, int(self.budget.max_tool_calls * 0.12))
                call_final_threshold = max(5, int(self.budget.max_tool_calls * 0.04))
                token_ratio = (
                    tokens_used / self.budget.max_tokens
                    if (self.budget.max_tokens is not None and self.budget.max_tokens > 0)
                    else 0.0
                )
                near_step_limit = (
                    self.budget.max_steps > self.convergence_warning_steps
                    and 0 < steps_remaining <= self.convergence_warning_steps
                )
                near_call_limit = (
                    self.budget.max_tool_calls > self.convergence_warning_steps
                    and 0 <= calls_remaining <= call_warn_threshold
                )
                near_token_limit = token_ratio >= 0.80 and steps_remaining > 0
                if near_step_limit or near_call_limit or near_token_limit:
                    final_tier = (
                        (near_step_limit and steps_remaining <= 3)
                        or (near_call_limit and calls_remaining <= call_final_threshold)
                        or (calls_remaining <= 0 and steps_remaining > 0)
                        or token_ratio >= 0.96
                    )
                    urgent = (
                        (near_step_limit and steps_remaining <= 10)
                        or (near_call_limit and calls_remaining <= call_urgent_threshold)
                        or token_ratio >= 0.90
                    )
                    token_note = (
                        f" ({int(token_ratio * 100)}% of token budget used)"
                        if token_ratio >= 0.80
                        else ""
                    )
                    write_hint = (
                        ", ".join(write_tools_available)
                        if write_tools_available
                        else "your persistence tools"
                    )
                    if final_tier and not convergence_final_sent:
                        convergence_final_sent = True
                        convergence_urgent_sent = True
                        convergence_warn_sent = True
                        if calls_remaining <= 0:
                            notice = (
                                f"[Budget convergence FINAL] {steps_remaining} step(s) / "
                                f"0 tool calls remain{token_note}: do NOT invoke any tools; "
                                "emit your concise final summary now."
                            )
                        else:
                            notice = (
                                f"[Budget convergence FINAL] Only {steps_remaining} step(s) / "
                                f"{calls_remaining} tool call(s) remain{token_note}. "
                                "Stop all read-only calls immediately, persist any final confirmed "
                                f"findings via {write_hint}, then emit your concise final summary."
                            )
                        messages.append({"role": "user", "content": notice})
                    elif urgent and not convergence_urgent_sent:
                        convergence_urgent_sent = True
                        convergence_warn_sent = True
                        notice = (
                            f"[Budget convergence URGENT] Only {steps_remaining} step(s) / "
                            f"{max(0, calls_remaining)} tool call(s) remain{token_note}. "
                            "STOP opening new exploration branches immediately. Persist every "
                            f"confirmed finding, edge, verdict, or refutation now via {write_hint}, "
                            "then emit your concise final summary."
                        )
                        messages.append({"role": "user", "content": notice})
                    elif not urgent and not convergence_warn_sent:
                        convergence_warn_sent = True
                        notice = (
                            f"[Budget convergence] {steps_remaining} step(s) / "
                            f"{max(0, calls_remaining)} tool call(s) remain{token_note}. "
                            "Begin converging: avoid low-priority detours, finish verifying your "
                            f"highest-value leads, and persist confirmed items via {write_hint} "
                            "before the budget ends."
                        )
                        messages.append({"role": "user", "content": notice})

            if on_step is not None:
                try:
                    on_step(
                        {
                            "step": step,
                            "max_steps": self.budget.max_steps,
                            "tool_calls_used": tool_calls_used,
                            "tokens_used": tokens_used,
                            "last_prompt_tokens": last_prompt_tokens,
                            "tools": step_tool_names,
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
