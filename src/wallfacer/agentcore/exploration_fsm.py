"""Deterministic two-level Exploration FSM for bounded agent investigation loops.

Observes structured intent declared via ``update_plan`` alongside deterministic
per-step execution signals (zero LLM cost) to detect unfocused browsing, stalled
hypotheses, scope drift, and convergence. Injects compact ``[FSM:...]`` tail
notes into the last tool message and narrows exposed tools during ``WIND_DOWN``.
"""

from __future__ import annotations

import json
import re
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from enum import Enum
from typing import Any

from wallfacer.agentcore.scratchpad import TERMINAL_PLAN_STATUSES, AgentScratchpad

# Write/persistence/handoff tools whose compact results serve as durable working
# memory and remain available during WIND_DOWN.
PERSISTENT_WRITE_TOOL_PREFIXES: tuple[str, ...] = (
    "record_",
    "request_code_audit",
    "assert_",
    "anchor_",
    "refute_",
    "review_ast_",
    "update_plan",
)

_FSM_NOTE_RE = re.compile(r"\n?\[FSM:[A-Z_]+\][^\n]*")


def is_persistent_write_tool(tool_name: str) -> bool:
    """Return ``True`` if ``tool_name`` persists state or updates the plan."""
    return tool_name.startswith(PERSISTENT_WRITE_TOOL_PREFIXES)


def is_exploration_tool(tool_name: str) -> bool:
    """Return ``True`` for read/search/probe exploration calls."""
    return not is_persistent_write_tool(tool_name)


class ExplorationState(str, Enum):
    """Global deterministic states for an agent investigation loop."""

    EXPLORING = "EXPLORING"
    UNFOCUSED = "UNFOCUSED"
    HYPOTHESIS_STALLED = "HYPOTHESIS_STALLED"
    SCOPE_DRIFT = "SCOPE_DRIFT"
    WIND_DOWN = "WIND_DOWN"
    CONVERGED = "CONVERGED"


@dataclass(frozen=True, slots=True)
class FSMTransition:
    """Single recorded state transition for auditability in ``summary.json``."""

    step: int
    from_state: str
    to_state: str
    reason: str
    active_id: str = ""

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "step": self.step,
            "from": self.from_state,
            "to": self.to_state,
            "reason": self.reason,
        }
        if self.active_id:
            out["active_id"] = self.active_id
        return out


@dataclass(frozen=True, slots=True)
class FSMDirective:
    """Per-step decision emitted by ``ExplorationFSM.observe_step``."""

    state: ExplorationState
    injection_text: str = ""
    should_stop: bool = False
    stop_reason: str = ""


@dataclass(frozen=True, slots=True)
class ExplorationFSMConfig:
    """Thresholds governing the deterministic exploration state machine."""

    unfocused_step_threshold: int = 3
    default_stalled_steps: int = 12
    intent_step_budgets: tuple[tuple[str, int], ...] = (
        ("config_alignment", 10),
        ("auth_bypass", 14),
        ("input_sink", 14),
        ("token_lifecycle", 12),
        ("privilege_boundary", 14),
        ("other", 12),
    )
    same_item_dup_read_threshold: int = 2
    scope_drift_open_limit: int = 5
    scope_drift_idle_steps: int = 6
    checkpoint_idle_steps: int = 12
    wind_down_idle_steps: int = 24
    no_new_info_wind_down_steps: int = 8
    max_wind_down_recoveries: int = 2
    stalled_force_switch_grace_steps: int = 2
    wind_down_stalled_count: int = 2
    wind_down_window_steps: int = 3
    max_stalled_nudges_per_item: int = 2
    half_read_grace_steps: int = 2
    new_file_extension_steps: int = 2
    max_item_extension_steps: int = 6
    max_wind_down_delay_steps: int = 2

    def budget_for(self, intent_type: str) -> int:
        """Return the step tolerance for ``intent_type``."""
        for key, limit in self.intent_step_budgets:
            if key == intent_type:
                return limit
        return self.default_stalled_steps


def append_note_to_last_tool_message(messages: list[dict[str, Any]], note: str) -> bool:
    """Append a compact ``[FSM:...]`` tail note to the most recent tool message."""
    if not note:
        return False
    for msg in reversed(messages):
        if msg.get("role") == "tool":
            content = str(msg.get("content") or "")
            msg["content"] = f"{content}\n{note}" if content else note
            return True
    return False


def strip_fsm_notes(text: str) -> str:
    """Strip historical ``[FSM:...]`` tail notes during context compaction."""
    if "[FSM:" not in text:
        return text
    return _FSM_NOTE_RE.sub("", text)


class ExplorationFSM:
    """Two-level deterministic exploration state machine (hypothesis + global)."""

    def __init__(
        self,
        scratchpad: AgentScratchpad,
        *,
        config: ExplorationFSMConfig | None = None,
        has_pending_review_queue: Callable[[], bool] | None = None,
    ) -> None:
        self._scratchpad = scratchpad
        self._config = config if config is not None else ExplorationFSMConfig()
        self._has_pending_review_queue = has_pending_review_queue
        self._state = ExplorationState.EXPLORING
        self._transitions: list[FSMTransition] = []

        self._item_steps: dict[str, int] = {}
        self._item_call_sigs: dict[str, int] = {}
        self._same_item_dup_reads: int = 0
        self._last_active_id: str = scratchpad.active_id
        self._unfocused_steps: int = 0
        self._steps_since_last_transition: int = 0
        self._prev_statuses: dict[str, str] = {
            it.item_id: it.status for it in scratchpad.snapshot()
        }
        self._stalled_nudges: dict[str, int] = {}
        self._stalled_first_step: dict[str, int] = {}
        self._seen_exploration_sigs: set[str] = set()
        self._no_new_info_steps: int = 0
        self._wind_down_recoveries: int = 0
        self._total_stalled_events: int = 0
        self._wind_down_steps_remaining: int = 0
        self._partial_read_files: dict[str, int] = {}
        self._item_opened_files: dict[str, set[str]] = {}
        self._item_extension_used: dict[str, int] = {}
        self._wind_down_delay_used: int = 0

    @property
    def state(self) -> ExplorationState:
        """Return the current global FSM state."""
        return self._state

    @property
    def transitions(self) -> tuple[FSMTransition, ...]:
        """Return an immutable snapshot of all recorded state transitions."""
        return tuple(self._transitions)

    def transitions_as_dicts(self) -> tuple[dict[str, Any], ...]:
        """Serialize transitions for ``AgentRunResult`` and ``summary.json``."""
        return tuple(t.to_dict() for t in self._transitions)

    def filter_tools(self, tool_schemas: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """Restrict exposed tools to persistence/plan tools during ``WIND_DOWN``."""
        if self._state != ExplorationState.WIND_DOWN:
            return tool_schemas
        narrowed: list[dict[str, Any]] = []
        for schema in tool_schemas:
            fn = schema.get("function")
            name = str(fn.get("name") or "") if isinstance(fn, dict) else ""
            if is_persistent_write_tool(name):
                narrowed.append(schema)
        return narrowed

    def _transition(
        self,
        step: int,
        target: ExplorationState,
        reason: str,
        active_id: str = "",
    ) -> None:
        if target != self._state:
            self._transitions.append(
                FSMTransition(
                    step=step,
                    from_state=self._state.value,
                    to_state=target.value,
                    reason=reason,
                    active_id=active_id,
                )
            )
            self._state = target

    def _review_queue_pending(self) -> bool:
        if self._has_pending_review_queue is None:
            return False
        try:
            return bool(self._has_pending_review_queue())
        except Exception:
            return False

    def observe_step(
        self,
        step: int,
        step_calls: Sequence[tuple[str, dict[str, Any]]],
        step_results: Sequence[dict[str, Any]],
    ) -> FSMDirective:
        """Update deterministic signals for one executed step and return any directive."""
        cfg = self._config
        active_id = self._scratchpad.active_id
        active_item = self._scratchpad.get_item(active_id) if active_id else None
        focused_id = (
            active_id
            if active_item is not None and active_item.status not in TERMINAL_PLAN_STATUSES
            else ""
        )
        if active_id != self._last_active_id:
            self._item_call_sigs.clear()
            self._same_item_dup_reads = 0
            self._last_active_id = active_id

        # Detect effective state transitions (new terminal plan items or successful record_* writes).
        current_items = self._scratchpad.snapshot()
        current_statuses = {it.item_id: it.status for it in current_items}
        new_terminal = any(
            status in TERMINAL_PLAN_STATUSES
            and self._prev_statuses.get(item_id) not in TERMINAL_PLAN_STATUSES
            for item_id, status in current_statuses.items()
        )
        self._prev_statuses = current_statuses

        successful_write = False
        had_exploration_call = False
        had_new_info = False
        had_partial_read_result = False
        step_extension_grant = 0
        for idx, (tool_name, args) in enumerate(step_calls):
            result = step_results[idx] if idx < len(step_results) else {}
            errored = bool(isinstance(result, dict) and result.get("error"))
            if is_persistent_write_tool(tool_name):
                if tool_name != "update_plan" and not errored:
                    successful_write = True
            elif not errored:
                had_exploration_call = True
                sig = (
                    f"{tool_name}:"
                    f"{json.dumps(args, sort_keys=True, ensure_ascii=False, default=str)}"
                )
                is_new_sig = sig not in self._seen_exploration_sigs
                if is_new_sig:
                    self._seen_exploration_sigs.add(sig)
                    had_new_info = True
                count = self._item_call_sigs.get(sig, 0) + 1
                self._item_call_sigs[sig] = count
                if count >= 2:
                    self._same_item_dup_reads += 1

                # Track partial reads & new call-chain file opens for bounded soft extensions.
                if isinstance(result, dict) and tool_name == "read_code_context":
                    raw_path = str(result.get("path") or args.get("path") or "").strip()
                    norm_path = raw_path.replace("\\", "/").lstrip("./")
                    start_line = int(result.get("start_line") or args.get("start_line") or 1)
                    end_line = int(result.get("end_line") or 0)
                    total_lines = int(result.get("total_lines") or 0)
                    is_partial = bool(result.get("remaining_range")) or (
                        total_lines > 0 and 0 < end_line < total_lines
                    )
                    if norm_path:
                        was_partial = norm_path in self._partial_read_files
                        if is_partial:
                            self._partial_read_files[norm_path] = end_line
                            had_partial_read_result = True
                        elif total_lines > 0 and end_line >= total_lines:
                            self._partial_read_files.pop(norm_path, None)
                        if focused_id and is_new_sig and count == 1:
                            opened = self._item_opened_files.setdefault(focused_id, set())
                            if was_partial and start_line > 1:
                                step_extension_grant = max(
                                    step_extension_grant, cfg.half_read_grace_steps
                                )
                            elif norm_path not in opened:
                                step_extension_grant = max(
                                    step_extension_grant, cfg.new_file_extension_steps
                                )
                            opened.add(norm_path)
                elif (
                    isinstance(result, dict)
                    and focused_id
                    and is_new_sig
                    and count == 1
                    and tool_name in {"get_file_outline", "find_callers"}
                ):
                    raw_path = str(result.get("path") or args.get("path") or "").strip()
                    norm_path = raw_path.replace("\\", "/").lstrip("./")
                    if norm_path:
                        opened = self._item_opened_files.setdefault(focused_id, set())
                        if norm_path not in opened:
                            opened.add(norm_path)
                            step_extension_grant = max(
                                step_extension_grant, cfg.new_file_extension_steps
                            )

        if focused_id and step_extension_grant > 0 and cfg.max_item_extension_steps > 0:
            used_ext = self._item_extension_used.get(focused_id, 0)
            if used_ext < cfg.max_item_extension_steps:
                self._item_extension_used[focused_id] = min(
                    cfg.max_item_extension_steps, used_ext + step_extension_grant
                )

        if new_terminal or successful_write:
            self._steps_since_last_transition = 0
        else:
            self._steps_since_last_transition += 1

        if new_terminal or successful_write or had_new_info:
            self._no_new_info_steps = 0
        else:
            self._no_new_info_steps += 1

        if had_exploration_call:
            if focused_id:
                self._item_steps[focused_id] = self._item_steps.get(focused_id, 0) + 1
                self._unfocused_steps = 0
            else:
                self._unfocused_steps += 1
        elif focused_id:
            self._unfocused_steps = 0

        review_pending = self._review_queue_pending()
        all_done = (
            self._scratchpad.has_items()
            and self._scratchpad.all_terminal()
            and not review_pending
        )

        # 1. Existing WIND_DOWN countdown (recoverable on real write-back while open items remain).
        if self._state == ExplorationState.WIND_DOWN:
            if all_done:
                self._transition(step, ExplorationState.CONVERGED, "all_terminal", active_id)
                return FSMDirective(
                    state=ExplorationState.CONVERGED,
                    should_stop=True,
                    stop_reason="fsm_converged",
                )
            if (
                (successful_write or new_terminal)
                and self._scratchpad.open_item_count() > 0
                and self._wind_down_recoveries < cfg.max_wind_down_recoveries
            ):
                self._wind_down_recoveries += 1
                self._wind_down_steps_remaining = 0
                self._transition(
                    step, ExplorationState.EXPLORING, "wind_down_recovered_via_write", active_id
                )
                return FSMDirective(state=ExplorationState.EXPLORING)
            self._wind_down_steps_remaining -= 1
            if self._wind_down_steps_remaining <= 0:
                self._transition(step, ExplorationState.CONVERGED, "wind_down_exhausted", active_id)
                return FSMDirective(
                    state=ExplorationState.CONVERGED,
                    should_stop=True,
                    stop_reason="fsm_converged",
                )
            note = (
                f"[FSM:WIND_DOWN] Exploration budget converged (read tools paused for final "
                f"{self._wind_down_steps_remaining} steps). Persist any verified "
                f"findings/dead_ends via record_* / update_plan now."
                if self._wind_down_steps_remaining == 1
                else ""
            )
            return FSMDirective(state=ExplorationState.WIND_DOWN, injection_text=note)

        # 2. Natural convergence.
        if all_done:
            self._transition(step, ExplorationState.CONVERGED, "all_terminal", active_id)
            return FSMDirective(
                state=ExplorationState.CONVERGED,
                should_stop=True,
                stop_reason="fsm_converged",
            )

        # 3. Enter WIND_DOWN on idle limit, zero new information, or repeated stalls with no open items.
        open_count = self._scratchpad.open_item_count()
        idle_hit = self._steps_since_last_transition >= cfg.wind_down_idle_steps
        no_info_hit = self._no_new_info_steps >= cfg.no_new_info_wind_down_steps
        stalled_hit = (
            self._total_stalled_events >= cfg.wind_down_stalled_count
            and self._scratchpad.has_items()
            and open_count == 0
        )
        if idle_hit or no_info_hit or stalled_hit:
            if (
                idle_hit
                and not no_info_hit
                and not stalled_hit
                and had_partial_read_result
                and self._wind_down_delay_used < cfg.max_wind_down_delay_steps
            ):
                self._wind_down_delay_used += 1
                remaining = cfg.max_wind_down_delay_steps - self._wind_down_delay_used
                return FSMDirective(
                    state=self._state,
                    injection_text=(
                        f"[FSM:HALF_READ_GRACE] Partial file read detected; granting bounded "
                        f"continuation grace ({remaining} grace step(s) left before WIND_DOWN). "
                        f"Read remaining lines and persist findings via record_* / update_plan."
                    ),
                )
            reason = (
                "idle_limit"
                if idle_hit
                else "no_new_info"
                if no_info_hit
                else "stalled_no_open_items"
            )
            self._wind_down_steps_remaining = max(1, cfg.wind_down_window_steps)
            self._transition(step, ExplorationState.WIND_DOWN, reason, active_id)
            return FSMDirective(
                state=ExplorationState.WIND_DOWN,
                injection_text=(
                    f"[FSM:WIND_DOWN] Exploration budget converged (read tools paused for final "
                    f"{self._wind_down_steps_remaining} steps). Persist any verified "
                    f"findings/dead_ends via record_* / update_plan now."
                ),
            )

        # 4. UNFOCUSED: wandering without declaring a non-terminal active_id.
        if not focused_id and self._unfocused_steps >= cfg.unfocused_step_threshold:
            self._transition(step, ExplorationState.UNFOCUSED, "no_active_id")
            note = (
                "[FSM:UNFOCUSED] Declare your current investigation goal via update_plan "
                "(set active_id + intent_type) before reading more files."
                if self._unfocused_steps % cfg.unfocused_step_threshold == 0
                else ""
            )
            return FSMDirective(state=ExplorationState.UNFOCUSED, injection_text=note)

        # 5. HYPOTHESIS_STALLED: too many steps or duplicate reads on one hypothesis.
        if focused_id and active_item is not None:
            steps_on_item = self._item_steps.get(focused_id, 0)
            ext_used = min(
                self._item_extension_used.get(focused_id, 0),
                max(0, cfg.max_item_extension_steps),
            )
            budget = cfg.budget_for(active_item.intent_type) + ext_used
            dup_hit = self._same_item_dup_reads >= cfg.same_item_dup_read_threshold
            if steps_on_item >= budget or dup_hit:
                nudges = self._stalled_nudges.get(focused_id, 0)
                reason = "dup_reads" if dup_hit else "item_step_budget"
                if nudges == 0:
                    self._stalled_nudges[focused_id] = 1
                    self._stalled_first_step[focused_id] = step
                    self._total_stalled_events += 1
                    self._transition(
                        step, ExplorationState.HYPOTHESIS_STALLED, reason, focused_id
                    )
                    return FSMDirective(
                        state=ExplorationState.HYPOTHESIS_STALLED,
                        injection_text=(
                            f'[FSM:STALLED] {focused_id} ("{active_item.title}") has used '
                            f"{steps_on_item} steps without verdict. Next step: either record "
                            f"anchored evidence (confirmed), mark dead_end with reason, or "
                            f"mark blocked and switch active_id."
                        ),
                    )
                if nudges < cfg.max_stalled_nudges_per_item:
                    if step - self._stalled_first_step.get(focused_id, step) < max(
                        1, cfg.stalled_force_switch_grace_steps
                    ):
                        return FSMDirective(state=ExplorationState.HYPOTHESIS_STALLED)
                    self._stalled_nudges[focused_id] = nudges + 1
                    self._total_stalled_events += 1
                    self._scratchpad.mark_blocked(
                        focused_id, note=f"auto-blocked after {steps_on_item} steps"
                    )
                    # Keep snapshot in sync so next step does not reset idle counter.
                    self._prev_statuses[focused_id] = "blocked"
                    next_id = self._scratchpad.next_open_item_id(exclude_id=focused_id)
                    if next_id:
                        self._scratchpad.set_active_id(next_id)
                        self._last_active_id = next_id
                        self._item_call_sigs.clear()
                        self._same_item_dup_reads = 0
                    note = (
                        f"[FSM:FORCE_SWITCH] {focused_id} auto-marked blocked after "
                        f"{steps_on_item} steps. Switch to next pending item "
                        f"({next_id or 'none'}) or conclude."
                    )
                    if next_id is None and self._total_stalled_events >= cfg.wind_down_stalled_count:
                        self._wind_down_steps_remaining = max(1, cfg.wind_down_window_steps)
                        self._transition(
                            step, ExplorationState.WIND_DOWN, "force_switch_exhausted", focused_id
                        )
                    else:
                        self._transition(
                            step, ExplorationState.HYPOTHESIS_STALLED, "force_switch", focused_id
                        )
                    return FSMDirective(state=self._state, injection_text=note)

        # 6. SCOPE_DRIFT: opening too many hypotheses without resolving.
        if (
            open_count > cfg.scope_drift_open_limit
            and self._steps_since_last_transition >= cfg.scope_drift_idle_steps
        ):
            self._transition(step, ExplorationState.SCOPE_DRIFT, "too_many_open_items", active_id)
            note = (
                f"[FSM:SCOPE_DRIFT] {open_count} hypotheses are open without resolution. "
                f"Do not open new items; resolve {active_id or 'current item'} first."
                if self._steps_since_last_transition % cfg.scope_drift_idle_steps == 0
                else ""
            )
            return FSMDirective(state=ExplorationState.SCOPE_DRIFT, injection_text=note)

        # 7. Default EXPLORING state (emit soft non-blocking CHECKPOINT reminder on cadence).
        self._transition(step, ExplorationState.EXPLORING, "active", active_id)
        if (
            cfg.checkpoint_idle_steps > 0
            and self._steps_since_last_transition >= cfg.checkpoint_idle_steps
            and self._steps_since_last_transition % cfg.checkpoint_idle_steps == 0
        ):
            return FSMDirective(
                state=ExplorationState.EXPLORING,
                injection_text=(
                    f"[FSM:CHECKPOINT] {self._steps_since_last_transition} steps since last write. "
                    "Persist any confirmed edges/findings via record_* (or close ruled-out leads "
                    "via update_plan) now, then continue."
                ),
            )
        return FSMDirective(state=ExplorationState.EXPLORING)


RECON_FSM_CONFIG = ExplorationFSMConfig(
    checkpoint_idle_steps=12,
    wind_down_idle_steps=22,
    no_new_info_wind_down_steps=8,
    max_wind_down_recoveries=2,
    default_stalled_steps=10,
)
CODE_AUDIT_FSM_CONFIG = ExplorationFSMConfig(
    checkpoint_idle_steps=14,
    wind_down_idle_steps=28,
    no_new_info_wind_down_steps=8,
    max_wind_down_recoveries=2,
    default_stalled_steps=14,
)
STAGE3_FSM_CONFIG = ExplorationFSMConfig(
    checkpoint_idle_steps=14,
    wind_down_idle_steps=28,
    no_new_info_wind_down_steps=8,
    max_wind_down_recoveries=2,
    default_stalled_steps=14,
)


__all__ = [
    "CODE_AUDIT_FSM_CONFIG",
    "PERSISTENT_WRITE_TOOL_PREFIXES",
    "RECON_FSM_CONFIG",
    "STAGE3_FSM_CONFIG",
    "ExplorationFSM",
    "ExplorationFSMConfig",
    "ExplorationState",
    "FSMDirective",
    "FSMTransition",
    "append_note_to_last_tool_message",
    "is_exploration_tool",
    "is_persistent_write_tool",
    "strip_fsm_notes",
]
