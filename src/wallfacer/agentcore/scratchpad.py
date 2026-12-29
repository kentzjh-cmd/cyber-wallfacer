"""OpenHands/ARTEX-inspired durable working-memory scratchpad for bounded agents.

Long security investigations (40-100+ steps) undergo L1/L2 context compaction.
Without a structured externalized plan/hypothesis board, agents drop open leads
or re-test dead ends after older turns are folded. This zero-dependency module
provides a compact, thread-safe ``AgentScratchpad`` plus an ``update_plan`` tool
whose snapshot is automatically rehydrated into L2 compaction checkpoints.
"""

from __future__ import annotations

import threading
from dataclasses import dataclass
from typing import Any

from wallfacer.agentcore import Redactor, ToolInputError

VALID_PLAN_STATUSES: frozenset[str] = frozenset(
    {"pending", "in_progress", "confirmed", "dead_end", "blocked"}
)
TERMINAL_PLAN_STATUSES: frozenset[str] = frozenset({"confirmed", "dead_end", "blocked"})
EVIDENCE_REQUIRED_STATUSES: frozenset[str] = frozenset({"confirmed", "dead_end"})
VALID_INTENT_TYPES: frozenset[str] = frozenset(
    {
        "config_alignment",
        "auth_bypass",
        "input_sink",
        "token_lifecycle",
        "privilege_boundary",
        "other",
    }
)
_STATUS_ALIASES: dict[str, str] = {
    "completed": "confirmed",
    "done": "confirmed",
    "resolved": "confirmed",
}
_STATUS_ORDER: dict[str, int] = {
    "in_progress": 0,
    "pending": 1,
    "blocked": 2,
    "confirmed": 3,
    "dead_end": 4,
}


@dataclass(frozen=True, slots=True)
class PlanItem:
    """Single tracked hypothesis, lead, or verification target."""

    item_id: str
    title: str
    status: str
    intent_type: str = "other"
    evidence_ref: str = ""
    target_hint: str = ""
    note: str = ""

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "id": self.item_id,
            "intent_type": self.intent_type,
            "title": self.title,
            "status": self.status,
        }
        if self.target_hint:
            out["target_hint"] = self.target_hint
        if self.evidence_ref:
            out["evidence_ref"] = self.evidence_ref
        if self.note:
            out["note"] = self.note
        return out


class AgentScratchpad:
    """Thread-safe structured investigation board surviving context compaction."""

    def __init__(self, *, max_items: int = 32) -> None:
        self._lock = threading.Lock()
        self._items: dict[str, PlanItem] = {}
        self._active_id: str = ""
        self._max_items = max(1, int(max_items))

    @property
    def active_id(self) -> str:
        """Return the currently focused hypothesis ID, or empty string if unset."""
        with self._lock:
            return self._active_id

    def set_active_id(self, item_id: str) -> str:
        """Set the currently focused hypothesis ID and return the normalized value."""
        cleaned = str(item_id or "").strip()[:48]
        with self._lock:
            self._active_id = cleaned
            return self._active_id

    def get_item(self, item_id: str) -> PlanItem | None:
        """Return the tracked ``PlanItem`` for ``item_id``, or ``None`` if absent."""
        with self._lock:
            return self._items.get(item_id)

    def existing_title(self, item_id: str) -> str:
        """Return the current title for ``item_id``, or empty string if absent."""
        with self._lock:
            existing = self._items.get(item_id)
            return existing.title if existing is not None else ""

    def replace(
        self,
        items: list[PlanItem],
        *,
        active_id: str | None = None,
    ) -> list[PlanItem]:
        """Upsert items by ID (bounded to ``max_items``, dropping oldest closed items first)."""
        with self._lock:
            for item in items:
                self._items[item.item_id] = item
            if active_id is not None:
                self._active_id = active_id.strip()[:48]
            else:
                current_active = self._items.get(self._active_id) if self._active_id else None
                active_terminal = (
                    current_active is not None
                    and current_active.status in TERMINAL_PLAN_STATUSES
                )
                if not self._active_id or active_terminal:
                    next_in_progress = next(
                        (it.item_id for it in items if it.status == "in_progress"),
                        None,
                    )
                    if next_in_progress is not None:
                        self._active_id = next_in_progress
                    elif active_terminal:
                        self._active_id = ""
            if len(self._items) > self._max_items:
                # Preserve active items; drop oldest confirmed/dead_end entries first.
                ordered = sorted(
                    self._items.values(),
                    key=lambda it: 0 if it.status in ("confirmed", "dead_end") else 1,
                )
                drop_count = len(self._items) - self._max_items
                for victim in ordered[:drop_count]:
                    self._items.pop(victim.item_id, None)
                    if self._active_id == victim.item_id:
                        self._active_id = ""
            return self._sorted_unlocked()

    def mark_blocked(self, item_id: str, *, note: str = "") -> PlanItem | None:
        """Transition an existing item to ``blocked`` and clear active focus if it matched."""
        with self._lock:
            existing = self._items.get(item_id)
            if existing is None:
                return None
            updated = PlanItem(
                item_id=existing.item_id,
                title=existing.title,
                status="blocked",
                intent_type=existing.intent_type,
                evidence_ref=existing.evidence_ref,
                target_hint=existing.target_hint,
                note=(note or existing.note)[:200],
            )
            self._items[item_id] = updated
            if self._active_id == item_id:
                self._active_id = ""
            return updated

    def next_open_item_id(self, exclude_id: str = "") -> str | None:
        """Return the highest-priority pending/in_progress item ID other than ``exclude_id``."""
        with self._lock:
            for item in self._sorted_unlocked():
                if item.item_id != exclude_id and item.status in ("in_progress", "pending"):
                    return item.item_id
            return None

    def open_item_count(self) -> int:
        """Return the number of items currently in ``pending`` or ``in_progress``."""
        with self._lock:
            return sum(
                1 for item in self._items.values() if item.status in ("pending", "in_progress")
            )

    def has_items(self) -> bool:
        """Return ``True`` when at least one hypothesis has been recorded."""
        with self._lock:
            return bool(self._items)

    def all_terminal(self) -> bool:
        """Return ``True`` when items exist and every item has reached a terminal status."""
        with self._lock:
            return bool(self._items) and all(
                item.status in TERMINAL_PLAN_STATUSES for item in self._items.values()
            )

    def snapshot(self) -> list[PlanItem]:
        """Return a stable priority-ordered copy of current plan items."""
        with self._lock:
            return self._sorted_unlocked()

    def _sorted_unlocked(self) -> list[PlanItem]:
        return sorted(
            self._items.values(),
            key=lambda it: (_STATUS_ORDER.get(it.status, 9), it.item_id),
        )

    def render_checkpoint(self, *, max_lines: int = 16) -> str:
        """Render a compact Markdown working-memory block for L2 checkpoints."""
        with self._lock:
            items = self._sorted_unlocked()
            active = self._active_id
        if not items:
            return ""
        lines = ["Active investigation plan (preserved across compaction):"]
        if active:
            lines.append(f"Active focus: {active}")
        for item in items[: max(1, max_lines)]:
            bits = [f"- [{item.status}|{item.intent_type}] {item.item_id}: {item.title}"]
            if item.target_hint:
                bits.append(f"(target: {item.target_hint})")
            if item.evidence_ref:
                bits.append(f"(ref: {item.evidence_ref})")
            if item.note:
                bits.append(f"— {item.note[:120]}")
            lines.append(" ".join(bits))
        if len(items) > max_lines:
            lines.append(f"- ... (+{len(items) - max_lines} more tracked item(s))")
        return "\n".join(lines)


class UpdatePlanTool:
    """Update the agent's structured investigation plan / hypothesis board."""

    name = "update_plan"
    description = (
        "Track hypotheses, open leads, confirmed findings, and dead ends in durable working memory "
        "that survives context compaction. Set active_id when declaring or switching focus. "
        "Pass items=[{id, title?, intent_type?, status, target_hint?, evidence_ref?, note?}]. "
        "Valid statuses: pending, in_progress, confirmed, dead_end, blocked "
        "(confirmed and dead_end require a non-empty evidence_ref). "
        "Valid intent_types: config_alignment, auth_bypass, input_sink, token_lifecycle, "
        "privilege_boundary, other."
    )
    input_schema: dict[str, Any] = {
        "type": "object",
        "properties": {
            "active_id": {
                "type": "string",
                "description": "ID of the hypothesis currently under active investigation.",
            },
            "items": {
                "type": "array",
                "items": {
                    "type": "object",
                    "properties": {
                        "id": {"type": "string"},
                        "intent_type": {
                            "type": "string",
                            "enum": sorted(VALID_INTENT_TYPES),
                        },
                        "title": {"type": "string"},
                        "status": {
                            "type": "string",
                            "enum": sorted(VALID_PLAN_STATUSES),
                        },
                        "target_hint": {"type": "string"},
                        "evidence_ref": {"type": "string"},
                        "note": {"type": "string"},
                    },
                    "required": ["id", "title", "status"],
                },
            },
        },
        "required": ["items"],
    }

    def __init__(
        self,
        scratchpad: AgentScratchpad,
        redactor: Redactor,
        *,
        require_evidence_for_terminal: bool = True,
    ) -> None:
        self._scratchpad = scratchpad
        self._redactor = redactor
        self._require_evidence_for_terminal = require_evidence_for_terminal

    def execute(self, args: dict[str, Any]) -> dict[str, Any]:
        raw_items = args.get("items")
        if not isinstance(raw_items, list) or not raw_items:
            raise ToolInputError("update_plan requires a non-empty 'items' list.")

        parsed: list[PlanItem] = []
        parsed_ids: set[str] = set()
        for idx, raw in enumerate(raw_items):
            if not isinstance(raw, dict):
                raise ToolInputError(f"update_plan items[{idx}] must be an object.")
            item_id = self._redactor.redact_text(str(raw.get("id") or "").strip())[:48]
            existing = self._scratchpad.get_item(item_id) if item_id else None

            if "title" in raw and raw.get("title") is not None:
                title = self._redactor.redact_text(str(raw.get("title") or "").strip())[:160]
            else:
                title = ""
            if item_id and not title and existing is not None:
                title = existing.title

            raw_status = str(raw.get("status") or "").strip().lower()
            status = _STATUS_ALIASES.get(raw_status, raw_status)
            if not item_id or not title:
                raise ToolInputError(
                    f"update_plan items[{idx}] requires non-empty 'id' and 'title' "
                    "(title may be omitted only when updating an existing id)."
                )
            if status not in VALID_PLAN_STATUSES:
                raise ToolInputError(
                    f"Invalid status {raw_status!r} for item {item_id!r}; "
                    f"expected one of: {sorted(VALID_PLAN_STATUSES)}."
                )

            if "intent_type" in raw and raw.get("intent_type") is not None:
                raw_intent = str(raw.get("intent_type") or "").strip().lower()
                if raw_intent not in VALID_INTENT_TYPES:
                    raise ToolInputError(
                        f"Invalid intent_type {raw_intent!r} for item {item_id!r}; "
                        f"expected one of: {sorted(VALID_INTENT_TYPES)}."
                    )
                intent_type = raw_intent
            else:
                intent_type = existing.intent_type if existing is not None else "other"

            if "evidence_ref" in raw and raw.get("evidence_ref") is not None:
                evidence_ref = self._redactor.redact_text(
                    str(raw.get("evidence_ref") or "").strip()
                )[:160]
            else:
                evidence_ref = existing.evidence_ref if existing is not None else ""

            if (
                self._require_evidence_for_terminal
                and status in EVIDENCE_REQUIRED_STATUSES
                and not evidence_ref
            ):
                raise ToolInputError(
                    f"Status {status!r} for item {item_id!r} requires a non-empty 'evidence_ref'."
                )

            if "target_hint" in raw and raw.get("target_hint") is not None:
                target_hint = self._redactor.redact_text(
                    str(raw.get("target_hint") or "").strip()
                )[:120]
            else:
                target_hint = existing.target_hint if existing is not None else ""

            if "note" in raw and raw.get("note") is not None:
                note = self._redactor.redact_text(str(raw.get("note") or "").strip())[:200]
            else:
                note = existing.note if existing is not None else ""

            parsed.append(
                PlanItem(
                    item_id=item_id,
                    title=title,
                    status=status,
                    intent_type=intent_type,
                    evidence_ref=evidence_ref,
                    target_hint=target_hint,
                    note=note,
                )
            )
            parsed_ids.add(item_id)

        active_id_arg: str | None = None
        if "active_id" in args and args.get("active_id") is not None:
            candidate = self._redactor.redact_text(str(args.get("active_id") or "").strip())[:48]
            if candidate and candidate not in parsed_ids and self._scratchpad.get_item(candidate) is None:
                raise ToolInputError(
                    f"active_id {candidate!r} does not match any item in 'items' or the current plan."
                )
            active_id_arg = candidate

        current = self._scratchpad.replace(parsed, active_id=active_id_arg)
        counts: dict[str, int] = {}
        for item in current:
            counts[item.status] = counts.get(item.status, 0) + 1
        return {
            "active_id": self._scratchpad.active_id,
            "updated": len(parsed),
            "total_items": len(current),
            "status_counts": counts,
            "items": [item.to_dict() for item in current],
        }


__all__ = [
    "EVIDENCE_REQUIRED_STATUSES",
    "TERMINAL_PLAN_STATUSES",
    "VALID_INTENT_TYPES",
    "VALID_PLAN_STATUSES",
    "AgentScratchpad",
    "PlanItem",
    "UpdatePlanTool",
]
