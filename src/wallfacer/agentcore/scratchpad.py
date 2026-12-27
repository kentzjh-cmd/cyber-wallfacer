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
    evidence_ref: str = ""
    note: str = ""

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "id": self.item_id,
            "title": self.title,
            "status": self.status,
        }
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
        self._max_items = max(1, int(max_items))

    def existing_title(self, item_id: str) -> str:
        """Return the current title for ``item_id``, or empty string if absent."""
        with self._lock:
            existing = self._items.get(item_id)
            return existing.title if existing is not None else ""

    def replace(self, items: list[PlanItem]) -> list[PlanItem]:
        """Upsert items by ID (bounded to ``max_items``, dropping oldest confirmed then dead_end first)."""
        with self._lock:
            for item in items:
                self._items.pop(item.item_id, None)
                self._items[item.item_id] = item
            if len(self._items) > self._max_items:
                # Preserve active items and dead_end memories longer than confirmed ones.
                priority = {"confirmed": 0, "dead_end": 1}
                ordered = sorted(
                    self._items.values(),
                    key=lambda it: priority.get(it.status, 2),
                )
                drop_count = len(self._items) - self._max_items
                for victim in ordered[:drop_count]:
                    self._items.pop(victim.item_id, None)
            return self._sorted_unlocked()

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
        items = self.snapshot()
        if not items:
            return ""
        lines = ["Active investigation plan (preserved across compaction):"]
        for item in items[: max(1, max_lines)]:
            bits = [f"- [{item.status}] {item.item_id}: {item.title}"]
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
        "that survives context compaction. Pass items=[{id, title, status, evidence_ref?, note?}]. "
        "Valid statuses: pending, in_progress, confirmed, dead_end, blocked."
    )
    input_schema: dict[str, Any] = {
        "type": "object",
        "properties": {
            "items": {
                "type": "array",
                "items": {
                    "type": "object",
                    "properties": {
                        "id": {"type": "string"},
                        "title": {"type": "string"},
                        "status": {
                            "type": "string",
                            "enum": sorted(VALID_PLAN_STATUSES),
                        },
                        "evidence_ref": {"type": "string"},
                        "note": {"type": "string"},
                    },
                    "required": ["id", "title", "status"],
                },
            },
        },
        "required": ["items"],
    }

    def __init__(self, scratchpad: AgentScratchpad, redactor: Redactor) -> None:
        self._scratchpad = scratchpad
        self._redactor = redactor

    def execute(self, args: dict[str, Any]) -> dict[str, Any]:
        raw_items = args.get("items")
        if not isinstance(raw_items, list) or not raw_items:
            raise ToolInputError("update_plan requires a non-empty 'items' list.")

        parsed: list[PlanItem] = []
        for idx, raw in enumerate(raw_items):
            if not isinstance(raw, dict):
                raise ToolInputError(f"update_plan items[{idx}] must be an object.")
            item_id = self._redactor.redact_text(str(raw.get("id") or "").strip())[:48]
            title = self._redactor.redact_text(str(raw.get("title") or "").strip())[:160]
            if item_id and not title:
                title = self._scratchpad.existing_title(item_id)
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
            evidence_ref = self._redactor.redact_text(
                str(raw.get("evidence_ref") or "").strip()
            )[:160]
            note = self._redactor.redact_text(str(raw.get("note") or "").strip())[:200]
            parsed.append(
                PlanItem(
                    item_id=item_id,
                    title=title,
                    status=status,
                    evidence_ref=evidence_ref,
                    note=note,
                )
            )

        current = self._scratchpad.replace(parsed)
        counts: dict[str, int] = {}
        for item in current:
            counts[item.status] = counts.get(item.status, 0) + 1
        return {
            "updated": len(parsed),
            "total_items": len(current),
            "status_counts": counts,
            "items": [item.to_dict() for item in current],
        }


__all__ = [
    "VALID_PLAN_STATUSES",
    "AgentScratchpad",
    "PlanItem",
    "UpdatePlanTool",
]
