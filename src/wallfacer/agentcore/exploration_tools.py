"""Worker-trace lookup tools over the run-scoped exploration lineage graph.

The tools in this module let one worker inspect what another worker already
tried during the same run. They read the *exploration* graph (lineage of
attempts) and never the asset graph directly.

The provider is consumed structurally through :class:`ExplorationTraceProvider`
so that agentcore keeps no import-time dependency on the graph package: the
architecture ratchet only allows a deferred agentcore -> graph edge.
"""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any, Protocol

from wallfacer.agentcore import AgentTool, Redactor, RegexRedactor, ToolInputError

__all__ = [
    "ExplorationTraceProvider",
    "GetWorkerTraceTool",
    "SearchWorkerTracesTool",
    "build_exploration_tools",
]


class ExplorationTraceProvider(Protocol):
    """Minimal contract of a queryable run-scoped exploration lineage."""

    def search_traces(self, query: str, limit: int = 20) -> list[dict[str, Any]]:
        """Return trace steps matching the query."""
        ...

    def get_trace(
        self,
        intent_id: str,
        step_ids: Sequence[str] | None = None,
    ) -> list[dict[str, Any]]:
        """Return the trace steps recorded for one intent."""
        ...


def _redact_trace(redactor: Redactor, trace: dict[str, Any]) -> dict[str, Any]:
    return redactor.redact_mapping(dict(trace))


class SearchWorkerTracesTool:
    """Search worker traces recorded during the current run."""

    name = "search_worker_traces"
    description = (
        "Search the run-scoped exploration lineage for worker trace steps "
        "(tool calls and their results) recorded by other workers."
    )
    input_schema: dict[str, Any] = {
        "type": "object",
        "properties": {
            "query": {"type": "string"},
            "limit": {"type": "integer", "default": 20, "minimum": 1, "maximum": 50},
        },
        "required": ["query"],
    }

    def __init__(
        self,
        provider: ExplorationTraceProvider,
        redactor: Redactor | None = None,
    ) -> None:
        self._provider = provider
        self._redactor = redactor if redactor is not None else RegexRedactor()

    def execute(self, args: dict[str, Any]) -> dict[str, Any]:
        query = str(args["query"])
        if not query.strip():
            raise ToolInputError("Trace search query must be non-empty.")
        limit = min(50, max(1, int(args.get("limit", 20))))
        raw_traces = self._provider.search_traces(query, limit)
        traces = [_redact_trace(self._redactor, dict(item)) for item in raw_traces]
        return {
            "query": query,
            "count": len(traces),
            "traces": traces,
        }


class GetWorkerTraceTool:
    """Read back the recorded trace steps of one intent."""

    name = "get_worker_trace"
    description = (
        "Read back the worker trace steps recorded for one exploration intent, "
        "optionally restricted to the given step ids."
    )
    input_schema: dict[str, Any] = {
        "type": "object",
        "properties": {
            "intent_id": {"type": "string"},
            "step_ids": {"type": "array", "items": {"type": "string"}},
            "limit": {"type": "integer", "minimum": 1, "maximum": 50, "default": 20},
            "offset": {"type": "integer", "minimum": 0, "default": 0},
        },
        "required": ["intent_id"],
    }

    def __init__(
        self,
        provider: ExplorationTraceProvider,
        redactor: Redactor | None = None,
    ) -> None:
        self._provider = provider
        self._redactor = redactor if redactor is not None else RegexRedactor()

    def execute(self, args: dict[str, Any]) -> dict[str, Any]:
        intent_id = str(args["intent_id"])
        if not intent_id.strip():
            raise ToolInputError("intent_id must be a non-empty string.")
        raw_steps = args.get("step_ids")
        step_ids = [str(s) for s in raw_steps] if isinstance(raw_steps, (list, tuple)) else None
        limit = max(1, min(int(args.get("limit") or 20), 50))
        offset = max(0, int(args.get("offset") or 0))
        raw_traces = self._provider.get_trace(intent_id, step_ids)
        total = len(raw_traces)
        page = raw_traces[offset : offset + limit]
        traces = [_redact_trace(self._redactor, dict(item)) for item in page]
        out: dict[str, Any] = {
            "intent_id": intent_id,
            "total": total,
            "offset": offset,
            "count": len(traces),
            "truncated": (offset + len(traces)) < total,
            "traces": traces,
        }
        if out["truncated"]:
            out["next_offset"] = offset + len(traces)
        return out


def build_exploration_tools(
    provider: ExplorationTraceProvider,
    redactor: Redactor | None = None,
) -> list[AgentTool]:
    """Build the two worker-trace lookup tools over an exploration lineage."""
    active_redactor = redactor if redactor is not None else RegexRedactor()
    return [
        SearchWorkerTracesTool(provider, active_redactor),
        GetWorkerTraceTool(provider, active_redactor),
    ]
