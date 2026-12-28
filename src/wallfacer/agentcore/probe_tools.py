"""Thin ``agentcore`` adapters for async sandbox probes delegating to ``service.actions``."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from wallfacer.models import AttackChain, ExecutionObservation, GateVerdict, KillChainStage

if TYPE_CHECKING:
    from wallfacer.agentcore import AgentTool
    from wallfacer.graph import GraphStore
    from wallfacer.sandbox import AsyncProbeDispatcher, ProbeJob


def apply_observation_to_store(
    store: GraphStore,
    project_id: str,
    obs: ExecutionObservation,
) -> AttackChain | None:
    """Delegate observation persistence to ``wallfacer.service.actions``."""
    from wallfacer.service.actions.probe_and_verify_actions import (
        apply_observation_to_store as _apply,
    )

    return _apply(store, project_id, obs)


def serialize_probe_job(job: ProbeJob) -> dict[str, Any]:
    """Delegate ``ProbeJob`` serialization to ``wallfacer.service.actions``."""
    from wallfacer.service.actions.probe_and_verify_actions import serialize_probe_job as _serialize

    return _serialize(job)


class SubmitSandboxProbeTool:
    """Submit an asynchronous sandbox verification probe via ``AsyncProbeDispatcher``."""

    name = "submit_sandbox_probe"
    description = (
        "Submit an asynchronous sandbox verification probe for an AttackChain gate "
        "without blocking analysis. Returns a job_id that can be harvested via "
        "poll_sandbox_probes or cancelled via cancel_chain_probes."
    )
    input_schema: dict[str, Any] = {
        "type": "object",
        "properties": {
            "chain_id": {"type": "string", "description": "Target AttackChain ID in SecurityGraph"},
            "gate_id": {"type": "string", "description": "Target ControlGate ID to verify"},
            "stage": {
                "type": "string",
                "enum": [e.value for e in KillChainStage],
                "description": "Kill-chain stage (default: waf_bypass).",
            },
            "hypothesis": {"type": "object"},
            "probe_overrides": {"type": "object"},
            "rationale": {"type": "string"},
        },
        "required": ["chain_id", "gate_id"],
    }

    def __init__(self, store: GraphStore, project_id: str, dispatcher: AsyncProbeDispatcher) -> None:
        self._store = store
        self._project_id = project_id
        self._dispatcher = dispatcher

    def execute(self, args: dict[str, Any]) -> dict[str, Any]:
        from wallfacer.service.actions.probe_and_verify_actions import action_submit_sandbox_probe

        return action_submit_sandbox_probe(self._store, self._project_id, self._dispatcher, args).data


class PollSandboxProbesTool:
    """Poll asynchronous sandbox probe jobs and record verified gate observations."""

    name = "poll_sandbox_probes"
    description = (
        "Poll submitted sandbox probe jobs and return completed observations. "
        "Verified outcomes unlock sandbox_confirmed gate verdicts and can optionally "
        "be persisted directly to SecurityGraph."
    )
    input_schema: dict[str, Any] = {
        "type": "object",
        "properties": {
            "job_ids": {"type": "array", "items": {"type": "string"}},
            "chain_id": {"type": "string"},
            "timeout": {"type": "number"},
            "only_completed": {"type": "boolean"},
            "persist_to_graph": {"type": "boolean"},
            "include_delivered": {"type": "boolean"},
        },
    }

    def __init__(
        self,
        store: GraphStore,
        project_id: str,
        dispatcher: AsyncProbeDispatcher,
        *,
        verified_sandbox_gates: dict[tuple[str, str], set[GateVerdict]] | None = None,
    ) -> None:
        self._store = store
        self._project_id = project_id
        self._dispatcher = dispatcher
        self._verified_sandbox_gates = verified_sandbox_gates
        self._delivered_terminal_ids: set[str] = set()

    def execute(self, args: dict[str, Any]) -> dict[str, Any]:
        from wallfacer.service.actions.probe_and_verify_actions import action_poll_sandbox_probes

        return action_poll_sandbox_probes(
            self._store,
            self._project_id,
            self._dispatcher,
            args,
            verified_sandbox_gates=self._verified_sandbox_gates,
            delivered_terminal_ids=self._delivered_terminal_ids,
        ).data


class CancelChainProbesTool:
    """Cancel pending or in-flight sandbox probes for a pruned or mitigated chain."""

    name = "cancel_chain_probes"
    description = (
        "Cooperatively cancel all pending or in-flight sandbox probe jobs for a "
        "chain once a gate has already mitigated or refuted it (P1->P2->P3 early stop)."
    )
    input_schema: dict[str, Any] = {
        "type": "object",
        "properties": {
            "chain_id": {"type": "string"},
            "reason": {"type": "string"},
        },
        "required": ["chain_id"],
    }

    def __init__(self, dispatcher: AsyncProbeDispatcher) -> None:
        self._dispatcher = dispatcher

    def execute(self, args: dict[str, Any]) -> dict[str, Any]:
        from wallfacer.service.actions.probe_and_verify_actions import action_cancel_chain_probes

        return action_cancel_chain_probes(self._dispatcher, args).data


def build_probe_tools(
    store: GraphStore,
    project_id: str,
    dispatcher: AsyncProbeDispatcher,
    *,
    verified_sandbox_gates: dict[tuple[str, str], set[GateVerdict]] | None = None,
) -> list[AgentTool]:
    """Build the 3 stateless async sandbox probe tools backed by ``AsyncProbeDispatcher``."""
    return [
        SubmitSandboxProbeTool(store, project_id, dispatcher),
        PollSandboxProbesTool(
            store, project_id, dispatcher, verified_sandbox_gates=verified_sandbox_gates
        ),
        CancelChainProbesTool(dispatcher),
    ]


__all__ = [
    "CancelChainProbesTool",
    "PollSandboxProbesTool",
    "SubmitSandboxProbeTool",
    "apply_observation_to_store",
    "build_probe_tools",
    "serialize_probe_job",
]
