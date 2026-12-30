"""Thin ``agentcore`` adapters for graph query, WAF inspection, replay, and gate verdicts."""

from __future__ import annotations

from collections.abc import Callable
from typing import TYPE_CHECKING, Any

from wallfacer.agentcore import Redactor
from wallfacer.models import (
    ControlLayer,
    GateVerdict,
    KillChainStage,
    SecurityEdge,
    VerificationLevel,
)

if TYPE_CHECKING:
    from wallfacer.graph import GraphStore
    from wallfacer.sandbox import CveRuntimeVerifier, VerificationSandbox


def _edge_relation_name(edge: SecurityEdge) -> str:
    from wallfacer.service.actions.graph_query_actions import edge_relation_name

    return edge_relation_name(edge)


def _merge_preserving_authoritative_edge(
    store: GraphStore, project_id: str, candidate: SecurityEdge
) -> SecurityEdge:
    from wallfacer.service.actions.graph_query_actions import merge_preserving_authoritative_edge

    return merge_preserving_authoritative_edge(store, project_id, candidate)


class QueryGraphTool:
    name = "query_graph"
    description = "Query nodes in the project security graph by optional node_type, layer, or service."
    input_schema: dict[str, Any] = {
        "type": "object",
        "properties": {
            "node_type": {"type": "string"}, "layer": {"type": "string"}, "service": {"type": "string"},
            "provenance": {"type": "string"}, "node_id_prefix": {"type": "string"}, "limit": {"type": "integer"},
        },
    }

    def __init__(self, store: GraphStore, project_id: str, redactor: Redactor) -> None:
        self._store, self._project_id, self._redactor = store, project_id, redactor

    def execute(self, args: dict[str, Any]) -> dict[str, Any]:
        from wallfacer.service.actions.graph_query_actions import action_query_graph

        return action_query_graph(self._store, self._project_id, args, redactor=self._redactor).data


class GetBackwardPathsTool:
    name = "get_backward_paths"
    description = "Find entry-to-target backward paths in the security graph."
    input_schema: dict[str, Any] = {
        "type": "object",
        "properties": {
            "target_id": {"type": "string"},
            "max_depth": {"type": "integer", "default": 8},
            "min_confidence": {"type": "number", "default": 0.75},
        },
        "required": ["target_id"],
    }

    def __init__(self, store: GraphStore, project_id: str) -> None:
        self._store, self._project_id = store, project_id

    def execute(self, args: dict[str, Any]) -> dict[str, Any]:
        from wallfacer.service.actions.graph_query_actions import action_get_backward_paths

        return action_get_backward_paths(self._store, self._project_id, args).data


class GetBlastRadiusTool:
    name = "get_blast_radius"
    description = "Compute downstream blast radius including IAM roles, EDR coverage, and crown jewels."
    input_schema: dict[str, Any] = {
        "type": "object",
        "properties": {
            "anchor_id": {"type": "string"},
            "max_depth": {"type": "integer", "default": 8},
            "min_confidence": {"type": "number", "default": 0.75},
        },
        "required": ["anchor_id"],
    }

    def __init__(self, store: GraphStore, project_id: str, redactor: Redactor) -> None:
        self._store, self._project_id, self._redactor = store, project_id, redactor

    def execute(self, args: dict[str, Any]) -> dict[str, Any]:
        from wallfacer.service.actions.graph_query_actions import action_get_blast_radius

        return action_get_blast_radius(self._store, self._project_id, args, redactor=self._redactor).data


class InspectWafRulesTool:
    name = "inspect_waf_rules"
    description = "Inspect WAF policies and attached WAF rules in the security graph."
    input_schema: dict[str, Any] = {
        "type": "object",
        "properties": {"policy_id": {"type": "string"}, "limit": {"type": "integer"}},
    }

    def __init__(self, store: GraphStore, project_id: str, redactor: Redactor) -> None:
        self._store, self._project_id, self._redactor = store, project_id, redactor

    def execute(self, args: dict[str, Any]) -> dict[str, Any]:
        from wallfacer.service.actions.graph_query_actions import action_inspect_waf_rules

        return action_inspect_waf_rules(self._store, self._project_id, args, redactor=self._redactor).data


class ReplayInSandboxTool:
    name = "replay_in_sandbox"
    description = "Execute deterministic exploit replay inside the isolated sandbox."
    input_schema: dict[str, Any] = {
        "type": "object", "properties": {"chain_id": {"type": "string"}}, "required": ["chain_id"],
    }

    def __init__(
        self, store: GraphStore, project_id: str, sandbox: VerificationSandbox | None,
        verified_sandbox_gates: dict[tuple[str, str], set[GateVerdict]] | None = None,
    ) -> None:
        self._store, self._project_id, self._sandbox, self._verified_sandbox_gates = (
            store, project_id, sandbox, verified_sandbox_gates,
        )

    def execute(self, args: dict[str, Any]) -> dict[str, Any]:
        from wallfacer.service.actions.verify_actions import action_replay_in_sandbox

        return action_replay_in_sandbox(
            self._store, self._project_id, self._sandbox, args,
            verified_sandbox_gates=self._verified_sandbox_gates,
        ).data


class RecordGateVerdictTool:
    name = "record_gate_verdict"
    description = "Record a ControlGate verdict on an AttackChain after passing evidence guardrails."
    input_schema: dict[str, Any] = {
        "type": "object",
        "properties": {
            "chain_id": {"type": "string"}, "gate_id": {"type": "string"},
            "layer": {"type": "string", "enum": [e.value for e in ControlLayer]},
            "stage": {"type": "string", "enum": [e.value for e in KillChainStage]},
            "verdict": {"type": "string", "enum": [e.value for e in GateVerdict]},
            "verification_level": {"type": "string", "enum": [e.value for e in VerificationLevel]},
            "description": {"type": "string"},
            "evidences": {
                "type": "array",
                "items": {
                    "type": "object",
                    "properties": {
                        "source": {"type": "string"}, "location": {"type": "string"},
                        "summary": {"type": "string", "description": "Factual summary; include verbatim quote=\"...\" when raw_ref starts with 'receipt:'."},
                        "raw_ref": {
                            "type": "string",
                            "description": (
                                "Optional verifiable raw_ref (e.g. 'receipt:...'). "
                                'If set, summary MUST include quote="..." present in that receipt.'
                            ),
                        },
                    },
                    "required": ["summary"],
                },
            },
            "propagate_to_sibling_chains": {"type": "boolean", "default": False},
            "sibling_chain_ids": {"type": "array", "items": {"type": "string"}},
        },
        "required": ["chain_id", "gate_id", "layer", "stage", "verdict", "description", "evidences"],
    }

    def __init__(
        self, store: GraphStore, project_id: str,
        verified_sandbox_gates: dict[tuple[str, str], set[GateVerdict]] | None = None,
        redactor: Redactor | None = None,
        receipt_resolver: Callable[[str], str | None] | None = None,
    ) -> None:
        self._store, self._project_id = store, project_id
        self._verified_sandbox_gates, self._redactor, self._receipt_resolver = (
            verified_sandbox_gates, redactor, receipt_resolver,
        )

    def execute(self, args: dict[str, Any]) -> dict[str, Any]:
        from wallfacer.service.actions.verify_actions import action_record_gate_verdict

        return action_record_gate_verdict(
            self._store, self._project_id, args,
            verified_sandbox_gates=self._verified_sandbox_gates,
            redactor=self._redactor, receipt_resolver=self._receipt_resolver,
        ).data


class VerifyCveRuntimeTool:
    name = "verify_cve_runtime"
    description = "Run non-destructive dynamic P1-P3 verification inside the declared sandbox container."
    input_schema: dict[str, Any] = {
        "type": "object", "properties": {"chain_id": {"type": "string"}}, "required": ["chain_id"],
    }

    def __init__(self, store: GraphStore, project_id: str, cve_verifier: CveRuntimeVerifier) -> None:
        self._store, self._project_id, self._cve_verifier = store, project_id, cve_verifier

    def execute(self, args: dict[str, Any]) -> dict[str, Any]:
        from wallfacer.service.actions.verify_actions import action_verify_cve_runtime_tool

        return action_verify_cve_runtime_tool(self._store, self._project_id, self._cve_verifier, args).data


class GetPriorityFrontierTool:
    name = "get_priority_frontier"
    description = "Fetch the dynamically re-ranked lowest-resistance AttackChain frontier from SecurityGraph."
    input_schema: dict[str, Any] = {
        "type": "object",
        "properties": {
            "limit": {"type": "integer", "minimum": 1, "maximum": 40, "default": 10},
            "include_mitigated": {"type": "boolean", "default": False},
            "exclude_chain_ids": {"type": "array", "items": {"type": "string"}},
        },
        "additionalProperties": False,
    }

    def __init__(
        self, store: GraphStore, project_id: str,
        frontier_provider: Callable[..., dict[str, Any]] | None = None,
    ) -> None:
        self._store, self._project_id, self._frontier_provider = store, project_id, frontier_provider

    def execute(self, args: dict[str, Any]) -> dict[str, Any]:
        from wallfacer.service.actions.graph_query_actions import action_get_priority_frontier_tool

        return action_get_priority_frontier_tool(
            self._store, self._project_id, args, frontier_provider=self._frontier_provider
        ).data


__all__ = [
    "GetBackwardPathsTool", "GetBlastRadiusTool", "GetPriorityFrontierTool",
    "InspectWafRulesTool", "QueryGraphTool", "RecordGateVerdictTool",
    "ReplayInSandboxTool", "VerifyCveRuntimeTool",
    "_edge_relation_name", "_merge_preserving_authoritative_edge",
]
