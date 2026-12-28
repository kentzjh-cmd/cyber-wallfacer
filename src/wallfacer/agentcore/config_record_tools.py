"""Thin ``agentcore`` adapters for config-recon graph write and handoff tools."""

from __future__ import annotations

from collections.abc import Sequence
from pathlib import Path
from typing import TYPE_CHECKING, Any

from wallfacer.agentcore import AgentTool, Redactor
from wallfacer.guardrails.confinement import (
    DEFAULT_MAX_FILE_BYTES,
    CodeAuditSessionState,
    SharedWorkLedger,
)
from wallfacer.models import ControlLayer, NodeType, RelationType

if TYPE_CHECKING:
    from wallfacer.graph import GraphStore

_SORTED_ALIGNMENT_RELATIONS: tuple[str, ...] = tuple(
    sorted(rel.value for rel in RelationType if rel not in (RelationType.CALLS, RelationType.HAS_VULNERABILITY))
)
_SORTED_CONFIG_NODE_TYPES: tuple[str, ...] = tuple(
    sorted(
        nt.value for nt in (
            NodeType.INGRESS_ROUTE, NodeType.NETWORK_ENTRY, NodeType.HOST, NodeType.CONTAINER,
            NodeType.BASELINE_CONTROL, NodeType.EDR_AGENT, NodeType.EDR_POLICY, NodeType.CLOUD_RESOURCE,
            NodeType.IAM_ROLE, NodeType.WAF_POLICY, NodeType.WAF_RULE, NodeType.CROWN_JEWEL, NodeType.AUTH_MIDDLEWARE,
        )
    )
)
_SORTED_CONFIG_LAYERS: tuple[str, ...] = tuple(sorted(lv.value for lv in ControlLayer if lv != ControlLayer.CODE))


def _merge_node_attributes(
    existing: dict[str, Any], updates: dict[str, Any], *,
    protect_deterministic: bool = False, ev_location: str = "", summary: str = "",
) -> tuple[dict[str, Any], list[str]]:
    from wallfacer.service.actions.config_write_actions import merge_node_attributes

    return merge_node_attributes(existing, updates, protect_deterministic=protect_deterministic, ev_location=ev_location, summary=summary)


class _ConfigWriteToolBase:
    def __init__(
        self, store: GraphStore, project_id: str, workspace_root: str | Path, redactor: Redactor,
        allowed_roots: Sequence[str | Path] | None = None,
        session: CodeAuditSessionState | None = None,
        max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
        work_ledger: SharedWorkLedger | None = None,
        worker_id: str = "",
    ) -> None:
        self._store, self._project_id, self._workspace_root = store, project_id, workspace_root
        self._redactor, self._allowed_roots, self._session = redactor, allowed_roots, session
        self._max_file_bytes, self._work_ledger, self._worker_id = max_file_bytes, work_ledger, worker_id


class RecordAlignmentEdgeTool(_ConfigWriteToolBase):
    name = "record_alignment_edge"
    description = "Persist an evidence-backed cross-layer SecurityEdge between two existing nodes after verifying disk inspection."
    input_schema: dict[str, Any] = {
        "type": "object",
        "properties": {
            "source_id": {"type": "string"}, "target_id": {"type": "string"},
            "relation": {"type": "string", "enum": list(_SORTED_ALIGNMENT_RELATIONS)},
            "file_path": {"type": "string"}, "start_line": {"type": "integer"}, "end_line": {"type": "integer"},
            "summary": {"type": "string"}, "confidence": {"type": "number", "default": 0.85},
        },
        "required": ["source_id", "target_id", "relation", "file_path", "start_line", "summary"],
    }

    def execute(self, args: dict[str, Any]) -> dict[str, Any]:
        from wallfacer.service.actions.config_write_actions import action_record_alignment_edge

        return action_record_alignment_edge(
            self._store, self._project_id, self._workspace_root, args,
            redactor=self._redactor, allowed_roots=self._allowed_roots, session=self._session,
            max_file_bytes=self._max_file_bytes, work_ledger=self._work_ledger, worker_id=self._worker_id,
        ).data


class RecordConfigFindingTool(_ConfigWriteToolBase):
    name = "record_config_finding"
    description = "Persist or enrich an environment/config node backed by inspected config lines."
    input_schema: dict[str, Any] = {
        "type": "object",
        "properties": {
            "node_type": {"type": "string", "enum": list(_SORTED_CONFIG_NODE_TYPES)},
            "layer": {"type": "string", "enum": list(_SORTED_CONFIG_LAYERS)},
            "name": {"type": "string"}, "file_path": {"type": "string"},
            "start_line": {"type": "integer"}, "end_line": {"type": "integer"},
            "summary": {"type": "string"}, "node_id": {"type": "string"}, "attributes": {"type": "object"},
            "link_to_node_id": {"type": "string"},
            "link_relation": {"type": "string", "enum": list(_SORTED_ALIGNMENT_RELATIONS)},
            "link_direction": {"type": "string", "enum": ["outgoing", "incoming"], "default": "outgoing"},
            "confidence": {"type": "number", "default": 0.85},
        },
        "required": ["node_type", "layer", "name", "file_path", "start_line", "summary"],
    }

    def execute(self, args: dict[str, Any]) -> dict[str, Any]:
        from wallfacer.service.actions.config_write_actions import action_record_config_finding

        return action_record_config_finding(
            self._store, self._project_id, self._workspace_root, args,
            redactor=self._redactor, allowed_roots=self._allowed_roots, session=self._session,
            max_file_bytes=self._max_file_bytes, work_ledger=self._work_ledger, worker_id=self._worker_id,
        ).data


class RequestCodeAuditTool(AgentTool):
    name = "request_code_audit"
    description = "Delegate an application source-code audit request from ConfigReconAgent to CodeAuditAgent."
    input_schema: dict[str, Any] = {
        "type": "object",
        "properties": {
            "target_area": {"type": "string"}, "reason": {"type": "string"}, "route_or_path": {"type": "string"},
            "suspected_vuln_types": {"type": "array", "items": {"type": "string"}},
            "config_evidence_ref": {"type": "string"}, "asset_node_id": {"type": "string"},
            "priority": {"type": "string", "enum": ["high", "medium", "low"], "default": "high"},
        },
        "required": ["target_area", "reason"],
    }

    def __init__(
        self, exploration: Any, *, project_id: str = "default", redactor: Redactor | None = None,
        work_ledger: SharedWorkLedger | None = None, worker_id: str = "",
    ) -> None:
        self._exploration, self._project_id, self._redactor = exploration, project_id, redactor
        self._work_ledger, self._worker_id = work_ledger, worker_id

    def execute(self, args: dict[str, Any]) -> dict[str, Any]:
        from wallfacer.service.actions.config_write_actions import action_request_code_audit

        return action_request_code_audit(
            self._exploration, args, project_id=self._project_id, redactor=self._redactor,
            work_ledger=self._work_ledger, worker_id=self._worker_id,
        ).data


__all__ = [
    "RecordAlignmentEdgeTool", "RecordConfigFindingTool", "RequestCodeAuditTool", "_merge_node_attributes",
]
