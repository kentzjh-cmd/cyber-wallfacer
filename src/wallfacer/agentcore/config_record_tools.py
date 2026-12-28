"""Graph-mutating configuration finding, alignment edge, and code-audit request tools."""

from __future__ import annotations

import hashlib
from collections.abc import Sequence
from pathlib import Path
from typing import TYPE_CHECKING, Any

from wallfacer.agentcore import AgentTool, Redactor, RegexRedactor, ToolInputError
from wallfacer.agentcore.tool_context import ToolContext, require_non_empty_str
from wallfacer.agentcore.tools import (
    DEFAULT_MAX_FILE_BYTES,
    CodeAuditSessionState,
    _display_path,
    _merge_preserving_authoritative_edge,
    _paths_match,
    _read_confined_text,
    _resolve_confined_path,
)
from wallfacer.guardrails.confinement import SharedWorkLedger, is_workspace_control_file
from wallfacer.models import (
    ControlLayer,
    EdgeOrigin,
    Evidence,
    GraphProvenance,
    NodeType,
    RelationType,
    ReviewStatus,
    SecurityEdge,
    SecurityNode,
)

if TYPE_CHECKING:
    from wallfacer.graph import GraphStore

_ALLOWED_ALIGNMENT_RELATIONS: frozenset[str] = frozenset(
    rel.value
    for rel in RelationType
    if rel not in (RelationType.CALLS, RelationType.HAS_VULNERABILITY)
)
_SORTED_ALIGNMENT_RELATIONS: tuple[str, ...] = tuple(sorted(_ALLOWED_ALIGNMENT_RELATIONS))

_NODE_TYPE_ALLOWED_LAYERS: dict[NodeType, frozenset[ControlLayer]] = {
    NodeType.INGRESS_ROUTE: frozenset({ControlLayer.CLOUD, ControlLayer.WAF}),
    NodeType.NETWORK_ENTRY: frozenset({ControlLayer.CLOUD}),
    NodeType.HOST: frozenset({ControlLayer.HOST, ControlLayer.CLOUD}),
    NodeType.CONTAINER: frozenset({ControlLayer.HOST, ControlLayer.CLOUD}),
    NodeType.BASELINE_CONTROL: frozenset({ControlLayer.HOST, ControlLayer.CLOUD}),
    NodeType.EDR_AGENT: frozenset({ControlLayer.EDR, ControlLayer.HOST}),
    NodeType.EDR_POLICY: frozenset({ControlLayer.EDR}),
    NodeType.CLOUD_RESOURCE: frozenset({ControlLayer.CLOUD}),
    NodeType.IAM_ROLE: frozenset({ControlLayer.IDENTITY, ControlLayer.CLOUD}),
    NodeType.WAF_POLICY: frozenset({ControlLayer.WAF}),
    NodeType.WAF_RULE: frozenset({ControlLayer.WAF}),
    NodeType.CROWN_JEWEL: frozenset({ControlLayer.CLOUD, ControlLayer.HOST, ControlLayer.IDENTITY}),
    NodeType.AUTH_MIDDLEWARE: frozenset({ControlLayer.CLOUD, ControlLayer.WAF, ControlLayer.IDENTITY}),
}

_ALLOWED_CONFIG_NODE_TYPES: frozenset[NodeType] = frozenset(_NODE_TYPE_ALLOWED_LAYERS)
_SORTED_CONFIG_NODE_TYPES: tuple[str, ...] = tuple(
    sorted(nt.value for nt in _ALLOWED_CONFIG_NODE_TYPES)
)
_SORTED_CONFIG_LAYERS: tuple[str, ...] = tuple(
    sorted(lv.value for lv in ControlLayer if lv != ControlLayer.CODE)
)

_PROTECTED_CONTROL_ATTRIBUTES: frozenset[str] = frozenset(
    {
        "mode",
        "policy_mode",
        "agent_status",
        "privileged",
        "readonly_rootfs",
        "egress_open",
        "waf_enabled",
        "public",
        "action",
    }
)


def _merge_node_attributes(
    existing: dict[str, Any],
    updates: dict[str, Any],
    *,
    protect_deterministic: bool = False,
    ev_location: str = "",
    summary: str = "",
) -> tuple[dict[str, Any], list[str]]:
    merged = dict(existing)
    protected_keys: list[str] = []
    overrides = list(existing.get("recon_overrides") or [])
    for key, val in updates.items():
        if key in ("node_id", "project_id", "recon_overrides"):
            continue
        if (
            protect_deterministic
            and key in _PROTECTED_CONTROL_ATTRIBUTES
            and key in existing
            and existing[key] != val
        ):
            overrides.append(
                {
                    "attribute": key,
                    "deterministic_value": existing[key],
                    "proposed_value": val,
                    "evidence_location": ev_location,
                    "summary": summary,
                    "requires_manual_review": True,
                }
            )
            protected_keys.append(key)
            continue
        merged[key] = val
    if overrides:
        merged["recon_overrides"] = overrides
    return merged, protected_keys


class RecordAlignmentEdgeTool:
    """Persist an evidence-backed cross-layer alignment edge without downgrading authoritative edges."""

    name = "record_alignment_edge"
    description = (
        "Persist an evidence-backed cross-layer SecurityEdge between two existing nodes after "
        "verifying disk file inspection, line range, and allowed alignment RelationType."
    )
    input_schema: dict[str, Any] = {
        "type": "object",
        "properties": {
            "source_id": {"type": "string"},
            "target_id": {"type": "string"},
            "relation": {
                "type": "string",
                "enum": list(_SORTED_ALIGNMENT_RELATIONS),
                "description": "Allowed cross-layer alignment RelationType.",
            },
            "file_path": {"type": "string"},
            "start_line": {"type": "integer"},
            "end_line": {"type": "integer"},
            "summary": {"type": "string"},
            "confidence": {"type": "number", "default": 0.85},
        },
        "required": ["source_id", "target_id", "relation", "file_path", "start_line", "summary"],
    }

    def __init__(
        self,
        store: GraphStore,
        project_id: str,
        workspace_root: str | Path,
        redactor: Redactor,
        allowed_roots: Sequence[str | Path] | None = None,
        session: CodeAuditSessionState | None = None,
        max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
        work_ledger: SharedWorkLedger | None = None,
        worker_id: str = "",
    ) -> None:
        self._ctx = ToolContext.create(
            workspace_root,
            redactor=redactor,
            allowed_roots=allowed_roots,
            store=store,
            project_id=project_id,
            session=session,
            max_file_bytes=max_file_bytes,
        )
        self._store = self._ctx.store
        self._project_id = self._ctx.project_id
        self._roots = self._ctx.roots
        self._redactor = self._ctx.redactor
        self._session = self._ctx.session
        self._max_file_bytes = self._ctx.max_file_bytes
        self._work_ledger = work_ledger
        self._worker_id = worker_id

    def execute(self, args: dict[str, Any]) -> dict[str, Any]:
        source_id = require_non_empty_str(args, "source_id")
        target_id = require_non_empty_str(args, "target_id")
        if source_id == target_id:
            raise ToolInputError(f"Self-loop alignment edge is not allowed for '{source_id}'.")

        if self._store.get_node(source_id, project_id=self._project_id) is None:
            raise ToolInputError(
                f"source_id '{source_id}' not found in project '{self._project_id}'."
            )
        if self._store.get_node(target_id, project_id=self._project_id) is None:
            raise ToolInputError(
                f"target_id '{target_id}' not found in project '{self._project_id}'."
            )

        raw_rel = str(args["relation"]).strip()
        try:
            relation = RelationType(raw_rel)
        except ValueError as exc:
            raise ToolInputError(
                f"Invalid RelationType {raw_rel!r}; allowed alignment relations: "
                f"{list(_SORTED_ALIGNMENT_RELATIONS)}."
            ) from exc
        if relation.value not in _ALLOWED_ALIGNMENT_RELATIONS:
            raise ToolInputError(
                f"Relation '{relation.value}' is reserved for code-audit/vulnerability linking; "
                f"allowed alignment relations: {list(_SORTED_ALIGNMENT_RELATIONS)}."
            )

        raw_path = str(args["file_path"])
        candidate, matched_root = _resolve_confined_path(self._roots, raw_path)
        if not candidate.is_file():
            raise ToolInputError(f"Evidence file does not exist inside workspace: {raw_path!r}.")
        if is_workspace_control_file(candidate, matched_root):
            raise ToolInputError(
                f"Refusing to record alignment edge from Wallfacer control/run artifact {raw_path!r}. "
                "Cite actual target infrastructure, proxy, WAF, IAM, or application config files instead."
            )
        if self._session is not None and not self._session.has_inspected(candidate):
            raise ToolInputError(
                f"File {raw_path!r} must be inspected via inspect_config_section, "
                "find_config_references, or read_code_context before calling "
                "record_alignment_edge."
            )

        lines = _read_confined_text(candidate, raw_path, self._max_file_bytes).splitlines()
        start_line = int(args["start_line"])
        if start_line < 1 or start_line > len(lines):
            raise ToolInputError(
                f"start_line {start_line} out of range (1..{len(lines)}) for {raw_path!r}."
            )
        end_line = int(args.get("end_line", start_line))
        if end_line < start_line or end_line > len(lines):
            raise ToolInputError(
                f"end_line {end_line} out of range ({start_line}..{len(lines)}) for {raw_path!r}."
            )

        summary = self._redactor.redact_text(str(args["summary"]).strip())
        if not summary:
            raise ToolInputError("summary must be non-empty.")

        confidence = float(args.get("confidence", 0.85))
        if not (0.0 <= confidence <= 1.0):
            raise ToolInputError(f"confidence must be between 0.0 and 1.0, got {confidence!r}.")

        rel_path = _display_path(candidate, matched_root)
        ev = Evidence(
            source="config-recon-agent",
            location=f"{rel_path}:{start_line}-{end_line}",
            summary=summary,
        )
        persisted = _merge_preserving_authoritative_edge(
            self._store,
            self._project_id,
            SecurityEdge(
                source_id=source_id,
                target_id=target_id,
                relation=relation,
                evidence=(ev,),
                origin=EdgeOrigin.LLM_INFERRED,
                confidence=confidence,
                project_id=self._project_id,
                provenance=GraphProvenance.AGENT_ANCHORED,
                review_status=ReviewStatus.CONFIRMED,
            ),
        )
        result: dict[str, Any] = {
            "source_id": persisted.source_id,
            "target_id": persisted.target_id,
            "relation": relation.value,
            "origin": persisted.origin.value,
            "confidence": persisted.confidence,
            "evidences": [
                {
                    "source": ev.source,
                    "location": ev.location,
                    "summary": ev.summary,
                }
            ],
        }
        if self._work_ledger is not None:
            edge_key = f"{persisted.source_id}->{persisted.target_id}:{relation.value}"
            peer = self._work_ledger.claim("alignment_edge", edge_key, self._worker_id)
            if peer is not None:
                result["peer_duplicate"] = True
                result["recorded_by"] = peer
                result["coordination_hint"] = (
                    f"Already recorded by peer worker {peer}; skip duplicates and focus on remaining targets."
                )
        return result


class RecordConfigFindingTool:
    """Persist or enrich a verified infrastructure/WAF/EDR/IAM config node with optional linking."""

    name = "record_config_finding"
    description = (
        "Persist or enrich an environment/config node (INGRESS_ROUTE, IAM_ROLE, WAF_POLICY, "
        "EDR_POLICY, CONTAINER, HOST, CLOUD_RESOURCE, or gateway/IAM AUTH_MIDDLEWARE under "
        "cloud/waf/identity layers — never ControlLayer.CODE) backed by inspected config lines."
    )
    input_schema: dict[str, Any] = {
        "type": "object",
        "properties": {
            "node_type": {
                "type": "string",
                "enum": list(_SORTED_CONFIG_NODE_TYPES),
                "description": "Allowed infrastructure/config NodeType.",
            },
            "layer": {
                "type": "string",
                "enum": list(_SORTED_CONFIG_LAYERS),
                "description": "Allowed ControlLayer (never 'code').",
            },
            "name": {"type": "string"},
            "file_path": {"type": "string"},
            "start_line": {"type": "integer"},
            "end_line": {"type": "integer"},
            "summary": {"type": "string"},
            "node_id": {"type": "string"},
            "attributes": {"type": "object"},
            "link_to_node_id": {"type": "string"},
            "link_relation": {
                "type": "string",
                "enum": list(_SORTED_ALIGNMENT_RELATIONS),
                "description": "Allowed alignment RelationType when link_to_node_id is provided.",
            },
            "link_direction": {"type": "string", "enum": ["outgoing", "incoming"], "default": "outgoing"},
            "confidence": {"type": "number", "default": 0.85},
        },
        "required": ["node_type", "layer", "name", "file_path", "start_line", "summary"],
    }

    def __init__(
        self,
        store: GraphStore,
        project_id: str,
        workspace_root: str | Path,
        redactor: Redactor,
        allowed_roots: Sequence[str | Path] | None = None,
        session: CodeAuditSessionState | None = None,
        max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
        work_ledger: SharedWorkLedger | None = None,
        worker_id: str = "",
    ) -> None:
        self._ctx = ToolContext.create(
            workspace_root,
            redactor=redactor,
            allowed_roots=allowed_roots,
            store=store,
            project_id=project_id,
            session=session,
            max_file_bytes=max_file_bytes,
        )
        self._store = self._ctx.store
        self._project_id = self._ctx.project_id
        self._roots = self._ctx.roots
        self._redactor = self._ctx.redactor
        self._session = self._ctx.session
        self._max_file_bytes = self._ctx.max_file_bytes
        self._work_ledger = work_ledger
        self._worker_id = worker_id

    def execute(self, args: dict[str, Any]) -> dict[str, Any]:
        raw_node_type = str(args["node_type"]).strip()
        try:
            node_type = NodeType(raw_node_type)
        except ValueError as exc:
            raise ToolInputError(
                f"Invalid NodeType {raw_node_type!r}; allowed: {list(_SORTED_CONFIG_NODE_TYPES)}."
            ) from exc
        if node_type not in _ALLOWED_CONFIG_NODE_TYPES:
            raise ToolInputError(
                f"NodeType '{node_type.value}' is outside ConfigRecon scope; allowed: "
                f"{list(_SORTED_CONFIG_NODE_TYPES)}."
            )

        raw_layer = str(args["layer"]).strip()
        try:
            layer = ControlLayer(raw_layer)
        except ValueError as exc:
            raise ToolInputError(
                f"Invalid ControlLayer {raw_layer!r}; allowed: {list(_SORTED_CONFIG_LAYERS)}."
            ) from exc
        if layer == ControlLayer.CODE:
            raise ToolInputError(
                "ConfigReconTool cannot write ControlLayer.CODE nodes; use record_code_finding instead."
            )
        allowed_layers = _NODE_TYPE_ALLOWED_LAYERS[node_type]
        if layer not in allowed_layers:
            raise ToolInputError(
                f"Layer '{layer.value}' is incompatible with NodeType '{node_type.value}'; "
                f"allowed layers: {sorted(lv.value for lv in allowed_layers)}."
            )

        node_name = self._redactor.redact_text(str(args["name"]).strip())
        summary = self._redactor.redact_text(str(args["summary"]).strip())
        if not node_name or not summary:
            raise ToolInputError("name and summary must be non-empty.")

        raw_path = str(args["file_path"])
        candidate, matched_root = _resolve_confined_path(self._roots, raw_path)
        if not candidate.is_file():
            raise ToolInputError(f"Config file does not exist inside workspace: {raw_path!r}.")
        if is_workspace_control_file(candidate, matched_root):
            raise ToolInputError(
                f"Refusing to record target config node from Wallfacer control/run artifact {raw_path!r}. "
                "Cite actual target infrastructure, proxy, WAF, IAM, or application config files instead."
            )
        if self._session is not None and not self._session.has_inspected(candidate):
            raise ToolInputError(
                f"File {raw_path!r} must be inspected via inspect_config_section, "
                "find_config_references, or read_code_context before calling "
                "record_config_finding."
            )

        lines = _read_confined_text(candidate, raw_path, self._max_file_bytes).splitlines()
        start_line = int(args["start_line"])
        if start_line < 1 or start_line > len(lines):
            raise ToolInputError(
                f"start_line {start_line} out of range (1..{len(lines)}) for {raw_path!r}."
            )
        end_line = int(args.get("end_line", start_line))
        if end_line < start_line or end_line > len(lines):
            raise ToolInputError(
                f"end_line {end_line} out of range ({start_line}..{len(lines)}) for {raw_path!r}."
            )

        confidence = float(args.get("confidence", 0.85))
        if not (0.0 <= confidence <= 1.0):
            raise ToolInputError(f"confidence must be between 0.0 and 1.0, got {confidence!r}.")

        raw_attrs = args.get("attributes")
        if raw_attrs is not None and not isinstance(raw_attrs, dict):
            raise ToolInputError("'attributes' must be an object when provided.")
        sanitized_attrs = self._redactor.redact_mapping(raw_attrs or {})

        # Validate optional link arguments BEFORE mutating store so failures are atomic
        link_to_node_id = str(args.get("link_to_node_id") or "").strip() or None
        link_relation: RelationType | None = None
        link_direction = str(args.get("link_direction") or "outgoing").strip().lower()
        if link_to_node_id is not None:
            if self._store.get_node(link_to_node_id, project_id=self._project_id) is None:
                raise ToolInputError(
                    f"link_to_node_id '{link_to_node_id}' not found in project '{self._project_id}'."
                )
            raw_link_rel = str(args.get("link_relation") or "").strip()
            if not raw_link_rel:
                raise ToolInputError("link_relation is required when link_to_node_id is provided.")
            try:
                link_relation = RelationType(raw_link_rel)
            except ValueError as exc:
                raise ToolInputError(
                    f"Invalid link_relation {raw_link_rel!r}; allowed alignment relations: "
                    f"{list(_SORTED_ALIGNMENT_RELATIONS)}."
                ) from exc
            if link_relation.value not in _ALLOWED_ALIGNMENT_RELATIONS:
                raise ToolInputError(
                    f"link_relation '{link_relation.value}' is not permitted for config alignment; "
                    f"allowed alignment relations: {list(_SORTED_ALIGNMENT_RELATIONS)}."
                )
            if link_direction not in ("outgoing", "incoming"):
                raise ToolInputError(
                    f"link_direction must be 'outgoing' or 'incoming', got {link_direction!r}."
                )

        rel_path = _display_path(candidate, matched_root)
        requested_node_id = str(args.get("node_id") or "").strip() or None

        existing_node: SecurityNode | None = None
        deduplicated = False
        enriched = False

        if requested_node_id is not None:
            existing_node = self._store.get_node(requested_node_id, project_id=self._project_id)
            if existing_node is not None and existing_node.node_type != node_type:
                raise ToolInputError(
                    f"Existing node '{requested_node_id}' has type '{existing_node.node_type.value}', "
                    f"cannot overwrite as '{node_type.value}'."
                )
            node_id = requested_node_id
            enriched = existing_node is not None
        else:
            existing_same_loc = next(
                (
                    n
                    for n in self._store.list_nodes(project_id=self._project_id)
                    if n.node_type == node_type
                    and _paths_match(str(n.attributes.get("file", "")), rel_path)
                    and int(n.attributes.get("line") or 0) == start_line
                ),
                None,
            )
            if existing_same_loc is not None:
                existing_node = existing_same_loc
                node_id = existing_same_loc.node_id
                deduplicated = True
                enriched = True
            else:
                node_id = f"cfg:{node_type.value}:{rel_path}:{start_line}"
                existing_by_id = self._store.get_node(node_id, project_id=self._project_id)
                if existing_by_id is not None:
                    existing_node = existing_by_id
                    enriched = True

        if link_to_node_id is not None and link_to_node_id == node_id:
            raise ToolInputError(f"Self-loop link_to_node_id is not allowed for '{node_id}'.")

        snippet = self._redactor.redact_text("\n".join(lines[start_line - 1 : end_line]))
        ev_location = f"{rel_path}:{start_line}-{end_line}"
        ev = Evidence(
            source="config-recon-agent",
            location=ev_location,
            summary=summary,
        )

        base_attrs = dict(existing_node.attributes) if existing_node is not None else {}
        existing_evidences = list(base_attrs.get("config_evidences") or [])
        if ev_location not in existing_evidences:
            existing_evidences.append(ev_location)

        protect_deterministic = (
            existing_node is not None
            and str(base_attrs.get("detector") or "") != "config-recon-agent"
        )
        merged_attrs, protected_keys = _merge_node_attributes(
            base_attrs,
            sanitized_attrs,
            protect_deterministic=protect_deterministic,
            ev_location=ev_location,
            summary=summary,
        )
        merged_attrs.setdefault("file", rel_path)
        merged_attrs.setdefault("line", start_line)
        merged_attrs["end_line"] = end_line
        merged_attrs["snippet"] = snippet
        merged_attrs["summary"] = summary
        if protect_deterministic:
            merged_attrs["detector"] = str(base_attrs.get("detector") or "deterministic-collector")
        else:
            merged_attrs["detector"] = str(base_attrs.get("detector") or "config-recon-agent")
        merged_attrs["agent_reviewed"] = True
        merged_attrs["config_evidences"] = existing_evidences

        persisted_node = SecurityNode(
            node_id=node_id,
            node_type=existing_node.node_type if existing_node is not None else node_type,
            layer=existing_node.layer if existing_node is not None else layer,
            name=existing_node.name if existing_node is not None else node_name,
            attributes=merged_attrs,
            evidence=(ev,),
            project_id=self._project_id,
            provenance=GraphProvenance.AGENT_ANCHORED,
            review_status=ReviewStatus.CONFIRMED,
        )
        self._store.upsert_node(persisted_node)

        linked_edge: SecurityEdge | None = None
        if link_to_node_id is not None and link_relation is not None:
            src_id = node_id if link_direction == "outgoing" else link_to_node_id
            dst_id = link_to_node_id if link_direction == "outgoing" else node_id
            linked_edge = _merge_preserving_authoritative_edge(
                self._store,
                self._project_id,
                SecurityEdge(
                    source_id=src_id,
                    target_id=dst_id,
                    relation=link_relation,
                    evidence=(ev,),
                    origin=EdgeOrigin.LLM_INFERRED,
                    confidence=confidence,
                    project_id=self._project_id,
                    provenance=GraphProvenance.AGENT_ANCHORED,
                    review_status=ReviewStatus.CONFIRMED,
                ),
            )

        result: dict[str, Any] = {
            "node_id": node_id,
            "node_type": persisted_node.node_type.value,
            "layer": persisted_node.layer.value,
            "deduplicated": deduplicated,
            "enriched": enriched,
            "protected_overrides": protected_keys,
            "linked_edge": (
                {
                    "source_id": linked_edge.source_id,
                    "target_id": linked_edge.target_id,
                    "relation": linked_edge.relation.value
                    if isinstance(linked_edge.relation, RelationType)
                    else str(linked_edge.relation),
                    "origin": linked_edge.origin.value,
                    "confidence": linked_edge.confidence,
                }
                if linked_edge is not None
                else None
            ),
            "evidences": [
                {
                    "source": ev.source,
                    "location": ev.location,
                    "summary": ev.summary,
                }
            ],
        }
        if self._work_ledger is not None:
            peer = self._work_ledger.claim("config_finding", node_id, self._worker_id)
            if peer is not None:
                result["peer_duplicate"] = True
                result["recorded_by"] = peer
                result["coordination_hint"] = (
                    f"Already recorded by peer worker {peer}; avoid re-auditing this config finding."
                )
        return result


class RequestCodeAuditTool(AgentTool):
    """Delegate an application source-code audit request from ConfigReconAgent to CodeAuditAgent."""

    name = "request_code_audit"
    description = (
        "Delegate an application source-code audit request to CodeAuditAgent whenever "
        "configuration, proxy, WAF, IaC, or host-posture analysis uncovers an exposed route, "
        "missing auth/proxy guard, or risky runtime setting (e.g. open_basedir/disable_functions "
        "disabled) that requires white-box source code inspection. Records a structured handoff "
        "hint in the shared ExplorationGraph so ConfigReconAgent does not waste turns auditing "
        "application business code itself."
    )
    input_schema: dict[str, Any] = {
        "type": "object",
        "properties": {
            "target_area": {
                "type": "string",
                "description": "Concise title of the application code area or handler to audit.",
            },
            "reason": {
                "type": "string",
                "description": (
                    "Why configuration or host-posture findings make this code area high-risk."
                ),
            },
            "route_or_path": {
                "type": "string",
                "description": (
                    "Optional exposed HTTP route prefix or relative source path/directory hint "
                    "(e.g. '/admin', '/dav/fileserver.php', 'htdocs/admin')."
                ),
            },
            "suspected_vuln_types": {
                "type": "array",
                "items": {"type": "string"},
                "description": "Optional suspected vulnerability classes (e.g. ['AUTH_BYPASS', 'IDOR']).",
            },
            "config_evidence_ref": {
                "type": "string",
                "description": "Optional config file and line range reference (e.g. 'Caddyfile:12-28').",
            },
            "asset_node_id": {
                "type": "string",
                "description": "Optional SecurityGraph node_id to anchor this handoff hint.",
            },
            "priority": {
                "type": "string",
                "enum": ["high", "medium", "low"],
                "default": "high",
            },
        },
        "required": ["target_area", "reason"],
    }

    def __init__(
        self,
        exploration: Any,
        *,
        project_id: str = "default",
        redactor: Redactor | None = None,
        work_ledger: SharedWorkLedger | None = None,
        worker_id: str = "",
    ) -> None:
        self._exploration = exploration
        self._project_id = project_id
        self._redactor: Redactor = redactor if redactor is not None else RegexRedactor()
        self._work_ledger = work_ledger
        self._worker_id = worker_id

    def execute(self, args: dict[str, Any]) -> dict[str, Any]:
        target_area = self._redactor.redact_text(str(args.get("target_area") or "").strip())
        reason = self._redactor.redact_text(str(args.get("reason") or "").strip())
        if not target_area or not reason:
            raise ToolInputError("'target_area' and 'reason' must both be non-empty strings.")

        route_or_path = self._redactor.redact_text(str(args.get("route_or_path") or "").strip())
        config_ref = self._redactor.redact_text(str(args.get("config_evidence_ref") or "").strip())
        asset_node_id = str(args.get("asset_node_id") or "").strip()
        raw_prio = str(args.get("priority") or "high").strip().lower()
        priority = raw_prio if raw_prio in ("high", "medium", "low") else "high"
        raw_vulns = args.get("suspected_vuln_types")
        suspected: list[str] = []
        if isinstance(raw_vulns, (list, tuple)):
            for item in raw_vulns:
                cleaned = self._redactor.redact_text(str(item or "").strip())
                if cleaned and cleaned not in suspected:
                    suspected.append(cleaned)

        digest_src = f"{self._project_id}|{target_area}|{route_or_path}|{reason}".encode()
        digest = hashlib.sha256(digest_src).hexdigest()[:12]
        hint_id = f"hint:{self._project_id}:code-audit-req:{digest}"

        attrs: dict[str, Any] = {
            "origin": "config-recon",
            "handoff_target": "code_audit",
            "target_area": target_area,
            "priority": priority,
        }
        if route_or_path:
            attrs["route_or_path"] = route_or_path
        if suspected:
            attrs["suspected_vuln_types"] = suspected
        if config_ref:
            attrs["config_evidence_ref"] = config_ref
        if asset_node_id:
            attrs["asset_node_id"] = asset_node_id

        record_hint = getattr(self._exploration, "record_hint", None)
        if not callable(record_hint):
            raise ToolInputError("Exploration lineage does not support recording code-audit hints.")
        record_hint(
            f"Code audit requested for {target_area}",
            node_id=hint_id,
            summary=reason,
            attributes=attrs,
        )
        record_anchor = getattr(self._exploration, "record_anchor", None)
        if asset_node_id and callable(record_anchor):
            record_anchor(hint_id, asset_node_id)

        result: dict[str, Any] = {
            "recorded": True,
            "hint_id": hint_id,
            "handoff_target": "code_audit",
            "priority": priority,
            "target_area": target_area,
            "route_or_path": route_or_path,
            "suspected_vuln_types": suspected,
        }
        if self._work_ledger is not None:
            handoff_key = f"{target_area.lower()}|{route_or_path.lower()}"
            peer = self._work_ledger.claim("code_audit_handoff", handoff_key, self._worker_id)
            if peer is not None:
                result["peer_duplicate"] = True
                result["recorded_by"] = peer
                result["coordination_hint"] = (
                    f"Similar code-audit handoff already filed by peer worker {peer}."
                )
        return result



__all__ = [
    "RecordAlignmentEdgeTool",
    "RecordConfigFindingTool",
    "RequestCodeAuditTool",
    "_merge_node_attributes",
]
