"""Unified configuration finding, alignment edge, and code-audit handoff write actions."""

from __future__ import annotations

import hashlib
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

from wallfacer.graph import GraphStore
from wallfacer.guardrails import Redactor, RegexRedactor, ToolInputError
from wallfacer.guardrails.confinement import (
    DEFAULT_MAX_FILE_BYTES,
    CodeAuditSessionState,
    SharedWorkLedger,
    _display_path,
    _normalize_roots,
    _paths_match,
    _read_confined_text,
    _resolve_confined_path,
    is_workspace_control_file,
)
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
from wallfacer.service.actions.contracts import ActionResult
from wallfacer.service.actions.graph_query_actions import merge_preserving_authoritative_edge

ALLOWED_ALIGNMENT_RELATIONS: frozenset[str] = frozenset(
    rel.value for rel in RelationType if rel not in (RelationType.CALLS, RelationType.HAS_VULNERABILITY)
)
SORTED_ALIGNMENT_RELATIONS: tuple[str, ...] = tuple(sorted(ALLOWED_ALIGNMENT_RELATIONS))

NODE_TYPE_ALLOWED_LAYERS: dict[NodeType, frozenset[ControlLayer]] = {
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
SORTED_CONFIG_NODE_TYPES: tuple[str, ...] = tuple(sorted(nt.value for nt in NODE_TYPE_ALLOWED_LAYERS))
SORTED_CONFIG_LAYERS: tuple[str, ...] = tuple(sorted(lv.value for lv in ControlLayer if lv != ControlLayer.CODE))

_PROTECTED_CONTROL_ATTRIBUTES: frozenset[str] = frozenset(
    {"mode", "policy_mode", "agent_status", "privileged", "readonly_rootfs", "egress_open", "waf_enabled", "public", "action"}
)

_NT = NodeType
_EDGE_DIRECTION_SCHEMA: dict[RelationType, tuple[frozenset[NodeType], frozenset[NodeType], str]] = {
    RelationType.EXPOSES: (
        frozenset({_NT.INGRESS_ROUTE, _NT.NETWORK_ENTRY, _NT.CONTAINER, _NT.HOST}),
        frozenset(
            {_NT.CODE_ENDPOINT, _NT.INGRESS_ROUTE, _NT.CONTAINER, _NT.HOST, _NT.CLOUD_RESOURCE}
        ),
        "EXPOSES must run ingress/network_entry/runtime -> code_endpoint/ingress/runtime/cloud_resource.",
    ),
    RelationType.HAS_BASELINE: (
        frozenset({_NT.CONTAINER, _NT.HOST, _NT.CLOUD_RESOURCE}),
        frozenset({_NT.BASELINE_CONTROL}),
        "HAS_BASELINE must run container/host/cloud_resource -> baseline_control.",
    ),
    RelationType.MONITORED_BY: (
        frozenset({_NT.CONTAINER, _NT.HOST, _NT.CLOUD_RESOURCE}),
        frozenset({_NT.EDR_AGENT, _NT.EDR_POLICY}),
        "MONITORED_BY must run container/host/cloud_resource -> edr_agent/edr_policy.",
    ),
    RelationType.GUARDED_BY_AUTH: (
        frozenset({_NT.CODE_ENDPOINT, _NT.INGRESS_ROUTE}),
        frozenset({_NT.AUTH_MIDDLEWARE}),
        "GUARDED_BY_AUTH must run code_endpoint/ingress_route -> auth_middleware.",
    ),
    RelationType.DEPLOYED_ON: (
        frozenset(
            {
                _NT.CODE_ENDPOINT,
                _NT.CODE_SINK,
                _NT.RUNTIME_OBSERVATION,
                _NT.INGRESS_ROUTE,
                _NT.CONTAINER,
                _NT.WAF_POLICY,
            }
        ),
        frozenset({_NT.CONTAINER, _NT.HOST, _NT.CLOUD_RESOURCE}),
        "DEPLOYED_ON must run code/ingress/container/waf_policy -> container/host/cloud_resource.",
    ),
    RelationType.ASSUMES_ROLE: (
        frozenset({_NT.CONTAINER, _NT.HOST, _NT.CLOUD_RESOURCE, _NT.CODE_ENDPOINT}),
        frozenset({_NT.IAM_ROLE}),
        "ASSUMES_ROLE must run container/host/cloud_resource/code_endpoint -> iam_role.",
    ),
    RelationType.CAN_ASSUME_ROLE: (
        frozenset({_NT.IAM_ROLE, _NT.CONTAINER, _NT.HOST, _NT.CLOUD_RESOURCE}),
        frozenset({_NT.IAM_ROLE}),
        "CAN_ASSUME_ROLE must run iam_role/container/host/cloud_resource -> iam_role.",
    ),
}
_HAS_RULE_PAIRS = frozenset({(_NT.WAF_POLICY, _NT.WAF_RULE), (_NT.EDR_AGENT, _NT.EDR_POLICY)})
_WAF_PROTECTED_TARGETS = frozenset({_NT.INGRESS_ROUTE, _NT.CODE_ENDPOINT, _NT.NETWORK_ENTRY, _NT.HOST, _NT.CONTAINER})
_RUNTIME_PROTECTION_TARGETS = frozenset({_NT.CLOUD_RESOURCE, _NT.BASELINE_CONTROL, _NT.EDR_POLICY})


def validate_edge_direction(source_type: NodeType, target_type: NodeType, relation: RelationType) -> None:
    """Reject inverted or type-invalid directed edges before persisting to the graph."""
    if relation == RelationType.HAS_RULE and (source_type, target_type) not in _HAS_RULE_PAIRS:
        raise ToolInputError(
            f"Invalid edge direction: {source_type.value} -[{relation.value}]-> {target_type.value}. "
            "Canonical direction: waf_policy -> waf_rule or edr_agent -> edr_policy."
        )
    if relation == RelationType.PROTECTED_BY:
        valid = (
            (source_type == NodeType.WAF_POLICY and target_type in _WAF_PROTECTED_TARGETS)
            or (source_type in (NodeType.CONTAINER, NodeType.HOST) and target_type in _RUNTIME_PROTECTION_TARGETS)
        )
        if not valid:
            raise ToolInputError(
                f"Invalid edge direction: {source_type.value} -[{relation.value}]-> {target_type.value}. "
                "Canonical direction: waf_policy -> ingress_route/code_endpoint/network_entry/host/container, "
                "or container/host -> cloud_resource/baseline_control/edr_policy."
            )
    spec = _EDGE_DIRECTION_SCHEMA.get(relation)
    if spec is not None and (source_type not in spec[0] or target_type not in spec[1]):
        raise ToolInputError(f"Invalid edge direction: {source_type.value} -[{relation.value}]-> {target_type.value}. {spec[2]}")


def merge_node_attributes(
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
        if protect_deterministic and key in _PROTECTED_CONTROL_ATTRIBUTES and key in existing and existing[key] != val:
            overrides.append({
                "attribute": key, "deterministic_value": existing[key], "proposed_value": val,
                "evidence_location": ev_location, "summary": summary, "requires_manual_review": True,
            })
            protected_keys.append(key)
            continue
        merged[key] = val
    if overrides:
        merged["recon_overrides"] = overrides
    return merged, protected_keys


def _require_inspected_config(
    raw_path: str,
    roots: Sequence[Path],
    session: CodeAuditSessionState | None,
    max_file_bytes: int,
    start_line_raw: Any,
    end_line_raw: Any,
    tool_name: str,
) -> tuple[Path, Path, list[str], int, int]:
    candidate, matched_root = _resolve_confined_path(roots, raw_path)
    if not candidate.is_file():
        raise ToolInputError(f"Config file does not exist inside workspace: {raw_path!r}.")
    if is_workspace_control_file(candidate, matched_root):
        raise ToolInputError(
            f"Refusing to record from Wallfacer control/run artifact {raw_path!r}. "
            "Cite actual target infrastructure, proxy, WAF, IAM, or application config files instead."
        )
    if session is not None and not session.has_inspected(candidate):
        raise ToolInputError(
            f"File {raw_path!r} must be inspected via inspect_config_section, "
            f"find_config_references, or read_code_context before calling {tool_name}."
        )
    lines = _read_confined_text(candidate, raw_path, max_file_bytes).splitlines()
    start_line = int(start_line_raw)
    if start_line < 1 or start_line > len(lines):
        raise ToolInputError(f"start_line {start_line} out of range (1..{len(lines)}) for {raw_path!r}.")
    end_line = int(end_line_raw if end_line_raw is not None else start_line)
    if end_line < start_line or end_line > len(lines):
        raise ToolInputError(f"end_line {end_line} out of range ({start_line}..{len(lines)}) for {raw_path!r}.")
    return candidate, matched_root, lines, start_line, end_line


def action_record_alignment_edge(
    store: GraphStore,
    project_id: str,
    workspace_root: str | Path,
    args: Mapping[str, Any],
    *,
    redactor: Redactor | None = None,
    allowed_roots: Sequence[str | Path] | None = None,
    session: CodeAuditSessionState | None = None,
    max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
    work_ledger: SharedWorkLedger | None = None,
    worker_id: str = "",
) -> ActionResult:
    active_redactor: Redactor = redactor if redactor is not None else RegexRedactor()
    roots = _normalize_roots(workspace_root, allowed_roots)
    source_id = str(args.get("source_id") or "").strip()
    target_id = str(args.get("target_id") or "").strip()
    if not source_id or not target_id:
        raise ToolInputError("source_id and target_id must be non-empty strings.")
    if source_id == target_id:
        raise ToolInputError(f"Self-loop alignment edge is not allowed for '{source_id}'.")
    source_node = store.get_node(source_id, project_id=project_id)
    if source_node is None:
        raise ToolInputError(f"source_id '{source_id}' not found in project '{project_id}'.")
    target_node = store.get_node(target_id, project_id=project_id)
    if target_node is None:
        raise ToolInputError(f"target_id '{target_id}' not found in project '{project_id}'.")

    raw_rel = str(args["relation"]).strip()
    try:
        relation = RelationType(raw_rel)
    except ValueError as exc:
        raise ToolInputError(
            f"Invalid RelationType {raw_rel!r}; allowed alignment relations: {list(SORTED_ALIGNMENT_RELATIONS)}."
        ) from exc
    if relation.value not in ALLOWED_ALIGNMENT_RELATIONS:
        raise ToolInputError(
            f"Relation '{relation.value}' is reserved for code-audit/vulnerability linking; "
            f"allowed alignment relations: {list(SORTED_ALIGNMENT_RELATIONS)}."
        )
    validate_edge_direction(source_node.node_type, target_node.node_type, relation)

    candidate, matched_root, _lines, start_line, end_line = _require_inspected_config(
        str(args["file_path"]), roots, session, max_file_bytes,
        args["start_line"], args.get("end_line"), "record_alignment_edge",
    )
    summary = active_redactor.redact_text(str(args["summary"]).strip())
    if not summary:
        raise ToolInputError("summary must be non-empty.")
    confidence = float(args.get("confidence", 0.85))
    if not (0.0 <= confidence <= 1.0):
        raise ToolInputError(f"confidence must be between 0.0 and 1.0, got {confidence!r}.")

    rel_path = _display_path(candidate, matched_root)
    ev = Evidence(source="config-recon-agent", location=f"{rel_path}:{start_line}-{end_line}", summary=summary)
    persisted = merge_preserving_authoritative_edge(
        store, project_id,
        SecurityEdge(
            source_id=source_id, target_id=target_id, relation=relation, evidence=(ev,),
            origin=EdgeOrigin.LLM_INFERRED, confidence=confidence, project_id=project_id,
            provenance=GraphProvenance.AGENT_ANCHORED, review_status=ReviewStatus.CONFIRMED,
        ),
    )
    result: dict[str, Any] = {
        "source_id": persisted.source_id, "target_id": persisted.target_id, "relation": relation.value,
        "origin": persisted.origin.value, "confidence": persisted.confidence,
        "evidences": [{"source": ev.source, "location": ev.location, "summary": ev.summary}],
    }
    if work_ledger is not None:
        peer = work_ledger.claim("alignment_edge", f"{persisted.source_id}->{persisted.target_id}:{relation.value}", worker_id)
        if peer is not None:
            result["peer_duplicate"] = True
            result["recorded_by"] = peer
            result["coordination_hint"] = f"Already recorded by peer worker {peer}; skip duplicates and focus on remaining targets."
    return ActionResult(data=result, mutated_graph=True)


def action_record_config_finding(
    store: GraphStore,
    project_id: str,
    workspace_root: str | Path,
    args: Mapping[str, Any],
    *,
    redactor: Redactor | None = None,
    allowed_roots: Sequence[str | Path] | None = None,
    session: CodeAuditSessionState | None = None,
    max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
    work_ledger: SharedWorkLedger | None = None,
    worker_id: str = "",
) -> ActionResult:
    active_redactor: Redactor = redactor if redactor is not None else RegexRedactor()
    roots = _normalize_roots(workspace_root, allowed_roots)
    raw_node_type = str(args["node_type"]).strip()
    try:
        node_type = NodeType(raw_node_type)
    except ValueError as exc:
        raise ToolInputError(f"Invalid NodeType {raw_node_type!r}; allowed: {list(SORTED_CONFIG_NODE_TYPES)}.") from exc
    if node_type not in NODE_TYPE_ALLOWED_LAYERS:
        raise ToolInputError(f"NodeType '{node_type.value}' is outside ConfigRecon scope; allowed: {list(SORTED_CONFIG_NODE_TYPES)}.")
    raw_layer = str(args["layer"]).strip()
    try:
        layer = ControlLayer(raw_layer)
    except ValueError as exc:
        raise ToolInputError(f"Invalid ControlLayer {raw_layer!r}; allowed: {list(SORTED_CONFIG_LAYERS)}.") from exc
    if layer == ControlLayer.CODE:
        raise ToolInputError("ConfigReconTool cannot write ControlLayer.CODE nodes; use record_code_finding instead.")
    allowed_layers = NODE_TYPE_ALLOWED_LAYERS[node_type]
    if layer not in allowed_layers:
        raise ToolInputError(
            f"Layer '{layer.value}' is incompatible with NodeType '{node_type.value}'; "
            f"allowed layers: {sorted(lv.value for lv in allowed_layers)}."
        )
    node_name = active_redactor.redact_text(str(args["name"]).strip())
    summary = active_redactor.redact_text(str(args["summary"]).strip())
    if not node_name or not summary:
        raise ToolInputError("name and summary must be non-empty.")

    candidate, matched_root, lines, start_line, end_line = _require_inspected_config(
        str(args["file_path"]), roots, session, max_file_bytes,
        args["start_line"], args.get("end_line"), "record_config_finding",
    )
    confidence = float(args.get("confidence", 0.85))
    if not (0.0 <= confidence <= 1.0):
        raise ToolInputError(f"confidence must be between 0.0 and 1.0, got {confidence!r}.")
    raw_attrs = args.get("attributes")
    if raw_attrs is not None and not isinstance(raw_attrs, dict):
        raise ToolInputError("'attributes' must be an object when provided.")
    sanitized_attrs = active_redactor.redact_mapping(raw_attrs or {})

    link_to_node_id = str(args.get("link_to_node_id") or "").strip() or None
    link_relation: RelationType | None = None
    link_direction = str(args.get("link_direction") or "outgoing").strip().lower()
    if link_to_node_id is not None:
        peer_node = store.get_node(link_to_node_id, project_id=project_id)
        if peer_node is None:
            raise ToolInputError(f"link_to_node_id '{link_to_node_id}' not found in project '{project_id}'.")
        raw_link_rel = str(args.get("link_relation") or "").strip()
        if not raw_link_rel:
            raise ToolInputError("link_relation is required when link_to_node_id is provided.")
        try:
            link_relation = RelationType(raw_link_rel)
        except ValueError as exc:
            raise ToolInputError(f"Invalid link_relation {raw_link_rel!r}; allowed alignment relations: {list(SORTED_ALIGNMENT_RELATIONS)}.") from exc
        if link_relation.value not in ALLOWED_ALIGNMENT_RELATIONS:
            raise ToolInputError(
                f"link_relation '{link_relation.value}' is not permitted for config alignment; "
                f"allowed alignment relations: {list(SORTED_ALIGNMENT_RELATIONS)}."
            )
        if link_direction not in ("outgoing", "incoming"):
            raise ToolInputError(f"link_direction must be 'outgoing' or 'incoming', got {link_direction!r}.")
        if link_direction == "outgoing":
            validate_edge_direction(node_type, peer_node.node_type, link_relation)
        else:
            validate_edge_direction(peer_node.node_type, node_type, link_relation)

    rel_path = _display_path(candidate, matched_root)
    requested_node_id = str(args.get("node_id") or "").strip() or None
    existing_node: SecurityNode | None = None
    deduplicated = False
    enriched = False
    if requested_node_id is not None:
        existing_node = store.get_node(requested_node_id, project_id=project_id)
        if existing_node is not None and existing_node.node_type != node_type:
            raise ToolInputError(f"Existing node '{requested_node_id}' has type '{existing_node.node_type.value}', cannot overwrite as '{node_type.value}'.")
        node_id = requested_node_id
        enriched = existing_node is not None
    else:
        existing_same_loc = next(
            (
                n
                for n in store.list_nodes(project_id=project_id)
                if n.node_type == node_type
                and _paths_match(str(n.attributes.get("file", "")), rel_path)
                and int(n.attributes.get("line") or 0) == start_line
            ),
            None,
        )
        if existing_same_loc is not None:
            existing_node, node_id, deduplicated, enriched = existing_same_loc, existing_same_loc.node_id, True, True
        else:
            node_id = f"cfg:{node_type.value}:{rel_path}:{start_line}"
            existing_node = store.get_node(node_id, project_id=project_id)
            enriched = existing_node is not None

    if link_to_node_id is not None and link_to_node_id == node_id:
        raise ToolInputError(f"Self-loop link_to_node_id is not allowed for '{node_id}'.")

    snippet = active_redactor.redact_text("\n".join(lines[start_line - 1 : end_line]))
    ev_location = f"{rel_path}:{start_line}-{end_line}"
    ev = Evidence(source="config-recon-agent", location=ev_location, summary=summary)
    base_attrs = dict(existing_node.attributes) if existing_node is not None else {}
    existing_evidences = list(base_attrs.get("config_evidences") or [])
    if ev_location not in existing_evidences:
        existing_evidences.append(ev_location)
    protect_deterministic = existing_node is not None and str(base_attrs.get("detector") or "") != "config-recon-agent"
    merged_attrs, protected_keys = merge_node_attributes(
        base_attrs, sanitized_attrs, protect_deterministic=protect_deterministic, ev_location=ev_location, summary=summary
    )
    merged_attrs.setdefault("file", rel_path)
    merged_attrs.setdefault("line", start_line)
    merged_attrs["end_line"] = end_line
    merged_attrs["snippet"] = snippet
    merged_attrs["summary"] = summary
    merged_attrs["detector"] = str(base_attrs.get("detector") or ("deterministic-collector" if protect_deterministic else "config-recon-agent"))
    merged_attrs["agent_reviewed"] = True
    merged_attrs["config_evidences"] = existing_evidences

    persisted_node = SecurityNode(
        node_id=node_id,
        node_type=existing_node.node_type if existing_node is not None else node_type,
        layer=existing_node.layer if existing_node is not None else layer,
        name=existing_node.name if existing_node is not None else node_name,
        attributes=merged_attrs,
        evidence=(ev,),
        project_id=project_id,
        provenance=GraphProvenance.AGENT_ANCHORED,
        review_status=ReviewStatus.CONFIRMED,
    )
    store.upsert_node(persisted_node)

    linked_edge: SecurityEdge | None = None
    if link_to_node_id is not None and link_relation is not None:
        src_id = node_id if link_direction == "outgoing" else link_to_node_id
        dst_id = link_to_node_id if link_direction == "outgoing" else node_id
        linked_edge = merge_preserving_authoritative_edge(
            store, project_id,
            SecurityEdge(
                source_id=src_id, target_id=dst_id, relation=link_relation, evidence=(ev,),
                origin=EdgeOrigin.LLM_INFERRED, confidence=confidence, project_id=project_id,
                provenance=GraphProvenance.AGENT_ANCHORED, review_status=ReviewStatus.CONFIRMED,
            ),
        )

    result: dict[str, Any] = {
        "node_id": node_id, "node_type": persisted_node.node_type.value, "layer": persisted_node.layer.value,
        "deduplicated": deduplicated, "enriched": enriched, "protected_overrides": protected_keys,
        "linked_edge": (
            {
                "source_id": linked_edge.source_id,
                "target_id": linked_edge.target_id,
                "relation": (
                    linked_edge.relation.value
                    if isinstance(linked_edge.relation, RelationType)
                    else str(linked_edge.relation)
                ),
                "origin": linked_edge.origin.value,
                "confidence": linked_edge.confidence,
            }
            if linked_edge is not None else None
        ),
        "evidences": [{"source": ev.source, "location": ev.location, "summary": ev.summary}],
    }
    if work_ledger is not None:
        peer = work_ledger.claim("config_finding", node_id, worker_id)
        if peer is not None:
            result["peer_duplicate"] = True
            result["recorded_by"] = peer
            result["coordination_hint"] = f"Already recorded by peer worker {peer}; avoid re-auditing this config finding."
    return ActionResult(data=result, mutated_graph=True)


def action_request_code_audit(
    exploration: Any,
    args: Mapping[str, Any],
    *,
    project_id: str = "default",
    redactor: Redactor | None = None,
    work_ledger: SharedWorkLedger | None = None,
    worker_id: str = "",
) -> ActionResult:
    active_redactor: Redactor = redactor if redactor is not None else RegexRedactor()
    target_area = active_redactor.redact_text(str(args.get("target_area") or "").strip())
    reason = active_redactor.redact_text(str(args.get("reason") or "").strip())
    if not target_area or not reason:
        raise ToolInputError("'target_area' and 'reason' must both be non-empty strings.")
    route_or_path = active_redactor.redact_text(str(args.get("route_or_path") or "").strip())
    config_ref = active_redactor.redact_text(str(args.get("config_evidence_ref") or "").strip())
    asset_node_id = str(args.get("asset_node_id") or "").strip()
    raw_prio = str(args.get("priority") or "high").strip().lower()
    priority = raw_prio if raw_prio in ("high", "medium", "low") else "high"
    raw_vulns = args.get("suspected_vuln_types")
    suspected: list[str] = []
    if isinstance(raw_vulns, (list, tuple)):
        for item in raw_vulns:
            cleaned = active_redactor.redact_text(str(item or "").strip())
            if cleaned and cleaned not in suspected:
                suspected.append(cleaned)
    digest = hashlib.sha256(f"{project_id}|{target_area}|{route_or_path}|{reason}".encode()).hexdigest()[:12]
    hint_id = f"hint:{project_id}:code-audit-req:{digest}"
    attrs: dict[str, Any] = {"origin": "config-recon", "handoff_target": "code_audit", "target_area": target_area, "priority": priority}
    if route_or_path:
        attrs["route_or_path"] = route_or_path
    if suspected:
        attrs["suspected_vuln_types"] = suspected
    if config_ref:
        attrs["config_evidence_ref"] = config_ref
    if asset_node_id:
        attrs["asset_node_id"] = asset_node_id
    record_hint = getattr(exploration, "record_hint", None)
    if not callable(record_hint):
        raise ToolInputError("Exploration lineage does not support recording code-audit hints.")
    record_hint(f"Code audit requested for {target_area}", node_id=hint_id, summary=reason, attributes=attrs)
    record_anchor = getattr(exploration, "record_anchor", None)
    if asset_node_id and callable(record_anchor):
        record_anchor(hint_id, asset_node_id)
    result: dict[str, Any] = {
        "recorded": True, "hint_id": hint_id, "handoff_target": "code_audit",
        "priority": priority, "target_area": target_area, "route_or_path": route_or_path, "suspected_vuln_types": suspected,
    }
    if work_ledger is not None:
        peer = work_ledger.claim("code_audit_handoff", f"{target_area.lower()}|{route_or_path.lower()}", worker_id)
        if peer is not None:
            result["peer_duplicate"] = True
            result["recorded_by"] = peer
            result["coordination_hint"] = f"Similar code-audit handoff already filed by peer worker {peer}."
    return ActionResult(data=result)


__all__ = [
    "ALLOWED_ALIGNMENT_RELATIONS", "NODE_TYPE_ALLOWED_LAYERS", "SORTED_ALIGNMENT_RELATIONS",
    "SORTED_CONFIG_LAYERS", "SORTED_CONFIG_NODE_TYPES", "action_record_alignment_edge",
    "action_record_config_finding", "action_request_code_audit", "merge_node_attributes", "validate_edge_direction",
]
