"""Unified anchored graph-write, refutation, code-finding, and AST-review actions."""

from __future__ import annotations

import logging
import re
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

from wallfacer.graph import (
    GraphStore,
    SecurityGraph,
    default_graph_snapshot_path,
    load_graph_snapshot,
    save_graph_snapshot,
)
from wallfacer.guardrails import (
    Redactor,
    RegexRedactor,
    ToolInputError,
    canonical_finding_key_from_parts,
    evaluate_finding_confidence,
    is_refuted_text,
)
from wallfacer.guardrails.confinement import (
    DEFAULT_MAX_FILE_BYTES,
    CodeAuditSessionState,
    SharedWorkLedger,
    _display_path,
    _line_ranges_overlap,
    _normalize_roots,
    _paths_match,
    _read_confined_text,
    _resolve_confined_path,
    format_read_ranges_hint,
    verify_evidence_refs,
)
from wallfacer.guardrails.layered_anchors import verify_layered_anchor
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
from wallfacer.paths import finding_fingerprint, sink_node_id
from wallfacer.service.actions.contracts import ActionResult
from wallfacer.service.actions.graph_query_actions import (
    edge_relation_name,
    merge_preserving_authoritative_edge,
)
from wallfacer.service.review_queue import resolve_workspace_review_roots
from wallfacer.vulns import AGENT_RULESET, AGENT_RULESET_VERSION, normalize_vuln_type

LOGGER = logging.getLogger(__name__)

AGENT_OWNED_ATTRIBUTES = frozenset({
    "agent_reviewed", "agent_summary", "agent_confidence", "snippet", "call_chain",
    "auth_bypass_summary", "exploit_hypothesis", "review_status", "review_reason",
    "review_location", "false_positive", "suppressed", "review_evidence", "evidence_refs",
})


def _safe_line_int(value: Any, default: int = 0) -> int:
    if value is None or isinstance(value, bool):
        return default
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def _resolve_enclosing_endpoints(
    store: GraphStore,
    project_id: str,
    rel_path: str,
    start_line: int,
    end_line: int,
) -> list[SecurityNode]:
    matched: list[tuple[int, str, SecurityNode]] = []
    for node in store.list_nodes(project_id=project_id):
        if node.node_type != NodeType.CODE_ENDPOINT:
            continue
        ep_file = str(node.attributes.get("handler_file") or node.attributes.get("file") or "")
        if not ep_file or not _paths_match(ep_file, rel_path):
            continue
        ep_start = _safe_line_int(node.attributes.get("handler_start_line") or node.attributes.get("line"))
        ep_end = _safe_line_int(node.attributes.get("handler_end_line") or node.attributes.get("end_line"), default=ep_start)
        if ep_start <= 0:
            continue
        if _line_ranges_overlap(ep_start, ep_end, start_line, end_line):
            matched.append((max(0, ep_end - ep_start), node.node_id, node))
    if not matched:
        return []
    matched.sort(key=lambda item: (item[0], item[1]))
    min_span = matched[0][0]
    return [node for span, _nid, node in matched if span == min_span]


def _resolve_ws_roots(manager: Any, ws_dir: Path) -> tuple[str, list[Path]]:
    ws = None
    project_id = "default"
    try:
        ws = manager.load_workspace(str(ws_dir))
        project_id = ws.project_id
    except Exception as exc:
        LOGGER.debug("Falling back to default workspace context for %s: %s", ws_dir, exc)
    return project_id, resolve_workspace_review_roots(ws_dir, ws)


def _verify_required_anchors(arguments: Mapping[str, Any], *, roots: list[Path], tool_name: str) -> tuple[dict[str, Any], ...]:
    raw_list: list[Any] = []
    if arguments.get("anchor") is not None:
        raw_list.append(arguments["anchor"])
    extra = arguments.get("anchors")
    if isinstance(extra, list):
        raw_list.extend(extra)
    if not raw_list:
        raise ToolInputError(f"{tool_name} requires at least one verifiable LayeredAnchor ('anchor' or 'anchors').")
    verified: list[dict[str, Any]] = []
    for item in raw_list:
        if not isinstance(item, dict):
            raise ToolInputError(f"{tool_name} expects each anchor to be an object.")
        verified.append(verify_layered_anchor(item, roots=roots, tool_name=tool_name).to_dict())
    return tuple(verified)


def _anchors_to_evidence(anchors: tuple[dict[str, Any], ...], *, source: str, summary: str) -> tuple[Evidence, ...]:
    return tuple(
        Evidence(
            source=source,
            location=str(a.get("ref") or a.get("location") or "anchor"),
            summary=summary or f"Verified {a.get('kind', 'anchor')}",
            raw_ref=str(a.get("fingerprint") or "") or None,
        )
        for a in anchors
    )


def action_assert_finding(manager: Any, ws_dir: Path, arguments: Mapping[str, Any]) -> ActionResult:
    project_id, roots = _resolve_ws_roots(manager, ws_dir)
    anchors = _verify_required_anchors(arguments, roots=roots, tool_name="wallfacer_assert_finding")
    node_id = str(arguments.get("node_id", "")).strip()
    name = str(arguments.get("name", "")).strip()
    if not node_id or not name:
        raise ToolInputError("wallfacer_assert_finding requires non-empty node_id and name.")
    try:
        node_type = NodeType(str(arguments.get("node_type", "")).strip())
    except ValueError as exc:
        raise ToolInputError(f"Unsupported node_type: {arguments.get('node_type')!r}.") from exc
    try:
        layer = ControlLayer(str(arguments.get("layer", "")).strip())
    except ValueError as exc:
        raise ToolInputError(f"Unsupported layer: {arguments.get('layer')!r}.") from exc

    summary = str(arguments.get("summary") or f"Agent-anchored finding: {name}").strip()
    attrs = dict(arguments["attributes"]) if isinstance(arguments.get("attributes"), dict) else {}
    snap_path = default_graph_snapshot_path(ws_dir)
    store = load_graph_snapshot(snap_path, project_id=project_id)
    new_ev = _anchors_to_evidence(anchors, source="agent_anchored:assert_finding", summary=summary)
    if isinstance(store, SecurityGraph) and store.get_node(node_id, project_id=project_id) is not None:
        updated = store.set_node_review_status(
            node_id, ReviewStatus.CONFIRMED, project_id=project_id, extra_attributes=attrs,
            layered_anchors=anchors, evidence=new_ev, provenance=GraphProvenance.AGENT_ANCHORED,
        )
        if updated is None:
            raise ToolInputError(f"Node {node_id!r} disappeared during update.")
        node = updated
    else:
        node = SecurityNode(
            node_id=node_id, node_type=node_type, layer=layer, name=name, attributes=attrs,
            project_id=project_id, evidence=new_ev, provenance=GraphProvenance.AGENT_ANCHORED,
            review_status=ReviewStatus.CONFIRMED, layered_anchors=anchors,
        )
        store.upsert_node(node)
    save_graph_snapshot(store, snap_path, project_id=project_id)
    return ActionResult(
        data={
            "status": "admitted", "project_id": project_id, "node_id": node.node_id,
            "node_type": node.node_type.value, "layer": node.layer.value,
            "provenance": node.provenance.value, "review_status": node.review_status.value,
            "layered_anchors": list(anchors), "snapshot_path": str(snap_path),
        },
        state_hint={"epistemic_status": "effective", "next_tool": "wallfacer_sandbox_http"}, mutated_graph=True,
    )


def action_assert_link(manager: Any, ws_dir: Path, arguments: Mapping[str, Any]) -> ActionResult:
    project_id, roots = _resolve_ws_roots(manager, ws_dir)
    anchors = _verify_required_anchors(arguments, roots=roots, tool_name="wallfacer_assert_link")
    source_id = str(arguments.get("source_id", "")).strip()
    target_id = str(arguments.get("target_id", "")).strip()
    raw_rel = str(arguments.get("relation", "")).strip()
    if not source_id or not target_id or not raw_rel:
        raise ToolInputError("wallfacer_assert_link requires non-empty source_id, target_id, and relation.")
    try:
        relation: RelationType | str = RelationType(raw_rel)
    except ValueError:
        relation = raw_rel
    summary = str(arguments.get("summary") or f"Agent-anchored link: {source_id} -[{raw_rel}]-> {target_id}").strip()
    snap_path = default_graph_snapshot_path(ws_dir)
    store = load_graph_snapshot(snap_path, project_id=project_id)
    if isinstance(relation, RelationType):
        src_node = store.get_node(source_id, project_id=project_id)
        dst_node = store.get_node(target_id, project_id=project_id)
        if src_node is not None and dst_node is not None:
            from wallfacer.service.actions.config_write_actions import validate_edge_direction

            validate_edge_direction(src_node.node_type, dst_node.node_type, relation)
    edge = SecurityEdge(
        source_id=source_id, target_id=target_id, relation=relation,
        evidence=_anchors_to_evidence(anchors, source="agent_anchored:assert_link", summary=summary),
        origin=EdgeOrigin.AGENT_ANCHORED, confidence=float(arguments.get("confidence", 1.0)),
        project_id=project_id, provenance=GraphProvenance.AGENT_ANCHORED,
        review_status=ReviewStatus.CONFIRMED, layered_anchors=anchors,
    )
    store.upsert_edge(edge)
    save_graph_snapshot(store, snap_path, project_id=project_id)
    return ActionResult(
        data={
            "status": "admitted", "project_id": project_id, "source_id": edge.source_id, "target_id": edge.target_id,
            "relation": edge.relation.value if hasattr(edge.relation, "value") else str(edge.relation),
            "origin": edge.origin.value, "provenance": edge.provenance.value, "review_status": edge.review_status.value,
            "layered_anchors": list(anchors), "snapshot_path": str(snap_path),
        },
        state_hint={"epistemic_status": "effective", "next_tool": "wallfacer_sandbox_http"}, mutated_graph=True,
    )


def action_refute_item(manager: Any, ws_dir: Path, arguments: Mapping[str, Any]) -> ActionResult:
    project_id, roots = _resolve_ws_roots(manager, ws_dir)
    anchors = _verify_required_anchors(arguments, roots=roots, tool_name="wallfacer_refute_item")
    target_kind = str(arguments.get("target_kind", "")).strip().lower()
    reason = str(arguments.get("reason", "")).strip()
    if not reason:
        raise ToolInputError("wallfacer_refute_item requires a non-empty 'reason'.")
    snap_path = default_graph_snapshot_path(ws_dir)
    store = load_graph_snapshot(snap_path, project_id=project_id)

    if target_kind == "node":
        node_id = str(arguments.get("node_id", "")).strip()
        if not node_id:
            raise ToolInputError("wallfacer_refute_item with target_kind='node' requires node_id.")
        existing = store.get_node(node_id, project_id=project_id)
        if existing is None:
            raise ToolInputError(f"Node {node_id!r} not found in project {project_id!r}.")
        new_ev = _anchors_to_evidence(anchors, source="agent_anchored:refute_item", summary=reason)
        if isinstance(store, SecurityGraph):
            store.set_node_review_status(
                node_id, ReviewStatus.REFUTED, project_id=project_id,
                extra_attributes={"refutation_reason": reason}, layered_anchors=anchors,
                evidence=new_ev, provenance=GraphProvenance.AGENT_ANCHORED,
            )
        else:
            store.upsert_node(
                SecurityNode(
                    node_id=existing.node_id, node_type=existing.node_type, layer=existing.layer,
                    name=existing.name, attributes={**existing.attributes, "refutation_reason": reason},
                    project_id=existing.project_id, attr_owners=dict(existing.attr_owners),
                    evidence=new_ev, provenance=GraphProvenance.AGENT_ANCHORED,
                    review_status=ReviewStatus.REFUTED, layered_anchors=anchors,
                )
            )
        save_graph_snapshot(store, snap_path, project_id=project_id)
        return ActionResult(
            data={
                "status": "refuted", "target_kind": "node", "project_id": project_id,
                "node_id": node_id, "reason": reason, "review_status": ReviewStatus.REFUTED.value,
                "layered_anchors": list(anchors), "snapshot_path": str(snap_path),
            },
            state_hint={"next_tool": "wallfacer_orient"},
            mutated_graph=True,
        )

    if target_kind == "edge":
        source_id = str(arguments.get("source_id", "")).strip()
        target_id = str(arguments.get("target_id", "")).strip()
        raw_rel = str(arguments.get("relation", "")).strip()
        if not source_id or not target_id or not raw_rel:
            raise ToolInputError("wallfacer_refute_item with target_kind='edge' requires source_id, target_id, and relation.")
        match = next(
            (e for e in store.list_edges(project_id=project_id) if e.source_id == source_id and e.target_id == target_id and edge_relation_name(e) == raw_rel),
            None,
        )
        if match is None:
            raise ToolInputError(f"Edge {source_id!r} -[{raw_rel}]-> {target_id!r} not found in project {project_id!r}.")
        new_ev = _anchors_to_evidence(anchors, source="agent_anchored:refute_item", summary=reason)
        if isinstance(store, SecurityGraph):
            store.set_edge_review_status(
                match.source_id, match.target_id, match.relation, ReviewStatus.REFUTED,
                project_id=project_id, layered_anchors=anchors, evidence=new_ev,
                provenance=GraphProvenance.AGENT_ANCHORED, origin=EdgeOrigin.AGENT_ANCHORED,
            )
        else:
            store.upsert_edge(
                SecurityEdge(
                    source_id=match.source_id, target_id=match.target_id, relation=match.relation,
                    evidence=new_ev, origin=EdgeOrigin.AGENT_ANCHORED, confidence=match.confidence,
                    project_id=match.project_id, requires_all=match.requires_all,
                    provenance=GraphProvenance.AGENT_ANCHORED, review_status=ReviewStatus.REFUTED,
                    layered_anchors=anchors,
                )
            )
        save_graph_snapshot(store, snap_path, project_id=project_id)
        return ActionResult(
            data={
                "status": "refuted", "target_kind": "edge", "project_id": project_id,
                "source_id": source_id, "target_id": target_id, "relation": raw_rel,
                "reason": reason, "review_status": ReviewStatus.REFUTED.value,
                "layered_anchors": list(anchors), "snapshot_path": str(snap_path),
            },
            state_hint={"next_tool": "wallfacer_orient"},
            mutated_graph=True,
        )

    raise ToolInputError(f"Unsupported target_kind {target_kind!r}; expected 'node' or 'edge'.")


def action_record_code_finding(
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
    candidate, matched_root = _resolve_confined_path(roots, str(args["file_path"]))
    if not candidate.is_file():
        raise ToolInputError(f"Verified source file does not exist inside workspace: {args['file_path']!r}.")
    lines = _read_confined_text(candidate, str(args["file_path"]), max_file_bytes).splitlines()
    try:
        start_line = int(args["start_line"])
    except (KeyError, TypeError, ValueError) as exc:
        raise ToolInputError(f"start_line must be an integer, got {args.get('start_line')!r}.") from exc
    if start_line < 1 or start_line > len(lines):
        raise ToolInputError(f"start_line {start_line} out of range (1..{len(lines)}) for {args['file_path']!r}.")
    raw_end = args.get("end_line")
    try:
        end_line = start_line if raw_end is None else int(raw_end)
    except (TypeError, ValueError) as exc:
        raise ToolInputError(f"end_line must be an integer, got {raw_end!r}.") from exc
    if end_line < start_line or end_line > len(lines):
        raise ToolInputError(f"end_line {end_line} out of range ({start_line}..{len(lines)}) for {args['file_path']!r}.")
    if session is not None and not session.has_read_range(candidate, start_line, end_line):
        hint = format_read_ranges_hint(session, candidate, _display_path(candidate, matched_root))
        raise ToolInputError(
            f"Lines {start_line}-{end_line} of {args['file_path']!r} must be read via "
            f"read_code_context before calling record_code_finding; a search_code hit does not count as reading those lines.{hint}"
        )

    vuln_type_raw = str(args["vuln_type"]).strip()
    vuln_type = normalize_vuln_type(vuln_type_raw)
    sink_name = active_redactor.redact_text(str(args["sink_name"]).strip())
    summary = active_redactor.redact_text(str(args["summary"]).strip())
    if not vuln_type_raw or not sink_name or not summary:
        raise ToolInputError("vuln_type, sink_name, and summary must all be non-empty.")
    raw_conf = args.get("confidence", 0.85)
    try:
        confidence = float(0.85 if raw_conf is None else raw_conf)
    except (TypeError, ValueError) as exc:
        raise ToolInputError(f"confidence must be a number, got {raw_conf!r}.") from exc
    if not (0.0 <= confidence <= 1.0):
        raise ToolInputError(f"confidence must be between 0.0 and 1.0, got {confidence!r}.")

    endpoint_node_id = str(args.get("endpoint_node_id") or "").strip() or None
    ep_node: SecurityNode | None = None
    if endpoint_node_id is not None:
        ep_node = store.get_node(endpoint_node_id, project_id=project_id)
        if ep_node is None:
            raise ToolInputError(f"endpoint_node_id '{endpoint_node_id}' not found in project '{project_id}'.")
        if ep_node.node_type != NodeType.CODE_ENDPOINT:
            raise ToolInputError(f"endpoint_node_id '{endpoint_node_id}' has type '{ep_node.node_type.value}', expected 'code_endpoint'.")

    rel_path = _display_path(candidate, matched_root)
    if ep_node is not None:
        linked_endpoints = [ep_node]
    else:
        linked_endpoints = _resolve_enclosing_endpoints(store, project_id, rel_path, start_line, end_line)
        if linked_endpoints:
            ep_node = linked_endpoints[0]
            endpoint_node_id = ep_node.node_id

    evidence_refs, ref_evidences = verify_evidence_refs(
        args.get("evidence_refs"), roots=roots, session=session, max_file_bytes=max_file_bytes,
        anchor_path=candidate, anchor_display=rel_path, anchor_start=start_line, anchor_end=end_line,
        tool_name="record_code_finding",
    )
    redacted_snippet = active_redactor.redact_text("\n".join(lines[start_line - 1 : end_line]))
    service = str(args.get("service") or (ep_node.attributes.get("service", "") if ep_node is not None else ""))

    requested_sink_id = str(args.get("sink_id") or "").strip() or None
    existing_same_loc = next(
        (
            n for n in store.list_nodes(project_id=project_id)
            if n.node_type == NodeType.CODE_SINK
            and _paths_match(str(n.attributes.get("file", "")), rel_path)
            and _line_ranges_overlap(
                int(n.attributes.get("line") or 0),
                int(n.attributes.get("end_line") or 0) or int(n.attributes.get("line") or 0),
                start_line,
                end_line,
            )
        ),
        None,
    )
    deduplicated = False
    if existing_same_loc is not None and (requested_sink_id is None or requested_sink_id == existing_same_loc.node_id):
        sink_id = existing_same_loc.node_id
        base_attrs = dict(existing_same_loc.attributes)
        deduplicated = True
    else:
        sink_id = requested_sink_id or sink_node_id(finding_fingerprint(rel_path, start_line, end_line), vuln_type)
        existing_by_id = store.get_node(sink_id, project_id=project_id)
        if existing_by_id is not None and existing_by_id.node_type != NodeType.CODE_SINK:
            raise ToolInputError(f"sink_id '{sink_id}' already exists with non-CODE_SINK type '{existing_by_id.node_type.value}' and cannot be overwritten.")
        base_attrs = dict(existing_by_id.attributes) if existing_by_id is not None else {}

    if endpoint_node_id is not None and endpoint_node_id == sink_id:
        raise ToolInputError(f"Self-loop CALLS edge from endpoint '{endpoint_node_id}' to itself is not allowed.")

    vuln_id = f"vuln:{sink_id}"
    rule_id = str(base_attrs.get("rule_id") or f"agent.code-audit.{vuln_type.lower()}")
    ev = Evidence(source="code-audit-agent", location=f"{rel_path}:{start_line}-{end_line}", summary=summary)
    merged_attrs = {
        **base_attrs,
        "rule_id": rule_id,
        "finding_key": str(base_attrs.get("finding_key") or finding_fingerprint(rel_path, start_line, end_line)),
        "file": str(base_attrs.get("file") or rel_path),
        "line": int(base_attrs.get("line") or start_line),
        "end_line": end_line,
        "vuln_type": str(base_attrs.get("vuln_type") or vuln_type),
        "vuln_type_raw": str(base_attrs.get("vuln_type_raw") or vuln_type_raw),
        "service": service or str(base_attrs.get("service") or ""),
        "message": str(base_attrs.get("message") or summary),
        "agent_summary": summary,
        "snippet": redacted_snippet,
        "detector": str(base_attrs.get("detector") or "code-audit-agent"),
        "ruleset": str(base_attrs.get("ruleset") or AGENT_RULESET),
        "ruleset_version": str(base_attrs.get("ruleset_version") or AGENT_RULESET_VERSION),
        "agent_reviewed": True,
        "evidence_grade": str(base_attrs.get("evidence_grade") or "code_anchored"),
        "evidence_refs": list(evidence_refs),
    }
    raw_call_chain = args.get("call_chain")
    if isinstance(raw_call_chain, list) and raw_call_chain:
        merged_attrs["call_chain"] = [active_redactor.redact_text(str(step)) for step in raw_call_chain]
    raw_hyp = args.get("exploit_hypothesis")
    if isinstance(raw_hyp, dict) and raw_hyp:
        merged_attrs["exploit_hypothesis"] = active_redactor.redact_mapping(raw_hyp)
    auth_bypass_summary = str(args.get("auth_bypass_summary") or "").strip()
    if auth_bypass_summary:
        merged_attrs["auth_bypass_summary"] = active_redactor.redact_text(auth_bypass_summary)

    sink_prov = existing_same_loc.provenance if deduplicated and existing_same_loc is not None else GraphProvenance.AGENT_ANCHORED
    is_refuted = is_refuted_text(sink_name, summary)
    node_review_status = ReviewStatus.REFUTED if is_refuted else ReviewStatus.CONFIRMED
    if is_refuted:
        merged_attrs["suppressed"] = True
        merged_attrs["false_positive"] = True
        merged_attrs["review_status"] = "false_positive"
    merged_attrs["canonical_key"] = canonical_finding_key_from_parts(
        file_path=str(merged_attrs["file"]),
        line=int(merged_attrs["line"]),
        vuln_type=str(merged_attrs["vuln_type"]),
        fallback_id=sink_id,
    )
    prelim_sink = SecurityNode(
        node_id=sink_id, node_type=NodeType.CODE_SINK, layer=ControlLayer.CODE,
        name=(existing_same_loc.name if deduplicated and existing_same_loc else sink_name),
        attributes=merged_attrs, project_id=project_id,
        attr_owners={k: "agent" for k in AGENT_OWNED_ATTRIBUTES if k in merged_attrs},
        evidence=(ev, *ref_evidences), provenance=sink_prov, review_status=node_review_status,
    )
    conf_grade = evaluate_finding_confidence(prelim_sink)
    if ep_node is None and not is_refuted and (rs := _extract_route_spec(args)):
        rm, rp = rs
        ep_id = f"ep:{rm.lower()}:{rp}"
        ep_node = store.get_node(ep_id, project_id=project_id)
        if ep_node is None:
            ep_node = SecurityNode(
                ep_id,
                NodeType.CODE_ENDPOINT,
                ControlLayer.CODE,
                f"{rm} {rp}",
                {
                    "method": rm,
                    "path": rp,
                    "entry_point": rp,
                    "file": rel_path,
                    "line": start_line,
                    "service": str(merged_attrs.get("service") or service),
                },
                project_id=project_id,
                evidence=(ev, *ref_evidences),
                provenance=GraphProvenance.AGENT_ANCHORED,
                review_status=ReviewStatus.CONFIRMED,
            )
            store.upsert_node(ep_node)
        endpoint_node_id, linked_endpoints = ep_node.node_id, [ep_node]
    merged_attrs["evidence_tier"], merged_attrs["calibrated_confidence"] = conf_grade["evidence_tier"], conf_grade["calibrated_confidence"]
    store.upsert_node(prelim_sink)
    final_origin, final_conf = EdgeOrigin.LLM_INFERRED, confidence
    linked_endpoint_ids: list[str] = []
    if not is_refuted:
        store.upsert_node(
            SecurityNode(
                node_id=vuln_id,
                node_type=NodeType.VULNERABILITY,
                layer=ControlLayer.CODE,
                name=f"{merged_attrs['vuln_type']} ({rule_id})",
                attributes={
                    "rule_id": rule_id,
                    "vuln_type": merged_attrs["vuln_type"],
                    "vuln_type_raw": merged_attrs["vuln_type_raw"],
                    "file": merged_attrs["file"],
                    "line": merged_attrs["line"],
                    "detector": merged_attrs["detector"],
                    "ruleset": merged_attrs["ruleset"],
                    "ruleset_version": merged_attrs["ruleset_version"],
                },
                project_id=project_id,
                evidence=(ev,),
                provenance=sink_prov,
                review_status=ReviewStatus.CONFIRMED,
            )
        )
        vuln_edge = merge_preserving_authoritative_edge(
            store,
            project_id,
            SecurityEdge(
                source_id=sink_id,
                target_id=vuln_id,
                relation=RelationType.HAS_VULNERABILITY,
                evidence=(ev,),
                origin=EdgeOrigin.LLM_INFERRED,
                confidence=confidence,
                project_id=project_id,
            ),
        )
        final_origin, final_conf = vuln_edge.origin, vuln_edge.confidence
        for target_ep in linked_endpoints:
            if target_ep.node_id == sink_id:
                continue
            calls_edge = merge_preserving_authoritative_edge(
                store,
                project_id,
                SecurityEdge(
                    source_id=target_ep.node_id,
                    target_id=sink_id,
                    relation=RelationType.CALLS,
                    evidence=(ev,),
                    origin=EdgeOrigin.LLM_INFERRED,
                    confidence=confidence,
                    project_id=project_id,
                ),
            )
            linked_endpoint_ids.append(target_ep.node_id)
            final_origin, final_conf = calls_edge.origin, calls_edge.confidence
    result: dict[str, Any] = {
        "sink_id": sink_id,
        "vuln_id": None if is_refuted else vuln_id,
        "endpoint_node_id": endpoint_node_id,
        **({"linked_endpoint_ids": linked_endpoint_ids} if len(linked_endpoint_ids) > 1 else {}),
        "deduplicated": deduplicated,
        "origin": final_origin.value,
        "confidence": final_conf,
        "evidence_tier": conf_grade["evidence_tier"],
        "calibrated_confidence": conf_grade["calibrated_confidence"],
        "review_status": node_review_status.value,
        "evidence_refs": list(evidence_refs),
        "evidences": [
            {"source": item.source, "location": item.location, "summary": item.summary}
            for item in (ev, *ref_evidences)
        ],
    }
    if work_ledger is not None:
        peer = work_ledger.claim("code_finding", sink_id, worker_id)
        if peer is not None:
            result.update(
                {
                    "peer_duplicate": True,
                    "recorded_by": peer,
                    "coordination_hint": (
                        f"Already recorded by peer worker {peer}; "
                        "move on to your remaining owned targets."
                    ),
                }
            )
    return ActionResult(data=result, mutated_graph=True)


_VALID_AST_VERDICTS = frozenset({"confirmed", "false_positive", "needs_review"})
_HTTP_ROUTE_RE = re.compile(r"\b(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+(/[^\s'\"`?#]+)")


def _strip_route_punct(path: str) -> str:
    return path.rstrip("),.;:]")


def _extract_route_spec(args: Mapping[str, Any]) -> tuple[str, str] | None:
    hyp = args.get("exploit_hypothesis")
    raw_ep = str(args.get("entry_point") or (hyp.get("entry_point") if isinstance(hyp, Mapping) else "") or "").strip()
    if raw_ep and (m := _HTTP_ROUTE_RE.search(raw_ep)) and (rp := _strip_route_punct(m.group(2))):
        return m.group(1).upper(), rp
    if raw_ep.startswith("/") and (rp := _strip_route_punct(raw_ep.split("?", 1)[0].split("#", 1)[0])):
        return str(args.get("method") or "GET").strip().upper() or "GET", rp
    cc = args.get("call_chain")
    return next(
        (
            (m.group(1).upper(), rp)
            for s in (cc if isinstance(cc, list) else ())
            if (m := _HTTP_ROUTE_RE.search(str(s))) and (rp := _strip_route_punct(m.group(2)))
        ),
        None,
    )


def action_review_ast_finding(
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
    sink_id = str(args["sink_id"]).strip()
    sink_node = store.get_node(sink_id, project_id=project_id)
    if sink_node is None:
        raise ToolInputError(f"CODE_SINK '{sink_id}' not found in project '{project_id}'.")
    if sink_node.node_type != NodeType.CODE_SINK:
        raise ToolInputError(f"Node '{sink_id}' has type '{sink_node.node_type.value}', expected 'code_sink'.")
    verdict = str(args["verdict"]).strip()
    if verdict not in _VALID_AST_VERDICTS:
        raise ToolInputError(f"Invalid review verdict {verdict!r}; must be one of {sorted(_VALID_AST_VERDICTS)}.")
    reason = active_redactor.redact_text(str(args["reason"]).strip())
    if not reason:
        raise ToolInputError("review reason must be non-empty.")

    candidate, matched_root = _resolve_confined_path(roots, str(args["file_path"]))
    if not candidate.is_file():
        raise ToolInputError(f"Source file does not exist inside workspace: {args['file_path']!r}.")
    rel_path = _display_path(candidate, matched_root)
    sink_file = str(sink_node.attributes.get("file") or "").strip()
    if sink_file and not (_paths_match(rel_path, sink_file) or _paths_match(str(candidate), sink_file)):
        raise ToolInputError(f"file_path {rel_path!r} does not match target CODE_SINK '{sink_id}' file {sink_file!r}.")
    lines = _read_confined_text(candidate, str(args["file_path"]), max_file_bytes).splitlines()
    raw_start_line = args.get("start_line")
    if raw_start_line is None:
        raw_sink_line = sink_node.attributes.get("line")
        if raw_sink_line is not None:
            raw_start_line = raw_sink_line
    if raw_start_line is None:
        raise ToolInputError(f"start_line must be an integer, got {args.get('start_line')!r}.")
    try:
        start_line = int(raw_start_line)
    except (TypeError, ValueError) as exc:
        raise ToolInputError(f"start_line must be an integer, got {args.get('start_line')!r}.") from exc
    if start_line < 1 or start_line > len(lines):
        raise ToolInputError(f"start_line {start_line} out of range (1..{len(lines)}) for {args['file_path']!r}.")
    if session is not None and not session.has_read_range(candidate, start_line, start_line):
        hint = format_read_ranges_hint(session, candidate, rel_path)
        raise ToolInputError(
            f"Line {start_line} of {args['file_path']!r} must be read via read_code_context "
            "before calling review_ast_finding; "
            f"a search_code hit does not count as reading that line.{hint}"
        )
    default_conf = 0.1 if verdict == "false_positive" else 0.95
    raw_conf = args.get("confidence", default_conf)
    try:
        target_conf = float(default_conf if raw_conf is None else raw_conf)
    except (TypeError, ValueError) as exc:
        raise ToolInputError(f"confidence must be a number, got {raw_conf!r}.") from exc
    if not (0.0 <= target_conf <= 1.0):
        raise ToolInputError(f"confidence must be between 0.0 and 1.0, got {target_conf!r}.")

    sink_line = int(sink_node.attributes.get("line") or 0)
    sink_end = max(sink_line, int(sink_node.attributes.get("end_line") or sink_line))
    anchor_start = sink_line if 1 <= sink_line <= len(lines) else start_line
    anchor_end = min(len(lines), sink_end) if 1 <= sink_line <= len(lines) else start_line
    evidence_refs, ref_evidences = verify_evidence_refs(
        args.get("evidence_refs"), roots=roots, session=session, max_file_bytes=max_file_bytes,
        anchor_path=candidate, anchor_display=rel_path, anchor_start=anchor_start, anchor_end=anchor_end,
        tool_name="review_ast_finding",
    )
    updated_attrs = dict(sink_node.attributes)
    updated_attrs.update(
        {
            "review_status": verdict,
            "review_reason": reason,
            "review_location": f"{rel_path}:{start_line}",
            "false_positive": verdict == "false_positive",
            "suppressed": verdict == "false_positive",
            "evidence_refs": list(evidence_refs),
        }
    )
    raw_hyp = args.get("exploit_hypothesis")
    if verdict == "confirmed" and isinstance(raw_hyp, dict) and raw_hyp:
        updated_attrs["exploit_hypothesis"] = active_redactor.redact_mapping(raw_hyp)
    ev = Evidence(source="code-audit-review", location=f"{rel_path}:{start_line}", summary=f"[{verdict}] {reason}")
    updated_attrs["review_evidence"] = {"source": ev.source, "location": ev.location, "summary": ev.summary}
    node_review_status = (
        ReviewStatus.REFUTED
        if verdict == "false_positive"
        else (ReviewStatus.CONFIRMED if verdict == "confirmed" else ReviewStatus.UNREVIEWED)
    )
    store.upsert_node(
        SecurityNode(
            node_id=sink_node.node_id, node_type=sink_node.node_type, layer=sink_node.layer,
            name=sink_node.name, attributes=updated_attrs, project_id=project_id,
            attr_owners={k: "agent" for k in AGENT_OWNED_ATTRIBUTES if k in updated_attrs},
            evidence=(ev, *ref_evidences), provenance=sink_node.provenance,
            review_status=node_review_status,
        )
    )
    for edge in store.outgoing(sink_id, project_id=project_id):
        if edge_relation_name(edge) != RelationType.HAS_VULNERABILITY.value:
            continue
        new_conf = (
            target_conf
            if verdict == "false_positive"
            else (
                edge.confidence
                if edge.origin == EdgeOrigin.DETERMINISTIC
                else max(edge.confidence, target_conf)
            )
        )
        store.upsert_edge(
            SecurityEdge(
                source_id=edge.source_id, target_id=edge.target_id, relation=edge.relation,
                evidence=(*edge.evidence, ev), origin=edge.origin, confidence=new_conf, project_id=project_id,
            )
        )
        vuln_node = store.get_node(edge.target_id, project_id=project_id)
        if vuln_node is not None and vuln_node.node_type == NodeType.VULNERABILITY and vuln_node.node_id.startswith("vuln:sink:"):
            v_attrs = dict(vuln_node.attributes)
            v_attrs.update(
                {
                    "review_status": verdict,
                    "review_reason": reason,
                    "false_positive": verdict == "false_positive",
                    "suppressed": verdict == "false_positive",
                }
            )
            store.upsert_node(
                SecurityNode(
                    node_id=vuln_node.node_id, node_type=vuln_node.node_type, layer=vuln_node.layer,
                    name=vuln_node.name, attributes=v_attrs, project_id=project_id,
                    attr_owners={
                        **vuln_node.attr_owners,
                        **{k: "agent" for k in ("review_status", "review_reason", "false_positive", "suppressed")},
                    },
                    evidence=(ev, *vuln_node.evidence), provenance=vuln_node.provenance,
                    review_status=node_review_status,
                )
            )
    result: dict[str, Any] = {
        "sink_id": sink_id, "verdict": verdict, "false_positive": verdict == "false_positive",
        "confidence": target_conf, "evidence_refs": list(evidence_refs),
        "evidences": [{"source": item.source, "location": item.location, "summary": item.summary} for item in (ev, *ref_evidences)],
    }
    if work_ledger is not None:
        peer = work_ledger.claim("ast_review", sink_id, worker_id)
        if peer is not None:
            result["peer_duplicate"] = True
            result["recorded_by"] = peer
            result["coordination_hint"] = f"Already reviewed by peer worker {peer}; move on to your remaining owned targets."
    return ActionResult(data=result, mutated_graph=True)


__all__ = [
    "AGENT_OWNED_ATTRIBUTES",
    "action_assert_finding",
    "action_assert_link",
    "action_record_code_finding",
    "action_refute_item",
    "action_review_ast_finding",
]
