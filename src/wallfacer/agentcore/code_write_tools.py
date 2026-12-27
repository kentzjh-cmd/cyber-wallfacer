"""Graph-mutating code audit tools (record_code_finding and review_ast_finding)."""

from __future__ import annotations

from collections.abc import Sequence
from pathlib import Path
from typing import TYPE_CHECKING, Any

from wallfacer.agentcore import Redactor, ToolInputError
from wallfacer.agentcore.confinement import (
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
from wallfacer.agentcore.graph_tools import (
    _edge_relation_name,
    _merge_preserving_authoritative_edge,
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
from wallfacer.paths import (
    finding_fingerprint,
    sink_node_id,
)
from wallfacer.vulns import (
    AGENT_RULESET,
    AGENT_RULESET_VERSION,
    normalize_vuln_type,
)

if TYPE_CHECKING:
    from wallfacer.graph import GraphStore

AGENT_OWNED_ATTRIBUTES = frozenset(
    {
        "agent_reviewed",
        "agent_summary",
        "agent_confidence",
        "snippet",
        "call_chain",
        "auth_bypass_summary",
        "exploit_hypothesis",
        "review_status",
        "review_reason",
        "review_location",
        "false_positive",
        "suppressed",
        "review_evidence",
        "evidence_refs",
    }
)
"""Attribute keys owned by the LLM review layer.

A deterministic re-scan refreshes the facts it owns but must never erase a
review verdict, a hypothesis, or the evidence trail that explains it.
"""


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
    """Find narrowest CODE_ENDPOINT node(s) whose handler span covers ``start_line..end_line``."""
    matched: list[tuple[int, str, SecurityNode]] = []
    for node in store.list_nodes(project_id=project_id):
        if node.node_type != NodeType.CODE_ENDPOINT:
            continue
        ep_file = str(node.attributes.get("handler_file") or node.attributes.get("file") or "")
        if not ep_file or not _paths_match(ep_file, rel_path):
            continue
        ep_start = _safe_line_int(
            node.attributes.get("handler_start_line") or node.attributes.get("line"),
            default=0,
        )
        ep_end = _safe_line_int(
            node.attributes.get("handler_end_line") or node.attributes.get("end_line"),
            default=ep_start,
        )
        if ep_start <= 0:
            continue
        if _line_ranges_overlap(ep_start, ep_end, start_line, end_line):
            span = max(0, ep_end - ep_start)
            matched.append((span, node.node_id, node))
    if not matched:
        return []
    matched.sort(key=lambda item: (item[0], item[1]))
    min_span = matched[0][0]
    return [node for span, _nid, node in matched if span == min_span]


class RecordCodeFindingTool:
    """Persist an evidence-backed CODE_SINK and optional CALLS link preserving authoritative edges."""

    name = "record_code_finding"
    description = (
        "Persist a verified code defect/exposure finding (CODE_SINK, VULNERABILITY, and optional "
        "endpoint CALLS edge) after verifying file inspection, line range, and node validity. "
        "Only record genuine vulnerabilities or exposures—do NOT record clean/verified guards "
        "with no bypass found; summarize verified guards in your final answer or use "
        "review_ast_finding for existing AST nodes."
    )
    input_schema: dict[str, Any] = {
        "type": "object",
        "properties": {
            "file_path": {"type": "string"},
            "start_line": {"type": "integer"},
            "end_line": {"type": "integer"},
            "vuln_type": {"type": "string"},
            "sink_name": {"type": "string"},
            "summary": {"type": "string"},
            "service": {"type": "string"},
            "endpoint_node_id": {"type": "string"},
            "sink_id": {"type": "string"},
            "confidence": {
                "type": "number",
                "default": 0.85,
                "description": (
                    "Self-assessed confidence score (0.0-1.0) based on the source evidence read so "
                    "far. Use your own judgment on whether a finding is ready for staged persistence."
                ),
            },
            "call_chain": {"type": "array", "items": {"type": "string"}},
            "exploit_hypothesis": {"type": "object"},
            "auth_bypass_summary": {"type": "string"},
            "evidence_refs": {
                "type": "array",
                "items": {"type": "string"},
                "description": (
                    "Source ranges actually read via read_code_context, as 'path:start-end'. "
                    "At least one entry must cover the recorded line range."
                ),
            },
        },
        "required": [
            "file_path",
            "start_line",
            "vuln_type",
            "sink_name",
            "summary",
            "evidence_refs",
        ],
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
        self._store = store
        self._project_id = project_id
        self._roots = _normalize_roots(workspace_root, allowed_roots)
        self._redactor = redactor
        self._session = session
        self._max_file_bytes = max(1, max_file_bytes)
        self._work_ledger = work_ledger
        self._worker_id = worker_id

    def execute(self, args: dict[str, Any]) -> dict[str, Any]:
        candidate, matched_root = _resolve_confined_path(self._roots, str(args["file_path"]))
        if not candidate.is_file():
            raise ToolInputError(
                f"Verified source file does not exist inside workspace: {args['file_path']!r}."
            )

        lines = _read_confined_text(candidate, str(args["file_path"]), self._max_file_bytes).splitlines()
        raw_start = args.get("start_line")
        try:
            start_line = int(raw_start)  # type: ignore[arg-type]
        except (TypeError, ValueError) as exc:
            raise ToolInputError(f"start_line must be an integer, got {raw_start!r}.") from exc
        if start_line < 1 or start_line > len(lines):
            raise ToolInputError(
                f"start_line {start_line} out of range (1..{len(lines)}) for {args['file_path']!r}."
            )
        raw_end = args.get("end_line")
        try:
            end_line = start_line if raw_end is None else int(raw_end)
        except (TypeError, ValueError) as exc:
            raise ToolInputError(f"end_line must be an integer, got {raw_end!r}.") from exc
        if end_line < start_line or end_line > len(lines):
            raise ToolInputError(
                f"end_line {end_line} out of range ({start_line}..{len(lines)}) for {args['file_path']!r}."
            )
        if self._session is not None and not self._session.has_read_range(
            candidate, start_line, end_line
        ):
            canonical_disp = _display_path(candidate, matched_root)
            hint = format_read_ranges_hint(self._session, candidate, canonical_disp)
            raise ToolInputError(
                f"Lines {start_line}-{end_line} of {args['file_path']!r} must be read via "
                f"read_code_context before calling record_code_finding; a search_code hit does "
                f"not count as reading those lines.{hint}"
            )

        vuln_type_raw = str(args["vuln_type"]).strip()
        vuln_type = normalize_vuln_type(vuln_type_raw)
        sink_name = self._redactor.redact_text(str(args["sink_name"]).strip())
        summary = self._redactor.redact_text(str(args["summary"]).strip())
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
            ep_node = self._store.get_node(endpoint_node_id, project_id=self._project_id)
            if ep_node is None:
                raise ToolInputError(
                    f"endpoint_node_id '{endpoint_node_id}' not found in project '{self._project_id}'."
                )
            if ep_node.node_type != NodeType.CODE_ENDPOINT:
                raise ToolInputError(
                    f"endpoint_node_id '{endpoint_node_id}' has type '{ep_node.node_type.value}', "
                    "expected 'code_endpoint'."
                )

        rel_path = _display_path(candidate, matched_root)
        linked_endpoints: list[SecurityNode] = []
        if ep_node is not None:
            linked_endpoints = [ep_node]
        else:
            linked_endpoints = _resolve_enclosing_endpoints(
                self._store, self._project_id, rel_path, start_line, end_line
            )
            if linked_endpoints:
                ep_node = linked_endpoints[0]
                endpoint_node_id = ep_node.node_id

        evidence_refs, ref_evidences = verify_evidence_refs(
            args.get("evidence_refs"),
            roots=self._roots,
            session=self._session,
            max_file_bytes=self._max_file_bytes,
            anchor_path=candidate,
            anchor_display=rel_path,
            anchor_start=start_line,
            anchor_end=end_line,
            tool_name="record_code_finding",
        )
        raw_snippet = "\n".join(lines[start_line - 1 : end_line])
        redacted_snippet = self._redactor.redact_text(raw_snippet)
        service = str(
            args.get("service")
            or (ep_node.attributes.get("service", "") if ep_node is not None else "")
        )

        # Deduplicate against any existing SARIF/AST CODE_SINK whose line range
        # overlaps the audited finding on the same file: an agent finding that
        # re-reports a known sink (with a wider or narrower range) must reuse the
        # existing sink node instead of creating a duplicate chain.
        requested_sink_id = str(args.get("sink_id") or "").strip() or None
        existing_same_loc = next(
            (
                n
                for n in self._store.list_nodes(project_id=self._project_id)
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
        if existing_same_loc is not None and (
            requested_sink_id is None or requested_sink_id == existing_same_loc.node_id
        ):
            sink_id = existing_same_loc.node_id
            base_attrs = dict(existing_same_loc.attributes)
            deduplicated = True
        else:
            finding_key = finding_fingerprint(rel_path, start_line, end_line)
            sink_id = requested_sink_id or sink_node_id(finding_key, vuln_type)
            existing_by_id = self._store.get_node(sink_id, project_id=self._project_id)
            if existing_by_id is not None and existing_by_id.node_type != NodeType.CODE_SINK:
                raise ToolInputError(
                    f"sink_id '{sink_id}' already exists with non-CODE_SINK type "
                    f"'{existing_by_id.node_type.value}' and cannot be overwritten."
                )
            if (
                existing_by_id is not None
                and requested_sink_id is not None
                and str(existing_by_id.attributes.get("file") or "").strip()
                and not _paths_match(str(existing_by_id.attributes.get("file") or ""), rel_path)
            ):
                raise ToolInputError(
                    f"sink_id '{sink_id}' already belongs to file "
                    f"'{existing_by_id.attributes.get('file')}' and cannot be overwritten "
                    f"from '{rel_path}'."
                )
            base_attrs = dict(existing_by_id.attributes) if existing_by_id is not None else {}

        if endpoint_node_id is not None and endpoint_node_id == sink_id:
            raise ToolInputError(
                f"Self-loop CALLS edge from endpoint '{endpoint_node_id}' to itself is not allowed."
            )

        vuln_id = f"vuln:{sink_id}"
        rule_id = str(base_attrs.get("rule_id") or f"agent.code-audit.{vuln_type.lower()}")
        ev = Evidence(
            source="code-audit-agent",
            location=f"{rel_path}:{start_line}-{end_line}",
            summary=summary,
        )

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
            merged_attrs["call_chain"] = [
                self._redactor.redact_text(str(step)) for step in raw_call_chain
            ]
        raw_hyp = args.get("exploit_hypothesis")
        if isinstance(raw_hyp, dict) and raw_hyp:
            merged_attrs["exploit_hypothesis"] = self._redactor.redact_mapping(raw_hyp)
        auth_bypass_summary = str(args.get("auth_bypass_summary") or "").strip()
        if auth_bypass_summary:
            merged_attrs["auth_bypass_summary"] = self._redactor.redact_text(auth_bypass_summary)

        sink_provenance = (
            existing_same_loc.provenance
            if deduplicated and existing_same_loc is not None
            else GraphProvenance.AGENT_ANCHORED
        )
        sink_node = SecurityNode(
            node_id=sink_id,
            node_type=NodeType.CODE_SINK,
            layer=ControlLayer.CODE,
            name=(existing_same_loc.name if deduplicated and existing_same_loc else sink_name),
            attributes=merged_attrs,
            project_id=self._project_id,
            attr_owners={key: "agent" for key in AGENT_OWNED_ATTRIBUTES if key in merged_attrs},
            evidence=(ev, *ref_evidences),
            provenance=sink_provenance,
            review_status=ReviewStatus.CONFIRMED,
        )
        vuln_node = SecurityNode(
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
            project_id=self._project_id,
            evidence=(ev,),
            provenance=sink_provenance,
            review_status=ReviewStatus.CONFIRMED,
        )
        self._store.upsert_node(sink_node)
        self._store.upsert_node(vuln_node)

        vuln_edge = _merge_preserving_authoritative_edge(
            self._store,
            self._project_id,
            SecurityEdge(
                source_id=sink_id,
                target_id=vuln_id,
                relation=RelationType.HAS_VULNERABILITY,
                evidence=(ev,),
                origin=EdgeOrigin.LLM_INFERRED,
                confidence=confidence,
                project_id=self._project_id,
            ),
        )

        final_origin = vuln_edge.origin
        final_confidence = vuln_edge.confidence
        linked_endpoint_ids: list[str] = []
        for target_ep in linked_endpoints:
            if target_ep.node_id == sink_id:
                continue
            calls_edge = _merge_preserving_authoritative_edge(
                self._store,
                self._project_id,
                SecurityEdge(
                    source_id=target_ep.node_id,
                    target_id=sink_id,
                    relation=RelationType.CALLS,
                    evidence=(ev,),
                    origin=EdgeOrigin.LLM_INFERRED,
                    confidence=confidence,
                    project_id=self._project_id,
                ),
            )
            linked_endpoint_ids.append(target_ep.node_id)
            final_origin = calls_edge.origin
            final_confidence = calls_edge.confidence

        result: dict[str, Any] = {
            "sink_id": sink_id,
            "vuln_id": vuln_id,
            "endpoint_node_id": endpoint_node_id,
            **({"linked_endpoint_ids": linked_endpoint_ids} if len(linked_endpoint_ids) > 1 else {}),
            "deduplicated": deduplicated,
            "origin": final_origin.value,
            "confidence": final_confidence,
            "evidence_refs": list(evidence_refs),
            "evidences": [
                {
                    "source": item.source,
                    "location": item.location,
                    "summary": item.summary,
                }
                for item in (ev, *ref_evidences)
            ],
        }
        if linked_endpoint_ids and final_confidence < 0.75:
            result["warning"] = (
                f"CALLS edge confidence {final_confidence:.2f} is below the default deduction "
                "min_confidence (0.75), so this sink will deduce as 'no-route'. Verify the call "
                "path and record confidence >= 0.75 if confirmed."
            )
        if self._work_ledger is not None:
            peer = self._work_ledger.claim("code_finding", sink_id, self._worker_id)
            if peer is not None:
                result["peer_duplicate"] = True
                result["recorded_by"] = peer
                result["coordination_hint"] = (
                    f"Already recorded by peer worker {peer}; move on to your remaining owned targets."
                )
        return result


class ReviewAstFindingTool:
    """Allow CodeAuditAgent to confirm or mark noisy static AST/SARIF sinks as false positives."""

    name = "review_ast_finding"
    description = (
        "Confirm or suppress a static AST/SARIF CODE_SINK after verifying source lines on disk "
        "(marks false positives so Wallbreaker skips noisy candidates)."
    )
    input_schema: dict[str, Any] = {
        "type": "object",
        "properties": {
            "sink_id": {"type": "string"},
            "verdict": {"type": "string", "enum": ["confirmed", "false_positive", "needs_review"]},
            "file_path": {"type": "string"},
            "start_line": {"type": "integer"},
            "reason": {"type": "string"},
            "confidence": {"type": "number"},
            "exploit_hypothesis": {"type": "object"},
            "evidence_refs": {
                "type": "array",
                "items": {"type": "string"},
                "description": (
                    "Source ranges actually read via read_code_context, as 'path:start-end'. "
                    "At least one entry must cover the reviewed line."
                ),
            },
        },
        "required": [
            "sink_id",
            "verdict",
            "file_path",
            "start_line",
            "reason",
            "evidence_refs",
        ],
    }

    _VALID_VERDICTS = frozenset({"confirmed", "false_positive", "needs_review"})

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
        self._store = store
        self._project_id = project_id
        self._roots = _normalize_roots(workspace_root, allowed_roots)
        self._redactor = redactor
        self._session = session
        self._max_file_bytes = max(1, max_file_bytes)
        self._work_ledger = work_ledger
        self._worker_id = worker_id

    def execute(self, args: dict[str, Any]) -> dict[str, Any]:
        sink_id = str(args["sink_id"]).strip()
        sink_node = self._store.get_node(sink_id, project_id=self._project_id)
        if sink_node is None:
            raise ToolInputError(f"CODE_SINK '{sink_id}' not found in project '{self._project_id}'.")
        if sink_node.node_type != NodeType.CODE_SINK:
            raise ToolInputError(
                f"Node '{sink_id}' has type '{sink_node.node_type.value}', expected 'code_sink'."
            )

        verdict = str(args["verdict"]).strip()
        if verdict not in self._VALID_VERDICTS:
            raise ToolInputError(
                f"Invalid review verdict {verdict!r}; must be one of {sorted(self._VALID_VERDICTS)}."
            )

        reason = self._redactor.redact_text(str(args["reason"]).strip())
        if not reason:
            raise ToolInputError("review reason must be non-empty.")

        candidate, matched_root = _resolve_confined_path(self._roots, str(args["file_path"]))
        if not candidate.is_file():
            raise ToolInputError(
                f"Source file does not exist inside workspace: {args['file_path']!r}."
            )

        rel_path = _display_path(candidate, matched_root)
        sink_file = str(sink_node.attributes.get("file") or "").strip()
        if sink_file and not (
            _paths_match(rel_path, sink_file) or _paths_match(str(candidate), sink_file)
        ):
            raise ToolInputError(
                f"file_path {rel_path!r} does not match target CODE_SINK '{sink_id}' file {sink_file!r}."
            )

        lines = _read_confined_text(candidate, str(args["file_path"]), self._max_file_bytes).splitlines()
        raw_start = args.get("start_line")
        try:
            start_line = int(raw_start)  # type: ignore[arg-type]
        except (TypeError, ValueError) as exc:
            raise ToolInputError(f"start_line must be an integer, got {raw_start!r}.") from exc
        if start_line < 1 or start_line > len(lines):
            raise ToolInputError(
                f"start_line {start_line} out of range (1..{len(lines)}) for {args['file_path']!r}."
            )
        if self._session is not None and not self._session.has_read_range(
            candidate, start_line, start_line
        ):
            hint = format_read_ranges_hint(self._session, candidate, rel_path)
            raise ToolInputError(
                f"Line {start_line} of {args['file_path']!r} must be read via read_code_context "
                f"before calling review_ast_finding; a search_code hit does not count as reading "
                f"that line.{hint}"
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
            args.get("evidence_refs"),
            roots=self._roots,
            session=self._session,
            max_file_bytes=self._max_file_bytes,
            anchor_path=candidate,
            anchor_display=rel_path,
            anchor_start=anchor_start,
            anchor_end=anchor_end,
            tool_name="review_ast_finding",
        )
        updated_attrs = dict(sink_node.attributes)
        updated_attrs["review_status"] = verdict
        updated_attrs["review_reason"] = reason
        updated_attrs["review_location"] = f"{rel_path}:{start_line}"
        updated_attrs["false_positive"] = verdict == "false_positive"
        updated_attrs["suppressed"] = verdict == "false_positive"
        updated_attrs["evidence_refs"] = list(evidence_refs)

        raw_hyp = args.get("exploit_hypothesis")
        if verdict == "confirmed" and isinstance(raw_hyp, dict) and raw_hyp:
            updated_attrs["exploit_hypothesis"] = self._redactor.redact_mapping(raw_hyp)

        ev = Evidence(
            source="code-audit-review",
            location=f"{rel_path}:{start_line}",
            summary=f"[{verdict}] {reason}",
        )
        updated_attrs["review_evidence"] = {
            "source": ev.source,
            "location": ev.location,
            "summary": ev.summary,
        }

        node_review_status = (
            ReviewStatus.REFUTED
            if verdict == "false_positive"
            else (
                ReviewStatus.CONFIRMED
                if verdict == "confirmed"
                else ReviewStatus.UNREVIEWED
            )
        )
        new_layered_anchors: list[dict[str, Any]] = list(sink_node.layered_anchors)
        if evidence_refs:
            existing_refs = {str(a.get("ref") or "") for a in new_layered_anchors if isinstance(a, dict)}
            for ref in evidence_refs:
                if ref not in existing_refs:
                    new_layered_anchors.append(
                        {
                            "layer": "code",
                            "kind": "code_quote",
                            "ref": ref,
                            "location": rel_path,
                            "line_start": anchor_start,
                            "line_end": anchor_end,
                        }
                    )
        self._store.upsert_node(
            SecurityNode(
                node_id=sink_node.node_id,
                node_type=sink_node.node_type,
                layer=sink_node.layer,
                name=sink_node.name,
                attributes=updated_attrs,
                project_id=self._project_id,
                attr_owners={
                    key: "agent"
                    for key in AGENT_OWNED_ATTRIBUTES
                    if key in updated_attrs
                },
                evidence=(ev, *ref_evidences),
                provenance=sink_node.provenance,
                review_status=node_review_status,
                layered_anchors=tuple(new_layered_anchors),
            )
        )

        for edge in self._store.outgoing(sink_id, project_id=self._project_id):
            if _edge_relation_name(edge) != RelationType.HAS_VULNERABILITY.value:
                continue
            merged_evidence = (*edge.evidence, ev)
            new_conf = (
                target_conf
                if verdict == "false_positive"
                else (
                    edge.confidence
                    if edge.origin == EdgeOrigin.DETERMINISTIC
                    else max(edge.confidence, target_conf)
                )
            )
            self._store.upsert_edge(
                SecurityEdge(
                    source_id=edge.source_id,
                    target_id=edge.target_id,
                    relation=edge.relation,
                    evidence=merged_evidence,
                    origin=edge.origin,
                    confidence=new_conf,
                    project_id=self._project_id,
                )
            )

        result: dict[str, Any] = {
            "sink_id": sink_id,
            "verdict": verdict,
            "false_positive": verdict == "false_positive",
            "confidence": target_conf,
            "evidence_refs": list(evidence_refs),
            "evidences": [
                {
                    "source": item.source,
                    "location": item.location,
                    "summary": item.summary,
                }
                for item in (ev, *ref_evidences)
            ],
        }
        if self._work_ledger is not None:
            peer = self._work_ledger.claim("ast_review", sink_id, self._worker_id)
            if peer is not None:
                result["peer_duplicate"] = True
                result["recorded_by"] = peer
                result["coordination_hint"] = (
                    f"Already reviewed by peer worker {peer}; move on to your remaining owned targets."
                )
        return result


__all__ = [
    "AGENT_OWNED_ATTRIBUTES",
    "RecordCodeFindingTool",
    "ReviewAstFindingTool",
]
