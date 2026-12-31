"""Unified stateful finding persistence, runtime observation anchoring, and refutation actions."""

from __future__ import annotations

import re
import urllib.parse
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

from wallfacer.graph.topology import wire_stateful_finding_topology
from wallfacer.guardrails import (
    Redactor,
    RegexRedactor,
    ToolInputError,
    canonical_finding_key,
    canonical_finding_key_from_parts,
    is_refuted_finding_node,
    is_refuted_text,
)
from wallfacer.guardrails.confinement import (
    DEFAULT_MAX_FILE_BYTES,
    CodeAuditSessionState,
    normalize_roots,
    verify_code_anchor,
)
from wallfacer.models import (
    ControlLayer,
    Evidence,
    EvidenceGrade,
    GraphProvenance,
    NodeType,
    RelationType,
    ReviewStatus,
    SecurityEdge,
    SecurityNode,
    VulnType,
)
from wallfacer.service.actions.contracts import ActionResult, HttpSessionRunner
from wallfacer.vulns import normalize_vuln_type

_TEMPLATE_SEG_RE = re.compile(r"(\{[^/}]+\}|:[A-Za-z_][A-Za-z0-9_]*|<[^/>]+>)")


def _normalize_http_path(raw: str) -> str:
    text = str(raw or "").strip()
    if "://" in text:
        text = urllib.parse.urlsplit(text).path
    else:
        text = text.split("?", 1)[0].split("#", 1)[0]
    return "/" + text.strip("/") if text.strip("/") else "/"


def _endpoint_path_matches(template_path: str, observed_path: str) -> bool:
    norm_tpl = _normalize_http_path(template_path)
    norm_obs = _normalize_http_path(observed_path)
    if norm_tpl == norm_obs:
        return True
    if not _TEMPLATE_SEG_RE.search(norm_tpl):
        return False
    parts: list[str] = []
    pos = 0
    for match in _TEMPLATE_SEG_RE.finditer(norm_tpl):
        parts.append(re.escape(norm_tpl[pos : match.start()]))
        parts.append(r"[^/]+")
        pos = match.end()
    parts.append(re.escape(norm_tpl[pos:]))
    return re.match("^" + "".join(parts) + "$", norm_obs) is not None


def _match_endpoint_for_observation(
    store: Any,
    project_id: str,
    method: str,
    entry_point: str,
) -> str | None:
    if store is None or not hasattr(store, "list_nodes"):
        return None
    obs_method = str(method or "").strip().upper()
    obs_path = _normalize_http_path(entry_point)
    candidates = sorted(
        (n for n in store.list_nodes(project_id=project_id) if n.node_type == NodeType.CODE_ENDPOINT),
        key=lambda n: n.node_id,
    )
    for ep in candidates:
        ep_methods_raw = ep.attributes.get("methods") or ep.attributes.get("method")
        if ep_methods_raw:
            if isinstance(ep_methods_raw, (list, tuple, set)):
                ep_methods = {str(m).strip().upper() for m in ep_methods_raw if str(m).strip()}
            else:
                ep_methods = {str(ep_methods_raw).strip().upper()}
            if obs_method and ep_methods and obs_method not in ep_methods and "ANY" not in ep_methods and "*" not in ep_methods:
                continue
        ep_path = str(
            ep.attributes.get("path")
            or ep.attributes.get("route")
            or ep.attributes.get("entry_point")
            or ep.name
            or ""
        )
        if ep_path and _endpoint_path_matches(ep_path, obs_path):
            return str(ep.node_id)
    return None


def _resolve_roots(code_roots: Sequence[str | Path] | None) -> tuple[Path, ...]:
    return tuple(normalize_roots(code_roots[0], code_roots)) if code_roots else ()


def action_record_stateful_finding(
    session: HttpSessionRunner,
    args: Mapping[str, Any],
    *,
    store: Any = None,
    project_id: str = "default",
    redactor: Redactor | None = None,
    code_roots: Sequence[str | Path] | None = None,
    code_session: CodeAuditSessionState | None = None,
    max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
) -> ActionResult:
    """Record an evidence-backed multi-step or business-logic finding backed by HttpReceipts."""
    active_redactor: Redactor = redactor if redactor is not None else RegexRedactor()
    roots = _resolve_roots(code_roots)
    title = active_redactor.redact_text(str(args.get("title") or "").strip())
    vuln_raw = str(args.get("vuln_type") or "").strip()
    summary = active_redactor.redact_text(str(args.get("summary") or "").strip())
    raw_rids = args.get("receipt_ids")
    if not title or not vuln_raw or not summary:
        raise ToolInputError("'title', 'vuln_type', and 'summary' must all be non-empty.")
    if not isinstance(raw_rids, list) or not raw_rids:
        raise ToolInputError("'receipt_ids' must be a non-empty list of HttpReceipt IDs.")

    resolver = session.receipt_resolver()
    resolved_receipts: list[Any] = []
    seen_ids: set[str] = set()
    for item in raw_rids:
        rid = str(item or "").strip()
        if not rid:
            raise ToolInputError("receipt_ids cannot contain empty entries.")
        receipt = resolver(rid)
        if receipt is None:
            raise ToolInputError(
                f"Receipt '{rid}' not found in sandbox session store; refusing unverified finding."
            )
        if receipt.receipt_id not in seen_ids:
            seen_ids.add(receipt.receipt_id)
            resolved_receipts.append(receipt)

    raw_quotes = args.get("verbatim_quotes")
    if raw_quotes is not None:
        if not isinstance(raw_quotes, Mapping):
            raise ToolInputError("'verbatim_quotes' must be a dict mapping receipt_id to quote.")
        for q_rid, q_text in raw_quotes.items():
            quote = str(q_text or "")
            receipt = resolver(str(q_rid))
            if receipt is None:
                raise ToolInputError(f"verbatim_quotes references unknown receipt '{q_rid}'.")
            if not quote or quote not in receipt.searchable_response_text():
                raise ToolInputError(
                    f"Verbatim quote mismatch for receipt '{receipt.receipt_id}': "
                    "quote does not appear in the recorded sandbox response."
                )

    raw_code_refs = args.get("evidence_refs")
    canonical_code_refs: tuple[str, ...] = ()
    code_evidences: tuple[Evidence, ...] = ()
    anchored_rel = ""
    anchored_start = 0
    anchored_end = 0
    if raw_code_refs is not None:
        if not roots:
            raise ToolInputError(
                "evidence_refs cannot be verified because no confined code roots are configured."
            )
        canonical_code_refs, code_evidences, anchored_rel, anchored_start, anchored_end = (
            verify_code_anchor(
                raw_code_refs,
                roots=roots,
                session=code_session,
                code_quotes=args.get("code_quotes"),
                max_file_bytes=max_file_bytes,
                tool_name="record_stateful_finding",
            )
        )

    is_anchored = bool(canonical_code_refs)
    raw_verdict = str(args.get("verdict") or "").strip().lower()
    inferred_refuted = is_refuted_text(title, summary)
    is_refuted = raw_verdict == "refuted" or (not raw_verdict and inferred_refuted)
    if is_refuted:
        grade = EvidenceGrade.REFUTED
        review_status = ReviewStatus.REFUTED
    else:
        grade = EvidenceGrade.CODE_ANCHORED if is_anchored else EvidenceGrade.OBSERVED
        review_status = ReviewStatus.CONFIRMED
    canonical_vuln = normalize_vuln_type(vuln_raw)
    primitive = (
        "identity_abuse"
        if canonical_vuln in (VulnType.IDOR.value, VulnType.AUTH_BYPASS.value, VulnType.UNKNOWN.value)
        else ""
    )
    last_rcpt = resolved_receipts[-1]
    entry_point = str(args.get("entry_point") or last_rcpt.url or "/").strip()
    hint_file = str(args.get("file_path") or "").strip()
    raw_line = args.get("start_line")
    hint_line = int(raw_line) if isinstance(raw_line, int) and raw_line > 0 else 0
    rem_title = active_redactor.redact_text(str(args.get("remediation_title") or "").strip())
    rem_patch = active_redactor.redact_text(str(args.get("remediation_patch_preview") or "").strip())

    evidences = [
        Evidence(
            source="sandbox:stateful-session",
            location=f"{rcpt.method} {rcpt.url}",
            summary=f"Step receipt {rcpt.receipt_id} returned HTTP {rcpt.status_code}",
            raw_ref=rcpt.raw_ref,
        )
        for rcpt in resolved_receipts
    ]
    evidences.extend(code_evidences)

    node_type = NodeType.CODE_SINK if is_anchored else NodeType.RUNTIME_OBSERVATION
    node_id = (
        f"sink:stateful:{last_rcpt.receipt_id}"
        if is_anchored
        else f"obs:stateful:{last_rcpt.receipt_id}"
    )
    deduplicated = False
    existing_target: SecurityNode | None = None
    cand_key = canonical_finding_key_from_parts(
        file_path=anchored_rel,
        line=anchored_start,
        vuln_type=canonical_vuln,
        entry_point=entry_point,
        fallback_id=node_id,
    )
    if (
        is_anchored
        and not is_refuted
        and store is not None
        and hasattr(store, "list_nodes")
    ):
        cand_bucket, cand_vuln = cand_key.rsplit(":", 1) if ":" in cand_key else (cand_key, "generic")
        for existing in store.list_nodes(project_id=project_id):
            if existing.node_type != NodeType.CODE_SINK or is_refuted_finding_node(existing):
                continue
            ekey = canonical_finding_key(existing)
            if ekey == cand_key:
                existing_target = existing
                break
            if ":" in ekey and not ekey.startswith("entry:"):
                ebucket, evuln = ekey.rsplit(":", 1)
                if ebucket == cand_bucket and (cand_vuln == "generic" or evuln == "generic"):
                    existing_target = existing
                    break
        if existing_target is not None:
            node_id = existing_target.node_id
            deduplicated = True

    matched_endpoint: str | None = None
    mutated = False
    if store is not None and hasattr(store, "upsert_node"):
        base_attrs = dict(existing_target.attributes or {}) if existing_target is not None else {}
        existing_receipts = base_attrs.get("receipt_ids")
        merged_receipts: list[str] = []
        for rid in (
            *(existing_receipts if isinstance(existing_receipts, (list, tuple)) else ()),
            *(r.receipt_id for r in resolved_receipts),
        ):
            s = str(rid or "").strip()
            if s and s not in merged_receipts:
                merged_receipts.append(s)
        existing_refs = base_attrs.get("evidence_refs")
        merged_refs: list[str] = []
        for ref in (
            *(existing_refs if isinstance(existing_refs, (list, tuple)) else ()),
            *canonical_code_refs,
        ):
            s = str(ref or "").strip()
            if s and s not in merged_refs:
                merged_refs.append(s)
        base_vuln = str(base_attrs.get("vuln_type") or "")
        merged_vuln = canonical_vuln if base_vuln.lower() in ("", "unknown", "generic") else base_vuln
        merged_file = str(base_attrs.get("file") or anchored_rel) if is_anchored else anchored_rel
        merged_line = int(base_attrs.get("line") or anchored_start) if is_anchored else anchored_start
        merged_key = canonical_finding_key_from_parts(
            file_path=merged_file, line=merged_line, vuln_type=merged_vuln,
            entry_point=entry_point, fallback_id=node_id,
        )
        attrs: dict[str, Any] = {
            **base_attrs,
            "vuln_type": merged_vuln,
            "vuln_type_raw": vuln_raw if not base_attrs.get("vuln_type_raw") else base_attrs["vuln_type_raw"],
            "summary": summary,
            "entry_point": entry_point,
            "method": str(getattr(last_rcpt, "method", "") or "").upper(),
            "receipt_ids": merged_receipts,
            "verified_by_stateful_session": True,
            "evidence_grade": grade.value,
            "canonical_key": merged_key,
            "evidence_tier": "refuted" if is_refuted else "runtime_proven",
            "calibrated_confidence": 0.0 if is_refuted else 0.95,
        }
        if primitive:
            attrs["primitive_type"] = primitive
        if is_anchored:
            attrs["evidence_refs"] = merged_refs
            attrs["file"] = base_attrs.get("file") or anchored_rel
            attrs["line"] = base_attrs.get("line") or anchored_start
            attrs["end_line"] = base_attrs.get("end_line") or anchored_end
        else:
            if hint_file:
                attrs["hint_file"] = hint_file
            if hint_line:
                attrs["hint_line"] = hint_line
        if rem_title:
            attrs["remediation_title"] = rem_title
        if rem_patch:
            attrs["remediation_patch_preview"] = rem_patch
        if is_anchored:
            matched_endpoint = _match_endpoint_for_observation(
                store, project_id, str(getattr(last_rcpt, "method", "") or ""), entry_point
            )
            if matched_endpoint is not None:
                attrs["endpoint_node_id"] = matched_endpoint
        merged_evidences = (
            (*(existing_target.evidence if existing_target is not None else ()), *evidences)
            if deduplicated
            else tuple(evidences)
        )
        node = SecurityNode(
            node_id=node_id,
            node_type=node_type,
            layer=ControlLayer.CODE,
            name=(existing_target.name if deduplicated and existing_target is not None else title),
            attributes=attrs,
            evidence=merged_evidences,
            project_id=project_id,
            provenance=GraphProvenance.AGENT_ANCHORED,
            review_status=review_status,
        )
        store.upsert_node(node)
        mutated = True
        if is_anchored and matched_endpoint is not None and hasattr(store, "upsert_edge"):
            store.upsert_edge(
                SecurityEdge(
                    source_id=matched_endpoint,
                    target_id=node_id,
                    relation=RelationType.CALLS,
                    confidence=0.95,
                    evidence=code_evidences,
                    project_id=project_id,
                )
            )
        if not is_refuted:
            wiring_info = wire_stateful_finding_topology(store, project_id, node)
            if matched_endpoint is None and wiring_info.get("endpoint_node_id"):
                matched_endpoint = str(wiring_info["endpoint_node_id"])

    out: dict[str, Any] = {
        "recorded": True,
        "deduplicated": deduplicated,
        "node_id": node_id,
        "node_type": node_type.value,
        "evidence_grade": grade.value,
        "evidence_tier": "refuted" if is_refuted else "runtime_proven",
        "calibrated_confidence": 0.0 if is_refuted else 0.95,
        "title": title,
        "vuln_type": canonical_vuln,
        "vuln_type_raw": vuln_raw,
        "primitive_type": primitive or "code_exec",
        "verified_receipt_ids": [r.receipt_id for r in resolved_receipts],
        "evidence_count": len(evidences),
        "remediation_title": rem_title,
    }
    if is_anchored:
        out["evidence_refs"] = list(canonical_code_refs)
        out["endpoint_node_id"] = matched_endpoint
        out["endpoint_unresolved"] = matched_endpoint is None
    else:
        if matched_endpoint is not None:
            out["endpoint_node_id"] = matched_endpoint
        out["next_action"] = "anchor_runtime_observation"
    return ActionResult(
        data=out,
        state_hint={
            "epistemic_status": "verified" if is_anchored else "configured",
            "next_tool": "wallfacer_closure" if is_anchored else "wallfacer_graph_write",
        },
        mutated_graph=mutated,
    )


def action_anchor_runtime_observation(
    args: Mapping[str, Any],
    *,
    store: Any = None,
    project_id: str = "default",
    redactor: Redactor | None = None,
    code_roots: Sequence[str | Path] | None = None,
    code_session: CodeAuditSessionState | None = None,
    max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
) -> ActionResult:
    """Promote an ``observed`` runtime observation to a ``code_anchored`` ``CODE_SINK``."""
    if store is None or not hasattr(store, "get_node"):
        raise ToolInputError("anchor_runtime_observation requires an active graph store.")
    active_redactor: Redactor = redactor if redactor is not None else RegexRedactor()
    roots = _resolve_roots(code_roots)
    obs_id = str(args.get("observation_id") or "").strip()
    if not obs_id:
        raise ToolInputError("'observation_id' must be non-empty.")
    obs_node = store.get_node(obs_id, project_id=project_id)
    if obs_node is None or obs_node.node_type != NodeType.RUNTIME_OBSERVATION:
        raise ToolInputError(f"Runtime observation '{obs_id}' not found in project '{project_id}'.")
    if obs_node.attributes.get("evidence_grade") == EvidenceGrade.REFUTED.value:
        raise ToolInputError(f"Runtime observation '{obs_id}' has been refuted and cannot be anchored.")
    if not roots:
        raise ToolInputError(
            "anchor_runtime_observation requires confined code roots to verify evidence_refs."
        )

    canonical_refs, code_evidences, primary_rel, primary_start, primary_end = verify_code_anchor(
        args.get("evidence_refs"),
        roots=roots,
        session=code_session,
        code_quotes=args.get("code_quotes"),
        max_file_bytes=max_file_bytes,
        tool_name="anchor_runtime_observation",
    )

    explicit_ep = str(args.get("endpoint_node_id") or "").strip()
    matched_endpoint: str | None = None
    if explicit_ep:
        ep_node = store.get_node(explicit_ep, project_id=project_id)
        if ep_node is None or ep_node.node_type != NodeType.CODE_ENDPOINT:
            raise ToolInputError(
                f"endpoint_node_id '{explicit_ep}' does not refer to a CODE_ENDPOINT."
            )
        matched_endpoint = ep_node.node_id
    else:
        matched_endpoint = _match_endpoint_for_observation(
            store,
            project_id,
            str(obs_node.attributes.get("method") or ""),
            str(obs_node.attributes.get("entry_point") or ""),
        )

    suffix = obs_id[len("obs:stateful:") :] if obs_id.startswith("obs:stateful:") else obs_id
    sink_id = f"sink:stateful:{suffix}"
    rationale = active_redactor.redact_text(str(args.get("rationale") or "").strip())
    rem_title = active_redactor.redact_text(
        str(args.get("remediation_title") or obs_node.attributes.get("remediation_title") or "").strip()
    )
    rem_patch = active_redactor.redact_text(
        str(args.get("remediation_patch_preview") or obs_node.attributes.get("remediation_patch_preview") or "").strip()
    )

    sink_attrs = dict(obs_node.attributes)
    sink_attrs.pop("hint_file", None)
    sink_attrs.pop("hint_line", None)
    sink_attrs["evidence_grade"] = EvidenceGrade.CODE_ANCHORED.value
    sink_attrs["evidence_refs"] = list(canonical_refs)
    sink_attrs["file"] = primary_rel
    sink_attrs["line"] = primary_start
    sink_attrs["end_line"] = primary_end
    sink_attrs["observation_id"] = obs_id
    if matched_endpoint is not None:
        sink_attrs["endpoint_node_id"] = matched_endpoint
    if rationale:
        sink_attrs["anchor_rationale"] = rationale
    if rem_title:
        sink_attrs["remediation_title"] = rem_title
    if rem_patch:
        sink_attrs["remediation_patch_preview"] = rem_patch

    sink_node = SecurityNode(
        node_id=sink_id,
        node_type=NodeType.CODE_SINK,
        layer=ControlLayer.CODE,
        name=obs_node.name,
        attributes=sink_attrs,
        evidence=tuple(obs_node.evidence) + code_evidences,
        project_id=project_id,
        provenance=GraphProvenance.AGENT_ANCHORED,
        review_status=ReviewStatus.CONFIRMED,
    )
    store.upsert_node(sink_node)

    updated_obs_attrs = dict(obs_node.attributes)
    updated_obs_attrs["evidence_grade"] = EvidenceGrade.CODE_ANCHORED.value
    updated_obs_attrs["promoted_node_id"] = sink_id
    updated_obs_attrs["evidence_refs"] = list(canonical_refs)
    store.upsert_node(
        SecurityNode(
            node_id=obs_node.node_id,
            node_type=NodeType.RUNTIME_OBSERVATION,
            layer=obs_node.layer,
            name=obs_node.name,
            attributes=updated_obs_attrs,
            evidence=tuple(obs_node.evidence) + code_evidences,
            project_id=project_id,
            provenance=GraphProvenance.AGENT_ANCHORED,
            review_status=ReviewStatus.CONFIRMED,
        )
    )

    created_edges: list[dict[str, str]] = []
    if hasattr(store, "upsert_edge"):
        store.upsert_edge(
            SecurityEdge(
                source_id=obs_id,
                target_id=sink_id,
                relation=RelationType.OBSERVED_AS,
                confidence=1.0,
                evidence=code_evidences,
                project_id=project_id,
            )
        )
        created_edges.append(
            {"source_id": obs_id, "target_id": sink_id, "relation": RelationType.OBSERVED_AS.value}
        )
        if matched_endpoint is not None:
            store.upsert_edge(
                SecurityEdge(
                    source_id=matched_endpoint,
                    target_id=sink_id,
                    relation=RelationType.CALLS,
                    confidence=0.9,
                    evidence=code_evidences,
                    project_id=project_id,
                )
            )
            created_edges.append(
                {
                    "source_id": matched_endpoint,
                    "target_id": sink_id,
                    "relation": RelationType.CALLS.value,
                }
            )
    wiring_info = wire_stateful_finding_topology(store, project_id, sink_node)
    if matched_endpoint is None and wiring_info.get("endpoint_node_id"):
        matched_endpoint = str(wiring_info["endpoint_node_id"])
    for edge_info in wiring_info.get("created_edges") or ():
        if edge_info not in created_edges:
            created_edges.append(edge_info)

    return ActionResult(
        data={
            "anchored": True,
            "observation_id": obs_id,
            "sink_node_id": sink_id,
            "evidence_grade": EvidenceGrade.CODE_ANCHORED.value,
            "evidence_refs": list(canonical_refs),
            "file": primary_rel,
            "line": primary_start,
            "endpoint_node_id": matched_endpoint,
            "endpoint_unresolved": matched_endpoint is None,
            "created_edges": created_edges,
        },
        state_hint={"epistemic_status": "verified", "next_tool": "wallfacer_closure"},
        mutated_graph=True,
    )


def action_refute_runtime_observation(
    session: HttpSessionRunner | None,
    args: Mapping[str, Any],
    *,
    store: Any = None,
    project_id: str = "default",
    redactor: Redactor | None = None,
    code_roots: Sequence[str | Path] | None = None,
    code_session: CodeAuditSessionState | None = None,
    max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
) -> ActionResult:
    """Mark an ``observed`` runtime observation as ``refuted`` with verifiable evidence."""
    if store is None or not hasattr(store, "get_node"):
        raise ToolInputError("refute_runtime_observation requires an active graph store.")
    active_redactor: Redactor = redactor if redactor is not None else RegexRedactor()
    roots = _resolve_roots(code_roots)
    obs_id = str(args.get("observation_id") or "").strip()
    rationale = active_redactor.redact_text(str(args.get("rationale") or "").strip())
    if not obs_id or not rationale:
        raise ToolInputError("'observation_id' and 'rationale' must both be non-empty.")
    obs_node = store.get_node(obs_id, project_id=project_id)
    if obs_node is None or obs_node.node_type != NodeType.RUNTIME_OBSERVATION:
        raise ToolInputError(f"Runtime observation '{obs_id}' not found in project '{project_id}'.")

    extra_evidences: list[Evidence] = []
    raw_refs = args.get("evidence_refs")
    if raw_refs:
        if not roots:
            raise ToolInputError("evidence_refs cannot be verified without confined code roots.")
        _refs, code_ev, *_ = verify_code_anchor(
            raw_refs,
            roots=roots,
            session=code_session,
            code_quotes=args.get("code_quotes"),
            max_file_bytes=max_file_bytes,
            tool_name="refute_runtime_observation",
        )
        extra_evidences.extend(code_ev)

    raw_rids = args.get("receipt_ids")
    if raw_rids:
        if session is None:
            raise ToolInputError("receipt_ids cannot be verified without an active HTTP session.")
        resolver = session.receipt_resolver()
        for item in raw_rids:
            rid = str(item or "").strip()
            rcpt = resolver(rid)
            if rcpt is None:
                raise ToolInputError(f"Receipt '{rid}' not found in sandbox session store.")
            extra_evidences.append(
                Evidence(
                    source="sandbox:stateful-refutation",
                    location=f"{rcpt.method} {rcpt.url}",
                    summary=f"Refutation receipt {rcpt.receipt_id} returned HTTP {rcpt.status_code}",
                    raw_ref=rcpt.raw_ref,
                )
            )

    if not extra_evidences:
        raise ToolInputError(
            "refute_runtime_observation requires verifiable evidence (evidence_refs or receipt_ids)."
        )

    updated_attrs = dict(obs_node.attributes)
    updated_attrs["evidence_grade"] = EvidenceGrade.REFUTED.value
    updated_attrs["review_status"] = "suppressed"
    updated_attrs["suppressed"] = True
    updated_attrs["refutation_rationale"] = rationale

    updated = SecurityNode(
        node_id=obs_node.node_id,
        node_type=NodeType.RUNTIME_OBSERVATION,
        layer=obs_node.layer,
        name=obs_node.name,
        attributes=updated_attrs,
        evidence=tuple(obs_node.evidence) + tuple(extra_evidences),
        project_id=project_id,
        provenance=GraphProvenance.AGENT_ANCHORED,
        review_status=ReviewStatus.REFUTED,
    )
    store.upsert_node(updated)
    return ActionResult(
        data={
            "refuted": True,
            "observation_id": obs_id,
            "evidence_grade": EvidenceGrade.REFUTED.value,
            "evidence_count": len(updated.evidence),
        },
        state_hint={"epistemic_status": "verified", "next_tool": "wallfacer_orient"},
        mutated_graph=True,
    )


__all__ = [
    "_endpoint_path_matches",
    "_match_endpoint_for_observation",
    "_normalize_http_path",
    "action_anchor_runtime_observation",
    "action_record_stateful_finding",
    "action_refute_runtime_observation",
]
