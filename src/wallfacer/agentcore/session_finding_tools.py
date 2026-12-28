"""Receipt-backed stateful finding persistence and runtime observation anchoring tools."""

from __future__ import annotations

import re
import urllib.parse
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

from wallfacer.agentcore import AgentTool, Redactor, RegexRedactor, ToolInputError
from wallfacer.agentcore.session_http_tools import HttpSessionRunner
from wallfacer.agentcore.topology import wire_stateful_finding_topology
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
from wallfacer.vulns import normalize_vuln_type

_TEMPLATE_SEG_RE = re.compile(r"(\{[^/}]+\}|:[A-Za-z_][A-Za-z0-9_]*|<[^/>]+>)")


def _normalize_http_path(raw: str) -> str:
    text = str(raw or "").strip()
    if "://" in text:
        text = urllib.parse.urlsplit(text).path
    else:
        text = text.split("?", 1)[0].split("#", 1)[0]
    cleaned = "/" + text.strip("/") if text.strip("/") else "/"
    return cleaned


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
    pattern = "^" + "".join(parts) + "$"
    return re.match(pattern, norm_obs) is not None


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
        (
            n
            for n in store.list_nodes(project_id=project_id)
            if n.node_type == NodeType.CODE_ENDPOINT
        ),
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


class RecordStatefulFindingTool(AgentTool):
    """Record an open-ended multi-step / business-logic finding backed by real HttpReceipts."""

    name = "record_stateful_finding"
    description = (
        "Record an evidence-backed multi-step or business-logic finding verified inside the "
        "interactive sandbox session. Mechanically validates that every cited receipt_id was "
        "actually produced by the session and that any verbatim_quotes appear in the real "
        "HTTP receipt corpus (zero hallucinated findings)."
    )
    input_schema: dict[str, Any] = {
        "type": "object",
        "properties": {
            "title": {"type": "string", "description": "Concise finding title"},
            "vuln_type": {
                "type": "string",
                "description": (
                    "Vulnerability class or open-ended business-logic label "
                    "(e.g. 'workflow_bypass', 'business_logic', 'IDOR', 'mass_assignment')"
                ),
            },
            "summary": {"type": "string", "description": "Root cause and impact summary"},
            "receipt_ids": {
                "type": "array",
                "items": {"type": "string"},
                "description": "Ordered list of HttpReceipt IDs (or receipt:<id>) proving the chain",
            },
            "verbatim_quotes": {
                "type": "object",
                "additionalProperties": {"type": "string"},
                "description": "Optional map of receipt_id -> exact substring expected in that receipt",
            },
            "entry_point": {"type": "string", "description": "Primary HTTP entry path"},
            "file_path": {"type": "string", "description": "Optional hint source file path (does not promote without evidence_refs)"},
            "start_line": {"type": "integer", "description": "Optional hint source start line"},
            "evidence_refs": {
                "type": "array",
                "items": {"type": "string"},
                "description": "Optional machine-checked source refs ('path:start-end') to immediately grade as code_anchored",
            },
            "code_quotes": {
                "type": "object",
                "additionalProperties": {"type": "string"},
                "description": (
                    "Optional verbatim code snippet per evidence_ref. OMIT when you have already "
                    "read those exact lines via read_code_context in this session (required only "
                    "when no code-read session is active, e.g. stateless MCP)."
                ),
            },
            "remediation_title": {"type": "string", "description": "Optional code-grounded fix title"},
            "remediation_patch_preview": {
                "type": "string",
                "description": "Optional minimal code patch preview",
            },
            "verdict": {
                "type": "string",
                "enum": ["confirmed", "refuted"],
                "default": "confirmed",
                "description": (
                    "Use 'refuted' when recording a runtime refutation or correction note "
                    "(e.g. confirming an authorization guard holds or superseding a false claim) "
                    "so it does not pollute confirmed findings."
                ),
            },
        },
        "required": ["title", "vuln_type", "summary", "receipt_ids"],
    }

    def __init__(
        self,
        session: HttpSessionRunner,
        *,
        store: Any = None,
        project_id: str = "default",
        redactor: Redactor | None = None,
        code_roots: Sequence[str | Path] | None = None,
        code_session: CodeAuditSessionState | None = None,
        max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
    ) -> None:
        self._session = session
        self._store = store
        self._project_id = project_id
        self._redactor: Redactor = redactor if redactor is not None else RegexRedactor()
        self._code_roots: tuple[Path, ...] = (
            tuple(normalize_roots(code_roots[0], code_roots)) if code_roots else ()
        )
        self._code_session = code_session
        self._max_file_bytes = max_file_bytes

    def execute(self, args: dict[str, Any]) -> dict[str, Any]:
        title = self._redactor.redact_text(str(args.get("title") or "").strip())
        vuln_raw = str(args.get("vuln_type") or "").strip()
        summary = self._redactor.redact_text(str(args.get("summary") or "").strip())
        raw_rids = args.get("receipt_ids")
        if not title or not vuln_raw or not summary:
            raise ToolInputError("'title', 'vuln_type', and 'summary' must all be non-empty.")
        if not isinstance(raw_rids, list) or not raw_rids:
            raise ToolInputError("'receipt_ids' must be a non-empty list of HttpReceipt IDs.")

        resolver = self._session.receipt_resolver()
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
                    raise ToolInputError(
                        f"verbatim_quotes references unknown receipt '{q_rid}'."
                    )
                corpus = receipt.searchable_response_text()
                if not quote or quote not in corpus:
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
            if not self._code_roots:
                raise ToolInputError(
                    "evidence_refs cannot be verified because no confined code roots are configured."
                )
            canonical_code_refs, code_evidences, anchored_rel, anchored_start, anchored_end = (
                verify_code_anchor(
                    raw_code_refs,
                    roots=self._code_roots,
                    session=self._code_session,
                    code_quotes=args.get("code_quotes"),
                    max_file_bytes=self._max_file_bytes,
                    tool_name=self.name,
                )
            )

        is_anchored = bool(canonical_code_refs)
        raw_verdict = str(args.get("verdict") or "").strip().lower()
        title_lower = title.lower()
        inferred_refuted = title_lower.startswith(
            ("refuted:", "refuted -", "refuted —", "corrected:", "correction:", "not exploitable:")
        )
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
        rem_title = self._redactor.redact_text(str(args.get("remediation_title") or "").strip())
        rem_patch = self._redactor.redact_text(
            str(args.get("remediation_patch_preview") or "").strip()
        )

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
        matched_endpoint: str | None = None
        if self._store is not None and hasattr(self._store, "upsert_node"):
            attrs: dict[str, Any] = {
                "vuln_type": canonical_vuln,
                "vuln_type_raw": vuln_raw,
                "summary": summary,
                "entry_point": entry_point,
                "method": str(getattr(last_rcpt, "method", "") or "").upper(),
                "receipt_ids": [r.receipt_id for r in resolved_receipts],
                "verified_by_stateful_session": True,
                "evidence_grade": grade.value,
            }
            if primitive:
                attrs["primitive_type"] = primitive
            if is_anchored:
                attrs["evidence_refs"] = list(canonical_code_refs)
                attrs["file"] = anchored_rel
                attrs["line"] = anchored_start
                attrs["end_line"] = anchored_end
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
                    self._store,
                    self._project_id,
                    str(getattr(last_rcpt, "method", "") or ""),
                    entry_point,
                )
                if matched_endpoint is not None:
                    attrs["endpoint_node_id"] = matched_endpoint
            node = SecurityNode(
                node_id=node_id,
                node_type=node_type,
                layer=ControlLayer.CODE,
                name=title,
                attributes=attrs,
                evidence=tuple(evidences),
                project_id=self._project_id,
                provenance=GraphProvenance.AGENT_ANCHORED,
                review_status=review_status,
            )
            self._store.upsert_node(node)
            if is_anchored and matched_endpoint is not None and hasattr(self._store, "upsert_edge"):
                self._store.upsert_edge(
                    SecurityEdge(
                        source_id=matched_endpoint,
                        target_id=node_id,
                        relation=RelationType.CALLS,
                        confidence=0.9,
                        evidence=code_evidences,
                        project_id=self._project_id,
                    )
                )
            wiring_info: dict[str, Any] = {}
            if not is_refuted:
                wiring_info = wire_stateful_finding_topology(
                    self._store, self._project_id, node
                )
                if matched_endpoint is None and wiring_info.get("endpoint_node_id"):
                    matched_endpoint = str(wiring_info["endpoint_node_id"])

        out: dict[str, Any] = {
            "recorded": True,
            "node_id": node_id,
            "node_type": node_type.value,
            "evidence_grade": grade.value,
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
        return out


class AnchorRuntimeObservationTool(AgentTool):
    """Promote an ``observed`` runtime observation to a ``code_anchored`` ``CODE_SINK``."""

    name = "anchor_runtime_observation"
    description = (
        "Bind an observed runtime finding (obs:stateful:...) to verified source-code lines "
        "(evidence_refs + code_quotes when no read session is active), promoting it to a "
        "code_anchored CODE_SINK linked via OBSERVED_AS and CALLS."
    )
    input_schema: dict[str, Any] = {
        "type": "object",
        "properties": {
            "observation_id": {
                "type": "string",
                "description": "Node ID of the RUNTIME_OBSERVATION to anchor (e.g. obs:stateful:<id>)",
            },
            "evidence_refs": {
                "type": "array",
                "items": {"type": "string"},
                "description": "Verified source-code line references ('path:start-end')",
            },
            "code_quotes": {
                "type": "object",
                "additionalProperties": {"type": "string"},
                "description": (
                    "Optional verbatim code snippet per evidence_ref. OMIT when you have already "
                    "read those exact lines via read_code_context in this session (required only "
                    "when no code-read session is active, e.g. stateless MCP)."
                ),
            },
            "rationale": {
                "type": "string",
                "description": "Explanation of how the referenced code causes the observed behavior",
            },
            "endpoint_node_id": {
                "type": "string",
                "description": "Optional explicit CODE_ENDPOINT node_id to link via CALLS",
            },
            "remediation_title": {"type": "string"},
            "remediation_patch_preview": {"type": "string"},
        },
        "required": ["observation_id", "evidence_refs"],
    }

    def __init__(
        self,
        *,
        store: Any = None,
        project_id: str = "default",
        redactor: Redactor | None = None,
        code_roots: Sequence[str | Path] | None = None,
        code_session: CodeAuditSessionState | None = None,
        max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
    ) -> None:
        self._store = store
        self._project_id = project_id
        self._redactor: Redactor = redactor if redactor is not None else RegexRedactor()
        self._code_roots: tuple[Path, ...] = (
            tuple(normalize_roots(code_roots[0], code_roots)) if code_roots else ()
        )
        self._code_session = code_session
        self._max_file_bytes = max_file_bytes

    def execute(self, args: dict[str, Any]) -> dict[str, Any]:
        if self._store is None or not hasattr(self._store, "get_node"):
            raise ToolInputError("anchor_runtime_observation requires an active graph store.")
        obs_id = str(args.get("observation_id") or "").strip()
        if not obs_id:
            raise ToolInputError("'observation_id' must be non-empty.")
        obs_node = self._store.get_node(obs_id, project_id=self._project_id)
        if obs_node is None or obs_node.node_type != NodeType.RUNTIME_OBSERVATION:
            raise ToolInputError(
                f"Runtime observation '{obs_id}' not found in project '{self._project_id}'."
            )
        if obs_node.attributes.get("evidence_grade") == EvidenceGrade.REFUTED.value:
            raise ToolInputError(
                f"Runtime observation '{obs_id}' has been refuted and cannot be anchored."
            )
        if not self._code_roots:
            raise ToolInputError(
                "anchor_runtime_observation requires confined code roots to verify evidence_refs."
            )

        canonical_refs, code_evidences, primary_rel, primary_start, primary_end = (
            verify_code_anchor(
                args.get("evidence_refs"),
                roots=self._code_roots,
                session=self._code_session,
                code_quotes=args.get("code_quotes"),
                max_file_bytes=self._max_file_bytes,
                tool_name=self.name,
            )
        )

        explicit_ep = str(args.get("endpoint_node_id") or "").strip()
        matched_endpoint: str | None = None
        if explicit_ep:
            ep_node = self._store.get_node(explicit_ep, project_id=self._project_id)
            if ep_node is None or ep_node.node_type != NodeType.CODE_ENDPOINT:
                raise ToolInputError(
                    f"endpoint_node_id '{explicit_ep}' does not refer to a CODE_ENDPOINT."
                )
            matched_endpoint = ep_node.node_id
        else:
            matched_endpoint = _match_endpoint_for_observation(
                self._store,
                self._project_id,
                str(obs_node.attributes.get("method") or ""),
                str(obs_node.attributes.get("entry_point") or ""),
            )

        suffix = obs_id[len("obs:stateful:") :] if obs_id.startswith("obs:stateful:") else obs_id
        sink_id = f"sink:stateful:{suffix}"
        rationale = self._redactor.redact_text(str(args.get("rationale") or "").strip())
        rem_title = self._redactor.redact_text(
            str(args.get("remediation_title") or obs_node.attributes.get("remediation_title") or "").strip()
        )
        rem_patch = self._redactor.redact_text(
            str(
                args.get("remediation_patch_preview")
                or obs_node.attributes.get("remediation_patch_preview")
                or ""
            ).strip()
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
            project_id=self._project_id,
            provenance=GraphProvenance.AGENT_ANCHORED,
            review_status=ReviewStatus.CONFIRMED,
        )
        self._store.upsert_node(sink_node)

        updated_obs_attrs = dict(obs_node.attributes)
        updated_obs_attrs["evidence_grade"] = EvidenceGrade.CODE_ANCHORED.value
        updated_obs_attrs["promoted_node_id"] = sink_id
        updated_obs_attrs["evidence_refs"] = list(canonical_refs)
        updated_obs = SecurityNode(
            node_id=obs_node.node_id,
            node_type=NodeType.RUNTIME_OBSERVATION,
            layer=obs_node.layer,
            name=obs_node.name,
            attributes=updated_obs_attrs,
            evidence=tuple(obs_node.evidence) + code_evidences,
            project_id=self._project_id,
            provenance=GraphProvenance.AGENT_ANCHORED,
            review_status=ReviewStatus.CONFIRMED,
        )
        self._store.upsert_node(updated_obs)

        created_edges: list[dict[str, str]] = []
        if hasattr(self._store, "upsert_edge"):
            self._store.upsert_edge(
                SecurityEdge(
                    source_id=obs_id,
                    target_id=sink_id,
                    relation=RelationType.OBSERVED_AS,
                    confidence=1.0,
                    evidence=code_evidences,
                    project_id=self._project_id,
                )
            )
            created_edges.append(
                {"source_id": obs_id, "target_id": sink_id, "relation": RelationType.OBSERVED_AS.value}
            )
            if matched_endpoint is not None:
                self._store.upsert_edge(
                    SecurityEdge(
                        source_id=matched_endpoint,
                        target_id=sink_id,
                        relation=RelationType.CALLS,
                        confidence=0.9,
                        evidence=code_evidences,
                        project_id=self._project_id,
                    )
                )
                created_edges.append(
                    {
                        "source_id": matched_endpoint,
                        "target_id": sink_id,
                        "relation": RelationType.CALLS.value,
                    }
                )
        wiring_info = wire_stateful_finding_topology(self._store, self._project_id, sink_node)
        if matched_endpoint is None and wiring_info.get("endpoint_node_id"):
            matched_endpoint = str(wiring_info["endpoint_node_id"])
        for edge_info in wiring_info.get("created_edges") or ():
            if edge_info not in created_edges:
                created_edges.append(edge_info)

        return {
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
        }



__all__ = [
    "AnchorRuntimeObservationTool",
    "RecordStatefulFindingTool",
    "_endpoint_path_matches",
    "_match_endpoint_for_observation",
    "_normalize_http_path",
]
