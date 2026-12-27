"""Graph query, WAF inspection, and sandbox replay/verdict tools."""

from __future__ import annotations

import json
from collections.abc import Callable
from typing import TYPE_CHECKING, Any

from wallfacer.agentcore import (
    AgentGuardrailError,
    Redactor,
    ToolInputError,
    enforce_epistemic_grading,
    enforce_verdict_evidence,
)
from wallfacer.models import (
    ChainStatus,
    ControlGate,
    ControlLayer,
    EdgeOrigin,
    Evidence,
    GateVerdict,
    KillChainStage,
    NodeType,
    RelationType,
    SecurityEdge,
    VerificationLevel,
)
from wallfacer.vulns import normalize_vuln_type

if TYPE_CHECKING:
    from wallfacer.graph import GraphStore
    from wallfacer.sandbox import CveRuntimeVerifier, VerificationSandbox


def _parse_evidence_items(
    raw_evidences: Any,
    *,
    default_source: str,
    default_location: str,
    redactor: Redactor | None = None,
) -> list[Evidence]:
    """Normalize tool ``evidences`` arguments tolerant of JSON-encoded strings or string lists."""
    if raw_evidences is None:
        return []
    parsed: Any = raw_evidences
    if isinstance(parsed, str):
        stripped = parsed.strip()
        if not stripped:
            return []
        try:
            decoded = json.loads(stripped)
            parsed = decoded if isinstance(decoded, (list, dict)) else [stripped]
        except json.JSONDecodeError:
            parsed = [stripped]
    if isinstance(parsed, dict):
        items: list[Any] = [parsed]
    elif isinstance(parsed, list):
        items = parsed
    else:
        raise TypeError(f"evidences must be a list of objects, got {type(parsed).__name__}")

    def _clean(value: str) -> str:
        return redactor.redact_text(value) if redactor is not None else value

    evidences: list[Evidence] = []
    for item in items:
        if isinstance(item, str):
            text = item.strip()
            if not text:
                continue
            if text.startswith("{"):
                try:
                    decoded_item = json.loads(text)
                    if isinstance(decoded_item, dict):
                        item = decoded_item
                except json.JSONDecodeError:
                    pass
            if isinstance(item, str):
                evidences.append(
                    Evidence(
                        source=_clean(default_source),
                        location=_clean(default_location),
                        summary=_clean(text),
                    )
                )
                continue
        if not isinstance(item, dict):
            raise TypeError(f"evidence item must be an object, got {type(item).__name__}")
        source = str(item.get("source") or default_source).strip() or default_source
        location = str(item.get("location") or default_location).strip() or default_location
        summary_val = (
            item.get("summary")
            or item.get("detail")
            or item.get("description")
            or item.get("quote")
            or item.get("text")
            or item.get("message")
            or item.get("rationale")
            or item.get("evidence")
            or item.get("note")
        )
        if summary_val is None or not str(summary_val).strip():
            raise ValueError(
                "each evidence object must include a non-empty 'summary' string "
                "(e.g. {'source': '...', 'location': '...', 'summary': '...', 'raw_ref': '...'})"
            )
        raw_ref = item.get("raw_ref")
        evidences.append(
            Evidence(
                source=_clean(source),
                location=_clean(location),
                summary=_clean(str(summary_val)),
                raw_ref=str(raw_ref) if raw_ref is not None else None,
            )
        )
    return evidences


def _edge_relation_name(edge: SecurityEdge) -> str:
    return edge.relation.value if isinstance(edge.relation, RelationType) else str(edge.relation)


def _merge_preserving_authoritative_edge(
    store: GraphStore,
    project_id: str,
    candidate: SecurityEdge,
) -> SecurityEdge:
    """Upsert ``candidate`` without overwriting ``DETERMINISTIC`` or ``MANUAL_OVERRIDE`` authority."""
    rel_val = _edge_relation_name(candidate)
    existing = next(
        (
            e
            for e in store.outgoing(candidate.source_id, project_id=project_id)
            if e.target_id == candidate.target_id and _edge_relation_name(e) == rel_val
        ),
        None,
    )
    if existing is None:
        store.upsert_edge(candidate)
        return candidate

    existing_keys = {(ev.source, ev.location, ev.summary) for ev in existing.evidence}
    merged_evidence = list(existing.evidence)
    for ev in candidate.evidence:
        key = (ev.source, ev.location, ev.summary)
        if key not in existing_keys:
            existing_keys.add(key)
            merged_evidence.append(ev)

    preserve_auth = existing.origin in (EdgeOrigin.DETERMINISTIC, EdgeOrigin.MANUAL_OVERRIDE)
    merged = SecurityEdge(
        source_id=candidate.source_id,
        target_id=candidate.target_id,
        relation=candidate.relation,
        evidence=tuple(merged_evidence),
        origin=existing.origin if preserve_auth else candidate.origin,
        confidence=existing.confidence if preserve_auth else max(existing.confidence, candidate.confidence),
        project_id=project_id,
    )
    store.upsert_edge(merged)
    return merged


def _compact_attributes(attrs: dict[str, Any], max_str_chars: int = 200) -> dict[str, Any]:
    compacted: dict[str, Any] = {}
    for k, v in attrs.items():
        if isinstance(v, str) and len(v) > max_str_chars:
            compacted[k] = v[: max_str_chars - 3] + "..."
        else:
            compacted[k] = v
    return compacted


class QueryGraphTool:
    """List security graph nodes filtered by optional node_type, layer, or service."""

    name = "query_graph"
    description = "Query nodes in the project security graph by optional node_type, layer, or service."
    input_schema: dict[str, Any] = {
        "type": "object",
        "properties": {
            "node_type": {"type": "string"},
            "layer": {"type": "string"},
            "service": {"type": "string"},
            "provenance": {
                "type": "string",
                "description": "Optional provenance filter (e.g. 'agent_anchored' or 'collector').",
            },
            "node_id_prefix": {
                "type": "string",
                "description": "Optional node_id prefix filter (e.g. 'sink:stateful:' or 'obs:stateful:').",
            },
            "limit": {"type": "integer"},
        },
    }

    def __init__(self, store: GraphStore, project_id: str, redactor: Redactor) -> None:
        self._store = store
        self._project_id = project_id
        self._redactor = redactor

    def execute(self, args: dict[str, Any]) -> dict[str, Any]:
        node_type = args.get("node_type")
        layer = args.get("layer")
        service = args.get("service")
        provenance = str(args.get("provenance") or "").strip().lower()
        node_id_prefix = str(args.get("node_id_prefix") or "").strip()
        raw_limit = args.get("limit", 50)
        try:
            limit = max(1, min(100, int(raw_limit)))
        except (TypeError, ValueError):
            limit = 50
        matched: list[dict[str, Any]] = []
        total_count = 0
        for node in self._store.list_nodes(project_id=self._project_id):
            if node_type and node.node_type.value != node_type:
                continue
            if layer and node.layer.value != layer:
                continue
            if service and str(node.attributes.get("service", "")) != service:
                continue
            if provenance and node.provenance.value.lower() != provenance:
                continue
            if node_id_prefix and not node.node_id.startswith(node_id_prefix):
                continue
            total_count += 1
            if len(matched) < limit:
                redacted_attrs = self._redactor.redact_mapping(node.attributes)
                matched.append(
                    {
                        "node_id": node.node_id,
                        "node_type": node.node_type.value,
                        "layer": node.layer.value,
                        "provenance": node.provenance.value,
                        "name": node.name,
                        "attributes": _compact_attributes(redacted_attrs),
                    }
                )
        return {
            "total_count": total_count,
            "count": len(matched),
            "truncated": total_count > len(matched),
            "nodes": matched,
        }


class GetBackwardPathsTool:
    """Trace cycle-free entry paths ending at a target node."""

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
        self._store = store
        self._project_id = project_id

    def execute(self, args: dict[str, Any]) -> dict[str, Any]:
        target_id = str(args["target_id"])
        max_depth = int(args.get("max_depth", 8))
        min_conf = float(args.get("min_confidence", 0.75))
        paths = self._store.find_backward_paths(
            target_id=target_id,
            project_id=self._project_id,
            max_depth=max_depth,
            min_confidence=min_conf,
        )
        return {"target_id": target_id, "paths": paths}


class GetBlastRadiusTool:
    """Compute forward downstream reachability from a code anchor or workload."""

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
        self._store = store
        self._project_id = project_id
        self._redactor = redactor

    def execute(self, args: dict[str, Any]) -> dict[str, Any]:
        anchor_id = str(args["anchor_id"])
        max_depth = int(args.get("max_depth", 8))
        min_conf = float(args.get("min_confidence", 0.75))
        nodes = self._store.find_blast_radius(
            anchor_id=anchor_id,
            project_id=self._project_id,
            max_depth=max_depth,
            min_confidence=min_conf,
        )
        return {
            "anchor_id": anchor_id,
            "reachable": [
                {
                    "node_id": n.node_id,
                    "node_type": n.node_type.value,
                    "layer": n.layer.value,
                    "attributes": self._redactor.redact_mapping(n.attributes),
                }
                for n in nodes
            ],
        }


class InspectWafRulesTool:
    """Inspect WAF policy mode and child SecRule expressions in the security graph."""

    name = "inspect_waf_rules"
    description = "Inspect WAF policies and attached WAF rules in the security graph."
    input_schema: dict[str, Any] = {
        "type": "object",
        "properties": {
            "policy_id": {"type": "string"},
            "limit": {"type": "integer"},
        },
    }

    def __init__(self, store: GraphStore, project_id: str, redactor: Redactor) -> None:
        self._store = store
        self._project_id = project_id
        self._redactor = redactor

    def execute(self, args: dict[str, Any]) -> dict[str, Any]:
        policy_filter = args.get("policy_id")
        raw_limit = args.get("limit", 25)
        try:
            limit = max(1, min(100, int(raw_limit)))
        except (TypeError, ValueError):
            limit = 25
        policies: list[dict[str, Any]] = []
        for node in self._store.list_nodes(project_id=self._project_id):
            if node.node_type != NodeType.WAF_POLICY:
                continue
            if policy_filter and node.node_id != policy_filter:
                continue
            rules: list[dict[str, Any]] = []
            total_rules = 0
            for edge in self._store.outgoing(node.node_id, project_id=self._project_id):
                if _edge_relation_name(edge) != RelationType.HAS_RULE.value:
                    continue
                rule_node = self._store.get_node(edge.target_id, project_id=self._project_id)
                if rule_node is not None:
                    total_rules += 1
                    if len(rules) < limit:
                        redacted_rule_attrs = self._redactor.redact_mapping(rule_node.attributes)
                        rules.append(
                            {
                                "node_id": rule_node.node_id,
                                "name": rule_node.name,
                                "attributes": _compact_attributes(redacted_rule_attrs),
                            }
                        )
            policies.append(
                {
                    "policy_id": node.node_id,
                    "mode": node.attributes.get("mode", "unknown"),
                    "attributes": _compact_attributes(
                        self._redactor.redact_mapping(node.attributes)
                    ),
                    "total_rules_count": total_rules,
                    "truncated": total_rules > len(rules),
                    "rules": rules,
                }
            )
        return {"policies": policies}


class ReplayInSandboxTool:
    """Replay an attack chain inside the isolated verification sandbox."""

    name = "replay_in_sandbox"
    description = "Execute deterministic exploit replay inside the isolated sandbox."
    input_schema: dict[str, Any] = {
        "type": "object",
        "properties": {"chain_id": {"type": "string"}},
        "required": ["chain_id"],
    }

    def __init__(
        self,
        store: GraphStore,
        project_id: str,
        sandbox: VerificationSandbox | None,
        verified_sandbox_gates: dict[tuple[str, str], set[GateVerdict]] | None = None,
    ) -> None:
        self._store = store
        self._project_id = project_id
        self._sandbox = sandbox
        self._verified_sandbox_gates = verified_sandbox_gates

    def execute(self, args: dict[str, Any]) -> dict[str, Any]:
        if self._sandbox is None:
            raise ToolInputError("No VerificationSandbox configured for replay_in_sandbox.")
        chain_id = str(args["chain_id"])
        chain = self._store.get_chain(chain_id, project_id=self._project_id)
        if chain is None:
            raise ToolInputError(f"AttackChain '{chain_id}' not found in project '{self._project_id}'.")
        result = self._sandbox.replay_chain(chain)
        if self._verified_sandbox_gates is not None and result.probe_executed:
            derived = (
                GateVerdict.BLOCKED
                if (result.waf_blocked or not result.sink_triggered)
                else GateVerdict.BYPASSED
            )
            self._verified_sandbox_gates.setdefault((chain.chain_id, result.gate_id), set()).add(
                derived
            )
        payload: dict[str, Any] = {
            "chain_id": result.chain_id,
            "gate_id": result.gate_id,
            "probe_executed": bool(result.probe_executed),
            "waf_blocked": result.waf_blocked,
            "sink_triggered": result.sink_triggered,
            "http_status": result.http_status,
            "matched_rule_ids": list(result.matched_rule_ids),
            "evidences": [
                {
                    "source": ev.source,
                    "location": ev.location,
                    "summary": ev.summary,
                }
                for ev in result.evidences
            ],
        }
        if not result.probe_executed:
            payload["note"] = (
                "No sandbox probe was executed for this chain (missing probe profile or "
                "non-live route). Do NOT call record_gate_verdict with blocked/bypassed on "
                "the WAF gate; leave verdict='unknown' (static_analysis) or verify directly "
                "via sandbox_http_request + record_stateful_finding."
            )
        return payload


class RecordGateVerdictTool:
    """Record or update an evidence-backed ControlGate verdict on a persisted AttackChain."""

    name = "record_gate_verdict"
    description = "Record a ControlGate verdict on an AttackChain after passing evidence guardrails."
    input_schema: dict[str, Any] = {
        "type": "object",
        "properties": {
            "chain_id": {"type": "string"},
            "gate_id": {"type": "string"},
            "layer": {"type": "string", "enum": [e.value for e in ControlLayer]},
            "stage": {"type": "string", "enum": [e.value for e in KillChainStage]},
            "verdict": {"type": "string", "enum": [e.value for e in GateVerdict]},
            "verification_level": {
                "type": "string",
                "enum": [e.value for e in VerificationLevel],
            },
            "description": {"type": "string"},
            "evidences": {
                "type": "array",
                "description": "List of verifiable evidence objects (or concise summary strings).",
                "items": {
                    "type": "object",
                    "properties": {
                        "source": {"type": "string", "description": "Evidence source (e.g. 'live-target-probe', 'code-audit', 'sandbox:stateful-session')"},
                        "location": {"type": "string", "description": "File:line, URL, or gate/node ID"},
                        "summary": {"type": "string", "description": "Required concise factual summary of observed evidence. When raw_ref starts with 'receipt:', you MUST include verbatim quote=\"<exact substring from that receipt>\" inside summary."},
                        "raw_ref": {"type": "string", "description": "Optional verifiable raw_ref such as 'receipt:rcpt-...'. If set to a 'receipt:...' ref, summary MUST include quote=\"<exact substring>\" present in that receipt."},
                    },
                    "required": ["summary"],
                },
            },
            "propagate_to_sibling_chains": {
                "type": "boolean",
                "default": False,
                "description": (
                    "When true, propagate this evidence-verified gate verdict in one batch to "
                    "non-CLOSED sibling chains in the same project that share the exact same "
                    "gate_id and layer. For WAF gates, propagation never broadcasts across a "
                    "global WAF_POLICY and requires the same entry+target root or the same "
                    "entry and normalized vuln_type. Never downgrades existing sandbox_confirmed "
                    "verdicts or stamps unrelated chains."
                ),
            },
            "sibling_chain_ids": {
                "type": "array",
                "items": {"type": "string"},
                "description": (
                    "Optional explicit subset of sibling chain IDs to propagate to (still "
                    "subject to the same shared gate_id/layer/root-cause mechanical check)."
                ),
            },
        },
        "required": ["chain_id", "gate_id", "layer", "stage", "verdict", "description", "evidences"],
    }

    def __init__(
        self,
        store: GraphStore,
        project_id: str,
        verified_sandbox_gates: dict[tuple[str, str], set[GateVerdict]] | None = None,
        redactor: Redactor | None = None,
        receipt_resolver: Callable[[str], str | None] | None = None,
    ) -> None:
        self._store = store
        self._project_id = project_id
        self._verified_sandbox_gates = verified_sandbox_gates
        self._redactor = redactor
        self._receipt_resolver = receipt_resolver

    def execute(self, args: dict[str, Any]) -> dict[str, Any]:
        chain_id = str(args["chain_id"])
        chain = self._store.get_chain(chain_id, project_id=self._project_id)
        if chain is None:
            raise ToolInputError(f"AttackChain '{chain_id}' not found in project '{self._project_id}'.")
        if chain.status == ChainStatus.CLOSED:
            raise ToolInputError(
                f"Cannot mutate gate on CLOSED AttackChain '{chain_id}'."
            )

        try:
            evidences = _parse_evidence_items(
                args.get("evidences"),
                default_source="agent-observation",
                default_location=chain_id,
                redactor=self._redactor,
            )
            description = str(args["description"])
            if self._redactor is not None:
                description = self._redactor.redact_text(description)
            gate = ControlGate(
                gate_id=str(args["gate_id"]),
                layer=ControlLayer(args["layer"]),
                stage=KillChainStage(args["stage"]),
                description=description,
                verdict=GateVerdict(args["verdict"]),
                verification_level=VerificationLevel(
                    args.get("verification_level", VerificationLevel.STATIC_ANALYSIS.value)
                ),
                evidences=evidences,
                node_id=args.get("node_id"),
            )
        except (KeyError, TypeError, ValueError) as exc:
            raise ToolInputError(f"Invalid ControlGate argument: {exc}") from exc

        existing_gate = next((g for g in chain.gates if g.gate_id == gate.gate_id), None)
        if existing_gate is not None and existing_gate.layer == ControlLayer.WAF:
            if gate.layer != ControlLayer.WAF:
                raise ToolInputError(
                    f"Cannot change layer of existing WAF ControlGate '{gate.gate_id}' "
                    f"from 'waf' to '{gate.layer.value}'. Keep layer='waf' on this gate "
                    "or record the finding under a separate gate_id."
                )

        if (
            (
                gate.layer == ControlLayer.WAF
                or (existing_gate is not None and existing_gate.layer == ControlLayer.WAF)
            )
            and gate.verdict in (GateVerdict.BLOCKED, GateVerdict.BYPASSED)
            and gate.verification_level != VerificationLevel.SANDBOX_CONFIRMED
        ):
            raise ToolInputError(
                f"WAF ControlGate '{gate.gate_id}' verdict '{gate.verdict.value}' via "
                "record_gate_verdict requires verification_level='sandbox_confirmed' "
                "after a probe-executing replay_in_sandbox or poll_sandbox_probes call. "
                "If replay_in_sandbox returned probe_executed=false / http_status=null, "
                "leave verdict='unknown' (static_analysis) or use sandbox_http_request + "
                "record_stateful_finding instead."
            )

        if (
            self._verified_sandbox_gates is not None
            and gate.verification_level == VerificationLevel.SANDBOX_CONFIRMED
        ):
            recorded = self._verified_sandbox_gates.get((chain.chain_id, gate.gate_id), set())
            if gate.verdict not in recorded:
                raise ToolInputError(
                    f"Cannot mark gate '{gate.gate_id}' on chain '{chain_id}' as "
                    f"sandbox_confirmed ({gate.verdict.value}) without a matching "
                    "probe-executing replay_in_sandbox or poll_sandbox_probes result "
                    "for this (chain_id, gate_id, verdict) in this session. If no probe "
                    "executed (probe_executed=false / http_status=null), leave "
                    "verdict='unknown' with verification_level='static_analysis'."
                )

        try:
            enforce_verdict_evidence(gate, receipt_resolver=self._receipt_resolver)
            enforce_epistemic_grading(gate)
        except ToolInputError:
            raise
        except AgentGuardrailError as exc:
            raise ToolInputError(str(exc)) from exc

        replaced = False
        for idx, existing in enumerate(chain.gates):
            if existing.gate_id == gate.gate_id:
                if (
                    existing.verification_level == VerificationLevel.SANDBOX_CONFIRMED
                    and gate.verification_level != VerificationLevel.SANDBOX_CONFIRMED
                ):
                    raise ToolInputError(
                        f"Cannot downgrade SANDBOX_CONFIRMED gate '{gate.gate_id}' to "
                        f"'{gate.verification_level.value}'."
                    )
                if (
                    existing.verification_level == VerificationLevel.SANDBOX_CONFIRMED
                    and existing.verdict == GateVerdict.BYPASSED
                    and gate.verdict != GateVerdict.BYPASSED
                ):
                    raise ToolInputError(
                        f"Cannot overwrite SANDBOX_CONFIRMED BYPASSED gate '{gate.gate_id}' "
                        f"with '{gate.verdict.value}'."
                    )
                chain.gates[idx] = gate
                replaced = True
                break
        if not replaced:
            chain.gates.append(gate)

        status = chain.refresh_status()
        self._store.save_chain(chain)

        propagate = bool(args.get("propagate_to_sibling_chains", False))
        raw_siblings = args.get("sibling_chain_ids")
        explicit_siblings: set[str] | None = None
        if raw_siblings is not None:
            if not isinstance(raw_siblings, list):
                raise ToolInputError("sibling_chain_ids must be a list of chain ID strings.")
            explicit_siblings = {str(cid).strip() for cid in raw_siblings if str(cid).strip()}
            explicit_siblings.discard(chain.chain_id)
            if explicit_siblings:
                propagate = True

        propagated_chain_ids: list[str] = []
        skipped_siblings: list[dict[str, str]] = []
        if propagate:
            def _chain_vuln(c: Any, target_node: Any) -> str:
                raw = ""
                if getattr(c, "exploit_hypothesis", None) is not None and c.exploit_hypothesis.vuln_type:
                    raw = str(c.exploit_hypothesis.vuln_type).strip()
                elif target_node is not None:
                    raw = str(
                        target_node.attributes.get("vuln_type")
                        or target_node.attributes.get("raw_vuln_type")
                        or ""
                    ).strip()
                if not raw:
                    return ""
                norm = normalize_vuln_type(raw)
                return "" if norm == "unknown" else norm

            primary_entry = chain.path_node_ids[0] if chain.path_node_ids else ""
            primary_target_node = self._store.get_node(
                chain.target_node_id, project_id=self._project_id
            )
            primary_target_file = (
                str(primary_target_node.attributes.get("file") or "").strip()
                if primary_target_node is not None
                else ""
            )
            primary_vuln = _chain_vuln(chain, primary_target_node)
            primary_gate_node_id = str(
                gate.node_id or (existing_gate.node_id if existing_gate is not None else "") or ""
            ).strip()

            for sibling in self._store.list_chains(project_id=self._project_id):
                if sibling.chain_id == chain.chain_id:
                    continue
                if explicit_siblings is not None and sibling.chain_id not in explicit_siblings:
                    continue
                if sibling.status == ChainStatus.CLOSED:
                    if explicit_siblings is not None:
                        skipped_siblings.append({"chain_id": sibling.chain_id, "reason": "closed"})
                    continue

                sib_idx = next(
                    (i for i, g in enumerate(sibling.gates) if g.gate_id == gate.gate_id),
                    None,
                )
                if sib_idx is None:
                    if explicit_siblings is not None:
                        skipped_siblings.append(
                            {"chain_id": sibling.chain_id, "reason": "missing_matching_gate_id"}
                        )
                    continue

                sib_existing = sibling.gates[sib_idx]
                if sib_existing.layer != gate.layer:
                    if explicit_siblings is not None:
                        skipped_siblings.append(
                            {"chain_id": sibling.chain_id, "reason": "layer_mismatch"}
                        )
                    continue

                sib_gate_node_id = str(sib_existing.node_id or "").strip()
                same_control_node = bool(
                    primary_gate_node_id
                    and sib_gate_node_id
                    and primary_gate_node_id == sib_gate_node_id
                )
                sib_entry = sibling.path_node_ids[0] if sibling.path_node_ids else ""
                sib_target_node = self._store.get_node(
                    sibling.target_node_id, project_id=self._project_id
                )
                sib_target_file = (
                    str(sib_target_node.attributes.get("file") or "").strip()
                    if sib_target_node is not None
                    else ""
                )
                same_entry = bool(primary_entry and sib_entry == primary_entry)
                same_root = bool(
                    same_entry
                    and (
                        (primary_target_file and sib_target_file == primary_target_file)
                        or sibling.target_node_id == chain.target_node_id
                    )
                )
                if gate.layer == ControlLayer.WAF:
                    # Global WAF_POLICY nodes are shared across unrelated routes and payload
                    # classes, so WAF verdicts MUST NOT broadcast on same_control_node alone
                    # or across conflicting / partially-unknown vulnerability classes.
                    sib_vuln = _chain_vuln(sibling, sib_target_node)
                    same_target = sibling.target_node_id == chain.target_node_id
                    same_entry_and_vuln = bool(
                        same_entry and primary_vuln and sib_vuln == primary_vuln
                    )
                    same_file_and_vuln = bool(
                        same_root and primary_vuln and sib_vuln == primary_vuln
                    )
                    same_untyped_module = bool(
                        same_root and same_control_node and not primary_vuln and not sib_vuln
                    )
                    eligible = (
                        same_target
                        or same_entry_and_vuln
                        or same_file_and_vuln
                        or same_untyped_module
                    )
                    if primary_vuln and sib_vuln and primary_vuln != sib_vuln:
                        eligible = False
                else:
                    eligible = same_control_node or same_root

                if not eligible:
                    if explicit_siblings is not None:
                        skipped_siblings.append(
                            {"chain_id": sibling.chain_id, "reason": "not_sibling_shared_gate"}
                        )
                    continue

                # Never downgrade SANDBOX_CONFIRMED or overwrite SANDBOX_CONFIRMED BYPASSED.
                if (
                    sib_existing.verification_level == VerificationLevel.SANDBOX_CONFIRMED
                    and gate.verification_level != VerificationLevel.SANDBOX_CONFIRMED
                ):
                    skipped_siblings.append(
                        {"chain_id": sibling.chain_id, "reason": "no_sandbox_downgrade"}
                    )
                    continue
                if (
                    sib_existing.verification_level == VerificationLevel.SANDBOX_CONFIRMED
                    and sib_existing.verdict == GateVerdict.BYPASSED
                    and gate.verdict != GateVerdict.BYPASSED
                ):
                    skipped_siblings.append(
                        {"chain_id": sibling.chain_id, "reason": "no_bypassed_overwrite"}
                    )
                    continue

                propagated_gate = ControlGate(
                    gate_id=gate.gate_id,
                    layer=gate.layer,
                    stage=gate.stage,
                    description=gate.description,
                    verdict=gate.verdict,
                    verification_level=gate.verification_level,
                    evidences=list(gate.evidences),
                    node_id=sib_existing.node_id or gate.node_id,
                    applicability=sib_existing.applicability,
                    detection_coverage=sib_existing.detection_coverage,
                    scope=sib_existing.scope,
                )
                enforce_verdict_evidence(
                    propagated_gate, receipt_resolver=self._receipt_resolver
                )
                enforce_epistemic_grading(propagated_gate)
                sibling.gates[sib_idx] = propagated_gate
                sibling.refresh_status()
                self._store.save_chain(sibling)
                propagated_chain_ids.append(sibling.chain_id)

        result: dict[str, Any] = {
            "chain_id": chain.chain_id,
            "gate_id": gate.gate_id,
            "verdict": gate.verdict.value,
            "chain_status": status.value,
            "evidence_count": len(gate.evidences),
        }
        if propagate:
            result["propagated_count"] = len(propagated_chain_ids)
            result["propagated_chain_ids"] = sorted(propagated_chain_ids)
            if skipped_siblings:
                result["skipped_siblings"] = skipped_siblings
        return result


class VerifyCveRuntimeTool:
    """Execute non-destructive P1-P3 dynamic runtime verification for a CVE AttackChain."""

    name = "verify_cve_runtime"
    description = (
        "Run non-destructive dynamic P1 (EDR shell canary), P2 (UID/CapEff/read-only rootfs), "
        "and P3 (live installed package version) verification inside the declared sandbox container."
    )
    input_schema: dict[str, Any] = {
        "type": "object",
        "properties": {
            "chain_id": {"type": "string", "description": "Target CVE AttackChain ID"},
        },
        "required": ["chain_id"],
    }

    def __init__(
        self,
        store: GraphStore,
        project_id: str,
        cve_verifier: CveRuntimeVerifier,
    ) -> None:
        self._store = store
        self._project_id = project_id
        self._cve_verifier = cve_verifier

    def execute(self, args: dict[str, Any]) -> dict[str, Any]:
        chain_id = str(args.get("chain_id") or "").strip()
        if not chain_id:
            raise ToolInputError("chain_id is required")
        chain = self._store.get_chain(chain_id, project_id=self._project_id)
        if chain is None:
            raise ToolInputError(f"Chain '{chain_id}' not found in project '{self._project_id}'")
        result = self._cve_verifier.verify_chain(self._store, chain)
        return result.to_dict()


class GetPriorityFrontierTool:
    """Dynamically re-rank uncertain AttackChains by adversarial least-resistance ROI."""

    name = "get_priority_frontier"
    description = (
        "Fetch the dynamically re-ranked lowest-resistance AttackChain frontier from the "
        "persistent SecurityGraph. Call this after hitting a dead end (mitigated/blocked) "
        "or unlocking a new foothold (stateful observation or bypassed gate) to prune "
        "dead-end sibling branches and surface newly unlocked high-ROI targets."
    )
    input_schema: dict[str, Any] = {
        "type": "object",
        "properties": {
            "limit": {
                "type": "integer",
                "minimum": 1,
                "maximum": 40,
                "default": 10,
                "description": "Maximum number of ranked frontier chains to return.",
            },
            "include_mitigated": {
                "type": "boolean",
                "default": False,
                "description": "Include already mitigated/closed chains for inspection.",
            },
            "exclude_chain_ids": {
                "type": "array",
                "items": {"type": "string"},
                "description": "Optional chain IDs already inspected in this session to skip.",
            },
        },
        "additionalProperties": False,
    }

    def __init__(
        self,
        store: GraphStore,
        project_id: str,
        frontier_provider: Callable[..., dict[str, Any]] | None = None,
    ) -> None:
        self._store = store
        self._project_id = project_id
        self._frontier_provider = frontier_provider

    def execute(self, args: dict[str, Any]) -> dict[str, Any]:
        raw_limit = args.get("limit", 10)
        try:
            limit = max(1, min(40, int(raw_limit)))
        except (TypeError, ValueError) as exc:
            raise ToolInputError(f"limit must be an integer between 1 and 40, got {raw_limit!r}") from exc
        include_mitigated = bool(args.get("include_mitigated", False))
        raw_exclude = args.get("exclude_chain_ids") or []
        if not isinstance(raw_exclude, list):
            raise ToolInputError("exclude_chain_ids must be a list of chain ID strings.")
        exclude_ids = [str(cid).strip() for cid in raw_exclude if str(cid).strip()]

        if self._frontier_provider is not None:
            return self._frontier_provider(
                store=self._store,
                project_id=self._project_id,
                limit=limit,
                include_mitigated=include_mitigated,
                exclude_chain_ids=exclude_ids,
            )

        # Fallback when constructed without a custom provider: return uncertain chains directly.
        chains = self._store.list_chains(project_id=self._project_id)
        excluded = set(exclude_ids)
        items = [
            {
                "chain_id": c.chain_id,
                "target_node_id": c.target_node_id,
                "status": c.status.value,
            }
            for c in chains
            if c.chain_id not in excluded
            and (include_mitigated or c.status == ChainStatus.NEEDS_SANDBOX_CHECK)
        ]
        return {
            "project_id": self._project_id,
            "total_candidates": len(items),
            "returned": min(limit, len(items)),
            "frontier": items[:limit],
        }


__all__ = [
    "GetBackwardPathsTool",
    "GetBlastRadiusTool",
    "GetPriorityFrontierTool",
    "InspectWafRulesTool",
    "QueryGraphTool",
    "RecordGateVerdictTool",
    "ReplayInSandboxTool",
    "VerifyCveRuntimeTool",
    "_edge_relation_name",
    "_merge_preserving_authoritative_edge",
]
