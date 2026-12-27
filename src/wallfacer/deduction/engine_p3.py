"""P3 initial-access gate evaluation for the Wallbreaker deduction engine.

The P3 stage decides whether an entry path is actually open: the code path is
walked from the anchor back to the reachable entry point, the declared WAF
policies are matched against the vulnerability of the sink, and the resulting
hypothesis describes the minimal payload the path would need.
"""

from __future__ import annotations

from wallfacer.agentcore.topology import is_confirmed_stateful_finding
from wallfacer.deduction.engine_graph import edge_rel_name
from wallfacer.deduction.policies import (
    WAF_MODE_PRECEDENCE,
    collect_waf_policies,
    evaluate_gate_applicability,
    normalize_waf_mode,
    waf_rule_matches_vuln,
)
from wallfacer.graph import GraphStore
from wallfacer.models import (
    ControlGate,
    ControlLayer,
    DetectionCoverage,
    EpistemicState,
    Evidence,
    ExploitHypothesis,
    GateApplicability,
    GateVerdict,
    KillChainStage,
    NodeType,
    PrimitiveType,
    RelationType,
    SecurityNode,
    VerificationLevel,
)
from wallfacer.vulns import normalize_vuln_type


def evaluate_p3_gates(
    store: GraphStore,
    path: list[str],
    anchor: SecurityNode,
    project_id: str,
    chain_id: str,
    *,
    primitive: PrimitiveType = PrimitiveType.CODE_EXEC,
    min_confidence: float,
) -> tuple[list[ControlGate], ExploitHypothesis]:
    nodes = [store.get_node(nid, project_id=project_id) for nid in path]
    valid_nodes = [n for n in nodes if n is not None]
    endpoint_node = next(
        (n for n in reversed(valid_nodes) if n.node_type == NodeType.CODE_ENDPOINT),
        None,
    )
    endpoint = endpoint_node if endpoint_node is not None else anchor
    ingress_nodes = [n for n in valid_nodes if n.node_type == NodeType.INGRESS_ROUTE]
    entry_path = str(
        endpoint.attributes.get("path")
        or endpoint.attributes.get("route_hint")
        or endpoint.name
    )
    raw_vuln = str(anchor.attributes.get("vuln_type") or "").strip()
    if raw_vuln:
        vuln_type = raw_vuln
    elif anchor.node_type == NodeType.CODE_SINK:
        vuln_type = "SQLi"
    elif primitive == PrimitiveType.IDENTITY_ABUSE:
        vuln_type = "AUTH_BYPASS"
    else:
        vuln_type = "CONFIG_MISCONFIG"

    # P3-A: Code Initial Access (Auth middleware)
    auth_edges = [
        edge
        for n in valid_nodes
        if n.node_type == NodeType.CODE_ENDPOINT
        for edge in store.outgoing(n.node_id, project_id=project_id)
        if edge.confidence >= min_confidence
        and edge_rel_name(edge.relation) == RelationType.GUARDED_BY_AUTH.value
    ]
    enforced_auth = False
    for edge in auth_edges:
        auth_node = store.get_node(edge.target_id, project_id=project_id)
        if auth_node is None or auth_node.attributes.get("enforced", True):
            enforced_auth = True
            break

    auth_bypass_or_idor = (
        normalize_vuln_type(vuln_type) in ("IDOR", "AUTH_BYPASS")
        or primitive == PrimitiveType.IDENTITY_ABUSE
    )
    if enforced_auth and auth_bypass_or_idor:
        auth_verdict = GateVerdict.PARTIAL
        auth_desc = (
            f"Endpoint {entry_path} enforces generic authentication middleware, but "
            f"{vuln_type} requires object-level authorization / auth-bypass verification"
        )
        auth_summary = (
            f"GUARDED_BY_AUTH enforced (authn only; insufficient to prove {vuln_type} mitigation)"
        )
    elif enforced_auth:
        auth_verdict = GateVerdict.BLOCKED
        auth_desc = "Endpoint enforces authentication middleware"
        auth_summary = "GUARDED_BY_AUTH enforced"
    else:
        auth_verdict = GateVerdict.BYPASSED
        auth_desc = f"Endpoint {entry_path} lacks authentication middleware"
        auth_summary = "No auth middleware found on route"

    auth_gate = ControlGate(
        gate_id="gate-p3-auth",
        layer=ControlLayer.CODE,
        stage=KillChainStage.INITIAL_ACCESS,
        node_id=endpoint.node_id,
        description=auth_desc,
        verdict=auth_verdict,
        evidences=[
            Evidence(
                source="code-ast",
                location=f"{endpoint.attributes.get('file', endpoint.node_id)}:{endpoint.attributes.get('line', 1)}",
                summary=auth_summary,
            )
        ],
    )

    # P3-B: WAF Bypass Gate (on-path or side-attached PROTECTED_BY; PARTIAL when rules match, BYPASSED when absent/non-blocking)
    waf_applicability = evaluate_gate_applicability(ControlLayer.WAF, primitive)
    waf_policies = collect_waf_policies(
        store,
        project_id,
        valid_nodes,
        ingress_nodes,
        endpoint_node,
        min_confidence=min_confidence,
    )
    if waf_applicability == GateApplicability.BLIND:
        waf_gate = ControlGate(
            gate_id="gate-p3-waf",
            layer=ControlLayer.WAF,
            stage=KillChainStage.WAF_BYPASS,
            node_id=waf_policies[0].node_id if waf_policies else None,
            description=(
                f"Signature-based WAF is blind to {primitive.value} primitive "
                f"({vuln_type}) on {entry_path}"
            ),
            verdict=GateVerdict.BYPASSED,
            verification_level=VerificationLevel.STATIC_ANALYSIS,
            applicability=GateApplicability.BLIND,
            detection_coverage=DetectionCoverage.SILENT,
            evidences=[
                Evidence(
                    source="gate-applicability-matrix",
                    location=waf_policies[0].node_id if waf_policies else chain_id,
                    summary=(
                        f"layer=waf, primitive={primitive.value}, vuln_type={vuln_type}, "
                        "applicability=blind, detection_coverage=silent"
                    ),
                )
            ],
        )
    elif not waf_policies:
        waf_gate = ControlGate(
            gate_id="gate-p3-waf",
            layer=ControlLayer.WAF,
            stage=KillChainStage.WAF_BYPASS,
            description=f"Path {entry_path} has no WAF policy attached",
            verdict=GateVerdict.BYPASSED,
            verification_level=VerificationLevel.STATIC_ANALYSIS,
            applicability=waf_applicability,
            detection_coverage=DetectionCoverage.SILENT,
            evidences=[
                Evidence(
                    source="topology",
                    location=chain_id,
                    summary=f"No WAF_POLICY node present in entry path {path}",
                )
            ],
        )
    else:
        blocking_policies = [
            pol
            for pol in waf_policies
            if normalize_waf_mode(pol.attributes.get("mode")) == "block"
        ]
        if not blocking_policies:
            top_policy = max(
                waf_policies,
                key=lambda p: (
                    WAF_MODE_PRECEDENCE[normalize_waf_mode(p.attributes.get("mode"))],
                    p.node_id,
                ),
            )
            raw_mode = str(top_policy.attributes.get("mode", "detection_only")).lower()
            norm_mode = normalize_waf_mode(top_policy.attributes.get("mode"))
            waf_detection = (
                DetectionCoverage.ALERTING
                if norm_mode == "detection_only"
                else DetectionCoverage.SILENT
            )
            waf_gate = ControlGate(
                gate_id="gate-p3-waf",
                layer=ControlLayer.WAF,
                stage=KillChainStage.WAF_BYPASS,
                node_id=top_policy.node_id,
                description=f"WAF policy {top_policy.node_id} is in {raw_mode!r} mode",
                verdict=GateVerdict.BYPASSED,
                verification_level=VerificationLevel.STATIC_ANALYSIS,
                applicability=waf_applicability,
                detection_coverage=waf_detection,
                evidences=[
                    Evidence(
                        source="waf-policy",
                        location=top_policy.node_id,
                        summary=f"SecRuleEngine/mode={norm_mode} (raw={raw_mode}) does not block payloads",
                    )
                ],
            )
        else:
            rules_by_id: dict[str, SecurityNode] = {}
            for pol in blocking_policies:
                for edge in store.outgoing(pol.node_id, project_id=project_id):
                    if edge.confidence < min_confidence:
                        continue
                    if edge_rel_name(edge.relation) != RelationType.HAS_RULE.value:
                        continue
                    rule_node = store.get_node(edge.target_id, project_id=project_id)
                    if rule_node is not None:
                        rules_by_id[rule_node.node_id] = rule_node
            matching_rules = [
                rule
                for rule in (rules_by_id[nid] for nid in sorted(rules_by_id))
                if waf_rule_matches_vuln(rule, vuln_type)
            ]
            primary_policy = blocking_policies[0]
            matched_ids = [str(r.attributes.get("rule_id", r.node_id)) for r in matching_rules]
            if not matching_rules:
                waf_gate = ControlGate(
                    gate_id="gate-p3-waf",
                    layer=ControlLayer.WAF,
                    stage=KillChainStage.WAF_BYPASS,
                    node_id=primary_policy.node_id,
                    description=f"WAF {primary_policy.node_id} has no rule covering {vuln_type}",
                    verdict=GateVerdict.BYPASSED,
                    verification_level=VerificationLevel.STATIC_ANALYSIS,
                    applicability=waf_applicability,
                    detection_coverage=DetectionCoverage.SILENT,
                    evidences=[
                        Evidence(
                            source="waf-secrule",
                            location=primary_policy.node_id,
                            summary=f"0 matching WAF rules for vuln_type={vuln_type}",
                        )
                    ],
                )
            else:
                waf_gate = ControlGate(
                    gate_id="gate-p3-waf",
                    layer=ControlLayer.WAF,
                    stage=KillChainStage.WAF_BYPASS,
                    node_id=primary_policy.node_id,
                    description=(
                        f"WAF {primary_policy.node_id} has candidate rules {matched_ids} "
                        "but requires dual-container sandbox replay for parser-differential verification"
                    ),
                    verdict=GateVerdict.PARTIAL,
                    verification_level=VerificationLevel.STATIC_ANALYSIS,
                    applicability=waf_applicability,
                    detection_coverage=DetectionCoverage.ALERTING,
                    evidences=[
                        Evidence(
                            source="waf-secrule",
                            location=primary_policy.node_id,
                            summary=f"Matched candidate rules {matched_ids} for {vuln_type}; sandbox replay pending",
                        )
                    ],
                )

    # P3-C: Perimeter Exposure Gate
    net_entry = next((n for n in valid_nodes if n.node_type == NodeType.NETWORK_ENTRY), None)
    if net_entry is None:
        perim_gate = ControlGate(
            gate_id="gate-p3-perimeter",
            layer=ControlLayer.CLOUD,
            stage=KillChainStage.PERIMETER_EXPOSURE,
            description="No explicit NETWORK_ENTRY root found; exposure requires verification",
            verdict=GateVerdict.UNKNOWN,
            evidences=[
                Evidence(
                    source="topology",
                    location=chain_id,
                    summary=f"Path {path} lacks NETWORK_ENTRY origin node",
                )
            ],
        )
    else:
        public = bool(net_entry.attributes.get("public_exposed"))
        cidr = str(net_entry.attributes.get("cidr", ""))
        isolated = bool(net_entry.attributes.get("isolated", False))
        if isolated and not public:
            perim_gate = ControlGate(
                gate_id="gate-p3-perimeter",
                layer=ControlLayer.CLOUD,
                stage=KillChainStage.PERIMETER_EXPOSURE,
                node_id=net_entry.node_id,
                description=f"Network entry {net_entry.node_id} is isolated",
                verdict=GateVerdict.BLOCKED,
                scope=cidr or "isolated",
                evidences=[
                    Evidence(
                        source="cloud-network",
                        location=net_entry.node_id,
                        summary=f"isolated=True, cidr={cidr}",
                    )
                ],
            )
        else:
            perim_gate = ControlGate(
                gate_id="gate-p3-perimeter",
                layer=ControlLayer.CLOUD,
                stage=KillChainStage.PERIMETER_EXPOSURE,
                node_id=net_entry.node_id,
                description=(
                    f"Public Internet exposure ({cidr or '0.0.0.0/0'})"
                    if public or cidr in ("0.0.0.0/0", "::/0")
                    else f"Internal VPC/network exposure via {net_entry.node_id} ({cidr})"
                ),
                verdict=GateVerdict.BYPASSED,
                scope=cidr or ("0.0.0.0/0" if public else "internal"),
                evidences=[
                    Evidence(
                        source="cloud-network",
                        location=net_entry.node_id,
                        summary=f"public_exposed={public}, cidr={cidr}",
                    )
                ],
            )

    # Empirical stateful-session confirmation: upgrade ONLY the P3 gate(s) that
    # the recorded receipt actually exercised (channel, auth tier, perimeter).
    if is_confirmed_stateful_finding(anchor):
        stateful_evidences = [
            ev for ev in (anchor.evidence or ()) if ev.source == "sandbox:stateful-session"
        ]
        if stateful_evidences:
            a_attrs = anchor.attributes or {}
            rcpt_channel = str(a_attrs.get("channel") or "").strip().lower()
            waf_traversed = a_attrs.get("waf_traversed")
            if waf_traversed is None:
                # Fail closed: only explicit entry channels imply WAF traversal
                # when waf_traversed was not recorded.
                waf_traversed = rcpt_channel in {"waf", "proxy", "edge", "entry"}
            else:
                waf_traversed = bool(waf_traversed)

            auth_profile = str(a_attrs.get("auth_profile") or "").strip().lower()
            norm_vtype = vuln_type.strip().lower()
            is_auth_defect = norm_vtype in {
                "idor",
                "bola",
                "auth_bypass",
                "broken_access_control",
                "broken_object_level_authorization",
                "privilege_escalation",
            } or bool(str(a_attrs.get("auth_bypass_summary") or "").strip())
            if auth_profile in ("", "anonymous", "anon", "none", "unauthenticated") or is_auth_defect:
                auth_gate.verdict = GateVerdict.BYPASSED
                auth_gate.verification_level = VerificationLevel.SANDBOX_CONFIRMED
                auth_gate.epistemic_state = EpistemicState.VERIFIED
                auth_gate.evidences.extend(stateful_evidences)

            if waf_traversed:
                waf_gate.verdict = GateVerdict.BYPASSED
                waf_gate.verification_level = VerificationLevel.SANDBOX_CONFIRMED
                waf_gate.epistemic_state = EpistemicState.VERIFIED
                waf_gate.evidences.extend(stateful_evidences)

            # Never promote an UNKNOWN perimeter gate to BYPASSED/SANDBOX_CONFIRMED
            # purely from an HTTP receipt; only attach empirical confirmation when
            # perimeter exposure is already known to be reachable/bypassed via WAF.
            if perim_gate.verdict == GateVerdict.BYPASSED and waf_traversed:
                perim_gate.verification_level = VerificationLevel.SANDBOX_CONFIRMED
                perim_gate.epistemic_state = EpistemicState.VERIFIED
                perim_gate.evidences.extend(stateful_evidences)

    custom_hyp = anchor.attributes.get("exploit_hypothesis")
    default_payload = "{\"id\":\"1\\u0027 OR 1=1--\"}" if "sql" in vuln_type.lower() else ""
    if isinstance(custom_hyp, dict) and custom_hyp:
        param_hint = str(custom_hyp.get("parameter") or "").strip()
        vector_text = str(custom_hyp.get("vector") or f"HTTP probe to {entry_path}")
        if param_hint and param_hint not in vector_text:
            vector_text = f"{vector_text} (param={param_hint})"
        hypothesis = ExploitHypothesis(
            vuln_type=str(custom_hyp.get("vuln_type") or vuln_type),
            vector=vector_text,
            entry_point=str(custom_hyp.get("entry_point") or entry_path),
            minimal_payload=str(custom_hyp.get("minimal_payload") or default_payload),
            expected_indicator=str(custom_hyp.get("expected_indicator") or "sink_execution_canary"),
        )
    else:
        hypothesis = ExploitHypothesis(
            vuln_type=vuln_type,
            vector=f"HTTP probe to {entry_path}",
            entry_point=entry_path,
            minimal_payload=default_payload,
            expected_indicator="sink_execution_canary",
        )
    return [auth_gate, waf_gate, perim_gate], hypothesis


__all__ = [
    "evaluate_p3_gates",
]
