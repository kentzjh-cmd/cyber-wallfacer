"""P1 and P2 control-gate evaluation for the Wallbreaker deduction engine.

Every gate is decided from the declared control-plane evidence only: the EDR
posture, the WAF policy set and the IAM attributes of the reached nodes. A gate
that cannot be evidenced stays unresolved instead of being guessed.
"""

from __future__ import annotations

from collections.abc import Sequence

from wallfacer.agentcore import enforce_verdict_evidence
from wallfacer.deduction.engine_graph import edge_rel_name
from wallfacer.deduction.engine_impact import is_privileged_iam
from wallfacer.deduction.engine_paths import detect_identity_pivots
from wallfacer.deduction.policies import (
    PASSING_BASELINE_STATUSES,
    evaluate_edr_posture,
    evaluate_gate_applicability,
    infer_edr_detection_coverage,
)
from wallfacer.graph import GraphStore
from wallfacer.models import (
    ControlGate,
    ControlLayer,
    DetectionCoverage,
    Evidence,
    GateApplicability,
    GateVerdict,
    ImpactLevel,
    KillChainStage,
    NodeType,
    PrimitiveType,
    PruningDecision,
    RelationType,
    SecurityEdge,
    SecurityNode,
)


def _store_fingerprint(store: GraphStore, project_id: str) -> tuple[str, str]:
    """Return deterministic `(alignment_fingerprint, snapshot_fingerprint)` proxies.

    The fingerprints are derived from the current project graph shape so a
    pruning decision invalidates when nodes, edges, or chains change after
    alignment or re-snapshotting.
    """
    stats = store.get_project_stats(project_id)
    snapshot = f"{stats.get('node_count', 0)}:{stats.get('edge_count', 0)}"
    alignment = f"{snapshot}:{stats.get('chain_count', 0)}"
    return alignment, snapshot


def build_pruning_decision(
    gate: ControlGate,
    *,
    store: GraphStore,
    project_id: str,
    reason: str = "",
) -> PruningDecision:
    """Build a :class:`PruningDecision` recording gate, evidence, scope, and fingerprints.

    N4-0 / PRD §6.10: the decision also records the layers it depends on (the
    gate's layer plus the layers of the nodes that carry the justification)
    and the per-layer snapshot timestamps observed now, so a later per-layer
    time drift inside those layers invalidates it.
    """
    alignment_fp, snapshot_fp = _store_fingerprint(store, project_id)
    evidence_summary = tuple(
        f"{ev.source}: {ev.summary}" for ev in gate.evidences[:4] if ev.summary
    )
    layers: set[str] = {gate.layer.value}
    if gate.node_id:
        gate_node = store.get_node(gate.node_id, project_id=project_id)
        if gate_node is not None:
            layers.add(gate_node.layer.value)
    layer_timestamps: dict[str, str] = {}
    for node in store.list_nodes(project_id=project_id):
        collected_at = str((node.attributes or {}).get("collected_at") or "").strip()
        if not collected_at:
            continue
        layer_name = node.layer.value
        if layer_name in layers:
            # Keep the newest timestamp seen for each layer.
            prev = layer_timestamps.get(layer_name)
            if prev is None or collected_at > prev:
                layer_timestamps[layer_name] = collected_at
    return PruningDecision(
        gate_id=gate.gate_id,
        epistemic_state=gate.resolved_epistemic_state,
        scope=gate.scope,
        evidence_summary=evidence_summary,
        alignment_fingerprint=alignment_fp,
        snapshot_fingerprint=snapshot_fp,
        reason=reason,
        layers=tuple(sorted(layers)),
        layer_timestamps=layer_timestamps,
    )


def build_lateral_gate(
    *,
    project_id: str,
    anchor_node_id: str,
    impact_level: ImpactLevel,
    crown_jewels: list[str],
    cloud_resources: list[str],
    iam_roles: list[str],
) -> ControlGate | None:
    if crown_jewels:
        gate = ControlGate(
            gate_id="gate-p1-lateral",
            layer=ControlLayer.IDENTITY,
            stage=KillChainStage.LATERAL_MOVEMENT,
            node_id=crown_jewels[0],
            description=f"Lateral blast radius reaches crown jewels {crown_jewels}",
            verdict=GateVerdict.BYPASSED,
            evidences=[
                Evidence(
                    source="graph-p1-blast-radius",
                    location=f"project:{project_id}/anchor:{anchor_node_id}",
                    summary=(
                        f"impact={impact_level.value}, crown_jewels={crown_jewels}, "
                        f"iam_roles={iam_roles}"
                    ),
                )
            ],
        )
        enforce_verdict_evidence(gate)
        return gate
    if impact_level == ImpactLevel.HIGH:
        gate = ControlGate(
            gate_id="gate-p1-lateral",
            layer=ControlLayer.IDENTITY,
            stage=KillChainStage.LATERAL_MOVEMENT,
            node_id=(
                cloud_resources[0]
                if cloud_resources
                else (iam_roles[0] if iam_roles else None)
            ),
            description=(
                "Lateral blast radius reaches high-impact cloud resources or privileged IAM roles "
                f"(cloud_resources={cloud_resources}, iam_roles={iam_roles})"
            ),
            verdict=GateVerdict.BYPASSED,
            evidences=[
                Evidence(
                    source="graph-p1-blast-radius",
                    location=f"project:{project_id}/anchor:{anchor_node_id}",
                    summary=(
                        f"impact={impact_level.value}, cloud_resources={cloud_resources}, "
                        f"iam_roles={iam_roles}"
                    ),
                )
            ],
        )
        enforce_verdict_evidence(gate)
        return gate
    return None


def evaluate_non_sink_p2_gates(
    control_nodes: list[SecurityNode],
    path_nodes: list[SecurityNode],
    project_id: str,
    anchor_node_id: str,
    *,
    primitive: PrimitiveType = PrimitiveType.CODE_EXEC,
    store: GraphStore | None = None,
    min_confidence: float = 0.0,
) -> list[ControlGate]:
    runtimes = [
        n for n in control_nodes if n.node_type in (NodeType.CONTAINER, NodeType.HOST)
    ]
    iam_roles = [n for n in path_nodes if n.node_type == NodeType.IAM_ROLE]
    gates: list[ControlGate] = []
    if runtimes:
        gates.extend(
            evaluate_p2_gates(
                control_nodes,
                project_id,
                anchor_node_id,
                primitive=primitive,
                store=store,
                min_confidence=min_confidence,
            )
        )
    if iam_roles:
        privileged = [r for r in iam_roles if is_privileged_iam(r)]
        mfa_enforced = all(bool(r.attributes.get("mfa_required")) for r in iam_roles)
        if mfa_enforced and not privileged:
            gates.append(
                ControlGate(
                    gate_id="gate-p2-iam",
                    layer=ControlLayer.IDENTITY,
                    stage=KillChainStage.PRIVILEGE_ESCALATION,
                    node_id=iam_roles[0].node_id,
                    description=f"IAM role {iam_roles[0].node_id} enforces MFA and least privilege",
                    verdict=GateVerdict.BLOCKED,
                    evidences=[
                        Evidence(
                            source="iam-policy",
                            location=iam_roles[0].node_id,
                            summary="mfa_required=True, is_admin=False",
                        )
                    ],
                )
            )
        else:
            unprotected = [
                r for r in iam_roles if not bool(r.attributes.get("mfa_required"))
            ]
            target_role = (
                privileged[0]
                if privileged
                else (unprotected[0] if unprotected else iam_roles[0])
            )
            gates.append(
                ControlGate(
                    gate_id="gate-p2-iam",
                    layer=ControlLayer.IDENTITY,
                    stage=KillChainStage.PRIVILEGE_ESCALATION,
                    node_id=target_role.node_id,
                    description=(
                        f"Overprivileged IAM role {target_role.node_id} permits direct access/escalation"
                        if privileged
                        else f"IAM role {target_role.node_id} grants access without MFA/guardrail"
                    ),
                    verdict=GateVerdict.BYPASSED,
                    evidences=[
                        Evidence(
                            source="iam-policy",
                            location=target_role.node_id,
                            summary=(
                                f"is_admin={bool(target_role.attributes.get('is_admin'))}, "
                                f"permissions={target_role.attributes.get('permissions', [])}"
                            ),
                        )
                    ],
                )
            )
    if gates:
        return gates
    return evaluate_p2_gates(
        control_nodes,
        project_id,
        anchor_node_id,
        primitive=primitive,
        store=store,
        min_confidence=min_confidence,
    )


def evaluate_edr_gate(
    store: GraphStore,
    anchor_node_id: str,
    blast_nodes: list[SecurityNode],
    project_id: str,
    *,
    primitive: PrimitiveType = PrimitiveType.CODE_EXEC,
    min_confidence: float,
) -> ControlGate:
    applicability = evaluate_gate_applicability(ControlLayer.EDR, primitive)
    if applicability == GateApplicability.BLIND:
        return ControlGate(
            gate_id="gate-p1-edr",
            layer=ControlLayer.EDR,
            stage=KillChainStage.EDR_EVASION,
            description=(
                f"Process-level EDR is blind to {primitive.value} primitive "
                "(cannot prevent or alert on pure application/identity access)"
            ),
            verdict=GateVerdict.BYPASSED,
            applicability=GateApplicability.BLIND,
            detection_coverage=DetectionCoverage.SILENT,
            evidences=[
                Evidence(
                    source="gate-applicability-matrix",
                    location=f"project:{project_id}/{anchor_node_id}",
                    summary=(
                        f"layer=edr, primitive={primitive.value}, "
                        "applicability=blind, detection_coverage=silent"
                    ),
                )
            ],
        )

    # Scope EDR agents to the anchor's direct runtime(s) so an unrelated hardened
    # downstream host in the blast radius cannot mask an unmonitored anchor runtime.
    anchor_node = store.get_node(anchor_node_id, project_id=project_id)
    direct_runtimes: list[SecurityNode] = []
    if anchor_node is not None and anchor_node.node_type in (NodeType.CONTAINER, NodeType.HOST):
        direct_runtimes.append(anchor_node)
    for edge in store.outgoing(anchor_node_id, project_id=project_id):
        if edge.confidence < min_confidence:
            continue
        if edge_rel_name(edge.relation) == RelationType.DEPLOYED_ON.value:
            target = store.get_node(edge.target_id, project_id=project_id)
            if target is not None and target.node_type in (NodeType.CONTAINER, NodeType.HOST):
                direct_runtimes.append(target)

    if direct_runtimes:
        scoped_agents_by_id: dict[str, SecurityNode] = {}
        # Expand one hop of DEPLOYED_ON (e.g., CONTAINER -> HOST) for host-level EDR.
        seen_rt_ids = {rt.node_id for rt in direct_runtimes}
        for rt in direct_runtimes:
            for edge in store.outgoing(rt.node_id, project_id=project_id):
                if edge.confidence < min_confidence:
                    continue
                rel = edge_rel_name(edge.relation)
                target = store.get_node(edge.target_id, project_id=project_id)
                if target is None:
                    continue
                if rel == RelationType.MONITORED_BY.value and target.node_type == NodeType.EDR_AGENT:
                    scoped_agents_by_id[target.node_id] = target
                elif (
                    rel == RelationType.DEPLOYED_ON.value
                    and target.node_type in (NodeType.CONTAINER, NodeType.HOST)
                    and target.node_id not in seen_rt_ids
                ):
                    seen_rt_ids.add(target.node_id)
                    for host_edge in store.outgoing(target.node_id, project_id=project_id):
                        if host_edge.confidence < min_confidence:
                            continue
                        if edge_rel_name(host_edge.relation) == RelationType.MONITORED_BY.value:
                            ag = store.get_node(host_edge.target_id, project_id=project_id)
                            if ag is not None and ag.node_type == NodeType.EDR_AGENT:
                                scoped_agents_by_id[ag.node_id] = ag
        agents = sorted(scoped_agents_by_id.values(), key=lambda n: n.node_id)
    else:
        agents = [n for n in blast_nodes if n.node_type == NodeType.EDR_AGENT]
    if not agents:
        return ControlGate(
            gate_id="gate-p1-edr",
            layer=ControlLayer.EDR,
            stage=KillChainStage.EDR_EVASION,
            description="No EDR agent monitors target workload runtime (coverage blind spot)",
            verdict=GateVerdict.BYPASSED,
            applicability=applicability,
            detection_coverage=DetectionCoverage.SILENT,
            evidences=[
                Evidence(
                    source="edr-snapshot",
                    location=f"project:{project_id}/{anchor_node_id}",
                    summary="No EDR_AGENT reachable from workload",
                )
            ],
        )

    posture = evaluate_edr_posture(
        store,
        project_id,
        agents,
        min_confidence=min_confidence,
    )
    detection_coverage = infer_edr_detection_coverage(posture, applicability)
    if (
        posture.enforcement_mode == "block"
        and posture.blocking_agent is not None
        and posture.blocking_policy is not None
    ):
        agent = posture.blocking_agent
        pol = posture.blocking_policy
        status = str(agent.attributes.get("agent_status", "online")).strip().lower()
        return ControlGate(
            gate_id="gate-p1-edr",
            layer=ControlLayer.EDR,
            stage=KillChainStage.EDR_EVASION,
            node_id=pol.node_id,
            description=f"Online EDR agent {agent.node_id} enforces block policy {pol.node_id}",
            verdict=GateVerdict.BLOCKED,
            applicability=applicability,
            detection_coverage=detection_coverage,
            evidences=[
                Evidence(
                    source="edr-snapshot",
                    location=pol.node_id,
                    summary=(
                        f"agent_status={status}, policy_mode=block, "
                        f"detection_coverage={detection_coverage.value}"
                    ),
                )
            ],
        )

    first_agent = agents[0]
    return ControlGate(
        gate_id="gate-p1-edr",
        layer=ControlLayer.EDR,
        stage=KillChainStage.EDR_EVASION,
        node_id=first_agent.node_id,
        description=f"EDR agent {first_agent.node_id} is non-blocking ({posture.enforcement_mode})",
        verdict=GateVerdict.BYPASSED,
        applicability=applicability,
        detection_coverage=detection_coverage,
        evidences=[
            Evidence(
                source="edr-snapshot",
                location=first_agent.node_id,
                summary=(
                    f"agent_status={first_agent.attributes.get('agent_status', 'unknown')}, "
                    f"no active block policy, detection_coverage={detection_coverage.value}"
                ),
            )
        ],
    )


def _runtime_egress_netpol_ids(
    rt: SecurityNode,
    egress_restricted_netpols: dict[str, SecurityNode],
    store: GraphStore | None,
    project_id: str,
    min_confidence: float,
) -> list[str]:
    if not egress_restricted_netpols:
        return []
    if store is None:
        rt_ns = str(rt.attributes.get("namespace") or "").strip().lower()
        return sorted(
            nid
            for nid, np in egress_restricted_netpols.items()
            if not (
                rt_ns
                and str(np.attributes.get("namespace") or "").strip().lower()
                and rt_ns != str(np.attributes.get("namespace") or "").strip().lower()
            )
        )
    egress_restricted_netpol_ids = set(egress_restricted_netpols)
    matched = [
        edge.target_id
        for edge in store.outgoing(rt.node_id, project_id=project_id)
        if edge.confidence >= min_confidence
        and edge_rel_name(edge.relation) == RelationType.PROTECTED_BY.value
        and edge.target_id in egress_restricted_netpol_ids
    ]
    return sorted(set(matched))


def evaluate_p2_gates(
    blast_nodes: list[SecurityNode],
    project_id: str,
    anchor_node_id: str,
    *,
    primitive: PrimitiveType = PrimitiveType.CODE_EXEC,
    store: GraphStore | None = None,
    min_confidence: float = 0.0,
) -> list[ControlGate]:
    runtimes = [
        n for n in blast_nodes if n.node_type in (NodeType.CONTAINER, NodeType.HOST)
    ]
    egress_restricted_netpols = {
        n.node_id: n
        for n in blast_nodes
        if n.node_type == NodeType.CLOUD_RESOURCE
        and n.attributes.get("kind") == "NetworkPolicy"
        and bool(n.attributes.get("egress_restricted"))
    }
    applied_netpol_ids: set[str] = set()
    all_runtimes_isolated = bool(runtimes)
    for rt in runtimes:
        rt_netpols = _runtime_egress_netpol_ids(
            rt, egress_restricted_netpols, store, project_id, min_confidence
        )
        egress_blocked = rt.attributes.get("egress_open") is False or bool(rt_netpols)
        if not (egress_blocked and rt.attributes.get("readonly_rootfs") is True):
            all_runtimes_isolated = False
        else:
            applied_netpol_ids.update(rt_netpols)
    persistence_app = evaluate_gate_applicability(ControlLayer.CLOUD, primitive)
    if persistence_app == GateApplicability.BLIND:
        persistence_gate = ControlGate(
            gate_id="gate-p2-persistence",
            layer=ControlLayer.CLOUD,
            stage=KillChainStage.PERSISTENCE,
            node_id=runtimes[0].node_id if runtimes else None,
            description=(
                f"Egress/rootfs persistence isolation is not applicable to {primitive.value} "
                "primitive (pure application/identity access does not require host persistence)"
            ),
            verdict=GateVerdict.BYPASSED,
            applicability=GateApplicability.BLIND,
            evidences=[
                Evidence(
                    source="gate-applicability-matrix",
                    location=f"project:{project_id}/{anchor_node_id}",
                    summary=(
                        f"layer=cloud, gate=gate-p2-persistence, "
                        f"primitive={primitive.value}, applicability=blind"
                    ),
                )
            ],
        )
    elif all_runtimes_isolated:
        netpol_ids = sorted(applied_netpol_ids)
        persistence_gate = ControlGate(
            gate_id="gate-p2-persistence",
            layer=ControlLayer.CLOUD,
            stage=KillChainStage.PERSISTENCE,
            node_id=netpol_ids[0] if netpol_ids else runtimes[0].node_id,
            description=(
                f"Egress blocked by NetworkPolicy {netpol_ids} and root filesystem is read-only"
                if netpol_ids
                else "Egress blocked and root filesystem is read-only"
            ),
            verdict=GateVerdict.BLOCKED,
            applicability=persistence_app,
            evidences=[
                Evidence(
                    source="k8s-networkpolicy" if netpol_ids else "runtime-config",
                    location=netpol_ids[0] if netpol_ids else runtimes[0].node_id,
                    summary=(
                        f"egress_restricted=True, network_policies={netpol_ids}, readonly_rootfs=True"
                        if netpol_ids
                        else "egress_open=False, readonly_rootfs=True"
                    ),
                )
            ],
        )
    else:
        persistence_gate = ControlGate(
            gate_id="gate-p2-persistence",
            layer=ControlLayer.CLOUD,
            stage=KillChainStage.PERSISTENCE,
            node_id=runtimes[0].node_id if runtimes else None,
            description="Outbound egress or writable runtime permits persistence/C2",
            verdict=GateVerdict.BYPASSED,
            applicability=persistence_app,
            evidences=[
                Evidence(
                    source="runtime-config",
                    location=f"project:{project_id}/{anchor_node_id}",
                    summary="No strict egress+readonly_rootfs isolation on deployed runtime",
                )
            ],
        )

    host_app = evaluate_gate_applicability(ControlLayer.HOST, primitive)
    baselines = [n for n in blast_nodes if n.node_type == NodeType.BASELINE_CONTROL]
    any_privileged = any(bool(rt.attributes.get("privileged")) for rt in runtimes)
    non_passing_ids = [
        b.node_id
        for b in baselines
        if str(b.attributes.get("status", "")).strip().lower()
        not in PASSING_BASELINE_STATUSES
    ]
    all_hardened = bool(baselines) and not non_passing_ids and not any_privileged

    if host_app == GateApplicability.BLIND:
        priv_gate = ControlGate(
            gate_id="gate-p2-priv-esc",
            layer=ControlLayer.HOST,
            stage=KillChainStage.PRIVILEGE_ESCALATION,
            node_id=baselines[0].node_id if baselines else None,
            description=(
                f"Host/container hardening baseline is not applicable to {primitive.value} "
                "primitive (cannot block pure application/identity abuse)"
            ),
            verdict=GateVerdict.BYPASSED,
            applicability=GateApplicability.BLIND,
            evidences=[
                Evidence(
                    source="gate-applicability-matrix",
                    location=f"project:{project_id}/{anchor_node_id}",
                    summary=(
                        f"layer=host, gate=gate-p2-priv-esc, "
                        f"primitive={primitive.value}, applicability=blind"
                    ),
                )
            ],
        )
    elif all_hardened:
        priv_gate = ControlGate(
            gate_id="gate-p2-priv-esc",
            layer=ControlLayer.HOST,
            stage=KillChainStage.PRIVILEGE_ESCALATION,
            node_id=baselines[0].node_id,
            description="All host/container baseline controls passed",
            verdict=GateVerdict.BLOCKED,
            applicability=host_app,
            evidences=[
                Evidence(
                    source="baseline-snapshot",
                    location=baselines[0].node_id,
                    summary=f"Verified {len(baselines)} baseline controls passed",
                )
            ],
        )
    else:
        priv_gate = ControlGate(
            gate_id="gate-p2-priv-esc",
            layer=ControlLayer.HOST,
            stage=KillChainStage.PRIVILEGE_ESCALATION,
            node_id=non_passing_ids[0] if non_passing_ids else None,
            description=(
                f"Baseline privilege escalation gaps detected: {non_passing_ids}"
                if non_passing_ids or any_privileged
                else "No hardened baseline controls verified on target workload"
            ),
            verdict=GateVerdict.BYPASSED,
            applicability=host_app,
            evidences=[
                Evidence(
                    source="baseline-snapshot",
                    location=f"project:{project_id}/{anchor_node_id}",
                    summary=f"non_passing_controls={non_passing_ids}, privileged={any_privileged}",
                )
            ],
        )

    return [persistence_gate, priv_gate]


def _is_precondition_satisfied(
    condition: str,
    *,
    store: GraphStore,
    project_id: str,
    context_nodes: Sequence[SecurityNode],
    target_node: SecurityNode | None = None,
) -> bool:
    """Deterministically evaluate a single local ``requires_all`` precondition token."""
    raw = condition.strip()
    if not raw:
        return True
    lower = raw.lower()
    node_by_id = {n.node_id: n for n in context_nodes}

    # 1. Explicit node presence / reachability check: "node:<id>" or direct node_id in context
    if lower.startswith("node:"):
        target_id = raw[5:].strip()
        return target_id in node_by_id
    if raw in node_by_id:
        return True

    # 2. Explicit "<node_id>.<attr>=<value>" assertion
    if "=" in raw:
        lhs, expected_val = raw.split("=", 1)
        if "." in lhs:
            nid, attr = lhs.rsplit(".", 1)
            target = node_by_id.get(nid.strip()) or store.get_node(
                nid.strip(), project_id=project_id
            )
            if target is None:
                return False
            actual = target.attributes.get(attr.strip())
            if isinstance(actual, bool):
                return str(actual).lower() == expected_val.strip().lower()
            return str(actual).strip().lower() == expected_val.strip().lower()

    # 3. Built-in semantic predicates evaluated over the reachable context
    if lower == "credential_exposed":
        return any(
            bool(n.attributes.get("credential_exposed"))
            or bool(n.attributes.get("imdsv1"))
            or bool(n.attributes.get("secret_exposed"))
            for n in context_nodes
        )
    if lower == "network_reachable":
        def _is_network_reachable_node(n: SecurityNode) -> bool:
            attrs = n.attributes
            if (
                bool(attrs.get("isolated"))
                or attrs.get("public") is False
                or attrs.get("public_exposed") is False
                or attrs.get("network_reachable") is False
            ):
                return False
            if (
                bool(attrs.get("public_exposed"))
                or bool(attrs.get("network_reachable"))
                or bool(attrs.get("egress_open"))
            ):
                return True
            if n.node_type in (NodeType.NETWORK_ENTRY, NodeType.INGRESS_ROUTE):
                return bool(attrs.get("public")) or (
                    str(attrs.get("cidr") or "").strip() in ("0.0.0.0/0", "::/0")
                )
            return False

        return any(_is_network_reachable_node(n) for n in context_nodes)
    if lower in ("no_mfa", "mfa_disabled"):
        if target_node is not None and target_node.node_type == NodeType.IAM_ROLE:
            return not bool(target_node.attributes.get("mfa_required"))
        iam_roles = [n for n in context_nodes if n.node_type == NodeType.IAM_ROLE]
        return bool(iam_roles) and any(not bool(r.attributes.get("mfa_required")) for r in iam_roles)
    if lower == "privileged_runtime":
        return any(
            n.node_type in (NodeType.HOST, NodeType.CONTAINER)
            and bool(n.attributes.get("privileged"))
            for n in context_nodes
        )

    # 4. Generic boolean fact or declared satisfied_preconditions tag on any context node
    for node in context_nodes:
        if node.attributes.get(raw) is True or node.attributes.get(lower) is True:
            return True
        declared = node.attributes.get("satisfied_preconditions")
        if isinstance(declared, (list, tuple, set)) and (raw in declared or lower in declared):
            return True
    return False


def evaluate_edge_preconditions(
    *,
    store: GraphStore,
    path_edges: Sequence[SecurityEdge],
    context_nodes: Sequence[SecurityNode],
    project_id: str,
) -> list[ControlGate]:
    """Evaluate local ``requires_all`` AND preconditions attached to edges on a chain path."""
    gates: list[ControlGate] = []
    node_by_id = {n.node_id: n for n in context_nodes}
    for idx, edge in enumerate(path_edges, start=1):
        conditions = tuple(c.strip() for c in edge.requires_all if str(c).strip())
        if not conditions:
            continue
        target_node = node_by_id.get(edge.target_id) or store.get_node(
            edge.target_id, project_id=project_id
        )
        missing = [
            cond
            for cond in conditions
            if not _is_precondition_satisfied(
                cond,
                store=store,
                project_id=project_id,
                context_nodes=context_nodes,
                target_node=target_node,
            )
        ]
        layer = target_node.layer if target_node is not None else ControlLayer.IDENTITY
        stage = (
            KillChainStage.LATERAL_MOVEMENT
            if target_node is not None
            and target_node.node_type in (NodeType.CLOUD_RESOURCE, NodeType.CROWN_JEWEL)
            else KillChainStage.PRIVILEGE_ESCALATION
        )
        rel_name = edge_rel_name(edge.relation)
        if missing:
            gate = ControlGate(
                gate_id=f"gate-precond-{idx}-{edge.source_id}->{edge.target_id}",
                layer=layer,
                stage=stage,
                node_id=edge.target_id,
                description=(
                    f"Edge precondition unsatisfied on {edge.source_id} -[{rel_name}]-> "
                    f"{edge.target_id}: missing {missing}"
                ),
                verdict=GateVerdict.BLOCKED,
                requires_all=conditions,
                evidences=[
                    Evidence(
                        source="edge-precondition",
                        location=f"{edge.source_id}->{edge.target_id}",
                        summary=(
                            f"requires_all={list(conditions)}, missing={missing}, "
                            f"satisfied={[c for c in conditions if c not in missing]}"
                        ),
                    )
                ],
            )
        else:
            gate = ControlGate(
                gate_id=f"gate-precond-{idx}-{edge.source_id}->{edge.target_id}",
                layer=layer,
                stage=stage,
                node_id=edge.target_id,
                description=(
                    f"All edge preconditions satisfied on {edge.source_id} -[{rel_name}]-> "
                    f"{edge.target_id}: {list(conditions)}"
                ),
                verdict=GateVerdict.BYPASSED,
                requires_all=conditions,
                evidences=[
                    Evidence(
                        source="edge-precondition",
                        location=f"{edge.source_id}->{edge.target_id}",
                        summary=f"requires_all={list(conditions)}, all_satisfied=True",
                    )
                ],
            )
        enforce_verdict_evidence(gate)
        gates.append(gate)
    return gates


def _has_identity_pivot_guardrail(role: SecurityNode) -> bool:
    """Return True if assuming ``role`` is gated by an MFA, trust-policy, or ExternalId guardrail."""
    return (
        bool(role.attributes.get("mfa_required"))
        or bool(role.attributes.get("trust_policy_restricted"))
        or bool(role.attributes.get("external_id_required"))
    )


def evaluate_identity_pivot_gates(
    *,
    path_nodes: Sequence[SecurityNode],
    path_edges: Sequence[SecurityEdge],
) -> list[ControlGate]:
    """Evaluate Identity Pivot transitions (e.g., role-to-role ``CAN_ASSUME_ROLE``) on a path.

    This gate evaluates strictly whether the role-assumption transition itself is
    controlled by trust/MFA/ExternalId guardrails. Over-privileged IAM permissions
    on the target role remain expressed orthogonally by ``gate-p1-lateral`` and
    ``gate-p2-iam``.
    """
    pivoted_roles, pivot_edges = detect_identity_pivots(path_nodes, path_edges)
    if not pivoted_roles or not pivot_edges:
        return []

    pivot_hops = [f"{e.source_id}->{e.target_id}" for e in pivot_edges]
    guarded_roles = [role for role in pivoted_roles if _has_identity_pivot_guardrail(role)]
    if guarded_roles:
        primary_role = next(
            (role for role in guarded_roles if is_privileged_iam(role)),
            guarded_roles[0],
        )
        gate = ControlGate(
            gate_id="gate-p2-identity-pivot",
            layer=ControlLayer.IDENTITY,
            stage=KillChainStage.PRIVILEGE_ESCALATION,
            node_id=primary_role.node_id,
            description=(
                f"Identity pivot blocked by trust/MFA guardrails on {primary_role.node_id} "
                f"(hops={pivot_hops})"
            ),
            verdict=GateVerdict.BLOCKED,
            evidences=[
                Evidence(
                    source="iam-identity-pivot",
                    location=primary_role.node_id,
                    summary=(
                        f"pivot_hops={pivot_hops}, privileged={is_privileged_iam(primary_role)}, "
                        f"mfa_required={bool(primary_role.attributes.get('mfa_required'))}, "
                        f"trust_policy_restricted="
                        f"{bool(primary_role.attributes.get('trust_policy_restricted'))}, "
                        f"external_id_required="
                        f"{bool(primary_role.attributes.get('external_id_required'))}"
                    ),
                )
            ],
        )
    else:
        primary_role = next(
            (role for role in pivoted_roles if is_privileged_iam(role)),
            pivoted_roles[0],
        )
        gate = ControlGate(
            gate_id="gate-p2-identity-pivot",
            layer=ControlLayer.IDENTITY,
            stage=KillChainStage.PRIVILEGE_ESCALATION,
            node_id=primary_role.node_id,
            description=(
                f"Identity pivot permits unguarded role assumption into {primary_role.node_id} "
                f"(hops={pivot_hops})"
            ),
            verdict=GateVerdict.BYPASSED,
            evidences=[
                Evidence(
                    source="iam-identity-pivot",
                    location=primary_role.node_id,
                    summary=(
                        f"pivot_hops={pivot_hops}, privileged={is_privileged_iam(primary_role)}, "
                        f"mfa_required={bool(primary_role.attributes.get('mfa_required'))}, "
                        f"trust_policy_restricted="
                        f"{bool(primary_role.attributes.get('trust_policy_restricted'))}, "
                        f"external_id_required="
                        f"{bool(primary_role.attributes.get('external_id_required'))}"
                    ),
                )
            ],
        )
    enforce_verdict_evidence(gate)
    return [gate]


def clone_gate(gate: ControlGate) -> ControlGate:
    return ControlGate(
        gate_id=gate.gate_id,
        layer=gate.layer,
        description=gate.description,
        verdict=gate.verdict,
        evidences=list(gate.evidences),
        stage=gate.stage,
        priority=gate.priority,
        node_id=gate.node_id,
        verification_level=gate.verification_level,
        confidence=gate.confidence,
        applicability=gate.applicability,
        detection_coverage=gate.detection_coverage,
        requires_all=gate.requires_all,
        epistemic_state=gate.epistemic_state,
        scope=gate.scope,
        freshness_degraded=gate.freshness_degraded,
    )


__all__ = [
    "build_lateral_gate",
    "clone_gate",
    "evaluate_edge_preconditions",
    "evaluate_edr_gate",
    "evaluate_identity_pivot_gates",
    "evaluate_non_sink_p2_gates",
    "evaluate_p2_gates",
]
