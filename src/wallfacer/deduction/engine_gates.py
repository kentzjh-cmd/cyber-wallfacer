"""P1 and P2 control-gate evaluation for the Wallbreaker deduction engine.

Every gate is decided from the declared control-plane evidence only: the EDR
posture, the WAF policy set and the IAM attributes of the reached nodes. A gate
that cannot be evidenced stays unresolved instead of being guessed.
"""

from __future__ import annotations

from wallfacer.agentcore import enforce_verdict_evidence
from wallfacer.deduction.engine_impact import is_privileged_iam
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
    SecurityNode,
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
) -> list[ControlGate]:
    runtimes = [
        n for n in control_nodes if n.node_type in (NodeType.CONTAINER, NodeType.HOST)
    ]
    iam_roles = [n for n in path_nodes if n.node_type == NodeType.IAM_ROLE]
    if runtimes:
        return evaluate_p2_gates(control_nodes, project_id, anchor_node_id)
    if iam_roles:
        privileged = [r for r in iam_roles if is_privileged_iam(r)]
        mfa_enforced = all(bool(r.attributes.get("mfa_required")) for r in iam_roles)
        if mfa_enforced and not privileged:
            return [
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
            ]
        target_role = privileged[0] if privileged else iam_roles[0]
        return [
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
        ]
    return evaluate_p2_gates(control_nodes, project_id, anchor_node_id)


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


def evaluate_p2_gates(
    blast_nodes: list[SecurityNode],
    project_id: str,
    anchor_node_id: str,
) -> list[ControlGate]:
    runtimes = [
        n for n in blast_nodes if n.node_type in (NodeType.CONTAINER, NodeType.HOST)
    ]
    if runtimes and all(
        rt.attributes.get("egress_open") is False and rt.attributes.get("readonly_rootfs") is True
        for rt in runtimes
    ):
        persistence_gate = ControlGate(
            gate_id="gate-p2-persistence",
            layer=ControlLayer.CLOUD,
            stage=KillChainStage.PERSISTENCE,
            node_id=runtimes[0].node_id,
            description="Egress blocked and root filesystem is read-only",
            verdict=GateVerdict.BLOCKED,
            evidences=[
                Evidence(
                    source="runtime-config",
                    location=runtimes[0].node_id,
                    summary="egress_open=False, readonly_rootfs=True",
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
            evidences=[
                Evidence(
                    source="runtime-config",
                    location=f"project:{project_id}/{anchor_node_id}",
                    summary="No strict egress+readonly_rootfs isolation on deployed runtime",
                )
            ],
        )

    baselines = [n for n in blast_nodes if n.node_type == NodeType.BASELINE_CONTROL]
    any_privileged = any(bool(rt.attributes.get("privileged")) for rt in runtimes)
    non_passing_ids = [
        b.node_id
        for b in baselines
        if str(b.attributes.get("status", "")).strip().lower()
        not in PASSING_BASELINE_STATUSES
    ]
    all_hardened = bool(baselines) and not non_passing_ids and not any_privileged

    if all_hardened:
        priv_gate = ControlGate(
            gate_id="gate-p2-priv-esc",
            layer=ControlLayer.HOST,
            stage=KillChainStage.PRIVILEGE_ESCALATION,
            node_id=baselines[0].node_id,
            description="All host/container baseline controls passed",
            verdict=GateVerdict.BLOCKED,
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
            evidences=[
                Evidence(
                    source="baseline-snapshot",
                    location=f"project:{project_id}/{anchor_node_id}",
                    summary=f"non_passing_controls={non_passing_ids}, privileged={any_privileged}",
                )
            ],
        )

    return [persistence_gate, priv_gate]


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
    )


__all__ = [
    "build_lateral_gate",
    "clone_gate",
    "evaluate_edr_gate",
    "evaluate_non_sink_p2_gates",
    "evaluate_p2_gates",
]
