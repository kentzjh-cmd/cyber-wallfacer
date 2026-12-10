"""Wallbreaker (破壁人) deterministic P1->P2->P3 Cyber Kill Chain reverse-deduction engine."""

from __future__ import annotations

from collections.abc import Sequence
from pathlib import Path

from wallfacer.agentcore import enforce_verdict_evidence
from wallfacer.deduction.cve_verifier import deduce_cve_chains
from wallfacer.deduction.policies import (
    PASSING_BASELINE_STATUSES,
    WAF_MODE_PRECEDENCE,
    collect_waf_policies,
    evaluate_edr_posture,
    evaluate_gate_applicability,
    infer_anchor_primitive,
    infer_edr_detection_coverage,
    normalize_waf_mode,
    waf_rule_matches_vuln,
)
from wallfacer.graph import GraphStore
from wallfacer.graph.attributes import is_active_sink
from wallfacer.models import (
    AnchorMode,
    AttackChain,
    ControlGate,
    ControlLayer,
    DetectionCoverage,
    Evidence,
    ExploitHypothesis,
    GateApplicability,
    GateVerdict,
    ImpactLevel,
    KillChainStage,
    NodeType,
    PrimitiveType,
    RelationType,
    SecurityNode,
    VerificationLevel,
)

_NON_LATERAL_RELATIONS: frozenset[str] = frozenset(
    {
        RelationType.MONITORED_BY.value,
        RelationType.DETECTED_BY.value,
        RelationType.HAS_BASELINE.value,
        RelationType.PROTECTED_BY.value,
        RelationType.HAS_RULE.value,
        RelationType.GUARDED_BY_AUTH.value,
    }
)


def _infer_anchor_mode(anchor: SecurityNode) -> AnchorMode:
    if anchor.node_type in (NodeType.HOST, NodeType.CONTAINER):
        return AnchorMode.WORKLOAD
    if anchor.node_type == NodeType.IAM_ROLE:
        return AnchorMode.IDENTITY
    if anchor.node_type == NodeType.CROWN_JEWEL:
        return AnchorMode.CROWN_JEWEL
    return AnchorMode.CODE_SINK


def _infer_path_primitive(
    path_nodes: Sequence[SecurityNode],
    fallback_anchor: SecurityNode,
) -> PrimitiveType:
    for node in path_nodes:
        if node.node_type == NodeType.CODE_SINK:
            return infer_anchor_primitive(node)
    if any(node.node_type == NodeType.IAM_ROLE for node in path_nodes):
        return PrimitiveType.IDENTITY_ABUSE
    if any(node.node_type == NodeType.VULNERABILITY for node in path_nodes):
        return PrimitiveType.SUPPLY_CHAIN
    if fallback_anchor.node_type == NodeType.CROWN_JEWEL:
        return PrimitiveType.DATA_QUERY
    return infer_anchor_primitive(fallback_anchor)


def _edge_rel_name(rel: RelationType | str) -> str:
    return rel.value if isinstance(rel, RelationType) else str(rel)


def _is_privileged_iam(node: SecurityNode) -> bool:
    """Return True if an IAM_ROLE node grants admin or wildcard privileges."""
    if bool(node.attributes.get("is_admin")):
        return True
    perms = node.attributes.get("permissions", [])
    if isinstance(perms, (list, tuple, set)):
        for perm in perms:
            if isinstance(perm, str) and ("*" in perm or "admin" in perm.lower()):
                return True
    return False


def _assess_impact(blast_nodes: list[SecurityNode]) -> tuple[ImpactLevel, list[str]]:
    """Compute blast-radius ImpactLevel and reachable CROWN_JEWEL IDs."""
    crown_jewels = sorted(
        n.node_id for n in blast_nodes if n.node_type == NodeType.CROWN_JEWEL
    )
    if crown_jewels:
        return ImpactLevel.CRITICAL, crown_jewels

    cloud_resources = [n for n in blast_nodes if n.node_type == NodeType.CLOUD_RESOURCE]
    iam_roles = [n for n in blast_nodes if n.node_type == NodeType.IAM_ROLE]
    if cloud_resources or any(_is_privileged_iam(r) for r in iam_roles):
        return ImpactLevel.HIGH, []

    runtimes = [n for n in blast_nodes if n.node_type in (NodeType.CONTAINER, NodeType.HOST)]
    if any(bool(rt.attributes.get("privileged")) for rt in runtimes):
        return ImpactLevel.MEDIUM, []

    return ImpactLevel.LOW, []


class WallbreakerDeductionEngine:
    """Deterministic Kill Chain tail-first deduction engine (P1 -> P2 -> P3)."""

    def __init__(self, min_confidence: float = 0.75) -> None:
        self.min_confidence = min_confidence

    def deduce_all_sinks(
        self,
        store: GraphStore,
        project_id: str = "default",
    ) -> list[AttackChain]:
        """Run reverse deduction anchored at every ``CODE_SINK`` in ``project_id``."""
        sinks = sorted(
            (
                n
                for n in store.list_nodes(project_id=project_id)
                if n.node_type == NodeType.CODE_SINK and is_active_sink(n)
            ),
            key=lambda n: n.node_id,
        )
        all_chains: list[AttackChain] = []
        for sink in sinks:
            all_chains.extend(self.deduce_chains(store, sink.node_id, project_id=project_id))
        return all_chains

    def deduce_component_cves(
        self,
        store: GraphStore,
        project_id: str = "default",
        *,
        code_roots: Sequence[str | Path] = (),
        min_severity: str = "HIGH",
    ) -> list[AttackChain]:
        """Run white-box reachability and runtime precondition deduction on system/component CVEs."""
        return deduce_cve_chains(
            store,
            project_id=project_id,
            code_roots=code_roots,
            min_severity=min_severity,
            min_confidence=self.min_confidence,
        )

    def deduce_chains(
        self,
        store: GraphStore,
        anchor_node_id: str,
        project_id: str = "default",
        *,
        anchor_mode: AnchorMode | None = None,
    ) -> list[AttackChain]:
        """Trace and prioritize chains from ``anchor_node_id`` evaluating P1->P2->P3 gates."""
        anchor = store.get_node(anchor_node_id, project_id=project_id)
        if anchor is None:
            return []
        if anchor.node_type == NodeType.CODE_SINK and not is_active_sink(anchor):
            # Dismissed or stale findings must not enter the kill chain.
            return []

        resolved_mode = anchor_mode or _infer_anchor_mode(anchor)
        if resolved_mode == AnchorMode.CROWN_JEWEL and anchor.node_type == NodeType.CROWN_JEWEL:
            return self._deduce_single_crown_jewel(store, anchor, project_id)

        blast_nodes = self._collect_blast_radius(store, anchor_node_id, project_id)
        eval_nodes = (
            blast_nodes
            if anchor.node_type == NodeType.CODE_SINK
            else self._dedupe_nodes([anchor, *blast_nodes])
        )
        impact_level, crown_jewels = _assess_impact(eval_nodes)
        iam_roles = sorted(
            n.node_id for n in eval_nodes if n.node_type == NodeType.IAM_ROLE
        )
        cloud_resources = sorted(
            n.node_id for n in eval_nodes if n.node_type == NodeType.CLOUD_RESOURCE
        )

        # P1-A: Lateral movement & objective impact (never marks missing crown jewel as BLOCKED)
        lateral_gate = self._build_lateral_gate(
            project_id=project_id,
            anchor_node_id=anchor_node_id,
            impact_level=impact_level,
            crown_jewels=crown_jewels,
            cloud_resources=cloud_resources,
            iam_roles=iam_roles,
        )

        # P1-B: EDR silent/evasion status (checked against control-plane applicability matrix)
        primitive = infer_anchor_primitive(anchor)
        edr_gate = self._evaluate_edr_gate(
            store,
            anchor_node_id,
            eval_nodes,
            project_id,
            primitive=primitive,
        )
        enforce_verdict_evidence(edr_gate)

        # P1 Early Pruning: ONLY when low impact AND EDR is Applicable and online in block mode
        if (
            impact_level == ImpactLevel.LOW
            and edr_gate.applicability == GateApplicability.APPLICABLE
            and edr_gate.verdict == GateVerdict.BLOCKED
        ):
            pruned = AttackChain(
                chain_id=f"{project_id}:{anchor_node_id}:pruned-p1",
                target_node_id=anchor_node_id,
                anchor_node_id=anchor_node_id,
                path_node_ids=[anchor_node_id],
                gates=[edr_gate],
                project_id=project_id,
                blast_radius_node_ids=[n.node_id for n in blast_nodes],
                crown_jewel_ids=[],
                impact_level=impact_level,
                anchor_mode=resolved_mode,
            )
            pruned.refresh_status()
            store.save_chain(pruned)
            return [pruned]

        # P2: Persistence & Privilege Escalation
        p2_gates = self._evaluate_p2_gates(eval_nodes, project_id, anchor_node_id)
        for gate in p2_gates:
            enforce_verdict_evidence(gate)

        # P3: Trace all entry paths and instantiate independent AttackChains (multi-path OR)
        backward_paths = store.find_backward_paths(
            anchor_node_id,
            project_id=project_id,
            min_confidence=self.min_confidence,
        )
        if not backward_paths:
            backward_paths = [[anchor_node_id]]

        chains: list[AttackChain] = []
        for idx, path in enumerate(backward_paths, start=1):
            chain_id = f"{project_id}:{anchor_node_id}:{idx}"
            p3_gates, hypothesis = self._evaluate_p3_gates(
                store=store,
                path=path,
                anchor=anchor,
                project_id=project_id,
                chain_id=chain_id,
                primitive=primitive,
            )
            for gate in p3_gates:
                enforce_verdict_evidence(gate)

            p1_gates = (
                [self._clone_gate(lateral_gate)] if lateral_gate is not None else []
            ) + [self._clone_gate(edr_gate)]
            chain = AttackChain(
                chain_id=chain_id,
                target_node_id=anchor_node_id,
                anchor_node_id=anchor_node_id,
                path_node_ids=path,
                gates=[
                    *p1_gates,
                    *(self._clone_gate(g) for g in p2_gates),
                    *p3_gates,
                ],
                project_id=project_id,
                exploit_hypothesis=hypothesis,
                blast_radius_node_ids=[n.node_id for n in blast_nodes],
                crown_jewel_ids=list(crown_jewels),
                impact_level=impact_level,
                anchor_mode=resolved_mode,
            )
            chain.refresh_status()
            store.save_chain(chain)
            chains.append(chain)

        return chains

    def deduce_from_crown_jewels(
        self,
        store: GraphStore,
        project_id: str = "default",
        *,
        crown_jewel_ids: Sequence[str] = (),
    ) -> list[AttackChain]:
        """Reverse-enumerate all reachable paths ending at Crown Jewels (including sinkless config/IAM paths)."""
        declared_ids = set(crown_jewel_ids)
        targets_by_id: dict[str, SecurityNode] = {}
        for node in store.list_nodes(project_id=project_id):
            if node.node_type == NodeType.CROWN_JEWEL or node.node_id in declared_ids:
                targets_by_id[node.node_id] = node
        all_chains: list[AttackChain] = []
        for nid in sorted(targets_by_id):
            all_chains.extend(self._deduce_single_crown_jewel(store, targets_by_id[nid], project_id))
        return all_chains

    def assume_breach(
        self,
        store: GraphStore,
        breached_node_id: str,
        project_id: str = "default",
    ) -> list[AttackChain]:
        """Deduce post-compromise forward impact and P1/P2 controls assuming ``breached_node_id`` is compromised."""
        anchor = store.get_node(breached_node_id, project_id=project_id)
        if anchor is None:
            return []

        blast_nodes = self._collect_blast_radius(store, breached_node_id, project_id)
        forward_paths = self._find_forward_paths(store, breached_node_id, project_id)
        if not forward_paths:
            forward_paths = [[breached_node_id]]

        primitive = infer_anchor_primitive(anchor)
        chains: list[AttackChain] = []
        for idx, path in enumerate(forward_paths, start=1):
            path_nodes = self._resolve_nodes(store, path, project_id)
            control_nodes = self._collect_path_control_nodes(store, path_nodes, project_id)
            impact_level, crown_jewels = _assess_impact(path_nodes)
            iam_roles = sorted(
                n.node_id for n in path_nodes if n.node_type == NodeType.IAM_ROLE
            )
            cloud_resources = sorted(
                n.node_id for n in path_nodes if n.node_type == NodeType.CLOUD_RESOURCE
            )

            lateral_gate = self._build_lateral_gate(
                project_id=project_id,
                anchor_node_id=breached_node_id,
                impact_level=impact_level,
                crown_jewels=crown_jewels,
                cloud_resources=cloud_resources,
                iam_roles=iam_roles,
            )
            edr_gate = self._evaluate_edr_gate(
                store,
                breached_node_id,
                control_nodes,
                project_id,
                primitive=primitive,
            )
            enforce_verdict_evidence(edr_gate)

            p2_gates = self._evaluate_non_sink_p2_gates(
                control_nodes, path_nodes, project_id, breached_node_id
            )
            for gate in p2_gates:
                enforce_verdict_evidence(gate)

            assumed_gate = ControlGate(
                gate_id="gate-p3-assumed-breach",
                layer=anchor.layer,
                stage=KillChainStage.INITIAL_ACCESS,
                node_id=breached_node_id,
                description=(
                    f"Initial compromise assumed at {breached_node_id} "
                    f"({anchor.node_type.value})"
                ),
                verdict=GateVerdict.BYPASSED,
                evidences=[
                    Evidence(
                        source="assume-breach",
                        location=f"project:{project_id}/{breached_node_id}",
                        summary=(
                            f"Assume Breach starting point: node={breached_node_id}, "
                            f"type={anchor.node_type.value}, primitive={primitive.value}"
                        ),
                    )
                ],
            )
            enforce_verdict_evidence(assumed_gate)

            p1_gates = ([lateral_gate] if lateral_gate is not None else []) + [edr_gate]
            chain = AttackChain(
                chain_id=f"{project_id}:assume-breach:{breached_node_id}:{idx}",
                target_node_id=path[-1],
                anchor_node_id=breached_node_id,
                path_node_ids=path,
                gates=[*p1_gates, *p2_gates, assumed_gate],
                project_id=project_id,
                blast_radius_node_ids=[n.node_id for n in blast_nodes],
                crown_jewel_ids=list(crown_jewels),
                impact_level=impact_level,
                anchor_mode=AnchorMode.ASSUME_BREACH,
            )
            chain.refresh_status()
            store.save_chain(chain)
            chains.append(chain)

        return chains

    def _deduce_single_crown_jewel(
        self,
        store: GraphStore,
        crown_jewel: SecurityNode,
        project_id: str,
    ) -> list[AttackChain]:
        backward_paths = store.find_backward_paths(
            crown_jewel.node_id,
            project_id=project_id,
            min_confidence=self.min_confidence,
        )
        if not backward_paths:
            return []

        chains: list[AttackChain] = []
        for idx, path in enumerate(backward_paths, start=1):
            chain_id = f"{project_id}:cj:{crown_jewel.node_id}:{idx}"
            path_nodes = self._resolve_nodes(store, path, project_id)
            control_nodes = self._collect_path_control_nodes(store, path_nodes, project_id)
            primitive = _infer_path_primitive(path_nodes, crown_jewel)
            iam_roles = sorted(
                n.node_id for n in path_nodes if n.node_type == NodeType.IAM_ROLE
            )
            cloud_resources = sorted(
                n.node_id for n in path_nodes if n.node_type == NodeType.CLOUD_RESOURCE
            )

            lateral_gate = self._build_lateral_gate(
                project_id=project_id,
                anchor_node_id=crown_jewel.node_id,
                impact_level=ImpactLevel.CRITICAL,
                crown_jewels=[crown_jewel.node_id],
                cloud_resources=cloud_resources,
                iam_roles=iam_roles,
            )
            edr_gate = self._evaluate_edr_gate(
                store,
                crown_jewel.node_id,
                control_nodes,
                project_id,
                primitive=primitive,
            )
            enforce_verdict_evidence(edr_gate)

            p2_gates = self._evaluate_non_sink_p2_gates(
                control_nodes, path_nodes, project_id, crown_jewel.node_id
            )
            for gate in p2_gates:
                enforce_verdict_evidence(gate)

            p3_gates, hypothesis = self._evaluate_p3_gates(
                store=store,
                path=path,
                anchor=crown_jewel,
                project_id=project_id,
                chain_id=chain_id,
                primitive=primitive,
            )
            for gate in p3_gates:
                enforce_verdict_evidence(gate)

            p1_gates = ([lateral_gate] if lateral_gate is not None else []) + [edr_gate]
            chain = AttackChain(
                chain_id=chain_id,
                target_node_id=crown_jewel.node_id,
                anchor_node_id=crown_jewel.node_id,
                path_node_ids=path,
                gates=[*p1_gates, *p2_gates, *p3_gates],
                project_id=project_id,
                exploit_hypothesis=hypothesis,
                blast_radius_node_ids=[n.node_id for n in path_nodes],
                crown_jewel_ids=[crown_jewel.node_id],
                impact_level=ImpactLevel.CRITICAL,
                anchor_mode=AnchorMode.CROWN_JEWEL,
            )
            chain.refresh_status()
            store.save_chain(chain)
            chains.append(chain)

        return chains

    @staticmethod
    def _dedupe_nodes(nodes: Sequence[SecurityNode]) -> list[SecurityNode]:
        by_id: dict[str, SecurityNode] = {}
        for node in nodes:
            by_id.setdefault(node.node_id, node)
        return sorted(by_id.values(), key=lambda n: n.node_id)

    @staticmethod
    def _resolve_nodes(
        store: GraphStore,
        node_ids: Sequence[str],
        project_id: str,
    ) -> list[SecurityNode]:
        resolved: list[SecurityNode] = []
        for nid in node_ids:
            node = store.get_node(nid, project_id=project_id)
            if node is not None:
                resolved.append(node)
        return resolved

    def _collect_path_control_nodes(
        self,
        store: GraphStore,
        path_nodes: Sequence[SecurityNode],
        project_id: str,
    ) -> list[SecurityNode]:
        merged: dict[str, SecurityNode] = {n.node_id: n for n in path_nodes}
        for node in path_nodes:
            for edge in store.outgoing(node.node_id, project_id=project_id):
                if edge.confidence < self.min_confidence:
                    continue
                if _edge_rel_name(edge.relation) in (
                    RelationType.MONITORED_BY.value,
                    RelationType.HAS_BASELINE.value,
                    RelationType.DEPLOYED_ON.value,
                ):
                    target = store.get_node(edge.target_id, project_id=project_id)
                    if target is not None:
                        merged.setdefault(target.node_id, target)
        return sorted(merged.values(), key=lambda n: n.node_id)

    def _find_forward_paths(
        self,
        store: GraphStore,
        start_id: str,
        project_id: str,
        *,
        max_depth: int = 8,
    ) -> list[list[str]]:
        results: list[list[str]] = []

        def _dfs(current_id: str, path: list[str], depth: int) -> None:
            out_edges = [
                edge
                for edge in store.outgoing(current_id, project_id=project_id)
                if edge.confidence >= self.min_confidence
                and edge.target_id not in path
                and _edge_rel_name(edge.relation) not in _NON_LATERAL_RELATIONS
            ]
            out_edges.sort(key=lambda e: (e.target_id, _edge_rel_name(e.relation)))
            if not out_edges or depth >= max_depth:
                if len(path) > 1:
                    results.append(list(path))
                return
            for edge in out_edges:
                _dfs(edge.target_id, [*path, edge.target_id], depth + 1)

        _dfs(start_id, [start_id], 0)
        return results

    @staticmethod
    def _build_lateral_gate(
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

    def _evaluate_non_sink_p2_gates(
        self,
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
            return self._evaluate_p2_gates(control_nodes, project_id, anchor_node_id)
        if iam_roles:
            privileged = [r for r in iam_roles if _is_privileged_iam(r)]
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
        return self._evaluate_p2_gates(control_nodes, project_id, anchor_node_id)

    def _collect_blast_radius(
        self,
        store: GraphStore,
        anchor_node_id: str,
        project_id: str,
    ) -> list[SecurityNode]:
        merged: dict[str, SecurityNode] = {}
        for node in store.find_blast_radius(
            anchor_node_id,
            project_id=project_id,
            min_confidence=self.min_confidence,
        ):
            merged[node.node_id] = node

        # Include blast radius attached to calling endpoints (DEPLOYED_ON on endpoint)
        for edge in store.incoming(anchor_node_id, project_id=project_id):
            if edge.confidence >= self.min_confidence and _edge_rel_name(edge.relation) == RelationType.CALLS.value:
                for node in store.find_blast_radius(
                    edge.source_id,
                    project_id=project_id,
                    min_confidence=self.min_confidence,
                ):
                    if node.node_id != anchor_node_id:
                        merged.setdefault(node.node_id, node)
        return sorted(merged.values(), key=lambda n: n.node_id)

    def _evaluate_edr_gate(
        self,
        store: GraphStore,
        anchor_node_id: str,
        blast_nodes: list[SecurityNode],
        project_id: str,
        *,
        primitive: PrimitiveType = PrimitiveType.CODE_EXEC,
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
            min_confidence=self.min_confidence,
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

    def _evaluate_p2_gates(
        self,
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

    def _evaluate_p3_gates(
        self,
        store: GraphStore,
        path: list[str],
        anchor: SecurityNode,
        project_id: str,
        chain_id: str,
        *,
        primitive: PrimitiveType = PrimitiveType.CODE_EXEC,
    ) -> tuple[list[ControlGate], ExploitHypothesis]:
        nodes = [store.get_node(nid, project_id=project_id) for nid in path]
        valid_nodes = [n for n in nodes if n is not None]
        endpoint_node = next(
            (n for n in reversed(valid_nodes) if n.node_type == NodeType.CODE_ENDPOINT),
            None,
        )
        endpoint = endpoint_node if endpoint_node is not None else anchor
        ingress_nodes = [n for n in valid_nodes if n.node_type == NodeType.INGRESS_ROUTE]
        entry_path = str(endpoint.attributes.get("path") or endpoint.name)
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
            if edge.confidence >= self.min_confidence
            and _edge_rel_name(edge.relation) == RelationType.GUARDED_BY_AUTH.value
        ]
        enforced_auth = False
        for edge in auth_edges:
            auth_node = store.get_node(edge.target_id, project_id=project_id)
            if auth_node is None or auth_node.attributes.get("enforced", True):
                enforced_auth = True
                break

        auth_gate = ControlGate(
            gate_id="gate-p3-auth",
            layer=ControlLayer.CODE,
            stage=KillChainStage.INITIAL_ACCESS,
            node_id=endpoint.node_id,
            description=(
                "Endpoint enforces authentication middleware"
                if enforced_auth
                else f"Endpoint {entry_path} lacks authentication middleware"
            ),
            verdict=GateVerdict.BLOCKED if enforced_auth else GateVerdict.BYPASSED,
            evidences=[
                Evidence(
                    source="code-ast",
                    location=f"{endpoint.attributes.get('file', endpoint.node_id)}:{endpoint.attributes.get('line', 1)}",
                    summary="GUARDED_BY_AUTH enforced" if enforced_auth else "No auth middleware found on route",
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
            min_confidence=self.min_confidence,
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
                        if edge.confidence < self.min_confidence:
                            continue
                        if _edge_rel_name(edge.relation) != RelationType.HAS_RULE.value:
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
                        if public or cidr == "0.0.0.0/0"
                        else f"Internal VPC/network exposure via {net_entry.node_id} ({cidr})"
                    ),
                    verdict=GateVerdict.BYPASSED,
                    evidences=[
                        Evidence(
                            source="cloud-network",
                            location=net_entry.node_id,
                            summary=f"public_exposed={public}, cidr={cidr}",
                        )
                    ],
                )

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

    @staticmethod
    def _clone_gate(gate: ControlGate) -> ControlGate:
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


__all__ = ["WallbreakerDeductionEngine"]
