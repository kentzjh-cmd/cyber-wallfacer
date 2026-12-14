"""Wallbreaker (破壁人) deterministic P1->P2->P3 Cyber Kill Chain reverse-deduction engine."""

from __future__ import annotations

from collections.abc import Sequence
from pathlib import Path

from wallfacer.agentcore import enforce_verdict_evidence
from wallfacer.deduction.cve_verifier import deduce_cve_chains
from wallfacer.deduction.engine_gates import (
    build_lateral_gate,
    clone_gate,
    evaluate_edge_preconditions,
    evaluate_edr_gate,
    evaluate_identity_pivot_gates,
    evaluate_non_sink_p2_gates,
    evaluate_p2_gates,
)
from wallfacer.deduction.engine_impact import assess_impact, collect_blast_radius
from wallfacer.deduction.engine_p3 import evaluate_p3_gates
from wallfacer.deduction.engine_paths import (
    collect_path_control_nodes,
    collect_path_edges,
    dedupe_nodes,
    find_forward_paths,
    resolve_nodes,
)
from wallfacer.deduction.policies import infer_anchor_primitive
from wallfacer.graph import GraphStore
from wallfacer.graph.attributes import is_active_sink
from wallfacer.models import (
    AnchorMode,
    AttackChain,
    ControlGate,
    Evidence,
    GateApplicability,
    GateVerdict,
    ImpactLevel,
    KillChainStage,
    NodeType,
    PrimitiveType,
    SecurityNode,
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

        blast_nodes = collect_blast_radius(
            store, anchor_node_id, project_id, min_confidence=self.min_confidence
        )
        eval_nodes = (
            blast_nodes
            if anchor.node_type == NodeType.CODE_SINK
            else dedupe_nodes([anchor, *blast_nodes])
        )
        impact_level, crown_jewels = assess_impact(eval_nodes)
        iam_roles = sorted(
            n.node_id for n in eval_nodes if n.node_type == NodeType.IAM_ROLE
        )
        cloud_resources = sorted(
            n.node_id for n in eval_nodes if n.node_type == NodeType.CLOUD_RESOURCE
        )

        # P1-A: Lateral movement & objective impact (never marks missing crown jewel as BLOCKED)
        lateral_gate = build_lateral_gate(
            project_id=project_id,
            anchor_node_id=anchor_node_id,
            impact_level=impact_level,
            crown_jewels=crown_jewels,
            cloud_resources=cloud_resources,
            iam_roles=iam_roles,
        )

        # P1-B: EDR silent/evasion status (checked against control-plane applicability matrix)
        primitive = infer_anchor_primitive(anchor)
        edr_gate = evaluate_edr_gate(
            store,
            anchor_node_id,
            eval_nodes,
            project_id,
            primitive=primitive,
            min_confidence=self.min_confidence,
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
        p2_gates = evaluate_p2_gates(
            eval_nodes,
            project_id,
            anchor_node_id,
            primitive=primitive,
            store=store,
            min_confidence=self.min_confidence,
        )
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
            path_nodes = resolve_nodes(store, path, project_id)
            # Scope boundary: in deduce_from_sink, path_edges come from backward_paths
            # (entry -> sink), so identity-pivot and edge requires_all gates evaluate
            # the entry path only (not post-sink forward blast-radius edges). Use
            # assume_breach or deduce_from_crown_jewels for full-path evaluation.
            path_edges = collect_path_edges(
                store, path, project_id, min_confidence=self.min_confidence
            )
            context_nodes = dedupe_nodes([*path_nodes, *eval_nodes])
            pivot_gates = evaluate_identity_pivot_gates(
                path_nodes=path_nodes, path_edges=path_edges
            )
            precond_gates = evaluate_edge_preconditions(
                store=store,
                path_edges=path_edges,
                context_nodes=context_nodes,
                project_id=project_id,
            )
            p3_gates, hypothesis = evaluate_p3_gates(
                store=store,
                path=path,
                anchor=anchor,
                project_id=project_id,
                chain_id=chain_id,
                primitive=primitive,
                min_confidence=self.min_confidence,
            )
            for gate in p3_gates:
                enforce_verdict_evidence(gate)

            p1_gates = (
                [clone_gate(lateral_gate)] if lateral_gate is not None else []
            ) + [clone_gate(edr_gate)]
            chain = AttackChain(
                chain_id=chain_id,
                target_node_id=anchor_node_id,
                anchor_node_id=anchor_node_id,
                path_node_ids=path,
                gates=[
                    *p1_gates,
                    *(clone_gate(g) for g in p2_gates),
                    *pivot_gates,
                    *precond_gates,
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

        blast_nodes = collect_blast_radius(
            store, breached_node_id, project_id, min_confidence=self.min_confidence
        )
        forward_paths = find_forward_paths(
            store, breached_node_id, project_id, min_confidence=self.min_confidence
        )
        if not forward_paths:
            forward_paths = [[breached_node_id]]

        primitive = infer_anchor_primitive(anchor)
        chains: list[AttackChain] = []
        for idx, path in enumerate(forward_paths, start=1):
            path_nodes = resolve_nodes(store, path, project_id)
            control_nodes = collect_path_control_nodes(
                store, path_nodes, project_id, min_confidence=self.min_confidence
            )
            impact_level, crown_jewels = assess_impact(path_nodes)
            iam_roles = sorted(
                n.node_id for n in path_nodes if n.node_type == NodeType.IAM_ROLE
            )
            cloud_resources = sorted(
                n.node_id for n in path_nodes if n.node_type == NodeType.CLOUD_RESOURCE
            )

            lateral_gate = build_lateral_gate(
                project_id=project_id,
                anchor_node_id=breached_node_id,
                impact_level=impact_level,
                crown_jewels=crown_jewels,
                cloud_resources=cloud_resources,
                iam_roles=iam_roles,
            )
            edr_gate = evaluate_edr_gate(
                store,
                breached_node_id,
                control_nodes,
                project_id,
                primitive=primitive,
                min_confidence=self.min_confidence,
            )
            enforce_verdict_evidence(edr_gate)

            p2_gates = evaluate_non_sink_p2_gates(
                control_nodes,
                path_nodes,
                project_id,
                breached_node_id,
                primitive=primitive,
                store=store,
                min_confidence=self.min_confidence,
            )
            path_edges = collect_path_edges(
                store, path, project_id, min_confidence=self.min_confidence
            )
            pivot_gates = evaluate_identity_pivot_gates(
                path_nodes=path_nodes, path_edges=path_edges
            )
            precond_gates = evaluate_edge_preconditions(
                store=store,
                path_edges=path_edges,
                context_nodes=dedupe_nodes([*control_nodes, *path_nodes]),
                project_id=project_id,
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
                gates=[*p1_gates, *p2_gates, *pivot_gates, *precond_gates, assumed_gate],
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
            path_nodes = resolve_nodes(store, path, project_id)
            control_nodes = collect_path_control_nodes(
                store, path_nodes, project_id, min_confidence=self.min_confidence
            )
            primitive = _infer_path_primitive(path_nodes, crown_jewel)
            iam_roles = sorted(
                n.node_id for n in path_nodes if n.node_type == NodeType.IAM_ROLE
            )
            cloud_resources = sorted(
                n.node_id for n in path_nodes if n.node_type == NodeType.CLOUD_RESOURCE
            )

            lateral_gate = build_lateral_gate(
                project_id=project_id,
                anchor_node_id=crown_jewel.node_id,
                impact_level=ImpactLevel.CRITICAL,
                crown_jewels=[crown_jewel.node_id],
                cloud_resources=cloud_resources,
                iam_roles=iam_roles,
            )
            edr_gate = evaluate_edr_gate(
                store,
                crown_jewel.node_id,
                control_nodes,
                project_id,
                primitive=primitive,
                min_confidence=self.min_confidence,
            )
            enforce_verdict_evidence(edr_gate)

            p2_gates = evaluate_non_sink_p2_gates(
                control_nodes,
                path_nodes,
                project_id,
                crown_jewel.node_id,
                primitive=primitive,
                store=store,
                min_confidence=self.min_confidence,
            )
            path_edges = collect_path_edges(
                store, path, project_id, min_confidence=self.min_confidence
            )
            pivot_gates = evaluate_identity_pivot_gates(
                path_nodes=path_nodes, path_edges=path_edges
            )
            precond_gates = evaluate_edge_preconditions(
                store=store,
                path_edges=path_edges,
                context_nodes=dedupe_nodes([*control_nodes, *path_nodes]),
                project_id=project_id,
            )
            for gate in p2_gates:
                enforce_verdict_evidence(gate)

            p3_gates, hypothesis = evaluate_p3_gates(
                store=store,
                path=path,
                anchor=crown_jewel,
                project_id=project_id,
                chain_id=chain_id,
                primitive=primitive,
                min_confidence=self.min_confidence,
            )
            for gate in p3_gates:
                enforce_verdict_evidence(gate)

            p1_gates = ([lateral_gate] if lateral_gate is not None else []) + [edr_gate]
            chain = AttackChain(
                chain_id=chain_id,
                target_node_id=crown_jewel.node_id,
                anchor_node_id=crown_jewel.node_id,
                path_node_ids=path,
                gates=[*p1_gates, *p2_gates, *pivot_gates, *precond_gates, *p3_gates],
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


__all__ = ["WallbreakerDeductionEngine"]
