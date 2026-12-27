"""Wallbreaker (破壁人) deterministic P1->P2->P3 Cyber Kill Chain reverse-deduction engine."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import TYPE_CHECKING

from wallfacer.agentcore import enforce_verdict_evidence
from wallfacer.agentcore.layer_freshness import (
    DEFAULT_MAX_TIME_DRIFT_SECONDS,
    collect_layer_snapshots,
    degrade_gates_on_skewed_layers,
)
from wallfacer.agentcore.topology import (
    is_confirmed_stateful_finding,
    wire_stateful_finding_topology,
)
from wallfacer.deduction.chain_steps import derive_chain_steps
from wallfacer.deduction.cve_verifier import deduce_cve_chains
from wallfacer.deduction.engine_gates import (
    build_lateral_gate,
    build_pruning_decision,
    clone_gate,
    evaluate_edge_preconditions,
    evaluate_edr_gate,
    evaluate_identity_pivot_gates,
    evaluate_non_sink_p2_gates,
    evaluate_p2_gates,
)
from wallfacer.deduction.engine_impact import (
    assess_impact,
    collect_blast_radius,
    grade_high_value_target,
)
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
    AnchorRole,
    AttackChain,
    ControlGate,
    Evidence,
    ExposureCorridor,
    GateApplicability,
    GateVerdict,
    ImpactLevel,
    KillChainStage,
    NodeType,
    PrimitiveType,
    Reachability,
    ReviewStatus,
    SecurityNode,
    VerificationLevel,
)

_TERMINAL_ANCHOR_TYPES: frozenset[NodeType] = frozenset(
    {
        NodeType.CROWN_JEWEL,
        NodeType.IAM_ROLE,
        NodeType.HOST,
        NodeType.CONTAINER,
        NodeType.CLOUD_RESOURCE,
    }
)

_EXPOSURE_DEFECT_ANCHOR_TYPES: frozenset[NodeType] = frozenset(
    {
        NodeType.CODE_SINK,
        NodeType.VULNERABILITY,
        NodeType.NETWORK_ENTRY,
        NodeType.INGRESS_ROUTE,
    }
)

_CONTROL_MODIFIER_ANCHOR_TYPES: frozenset[NodeType] = frozenset(
    {
        NodeType.WAF_POLICY,
        NodeType.WAF_RULE,
        NodeType.EDR_POLICY,
        NodeType.EDR_AGENT,
        NodeType.BASELINE_CONTROL,
        NodeType.AUTH_MIDDLEWARE,
    }
)

_OPEN_CIDRS: frozenset[str] = frozenset({"0.0.0.0/0", "::/0"})

if TYPE_CHECKING:  # pragma: no cover - typing only
    from wallfacer.deduction.composition import ChainComposition


def resolve_anchor_role(anchor: SecurityNode) -> AnchorRole | None:
    """Return the explicit anchor role of ``anchor``, or None when unrecognized.

    Unrecognized node types must not silently fall back to ``code_sink``.
    """
    if anchor.node_type in _TERMINAL_ANCHOR_TYPES:
        return AnchorRole.TERMINAL_HIGH_VALUE
    if anchor.node_type in _EXPOSURE_DEFECT_ANCHOR_TYPES:
        return AnchorRole.EXPOSURE_DEFECT
    if anchor.node_type == NodeType.RUNTIME_OBSERVATION and is_confirmed_stateful_finding(anchor):
        return AnchorRole.EXPOSURE_DEFECT
    if anchor.node_type in _CONTROL_MODIFIER_ANCHOR_TYPES:
        return AnchorRole.CONTROL_CONTEXT_MODIFIER
    return None


def _infer_anchor_mode(anchor: SecurityNode) -> AnchorMode | None:
    if anchor.node_type in (NodeType.HOST, NodeType.CONTAINER):
        return AnchorMode.WORKLOAD
    if anchor.node_type == NodeType.IAM_ROLE:
        return AnchorMode.IDENTITY
    if anchor.node_type == NodeType.CROWN_JEWEL:
        return AnchorMode.CROWN_JEWEL
    if anchor.node_type == NodeType.CODE_SINK:
        return AnchorMode.CODE_SINK
    if anchor.node_type in (
        NodeType.VULNERABILITY,
        NodeType.NETWORK_ENTRY,
        NodeType.INGRESS_ROUTE,
    ):
        return AnchorMode.EXPOSURE
    if anchor.node_type == NodeType.RUNTIME_OBSERVATION and is_confirmed_stateful_finding(anchor):
        return AnchorMode.EXPOSURE
    return None


def _iam_has_posture_defect(node: SecurityNode) -> bool:
    """Return True only for explicit IAM posture defects (missing MFA, wildcard trust).

    Pure ``is_admin`` / wide permissions are high-value impact context rather
    than an automatic posture defect, so a legitimate admin role with MFA and a
    restricted trust policy does not trigger corridor confluence on its own.
    """
    attrs = node.attributes
    if attrs.get("mfa_required") is False:
        return True
    if attrs.get("trust_policy_restricted") is False:
        return True
    if attrs.get("explicit_deny_wildcard_trust") is False:
        return True
    for key in ("wildcard_trust", "allow_all_principals", "unconditional_trust"):
        if bool(attrs.get(key)):
            return True
    principal = str(attrs.get("trust_principal") or attrs.get("principal") or "").strip()
    return principal == "*"


def _is_public_exposure(node: SecurityNode) -> bool:
    if bool(node.attributes.get("public_exposed")):
        return True
    cidr = str(node.attributes.get("cidr") or "").strip()
    return cidr in _OPEN_CIDRS


def _has_exposure_defect(node: SecurityNode) -> bool:
    """Return True when ``node`` carries an exposure or explicit posture defect."""
    if node.review_status is ReviewStatus.REFUTED:
        return False
    if node.node_type == NodeType.CODE_SINK:
        return is_active_sink(node)
    if node.node_type == NodeType.RUNTIME_OBSERVATION:
        return is_confirmed_stateful_finding(node)
    if node.node_type == NodeType.VULNERABILITY:
        return True
    if node.node_type in (NodeType.NETWORK_ENTRY, NodeType.INGRESS_ROUTE):
        return _is_public_exposure(node)
    if node.node_type == NodeType.IAM_ROLE:
        return _iam_has_posture_defect(node)
    if node.node_type in (NodeType.CONTAINER, NodeType.HOST):
        return bool(node.attributes.get("privileged"))
    return False


def _infer_path_primitive(
    path_nodes: Sequence[SecurityNode],
    fallback_anchor: SecurityNode,
) -> PrimitiveType:
    for node in path_nodes:
        if node.node_type == NodeType.CODE_SINK and is_active_sink(node):
            return infer_anchor_primitive(node)
    if any(node.node_type == NodeType.IAM_ROLE for node in path_nodes):
        return PrimitiveType.IDENTITY_ABUSE
    if any(
        node.node_type == NodeType.VULNERABILITY
        and node.review_status is not ReviewStatus.REFUTED
        for node in path_nodes
    ):
        return PrimitiveType.SUPPLY_CHAIN
    if fallback_anchor.node_type == NodeType.CROWN_JEWEL:
        return PrimitiveType.DATA_QUERY
    return infer_anchor_primitive(fallback_anchor)


def _select_corridor_p3_anchor(
    path_nodes: Sequence[SecurityNode],
    defect_signal_ids: Sequence[str],
    fallback: SecurityNode,
) -> SecurityNode:
    """Select the primary defect node to anchor P3 gate evaluation on a corridor."""
    node_by_id = {n.node_id: n for n in path_nodes}
    defects = [node_by_id[nid] for nid in defect_signal_ids if nid in node_by_id]
    for node in defects:
        if node.node_type == NodeType.CODE_SINK and is_confirmed_stateful_finding(node):
            return node
    for node in defects:
        if node.node_type == NodeType.CODE_SINK:
            return node
    for node in defects:
        if node.node_type == NodeType.RUNTIME_OBSERVATION and is_confirmed_stateful_finding(node):
            return node
    for node in defects:
        if node.node_type == NodeType.VULNERABILITY:
            return node
    for node in defects:
        if str(node.attributes.get("vuln_type") or "").strip():
            return node
    return fallback


class WallbreakerDeductionEngine:
    """Deterministic Kill Chain tail-first deduction engine (P1 -> P2 -> P3)."""

    def __init__(
        self,
        min_confidence: float = 0.75,
        *,
        max_time_drift_seconds: float = DEFAULT_MAX_TIME_DRIFT_SECONDS,
    ) -> None:
        self.min_confidence = min_confidence
        self.max_time_drift_seconds = max_time_drift_seconds

    @staticmethod
    def _collect_layer_timestamps(store: GraphStore, project_id: str) -> dict[str, str]:
        """Collect newest per-layer ``collected_at`` timestamps from ``store``."""
        timestamps: dict[str, str] = {}
        for snap in collect_layer_snapshots(store.list_nodes(project_id=project_id)):
            if not snap.layer or not snap.collected_at:
                continue
            prev = timestamps.get(snap.layer)
            if prev is None or snap.collected_at > prev:
                timestamps[snap.layer] = snap.collected_at
        return timestamps

    def _apply_layer_freshness(
        self,
        gates: Sequence[ControlGate],
        layer_timestamps: Mapping[str, str],
        *,
        threshold_seconds: float | None = None,
    ) -> list[str]:
        """Degrade ``effective`` gates on time-skewed layers (PRD §6.10 / L13)."""
        if not layer_timestamps or not gates:
            return []
        threshold = (
            self.max_time_drift_seconds
            if threshold_seconds is None
            else threshold_seconds
        )
        return degrade_gates_on_skewed_layers(
            gates,
            layer_timestamps=layer_timestamps,
            threshold_seconds=threshold,
        )

    def deduce_all_sinks(
        self,
        store: GraphStore,
        project_id: str = "default",
        *,
        max_time_drift_seconds: float | None = None,
    ) -> list[AttackChain]:
        """Run reverse deduction anchored at every ``CODE_SINK`` in ``project_id``."""
        layer_timestamps = self._collect_layer_timestamps(store, project_id)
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
            all_chains.extend(
                self.deduce_chains(
                    store,
                    sink.node_id,
                    project_id=project_id,
                    allow_single_node_fallback=True,
                    max_time_drift_seconds=max_time_drift_seconds,
                    _layer_timestamps=layer_timestamps,
                )
            )
        return all_chains

    def deduce_all_signals(
        self,
        store: GraphStore,
        project_id: str = "default",
        *,
        caps: Mapping[str, int] | None = None,
        crown_jewel_ids: Sequence[str] = (),
        max_time_drift_seconds: float | None = None,
    ) -> list[AttackChain]:
        """Layer-first deduction: enumerate ``RiskSignal``s, rank them, cap per layer.

        Signals from exposure, identity, baseline, CVE, EDR, WAF, and code-sink
        anchors are projected, deduplicated, ranked by reachability to a
        high-value target plus impact level, and capped per layer as a volume
        safeguard (PRD §6.1). Signals beyond a layer cap stay visible as
        ``unconsumed_signals`` and are not instantiated.

        Each consumed exposure/defect signal is traced backwards to entry
        points; a defect-free potential corridor from a declared high-value
        target stays a corridor and never becomes a chain. Consumption is
        deduplicated by primitive: a defect that sits on several paths (for
        example a CVE node attached to a sink) yields one chain per distinct
        path. The legacy ``deduce_all_sinks()`` entry point keeps working.
        """
        from wallfacer.deduction.signals import enumerate_risk_signals, rank_signals

        layer_timestamps = self._collect_layer_timestamps(store, project_id)
        ranking = rank_signals(
            enumerate_risk_signals(
                store, project_id, min_confidence=self.min_confidence
            ),
            caps=caps,
        )

        chain_ids: set[str] = set()
        chains: list[AttackChain] = []
        # A defect that hangs off another defect on the same entry path (for
        # example a CVE node attached to a code sink) is the same defect: only
        # the most specific anchor (the one already on the path) instantiates
        # the chain. ``defect_anchors`` collects every defect anchor a chain
        # already reached so a parallel leaf anchor is deduplicated.
        consumed_subjects: set[str] = set()
        defect_anchors: set[str] = set()
        defect_kinds = {
            "code_sink",
            "vulnerability",
            "exposure",
            "identity",
            "auth",
        }
        # Anchors whose intrinsic node type is an exposure/defect primitive.
        # CODE_ENDPOINT is intentionally excluded here so it matches
        # ``resolve_anchor_role()``; corridor deduction owns endpoint exposure.
        direct_origin_types = (
            NodeType.CODE_SINK,
            NodeType.VULNERABILITY,
        )
        for signal in ranking.ranked:
            anchor = store.get_node(signal.subject_node_id, project_id=project_id)
            if anchor is None:
                continue
            if signal.signal_kind not in defect_kinds:
                # Control-context modifiers (WAF/EDR/baseline) never originate
                # a chain on their own; they modify paths already reaching a
                # high-value target (PRD §6.1).
                continue
            if anchor.node_type not in direct_origin_types:
                continue
            if anchor.node_id in consumed_subjects:
                continue
            consumed_subjects.add(anchor.node_id)
            for chain in self.deduce_chains(
                store,
                anchor.node_id,
                project_id=project_id,
                max_time_drift_seconds=max_time_drift_seconds,
                _layer_timestamps=layer_timestamps,
            ):
                if chain.chain_id in chain_ids:
                    continue
                other_defects = [
                    nid
                    for nid in chain.path_node_ids
                    if nid != anchor.node_id and nid in defect_anchors
                ]
                if other_defects and anchor.node_type != NodeType.CODE_SINK:
                    # This defect is already represented by a more specific
                    # defect on the same path; keep the path, drop the leaf
                    # from both the returned list and persistent store.
                    store.delete_chain(chain.chain_id, project_id=project_id)
                    continue
                if other_defects and anchor.node_type == NodeType.CODE_SINK:
                    # Never let an earlier non-CODE_SINK defect suppress a
                    # more specific CODE_SINK chain on the same path.
                    has_sink_defect = any(
                        (n := store.get_node(nid, project_id=project_id)) is not None
                        and n.node_type == NodeType.CODE_SINK
                        for nid in other_defects
                    )
                    if has_sink_defect:
                        store.delete_chain(chain.chain_id, project_id=project_id)
                        continue
                chain_ids.add(chain.chain_id)
                chains.append(chain)
                defect_anchors.add(anchor.node_id)

        # Defect confluences with a high-value target: each corridor that
        # carries an exposure/defect primitive instantiates its chain.
        corridor_chains: list[AttackChain] = []
        for corridor in self._confluent_corridors(
            store, project_id, crown_jewel_ids=crown_jewel_ids
        ):
            corridor_chains.extend(
                self._instantiate_corridor(
                    store,
                    corridor,
                    project_id,
                    chain_id=f"{corridor.corridor_id}:chain",
                    max_time_drift_seconds=max_time_drift_seconds,
                    _layer_timestamps=layer_timestamps,
                )
            )
        for chain in corridor_chains:
            if chain.chain_id in chain_ids:
                continue
            chain_ids.add(chain.chain_id)
            chains.append(chain)
        return self.synthesize_stateful_chains(
            store,
            project_id,
            existing_chains=chains,
            max_time_drift_seconds=max_time_drift_seconds,
            _layer_timestamps=layer_timestamps,
        )

    def synthesize_stateful_chains(
        self,
        store: GraphStore,
        project_id: str = "default",
        *,
        existing_chains: Sequence[AttackChain] = (),
        max_time_drift_seconds: float | None = None,
        _layer_timestamps: Mapping[str, str] | None = None,
    ) -> list[AttackChain]:
        """Wire and deduce AttackChains for confirmed stateful findings in ``store``.

        Ensures findings persisted via ``record_stateful_finding`` or
        ``anchor_runtime_observation`` do not remain disconnected from the
        chain list and Choke-Point planner on stacks without a deterministic
        route extractor. Existing non-matching chains are preserved untouched.
        """
        layer_timestamps = (
            _layer_timestamps
            if _layer_timestamps is not None
            else self._collect_layer_timestamps(store, project_id)
        )
        merged: list[AttackChain] = list(existing_chains)
        by_id: dict[str, int] = {c.chain_id: idx for idx, c in enumerate(merged)}

        candidates = sorted(
            (
                n
                for n in store.list_nodes(project_id=project_id)
                if is_confirmed_stateful_finding(n)
                and not (
                    n.node_type == NodeType.RUNTIME_OBSERVATION
                    and str(n.attributes.get("promoted_node_id") or "").strip()
                )
            ),
            key=lambda n: n.node_id,
        )
        for node in candidates:
            wire_stateful_finding_topology(store, project_id, node)
            # Drop stale no-route marker if wiring now connects this anchor.
            no_route_id = f"{project_id}:{node.node_id}:no-route"
            synthesized = self.deduce_chains(
                store,
                node.node_id,
                project_id=project_id,
                max_time_drift_seconds=max_time_drift_seconds,
                _layer_timestamps=layer_timestamps,
            )
            has_routed = any(c.reachability != Reachability.NO_ROUTE for c in synthesized)
            if has_routed and no_route_id in by_id:
                store.delete_chain(no_route_id, project_id=project_id)
                merged[by_id[no_route_id]] = None  # type: ignore[call-overload]
                del by_id[no_route_id]
            for chain in synthesized:
                if has_routed and chain.reachability == Reachability.NO_ROUTE:
                    continue
                if chain.chain_id in by_id:
                    merged[by_id[chain.chain_id]] = chain
                else:
                    by_id[chain.chain_id] = len(merged)
                    merged.append(chain)

        return [c for c in merged if c is not None]

    def compose_multi_vulnerability_chains(
        self,
        chains: Sequence[AttackChain],
        *,
        max_compositions: int = 64,
    ) -> list[ChainComposition]:
        """Compose reachable chains through capability handoff (N4-3, PRD §6.4).

        Additive: the input chains are never mutated; compositions are returned as
        ``ChainComposition`` objects, each joining a prefix chain that produces a
        capability with a suffix chain whose unresolved precondition needs it.
        """
        from wallfacer.deduction.composition import compose_chains

        return compose_chains(chains, max_compositions=max_compositions)

    def _confluent_corridors(
        self,
        store: GraphStore,
        project_id: str,
        *,
        crown_jewel_ids: Sequence[str] = (),
    ) -> list[ExposureCorridor]:
        declared_ids = {str(nid) for nid in crown_jewel_ids}
        targets_by_id: dict[str, SecurityNode] = {}
        for node in store.list_nodes(project_id=project_id):
            role = resolve_anchor_role(node)
            if (
                node.node_id in declared_ids
                or node.node_type == NodeType.CROWN_JEWEL
                or grade_high_value_target(node) is not None
            ):
                targets_by_id[node.node_id] = node
            elif role is AnchorRole.TERMINAL_HIGH_VALUE and bool(
                node.attributes.get("high_value")
            ):
                targets_by_id[node.node_id] = node
        corridors: list[ExposureCorridor] = []
        for nid in sorted(targets_by_id):
            for corridor in self._collect_target_corridors(
                store, targets_by_id[nid], project_id
            ):
                if corridor.is_confluent:
                    corridors.append(corridor)
        return corridors

    def _instantiate_corridor(
        self,
        store: GraphStore,
        corridor: ExposureCorridor,
        project_id: str,
        *,
        chain_id: str | None = None,
        max_time_drift_seconds: float | None = None,
        _layer_timestamps: Mapping[str, str] | None = None,
    ) -> list[AttackChain]:
        target = store.get_node(corridor.target_node_id, project_id=project_id)
        if target is None:
            return []
        chain = self._build_corridor_chain(
            store,
            target,
            corridor,
            project_id,
            chain_id=chain_id or f"{corridor.corridor_id}:chain",
            anchor_mode=AnchorMode.CROWN_JEWEL,
            max_time_drift_seconds=max_time_drift_seconds,
            _layer_timestamps=_layer_timestamps,
        )
        return [chain]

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
        allow_single_node_fallback: bool = False,
        max_time_drift_seconds: float | None = None,
        _layer_timestamps: Mapping[str, str] | None = None,
    ) -> list[AttackChain]:
        """Trace and prioritize chains from ``anchor_node_id`` evaluating P1->P2->P3 gates."""
        anchor = store.get_node(anchor_node_id, project_id=project_id)
        if anchor is None:
            return []
        if anchor.node_type == NodeType.CODE_SINK and not is_active_sink(anchor):
            # Dismissed or stale findings must not enter the kill chain.
            return []

        role = resolve_anchor_role(anchor)
        if role is None or not role.can_originate_chain:
            # Unrecognized anchors never fall back to code_sink, and
            # control-context modifiers never originate an attack chain.
            return []

        resolved_mode = anchor_mode or _infer_anchor_mode(anchor)
        if resolved_mode is None:
            return []
        if resolved_mode == AnchorMode.CROWN_JEWEL and anchor.node_type == NodeType.CROWN_JEWEL:
            return self._deduce_single_crown_jewel(
                store,
                anchor,
                project_id,
                max_time_drift_seconds=max_time_drift_seconds,
                _layer_timestamps=_layer_timestamps,
            )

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
        layer_timestamps = (
            _layer_timestamps
            if _layer_timestamps is not None
            else self._collect_layer_timestamps(store, project_id)
        )
        self._apply_layer_freshness(
            [edr_gate],
            layer_timestamps,
            threshold_seconds=max_time_drift_seconds,
        )

        # P1 Early Pruning: ONLY when low impact AND EDR is Applicable and online
        # in block mode AND its epistemic state allows pruning (not skewed/stale).
        if (
            impact_level == ImpactLevel.LOW
            and edr_gate.applicability == GateApplicability.APPLICABLE
            and edr_gate.verdict == GateVerdict.BLOCKED
            and edr_gate.resolved_epistemic_state.allows_prune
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
                anchor_role=role,
                pruning_decision=build_pruning_decision(
                    edr_gate,
                    store=store,
                    project_id=project_id,
                    reason="low-impact P1 early pruning",
                ),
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
        # N1-3 / PRD §6.3: an anchor with no backward path is never instantiated as a
        # fabricated single-node [anchor] chain. It is reported as
        # reachability=no_route plus a coverage gap instead. The legacy
        # `allow_single_node_fallback` keeps `deduce_all_sinks()` (and the
        # `wallfacer-core-eval-v1` baseline) byte-identical for now.
        no_route = not backward_paths and not allow_single_node_fallback
        legacy_paths = backward_paths or ([[anchor_node_id]] if allow_single_node_fallback else [])

        chains: list[AttackChain] = []
        for idx, path in enumerate(legacy_paths, start=1):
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
                anchor_role=role,
                reachability=(
                    Reachability.UNKNOWN
                    if len(path) == 1 and path[0] == anchor_node_id
                    else Reachability.REACHABLE
                ),
            )
            chain.steps = derive_chain_steps(
                chain, {n.node_id: n for n in context_nodes}
            )
            self._apply_layer_freshness(
                chain.gates,
                layer_timestamps,
                threshold_seconds=max_time_drift_seconds,
            )
            if is_confirmed_stateful_finding(anchor) and p3_gates and all(
                g.verification_level == VerificationLevel.SANDBOX_CONFIRMED
                and g.verdict == GateVerdict.BYPASSED
                for g in p3_gates
            ):
                chain.verification_level = VerificationLevel.SANDBOX_CONFIRMED
            chain.refresh_status()
            store.save_chain(chain)
            chains.append(chain)

        if no_route:
            # N1-3: never fabricate a single-node chain; report the anchor as
            # reachability=no_route through a dedicated marker chain that
            # carries no path so it can never be counted as exploitable.
            no_route_chain = AttackChain(
                chain_id=f"{project_id}:{anchor_node_id}:no-route",
                target_node_id=anchor_node_id,
                anchor_node_id=anchor_node_id,
                path_node_ids=[],
                gates=[],
                project_id=project_id,
                blast_radius_node_ids=[],
                crown_jewel_ids=[],
                impact_level=impact_level,
                anchor_mode=resolved_mode,
                anchor_role=role,
                reachability=Reachability.NO_ROUTE,
            )
            no_route_chain.refresh_status()
            store.save_chain(no_route_chain)
            chains.append(no_route_chain)

        return chains

    def deduce_from_crown_jewels(
        self,
        store: GraphStore,
        project_id: str = "default",
        *,
        crown_jewel_ids: Sequence[str] = (),
        max_time_drift_seconds: float | None = None,
    ) -> list[AttackChain]:
        """Reverse-enumerate attack chains ending at Crown Jewels (including sinkless config/IAM paths)."""
        layer_timestamps = self._collect_layer_timestamps(store, project_id)
        declared_ids = set(crown_jewel_ids)
        targets_by_id: dict[str, SecurityNode] = {}
        for node in store.list_nodes(project_id=project_id):
            if node.node_type == NodeType.CROWN_JEWEL or node.node_id in declared_ids:
                targets_by_id[node.node_id] = node
        all_chains: list[AttackChain] = []
        for nid in sorted(targets_by_id):
            all_chains.extend(
                self._deduce_single_crown_jewel(
                    store,
                    targets_by_id[nid],
                    project_id,
                    max_time_drift_seconds=max_time_drift_seconds,
                    _layer_timestamps=layer_timestamps,
                )
            )
        return all_chains

    def deduce_exposure_corridors(
        self,
        store: GraphStore,
        project_id: str = "default",
        *,
        target_node_ids: Sequence[str] = (),
        crown_jewel_ids: Sequence[str] = (),
    ) -> list[ExposureCorridor]:
        """Reverse-enumerate potential exposure corridors from terminal/high-value targets.

        Corridors are the Assume Breach trunk of reverse deduction. They do not
        claim exploitability; only a corridor confluent with an exposure/defect
        primitive can instantiate an ``AttackChain``.
        """
        declared_ids = {str(nid) for nid in (*target_node_ids, *crown_jewel_ids)}
        targets_by_id: dict[str, SecurityNode] = {}
        for node in store.list_nodes(project_id=project_id):
            role = resolve_anchor_role(node)
            if node.node_id in declared_ids or node.node_type == NodeType.CROWN_JEWEL:
                targets_by_id[node.node_id] = node
            elif role is AnchorRole.TERMINAL_HIGH_VALUE and bool(
                node.attributes.get("high_value")
            ):
                targets_by_id[node.node_id] = node
        corridors: list[ExposureCorridor] = []
        for nid in sorted(targets_by_id):
            corridors.extend(
                self._collect_target_corridors(store, targets_by_id[nid], project_id)
            )
        return corridors

    def _collect_target_corridors(
        self,
        store: GraphStore,
        target: SecurityNode,
        project_id: str,
    ) -> list[ExposureCorridor]:
        backward_paths = store.find_backward_paths(
            target.node_id,
            project_id=project_id,
            min_confidence=self.min_confidence,
        )
        if not backward_paths:
            return []
        role = resolve_anchor_role(target) or AnchorRole.TERMINAL_HIGH_VALUE
        corridors: list[ExposureCorridor] = []
        for idx, path in enumerate(backward_paths, start=1):
            path_nodes = resolve_nodes(store, path, project_id)
            defect_signal_ids = [
                node.node_id for node in path_nodes if _has_exposure_defect(node)
            ]
            impact_level, crown_jewel_ids = assess_impact(
                path_nodes, high_value_ids=(target.node_id,)
            )
            corridors.append(
                ExposureCorridor(
                    corridor_id=f"{project_id}:corridor:{target.node_id}:{idx}",
                    target_node_id=target.node_id,
                    anchor_node_id=target.node_id,
                    path_node_ids=list(path),
                    project_id=project_id,
                    anchor_role=role,
                    defect_signal_ids=defect_signal_ids,
                    impact_level=impact_level,
                    crown_jewel_ids=crown_jewel_ids,
                )
            )
        return corridors

    def assume_breach(
        self,
        store: GraphStore,
        breached_node_id: str,
        project_id: str = "default",
        *,
        max_time_drift_seconds: float | None = None,
        _layer_timestamps: Mapping[str, str] | None = None,
    ) -> list[AttackChain]:
        """Deduce post-compromise forward impact and P1/P2 controls assuming ``breached_node_id`` is compromised."""
        anchor = store.get_node(breached_node_id, project_id=project_id)
        if anchor is None:
            return []

        layer_timestamps = (
            _layer_timestamps
            if _layer_timestamps is not None
            else self._collect_layer_timestamps(store, project_id)
        )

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
                anchor_role=resolve_anchor_role(anchor),
            )
            chain.steps = derive_chain_steps(
                chain, {n.node_id: n for n in resolve_nodes(store, path, project_id)}
            )
            self._apply_layer_freshness(
                chain.gates,
                layer_timestamps,
                threshold_seconds=max_time_drift_seconds,
            )
            chain.refresh_status()
            store.save_chain(chain)
            chains.append(chain)

        return chains

    def _build_corridor_chain(
        self,
        store: GraphStore,
        target: SecurityNode,
        corridor: ExposureCorridor,
        project_id: str,
        *,
        chain_id: str,
        anchor_mode: AnchorMode,
        max_time_drift_seconds: float | None = None,
        _layer_timestamps: Mapping[str, str] | None = None,
    ) -> AttackChain:
        path = corridor.path_node_ids
        path_nodes = resolve_nodes(store, path, project_id)
        control_nodes = collect_path_control_nodes(
            store, path_nodes, project_id, min_confidence=self.min_confidence
        )
        primitive = _infer_path_primitive(path_nodes, target)
        iam_roles = sorted(
            n.node_id for n in path_nodes if n.node_type == NodeType.IAM_ROLE
        )
        cloud_resources = sorted(
            n.node_id for n in path_nodes if n.node_type == NodeType.CLOUD_RESOURCE
        )

        lateral_gate = build_lateral_gate(
            project_id=project_id,
            anchor_node_id=target.node_id,
            impact_level=corridor.impact_level,
            crown_jewels=corridor.crown_jewel_ids,
            cloud_resources=cloud_resources,
            iam_roles=iam_roles,
        )
        edr_gate = evaluate_edr_gate(
            store,
            target.node_id,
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
            target.node_id,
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

        p3_anchor = _select_corridor_p3_anchor(
            path_nodes, corridor.defect_signal_ids, target
        )
        p3_gates, hypothesis = evaluate_p3_gates(
            store=store,
            path=path,
            anchor=p3_anchor,
            project_id=project_id,
            chain_id=chain_id,
            primitive=primitive,
            min_confidence=self.min_confidence,
        )
        for gate in p3_gates:
            enforce_verdict_evidence(gate)

        p1_gates = ([lateral_gate] if lateral_gate is not None else []) + [edr_gate]
        if not path:
            corridor_reachability = Reachability.NO_ROUTE
        elif len(path) == 1 and path[0] == target.node_id:
            corridor_reachability = Reachability.UNKNOWN
        else:
            corridor_reachability = Reachability.REACHABLE
        chain = AttackChain(
            chain_id=chain_id,
            target_node_id=target.node_id,
            anchor_node_id=target.node_id,
            path_node_ids=path,
            gates=[*p1_gates, *p2_gates, *pivot_gates, *precond_gates, *p3_gates],
            project_id=project_id,
            exploit_hypothesis=hypothesis,
            blast_radius_node_ids=[n.node_id for n in path_nodes],
            crown_jewel_ids=list(corridor.crown_jewel_ids),
            impact_level=corridor.impact_level,
            anchor_mode=anchor_mode,
            anchor_role=corridor.anchor_role,
            reachability=corridor_reachability,
        )
        chain.steps = derive_chain_steps(
            chain, {n.node_id: n for n in path_nodes}
        )
        layer_timestamps = (
            _layer_timestamps
            if _layer_timestamps is not None
            else self._collect_layer_timestamps(store, project_id)
        )
        self._apply_layer_freshness(
            chain.gates,
            layer_timestamps,
            threshold_seconds=max_time_drift_seconds,
        )
        chain.refresh_status()
        store.save_chain(chain)
        return chain

    def _deduce_single_crown_jewel(
        self,
        store: GraphStore,
        crown_jewel: SecurityNode,
        project_id: str,
        *,
        max_time_drift_seconds: float | None = None,
        _layer_timestamps: Mapping[str, str] | None = None,
    ) -> list[AttackChain]:
        corridors = self._collect_target_corridors(store, crown_jewel, project_id)
        if not corridors:
            return []

        layer_timestamps = (
            _layer_timestamps
            if _layer_timestamps is not None
            else self._collect_layer_timestamps(store, project_id)
        )
        chains: list[AttackChain] = []
        for idx, corridor in enumerate(corridors, start=1):
            if not corridor.is_confluent:
                # Defect-free topological corridors stay corridors; they are not
                # instantiated as EXPLOITABLE attack chains.
                continue
            chain = self._build_corridor_chain(
                store,
                crown_jewel,
                corridor,
                project_id,
                chain_id=f"{project_id}:cj:{crown_jewel.node_id}:{idx}",
                anchor_mode=AnchorMode.CROWN_JEWEL,
                max_time_drift_seconds=max_time_drift_seconds,
                _layer_timestamps=layer_timestamps,
            )
            chains.append(chain)

        return chains


__all__ = ["WallbreakerDeductionEngine"]
