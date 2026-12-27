"""Minimal-cost remediation planner and proof-of-closure regression orchestrator."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from math import ceil
from typing import TYPE_CHECKING, Any

from wallfacer.models import (
    ADVISORY_ACTION_TYPES,
    AnchorMode,
    AttackChain,
    ChainStatus,
    ChokePointRecommendation,
    ControlLayer,
    GateApplicability,
    GateVerdict,
    GraphProvenance,
    ImpactLevel,
    KillChainStage,
    NodeType,
    ProofOfClosureResult,
    Reachability,
    RemediationOption,
    SecurityNode,
    VerificationContext,
    VerificationLevel,
    VulnType,
)
from wallfacer.sandbox import VerificationSandbox
from wallfacer.vulns import normalize_vuln_type

if TYPE_CHECKING:
    from wallfacer.graph import GraphStore

_VULN_MODSEC_OPERATOR: dict[str, str] = {
    VulnType.SQLI.value: "@detectSQLi",
    VulnType.XSS.value: "@detectXSS",
    VulnType.SSRF.value: (
        "@rx (?:169\\.254\\.169\\.254|127\\.0\\.0\\.1|localhost"
        "|metadata\\.google\\.internal|file://|gopher://)"
    ),
    VulnType.PATH_TRAVERSAL.value: "@rx (?:\\.\\./|\\.\\.\\\\|%2e%2e)",
    VulnType.OPEN_REDIRECT.value: "@rx ^https?://",
    VulnType.CMD_INJECTION.value: "@rx [;|&`$()]",
}

_COST_ORDER = {"low": 0, "medium": 1, "high": 2}
_TIME_ORDER = {"minutes": 0, "hours": 1, "days": 2}
_ACTION_TIEBREAK = {
    "waf_virtual_patch": 0,
    "sg_tighten": 1,
    "edr_policy_harden": 2,
    "dependency_upgrade": 3,
    "package_upgrade": 4,
    "code_patch": 5,
    "baseline_harden": 6,
    "iam_least_privilege": 7,
    "k8s_network_policy_deny": 8,
    "k8s_rbac_least_privilege": 9,
}

_IMPACT_RISK_WEIGHT: dict[ImpactLevel, float] = {
    ImpactLevel.CRITICAL: 4.0,
    ImpactLevel.HIGH: 3.0,
    ImpactLevel.MEDIUM: 2.0,
    ImpactLevel.LOW: 1.0,
}

# Controllable choke-point node types mapped to (remediation_cost, recommended_action).
_CHOKE_POINT_SPEC: dict[NodeType, tuple[float, str]] = {
    NodeType.WAF_POLICY: (1.0, "waf_virtual_patch"),
    NodeType.NETWORK_ENTRY: (1.2, "sg_tighten"),
    NodeType.CODE_ENDPOINT: (1.2, "enforce_auth_middleware"),
    NodeType.INGRESS_ROUTE: (1.5, "ingress_restrict"),
    NodeType.AUTH_MIDDLEWARE: (1.5, "enforce_auth_middleware"),
    NodeType.EDR_POLICY: (1.5, "edr_policy_harden"),
    NodeType.BASELINE_CONTROL: (2.0, "baseline_harden"),
    NodeType.IAM_ROLE: (2.0, "iam_least_privilege"),
    NodeType.CLOUD_RESOURCE: (1.5, "k8s_network_policy_deny"),
    NodeType.CONTAINER: (2.5, "base_image_or_runtime_harden"),
    NodeType.HOST: (3.0, "host_harden"),
}

#: N3-6: action-instance cost model.  A node-type constant cannot tell
#: "add N rules to one WAF policy" from "one cut at a shared control", so the
#: cost of acting on a controllable node is derived from what the *action
#: instance* has to touch: rule count for a WAF policy, the blast surface for
#: a NetworkPolicy, the number of covered chains for a shared role/control.
_ACTION_INSTANCE_BASE_COST: dict[NodeType, float] = {
    node: cost for node, (cost, _a) in _CHOKE_POINT_SPEC.items()
}

#: Action type used for Kubernetes NetworkPolicy / RBAC action instances.
#: ``Role`` / ``ClusterRole`` are included because the collector records the
#: bound role (not the binding) as the graph node on the chain path; acting on
#: a role is still an RBAC least-privilege cut.
_K8S_ACTION_TYPE: dict[str, str] = {
    "NetworkPolicy": "k8s_network_policy_deny",
    "RoleBinding": "k8s_rbac_least_privilege",
    "ClusterRoleBinding": "k8s_rbac_least_privilege",
    "Role": "k8s_rbac_least_privilege",
    "ClusterRole": "k8s_rbac_least_privilege",
}


def _action_instance_cost(node: SecurityNode | None, node_type: NodeType) -> float:
    """Return the action-instance cost for acting on *node* (N3-6).

    The static _CHOKE_POINT_SPEC cost is the baseline; extra cost is added
    for what the action instance must actually touch:

    * a WAF policy with many rules costs more than one with few;
    * a NetworkPolicy that selects all pods costs more than a narrow one;
    * a Kubernetes RBAC binding (RoleBinding/ClusterRoleBinding) inherits the
      role cost model.
    """
    base = _ACTION_INSTANCE_BASE_COST.get(node_type, 2.0)
    if node is None:
        return base
    attrs = node.attributes
    if node_type == NodeType.WAF_POLICY:
        try:
            rule_count = int(attrs.get("rule_count") or 0)
        except (TypeError, ValueError):
            rule_count = 0
        if rule_count > 0:
            return round(base + min(2.0, rule_count * 0.05), 4)
        return base
    if node_type == NodeType.INGRESS_ROUTE:
        if bool(attrs.get("agent_defect")) or node.provenance == GraphProvenance.AGENT_ANCHORED:
            return 0.9
        return base
    if node_type == NodeType.CODE_ENDPOINT:
        if node.provenance == GraphProvenance.AGENT_ANCHORED:
            return 1.0
        return base
    if node_type == NodeType.CLOUD_RESOURCE:
        if bool(attrs.get("pod_selector_selects_all")):
            return round(base + 1.0, 4)
        return base
    return base


def _k8s_action_type(node: SecurityNode | None) -> str | None:
    """Return the Kubernetes advisory action type for a K8s control node, if any."""
    if node is None:
        return None
    kind = str(node.attributes.get("kind") or "").strip()
    return _K8S_ACTION_TYPE.get(kind)


def _chain_step_cut_eligible(chain: AttackChain, node_id: str) -> bool:
    """AND/OR cut leverage: is cutting *node_id* enough to cut *chain*? (N3-6)

    Set cover assumes any node on the path cuts the chain.  That over-approximates
    single-point leverage when the chain carries :class:`ChainStep` preconditions:
    a step whose AND precondition is never produced by an earlier step is
    unreachable, and so are every step after it.  Cutting such a node is not a
    cut — the chain is already gated off (for example a `requires_all` AND
    condition that the context never satisfies).

    Returns True when the chain carries no steps (legacy chains) or when
    *node_id* is on a reachable step; False when it sits on an unreachable one.
    """
    steps = chain.steps
    if not steps:
        return True
    produced: set[str] = set()
    reachable = True
    for step in steps:
        if not all(need in produced for need in step.precondition):
            reachable = False
        if step.node_id == node_id and not reachable:
            return False
        produced.update(step.postcondition)
        produced.update(step.capability_delta)
    # A node not on any step is unaffected by step-level gating.
    return True


_LAYER_FALLBACK_NODE_TYPE: dict[ControlLayer, NodeType] = {
    ControlLayer.WAF: NodeType.WAF_POLICY,
    ControlLayer.CLOUD: NodeType.NETWORK_ENTRY,
    ControlLayer.CODE: NodeType.AUTH_MIDDLEWARE,
    ControlLayer.EDR: NodeType.EDR_POLICY,
    ControlLayer.HOST: NodeType.BASELINE_CONTROL,
    ControlLayer.IDENTITY: NodeType.IAM_ROLE,
}


def _blind_layers_for_chain(chain: AttackChain) -> set[ControlLayer]:
    blind_layers = {
        gate.layer
        for gate in chain.gates
        if gate.applicability == GateApplicability.BLIND
    }
    applicable_layers = {
        gate.layer
        for gate in chain.gates
        if gate.applicability == GateApplicability.APPLICABLE
    }
    # A layer is only blind as a whole when no gate on that layer is applicable
    # (e.g., cloud P2 persistence being blind to identity_abuse must not hide
    # applicable cloud P3 perimeter/ingress controls such as INGRESS_ROUTE).
    return blind_layers - applicable_layers


def _is_endpoint_choke_eligible(
    chain: AttackChain,
    node: SecurityNode,
    blind_layers: set[ControlLayer],
) -> bool:
    """Allow CODE_ENDPOINT as a choke point when code-layer auth/handler fixing is the true cut.

    Keeps traditional unverified WAF-covered injection chains anchored at their WAF/network
    controls (preserving M11/N1/N3 baselines), while surfacing exact endpoints for:
    - WAF-blind access-control / business-logic chains (IDOR, AUTH_BYPASS, installer bypass),
    - empirically confirmed or exploitable chains with open code-layer gates.
    """
    if node.node_type != NodeType.CODE_ENDPOINT:
        return True
    if ControlLayer.WAF in blind_layers:
        return True
    if chain.status == ChainStatus.EXPLOITABLE:
        return True
    if chain.verification_level == VerificationLevel.SANDBOX_CONFIRMED:
        return True
    vuln = (
        normalize_vuln_type(chain.exploit_hypothesis.vuln_type)
        if chain.exploit_hypothesis is not None and chain.exploit_hypothesis.vuln_type
        else ""
    )
    return vuln in (VulnType.IDOR.value, VulnType.AUTH_BYPASS.value)


def _format_choke_target_summary(node: SecurityNode | None, node_id: str, node_type: NodeType) -> str:
    """Build a concise human-readable fix target label for blue-team reports (P4-A)."""
    if node is None:
        return node_id
    attrs = node.attributes
    if node_type == NodeType.CODE_ENDPOINT:
        method = str(attrs.get("method") or "").strip().upper()
        route = str(attrs.get("route") or attrs.get("path") or node.name or node_id).strip()
        file_loc = str(attrs.get("handler_file") or attrs.get("file") or "").strip()
        line = attrs.get("handler_start_line") or attrs.get("line")
        route_label = f"{method} {route}".strip() if method and not route.upper().startswith(method) else route
        if file_loc:
            return f"{route_label} ({file_loc}:{line})" if line else f"{route_label} ({file_loc})"
        return route_label
    if node_type == NodeType.INGRESS_ROUTE:
        path = str(attrs.get("path") or attrs.get("location") or attrs.get("route") or node.name or node_id).strip()
        cfg = str(attrs.get("config_file") or attrs.get("file") or "").strip()
        return f"proxy rule {path} ({cfg})" if cfg else f"proxy rule {path}"
    if node_type == NodeType.BASELINE_CONTROL:
        target = str(attrs.get("path") or attrs.get("config_file") or attrs.get("check") or node.name or node_id).strip()
        return f"host/config permission {target}"
    if node_type == NodeType.AUTH_MIDDLEWARE:
        return f"auth guard {node.name or node_id}"
    return node.name or node_id


def _chain_frontier_risk_profile(
    chain: AttackChain,
    store: GraphStore | None,
    *,
    frontier_scores: Mapping[str, float] | None,
    frontier_tags: Mapping[str, Sequence[str]] | None,
) -> tuple[float, float, bool]:
    """Return ``(effective_weight, frontier_risk, is_priority_frontier)`` for ``chain`` (P4-A).

    Combines base impact weight with least-resistance frontier risk, amplifying
    empirically confirmed exploitable chains and Tier 0 (anonymous) / Tier 1
    (low_priv) footholds while preserving deterministic ranking when static
    chains have equal epistemic state.
    """
    base_impact = _IMPACT_RISK_WEIGHT.get(chain.impact_level, 1.0)
    tags = {str(t).strip().lower() for t in (frontier_tags or {}).get(chain.chain_id, ())}

    # Derive role-tier multiplier (Tier 0 > Tier 1 > Tier 2 privileged-only).
    role_mult = 1.0
    if "pre_auth_or_open" in tags:
        role_mult = 1.5
    elif "low_priv_foothold" in tags:
        role_mult = 1.25
    elif "privileged_oracle_only" in tags:
        role_mult = 0.85
    elif store is not None and chain.path_node_ids:
        entry_node = store.get_node(chain.path_node_ids[0], project_id=chain.project_id)
        if entry_node is not None:
            auth_level = str(entry_node.attributes.get("auth_level") or "").strip().lower()
            raw_auth = entry_node.attributes.get("auth_required")
            if auth_level in {"admin", "privileged"}:
                role_mult = 0.85
            elif raw_auth is False or (raw_auth is None and not auth_level):
                role_mult = 1.5
            elif raw_auth is True or auth_level in {"authenticated", "role"}:
                role_mult = 1.25

    # Empirical exploitability amplification (sandbox_confirmed exploitable dominates).
    is_confirmed_exploitable = (
        chain.status == ChainStatus.EXPLOITABLE
        and chain.verification_level == VerificationLevel.SANDBOX_CONFIRMED
    )
    if is_confirmed_exploitable:
        empirical_mult = 2.0
    elif chain.status == ChainStatus.EXPLOITABLE or (
        chain.verification_level == VerificationLevel.SANDBOX_CONFIRMED
        and any(g.verdict == GateVerdict.BYPASSED for g in chain.gates)
    ):
        empirical_mult = 1.4
    else:
        empirical_mult = 1.0

    foothold_mult = 1.2 if "unlocked_by_foothold" in tags else 1.0

    raw_frontier = (
        float(frontier_scores[chain.chain_id])
        if frontier_scores is not None and chain.chain_id in frontier_scores
        else None
    )
    if raw_frontier is None:
        # Pure-stdlib fallback when frontier_scores is omitted: estimate least-resistance score
        # directly from impact, bypassed gates, and empirical confirmation.
        bypassed_count = sum(1 for g in chain.gates if g.verdict == GateVerdict.BYPASSED)
        resistance = max(0.5, 1.0 - 0.15 * bypassed_count)
        raw_frontier = (base_impact * 0.5) / resistance

    frontier_risk = round(raw_frontier * role_mult * empirical_mult * foothold_mult, 4)

    # When explicit frontier_scores are supplied OR chain is empirically confirmed/exploitable,
    # feed frontier_risk directly into greedy weighted set cover; for pure static baseline
    # calls without frontier_scores, preserve exact base impact dominance.
    if frontier_scores is not None or empirical_mult > 1.0:
        effective_weight = round(base_impact + frontier_risk, 4)
    else:
        effective_weight = base_impact

    is_priority = is_confirmed_exploitable or (
        raw_frontier >= 2.0 and role_mult >= 1.25
    )
    return effective_weight, frontier_risk, is_priority


def _collect_chain_choke_candidates(
    chain: AttackChain,
    store: GraphStore | None,
) -> dict[str, tuple[NodeType, ControlLayer, str]]:
    """Return controllable node metadata reachable on ``chain``, excluding blind control layers."""
    blind_layers = _blind_layers_for_chain(chain)
    candidates: dict[str, tuple[NodeType, ControlLayer, str]] = {}

    def _register_node(node: SecurityNode) -> None:
        if node.node_type not in _CHOKE_POINT_SPEC:
            return
        if node.node_type == NodeType.CLOUD_RESOURCE and _k8s_action_type(node) is None:
            return
        if node.layer in blind_layers:
            return
        if not _is_endpoint_choke_eligible(chain, node, blind_layers):
            return
        candidates.setdefault(node.node_id, (node.node_type, node.layer, node.name or node.node_id))

    if store is not None:
        # N1-4 / PRD §6.7: the controllable-node candidate set is derived from
        # typed attack-transition paths only (deferred import avoids the
        # closure -> graph module-scope dependency).
        from wallfacer.graph.transitions import typed_blast_radius_nodes, typed_path_node_ids

        # A node that appears only in the over-approximated blast radius
        # (reached via control-plane context edges) must not be counted as
        # cutting a chain.
        entry_path_set = set(chain.path_node_ids)
        path_typed_ids = typed_path_node_ids(store, chain.path_node_ids, chain.project_id)
        blast_typed_ids = typed_blast_radius_nodes(
            store,
            chain.anchor_node_id or chain.target_node_id,
            chain.project_id,
        )
        for nid in path_typed_ids:
            node = store.get_node(nid, project_id=chain.project_id)
            if node is not None:
                _register_node(node)
        for nid in blast_typed_ids:
            if nid in entry_path_set:
                continue
            node = store.get_node(nid, project_id=chain.project_id)
            if node is None:
                continue
            # Fixing an unrelated CODE_ENDPOINT reached via post-compromise
            # host/ingress cycles cannot cut this chain's own entry path.
            if node.node_type == NodeType.CODE_ENDPOINT:
                continue
            # Tightening an already-isolated non-public loopback network entry
            # outside the entry path does not cut an external ingress chain.
            if (
                node.node_type == NodeType.NETWORK_ENTRY
                and bool(node.attributes.get("isolated"))
                and not bool(node.attributes.get("public_exposed"))
            ):
                continue
            _register_node(node)

    def _is_non_controllable(node_id: str, gate_layer: ControlLayer) -> bool:
        if node_id in chain.crown_jewel_ids:
            return True
        if store is not None:
            resolved = store.get_node(node_id, project_id=chain.project_id)
            if resolved is not None:
                # Exposure and control anchors in the candidate spec are always
                # controllable; only crown jewels and code sinks are excluded.
                return resolved.node_type in (NodeType.CROWN_JEWEL, NodeType.CODE_SINK)
        if chain.anchor_node_id == node_id and chain.anchor_mode == AnchorMode.CODE_SINK:
            # Legacy fallback without graph context: exclude only a code-layer
            # code-sink anchor, never cloud/WAF/host/identity anchors.
            return gate_layer == ControlLayer.CODE
        return False

    for gate in chain.gates:
        if gate.verdict == GateVerdict.BLOCKED or gate.applicability == GateApplicability.BLIND:
            continue
        if not gate.node_id:
            continue
        if store is not None:
            gnode = store.get_node(gate.node_id, project_id=chain.project_id)
            if gnode is not None:
                _register_node(gnode)
                continue
        if _is_non_controllable(gate.node_id, gate.layer):
            continue
        fallback_type = _LAYER_FALLBACK_NODE_TYPE.get(gate.layer)
        if fallback_type is not None and gate.layer not in blind_layers:
            candidates.setdefault(gate.node_id, (fallback_type, gate.layer, gate.node_id))

    if (
        any(
            g.layer == ControlLayer.WAF
            and g.verdict == GateVerdict.BYPASSED
            and g.verification_level == VerificationLevel.SANDBOX_CONFIRMED
            for g in chain.gates
        )
        and any(
            ntype in (NodeType.INGRESS_ROUTE, NodeType.CODE_ENDPOINT)
            for ntype, _layer, _name in candidates.values()
        )
    ):
        candidates = {
            nid: meta
            for nid, meta in candidates.items()
            if meta[0] != NodeType.WAF_POLICY
        }

    return candidates


def rank_choke_points(
    chains: Sequence[AttackChain],
    store: GraphStore | None = None,
    *,
    top_n: int = 5,
    include_mitigated: bool = False,
    frontier_scores: Mapping[str, float] | None = None,
    frontier_tags: Mapping[str, Sequence[str]] | None = None,
) -> list[ChokePointRecommendation]:
    """Rank Top-N cross-chain controllable choke points via frontier-weighted greedy set cover.

    At each step, selects the controllable node maximizing
    ``weighted_cut_risk / remediation_cost`` over the remaining uncovered active
    chains, excluding control planes marked ``GateApplicability.BLIND`` on a chain.
    When ``frontier_scores`` (from ``deduction/frontier.py``) or empirically
    confirmed exploitable chains are present, weights incorporate adversarial
    least-resistance ROI and Tier 0/1 role priority, recording
    ``frontier_risk_reduction`` and ``top_frontier_chains_cut`` on every
    recommendation (P4-A).
    """
    if top_n < 1:
        return []

    active_chains = [
        c
        for c in chains
        if c.status != ChainStatus.CLOSED
        and (include_mitigated or c.status != ChainStatus.MITIGATED)
        # N1-3 / PRD §6.3: a no_route chain (no known entry route) does not
        # participate in Choke-Point risk weights.
        and getattr(c, "reachability", None) != Reachability.NO_ROUTE
    ]
    if not active_chains:
        return []

    chain_by_id = {c.chain_id: c for c in active_chains}
    total_active = len(chain_by_id)
    chain_effective_weight: dict[str, float] = {}
    chain_frontier_risk: dict[str, float] = {}
    priority_chain_ids: set[str] = set()
    for chain in active_chains:
        eff_w, f_risk, is_prio = _chain_frontier_risk_profile(
            chain,
            store,
            frontier_scores=frontier_scores,
            frontier_tags=frontier_tags,
        )
        chain_effective_weight[chain.chain_id] = eff_w
        chain_frontier_risk[chain.chain_id] = f_risk
        if is_prio:
            priority_chain_ids.add(chain.chain_id)

    # Also treat the top frontier slice as priority chains when frontier_scores are supplied.
    if frontier_scores is not None:
        top_k = max(3, min(10, ceil(total_active * 0.25)))
        ranked_ids = sorted(
            chain_by_id,
            key=lambda cid: (-chain_frontier_risk[cid], cid),
        )
        priority_chain_ids.update(ranked_ids[:top_k])

    node_meta: dict[str, tuple[NodeType, ControlLayer, str]] = {}
    node_to_chains: dict[str, set[str]] = {}
    node_project_id: dict[str, str] = {}

    for chain in active_chains:
        for nid, meta in _collect_chain_choke_candidates(chain, store).items():
            # N3-6: AND/OR cut leverage — a node behind an unmet ChainStep
            # precondition is not a single-point cut for this chain.
            if not _chain_step_cut_eligible(chain, nid):
                continue
            node_meta.setdefault(nid, meta)
            node_project_id.setdefault(nid, chain.project_id)
            node_to_chains.setdefault(nid, set()).add(chain.chain_id)

    if not node_to_chains:
        return []

    node_objects: dict[str, SecurityNode | None] = {}
    for nid in node_to_chains:
        node_objects[nid] = (
            store.get_node(nid, project_id=node_project_id[nid])
            if store is not None
            else None
        )

    uncovered: set[str] = set(chain_by_id)
    selected: set[str] = set()
    recommendations: list[ChokePointRecommendation] = []

    while uncovered and len(recommendations) < top_n:
        scored: list[tuple[float, float, int, float, float, str, set[str]]] = []
        for nid, covered in node_to_chains.items():
            if nid in selected:
                continue
            newly_cut = covered & uncovered
            if not newly_cut:
                continue
            node_type, _layer, _name = node_meta[nid]
            cost = _action_instance_cost(node_objects.get(nid), node_type)
            weighted_risk = sum(chain_effective_weight[cid] for cid in newly_cut)
            frontier_cut = sum(chain_frontier_risk[cid] for cid in newly_cut)
            leverage = weighted_risk / cost
            scored.append(
                (leverage, frontier_cut, len(newly_cut), weighted_risk, cost, nid, newly_cut)
            )

        if not scored:
            break

        scored.sort(key=lambda item: (-item[0], -item[1], -item[2], -item[3], item[4], item[5]))
        leverage, frontier_cut, _cut_count, weighted_risk, cost, best_id, newly_cut = scored[0]
        selected.add(best_id)
        uncovered -= newly_cut

        node_type, layer, name = node_meta[best_id]
        _cost, action = _CHOKE_POINT_SPEC[node_type]
        node_obj = node_objects.get(best_id)
        k8s_action = _k8s_action_type(node_obj)
        if k8s_action is not None:
            action = k8s_action
        elif node_type == NodeType.CODE_ENDPOINT:
            # Distinguish auth-guard additions from general endpoint code fixes.
            if node_obj is not None and node_obj.attributes.get("auth_required") is True:
                action = "code_patch"
        all_covered = tuple(sorted(node_to_chains[best_id]))
        newly_cut_sorted = tuple(sorted(newly_cut))
        top_frontier_cut = sum(1 for cid in newly_cut_sorted if cid in priority_chain_ids)
        cut_ratio = round(len(all_covered) / total_active, 4)
        cumulative_ratio = round((total_active - len(uncovered)) / total_active, 4)
        target_summary = _format_choke_target_summary(node_obj, best_id, node_type)

        recommendations.append(
            ChokePointRecommendation(
                node_id=best_id,
                node_type=node_type,
                layer=layer,
                name=name,
                covered_chain_ids=all_covered,
                newly_cut_chain_ids=newly_cut_sorted,
                total_active_chains=total_active,
                cut_ratio=cut_ratio,
                cumulative_cut_ratio=cumulative_ratio,
                weighted_cut_risk=round(weighted_risk, 4),
                remediation_cost=cost,
                leverage_score=round(leverage, 4),
                recommended_action=action,
                rationale=(
                    f"Cuts {len(newly_cut_sorted)}/{total_active} new active chain(s) "
                    f"(frontier risk -{frontier_cut:.2f}, {top_frontier_cut} top-frontier chain(s), "
                    f"{len(all_covered)}/{total_active} total, cumulative {cumulative_ratio * 100:.1f}%) "
                    f"via {action} on {node_type.value} '{target_summary}'"
                ),
                advisory=action in ADVISORY_ACTION_TYPES,
                frontier_risk_reduction=round(frontier_cut, 4),
                top_frontier_chains_cut=top_frontier_cut,
                target_summary=target_summary,
            )
        )

    return recommendations


def _strip_param_prefix(hint: str) -> str:
    return hint.split(":", 1)[1].strip() if ":" in hint else hint.strip()


def _extract_chain_context(
    chain: AttackChain,
    store: GraphStore | None,
    context: VerificationContext | None,
) -> dict[str, Any]:
    """Gather provider, workload, parameter, and file/line metadata for tailored patches."""
    info: dict[str, Any] = {
        "waf_provider": "coraza",
        "edr_provider": "",
        "is_container": False,
        "is_self_hosted_host": False,
        "is_cloud_aws": False,
        "param_name": "",
        "framework": "",
        "file": "",
        "line": 0,
        "handler": "",
    }
    if context is not None:
        if context.entry.parameter_hints:
            info["param_name"] = _strip_param_prefix(context.entry.parameter_hints[0])
        if context.sink.file:
            info["file"] = context.sink.file
            info["line"] = context.sink.line

    if store is None:
        return info

    pid = chain.project_id
    sink_node = store.get_node(chain.target_node_id, project_id=pid)
    if sink_node is not None:
        info["file"] = str(sink_node.attributes.get("file") or info["file"])
        info["line"] = int(sink_node.attributes.get("line") or info["line"] or 0)

    for node_id in chain.path_node_ids:
        node = store.get_node(node_id, project_id=pid)
        if node is None:
            continue
        if node.node_type == NodeType.CODE_ENDPOINT:
            info["framework"] = str(node.attributes.get("framework") or info["framework"])
            info["handler"] = str(node.attributes.get("handler") or info["handler"])
            if not info["param_name"]:
                for attr_name in ("query_params", "body_params", "path_params", "header_params"):
                    raw_params = node.attributes.get(attr_name)
                    if isinstance(raw_params, (list, tuple)) and raw_params:
                        info["param_name"] = str(raw_params[0]).strip()
                        break
        elif node.node_type in (NodeType.WAF_POLICY, NodeType.WAF_RULE):
            prov = str(node.attributes.get("provider") or "").strip().lower()
            if prov:
                info["waf_provider"] = prov
        elif node.node_type == NodeType.CONTAINER:
            info["is_container"] = True
        elif node.node_type == NodeType.INGRESS_ROUTE:
            dep_kind = str(node.attributes.get("deployment_kind") or "").strip().lower()
            proxy_eng = str(node.attributes.get("proxy_engine") or "").strip().lower()
            if dep_kind == "self_hosted_proxy" or proxy_eng == "nginx" or "nginx" in node.name.lower():
                info["is_self_hosted_host"] = True

    if chain.exploit_hypothesis is not None and not info["param_name"]:
        vec = chain.exploit_hypothesis.vector or ""
        if "param=" in vec:
            info["param_name"] = vec.split("param=", 1)[1].split()[0].strip()

    for gate in chain.gates:
        if gate.stage == KillChainStage.WAF_BYPASS and gate.node_id:
            wnode = store.get_node(gate.node_id, project_id=pid)
            if wnode is not None and wnode.attributes.get("provider"):
                info["waf_provider"] = str(wnode.attributes["provider"]).strip().lower()
        elif gate.stage == KillChainStage.EDR_EVASION and gate.node_id:
            enode = store.get_node(gate.node_id, project_id=pid)
            if enode is not None and enode.attributes.get("provider"):
                info["edr_provider"] = str(enode.attributes["provider"]).strip().lower()

    for node_id in chain.blast_radius_node_ids:
        blast_node: SecurityNode | None = store.get_node(node_id, project_id=pid)
        if blast_node is None:
            continue
        if blast_node.node_type == NodeType.CONTAINER:
            info["is_container"] = True
        elif blast_node.node_type == NodeType.HOST:
            info["is_self_hosted_host"] = True
        elif blast_node.node_type in (NodeType.EDR_AGENT, NodeType.EDR_POLICY):
            prov = str(blast_node.attributes.get("provider") or "").strip().lower()
            if prov:
                info["edr_provider"] = prov
        elif blast_node.node_type in (NodeType.CLOUD_RESOURCE, NodeType.IAM_ROLE):
            prov = str(blast_node.attributes.get("provider") or "").strip().lower()
            kind = str(blast_node.attributes.get("resource_type") or "").strip().lower()
            if prov == "aws" or "aws" in kind or "iam" in kind:
                info["is_cloud_aws"] = True
    return info


def _build_waf_patch(
    *,
    entry_point: str,
    escaped_entry: str,
    vuln_type: str,
    waf_provider: str,
    param_name: str,
) -> str:
    modsec_op = _VULN_MODSEC_OPERATOR.get(vuln_type, "@rx .*")
    target_var = f"ARGS:{param_name}" if param_name else "ARGS"
    if waf_provider == "safeline":
        param_desc = f'"{param_name}"' if param_name else '"*"'
        return (
            "{\n"
            f'  "action": "deny",\n'
            f'  "path": "{escaped_entry}",\n'
            f'  "param": {param_desc},\n'
            f'  "vuln_type": "{vuln_type}"\n'
            "}"
        )
    if waf_provider == "nginx":
        return (
            f"location = {entry_point} {{\n"
            "  # Deny unvalidated inputs matching exploit pattern before upstream proxy\n"
            "  return 403;\n"
            "}"
        )
    return (
        f'SecRule REQUEST_URI "@beginsWith {escaped_entry}" '
        '"id:99001,phase:2,deny,status:403,t:urlDecodeUni,t:jsDecode,chain"\n'
        f'SecRule {target_var} "{modsec_op}" "t:none"'
    )


def _build_code_patch(
    *,
    chain: AttackChain,
    entry_point: str,
    vuln_type: str,
    ctx_info: dict[str, Any],
) -> str:
    file_loc = ctx_info["file"] or str(chain.target_node_id)
    line = int(ctx_info["line"] or 0)
    loc_label = f"{file_loc}:{line}" if line else file_loc
    param = ctx_info["param_name"] or "input"
    framework = ctx_info["framework"]
    handler = ctx_info["handler"]
    comment_prefix = (
        "//" if framework in ("express", "typescript", "javascript", "spring_mvc", "java") else "#"
    )

    if vuln_type == VulnType.SQLI.value and framework in ("express", "typescript", "javascript"):
        return (
            f"{comment_prefix} {loc_label} (handler={ctx_info['handler'] or 'route'})\n"
            f"{comment_prefix} Replace template interpolation with parameterized binding on '{param}':\n"
            "models.sequelize.query(\n"
            "  'WHERE col = :val',\n"
            f"  {{ replacements: {{ val: String({param}) }} }}\n"
            ")"
        )
    if vuln_type == VulnType.OPEN_REDIRECT.value:
        return (
            f"{comment_prefix} {loc_label}\n"
            "const ALLOWLIST = new Set(['example.com']);\n"
            f"const parsed = new URL(String({param}));\n"
            "if (!ALLOWLIST.has(parsed.hostname)) return res.status(403).end();"
        )
    if vuln_type == VulnType.PATH_TRAVERSAL.value:
        return (
            f"{comment_prefix} {loc_label}\n"
            f"const safeName = path.basename(String({param}));\n"
            "const targetPath = path.resolve(BASE_DIR, safeName);\n"
            "if (!targetPath.startsWith(BASE_DIR + path.sep)) return res.status(403).end();"
        )
    if vuln_type == VulnType.XSS.value:
        return (
            f"{comment_prefix} {loc_label}\n"
            "// Escape HTML/script context before template interpolation and enforce CSP"
        )
    if vuln_type == VulnType.IDOR.value:
        handler_suffix = f", handler={handler}" if handler else ""
        if framework in ("spring_mvc", "java"):
            return (
                f"{comment_prefix} {loc_label} (entry={entry_point}{handler_suffix})\n"
                f"{comment_prefix} Add @PreAuthorize permission / ownership check before returning '{param}':\n"
                '@PreAuthorize("@ss.hasPermi(\'resource:query\')")\n'
                f"// Verify currentUser owns '{param}' or holds the required permission before returning data."
            )
        return (
            f"{comment_prefix} {loc_label} (entry={entry_point}{handler_suffix})\n"
            f"{comment_prefix} Enforce object ownership / role authorization before returning or mutating '{param}':\n"
            "if resource.owner_id != current_user.id and not current_user.is_admin:\n"
            "    return Forbidden(403)"
        )
    if vuln_type == VulnType.AUTH_BYPASS.value:
        handler_suffix = f", handler={handler}" if handler else ""
        if framework in ("spring_mvc", "java"):
            return (
                f"{comment_prefix} {loc_label} (entry={entry_point}{handler_suffix})\n"
                f"{comment_prefix} Add @PreAuthorize / authentication guard on this controller handler:\n"
                '@PreAuthorize("isAuthenticated() and @ss.hasPermi(\'resource:manage\')")\n'
                "// Reject anonymous or unprivileged callers before executing the handler."
            )
        return (
            f"{comment_prefix} {loc_label} (entry={entry_point}{handler_suffix})\n"
            f"{comment_prefix} Enforce authentication middleware on this route and reject anonymous requests:\n"
            "if current_user is None:\n"
            "    return Unauthorized(401)"
        )
    return (
        "@require_auth\n"
        f"# Replace unsafe sink usage at {loc_label} (entry={entry_point}) with validated binding"
    )


def _k8s_advisory_options(
    chain: AttackChain,
    store: GraphStore | None,
) -> list[RemediationOption]:
    """Return Kubernetes advisory remediation options for *chain* (N3-6).

    A Kubernetes ``NetworkPolicy`` node on the chain yields a
    ``k8s_network_policy_deny`` option; a ``RoleBinding`` / ``ClusterRoleBinding``
    (or a namespace default-deny) yields ``k8s_rbac_least_privilege``.  Both
    action types live in :data:`ADVISORY_ACTION_TYPES` — they cannot be closed
    by the HTTP-only benign-control contract.
    """
    if store is None:
        return []
    options: list[RemediationOption] = []
    seen: set[str] = set()
    for node_id in chain.path_node_ids:
        node = store.get_node(node_id, project_id=chain.project_id)
        if node is None:
            continue
        action = _k8s_action_type(node)
        if action is None or action in seen:
            continue
        seen.add(action)
        namespace = str(node.attributes.get("namespace") or "").strip()
        name = node.name or node.node_id
        if action == "k8s_network_policy_deny":
            title = f"Enforce a default-deny Kubernetes NetworkPolicy for {name}"
            patch = (
                "apiVersion: networking.k8s.io/v1\n"
                "kind: NetworkPolicy\n"
                "metadata:\n"
                f"  name: {name}-deny-all\n"
                + (f"  namespace: {namespace}\n" if namespace else "")
                + "spec:\n"
                "  podSelector: {}\n"
                "  policyTypes: [Ingress, Egress]\n"
                "  ingress: []\n"
                "  egress: []"
            )
            layer = ControlLayer.CLOUD
            stage = KillChainStage.LATERAL_MOVEMENT
            cost = "low"
        else:
            title = f"Reduce Kubernetes RBAC binding {name} to least privilege"
            patch = (
                "# Replace wildcard verbs/resources on the bound Role/ClusterRole\n"
                "rules:\n"
                "- apiGroups: [\"\"]\n"
                "  resources: [\"secrets\"]\n"
                "  verbs: [\"get\"]\n"
                "- apiGroups: [\"\"]\n"
                "  resources: [\"pods/exec\"]\n"
                "  verbs: []"
            )
            layer = ControlLayer.IDENTITY
            stage = KillChainStage.PRIVILEGE_ESCALATION
            cost = "medium"
        options.append(
            RemediationOption(
                layer=layer,
                title=title,
                action_type=action,
                estimated_cost=cost,
                patch_preview=patch,
                target_stage=stage,
                time_to_apply="minutes",
            )
        )
    return options


def _build_cve_upgrade_option(
    chain: AttackChain,
    store: GraphStore | None,
) -> RemediationOption | None:
    """Build a dependency/OS package upgrade remediation when anchored at a CVE node."""
    cve_node = (
        store.get_node(chain.target_node_id, project_id=chain.project_id)
        if store is not None
        else None
    )
    if (
        cve_node is None
        or cve_node.node_type != NodeType.VULNERABILITY
        or not cve_node.attributes.get("cve_id")
    ):
        return None
    cve_id = str(cve_node.attributes.get("cve_id") or cve_node.name)
    pkg = str(cve_node.attributes.get("pkg") or "affected-package")
    installed = str(cve_node.attributes.get("installed_version") or "current")
    fixed = str(cve_node.attributes.get("fixed_version") or "").strip()
    pkg_class = str(cve_node.attributes.get("pkg_class") or "").strip().lower()
    pkg_type = str(cve_node.attributes.get("pkg_type") or "").strip().lower()
    is_dep = pkg_class in ("lang-pkgs", "language", "dependency", "library") or pkg_type in (
        "pip",
        "python-pkg",
        "poetry",
        "pipenv",
        "gomod",
        "npm",
        "yarn",
        "pnpm",
        "jar",
        "pom",
        "gradle",
    )
    target_ver = f">= {fixed}" if fixed else "latest patched release"
    action_type = "dependency_upgrade" if is_dep else "package_upgrade"
    layer = ControlLayer.CODE if is_dep else ControlLayer.HOST
    if pkg_type in ("pip", "python-pkg", "poetry", "pipenv"):
        cmd = f"pip install --upgrade '{pkg}{'>=' + fixed if fixed else ''}'"
    elif pkg_type == "gomod":
        cmd = f"go get {pkg}@v{fixed.lstrip('v')}" if fixed else f"go get -u {pkg}"
    elif pkg_type in ("npm", "yarn", "pnpm"):
        cmd = f"npm install {pkg}@{fixed}" if fixed else f"npm update {pkg}"
    else:
        cmd = (
            f"# Rebuild base image / upgrade OS package '{pkg}' ({installed} -> {target_ver})\n"
            f"apt-get update && apt-get install --only-upgrade -y {pkg}"
        )
    return RemediationOption(
        layer=layer,
        title=f"Upgrade {pkg} ({installed} -> {target_ver}) to remediate {cve_id}",
        action_type=action_type,
        estimated_cost="low",
        patch_preview=cmd,
        target_stage=(
            KillChainStage.INITIAL_ACCESS if is_dep else KillChainStage.PRIVILEGE_ESCALATION
        ),
        time_to_apply="minutes",
    )


def _build_access_control_remediation(
    *,
    chain: AttackChain,
    entry_point: str,
    vuln_type: str,
    ctx_info: dict[str, Any],
) -> RemediationOption:
    """Build a code-level authorization/ownership remediation for IDOR/auth-bypass chains."""
    code_patch = _build_code_patch(
        chain=chain,
        entry_point=entry_point,
        vuln_type=vuln_type,
        ctx_info=ctx_info,
    )
    target_label = (
        f"{ctx_info['file']}:{ctx_info['line']}"
        if ctx_info["file"] and ctx_info["line"]
        else entry_point
    )
    handler_name = str(ctx_info["handler"] or "").strip()
    framework_name = str(ctx_info["framework"] or "").strip().lower()
    if framework_name in ("spring_mvc", "java"):
        subject = f"{handler_name} ({target_label})" if handler_name else target_label
        title = f"Add @PreAuthorize permission / ownership check on {subject} for {vuln_type}"
    elif handler_name:
        title = (
            f"Enforce object ownership / authorization check on {handler_name} "
            f"({target_label}) for {vuln_type}"
        )
    else:
        title = f"Enforce object ownership / authorization check for {vuln_type} at {target_label}"
    return RemediationOption(
        layer=ControlLayer.CODE,
        title=title,
        action_type="code_patch",
        estimated_cost="low",
        patch_preview=code_patch,
        target_stage=KillChainStage.INITIAL_ACCESS,
        time_to_apply="hours",
    )


class MinimalCostClosurePlanner:
    """Rank cross-layer fixes by cost/speed and verify breakage inside a sandbox."""

    def plan_remediations(
        self,
        chain: AttackChain,
        *,
        store: GraphStore | None = None,
        context: VerificationContext | None = None,
    ) -> list[RemediationOption]:
        """Propose and rank minimal-cost remediations for open gates in ``chain``."""
        raw_entry = chain.exploit_hypothesis.entry_point if chain.exploit_hypothesis else "/"
        entry_point = raw_entry.replace("\r", " ").replace("\n", " ")
        escaped_entry = entry_point.replace("\\", "\\\\").replace('"', '\\"')
        raw_vuln_str = str(
            chain.exploit_hypothesis.vuln_type if chain.exploit_hypothesis else ""
        ).strip()
        vuln_type = normalize_vuln_type(raw_vuln_str)
        ctx_info = _extract_chain_context(chain, store, context)
        by_key: dict[tuple[str, KillChainStage | None], RemediationOption] = {}
        # Preserve any concrete agent-supplied remediations attached to the chain.
        agent_supplied_keys: set[tuple[str, KillChainStage | None]] = set()
        for existing_opt in chain.remediations:
            key = (existing_opt.action_type, existing_opt.target_stage)
            by_key.setdefault(key, existing_opt)
            agent_supplied_keys.add(key)

        waf_blind = any(
            g.layer == ControlLayer.WAF and g.applicability == GateApplicability.BLIND
            for g in chain.gates
        )
        is_access_control_vuln = (
            vuln_type in (VulnType.IDOR.value, VulnType.AUTH_BYPASS.value)
            or (vuln_type == VulnType.UNKNOWN.value and waf_blind)
        )

        cve_opt = _build_cve_upgrade_option(chain, store)
        if cve_opt is not None:
            by_key.setdefault((cve_opt.action_type, cve_opt.target_stage), cve_opt)

        def _build_access_control_option() -> RemediationOption:
            return _build_access_control_remediation(
                chain=chain,
                entry_point=entry_point,
                vuln_type=vuln_type,
                ctx_info=ctx_info,
            )

        for gate in chain.ordered_gates():
            if gate.verdict not in (GateVerdict.BYPASSED, GateVerdict.PARTIAL, GateVerdict.UNKNOWN):
                continue

            if gate.stage == KillChainStage.WAF_BYPASS:
                if is_access_control_vuln:
                    # WAF regex signatures cannot distinguish authenticated owner A vs non-owner B.
                    # Emit a code-level authorization patch instead of an ineffective virtual patch.
                    opt = _build_access_control_option()
                    by_key.setdefault((opt.action_type, opt.target_stage), opt)
                    continue
                if gate.node_id is not None:
                    patch = _build_waf_patch(
                        entry_point=entry_point,
                        escaped_entry=escaped_entry,
                        vuln_type=vuln_type,
                        waf_provider=ctx_info["waf_provider"],
                        param_name=ctx_info["param_name"],
                    )
                    opt = RemediationOption(
                        layer=ControlLayer.WAF,
                        title=f"Deploy {ctx_info['waf_provider']} virtual patch on {entry_point}",
                        action_type="waf_virtual_patch",
                        estimated_cost="low",
                        patch_preview=patch,
                        target_stage=KillChainStage.WAF_BYPASS,
                        time_to_apply="minutes",
                    )
                else:
                    if ctx_info["is_container"] and not ctx_info["is_cloud_aws"]:
                        sg_patch = (
                            "# Enforce internal-only proxy ingress to container port\n"
                            "networks:\n  backend:\n    internal: true"
                        )
                        sg_title = f"Restrict {entry_point} container ingress exclusively to WAF proxy"
                    elif ctx_info["is_self_hosted_host"] and not ctx_info["is_cloud_aws"]:
                        sg_patch = (
                            "# Bind backend to loopback and allow only WAF/trusted IPs in Nginx + host firewall\n"
                            "allow 10.0.0.0/24;\n"
                            "deny all;\n"
                            "# Ensure upstream app listens on 127.0.0.1 only"
                        )
                        sg_title = f"Restrict {entry_point} host ingress via Nginx allowlist and loopback upstream"
                    else:
                        sg_patch = (
                            'resource "aws_security_group_rule" "enforce_waf_only" {\n'
                            '  type = "ingress"\n'
                            '  source_security_group_id = aws_security_group.waf_alb.id\n'
                            "}"
                        )
                        sg_title = f"Block WAF-bypass ingress and restrict {entry_point} to WAF/ALB SG"
                    opt = RemediationOption(
                        layer=ControlLayer.CLOUD,
                        title=sg_title,
                        action_type="sg_tighten",
                        estimated_cost="low",
                        patch_preview=sg_patch,
                        target_stage=KillChainStage.WAF_BYPASS,
                        time_to_apply="minutes",
                    )
                by_key.setdefault((opt.action_type, opt.target_stage), opt)

            elif gate.stage in (KillChainStage.PERIMETER_EXPOSURE, KillChainStage.PERSISTENCE):
                if ctx_info["is_container"] and not ctx_info["is_cloud_aws"]:
                    perim_patch = (
                        "# Bind host ports to loopback or private docker bridge only\n"
                        'ports:\n  - "127.0.0.1:8080:8080"'
                    )
                    perim_title = "Restrict container listener bindings to 127.0.0.1 / internal bridge"
                elif ctx_info["is_self_hosted_host"] and not ctx_info["is_cloud_aws"]:
                    perim_patch = (
                        "# Restrict Nginx / host firewall ingress to trusted CIDRs and bind app to 127.0.0.1\n"
                        "allow 10.0.0.0/24;\n"
                        "deny all;\n"
                        "# ufw default deny incoming && ufw allow from <trusted_cidr> to any port <waf_port>"
                    )
                    perim_title = "Restrict self-hosted Nginx / host firewall ingress and bind backend to loopback"
                else:
                    perim_patch = (
                        'resource "aws_security_group_rule" "restrict_cidr" {\n'
                        '  cidr_blocks = ["10.0.0.0/24"]\n'
                        "}"
                    )
                    perim_title = "Tighten security group ingress/egress boundaries"
                opt = RemediationOption(
                    layer=ControlLayer.CLOUD,
                    title=perim_title,
                    action_type="sg_tighten",
                    estimated_cost="low",
                    patch_preview=perim_patch,
                    target_stage=gate.stage,
                    time_to_apply="minutes",
                )
                by_key.setdefault((opt.action_type, opt.target_stage), opt)

            elif gate.stage == KillChainStage.EDR_EVASION:
                if ctx_info["edr_provider"] == "wazuh":
                    edr_patch = (
                        "<ossec_config>\n"
                        "  <active-response>\n"
                        "    <disabled>no</disabled>\n"
                        "    <command>firewall-drop</command>\n"
                        "    <location>local</location>\n"
                        "    <level>6</level>\n"
                        "  </active-response>\n"
                        "</ossec_config>"
                    )
                    edr_title = "Enable Wazuh active-response (block) on target agent group"
                else:
                    edr_patch = '{"policy_mode": "block", "prevent_shell_spawn": true}'
                    edr_title = "Switch EDR runtime policy from detect_only to block"
                opt = RemediationOption(
                    layer=ControlLayer.EDR,
                    title=edr_title,
                    action_type="edr_policy_harden",
                    estimated_cost="medium",
                    patch_preview=edr_patch,
                    target_stage=KillChainStage.EDR_EVASION,
                    time_to_apply="minutes",
                )
                by_key.setdefault((opt.action_type, opt.target_stage), opt)

            elif gate.stage == KillChainStage.INITIAL_ACCESS:
                if is_access_control_vuln:
                    opt = _build_access_control_option()
                else:
                    code_patch = _build_code_patch(
                        chain=chain,
                        entry_point=entry_point,
                        vuln_type=vuln_type,
                        ctx_info=ctx_info,
                    )
                    target_label = (
                        f"{ctx_info['file']}:{ctx_info['line']}"
                        if ctx_info["file"] and ctx_info["line"]
                        else entry_point
                    )
                    opt = RemediationOption(
                        layer=ControlLayer.CODE,
                        title=f"Patch {vuln_type} sink and validate input at {target_label}",
                        action_type="code_patch",
                        estimated_cost="medium",
                        patch_preview=code_patch,
                        target_stage=KillChainStage.INITIAL_ACCESS,
                        time_to_apply="hours",
                    )
                by_key.setdefault((opt.action_type, opt.target_stage), opt)

            elif gate.stage == KillChainStage.PRIVILEGE_ESCALATION:
                opt = RemediationOption(
                    layer=ControlLayer.HOST,
                    title="Remediate container privilege escalation and enforce least-privilege runtime",
                    action_type="baseline_harden",
                    estimated_cost="medium",
                    patch_preview="securityContext:\n  privileged: false\n  readOnlyRootFilesystem: true",
                    target_stage=KillChainStage.PRIVILEGE_ESCALATION,
                    time_to_apply="hours",
                )
                by_key.setdefault((opt.action_type, opt.target_stage), opt)

            elif gate.stage in (KillChainStage.LATERAL_MOVEMENT, KillChainStage.OBJECTIVE_IMPACT):
                if ctx_info["is_container"] and not ctx_info["is_cloud_aws"]:
                    lat_patch = (
                        "# Isolate workload database credentials and block inter-container lateral traffic\n"
                        "cap_drop:\n  - ALL"
                    )
                    lat_title = "Isolate container network segment and drop unused Linux capabilities"
                else:
                    lat_patch = '{"Effect": "Deny", "Action": "rds-data:*", "Resource": "*"}'
                    lat_title = "Constrain workload IAM role to least-privilege read scope"
                opt = RemediationOption(
                    layer=ControlLayer.IDENTITY,
                    title=lat_title,
                    action_type="iam_least_privilege",
                    estimated_cost="high",
                    patch_preview=lat_patch,
                    target_stage=gate.stage,
                    time_to_apply="hours",
                )
                by_key.setdefault((opt.action_type, opt.target_stage), opt)

        if is_access_control_vuln and not any(
            opt.action_type == "code_patch" for opt in by_key.values()
        ):
            opt = _build_access_control_option()
            by_key.setdefault((opt.action_type, opt.target_stage), opt)

        # N3-6: Kubernetes NetworkPolicy / RBAC controls get their own advisory
        # action types, so the plan says what the operator has to change instead
        # of degrading to a generic cloud SG/identity option.  Both are
        # non-HTTP and stay explicitly advisory (not closable).
        for k8s_opt in _k8s_advisory_options(chain, store):
            by_key.setdefault((k8s_opt.action_type, k8s_opt.target_stage), k8s_opt)

        options = sorted(
            by_key.values(),
            key=lambda o: (
                0 if (o.action_type, o.target_stage) in agent_supplied_keys else 1,
                0 if (is_access_control_vuln and o.action_type == "code_patch") else 1,
                _COST_ORDER.get(o.estimated_cost, 99),
                _TIME_ORDER.get(o.time_to_apply, 99),
                _ACTION_TIEBREAK.get(o.action_type, 99),
                o.action_type,
            ),
        )
        chain.remediations = list(options)
        return options

    def plan_choke_points(
        self,
        chains: Sequence[AttackChain],
        store: GraphStore | None = None,
        *,
        top_n: int = 5,
        include_mitigated: bool = False,
        frontier_scores: Mapping[str, float] | None = None,
        frontier_tags: Mapping[str, Sequence[str]] | None = None,
    ) -> list[ChokePointRecommendation]:
        """Compute global cross-chain Top-N Choke Point convergence recommendations."""
        return rank_choke_points(
            chains,
            store=store,
            top_n=top_n,
            include_mitigated=include_mitigated,
            frontier_scores=frontier_scores,
            frontier_tags=frontier_tags,
        )

    def close_chain(
        self,
        chain: AttackChain,
        remediation: RemediationOption,
        sandbox: VerificationSandbox,
    ) -> ProofOfClosureResult:
        """Verify ``remediation`` inside ``sandbox`` and mark ``chain`` CLOSED upon proof."""
        proof = sandbox.verify_closure(chain, remediation)
        replay = proof.replay_result
        verified_safe = (
            proof.closed
            and proof.chain_id == chain.chain_id
            and bool(proof.evidences)
            and proof.control_passed is not False
            and replay is not None
            and replay.probe_executed
            and (replay.waf_blocked or not replay.sink_triggered)
        )
        if verified_safe:
            if remediation not in chain.remediations:
                chain.remediations.append(remediation)
            chain.mark_closed(
                list(proof.evidences),
                sandbox_tier=replay.sandbox_tier if replay is not None else None,
            )
            return proof
        if proof.closed:
            return ProofOfClosureResult(
                chain_id=proof.chain_id,
                remediation=proof.remediation,
                closed=False,
                replay_result=proof.replay_result,
                evidences=proof.evidences,
                control_passed=proof.control_passed,
            )
        return proof


__all__ = ["MinimalCostClosurePlanner", "rank_choke_points"]
