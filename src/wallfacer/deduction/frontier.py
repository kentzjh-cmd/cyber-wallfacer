"""Domain-agnostic dynamic least-resistance greedy frontier scheduler.

Ranks candidate ``AttackChain`` objects in ``SecurityGraph`` by adversarial ROI::

    score = (impact * evidence) / resistance

All signals are derived strictly from universal graph semantics (node types,
provenance, control-gate layers/verdicts, authentication barriers, and live
runtime observations)—never from application- or industry-specific rules.
"""

from __future__ import annotations

from collections.abc import Collection, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

from wallfacer.graph import GraphStore
from wallfacer.graph.attributes import is_stale_snapshot, is_suppressed
from wallfacer.models import (
    AttackChain,
    ChainStatus,
    ControlLayer,
    GateVerdict,
    GraphProvenance,
    NodeType,
    Reachability,
    RelationType,
    VerificationLevel,
)

_PERIMETER_NODE_TYPES = frozenset(
    {NodeType.NETWORK_ENTRY, NodeType.INGRESS_ROUTE, NodeType.WAF_POLICY}
)

_HIGH_IMPACT_KEYWORDS: tuple[str, ...] = (
    "code_exec",
    "rce",
    "cmd_injection",
    "command_injection",
    "file_write",
    "unauthenticated_file_write",
    "auth_bypass",
    "privilege_escalation",
    "sqli",
    "sql_injection",
    "deserialization",
    "ssti",
    "ssrf",
)

_MEDIUM_IMPACT_KEYWORDS: tuple[str, ...] = (
    "idor",
    "bola",
    "bfla",
    "path_traversal",
    "file_read",
    "lfi",
    "ip_allowlist_bypass",
    "installer_exposure",
    "credential",
    "secret",
    "token",
    "xss",
)


@dataclass(frozen=True, slots=True)
class FrontierFeedback:
    """Dynamic runtime feedback used to prune dead ends and boost unlocked chains."""

    blocked_root_keys: frozenset[str] = field(default_factory=frozenset)
    unlocked_node_ids: frozenset[str] = field(default_factory=frozenset)
    unlocked_profiles: frozenset[str] = field(default_factory=frozenset)
    exhausted_chain_ids: frozenset[str] = field(default_factory=frozenset)
    blocked_root_vuln_keys: frozenset[tuple[str, str]] = field(default_factory=frozenset)


@dataclass(frozen=True, slots=True)
class FrontierCandidate:
    """One ranked candidate in the adversarial least-resistance frontier."""

    chain: AttackChain
    score: float
    impact: float
    evidence: float
    resistance: float
    root_key: str
    resistance_tags: tuple[str, ...] = ()

    def to_summary_dict(self) -> dict[str, Any]:
        """Serialize a compact, prompt-friendly summary for Stage 3 agents."""
        c = self.chain
        return {
            "chain_id": c.chain_id,
            "target_node_id": c.target_node_id,
            "status": c.status.value,
            "frontier_score": round(self.score, 3),
            "impact": round(self.impact, 2),
            "evidence": round(self.evidence, 2),
            "resistance": round(self.resistance, 2),
            "root_key": self.root_key,
            "resistance_tags": list(self.resistance_tags),
            "gates": [
                {
                    "gate_id": g.gate_id,
                    "layer": g.layer.value,
                    "stage": g.stage.value,
                    "verdict": g.verdict.value,
                }
                for g in c.ordered_gates()
            ],
            "exploit_hypothesis": (
                {
                    "vuln_type": c.exploit_hypothesis.vuln_type,
                    "vector": c.exploit_hypothesis.vector,
                    "entry_point": c.exploit_hypothesis.entry_point,
                    "minimal_payload": c.exploit_hypothesis.minimal_payload,
                }
                if c.exploit_hypothesis is not None
                else None
            ),
        }


def _entry_endpoint_node(
    chain: AttackChain,
    store: GraphStore | None,
    project_id: str,
) -> tuple[str, Any]:
    """Return the first ``CODE_ENDPOINT`` along the chain path, falling back to index 0."""
    if not chain.path_node_ids:
        return "", None
    if store is None:
        return chain.path_node_ids[0], None
    first_node = store.get_node(chain.path_node_ids[0], project_id=project_id)
    for nid in chain.path_node_ids:
        node = store.get_node(nid, project_id=project_id)
        if node is not None and node.node_type == NodeType.CODE_ENDPOINT:
            return nid, node
    return chain.path_node_ids[0], first_node


def _chain_vuln_key(
    chain: AttackChain,
    store: GraphStore | None,
    project_id: str,
) -> str:
    if chain.exploit_hypothesis is not None and chain.exploit_hypothesis.vuln_type:
        return chain.exploit_hypothesis.vuln_type.strip().lower()
    if store is not None:
        target = store.get_node(chain.target_node_id, project_id=project_id)
        if target is not None:
            raw = str(target.attributes.get("vuln_type") or "").strip().lower()
            if raw:
                return raw
    return ""


def chain_root_key(chain: AttackChain, store: GraphStore | None, project_id: str) -> str:
    """Derive a stable diversity/pruning key from entry route and target location."""
    entry_id = chain.path_node_ids[0] if chain.path_node_ids else ""
    endpoint_part = ""
    if len(chain.path_node_ids) >= 3 and store is not None:
        entry_node = store.get_node(entry_id, project_id=project_id)
        if entry_node is not None and entry_node.node_type in (
            NodeType.NETWORK_ENTRY,
            NodeType.INGRESS_ROUTE,
        ):
            ep_id, ep_node = _entry_endpoint_node(chain, store, project_id)
            if ep_node is not None and ep_node.node_type == NodeType.CODE_ENDPOINT and ep_id != entry_id:
                endpoint_part = f"/{ep_id}"
            else:
                endpoint_part = f"/{chain.path_node_ids[1]}"
    target_key = chain.target_node_id
    if store is not None:
        target_node = store.get_node(chain.target_node_id, project_id=project_id)
        if target_node is not None:
            file_attr = str(target_node.attributes.get("file") or "").strip()
            if file_attr:
                target_key = file_attr
    return f"{entry_id}{endpoint_part}->{target_key}"


def derive_frontier_feedback(
    store: GraphStore,
    project_id: str,
    chains: Sequence[AttackChain],
    *,
    available_auth_profiles: Collection[str] = (),
    exclude_chain_ids: Collection[str] = (),
) -> FrontierFeedback:
    """Infer dynamic pruning & foothold-unlock feedback from persistent GraphStore state."""
    blocked_roots: set[str] = set()
    blocked_root_vulns: set[tuple[str, str]] = set()
    unlocked_nodes: set[str] = set()
    unlocked_profiles: set[str] = {
        str(p).strip().lower() for p in available_auth_profiles if str(p).strip()
    }
    exhausted: set[str] = {str(cid).strip() for cid in exclude_chain_ids if str(cid).strip()}

    for chain in chains:
        target_node = store.get_node(chain.target_node_id, project_id=project_id)
        anchor_node = (
            store.get_node(chain.anchor_node_id, project_id=project_id)
            if chain.anchor_node_id and chain.anchor_node_id != chain.target_node_id
            else None
        )
        if (target_node is not None and (is_suppressed(target_node) or is_stale_snapshot(target_node))) or (
            anchor_node is not None and (is_suppressed(anchor_node) or is_stale_snapshot(anchor_node))
        ):
            exhausted.add(chain.chain_id)
            continue
        if chain.status in (ChainStatus.MITIGATED, ChainStatus.CLOSED):
            exhausted.add(chain.chain_id)
            if any(
                g.verdict == GateVerdict.BLOCKED
                and g.verification_level == VerificationLevel.SANDBOX_CONFIRMED
                for g in chain.gates
            ):
                rk = chain_root_key(chain, store, project_id)
                blocked_roots.add(rk)
                vk = _chain_vuln_key(chain, store, project_id)
                if vk:
                    blocked_root_vulns.add((rk, vk))
        elif any(
            g.verdict == GateVerdict.BYPASSED
            and g.verification_level == VerificationLevel.SANDBOX_CONFIRMED
            for g in chain.gates
        ):
            for nid in chain.path_node_ids:
                path_node = store.get_node(nid, project_id=project_id)
                if path_node is not None and path_node.node_type in _PERIMETER_NODE_TYPES:
                    continue
                unlocked_nodes.add(nid)

    for node in store.list_nodes(project_id=project_id):
        if is_suppressed(node):
            continue
        if node.provenance == GraphProvenance.AGENT_ANCHORED and (
            node.node_id.startswith(("obs:stateful:", "sink:stateful:"))
            or node.attributes.get("stateful_verified") is True
            or node.attributes.get("verified_by_stateful_session") is True
        ):
            unlocked_nodes.add(node.node_id)
            linked_ep = str(node.attributes.get("endpoint_node_id") or "").strip()
            if linked_ep:
                unlocked_nodes.add(linked_ep)
            for edge in store.incoming(node.node_id, project_id=project_id):
                rel = edge.relation.value if isinstance(edge.relation, RelationType) else str(edge.relation)
                if rel in (RelationType.CALLS.value, RelationType.OBSERVED_AS.value):
                    unlocked_nodes.add(edge.source_id)
            profile = str(node.attributes.get("auth_profile") or "").strip().lower()
            if profile:
                unlocked_profiles.add(profile)

    return FrontierFeedback(
        blocked_root_keys=frozenset(blocked_roots),
        unlocked_node_ids=frozenset(unlocked_nodes),
        unlocked_profiles=frozenset(unlocked_profiles),
        exhausted_chain_ids=frozenset(exhausted),
        blocked_root_vuln_keys=frozenset(blocked_root_vulns),
    )


def _is_no_route_chain(chain: AttackChain) -> bool:
    return (
        chain.reachability is Reachability.NO_ROUTE
        or ":no-route" in chain.chain_id.lower()
        or ":no-route" in chain.target_node_id.lower()
    )


def _score_impact(chain: AttackChain, store: GraphStore | None, project_id: str) -> tuple[float, list[str]]:
    if _is_no_route_chain(chain):
        return 0.45, ["no_route"]
    tags: list[str] = []
    score = 1.0
    target_lower = chain.target_node_id.lower()
    if ":unknown" in target_lower:
        score = 0.45
        tags.append("unknown_target")

    vuln_tokens: list[str] = []
    if chain.exploit_hypothesis is not None and chain.exploit_hypothesis.vuln_type:
        vuln_tokens.append(chain.exploit_hypothesis.vuln_type.lower())

    if store is not None:
        target_node = store.get_node(chain.target_node_id, project_id=project_id)
        if target_node is not None:
            if target_node.node_type == NodeType.CROWN_JEWEL:
                score = max(score, 3.0)
                tags.append("crown_jewel")
            elif target_node.node_type in (NodeType.CODE_SINK, NodeType.VULNERABILITY):
                score = max(score, 1.8)
            for key in ("vuln_type", "raw_vuln_type", "severity"):
                val = str(target_node.attributes.get(key) or "").strip().lower()
                if val:
                    vuln_tokens.append(val)
            if str(target_node.attributes.get("severity") or "").strip().lower() == "critical":
                score = max(score, 2.8)
                tags.append("severity:critical")

    joined = " ".join(vuln_tokens)
    if any(kw in joined for kw in _HIGH_IMPACT_KEYWORDS):
        score = max(score, 2.8)
        tags.append("impact:high")
    elif any(kw in joined for kw in _MEDIUM_IMPACT_KEYWORDS):
        score = max(score, 2.0)
        tags.append("impact:medium")
    return score, tags


def _score_evidence(chain: AttackChain, store: GraphStore | None, project_id: str) -> tuple[float, list[str]]:
    tags: list[str] = []
    score = 1.0
    if chain.exploit_hypothesis is not None:
        score += 0.8
        tags.append("has_hypothesis")
    if store is not None:
        target_node = store.get_node(chain.target_node_id, project_id=project_id)
        if target_node is not None:
            if target_node.provenance == GraphProvenance.AGENT_ANCHORED:
                score += 0.9
                tags.append("agent_anchored")
            elif target_node.provenance == GraphProvenance.COLLECTOR:
                score += 0.25
    return score, tags


_PRIVILEGED_NAME_HINTS: tuple[str, ...] = ("admin", "root", "super", "owner")


def _has_low_priv_profile(
    available_profiles: frozenset[str],
    auth_profile_tiers: Mapping[str, str] | None,
) -> bool:
    if auth_profile_tiers:
        return any(str(t).strip().lower() == "low_priv" for t in auth_profile_tiers.values())
    for prof in available_profiles:
        low = prof.strip().lower()
        if not low or low in {"anonymous", "none", "unauthenticated"}:
            continue
        if not any(tok in low for tok in _PRIVILEGED_NAME_HINTS):
            return True
    return False


def _score_resistance(
    chain: AttackChain,
    store: GraphStore | None,
    project_id: str,
    *,
    root_key: str,
    available_profiles: frozenset[str],
    auth_profile_tiers: Mapping[str, str] | None,
    feedback: FrontierFeedback,
) -> tuple[float, list[str]]:
    tags: list[str] = []
    resistance = 1.0

    # 1. Authentication barrier from entry endpoint metadata (Tier 0 -> Tier 1 -> Tier 2 oracle-only).
    _entry_id, entry_node = _entry_endpoint_node(chain, store, project_id)
    auth_required = False
    privileged_only = False
    if entry_node is not None:
        raw_auth = entry_node.attributes.get("auth_required")
        auth_level = str(entry_node.attributes.get("auth_level") or "").strip().lower()
        if auth_level in {"admin", "privileged"}:
            auth_required = True
            privileged_only = True
        elif raw_auth is True or auth_level in {"authenticated", "role"}:
            auth_required = True
    if _is_no_route_chain(chain):
        resistance += 3.0
        tags.append("no_route")
    elif not auth_required:
        tags.append("pre_auth_or_open")
    elif privileged_only:
        # Privileged profiles are differential oracles, not assumed external starting footholds.
        resistance += 1.8
        tags.append("privileged_oracle_only")
    elif _has_low_priv_profile(available_profiles, auth_profile_tiers):
        resistance += 0.4
        tags.append("low_priv_foothold")
    elif available_profiles - {"anonymous"}:
        resistance += 1.2
        tags.append("auth_oracle_profile_only")
    else:
        resistance += 2.2
        tags.append("auth_no_profile")

    # 2. Control gates along the chain.
    effective_blocks = 0
    bypassed_gates = 0
    for gate in chain.gates:
        if gate.verdict == GateVerdict.BYPASSED:
            bypassed_gates += 1
        elif gate.verdict == GateVerdict.BLOCKED:
            if gate.verification_level == VerificationLevel.SANDBOX_CONFIRMED:
                resistance += 4.0
                effective_blocks += 1
            else:
                resistance += 1.2
        elif gate.layer in (ControlLayer.WAF, ControlLayer.IDENTITY):
            resistance += 0.35

    if bypassed_gates:
        resistance = max(0.5, resistance - 0.35 * bypassed_gates)
        tags.append("has_bypassed_gate")
    if effective_blocks:
        tags.append("confirmed_block")

    # 3. Dynamic runtime feedback: dead-end pruning vs foothold unlocking.
    vuln_key = _chain_vuln_key(chain, store, project_id)
    is_blocked_sibling = False
    if root_key in feedback.blocked_root_keys:
        if not feedback.blocked_root_vuln_keys or not vuln_key:
            is_blocked_sibling = True
        elif (root_key, vuln_key) in feedback.blocked_root_vuln_keys:
            is_blocked_sibling = True
    if is_blocked_sibling:
        resistance *= 5.0
        tags.append("pruned_sibling_dead_end")
    if feedback.unlocked_node_ids and any(nid in feedback.unlocked_node_ids for nid in chain.path_node_ids):
        resistance *= 0.5
        tags.append("unlocked_by_foothold")

    return max(0.25, resistance), tags


def rank_frontier_chains(
    chains: Sequence[AttackChain],
    store: GraphStore | None = None,
    *,
    project_id: str = "default",
    available_auth_profiles: Collection[str] = (),
    auth_profile_tiers: Mapping[str, str] | None = None,
    feedback: FrontierFeedback | None = None,
    limit: int | None = None,
    max_per_root: int = 2,
    include_exhausted: bool = False,
) -> list[FrontierCandidate]:
    """Rank chains by adversarial least-resistance ROI with root-key diversity."""
    active_feedback = feedback or (
        derive_frontier_feedback(
            store,
            project_id,
            chains,
            available_auth_profiles=available_auth_profiles,
        )
        if store is not None
        else FrontierFeedback()
    )
    profile_set = frozenset(
        str(p).strip().lower() for p in available_auth_profiles if str(p).strip()
    ) | active_feedback.unlocked_profiles

    scored: list[FrontierCandidate] = []
    for chain in chains:
        if not include_exhausted:
            if chain.status in (ChainStatus.MITIGATED, ChainStatus.CLOSED):
                continue
            if chain.chain_id in active_feedback.exhausted_chain_ids:
                continue
            if store is not None:
                target_node = store.get_node(chain.target_node_id, project_id=project_id)
                anchor_node = (
                    store.get_node(chain.anchor_node_id, project_id=project_id)
                    if chain.anchor_node_id and chain.anchor_node_id != chain.target_node_id
                    else None
                )
                if (
                    target_node is not None
                    and (is_suppressed(target_node) or is_stale_snapshot(target_node))
                ) or (
                    anchor_node is not None
                    and (is_suppressed(anchor_node) or is_stale_snapshot(anchor_node))
                ):
                    continue
        root_key = chain_root_key(chain, store, project_id)
        impact, impact_tags = _score_impact(chain, store, project_id)
        evidence, ev_tags = _score_evidence(chain, store, project_id)
        resistance, res_tags = _score_resistance(
            chain,
            store,
            project_id,
            root_key=root_key,
            available_profiles=profile_set,
            auth_profile_tiers=auth_profile_tiers,
            feedback=active_feedback,
        )
        score = (impact * evidence) / resistance
        scored.append(
            FrontierCandidate(
                chain=chain,
                score=score,
                impact=impact,
                evidence=evidence,
                resistance=resistance,
                root_key=root_key,
                resistance_tags=tuple([*impact_tags, *ev_tags, *res_tags]),
            )
        )

    scored.sort(
        key=lambda item: (
            -round(item.score, 6),
            round(item.resistance, 6),
            item.chain.chain_id,
        )
    )

    cap_per_root = max(1, int(max_per_root))
    primary: list[FrontierCandidate] = []
    overflow: list[FrontierCandidate] = []
    root_counts: dict[str, int] = {}
    for candidate in scored:
        count = root_counts.get(candidate.root_key, 0)
        if count < cap_per_root:
            primary.append(candidate)
            root_counts[candidate.root_key] = count + 1
        else:
            overflow.append(candidate)

    ordered = [*primary, *overflow]
    if limit is not None:
        return ordered[: max(1, int(limit))]
    return ordered


def build_frontier_choke_inputs(
    chains: Sequence[AttackChain],
    store: GraphStore | None = None,
    *,
    project_id: str = "default",
    available_auth_profiles: Collection[str] = (),
    auth_profile_tiers: Mapping[str, str] | None = None,
) -> tuple[dict[str, float], dict[str, tuple[str, ...]]]:
    """Compute per-chain frontier scores and resistance tags for Choke-Point convergence (P4-A).

    Includes all active chains (ignoring root-key truncation) so ``rank_choke_points()``
    can weight every chain by its exact adversarial least-resistance score and
    three-tier role classification without introducing a ``closure -> deduction`` import.
    """
    candidates = rank_frontier_chains(
        chains,
        store,
        project_id=project_id,
        available_auth_profiles=available_auth_profiles,
        auth_profile_tiers=auth_profile_tiers,
        limit=None,
        max_per_root=max(len(chains), 1),
        include_exhausted=True,
    )
    scores: dict[str, float] = {}
    tags: dict[str, tuple[str, ...]] = {}
    for item in candidates:
        scores[item.chain.chain_id] = item.score
        tags[item.chain.chain_id] = item.resistance_tags
    return scores, tags


__all__ = [
    "FrontierCandidate",
    "FrontierFeedback",
    "build_frontier_choke_inputs",
    "chain_root_key",
    "derive_frontier_feedback",
    "rank_frontier_chains",
]
