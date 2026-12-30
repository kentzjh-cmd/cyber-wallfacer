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
from wallfacer.graph.aligner import find_unaligned_nodes
from wallfacer.models import (
    AttackChain,
    ChainStatus,
    ControlLayer,
    Evidence,
    GateVerdict,
    GraphProvenance,
    NodeType,
    RelationType,
    VerificationLevel,
)

_HIGH_IMPACT_KEYWORDS: tuple[str, ...] = (
    "code_exec", "rce", "cmd_injection", "command_injection", "file_write",
    "unauthenticated_file_write", "auth_bypass", "privilege_escalation",
    "sqli", "sql_injection", "deserialization", "ssti", "ssrf",
)
_MEDIUM_IMPACT_KEYWORDS: tuple[str, ...] = (
    "idor", "bola", "bfla", "path_traversal", "file_read", "lfi",
    "ip_allowlist_bypass", "installer_exposure", "credential", "secret", "token", "xss",
)


@dataclass(frozen=True, slots=True)
class FrontierFeedback:
    """Dynamic runtime feedback used to prune dead ends and boost unlocked chains."""

    blocked_root_keys: frozenset[str] = field(default_factory=frozenset)
    unlocked_node_ids: frozenset[str] = field(default_factory=frozenset)
    unlocked_profiles: frozenset[str] = field(default_factory=frozenset)
    exhausted_chain_ids: frozenset[str] = field(default_factory=frozenset)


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
            "chain_id": c.chain_id, "target_node_id": c.target_node_id, "status": c.status.value,
            "frontier_score": round(self.score, 3), "impact": round(self.impact, 2),
            "evidence": round(self.evidence, 2), "resistance": round(self.resistance, 2),
            "root_key": self.root_key, "resistance_tags": list(self.resistance_tags),
            "gates": [{"gate_id": g.gate_id, "layer": g.layer.value, "stage": g.stage.value, "verdict": g.verdict.value} for g in c.ordered_gates()],
            "exploit_hypothesis": (
                {
                    "vuln_type": c.exploit_hypothesis.vuln_type,
                    "vector": c.exploit_hypothesis.vector,
                    "entry_point": c.exploit_hypothesis.entry_point,
                    "minimal_payload": c.exploit_hypothesis.minimal_payload,
                }
                if c.exploit_hypothesis is not None else None
            ),
        }


def chain_root_key(chain: AttackChain, store: GraphStore | None, project_id: str) -> str:
    """Return the shortest root key for a chain."""
    entry_id = chain.path_node_ids[0] if chain.path_node_ids else ""
    target_node = store.get_node(chain.target_node_id, project_id=project_id) if store is not None else None
    file_attr = str(target_node.attributes.get("file") or "").strip() if target_node is not None else ""
    return f"{entry_id}->{file_attr or chain.target_node_id}"


def derive_frontier_feedback(
    store: GraphStore,
    project_id: str,
    chains: Sequence[AttackChain],
    *,
    available_auth_profiles: Collection[str] = (),
    exclude_chain_ids: Collection[str] = (),
) -> FrontierFeedback:
    """Infer dynamic pruning & foothold-unlock feedback from persistent GraphStore state."""
    blocked_roots, unlocked_nodes = set(), set()
    unlocked_profiles = {str(p).strip().lower() for p in available_auth_profiles if str(p).strip()}
    exhausted = {str(cid).strip() for cid in exclude_chain_ids if str(cid).strip()}
    for chain in chains:
        if chain.status in (ChainStatus.MITIGATED, ChainStatus.CLOSED):
            exhausted.add(chain.chain_id)
            if any(g.verdict == GateVerdict.BLOCKED and g.verification_level == VerificationLevel.SANDBOX_CONFIRMED for g in chain.gates):
                blocked_roots.add(chain_root_key(chain, store, project_id))
        if any(g.verdict == GateVerdict.BYPASSED and g.verification_level == VerificationLevel.SANDBOX_CONFIRMED for g in chain.gates):
            unlocked_nodes.update(chain.path_node_ids)
    for node in store.list_nodes(project_id=project_id):
        if node.provenance == GraphProvenance.AGENT_ANCHORED and (
            node.node_id.startswith(("obs:stateful:", "sink:stateful:"))
            or node.attributes.get("stateful_verified") is True
            or node.attributes.get("verified_by_stateful_session") is True
        ):
            unlocked_nodes.add(node.node_id)
            if (linked_ep := str(node.attributes.get("endpoint_node_id") or "").strip()):
                unlocked_nodes.add(linked_ep)
            for edge in store.incoming(node.node_id, project_id=project_id):
                rel = edge.relation.value if isinstance(edge.relation, RelationType) else str(edge.relation)
                if rel in (RelationType.CALLS.value, RelationType.OBSERVED_AS.value):
                    unlocked_nodes.add(edge.source_id)
            if (profile := str(node.attributes.get("auth_profile") or "").strip().lower()):
                unlocked_profiles.add(profile)
    return FrontierFeedback(frozenset(blocked_roots), frozenset(unlocked_nodes), frozenset(unlocked_profiles), frozenset(exhausted))


def _score_impact(chain: AttackChain, store: GraphStore | None, project_id: str) -> tuple[float, list[str]]:
    tags: list[str] = []
    score = 1.0
    target_lower = chain.target_node_id.lower()
    if ":unknown" in target_lower or ":no-route" in target_lower:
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

    # 1. Authentication barrier from entry node metadata (Tier 0 -> Tier 1 -> Tier 2 oracle-only).
    entry_node = (
        store.get_node(chain.path_node_ids[0], project_id=project_id)
        if store is not None and chain.path_node_ids
        else None
    )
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
    if not auth_required:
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
    if root_key in feedback.blocked_root_keys:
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
        derive_frontier_feedback(store, project_id, chains, available_auth_profiles=available_auth_profiles)
        if store is not None else FrontierFeedback()
    )
    profile_set = frozenset(str(p).strip().lower() for p in available_auth_profiles if str(p).strip()) | active_feedback.unlocked_profiles
    scored: list[FrontierCandidate] = []
    for chain in chains:
        if not include_exhausted and chain.chain_id in active_feedback.exhausted_chain_ids:
            continue
        root_key = chain_root_key(chain, store, project_id)
        impact, impact_tags = _score_impact(chain, store, project_id)
        evidence, ev_tags = _score_evidence(chain, store, project_id)
        resistance, res_tags = _score_resistance(
            chain, store, project_id, root_key=root_key, available_profiles=profile_set,
            auth_profile_tiers=auth_profile_tiers, feedback=active_feedback,
        )
        scored.append(FrontierCandidate(
            chain=chain, score=(impact * evidence) / resistance, impact=impact, evidence=evidence,
            resistance=resistance, root_key=root_key, resistance_tags=tuple([*impact_tags, *ev_tags, *res_tags]),
        ))
    scored.sort(key=lambda item: (-round(item.score, 6), round(item.resistance, 6), item.chain.chain_id))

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
        chains, store, project_id=project_id, available_auth_profiles=available_auth_profiles,
        auth_profile_tiers=auth_profile_tiers, limit=None, max_per_root=max(len(chains), 1), include_exhausted=True,
    )
    return ({it.chain.chain_id: it.score for it in candidates}, {it.chain.chain_id: it.resistance_tags for it in candidates})


UNCERTAINTY_KINDS = frozenset({"unaligned_island", "unrouted_sink", "unverified_gate", "unproven_cve"})
INVESTIGATION_MODES = frozenset({"TOPOLOGY", "REACHABILITY", "VERIFICATION"})


@dataclass(frozen=True, slots=True)
class UncertaintyItem:
    """Unified prioritized investigation item across topology, reachability, and verification."""

    item_id: str
    kind: str
    anchor_node_id: str
    mode: str
    priority_score: float
    sibling_ids: tuple[str, ...] = ()
    chain_id: str = ""
    equivalence_key: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "item_id": self.item_id, "kind": self.kind, "anchor_node_id": self.anchor_node_id,
            "mode": self.mode, "priority_score": round(self.priority_score, 4),
            "sibling_ids": list(self.sibling_ids), "chain_id": self.chain_id,
            "equivalence_key": self.equivalence_key,
        }


@dataclass(frozen=True, slots=True)
class FoldedChainGroup:
    """Equivalence class collapsing chains with identical control-plane signatures."""

    equivalence_key: tuple[str, str, str, str]
    representative: AttackChain
    sibling_ids: tuple[str, ...]
    score: float


@dataclass(frozen=True, slots=True)
class BroadcastResult:
    """Outcome of broadcasting a receipt-backed representative verdict to folded siblings."""

    representative_chain_id: str
    raw_ref: str
    broadcast_chain_ids: tuple[str, ...]
    split_for_recheck: tuple[str, ...]


def _norm_route_prefix(raw: str) -> str:
    cleaned = str(raw or "").strip().split("?", 1)[0].split("#", 1)[0]
    parts = [p for p in cleaned.split("/") if p]
    if not parts:
        return "/"
    return "/" + "/".join(parts[:2])


def _is_cve_chain(chain: AttackChain, target_node: Any | None) -> bool:
    return ":cve:" in chain.chain_id or (target_node is not None and target_node.node_type == NodeType.VULNERABILITY)


def equivalence_class_key(
    chain: AttackChain, store: GraphStore | None = None, project_id: str = "default",
) -> tuple[str, str, str, str]:
    """Compute ``(route_prefix, auth_middleware, waf_policy_id, vuln_type)`` for pre-execution folding."""
    target = store.get_node(chain.target_node_id, project_id=project_id) if store is not None else None
    is_cve = _is_cve_chain(chain, target)
    path_nodes = [
        n for nid in chain.path_node_ids
        if store is not None and (n := store.get_node(nid, project_id=project_id)) is not None
    ]
    raw_route = chain.exploit_hypothesis.entry_point if chain.exploit_hypothesis and chain.exploit_hypothesis.entry_point else ""
    if not raw_route:
        ep = next((n for n in path_nodes if n.node_type in (NodeType.INGRESS_ROUTE, NodeType.CODE_ENDPOINT)), None)
        if ep is not None:
            raw_route = str(ep.attributes.get("path") or ep.attributes.get("path_prefix") or ep.name or "")
    route_prefix = _norm_route_prefix(raw_route) if raw_route else ("cve-pkg" if is_cve else "no-route")

    auth_node = next((n for n in path_nodes if n.node_type == NodeType.AUTH_MIDDLEWARE), None)
    if auth_node is not None:
        auth_mw = auth_node.node_id
    else:
        entry = path_nodes[0] if path_nodes else None
        lvl = str(entry.attributes.get("auth_level") or "").strip().lower() if entry else ""
        auth_mw = lvl or ("auth" if entry and entry.attributes.get("auth_required") is True else "none")

    waf_node = next((n for n in path_nodes if n.node_type == NodeType.WAF_POLICY), None)
    waf_gate = next((g for g in chain.gates if g.gate_id == "gate-p3-waf" and g.node_id), None)
    waf_policy_id = str(waf_node.node_id if waf_node is not None else (waf_gate.node_id if waf_gate and waf_gate.node_id else "none"))

    if is_cve:
        sev = str(target.attributes.get("severity") or "unknown").strip().lower() if target else "unknown"
        reach = str(target.attributes.get("reachability_status") or "static").strip().lower() if target else "static"
        vuln_type = f"cve:{sev}:{reach}"
    else:
        vt = (chain.exploit_hypothesis.vuln_type if chain.exploit_hypothesis else "") or (
            str(target.attributes.get("vuln_type") or target.attributes.get("raw_vuln_type") or "") if target else ""
        )
        vuln_type = vt.strip().lower() or "unknown"
    return (route_prefix, auth_mw, waf_policy_id, vuln_type)


def fold_equivalence_classes(
    chains: Sequence[AttackChain], store: GraphStore | None = None, *, project_id: str = "default",
    available_auth_profiles: Collection[str] = (), auth_profile_tiers: Mapping[str, str] | None = None,
    feedback: FrontierFeedback | None = None, include_exhausted: bool = False,
) -> list[FoldedChainGroup]:
    """Collapse chains sharing identical control-plane signatures into one representative each."""
    ranked = rank_frontier_chains(
        chains, store, project_id=project_id, available_auth_profiles=available_auth_profiles,
        auth_profile_tiers=auth_profile_tiers, feedback=feedback, limit=None,
        max_per_root=max(len(chains), 1), include_exhausted=include_exhausted,
    )
    groups: dict[tuple[str, str, str, str], tuple[FrontierCandidate, list[str]]] = {}
    unfolded: list[FoldedChainGroup] = []
    for cand in ranked:
        key = equivalence_class_key(cand.chain, store, project_id)
        target = store.get_node(cand.chain.target_node_id, project_id=project_id) if store is not None else None
        has_route = (
            any(
                (n := store.get_node(nid, project_id=project_id)) is not None
                and n.node_type in (NodeType.CODE_ENDPOINT, NodeType.INGRESS_ROUTE)
                for nid in cand.chain.path_node_ids
            )
            if store is not None
            else bool(cand.chain.exploit_hypothesis and cand.chain.exploit_hypothesis.entry_point)
        )
        if not _is_cve_chain(cand.chain, target) and (key[0] == "no-route" or not has_route):
            unfolded.append(FoldedChainGroup(equivalence_key=key, representative=cand.chain, sibling_ids=(), score=cand.score))
            continue
        if key not in groups:
            groups[key] = (cand, [])
        else:
            groups[key][1].append(cand.chain.chain_id)
    result = [
        FoldedChainGroup(equivalence_key=k, representative=rep.chain, sibling_ids=tuple(sibs), score=rep.score)
        for k, (rep, sibs) in groups.items()
    ]
    result.extend(unfolded)
    return sorted(result, key=lambda g: g.score, reverse=True)


def broadcast_representative_verdict(
    representative: AttackChain, siblings: Sequence[AttackChain], *, raw_ref: str, gate_id: str,
    verdict: GateVerdict, verification_level: VerificationLevel = VerificationLevel.SANDBOX_CONFIRMED,
    evidence_summary: str = "", store: GraphStore | None = None, project_id: str = "default",
    drifted_chain_ids: Collection[str] = (),
) -> BroadcastResult:
    """Broadcast a receipt-backed representative gate verdict to matching siblings; split drifted ones."""
    clean_ref = str(raw_ref or "").strip()
    if not clean_ref:
        raise ValueError("raw_ref is required to broadcast a representative verdict.")
    rep_sig = equivalence_class_key(representative, store, project_id)[1:]
    drifted = {str(cid) for cid in drifted_chain_ids}
    broadcasted: list[str] = []
    split: list[str] = []
    for sib in siblings:
        sib_sig = equivalence_class_key(sib, store, project_id)[1:]
        gate = next((g for g in sib.gates if g.gate_id == gate_id), None)
        if sib.chain_id in drifted or sib_sig != rep_sig or gate is None:
            split.append(sib.chain_id)
            continue
        gate.verdict = verdict
        gate.verification_level = verification_level
        gate.evidences.append(Evidence(
            source="equivalence_broadcast", location=sib.chain_id,
            summary=evidence_summary or f"Broadcast from {representative.chain_id}", raw_ref=clean_ref,
        ))
        sib.refresh_status()
        if sib.gates and all(g.verification_level == verification_level for g in sib.gates):
            sib.verification_level = verification_level
        elif verdict == GateVerdict.BLOCKED:
            sib.verification_level = verification_level
        if store is not None:
            store.save_chain(sib)
        broadcasted.append(sib.chain_id)
    return BroadcastResult(
        representative_chain_id=representative.chain_id, raw_ref=clean_ref,
        broadcast_chain_ids=tuple(broadcasted), split_for_recheck=tuple(split),
    )


def build_uncertainty_frontier(
    store: GraphStore, chains: Sequence[AttackChain], *, project_id: str = "default",
    available_auth_profiles: Collection[str] = (), auth_profile_tiers: Mapping[str, str] | None = None,
    feedback: FrontierFeedback | None = None, limit: int | None = None,
) -> list[UncertaintyItem]:
    """Build a unified, folded, ROI-ranked ``UncertaintyItem`` frontier across all modes."""
    items: list[UncertaintyItem] = [
        UncertaintyItem(
            item_id=f"topo:{nid}", kind="unaligned_island", anchor_node_id=nid,
            mode="TOPOLOGY", priority_score=2.5,
        )
        for nid in find_unaligned_nodes(store, project_id=project_id)
    ]
    for group in fold_equivalence_classes(
        chains, store, project_id=project_id, available_auth_profiles=available_auth_profiles,
        auth_profile_tiers=auth_profile_tiers, feedback=feedback,
    ):
        rep = group.representative
        target = store.get_node(rep.target_node_id, project_id=project_id)
        if _is_cve_chain(rep, target):
            kind, mode = "unproven_cve", "VERIFICATION"
        elif ":no-route" in rep.chain_id or not any(
            (n := store.get_node(nid, project_id=project_id)) is not None
            and n.node_type in (NodeType.CODE_ENDPOINT, NodeType.INGRESS_ROUTE)
            for nid in rep.path_node_ids
        ):
            kind, mode = "unrouted_sink", "REACHABILITY"
        else:
            kind, mode = "unverified_gate", "VERIFICATION"
        items.append(UncertaintyItem(
            item_id=f"{kind}:{rep.chain_id}", kind=kind, anchor_node_id=rep.target_node_id,
            mode=mode, priority_score=round(group.score, 4), sibling_ids=group.sibling_ids,
            chain_id=rep.chain_id, equivalence_key="|".join(group.equivalence_key),
        ))
    items.sort(key=lambda it: (-it.priority_score, it.item_id))
    return items[: max(1, int(limit))] if limit is not None else items


__all__ = [
    "INVESTIGATION_MODES", "UNCERTAINTY_KINDS", "BroadcastResult", "FoldedChainGroup",
    "FrontierCandidate", "FrontierFeedback", "UncertaintyItem",
    "broadcast_representative_verdict", "build_frontier_choke_inputs", "build_uncertainty_frontier",
    "chain_root_key", "derive_frontier_feedback", "equivalence_class_key",
    "fold_equivalence_classes", "rank_frontier_chains",
]
