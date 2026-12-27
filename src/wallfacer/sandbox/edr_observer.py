"""Runtime EDR agent attribution and alert-window observation helpers."""

from __future__ import annotations

from collections.abc import Callable
from datetime import datetime

from wallfacer.agentcore import enforce_verdict_evidence
from wallfacer.graph import GraphStore
from wallfacer.models import (
    AttackChain,
    ControlGate,
    Evidence,
    GateVerdict,
    NodeType,
    RelationType,
    VerificationLevel,
)
from wallfacer.sandbox.edr_plane import EdrAlertObservation, EdrObserver


def _find_monitored_edr_agent(
    store: GraphStore,
    node_id: str,
    project_id: str,
) -> tuple[str, str] | None:
    monitor_edges = sorted(
        (
            edge
            for edge in store.outgoing(node_id, project_id=project_id)
            if edge.relation == RelationType.MONITORED_BY
        ),
        key=lambda item: item.confidence,
        reverse=True,
    )
    for monitor_edge in monitor_edges:
        node = store.get_node(monitor_edge.target_id, project_id=project_id)
        if node is None or node.node_type != NodeType.EDR_AGENT:
            continue
        agent_id = str(node.attributes.get("agent_id") or node.node_id)
        host = str(node.attributes.get("host") or node.name or "")
        if agent_id:
            return agent_id, host
    return None


def resolve_workload_edr_agent(
    store: GraphStore,
    chain: AttackChain,
) -> tuple[str, str] | None:
    """Resolve the EDR agent that monitors the workload hosting the chain sink.

    A runtime alert store usually serves several agents (other projects,
    other workloads on the same host), so the monitoring agent must be
    derived from the graph relation ``DEPLOYED_ON -> MONITORED_BY`` (up to
    two ``DEPLOYED_ON`` hops for ``sink -> container -> host -> agent``)
    instead of from the blast radius, which may list unrelated agents and
    would attribute another workload's telemetry to this chain (or none at all).

    Candidate nodes are checked closest-to-sink first: ``target_node_id``,
    ``anchor_node_id``, then ``path_node_ids`` in reverse order (so a
    workload binding attached to the endpoint or service node is still
    honoured).
    """
    project_id = chain.project_id
    seen_candidates: set[str] = set()
    candidates: list[str] = []
    for candidate_id in (
        chain.target_node_id,
        chain.anchor_node_id,
        *reversed(chain.path_node_ids),
    ):
        if candidate_id and candidate_id not in seen_candidates:
            seen_candidates.add(candidate_id)
            candidates.append(candidate_id)

    for anchor_id in candidates:
        # 0 hops: direct MONITORED_BY on the workload node itself.
        direct = _find_monitored_edr_agent(store, anchor_id, project_id)
        if direct is not None:
            return direct
        # 1..2 DEPLOYED_ON hops (e.g. sink -> container -> host -> EDR_AGENT).
        visited: set[str] = {anchor_id}
        frontier = [anchor_id]
        for _hop in range(2):
            next_frontier: list[str] = []
            for current_id in frontier:
                deploy_edges = sorted(
                    (
                        edge
                        for edge in store.outgoing(current_id, project_id=project_id)
                        if edge.relation == RelationType.DEPLOYED_ON
                    ),
                    key=lambda item: item.confidence,
                    reverse=True,
                )
                for edge in deploy_edges:
                    target_id = edge.target_id
                    if not target_id or target_id in visited:
                        continue
                    visited.add(target_id)
                    found = _find_monitored_edr_agent(store, target_id, project_id)
                    if found is not None:
                        return found
                    next_frontier.append(target_id)
            frontier = next_frontier
            if not frontier:
                break
    return None


def resolve_edr_target(
    store: GraphStore,
    chain: AttackChain,
) -> tuple[str, str]:
    """Resolve ``(agent_id, host)`` for a runtime EDR observation."""
    scoped = resolve_workload_edr_agent(store, chain)
    if scoped is not None:
        return scoped
    fallback_host = ""
    for node_id in chain.blast_radius_node_ids:
        node = store.get_node(node_id, project_id=chain.project_id)
        if node is None:
            continue
        if node.node_type == NodeType.EDR_AGENT:
            agent_id = str(node.attributes.get("agent_id") or node.node_id)
            if agent_id:
                agent_host = str(node.attributes.get("host") or node.name or "")
                return agent_id, agent_host
        elif node.node_type in (NodeType.HOST, NodeType.CONTAINER) and not fallback_host:
            fallback_host = str(
                node.attributes.get("ip") or node.attributes.get("host") or node.name or ""
            )
    return "", fallback_host


def observe_edr_window(
    observer: EdrObserver,
    store: GraphStore,
    chain: AttackChain,
    window_start: datetime | str,
    window_end: datetime | str,
    *,
    redact_text: Callable[[str], str],
    sink_triggered: bool = False,
) -> tuple[Evidence | None, EdrAlertObservation]:
    """Query ``observer`` for alerts inside the replay window and build evidence."""
    agent_id, host = resolve_edr_target(store, chain)
    if not agent_id and not host:
        start_str = (
            window_start.isoformat()
            if isinstance(window_start, datetime)
            else str(window_start)
        )
        end_str = (
            window_end.isoformat()
            if isinstance(window_end, datetime)
            else str(window_end)
        )
        obs = EdrAlertObservation(
            window_start=start_str,
            window_end=end_str,
            alerts_found=0,
            enforced=False,
            query_error="edr_target_unresolved",
            source="edr-observer",
            summary="edr_target_unresolved: no scoped agent_id or host resolved for chain",
        )
        return (
            Evidence(
                source="lab:live-edr-observer",
                location=f"chain:{chain.chain_id}",
                summary=(
                    "edr_query_error: edr_target_unresolved "
                    "(no scoped agent_id or host resolved for chain)"
                ),
            ),
            obs,
        )
    obs = observer.query_alerts(
        window_start,
        window_end,
        agent_id=agent_id,
        host=host,
    )
    loc = agent_id or host or f"chain:{chain.chain_id}"
    if obs.query_error:
        return (
            Evidence(
                source="lab:live-edr-observer",
                location=loc,
                summary=f"edr_query_error: {redact_text(obs.query_error)}",
            ),
            obs,
        )
    if obs.alerts_found == 0:
        if not sink_triggered:
            return None, obs
        return (
            Evidence(
                source="lab:live-edr-observer",
                location=loc,
                summary=(
                    f"edr_silent_observed: sink triggered during [{obs.window_start}, "
                    f"{obs.window_end}] with 0 EDR alerts"
                ),
            ),
            obs,
        )
    if not obs.enforced:
        return (
            Evidence(
                source="lab:live-edr-observer",
                location=loc,
                summary=(
                    f"edr_detect_only_observed: {obs.alerts_found} alert(s) "
                    f"rules={list(obs.matched_rule_ids)} logged without block enforcement"
                ),
            ),
            obs,
        )
    return (
        Evidence(
            source="lab:live-edr-observer",
            location=loc,
            summary=(
                f"edr_block_observed: {obs.alerts_found} enforced alert(s) "
                f"rules={list(obs.matched_rule_ids)}"
            ),
        ),
        obs,
    )


def apply_edr_observation_to_gate(
    edr_gate: ControlGate,
    ev: Evidence | None,
    obs: EdrAlertObservation | None,
    *,
    sink_triggered: bool,
) -> EdrAlertObservation | None:
    """Attach runtime EDR evidence and update ``edr_gate`` verdict monotonically."""
    if ev is not None:
        edr_gate.evidences.append(ev)
    if obs is None or obs.query_error:
        enforce_verdict_evidence(edr_gate)
        return obs
    if obs.alerts_found > 0 and obs.enforced:
        edr_gate.verdict = GateVerdict.BLOCKED
        edr_gate.verification_level = VerificationLevel.SANDBOX_CONFIRMED
    elif (obs.alerts_found > 0 and not obs.enforced) or (
        sink_triggered and obs.alerts_found == 0
    ):
        edr_gate.verdict = GateVerdict.BYPASSED
        edr_gate.verification_level = VerificationLevel.SANDBOX_CONFIRMED
    enforce_verdict_evidence(edr_gate)
    return obs


__all__ = [
    "apply_edr_observation_to_gate",
    "observe_edr_window",
    "resolve_edr_target",
    "resolve_workload_edr_agent",
]
