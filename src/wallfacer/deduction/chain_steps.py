"""Derive typed chain steps from an attack chain (N3-2, PRD §6.4).

PRD §6.4 models a chain step as *precondition -> primitive -> applicable
controls -> postcondition/capability delta*.  Legacy chains carry only a
``path_node_ids`` list plus gates.  This module derives a deterministic, additive
``list[ChainStep]`` from that data so no existing consumer has to change: each
step binds one path node to the gates that evaluate it and hands a capability
to the next step when the node can grant one.

The derivation is intentionally conservative:

* ``precondition`` is the set of capabilities the preceding steps must have
  produced (identity/token/credential) before this node can be reached;
* ``primitive`` comes from the matching gate's stage when present, otherwise from
  the node type;
* ``controls`` are the ids of gates anchored to this node (or on the step's stage);
* ``postcondition`` / ``capability_delta`` are the capabilities this node yields.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any

from wallfacer.models import (
    AttackChain,
    CapabilityKind,
    ChainStep,
    ControlGate,
    KillChainStage,
    NodeType,
    SecurityNode,
)

__all__ = [
    "CHAIN_STEP_SCHEMA_VERSION",
    "derive_chain_steps",
    "step_capability_handoff",
]

CHAIN_STEP_SCHEMA_VERSION = "wallfacer.chain_step.v1"

#: Node types that grant a capability to the next step.
_NODE_CAPABILITY: dict[NodeType, CapabilityKind] = {
    NodeType.AUTH_MIDDLEWARE: CapabilityKind.TOKEN,
    NodeType.IAM_ROLE: CapabilityKind.IDENTITY,
    NodeType.CROWN_JEWEL: CapabilityKind.CREDENTIAL,
    NodeType.CODE_SINK: CapabilityKind.EXECUTION,
    NodeType.CLOUD_RESOURCE: CapabilityKind.FILE_WRITE,
}

#: Node types that require a capability before they can be traversed.
_NODE_PRECONDITION: dict[NodeType, CapabilityKind] = {
    NodeType.CODE_SINK: CapabilityKind.TOKEN,
    NodeType.CROWN_JEWEL: CapabilityKind.IDENTITY,
    NodeType.CLOUD_RESOURCE: CapabilityKind.IDENTITY,
}

_NODE_STAGE: dict[NodeType, KillChainStage] = {
    NodeType.NETWORK_ENTRY: KillChainStage.PERIMETER_EXPOSURE,
    NodeType.INGRESS_ROUTE: KillChainStage.PERIMETER_EXPOSURE,
    NodeType.CODE_ENDPOINT: KillChainStage.INITIAL_ACCESS,
    NodeType.AUTH_MIDDLEWARE: KillChainStage.PRIVILEGE_ESCALATION,
    NodeType.CODE_SINK: KillChainStage.OBJECTIVE_IMPACT,
    NodeType.VULNERABILITY: KillChainStage.OBJECTIVE_IMPACT,
    NodeType.CROWN_JEWEL: KillChainStage.OBJECTIVE_IMPACT,
    NodeType.IAM_ROLE: KillChainStage.PRIVILEGE_ESCALATION,
    NodeType.CLOUD_RESOURCE: KillChainStage.LATERAL_MOVEMENT,
    NodeType.WAF_POLICY: KillChainStage.WAF_BYPASS,
    NodeType.EDR_POLICY: KillChainStage.EDR_EVASION,
}


_AUTH_REQUIRED_LEVELS: frozenset[str] = frozenset(
    {"user", "authenticated", "admin", "privileged", "staff"}
)


def _gate_stage_for(
    gates: Sequence[ControlGate], node_id: str, stage: KillChainStage | None
) -> KillChainStage | None:
    for gate in gates:
        if gate.node_id == node_id:
            return gate.stage
    return stage


def derive_chain_steps(
    chain: AttackChain,
    nodes_by_id: Mapping[str, SecurityNode] | None = None,
) -> list[ChainStep]:
    """Derive typed ``ChainStep`` objects from *chain* (deterministic, additive).

    Returns an empty list for a chain that carries no path (for example a
    ``no_route`` marker chain) or for a legacy chain whose nodes are unknown.
    """
    path = list(chain.path_node_ids)
    if not path:
        return []
    index: dict[str, SecurityNode] = dict(nodes_by_id or {})
    steps: list[ChainStep] = []
    carried: list[str] = []
    endpoint_requires_auth = False
    for position, node_id in enumerate(path):
        node = index.get(node_id)
        node_type = node.node_type if node is not None else None
        stage = _NODE_STAGE.get(node_type) if node_type is not None else None
        stage = _gate_stage_for(chain.gates, node_id, stage)
        if node is not None and node_type == NodeType.CODE_ENDPOINT:
            auth_level = str(node.attributes.get("auth_level") or "").strip().lower()
            if node.attributes.get("auth_required") is True or auth_level in _AUTH_REQUIRED_LEVELS:
                endpoint_requires_auth = True
        preconditions: list[str] = []
        if node_type is not None and node_type in _NODE_PRECONDITION:
            needed = _NODE_PRECONDITION[node_type].value
            attrs = node.attributes if node is not None else {}
            need_from_carried = needed in carried
            need_auth_for_sink = node_type == NodeType.CODE_SINK and endpoint_requires_auth
            need_identity_for_resource = node_type in (
                NodeType.CROWN_JEWEL,
                NodeType.CLOUD_RESOURCE,
            ) and (
                position == 0
                or bool(attrs.get("requires_identity"))
                or bool(attrs.get("auth_required"))
            )
            if need_from_carried or need_auth_for_sink or need_identity_for_resource:
                preconditions.append(needed)
        if node is not None:
            for attr_key in ("requires_capability", "required_capabilities"):
                raw_req = node.attributes.get(attr_key)
                items = (
                    [raw_req]
                    if isinstance(raw_req, str)
                    else list(raw_req)
                    if isinstance(raw_req, (list, tuple, set))
                    else []
                )
                for item in items:
                    cap = str(item or "").strip()
                    if cap and cap not in preconditions:
                        preconditions.append(cap)
        precondition = tuple(preconditions)
        controls = tuple(
            gate.gate_id
            for gate in chain.gates
            if gate.node_id == node_id
        )
        capability: list[str] = []
        if node_type is not None and node_type in _NODE_CAPABILITY:
            capability.append(_NODE_CAPABILITY[node_type].value)
        postcondition = tuple(capability)
        capability_delta = tuple(c for c in capability if c not in carried)
        carried.extend(c for c in capability if c not in carried)
        primitive = ""
        if node_type is not None:
            primitive = node_type.value
        receipt_ids: tuple[str, ...] = ()
        if node is not None:
            receipt_ids = tuple(
                str(rid).strip()
                for rid in (node.attributes.get("receipt_ids") or ())
                if str(rid).strip()
            )
        steps.append(
            ChainStep(
                step_id=f"{chain.chain_id}:step{position}",
                node_id=node_id,
                stage=stage,
                primitive=primitive,
                precondition=precondition,
                controls=controls,
                postcondition=postcondition,
                capability_delta=capability_delta,
                receipt_ids=receipt_ids,
            )
        )
    return steps


def step_capability_handoff(steps: Sequence[ChainStep]) -> dict[str, Any]:
    """Summarize the capability handoff chain across *steps* (for reports/tests)."""
    handed: list[dict[str, str]] = []
    produced: set[str] = set()
    unresolved: list[str] = []
    for step in steps:
        for need in step.precondition:
            if need not in produced:
                unresolved.append(f"{step.step_id}:{need}")
            else:
                handed.append({"step_id": step.step_id, "capability": need})
        produced.update(step.postcondition)
        produced.update(step.capability_delta)
    return {
        "schema_version": CHAIN_STEP_SCHEMA_VERSION,
        "step_count": len(steps),
        "capabilities_produced": sorted(produced),
        "handoffs": handed,
        "unresolved_preconditions": unresolved,
    }
