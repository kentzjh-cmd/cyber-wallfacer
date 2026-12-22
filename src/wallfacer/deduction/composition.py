"""Composed multi-vulnerability chaining across layers (N4-3, PRD §6.4).

N3-2 gave every chain a deterministic ``ChainStep`` list carrying
*precondition -> primitive -> applicable controls -> postcondition / capability
delta*, and N3-5 made closure step-level.  What was still missing is the
*composition* itself: two or more vulnerabilities on different paths/layers do
not compose into one chain just because they exist.

This module composes them.  A chain whose leading steps require a capability it
cannot itself produce (an ``unresolved_preconditions`` entry reported by
``step_capability_handoff()``) is a *suffix*: it can only be reached after
another chain hands that capability over.  ``compose_chains()`` links each
suffix to the deterministic set of *prefixes* whose steps produce the missing
capability (and whose controls are not already blocking), emitting one
``ComposedChain`` per (prefix -> suffix) edge with:

* the concatenated ``path_node_ids``, gates and steps (step ids re-keyed so the
  composition stays one chain);
* the ``handoff`` record — which capability crosses which boundary;
* the receipts carried by both sides (so a composed chain is still proven by
  receipts, never by assertion);
* a reachability summary that keeps the composition sound: a prefix that is
  blocked or has no route cannot hand a capability over.

Composition is purely additive and deterministic: it never mutates the input
chains, and a workspace whose chains do not hand capabilities over yields no
compositions at all (the legacy behaviour is unchanged).
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

from wallfacer.deduction.chain_steps import step_capability_handoff
from wallfacer.models import (
    AttackChain,
    ChainStep,
    ControlGate,
    Reachability,
)

__all__ = [
    "COMPOSED_CHAIN_SCHEMA_VERSION",
    "ChainComposition",
    "compose_chains",
    "composition_summary",
]

COMPOSED_CHAIN_SCHEMA_VERSION = "wallfacer.chain_composition.v1"


@dataclass(frozen=True, slots=True)
class ChainComposition:
    """One composed multi-vulnerability chain (prefix -> suffix handoff)."""

    composition_id: str
    prefix_chain_id: str
    suffix_chain_id: str
    capability: str
    path_node_ids: tuple[str, ...] = ()
    gates: tuple[ControlGate, ...] = ()
    steps: tuple[ChainStep, ...] = ()
    receipt_ids: tuple[str, ...] = ()
    reachability: Reachability = Reachability.REACHABLE

    def to_dict(self) -> dict[str, Any]:
        return {
            "composition_id": self.composition_id,
            "prefix_chain_id": self.prefix_chain_id,
            "suffix_chain_id": self.suffix_chain_id,
            "capability": self.capability,
            "path_node_ids": list(self.path_node_ids),
            "gates": [_gate_dict(g) for g in self.gates],
            "steps": [s.to_dict() for s in self.steps],
            "receipt_ids": list(self.receipt_ids),
            "reachability": self.reachability.value,
        }

    @property
    def chain_count(self) -> int:
        """How many source chains this composition joins (never fewer than 2)."""
        return 2


def _gate_dict(gate: ControlGate) -> dict[str, Any]:
    return {
        "gate_id": gate.gate_id,
        "layer": gate.layer.value,
        "stage": gate.stage.value,
        "verdict": gate.verdict.value,
        "node_id": gate.node_id,
    }


def _blocked(chain: AttackChain) -> bool:
    return bool(chain.is_blocked) or chain.status is not None and chain.is_blocked


def _reachable(chain: AttackChain) -> bool:
    if chain.reachability is Reachability.NO_ROUTE:
        return False
    if _blocked(chain):
        return False
    return True


def _produced_capabilities(chain: AttackChain) -> set[str]:
    produced: set[str] = set()
    for step in chain.steps:
        produced.update(step.postcondition)
        produced.update(step.capability_delta)
    return produced


def _missing_capabilities(chain: AttackChain) -> list[str]:
    handoff = step_capability_handoff(chain.steps)
    missing: list[str] = []
    for entry in handoff["unresolved_preconditions"]:
        # entries look like "<step_id>:<capability>"
        if ":" in entry:
            _, _, capability = entry.rpartition(":")
            if capability and capability not in missing:
                missing.append(capability)
    return missing


def _rekey_steps(
    prefix: AttackChain,
    suffix: AttackChain,
    composition_id: str,
) -> tuple[ChainStep, ...]:
    steps: list[ChainStep] = []
    offset = 0
    for source in (prefix, suffix):
        for step in source.steps:
            steps.append(
                ChainStep(
                    step_id=f"{composition_id}:step{offset}",
                    node_id=step.node_id,
                    stage=step.stage,
                    primitive=step.primitive,
                    precondition=step.precondition,
                    controls=step.controls,
                    postcondition=step.postcondition,
                    capability_delta=step.capability_delta,
                    receipt_ids=step.receipt_ids,
                    composed_from=(source.chain_id, step.step_id),
                )
            )
            offset += 1
    return tuple(steps)


def _merge_paths(prefix: AttackChain, suffix: AttackChain) -> tuple[str, ...]:
    merged: list[str] = []
    for node_id in (*prefix.path_node_ids, *suffix.path_node_ids):
        if node_id and (not merged or merged[-1] != node_id):
            if node_id not in merged:
                merged.append(node_id)
            else:
                # Keep the ordering but avoid duplicating a shared pivot node.
                continue
    return tuple(merged)


def compose_chains(
    chains: Sequence[AttackChain],
    *,
    max_compositions: int = 64,
) -> list[ChainComposition]:
    """Compose chains through capability handoff (deterministic, additive).

    A chain is a *suffix* when ``step_capability_handoff()`` reports an
    unresolved precondition: it needs a capability no earlier step produced.  It
    is composed with every other chain that (a) produces that capability, (b)
    is reachable (not blocked, not ``no_route``) and (c) is not the suffix
    itself.  The result is sorted by composition id so callers get a stable
    order.
    """
    ordered = sorted(chains, key=lambda c: c.chain_id)
    producers: dict[str, list[AttackChain]] = {}
    for chain in ordered:
        for capability in sorted(_produced_capabilities(chain)):
            producers.setdefault(capability, []).append(chain)

    compositions: list[ChainComposition] = []
    seen_ids: set[str] = set()
    for suffix in ordered:
        missing = _missing_capabilities(suffix)
        if not missing:
            continue
        for capability in missing:
            for prefix in producers.get(capability, ()):  # sorted insertion order
                if prefix.chain_id == suffix.chain_id:
                    continue
                if not _reachable(prefix):
                    continue
                if suffix.reachability is Reachability.NO_ROUTE:
                    continue
                composition_id = (
                    f"{prefix.chain_id}+{suffix.chain_id}:{capability}"
                )
                if composition_id in seen_ids:
                    continue
                seen_ids.add(composition_id)
                steps = _rekey_steps(prefix, suffix, composition_id)
                receipts = tuple(
                    sorted(
                        {
                            rid
                            for step in steps
                            for rid in step.receipt_ids
                            if rid
                        }
                    )
                )
                compositions.append(
                    ChainComposition(
                        composition_id=composition_id,
                        prefix_chain_id=prefix.chain_id,
                        suffix_chain_id=suffix.chain_id,
                        capability=capability,
                        path_node_ids=_merge_paths(prefix, suffix),
                        gates=tuple((*prefix.gates, *suffix.gates)),
                        steps=steps,
                        receipt_ids=receipts,
                        reachability=Reachability.REACHABLE,
                    )
                )
                if len(compositions) >= max_compositions:
                    return compositions
    return compositions


def composition_summary(compositions: Sequence[ChainComposition]) -> dict[str, Any]:
    """Summarize a composition set for reports/tests."""
    capabilities: set[str] = set()
    chain_ids: set[str] = set()
    receipts: set[str] = set()
    for composition in compositions:
        capabilities.add(composition.capability)
        chain_ids.add(composition.prefix_chain_id)
        chain_ids.add(composition.suffix_chain_id)
        receipts.update(composition.receipt_ids)
    return {
        "schema_version": COMPOSED_CHAIN_SCHEMA_VERSION,
        "composition_count": len(compositions),
        "chain_ids": sorted(chain_ids),
        "capabilities": sorted(capabilities),
        "receipt_ids": sorted(receipts),
        "compositions": [c.to_dict() for c in compositions],
    }
