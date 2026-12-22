"""Closure evaluation for composed multi-vulnerability chains (N4-3, PRD §6.4).

``ChainComposition`` (see :mod:`wallfacer.deduction.composition`) joins a prefix
chain that produces a capability to a suffix chain whose precondition needs it.
A composition is closed only when it is closed *as one chain*: the same
step-granular rule N3-5 uses (``evaluate_stateful_closure()``) must report every
step blocked, and the benign control must still pass.  Closing a prefix or a
suffix on its own is not enough, because the handoff between them is the
vulnerability that spans layers.

This module never mutates its inputs; it returns a JSON-ready document that
identifies the composition, the handoff capability, and the per-step verdicts.
"""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any

from wallfacer.closure.stateful import evaluate_stateful_closure
from wallfacer.models import AttackChain, ChainStep

__all__ = [
    "COMPOSED_CLOSURE_SCHEMA_VERSION",
    "composed_closure_target",
    "evaluate_composed_closure",
]

COMPOSED_CLOSURE_SCHEMA_VERSION = "wallfacer.composed_closure.v1"


def composed_closure_target(composition: Any) -> AttackChain:
    """Return a throwaway ``AttackChain`` view of *composition* for closure evaluation.

    The chain has no gates and no status so ``evaluate_stateful_closure()`` only
    sees the composed steps and their receipts.
    """
    steps: Sequence[ChainStep] = tuple(composition.steps)
    return AttackChain(
        chain_id=str(composition.composition_id),
        target_node_id=(steps[-1].node_id if steps else ""),
        path_node_ids=list(composition.path_node_ids),
        gates=[],
        steps=list(steps),
    )


def evaluate_composed_closure(
    composition: Any,
    *,
    closed_attack: bool,
    control_passed: bool,
    blocked_receipt_ids: Sequence[str] = (),
    blocked_node_ids: Sequence[str] = (),
    attack_receipt_ids: Sequence[str] = (),
) -> dict[str, Any]:
    """Evaluate closure for a composed chain via its step receipts (N4-3)."""
    target = composed_closure_target(composition)
    evaluated = evaluate_stateful_closure(
        target,
        closed_attack=closed_attack,
        control_passed=control_passed,
        blocked_receipt_ids=blocked_receipt_ids,
        blocked_node_ids=blocked_node_ids,
        attack_receipt_ids=attack_receipt_ids,
    )
    prefix_id = str(getattr(composition, "prefix_chain_id", ""))
    suffix_id = str(getattr(composition, "suffix_chain_id", ""))
    capability = str(getattr(composition, "capability", ""))
    closed = bool(evaluated["closed"])
    reasons = list(evaluated["reasons"])
    if not closed and prefix_id and suffix_id:
        # A composition that closes only one side is not closed: the handoff is
        # the vulnerability that spans layers.
        step_states = evaluated["steps"]
        blocked_steps = [s for s in step_states if s["blocked"]]
        if 0 < len(blocked_steps) < len(step_states):
            reasons.append("composition_partially_blocked")
    return {
        "schema_version": COMPOSED_CLOSURE_SCHEMA_VERSION,
        "composition_id": str(getattr(composition, "composition_id", "")),
        "prefix_chain_id": prefix_id,
        "suffix_chain_id": suffix_id,
        "capability": capability,
        "closed": closed and "composition_partially_blocked" not in reasons,
        "step_states": evaluated["steps"],
        "reasons": reasons,
    }
