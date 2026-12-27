"""Stateful multi-step closure evaluation (N3-5, PRD §7.2 item 5).

A multi-step chain (for example information leak -> credential -> privileged
action) is represented as a single ``AttackChain`` whose ``ChainStep`` list carries
the capability handoff (N3-2) and whose steps carry M15 receipt ids (N3-3).
Closure is only achieved when *every* step is neutralised and the benign
control regression still passes; this module binds step ids to the M15 closure
replay result so the closure proof is step-level rather than run-level.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any

from wallfacer.models import AttackChain, ChainStep

__all__ = [
    "STATEFUL_CLOSURE_SCHEMA_VERSION",
    "StepClosureResult",
    "evaluate_stateful_closure",
    "step_receipt_map",
]

STATEFUL_CLOSURE_SCHEMA_VERSION = "wallfacer.stateful_closure.v1"


@dataclass(frozen=True, slots=True)
class StepClosureResult:
    """Closure verdict for one ``ChainStep`` of a multi-step chain."""

    step_id: str
    node_id: str
    receipt_ids: tuple[str, ...]
    blocked: bool
    reason: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "step_id": self.step_id,
            "node_id": self.node_id,
            "receipt_ids": list(self.receipt_ids),
            "blocked": self.blocked,
            "reason": self.reason,
        }


def step_receipt_map(chain: AttackChain) -> dict[str, list[str]]:
    """Return ``{step_id: [receipt_id, ...]}`` for the steps that carry receipts."""
    mapping: dict[str, list[str]] = {}
    for step in chain.steps:
        if step.receipt_ids:
            mapping[step.step_id] = list(step.receipt_ids)
    return mapping


def _step_blocked(
    step: ChainStep,
    *,
    blocked_receipt_ids: Sequence[str] | frozenset[str],
    blocked_node_ids: Sequence[str] | frozenset[str],
) -> tuple[bool, str]:
    blocked_rcpt = (
        blocked_receipt_ids
        if isinstance(blocked_receipt_ids, frozenset)
        else frozenset(str(r).strip() for r in blocked_receipt_ids if str(r).strip())
    )
    blocked_nodes = (
        blocked_node_ids
        if isinstance(blocked_node_ids, frozenset)
        else frozenset(str(n).strip() for n in blocked_node_ids if str(n).strip())
    )
    if step.node_id and step.node_id in blocked_nodes:
        return True, "node_blocked"
    step_receipts = {str(r).strip() for r in step.receipt_ids if str(r).strip()}
    if blocked_rcpt and step_receipts and step_receipts <= blocked_rcpt:
        return True, "receipt_blocked"
    if blocked_rcpt and not step_receipts:
        # A step without receipts cannot be proven blocked by a receipt-only replay.
        return False, "no_step_receipt"
    if blocked_rcpt and step_receipts and not (step_receipts <= blocked_rcpt):
        return False, "receipt_not_blocked"
    return False, "unproven"


def evaluate_stateful_closure(
    chain: AttackChain,
    *,
    closed_attack: bool,
    control_passed: bool,
    blocked_receipt_ids: Sequence[str] = (),
    blocked_node_ids: Sequence[str] = (),
    attack_receipt_ids: Sequence[str] = (),
) -> dict[str, Any]:
    """Evaluate closure for a multi-step chain.

    A chain is considered closed only when:

    1. the M15 closure replay reports ``closed_attack=True`` and
       ``control_passed=True`` (benign-control preservation);
    2. the chain has at least one step;
    3. every step is explicitly blocked by node or backed by non-empty blocked
       receipts (receiptless steps fail closed as ``no_step_receipt`` /
       ``unproven``), i.e. the neutralisation is proven at step granularity,
       not merely at chain granularity.
    """
    blocked_rcpt = frozenset(str(r).strip() for r in blocked_receipt_ids if str(r).strip())
    blocked_nodes = frozenset(str(n).strip() for n in blocked_node_ids if str(n).strip())
    steps = list(chain.steps)
    step_results: list[StepClosureResult] = []
    for step in steps:
        blocked, reason = _step_blocked(
            step,
            blocked_receipt_ids=blocked_rcpt,
            blocked_node_ids=blocked_nodes,
        )
        step_results.append(
            StepClosureResult(
                step_id=step.step_id,
                node_id=step.node_id,
                receipt_ids=tuple(step.receipt_ids),
                blocked=blocked,
                reason=reason,
            )
        )
    all_steps_blocked = bool(step_results) and all(sr.blocked for sr in step_results)
    closed = bool(closed_attack and control_passed and all_steps_blocked)
    reasons: list[str] = []
    if not closed_attack:
        reasons.append("attack_not_blocked")
    if not control_passed:
        reasons.append("control_failed")
    if not step_results:
        reasons.append("no_steps")
    elif not all_steps_blocked:
        reasons.append("step_not_blocked")
    return {
        "schema_version": STATEFUL_CLOSURE_SCHEMA_VERSION,
        "chain_id": chain.chain_id,
        "steps": [sr.to_dict() for sr in step_results],
        "step_receipts": step_receipt_map(chain),
        "attack_receipt_ids": list(attack_receipt_ids),
        "all_steps_blocked": all_steps_blocked,
        "control_passed": bool(control_passed),
        "closed": closed,
        "reasons": reasons,
    }
