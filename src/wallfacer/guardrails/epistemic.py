"""Deterministic epistemic grading and evidence-backed verdict guardrails."""

from __future__ import annotations

import re
from collections.abc import Callable

from wallfacer.models import (
    ControlGate,
    ControlLayer,
    EpistemicState,
    GateVerdict,
    VerificationLevel,
)


class AgentGuardrailError(RuntimeError):
    """Raised when an agent action violates evidence, redaction, or budget guardrails."""


class ToolInputError(AgentGuardrailError):
    """Recoverable tool argument or lookup error returned to the LLM for self-correction."""


_QUOTE_PATTERN = re.compile(r'quote="([^"]+)"')


def enforce_verdict_evidence(
    gate: ControlGate,
    *,
    receipt_resolver: Callable[[str], str | None] | None = None,
) -> None:
    """Enforce evidence-backed verdicts, prohibit pure-LLM WAF claims, and verify receipt quotes.

    When a receipt resolver is supplied, every evidence that references a
    receipt must resolve to a known receipt and must carry at least one
    verbatim quote marker, so a forged receipt reference can never pass
    silently.
    """
    if gate.verdict in (GateVerdict.BLOCKED, GateVerdict.BYPASSED) and not gate.evidences:
        raise AgentGuardrailError(
            f"ControlGate '{gate.gate_id}' verdict '{gate.verdict.value}' requires at least one Evidence."
        )
    if (
        gate.layer == ControlLayer.WAF
        and gate.verdict in (GateVerdict.BLOCKED, GateVerdict.BYPASSED)
        and gate.verification_level == VerificationLevel.LLM_DEDUCED
    ):
        raise AgentGuardrailError(
            f"WAF ControlGate '{gate.gate_id}' cannot be marked '{gate.verdict.value}' solely from LLM deduction; "
            "deterministic rule matching or sandbox replay is required."
        )
    if receipt_resolver is not None:
        for ev in gate.evidences:
            if not ev.raw_ref or not ev.raw_ref.startswith("receipt:"):
                continue
            corpus = receipt_resolver(ev.raw_ref)
            if corpus is None:
                raise AgentGuardrailError(
                    f"ControlGate '{gate.gate_id}' references unknown receipt '{ev.raw_ref}'."
                )
            quotes = _QUOTE_PATTERN.findall(ev.summary)
            if not quotes:
                raise AgentGuardrailError(
                    f"ControlGate '{gate.gate_id}' references receipt '{ev.raw_ref}' but carries "
                    'no verbatim quote="..." evidence, so the receipt cannot be verified.'
                )
            for quote in quotes:
                if quote not in corpus:
                    raise AgentGuardrailError(
                        f"ControlGate '{gate.gate_id}' verbatim quote {quote!r} not found in receipt '{ev.raw_ref}'."
                    )


def enforce_epistemic_grading(gate: ControlGate) -> None:
    """Reject field-asserted epistemic states that the evidence does not support (PRD §6.2).

    The epistemic state is evidence-graded, not field-asserted: an `effective`
    claim must carry applicability/bypass-analysis evidence, a `verified` claim
    must carry empirical sandbox confirmation, and a bare `configured` gate may
    never assert a `blocked`/pruning verdict on its own.
    """
    state = gate.epistemic_state
    if state.allows_prune and gate.verdict in (GateVerdict.BLOCKED, GateVerdict.BYPASSED):
        if not gate.evidences:
            raise AgentGuardrailError(
                f"ControlGate '{gate.gate_id}' claims epistemic_state='{state.value}' "
                "without applicability/bypass-analysis Evidence."
            )
    if state is EpistemicState.VERIFIED and gate.verification_level != VerificationLevel.SANDBOX_CONFIRMED:
        raise AgentGuardrailError(
            f"ControlGate '{gate.gate_id}' claims epistemic_state='verified' but "
            "verification_level is not sandbox_confirmed."
        )


__all__ = [
    "AgentGuardrailError",
    "ToolInputError",
    "_QUOTE_PATTERN",
    "enforce_epistemic_grading",
    "enforce_verdict_evidence",
]
