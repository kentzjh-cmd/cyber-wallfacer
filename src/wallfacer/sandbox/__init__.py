"""Isolated verification sandbox for deterministic WAF and exploit replay."""

from __future__ import annotations

from typing import Protocol

from wallfacer.models import AttackChain, ControlGate


class VerificationSandbox(Protocol):
    """Contract for executing isolated PoC or WAF-rule checks without touching production."""

    def verify_gate(self, chain: AttackChain, gate: ControlGate) -> ControlGate:
        """Replay minimal verification probes inside an isolated environment."""
        ...
