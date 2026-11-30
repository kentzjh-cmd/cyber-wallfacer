"""Minimal-cost remediation planning and proof-of-closure regression checks."""

from __future__ import annotations

from typing import Protocol

from wallfacer.models import AttackChain, RemediationOption


class ClosurePlanner(Protocol):
    """Contract for proposing lowest-cost controls and verifying chain breakage."""

    def plan_remediations(self, chain: AttackChain) -> list[RemediationOption]:
        """Rank remediation options across code, WAF, network, and IAM layers."""
        ...
