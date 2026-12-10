"""Minimal-cost remediation planning and proof-of-closure regression checks."""

from __future__ import annotations

from typing import Protocol

from wallfacer.models import AttackChain, ProofOfClosureResult, RemediationOption
from wallfacer.sandbox import VerificationSandbox


class ClosurePlanner(Protocol):
    """Contract for proposing lowest-cost controls and verifying chain breakage."""

    def plan_remediations(self, chain: AttackChain) -> list[RemediationOption]:
        """Rank remediation options across code, WAF, host/EDR, network, and IAM layers."""
        ...

    def close_chain(
        self,
        chain: AttackChain,
        remediation: RemediationOption,
        sandbox: VerificationSandbox,
    ) -> ProofOfClosureResult:
        """Verify ``remediation`` in ``sandbox`` and mark ``chain`` CLOSED upon proof."""
        ...


from wallfacer.closure.brief import (  # noqa: E402
    REMEDIATION_BRIEF_SCHEMA_VERSION,
    build_remediation_brief,
    render_choke_points_markdown,
    render_pr_closure_markdown,
    select_remediation_option,
)
from wallfacer.closure.planner import MinimalCostClosurePlanner, rank_choke_points  # noqa: E402

__all__ = [
    "ClosurePlanner",
    "MinimalCostClosurePlanner",
    "REMEDIATION_BRIEF_SCHEMA_VERSION",
    "build_remediation_brief",
    "rank_choke_points",
    "render_choke_points_markdown",
    "render_pr_closure_markdown",
    "select_remediation_option",
]
