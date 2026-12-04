"""Isolated dual-container verification sandbox for deterministic WAF and target-app replay."""

from __future__ import annotations

from typing import Protocol

from wallfacer.models import (
    AttackChain,
    ControlGate,
    ProofOfClosureResult,
    RemediationOption,
    SandboxReplayResult,
)


class VerificationSandbox(Protocol):
    """Contract for executing isolated PoC, WAF, and closure checks without touching production."""

    def verify_gate(self, chain: AttackChain, gate: ControlGate) -> ControlGate:
        """Replay minimal verification probes for a single gate inside an isolated environment."""
        ...

    def replay_chain(self, chain: AttackChain) -> SandboxReplayResult:
        """Execute full-stack dual-container replay (WAF + Target App) for ``chain``."""
        ...

    def verify_closure(
        self,
        chain: AttackChain,
        remediation: RemediationOption,
    ) -> ProofOfClosureResult:
        """Apply ``remediation`` inside the sandbox and replay the same exploit probe."""
        ...


from wallfacer.sandbox.factory import build_workspace_sandbox  # noqa: E402
from wallfacer.sandbox.live import (  # noqa: E402
    SAFE_SYNTHESIS_METHODS,
    LiveHttpSandbox,
    LiveProbe,
    LiveProbeProfile,
    ProbeSynthesisResult,
    is_destructive_payload,
    load_probe_profile,
    synthesize_live_probe,
)
from wallfacer.sandbox.local import LocalRuleSandbox, generate_sandbox_compose  # noqa: E402

__all__ = [
    "LiveHttpSandbox",
    "LiveProbe",
    "LiveProbeProfile",
    "LocalRuleSandbox",
    "ProbeSynthesisResult",
    "SAFE_SYNTHESIS_METHODS",
    "VerificationSandbox",
    "build_workspace_sandbox",
    "generate_sandbox_compose",
    "is_destructive_payload",
    "load_probe_profile",
    "synthesize_live_probe",
]
