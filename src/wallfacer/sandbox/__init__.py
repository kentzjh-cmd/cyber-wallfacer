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


from wallfacer.sandbox.auth_matrix import (  # noqa: E402
    AuthMatrixReport,
    MatrixProbeResult,
    run_auth_matrix,
    run_workspace_auth_matrix,
)
from wallfacer.sandbox.auth_session import (  # noqa: E402
    AuthLoginSpec,
    AuthProfileConfig,
    AuthSessionProvider,
    build_auth_session_provider,
)
from wallfacer.sandbox.edr_plane import (  # noqa: E402
    EdrAlertObservation,
    EdrAlertRecord,
    EdrObserver,
    MockEdrControlPlane,
)
from wallfacer.sandbox.factory import (  # noqa: E402
    build_cve_runtime_verifier,
    build_workspace_http_session,
    build_workspace_sandbox,
    resolve_sandbox_backend,
)
from wallfacer.sandbox.http_session import (  # noqa: E402
    DEFAULT_BODY_SNIPPET_LIMIT,
    DEFAULT_SESSION_MAX_STEPS,
    SandboxHttpSession,
    SessionBudgetError,
    SessionRequester,
    SessionStepRecord,
    StatefulClosureReplayResult,
)
from wallfacer.sandbox.live import (  # noqa: E402
    SAFE_SYNTHESIS_METHODS,
    WAF_BACKEND_PRESETS,
    LiveHttpSandbox,
    LiveProbe,
    LiveProbeProfile,
    ProbeSynthesisResult,
    WafBackendCriteria,
    is_destructive_payload,
    load_probe_profile,
    normalize_matched_rule_ids,
    resolve_waf_criteria,
    synthesize_live_probe,
)
from wallfacer.sandbox.local import LocalRuleSandbox, generate_sandbox_compose  # noqa: E402
from wallfacer.sandbox.probe_dispatcher import (  # noqa: E402
    AsyncProbeDispatcher,
    ProbeJob,
)
from wallfacer.sandbox.receipt import (  # noqa: E402
    HttpReceipt,
    HttpReceiptStore,
    build_http_receipt,
    verify_verbatim_quote,
)
from wallfacer.sandbox.runtime_cve import (  # noqa: E402
    CommandResult,
    CveDynamicVerificationResult,
    CveRuntimeVerifier,
    DockerExecRunner,
    RuntimeCommandRunner,
    is_version_fixed,
)
from wallfacer.sandbox.twin import (  # noqa: E402
    CompiledWafRule,
    TwinAuthRequirement,
    TwinContract,
    TwinContractError,
    TwinHttpServer,
    TwinRewrite,
    TwinRoute,
    TwinSandbox,
    TwinSinkSpec,
    WafRuleShim,
    contract_from_probe_profile,
    load_twin_contract,
    validate_twin_contract,
)

__all__ = [
    "AsyncProbeDispatcher",
    "AuthLoginSpec",
    "AuthMatrixReport",
    "AuthProfileConfig",
    "AuthSessionProvider",
    "CommandResult",
    "CompiledWafRule",
    "CveDynamicVerificationResult",
    "CveRuntimeVerifier",
    "DEFAULT_BODY_SNIPPET_LIMIT",
    "DEFAULT_SESSION_MAX_STEPS",
    "DockerExecRunner",
    "EdrAlertObservation",
    "EdrAlertRecord",
    "EdrObserver",
    "HttpReceipt",
    "HttpReceiptStore",
    "LiveHttpSandbox",
    "LiveProbe",
    "LiveProbeProfile",
    "LocalRuleSandbox",
    "MatrixProbeResult",
    "MockEdrControlPlane",
    "ProbeJob",
    "ProbeSynthesisResult",
    "RuntimeCommandRunner",
    "SAFE_SYNTHESIS_METHODS",
    "SandboxHttpSession",
    "SessionBudgetError",
    "SessionRequester",
    "SessionStepRecord",
    "StatefulClosureReplayResult",
    "WAF_BACKEND_PRESETS",
    "WafBackendCriteria",
    "TwinAuthRequirement",
    "TwinContract",
    "TwinContractError",
    "TwinHttpServer",
    "TwinRewrite",
    "TwinRoute",
    "TwinSandbox",
    "TwinSinkSpec",
    "VerificationSandbox",
    "WafRuleShim",
    "build_auth_session_provider",
    "build_cve_runtime_verifier",
    "build_http_receipt",
    "build_workspace_http_session",
    "build_workspace_sandbox",
    "contract_from_probe_profile",
    "generate_sandbox_compose",
    "is_destructive_payload",
    "is_version_fixed",
    "load_probe_profile",
    "load_twin_contract",
    "normalize_matched_rule_ids",
    "resolve_sandbox_backend",
    "resolve_waf_criteria",
    "run_auth_matrix",
    "run_workspace_auth_matrix",
    "synthesize_live_probe",
    "validate_twin_contract",
    "verify_verbatim_quote",
]
