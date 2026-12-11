"""First-wave read-only defensive workers (Trivy & Semgrep) behind the M13 WorkerReceipt protocol."""

from __future__ import annotations

from wallfacer.agentcore import Redactor
from wallfacer.workers.base import (
    PLANNED_EXTENSION_WORKERS,
    DefensiveScanIntent,
    DefensiveWorker,
    WorkerExecutionResult,
    WorkerRegistry,
    redact_evidence,
    redact_graph_artifacts,
)
from wallfacer.workers.policy import (
    DISALLOWED_OFFENSIVE_BINARIES,
    CommandPrefixPolicy,
    CommandRunOutput,
    FramedWorkerOutput,
    SubprocessRunner,
    WorkerCommandPolicyError,
    default_subprocess_runner,
    detect_prompt_injection_markers,
    frame_untrusted_output,
    normalize_executable_name,
    sanitized_worker_env,
    validate_simple_command_argv,
    verify_framed_output,
)
from wallfacer.workers.semgrep import SEMGREP_COMMAND_POLICY, SemgrepWorker
from wallfacer.workers.trivy import TRIVY_COMMAND_POLICY, TrivyWorker


def default_worker_registry(
    *,
    runner: SubprocessRunner | None = None,
    redactor: Redactor | None = None,
) -> WorkerRegistry:
    """Build a registry pre-populated with the first-wave read-only Trivy and Semgrep workers."""
    registry = WorkerRegistry()
    registry.register(TrivyWorker(runner=runner, redactor=redactor))
    registry.register(SemgrepWorker(runner=runner, redactor=redactor))
    return registry


__all__ = [
    "CommandPrefixPolicy",
    "CommandRunOutput",
    "DISALLOWED_OFFENSIVE_BINARIES",
    "DefensiveScanIntent",
    "DefensiveWorker",
    "FramedWorkerOutput",
    "PLANNED_EXTENSION_WORKERS",
    "SEMGREP_COMMAND_POLICY",
    "SemgrepWorker",
    "SubprocessRunner",
    "TRIVY_COMMAND_POLICY",
    "TrivyWorker",
    "WorkerCommandPolicyError",
    "WorkerExecutionResult",
    "WorkerRegistry",
    "default_subprocess_runner",
    "default_worker_registry",
    "detect_prompt_injection_markers",
    "frame_untrusted_output",
    "normalize_executable_name",
    "redact_evidence",
    "redact_graph_artifacts",
    "sanitized_worker_env",
    "validate_simple_command_argv",
    "verify_framed_output",
]
