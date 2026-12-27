"""Unified read-only defensive worker protocol, intent subtype, and registry."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Protocol

from wallfacer.agentcore import Redactor, RegexRedactor
from wallfacer.models import (
    AuditIntent,
    Evidence,
    SecurityEdge,
    SecurityNode,
    WorkerReceipt,
)
from wallfacer.workers.policy import (
    DISALLOWED_OFFENSIVE_BINARIES,
    CommandPrefixPolicy,
    FramedWorkerOutput,
    WorkerCommandPolicyError,
    normalize_executable_name,
)

# Extension points reserved for follow-up waves behind the same WorkerReceipt protocol.
PLANNED_EXTENSION_WORKERS: frozenset[str] = frozenset(
    {"grype", "osv-scanner", "checkov", "opa"}
)


@dataclass(slots=True)
class DefensiveScanIntent(AuditIntent):
    """Read-only defensive scanner intent compatible with the M13-1 AuditIntent lifecycle."""

    worker_type: str = ""
    target_path: str = "."
    scan_mode: str = ""
    rule_configs: tuple[str, ...] = ()
    target_files: tuple[str, ...] = ()
    project_id: str = "default"
    service: str = ""
    timeout_seconds: float = 120.0

    def __post_init__(self) -> None:
        AuditIntent.__post_init__(self)
        if not self.worker_type.strip():
            raise ValueError("DefensiveScanIntent.worker_type must not be empty.")
        if self.timeout_seconds <= 0:
            raise ValueError(
                f"DefensiveScanIntent.timeout_seconds must be > 0, got {self.timeout_seconds!r}."
            )


@dataclass(frozen=True, slots=True)
class WorkerExecutionResult:
    """Normalized, redacted, and nonce-framed output of one defensive worker invocation."""

    receipt: WorkerReceipt
    nodes: tuple[SecurityNode, ...] = ()
    edges: tuple[SecurityEdge, ...] = ()
    evidences: tuple[Evidence, ...] = ()
    framed_output: FramedWorkerOutput | None = None
    argv: tuple[str, ...] = ()
    raw_exit_code: int | None = None
    injection_markers: tuple[str, ...] = ()


class DefensiveWorker(Protocol):
    """Read-only defensive scanner worker returning a unified M13-1 WorkerReceipt."""

    worker_id: str
    worker_type: str
    policy: CommandPrefixPolicy

    def execute_intent(
        self,
        intent: DefensiveScanIntent,
        *,
        workspace_root: str | Path,
        allowed_roots: Sequence[str | Path] | None = None,
    ) -> WorkerExecutionResult: ...


def redact_evidence(ev: Evidence, redactor: Redactor) -> Evidence:
    """Return a copy of ``ev`` with all free-text fields redacted."""
    return Evidence(
        source=redactor.redact_text(ev.source),
        location=redactor.redact_text(ev.location),
        summary=redactor.redact_text(ev.summary),
        raw_ref=redactor.redact_text(ev.raw_ref) if ev.raw_ref else None,
    )


def redact_graph_artifacts(
    nodes: Sequence[SecurityNode],
    edges: Sequence[SecurityEdge],
    redactor: Redactor | None = None,
) -> tuple[tuple[SecurityNode, ...], tuple[SecurityEdge, ...], tuple[Evidence, ...]]:
    """Redact secrets from normalized nodes, edges, and evidences before returning them."""
    active_redactor: Redactor = redactor if redactor is not None else RegexRedactor()
    clean_nodes: list[SecurityNode] = []
    clean_edges: list[SecurityEdge] = []
    evidences: list[Evidence] = []

    for node in nodes:
        node_evs = tuple(redact_evidence(ev, active_redactor) for ev in node.evidence)
        node_anchors = tuple(
            active_redactor.redact_mapping(dict(a)) for a in node.layered_anchors
        )
        clean_nodes.append(
            SecurityNode(
                node_id=active_redactor.redact_text(node.node_id),
                node_type=node.node_type,
                layer=node.layer,
                name=active_redactor.redact_text(node.name),
                attributes=active_redactor.redact_mapping(dict(node.attributes)),
                project_id=node.project_id,
                evidence=node_evs,
                attr_owners=dict(node.attr_owners),
                provenance=node.provenance,
                review_status=node.review_status,
                layered_anchors=node_anchors,
            )
        )
        evidences.extend(node_evs)

    for edge in edges:
        edge_evs = tuple(redact_evidence(ev, active_redactor) for ev in edge.evidence)
        edge_anchors = tuple(
            active_redactor.redact_mapping(dict(a)) for a in edge.layered_anchors
        )
        clean_edges.append(
            SecurityEdge(
                source_id=active_redactor.redact_text(edge.source_id),
                target_id=active_redactor.redact_text(edge.target_id),
                relation=edge.relation,
                evidence=edge_evs,
                origin=edge.origin,
                confidence=edge.confidence,
                project_id=edge.project_id,
                requires_all=edge.requires_all,
                provenance=edge.provenance,
                review_status=edge.review_status,
                layered_anchors=edge_anchors,
            )
        )
        evidences.extend(edge_evs)

    return tuple(clean_nodes), tuple(clean_edges), tuple(evidences)


@dataclass
class WorkerRegistry:
    """Registry routing ``DefensiveScanIntent``s to read-only defensive workers."""

    _workers: dict[str, DefensiveWorker] = field(default_factory=dict)

    def register(self, worker: DefensiveWorker) -> None:
        """Register a defensive worker, refusing offensive binaries unconditionally."""
        key = worker.worker_type.strip().lower()
        if not key:
            raise ValueError("WorkerRegistry cannot register an empty worker_type.")
        exe = normalize_executable_name(key)
        if exe in DISALLOWED_OFFENSIVE_BINARIES:
            raise WorkerCommandPolicyError(
                f"Cannot register offensive or disallowed binary '{exe}' as a defensive worker."
            )
        self._workers[key] = worker

    def get(self, worker_type: str) -> DefensiveWorker | None:
        """Return the registered defensive worker for ``worker_type``, if any."""
        return self._workers.get(worker_type.strip().lower())

    def supported_workers(self) -> tuple[str, ...]:
        """Return sorted registered worker type names."""
        return tuple(sorted(self._workers))

    def execute_intent(
        self,
        intent: DefensiveScanIntent,
        *,
        workspace_root: str | Path,
        allowed_roots: Sequence[str | Path] | None = None,
    ) -> WorkerExecutionResult:
        """Route ``intent`` to its registered read-only defensive worker."""
        key = intent.worker_type.strip().lower()
        exe = normalize_executable_name(key)
        if exe in DISALLOWED_OFFENSIVE_BINARIES:
            raise WorkerCommandPolicyError(
                f"Worker type '{exe}' is explicitly forbidden at the defensive worker boundary."
            )
        worker = self._workers.get(key)
        if worker is None:
            hint = (
                f" ('{key}' is a planned extension point not yet enabled)"
                if key in PLANNED_EXTENSION_WORKERS
                else ""
            )
            raise WorkerCommandPolicyError(
                f"No defensive worker registered for worker_type={intent.worker_type!r}{hint}."
            )
        return worker.execute_intent(
            intent,
            workspace_root=workspace_root,
            allowed_roots=allowed_roots,
        )


__all__ = [
    "DefensiveScanIntent",
    "DefensiveWorker",
    "PLANNED_EXTENSION_WORKERS",
    "WorkerExecutionResult",
    "WorkerRegistry",
    "redact_evidence",
    "redact_graph_artifacts",
]
