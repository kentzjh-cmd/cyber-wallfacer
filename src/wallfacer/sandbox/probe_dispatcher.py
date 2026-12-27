"""Stateless async sandbox probe dispatcher for Phase 3/4 parallel verification.

Decouples concurrent sandbox execution, cooperative cancellation, local retries,
and secret redaction from the legacy dual-agent blackboard FSM. Both single-agent
harnesses and MCP tools can submit probes asynchronously, poll completed
observations, and cancel lower-priority probes on mitigated chains directly.
"""

from __future__ import annotations

import inspect
import logging
import threading
import uuid
from collections.abc import Sequence
from concurrent.futures import Future, ThreadPoolExecutor, wait
from dataclasses import dataclass, replace
from typing import TYPE_CHECKING, Any, cast

from wallfacer.agentcore import Redactor, RegexRedactor
from wallfacer.models import (
    AttackChain,
    ControlGate,
    ControlLayer,
    Evidence,
    ExecutionObservation,
    KillChainStage,
    ObservationOutcome,
    RemediationOption,
    VerificationTask,
    VerificationTaskKind,
    VerificationTaskStatus,
)

if TYPE_CHECKING:
    from wallfacer.sandbox import VerificationSandbox

_logger = logging.getLogger(__name__)


def _clone_gate(gate: ControlGate) -> ControlGate:
    return ControlGate(
        gate_id=gate.gate_id,
        layer=gate.layer,
        description=gate.description,
        verdict=gate.verdict,
        evidences=list(gate.evidences),
        stage=gate.stage,
        priority=gate.priority,
        node_id=gate.node_id,
        verification_level=gate.verification_level,
        confidence=gate.confidence,
        applicability=gate.applicability,
        detection_coverage=gate.detection_coverage,
        requires_all=tuple(gate.requires_all),
        epistemic_state=gate.epistemic_state,
        scope=gate.scope,
        freshness_degraded=gate.freshness_degraded,
    )


def _clone_chain(chain: AttackChain) -> AttackChain:
    return AttackChain(
        chain_id=chain.chain_id,
        target_node_id=chain.target_node_id,
        path_node_ids=list(chain.path_node_ids),
        gates=[_clone_gate(g) for g in chain.gates],
        status=chain.status,
        remediations=list(chain.remediations),
        project_id=chain.project_id,
        anchor_node_id=chain.anchor_node_id,
        exploit_hypothesis=chain.exploit_hypothesis,
        blast_radius_node_ids=list(chain.blast_radius_node_ids),
        verification_level=chain.verification_level,
        closure_evidences=list(chain.closure_evidences),
        crown_jewel_ids=list(chain.crown_jewel_ids),
        impact_level=chain.impact_level,
        anchor_mode=chain.anchor_mode,
    )


def _parse_remediation(raw: Any) -> RemediationOption | None:
    if isinstance(raw, RemediationOption):
        return raw
    if not isinstance(raw, dict):
        return None
    try:
        target_raw = raw.get("target_stage")
        return RemediationOption(
            layer=ControlLayer(str(raw["layer"]).strip()),
            title=str(raw["title"]).strip(),
            action_type=str(raw["action_type"]).strip(),
            estimated_cost=str(raw.get("estimated_cost", "medium")),
            patch_preview=str(raw.get("patch_preview", "")),
            target_stage=KillChainStage(str(target_raw).strip()) if target_raw else None,
            time_to_apply=str(raw.get("time_to_apply", "minutes")),
        )
    except (KeyError, TypeError, ValueError):
        return None


@dataclass(frozen=True, slots=True)
class ProbeJob:
    """Snapshot of a submitted asynchronous sandbox probe job."""

    job_id: str
    task_id: str
    chain_id: str
    gate_id: str
    status: VerificationTaskStatus
    observation: ExecutionObservation | None = None
    cancelled_reason: str = ""


class AsyncProbeDispatcher:
    """Lightweight concurrent sandbox probe executor with cooperative cancellation.

    Owns only a ``VerificationSandbox``, a ``Redactor``, and a bounded worker
    pool—no blackboard shadow state, no LLM calls, and no graph mutations.
    """

    def __init__(
        self,
        sandbox: VerificationSandbox | None,
        *,
        redactor: Redactor | None = None,
        max_workers: int = 4,
        max_local_retries: int = 1,
        close_sandbox_on_shutdown: bool = False,
        max_retained_jobs: int = 512,
    ) -> None:
        self.sandbox = sandbox
        self.redactor: Redactor = redactor if redactor is not None else RegexRedactor()
        self.max_workers = max(1, int(max_workers))
        self.max_local_retries = max(0, int(max_local_retries))
        self._close_sandbox_on_shutdown = bool(close_sandbox_on_shutdown)
        self._max_retained_jobs = max(16, int(max_retained_jobs))
        self._replay_task_accepts_cancel = self._detect_replay_cancel_support(sandbox)

        self._lock = threading.RLock()
        self._executor: ThreadPoolExecutor | None = None
        self._jobs: dict[str, ProbeJob] = {}
        self._futures: dict[str, Future[ExecutionObservation]] = {}
        self._cancel_events: dict[str, threading.Event] = {}

    def _evict_terminal_jobs_locked(self) -> None:
        if len(self._jobs) <= self._max_retained_jobs:
            return
        terminal = {
            VerificationTaskStatus.COMPLETED,
            VerificationTaskStatus.CANCELLED,
            VerificationTaskStatus.FAILED,
        }
        overflow = len(self._jobs) - self._max_retained_jobs
        for jid in list(self._jobs.keys()):
            if overflow <= 0:
                break
            fut = self._futures.get(jid)
            if self._jobs[jid].status in terminal and (fut is None or fut.done()):
                self._jobs.pop(jid, None)
                self._futures.pop(jid, None)
                self._cancel_events.pop(jid, None)
                overflow -= 1

    def replace_sandbox(self, sandbox: VerificationSandbox | None) -> None:
        """Swap the sandbox used by future probes without dropping queued jobs."""
        with self._lock:
            self.sandbox = sandbox
            self._replay_task_accepts_cancel = self._detect_replay_cancel_support(sandbox)

    @staticmethod
    def _detect_replay_cancel_support(sandbox: VerificationSandbox | None) -> bool:
        replay_task = getattr(sandbox, "replay_task", None)
        if not callable(replay_task):
            return False
        try:
            sig = inspect.signature(replay_task)
            return "cancel_event" in sig.parameters or any(
                p.kind == inspect.Parameter.VAR_KEYWORD for p in sig.parameters.values()
            )
        except (TypeError, ValueError):
            return False

    @staticmethod
    def cancelled_observation(
        task: VerificationTask,
        *,
        reason: str = "Verification task cancelled via cooperative cancel_event.",
    ) -> ExecutionObservation:
        """Build a standardized cancelled ``ExecutionObservation`` for ``task``."""
        return ExecutionObservation(
            task_id=task.task_id,
            chain_id=task.chain_id,
            gate_id=task.gate_id,
            outcome=ObservationOutcome.INCONCLUSIVE,
            round_index=task.round_index,
            error_message=reason,
            runtime_artifacts={"cancelled": True},
            evidences=(
                Evidence(
                    source="verification-executor",
                    location=f"task:{task.task_id}",
                    summary="Aborted due to cooperative cancellation signal",
                ),
            ),
            project_id=task.project_id,
        )

    def execute_task(
        self,
        chain: AttackChain,
        task: VerificationTask,
        cancel_event: threading.Event | None = None,
    ) -> ExecutionObservation:
        """Execute ``task`` inside the isolated sandbox with retries and cancellation."""
        # Deferred import: sandbox must not gain an eager edge on observability (architecture ratchet).
        from wallfacer.observability import log_context

        with log_context(chain_id=task.chain_id):
            return self._execute_task_in_context(chain, task, cancel_event=cancel_event)

    def _execute_task_in_context(
        self,
        chain: AttackChain,
        task: VerificationTask,
        cancel_event: threading.Event | None = None,
    ) -> ExecutionObservation:
        if cancel_event is not None and cancel_event.is_set():
            return self.cancelled_observation(task)

        if self.sandbox is None:
            return ExecutionObservation(
                task_id=task.task_id,
                chain_id=task.chain_id,
                gate_id=task.gate_id,
                outcome=ObservationOutcome.ENV_ERROR,
                round_index=task.round_index,
                error_message="No VerificationSandbox configured.",
                evidences=(
                    Evidence(
                        source="verification-executor",
                        location=f"task:{task.task_id}",
                        summary="VerificationSandbox unavailable in executor",
                    ),
                ),
                project_id=task.project_id,
            )

        last_exc: Exception | None = None
        for attempt in range(1, self.max_local_retries + 2):
            if cancel_event is not None and cancel_event.is_set():
                return self.cancelled_observation(task)
            try:
                obs = self._run_sandbox_once(chain, task, cancel_event=cancel_event)
                redacted_evidences = tuple(
                    Evidence(
                        source=self.redactor.redact_text(ev.source),
                        location=self.redactor.redact_text(ev.location),
                        summary=self.redactor.redact_text(ev.summary),
                        raw_ref=self.redactor.redact_text(ev.raw_ref) if ev.raw_ref else None,
                    )
                    for ev in obs.evidences
                )
                return replace(
                    obs,
                    runtime_artifacts=self.redactor.redact_mapping(dict(obs.runtime_artifacts)),
                    error_message=self.redactor.redact_text(obs.error_message),
                    evidences=redacted_evidences,
                )
            except (TimeoutError, ConnectionError, OSError) as exc:
                last_exc = exc
                if cancel_event is not None and cancel_event.is_set():
                    return self.cancelled_observation(task)
                if attempt <= self.max_local_retries:
                    continue
            except (ValueError, RuntimeError) as exc:
                last_exc = exc
                break

        err_msg = self.redactor.redact_text(str(last_exc or "Unknown sandbox execution failure"))
        return ExecutionObservation(
            task_id=task.task_id,
            chain_id=task.chain_id,
            gate_id=task.gate_id,
            outcome=ObservationOutcome.ENV_ERROR,
            round_index=task.round_index,
            error_message=err_msg,
            evidences=(
                Evidence(
                    source="verification-executor",
                    location=f"task:{task.task_id}",
                    summary=f"Sandbox execution failed: {err_msg}",
                ),
            ),
            project_id=task.project_id,
        )

    def _run_sandbox_once(
        self,
        chain: AttackChain,
        task: VerificationTask,
        cancel_event: threading.Event | None = None,
    ) -> ExecutionObservation:
        with self._lock:
            sandbox = self.sandbox
            accepts_cancel = self._replay_task_accepts_cancel
        if sandbox is None:
            raise RuntimeError("AsyncProbeDispatcher requires a VerificationSandbox")
        replay_task = getattr(sandbox, "replay_task", None)
        if callable(replay_task):
            if accepts_cancel:
                return cast(
                    ExecutionObservation,
                    replay_task(chain, task, cancel_event=cancel_event),
                )
            return cast(ExecutionObservation, replay_task(chain, task))

        temp_chain = _clone_chain(chain)
        temp_chain.exploit_hypothesis = task.hypothesis or chain.exploit_hypothesis
        if task.kind == VerificationTaskKind.CLOSURE_REGRESSION:
            return self._run_closure_regression(sandbox, temp_chain, task)

        replay = sandbox.replay_chain(temp_chain)
        if not replay.probe_executed:
            outcome = ObservationOutcome.INCONCLUSIVE
        elif replay.waf_blocked or not replay.sink_triggered:
            outcome = ObservationOutcome.BLOCKED
        else:
            outcome = ObservationOutcome.TRIGGERED
        active_hyp = task.hypothesis or chain.exploit_hypothesis
        return ExecutionObservation(
            task_id=task.task_id,
            chain_id=chain.chain_id,
            gate_id=task.gate_id or replay.gate_id,
            outcome=outcome,
            replay_result=replay,
            runtime_artifacts={
                "http_status": replay.http_status,
                "matched_rule_ids": list(replay.matched_rule_ids),
                "waf_blocked": replay.waf_blocked,
                "sink_triggered": replay.sink_triggered,
                "entry_point": active_hyp.entry_point if active_hyp else "/",
                "vuln_type": active_hyp.vuln_type if active_hyp else "SQLi",
                "payload_tested": active_hyp.minimal_payload if active_hyp else "",
            },
            evidences=replay.evidences,
            round_index=task.round_index,
            project_id=task.project_id,
        )

    def _run_closure_regression(
        self,
        sandbox: VerificationSandbox,
        temp_chain: AttackChain,
        task: VerificationTask,
    ) -> ExecutionObservation:
        remediation = _parse_remediation((task.probe_overrides or {}).get("remediation"))
        if remediation is None:
            return ExecutionObservation(
                task_id=task.task_id,
                chain_id=temp_chain.chain_id,
                gate_id=task.gate_id,
                outcome=ObservationOutcome.INCONCLUSIVE,
                runtime_artifacts={"reason": "missing_remediation_override"},
                error_message="CLOSURE_REGRESSION task missing valid remediation override.",
                evidences=(
                    Evidence(
                        source="verification-executor:closure",
                        location=f"task:{task.task_id}",
                        summary="Missing or invalid remediation payload in CLOSURE_REGRESSION task",
                    ),
                ),
                round_index=task.round_index,
                project_id=task.project_id,
            )

        proof = sandbox.verify_closure(temp_chain, remediation)
        if proof.replay_result is not None and not proof.replay_result.probe_executed:
            outcome = ObservationOutcome.INCONCLUSIVE
        elif proof.closed:
            outcome = ObservationOutcome.BLOCKED
        else:
            outcome = ObservationOutcome.TRIGGERED
        evidences = proof.evidences or (
            Evidence(
                source="verification-executor:closure",
                location=f"remediation:{remediation.action_type}",
                summary=f"verify_closure returned closed={proof.closed}",
            ),
        )
        return ExecutionObservation(
            task_id=task.task_id,
            chain_id=temp_chain.chain_id,
            gate_id=task.gate_id or f"closure:{remediation.action_type}",
            outcome=outcome,
            replay_result=proof.replay_result,
            runtime_artifacts={
                "remediation_action_type": remediation.action_type,
                "remediation_title": remediation.title,
                "closure_verified": bool(proof.closed),
                "control_passed": proof.control_passed,
                "waf_blocked": (
                    bool(proof.replay_result.waf_blocked)
                    if proof.replay_result is not None
                    else bool(proof.closed)
                ),
                "sink_triggered": (
                    bool(proof.replay_result.sink_triggered)
                    if proof.replay_result is not None
                    else not bool(proof.closed)
                ),
            },
            evidences=evidences,
            round_index=task.round_index,
            project_id=task.project_id,
        )

    def _ensure_executor(self) -> ThreadPoolExecutor:
        if self._executor is None:
            self._executor = ThreadPoolExecutor(
                max_workers=self.max_workers,
                thread_name_prefix="wallfacer-probe",
            )
        return self._executor

    def submit(self, chain: AttackChain, task: VerificationTask) -> ProbeJob:
        """Submit ``task`` for asynchronous execution and return its initial ``ProbeJob``."""
        job_id = f"probe-{uuid.uuid4().hex[:12]}"
        cancel_event = threading.Event()
        chain_snapshot = _clone_chain(chain)
        initial = ProbeJob(
            job_id=job_id,
            task_id=task.task_id,
            chain_id=task.chain_id,
            gate_id=task.gate_id,
            status=VerificationTaskStatus.PENDING,
        )

        def _worker() -> ExecutionObservation:
            with self._lock:
                cur = self._jobs.get(job_id)
                if cur is not None and cur.status == VerificationTaskStatus.PENDING:
                    self._jobs[job_id] = replace(cur, status=VerificationTaskStatus.RUNNING)
            try:
                obs = self.execute_task(chain_snapshot, task, cancel_event=cancel_event)
            except Exception as exc:  # noqa: BLE001
                err_msg = self.redactor.redact_text(f"{type(exc).__name__}: {exc}")
                obs = ExecutionObservation(
                    task_id=task.task_id,
                    chain_id=task.chain_id,
                    gate_id=task.gate_id,
                    outcome=ObservationOutcome.ENV_ERROR,
                    round_index=task.round_index,
                    error_message=err_msg,
                    evidences=(
                        Evidence(
                            source="verification-executor",
                            location=f"task:{task.task_id}",
                            summary=f"Unexpected worker exception: {err_msg}",
                        ),
                    ),
                    project_id=task.project_id,
                )
            if obs.runtime_artifacts.get("cancelled"):
                final_status = VerificationTaskStatus.CANCELLED
            elif obs.outcome == ObservationOutcome.ENV_ERROR:
                final_status = VerificationTaskStatus.FAILED
            else:
                final_status = VerificationTaskStatus.COMPLETED
            with self._lock:
                cur = self._jobs.get(job_id)
                reason = cur.cancelled_reason if cur is not None else ""
                if cur is not None and cur.status == VerificationTaskStatus.CANCELLED:
                    final_status = VerificationTaskStatus.CANCELLED
                self._jobs[job_id] = ProbeJob(
                    job_id=job_id,
                    task_id=task.task_id,
                    chain_id=task.chain_id,
                    gate_id=task.gate_id,
                    status=final_status,
                    observation=obs,
                    cancelled_reason=reason,
                )
            return obs

        with self._lock:
            self._evict_terminal_jobs_locked()
            self._jobs[job_id] = initial
            self._cancel_events[job_id] = cancel_event
            try:
                self._futures[job_id] = self._ensure_executor().submit(_worker)
            except Exception:
                self._jobs.pop(job_id, None)
                self._cancel_events.pop(job_id, None)
                raise
        return initial

    def poll(
        self,
        *,
        job_ids: Sequence[str] | None = None,
        chain_id: str | None = None,
        timeout: float = 0.0,
        only_completed: bool = False,
    ) -> list[ProbeJob]:
        """Return snapshots for matching probe jobs, optionally waiting up to ``timeout``s."""
        with self._lock:
            target_ids = list(job_ids) if job_ids is not None else list(self._jobs.keys())
            selected_ids = [
                jid
                for jid in target_ids
                if jid in self._jobs
                and (chain_id is None or self._jobs[jid].chain_id == chain_id)
            ]
            active_futures = [
                self._futures[jid]
                for jid in selected_ids
                if jid in self._futures and not self._futures[jid].done()
            ]

        if timeout > 0.0 and active_futures:
            wait(active_futures, timeout=timeout)

        terminal = {
            VerificationTaskStatus.COMPLETED,
            VerificationTaskStatus.CANCELLED,
            VerificationTaskStatus.FAILED,
        }
        with self._lock:
            results = [self._jobs[jid] for jid in selected_ids if jid in self._jobs]
            if only_completed:
                results = [
                    job
                    for job in results
                    if job.status in terminal
                    and (
                        job.job_id not in self._futures
                        or self._futures[job.job_id].done()
                    )
                ]
            return results

    def cancel_job(self, job_id: str, reason: str = "cancelled") -> bool:
        """Request cooperative cancellation of a single pending or running job."""
        with self._lock:
            job = self._jobs.get(job_id)
            if job is None:
                return False
            if job.status in {
                VerificationTaskStatus.COMPLETED,
                VerificationTaskStatus.CANCELLED,
                VerificationTaskStatus.FAILED,
            }:
                return False
            ev = self._cancel_events.get(job_id)
            if ev is not None:
                ev.set()
            fut = self._futures.get(job_id)
            cancelled_before_start = fut.cancel() if fut is not None else False
            self._jobs[job_id] = replace(
                job,
                status=VerificationTaskStatus.CANCELLED,
                cancelled_reason=reason,
            )
            if cancelled_before_start:
                _logger.debug("Cancelled queued probe job %s (%s)", job_id, reason)
            return True

    def cancel_chain(self, chain_id: str, reason: str = "chain_pruned") -> list[str]:
        """Cancel all pending or in-flight probe jobs belonging to ``chain_id``."""
        with self._lock:
            candidates = [
                jid for jid, job in self._jobs.items() if job.chain_id == chain_id
            ]
        return [jid for jid in candidates if self.cancel_job(jid, reason=reason)]

    def pending_count(self, chain_id: str | None = None) -> int:
        """Count jobs that are currently pending, running, or have an unfinished future."""
        active = {VerificationTaskStatus.PENDING, VerificationTaskStatus.RUNNING}
        with self._lock:
            count = 0
            for jid, job in self._jobs.items():
                if chain_id is not None and job.chain_id != chain_id:
                    continue
                fut = self._futures.get(jid)
                if job.status in active or (fut is not None and not fut.done()):
                    count += 1
            return count

    def shutdown(self, wait: bool = True) -> None:
        """Shut down the underlying worker pool (and owned sandbox when requested)."""
        with self._lock:
            executor = self._executor
            self._executor = None
            sandbox_to_close = self.sandbox if self._close_sandbox_on_shutdown else None
        if executor is not None:
            executor.shutdown(wait=wait, cancel_futures=not wait)
        if sandbox_to_close is not None:
            closer = getattr(sandbox_to_close, "close", None)
            if callable(closer):
                closer()

    def __enter__(self) -> AsyncProbeDispatcher:
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.shutdown(wait=True)


__all__ = [
    "AsyncProbeDispatcher",
    "ProbeJob",
]
