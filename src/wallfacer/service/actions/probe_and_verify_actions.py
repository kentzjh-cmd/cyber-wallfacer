"""Unified async sandbox probe actions and pipeline-store cache helpers."""

from __future__ import annotations

import uuid
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from wallfacer.deduction.engine import WallbreakerDeductionEngine
from wallfacer.graph import (
    GraphStore,
    SecurityGraph,
    default_graph_snapshot_path,
    load_graph_snapshot,
    save_graph_snapshot,
)
from wallfacer.guardrails import ToolInputError
from wallfacer.models import (
    AttackChain,
    ChainStatus,
    ControlGate,
    ControlLayer,
    Evidence,
    ExecutionObservation,
    ExploitHypothesis,
    GateVerdict,
    KillChainStage,
    ObservationOutcome,
    SandboxTier,
    VerificationLevel,
    VerificationTask,
    VerificationTaskStatus,
)
from wallfacer.sandbox import AsyncProbeDispatcher, ProbeJob, build_workspace_sandbox
from wallfacer.service.actions.contracts import ActionResult

CacheSignature = tuple[tuple[int, int] | None, tuple[int, int] | None]


def snapshot_signature(snap_path: Path | None) -> tuple[int, int] | None:
    if snap_path is None:
        return None
    try:
        stat = snap_path.stat()
    except OSError:
        return None
    return (stat.st_mtime_ns, stat.st_size)


def workspace_cache_signature(ws_dir: str | Path, snap_path: Path | None = None) -> CacheSignature:
    resolved_dir = Path(ws_dir).resolve()
    effective_snap = snap_path if snap_path is not None else default_graph_snapshot_path(resolved_dir)
    stateful_path = resolved_dir / "runs" / "mcp-stateful-findings.json"
    return (snapshot_signature(effective_snap), snapshot_signature(stateful_path))


def record_pipeline_store(
    holder: Any,
    ws_dir: str | Path,
    store: SecurityGraph,
    snap_path: Path | None = None,
) -> None:
    cache: dict[str, tuple[SecurityGraph, CacheSignature]] | None = getattr(holder, "_pipeline_stores", None)
    if cache is None:
        cache = {}
        holder._pipeline_stores = cache
    resolved_dir = Path(ws_dir).resolve()
    cache[str(resolved_dir)] = (store, workspace_cache_signature(resolved_dir, snap_path))


def invalidate_pipeline_store(holder: Any, ws_dir: str | Path) -> None:
    cache: dict[str, Any] | None = getattr(holder, "_pipeline_stores", None)
    if isinstance(cache, dict):
        cache.pop(str(Path(ws_dir).resolve()), None)
        cache.pop(str(ws_dir), None)


def get_fresh_pipeline_store(
    holder: Any,
    ws_dir: str | Path,
    project_id: str,
    snap_path: Path | None = None,
) -> SecurityGraph | None:
    cache: dict[str, tuple[SecurityGraph, CacheSignature]] = getattr(holder, "_pipeline_stores", None) or {}
    resolved_dir = Path(ws_dir).resolve()
    key = str(resolved_dir)
    cached_entry = cache.get(key)
    if cached_entry is None:
        return None
    cached_store, cached_sig = cached_entry
    if cached_sig == workspace_cache_signature(resolved_dir, snap_path) and cached_store.list_chains(project_id=project_id):
        return cached_store
    cache.pop(key, None)
    return None


def get_or_create_dispatcher(
    holder: Any,
    ws: Any,
    store: SecurityGraph,
    snap_path: Path | None = None,
) -> AsyncProbeDispatcher:
    cache: dict[str, AsyncProbeDispatcher] | None = getattr(holder, "_probe_dispatchers", None)
    if cache is None:
        cache = {}
        holder._probe_dispatchers = cache
    signatures: dict[str, tuple[int, int] | None] | None = getattr(holder, "_probe_dispatcher_snapshots", None)
    if signatures is None:
        signatures = {}
        holder._probe_dispatcher_snapshots = signatures
    key = str(ws.root_dir)
    effective_snap = snap_path if snap_path is not None else default_graph_snapshot_path(ws.root_dir)
    signature = snapshot_signature(effective_snap)
    dispatcher = cache.get(key)
    if dispatcher is None:
        dispatcher = AsyncProbeDispatcher(build_workspace_sandbox(store, ws), max_workers=4)
        cache[key] = dispatcher
        signatures[key] = signature
    elif signatures.get(key) != signature and dispatcher.pending_count() == 0:
        dispatcher.replace_sandbox(build_workspace_sandbox(store, ws))
        signatures[key] = signature
    return dispatcher


def load_workspace_graph_with_chains(
    holder: Any,
    arguments: Mapping[str, Any],
) -> tuple[Any, SecurityGraph, Path]:
    raw_ws = str(arguments.get("workspace") or "").strip()
    if not raw_ws:
        raise ToolInputError("workspace is required")
    ws_dir = holder._resolve_workspace_path(raw_ws)
    ws = holder._manager.load_workspace(str(ws_dir))
    snap_path = default_graph_snapshot_path(ws_dir)
    cached_store = get_fresh_pipeline_store(holder, ws_dir, ws.project_id, snap_path=snap_path)
    if cached_store is not None:
        return ws, cached_store, snap_path
    if snap_path.is_file():
        store = load_graph_snapshot(snap_path)
    else:
        store = SecurityGraph()
        holder._manager.sync_sources(ws, store=store, persist=False)
    if not store.list_chains(project_id=ws.project_id):
        for chain in WallbreakerDeductionEngine().deduce_all_sinks(store, project_id=ws.project_id):
            store.save_chain(chain)
    return ws, store, snap_path


def _parse_stage(raw: Any) -> KillChainStage:
    if isinstance(raw, KillChainStage):
        return raw
    text = str(raw or "").strip().lower()
    if not text:
        return KillChainStage.WAF_BYPASS
    try:
        return KillChainStage(text)
    except ValueError as exc:
        valid = ", ".join(s.value for s in KillChainStage)
        raise ToolInputError(f"Invalid stage {raw!r}; expected one of: {valid}") from exc


def _parse_hypothesis(raw: Any, fallback: ExploitHypothesis | None) -> ExploitHypothesis | None:
    if raw is None:
        return fallback
    if not isinstance(raw, dict):
        raise ToolInputError("hypothesis must be an object when provided")
    return ExploitHypothesis(
        vuln_type=str(raw.get("vuln_type") or (fallback.vuln_type if fallback else "SQLi")).strip(),
        vector=str(raw.get("vector") or (fallback.vector if fallback else "GET")).strip(),
        entry_point=str(raw.get("entry_point") or (fallback.entry_point if fallback else "/")).strip(),
        minimal_payload=str(
            raw.get("minimal_payload")
            if raw.get("minimal_payload") is not None
            else (fallback.minimal_payload if fallback else "")
        ),
        expected_indicator=str(
            raw.get("expected_indicator")
            or (fallback.expected_indicator if fallback else "sink_execution_canary")
        ).strip(),
    )


def _observation_to_verdict(obs: ExecutionObservation) -> GateVerdict | None:
    if obs.outcome == ObservationOutcome.TRIGGERED:
        return GateVerdict.BYPASSED
    if obs.outcome == ObservationOutcome.BLOCKED:
        return GateVerdict.BLOCKED
    return None


def _observation_verification_level(obs: ExecutionObservation) -> VerificationLevel:
    if obs.replay_result is not None and obs.replay_result.sandbox_tier == SandboxTier.RULE:
        return VerificationLevel.STATIC_ANALYSIS
    return VerificationLevel.SANDBOX_CONFIRMED


def apply_observation_to_store(
    store: GraphStore,
    project_id: str,
    obs: ExecutionObservation,
) -> AttackChain | None:
    """Persist a completed sandbox observation directly onto ``GraphStore`` with anti-downgrade guards."""
    verdict = _observation_to_verdict(obs)
    if verdict is None:
        return None
    chain = store.get_chain(obs.chain_id, project_id=project_id)
    if chain is None or chain.status == ChainStatus.CLOSED:
        return chain

    target_gate_id = obs.gate_id or "gate-p3-waf"
    new_level = _observation_verification_level(obs)
    evidences = list(obs.evidences) or [
        Evidence(
            source="async-probe-dispatcher",
            location=f"task:{obs.task_id}",
            summary=f"Sandbox probe outcome={obs.outcome.value}",
        )
    ]

    existing_idx = next((i for i, g in enumerate(chain.gates) if g.gate_id == target_gate_id), None)
    if existing_idx is not None:
        existing = chain.gates[existing_idx]
        if existing.verification_level == VerificationLevel.SANDBOX_CONFIRMED and new_level != VerificationLevel.SANDBOX_CONFIRMED:
            return chain
        if (
            existing.verification_level == VerificationLevel.SANDBOX_CONFIRMED
            and existing.verdict == GateVerdict.BYPASSED
            and verdict != GateVerdict.BYPASSED
        ):
            return chain
        chain.gates[existing_idx] = ControlGate(
            gate_id=existing.gate_id,
            layer=existing.layer,
            description=existing.description,
            verdict=verdict,
            evidences=[*existing.evidences, *evidences],
            stage=existing.stage,
            priority=existing.priority,
            node_id=existing.node_id,
            verification_level=new_level,
            confidence=1.0 if new_level == VerificationLevel.SANDBOX_CONFIRMED else existing.confidence,
            applicability=existing.applicability,
            detection_coverage=existing.detection_coverage,
            requires_all=existing.requires_all,
            epistemic_state=existing.epistemic_state,
            scope=existing.scope,
            freshness_degraded=existing.freshness_degraded,
        )
    else:
        chain.gates.append(
            ControlGate(
                gate_id=target_gate_id,
                layer=ControlLayer.WAF,
                description=f"Async sandbox probe verification ({target_gate_id})",
                verdict=verdict,
                evidences=evidences,
                stage=KillChainStage.WAF_BYPASS,
                verification_level=new_level,
                confidence=1.0 if new_level == VerificationLevel.SANDBOX_CONFIRMED else 0.85,
            )
        )

    chain.refresh_status()
    store.save_chain(chain)
    return chain


def serialize_probe_job(job: ProbeJob) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "job_id": job.job_id,
        "task_id": job.task_id,
        "chain_id": job.chain_id,
        "gate_id": job.gate_id,
        "status": job.status.value,
    }
    if job.cancelled_reason:
        payload["cancelled_reason"] = job.cancelled_reason
    if job.observation is not None:
        obs = job.observation
        payload["observation"] = {
            "outcome": obs.outcome.value,
            "round_index": obs.round_index,
            "error_message": obs.error_message,
            "runtime_artifacts": dict(obs.runtime_artifacts),
            "evidences": [
                {"source": e.source, "location": e.location, "summary": e.summary}
                for e in obs.evidences
            ],
        }
    return payload


def action_submit_sandbox_probe(
    store: GraphStore,
    project_id: str,
    dispatcher: AsyncProbeDispatcher,
    args: Mapping[str, Any],
) -> ActionResult:
    chain_id = str(args.get("chain_id") or "").strip()
    gate_id = str(args.get("gate_id") or "").strip()
    if not chain_id or not gate_id:
        raise ToolInputError("chain_id and gate_id are required")
    chain = store.get_chain(chain_id, project_id=project_id)
    if chain is None:
        raise ToolInputError(f"Chain '{chain_id}' not found in project '{project_id}'")

    stage = _parse_stage(args.get("stage"))
    hypothesis = _parse_hypothesis(args.get("hypothesis"), chain.exploit_hypothesis)
    raw_overrides = args.get("probe_overrides")
    if raw_overrides is not None and not isinstance(raw_overrides, dict):
        raise ToolInputError("probe_overrides must be an object when provided")
    task = VerificationTask(
        intent_id=f"probe-task-{uuid.uuid4().hex[:10]}",
        chain_id=chain.chain_id,
        gate_id=gate_id,
        stage=stage,
        hypothesis=hypothesis,
        rationale=str(args.get("rationale") or "").strip(),
        probe_overrides=dict(raw_overrides) if raw_overrides else {},
        project_id=project_id,
    )
    job = dispatcher.submit(chain, task)
    return ActionResult(
        data={
            "job_id": job.job_id,
            "task_id": job.task_id,
            "chain_id": job.chain_id,
            "gate_id": job.gate_id,
            "status": job.status.value,
            "pending_count": dispatcher.pending_count(),
        },
        state_hint={"top_frontier_chain": job.chain_id, "next_tool": "wallfacer_sandbox_probe"},
    )


def action_poll_sandbox_probes(
    store: GraphStore,
    project_id: str,
    dispatcher: AsyncProbeDispatcher,
    args: Mapping[str, Any],
    *,
    verified_sandbox_gates: dict[tuple[str, str], set[GateVerdict]] | None = None,
    delivered_terminal_ids: set[str] | None = None,
    snap_path: Path | None = None,
    cache_holder: Any = None,
    ws_root: Path | None = None,
) -> ActionResult:
    raw_ids = args.get("job_ids")
    if raw_ids is not None and not isinstance(raw_ids, list):
        raise ToolInputError("job_ids must be a list of strings when provided")
    job_ids = [str(item).strip() for item in raw_ids if str(item).strip()] if raw_ids else None
    chain_id = str(args.get("chain_id") or "").strip() or None
    try:
        timeout = max(0.0, min(30.0, float(args.get("timeout", 0.5))))
    except (TypeError, ValueError) as exc:
        raise ToolInputError("timeout must be a number") from exc
    only_completed = bool(args.get("only_completed", False))
    persist_to_graph = bool(args.get("persist_to_graph", False))
    include_delivered = bool(args.get("include_delivered", False))

    jobs = dispatcher.poll(
        job_ids=job_ids,
        chain_id=chain_id,
        timeout=timeout,
        only_completed=only_completed,
    )
    terminal_statuses = {
        VerificationTaskStatus.COMPLETED,
        VerificationTaskStatus.CANCELLED,
        VerificationTaskStatus.FAILED,
    }
    if delivered_terminal_ids is not None and job_ids is None and not include_delivered:
        jobs = [
            job
            for job in jobs
            if job.status not in terminal_statuses or job.job_id not in delivered_terminal_ids
        ]
    persisted_chains: list[str] = []
    for job in jobs:
        if delivered_terminal_ids is not None and job.status in terminal_statuses:
            delivered_terminal_ids.add(job.job_id)
        if job.status != VerificationTaskStatus.COMPLETED or job.observation is None:
            continue
        verdict = _observation_to_verdict(job.observation)
        if verdict is not None and verified_sandbox_gates is not None:
            key = (job.observation.chain_id, job.observation.gate_id or job.gate_id)
            verified_sandbox_gates.setdefault(key, set()).add(verdict)
        if persist_to_graph and verdict is not None:
            updated = apply_observation_to_store(store, project_id, job.observation)
            if updated is not None and updated.chain_id not in persisted_chains:
                persisted_chains.append(updated.chain_id)

    result: dict[str, Any] = {
        "jobs": [serialize_probe_job(job) for job in jobs],
        "pending_count": dispatcher.pending_count(chain_id=chain_id),
        "persisted_chains": persisted_chains,
    }
    if persisted_chains and snap_path is not None and isinstance(store, SecurityGraph):
        save_graph_snapshot(store, snap_path, project_id=project_id)
        if cache_holder is not None and ws_root is not None:
            signatures: dict[str, tuple[int, int] | None] | None = getattr(
                cache_holder, "_probe_dispatcher_snapshots", None
            )
            if isinstance(signatures, dict):
                signatures[str(ws_root)] = snapshot_signature(snap_path)
            pipeline_cache: dict[str, tuple[SecurityGraph, CacheSignature]] | None = getattr(
                cache_holder, "_pipeline_stores", None
            )
            resolved_key = str(Path(ws_root).resolve())
            if isinstance(pipeline_cache, dict) and resolved_key in pipeline_cache:
                pipeline_cache[resolved_key] = (store, workspace_cache_signature(ws_root, snap_path))
        result["snapshot_path"] = str(snap_path)
    return ActionResult(
        data=result,
        state_hint={
            "epistemic_status": "verified" if persisted_chains else "effective",
            "next_tool": "wallfacer_closure" if persisted_chains else "wallfacer_sandbox_probe",
        },
        mutated_graph=bool(persisted_chains),
    )


def action_cancel_chain_probes(
    dispatcher: AsyncProbeDispatcher,
    args: Mapping[str, Any],
) -> ActionResult:
    chain_id = str(args.get("chain_id") or "").strip()
    if not chain_id:
        raise ToolInputError("chain_id is required")
    reason = str(args.get("reason") or "gate_mitigated").strip() or "gate_mitigated"
    cancelled = dispatcher.cancel_chain(chain_id, reason=reason)
    return ActionResult(
        data={
            "chain_id": chain_id,
            "cancelled_job_ids": cancelled,
            "cancelled_count": len(cancelled),
            "reason": reason,
        },
        state_hint={"next_tool": "wallfacer_graph_query"},
    )


__all__ = [
    "CacheSignature",
    "action_cancel_chain_probes",
    "action_poll_sandbox_probes",
    "action_submit_sandbox_probe",
    "apply_observation_to_store",
    "get_fresh_pipeline_store",
    "get_or_create_dispatcher",
    "invalidate_pipeline_store",
    "load_workspace_graph_with_chains",
    "record_pipeline_store",
    "serialize_probe_job",
    "snapshot_signature",
    "workspace_cache_signature",
]
