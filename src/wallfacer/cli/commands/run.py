"""CLI handler for ``align``, ``audit``, ``deduce``, ``verify``, ``close``, and ``run``."""

from __future__ import annotations

import json
import os
import sys
import threading
from pathlib import Path
from typing import Any

from wallfacer.agentcore import AgentRunResult, LLMClient
from wallfacer.cli.commands.common import _build_llm_client, _build_sandbox, _build_store
from wallfacer.cli.render import (
    _render_audit_report,
    _render_recon_report,
    _render_report,
    _serialize_collaboration_report,
)
from wallfacer.deduction import (
    CollaborationReport,
    CrossLayerAuditBrief,
    WallbreakerAgentEngine,
    build_cross_layer_brief,
)
from wallfacer.deduction.context_brief import classify_auth_profile_tier
from wallfacer.deduction.frontier import build_frontier_choke_inputs
from wallfacer.graph import (
    GraphStore,
    SecurityGraph,
    default_graph_snapshot_path,
    load_graph_snapshot,
    save_graph_snapshot,
)
from wallfacer.graph.exploration import ExplorationGraph
from wallfacer.models import AttackChain, CollaborationBudget, NodeType, SecurityEdge
from wallfacer.sandbox import (
    AuthMatrixReport,
    SandboxHttpSession,
    VerificationSandbox,
    build_workspace_http_session,
    resolve_sandbox_backend,
    run_workspace_auth_matrix,
)
from wallfacer.service import (
    WorkspacePipelineService,
    merge_unique_edges,
    resolve_workspace_collaboration_roots,
)
from wallfacer.service.review_queue import (
    build_review_queue,
    invalidate_stale_reviews,
    resolve_workspace_review_roots,
)
from wallfacer.workspace import (
    LocalWorkspaceManager,
    RunCheckpointStore,
    RunProgressTracker,
    WorkspaceStatus,
    exploration_run_path,
    find_run_graph_snapshot,
    generate_run_id,
    load_run_checkpoint,
    save_run_audit,
)
from wallfacer.workspace.manager import load_env_local

_MAX_AUTO_AUTH_MATRIX_PATHS = 12


def _normalize_candidate_http_path(raw: Any) -> str:
    text = str(raw or "").strip()
    if not text or "://" in text:
        return ""
    if not text.startswith("/"):
        return ""
    cleaned = text.split("#", 1)[0].strip()
    if cleaned.endswith("/*"):
        cleaned = cleaned[:-1]
    return cleaned


def _collect_auth_matrix_paths(
    store: GraphStore,
    project_id: str,
    verification_options: dict[str, Any],
    review_queue: dict[str, Any],
    *,
    limit: int = _MAX_AUTO_AUTH_MATRIX_PATHS,
) -> list[str]:
    """Collect bounded candidate HTTP entry paths for automatic read-only auth-matrix probing."""
    paths: list[str] = []
    seen: set[str] = set()

    def _add(raw: Any) -> None:
        norm = _normalize_candidate_http_path(raw)
        if not norm or norm in seen:
            return
        seen.add(norm)
        paths.append(norm)

    matrix_cfg = verification_options.get("auth_matrix")
    if isinstance(matrix_cfg, dict):
        raw_cfg_paths = matrix_cfg.get("paths") or ()
        if isinstance(raw_cfg_paths, (list, tuple)):
            for p in raw_cfg_paths:
                _add(p)

    def _extract_from_node(node: Any) -> None:
        attrs = getattr(node, "attributes", None) or {}
        for key in ("path", "route", "entry_point", "prefix"):
            _add(attrs.get(key))
        name = str(getattr(node, "name", "") or "").strip()
        if name.startswith("/"):
            _add(name)
        nid = str(getattr(node, "node_id", "") or "").strip()
        if ":/" in nid:
            _add("/" + nid.split(":/", 1)[1])

    for item in review_queue.get("items") or ():
        if not isinstance(item, dict) or item.get("kind") != "public_entrypoint":
            continue
        nid = str(item.get("node_id") or "").strip()
        if nid:
            node = store.get_node(nid, project_id=project_id)
            if node is not None:
                _extract_from_node(node)

    for node in sorted(store.list_nodes(project_id=project_id), key=lambda n: n.node_id):
        if node.node_type in (NodeType.INGRESS_ROUTE, NodeType.NETWORK_ENTRY):
            _extract_from_node(node)
        elif node.node_type == NodeType.CODE_ENDPOINT:
            attrs = node.attributes or {}
            if (
                attrs.get("public")
                or attrs.get("internet_exposed")
                or attrs.get("exposed")
                or attrs.get("auth_required") is False
            ):
                _extract_from_node(node)

    # Prioritize concrete non-root routes before bare '/'.
    paths.sort(key=lambda p: (1 if p == "/" else 0, p))
    return paths[: max(1, int(limit))]


def _build_wallbreaker_stateful_context(
    ws: Any,
    store: GraphStore,
    *,
    receipt_dir: Path,
    tracker: RunProgressTracker | None = None,
    exploration: ExplorationGraph | None = None,
) -> tuple[SandboxHttpSession | None, CrossLayerAuditBrief]:
    """Build optional live SandboxHttpSession and bounded CrossLayerAuditBrief for Stage 3/4."""
    verification = getattr(ws, "verification", None)
    v_opts = dict(getattr(verification, "options", None) or {})
    has_live_target = bool(
        str(v_opts.get("waf_base_url") or "").strip()
        or str(v_opts.get("direct_base_url") or "").strip()
        or str(v_opts.get("target_base_url") or "").strip()
        or str(getattr(verification, "probe_profile", "") or "").strip()
    )
    http_session: SandboxHttpSession | None = None
    if has_live_target:
        try:
            http_session = build_workspace_http_session(ws, receipt_dir=receipt_dir)
        except (ValueError, OSError) as exc:
            if tracker is not None:
                tracker.record_event("deduce", f"SandboxHttpSession unavailable: {exc}")

    review_roots = resolve_workspace_review_roots(ws.root_dir, ws)
    review_queue = build_review_queue(
        ws.root_dir,
        store=store,
        roots=review_roots,
        project_id=ws.project_id,
        revalidate_anchors=False,
    )

    raw_profiles = v_opts.get("auth_profiles")
    auth_profiles: tuple[str, ...] = (
        tuple(str(k).strip() for k in raw_profiles if str(k).strip())
        if isinstance(raw_profiles, dict)
        else ()
    )

    auth_matrix: AuthMatrixReport | None = None
    if http_session is not None and auth_profiles:
        candidate_paths = _collect_auth_matrix_paths(
            store, ws.project_id, v_opts, review_queue
        )
        if candidate_paths:
            try:
                secrets = {**os.environ, **load_env_local(ws.root_dir)}
                auth_matrix = run_workspace_auth_matrix(
                    v_opts,
                    candidate_paths,
                    secrets,
                    base_url=http_session.direct_base_url or http_session.waf_base_url or None,
                    timeout=10.0,
                )
            except Exception as exc:  # noqa: BLE001
                if tracker is not None:
                    tracker.record_event(
                        "deduce",
                        f"Auth matrix precheck degraded gracefully: {exc}",
                    )

    exploration_hints = (
        [
            {
                "node_id": h.node_id,
                "title": h.title,
                "summary": h.summary,
                "attributes": dict(h.attributes),
            }
            for h in exploration.open_hints()
        ]
        if exploration is not None
        else ()
    )
    brief = build_cross_layer_brief(
        store,
        ws.project_id,
        review_queue=review_queue,
        auth_matrix=auth_matrix,
        auth_profiles=auth_profiles,
        exploration_hints=exploration_hints,
    )
    return http_session, brief


def _planned_stages(args: Any, *, has_llm: bool) -> list[str]:
    stages: list[str] = []
    if args.store == "memory" or args.command == "run":
        stages.append("sync")
    if args.command == "audit":
        stages.append("audit")
        return stages
    if args.store == "memory" or args.command in ("align", "run"):
        stages.append("align")
    if args.command == "align":
        return stages
    if args.command == "run" and getattr(args, "audit_code", False):
        stages.append("audit")
    if args.command in ("deduce", "run") or args.store == "memory":
        stages.append("deduce")
    if args.command == "verify" or (
        args.command == "run" and (getattr(args, "verify", False) or getattr(args, "close", False))
    ):
        stages.append("verify")
    if args.command == "close" or (args.command == "run" and getattr(args, "close", False)):
        stages.append("close")
    if args.command == "run" and (getattr(args, "recon_config", False) or has_llm) and "align" not in stages:
        stages.insert(1 if "sync" in stages else 0, "align")
    return stages


def handle_pipeline(manager: LocalWorkspaceManager, args: Any) -> int:
    """Execute ``align``, ``audit``, ``deduce``, ``verify``, ``close``, or ``run``."""
    ws = manager.load_workspace(args.workspace)
    llm_client: LLMClient | None = None
    if getattr(args, "use_llm", False):
        try:
            llm_client = _build_llm_client(ws.root_dir, ws.llm_pool)
        except ValueError as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 2

    try:
        store, should_close = _build_store(args.store, ws.root_dir)
    except RuntimeError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    record_run = not bool(getattr(args, "no_record_run", False))
    runs_dir = getattr(args, "runs_dir", None)
    tracker: RunProgressTracker | None = None
    if record_run:
        try:
            tracker = RunProgressTracker(
                ws.root_dir,
                project_id=ws.project_id,
                command=str(args.command),
                source="cli",
                runs_dir=runs_dir,
                enabled_stages=_planned_stages(args, has_llm=llm_client is not None),
            )
        except OSError:
            # Never fail a CLI command if the workspace runs directory is read-only.
            tracker = None

    # One run id is shared by the progress tracker, the audit bundle, the
    # exploration lineage and the HTTP receipts of this invocation.
    run_id = tracker.run_id if tracker is not None else generate_run_id()

    def _finalize_run(
        status: WorkspaceStatus,
        chains: list[AttackChain],
        agent_runs: dict[str, AgentRunResult],
        *,
        telemetry: dict[str, Any] | None = None,
        sandbox_backend: str | None = None,
        completion_reason: str | None = None,
        aligned_edges_count: int = 0,
        choke_points: list[Any] | None = None,
        composed_chains: list[Any] | None = None,
        nodes: list[Any] | None = None,
    ) -> None:
        should_save_bundle = bool(getattr(args, "save_run", False)) or tracker is not None
        if should_save_bundle:
            bundle_run_id = run_id
            try:
                save_run_audit(
                    ws.root_dir,
                    status=status,
                    chains=chains,
                    agent_runs=agent_runs,
                    run_id=bundle_run_id,
                    runs_dir=runs_dir,
                    telemetry=telemetry,
                    sandbox_backend=sandbox_backend,
                    completion_reason=completion_reason,
                    aligned_edges_count=aligned_edges_count,
                    choke_points=choke_points,
                    composed_chains=composed_chains,
                    nodes=nodes,
                )
                if exploration is not None:
                    service.persist_exploration(
                        ws,
                        exploration,
                        run_id=bundle_run_id,
                        runs_dir=runs_dir,
                    )
            except OSError:
                if getattr(args, "save_run", False):
                    raise
        if tracker is not None:
            tracker.complete(
                status,
                telemetry=telemetry,
                sandbox_backend=sandbox_backend,
            )

    try:
        service = WorkspacePipelineService(manager=manager)
        aligned_edges: list[SecurityEdge] = []
        agent_runs: dict[str, AgentRunResult] = {}
        active_sandbox_backend = ""
        created_sandboxes: list[VerificationSandbox] = []
        exploration: ExplorationGraph | None = None

        def _receipt_dir() -> Path:
            """Return the directory that holds the HTTP receipts of this run."""
            return exploration_run_path(
                ws.root_dir, run_id, runs_dir=runs_dir
            ).parent / "receipts"

        def _select_sandbox() -> VerificationSandbox:
            nonlocal active_sandbox_backend
            sb = _build_sandbox(
                store,
                ws,
                args.sandbox,
                allow_synthesis=getattr(args, "allow_synthesis", None),
                receipt_dir=_receipt_dir(),
            )
            created_sandboxes.append(sb)
            active_sandbox_backend = resolve_sandbox_backend(sb)
            return sb

        def _on_collab_progress(progress: dict[str, Any]) -> None:
            if tracker is None:
                return
            stage_key = "verify" if args.command == "verify" else "deduce"
            summary = str(
                progress.get("message")
                or progress.get("phase")
                or progress.get("status")
                or "Collaboration progress update"
            )
            tracker.record_event(stage_key, summary, progress=progress)

        collector_fingerprint = ""
        resume_run_id = str(getattr(args, "resume_run", "") or "")
        prior_checkpoint: dict[str, Any] | None = None
        prior_snap: Path | None = None
        if resume_run_id:
            prior_checkpoint = load_run_checkpoint(ws.root_dir, resume_run_id, runs_dir=runs_dir)
            prior_snap = find_run_graph_snapshot(ws.root_dir, resume_run_id, runs_dir=runs_dir)
        workspace_snap_path = (
            Path(runs_dir) / "graph_snapshot.json"
            if runs_dir is not None
            else default_graph_snapshot_path(ws.root_dir)
        )
        if args.store == "memory" or args.command == "run":
            if tracker is not None:
                tracker.start_stage("sync", f"Syncing {len(ws.sources)} source(s)")
            manager.sync_sources(ws, store=store, persist=False)
            collector_fingerprint = service.collector_state_fingerprint(ws, store)
            if (
                prior_snap is None
                and isinstance(store, SecurityGraph)
                and workspace_snap_path.is_file()
            ):
                load_graph_snapshot(
                    workspace_snap_path,
                    store=store,
                    project_id=ws.project_id,
                    agent_overlay_only=(runs_dir is None),
                )
                review_roots = resolve_workspace_review_roots(ws.root_dir, ws)
                invalidate_stale_reviews(store, review_roots, project_id=ws.project_id)
            if tracker is not None:
                sync_status = manager.get_status(ws, store=store)
                tracker.complete_stage(
                    "sync",
                    f"Synced {sync_status.node_count} nodes, {sync_status.edge_count} edges",
                )
        else:
            collector_fingerprint = service.collector_state_fingerprint(ws, store)

        exploration = service.create_exploration(ws, store)
        reusable_gate_keys: tuple[tuple[str, str], ...] = ()
        resume_has_changed_assets = False
        if resume_run_id:
            if prior_snap is not None and isinstance(store, SecurityGraph):
                load_graph_snapshot(prior_snap, store=store, project_id=ws.project_id)
                review_roots = resolve_workspace_review_roots(ws.root_dir, ws)
                stale_info = invalidate_stale_reviews(
                    store, review_roots, project_id=ws.project_id
                )
                if (
                    int(stale_info.get("reverted_node_count") or 0)
                    + int(stale_info.get("reverted_edge_count") or 0)
                ) > 0:
                    resume_has_changed_assets = True
            resume = service.resume_exploration(
                ws,
                store,
                run_id=resume_run_id,
                runs_dir=runs_dir,
            )
            exploration = resume.graph
            reusable_gate_keys = resume.reusable_gate_keys
            if getattr(resume, "changed_asset_ids", ()):
                resume_has_changed_assets = True
            resume_summary = resume.summary()
            prior_stages = sorted(
                str(k)
                for k in ((prior_checkpoint or {}).get("completed_stages") or {}).keys()
            )
            stage_note = (
                f", checkpointed stages={prior_stages}"
                if prior_stages
                else ""
            )
            print(
                f"Resumed exploration from run {resume_run_id}: "
                f"{len(resume_summary['reused_intents'])} reusable intent(s), "
                f"{len(resume_summary['invalidated_intents'])} invalidated intent(s), "
                f"{len(resume_summary['open_hints'])} open hint(s), "
                f"{len(resume_summary['reusable_gates'])} skipped gate(s){stage_note}.",
                file=sys.stderr,
            )

        checkpoint_store: RunCheckpointStore | None = None
        checkpoint_lock = threading.Lock()
        if record_run or bool(getattr(args, "save_run", False)):
            try:
                checkpoint_store = RunCheckpointStore(
                    ws.root_dir,
                    run_id=run_id,
                    project_id=ws.project_id,
                    runs_dir=runs_dir,
                    resumed_from_run_id=resume_run_id or None,
                    inherited=prior_checkpoint,
                    collector_fingerprint=collector_fingerprint,
                )
            except OSError:
                checkpoint_store = None

        def _flush_checkpoint(
            stage_name: str,
            *,
            batch_key: str | None = None,
            batch_fp: str | None = None,
            batch_err: str | None = None,
            stage_done: bool = False,
            stage_fp: str = "",
            detail: str = "",
            meta: dict[str, Any] | None = None,
        ) -> None:
            if checkpoint_store is None:
                return
            with checkpoint_lock:
                if isinstance(store, SecurityGraph):
                    try:
                        save_graph_snapshot(
                            store, checkpoint_store.graph_snapshot_path, project_id=ws.project_id
                        )
                    except OSError:
                        pass
                try:
                    service.persist_exploration(
                        ws, exploration, run_id=run_id, runs_dir=runs_dir
                    )
                except OSError:
                    pass
                try:
                    if batch_key is not None:
                        if batch_err is None and batch_fp:
                            checkpoint_store.mark_batch_completed(stage_name, batch_key, batch_fp)
                        elif batch_err is not None:
                            checkpoint_store.mark_batch_failed(stage_name, batch_key, batch_err)
                    if stage_done:
                        checkpoint_store.mark_stage_completed(
                            stage_name,
                            fingerprint=stage_fp,
                            detail=detail,
                            meta=meta,
                        )
                except OSError:
                    pass

        def _make_batch_checkpoint_cb(stage_name: str) -> Any:
            def _on_batch_complete(
                batch_key: str,
                batch_fp: str,
                _run_res: Any,
                err_msg: str | None,
            ) -> None:
                _flush_checkpoint(
                    stage_name,
                    batch_key=batch_key,
                    batch_fp=batch_fp,
                    batch_err=err_msg,
                )
                if tracker is not None:
                    if err_msg is None:
                        tracker.record_event(
                            stage_name,
                            f"Checkpointed completed batch {batch_key}",
                            progress={"batch": batch_key, "checkpointed": True},
                        )
                    else:
                        tracker.record_event(
                            stage_name,
                            f"Batch {batch_key} ended with error (partial graph saved): {err_msg[:160]}",
                            progress={"batch": batch_key, "checkpointed": False},
                        )

            return _on_batch_complete

        def _can_skip_stage(stage_name: str, expected_fp: str, *, require_llm: bool) -> bool:
            if not resume_run_id or checkpoint_store is None or resume_has_changed_assets:
                return False
            entry = checkpoint_store.stage_checkpoint(stage_name)
            if entry is None:
                return False
            if str(entry.get("fingerprint") or "") != expected_fp:
                return False
            if require_llm and not bool((entry.get("meta") or {}).get("used_llm")):
                return False
            return True

        def _make_step_progress(stage_key: str) -> Any:
            def _on_step(payload: dict[str, Any]) -> None:
                if tracker is None:
                    return
                if payload.get("skipped"):
                    batch_label = str(payload.get("batch") or stage_key)
                    reason = str(payload.get("reason") or "checkpoint_hit")
                    tracker.record_event(
                        stage_key,
                        f"Skipped batch {batch_label} ({reason})",
                        progress=payload,
                    )
                    return
                step = payload.get("step", 0)
                max_steps = payload.get("max_steps", 0)
                calls = payload.get("tool_calls_used", 0)
                tokens = payload.get("tokens_used", 0)
                tools = ",".join(str(t) for t in (payload.get("tools") or [])[:4]) or "none"
                raw_batch = str(payload.get("batch") or "").strip()
                batch_prefix = f"[{raw_batch.rsplit(':', 1)[-1]}] " if raw_batch else ""
                summary = f"{batch_prefix}Step {step}/{max_steps} | calls={calls} | tokens={tokens} | tools={tools}"
                tracker.record_event(stage_key, summary, progress=payload)

            return _on_step

        _on_audit_progress = _make_step_progress("audit")
        _on_recon_progress = _make_step_progress("recon")
        _on_deduce_progress = _make_step_progress("deduce")

        if args.command == "audit":
            if tracker is not None:
                tracker.start_stage("audit", "Running white-box code audit")
            audit_stage_fp = service.stage_input_fingerprint(
                ws,
                store,
                "audit",
                collector_fingerprint=collector_fingerprint,
                exploration=exploration,
            )
            audit_report, _ = service.audit_code(
                ws,
                store,
                llm_client=llm_client,
                target_files=args.target_files,
                pre_align=True,
                exploration=exploration,
                on_progress=_on_audit_progress if tracker is not None else None,
                completed_batch_fingerprints=(
                    checkpoint_store.completed_batch_fingerprints("audit")
                    if (checkpoint_store is not None and resume_run_id)
                    else None
                ),
                on_batch_complete=_make_batch_checkpoint_cb("audit"),
            )
            agent_runs.update(audit_report.agent_runs)
            if not audit_report.batch_errors:
                _flush_checkpoint(
                    "audit",
                    stage_done=True,
                    stage_fp=audit_stage_fp,
                    detail=f"Completed code audit ({len(audit_report.discovered_sink_ids)} sink(s))",
                    meta={
                        "used_llm": llm_client is not None,
                        "sinks": len(audit_report.discovered_sink_ids),
                        "skipped_batches": list(audit_report.skipped_batches),
                    },
                )
            else:
                if checkpoint_store is not None:
                    checkpoint_store.invalidate_stage("audit")
                _flush_checkpoint("audit")
            if tracker is not None:
                for batch_key, err in sorted(audit_report.batch_errors.items()):
                    tracker.record_event("audit", f"Batch error [{batch_key}]: {err}")
                detail = (
                    f"Completed code audit ({len(audit_report.agent_runs)} run(s), "
                    f"{len(audit_report.batch_errors)} batch error(s))"
                )
                tracker.complete_stage("audit", detail)
            status = manager.get_status(ws, store=store)
            _finalize_run(
                status,
                list(store.list_chains(project_id=ws.project_id)),
                agent_runs,
                completion_reason=(
                    f"batch_errors={len(audit_report.batch_errors)}"
                    if audit_report.batch_errors
                    else ""
                ),
            )
            print(_render_audit_report(status, audit_report, args.format))
            return 0

        if args.store == "memory" or args.command in ("align", "run"):
            if tracker is not None:
                tracker.start_stage("align", "Aligning cross-layer entities")
            aligned_edges = merge_unique_edges(
                [],
                service.aligner.align(
                    store, project_id=ws.project_id, bindings=ws.deployment_bindings
                ),
            )
            if tracker is not None and args.command != "align" and not (
                args.command == "run" and (getattr(args, "recon_config", False) or llm_client is not None)
            ):
                tracker.complete_stage("align", f"Aligned {len(aligned_edges)} cross-layer edge(s)")

        if args.command == "align":
            if tracker is not None:
                tracker.start_stage("recon", "Running ConfigReconAgent reconnaissance")
            recon_stage_fp = service.stage_input_fingerprint(
                ws,
                store,
                "recon",
                collector_fingerprint=collector_fingerprint,
                exploration=exploration,
            )
            recon_report, recon_edges = service.recon_config(
                ws,
                store,
                llm_client=llm_client,
                target_files=getattr(args, "target_files", ()),
                run_deterministic=False,
                fast_align=bool(llm_client is not None and getattr(args, "fast_align", False)),
                exploration=exploration,
                on_progress=_on_recon_progress if tracker is not None else None,
                completed_batch_fingerprints=(
                    checkpoint_store.completed_batch_fingerprints("recon")
                    if (checkpoint_store is not None and resume_run_id)
                    else None
                ),
                on_batch_complete=_make_batch_checkpoint_cb("recon"),
            )
            aligned_edges = merge_unique_edges(aligned_edges, recon_edges)
            agent_runs.update(recon_report.agent_runs)
            if not recon_report.batch_errors:
                _flush_checkpoint(
                    "recon",
                    stage_done=True,
                    stage_fp=recon_stage_fp,
                    detail=f"Config recon added {len(recon_edges)} edge(s)",
                    meta={
                        "used_llm": llm_client is not None,
                        "edges": len(recon_edges),
                        "skipped_batches": list(recon_report.skipped_batches),
                    },
                )
            else:
                if checkpoint_store is not None:
                    checkpoint_store.invalidate_stage("recon")
                _flush_checkpoint("recon")
            if tracker is not None:
                err_suffix = (
                    f", {len(recon_report.batch_errors)} batch error(s)"
                    if recon_report.batch_errors
                    else ""
                )
                tracker.complete_stage(
                    "recon",
                    f"Config recon added {len(recon_edges)} edge(s){err_suffix}",
                )
                tracker.complete_stage("align", f"Aligned {len(aligned_edges)} cross-layer edge(s)")

            status = manager.get_status(ws, store=store)
            _finalize_run(
                status,
                list(store.list_chains(project_id=ws.project_id)),
                agent_runs,
            )
            print(
                _render_recon_report(
                    status,
                    recon_report,
                    len(aligned_edges),
                    getattr(args, "format", "json"),
                )
            )
            return 0

        if args.command == "run" and (
            getattr(args, "recon_config", False) or llm_client is not None
        ):
            use_fast_align = (
                getattr(args, "fast_align", False)
                and llm_client is not None
                and not getattr(args, "recon_config", False)
            )
            recon_stage_fp = service.stage_input_fingerprint(
                ws,
                store,
                "recon",
                collector_fingerprint=collector_fingerprint,
                exploration=exploration,
            )
            if tracker is not None:
                tracker.start_stage("recon", "Running ConfigReconAgent reconnaissance")
            if _can_skip_stage("recon", recon_stage_fp, require_llm=llm_client is not None):
                _flush_checkpoint("recon")
                if tracker is not None:
                    tracker.record_event(
                        "recon",
                        f"Skipped recon stage (restored from checkpoint {resume_run_id})",
                    )
                    tracker.complete_stage(
                        "recon",
                        f"Resumed from checkpoint ({resume_run_id})",
                    )
                    tracker.complete_stage(
                        "align", f"Aligned {len(aligned_edges)} cross-layer edge(s)"
                    )
            else:
                recon_report, recon_edges = service.recon_config(
                    ws,
                    store,
                    llm_client=llm_client,
                    run_deterministic=False,
                    fast_align=bool(use_fast_align),
                    exploration=exploration,
                    on_progress=_on_recon_progress if tracker is not None else None,
                    completed_batch_fingerprints=(
                        checkpoint_store.completed_batch_fingerprints("recon")
                        if (checkpoint_store is not None and resume_run_id)
                        else None
                    ),
                    on_batch_complete=_make_batch_checkpoint_cb("recon"),
                )
                aligned_edges = merge_unique_edges(aligned_edges, recon_edges)
                agent_runs.update(recon_report.agent_runs)
                if not recon_report.batch_errors:
                    _flush_checkpoint(
                        "recon",
                        stage_done=True,
                        stage_fp=recon_stage_fp,
                        detail=f"Config recon added {len(recon_edges)} edge(s)",
                        meta={
                            "used_llm": llm_client is not None,
                            "edges": len(recon_edges),
                            "skipped_batches": list(recon_report.skipped_batches),
                        },
                    )
                else:
                    if checkpoint_store is not None:
                        checkpoint_store.invalidate_stage("recon")
                    _flush_checkpoint("recon")
                if tracker is not None:
                    skip_suffix = (
                        f" ({len(recon_report.skipped_batches)} batch(es) skipped from checkpoint)"
                        if recon_report.skipped_batches
                        else ""
                    )
                    err_suffix = (
                        f", {len(recon_report.batch_errors)} batch error(s)"
                        if recon_report.batch_errors
                        else ""
                    )
                    tracker.complete_stage(
                        "recon",
                        f"Config recon added {len(recon_edges)} edge(s){err_suffix}{skip_suffix}",
                    )
                    tracker.complete_stage(
                        "align", f"Aligned {len(aligned_edges)} cross-layer edge(s)"
                    )

        if args.command == "run" and getattr(args, "audit_code", False):
            audit_stage_fp = service.stage_input_fingerprint(
                ws,
                store,
                "audit",
                collector_fingerprint=collector_fingerprint,
                exploration=exploration,
            )
            if tracker is not None:
                tracker.start_stage("audit", "Running white-box code audit")
            if _can_skip_stage("audit", audit_stage_fp, require_llm=llm_client is not None):
                _flush_checkpoint("audit")
                if tracker is not None:
                    tracker.record_event(
                        "audit",
                        f"Skipped code audit stage (restored from checkpoint {resume_run_id})",
                    )
                    tracker.complete_stage(
                        "audit",
                        f"Resumed from checkpoint ({resume_run_id})",
                    )
            else:
                audit_report, audit_edges = service.audit_code(
                    ws,
                    store,
                    llm_client=llm_client,
                    pre_align=False,
                    exploration=exploration,
                    on_progress=_on_audit_progress if tracker is not None else None,
                    completed_batch_fingerprints=(
                        checkpoint_store.completed_batch_fingerprints("audit")
                        if (checkpoint_store is not None and resume_run_id)
                        else None
                    ),
                    on_batch_complete=_make_batch_checkpoint_cb("audit"),
                )
                before_edges = len(aligned_edges)
                aligned_edges = merge_unique_edges(aligned_edges, audit_edges)
                added_edges = len(aligned_edges) - before_edges
                agent_runs.update(audit_report.agent_runs)
                if not audit_report.batch_errors:
                    _flush_checkpoint(
                        "audit",
                        stage_done=True,
                        stage_fp=audit_stage_fp,
                        detail=(
                            f"Code audit found {len(audit_report.discovered_sink_ids)} sink(s), "
                            f"added {added_edges} edge(s)"
                        ),
                        meta={
                            "used_llm": llm_client is not None,
                            "sinks": len(audit_report.discovered_sink_ids),
                            "skipped_batches": list(audit_report.skipped_batches),
                        },
                    )
                else:
                    if checkpoint_store is not None:
                        checkpoint_store.invalidate_stage("audit")
                    _flush_checkpoint("audit")
                if tracker is not None:
                    skip_suffix = (
                        f" ({len(audit_report.skipped_batches)} batch(es) skipped from checkpoint)"
                        if audit_report.skipped_batches
                        else ""
                    )
                    err_suffix = (
                        f", {len(audit_report.batch_errors)} batch error(s)"
                        if audit_report.batch_errors
                        else ""
                    )
                    tracker.complete_stage(
                        "audit",
                        f"Code audit found {len(audit_report.discovered_sink_ids)} sink(s), "
                        f"added {added_edges} edge(s){err_suffix}{skip_suffix}",
                    )

        target_arg = getattr(args, "target", None)
        assume_breach_arg = getattr(args, "assume_breach", None)
        include_crown_jewels_arg = bool(getattr(args, "include_crown_jewels", False))
        include_cves_arg = bool(getattr(args, "include_cves", False))
        min_cve_severity_arg = str(getattr(args, "min_cve_severity", "HIGH") or "HIGH")
        use_collaborate = bool(getattr(args, "collaborate", False))
        # Legacy dual-agent blackboard collaboration is strictly opt-in via --collaborate;
        # standard `--use-llm` runs stay on the persistent SecurityGraph main path.
        use_unified_stage3 = use_collaborate
        collab_report: CollaborationReport | None = None
        agent_completion_reason: str | None = None
        collab_budget = CollaborationBudget(
            max_rounds_per_gate=max(1, int(getattr(args, "max_rounds", 3))),
            max_concurrent_verifications=max(1, int(getattr(args, "max_concurrency", 4))),
        )

        if args.command in ("deduce", "run") or args.store == "memory":
            if tracker is not None:
                tracker.start_stage("deduce", "Running P1->P2->P3 reverse deduction")
            if use_unified_stage3 and args.command in ("deduce", "run"):
                seed_chains = (
                    service.deduce(
                        ws,
                        store,
                        target_node_id=target_arg,
                        assume_breach_node_id=assume_breach_arg,
                        include_crown_jewels=include_crown_jewels_arg,
                        include_cves=include_cves_arg,
                        min_cve_severity=min_cve_severity_arg,
                    )
                    if (assume_breach_arg or include_crown_jewels_arg or include_cves_arg)
                    else None
                )
                collab_report = service.collaborate(
                    ws,
                    store,
                    sandbox=_select_sandbox(),
                    target_node_id=None if seed_chains is not None else target_arg,
                    initial_chains=seed_chains,
                    llm_client=llm_client,
                    budget=collab_budget,
                    auto_close=(args.command == "run" and bool(getattr(args, "close", False))),
                    on_progress=_on_collab_progress,
                    exploration=exploration,
                    reusable_gate_keys=reusable_gate_keys,
                )
                chains = list(collab_report.chains)
                agent_runs.update(collab_report.agent_runs)
            elif llm_client is not None and args.command in ("deduce", "run"):
                # Default --use-llm path: deterministic seeds plus the single-agent
                # WallbreakerAgentEngine (AgentHarness + AsyncProbeDispatcher +
                # optional stateful multi-role SandboxHttpSession & CrossLayerAuditBrief).
                seed_chains = service.deduce(
                    ws,
                    store,
                    target_node_id=target_arg,
                    assume_breach_node_id=assume_breach_arg,
                    include_crown_jewels=include_crown_jewels_arg,
                    include_cves=include_cves_arg,
                    min_cve_severity=min_cve_severity_arg,
                )
                deduce_stage_fp = service.stage_input_fingerprint(
                    ws,
                    store,
                    "deduce",
                    collector_fingerprint=collector_fingerprint,
                    exploration=exploration,
                )
                if _can_skip_stage("deduce", deduce_stage_fp, require_llm=True):
                    chains = list(seed_chains)
                    _flush_checkpoint("deduce")
                    if tracker is not None:
                        tracker.record_event(
                            "deduce",
                            f"Skipped Wallbreaker LLM deduce (restored from checkpoint {resume_run_id})",
                        )
                else:
                    http_session, cross_layer_brief = _build_wallbreaker_stateful_context(
                        ws,
                        store,
                        receipt_dir=_receipt_dir(),
                        tracker=tracker,
                        exploration=exploration,
                    )
                    before_node_ids = (
                        {n.node_id for n in store.list_nodes(project_id=ws.project_id)}
                        if isinstance(store, SecurityGraph)
                        else set()
                    )
                    before_edge_count = (
                        len(store.list_edges(project_id=ws.project_id))
                        if isinstance(store, SecurityGraph)
                        else 0
                    )
                    agent_engine = WallbreakerAgentEngine(
                        llm_client=llm_client,
                        sandbox=_select_sandbox(),
                        workspace_root=ws.root_dir,
                        allowed_roots=resolve_workspace_collaboration_roots(ws),
                        collaboration_budget=collab_budget,
                        exploration=exploration,
                        http_session=http_session,
                        cross_layer_brief=cross_layer_brief,
                    )
                    agent_report = agent_engine.deduce_with_report(
                        store,
                        project_id=ws.project_id,
                        initial_chains=seed_chains,
                        on_progress=_on_deduce_progress if tracker is not None else None,
                    )
                    if record_run and isinstance(store, SecurityGraph):
                        after_node_ids = {
                            n.node_id for n in store.list_nodes(project_id=ws.project_id)
                        }
                        after_edge_count = len(store.list_edges(project_id=ws.project_id))
                        if after_node_ids != before_node_ids or after_edge_count != before_edge_count:
                            try:
                                save_graph_snapshot(
                                    store, workspace_snap_path, project_id=ws.project_id
                                )
                            except OSError:
                                pass
                    chains = list(agent_report.chains)
                    agent_runs.update(agent_report.agent_runs)
                    if agent_report.budget_exhausted_reason:
                        agent_completion_reason = agent_report.budget_exhausted_reason
                    elif agent_report.errors:
                        agent_completion_reason = "; ".join(agent_report.errors)
                    if not agent_report.errors and not agent_report.budget_exhausted_reason:
                        _flush_checkpoint(
                            "deduce",
                            stage_done=True,
                            stage_fp=deduce_stage_fp,
                            detail=f"Deduced {len(chains)} attack chain(s)",
                            meta={"used_llm": True, "chains": len(chains)},
                        )
                    else:
                        if checkpoint_store is not None:
                            checkpoint_store.invalidate_stage("deduce")
                        _flush_checkpoint("deduce")
                    if tracker is not None:
                        if agent_report.budget_exhausted_reason:
                            tracker.record_event(
                                "deduce",
                                f"Wallbreaker agent truncated: {agent_report.budget_exhausted_reason}",
                            )
                        for err in agent_report.errors:
                            tracker.record_event("deduce", f"Wallbreaker agent error: {err}")
            else:
                chains = service.deduce(
                    ws,
                    store,
                    target_node_id=target_arg,
                    assume_breach_node_id=assume_breach_arg,
                    include_crown_jewels=include_crown_jewels_arg,
                    include_cves=include_cves_arg,
                    min_cve_severity=min_cve_severity_arg,
                )
            if tracker is not None:
                tracker.complete_stage("deduce", f"Deduced {len(chains)} attack chain(s)")
        else:
            chains = store.list_chains(project_id=ws.project_id)

        service.record_chain_lineage(ws, store, exploration, chains)

        if args.command == "verify":
            if tracker is not None:
                tracker.start_stage("verify", "Verifying attack chains in isolated sandbox")
            if use_collaborate:
                selected_chains = [
                    c for c in chains if args.chain is None or c.chain_id == args.chain
                ]
                collab_report = service.collaborate(
                    ws,
                    store,
                    sandbox=_select_sandbox(),
                    initial_chains=selected_chains,
                    llm_client=llm_client,
                    budget=collab_budget,
                    include_mitigated=bool(args.chain),
                    on_progress=_on_collab_progress,
                    exploration=exploration,
                    reusable_gate_keys=reusable_gate_keys,
                )
                chains = list(collab_report.chains)
                agent_runs.update(collab_report.agent_runs)
            else:
                chains, _ = service.verify_chains(
                    ws,
                    store,
                    chains,
                    chain_id=args.chain,
                    sandbox=_select_sandbox(),
                    skip_mitigated=False,
                    skip_sandbox_confirmed=True,
                    raise_if_missing=bool(args.chain),
                    exploration=exploration,
                    skip_gate_keys=reusable_gate_keys,
                )
            if tracker is not None:
                tracker.complete_stage(
                    "verify",
                    f"Verified {len(chains)} chain(s) via {active_sandbox_backend or 'sandbox'}",
                )
        elif args.command == "close":
            active_sandbox = _select_sandbox() if args.apply_sandbox else None
            if args.apply_sandbox and active_sandbox is not None:
                if tracker is not None:
                    tracker.start_stage("verify", "Verifying target chain before closure")
                service.verify_chains(
                    ws,
                    store,
                    chains,
                    chain_id=args.chain,
                    sandbox=active_sandbox,
                    skip_mitigated=False,
                    skip_sandbox_confirmed=True,
                    raise_if_missing=bool(args.chain),
                    exploration=exploration,
                    skip_gate_keys=reusable_gate_keys,
                )
                if tracker is not None:
                    tracker.complete_stage("verify", "Pre-closure sandbox check complete")
            if tracker is not None:
                tracker.start_stage("close", "Planning remediations and proof-of-closure")
            chains, _ = service.close_chains(
                ws,
                store,
                chains,
                chain_id=args.chain,
                apply_sandbox=args.apply_sandbox,
                sandbox=active_sandbox,
                only_exploitable=True,
                raise_if_missing=bool(args.chain),
            )
            if tracker is not None:
                closed_count = sum(1 for c in chains if c.status.value == "closed")
                tracker.complete_stage("close", f"Closed {closed_count}/{len(chains)} chain(s)")
        elif args.command == "run":
            # Deterministic verification/closure always runs for `run --verify/--close`,
            # including LLM and collaboration modes: the collaboration phase only
            # contributes gate evidence, while this stage guarantees that every
            # unverified gate is replayed with the chain's canonical exploit
            # payload and that closure is proven inside the sandbox.
            if args.verify or args.close:
                if tracker is not None:
                    tracker.start_stage("verify", "Verifying attack chains in isolated sandbox")
                run_sandbox = _select_sandbox()
                chains, _ = service.verify_chains(
                    ws,
                    store,
                    chains,
                    sandbox=run_sandbox,
                    skip_mitigated=False,
                    skip_sandbox_confirmed=True,
                    include_closed=True,
                    exploration=exploration,
                    skip_gate_keys=reusable_gate_keys,
                )
                if tracker is not None:
                    tracker.complete_stage(
                        "verify",
                        f"Verified {len(chains)} chain(s) via {active_sandbox_backend or 'sandbox'}",
                    )
                if args.close:
                    if tracker is not None:
                        tracker.start_stage("close", "Applying minimal-cost remediation & proof")
                    chains, _ = service.close_chains(
                        ws,
                        store,
                        chains,
                        apply_sandbox=True,
                        sandbox=run_sandbox,
                        only_exploitable=True,
                    )
                    if tracker is not None:
                        closed_count = sum(1 for c in chains if c.status.value == "closed")
                        tracker.complete_stage(
                            "close", f"Closed {closed_count}/{len(chains)} chain(s)"
                        )

        status = manager.get_status(ws, store=store)
        telemetry_payload = (
            _serialize_collaboration_report(collab_report)["telemetry"]
            if collab_report is not None
            else None
        )
        raw_auth_profiles = ws.verification.options.get("auth_profiles")
        available_profiles: list[str] = []
        profile_tiers: dict[str, str] = {}
        if isinstance(raw_auth_profiles, dict):
            for pname, pcfg in raw_auth_profiles.items():
                available_profiles.append(str(pname))
                tier, _is_oracle = classify_auth_profile_tier(
                    str(pname), pcfg if isinstance(pcfg, dict) else None
                )
                profile_tiers[str(pname)] = tier
        frontier_scores, frontier_tags = build_frontier_choke_inputs(
            chains,
            store,
            project_id=ws.project_id,
            available_auth_profiles=available_profiles,
            auth_profile_tiers=profile_tiers or None,
        )
        choke_points = service.planner.plan_choke_points(
            chains,
            store=store,
            frontier_scores=frontier_scores,
            frontier_tags=frontier_tags,
        )
        composed_chains = service.compose_chains(chains)
        graph_nodes = store.list_nodes(project_id=ws.project_id)
        if record_run and runs_dir is None and isinstance(store, SecurityGraph):
            try:
                save_graph_snapshot(store, workspace_snap_path, project_id=ws.project_id)
            except OSError:
                pass
        _finalize_run(
            status,
            chains,
            agent_runs,
            telemetry=telemetry_payload,
            sandbox_backend=active_sandbox_backend or None,
            completion_reason=(
                collab_report.completion_reason
                if collab_report is not None
                else agent_completion_reason
            ),
            aligned_edges_count=len(aligned_edges),
            choke_points=choke_points,
            composed_chains=composed_chains,
            nodes=graph_nodes,
        )
        print(
            _render_report(
                status,
                chains,
                args.format,
                aligned_edges_count=len(aligned_edges),
                collaboration_report=collab_report,
                choke_points=choke_points,
                nodes=graph_nodes,
            )
        )
        return 0
    except SystemExit as exc:
        if tracker is not None and exc.code not in (None, 0):
            tracker.fail(f"Aborted with exit code {exc.code}")
        raise
    except Exception as exc:
        if tracker is not None:
            tracker.fail(str(exc))
        raise
    finally:
        for sb in created_sandboxes:
            sb_close = getattr(sb, "close", None)
            if callable(sb_close):
                sb_close()
        close_fn = getattr(store, "close", None)
        if should_close and callable(close_fn):
            close_fn()


def handle_auth_matrix(manager: LocalWorkspaceManager, args: Any) -> int:
    """Execute a read-only multi-role HTTP access matrix against an isolated workspace target."""
    ws = manager.load_workspace(args.workspace)
    secrets = {**os.environ, **load_env_local(ws.root_dir)}
    verification_options = dict(ws.verification.options or {})
    report = run_workspace_auth_matrix(
        verification_options,
        list(args.paths or []),
        secrets,
        base_url=args.base_url or None,
        timeout=float(args.timeout),
        allow_remote=bool(args.allow_remote),
    )
    if args.format == "text":
        lines = [
            f"Auth Matrix Target: {report.base_url}",
            f"Role logins: {report.role_login_status}",
            f"Anonymous exposures: {list(report.anon_exposures)}",
        ]
        for row in report.results:
            marker_suffix = f" ({row.matched_marker})" if row.matched_marker else ""
            lines.append(
                f"  [{row.role}] {row.path} -> HTTP {row.status} {row.verdict}{marker_suffix}"
            )
        print("\n".join(lines))
    else:
        print(json.dumps(report.to_dict(), indent=2, ensure_ascii=False))
    return 0


__all__ = ["handle_auth_matrix", "handle_pipeline"]
