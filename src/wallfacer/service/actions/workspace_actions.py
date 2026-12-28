"""Unified workspace onboarding, readiness, gaps, coverage, and review-queue actions."""

from __future__ import annotations

import logging
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any

from wallfacer.graph import (
    SecurityGraph,
    default_graph_snapshot_path,
    load_graph_snapshot,
    save_graph_snapshot,
)
from wallfacer.service.actions.contracts import ActionResult
from wallfacer.service.actions.stateful_store import (
    asset_coverage_summary,
    list_exploration_runs,
    overlay_stateful_findings,
)
from wallfacer.service.gaps import analyze_workspace_gaps
from wallfacer.service.onboarding import (
    check_workspace_readiness,
    configure_workspace_source,
    init_guided_workspace,
)
from wallfacer.service.pipeline import WorkspacePipelineService
from wallfacer.service.review_queue import build_review_queue, resolve_workspace_review_roots
from wallfacer.workspace import discover_workspace, validate_workspace_manifest

LOGGER = logging.getLogger(__name__)


def action_workspace_status(manager: Any, ws_dir: Path) -> ActionResult:
    validation = validate_workspace_manifest(ws_dir)
    ws = manager.load_workspace(str(ws_dir))
    statuses = manager.check_sources(ws, persist=False)
    return ActionResult(
        data={
            "project_id": ws.project_id,
            "name": ws.name,
            "root_dir": ws.root_dir,
            "disabled_layers": [layer.value for layer in ws.disabled_layers],
            "required_env_keys": manager.collect_required_env_keys(ws),
            "manifest_validation": validation.to_dict(),
            "sources": [
                {
                    "source_id": s.source_id,
                    "layer": s.layer.value,
                    "provider": s.provider,
                    "mode": s.mode.value,
                    "status": statuses.get(s.source_id, s.status).value,
                    "location": s.location,
                }
                for s in ws.sources
            ],
        },
        state_hint={"next_tool": "wallfacer_orient"},
    )


def action_init_workspace(manager: Any, target_dir: Path, arguments: Mapping[str, Any]) -> ActionResult:
    raw_repos = arguments.get("repo_paths")
    raw_disabled = arguments.get("disabled_layers")
    raw_auth_hdrs = arguments.get("auth_headers_env")
    raw_auth_profiles = arguments.get("auth_profiles")
    data = init_guided_workspace(
        manager,
        target_dir,
        project_id=str(arguments.get("project_id") or ""),
        name=str(arguments.get("name") or ""),
        repo_paths=list(raw_repos) if isinstance(raw_repos, list) else None,
        disabled_layers=list(raw_disabled) if isinstance(raw_disabled, list) else None,
        sandbox=str(arguments.get("sandbox") or ""),
        waf_url=str(arguments.get("waf_url") or ""),
        target_url=str(arguments.get("target_url") or ""),
        waf_host_header=str(arguments.get("waf_host_header") or ""),
        edr_url=str(arguments.get("edr_url") or ""),
        edr_indexer_url=str(arguments.get("edr_indexer_url") or ""),
        auth_headers_env=dict(raw_auth_hdrs) if isinstance(raw_auth_hdrs, dict) else None,
        auth_profiles=dict(raw_auth_profiles) if isinstance(raw_auth_profiles, dict) else None,
        overwrite=bool(arguments.get("overwrite", False)),
    )
    return ActionResult(data=data, state_hint={"next_tool": "wallfacer_orient"})


def action_configure_source(
    manager: Any,
    ws_dir: Path,
    arguments: Mapping[str, Any],
    *,
    pull_fn: Callable[..., Any] | None = None,
) -> ActionResult:
    raw_keys = arguments.get("secret_env_keys")
    raw_opts = arguments.get("options")
    data = configure_workspace_source(
        manager,
        ws_dir,
        action=str(arguments.get("action") or "upsert"),
        source_id=str(arguments.get("source_id") or ""),
        layer=str(arguments.get("layer") or ""),
        provider=str(arguments.get("provider") or ""),
        location=str(arguments.get("location") or ""),
        mode=str(arguments.get("mode") or "offline_snapshot"),
        secret_env_keys=list(raw_keys) if isinstance(raw_keys, list) else None,
        options=dict(raw_opts) if isinstance(raw_opts, dict) else None,
        pull=bool(arguments.get("pull", False)),
        pull_fn=pull_fn,
    )
    return ActionResult(data=data, state_hint={"next_tool": "wallfacer_orient"})


def action_check_readiness(
    manager: Any,
    ws_dir: Path,
    arguments: Mapping[str, Any],
    *,
    redactor: Any = None,
) -> ActionResult:
    data = check_workspace_readiness(
        manager,
        ws_dir,
        store_mode=str(arguments.get("store") or "memory"),
        check_sources=bool(arguments.get("check_sources", True)),
        test_auth_profiles=bool(arguments.get("test_auth_profiles", False)),
        redactor=redactor,
    )
    return ActionResult(data=data, state_hint={"next_tool": "wallfacer_orient"})


def action_discover_workspace(target_dir: Path, arguments: Mapping[str, Any]) -> ActionResult:
    ws = discover_workspace(
        target_dir,
        project_id=str(arguments.get("project_id") or ""),
        name=str(arguments.get("name") or ""),
    )
    return ActionResult(
        data={
            "dry_run": True,
            "project_id": ws.project_id,
            "name": ws.name,
            "sandbox": ws.verification.sandbox,
            "crown_jewel_candidates": list(ws.crown_jewel_candidates),
            "sources": [
                {
                    "source_id": s.source_id,
                    "layer": s.layer.value,
                    "provider": s.provider,
                    "location": s.location,
                    "mode": s.mode.value,
                }
                for s in ws.sources
            ],
        },
        state_hint={"next_tool": "wallfacer_workspace"},
    )


def action_list_gaps(manager: Any, ws_dir: Path, arguments: Mapping[str, Any]) -> ActionResult:
    ws = manager.load_workspace(str(ws_dir))
    store = SecurityGraph()
    overlay_stateful_findings(ws, store)
    chains = None
    if bool(arguments.get("sync", True)):
        service = WorkspacePipelineService(manager)
        service.sync_and_align(ws, store)
        chains = service.deduce(ws, store)
    data = analyze_workspace_gaps(manager, store, ws, chains=chains)
    return ActionResult(data=data, state_hint={"next_tool": "wallfacer_graph_query"})


def action_get_coverage(manager: Any, ws_dir: Path, arguments: Mapping[str, Any]) -> ActionResult:
    ws = manager.load_workspace(str(ws_dir))
    store = SecurityGraph()
    service = WorkspacePipelineService(manager)
    overlay_stateful_findings(ws, store)
    status, _aligned = service.sync_and_align(ws, store)
    run_id = str(arguments.get("run_id") or "").strip() or None
    available_runs = list_exploration_runs(ws.root_dir)

    if run_id is not None:
        resume = service.resume_exploration(ws, store, run_id=run_id)
        return ActionResult(
            data={
                "project_id": ws.project_id,
                "run_id": run_id,
                "coverage": asset_coverage_summary(store, ws.project_id, resume.graph),
                "resume": resume.summary(),
                "unaligned_node_count": len(status.unaligned_node_ids),
                "available_exploration_runs": available_runs,
            },
            state_hint={"next_tool": "wallfacer_graph_query"},
        )

    assume_breach_node_id = str(arguments.get("assume_breach_node_id") or "").strip() or None
    include_crown_jewels = bool(arguments.get("include_crown_jewels", False))
    exploration = service.create_exploration(ws, store)
    chains = service.deduce(
        ws, store, assume_breach_node_id=assume_breach_node_id, include_crown_jewels=include_crown_jewels
    )
    service.record_chain_lineage(ws, store, exploration, chains)
    return ActionResult(
        data={
            "project_id": ws.project_id,
            "chain_count": len(chains),
            "coverage": asset_coverage_summary(store, ws.project_id, exploration),
            "unaligned_node_count": len(status.unaligned_node_ids),
            "available_exploration_runs": available_runs,
        },
        state_hint={"next_tool": "wallfacer_graph_query"},
    )


def action_get_review_queue(
    manager: Any,
    ws_dir: Path,
    arguments: Mapping[str, Any],
) -> ActionResult:
    include_source_roots = bool(arguments.get("include_source_roots", True))
    ws = None
    project_id = "default"
    try:
        ws = manager.load_workspace(str(ws_dir))
        project_id = ws.project_id
    except Exception as exc:
        LOGGER.debug("Falling back to default workspace context for %s: %s", ws_dir, exc)

    roots = (
        [ws_dir.resolve()]
        if not include_source_roots or ws is None
        else resolve_workspace_review_roots(ws_dir, ws)
    )
    snap_path = default_graph_snapshot_path(ws_dir)
    store = load_graph_snapshot(snap_path, project_id=project_id)
    queue = build_review_queue(
        ws_dir, store=store, roots=roots, project_id=project_id, revalidate_anchors=True
    )
    stale = queue.get("stale_reversions") or {}
    mutated = bool(stale.get("reverted_node_count") or stale.get("reverted_edge_count"))
    if mutated:
        save_graph_snapshot(store, snap_path, project_id=project_id)
    pending = int(queue.get("pending_count") or queue.get("total_unreviewed") or 0)
    return ActionResult(
        data=queue,
        state_hint={
            "pending_review_count": pending,
            "next_tool": "wallfacer_verify_anchor" if pending > 0 else "wallfacer_graph_query",
        },
        mutated_graph=mutated,
    )


__all__ = [
    "action_check_readiness",
    "action_configure_source",
    "action_discover_workspace",
    "action_get_coverage",
    "action_get_review_queue",
    "action_init_workspace",
    "action_list_gaps",
    "action_workspace_status",
]
