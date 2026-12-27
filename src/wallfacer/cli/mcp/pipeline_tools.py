"""Pipeline, Choke-Point, and N6 Priority Frontier MCP tools."""

from __future__ import annotations

from typing import Any

from wallfacer.agentcore import enforce_verdict_evidence
from wallfacer.cli.mcp.protocol import resolve_build_workspace_sandbox
from wallfacer.deduction.context_brief import classify_auth_profile_tier
from wallfacer.deduction.frontier import (
    build_frontier_choke_inputs,
    derive_frontier_feedback,
    rank_frontier_chains,
)
from wallfacer.graph import (
    SecurityGraph,
    default_graph_snapshot_path,
    save_graph_snapshot,
)
from wallfacer.models import ChainStatus, Evidence, EvidenceGrade, GateVerdict, NodeType
from wallfacer.sandbox import TwinSandbox
from wallfacer.service import WorkspacePipelineService
from wallfacer.service.gaps import compute_observation_anchoring_metrics
from wallfacer.workspace import EXPLORATION_FILENAME, generate_run_id

PIPELINE_TOOL_DEFINITIONS: tuple[dict[str, Any], ...] = (
    {
        "name": "wallfacer_run_pipeline",
        "description": (
            "Run read-only sync, alignment, Kill Chain reverse deduction (including optional "
            "Assume Breach anchor and Crown Jewel deduction), cross-chain Choke Point ranking, "
            "optional incremental run_id resume, and isolated sandbox verification on a workspace."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "workspace": {"type": "string", "description": "Path to workspace directory"},
                "verify": {"type": "boolean", "description": "Run isolated sandbox verification"},
                "assume_breach_node_id": {
                    "type": "string",
                    "description": (
                        "Optional compromised asset node ID for Assume Breach deduction "
                        "(evaluates internal/post-compromise blast radius and identity pivots)"
                    ),
                },
                "include_crown_jewels": {
                    "type": "boolean",
                    "description": (
                        "Include crown-jewel reverse-deduction chains when assume_breach_node_id "
                        "is not set (default: false)"
                    ),
                },
                "include_cves": {
                    "type": "boolean",
                    "description": "Include system and component CVE reachability/precondition chains (default: false)",
                },
                "min_cve_severity": {
                    "type": "string",
                    "enum": ["LOW", "MEDIUM", "HIGH", "CRITICAL"],
                    "description": "Minimum CVE severity when include_cves=true (default: HIGH)",
                },
                "sandbox": {
                    "type": "string",
                    "enum": ["local_rule", "twin", "live"],
                    "description": "Optional sandbox backend override",
                },
                "target": {
                    "type": "string",
                    "description": "Optional anchor node_id to focus deduction and verification",
                },
                "use_llm": {
                    "type": "boolean",
                    "description": "Enable workspace-configured LLM for config recon and verification (default: false)",
                },
                "audit_code": {
                    "type": "boolean",
                    "description": "Run bounded LLM CodeAuditAgent before deduction (requires configured LLM; default: false)",
                },
                "target_files": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Optional workspace-relative file paths to scope audit_code=true",
                },
                "collaborate": {
                    "type": "boolean",
                    "description": "[Legacy/Deprecated] Opt-in to AsyncCollaborationCoordinator dual-agent blackboard (default: false; prefer direct MCP + persistent SecurityGraph tools)",
                },
                "resume_run_id": {
                    "type": "string",
                    "description": (
                        "Optional prior run_id under runs/<run_id>/exploration.jsonl to resume "
                        "incrementally (unchanged refuted gates are skipped; changed assets are "
                        "invalidated and re-verified)"
                    ),
                },
                "save_run": {
                    "type": "boolean",
                    "description": (
                        "Persist run exploration lineage under runs/<run_id>/exploration.jsonl "
                        "for future incremental resume (default: false)"
                    ),
                },
                "run_id": {
                    "type": "string",
                    "description": "Optional explicit run_id when save_run=true (alphanumeric/._- only)",
                },
                "include_choke_points": {
                    "type": "boolean",
                    "description": "Include global cross-chain Top-N Choke Point convergence recommendations (default: true)",
                },
                "choke_point_top_n": {
                    "type": "integer",
                    "description": "Maximum number of Choke Points to return (default: 5, range: 1-50)",
                },
            },
            "required": ["workspace"],
        },
    },
    {
        "name": "wallfacer_plan_choke_points",
        "description": (
            "Compute global cross-chain Top-N Choke Point convergence recommendations weighted by "
            "the N6 least-resistance frontier (frontier_risk_reduction & top_frontier_chains_cut) "
            "and asset coverage for a workspace (read-only; supports Assume Breach & Crown Jewels)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "workspace": {"type": "string", "description": "Path to workspace directory"},
                "assume_breach_node_id": {
                    "type": "string",
                    "description": "Optional compromised asset node ID for Assume Breach deduction",
                },
                "include_crown_jewels": {
                    "type": "boolean",
                    "description": "Include crown-jewel reverse-deduction chains (default: false)",
                },
                "include_cves": {
                    "type": "boolean",
                    "description": "Include system/component CVE chains (default: false)",
                },
                "min_cve_severity": {
                    "type": "string",
                    "enum": ["LOW", "MEDIUM", "HIGH", "CRITICAL"],
                    "description": "Minimum CVE severity when include_cves=true (default: HIGH)",
                },
                "top_n": {
                    "type": "integer",
                    "description": "Maximum number of Choke Points to return (default: 5, range: 1-50)",
                },
                "include_mitigated": {
                    "type": "boolean",
                    "description": "Include already-mitigated chains when ranking Choke Points (default: false)",
                },
            },
            "required": ["workspace"],
        },
    },
    {
        "name": "wallfacer_get_priority_frontier",
        "description": (
            "Fetch the dynamically ranked N6 least-resistance greedy frontier (Impact * Evidence / "
            "Resistance) with 3-tier auth-profile role classification (anonymous Tier 0, low_priv "
            "Tier 1 foothold, privileged Tier 2 oracle), resistance tags, dead-end pruning, and "
            "foothold-unlock counts. Read-only."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "workspace": {"type": "string", "description": "Path to workspace directory"},
                "limit": {
                    "type": "integer",
                    "description": "Maximum ranked frontier chains to return (default: 10, range: 1-50)",
                },
                "include_mitigated": {
                    "type": "boolean",
                    "description": "Include mitigated/closed chains in the ranked output (default: false)",
                },
                "exclude_chain_ids": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Optional chain IDs already inspected in this session to skip",
                },
                "include_cves": {
                    "type": "boolean",
                    "description": "Include system/component CVE chains when deducing fresh chains (default: false)",
                },
                "include_crown_jewels": {
                    "type": "boolean",
                    "description": "Include crown-jewel chains when deducing fresh chains (default: false)",
                },
                "assume_breach_node_id": {
                    "type": "string",
                    "description": "Optional compromised asset node ID for Assume Breach frontier",
                },
            },
            "required": ["workspace"],
        },
    },
)


def _extract_workspace_profile_tiers(ws: Any) -> tuple[list[str], dict[str, str]]:
    raw_auth_profiles = getattr(getattr(ws, "verification", None), "options", {}).get(
        "auth_profiles"
    )
    available_profiles: list[str] = []
    profile_tiers: dict[str, str] = {}
    if isinstance(raw_auth_profiles, dict):
        for pname, pcfg in raw_auth_profiles.items():
            name = str(pname).strip()
            if not name:
                continue
            available_profiles.append(name)
            tier, _is_oracle = classify_auth_profile_tier(
                name, pcfg if isinstance(pcfg, dict) else None
            )
            profile_tiers[name] = tier
    return available_profiles, profile_tiers


def handle_run_pipeline(server: Any, arguments: dict[str, Any]) -> dict[str, Any]:
    """Run the unified pipeline with optional LLM stages, collaboration, and resume support."""
    ws_dir = server._resolve_workspace_path(str(arguments.get("workspace") or ""))
    ws = server._manager.load_workspace(str(ws_dir))
    snap_path = default_graph_snapshot_path(ws_dir)
    store = SecurityGraph()
    service = WorkspacePipelineService(server._manager)
    use_llm = bool(arguments.get("use_llm", False))
    audit_code_flag = bool(arguments.get("audit_code", False))
    collaborate_flag = bool(arguments.get("collaborate", False))
    verify = bool(arguments.get("verify", False))
    target_node_id = str(arguments.get("target") or "").strip() or None
    include_cves = bool(arguments.get("include_cves", False))
    min_cve_severity = str(arguments.get("min_cve_severity") or "HIGH")
    assume_breach_node_id = str(arguments.get("assume_breach_node_id") or "").strip() or None
    include_crown_jewels = bool(arguments.get("include_crown_jewels", False))
    resume_run_id = str(arguments.get("resume_run_id") or "").strip() or None
    save_run = bool(arguments.get("save_run", False))
    explicit_run_id = str(arguments.get("run_id") or "").strip() or None
    include_choke_points = bool(arguments.get("include_choke_points", True))
    choke_point_top_n = server._clamped_top_n(arguments.get("choke_point_top_n"), default=5)
    sandbox_kind = arguments.get("sandbox")
    sandbox_kind_str = str(sandbox_kind) if sandbox_kind else None

    warnings: list[str] = []
    llm_client = None
    if use_llm or audit_code_flag:
        from wallfacer.cli.commands.common import _build_llm_client

        try:
            llm_client = _build_llm_client(str(ws_dir), llm_pool=ws.llm_pool)
        except ValueError as exc:
            warnings.append(
                f"llm_client: unavailable ({server._redactor.redact_text(str(exc))})"
            )
            llm_client = None

    server._overlay_stateful_findings(ws, store)
    service.sync_and_align(ws, store)

    resume_summary: dict[str, Any] | None = None
    reusable_gate_keys: set[tuple[str, str]] = set()
    if resume_run_id is not None:
        resume = service.resume_exploration(ws, store, run_id=resume_run_id)
        exploration = resume.graph
        reusable_gate_keys = set(resume.reusable_gate_keys)
        resume_summary = resume.summary()
    else:
        exploration = service.create_exploration(ws, store)

    if use_llm:
        if llm_client is None:
            warnings.append(
                "use_llm=true but no LLM client is available; "
                "configuration reconnaissance was skipped."
            )
        else:
            recon_report, _ = service.recon_config(
                ws, store, llm_client=llm_client, exploration=exploration
            )
            warnings.extend(
                server._collect_stage_warnings("config_recon", recon_report.batch_errors)
            )
            exploration.total_assets = len(store.list_nodes(project_id=ws.project_id))
    if audit_code_flag:
        if llm_client is None:
            warnings.append(
                "audit_code=true but no LLM client is available; code audit was skipped."
            )
        else:
            raw_target_files = arguments.get("target_files")
            target_files: list[str] | None = None
            if isinstance(raw_target_files, list):
                cleaned_files = [str(f).strip() for f in raw_target_files if str(f).strip()]
                if cleaned_files:
                    target_files = cleaned_files
            audit_report, _ = service.audit_code(
                ws,
                store,
                llm_client=llm_client,
                target_files=target_files,
                exploration=exploration,
            )
            warnings.extend(
                server._collect_stage_warnings("code_audit", audit_report.batch_errors)
            )
            if audit_report.llm_skipped:
                warnings.append(
                    "code_audit: LLM stage skipped "
                    f"({audit_report.skip_reason or 'unknown reason'})."
                )
            exploration.total_assets = len(store.list_nodes(project_id=ws.project_id))

    initial_chains = service.deduce(
        ws,
        store,
        target_node_id=target_node_id,
        assume_breach_node_id=assume_breach_node_id,
        include_crown_jewels=include_crown_jewels,
        include_cves=include_cves,
        min_cve_severity=min_cve_severity,
    )

    skipped_reusable_gates: list[list[str]] = []
    if resume_run_id is not None and reusable_gate_keys:
        for chain in initial_chains:
            reused_any = False
            for gate in chain.gates:
                if (chain.chain_id, gate.gate_id) in reusable_gate_keys:
                    gate.verdict = GateVerdict.BLOCKED
                    gate.evidences.append(
                        Evidence(
                            source="exploration_resume",
                            location=f"runs/{resume_run_id}/{EXPLORATION_FILENAME}",
                            summary=(
                                f"Reused verified BLOCKED verdict for gate '{gate.gate_id}' "
                                f"from unchanged exploration run '{resume_run_id}'."
                            ),
                            raw_ref=resume_run_id,
                        )
                    )
                    enforce_verdict_evidence(gate)
                    reused_any = True
                    skipped_reusable_gates.append([chain.chain_id, gate.gate_id])
            if reused_any:
                chain.refresh_status()
                store.save_chain(chain)

    collaboration_summary: dict[str, Any] | None = None
    if collaborate_flag:
        report = service.collaborate(
            ws,
            store,
            target_node_id=target_node_id,
            initial_chains=initial_chains,
            sandbox_kind=sandbox_kind_str,
            llm_client=llm_client if use_llm else None,
            include_cves=False,
            min_cve_severity=min_cve_severity,
            exploration=exploration,
            reusable_gate_keys=sorted(reusable_gate_keys),
        )
        chains = list(report.chains)
        collaboration_summary = {
            "tasks_count": len(report.tasks),
            "observations_count": len(report.observations),
            "completion_reason": report.completion_reason,
            "errors": list(report.errors),
            "telemetry": {
                "elapsed_ms": report.telemetry.elapsed_ms,
                "total_tokens": report.telemetry.total_tokens,
                "probes_sent": report.telemetry.probes_sent,
                "unexecuted_probes": report.telemetry.unexecuted_probes,
                "sandbox_backend": report.telemetry.sandbox_backend,
            },
        }
    else:
        chains = initial_chains
    service.record_chain_lineage(ws, store, exploration, chains)

    if verify and collaboration_summary is None:
        build_sandbox = resolve_build_workspace_sandbox()
        sandbox = build_sandbox(store, ws, sandbox_kind=sandbox_kind_str)
        try:
            service.verify_chains(
                ws,
                store,
                chains,
                sandbox=sandbox,
                skip_mitigated=False,
                skip_sandbox_confirmed=True,
                exploration=exploration,
                skip_gate_keys=reusable_gate_keys,
            )
        finally:
            if isinstance(sandbox, TwinSandbox):
                sandbox.close()

    from wallfacer.cli.mcp.converge import _record_pipeline_store

    if save_run:
        save_graph_snapshot(store, snap_path, project_id=ws.project_id)
    default_deduce_scope = (
        target_node_id is None
        and assume_breach_node_id is None
        and not include_crown_jewels
        and not include_cves
    )
    if default_deduce_scope:
        _record_pipeline_store(server, ws_dir, store, snap_path)

    persisted_run_id: str | None = None
    if save_run:
        persisted_run_id = explicit_run_id or resume_run_id or generate_run_id()
        service.persist_exploration(ws, exploration, run_id=persisted_run_id)

    all_nodes = store.list_nodes(project_id=ws.project_id)
    anchoring = compute_observation_anchoring_metrics(all_nodes)
    pending_obs = [
        {
            "observation_id": n.node_id,
            "title": n.name,
            "vuln_type": str(n.attributes.get("vuln_type") or ""),
            "entry_point": str(n.attributes.get("entry_point") or ""),
            "evidence_grade": str(n.attributes.get("evidence_grade") or "observed"),
        }
        for n in all_nodes
        if n.node_type == NodeType.RUNTIME_OBSERVATION
        and str(n.attributes.get("evidence_grade") or "observed") == EvidenceGrade.OBSERVED.value
    ]
    payload: dict[str, Any] = {
        "project_id": ws.project_id,
        "chain_count": len(chains),
        "chains": [server._serialize_chain_summary(c) for c in chains],
        "coverage": server._asset_coverage_summary(store, ws.project_id, exploration),
        "observations_by_grade": anchoring["observations_by_grade"],
        "white_box_anchoring_rate": anchoring["white_box_anchoring_rate"],
    }
    if pending_obs:
        payload["runtime_observations"] = pending_obs
    if assume_breach_node_id is not None:
        payload["assume_breach_node_id"] = assume_breach_node_id
    if collaboration_summary is not None:
        payload["collaboration"] = collaboration_summary
    if include_choke_points:
        avail_profiles, prof_tiers = _extract_workspace_profile_tiers(ws)
        f_scores, f_tags = build_frontier_choke_inputs(
            chains,
            store,
            project_id=ws.project_id,
            available_auth_profiles=avail_profiles,
            auth_profile_tiers=prof_tiers or None,
        )
        choke_points = service.planner.plan_choke_points(
            chains,
            store=store,
            top_n=choke_point_top_n,
            frontier_scores=f_scores,
            frontier_tags=f_tags,
        )
        payload["choke_points"] = [server._serialize_choke_point(cp) for cp in choke_points]
    if resume_summary is not None:
        resume_summary["skipped_reusable_gates"] = skipped_reusable_gates
        payload["resume"] = resume_summary
    if persisted_run_id is not None:
        payload["run_id"] = persisted_run_id
    if warnings:
        payload["warnings"] = warnings
    return payload


def handle_plan_choke_points(server: Any, arguments: dict[str, Any]) -> dict[str, Any]:
    ws_dir = server._resolve_workspace_path(str(arguments.get("workspace") or ""))
    ws = server._manager.load_workspace(str(ws_dir))
    store = SecurityGraph()
    service = WorkspacePipelineService(server._manager)
    server._overlay_stateful_findings(ws, store)
    service.sync_and_align(ws, store)
    assume_breach_node_id = str(arguments.get("assume_breach_node_id") or "").strip() or None
    include_crown_jewels = bool(arguments.get("include_crown_jewels", False))
    top_n = server._clamped_top_n(arguments.get("top_n"), default=5)
    include_mitigated = bool(arguments.get("include_mitigated", False))

    exploration = service.create_exploration(ws, store)
    chains = service.deduce(
        ws,
        store,
        assume_breach_node_id=assume_breach_node_id,
        include_crown_jewels=include_crown_jewels,
        include_cves=bool(arguments.get("include_cves", False)),
        min_cve_severity=str(arguments.get("min_cve_severity") or "HIGH"),
    )
    service.record_chain_lineage(ws, store, exploration, chains)
    avail_profiles, prof_tiers = _extract_workspace_profile_tiers(ws)
    f_scores, f_tags = build_frontier_choke_inputs(
        chains,
        store,
        project_id=ws.project_id,
        available_auth_profiles=avail_profiles,
        auth_profile_tiers=prof_tiers or None,
    )
    choke_points = service.planner.plan_choke_points(
        chains,
        store=store,
        top_n=top_n,
        include_mitigated=include_mitigated,
        frontier_scores=f_scores,
        frontier_tags=f_tags,
    )
    active_count = sum(
        1
        for c in chains
        if (
            c.status != ChainStatus.CLOSED
            if include_mitigated
            else c.status not in (ChainStatus.CLOSED, ChainStatus.MITIGATED)
        )
    )
    cp_result: dict[str, Any] = {
        "project_id": ws.project_id,
        "chain_count": len(chains),
        "active_chain_count": active_count,
        "choke_points": [server._serialize_choke_point(cp) for cp in choke_points],
        "coverage": server._asset_coverage_summary(store, ws.project_id, exploration),
    }
    if assume_breach_node_id is not None:
        cp_result["assume_breach_node_id"] = assume_breach_node_id
    return cp_result


def handle_get_priority_frontier(server: Any, arguments: dict[str, Any]) -> dict[str, Any]:
    """Handle ``wallfacer_get_priority_frontier`` — N6 least-resistance greedy frontier over MCP."""
    ws_dir = server._resolve_workspace_path(str(arguments.get("workspace") or ""))
    ws = server._manager.load_workspace(str(ws_dir))
    limit = server._clamped_top_n(arguments.get("limit"), default=10)
    include_mitigated = bool(arguments.get("include_mitigated", False))
    raw_exclude = arguments.get("exclude_chain_ids") or []
    if not isinstance(raw_exclude, list):
        raise ValueError("exclude_chain_ids must be an array of chain ID strings.")
    exclude_ids = [str(cid).strip() for cid in raw_exclude if str(cid).strip()]

    assume_breach_node_id = str(arguments.get("assume_breach_node_id") or "").strip() or None
    include_crown_jewels = bool(arguments.get("include_crown_jewels", False))
    include_cves = bool(arguments.get("include_cves", False))
    custom_deduce = bool(assume_breach_node_id or include_crown_jewels or include_cves)

    from wallfacer.cli.mcp.converge import _get_fresh_pipeline_store

    cached_store = (
        None
        if custom_deduce
        else _get_fresh_pipeline_store(server, ws_dir, ws.project_id)
    )
    store: SecurityGraph
    chains: list[Any]
    if cached_store is not None:
        store = cached_store
        chains = list(store.list_chains(project_id=ws.project_id))
    else:
        store = SecurityGraph()
        service = WorkspacePipelineService(server._manager)
        server._overlay_stateful_findings(ws, store)
        service.sync_and_align(ws, store, persist=False)
        chains = service.deduce(
            ws,
            store,
            assume_breach_node_id=assume_breach_node_id,
            include_crown_jewels=include_crown_jewels,
            include_cves=include_cves,
        )

    avail_profiles, prof_tiers = _extract_workspace_profile_tiers(ws)
    feedback = derive_frontier_feedback(
        store,
        ws.project_id,
        chains,
        available_auth_profiles=avail_profiles,
        exclude_chain_ids=exclude_ids,
    )
    ranked = rank_frontier_chains(
        chains,
        store,
        project_id=ws.project_id,
        available_auth_profiles=avail_profiles,
        auth_profile_tiers=prof_tiers or None,
        feedback=feedback,
        limit=limit,
        include_exhausted=include_mitigated,
    )
    return {
        "project_id": ws.project_id,
        "total_chains": len(chains),
        "returned": len(ranked),
        "auth_profile_tiers": prof_tiers,
        "pruned_root_count": len(feedback.blocked_root_keys),
        "unlocked_foothold_count": len(feedback.unlocked_node_ids),
        "frontier": [item.to_summary_dict() for item in ranked],
    }


__all__ = [
    "PIPELINE_TOOL_DEFINITIONS",
    "handle_get_priority_frontier",
    "handle_plan_choke_points",
    "handle_run_pipeline",
]
