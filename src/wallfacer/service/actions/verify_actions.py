"""Unified pipeline, choke-point, gate-verdict, sandbox-replay, and chain-closure actions."""

from __future__ import annotations

import json
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any

from wallfacer.closure import (
    MinimalCostClosurePlanner,
    build_remediation_brief,
    render_pr_closure_markdown,
    select_remediation_option,
)
from wallfacer.deduction.frontier import build_frontier_choke_inputs
from wallfacer.graph import (
    GraphStore,
    SecurityGraph,
    default_graph_snapshot_path,
    save_graph_snapshot,
)
from wallfacer.guardrails import (
    AgentGuardrailError,
    Redactor,
    ToolInputError,
    enforce_verdict_evidence,
)
from wallfacer.models import (
    ChainStatus,
    ControlGate,
    ControlLayer,
    Evidence,
    EvidenceGrade,
    GateVerdict,
    KillChainStage,
    NodeType,
    ProofOfClosureResult,
    VerificationLevel,
)
from wallfacer.sandbox import (
    CveRuntimeVerifier,
    VerificationSandbox,
    build_cve_runtime_verifier,
    build_workspace_sandbox,
)
from wallfacer.service.actions.contracts import ActionResult
from wallfacer.service.actions.graph_query_actions import extract_workspace_profile_tiers
from wallfacer.service.actions.probe_and_verify_actions import record_pipeline_store
from wallfacer.service.actions.stateful_store import (
    asset_coverage_summary,
    clamped_top_n,
    overlay_stateful_findings,
    serialize_chain_summary,
    serialize_choke_point,
)
from wallfacer.service.gaps import compute_observation_anchoring_metrics
from wallfacer.service.pipeline import WorkspacePipelineService
from wallfacer.vulns import normalize_vuln_type
from wallfacer.workspace import EXPLORATION_FILENAME, generate_run_id


def is_cve_chain_id(chain_id: str) -> bool:
    return ":cve:" in chain_id or chain_id.endswith(":cve")


def _parse_evidence_items(
    raw_evidences: Any, *, default_source: str, default_location: str, redactor: Redactor | None = None
) -> list[Evidence]:
    if raw_evidences is None:
        return []
    parsed: Any = raw_evidences
    if isinstance(parsed, str):
        stripped = parsed.strip()
        if not stripped:
            return []
        try:
            decoded = json.loads(stripped)
            parsed = decoded if isinstance(decoded, (list, dict)) else [stripped]
        except json.JSONDecodeError:
            parsed = [stripped]
    items: list[Any] = [parsed] if isinstance(parsed, dict) else parsed if isinstance(parsed, list) else []
    if not isinstance(parsed, (dict, list)):
        raise TypeError(f"evidences must be a list of objects, got {type(parsed).__name__}")
    clean = redactor.redact_text if redactor is not None else lambda v: v
    evidences: list[Evidence] = []
    for item in items:
        if isinstance(item, str):
            text = item.strip()
            if not text:
                continue
            if text.startswith("{"):
                try:
                    decoded_item = json.loads(text)
                    if isinstance(decoded_item, dict):
                        item = decoded_item
                except json.JSONDecodeError:
                    pass
            if isinstance(item, str):
                evidences.append(Evidence(source=clean(default_source), location=clean(default_location), summary=clean(text)))
                continue
        if not isinstance(item, dict):
            raise TypeError(f"evidence item must be an object, got {type(item).__name__}")
        summary_val = next(
            (item.get(k) for k in ("summary", "detail", "description", "quote", "text", "message", "rationale", "evidence", "note") if item.get(k) is not None),
            None,
        )
        if summary_val is None or not str(summary_val).strip():
            raise ValueError("each evidence object must include a non-empty 'summary' string")
        raw_ref = item.get("raw_ref")
        evidences.append(
            Evidence(
                source=clean(str(item.get("source") or default_source).strip() or default_source),
                location=clean(str(item.get("location") or default_location).strip() or default_location),
                summary=clean(str(summary_val)),
                raw_ref=str(raw_ref) if raw_ref is not None else None,
            )
        )
    return evidences


def action_replay_in_sandbox(
    store: GraphStore,
    project_id: str,
    sandbox: VerificationSandbox | None,
    args: Mapping[str, Any],
    *,
    verified_sandbox_gates: dict[tuple[str, str], set[GateVerdict]] | None = None,
) -> ActionResult:
    if sandbox is None:
        raise ToolInputError("No VerificationSandbox configured for replay_in_sandbox.")
    chain_id = str(args["chain_id"])
    chain = store.get_chain(chain_id, project_id=project_id)
    if chain is None:
        raise ToolInputError(f"AttackChain '{chain_id}' not found in project '{project_id}'.")
    result = sandbox.replay_chain(chain)
    if verified_sandbox_gates is not None and result.probe_executed:
        derived = GateVerdict.BLOCKED if (result.waf_blocked or not result.sink_triggered) else GateVerdict.BYPASSED
        verified_sandbox_gates.setdefault((chain.chain_id, result.gate_id), set()).add(derived)
    payload: dict[str, Any] = {
        "chain_id": result.chain_id, "gate_id": result.gate_id, "probe_executed": bool(result.probe_executed),
        "waf_blocked": result.waf_blocked, "sink_triggered": result.sink_triggered,
        "http_status": result.http_status, "matched_rule_ids": list(result.matched_rule_ids),
        "evidences": [{"source": ev.source, "location": ev.location, "summary": ev.summary} for ev in result.evidences],
    }
    if not result.probe_executed:
        payload["note"] = (
            "No sandbox probe was executed for this chain (missing probe profile or non-live route). "
            "Do NOT call record_gate_verdict with blocked/bypassed on the WAF gate; leave verdict='unknown' "
            "(static_analysis) or verify directly via sandbox_http_request + record_stateful_finding."
        )
    return ActionResult(data=payload)


def action_record_gate_verdict(
    store: GraphStore,
    project_id: str,
    args: Mapping[str, Any],
    *,
    verified_sandbox_gates: dict[tuple[str, str], set[GateVerdict]] | None = None,
    redactor: Redactor | None = None,
    receipt_resolver: Callable[[str], str | None] | None = None,
) -> ActionResult:
    chain_id = str(args["chain_id"])
    chain = store.get_chain(chain_id, project_id=project_id)
    if chain is None:
        raise ToolInputError(f"AttackChain '{chain_id}' not found in project '{project_id}'.")
    if chain.status == ChainStatus.CLOSED:
        raise ToolInputError(f"Cannot mutate gate on CLOSED AttackChain '{chain_id}'.")
    try:
        evidences = _parse_evidence_items(args.get("evidences"), default_source="agent-observation", default_location=chain_id, redactor=redactor)
        description = redactor.redact_text(str(args["description"])) if redactor is not None else str(args["description"])
        gate = ControlGate(
            gate_id=str(args["gate_id"]), layer=ControlLayer(args["layer"]), stage=KillChainStage(args["stage"]),
            description=description, verdict=GateVerdict(args["verdict"]),
            verification_level=VerificationLevel(args.get("verification_level", VerificationLevel.STATIC_ANALYSIS.value)),
            evidences=evidences, node_id=args.get("node_id"),
        )
    except (KeyError, TypeError, ValueError) as exc:
        raise ToolInputError(f"Invalid ControlGate argument: {exc}") from exc

    existing_gate = next((g for g in chain.gates if g.gate_id == gate.gate_id), None)
    if existing_gate is not None and existing_gate.layer == ControlLayer.WAF and gate.layer != ControlLayer.WAF:
        raise ToolInputError(
            f"Cannot change layer of existing WAF ControlGate '{gate.gate_id}' from 'waf' to '{gate.layer.value}'. "
            "Keep layer='waf' on this gate or record the finding under a separate gate_id."
        )
    if (
        (gate.layer == ControlLayer.WAF or (existing_gate is not None and existing_gate.layer == ControlLayer.WAF))
        and gate.verdict in (GateVerdict.BLOCKED, GateVerdict.BYPASSED)
        and gate.verification_level != VerificationLevel.SANDBOX_CONFIRMED
    ):
        raise ToolInputError(
            f"WAF ControlGate '{gate.gate_id}' verdict '{gate.verdict.value}' via record_gate_verdict "
            "requires verification_level='sandbox_confirmed' after a probe-executing replay_in_sandbox or poll_sandbox_probes call."
        )
    if verified_sandbox_gates is not None and gate.verification_level == VerificationLevel.SANDBOX_CONFIRMED:
        if gate.verdict not in verified_sandbox_gates.get((chain.chain_id, gate.gate_id), set()):
            raise ToolInputError(
                f"Cannot mark gate '{gate.gate_id}' on chain '{chain_id}' as sandbox_confirmed ({gate.verdict.value}) "
                "without a matching probe-executing replay_in_sandbox or poll_sandbox_probes result in this session."
            )
    try:
        enforce_verdict_evidence(gate, receipt_resolver=receipt_resolver)
    except ToolInputError:
        raise
    except AgentGuardrailError as exc:
        raise ToolInputError(str(exc)) from exc

    replaced = False
    for idx, existing in enumerate(chain.gates):
        if existing.gate_id == gate.gate_id:
            if existing.verification_level == VerificationLevel.SANDBOX_CONFIRMED and gate.verification_level != VerificationLevel.SANDBOX_CONFIRMED:
                raise ToolInputError(f"Cannot downgrade SANDBOX_CONFIRMED gate '{gate.gate_id}' to '{gate.verification_level.value}'.")
            if (
                existing.verification_level == VerificationLevel.SANDBOX_CONFIRMED
                and existing.verdict == GateVerdict.BYPASSED
                and gate.verdict != GateVerdict.BYPASSED
            ):
                raise ToolInputError(f"Cannot overwrite SANDBOX_CONFIRMED BYPASSED gate '{gate.gate_id}' with '{gate.verdict.value}'.")
            chain.gates[idx] = gate
            replaced = True
            break
    if not replaced:
        chain.gates.append(gate)
    status = chain.refresh_status()
    store.save_chain(chain)

    propagate = bool(args.get("propagate_to_sibling_chains", False))
    raw_siblings = args.get("sibling_chain_ids")
    explicit_siblings: set[str] | None = None
    if raw_siblings is not None:
        if not isinstance(raw_siblings, list):
            raise ToolInputError("sibling_chain_ids must be a list of chain ID strings.")
        explicit_siblings = {str(cid).strip() for cid in raw_siblings if str(cid).strip()}
        explicit_siblings.discard(chain.chain_id)
        if explicit_siblings:
            propagate = True

    propagated_chain_ids: list[str] = []
    skipped_siblings: list[dict[str, str]] = []
    if propagate:
        def _chain_vuln(c: Any, target_node: Any) -> str:
            raw = ""
            if getattr(c, "exploit_hypothesis", None) is not None and c.exploit_hypothesis.vuln_type:
                raw = str(c.exploit_hypothesis.vuln_type).strip()
            elif target_node is not None:
                raw = str(target_node.attributes.get("vuln_type") or target_node.attributes.get("raw_vuln_type") or "").strip()
            if not raw:
                return ""
            norm = normalize_vuln_type(raw)
            return "" if norm == "unknown" else norm

        primary_entry = chain.path_node_ids[0] if chain.path_node_ids else ""
        p_target = store.get_node(chain.target_node_id, project_id=project_id)
        p_file = str(p_target.attributes.get("file") or "").strip() if p_target is not None else ""
        p_vuln = _chain_vuln(chain, p_target)
        p_gate_node = str(gate.node_id or (existing_gate.node_id if existing_gate is not None else "") or "").strip()

        for sibling in store.list_chains(project_id=project_id):
            if sibling.chain_id == chain.chain_id:
                continue
            if explicit_siblings is not None and sibling.chain_id not in explicit_siblings:
                continue
            if sibling.status == ChainStatus.CLOSED:
                if explicit_siblings is not None:
                    skipped_siblings.append({"chain_id": sibling.chain_id, "reason": "closed"})
                continue
            sib_idx = next((i for i, g in enumerate(sibling.gates) if g.gate_id == gate.gate_id), None)
            if sib_idx is None:
                if explicit_siblings is not None:
                    skipped_siblings.append({"chain_id": sibling.chain_id, "reason": "missing_matching_gate_id"})
                continue
            sib_existing = sibling.gates[sib_idx]
            if sib_existing.layer != gate.layer:
                if explicit_siblings is not None:
                    skipped_siblings.append({"chain_id": sibling.chain_id, "reason": "layer_mismatch"})
                continue
            sib_gate_node = str(sib_existing.node_id or "").strip()
            same_ctrl = bool(p_gate_node and sib_gate_node and p_gate_node == sib_gate_node)
            sib_entry = sibling.path_node_ids[0] if sibling.path_node_ids else ""
            sib_target = store.get_node(sibling.target_node_id, project_id=project_id)
            sib_file = str(sib_target.attributes.get("file") or "").strip() if sib_target is not None else ""
            same_entry = bool(primary_entry and sib_entry == primary_entry)
            same_root = bool(same_entry and ((p_file and sib_file == p_file) or sibling.target_node_id == chain.target_node_id))
            if gate.layer == ControlLayer.WAF:
                sib_vuln = _chain_vuln(sibling, sib_target)
                eligible = (same_root or bool(same_entry and p_vuln and sib_vuln == p_vuln)) and not (p_vuln and sib_vuln and p_vuln != sib_vuln)
            else:
                eligible = same_ctrl or same_root
            if not eligible:
                if explicit_siblings is not None:
                    skipped_siblings.append({"chain_id": sibling.chain_id, "reason": "not_sibling_shared_gate"})
                continue
            if sib_existing.verification_level == VerificationLevel.SANDBOX_CONFIRMED and gate.verification_level != VerificationLevel.SANDBOX_CONFIRMED:
                skipped_siblings.append({"chain_id": sibling.chain_id, "reason": "no_sandbox_downgrade"})
                continue
            if (
                sib_existing.verification_level == VerificationLevel.SANDBOX_CONFIRMED
                and sib_existing.verdict == GateVerdict.BYPASSED
                and gate.verdict != GateVerdict.BYPASSED
            ):
                skipped_siblings.append({"chain_id": sibling.chain_id, "reason": "no_bypassed_overwrite"})
                continue
            prop_gate = ControlGate(
                gate_id=gate.gate_id, layer=gate.layer, stage=gate.stage, description=gate.description,
                verdict=gate.verdict, verification_level=gate.verification_level, evidences=list(gate.evidences),
                node_id=sib_existing.node_id or gate.node_id, applicability=sib_existing.applicability,
                detection_coverage=sib_existing.detection_coverage, scope=sib_existing.scope,
            )
            enforce_verdict_evidence(prop_gate, receipt_resolver=receipt_resolver)
            sibling.gates[sib_idx] = prop_gate
            sibling.refresh_status()
            store.save_chain(sibling)
            propagated_chain_ids.append(sibling.chain_id)

    result: dict[str, Any] = {
        "chain_id": chain.chain_id,
        "gate_id": gate.gate_id,
        "verdict": gate.verdict.value,
        "chain_status": status.value,
        "evidence_count": len(gate.evidences),
    }
    if propagate:
        result["propagated_count"] = len(propagated_chain_ids)
        result["propagated_chain_ids"] = sorted(propagated_chain_ids)
        if skipped_siblings:
            result["skipped_siblings"] = skipped_siblings
    return ActionResult(data=result, mutated_graph=True)


def action_verify_cve_runtime_tool(store: GraphStore, project_id: str, cve_verifier: CveRuntimeVerifier, args: Mapping[str, Any]) -> ActionResult:
    chain_id = str(args.get("chain_id") or "").strip()
    if not chain_id:
        raise ToolInputError("chain_id is required")
    chain = store.get_chain(chain_id, project_id=project_id)
    if chain is None:
        raise ToolInputError(f"Chain '{chain_id}' not found in project '{project_id}'")
    return ActionResult(data=cve_verifier.verify_chain(store, chain).to_dict(), mutated_graph=True)


def _stage_warnings(redactor: Redactor | None, stage: str, batch_errors: dict[str, str]) -> list[str]:
    redact = redactor.redact_text if redactor is not None else lambda x: x
    return [f"{stage}: {key}: {redact(str(batch_errors[key]))}" for key in sorted(batch_errors)]


def action_run_pipeline(
    cache_holder: Any,
    manager: Any,
    ws_dir: Path,
    arguments: Mapping[str, Any],
    *,
    redactor: Redactor | None = None,
    sandbox_factory: Callable[..., Any] | None = None,
    llm_client_factory: Callable[[str, Any], Any] | None = None,
) -> ActionResult:
    ws = manager.load_workspace(str(ws_dir))
    snap_path = default_graph_snapshot_path(ws_dir)
    store = SecurityGraph()
    service = WorkspacePipelineService(manager)
    use_llm = bool(arguments.get("use_llm", False))
    audit_code_flag = bool(arguments.get("audit_code", False))
    if bool(arguments.get("collaborate", False)):
        raise ValueError("Legacy 'collaborate=true' mode has been removed. Migrate to 'use_llm=true' or direct MCP + persistent SecurityGraph tools.")
    verify = bool(arguments.get("verify", False))
    target_node_id = str(arguments.get("target") or "").strip() or None
    include_cves = bool(arguments.get("include_cves", False))
    min_cve_severity = str(arguments.get("min_cve_severity") or "HIGH")
    assume_breach_node_id = str(arguments.get("assume_breach_node_id") or "").strip() or None
    include_crown_jewels = bool(arguments.get("include_crown_jewels", False))
    resume_run_id = str(arguments.get("resume_run_id") or "").strip() or None
    incremental = bool(arguments.get("incremental", False))
    base_run_id = str(arguments.get("base_run_id") or "").strip() or None
    save_run = bool(arguments.get("save_run", False))
    explicit_run_id = str(arguments.get("run_id") or "").strip() or None
    include_choke_points = bool(arguments.get("include_choke_points", True))
    choke_point_top_n = clamped_top_n(arguments.get("choke_point_top_n"), default=5)
    sandbox_kind_str = str(arguments["sandbox"]) if arguments.get("sandbox") else None

    warnings: list[str] = []
    llm_client = None
    if (use_llm or audit_code_flag) and llm_client_factory is not None:
        try:
            llm_client = llm_client_factory(str(ws_dir), ws.llm_pool)
        except ValueError as exc:
            redact = redactor.redact_text if redactor is not None else lambda x: x
            warnings.append(f"llm_client: unavailable ({redact(str(exc))})")

    overlay_stateful_findings(ws, store)
    service.sync_and_align(ws, store)
    inc_ctx = None
    if incremental or base_run_id:
        from wallfacer.service.impact_router import prepare_incremental_context

        inc_ctx = prepare_incremental_context(ws, store, base_run_id=base_run_id)

    resume_summary: dict[str, Any] | None = None
    reusable_gate_keys: set[tuple[str, str]] = set()
    if resume_run_id is not None:
        resume = service.resume_exploration(ws, store, run_id=resume_run_id)
        exploration = resume.graph
        reusable_gate_keys = set(resume.reusable_gate_keys)
        resume_summary = resume.summary()
    else:
        exploration = service.create_exploration(ws, store)

    inc_mode = inc_ctx is not None and inc_ctx.plan.mode == "incremental"
    skip_recon = inc_mode and inc_ctx is not None and not inc_ctx.plan.run_config_recon
    skip_audit = inc_mode and inc_ctx is not None and not inc_ctx.plan.run_code_audit
    if use_llm and not skip_recon:
        if llm_client is None:
            warnings.append("use_llm=true but no LLM client is available; configuration reconnaissance was skipped.")
        else:
            recon_targets = inc_ctx.plan.recon_config_files if (inc_mode and inc_ctx is not None and not inc_ctx.plan.full_recon) else None
            recon_report, _ = service.recon_config(ws, store, llm_client=llm_client, target_files=recon_targets, exploration=exploration)
            warnings.extend(_stage_warnings(redactor, "config_recon", recon_report.batch_errors))
            exploration.total_assets = len(store.list_nodes(project_id=ws.project_id))
    if audit_code_flag and not skip_audit:
        if llm_client is None:
            warnings.append("audit_code=true but no LLM client is available; code audit was skipped.")
        else:
            audit_targets = inc_ctx.plan.audit_target_files if (inc_mode and inc_ctx is not None) else None
            audit_report, _ = service.audit_code(
                ws,
                store,
                llm_client=llm_client,
                target_files=audit_targets,
                exploration=exploration,
                strict_target_scope=inc_mode,
            )
            warnings.extend(_stage_warnings(redactor, "code_audit", audit_report.batch_errors))
            if audit_report.llm_skipped:
                warnings.append(f"code_audit: LLM stage skipped ({audit_report.skip_reason or 'unknown reason'}).")
            exploration.total_assets = len(store.list_nodes(project_id=ws.project_id))

    from wallfacer.service.impact_router import execute_incremental_deduce

    chains = execute_incremental_deduce(
        service, ws, store, inc_ctx=inc_ctx, target_node_id=target_node_id,
        assume_breach_node_id=assume_breach_node_id, include_crown_jewels=include_crown_jewels,
        include_cves=include_cves, min_cve_severity=min_cve_severity,
    )
    skipped_reusable_gates: list[list[str]] = []
    if resume_run_id is not None and reusable_gate_keys:
        for chain in chains:
            reused_any = False
            for gate in chain.gates:
                if (chain.chain_id, gate.gate_id) in reusable_gate_keys:
                    gate.verdict = GateVerdict.BLOCKED
                    gate.evidences.append(
                        Evidence(
                            source="exploration_resume", location=f"runs/{resume_run_id}/{EXPLORATION_FILENAME}",
                            summary=f"Reused verified BLOCKED verdict for gate '{gate.gate_id}' from unchanged exploration run '{resume_run_id}'.",
                            raw_ref=resume_run_id,
                        )
                    )
                    enforce_verdict_evidence(gate)
                    reused_any = True
                    skipped_reusable_gates.append([chain.chain_id, gate.gate_id])
            if reused_any:
                chain.refresh_status()
                store.save_chain(chain)

    service.record_chain_lineage(ws, store, exploration, chains)
    if verify:
        sandbox = (sandbox_factory or build_workspace_sandbox)(store, ws, sandbox_kind=sandbox_kind_str)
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
            close_fn = getattr(sandbox, "close", None)
            if callable(close_fn):
                close_fn()

    if save_run:
        save_graph_snapshot(store, snap_path, project_id=ws.project_id)
    record_pipeline_store(cache_holder, ws_dir, store, snap_path)
    persisted_run_id = (explicit_run_id or resume_run_id or generate_run_id()) if save_run else None
    if persisted_run_id is not None:
        service.persist_exploration(ws, exploration, run_id=persisted_run_id)
    risk_delta_obj = None
    if inc_ctx is not None or save_run:
        from wallfacer.service.risk_delta import finalize_incremental_run

        eff_rid = persisted_run_id or generate_run_id()
        _manifest, risk_delta_obj = finalize_incremental_run(
            ws, store, run_id=eff_rid, run_dir=(Path(ws_dir) / "runs" / eff_rid) if save_run else None, chains=chains, inc_ctx=inc_ctx,
        )

    all_nodes = store.list_nodes(project_id=ws.project_id)
    anchoring = compute_observation_anchoring_metrics(all_nodes)
    pending_obs = [
        {
            "observation_id": n.node_id, "title": n.name, "vuln_type": str(n.attributes.get("vuln_type") or ""),
            "entry_point": str(n.attributes.get("entry_point") or ""), "evidence_grade": str(n.attributes.get("evidence_grade") or "observed"),
        }
        for n in all_nodes
        if n.node_type == NodeType.RUNTIME_OBSERVATION and str(n.attributes.get("evidence_grade") or "observed") == EvidenceGrade.OBSERVED.value
    ]
    payload: dict[str, Any] = {
        "project_id": ws.project_id, "chain_count": len(chains), "chains": [serialize_chain_summary(c) for c in chains],
        "coverage": asset_coverage_summary(store, ws.project_id, exploration),
        "observations_by_grade": anchoring["observations_by_grade"],
        "white_box_anchoring_rate": anchoring["white_box_anchoring_rate"],
    }
    if pending_obs:
        payload["runtime_observations"] = pending_obs
    if assume_breach_node_id is not None:
        payload["assume_breach_node_id"] = assume_breach_node_id
    if include_choke_points:
        avail_profiles, prof_tiers = extract_workspace_profile_tiers(ws)
        f_scores, f_tags = build_frontier_choke_inputs(
            chains,
            store,
            project_id=ws.project_id,
            available_auth_profiles=avail_profiles,
            auth_profile_tiers=prof_tiers or None,
        )
        choke_points = service.planner.plan_choke_points(chains, store=store, top_n=choke_point_top_n, frontier_scores=f_scores, frontier_tags=f_tags)
        payload["choke_points"] = [serialize_choke_point(cp) for cp in choke_points]
    if resume_summary is not None:
        resume_summary["skipped_reusable_gates"] = skipped_reusable_gates
        payload["resume"] = resume_summary
    if inc_ctx is not None:
        payload["impact_plan"] = inc_ctx.plan.to_dict()
    if risk_delta_obj is not None:
        payload["risk_delta"] = risk_delta_obj.to_dict()
        payload["delta_summary"] = risk_delta_obj.compact_summary()
    if persisted_run_id is not None:
        payload["run_id"] = persisted_run_id
    if warnings:
        payload["warnings"] = warnings
    return ActionResult(
        data=payload,
        state_hint={"top_frontier_chain": chains[0].chain_id if chains else None, "next_tool": "wallfacer_plan_choke_points" if chains else "wallfacer_orient"},
        mutated_graph=save_run,
    )


def action_plan_choke_points(manager: Any, ws_dir: Path, arguments: Mapping[str, Any]) -> ActionResult:
    ws = manager.load_workspace(str(ws_dir))
    store = SecurityGraph()
    service = WorkspacePipelineService(manager)
    overlay_stateful_findings(ws, store)
    service.sync_and_align(ws, store)
    assume_breach_node_id = str(arguments.get("assume_breach_node_id") or "").strip() or None
    include_mitigated = bool(arguments.get("include_mitigated", False))
    exploration = service.create_exploration(ws, store)
    chains = service.deduce(
        ws, store, assume_breach_node_id=assume_breach_node_id,
        include_crown_jewels=bool(arguments.get("include_crown_jewels", False)),
        include_cves=bool(arguments.get("include_cves", False)),
        min_cve_severity=str(arguments.get("min_cve_severity") or "HIGH"),
    )
    service.record_chain_lineage(ws, store, exploration, chains)
    avail_profiles, prof_tiers = extract_workspace_profile_tiers(ws)
    f_scores, f_tags = build_frontier_choke_inputs(
        chains,
        store,
        project_id=ws.project_id,
        available_auth_profiles=avail_profiles,
        auth_profile_tiers=prof_tiers or None,
    )
    choke_points = service.planner.plan_choke_points(
        chains, store=store, top_n=clamped_top_n(arguments.get("top_n"), default=5),
        include_mitigated=include_mitigated, frontier_scores=f_scores, frontier_tags=f_tags,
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
    result: dict[str, Any] = {
        "project_id": ws.project_id, "chain_count": len(chains), "active_chain_count": active_count,
        "choke_points": [serialize_choke_point(cp) for cp in choke_points],
        "coverage": asset_coverage_summary(store, ws.project_id, exploration),
    }
    if assume_breach_node_id is not None:
        result["assume_breach_node_id"] = assume_breach_node_id
    return ActionResult(data=result, state_hint={"next_tool": "wallfacer_sandbox_probe" if active_count else "wallfacer_orient"})


def _load_deduced_chain(manager: Any, ws_dir: Path, arguments: Mapping[str, Any], chain_id: str) -> tuple[Any, SecurityGraph, Any]:
    ws = manager.load_workspace(str(ws_dir))
    store = SecurityGraph()
    service = WorkspacePipelineService(manager)
    overlay_stateful_findings(ws, store)
    service.sync_and_align(ws, store)
    include_cves = bool(arguments["include_cves"]) if "include_cves" in arguments else is_cve_chain_id(chain_id)
    chains = service.deduce(
        ws, store, assume_breach_node_id=str(arguments.get("assume_breach_node_id") or "").strip() or None,
        include_crown_jewels=bool(arguments.get("include_crown_jewels", False)),
        include_cves=include_cves, min_cve_severity=str(arguments.get("min_cve_severity") or "HIGH"),
    )
    target_chain = next((c for c in chains if c.chain_id == chain_id), None)
    if target_chain is None:
        raise KeyError(f"Chain '{chain_id}' not found in workspace '{ws.project_id}'.")
    return ws, store, target_chain


def action_verify_gate(
    manager: Any, ws_dir: Path, arguments: Mapping[str, Any], *, sandbox_factory: Callable[..., Any] | None = None
) -> ActionResult:
    chain_id = str(arguments.get("chain_id") or "").strip()
    gate_id = str(arguments.get("gate_id") or "").strip()
    ws, store, target_chain = _load_deduced_chain(manager, ws_dir, arguments, chain_id)
    sandbox_kind = arguments.get("sandbox")
    sandbox = (sandbox_factory or build_workspace_sandbox)(store, ws, sandbox_kind=str(sandbox_kind) if sandbox_kind else None)
    verified_gates: list[dict[str, Any]] = []
    try:
        for gate in target_chain.gates:
            if gate_id and gate.gate_id != gate_id:
                continue
            sandbox.verify_gate(target_chain, gate)
            if gate.verdict != GateVerdict.UNKNOWN:
                enforce_verdict_evidence(gate)
            verified_gates.append(
                {
                    "gate_id": gate.gate_id,
                    "verdict": gate.verdict.value,
                    "verification_level": gate.verification_level.value,
                    "evidence_count": len(gate.evidences),
                }
            )
    finally:
        close_fn = getattr(sandbox, "close", None)
        if callable(close_fn):
            close_fn()
    return ActionResult(
        data={"chain": serialize_chain_summary(target_chain), "verified_gates": verified_gates},
        state_hint={"top_frontier_chain": chain_id, "epistemic_status": "verified", "next_tool": "wallfacer_closure"},
    )


def action_get_remediation_brief(
    manager: Any, ws_dir: Path, arguments: Mapping[str, Any], *, redactor: Redactor | None = None, sandbox_factory: Callable[..., Any] | None = None
) -> ActionResult:
    chain_id = str(arguments.get("chain_id") or "").strip()
    ws, store, target_chain = _load_deduced_chain(manager, ws_dir, arguments, chain_id)
    sandbox_kind = str(arguments.get("sandbox") or ws.verification.sandbox or "local_rule")
    if bool(arguments.get("verify", False)):
        sandbox = (sandbox_factory or build_workspace_sandbox)(store, ws, sandbox_kind=str(arguments.get("sandbox")) if arguments.get("sandbox") else None)
        try:
            for gate in target_chain.gates:
                if gate.verdict in (GateVerdict.UNKNOWN, GateVerdict.PARTIAL) and gate.stage in getattr(sandbox, "supported_stages", ()):
                    sandbox.verify_gate(target_chain, gate)
                    if gate.verdict != GateVerdict.UNKNOWN:
                        enforce_verdict_evidence(gate)
        finally:
            close_fn = getattr(sandbox, "close", None)
            if callable(close_fn):
                close_fn()
    options = MinimalCostClosurePlanner().plan_remediations(target_chain, store=store)
    brief = build_remediation_brief(
        target_chain,
        store,
        options=options,
        preferred_action=str(arguments.get("preferred_action") or "code_patch").strip(),
        sandbox_kind=sandbox_kind,
        redactor=redactor,
    )
    return ActionResult(data=brief, state_hint={"top_frontier_chain": chain_id, "next_tool": "wallfacer_closure"})


def action_close_chain(
    manager: Any, ws_dir: Path, arguments: Mapping[str, Any], *,
    redactor: Redactor | None = None, sandbox_factory: Callable[..., Any] | None = None,
    cve_runner_factory: Callable[[str | None], Any] | None = None,
    container_resolver: Callable[[Any, Any], str | None] | None = None,
) -> ActionResult:
    if bool(arguments.get("force_closed", False)):
        raise ValueError("Evidence guardrail violation: cannot force a chain to CLOSED without deterministic sandbox proof-of-closure and verifiable evidence.")
    chain_id = str(arguments.get("chain_id") or "").strip()
    apply_sandbox = bool(arguments.get("apply_sandbox", False))
    action_type = str(arguments.get("action_type") or "").strip() or None
    require_control_check = bool(arguments.get("require_control_check", True))
    include_pr_evidence = bool(arguments.get("include_pr_evidence", True))
    ws_pre = manager.load_workspace(str(ws_dir))
    container_arg = container_resolver(ws_pre, arguments.get("container")) if container_resolver else None
    ws, store, target_chain = _load_deduced_chain(manager, ws_dir, arguments, chain_id)
    options = MinimalCostClosurePlanner().plan_remediations(target_chain, store=store)
    if not apply_sandbox:
        return ActionResult(
            data={
                "chain": serialize_chain_summary(target_chain), "closed": False,
                "remediation_options": [
                    {
                        "layer": o.layer.value,
                        "title": o.title,
                        "action_type": o.action_type,
                        "estimated_cost": o.estimated_cost,
                    }
                    for o in options
                ],
            },
            state_hint={
                "top_frontier_chain": chain_id,
                "missing_for_closure": ["verified_poc_receipt", "benign_control_pass"],
                "next_tool": "wallfacer_closure",
            },
        )
    selected = select_remediation_option(options, action_type=action_type)
    v_opts = getattr(getattr(ws, "verification", None), "options", None) or {}
    has_cve_runtime = bool(container_arg or v_opts.get("sandbox_container") or v_opts.get("target_container") or cve_runner_factory is not None)
    if is_cve_chain_id(target_chain.chain_id) and has_cve_runtime:
        runner = cve_runner_factory(container_arg) if cve_runner_factory else None
        proof: ProofOfClosureResult = build_cve_runtime_verifier(ws, container_name=container_arg, runner=runner).verify_closure(store, target_chain, selected)
        if not proof.closed or not proof.evidences:
            raise ValueError(
                f"Dynamic CVE runtime proof-of-closure failed for chain '{chain_id}'; "
                "refusing to mark chain CLOSED without verified runtime closure evidence."
            )
        target_chain.mark_closed(list(proof.evidences))
    else:
        sandbox_kind = arguments.get("sandbox")
        sandbox = (sandbox_factory or build_workspace_sandbox)(store, ws, sandbox_kind=str(sandbox_kind) if sandbox_kind else None)
        try:
            proof = sandbox.verify_closure(target_chain, selected)
            if require_control_check and proof.control_passed is False:
                raise ValueError(
                    f"Benign control regression check failed for chain '{chain_id}'; "
                    "refusing to mark chain CLOSED because the remediation broke legitimate traffic."
                )
            if not proof.closed or not proof.evidences:
                raise ValueError(f"Sandbox proof-of-closure failed for chain '{chain_id}'; refusing to mark chain CLOSED without verified closure evidence.")
            target_chain.mark_closed(list(proof.evidences))
        finally:
            close_fn = getattr(sandbox, "close", None)
            if callable(close_fn):
                close_fn()
    result: dict[str, Any] = {
        "chain": serialize_chain_summary(target_chain), "closed": target_chain.status == ChainStatus.CLOSED,
        "remediation": selected.title, "action_type": selected.action_type,
        "control_passed": proof.control_passed, "evidence_count": len(proof.evidences),
    }
    if proof.control_passed is None:
        result["control_note"] = (
            "Benign control regression check was not executed (no probe profile with a control request or local_rule sandbox). "
            "Declare probes/*.probes.json with a benign control request and run against twin or live sandbox to verify legitimate traffic preservation."
        )
    if include_pr_evidence:
        result["closure_proof_markdown"] = render_pr_closure_markdown(target_chain, proof, redactor=redactor)
    return ActionResult(
        data=result,
        state_hint={
            "top_frontier_chain": chain_id,
            "epistemic_status": "verified" if result["closed"] else "effective",
            "missing_for_closure": [] if result["closed"] else ["verified_poc_receipt"],
            "next_tool": "wallfacer_orient" if result["closed"] else "wallfacer_closure",
        },
        mutated_graph=bool(result["closed"]),
    )


def action_verify_cve_runtime(
    manager: Any, ws_dir: Path, arguments: Mapping[str, Any], *,
    cve_runner_factory: Callable[[str | None], Any] | None = None,
    container_resolver: Callable[[Any, Any], str | None] | None = None,
) -> ActionResult:
    target_chain_id = str(arguments.get("chain_id") or "").strip() or None
    ws = manager.load_workspace(str(ws_dir))
    container_arg = container_resolver(ws, arguments.get("container")) if container_resolver else None
    store = SecurityGraph()
    service = WorkspacePipelineService(manager)
    overlay_stateful_findings(ws, store)
    service.sync_and_align(ws, store)
    chains = service.deduce(ws, store, include_cves=True, min_cve_severity=str(arguments.get("min_cve_severity") or "HIGH").strip().upper())
    cve_chains = [c for c in chains if is_cve_chain_id(c.chain_id)]
    if target_chain_id is not None:
        cve_chains = [c for c in cve_chains if c.chain_id == target_chain_id]
        if not cve_chains:
            raise KeyError(f"CVE chain '{target_chain_id}' not found in workspace '{ws.project_id}'.")
    runner = cve_runner_factory(container_arg) if cve_runner_factory else None
    verifier = build_cve_runtime_verifier(ws, container_name=container_arg, runner=runner, allow_remote_edr=bool(arguments.get("allow_remote_edr", False)))
    results = [verifier.verify_chain(store, chain).to_dict() for chain in cve_chains]
    return ActionResult(
        data={"project_id": ws.project_id, "verified_count": len(results), "results": results},
        state_hint={"epistemic_status": "verified", "next_tool": "wallfacer_closure"},
    )


__all__ = [
    "action_close_chain",
    "action_get_remediation_brief",
    "action_plan_choke_points",
    "action_record_gate_verdict",
    "action_replay_in_sandbox",
    "action_run_pipeline",
    "action_verify_cve_runtime",
    "action_verify_cve_runtime_tool",
    "action_verify_gate",
    "is_cve_chain_id",
]
