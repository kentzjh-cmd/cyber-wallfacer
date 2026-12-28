"""Gate verification, remediation brief, CVE runtime, and chain closure MCP tools."""

from __future__ import annotations

from typing import Any

from wallfacer.cli.mcp.protocol import is_cve_chain_id, resolve_build_workspace_sandbox
from wallfacer.closure import (
    MinimalCostClosurePlanner,
    build_remediation_brief,
    render_pr_closure_markdown,
    select_remediation_option,
)
from wallfacer.graph import SecurityGraph
from wallfacer.guardrails import enforce_verdict_evidence
from wallfacer.models import ChainStatus, GateVerdict, ProofOfClosureResult
from wallfacer.sandbox import build_cve_runtime_verifier
from wallfacer.service import WorkspacePipelineService


def handle_verify_gate(server: Any, arguments: dict[str, Any]) -> dict[str, Any]:
    ws_dir = server._resolve_workspace_path(str(arguments.get("workspace") or ""))
    chain_id = str(arguments.get("chain_id") or "").strip()
    gate_id = str(arguments.get("gate_id") or "").strip()
    ws = server._manager.load_workspace(str(ws_dir))
    store = SecurityGraph()
    service = WorkspacePipelineService(server._manager)
    server._overlay_stateful_findings(ws, store)
    service.sync_and_align(ws, store)
    include_cves = (
        bool(arguments["include_cves"]) if "include_cves" in arguments else is_cve_chain_id(chain_id)
    )
    chains = service.deduce(
        ws,
        store,
        assume_breach_node_id=str(arguments.get("assume_breach_node_id") or "").strip() or None,
        include_crown_jewels=bool(arguments.get("include_crown_jewels", False)),
        include_cves=include_cves,
        min_cve_severity=str(arguments.get("min_cve_severity") or "HIGH"),
    )
    target_chain = next((c for c in chains if c.chain_id == chain_id), None)
    if target_chain is None:
        raise KeyError(f"Chain '{chain_id}' not found in workspace '{ws.project_id}'.")
    sandbox_kind = arguments.get("sandbox")
    build_sandbox = resolve_build_workspace_sandbox()
    sandbox = build_sandbox(store, ws, sandbox_kind=str(sandbox_kind) if sandbox_kind else None)
    try:
        verified_gates: list[dict[str, Any]] = []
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
    return {
        "chain": server._serialize_chain_summary(target_chain),
        "verified_gates": verified_gates,
    }


def handle_get_remediation_brief(server: Any, arguments: dict[str, Any]) -> dict[str, Any]:
    ws_dir = server._resolve_workspace_path(str(arguments.get("workspace") or ""))
    chain_id = str(arguments.get("chain_id") or "").strip()
    preferred_action = str(arguments.get("preferred_action") or "code_patch").strip()
    ws = server._manager.load_workspace(str(ws_dir))
    store = SecurityGraph()
    service = WorkspacePipelineService(server._manager)
    server._overlay_stateful_findings(ws, store)
    service.sync_and_align(ws, store)
    include_cves = (
        bool(arguments["include_cves"]) if "include_cves" in arguments else is_cve_chain_id(chain_id)
    )
    chains = service.deduce(
        ws,
        store,
        assume_breach_node_id=str(arguments.get("assume_breach_node_id") or "").strip() or None,
        include_crown_jewels=bool(arguments.get("include_crown_jewels", False)),
        include_cves=include_cves,
        min_cve_severity=str(arguments.get("min_cve_severity") or "HIGH"),
    )
    target_chain = next((c for c in chains if c.chain_id == chain_id), None)
    if target_chain is None:
        raise KeyError(f"Chain '{chain_id}' not found in workspace '{ws.project_id}'.")
    sandbox_kind = str(arguments.get("sandbox") or ws.verification.sandbox or "local_rule")
    if bool(arguments.get("verify", False)):
        build_sandbox = resolve_build_workspace_sandbox()
        sandbox = build_sandbox(
            store, ws, sandbox_kind=str(arguments.get("sandbox")) if arguments.get("sandbox") else None
        )
        try:
            for gate in target_chain.gates:
                if gate.verdict in (
                    GateVerdict.UNKNOWN,
                    GateVerdict.PARTIAL,
                ) and gate.stage in getattr(sandbox, "supported_stages", ()):
                    sandbox.verify_gate(target_chain, gate)
                    if gate.verdict != GateVerdict.UNKNOWN:
                        enforce_verdict_evidence(gate)
        finally:
            close_fn = getattr(sandbox, "close", None)
            if callable(close_fn):
                close_fn()
    planner = MinimalCostClosurePlanner()
    options = planner.plan_remediations(target_chain, store=store)
    return build_remediation_brief(
        target_chain,
        store,
        options=options,
        preferred_action=preferred_action,
        sandbox_kind=sandbox_kind,
        redactor=server._redactor,
    )


def handle_close_chain(server: Any, arguments: dict[str, Any]) -> dict[str, Any]:
    if bool(arguments.get("force_closed", False)):
        raise ValueError(
            "Evidence guardrail violation: cannot force a chain to CLOSED without "
            "deterministic sandbox proof-of-closure and verifiable evidence."
        )
    ws_dir = server._resolve_workspace_path(str(arguments.get("workspace") or ""))
    chain_id = str(arguments.get("chain_id") or "").strip()
    apply_sandbox = bool(arguments.get("apply_sandbox", False))
    action_type = str(arguments.get("action_type") or "").strip() or None
    require_control_check = bool(arguments.get("require_control_check", True))
    include_pr_evidence = bool(arguments.get("include_pr_evidence", True))
    ws = server._manager.load_workspace(str(ws_dir))
    container_arg = server._resolve_declared_container(ws, arguments.get("container"))
    store = SecurityGraph()
    service = WorkspacePipelineService(server._manager)
    server._overlay_stateful_findings(ws, store)
    service.sync_and_align(ws, store)
    include_cves = (
        bool(arguments["include_cves"]) if "include_cves" in arguments else is_cve_chain_id(chain_id)
    )
    chains = service.deduce(
        ws,
        store,
        assume_breach_node_id=str(arguments.get("assume_breach_node_id") or "").strip() or None,
        include_crown_jewels=bool(arguments.get("include_crown_jewels", False)),
        include_cves=include_cves,
        min_cve_severity=str(arguments.get("min_cve_severity") or "HIGH"),
    )
    target_chain = next((c for c in chains if c.chain_id == chain_id), None)
    if target_chain is None:
        raise KeyError(f"Chain '{chain_id}' not found in workspace '{ws.project_id}'.")
    planner = MinimalCostClosurePlanner()
    options = planner.plan_remediations(target_chain, store=store)
    if not apply_sandbox:
        return {
            "chain": server._serialize_chain_summary(target_chain),
            "closed": False,
            "remediation_options": [
                {
                    "layer": opt.layer.value,
                    "title": opt.title,
                    "action_type": opt.action_type,
                    "estimated_cost": opt.estimated_cost,
                }
                for opt in options
            ],
        }
    selected = select_remediation_option(options, action_type=action_type)
    verification_opts = getattr(getattr(ws, "verification", None), "options", None) or {}
    has_cve_runtime = bool(
        container_arg
        or verification_opts.get("sandbox_container")
        or verification_opts.get("target_container")
        or server._cve_runner_factory is not None
    )
    if is_cve_chain_id(target_chain.chain_id) and has_cve_runtime:
        runner = server._cve_runner_factory(container_arg) if server._cve_runner_factory else None
        verifier = build_cve_runtime_verifier(ws, container_name=container_arg, runner=runner)
        proof: ProofOfClosureResult = verifier.verify_closure(store, target_chain, selected)
        if not proof.closed or not proof.evidences:
            raise ValueError(
                f"Dynamic CVE runtime proof-of-closure failed for chain '{chain_id}'; "
                "refusing to mark chain CLOSED without verified runtime closure evidence."
            )
        target_chain.mark_closed(list(proof.evidences))
    else:
        sandbox_kind = arguments.get("sandbox")
        build_sandbox = resolve_build_workspace_sandbox()
        sandbox = build_sandbox(
            store, ws, sandbox_kind=str(sandbox_kind) if sandbox_kind else None
        )
        try:
            proof = sandbox.verify_closure(target_chain, selected)
            if require_control_check and proof.control_passed is False:
                raise ValueError(
                    f"Benign control regression check failed for chain '{chain_id}'; "
                    "refusing to mark chain CLOSED because the remediation broke legitimate traffic."
                )
            if not proof.closed or not proof.evidences:
                raise ValueError(
                    f"Sandbox proof-of-closure failed for chain '{chain_id}'; "
                    "refusing to mark chain CLOSED without verified closure evidence."
                )
            target_chain.mark_closed(list(proof.evidences))
        finally:
            close_fn = getattr(sandbox, "close", None)
            if callable(close_fn):
                close_fn()
    result: dict[str, Any] = {
        "chain": server._serialize_chain_summary(target_chain),
        "closed": target_chain.status == ChainStatus.CLOSED,
        "remediation": selected.title,
        "action_type": selected.action_type,
        "control_passed": proof.control_passed,
        "evidence_count": len(proof.evidences),
    }
    if proof.control_passed is None:
        result["control_note"] = (
            "Benign control regression check was not executed (no probe profile with a "
            "control request or local_rule sandbox). Declare probes/*.probes.json with a "
            "benign control request and run against twin or live sandbox to verify "
            "legitimate traffic preservation."
        )
    if include_pr_evidence:
        result["closure_proof_markdown"] = render_pr_closure_markdown(
            target_chain, proof, redactor=server._redactor
        )
    return result


def handle_verify_cve_runtime(server: Any, arguments: dict[str, Any]) -> dict[str, Any]:
    ws_dir = server._resolve_workspace_path(str(arguments.get("workspace") or ""))
    target_chain_id = str(arguments.get("chain_id") or "").strip() or None
    min_cve_severity = str(arguments.get("min_cve_severity") or "HIGH").strip().upper()
    allow_remote_edr = bool(arguments.get("allow_remote_edr", False))

    ws = server._manager.load_workspace(str(ws_dir))
    container_arg = server._resolve_declared_container(ws, arguments.get("container"))
    store = SecurityGraph()
    service = WorkspacePipelineService(server._manager)
    server._overlay_stateful_findings(ws, store)
    service.sync_and_align(ws, store)
    chains = service.deduce(
        ws,
        store,
        include_cves=True,
        min_cve_severity=min_cve_severity,
    )
    cve_chains = [c for c in chains if is_cve_chain_id(c.chain_id)]
    if target_chain_id is not None:
        cve_chains = [c for c in cve_chains if c.chain_id == target_chain_id]
        if not cve_chains:
            raise KeyError(
                f"CVE chain '{target_chain_id}' not found in workspace '{ws.project_id}'."
            )

    runner = server._cve_runner_factory(container_arg) if server._cve_runner_factory else None
    verifier = build_cve_runtime_verifier(
        ws,
        container_name=container_arg,
        runner=runner,
        allow_remote_edr=allow_remote_edr,
    )
    results = [verifier.verify_chain(store, chain).to_dict() for chain in cve_chains]
    return {
        "project_id": ws.project_id,
        "verified_count": len(results),
        "results": results,
    }


__all__ = [
    "handle_close_chain",
    "handle_get_remediation_brief",
    "handle_verify_cve_runtime",
    "handle_verify_gate",
]
