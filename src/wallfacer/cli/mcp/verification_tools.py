"""Gate verification, remediation brief, CVE runtime, and chain closure MCP tools."""

from __future__ import annotations

from typing import Any

from wallfacer.agentcore import enforce_verdict_evidence
from wallfacer.cli.mcp.protocol import is_cve_chain_id, resolve_build_workspace_sandbox
from wallfacer.closure import (
    MinimalCostClosurePlanner,
    build_remediation_brief,
    render_pr_closure_markdown,
    select_remediation_option,
)
from wallfacer.graph import SecurityGraph
from wallfacer.models import ChainStatus, GateVerdict, ProofOfClosureResult, VerificationLevel
from wallfacer.sandbox import TwinSandbox, build_cve_runtime_verifier
from wallfacer.service import WorkspacePipelineService

VERIFICATION_TOOL_DEFINITIONS: tuple[dict[str, Any], ...] = (
    {
        "name": "wallfacer_verify_gate",
        "description": (
            "Replay isolated sandbox verification for a specific chain and gate, enforcing "
            "evidence-backed verdicts via enforce_verdict_evidence."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "workspace": {"type": "string"},
                "chain_id": {"type": "string"},
                "gate_id": {"type": "string"},
                "include_cves": {
                    "type": "boolean",
                    "description": "Include system/component CVE chains when locating chain_id (auto-enabled for ':cve:' chain IDs)",
                },
                "min_cve_severity": {
                    "type": "string",
                    "enum": ["LOW", "MEDIUM", "HIGH", "CRITICAL"],
                },
                "assume_breach_node_id": {"type": "string"},
                "include_crown_jewels": {"type": "boolean"},
                "sandbox": {"type": "string", "enum": ["local_rule", "twin", "live"]},
            },
            "required": ["workspace", "chain_id"],
        },
    },
    {
        "name": "wallfacer_get_remediation_brief",
        "description": (
            "Return a redacted, Coding-Agent-ready remediation brief (wallfacer.remediation_brief.v1) "
            "for a specific attack chain, including entry route, sink coordinates, failed gates, "
            "ranked remediations, and regression contract."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "workspace": {"type": "string", "description": "Path to workspace directory"},
                "chain_id": {"type": "string", "description": "Target attack chain ID"},
                "preferred_action": {
                    "type": "string",
                    "description": "Preferred remediation action_type (default: code_patch)",
                },
                "assume_breach_node_id": {"type": "string"},
                "include_crown_jewels": {"type": "boolean"},
                "verify": {
                    "type": "boolean",
                    "description": "Run isolated sandbox gate verification before compiling the brief",
                },
                "include_cves": {
                    "type": "boolean",
                    "description": "Include system/component CVE chains when locating chain_id (auto-enabled for ':cve:' chain IDs)",
                },
                "min_cve_severity": {
                    "type": "string",
                    "enum": ["LOW", "MEDIUM", "HIGH", "CRITICAL"],
                },
                "sandbox": {"type": "string", "enum": ["local_rule", "twin", "live"]},
            },
            "required": ["workspace", "chain_id"],
        },
    },
    {
        "name": "wallfacer_close_chain",
        "description": (
            "Plan minimal-cost remediation and verify proof-of-closure inside an isolated sandbox. "
            "Refuses to mark any chain CLOSED without deterministic sandbox proof, benign control "
            "pass (when declared), and verifiable evidence."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "workspace": {"type": "string"},
                "chain_id": {"type": "string"},
                "action_type": {
                    "type": "string",
                    "description": "Optional remediation action_type to verify (e.g. code_patch, waf_virtual_patch)",
                },
                "apply_sandbox": {
                    "type": "boolean",
                    "description": "Must be true to run sandbox proof-of-closure; false returns ranked plan only",
                },
                "force_closed": {
                    "type": "boolean",
                    "description": "Rejected by safety guardrail: evidence-less CLOSED transitions are forbidden",
                },
                "require_control_check": {
                    "type": "boolean",
                    "description": "Reject closure when a declared benign control probe fails (default: true)",
                },
                "include_pr_evidence": {
                    "type": "boolean",
                    "description": "Include PR-ready closure_proof_markdown block in output (default: true)",
                },
                "assume_breach_node_id": {"type": "string"},
                "include_crown_jewels": {"type": "boolean"},
                "include_cves": {
                    "type": "boolean",
                    "description": "Include system/component CVE chains when locating chain_id (default: false)",
                },
                "min_cve_severity": {
                    "type": "string",
                    "enum": ["LOW", "MEDIUM", "HIGH", "CRITICAL"],
                },
                "container": {
                    "type": "string",
                    "description": (
                        "Optional isolated sandbox container name for dynamic CVE proof-of-closure "
                        "(must match verification.options.sandbox_container / target_container)"
                    ),
                },
                "sandbox": {"type": "string", "enum": ["local_rule", "twin", "live"]},
            },
            "required": ["workspace", "chain_id"],
        },
    },
    {
        "name": "wallfacer_verify_cve_runtime",
        "description": (
            "Execute non-destructive dynamic P1 (EDR shell canary), P2 (UID/CapEff/read-only rootfs), "
            "and P3 (live installed package version) runtime verification for system/component CVE "
            "chains inside an explicitly declared isolated sandbox container."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "workspace": {"type": "string", "description": "Path to workspace directory"},
                "chain_id": {
                    "type": "string",
                    "description": "Optional specific CVE chain_id; omit to verify all deduced CVE chains",
                },
                "container": {
                    "type": "string",
                    "description": (
                        "Isolated sandbox container name (defaults to verification.options.sandbox_container); "
                        "it must match a container declared by the workspace"
                    ),
                },
                "min_cve_severity": {
                    "type": "string",
                    "enum": ["LOW", "MEDIUM", "HIGH", "CRITICAL"],
                    "description": "Minimum CVE severity to verify (default: HIGH)",
                },
                "allow_remote_edr": {
                    "type": "boolean",
                    "description": "Allow querying a remote EDR alert store during P1 observation (default: false)",
                },
            },
            "required": ["workspace"],
        },
    },
)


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
        if gate_id and not verified_gates:
            raise KeyError(f"Gate '{gate_id}' not found on chain '{chain_id}'.")
        target_chain.refresh_status()
        pipeline_stores = getattr(server, "_pipeline_stores", None)
        if isinstance(pipeline_stores, dict):
            cached = pipeline_stores.get(str(ws_dir.resolve()))
            if cached is not None and hasattr(cached, "save_chain"):
                cached.save_chain(target_chain)
    finally:
        if isinstance(sandbox, TwinSandbox):
            sandbox.close()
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
            if isinstance(sandbox, TwinSandbox):
                sandbox.close()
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
        if proof.chain_id != target_chain.chain_id:
            raise ValueError(
                f"Dynamic CVE proof chain_id mismatch: expected '{target_chain.chain_id}', "
                f"got '{proof.chain_id}'."
            )
        if proof.control_passed is False:
            raise ValueError(
                f"Benign control regression check failed for CVE chain '{chain_id}'; "
                "refusing to mark chain CLOSED."
            )
        if not proof.closed or not proof.evidences:
            raise ValueError(
                f"Dynamic CVE runtime proof-of-closure failed for chain '{chain_id}'; "
                "refusing to mark chain CLOSED without verified runtime closure evidence."
            )
        target_chain.mark_closed(
            list(proof.evidences),
            verification_level=VerificationLevel.SANDBOX_CONFIRMED,
        )
    else:
        sandbox_kind = arguments.get("sandbox")
        build_sandbox = resolve_build_workspace_sandbox()
        sandbox = build_sandbox(
            store, ws, sandbox_kind=str(sandbox_kind) if sandbox_kind else None
        )
        try:
            proof = sandbox.verify_closure(target_chain, selected)
            if proof.chain_id != target_chain.chain_id:
                raise ValueError(
                    f"Sandbox proof chain_id mismatch: expected '{target_chain.chain_id}', "
                    f"got '{proof.chain_id}'."
                )
            if proof.control_passed is False:
                raise ValueError(
                    f"Benign control regression check failed for chain '{chain_id}'; "
                    "refusing to mark chain CLOSED because the remediation broke legitimate traffic."
                )
            replay = proof.replay_result
            if (
                replay is None
                or not replay.probe_executed
                or not (replay.waf_blocked or not replay.sink_triggered)
            ):
                raise ValueError(
                    f"Sandbox replay did not prove chain '{chain_id}' is blocked or broken; "
                    "refusing to mark chain CLOSED."
                )
            if not proof.closed or not proof.evidences:
                raise ValueError(
                    f"Sandbox proof-of-closure failed for chain '{chain_id}'; "
                    "refusing to mark chain CLOSED without verified closure evidence."
                )
            target_chain.mark_closed(
                list(proof.evidences),
                sandbox_tier=(
                    proof.replay_result.sandbox_tier
                    if proof.replay_result is not None
                    else None
                ),
            )
        finally:
            if isinstance(sandbox, TwinSandbox):
                sandbox.close()
    pipeline_stores = getattr(server, "_pipeline_stores", None)
    if isinstance(pipeline_stores, dict):
        cached = pipeline_stores.get(str(ws_dir.resolve()))
        if cached is not None and hasattr(cached, "save_chain"):
            cached.save_chain(target_chain)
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
    "VERIFICATION_TOOL_DEFINITIONS",
    "handle_close_chain",
    "handle_get_remediation_brief",
    "handle_verify_cve_runtime",
    "handle_verify_gate",
]
