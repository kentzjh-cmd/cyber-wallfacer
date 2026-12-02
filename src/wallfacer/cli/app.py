"""Modular CLI implementation sharing the WorkspaceManager, sandbox, closure, and web services."""

from __future__ import annotations

import argparse
import json
import os
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from wallfacer.agentcore import AgentRunResult, OpenAICompatibleClient
from wallfacer.cli.sarif import chains_to_sarif
from wallfacer.closure import MinimalCostClosurePlanner
from wallfacer.collectors import default_connector_registry
from wallfacer.deduction import (
    AsyncCollaborationCoordinator,
    CodeAuditAgent,
    CodeAuditReport,
    CollaborationReport,
    WallbreakerAgentEngine,
    WallbreakerDeductionEngine,
    resolve_workspace_code_roots,
)
from wallfacer.graph import (
    ConfigReconAgent,
    ConfigReconReport,
    DeterministicEntityAligner,
    GraphStore,
    LLMEntityAligner,
    Neo4jGraphStore,
    SecurityGraph,
    resolve_neo4j_config,
    resolve_workspace_config_roots,
)
from wallfacer.models import (
    AttackChain,
    ChainStatus,
    CollaborationBudget,
    ConnectorMode,
    ControlLayer,
    DataSourceConfig,
    DeploymentBinding,
    KillChainStage,
    RelationType,
    SecurityEdge,
    VerificationLevel,
)
from wallfacer.sandbox import (
    LiveHttpSandbox,
    LocalRuleSandbox,
    VerificationSandbox,
    load_probe_profile,
)
from wallfacer.web import WebServerConfig, create_workbench_server
from wallfacer.workspace import (
    LocalWorkspaceManager,
    WorkspaceStatus,
    load_env_local,
    save_run_audit,
)


def _merged_neo4j_env(workspace_dir: str | None = None) -> dict[str, str]:
    """Merge Neo4j settings: ``workspace/.env.local`` > ``cwd/.env.local`` > ``os.environ``."""
    merged: dict[str, str] = dict(os.environ)
    merged.update(load_env_local(Path.cwd()))
    if workspace_dir:
        merged.update(load_env_local(workspace_dir))
    return merged


def _build_store(store_mode: str, workspace_dir: str | None = None) -> tuple[GraphStore, bool]:
    """Build a graph store instance and indicate whether it requires closing."""
    if store_mode == "neo4j":
        merged_env = _merged_neo4j_env(workspace_dir)
        store = Neo4jGraphStore.from_env(merged_env, verify_connectivity=True)
        try:
            store.ensure_constraints()
        except Exception:
            store.close()
            raise
        return store, True
    return SecurityGraph(), False


def _build_llm_client(workspace_dir: str) -> OpenAICompatibleClient:
    """Resolve OpenAI-compatible LLM credentials from ``.env.local`` or process env."""
    env_local = load_env_local(workspace_dir)
    base_url = env_local.get("WALLFACER_LLM_BASE_URL") or os.environ.get("WALLFACER_LLM_BASE_URL", "")
    model = env_local.get("WALLFACER_LLM_MODEL") or os.environ.get("WALLFACER_LLM_MODEL", "")
    api_key = env_local.get("WALLFACER_LLM_API_KEY") or os.environ.get("WALLFACER_LLM_API_KEY")
    if not base_url or not model:
        raise ValueError(
            "WALLFACER_LLM_BASE_URL and WALLFACER_LLM_MODEL must be set in .env.local or environment "
            "when --use-llm is enabled."
        )
    return OpenAICompatibleClient(base_url=base_url, model=model, api_key=api_key)


def _serialize_status(status: WorkspaceStatus) -> dict[str, Any]:
    return {
        "project_id": status.project_id,
        "workspace_name": status.workspace_name,
        "source_statuses": {k: v.value for k, v in status.source_statuses.items()},
        "node_count": status.node_count,
        "edge_count": status.edge_count,
        "unaligned_node_ids": list(status.unaligned_node_ids),
        "chain_counts_by_status": {k.value: v for k, v in status.chain_counts_by_status.items()},
    }


def _serialize_chain(chain: AttackChain) -> dict[str, Any]:
    return {
        "chain_id": chain.chain_id,
        "project_id": chain.project_id,
        "target_node_id": chain.target_node_id,
        "anchor_node_id": chain.anchor_node_id,
        "status": chain.status.value,
        "broken_stage": chain.broken_stage.value if chain.broken_stage else None,
        "verification_level": chain.verification_level.value,
        "path_node_ids": list(chain.path_node_ids),
        "blast_radius_node_ids": list(chain.blast_radius_node_ids),
        "gates": [
            {
                "gate_id": gate.gate_id,
                "priority": gate.priority,
                "stage": gate.stage.value,
                "layer": gate.layer.value,
                "verdict": gate.verdict.value,
                "verification_level": gate.verification_level.value,
                "description": gate.description,
                "evidences": [
                    {"source": ev.source, "location": ev.location, "summary": ev.summary}
                    for ev in gate.evidences
                ],
            }
            for gate in chain.ordered_gates()
        ],
        "remediations": [
            {
                "layer": r.layer.value,
                "title": r.title,
                "action_type": r.action_type,
                "estimated_cost": r.estimated_cost,
                "time_to_apply": r.time_to_apply,
                "target_stage": r.target_stage.value if r.target_stage else None,
                "patch_preview": r.patch_preview,
            }
            for r in chain.remediations
        ],
        "closure_evidences": [
            {"source": ev.source, "location": ev.location, "summary": ev.summary}
            for ev in chain.closure_evidences
        ],
    }


def _merge_unique_edges(
    existing: Sequence[SecurityEdge],
    incoming: Sequence[SecurityEdge],
) -> list[SecurityEdge]:
    """Deduplicate edges by ``(source_id, target_id, relation)`` keeping the latest edge."""
    by_key: dict[tuple[str, str, str], SecurityEdge] = {}
    for edge in (*existing, *incoming):
        rel_val = (
            edge.relation.value
            if isinstance(edge.relation, RelationType)
            else str(edge.relation)
        )
        by_key[(edge.source_id, edge.target_id, rel_val)] = edge
    return list(by_key.values())


def _serialize_audit_report(report: CodeAuditReport) -> dict[str, Any]:
    return {
        "project_id": report.project_id,
        "audited_endpoints": list(report.audited_endpoints),
        "discovered_sink_ids": list(report.discovered_sink_ids),
        "total_sink_count": report.total_sink_count,
        "active_sink_count": report.active_sink_count,
        "suppressed_sink_count": report.suppressed_sink_count,
        "linked_call_edges": report.linked_call_edges,
        "agent_runs_count": len(report.agent_runs),
        "batch_errors": dict(report.batch_errors),
    }


def _serialize_recon_report(report: ConfigReconReport) -> dict[str, Any]:
    return {
        "project_id": report.project_id,
        "inspected_targets": list(report.inspected_targets),
        "unaligned_before": list(report.unaligned_before),
        "unaligned_after": list(report.unaligned_after),
        "created_edges_count": len(report.created_edges),
        "discovered_node_ids": list(report.discovered_node_ids),
        "enriched_node_ids": list(report.enriched_node_ids),
        "agent_runs_count": len(report.agent_runs),
        "batch_errors": dict(report.batch_errors),
    }


def _render_recon_report(
    status: WorkspaceStatus,
    report: ConfigReconReport,
    aligned_edges_count: int,
    fmt: str,
) -> str:
    if fmt == "json":
        return json.dumps(
            {
                "aligned_edges_count": aligned_edges_count,
                "workspace": _serialize_status(status),
                "recon": _serialize_recon_report(report),
            },
            indent=2,
            ensure_ascii=False,
        )
    if fmt == "markdown":
        lines = [
            f"# Cyber Wallfacer Config Recon & Alignment: {status.workspace_name} (`{status.project_id}`)",
            "",
            f"- Aligned Cross-Layer Edges: **{aligned_edges_count}** | Recon Edges Added: **{len(report.created_edges)}**",
            f"- Inspected Gap Targets: `{list(report.inspected_targets)}`",
            f"- Discovered Nodes: `{list(report.discovered_node_ids)}` | Enriched Nodes: `{list(report.enriched_node_ids)}`",
            f"- Unaligned Before -> After: `{len(report.unaligned_before)}` -> `{len(report.unaligned_after)}`",
            f"- Agent Runs Executed: **{len(report.agent_runs)}**",
        ]
        return "\n".join(lines)
    return "\n".join(
        [
            f"Workspace: {status.workspace_name} ({status.project_id})",
            f"Aligned Cross-Layer Edges: {aligned_edges_count} (recon +{len(report.created_edges)})",
            f"Inspected Gap Targets ({len(report.inspected_targets)}): {list(report.inspected_targets)}",
            f"Discovered Nodes: {list(report.discovered_node_ids)} | Enriched: {list(report.enriched_node_ids)}",
            f"Unaligned Nodes: {list(report.unaligned_after)}",
        ]
    )


def _render_audit_report(
    status: WorkspaceStatus,
    report: CodeAuditReport,
    fmt: str,
) -> str:
    if fmt == "json":
        return json.dumps(
            {
                "workspace": _serialize_status(status),
                "audit": _serialize_audit_report(report),
            },
            indent=2,
            ensure_ascii=False,
        )
    if fmt == "markdown":
        lines = [
            f"# Cyber Wallfacer Code Audit: {status.workspace_name} (`{status.project_id}`)",
            "",
            f"- Audited Endpoints: `{list(report.audited_endpoints)}`",
            f"- Newly Discovered Sinks: `{list(report.discovered_sink_ids)}`",
            (
                f"- Code Sinks: **{report.active_sink_count}** active / **{report.suppressed_sink_count}** suppressed "
                f"(total {report.total_sink_count}) | Endpoint->Sink CALLS Edges: **{report.linked_call_edges}**"
            ),
            f"- Agent Runs Executed: **{len(report.agent_runs)}**",
        ]
        return "\n".join(lines)
    return "\n".join(
        [
            f"Workspace: {status.workspace_name} ({status.project_id})",
            f"Audited Endpoints ({len(report.audited_endpoints)}): {list(report.audited_endpoints)}",
            f"Discovered Sinks ({len(report.discovered_sink_ids)}): {list(report.discovered_sink_ids)}",
            (
                f"Code Sinks: {report.active_sink_count} active / {report.suppressed_sink_count} suppressed "
                f"(total {report.total_sink_count}) | CALLS Edges: {report.linked_call_edges}"
            ),
        ]
    )


def _serialize_collaboration_report(report: CollaborationReport) -> dict[str, Any]:
    return {
        "tasks_count": len(report.tasks),
        "observations_count": len(report.observations),
        "cancelled_task_ids": list(report.cancelled_task_ids),
        "closure_proofs_count": len(report.closure_proofs),
        "closed_chains_count": sum(1 for p in report.closure_proofs if p.closed),
        "rounds_by_gate": dict(report.rounds_by_gate),
        "budget_exhausted_reason": report.budget_exhausted_reason,
        "errors": list(report.errors),
    }


def _render_report(
    status: WorkspaceStatus,
    chains: list[AttackChain],
    fmt: str,
    aligned_edges_count: int = 0,
    collaboration_report: CollaborationReport | None = None,
) -> str:
    if fmt == "sarif":
        return json.dumps(chains_to_sarif(status, chains), indent=2, ensure_ascii=False)
    if fmt == "json":
        payload: dict[str, Any] = {
            "workspace": _serialize_status(status),
            "aligned_edges_count": aligned_edges_count,
            "chains": [_serialize_chain(c) for c in chains],
        }
        if collaboration_report is not None:
            payload["collaboration"] = _serialize_collaboration_report(collaboration_report)
        return json.dumps(
            payload,
            indent=2,
            ensure_ascii=False,
        )

    is_md = fmt == "markdown"
    lines: list[str] = []
    if is_md:
        lines.append(f"# Cyber Wallfacer Report: {status.workspace_name} (`{status.project_id}`)")
        lines.append("")
        lines.append("## Workspace Summary")
        lines.append(
            f"- Nodes: **{status.node_count}** | Edges: **{status.edge_count}** | "
            f"Aligned Cross-Layer Edges: **{aligned_edges_count}**"
        )
        lines.append(f"- Unaligned Nodes: `{status.unaligned_node_ids}`")
        lines.append(
            "- Sources: "
            + ", ".join(f"`{sid}={st.value}`" for sid, st in status.source_statuses.items())
        )
        lines.append("")
        lines.append("## Deduced Attack Chains (Kill Chain P1 -> P2 -> P3)")
    else:
        lines.append(f"Workspace: {status.workspace_name} ({status.project_id})")
        lines.append(
            f"Graph: {status.node_count} nodes, {status.edge_count} edges, {aligned_edges_count} aligned"
        )
        lines.append(
            "Sources: " + ", ".join(f"{sid}={st.value}" for sid, st in status.source_statuses.items())
        )
        lines.append("")

    for chain in chains:
        broken = chain.broken_stage.value if chain.broken_stage else "none"
        if is_md:
            lines.append(f"### Chain `{chain.chain_id}`")
            lines.append(
                f"- Status: **{chain.status.value}** | Broken Stage: `{broken}` | "
                f"Verification: `{chain.verification_level.value}`"
            )
            lines.append(f"- Path: `{' -> '.join(chain.path_node_ids)}`")
            lines.append(f"- Blast Radius: `{chain.blast_radius_node_ids}`")
            lines.append("- Gates (P1 -> P2 -> P3):")
        else:
            lines.append(f"[{chain.status.value.upper()}] {chain.chain_id} (broken_stage={broken})")
            lines.append(f"  Path: {' -> '.join(chain.path_node_ids)}")
            lines.append(f"  Blast Radius: {', '.join(chain.blast_radius_node_ids) or 'none'}")

        for gate in chain.ordered_gates():
            ev_summary = "; ".join(f"[{e.source}] {e.summary}" for e in gate.evidences)
            if is_md:
                lines.append(
                    f"  - `P{gate.priority}` `{gate.stage.value}` (`{gate.layer.value}`) -> "
                    f"**{gate.verdict.value}**: {gate.description} ({ev_summary})"
                )
            else:
                lines.append(
                    f"    P{gate.priority} {gate.stage.value} ({gate.layer.value}): "
                    f"{gate.verdict.value} - {gate.description}"
                )

        if chain.remediations:
            if is_md:
                lines.append("- Ranked Remediations:")
                for rem in chain.remediations:
                    lines.append(
                        f"  - `[{rem.estimated_cost}/{rem.time_to_apply}]` `{rem.action_type}`: {rem.title}"
                    )
            else:
                lines.append("  Remediations:")
                for rem in chain.remediations:
                    lines.append(f"    [{rem.estimated_cost}/{rem.time_to_apply}] {rem.action_type}: {rem.title}")

        if chain.closure_evidences:
            closure_summary = "; ".join(f"[{e.source}] {e.summary}" for e in chain.closure_evidences)
            if is_md:
                lines.append(f"- Proof-of-Closure: {closure_summary}")
            else:
                lines.append(f"  Proof-of-Closure: {closure_summary}")

        lines.append("")

    return "\n".join(lines).rstrip()


def _resolve_secret(env: dict[str, str], source: DataSourceConfig) -> str:
    """Return the first non-empty secret value bound to a data source."""
    for key in source.secret_env_keys:
        value = env.get(key) or os.environ.get(key)
        if value:
            return value
    return ""


def _pull_live_source(
    ws: Any,
    source: DataSourceConfig,
    env: dict[str, str],
) -> tuple[list[str], str]:
    """Materialise a fresh snapshot for one online data source.

    Returns the written file paths and a short status message.
    """
    provider = source.provider.strip().lower()
    location = source.location or ""
    if not location:
        return [], "no location configured"
    target = Path(location)
    if not target.is_absolute():
        target = Path(ws.root_dir) / location
    options = dict(source.options)
    password = _resolve_secret(env, source)

    if provider in ("safeline", "safeline-ce", "chaitin"):
        from wallfacer.collectors.live import SafeLineClient, SafeLineSnapshotExporter

        base_url = str(options.get("api_base_url") or os.environ.get("SAFELINE_CONSOLE") or "")
        if not base_url:
            return [], "options.api_base_url is required for the safeline provider"
        client = SafeLineClient(
            base_url=base_url,
            username=str(options.get("username") or "admin"),
            password=password,
            timeout=int(options.get("timeout") or 30),
        )
        client.login()
        written = SafeLineSnapshotExporter(client=client, out_dir=target).export()
        return [str(path) for path in written], f"safeline snapshot refreshed ({len(written)} files)"

    if provider in ("wazuh", "wazuh-manager", "oss-edr"):
        from wallfacer.collectors.live import WazuhClient, WazuhSnapshotExporter

        base_url = str(options.get("api_base_url") or "")
        if not base_url:
            return [], "options.api_base_url is required for the wazuh provider"
        wazuh_client = WazuhClient(
            base_url=base_url,
            username=str(options.get("username") or "wazuh-wui"),
            password=password,
            timeout=int(options.get("timeout") or 30),
        )
        wazuh_client.login()
        written = WazuhSnapshotExporter(client=wazuh_client, out_dir=target).export()
        return [str(path) for path in written], f"wazuh snapshot refreshed ({len(written)} files)"

    return [], f"provider '{provider}' has no live pull adapter"


def _build_sandbox(
    store: GraphStore,
    workspace: Any,
    sandbox_kind: str | None = None,
) -> VerificationSandbox:
    """Instantiate the verification sandbox declared by the workspace manifest.

    ``verification.sandbox: live`` selects the real-target HTTP probe sandbox
    and requires ``verification.probe_profile`` to point at a probe profile
    inside the workspace directory.
    """
    kind = sandbox_kind or getattr(getattr(workspace, "verification", None), "sandbox", "")
    if kind == "live":
        profile_rel = getattr(getattr(workspace, "verification", None), "probe_profile", "")
        if not profile_rel:
            print(
                "Error: verification.sandbox is 'live' but verification.probe_profile is empty.",
                file=sys.stderr,
            )
            raise SystemExit(2)
        profile_path = Path(profile_rel)
        if not profile_path.is_absolute():
            profile_path = Path(workspace.root_dir) / profile_rel
        if not profile_path.is_file():
            print(f"Error: probe profile not found: {profile_path}", file=sys.stderr)
            raise SystemExit(2)
        options = getattr(getattr(workspace, "verification", None), "options", None) or {}
        allow_remote = bool(options.get("allow_remote", False))
        try:
            profile = load_probe_profile(profile_path, allow_remote=allow_remote)
            return LiveHttpSandbox(
                store,
                project_id=workspace.project_id,
                profile=profile,
                allow_remote=allow_remote,
            )
        except ValueError as exc:
            print(f"Error: unsafe or invalid probe profile: {exc}", file=sys.stderr)
            raise SystemExit(2) from exc
    return LocalRuleSandbox(store, project_id=workspace.project_id)


def _verify_chains(
    store: GraphStore,
    project_id: str,
    chains: list[AttackChain],
    chain_id: str | None = None,
    sandbox: VerificationSandbox | None = None,
) -> list[AttackChain]:
    """Replay the WAF / initial-access gate of every chain that still needs it.

    A chain is skipped when it is closed or when its target gate already carries
    a sandbox-confirmed verdict. A chain that is merely *mitigated* still needs
    verification: the WAF gate is ``PARTIAL`` exactly when candidate rules were
    matched and only a replay can decide whether the parser differential bites.
    """
    verifier = sandbox or LocalRuleSandbox(store, project_id=project_id)
    selected = [c for c in chains if chain_id is None or c.chain_id == chain_id]
    for chain in selected:
        if chain.status == ChainStatus.CLOSED:
            continue
        target_gate = next(
            (g for g in chain.ordered_gates() if g.stage == KillChainStage.WAF_BYPASS),
            None,
        )
        if target_gate is None:
            target_gate = next(
                (g for g in chain.ordered_gates() if g.stage == KillChainStage.INITIAL_ACCESS),
                None,
            )
        if target_gate is None:
            continue
        if target_gate.verification_level == VerificationLevel.SANDBOX_CONFIRMED:
            continue
        verifier.verify_gate(chain, target_gate)
        store.save_chain(chain)
    return selected


def _close_chains(
    store: GraphStore,
    project_id: str,
    chains: list[AttackChain],
    chain_id: str | None = None,
    apply_sandbox: bool = False,
    sandbox: VerificationSandbox | None = None,
) -> list[AttackChain]:
    """Plan minimal-cost remediations and optionally verify closure for exploitable chains.

    Chains that are already ``MITIGATED``, ``NEEDS_SANDBOX_CHECK``, or ``CLOSED``
    are skipped so closure never re-labels a merely mitigated or unverified chain
    as ``CLOSED``.
    """
    closer = sandbox or LocalRuleSandbox(store, project_id=project_id)
    planner = MinimalCostClosurePlanner()
    selected = [c for c in chains if chain_id is None or c.chain_id == chain_id]
    for chain in selected:
        if chain.status != ChainStatus.EXPLOITABLE:
            continue
        options = planner.plan_remediations(chain)
        if apply_sandbox and options:
            for opt in options:
                proof = planner.close_chain(chain, opt, closer)
                if proof.closed:
                    break
        store.save_chain(chain)
    return selected


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="wallfacer",
        description="Cyber Wallfacer (面壁者) blue-team Kill Chain reverse-deduction CLI.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    # workspace
    ws_parser = sub.add_parser("workspace", help="Manage project workspaces")
    ws_sub = ws_parser.add_subparsers(dest="subcommand", required=True)

    ws_init = ws_sub.add_parser("init", help="Initialize a new project workspace")
    ws_init.add_argument("dir", help="Target workspace directory")
    ws_init.add_argument("--name", required=True, help="Human-readable project name")
    ws_init.add_argument("--project-id", required=True, help="Unique project namespace ID")

    ws_status = ws_sub.add_parser("status", help="Inspect workspace health and graph summary")
    ws_status.add_argument("--workspace", required=True, help="Path to workspace directory")
    ws_status.add_argument("--store", choices=("memory", "neo4j"), default="memory")

    ws_reset = ws_sub.add_parser("reset", help="Clear persisted graph nodes and chains for workspace")
    ws_reset.add_argument("--workspace", required=True, help="Path to workspace directory")
    ws_reset.add_argument("--store", choices=("memory", "neo4j"), default="memory")

    # graph
    graph_parser = sub.add_parser("graph", help="Inspect persistent Neo4j graph store")
    graph_sub = graph_parser.add_subparsers(dest="subcommand", required=True)

    graph_check = graph_sub.add_parser("check", help="Verify Neo4j Bolt connectivity and schema constraints")
    graph_check.add_argument(
        "--workspace",
        default=None,
        help="Optional workspace directory to inspect project stats and .env.local",
    )

    # source
    src_parser = sub.add_parser("source", help="Manage 5-layer workspace data sources")
    src_sub = src_parser.add_subparsers(dest="subcommand", required=True)

    src_add = src_sub.add_parser("add", help="Register or update a data source")
    src_add.add_argument("--workspace", required=True)
    src_add.add_argument("--id", required=True, dest="source_id")
    src_add.add_argument("--layer", required=True, choices=[layer.value for layer in ControlLayer])
    src_add.add_argument("--provider", required=True)
    src_add.add_argument("--location", required=True)
    src_add.add_argument(
        "--mode",
        choices=[m.value for m in ConnectorMode],
        default=ConnectorMode.OFFLINE_SNAPSHOT.value,
    )

    src_check = src_sub.add_parser("check", help="Validate connectivity or snapshot readability")
    src_check.add_argument("--workspace", required=True)

    src_sync = src_sub.add_parser("sync", help="Collect snapshots and sync into graph store")
    src_sync.add_argument("--workspace", required=True)
    src_sync.add_argument("--store", choices=("memory", "neo4j"), default="memory")

    src_pull = src_sub.add_parser(
        "pull",
        help="Pull fresh snapshots from live control planes (SafeLine, Wazuh)",
    )
    src_pull.add_argument("--workspace", required=True)
    src_pull.add_argument("--source", default=None, help="Optional source_id filter")

    src_cat = src_sub.add_parser("catalog", help="List supported multi-provider connectors & required inputs")
    src_cat.add_argument("--layer", choices=[layer.value for layer in ControlLayer], default=None)

    # binding
    bind_parser = sub.add_parser("binding", help="Manage declarative code-to-cloud deployment bindings")
    bind_sub = bind_parser.add_subparsers(dest="subcommand", required=True)

    bind_add = bind_sub.add_parser("add", help="Register or update a DeploymentBinding in wallfacer.yaml")
    bind_add.add_argument("--workspace", required=True)
    bind_add.add_argument("--id", required=True, dest="binding_id")
    bind_add.add_argument("--service", default="")
    bind_add.add_argument("--repo-path", default="")
    bind_add.add_argument("--network-scope", default="")
    bind_add.add_argument("--deployment-kind", default="")
    bind_add.add_argument("--ingress-id", action="append", default=[], dest="ingress_ids")
    bind_add.add_argument("--proxy-host", default="")
    bind_add.add_argument("--container-id", action="append", default=[], dest="container_ids")
    bind_add.add_argument("--host-id", action="append", default=[], dest="host_ids")
    bind_add.add_argument("--image", default="")
    bind_add.add_argument("--cluster", default="")
    bind_add.add_argument("--namespace", default="")
    bind_add.add_argument("--iam-role-id", default="")
    bind_add.add_argument("--notes", default="")

    bind_list = bind_sub.add_parser("list", help="List deployment bindings configured in wallfacer.yaml")
    bind_list.add_argument("--workspace", required=True)

    # align
    align_p = sub.add_parser("align", help="Run cross-layer entity alignment and optional ConfigReconAgent")
    align_p.add_argument("--workspace", required=True)
    align_p.add_argument(
        "--target-file",
        action="append",
        default=[],
        dest="target_files",
        help="Optional relative config/IaC file path to scope recon (repeatable)",
    )
    align_p.add_argument("--use-llm", action="store_true", help="Augment alignment with ConfigReconAgent")
    align_p.add_argument(
        "--fast-align",
        action="store_true",
        help="Use single-turn LLMEntityAligner fast path instead of multi-turn ConfigReconAgent",
    )
    align_p.add_argument("--save-run", action="store_true", help="Persist redacted audit bundle under runs/")
    align_p.add_argument("--runs-dir", default=None, help="Optional custom output directory for run bundles")
    align_p.add_argument("--format", choices=("json", "text", "markdown"), default="json")
    align_p.add_argument("--store", choices=("memory", "neo4j"), default="memory")

    # audit
    aud_p = sub.add_parser("audit", help="Run static AST and optional local-agent code audit")
    aud_p.add_argument("--workspace", required=True)
    aud_p.add_argument(
        "--target-file",
        action="append",
        default=[],
        dest="target_files",
        help="Optional relative source file path to scope audit (repeatable)",
    )
    aud_p.add_argument("--use-llm", action="store_true", help="Use CodeAuditAgent with AgentHarness")
    aud_p.add_argument("--save-run", action="store_true", help="Persist redacted audit bundle under runs/")
    aud_p.add_argument("--runs-dir", default=None, help="Optional custom output directory for run bundles")
    aud_p.add_argument("--format", choices=("text", "json", "markdown"), default="text")
    aud_p.add_argument("--store", choices=("memory", "neo4j"), default="memory")

    # deduce
    ded_p = sub.add_parser("deduce", help="Run Wallbreaker P1->P2->P3 reverse deduction")
    ded_p.add_argument("--workspace", required=True)
    ded_p.add_argument("--target", default=None, help="Optional CODE_SINK node_id")
    ded_p.add_argument("--use-llm", action="store_true", help="Use WallbreakerAgentEngine on uncertain chains")
    ded_p.add_argument(
        "--collaborate",
        action="store_true",
        help="Use async dual-agent blackboard collaboration (ThreatStrategistAgent <-> VerificationExecutorAgent)",
    )
    ded_p.add_argument("--max-rounds", type=int, default=3, help="Max Strategist-Verifier rounds per gate")
    ded_p.add_argument("--max-concurrency", type=int, default=4, help="Max concurrent sandbox verifications")
    ded_p.add_argument("--save-run", action="store_true", help="Persist redacted audit bundle under runs/")
    ded_p.add_argument("--runs-dir", default=None, help="Optional custom output directory for run bundles")
    ded_p.add_argument("--format", choices=("text", "json", "markdown", "sarif"), default="text")
    ded_p.add_argument("--store", choices=("memory", "neo4j"), default="memory")
    ded_p.add_argument(
        "--sandbox",
        choices=("local_rule", "live"),
        default=None,
        help="Verification backend; defaults to the workspace manifest setting",
    )

    # verify
    ver_p = sub.add_parser("verify", help="Verify exploitable candidates in local rule sandbox")
    ver_p.add_argument("--workspace", required=True)
    ver_p.add_argument("--chain", default=None, help="Optional chain_id filter")
    ver_p.add_argument("--use-llm", action="store_true", help="Enable LLM ThreatStrategistAgent when --collaborate is set")
    ver_p.add_argument(
        "--collaborate",
        action="store_true",
        help="Use async dual-agent blackboard collaboration for sandbox verification",
    )
    ver_p.add_argument("--max-rounds", type=int, default=3, help="Max Strategist-Verifier rounds per gate")
    ver_p.add_argument("--max-concurrency", type=int, default=4, help="Max concurrent sandbox verifications")
    ver_p.add_argument("--save-run", action="store_true", help="Persist redacted audit bundle under runs/")
    ver_p.add_argument("--runs-dir", default=None, help="Optional custom output directory for run bundles")
    ver_p.add_argument("--format", choices=("text", "json", "markdown", "sarif"), default="text")
    ver_p.add_argument("--store", choices=("memory", "neo4j"), default="memory")
    ver_p.add_argument(
        "--sandbox",
        choices=("local_rule", "live"),
        default=None,
        help="Verification backend; defaults to the workspace manifest setting",
    )

    # close
    cls_p = sub.add_parser("close", help="Plan minimal-cost patches and run proof-of-closure")
    cls_p.add_argument("--workspace", required=True)
    cls_p.add_argument("--chain", default=None, help="Optional chain_id filter")
    cls_p.add_argument("--apply-sandbox", action="store_true", help="Verify closure inside sandbox")
    cls_p.add_argument("--save-run", action="store_true", help="Persist redacted audit bundle under runs/")
    cls_p.add_argument("--runs-dir", default=None, help="Optional custom output directory for run bundles")
    cls_p.add_argument("--format", choices=("text", "json", "markdown", "sarif"), default="text")
    cls_p.add_argument("--store", choices=("memory", "neo4j"), default="memory")
    cls_p.add_argument(
        "--sandbox",
        choices=("local_rule", "live"),
        default=None,
        help="Verification backend; defaults to the workspace manifest setting",
    )

    # run
    run_p = sub.add_parser("run", help="Sync, align, and deduce all sinks end-to-end")
    run_p.add_argument("--workspace", required=True)
    run_p.add_argument("--target", default=None, help="Optional CODE_SINK node_id")
    run_p.add_argument("--verify", action="store_true", help="Run sandbox verification after deduction")
    run_p.add_argument("--close", action="store_true", help="Plan and verify minimal-cost closure")
    run_p.add_argument(
        "--audit-code",
        action="store_true",
        help="Run CodeAuditAgent after config recon/alignment and before deduction",
    )
    run_p.add_argument(
        "--recon-config",
        action="store_true",
        help="Run ConfigReconAgent multi-turn config reconnaissance before deduction",
    )
    run_p.add_argument(
        "--fast-align",
        action="store_true",
        help="Use single-turn LLMEntityAligner fast path when --use-llm is set without --recon-config",
    )
    run_p.add_argument("--use-llm", action="store_true", help="Use ConfigReconAgent and WallbreakerAgentEngine")
    run_p.add_argument(
        "--collaborate",
        action="store_true",
        help="Use async dual-agent blackboard collaboration (ThreatStrategistAgent <-> VerificationExecutorAgent)",
    )
    run_p.add_argument("--max-rounds", type=int, default=3, help="Max Strategist-Verifier rounds per gate")
    run_p.add_argument("--max-concurrency", type=int, default=4, help="Max concurrent sandbox verifications")
    run_p.add_argument("--save-run", action="store_true", help="Persist redacted audit bundle under runs/")
    run_p.add_argument("--runs-dir", default=None, help="Optional custom output directory for run bundles")
    run_p.add_argument("--format", choices=("text", "json", "markdown", "sarif"), default="text")
    run_p.add_argument("--store", choices=("memory", "neo4j"), default="memory")
    run_p.add_argument(
        "--sandbox",
        choices=("local_rule", "live"),
        default=None,
        help="Verification backend; defaults to the workspace manifest setting",
    )

    # lab
    lab_p = sub.add_parser(
        "lab",
        help="Build and operate the templated sandbox verification environment",
    )
    lab_sub = lab_p.add_subparsers(dest="subcommand", required=True)
    lab_init = lab_sub.add_parser(
        "init",
        help="Scaffold a project-local verification environment document",
    )
    lab_init.add_argument("--workspace", required=True, help="Workspace directory")
    lab_init.add_argument(
        "--template",
        default="",
        help="Template to seed from (defaults to the built-in KVM/Node template)",
    )
    lab_init.add_argument("--force", action="store_true", help="Overwrite an existing document")
    for name, help_text in (
        ("render", "Render the build artifacts of the environment"),
        ("build", "Materialise the target disk, seed image and source CD"),
        ("up", "Start the components and boot the verification target"),
        ("down", "Stop the verification target and the components"),
        ("status", "Show the state of the verification environment"),
        ("destroy", "Stop everything and remove the generated state"),
    ):
        lab_cmd = lab_sub.add_parser(name, help=help_text)
        lab_cmd.add_argument("--workspace", required=True, help="Workspace directory")
        lab_cmd.add_argument(
            "--state-dir",
            default="",
            help="Directory holding the generated state (default <workspace>/.lab)",
        )
        if name == "up":
            lab_cmd.add_argument(
                "--no-wait",
                action="store_true",
                help="Do not wait for SSH and the target health endpoint",
            )
        if name in ("render", "build"):
            lab_cmd.add_argument(
                "--json", action="store_true", help="Emit machine readable output"
            )

    # serve
    srv_p = sub.add_parser("serve", help="Launch local localhost Web workbench")
    srv_p.add_argument("--workspace", action="append", default=[], help="Workspace directory to preload")
    srv_p.add_argument("--host", default="127.0.0.1")
    srv_p.add_argument("--port", type=int, default=8765)
    srv_p.add_argument("--store", choices=("memory", "neo4j"), default="memory")

    return parser


def _lab_scaffold_path(template: str, workspace_dir: Path) -> Path:
    """Resolve the template used to seed a project-local environment document."""
    from wallfacer.lab.template import package_template_dir, repository_root

    if template:
        candidate = Path(template).expanduser()
        if candidate.is_absolute():
            return candidate
        for root in (workspace_dir, repository_root(), package_template_dir().parent):
            resolved = root / candidate
            if resolved.is_file():
                return resolved
        raise FileNotFoundError(f"template {template!r} not found")
    return package_template_dir() / "kvm-node.yaml"


def _run_lab_command(manager: LocalWorkspaceManager, args: Any) -> int:
    """Execute a ``wallfacer lab`` subcommand."""
    from wallfacer.lab import LabBuildError, TemplateError, describe_status, load_builder
    from wallfacer.lab.template import read_document
    from wallfacer.workspace import load_env_local

    workspace_dir = Path(args.workspace).expanduser().resolve()
    if not workspace_dir.is_dir():
        print(f"Error: workspace not found: {workspace_dir}", file=sys.stderr)
        return 2

    if args.subcommand == "init":
        target_file = workspace_dir / "environment.yaml"
        if target_file.exists() and not args.force:
            print(
                f"Error: {target_file} already exists (use --force to overwrite)",
                file=sys.stderr,
            )
            return 2
        try:
            source = _lab_scaffold_path(args.template, workspace_dir)
        except FileNotFoundError as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 2
        if not source.is_file():
            print(f"Error: template not found: {source}", file=sys.stderr)
            return 2
        document = read_document(source)
        target_file.write_text(
            json.dumps(document, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
        )
        print(f"verification environment written to {target_file}")
        print("reference it from wallfacer.yaml:")
        print("  verification:")
        print("    environment:")
        print("      file: environment.yaml")
        return 0

    try:
        ws = manager.load_workspace(str(workspace_dir))
    except (OSError, ValueError) as exc:
        print(f"Error: cannot load the workspace manifest: {exc}", file=sys.stderr)
        return 2

    reference = ws.verification.environment
    if not reference.template and not reference.file:
        print(
            "Error: the workspace manifest declares no verification.environment.\n"
            "Add it under 'verification:' in wallfacer.yaml, for example:\n"
            "  verification:\n"
            "    environment:\n"
            "      template: templates/juice-shop-node.yaml",
            file=sys.stderr,
        )
        return 2

    secrets = load_env_local(ws.root_dir)
    state_dir = Path(args.state_dir).expanduser() if getattr(args, "state_dir", "") else None
    if state_dir is None and reference.state_dir:
        state_dir = Path(reference.state_dir).expanduser()
        if not state_dir.is_absolute():
            state_dir = Path(ws.root_dir) / state_dir

    try:
        builder, document_path = load_builder(
            reference,
            Path(ws.root_dir),
            state_dir=state_dir,
            secrets=secrets,
        )
    except (TemplateError, LabBuildError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    try:
        if args.subcommand == "render":
            written = builder.render()
            if getattr(args, "json", False):
                print(
                    json.dumps(
                        {
                            "template": str(document_path),
                            "state_dir": str(builder.state_dir),
                            "artifacts": [str(path) for path in written],
                        },
                        indent=2,
                        ensure_ascii=False,
                    )
                )
            else:
                print(f"template : {document_path}")
                print(f"state    : {builder.state_dir}")
                for path in written:
                    print(f"  {path}")
            return 0
        if args.subcommand == "build":
            paths = builder.build()
            if getattr(args, "json", False):
                print(
                    json.dumps(
                        {key: str(value) for key, value in paths.items()},
                        indent=2,
                        ensure_ascii=False,
                    )
                )
            else:
                labels = {
                    "disk": "target disk",
                    "seed": "seed image",
                    "source": "source cd",
                    "ssh_key": "ssh key",
                    "bootstrap": "bootstrap",
                    "cloud_image": "cloud image",
                    "image": "image",
                    "container": "container",
                }
                for key, value in paths.items():
                    print(f"{labels.get(key, key):<12} : {value}")
            return 0
        if args.subcommand == "up":
            status = builder.up(wait=not getattr(args, "no_wait", False))
            print(describe_status(status))
            return 0 if status.state == "running" else 1
        if args.subcommand == "down":
            print(describe_status(builder.down()))
            return 0
        if args.subcommand == "status":
            print(describe_status(builder.status()))
            return 0
        if args.subcommand == "destroy":
            builder.destroy()
            print(f"removed the generated state of {builder.state_dir}")
            return 0
    except LabBuildError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    print(f"Error: unknown lab subcommand {args.subcommand!r}", file=sys.stderr)
    return 2


def main(argv: Sequence[str] | None = None) -> int:
    """Execute a modular Cyber Wallfacer CLI command."""
    parser = _build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)
    manager = LocalWorkspaceManager()

    if args.command == "lab":
        return _run_lab_command(manager, args)

    if args.command == "serve":
        ws_dir = args.workspace[0] if args.workspace else None
        try:
            store, should_close = _build_store(args.store, ws_dir)
        except RuntimeError as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 2
        try:
            server = create_workbench_server(
                workspace_dirs=args.workspace,
                config=WebServerConfig(host=args.host, port=args.port, open_browser=False),
                store=store,
            )
            host_raw, port = server.server_address[:2]
            host = host_raw.decode("utf-8") if isinstance(host_raw, bytes) else host_raw
            print(f"Cyber Wallfacer workbench listening on http://{host}:{port} (store={args.store})")
            try:
                server.serve_forever()
            except KeyboardInterrupt:
                pass
            finally:
                server.server_close()
            return 0
        finally:
            if should_close and hasattr(store, "close"):
                store.close()  # type: ignore[attr-defined]

    if args.command == "graph":
        if args.subcommand == "check":
            ws_root: str | None = None
            ws_cfg = None
            if args.workspace:
                ws_cfg = manager.load_workspace(args.workspace)
                ws_root = ws_cfg.root_dir
            merged_env = _merged_neo4j_env(ws_root)
            try:
                cfg = resolve_neo4j_config(merged_env)
                store, should_close = _build_store("neo4j", ws_root)
            except RuntimeError as exc:
                print(f"Error: {exc}", file=sys.stderr)
                return 2
            try:
                payload: dict[str, Any] = {
                    "ok": True,
                    "uri": cfg.uri,
                    "database": cfg.database,
                }
                if ws_cfg is not None:
                    stats_fn = getattr(store, "get_project_stats", None)
                    if callable(stats_fn):
                        payload["project_id"] = ws_cfg.project_id
                        payload["stats"] = stats_fn(ws_cfg.project_id)
                print(json.dumps(payload, indent=2, ensure_ascii=False))
                return 0
            finally:
                if should_close and hasattr(store, "close"):
                    store.close()  # type: ignore[attr-defined]

    if args.command == "workspace":
        if args.subcommand == "init":
            ws = manager.init_workspace(args.dir, name=args.name, project_id=args.project_id)
            print(f"Initialized workspace '{ws.name}' ({ws.project_id}) at {ws.root_dir}")
            return 0
        ws = manager.load_workspace(args.workspace)
        try:
            store, should_close = _build_store(args.store, ws.root_dir)
        except RuntimeError as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 2
        try:
            if args.subcommand == "reset":
                clear_fn = getattr(store, "clear_project", None)
                deleted = int(clear_fn(ws.project_id)) if callable(clear_fn) else 0
                print(
                    json.dumps(
                        {
                            "project_id": ws.project_id,
                            "store": args.store,
                            "deleted_nodes": deleted,
                        },
                        indent=2,
                        ensure_ascii=False,
                    )
                )
                return 0
            status = (
                manager.sync_sources(ws, store=store, persist=False)
                if args.store == "memory"
                else manager.get_status(ws, store=store)
            )
            print(json.dumps(_serialize_status(status), indent=2, ensure_ascii=False))
            return 0
        finally:
            if should_close and hasattr(store, "close"):
                store.close()  # type: ignore[attr-defined]

    if args.command == "source":
        if args.subcommand == "catalog":
            layer_filter = ControlLayer(args.layer) if args.layer else None
            specs = default_connector_registry().list_specs(layer=layer_filter)
            print(
                json.dumps(
                    {
                        "connectors": [
                            {
                                "layer": s.layer.value,
                                "provider": s.provider,
                                "aliases": list(s.aliases),
                                "description": s.description,
                                "supported_modes": [m.value for m in s.supported_modes],
                                "expected_inputs": list(s.expected_inputs),
                                "required_permissions": list(s.required_permissions),
                                "recommended_options": list(s.recommended_options),
                                "produces_node_types": list(s.produces_node_types),
                            }
                            for s in specs
                        ]
                    },
                    indent=2,
                    ensure_ascii=False,
                )
            )
            return 0
        ws = manager.load_workspace(args.workspace)
        if args.subcommand == "add":
            src = DataSourceConfig(
                source_id=args.source_id,
                layer=ControlLayer(args.layer),
                provider=args.provider,
                mode=ConnectorMode(args.mode),
                location=args.location,
            )
            manager.register_source(ws, src)
            print(f"Registered source '{src.source_id}' ({src.layer.value}/{src.provider})")
            return 0
        if args.subcommand == "check":
            statuses = manager.check_sources(ws, persist=False)
            print(json.dumps({k: v.value for k, v in statuses.items()}, indent=2))
            return 0 if all(v.value != "error" for v in statuses.values()) else 1
        if args.subcommand == "pull":
            env = load_env_local(ws.root_dir)
            selected = [
                src
                for src in ws.sources
                if args.source is None or src.source_id == args.source
            ]
            if not selected:
                print(f"No data source matched: {args.source!r}", file=sys.stderr)
                return 2
            report: dict[str, Any] = {}
            failures = 0
            for src in selected:
                # An offline snapshot source has no live control plane to pull
                # from; reporting it as a failure would break every workspace
                # that mixes live and snapshot sources.
                if src.mode == ConnectorMode.OFFLINE_SNAPSHOT:
                    report[src.source_id] = {
                        "ok": True,
                        "message": "offline snapshot source; no live pull adapter required",
                        "files": [],
                    }
                    continue
                try:
                    files, message = _pull_live_source(ws, src, env)
                except Exception as exc:  # noqa: BLE001 - surfaced to the operator
                    report[src.source_id] = {"ok": False, "error": str(exc)}
                    failures += 1
                    continue
                report[src.source_id] = {"ok": bool(files), "message": message, "files": files}
                if not files:
                    failures += 1
            print(json.dumps(report, indent=2, ensure_ascii=False))
            return 0 if failures == 0 else 1
        if args.subcommand == "sync":
            try:
                store, should_close = _build_store(args.store, ws.root_dir)
            except RuntimeError as exc:
                print(f"Error: {exc}", file=sys.stderr)
                return 2
            try:
                status = manager.sync_sources(ws, store=store)
                print(json.dumps(_serialize_status(status), indent=2, ensure_ascii=False))
                return 0
            finally:
                if should_close and hasattr(store, "close"):
                    store.close()  # type: ignore[attr-defined]

    if args.command == "binding":
        ws = manager.load_workspace(args.workspace)
        if args.subcommand == "add":
            binding = DeploymentBinding(
                binding_id=args.binding_id,
                service=args.service,
                repo_path=args.repo_path,
                network_scope=args.network_scope,
                deployment_kind=args.deployment_kind,
                ingress_ids=tuple(args.ingress_ids),
                proxy_host=args.proxy_host,
                container_ids=tuple(args.container_ids),
                host_ids=tuple(args.host_ids),
                image=args.image,
                cluster=args.cluster,
                namespace=args.namespace,
                iam_role_id=args.iam_role_id,
                notes=args.notes,
            )
            manager.register_binding(ws, binding)
            print(f"Registered deployment binding '{binding.binding_id}' (service={binding.service!r})")
            return 0
        if args.subcommand == "list":
            print(
                json.dumps(
                    {
                        "project_id": ws.project_id,
                        "deployment_bindings": [
                            {
                                "binding_id": b.binding_id,
                                "service": b.service,
                                "repo_path": b.repo_path,
                                "network_scope": b.network_scope,
                                "deployment_kind": b.deployment_kind,
                                "ingress_ids": list(b.ingress_ids),
                                "proxy_host": b.proxy_host,
                                "container_ids": list(b.container_ids),
                                "host_ids": list(b.host_ids),
                                "image": b.image,
                                "cluster": b.cluster,
                                "namespace": b.namespace,
                                "iam_role_id": b.iam_role_id,
                                "notes": b.notes,
                            }
                            for b in ws.deployment_bindings
                        ],
                    },
                    indent=2,
                    ensure_ascii=False,
                )
            )
            return 0

    if args.command in ("align", "audit", "deduce", "verify", "close", "run"):
        ws = manager.load_workspace(args.workspace)
        llm_client: OpenAICompatibleClient | None = None
        if getattr(args, "use_llm", False):
            try:
                llm_client = _build_llm_client(ws.root_dir)
            except ValueError as exc:
                print(f"Error: {exc}", file=sys.stderr)
                return 2

        try:
            store, should_close = _build_store(args.store, ws.root_dir)
        except RuntimeError as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 2
        try:
            aligner = DeterministicEntityAligner()
            aligned_edges = []
            agent_runs: dict[str, AgentRunResult] = {}

            code_roots = resolve_workspace_code_roots(ws)
            config_roots = resolve_workspace_config_roots(ws)
            if args.store == "memory" or args.command == "run":
                manager.sync_sources(ws, store=store, persist=False)

            if args.command == "audit":
                aligner.align(store, project_id=ws.project_id, bindings=ws.deployment_bindings)
                audit_report = CodeAuditAgent(
                    llm_client=llm_client,
                    workspace_root=ws.root_dir,
                    allowed_roots=code_roots,
                ).audit(store, project_id=ws.project_id, target_files=args.target_files)
                agent_runs.update(audit_report.agent_runs)
                if audit_report.discovered_sink_ids:
                    aligner.align(store, project_id=ws.project_id, bindings=ws.deployment_bindings)
                status = manager.get_status(ws, store=store)
                if getattr(args, "save_run", False):
                    save_run_audit(
                        ws.root_dir,
                        status=status,
                        chains=store.list_chains(project_id=ws.project_id),
                        agent_runs=agent_runs,
                        runs_dir=getattr(args, "runs_dir", None),
                    )
                print(_render_audit_report(status, audit_report, args.format))
                return 0

            if args.store == "memory" or args.command in ("align", "run"):
                aligned_edges = _merge_unique_edges(
                    [],
                    aligner.align(store, project_id=ws.project_id, bindings=ws.deployment_bindings),
                )

            if args.command == "align":
                if llm_client is not None and getattr(args, "fast_align", False):
                    aligned_edges = _merge_unique_edges(
                        aligned_edges,
                        LLMEntityAligner(llm_client).align(store, project_id=ws.project_id),
                    )
                    recon_report = ConfigReconAgent(
                        llm_client=None,
                        workspace_root=ws.root_dir,
                        allowed_roots=config_roots,
                        run_deterministic=False,
                        bindings=ws.deployment_bindings,
                    ).recon(
                        store,
                        project_id=ws.project_id,
                        target_files=getattr(args, "target_files", ()),
                    )
                else:
                    recon_report = ConfigReconAgent(
                        llm_client=llm_client,
                        workspace_root=ws.root_dir,
                        allowed_roots=config_roots,
                        run_deterministic=False,
                        bindings=ws.deployment_bindings,
                    ).recon(
                        store,
                        project_id=ws.project_id,
                        target_files=getattr(args, "target_files", ()),
                    )
                    aligned_edges = _merge_unique_edges(aligned_edges, recon_report.created_edges)
                    agent_runs.update(recon_report.agent_runs)
                    if recon_report.discovered_node_ids or recon_report.enriched_node_ids:
                        aligned_edges = _merge_unique_edges(
                            aligned_edges,
                            aligner.align(
                                store,
                                project_id=ws.project_id,
                                bindings=ws.deployment_bindings,
                            ),
                        )

                status = manager.get_status(ws, store=store)
                if getattr(args, "save_run", False):
                    save_run_audit(
                        ws.root_dir,
                        status=status,
                        chains=store.list_chains(project_id=ws.project_id),
                        agent_runs=agent_runs,
                        runs_dir=getattr(args, "runs_dir", None),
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
                if (
                    getattr(args, "fast_align", False)
                    and llm_client is not None
                    and not getattr(args, "recon_config", False)
                ):
                    aligned_edges = _merge_unique_edges(
                        aligned_edges,
                        LLMEntityAligner(llm_client).align(store, project_id=ws.project_id),
                    )
                else:
                    recon_report = ConfigReconAgent(
                        llm_client=llm_client,
                        workspace_root=ws.root_dir,
                        allowed_roots=config_roots,
                        run_deterministic=False,
                        bindings=ws.deployment_bindings,
                    ).recon(store, project_id=ws.project_id)
                    aligned_edges = _merge_unique_edges(aligned_edges, recon_report.created_edges)
                    agent_runs.update(recon_report.agent_runs)
                    if recon_report.discovered_node_ids or recon_report.enriched_node_ids:
                        aligned_edges = _merge_unique_edges(
                            aligned_edges,
                            aligner.align(
                                store,
                                project_id=ws.project_id,
                                bindings=ws.deployment_bindings,
                            ),
                        )

            if args.command == "run" and getattr(args, "audit_code", False):
                audit_report = CodeAuditAgent(
                    llm_client=llm_client,
                    workspace_root=ws.root_dir,
                    allowed_roots=code_roots,
                ).audit(store, project_id=ws.project_id)
                agent_runs.update(audit_report.agent_runs)
                if audit_report.discovered_sink_ids:
                    aligned_edges = _merge_unique_edges(
                        aligned_edges,
                        aligner.align(
                            store,
                            project_id=ws.project_id,
                            bindings=ws.deployment_bindings,
                        ),
                    )

            target_arg = getattr(args, "target", None)
            use_collaborate = bool(getattr(args, "collaborate", False))
            collab_report: CollaborationReport | None = None
            collab_budget = CollaborationBudget(
                max_rounds_per_gate=max(1, int(getattr(args, "max_rounds", 3))),
                max_concurrent_verifications=max(1, int(getattr(args, "max_concurrency", 4))),
            )

            if args.command in ("deduce", "run") or args.store == "memory":
                if use_collaborate and args.command in ("deduce", "run"):
                    collab_report = AsyncCollaborationCoordinator(
                        store=store,
                        project_id=ws.project_id,
                        sandbox=_build_sandbox(store, ws, args.sandbox),
                        llm_client=llm_client,
                        workspace_root=ws.root_dir,
                        allowed_roots=code_roots,
                        budget=collab_budget,
                        auto_close=(args.command == "run" and bool(getattr(args, "close", False))),
                    ).run_sync(anchor_node_id=target_arg)
                    chains = list(collab_report.chains)
                    agent_runs.update(collab_report.agent_runs)
                elif llm_client is not None and args.command in ("deduce", "run"):
                    agent_engine = WallbreakerAgentEngine(
                        llm_client=llm_client,
                        sandbox=_build_sandbox(store, ws, args.sandbox),
                        workspace_root=ws.root_dir,
                        allowed_roots=code_roots,
                    )
                    agent_report = agent_engine.deduce_with_report(
                        store,
                        project_id=ws.project_id,
                        anchor_node_id=target_arg,
                    )
                    chains = list(agent_report.chains)
                    agent_runs.update(agent_report.agent_runs)
                else:
                    engine = WallbreakerDeductionEngine()
                    chains = (
                        engine.deduce_chains(store, target_arg, project_id=ws.project_id)
                        if target_arg
                        else engine.deduce_all_sinks(store, project_id=ws.project_id)
                    )
            else:
                chains = store.list_chains(project_id=ws.project_id)

            if args.command == "verify":
                if use_collaborate:
                    selected_chains = [
                        c for c in chains if args.chain is None or c.chain_id == args.chain
                    ]
                    collab_report = AsyncCollaborationCoordinator(
                        store=store,
                        project_id=ws.project_id,
                        sandbox=_build_sandbox(store, ws, args.sandbox),
                        llm_client=llm_client,
                        workspace_root=ws.root_dir,
                        allowed_roots=code_roots,
                        budget=collab_budget,
                    ).run_sync(initial_chains=selected_chains)
                    chains = list(collab_report.chains)
                    agent_runs.update(collab_report.agent_runs)
                else:
                    chains = _verify_chains(
                        store,
                        ws.project_id,
                        chains,
                        chain_id=args.chain,
                        sandbox=_build_sandbox(store, ws, args.sandbox),
                    )
            elif args.command == "close":
                if args.apply_sandbox:
                    _verify_chains(
                        store,
                        ws.project_id,
                        chains,
                        chain_id=args.chain,
                        sandbox=_build_sandbox(store, ws, args.sandbox),
                    )
                chains = _close_chains(
                    store,
                    ws.project_id,
                    chains,
                    chain_id=args.chain,
                    apply_sandbox=args.apply_sandbox,
                    sandbox=_build_sandbox(store, ws, args.sandbox),
                )
            elif args.command == "run":
                if (args.verify or args.close) and not use_collaborate:
                    _verify_chains(
                        store,
                        ws.project_id,
                        chains,
                        sandbox=_build_sandbox(store, ws, args.sandbox),
                    )
                if args.close and not use_collaborate:
                    _close_chains(
                        store,
                        ws.project_id,
                        chains,
                        apply_sandbox=True,
                        sandbox=_build_sandbox(store, ws, args.sandbox),
                    )

            status = manager.get_status(ws, store=store)
            if getattr(args, "save_run", False):
                save_run_audit(
                    ws.root_dir,
                    status=status,
                    chains=chains,
                    agent_runs=agent_runs,
                    runs_dir=getattr(args, "runs_dir", None),
                )
            print(
                _render_report(
                    status,
                    chains,
                    args.format,
                    aligned_edges_count=len(aligned_edges),
                    collaboration_report=collab_report,
                )
            )
            return 0
        finally:
            if should_close and hasattr(store, "close"):
                store.close()  # type: ignore[attr-defined]

    parser.print_help(sys.stderr)
    return 2


__all__ = ["main"]
