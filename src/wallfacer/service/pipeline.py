"""Shared workspace pipeline application service unifying CLI and Web workflows."""

from __future__ import annotations

import uuid
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Any

from wallfacer.agentcore import LLMClient
from wallfacer.closure import MinimalCostClosurePlanner
from wallfacer.deduction import (
    AsyncCollaborationCoordinator,
    CodeAuditAgent,
    CodeAuditReport,
    CollaborationReport,
    WallbreakerDeductionEngine,
    resolve_workspace_code_roots,
)
from wallfacer.graph import (
    ConfigReconAgent,
    ConfigReconReport,
    DeterministicEntityAligner,
    GraphStore,
    LLMEntityAligner,
    resolve_workspace_config_roots,
)
from wallfacer.models import (
    AttackChain,
    ChainStatus,
    CollaborationBudget,
    KillChainStage,
    ProofOfClosureResult,
    RelationType,
    SecurityEdge,
    VerificationLevel,
    WorkspaceConfig,
)
from wallfacer.observability import current_log_context, get_logger, log_context
from wallfacer.sandbox import VerificationSandbox, build_workspace_sandbox
from wallfacer.workspace import LocalWorkspaceManager, WorkspaceStatus

_logger = get_logger(__name__)


def merge_unique_edges(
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


def resolve_workspace_collaboration_roots(ws: WorkspaceConfig) -> tuple[Path, ...]:
    """Merge workspace code roots and config roots for Stage 3/4 collaboration tools."""
    return tuple(
        dict.fromkeys(
            (
                *resolve_workspace_code_roots(ws),
                *resolve_workspace_config_roots(ws),
            )
        )
    )


class WorkspacePipelineService:
    """Shared application service orchestrating sync, align, audit, deduce, verify, and close."""

    def __init__(
        self,
        manager: LocalWorkspaceManager | None = None,
        aligner: DeterministicEntityAligner | None = None,
        engine: WallbreakerDeductionEngine | None = None,
        planner: MinimalCostClosurePlanner | None = None,
    ) -> None:
        self.manager = manager or LocalWorkspaceManager()
        self.aligner = aligner or DeterministicEntityAligner()
        self.engine = engine or WallbreakerDeductionEngine()
        self.planner = planner or MinimalCostClosurePlanner()

    def sync_and_align(
        self,
        ws: WorkspaceConfig,
        store: GraphStore,
        *,
        persist: bool = False,
    ) -> tuple[WorkspaceStatus, list[SecurityEdge]]:
        """Synchronize all configured sources into ``store`` and run deterministic alignment."""
        effective_run_id = current_log_context().get("run_id") or f"run-{uuid.uuid4().hex[:12]}"
        with log_context(project_id=ws.project_id, run_id=effective_run_id):
            self.manager.sync_sources(ws, store=store, persist=persist)
            aligned = self.aligner.align(
                store, project_id=ws.project_id, bindings=ws.deployment_bindings
            )
            status = self.manager.get_status(ws, store=store)
            _logger.info(
                "Workspace synchronized and aligned",
                extra={
                    "event": "pipeline.sync_and_align",
                    "fields": {
                        "nodes": status.node_count,
                        "edges": status.edge_count,
                        "aligned_edges": len(aligned),
                    },
                },
            )
            return status, aligned

    def recon_config(
        self,
        ws: WorkspaceConfig,
        store: GraphStore,
        *,
        llm_client: LLMClient | None = None,
        target_files: Sequence[str] | None = None,
        run_deterministic: bool = True,
        fast_align: bool = False,
    ) -> tuple[ConfigReconReport, list[SecurityEdge]]:
        """Run deterministic and optional ConfigReconAgent / LLMEntityAligner cross-layer alignment."""
        aligned_edges: list[SecurityEdge] = []
        if run_deterministic:
            aligned_edges = merge_unique_edges(
                aligned_edges,
                self.aligner.align(
                    store, project_id=ws.project_id, bindings=ws.deployment_bindings
                ),
            )

        config_roots = resolve_workspace_config_roots(ws)
        effective_llm = llm_client
        if fast_align and llm_client is not None:
            aligned_edges = merge_unique_edges(
                aligned_edges,
                LLMEntityAligner(llm_client).align(store, project_id=ws.project_id),
            )
            effective_llm = None

        report = ConfigReconAgent(
            llm_client=effective_llm,
            workspace_root=ws.root_dir,
            allowed_roots=config_roots,
            run_deterministic=False,
            bindings=ws.deployment_bindings,
        ).recon(
            store,
            project_id=ws.project_id,
            target_files=target_files,
        )
        aligned_edges = merge_unique_edges(aligned_edges, report.created_edges)
        if report.discovered_node_ids or report.enriched_node_ids:
            aligned_edges = merge_unique_edges(
                aligned_edges,
                self.aligner.align(
                    store, project_id=ws.project_id, bindings=ws.deployment_bindings
                ),
            )
        return report, aligned_edges

    def audit_code(
        self,
        ws: WorkspaceConfig,
        store: GraphStore,
        *,
        llm_client: LLMClient | None = None,
        target_files: Sequence[str] | None = None,
        pre_align: bool = True,
    ) -> tuple[CodeAuditReport, list[SecurityEdge]]:
        """Execute deterministic and optional CodeAuditAgent inspection on workspace code."""
        aligned_edges: list[SecurityEdge] = []
        if pre_align:
            aligned_edges = merge_unique_edges(
                aligned_edges,
                self.aligner.align(
                    store, project_id=ws.project_id, bindings=ws.deployment_bindings
                ),
            )
        report = CodeAuditAgent(
            llm_client=llm_client,
            workspace_root=ws.root_dir,
            allowed_roots=resolve_workspace_code_roots(ws),
        ).audit(store, project_id=ws.project_id, target_files=target_files)
        if report.discovered_sink_ids:
            aligned_edges = merge_unique_edges(
                aligned_edges,
                self.aligner.align(
                    store, project_id=ws.project_id, bindings=ws.deployment_bindings
                ),
            )
        return report, aligned_edges

    def deduce(
        self,
        ws: WorkspaceConfig,
        store: GraphStore,
        *,
        target_node_id: str | None = None,
        assume_breach_node_id: str | None = None,
        include_crown_jewels: bool = False,
        include_cves: bool = False,
        min_cve_severity: str = "HIGH",
    ) -> list[AttackChain]:
        """Run deterministic P1->P2->P3 reverse deduction on ``ws.project_id``."""
        effective_run_id = current_log_context().get("run_id") or f"run-{uuid.uuid4().hex[:12]}"
        with log_context(project_id=ws.project_id, run_id=effective_run_id):
            if assume_breach_node_id:
                if store.get_node(assume_breach_node_id, project_id=ws.project_id) is None:
                    raise KeyError(
                        f"Assume-breach node {assume_breach_node_id!r} not found in project {ws.project_id!r}."
                    )
                chains = self.engine.assume_breach(
                    store, assume_breach_node_id, project_id=ws.project_id
                )
            elif target_node_id:
                chains = self.engine.deduce_chains(
                    store, target_node_id, project_id=ws.project_id
                )
            else:
                chains = self.engine.deduce_all_sinks(store, project_id=ws.project_id)

            if include_crown_jewels and not assume_breach_node_id and not target_node_id:
                cj_chains = self.engine.deduce_from_crown_jewels(
                    store,
                    project_id=ws.project_id,
                    crown_jewel_ids=ws.crown_jewel_ids,
                )
                chains = [*chains, *cj_chains]

            if include_cves and not target_node_id and not assume_breach_node_id:
                cve_chains = self.engine.deduce_component_cves(
                    store,
                    project_id=ws.project_id,
                    code_roots=resolve_workspace_code_roots(ws),
                    min_severity=min_cve_severity,
                )
                for chain in cve_chains:
                    store.save_chain(chain)
                chains = [*chains, *cve_chains]
            _logger.info(
                "Reverse deduction finished",
                extra={
                    "event": "pipeline.deduce",
                    "fields": {
                        "target_node_id": target_node_id or "",
                        "assume_breach_node_id": assume_breach_node_id or "",
                        "include_crown_jewels": include_crown_jewels,
                        "include_cves": include_cves,
                        "chains": len(chains),
                    },
                },
            )
            return chains

    def collaborate(
        self,
        ws: WorkspaceConfig,
        store: GraphStore,
        *,
        sandbox: VerificationSandbox | None = None,
        sandbox_kind: str | None = None,
        target_node_id: str | None = None,
        initial_chains: Sequence[AttackChain] | None = None,
        llm_client: LLMClient | None = None,
        budget: CollaborationBudget | None = None,
        auto_close: bool = False,
        include_mitigated: bool = False,
        on_progress: Callable[[dict[str, Any]], None] | None = None,
    ) -> CollaborationReport:
        """Run unified Stage 3+4 verification and optional closure via AsyncCollaborationCoordinator."""
        effective_run_id = current_log_context().get("run_id") or f"run-{uuid.uuid4().hex[:12]}"
        with log_context(project_id=ws.project_id, run_id=effective_run_id):
            active_sandbox = sandbox or build_workspace_sandbox(
                store, ws, sandbox_kind=sandbox_kind
            )
            coordinator = AsyncCollaborationCoordinator(
                store=store,
                project_id=ws.project_id,
                sandbox=active_sandbox,
                llm_client=llm_client,
                workspace_root=ws.root_dir,
                allowed_roots=resolve_workspace_collaboration_roots(ws),
                budget=budget,
                deduction_engine=self.engine,
                auto_close=auto_close,
                closure_planner=self.planner,
                on_progress=on_progress,
            )
            report = coordinator.run_sync(
                anchor_node_id=target_node_id,
                initial_chains=initial_chains,
                include_mitigated=include_mitigated,
            )
            _logger.info(
                "Collaboration pipeline finished",
                extra={
                    "event": "pipeline.collaborate",
                    "fields": {
                        "chains": len(report.chains),
                        "probes_sent": report.telemetry.probes_sent,
                        "waf_triggered": report.telemetry.waf_triggered,
                        "wasted_probes": report.telemetry.wasted_probes,
                        "unexecuted_probes": report.telemetry.unexecuted_probes,
                        "preflight_rejections": report.telemetry.preflight_rejections,
                        "sandbox_backend": report.telemetry.sandbox_backend,
                        "total_tokens": report.telemetry.total_tokens,
                        "elapsed_ms": report.telemetry.elapsed_ms,
                    },
                },
            )
            return report

    def verify_chains(
        self,
        ws: WorkspaceConfig,
        store: GraphStore,
        chains: Sequence[AttackChain],
        *,
        chain_id: str | None = None,
        sandbox: VerificationSandbox | None = None,
        sandbox_kind: str | None = None,
        skip_mitigated: bool = False,
        skip_sandbox_confirmed: bool = True,
        include_closed: bool = False,
        raise_if_missing: bool = False,
    ) -> tuple[list[AttackChain], list[dict[str, Any]]]:
        """Replay WAF / initial-access gates for selected chains inside the workspace sandbox."""
        verifier = sandbox or build_workspace_sandbox(store, ws, sandbox_kind=sandbox_kind)
        selected = [c for c in chains if chain_id is None or c.chain_id == chain_id]
        if raise_if_missing and chain_id is not None and not selected:
            raise KeyError(f"Chain {chain_id!r} not found.")

        replay_results: list[dict[str, Any]] = []
        for chain in selected:
            was_closed = chain.status == ChainStatus.CLOSED
            if was_closed and not include_closed:
                continue
            if skip_mitigated and chain.status == ChainStatus.MITIGATED:
                continue
            ordered = chain.ordered_gates()
            candidates = [
                g
                for stage in (KillChainStage.WAF_BYPASS, KillChainStage.INITIAL_ACCESS)
                for g in ordered
                if g.stage == stage
                and (
                    not skip_sandbox_confirmed
                    or g.verification_level != VerificationLevel.SANDBOX_CONFIRMED
                )
            ]
            if not candidates:
                continue
            target_gate = candidates[0]
            verifier.verify_gate(chain, target_gate)
            if was_closed:
                # Closure evidence stays authoritative; only gate evidence is upgraded.
                chain.status = ChainStatus.CLOSED
            store.save_chain(chain)
            replay_results.append(
                {
                    "chain_id": chain.chain_id,
                    "gate_id": target_gate.gate_id,
                    "verdict": target_gate.verdict.value,
                    "chain_status": chain.status.value,
                }
            )
        return selected, replay_results

    def close_chains(
        self,
        ws: WorkspaceConfig,
        store: GraphStore,
        chains: Sequence[AttackChain],
        *,
        chain_id: str | None = None,
        apply_sandbox: bool = False,
        sandbox: VerificationSandbox | None = None,
        sandbox_kind: str | None = None,
        only_exploitable: bool = True,
        raise_if_missing: bool = False,
    ) -> tuple[list[AttackChain], list[ProofOfClosureResult]]:
        """Plan minimal-cost remediations and optionally verify closure inside the sandbox."""
        from wallfacer.sandbox.live import LiveHttpSandbox

        closer: VerificationSandbox | None = None
        selected = [c for c in chains if chain_id is None or c.chain_id == chain_id]
        if raise_if_missing and chain_id is not None and not selected:
            raise KeyError(f"Chain {chain_id!r} not found.")

        proofs: list[ProofOfClosureResult] = []
        for chain in selected:
            if only_exploitable:
                # A chain whose sink was confirmed by the sandbox deserves a
                # remediation plan for its bypassed gates even when a later
                # stage is mitigated: the reachability evidence is already
                # there, only the fix is missing.
                sandbox_confirmed = (
                    chain.verification_level == VerificationLevel.SANDBOX_CONFIRMED
                )
                if chain.status != ChainStatus.EXPLOITABLE and not sandbox_confirmed:
                    continue
            elif chain.status in (ChainStatus.MITIGATED, ChainStatus.CLOSED):
                continue

            if isinstance(self.planner, MinimalCostClosurePlanner):
                options = self.planner.plan_remediations(chain, store=store)
            else:
                options = self.planner.plan_remediations(chain)
            if apply_sandbox and options:
                if closer is None:
                    closer = sandbox or build_workspace_sandbox(
                        store, ws, sandbox_kind=sandbox_kind
                    )
                if isinstance(closer, LiveHttpSandbox):
                    proofs.append(self.planner.close_chain(chain, options[0], closer))
                else:
                    last_proof: ProofOfClosureResult | None = None
                    for opt in options:
                        last_proof = self.planner.close_chain(chain, opt, closer)
                        if last_proof.closed:
                            break
                    if last_proof is not None:
                        proofs.append(last_proof)
            store.save_chain(chain)
        return selected, proofs


__all__ = [
    "WorkspacePipelineService",
    "merge_unique_edges",
    "resolve_workspace_collaboration_roots",
]
