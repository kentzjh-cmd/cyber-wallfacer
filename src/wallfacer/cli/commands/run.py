"""CLI handler for ``align``, ``audit``, ``deduce``, ``verify``, ``close``, and ``run``."""

from __future__ import annotations

import sys
from typing import Any

from wallfacer.agentcore import AgentRunResult, OpenAICompatibleClient
from wallfacer.cli.commands.common import _build_llm_client, _build_sandbox, _build_store
from wallfacer.cli.render import (
    _render_audit_report,
    _render_recon_report,
    _render_report,
    _serialize_collaboration_report,
)
from wallfacer.deduction import CollaborationReport
from wallfacer.models import CollaborationBudget, SecurityEdge
from wallfacer.sandbox import VerificationSandbox, resolve_sandbox_backend
from wallfacer.service import WorkspacePipelineService, merge_unique_edges
from wallfacer.workspace import LocalWorkspaceManager, save_run_audit


def handle_pipeline(manager: LocalWorkspaceManager, args: Any) -> int:
    """Execute ``align``, ``audit``, ``deduce``, ``verify``, ``close``, or ``run``."""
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
        service = WorkspacePipelineService(manager=manager)
        aligned_edges: list[SecurityEdge] = []
        agent_runs: dict[str, AgentRunResult] = {}
        active_sandbox_backend = ""

        def _select_sandbox() -> VerificationSandbox:
            nonlocal active_sandbox_backend
            sb = _build_sandbox(
                store,
                ws,
                args.sandbox,
                allow_synthesis=getattr(args, "allow_synthesis", None),
            )
            active_sandbox_backend = resolve_sandbox_backend(sb)
            return sb

        if args.store == "memory" or args.command == "run":
            manager.sync_sources(ws, store=store, persist=False)

        if args.command == "audit":
            audit_report, _ = service.audit_code(
                ws,
                store,
                llm_client=llm_client,
                target_files=args.target_files,
                pre_align=True,
            )
            agent_runs.update(audit_report.agent_runs)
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
            aligned_edges = merge_unique_edges(
                [],
                service.aligner.align(
                    store, project_id=ws.project_id, bindings=ws.deployment_bindings
                ),
            )

        if args.command == "align":
            recon_report, recon_edges = service.recon_config(
                ws,
                store,
                llm_client=llm_client,
                target_files=getattr(args, "target_files", ()),
                run_deterministic=False,
                fast_align=bool(llm_client is not None and getattr(args, "fast_align", False)),
            )
            aligned_edges = merge_unique_edges(aligned_edges, recon_edges)
            agent_runs.update(recon_report.agent_runs)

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
            use_fast_align = (
                getattr(args, "fast_align", False)
                and llm_client is not None
                and not getattr(args, "recon_config", False)
            )
            recon_report, recon_edges = service.recon_config(
                ws,
                store,
                llm_client=llm_client,
                run_deterministic=False,
                fast_align=bool(use_fast_align),
            )
            aligned_edges = merge_unique_edges(aligned_edges, recon_edges)
            agent_runs.update(recon_report.agent_runs)

        if args.command == "run" and getattr(args, "audit_code", False):
            audit_report, audit_edges = service.audit_code(
                ws,
                store,
                llm_client=llm_client,
                pre_align=False,
            )
            aligned_edges = merge_unique_edges(aligned_edges, audit_edges)
            agent_runs.update(audit_report.agent_runs)

        target_arg = getattr(args, "target", None)
        use_collaborate = bool(getattr(args, "collaborate", False))
        use_unified_stage3 = use_collaborate or (
            llm_client is not None and args.command in ("deduce", "run")
        )
        collab_report: CollaborationReport | None = None
        collab_budget = (
            CollaborationBudget(
                max_rounds_per_gate=max(1, int(getattr(args, "max_rounds", 3))),
                max_concurrent_verifications=max(1, int(getattr(args, "max_concurrency", 4))),
            )
            if use_collaborate
            else CollaborationBudget(max_rounds_per_gate=1, max_concurrent_verifications=1)
        )

        if args.command in ("deduce", "run") or args.store == "memory":
            if use_unified_stage3 and args.command in ("deduce", "run"):
                collab_report = service.collaborate(
                    ws,
                    store,
                    sandbox=_select_sandbox(),
                    target_node_id=target_arg,
                    llm_client=llm_client,
                    budget=collab_budget,
                    auto_close=(args.command == "run" and bool(getattr(args, "close", False))),
                )
                chains = list(collab_report.chains)
                agent_runs.update(collab_report.agent_runs)
            else:
                chains = service.deduce(ws, store, target_node_id=target_arg)
        else:
            chains = store.list_chains(project_id=ws.project_id)

        if args.command == "verify":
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
                )
        elif args.command == "close":
            active_sandbox = _select_sandbox() if args.apply_sandbox else None
            if args.apply_sandbox and active_sandbox is not None:
                service.verify_chains(
                    ws,
                    store,
                    chains,
                    chain_id=args.chain,
                    sandbox=active_sandbox,
                    skip_mitigated=False,
                    skip_sandbox_confirmed=True,
                    raise_if_missing=bool(args.chain),
                )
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
        elif args.command == "run":
            # Deterministic verification/closure always runs for `run --verify/--close`,
            # including LLM and collaboration modes: the collaboration phase only
            # contributes gate evidence, while this stage guarantees that every
            # unverified gate is replayed with the chain's canonical exploit
            # payload and that closure is proven inside the sandbox.
            if args.verify or args.close:
                run_sandbox = _select_sandbox()
                chains, _ = service.verify_chains(
                    ws,
                    store,
                    chains,
                    sandbox=run_sandbox,
                    skip_mitigated=False,
                    skip_sandbox_confirmed=True,
                    include_closed=True,
                )
                if args.close:
                    chains, _ = service.close_chains(
                        ws,
                        store,
                        chains,
                        apply_sandbox=True,
                        sandbox=run_sandbox,
                        only_exploitable=True,
                    )

        status = manager.get_status(ws, store=store)
        if getattr(args, "save_run", False):
            telemetry_payload = (
                _serialize_collaboration_report(collab_report)["telemetry"]
                if collab_report is not None
                else None
            )
            save_run_audit(
                ws.root_dir,
                status=status,
                chains=chains,
                agent_runs=agent_runs,
                runs_dir=getattr(args, "runs_dir", None),
                telemetry=telemetry_payload,
                sandbox_backend=active_sandbox_backend or None,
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
        close_fn = getattr(store, "close", None)
        if should_close and callable(close_fn):
            close_fn()


__all__ = ["handle_pipeline"]
