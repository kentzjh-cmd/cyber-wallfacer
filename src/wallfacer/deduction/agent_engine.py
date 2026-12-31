"""Wallbreaker single-agent deduction engine backed by AgentHarness + AsyncProbeDispatcher.

Replaces the legacy dual-agent blackboard FSM in Stage 3/4: deterministic P1->P3
deduction seeds candidate chains directly in persistent ``GraphStore``, and a
single bounded ``AgentHarness`` session drives concurrent sandbox verification
through ``submit_sandbox_probe`` / ``poll_sandbox_probes`` / ``cancel_chain_probes``
and evidence-gated ``record_gate_verdict``.
"""

from __future__ import annotations

import json
import logging
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from wallfacer.agentcore import (
    AgentBudget,
    AgentHarness,
    AgentRunResult,
    LLMClient,
    TerminationReason,
    resolve_role_client,
)
from wallfacer.agentcore.exploration_fsm import STAGE3_FSM_CONFIG, ExplorationFSM
from wallfacer.agentcore.scratchpad import AgentScratchpad
from wallfacer.agentcore.session_tools import HttpSessionRunner
from wallfacer.agentcore.tools import build_wallbreaker_tools
from wallfacer.deduction.context_brief import CrossLayerAuditBrief
from wallfacer.deduction.engine import WallbreakerDeductionEngine
from wallfacer.deduction.frontier import derive_frontier_feedback, rank_frontier_chains
from wallfacer.deduction.topology_warmup import build_topology_warmup
from wallfacer.graph import GraphStore
from wallfacer.graph.exploration import ExplorationGraph
from wallfacer.models import (
    LLM_ROLE_PLANNER,
    AttackChain,
    ChainStatus,
    CollaborationBudget,
    ControlLayer,
    KillChainStage,
    VerificationTaskStatus,
)
from wallfacer.playbooks import render_playbook_guidance, select_stage_skills
from wallfacer.sandbox import AsyncProbeDispatcher, VerificationSandbox
from wallfacer.sandbox.canary_verifier import (
    CanaryRouteTarget,
    CanaryVerificationReport,
    run_canary_differential_verifier,
)

_WALLBREAKER_STAGE3_SYSTEM_PROMPT = (
    "You are Cyber Wallfacer's Stage 3/4 Wallbreaker Verification Agent. "
    "You operate with a blue-team global white-box view while executing an adversarial "
    "least-resistance greedy exploration strategy inside isolated non-destructive sandboxes:\n"
    "1. Dynamic Least-Resistance Frontier: Attack chains are pre-ranked by Impact * Evidence / "
    "Resistance with root-key diversity. Start with the lowest-resistance, highest-ROI targets. "
    "Whenever a branch hits a confirmed dead end (disabled module, install lock, confirmed block) "
    "OR unlocks a new foothold (bypassed gate, exposed route, credential/session), call "
    "get_priority_frontier to prune sibling dead ends and surface newly unlocked downstream targets.\n"
    "2. Runtime-to-Source Pivot Loop: When sandbox_http_request or sandbox_diff_request returns "
    "an unexpected 200, partial leak, or specific guard error, use read-only read_code_context / "
    "search_code / get_file_outline to inspect the exact handler condition before crafting your "
    "next hop—chaining low-resistance footholds rather than stopping at isolated probes.\n"
    "3. Multi-role & Stateless Verification: Use submit_sandbox_probe / poll_sandbox_probes / "
    "cancel_chain_probes (or replay_in_sandbox) for stateless gates, and sandbox_diff_request / "
    "sandbox_http_request(extract_fields=...) for multi-profile authorization boundary checks "
    "and stateful chaining. Treat anonymous (Tier 0) and low_priv/self-registered (Tier 1) "
    "profiles as primary starting footholds, and use privileged profiles (Tier 2) as "
    "differential reference oracles to verify horizontal/vertical isolation. Use "
    "anchor_runtime_observation / refute_runtime_observation or replay_stateful_closure when "
    "linking observations to code or confirming remediation.\n"
    "4. Strict evidence, batch propagation & safety guardrails: NEVER claim sandbox_confirmed "
    "without a matching probe-executing sandbox observation (probe_executed=true). When a "
    "verified gate verdict applies to a shared control node or sibling chains on the same "
    "entry/file (e.g., disabled module, install.lock, shared WAF/auth/EDR gate), pass "
    "propagate_to_sibling_chains=true in record_gate_verdict to stamp all eligible sibling "
    "chains in one call rather than repeating record_gate_verdict one chain at a time. If "
    "replay_in_sandbox returns probe_executed=false / http_status=null, leave the WAF gate as "
    "verdict='unknown' (static_analysis) rather than retrying blocked/bypassed, and pivot to "
    "sandbox_http_request / sandbox_diff_request + record_stateful_finding. Every newly "
    "discovered authorization bypass, IDOR/BOLA, or cross-layer finding MUST be persisted back "
    "to the SecurityGraph via record_stateful_finding with real HttpReceipt IDs and exact "
    "verbatim_quotes from recorded responses—never assert unverified findings.\n"
    "5. Working Memory & Plan Protocol: Before reading or probing, call update_plan to declare "
    "active_id + intent_type for your current hypothesis. Track active leads, confirmed footholds, "
    "and dead ends so your plan survives compaction; confirmed/dead_end require a non-empty "
    "evidence_ref. Every 6-8 read/probe steps, persist confirmed verdicts/findings via record_* "
    "instead of batching all writes at the end."
)


@dataclass(frozen=True, slots=True)
class AgentDeductionReport:
    """Combined output of deterministic P1->P3 pruning and bounded Wallbreaker Agent runs."""

    chains: tuple[AttackChain, ...]
    agent_runs: dict[str, AgentRunResult] = field(default_factory=dict)
    errors: tuple[str, ...] = ()
    budget_exhausted_reason: str | None = None
    termination_reason: TerminationReason = TerminationReason.COMPLETED
    active_skills: tuple[dict[str, Any], ...] = ()


class WallbreakerAgentEngine:
    """Single-agent Stage 3/4 deduction & async verification engine over persistent GraphStore."""

    def __init__(
        self,
        llm_client: LLMClient | None = None,
        sandbox: VerificationSandbox | None = None,
        workspace_root: str | Path = ".",
        budget: AgentBudget | None = None,
        min_confidence: float = 0.75,
        allowed_roots: Sequence[str | Path] | None = None,
        collaboration_budget: CollaborationBudget | None = None,
        exploration: ExplorationGraph | None = None,
        http_session: HttpSessionRunner | None = None,
        cross_layer_brief: CrossLayerAuditBrief | None = None,
    ) -> None:
        self.llm_client = llm_client
        self.sandbox = sandbox
        self.workspace_root = Path(workspace_root)
        self.budget = budget
        self.min_confidence = min_confidence
        self.allowed_roots = tuple(allowed_roots) if allowed_roots is not None else ()
        self.collaboration_budget = collaboration_budget
        self.exploration = exploration
        self.http_session = http_session
        self.cross_layer_brief = cross_layer_brief
        self._deterministic = WallbreakerDeductionEngine(min_confidence=min_confidence)

    def deduce_chains(
        self,
        store: GraphStore,
        anchor_node_id: str,
        project_id: str = "default",
    ) -> list[AttackChain]:
        """Deduce chains from ``anchor_node_id`` and verify uncertain chains."""
        report = self.deduce_with_report(
            store, project_id=project_id, anchor_node_id=anchor_node_id
        )
        return list(report.chains)

    def deduce_all_sinks(
        self,
        store: GraphStore,
        project_id: str = "default",
    ) -> list[AttackChain]:
        """Deduce chains for all ``CODE_SINK`` anchors and verify uncertain chains."""
        report = self.deduce_with_report(store, project_id=project_id, anchor_node_id=None)
        return list(report.chains)

    def deduce_with_report(
        self,
        store: GraphStore,
        project_id: str = "default",
        anchor_node_id: str | None = None,
        *,
        initial_chains: Sequence[AttackChain] | None = None,
        on_progress: Callable[[dict[str, Any]], None] | None = None,
    ) -> AgentDeductionReport:
        """Run deterministic P1->P3 deduction and bounded single-agent async verification.

        When initial_chains is supplied (for example, chains already seeded by
        WorkspacePipelineService with freshness, crown-jewel, or CVE options),
        the deterministic stage is skipped and those chains are verified in place.
        """
        chains_to_verify: list[AttackChain] = (
            list(initial_chains)
            if initial_chains is not None
            else (
                self._deterministic.deduce_chains(
                    store, anchor_node_id, project_id=project_id
                )
                if anchor_node_id is not None
                else self._deterministic.deduce_all_sinks(store, project_id=project_id)
            )
        )
        for chain in chains_to_verify:
            store.save_chain(chain)

        if self.llm_client is None:
            return AgentDeductionReport(chains=tuple(chains_to_verify), agent_runs={})

        uncertain = [
            c
            for c in chains_to_verify
            if c.status == ChainStatus.NEEDS_SANDBOX_CHECK and c.gates
        ]
        has_stateful_brief = (
            self.http_session is not None
            and self.cross_layer_brief is not None
            and self.cross_layer_brief.has_actionable_context()
        )
        if not uncertain and not has_stateful_brief:
            return AgentDeductionReport(chains=tuple(chains_to_verify), agent_runs={})

        effective_budget = self.collaboration_budget or CollaborationBudget()
        max_workers = max(1, int(effective_budget.max_concurrent_verifications))
        role_client = resolve_role_client(self.llm_client, LLM_ROLE_PLANNER)
        agent_runs: dict[str, AgentRunResult] = {}
        errors: list[str] = []

        available_profiles: tuple[str, ...] = (
            tuple(self.cross_layer_brief.available_auth_profiles)
            if self.cross_layer_brief is not None
            else ()
        )
        profile_tiers: dict[str, str] = (
            dict(self.cross_layer_brief.auth_profile_tiers)
            if self.cross_layer_brief is not None
            else {}
        )

        # Deterministic zero-LLM Canary differential pass before Stage 3 Agent runs.
        canary_findings_summary: list[dict[str, Any]] = []
        if self.http_session is not None and available_profiles:
            canary_report = self._run_and_persist_canary_checks(
                store=store,
                project_id=project_id,
                available_profiles=available_profiles,
                profile_tiers=profile_tiers,
            )
            canary_findings_summary = canary_report.to_summary_list()

        def _frontier_provider(
            *,
            store: GraphStore,
            project_id: str,
            limit: int = 10,
            include_mitigated: bool = False,
            exclude_chain_ids: Sequence[str] = (),
        ) -> dict[str, Any]:
            all_chains = store.list_chains(project_id=project_id)
            feedback = derive_frontier_feedback(
                store,
                project_id,
                all_chains,
                available_auth_profiles=available_profiles,
                exclude_chain_ids=exclude_chain_ids,
            )
            ranked = rank_frontier_chains(
                all_chains,
                store,
                project_id=project_id,
                available_auth_profiles=available_profiles,
                auth_profile_tiers=profile_tiers,
                feedback=feedback,
                limit=limit,
                include_exhausted=include_mitigated,
            )
            return {
                "project_id": project_id,
                "total_chains": len(all_chains),
                "pruned_root_count": len(feedback.blocked_root_keys),
                "unlocked_foothold_count": len(feedback.unlocked_node_ids),
                "returned": len(ranked),
                "frontier": [item.to_summary_dict() for item in ranked],
            }

        with AsyncProbeDispatcher(self.sandbox, max_workers=max_workers) as dispatcher:
            scratchpad = AgentScratchpad()
            tools = build_wallbreaker_tools(
                store=store,
                project_id=project_id,
                workspace_root=self.workspace_root,
                sandbox=self.sandbox,
                allowed_roots=self.allowed_roots or None,
                http_session=self.http_session,
                probe_dispatcher=dispatcher,
                frontier_provider=_frontier_provider,
                scratchpad=scratchpad,
            )
            harness = AgentHarness(
                llm_client=role_client,
                tools=tools,
                budget=self.budget or AgentBudget(),
                max_consecutive_tool_errors=8,
                scratchpad=scratchpad,
                exploration_fsm=ExplorationFSM(scratchpad, config=STAGE3_FSM_CONFIG),
            )
            user_prompt = self._build_stage3_prompt(
                project_id,
                uncertain,
                store=store,
                cross_layer_brief=self.cross_layer_brief,
                has_http_session=self.http_session is not None,
                canary_findings=canary_findings_summary,
            )
            stage3_triggers: set[str] = set()
            if len(available_profiles) >= 2 or self.http_session is not None:
                stage3_triggers.add("multi_role_auth")
            if any(
                g.stage == KillChainStage.WAF_BYPASS
                for c in uncertain
                for g in c.gates
            ) or any(
                n.layer == ControlLayer.WAF
                for n in store.list_nodes(project_id=project_id)
            ):
                stage3_triggers.add("has_waf")
            stage3_skills, stage3_skill_records = select_stage_skills(
                "stage3_verify",
                triggers=stage3_triggers,
                workspace_root=self.workspace_root,
            )
            core_skills = [pb for pb in stage3_skills if pb.tier == "core"]
            ctx_skills = [pb for pb in stage3_skills if pb.tier != "core"]
            stage3_system_prompt = _WALLBREAKER_STAGE3_SYSTEM_PROMPT
            core_block = render_playbook_guidance(core_skills)
            if core_block:
                stage3_system_prompt += core_block
            ctx_block = render_playbook_guidance(ctx_skills).strip()
            if ctx_block:
                stage3_system_prompt += "\n\n---\n" + ctx_block
            try:
                run_result = harness.run(
                    stage3_system_prompt,
                    user_prompt=user_prompt,
                    raise_on_budget=False,
                    on_step=on_progress,
                )
                agent_runs["wallbreaker:stage3"] = run_result
            except Exception as exc:
                errors.append(str(exc))

            # Harvest any submitted async probes and persist completed observations to GraphStore.
            drained = dispatcher.poll(timeout=5.0, only_completed=True)
            for job in drained:
                if job.status == VerificationTaskStatus.COMPLETED and job.observation is not None:
                    from wallfacer.service.actions.probe_and_verify_actions import (
                        apply_observation_to_store,
                    )

                    apply_observation_to_store(store, project_id, job.observation)

        final_chains: list[AttackChain] = []
        for chain in chains_to_verify:
            reloaded = store.get_chain(chain.chain_id, project_id=project_id)
            final_chains.append(reloaded if reloaded is not None else chain)

        final_chains = self._deterministic.synthesize_stateful_chains(
            store,
            project_id=project_id,
            existing_chains=final_chains,
        )

        termination = TerminationReason.COMPLETED
        budget_reason: str | None = None
        if errors:
            termination = TerminationReason.ERROR
        elif "wallbreaker:stage3" in agent_runs:
            run_res = agent_runs["wallbreaker:stage3"]
            termination = run_res.termination_reason
            if termination in {
                TerminationReason.TRUNCATED_BUDGET,
                TerminationReason.TRUNCATED_WALL_CLOCK,
            }:
                budget_reason = (
                    run_res.termination_detail or run_res.final_answer or termination.value
                )
            elif termination == TerminationReason.ERROR and run_res.termination_detail:
                errors.append(run_res.termination_detail)

        return AgentDeductionReport(
            chains=tuple(final_chains),
            agent_runs=agent_runs,
            errors=tuple(errors),
            budget_exhausted_reason=budget_reason,
            termination_reason=termination,
            active_skills=tuple(rec.to_dict() for rec in stage3_skill_records),
        )

    def _run_and_persist_canary_checks(
        self,
        *,
        store: GraphStore,
        project_id: str,
        available_profiles: Sequence[str],
        profile_tiers: dict[str, str],
    ) -> CanaryVerificationReport:
        roots = [
            p
            for p in (self.workspace_root, *(Path(r) for r in self.allowed_roots))
            if p.is_dir()
        ]
        warmup = build_topology_warmup(roots, store, project_id)
        routes = [
            CanaryRouteTarget(
                method=r.method,
                path=r.path,
                path_params=r.path_params,
                query_params=r.query_params,
                is_write=r.is_write,
                is_search_or_list=r.is_search_or_list,
            )
            for r in warmup.route_params
        ]
        if not routes:
            return CanaryVerificationReport(skipped_reason="no_routes_discovered")
        report = run_canary_differential_verifier(
            self.http_session,
            routes,
            available_profiles,
            profile_tiers=profile_tiers,
        )
        if report.findings:
            from wallfacer.service.actions.session_finding_actions import (
                action_record_stateful_finding,
            )

            for finding in report.findings:
                last_rid = finding.receipt_ids[-1]
                try:
                    action_record_stateful_finding(
                        self.http_session,  # type: ignore[arg-type]
                        {
                            "title": finding.title,
                            "vuln_type": finding.vuln_type.value,
                            "summary": finding.detail,
                            "receipt_ids": list(finding.receipt_ids),
                            "verbatim_quotes": {last_rid: finding.verbatim_quote},
                            "entry_point": finding.path,
                        },
                        store=store,
                        project_id=project_id,
                    )
                except Exception as exc:
                    logging.getLogger(__name__).debug("canary finding persist failed: %s", exc)
                    continue
        return report

    @staticmethod
    def _build_stage3_prompt(
        project_id: str,
        uncertain_chains: Sequence[AttackChain],
        *,
        store: GraphStore | None = None,
        cross_layer_brief: CrossLayerAuditBrief | None = None,
        has_http_session: bool = False,
        max_prompt_chains: int = 40,
        canary_findings: Sequence[dict[str, Any]] = (),
    ) -> str:
        available_profiles: tuple[str, ...] = (
            tuple(cross_layer_brief.available_auth_profiles)
            if cross_layer_brief is not None
            else ()
        )
        profile_tiers: dict[str, str] = (
            dict(cross_layer_brief.auth_profile_tiers)
            if cross_layer_brief is not None
            else {}
        )
        ranked_candidates = rank_frontier_chains(
            uncertain_chains,
            store,
            project_id=project_id,
            available_auth_profiles=available_profiles,
            auth_profile_tiers=profile_tiers,
            include_exhausted=True,
        )
        shown_candidates = ranked_candidates[: max(1, int(max_prompt_chains))]
        omitted_count = len(ranked_candidates) - len(shown_candidates)
        ranked_chains = [item.chain for item in ranked_candidates]
        shown_chains = [item.chain for item in shown_candidates]
        summary = [item.to_summary_dict() for item in shown_candidates]
        parts = [f"Project: {project_id}"]
        if summary:
            trunc_note = (
                f" (showing top {len(shown_chains)} prioritized chains; {omitted_count} "
                "additional chain(s) omitted — call get_priority_frontier or query_graph to inspect more)"
                if omitted_count > 0
                else ""
            )
            parts.append(
                f"Uncertain AttackChains requiring Stage 3/4 verification "
                f"({len(ranked_chains)}{trunc_note}):\n"
                f"{json.dumps(summary, ensure_ascii=False, indent=2)}\n"
                "Inspect relevant WAF rules or code context as needed, submit async sandbox "
                "probes via submit_sandbox_probe, harvest results via poll_sandbox_probes, "
                "cancel lower-priority probes on mitigated chains via cancel_chain_probes, "
                "and record verified gate verdicts."
            )
        else:
            parts.append(
                "Uncertain AttackChains requiring stateless gate verification (0). "
                "Focus on stateful multi-role & cross-layer verification from the Cross-Layer "
                "Audit Brief below."
            )
        if cross_layer_brief is not None and cross_layer_brief.has_actionable_context():
            parts.append(
                "Cross-Layer Audit Brief (bounded host posture, perimeter review queue, "
                "auth matrix anomalies, and agent-anchored code audit highlights):\n"
                f"{json.dumps(cross_layer_brief.to_prompt_dict(), ensure_ascii=False, indent=2)}"
            )
            if has_http_session:
                parts.append(
                    "Interactive multi-role sandbox HTTP session is active. Use "
                    "sandbox_http_request(auth_profile=...) across available_auth_profiles "
                    "(and 'anonymous') to verify IDOR/BOLA, vertical privilege escalation, "
                    "or perimeter/cross-layer exposure hypotheses, then persist every "
                    "confirmed finding via record_stateful_finding with real receipt_ids "
                    "and verbatim_quotes."
                )
        if canary_findings:
            parts.append(
                "Deterministic Canary Verifier findings ALREADY persisted (do not re-probe):\n"
                f"{json.dumps(list(canary_findings), ensure_ascii=False, indent=2)}"
            )
        return "\n\n".join(parts)


__all__ = ["AgentDeductionReport", "WallbreakerAgentEngine"]
