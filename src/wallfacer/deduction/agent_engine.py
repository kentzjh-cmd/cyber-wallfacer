"""Wallbreaker single-agent deduction engine backed by AgentHarness + AsyncProbeDispatcher.

Replaces the legacy dual-agent blackboard FSM in Stage 3/4: deterministic P1->P3
deduction seeds candidate chains directly in persistent ``GraphStore``, and a
single bounded ``AgentHarness`` session drives concurrent sandbox verification
through ``submit_sandbox_probe`` / ``poll_sandbox_probes`` / ``cancel_chain_probes``
and evidence-gated ``record_gate_verdict``.
"""

from __future__ import annotations

import json
import threading
from collections.abc import Callable, Collection, Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from wallfacer.agentcore import (
    AgentBudget,
    AgentHarness,
    AgentRunResult,
    AgentTool,
    LLMClient,
    TerminationReason,
    resolve_role_client,
)
from wallfacer.agentcore.config_tools import build_config_recon_tools
from wallfacer.agentcore.exploration_fsm import STAGE3_FSM_CONFIG, ExplorationFSM
from wallfacer.agentcore.llm import is_live_network_llm_client
from wallfacer.agentcore.scratchpad import AgentScratchpad
from wallfacer.agentcore.session_tools import HttpSessionRunner
from wallfacer.agentcore.tools import build_code_audit_tools, build_wallbreaker_tools
from wallfacer.deduction.context_brief import CrossLayerAuditBrief
from wallfacer.deduction.engine import WallbreakerDeductionEngine
from wallfacer.deduction.evidence_packet import assemble_evidence_packet
from wallfacer.deduction.frontier import (
    UncertaintyItem,
    broadcast_representative_verdict,
    build_uncertainty_frontier,
    derive_frontier_feedback,
    rank_frontier_chains,
)
from wallfacer.graph import GraphStore
from wallfacer.graph.exploration import ExplorationGraph
from wallfacer.guardrails.confinement import (
    CodeAuditSessionState,
    normalize_roots,
    resolve_confined_path,
)
from wallfacer.models import (
    LLM_ROLE_PLANNER,
    AttackChain,
    ChainStatus,
    CollaborationBudget,
    GateVerdict,
    VerificationLevel,
    VerificationTaskStatus,
)
from wallfacer.sandbox import AsyncProbeDispatcher, VerificationSandbox

MODE_TOOL_PROJECTION: dict[str, tuple[str, ...]] = {
    "TOPOLOGY": (
        "list_workspace_files", "inspect_config_section", "find_config_references",
        "read_code_context", "query_graph", "record_alignment_edge", "record_config_finding",
    ),
    "REACHABILITY": (
        "search_code", "read_code_context", "get_file_outline", "find_callers",
        "query_graph", "record_code_finding", "review_ast_finding", "record_alignment_edge",
    ),
    "VERIFICATION": (
        "sandbox_http_request", "sandbox_diff_request", "expand_receipt",
        "sandbox_session_reset", "submit_sandbox_probe", "poll_sandbox_probes",
        "record_gate_verdict", "record_stateful_finding", "read_code_context", "search_code",
    ),
}

MODE_SYSTEM_PROMPTS: dict[str, str] = {
    "TOPOLOGY": (
        "You are Cyber Wallfacer's Investigation Engine in TOPOLOGY mode. "
        "Resolve the target unaligned island using the preloaded Round-0 evidence packet "
        "and confined config/code tools. Persist verified edges with record_alignment_edge "
        "or config gaps with record_config_finding using exact evidence_refs. Stop immediately once resolved."
    ),
    "REACHABILITY": (
        "You are Cyber Wallfacer's Investigation Engine in REACHABILITY mode. "
        "The Round-0 packet already contains the sink code window (pre-marked as read). "
        "Find the HTTP route/router binding in 1-2 targeted searches (search_code with files_with_matches or narrow glob), "
        "read the route registration lines with read_code_context, and IMMEDIATELY call "
        "record_code_finding(entry_point=..., method=..., file_path=..., start_line=..., evidence_refs=[...]) "
        "or review_ast_finding if unreachable/false-positive. "
        "Omit endpoint_node_id (never pass an ingress_route ID); pass entry_point='/path' and method='GET|POST' so record_code_finding auto-creates the CODE_ENDPOINT. "
        "Do NOT waste steps on broad query_graph scans; stop once anchored or refuted."
    ),
    "VERIFICATION": (
        "You are Cyber Wallfacer's Investigation Engine in VERIFICATION mode. "
        "Send targeted non-destructive probes with sandbox_http_request or sandbox_diff_request on Turn 1. "
        "Inspect oracle_excerpt (or expand_receipt if truncated) and IMMEDIATELY call "
        "record_stateful_finding(title=..., vuln_type=..., summary=..., receipt_ids=[...], verbatim_quotes={...}, entry_point=...) "
        "and/or record_gate_verdict(propagate_to_sibling_chains=true) once confirmed. "
        "Never claim sandbox_confirmed without probe_executed=true or a real HttpReceipt."
    ),
}

_MODE_ORDER: dict[str, int] = {"TOPOLOGY": 0, "REACHABILITY": 1, "VERIFICATION": 2}


def project_tools_for_mode(all_tools: Sequence[AgentTool], mode: str) -> list[AgentTool]:
    """Return tools in the exact frozen schema order declared for ``mode``."""
    by_name = {t.name: t for t in all_tools}
    order = MODE_TOOL_PROJECTION.get(mode, MODE_TOOL_PROJECTION["VERIFICATION"])
    return [by_name[name] for name in order if name in by_name]


class _LockedGraphStore:
    """Thread-safe proxy serializing concurrent episode accesses to a shared GraphStore."""

    def __init__(self, inner: GraphStore) -> None:
        self._inner = inner
        self._lock = threading.RLock()

    def __getattr__(self, name: str) -> Any:
        attr = getattr(self._inner, name)
        if not callable(attr):
            return attr

        def _locked(*args: Any, **kwargs: Any) -> Any:
            with self._lock:
                return attr(*args, **kwargs)

        return _locked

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
            )
            try:
                run_result = harness.run(
                    system_prompt=_WALLBREAKER_STAGE3_SYSTEM_PROMPT,
                    user_prompt=user_prompt,
                    raise_on_budget=False,
                    on_step=on_progress,
                )
                agent_runs["wallbreaker:stage3"] = run_result
            except Exception as exc:  # noqa: BLE001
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
        )

    @staticmethod
    def _build_stage3_prompt(
        project_id: str,
        uncertain_chains: Sequence[AttackChain],
        *,
        store: GraphStore | None = None,
        cross_layer_brief: CrossLayerAuditBrief | None = None,
        has_http_session: bool = False,
        max_prompt_chains: int = 40,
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
        return "\n\n".join(parts)


class InvestigationEngine(WallbreakerAgentEngine):
    """Unified N8 engine running short, vertically switched, prefix-cache-friendly episodes."""

    def _build_episode_tools(
        self, store: Any, project_id: str, dispatcher: AsyncProbeDispatcher, session: CodeAuditSessionState | None = None,
    ) -> list[AgentTool]:
        by_name: dict[str, AgentTool] = {}
        roots, ep_session = self.allowed_roots or None, session or CodeAuditSessionState()
        for group in (
            build_wallbreaker_tools(store=store, project_id=project_id, workspace_root=self.workspace_root, sandbox=self.sandbox, allowed_roots=roots, session=ep_session, http_session=self.http_session, probe_dispatcher=dispatcher),
            build_code_audit_tools(store, project_id, self.workspace_root, allowed_roots=roots, session=ep_session, http_session=self.http_session),
            build_config_recon_tools(store, project_id, self.workspace_root, allowed_roots=roots, session=ep_session),
        ):
            for tool in group:
                by_name.setdefault(tool.name, tool)
        return list(by_name.values())

    def _run_episode(
        self, item: UncertaintyItem, *, mode: str, store: Any, project_id: str, chain: AttackChain | None,
        dispatcher: AsyncProbeDispatcher, role_client: LLMClient, max_episode_steps: int,
        profiles: Sequence[str], profile_tiers: dict[str, str], on_progress: Callable[[dict[str, Any]], None] | None = None,
    ) -> AgentRunResult:
        pkt = assemble_evidence_packet(store, item, project_id=project_id, chain=chain, workspace_root=self.workspace_root, allowed_roots=self.allowed_roots, auth_profiles=profiles, auth_profile_tiers=profile_tiers)
        ep_session = CodeAuditSessionState()
        if pkt.sink_code_window is not None:
            roots = normalize_roots(self.workspace_root, self.allowed_roots or None)
            raw_f = str(pkt.sink_code_window.get("path") or "")
            for cand in (raw_f, raw_f.split("/", 1)[1] if "/" in raw_f else ""):
                if not cand:
                    continue
                try:
                    resolved, _ = resolve_confined_path(roots, cand)
                    if resolved.is_file():
                        ep_session.mark_read(resolved, int(pkt.sink_code_window["start_line"]), int(pkt.sink_code_window["end_line"]))
                        break
                except (OSError, ValueError, RuntimeError):
                    pass
        ep_tools = project_tools_for_mode(self._build_episode_tools(store, project_id, dispatcher, session=ep_session), mode)
        harness = AgentHarness(llm_client=role_client, tools=ep_tools, budget=AgentBudget(max_steps=max_episode_steps, max_tool_calls=max_episode_steps * 3), max_consecutive_tool_errors=6)
        brief_block = (
            "\n\n## Cross-Layer Signals\n```json\n" + json.dumps(self.cross_layer_brief.to_prompt_dict(), ensure_ascii=False) + "\n```"
            if self.cross_layer_brief is not None and self.cross_layer_brief.has_actionable_context() else ""
        )
        user_msg = f"Target uncertainty: {item.item_id} (kind={item.kind}, mode={mode}, anchor={item.anchor_node_id})\n\n" + pkt.render_user_message() + brief_block
        return harness.run(MODE_SYSTEM_PROMPTS[mode], user_msg, raise_on_budget=False, on_step=on_progress)

    def _maybe_broadcast(self, store: Any, project_id: str, item: UncertaintyItem) -> None:
        if not item.chain_id or not item.sibling_ids:
            return
        rep = store.get_chain(item.chain_id, project_id=project_id)
        if rep is None:
            return
        for gate in rep.gates:
            if gate.verification_level != VerificationLevel.SANDBOX_CONFIRMED:
                continue
            if gate.verdict not in (GateVerdict.BLOCKED, GateVerdict.BYPASSED):
                continue
            raw_ref = next((ev.raw_ref for ev in gate.evidences if getattr(ev, "raw_ref", "")), "")
            if not raw_ref:
                continue
            sibs = [s for sid in item.sibling_ids if (s := store.get_chain(sid, project_id=project_id)) is not None]
            if sibs:
                broadcast_representative_verdict(
                    rep, sibs, raw_ref=raw_ref, gate_id=gate.gate_id,
                    verdict=gate.verdict, verification_level=VerificationLevel.SANDBOX_CONFIRMED,
                    store=store, project_id=project_id,
                )

    def investigate(
        self,
        store: GraphStore,
        project_id: str = "default",
        *,
        initial_chains: Sequence[AttackChain] | None = None,
        allowed_kinds: Collection[str] | None = None,
        max_episode_steps: int = 8,
        max_episodes: int = 12,
        max_concurrency: int = 3,
        on_progress: Callable[[dict[str, Any]], None] | None = None,
        subgraph_refresher: Callable[[Sequence[str]], Sequence[AttackChain]] | None = None,
    ) -> AgentDeductionReport:
        """Run unified frontier-driven short episodes with vertical mode switching & broadcast."""
        chains_to_verify = list(initial_chains) if initial_chains is not None else self._deterministic.deduce_all_sinks(store, project_id=project_id)
        for ch in chains_to_verify:
            store.save_chain(ch)
        if self.llm_client is None:
            return AgentDeductionReport(chains=tuple(chains_to_verify), agent_runs={})

        profiles = tuple(self.cross_layer_brief.available_auth_profiles) if self.cross_layer_brief else ()
        profile_tiers = dict(self.cross_layer_brief.auth_profile_tiers) if self.cross_layer_brief else {}
        frontier = build_uncertainty_frontier(
            store, chains_to_verify, project_id=project_id,
            available_auth_profiles=profiles, auth_profile_tiers=profile_tiers,
        )
        if allowed_kinds is not None:
            allowed_set = {str(k) for k in allowed_kinds}
            frontier = [it for it in frontier if it.kind in allowed_set]
        frontier.sort(key=lambda it: (_MODE_ORDER.get(it.mode, 9), -it.priority_score, it.item_id))
        selected = frontier[: max(1, int(max_episodes))] if frontier else []
        if not selected:
            return AgentDeductionReport(chains=tuple(chains_to_verify), agent_runs={})

        role_client = resolve_role_client(self.llm_client, LLM_ROLE_PLANNER)
        eff_workers = min(max(1, int(max_concurrency)), 3) if is_live_network_llm_client(role_client) else 1
        locked = _LockedGraphStore(store)
        agent_runs: dict[str, AgentRunResult] = {}
        errors: list[str] = []
        runs_lock = threading.Lock()
        chain_map = {c.chain_id: c for c in chains_to_verify}

        def _exec_item(item: UncertaintyItem, dispatcher: AsyncProbeDispatcher) -> None:
            before_edges = len(locked.list_edges(project_id=project_id))
            before_node_ids = {n.node_id for n in locked.list_nodes(project_id=project_id)}
            key = f"episode:{item.mode.lower()}:{item.item_id}"
            try:
                res = self._run_episode(
                    item, mode=item.mode, store=locked, project_id=project_id,
                    chain=chain_map.get(item.chain_id), dispatcher=dispatcher, role_client=role_client,
                    max_episode_steps=max_episode_steps, profiles=profiles, profile_tiers=profile_tiers,
                    on_progress=on_progress,
                )
                with runs_lock:
                    agent_runs[key] = res
            except Exception as exc:  # noqa: BLE001
                with runs_lock:
                    errors.append(f"{key}: {exc}")
                return
            if item.mode == "REACHABILITY" and (self.http_session is not None or self.sandbox is not None):
                after_node_ids = {n.node_id for n in locked.list_nodes(project_id=project_id)}
                new_nids = sorted(after_node_ids - before_node_ids)
                if len(locked.list_edges(project_id=project_id)) > before_edges or new_nids:
                    seed_ids = [item.anchor_node_id, *new_nids]
                    refreshed = list(subgraph_refresher(seed_ids)) if subgraph_refresher is not None else list(self._deterministic.deduce_chains(locked, item.anchor_node_id, project_id=project_id))
                    target_chain = next((c for c in refreshed if c.gates), refreshed[0] if refreshed else None)
                    v_item = (
                        UncertaintyItem(item_id=f"verify:{target_chain.chain_id}", kind="unverified_gate", anchor_node_id=target_chain.target_node_id, mode="VERIFICATION", priority_score=item.priority_score, chain_id=target_chain.chain_id)
                        if target_chain is not None else UncertaintyItem(item_id=f"verify:{new_nids[0]}", kind="unverified_gate", anchor_node_id=new_nids[0], mode="VERIFICATION", priority_score=item.priority_score)
                    )
                    try:
                        v_res = self._run_episode(
                            v_item, mode="VERIFICATION", store=locked, project_id=project_id,
                            chain=target_chain, dispatcher=dispatcher, role_client=role_client,
                            max_episode_steps=max_episode_steps, profiles=profiles,
                            profile_tiers=profile_tiers, on_progress=on_progress,
                        )
                        with runs_lock:
                            agent_runs[f"episode:verify:{v_item.item_id}"] = v_res
                        self._maybe_broadcast(locked, project_id, v_item)
                    except Exception as exc:  # noqa: BLE001
                        with runs_lock:
                            errors.append(f"verify:{v_item.item_id}: {exc}")
            elif item.mode == "VERIFICATION":
                self._maybe_broadcast(locked, project_id, item)

        max_probe_workers = max(1, int((self.collaboration_budget or CollaborationBudget()).max_concurrent_verifications))
        with AsyncProbeDispatcher(self.sandbox, max_workers=max_probe_workers) as dispatcher:
            if eff_workers > 1 and len(selected) > 1:
                with ThreadPoolExecutor(max_workers=eff_workers) as pool:
                    list(pool.map(lambda it: _exec_item(it, dispatcher), selected))
            else:
                for it in selected:
                    _exec_item(it, dispatcher)
            drained = dispatcher.poll(timeout=5.0, only_completed=True)
            for job in drained:
                if job.status == VerificationTaskStatus.COMPLETED and job.observation is not None:
                    from wallfacer.service.actions.probe_and_verify_actions import (
                        apply_observation_to_store,
                    )

                    apply_observation_to_store(store, project_id, job.observation)

        final_chains = list(store.list_chains(project_id=project_id)) or chains_to_verify
        final_chains = self._deterministic.synthesize_stateful_chains(store, project_id=project_id, existing_chains=final_chains)
        term = TerminationReason.ERROR if errors else (
            TerminationReason.COMPLETED if agent_runs else TerminationReason.COMPLETED
        )
        return AgentDeductionReport(
            chains=tuple(final_chains), agent_runs=agent_runs, errors=tuple(errors), termination_reason=term,
        )


__all__ = [
    "MODE_SYSTEM_PROMPTS",
    "MODE_TOOL_PROJECTION",
    "AgentDeductionReport",
    "InvestigationEngine",
    "WallbreakerAgentEngine",
    "project_tools_for_mode",
]
