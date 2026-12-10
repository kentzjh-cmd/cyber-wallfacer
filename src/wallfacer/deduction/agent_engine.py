"""Wallbreaker Agent deduction engine backed by unified AsyncCollaborationCoordinator."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path

from wallfacer.agentcore import AgentBudget, AgentRunResult, LLMClient, TerminationReason
from wallfacer.deduction.collaboration import AsyncCollaborationCoordinator
from wallfacer.deduction.engine import WallbreakerDeductionEngine
from wallfacer.graph import GraphStore
from wallfacer.graph.exploration import ExplorationGraph
from wallfacer.models import AttackChain, CollaborationBudget
from wallfacer.sandbox import VerificationSandbox


@dataclass(frozen=True, slots=True)
class AgentDeductionReport:
    """Combined output of deterministic P1->P3 pruning and bounded Wallbreaker Agent runs."""

    chains: tuple[AttackChain, ...]
    agent_runs: dict[str, AgentRunResult] = field(default_factory=dict)
    errors: tuple[str, ...] = ()
    budget_exhausted_reason: str | None = None
    termination_reason: TerminationReason = TerminationReason.COMPLETED


class WallbreakerAgentEngine:
    """Hybrid deduction engine delegating Stage 3 checks to ``AsyncCollaborationCoordinator``."""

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
    ) -> None:
        self.llm_client = llm_client
        self.sandbox = sandbox
        self.workspace_root = Path(workspace_root)
        self.budget = budget
        self.min_confidence = min_confidence
        self.allowed_roots = tuple(allowed_roots) if allowed_roots is not None else ()
        self.collaboration_budget = collaboration_budget
        self.exploration = exploration
        self._deterministic = WallbreakerDeductionEngine(min_confidence=min_confidence)

    def deduce_chains(
        self,
        store: GraphStore,
        anchor_node_id: str,
        project_id: str = "default",
    ) -> list[AttackChain]:
        """Deduce chains from ``anchor_node_id`` and refine uncertain chains."""
        report = self.deduce_with_report(
            store, project_id=project_id, anchor_node_id=anchor_node_id
        )
        return list(report.chains)

    def deduce_all_sinks(
        self,
        store: GraphStore,
        project_id: str = "default",
    ) -> list[AttackChain]:
        """Deduce chains for all ``CODE_SINK`` anchors and refine uncertain chains."""
        report = self.deduce_with_report(store, project_id=project_id, anchor_node_id=None)
        return list(report.chains)

    def deduce_with_report(
        self,
        store: GraphStore,
        project_id: str = "default",
        anchor_node_id: str | None = None,
    ) -> AgentDeductionReport:
        """Run deterministic P1->P3 deduction and single-round bounded Stage 3 verification."""
        if self.llm_client is None:
            initial_chains = (
                self._deterministic.deduce_chains(store, anchor_node_id, project_id=project_id)
                if anchor_node_id is not None
                else self._deterministic.deduce_all_sinks(store, project_id=project_id)
            )
            return AgentDeductionReport(chains=tuple(initial_chains), agent_runs={})

        # The collaboration budget is either injected by the caller or falls back to
        # the CollaborationBudget defaults. A hard-coded 1-round / 1-concurrency clamp
        # would silently defeat any caller-provided budget.
        effective_collab_budget = self.collaboration_budget or CollaborationBudget()
        coordinator = AsyncCollaborationCoordinator(
            store=store,
            project_id=project_id,
            sandbox=self.sandbox,
            llm_client=self.llm_client,
            workspace_root=self.workspace_root,
            allowed_roots=self.allowed_roots,
            budget=effective_collab_budget,
            agent_budget=self.budget,
            min_confidence=self.min_confidence,
            deduction_engine=self._deterministic,
            auto_close=False,
            exploration=self.exploration,
        )
        report = coordinator.run_sync(anchor_node_id=anchor_node_id)
        return AgentDeductionReport(
            chains=report.chains,
            agent_runs=dict(report.agent_runs),
            errors=tuple(report.errors),
            budget_exhausted_reason=report.budget_exhausted_reason,
            termination_reason=report.termination_reason,
        )


__all__ = ["AgentDeductionReport", "WallbreakerAgentEngine"]
