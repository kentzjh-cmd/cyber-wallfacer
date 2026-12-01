"""Wallbreaker Agent deduction engine combining P1-P3 pruning with bounded AgentHarness."""

from __future__ import annotations

import json
from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path

from wallfacer.agentcore import (
    AgentBudget,
    AgentHarness,
    AgentRunResult,
    LLMClient,
    RegexRedactor,
    build_wallbreaker_tools,
)
from wallfacer.deduction.engine import WallbreakerDeductionEngine
from wallfacer.graph import GraphStore
from wallfacer.models import AttackChain, ChainStatus
from wallfacer.sandbox import VerificationSandbox

_AGENT_SYSTEM_PROMPT = (
    "You are Wallbreaker (破壁人), Cyber Wallfacer's blue-team Kill Chain reverse-deduction agent. "
    "For chains requiring sandbox verification, use get_file_outline, search_code, find_callers, "
    "read_code_context, and inspect_waf_rules if needed, execute replay_in_sandbox, and persist an "
    "evidence-backed verdict via record_gate_verdict. "
    "Never declare a WAF gate BLOCKED or BYPASSED without sandbox or deterministic rule evidence."
)


@dataclass(frozen=True, slots=True)
class AgentDeductionReport:
    """Combined output of deterministic P1->P3 pruning and bounded Wallbreaker Agent runs."""

    chains: tuple[AttackChain, ...]
    agent_runs: dict[str, AgentRunResult] = field(default_factory=dict)


class WallbreakerAgentEngine:
    """Hybrid deduction engine: P1->P3 deterministic pruning + AgentHarness on uncertain chains."""

    def __init__(
        self,
        llm_client: LLMClient | None = None,
        sandbox: VerificationSandbox | None = None,
        workspace_root: str | Path = ".",
        budget: AgentBudget | None = None,
        min_confidence: float = 0.75,
        allowed_roots: Sequence[str | Path] | None = None,
    ) -> None:
        self.llm_client = llm_client
        self.sandbox = sandbox
        self.workspace_root = Path(workspace_root)
        self.budget = budget
        self.min_confidence = min_confidence
        self.allowed_roots = tuple(allowed_roots) if allowed_roots is not None else ()
        self._deterministic = WallbreakerDeductionEngine(min_confidence=min_confidence)

    def deduce_chains(
        self,
        store: GraphStore,
        anchor_node_id: str,
        project_id: str = "default",
    ) -> list[AttackChain]:
        """Deduce chains from ``anchor_node_id`` and refine uncertain chains via AgentHarness."""
        report = self.deduce_with_report(
            store, project_id=project_id, anchor_node_id=anchor_node_id
        )
        return list(report.chains)

    def deduce_all_sinks(
        self,
        store: GraphStore,
        project_id: str = "default",
    ) -> list[AttackChain]:
        """Deduce chains for all ``CODE_SINK`` anchors and refine uncertain chains via AgentHarness."""
        report = self.deduce_with_report(store, project_id=project_id, anchor_node_id=None)
        return list(report.chains)

    def deduce_with_report(
        self,
        store: GraphStore,
        project_id: str = "default",
        anchor_node_id: str | None = None,
    ) -> AgentDeductionReport:
        """Run deterministic P1->P3 deduction and invoke AgentHarness on ``NEEDS_SANDBOX_CHECK``."""
        if anchor_node_id is not None:
            initial_chains = self._deterministic.deduce_chains(
                store, anchor_node_id, project_id=project_id
            )
        else:
            initial_chains = self._deterministic.deduce_all_sinks(store, project_id=project_id)

        if self.llm_client is None:
            return AgentDeductionReport(chains=tuple(initial_chains), agent_runs={})

        redactor = RegexRedactor()
        tools = build_wallbreaker_tools(
            store=store,
            project_id=project_id,
            workspace_root=self.workspace_root,
            sandbox=self.sandbox,
            redactor=redactor,
            allowed_roots=self.allowed_roots,
        )
        harness = AgentHarness(
            llm_client=self.llm_client,
            tools=tools,
            redactor=redactor,
            budget=self.budget,
        )

        agent_runs: dict[str, AgentRunResult] = {}
        updated_chains: list[AttackChain] = []
        for chain in initial_chains:
            if chain.status != ChainStatus.NEEDS_SANDBOX_CHECK:
                updated_chains.append(chain)
                continue

            chain_summary = {
                "chain_id": chain.chain_id,
                "project_id": chain.project_id,
                "target_node_id": chain.target_node_id,
                "path_node_ids": chain.path_node_ids,
                "blast_radius_node_ids": chain.blast_radius_node_ids,
                "gates": [
                    {
                        "gate_id": g.gate_id,
                        "stage": g.stage.value,
                        "layer": g.layer.value,
                        "verdict": g.verdict.value,
                        "node_id": g.node_id,
                    }
                    for g in chain.ordered_gates()
                ],
            }
            user_prompt = (
                "Verify the uncertain control gate(s) for this AttackChain and record an "
                "evidence-backed verdict:\n"
                + json.dumps(redactor.redact_mapping(chain_summary), ensure_ascii=False)
            )
            run_result = harness.run(_AGENT_SYSTEM_PROMPT, user_prompt)
            agent_runs[chain.chain_id] = run_result
            refreshed = store.get_chain(chain.chain_id, project_id=project_id)
            updated_chains.append(refreshed if refreshed is not None else chain)

        return AgentDeductionReport(chains=tuple(updated_chains), agent_runs=agent_runs)


__all__ = ["AgentDeductionReport", "WallbreakerAgentEngine"]
