"""Bounded local source-code audit agent backed by controlled workspace tools."""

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
    build_code_audit_tools,
)
from wallfacer.graph import GraphStore
from wallfacer.models import NodeType, RelationType

_CODE_AUDIT_SYSTEM_PROMPT = (
    "You are Cyber Wallfacer's blue-team white-box source-code auditor. "
    "Use list_workspace_files, search_code, find_callers, and read_code_context to trace "
    "unauthenticated or weakly guarded entrypoints across functions and files into dangerous sinks "
    "(SQLi, SSRF, CMD_INJECTION, PATH_TRAVERSAL, CODE_EXEC, or auth bypasses). "
    "Verify every file path and line range on disk before calling record_code_finding to persist "
    "evidence-backed CODE_SINK and CALLS links into the project security graph."
)


def _normalize_target(path_str: str) -> str:
    return path_str.strip().removeprefix("./").replace("\\", "/")


@dataclass(frozen=True, slots=True)
class CodeAuditReport:
    """Summary of deterministic AST and optional local-agent source auditing."""

    project_id: str
    audited_endpoints: tuple[str, ...]
    discovered_sink_ids: tuple[str, ...]
    total_sink_count: int
    linked_call_edges: int
    agent_runs: dict[str, AgentRunResult] = field(default_factory=dict)


class CodeAuditAgent:
    """Local source-code audit orchestrator complementing static SARIF + AST collection."""

    def __init__(
        self,
        llm_client: LLMClient | None = None,
        workspace_root: str | Path = ".",
        budget: AgentBudget | None = None,
    ) -> None:
        self.llm_client = llm_client
        self.workspace_root = Path(workspace_root)
        self.budget = budget

    def audit(
        self,
        store: GraphStore,
        project_id: str = "default",
        target_files: Sequence[str] | None = None,
    ) -> CodeAuditReport:
        """Inspect code graph state and optionally invoke ``AgentHarness`` for deep discovery."""
        nodes = store.list_nodes(project_id=project_id)
        normalized_targets = tuple(_normalize_target(t) for t in (target_files or ()) if t.strip())

        endpoint_nodes = sorted(
            (n for n in nodes if n.node_type == NodeType.CODE_ENDPOINT),
            key=lambda n: n.node_id,
        )
        if normalized_targets:
            matched_eps = [
                n
                for n in endpoint_nodes
                if any(
                    str(n.attributes.get("file", "")).replace("\\", "/").endswith(t)
                    or t.endswith(str(n.attributes.get("file", "")).replace("\\", "/"))
                    for t in normalized_targets
                )
            ]
        else:
            matched_eps = endpoint_nodes
        audited_endpoints = tuple(n.node_id for n in matched_eps)

        before_sink_ids = {n.node_id for n in nodes if n.node_type == NodeType.CODE_SINK}
        agent_runs: dict[str, AgentRunResult] = {}

        if self.llm_client is not None:
            redactor = RegexRedactor()
            tools = build_code_audit_tools(
                store=store,
                project_id=project_id,
                workspace_root=self.workspace_root,
                redactor=redactor,
            )
            harness = AgentHarness(
                llm_client=self.llm_client,
                tools=tools,
                redactor=redactor,
                budget=self.budget,
            )
            context_payload = {
                "project_id": project_id,
                "target_files": list(normalized_targets),
                "endpoints": [
                    {
                        "node_id": ep.node_id,
                        "name": ep.name,
                        "file": ep.attributes.get("file", ""),
                        "line": ep.attributes.get("line", 1),
                    }
                    for ep in matched_eps
                ],
                "existing_sink_ids": sorted(before_sink_ids),
            }
            user_prompt = (
                "Perform a white-box source audit of this project workspace, trace cross-file "
                "callers where needed, and record any verified sinks/edges via record_code_finding:\n"
                + json.dumps(redactor.redact_mapping(context_payload), ensure_ascii=False)
            )
            run_result = harness.run(_CODE_AUDIT_SYSTEM_PROMPT, user_prompt)
            agent_runs[f"{project_id}:code-audit"] = run_result

        final_nodes = store.list_nodes(project_id=project_id)
        after_sink_ids = {n.node_id for n in final_nodes if n.node_type == NodeType.CODE_SINK}
        discovered_sink_ids = tuple(sorted(after_sink_ids - before_sink_ids))

        linked_call_edges = 0
        for ep in endpoint_nodes:
            for edge in store.outgoing(ep.node_id, project_id=project_id):
                rel = (
                    edge.relation.value
                    if isinstance(edge.relation, RelationType)
                    else str(edge.relation)
                )
                if rel == RelationType.CALLS.value:
                    linked_call_edges += 1

        return CodeAuditReport(
            project_id=project_id,
            audited_endpoints=audited_endpoints,
            discovered_sink_ids=discovered_sink_ids,
            total_sink_count=len(after_sink_ids),
            linked_call_edges=linked_call_edges,
            agent_runs=agent_runs,
        )


__all__ = ["CodeAuditAgent", "CodeAuditReport"]
