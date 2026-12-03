"""Bounded local source-code audit agent prioritized by blue-team graph risk."""

from __future__ import annotations

import json
from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from wallfacer.agentcore import (
    AgentBudget,
    AgentGuardrailError,
    AgentHarness,
    AgentRunResult,
    CodeAuditSessionState,
    LLMClient,
    RegexRedactor,
    build_code_audit_tools,
)
from wallfacer.graph import GraphStore
from wallfacer.graph.attributes import is_suppressed
from wallfacer.models import ControlLayer, NodeType, RelationType, SecurityNode, WorkspaceConfig

_CODE_AUDIT_SYSTEM_PROMPT = (
    "You are Cyber Wallfacer's blue-team white-box source-code auditor. "
    "Use list_workspace_files, get_file_outline, search_code, find_callers, and read_code_context "
    "to trace prioritized entrypoints across functions and files into dangerous sinks "
    "(SQLi, SSRF, CMD_INJECTION, PATH_TRAVERSAL, CODE_EXEC, SSTI). "
    "You MUST read/inspect a source file via read_code_context or search_code before calling "
    "record_code_finding (with verified file_path, line range, optional call_chain, and "
    "exploit_hypothesis) or review_ast_finding (to confirm true positives or suppress noisy "
    "false positives from static AST rules)."
)


def _normalize_target(path_str: str) -> str:
    return path_str.strip().removeprefix("./").replace("\\", "/")


def resolve_workspace_code_roots(ws: WorkspaceConfig) -> tuple[Path, ...]:
    """Collect ``ws.root_dir`` plus top-level and source ``ControlLayer.CODE`` repo directories."""
    root_dir = Path(ws.root_dir).resolve()
    roots: list[Path] = [root_dir]
    seen: set[Path] = {root_dir}

    def _resolve_root(raw: str) -> Path:
        candidate = Path(raw)
        return candidate.resolve() if candidate.is_absolute() else (root_dir / candidate).resolve()

    def _add_candidate(raw: str, require_dir: bool = False) -> None:
        resolved = _resolve_root(raw)
        valid = resolved.is_dir() if require_dir else resolved.exists()
        if valid and resolved not in seen:
            seen.add(resolved)
            roots.append(resolved)

    for raw in ws.repo_paths:
        if raw and str(raw).strip():
            _add_candidate(str(raw).strip())

    for src in ws.sources:
        if src.layer != ControlLayer.CODE:
            continue
        for raw in src.options.get("repo_paths", []):
            if raw and str(raw).strip():
                _add_candidate(str(raw).strip())
        if src.location and str(src.location).strip():
            _add_candidate(str(src.location).strip(), require_dir=True)
    return tuple(roots)


@dataclass(frozen=True, slots=True)
class CodeAuditReport:
    """Summary of deterministic AST and optional batched local-agent source auditing."""

    project_id: str
    audited_endpoints: tuple[str, ...]
    discovered_sink_ids: tuple[str, ...]
    total_sink_count: int
    linked_call_edges: int
    agent_runs: dict[str, AgentRunResult] = field(default_factory=dict)
    batch_errors: dict[str, str] = field(default_factory=dict)
    active_sink_count: int = 0
    suppressed_sink_count: int = 0


class CodeAuditAgent:
    """Graph-prioritized local source-code audit orchestrator complementing static collectors."""

    def __init__(
        self,
        llm_client: LLMClient | None = None,
        workspace_root: str | Path = ".",
        budget: AgentBudget | None = None,
        allowed_roots: Sequence[str | Path] | None = None,
        batch_size: int = 3,
        max_batches: int = 8,
    ) -> None:
        self.llm_client = llm_client
        self.workspace_root = Path(workspace_root)
        self.budget = budget
        self.allowed_roots = tuple(allowed_roots) if allowed_roots is not None else ()
        self.batch_size = max(1, batch_size)
        self.max_batches = max(1, max_batches)

    def audit(
        self,
        store: GraphStore,
        project_id: str = "default",
        target_files: Sequence[str] | None = None,
    ) -> CodeAuditReport:
        """Prioritize endpoints using security graph context and optionally run batched AgentHarness audits."""
        nodes = store.list_nodes(project_id=project_id)
        normalized_targets = tuple(_normalize_target(t) for t in (target_files or ()) if t.strip())

        endpoint_nodes = sorted(
            (n for n in nodes if n.node_type == NodeType.CODE_ENDPOINT),
            key=lambda n: n.node_id,
        )
        if normalized_targets:
            matched_eps: list[SecurityNode] = []
            for ep in endpoint_nodes:
                ep_file = _normalize_target(str(ep.attributes.get("file") or ""))
                if not ep_file:
                    continue
                if any(
                    ep_file == t or ep_file.endswith("/" + t) or t.endswith("/" + ep_file)
                    for t in normalized_targets
                ):
                    matched_eps.append(ep)
        else:
            matched_eps = endpoint_nodes

        scored_eps = sorted(
            (
                self._build_endpoint_context(store, project_id, ep)
                for ep in matched_eps
            ),
            key=lambda item: (-int(item["risk_score"]), str(item["node_id"])),
        )
        audited_endpoints = tuple(str(item["node_id"]) for item in scored_eps)

        before_sink_ids = {n.node_id for n in nodes if n.node_type == NodeType.CODE_SINK}
        existing_sinks_summary = [
            {
                "node_id": n.node_id,
                "file": n.attributes.get("file", ""),
                "line": n.attributes.get("line", 1),
                "vuln_type": n.attributes.get("vuln_type", ""),
                "detector": n.attributes.get("detector", ""),
            }
            for n in sorted(nodes, key=lambda x: x.node_id)
            if n.node_type == NodeType.CODE_SINK and not is_suppressed(n)
        ]

        agent_runs: dict[str, AgentRunResult] = {}
        batch_errors: dict[str, str] = {}

        if self.llm_client is not None:
            redactor = RegexRedactor()
            session = CodeAuditSessionState()
            tools = build_code_audit_tools(
                store=store,
                project_id=project_id,
                workspace_root=self.workspace_root,
                redactor=redactor,
                allowed_roots=self.allowed_roots,
                session=session,
            )

            if scored_eps:
                batches: list[list[dict[str, Any]]] = [
                    scored_eps[idx : idx + self.batch_size]
                    for idx in range(0, len(scored_eps), self.batch_size)
                ][: self.max_batches]
            else:
                batches = [[]]

            for batch_idx, batch_eps in enumerate(batches, start=1):
                batch_key = (
                    f"{project_id}:code-audit"
                    if len(batches) == 1
                    else f"{project_id}:code-audit:batch-{batch_idx}"
                )
                harness = AgentHarness(
                    llm_client=self.llm_client,
                    tools=tools,
                    redactor=redactor,
                    budget=self.budget,
                )
                context_payload = {
                    "project_id": project_id,
                    "batch_index": batch_idx,
                    "total_batches": len(batches),
                    "target_files": list(normalized_targets),
                    "prioritized_endpoints": batch_eps,
                    "existing_sinks": existing_sinks_summary,
                }
                user_prompt = (
                    "Audit this prioritized batch of endpoints/files in the project workspace. "
                    "Inspect files before writing findings, trace cross-file callers, record confirmed "
                    "sinks with optional call_chain/exploit_hypothesis via record_code_finding, or "
                    "suppress false positives via review_ast_finding:\n"
                    + json.dumps(redactor.redact_mapping(context_payload), ensure_ascii=False)
                )
                try:
                    agent_runs[batch_key] = harness.run(_CODE_AUDIT_SYSTEM_PROMPT, user_prompt)
                except AgentGuardrailError as exc:
                    batch_errors[batch_key] = redactor.redact_text(str(exc))

        final_nodes = store.list_nodes(project_id=project_id)
        final_sinks = [n for n in final_nodes if n.node_type == NodeType.CODE_SINK]
        after_sink_ids = {n.node_id for n in final_sinks}
        discovered_sink_ids = tuple(sorted(after_sink_ids - before_sink_ids))
        suppressed_sink_count = sum(1 for n in final_sinks if is_suppressed(n))
        active_sink_count = len(after_sink_ids) - suppressed_sink_count

        linked_call_edges = 0
        for ep in matched_eps:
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
            batch_errors=batch_errors,
            active_sink_count=active_sink_count,
            suppressed_sink_count=suppressed_sink_count,
        )

    @staticmethod
    def _is_blocking_edr_policy(pol: SecurityNode) -> bool:
        mode = str(pol.attributes.get("policy_mode") or pol.attributes.get("mode") or "").strip().lower()
        return mode == "block"

    @staticmethod
    def _build_endpoint_context(
        store: GraphStore,
        project_id: str,
        ep: SecurityNode,
    ) -> dict[str, Any]:
        auth_guards: list[str] = []
        known_sink_ids: list[str] = []
        for edge in store.outgoing(ep.node_id, project_id=project_id):
            rel = edge.relation.value if isinstance(edge.relation, RelationType) else str(edge.relation)
            if rel == RelationType.GUARDED_BY_AUTH.value:
                auth_guards.append(edge.target_id)
            elif rel == RelationType.CALLS.value:
                known_sink_ids.append(edge.target_id)

        backward_paths = store.find_backward_paths(
            ep.node_id, project_id=project_id, max_depth=6, min_confidence=0.75
        )
        external_exposure = False
        for path in backward_paths:
            for nid in path:
                node = store.get_node(nid, project_id=project_id)
                if node is not None and node.node_type in (
                    NodeType.NETWORK_ENTRY,
                    NodeType.INGRESS_ROUTE,
                ):
                    external_exposure = True
                    break
            if external_exposure:
                break

        blast = store.find_blast_radius(
            ep.node_id, project_id=project_id, max_depth=8, min_confidence=0.75
        )
        reaches_crown_jewel = any(n.node_type == NodeType.CROWN_JEWEL for n in blast)
        iam_roles = [n.node_id for n in blast if n.node_type == NodeType.IAM_ROLE]

        has_runtime = any(n.node_type in (NodeType.HOST, NodeType.CONTAINER) for n in blast)
        edr_agents = [n for n in blast if n.node_type == NodeType.EDR_AGENT]
        edr_policies = [n for n in blast if n.node_type == NodeType.EDR_POLICY]

        has_blocking_edr = False
        if edr_agents:
            for agent in edr_agents:
                status = str(agent.attributes.get("agent_status", "online")).strip().lower()
                if status != "online":
                    continue
                for edge in store.outgoing(agent.node_id, project_id=project_id):
                    rel = edge.relation.value if isinstance(edge.relation, RelationType) else str(edge.relation)
                    if rel != RelationType.DETECTED_BY.value:
                        continue
                    pol = store.get_node(edge.target_id, project_id=project_id)
                    if pol is not None and CodeAuditAgent._is_blocking_edr_policy(pol):
                        has_blocking_edr = True
                        break
                if has_blocking_edr:
                    break
        elif edr_policies:
            has_blocking_edr = any(CodeAuditAgent._is_blocking_edr_policy(pol) for pol in edr_policies)

        edr_silent = (has_runtime or bool(edr_agents) or bool(edr_policies)) and not has_blocking_edr

        risk_score = 0
        if external_exposure:
            risk_score += 40
        if reaches_crown_jewel:
            risk_score += 35
        elif iam_roles:
            risk_score += 15
        if edr_silent:
            risk_score += 20
        if not auth_guards:
            risk_score += 25
        if not known_sink_ids:
            risk_score += 10

        return {
            "node_id": ep.node_id,
            "name": ep.name,
            "file": ep.attributes.get("file", ""),
            "line": ep.attributes.get("line", 1),
            "end_line": ep.attributes.get("end_line", ep.attributes.get("line", 1)),
            "service": ep.attributes.get("service", ""),
            "has_auth_guard": bool(auth_guards),
            "auth_guards": sorted(auth_guards),
            "known_sink_ids": sorted(known_sink_ids),
            "external_exposure": external_exposure,
            "reaches_crown_jewel": reaches_crown_jewel,
            "edr_silent": edr_silent,
            "risk_score": risk_score,
        }


__all__ = ["CodeAuditAgent", "CodeAuditReport", "resolve_workspace_code_roots"]
