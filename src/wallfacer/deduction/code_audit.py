"""Bounded local source-code audit agent prioritized by blue-team graph risk."""

from __future__ import annotations

import json
from collections.abc import Callable, Mapping, Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from wallfacer.agentcore import (
    AgentBudget,
    AgentHarness,
    AgentRunResult,
    LLMClient,
    TerminationReason,
    build_code_audit_tools,
    is_live_network_llm_client,
    resolve_role_client,
)
from wallfacer.agentcore import code_tools as code_tool_helpers
from wallfacer.agentcore.exploration_fsm import CODE_AUDIT_FSM_CONFIG, ExplorationFSM
from wallfacer.agentcore.scratchpad import AgentScratchpad
from wallfacer.deduction.code_audit_helpers import (
    _CODE_AUDIT_SYSTEM_PROMPT,
    AUDIT_TARGET_KINDS,
    _build_audit_targets,
    _build_endpoint_context,
    _build_high_risk_dir_targets,
    _build_recon_context_summary,
    _canonical_rel,
    _compute_audit_batch_fingerprint,
    _filter_batch_existing_sinks,
    _is_non_audit_source_path,
    _normalize_target,
    _partition_audit_batches,
    resolve_workspace_code_roots,
)
from wallfacer.deduction.finding_critic import FindingCritic
from wallfacer.deduction.policies import is_blocking_edr_policy
from wallfacer.graph import GraphStore
from wallfacer.graph.attributes import is_active_sink, is_stale_snapshot, is_suppressed
from wallfacer.graph.exploration import ExplorationGraph
from wallfacer.guardrails import (
    CodeAuditSessionState,
    RegexRedactor,
    SharedWorkLedger,
    build_workspace_map,
    confined_file_fingerprint,
    normalize_roots,
)
from wallfacer.models import (
    LLM_ROLE_WORKER,
    EvidenceGrade,
    NodeType,
    RelationType,
    ReviewStatus,
    SecurityNode,
)
from wallfacer.paths import asset_fingerprint
from wallfacer.playbooks import render_playbook_guidance, select_code_audit_playbooks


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
    stale_sink_count: int = 0
    audited_targets: tuple[str, ...] = ()
    target_counts: dict[str, int] = field(default_factory=dict)
    llm_skipped: bool = False
    skip_reason: str = ""
    skipped_batches: tuple[str, ...] = ()


DEFAULT_CODE_AUDIT_BUDGET = AgentBudget(
    max_steps=200,
    max_tool_calls=600,
    max_tokens=None,
)


class CodeAuditAgent:
    """Graph-prioritized local source-code audit orchestrator complementing static collectors."""

    def __init__(
        self,
        llm_client: LLMClient | None = None,
        workspace_root: str | Path = ".",
        budget: AgentBudget | None = None,
        allowed_roots: Sequence[str | Path] | None = None,
        batch_size: int | None = None,
        max_batches: int = 16,
        exploration: ExplorationGraph | None = None,
        use_playbooks: bool = True,
        llm_role: str = LLM_ROLE_WORKER,
        group_by_resource: bool = False,
        http_session: Any = None,
        max_batch_concurrency: int | None = None,
    ) -> None:
        # Default to the worker tier for routine triage, while allowing callers
        # to opt into LLM_ROLE_PLANNER for deep cross-endpoint business-logic audits.
        self.llm_role = str(llm_role or LLM_ROLE_WORKER).strip() or LLM_ROLE_WORKER
        self.llm_client = resolve_role_client(llm_client, self.llm_role)
        self.workspace_root = Path(workspace_root)
        self.budget = budget if budget is not None else DEFAULT_CODE_AUDIT_BUDGET
        self.allowed_roots = tuple(allowed_roots) if allowed_roots is not None else ()
        self.batch_size: int | None = None if batch_size is None else max(1, batch_size)
        self.max_batches = max(1, max_batches)
        self.exploration = exploration
        self.use_playbooks = use_playbooks
        self.group_by_resource = bool(group_by_resource)
        self.http_session = http_session
        self.max_batch_concurrency = (
            max(1, int(max_batch_concurrency)) if max_batch_concurrency is not None else None
        )

    def _effective_batch_concurrency(self) -> int:
        if self.max_batch_concurrency is not None:
            return self.max_batch_concurrency
        if is_live_network_llm_client(self.llm_client):
            return 3
        return 1

    def audit(
        self,
        store: GraphStore,
        project_id: str = "default",
        target_files: Sequence[str] | None = None,
        on_progress: Callable[[dict[str, Any]], None] | None = None,
        *,
        completed_batch_fingerprints: Mapping[str, str] | None = None,
        on_batch_complete: Callable[[str, str, AgentRunResult | None, str | None], None] | None = None,
        strict_target_scope: bool = False,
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
            matched_eps = [
                ep
                for ep in endpoint_nodes
                if not _is_non_audit_source_path(str(ep.attributes.get("file") or ""))
            ]

        scored_eps = sorted(
            (
                self._build_endpoint_context(store, project_id, ep)
                for ep in matched_eps
            ),
            key=lambda item: (-int(item["risk_score"]), str(item["node_id"])),
        )
        audited_endpoints = tuple(str(item["node_id"]) for item in scored_eps)

        exploration = self.exploration
        inherited_hints: list[dict[str, Any]] = []
        if exploration is not None:
            exploration.record_goal(
                f"audit prioritized code targets of {project_id}",
                node_id=f"goal:{project_id}:code-audit",
            )
            inherited_hints = [
                {
                    "node_id": hint.node_id,
                    "title": hint.title,
                    "summary": hint.summary,
                    "attributes": dict(hint.attributes),
                }
                for hint in exploration.open_hints()
            ]
            for item in scored_eps:
                for hint_text in item.get("audit_hints") or []:
                    hint_id = f"hint:{project_id}:code-audit:{item['node_id']}:{hint_text}"
                    if exploration.get_node(hint_id) is not None:
                        continue
                    node = exploration.record_hint(
                        f"{hint_text} on endpoint {item['node_id']}",
                        node_id=hint_id,
                        attributes={
                            "origin": "code-audit",
                            "endpoint_node_id": str(item["node_id"]),
                            "audit_hint": str(hint_text),
                        },
                    )
                    exploration.record_anchor(node.node_id, str(item["node_id"]))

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
            if n.node_type == NodeType.CODE_SINK and is_active_sink(n)
        ]

        agent_runs: dict[str, AgentRunResult] = {}
        batch_errors: dict[str, str] = {}
        skipped_batches: list[str] = []
        prior_batch_fps = {
            str(k): str(v) for k, v in (completed_batch_fingerprints or {}).items() if str(v)
        }
        prior_batch_fp_values = set(prior_batch_fps.values())
        llm_skipped = False
        skip_reason = ""

        config_audit_requests = [
            hint
            for hint in inherited_hints
            if str((hint.get("attributes") or {}).get("handoff_target") or "").strip().lower()
            == "code_audit"
        ]

        targets = self._build_audit_targets(
            nodes=nodes, scored_endpoints=scored_eps, normalized_targets=normalized_targets,
            config_audit_requests=config_audit_requests, strict_target_scope=strict_target_scope,
        )
        target_counts = {
            kind: sum(1 for item in targets if item["kind"] == kind)
            for kind in AUDIT_TARGET_KINDS
        }
        handoff_count = sum(1 for item in targets if item["kind"] == "config_handoff")
        if handoff_count > 0:
            target_counts["config_handoff"] = handoff_count
        audited_targets = tuple(str(item["target_id"]) for item in targets)

        if self.llm_client is None:
            llm_skipped = True
            skip_reason = "no llm client configured"
        elif not targets:
            # An empty batch would still burn one LLM request for zero audit work.
            llm_skipped = True
            skip_reason = "no audit targets"
        else:
            redactor = RegexRedactor()
            session = CodeAuditSessionState()
            scratchpad = AgentScratchpad()
            work_ledger = SharedWorkLedger()
            audit_roots = normalize_roots(self.workspace_root, self.allowed_roots)
            workspace_map = build_workspace_map(audit_roots, max_depth=2, max_entries=40)
            recon_context_summary = _build_recon_context_summary(store, project_id)
            tools = build_code_audit_tools(
                store=store,
                project_id=project_id,
                workspace_root=self.workspace_root,
                redactor=redactor,
                allowed_roots=self.allowed_roots,
                session=session,
                exploration=exploration,
                http_session=self.http_session,
                work_ledger=work_ledger,
                worker_id=f"{project_id}:code-audit",
                scratchpad=scratchpad,
            )

            concurrency = self._effective_batch_concurrency()
            batches = _partition_audit_batches(
                targets,
                batch_size=self.batch_size,
                max_batches=self.max_batches,
                group_by_resource=self.group_by_resource,
                concurrency=concurrency,
            )

            def _run_audit_batch(
                batch_idx: int,
                batch_targets: list[dict[str, Any]],
                *,
                batch_tools: list[Any],
                batch_fp: str,
                batch_scratchpad: AgentScratchpad | None = None,
            ) -> tuple[str, AgentRunResult | None, str | None]:
                batch_key = (
                    f"{project_id}:code-audit"
                    if len(batches) == 1
                    else f"{project_id}:code-audit:batch-{batch_idx}"
                )
                batch_sink_ids = tuple(str(it["node_id"]) for it in batch_targets if it.get("kind") == "sink" and it.get("node_id"))
                fsm = (
                    ExplorationFSM(
                        batch_scratchpad,
                        config=CODE_AUDIT_FSM_CONFIG,
                        has_pending_review_queue=lambda: any(
                            (n := store.get_node(sid, project_id=project_id)) is not None
                            and n.review_status == ReviewStatus.UNREVIEWED
                            and not is_suppressed(n)
                            for sid in batch_sink_ids
                        ),
                    )
                    if batch_scratchpad
                    else None
                )
                harness = AgentHarness(
                    llm_client=self.llm_client,  # type: ignore[arg-type]
                    tools=batch_tools,
                    redactor=redactor,
                    budget=self.budget,
                    max_consecutive_tool_errors=8,
                    scratchpad=batch_scratchpad,
                    exploration_fsm=fsm,
                )
                scoped_sinks, omitted_sinks = _filter_batch_existing_sinks(
                    batch_targets, existing_sinks_summary
                )
                batch_target_files = [
                    str(item.get("file"))
                    for item in batch_targets
                    if item.get("file")
                ]
                batch_handoff_ids = {
                    str(item.get("target_id"))
                    for item in batch_targets
                    if item.get("kind") == "config_handoff"
                }
                batch_config_requests = (
                    [
                        req
                        for req in config_audit_requests
                        if str(req.get("node_id") or "") in batch_handoff_ids
                    ]
                    if len(batches) > 1
                    else config_audit_requests
                )
                peer_scopes = [
                    {
                        "batch_index": p_idx,
                        "targets": [
                            str(
                                t.get("route_or_path")
                                or t.get("file")
                                or t.get("directory")
                                or t.get("target_area")
                                or t.get("target_id")
                            )
                            for t in p_targets[:8]
                        ],
                    }
                    for p_idx, p_targets in enumerate(batches, start=1)
                    if p_idx != batch_idx
                ]
                context_payload: dict[str, Any] = {
                    "project_id": project_id,
                    "batch_index": batch_idx,
                    "total_batches": len(batches),
                    "target_files": batch_target_files,
                    "workspace_map": workspace_map,
                    "omitted_other_targets_count": max(
                        0, len(normalized_targets) - len(batch_target_files)
                    ),
                    "audit_targets": batch_targets,
                    "prioritized_endpoints": [
                        item for item in batch_targets if item["kind"] == "endpoint"
                    ],
                    "existing_sinks": scoped_sinks,
                    "omitted_existing_sinks_count": omitted_sinks,
                    "config_recon_audit_requests": batch_config_requests,
                    "inherited_hints": inherited_hints,
                }
                if recon_context_summary:
                    context_payload["recon_context_summary"] = recon_context_summary
                if peer_scopes:
                    context_payload["peer_batch_scopes"] = peer_scopes
                handoff_note = (
                    "Prioritize config_handoff targets and config_recon_audit_requests delegated "
                    "by ConfigReconAgent: locate the backing application source handlers for those "
                    "exposed routes or weak runtime settings, inspect them with read_code_context, "
                    "and record every verified vulnerability immediately via record_code_finding. "
                    if batch_config_requests
                    else ""
                )
                scope_note = (
                    "Stay strictly scoped to audit_targets in this batch; do not re-audit targets "
                    "listed under peer_batch_scopes (assigned to sibling parallel workers), and "
                    "only inspect helper definitions directly called from your targets. "
                    if len(batches) > 1
                    else "Plan your own audit order across audit_targets and follow cross-file "
                    "helper calls as needed. Record each confirmed finding immediately via "
                    "record_code_finding as evidence solidifies. "
                )
                user_prompt = (
                    "Audit this prioritized batch of targets in the project workspace. "
                    + handoff_note
                    + scope_note
                    + "Read the exact lines you cite with read_code_context before any write-back, "
                    "and pass evidence_refs covering them. Record confirmed sinks with optional "
                    "call_chain/exploit_hypothesis via record_code_finding, adjudicate existing "
                    "static candidates via review_ast_finding, and report anything you cannot "
                    "verify from source you actually read:\n"
                    + json.dumps(redactor.redact_mapping(context_payload), ensure_ascii=False)
                )
                playbooks = select_code_audit_playbooks(
                    batch_targets, use_playbooks=self.use_playbooks
                )
                system_prompt = _CODE_AUDIT_SYSTEM_PROMPT + render_playbook_guidance(playbooks)

                def _emit_step(payload: dict[str, Any], bk: str = batch_key) -> None:
                    if on_progress is not None:
                        on_progress({**payload, "batch": bk})

                try:
                    run_res = harness.run(
                        system_prompt,
                        user_prompt,
                        raise_on_budget=False,
                        on_step=_emit_step if on_progress is not None else None,
                    )
                    self._record_batch_exploration(exploration, batch_key, run_res)
                    err_msg = (
                        redactor.redact_text(
                            run_res.termination_detail or run_res.termination_reason.value
                        )
                        if run_res.termination_reason not in (
                            TerminationReason.COMPLETED,
                            TerminationReason.FSM_CONVERGED,
                        )
                        else None
                    )
                    if on_batch_complete is not None:
                        on_batch_complete(batch_key, batch_fp, run_res, err_msg)
                    return batch_key, run_res, err_msg
                except Exception as exc:
                    err_text = redactor.redact_text(str(exc))
                    if on_batch_complete is not None:
                        on_batch_complete(batch_key, batch_fp, None, err_text)
                    return batch_key, None, err_text

            indexed_audit_batches: list[tuple[int, list[dict[str, Any]], str, str]] = []
            for batch_idx, batch_targets in enumerate(batches, start=1):
                batch_key = (
                    f"{project_id}:code-audit"
                    if len(batches) == 1
                    else f"{project_id}:code-audit:batch-{batch_idx}"
                )
                batch_handoff_ids = {
                    str(t.get("target_id") or "")
                    for t in batch_targets
                    if t.get("kind") == "config_handoff" and t.get("target_id")
                }
                batch_reqs = (
                    [req for req in config_audit_requests if str(req.get("node_id") or "") in batch_handoff_ids]
                    if len(batches) > 1 and batch_handoff_ids
                    else config_audit_requests
                )
                batch_fp = _compute_audit_batch_fingerprint(audit_roots, batch_targets, batch_reqs)
                if prior_batch_fps.get(batch_key) == batch_fp or batch_fp in prior_batch_fp_values:
                    skipped_batches.append(batch_key)
                    if on_progress is not None:
                        on_progress(
                            {
                                "batch": batch_key,
                                "skipped": True,
                                "reason": "checkpoint_hit",
                            }
                        )
                    continue
                indexed_audit_batches.append((batch_idx, batch_targets, batch_key, batch_fp))

            if concurrency > 1 and len(indexed_audit_batches) > 1:
                def _run_parallel_audit(
                    item: tuple[int, list[dict[str, Any]], str, str],
                ) -> tuple[str, AgentRunResult | None, str | None]:
                    b_idx, b_targets, b_key, b_fp = item
                    b_session = CodeAuditSessionState()
                    b_scratchpad = AgentScratchpad()
                    b_tools = build_code_audit_tools(
                        store=store,
                        project_id=project_id,
                        workspace_root=self.workspace_root,
                        redactor=redactor,
                        allowed_roots=self.allowed_roots,
                        session=b_session,
                        exploration=exploration,
                        http_session=self.http_session,
                        work_ledger=work_ledger,
                        worker_id=b_key,
                        scratchpad=b_scratchpad,
                    )
                    return _run_audit_batch(
                        b_idx,
                        b_targets,
                        batch_tools=b_tools,
                        batch_fp=b_fp,
                        batch_scratchpad=b_scratchpad,
                    )

                workers = min(len(indexed_audit_batches), concurrency)
                with ThreadPoolExecutor(max_workers=workers) as pool:
                    results = list(pool.map(_run_parallel_audit, indexed_audit_batches))
                for b_key, run_res, err in results:
                    if run_res is not None:
                        agent_runs[b_key] = run_res
                    if err is not None:
                        batch_errors[b_key] = err
            else:
                for batch_idx, batch_targets, _b_key, batch_fp in indexed_audit_batches:
                    b_key, run_res, err = _run_audit_batch(
                        batch_idx,
                        batch_targets,
                        batch_tools=tools,
                        batch_fp=batch_fp,
                        batch_scratchpad=scratchpad,
                    )
                    if run_res is not None:
                        agent_runs[b_key] = run_res
                    if err is not None:
                        batch_errors[b_key] = err

        final_sinks = [n for n in store.list_nodes(project_id=project_id) if n.node_type == NodeType.CODE_SINK]
        after_sink_ids = {n.node_id for n in final_sinks}
        discovered_sink_ids = tuple(sorted(after_sink_ids - before_sink_ids))
        if discovered_sink_ids:
            FindingCritic().review_nodes(
                store,
                project_id,
                discovered_sink_ids,
                workspace_root=self.workspace_root,
                allowed_roots=self.allowed_roots or None,
                llm_client=(
                    self.llm_client if is_live_network_llm_client(self.llm_client) else None
                ),
            )
            final_sinks = [n for n in store.list_nodes(project_id=project_id) if n.node_type == NodeType.CODE_SINK]
        if exploration is not None:
            self._record_sink_facts(exploration, store, project_id, discovered_sink_ids)
        suppressed_sink_count = sum(1 for n in final_sinks if is_suppressed(n))
        stale_sink_count = sum(1 for n in final_sinks if is_stale_snapshot(n))
        active_sink_count = sum(1 for n in final_sinks if is_active_sink(n))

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
            stale_sink_count=stale_sink_count,
            audited_targets=audited_targets,
            target_counts=target_counts,
            llm_skipped=llm_skipped,
            skip_reason=skip_reason,
            skipped_batches=tuple(skipped_batches),
        )

    def _record_batch_exploration(
        self,
        exploration: ExplorationGraph | None,
        batch_key: str,
        run_res: AgentRunResult,
    ) -> None:
        """Record one audit batch as an exploration intent owning its worker traces."""
        if exploration is None:
            return
        intent_id = f"intent:agent:{batch_key}"
        if exploration.get_node(intent_id) is None:
            exploration.record_intent(
                f"audit batch {batch_key}",
                node_id=intent_id,
                summary=run_res.final_answer[:400],
                attributes={"run_key": batch_key, "kind": "code_audit_batch"},
            )
        for record in run_res.audit_log:
            exploration.record_trace(
                intent_id,
                f"{batch_key}:step-{record.step}",
                summary=f"{record.tool_name} on {batch_key}",
                tool_name=record.tool_name,
                detail=f"{record.args_summary} -> {record.result_summary}",
            )

    def _record_sink_facts(
        self,
        exploration: ExplorationGraph,
        store: GraphStore,
        project_id: str,
        sink_ids: Sequence[str],
    ) -> None:
        """Record every newly confirmed sink as a fact anchored to its asset node."""
        for sink_id in sink_ids:
            sink_node = store.get_node(sink_id, project_id=project_id)
            if sink_node is None:
                continue
            fact_id = f"fact:{project_id}:code-audit:{sink_id}"
            if exploration.get_node(fact_id) is not None:
                continue
            file_attr = str(sink_node.attributes.get("file") or "")
            canonical_file, content_fp = self._asset_fingerprint(file_attr)
            fact = exploration.record_fact(
                f"audit confirmed sink {sink_id}",
                node_id=fact_id,
                attributes={
                    "origin": "code-audit",
                    "sink_node_id": sink_id,
                    "vuln_type": str(sink_node.attributes.get("vuln_type") or ""),
                    "file": file_attr,
                    "line": int(sink_node.attributes.get("line") or 1),
                    "asset_file": canonical_file,
                    "asset_content_fingerprint": content_fp,
                    "asset_fingerprint": asset_fingerprint(sink_id),
                },
            )
            exploration.record_anchor(fact.node_id, sink_id)

    def _asset_fingerprint(self, file_attr: str) -> tuple[str, str]:
        """Return the canonical coordinate and content fingerprint of one workspace file.

        Both values are empty when the file is not reachable inside the allowed
        roots, so that an unreadable asset is never mistaken for an unchanged one.
        """
        if not file_attr.strip():
            return "", ""
        roots = code_tool_helpers.normalize_roots(self.workspace_root, self.allowed_roots)
        return confined_file_fingerprint(roots, file_attr)

    def _build_audit_targets(
        self,
        *,
        nodes: Sequence[SecurityNode],
        scored_endpoints: Sequence[dict[str, Any]],
        normalized_targets: Sequence[str],
        config_audit_requests: Sequence[dict[str, Any]] = (),
        strict_target_scope: bool = False,
    ) -> list[dict[str, Any]]:
        """Delegate prioritized target construction to ``code_audit_helpers``."""
        return _build_audit_targets(
            self.workspace_root,
            self.allowed_roots,
            nodes=nodes,
            scored_endpoints=scored_endpoints,
            normalized_targets=normalized_targets,
            config_audit_requests=config_audit_requests,
            strict_target_scope=strict_target_scope,
        )

    @staticmethod
    def _build_high_risk_dir_targets(
        roots: Sequence[Path],
        sink_dir_rels: set[str],
        covered_rel: set[str],
    ) -> list[dict[str, Any]]:
        return _build_high_risk_dir_targets(roots, sink_dir_rels, covered_rel)

    @staticmethod
    def _canonical_rel(roots: Sequence[Path], file_attr: str) -> str:
        return _canonical_rel(roots, file_attr)

    @staticmethod
    def _is_blocking_edr_policy(pol: SecurityNode) -> bool:
        return is_blocking_edr_policy(pol)

    @staticmethod
    def _build_endpoint_context(
        store: GraphStore,
        project_id: str,
        ep: SecurityNode,
    ) -> dict[str, Any]:
        return _build_endpoint_context(store, project_id, ep)

    def anchor_runtime_observations(
        self,
        store: GraphStore,
        project_id: str,
        workspace_root: str | Path,
        *,
        allowed_roots: Sequence[str | Path] | None = None,
        max_observations: int = 5,
    ) -> dict[str, Any]:
        """Consume unanchored ``RUNTIME_OBSERVATION`` nodes via bounded code-audit turns.

        Uses the worker LLM tier to read candidate handler source code and invoke
        ``anchor_runtime_observation`` or ``refute_runtime_observation``. Unresolved
        observations remain ``observed`` without blocking the main workflow.
        """
        pending = sorted(
            (
                n
                for n in store.list_nodes(project_id)
                if n.node_type == NodeType.RUNTIME_OBSERVATION
                and str(n.attributes.get("evidence_grade") or EvidenceGrade.OBSERVED.value)
                == EvidenceGrade.OBSERVED.value
                and not bool(n.attributes.get("suppressed"))
            ),
            key=lambda n: n.node_id,
        )[: max(0, max_observations)]

        if not pending or self.llm_client is None:
            return {
                "processed": 0,
                "anchored": 0,
                "refuted": 0,
                "remaining_observed": len(pending),
                "llm_skipped": True,
            }

        redactor = RegexRedactor()
        tools = build_code_audit_tools(
            store,
            project_id,
            workspace_root,
            redactor=redactor,
            allowed_roots=allowed_roots,
        )
        harness = AgentHarness(
            llm_client=self.llm_client,
            tools=tools,
            budget=self.budget,
            redactor=redactor,
        )
        anchored = 0
        refuted = 0
        for obs in pending:
            prompt = json.dumps(
                {
                    "task": "code_anchor",
                    "observation_id": obs.node_id,
                    "title": obs.name,
                    "vuln_type": obs.attributes.get("vuln_type", ""),
                    "entry_point": obs.attributes.get("entry_point", ""),
                    "method": obs.attributes.get("method", ""),
                    "summary": obs.attributes.get("summary", ""),
                    "hint_file": obs.attributes.get("hint_file", ""),
                    "hint_line": obs.attributes.get("hint_line", 0),
                    "instruction": (
                        "Locate and read the source code responsible for this runtime observation "
                        "using read_code_context, then call anchor_runtime_observation with "
                        "verified evidence_refs, or refute_runtime_observation if it is expected."
                    ),
                },
                ensure_ascii=False,
            )
            harness.run(
                system_prompt=(
                    "You are a blue-team code auditor anchoring runtime observations to verified "
                    "source code lines. Always read files with read_code_context before citing."
                ),
                user_prompt=prompt,
            )
            refreshed = store.get_node(obs.node_id, project_id=project_id)
            grade = (
                str(refreshed.attributes.get("evidence_grade") or EvidenceGrade.OBSERVED.value)
                if refreshed is not None
                else EvidenceGrade.OBSERVED.value
            )
            if grade == EvidenceGrade.CODE_ANCHORED.value:
                anchored += 1
            elif grade == EvidenceGrade.REFUTED.value:
                refuted += 1

        remaining = sum(
            1 for n in store.list_nodes(project_id)
            if n.node_type == NodeType.RUNTIME_OBSERVATION
            and str(n.attributes.get("evidence_grade") or EvidenceGrade.OBSERVED.value) == EvidenceGrade.OBSERVED.value
            and not bool(n.attributes.get("suppressed"))
        )
        return {"processed": len(pending), "anchored": anchored, "refuted": refuted, "remaining_observed": remaining, "llm_skipped": False}


__all__ = ["CodeAuditAgent", "CodeAuditReport", "resolve_workspace_code_roots"]
