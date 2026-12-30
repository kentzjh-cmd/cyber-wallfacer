"""Multi-turn autonomous configuration reconnaissance and cross-layer graph integration."""

from __future__ import annotations

import copy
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
    build_config_recon_tools,
    is_live_network_llm_client,
    resolve_role_client,
)
from wallfacer.agentcore.exploration_fsm import RECON_FSM_CONFIG, ExplorationFSM
from wallfacer.agentcore.scratchpad import AgentScratchpad
from wallfacer.graph import GraphStore
from wallfacer.graph.aligner import DeterministicEntityAligner, find_unaligned_nodes
from wallfacer.graph.config_recon_helpers import (
    _CONFIG_RECON_SYSTEM_PROMPT,
    _build_batch_candidate_catalog,
    _build_recon_targets,
    _compute_recon_batch_fingerprint,
    _diff_edges,
    _normalize_target,
    _partition_recon_batches,
    _should_run_llm_recon,
    _snapshot_edges,
    resolve_workspace_config_roots,
)
from wallfacer.graph.exploration import ExplorationGraph
from wallfacer.guardrails import (
    DEFAULT_MAX_FILE_BYTES,
    AgentGuardrailError,
    CodeAuditSessionState,
    RegexRedactor,
    SharedWorkLedger,
    build_workspace_map,
    confined_file_fingerprint,
    normalize_roots,
)
from wallfacer.models import (
    LLM_ROLE_WORKER,
    DeploymentBinding,
    RelationType,
    SecurityEdge,
    SecurityNode,
)
from wallfacer.paths import asset_fingerprint


@dataclass(frozen=True, slots=True)
class ConfigReconReport:
    """Summary of deterministic alignment and optional batched ConfigReconAgent exploration."""

    project_id: str
    inspected_targets: tuple[str, ...]
    unaligned_before: tuple[str, ...]
    unaligned_after: tuple[str, ...]
    created_edges: tuple[SecurityEdge, ...]
    discovered_node_ids: tuple[str, ...]
    enriched_node_ids: tuple[str, ...]
    agent_runs: dict[str, AgentRunResult] = field(default_factory=dict)
    batch_errors: dict[str, str] = field(default_factory=dict)
    skipped_batches: tuple[str, ...] = ()


DEFAULT_CONFIG_RECON_BUDGET = AgentBudget(
    max_steps=200,
    max_tool_calls=400,
    max_tokens=None,
)


class ConfigReconAgent:
    """Autonomous multi-turn configuration reconnaissance and cross-layer entity integrator."""

    def __init__(
        self,
        llm_client: LLMClient | None = None,
        workspace_root: str | Path = ".",
        budget: AgentBudget | None = None,
        allowed_roots: Sequence[str | Path] | None = None,
        batch_size: int = 4,
        max_batches: int = 8,
        run_deterministic: bool = True,
        max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
        max_candidate_nodes: int = 64,
        bindings: Sequence[DeploymentBinding] = (),
        exploration: ExplorationGraph | None = None,
        max_batch_concurrency: int | None = None,
    ) -> None:
        # The config-recon agent is a retrieval/extraction worker: it must
        # reach the cheap or local tier of the pool, never the Planner tier.
        self.llm_client = resolve_role_client(llm_client, LLM_ROLE_WORKER)
        self.workspace_root = Path(workspace_root)
        self.budget = budget
        self.allowed_roots = tuple(allowed_roots) if allowed_roots is not None else ()
        self.batch_size = max(1, batch_size)
        self.max_batches = max(1, max_batches)
        self.run_deterministic = run_deterministic
        self.max_file_bytes = max(1, max_file_bytes)
        self.max_candidate_nodes = max(1, max_candidate_nodes)
        self.bindings = tuple(bindings)
        self.exploration = exploration
        self.max_batch_concurrency = (
            max(1, int(max_batch_concurrency)) if max_batch_concurrency is not None else None
        )

    def _effective_batch_concurrency(self) -> int:
        if self.max_batch_concurrency is not None:
            return self.max_batch_concurrency
        if is_live_network_llm_client(self.llm_client):
            return 3
        return 1

    def recon(
        self,
        store: GraphStore,
        project_id: str = "default",
        target_files: Sequence[str] | None = None,
        *,
        on_progress: Callable[[dict[str, Any]], None] | None = None,
        completed_batch_fingerprints: Mapping[str, str] | None = None,
        on_batch_complete: Callable[[str, str, AgentRunResult | None, str | None], None] | None = None,
    ) -> ConfigReconReport:
        """Analyze unaligned/gap entities and optionally run batched ConfigReconAgent sessions."""
        unaligned_before = tuple(find_unaligned_nodes(store, project_id=project_id))
        before_nodes = {
            n.node_id: copy.deepcopy(n.attributes)
            for n in store.list_nodes(project_id=project_id)
        }
        before_edge_sigs = self._snapshot_edges(store, project_id=project_id)

        if self.run_deterministic:
            DeterministicEntityAligner().align(store, project_id=project_id, bindings=self.bindings)

        normalized_targets = tuple(_normalize_target(t) for t in (target_files or ()) if t.strip())
        scored_targets = self._build_recon_targets(store, project_id, normalized_targets)
        inspected_targets = tuple(str(item["node_id"]) for item in scored_targets)

        exploration = self.exploration
        inherited_hints: list[dict[str, Any]] = []
        if exploration is not None:
            exploration.record_goal(
                f"reconcile configuration of {project_id} with the asset graph",
                node_id=f"goal:{project_id}:config-recon",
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

        agent_runs: dict[str, AgentRunResult] = {}
        batch_errors: dict[str, str] = {}
        skipped_batches: list[str] = []
        prior_batch_fps = {
            str(k): str(v) for k, v in (completed_batch_fingerprints or {}).items() if str(v)
        }
        prior_batch_fp_values = set(prior_batch_fps.values())

        if self.llm_client is not None and _should_run_llm_recon(
            store,
            project_id,
            run_deterministic=self.run_deterministic,
            unaligned_before=unaligned_before,
            normalized_targets=normalized_targets,
        ):
            concurrency = self._effective_batch_concurrency()
            # When resuming with prior completed batch fingerprints, filter out targets
            # already stamped as completed by a matching prior batch fingerprint (even if
            # newly added edges reshaped the remaining target list).
            active_targets = scored_targets
            if prior_batch_fp_values and scored_targets:
                recon_roots_check = normalize_roots(self.workspace_root, self.allowed_roots)
                remaining_targets: list[dict[str, Any]] = []
                skipped_keys: set[str] = set()
                for item in scored_targets:
                    tid = str(item.get("node_id") or "")
                    node_obj = store.get_node(tid, project_id=project_id) if tid else None
                    prev_fp = (
                        str(node_obj.attributes.get("config_recon_batch_fp") or "")
                        if node_obj is not None
                        else ""
                    )
                    if prev_fp and prev_fp in prior_batch_fp_values:
                        prev_file_fp = (
                            str(node_obj.attributes.get("config_recon_file_fp") or "")
                            if node_obj is not None
                            else ""
                        )
                        file_attr = str(item.get("file") or "").strip()
                        cur_file_fp = (
                            confined_file_fingerprint(recon_roots_check, file_attr)[1]
                            if file_attr
                            else ""
                        )
                        if cur_file_fp != prev_file_fp:
                            remaining_targets.append(item)
                            continue
                        prev_key = (
                            str(node_obj.attributes.get("config_recon_batch_key") or "")
                            if node_obj is not None
                            else ""
                        )
                        if prev_key and prev_key not in skipped_keys:
                            skipped_keys.add(prev_key)
                            skipped_batches.append(prev_key)
                            if on_progress is not None:
                                on_progress(
                                    {
                                        "batch": prev_key,
                                        "skipped": True,
                                        "reason": "checkpoint_hit",
                                    }
                                )
                        continue
                    remaining_targets.append(item)
                active_targets = remaining_targets
            batch_specs: list[tuple[str, list[dict[str, Any]]]] = []
            if active_targets:
                batch_specs = _partition_recon_batches(
                    active_targets,
                    batch_size=self.batch_size,
                    max_batches=self.max_batches,
                    concurrency=concurrency,
                )
            elif normalized_targets and not skipped_batches:
                batch_specs = [("all", [])]

            if batch_specs:
                redactor = RegexRedactor()
                session = CodeAuditSessionState(max_file_bytes=self.max_file_bytes)
                scratchpad = AgentScratchpad()
                work_ledger = SharedWorkLedger()
                recon_roots = normalize_roots(self.workspace_root, self.allowed_roots)
                workspace_map = build_workspace_map(recon_roots, max_depth=2, max_entries=40)
                tools = build_config_recon_tools(
                    store=store,
                    project_id=project_id,
                    workspace_root=self.workspace_root,
                    redactor=redactor,
                    allowed_roots=self.allowed_roots,
                    session=session,
                    max_file_bytes=self.max_file_bytes,
                    exploration=exploration,
                    work_ledger=work_ledger,
                    worker_id=f"{project_id}:config-recon",
                    scratchpad=scratchpad,
                )
                mid_node_ids = {n.node_id for n in store.list_nodes(project_id=project_id)}
                mid_attrs = {
                    n.node_id: copy.deepcopy(n.attributes)
                    for n in store.list_nodes(project_id=project_id)
                }

                effective_budget = (
                    self.budget if self.budget is not None else DEFAULT_CONFIG_RECON_BUDGET
                )

                def _run_recon_batch(
                    batch_idx: int,
                    batch_domain: str,
                    batch_targets: list[dict[str, Any]],
                    *,
                    batch_budget: AgentBudget,
                    batch_tools: list[Any],
                    batch_fp: str,
                    batch_scratchpad: AgentScratchpad | None = None,
                ) -> tuple[str, AgentRunResult | None, str | None]:
                    batch_key = (
                        f"{project_id}:config-recon"
                        if len(batch_specs) == 1
                        else f"{project_id}:config-recon:batch-{batch_idx}"
                    )
                    harness = AgentHarness(
                        llm_client=self.llm_client, tools=batch_tools, redactor=redactor,  # type: ignore[arg-type]
                        budget=batch_budget, max_consecutive_tool_errors=8, scratchpad=batch_scratchpad,
                        exploration_fsm=ExplorationFSM(batch_scratchpad, config=RECON_FSM_CONFIG) if batch_scratchpad else None,
                    )
                    candidate_catalog, candidate_total = self._build_batch_candidate_catalog(
                        store=store,
                        project_id=project_id,
                        batch_targets=batch_targets,
                        redactor=redactor,
                        max_candidates=self.max_candidate_nodes,
                    )
                    truncated = len(candidate_catalog) < candidate_total
                    peer_domains = [
                        {
                            "batch_index": peer_idx,
                            "domain": peer_dom,
                            "target_node_ids": [
                                str(t["node_id"]) for t in peer_targets[:10]
                            ],
                        }
                        for peer_idx, (peer_dom, peer_targets) in enumerate(batch_specs, start=1)
                        if peer_idx != batch_idx
                    ]
                    payload: dict[str, Any] = {
                        "project_id": project_id,
                        "batch_index": batch_idx,
                        "total_batches": len(batch_specs),
                        "owned_domain": batch_domain,
                        "target_files": list(normalized_targets),
                        "workspace_map": workspace_map,
                        "prioritized_targets": batch_targets,
                        "candidate_nodes": candidate_catalog,
                        "candidate_nodes_total": candidate_total,
                        "candidate_nodes_truncated": truncated,
                        "inherited_hints": inherited_hints,
                    }
                    if peer_domains:
                        payload["peer_domains"] = peer_domains
                    truncate_hint = (
                        " (candidate_nodes truncated to top relevant neighbors; call query_graph to inspect remaining nodes)"
                        if truncated
                        else ""
                    )
                    peer_hint = (
                        f" Stay focused on your owned_domain ({batch_domain!r}) and prioritized_targets; "
                        "do not duplicate peer_domains assigned to sibling parallel batches."
                        if peer_domains
                        else ""
                    )
                    user_prompt = (
                        "Inspect configuration/IaC/proxy/host-posture files for this prioritized "
                        "batch of unaligned or cross-layer gap nodes in the project workspace. "
                        "Persist each confirmed cross-layer edge (record_alignment_edge) or config "
                        "finding (record_config_finding) immediately as you confirm it, and delegate "
                        "deep application source-code inspection needs to CodeAuditAgent via "
                        "request_code_audit"
                        f"{peer_hint}{truncate_hint}:\n"
                        + json.dumps(redactor.redact_mapping(payload), ensure_ascii=False)
                    )

                    def _emit_step(
                        step_payload: dict[str, Any],
                        bk: str = batch_key,
                    ) -> None:
                        if on_progress is not None:
                            on_progress({**step_payload, "batch": bk})

                    try:
                        run_res = harness.run(
                            _CONFIG_RECON_SYSTEM_PROMPT,
                            user_prompt,
                            raise_on_budget=False,
                            on_step=_emit_step if on_progress is not None else None,
                        )
                        self._record_batch_exploration(exploration, batch_key, run_res)
                        err_msg = (
                            redactor.redact_text(
                                run_res.termination_detail or run_res.termination_reason.value
                            )
                            if run_res.termination_reason not in (TerminationReason.COMPLETED, TerminationReason.FSM_CONVERGED)
                            else None
                        )
                        if err_msg is None:
                            for target_item in batch_targets:
                                tid = str(target_item.get("node_id") or "").strip()
                                if not tid:
                                    continue
                                existing_node = store.get_node(tid, project_id=project_id)
                                if existing_node is None:
                                    continue
                                updated_attrs = dict(existing_node.attributes)
                                updated_attrs["config_recon_reviewed"] = True
                                updated_attrs["config_recon_batch_fp"] = batch_fp
                                updated_attrs["config_recon_batch_key"] = batch_key
                                file_attr = str(target_item.get("file") or "").strip()
                                updated_attrs["config_recon_file_fp"] = (
                                    confined_file_fingerprint(recon_roots, file_attr)[1]
                                    if file_attr
                                    else ""
                                )
                                store.upsert_node(
                                    SecurityNode(
                                        node_id=existing_node.node_id,
                                        node_type=existing_node.node_type,
                                        layer=existing_node.layer,
                                        name=existing_node.name,
                                        attributes=updated_attrs,
                                        evidence=existing_node.evidence,
                                        project_id=existing_node.project_id,
                                        provenance=existing_node.provenance,
                                        review_status=existing_node.review_status,
                                        layered_anchors=existing_node.layered_anchors,
                                    )
                                )
                        if on_batch_complete is not None:
                            on_batch_complete(batch_key, batch_fp, run_res, err_msg)
                        return batch_key, run_res, err_msg
                    except AgentGuardrailError as exc:
                        err_text = redactor.redact_text(str(exc))
                        if on_batch_complete is not None:
                            on_batch_complete(batch_key, batch_fp, None, err_text)
                        return batch_key, None, err_text

                indexed_batches: list[tuple[int, str, list[dict[str, Any]], str, str]] = []
                for batch_idx, (batch_domain, batch_targets) in enumerate(batch_specs, start=1):
                    batch_key = (
                        f"{project_id}:config-recon"
                        if len(batch_specs) == 1
                        else f"{project_id}:config-recon:batch-{batch_idx}"
                    )
                    batch_fp = _compute_recon_batch_fingerprint(
                        recon_roots, batch_domain, batch_targets, normalized_targets
                    )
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
                    indexed_batches.append((batch_idx, batch_domain, batch_targets, batch_key, batch_fp))

                if concurrency > 1 and len(indexed_batches) > 1:
                    # Parallel mode intentionally grants each batch an independent full
                    # ``effective_budget`` (matching CodeAuditAgent) so concurrent deep-recon
                    # batches neither starve nor race against one another.
                    def _run_parallel(
                        item: tuple[int, str, list[dict[str, Any]], str, str],
                    ) -> tuple[str, AgentRunResult | None, str | None]:
                        b_idx, b_domain, b_targets, b_key, b_fp = item
                        b_session = CodeAuditSessionState(max_file_bytes=self.max_file_bytes)
                        b_scratchpad = AgentScratchpad()
                        b_tools = build_config_recon_tools(
                            store=store,
                            project_id=project_id,
                            workspace_root=self.workspace_root,
                            redactor=redactor,
                            allowed_roots=self.allowed_roots,
                            session=b_session,
                            max_file_bytes=self.max_file_bytes,
                            exploration=exploration,
                            work_ledger=work_ledger,
                            worker_id=b_key,
                            scratchpad=b_scratchpad,
                        )
                        return _run_recon_batch(
                            b_idx,
                            b_domain,
                            b_targets,
                            batch_budget=effective_budget,
                            batch_tools=b_tools,
                            batch_fp=b_fp,
                            batch_scratchpad=b_scratchpad,
                        )

                    workers = min(len(indexed_batches), concurrency)
                    with ThreadPoolExecutor(max_workers=workers) as pool:
                        results = list(pool.map(_run_parallel, indexed_batches))
                    for b_key, run_res, err in results:
                        if run_res is not None:
                            agent_runs[b_key] = run_res
                        if err is not None:
                            batch_errors[b_key] = err
                else:
                    # Serial mode enforces cumulative budget across completed batches while
                    # keeping truncated/errored batches isolated (and preserving their partial
                    # AgentRunResult + exploration trace).
                    used_steps = 0
                    used_tool_calls = 0
                    used_tokens = 0
                    for batch_idx, batch_domain, batch_targets, batch_key, batch_fp in indexed_batches:
                        rem_steps = effective_budget.max_steps - used_steps
                        rem_calls = effective_budget.max_tool_calls - used_tool_calls
                        rem_tokens = (
                            None
                            if effective_budget.max_tokens is None
                            else effective_budget.max_tokens - used_tokens
                        )
                        if rem_steps <= 0 or rem_calls <= 0 or (rem_tokens is not None and rem_tokens <= 0):
                            batch_errors[batch_key] = (
                                f"Cumulative AgentBudget exhausted before batch {batch_idx}."
                            )
                            break
                        b_key, run_res, err = _run_recon_batch(
                            batch_idx,
                            batch_domain,
                            batch_targets,
                            batch_budget=AgentBudget(
                                max_steps=rem_steps,
                                max_tool_calls=rem_calls,
                                max_tokens=rem_tokens,
                                max_context_tokens=effective_budget.max_context_tokens,
                                compact_trigger_ratio=effective_budget.compact_trigger_ratio,
                            ),
                            batch_tools=tools,
                            batch_fp=batch_fp,
                            batch_scratchpad=scratchpad,
                        )
                        if run_res is not None:
                            agent_runs[b_key] = run_res
                            if run_res.termination_reason in (
                                TerminationReason.COMPLETED, TerminationReason.FSM_CONVERGED
                            ):
                                used_steps += run_res.steps_used
                                used_tool_calls += run_res.tool_calls_used
                                used_tokens += run_res.tokens_used
                        if err is not None:
                            batch_errors[b_key] = err

                post_nodes = store.list_nodes(project_id=project_id)
                has_graph_node_updates = any(
                    n.node_id not in mid_node_ids or n.attributes != mid_attrs.get(n.node_id)
                    for n in post_nodes
                )
                if has_graph_node_updates and self.run_deterministic:
                    DeterministicEntityAligner().align(
                        store, project_id=project_id, bindings=self.bindings
                    )

        after_nodes = {
            n.node_id: n.attributes
            for n in store.list_nodes(project_id=project_id)
        }
        discovered_node_ids = tuple(sorted(set(after_nodes) - set(before_nodes)))
        enriched_node_ids = tuple(
            sorted(
                nid
                for nid in (set(after_nodes) & set(before_nodes))
                if after_nodes[nid] != before_nodes[nid]
            )
        )

        created_edges = self._diff_edges(store, project_id, before_edge_sigs)
        unaligned_after = tuple(find_unaligned_nodes(store, project_id=project_id))
        if exploration is not None:
            self._record_alignment_facts(exploration, store, project_id, created_edges)
            self._record_unaligned_hints(exploration, project_id, unaligned_after)

        return ConfigReconReport(
            project_id=project_id,
            inspected_targets=inspected_targets,
            unaligned_before=unaligned_before,
            unaligned_after=unaligned_after,
            created_edges=created_edges,
            discovered_node_ids=discovered_node_ids,
            enriched_node_ids=enriched_node_ids,
            agent_runs=agent_runs,
            batch_errors=batch_errors,
            skipped_batches=tuple(skipped_batches),
        )

    def _record_batch_exploration(
        self,
        exploration: ExplorationGraph | None,
        batch_key: str,
        run_res: AgentRunResult,
    ) -> None:
        """Record one recon batch as an exploration intent owning its worker traces."""
        if exploration is None:
            return
        intent_id = f"intent:agent:{batch_key}"
        if exploration.get_node(intent_id) is None:
            exploration.record_intent(
                f"configuration recon batch {batch_key}",
                node_id=intent_id,
                summary=run_res.final_answer[:400],
                attributes={"run_key": batch_key, "kind": "config_recon_batch"},
            )
        for record in run_res.audit_log:
            exploration.record_trace(
                intent_id,
                f"{batch_key}:step-{record.step}",
                summary=f"{record.tool_name} on {batch_key}",
                tool_name=record.tool_name,
                detail=f"{record.args_summary} -> {record.result_summary}",
            )

    def _record_alignment_facts(
        self,
        exploration: ExplorationGraph,
        store: GraphStore,
        project_id: str,
        created_edges: Sequence[SecurityEdge],
    ) -> None:
        """Record every newly aligned cross-layer edge as a fact."""
        for edge in created_edges:
            relation = (
                edge.relation.value
                if isinstance(edge.relation, RelationType)
                else str(edge.relation)
            )
            fact_id = f"fact:{project_id}:config-recon:{edge.source_id}->{edge.target_id}:{relation}"
            if exploration.get_node(fact_id) is not None:
                continue
            canonical_file, content_fp = self._asset_fingerprint(store, project_id, edge.target_id)
            fact = exploration.record_fact(
                f"config recon aligned {edge.source_id} -> {edge.target_id} ({relation})",
                node_id=fact_id,
                attributes={
                    "origin": "config-recon",
                    "source_node_id": edge.source_id,
                    "target_node_id": edge.target_id,
                    "relation": relation,
                    "asset_file": canonical_file,
                    "asset_content_fingerprint": content_fp,
                    "asset_fingerprint": asset_fingerprint(edge.target_id),
                },
                evidence=tuple(edge.evidence),
            )
            exploration.record_anchor(fact.node_id, edge.target_id)

    def _asset_fingerprint(
        self,
        store: GraphStore,
        project_id: str,
        asset_node_id: str,
    ) -> tuple[str, str]:
        """Return the canonical coordinate and content fingerprint of one asset file."""
        node = store.get_node(asset_node_id, project_id=project_id)
        if node is None:
            return "", ""
        file_attr = str(node.attributes.get("file") or "")
        if not file_attr.strip():
            return "", ""
        roots = normalize_roots(self.workspace_root, self.allowed_roots)
        return confined_file_fingerprint(roots, file_attr)

    def _record_unaligned_hints(
        self,
        exploration: ExplorationGraph,
        project_id: str,
        unaligned_after: Sequence[str],
    ) -> None:
        """Record every still-unaligned node as an open hint for the next worker."""
        for node_id in unaligned_after:
            hint_id = f"hint:{project_id}:config-recon:{node_id}"
            if exploration.get_node(hint_id) is not None:
                continue
            node = exploration.record_hint(
                f"node {node_id} is still unaligned after configuration recon",
                node_id=hint_id,
                attributes={"origin": "config-recon", "asset_node_id": node_id},
            )
            exploration.record_anchor(node.node_id, node_id)

    def align(self, store: GraphStore, project_id: str = "default") -> list[SecurityEdge]:
        """Implement ``EntityAligner`` protocol returning newly created or enriched edges."""
        return list(self.recon(store, project_id=project_id).created_edges)

    @staticmethod
    def _snapshot_edges(
        store: GraphStore,
        project_id: str,
    ) -> dict[tuple[str, str, str], tuple[str, float, int]]:
        return _snapshot_edges(store, project_id)

    @staticmethod
    def _diff_edges(
        store: GraphStore,
        project_id: str,
        before_sigs: dict[tuple[str, str, str], tuple[str, float, int]],
    ) -> tuple[SecurityEdge, ...]:
        return _diff_edges(store, project_id, before_sigs)

    @classmethod
    def _build_batch_candidate_catalog(
        cls,
        store: GraphStore,
        project_id: str,
        batch_targets: list[dict[str, Any]],
        redactor: RegexRedactor,
        max_candidates: int,
    ) -> tuple[list[dict[str, Any]], int]:
        return _build_batch_candidate_catalog(
            store, project_id, batch_targets, redactor, max_candidates
        )

    @staticmethod
    def _build_recon_targets(
        store: GraphStore,
        project_id: str,
        normalized_targets: tuple[str, ...],
        max_fallback: int = 8,
    ) -> list[dict[str, Any]]:
        return _build_recon_targets(store, project_id, normalized_targets, max_fallback)


__all__ = ["ConfigReconAgent", "ConfigReconReport", "resolve_workspace_config_roots"]
