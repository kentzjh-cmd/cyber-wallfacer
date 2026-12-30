"""Multi-turn autonomous configuration reconnaissance and cross-layer graph integration."""

from __future__ import annotations

import copy
import hashlib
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
from wallfacer.graph.attributes import is_stale_snapshot, is_suppressed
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
    NodeType,
    RelationType,
    SecurityEdge,
    SecurityNode,
    WorkspaceConfig,
)
from wallfacer.paths import asset_fingerprint

_CONFIG_RECON_SYSTEM_PROMPT = (
    "You are Cyber Wallfacer's configuration & infrastructure reconnaissance engine. "
    "Prioritize inspect_config_section, find_config_references, query_graph, inspect_waf_rules, and list_workspace_files. "
    "Inspect a file before calling record_alignment_edge or record_config_finding with exact file_path and line ranges. "
    "Persist each confirmed edge/finding immediately; keep offline posture findings labeled configured/static_analysis."
)

_PERIMETER_CONFIG_HINTS = (
    "caddy",
    "nginx",
    "apache",
    "httpd",
    "envoy",
    "ingress",
    "waf",
    "proxy",
    "haproxy",
    "traefik",
    "modsecurity",
    "coraza",
    "safeline",
)


def _recon_domain(item: dict[str, Any]) -> str:
    """Classify a recon target into a disjoint operational domain for parallel workers."""
    node_type = str(item.get("node_type") or "").strip().lower()
    layer = str(item.get("layer") or "").strip().lower()
    file_l = str(item.get("file") or "").strip().lower()
    if (
        node_type in ("ingress_route", "waf_policy")
        or layer == "waf"
        or any(tok in file_l for tok in _PERIMETER_CONFIG_HINTS)
    ):
        return "perimeter_waf"
    if (
        node_type in ("host", "container", "edr_agent", "edr_policy", "host_baseline")
        or layer in ("edr", "host", "baseline")
    ):
        return "host_runtime_edr"
    return "app_iam_infra"


def _partition_recon_batches(
    scored_targets: list[dict[str, Any]],
    *,
    batch_size: int,
    max_batches: int,
    concurrency: int,
) -> list[tuple[str, list[dict[str, Any]]]]:
    """Partition recon targets into disjoint domain batches when running concurrently.

    Serial execution (``concurrency <= 1``) preserves deterministic fixed-size slicing.
    Concurrent execution groups targets by disjoint operational domain so sibling workers
    do not repeatedly inspect the same configs and so batch counts align with worker count.
    """
    if not scored_targets:
        return []
    if concurrency <= 1:
        raw = [
            scored_targets[idx : idx + batch_size]
            for idx in range(0, len(scored_targets), batch_size)
        ][:max_batches]
        return [("all", chunk) for chunk in raw]

    domain_order = ("perimeter_waf", "host_runtime_edr", "app_iam_infra")
    grouped: dict[str, list[dict[str, Any]]] = {}
    for item in scored_targets:
        dom = _recon_domain(item)
        grouped.setdefault(dom, []).append(item)

    non_empty = [(dom, grouped[dom]) for dom in domain_order if grouped.get(dom)]
    # When multiple disjoint domains are present, keep strictly one batch per domain so
    # 3 concurrent workers never spawn a serial 4th straggler batch.
    if len(non_empty) > 1:
        return non_empty[:max_batches]

    # Single-domain fallback: split evenly up to min(concurrency, max_batches).
    dom_name, items = non_empty[0]
    if len(items) <= batch_size:
        return [(dom_name, items)]
    target_chunks = max(1, min(concurrency, max_batches))
    chunk_size = max(batch_size, (len(items) + target_chunks - 1) // target_chunks)
    raw = [
        items[idx : idx + chunk_size]
        for idx in range(0, len(items), chunk_size)
    ][:max_batches]
    return [(dom_name, chunk) for chunk in raw]


def _normalize_target(path_str: str) -> str:
    return path_str.strip().removeprefix("./").replace("\\", "/")


def _edge_rel_name(edge: SecurityEdge) -> str:
    return edge.relation.value if isinstance(edge.relation, RelationType) else str(edge.relation)


def resolve_workspace_config_roots(ws: WorkspaceConfig) -> tuple[Path, ...]:
    """Collect ``ws.root_dir``, configured repos, and source configuration directories."""
    root_dir = Path(ws.root_dir).resolve()
    roots: list[Path] = [root_dir]
    seen: set[Path] = {root_dir}

    def _resolve_path(raw: str) -> Path:
        candidate = Path(raw)
        return candidate.resolve() if candidate.is_absolute() else (root_dir / candidate).resolve()

    def _add_dir(path: Path) -> None:
        if path.exists() and path.is_dir() and path not in seen:
            seen.add(path)
            roots.append(path)

    def _add_file(path: Path) -> None:
        name = path.name
        is_secret_env = name == ".env" or (name.startswith(".env.") and not name.endswith(".example"))
        if path.exists() and path.is_file() and not is_secret_env and path not in seen:
            seen.add(path)
            roots.append(path)

    for raw in ws.repo_paths:
        if raw and str(raw).strip():
            _add_dir(_resolve_path(str(raw).strip()))

    for src in ws.sources:
        for raw in src.options.get("repo_paths", []):
            if raw and str(raw).strip():
                _add_dir(_resolve_path(str(raw).strip()))
        if src.location and str(src.location).strip():
            resolved = _resolve_path(str(src.location).strip())
            if resolved.is_dir():
                _add_dir(resolved)
            elif resolved.is_file():
                if not any(resolved.is_relative_to(existing) for existing in seen):
                    _add_file(resolved)

    return tuple(roots)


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


def _compute_recon_batch_fingerprint(
    roots: tuple[Path, ...],
    batch_domain: str,
    batch_targets: Sequence[dict[str, Any]],
    target_files: Sequence[str],
) -> str:
    """Compute a deterministic content-aware fingerprint for one config-recon batch."""
    rows: list[tuple[str, str, str]] = []
    for item in batch_targets:
        node_id = str(item.get("node_id") or "")
        file_attr = str(item.get("file") or item.get("config_file") or "")
        canonical, content_fp = ("", "")
        if file_attr.strip():
            canonical, content_fp = confined_file_fingerprint(roots, file_attr)
        rows.append((node_id, canonical or file_attr, content_fp))
    rows.sort()
    file_rows: list[tuple[str, str]] = []
    for tf in sorted(set(target_files)):
        canonical, content_fp = confined_file_fingerprint(roots, tf)
        file_rows.append((canonical or tf, content_fp))
    payload = json.dumps(
        {"domain": batch_domain, "targets": rows, "target_files": file_rows},
        sort_keys=True,
        ensure_ascii=False,
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()[:24]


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

        if self.llm_client is not None:
            concurrency = self._effective_batch_concurrency()
            recon_roots = normalize_roots(self.workspace_root, self.allowed_roots)
            active_targets = scored_targets
            if prior_batch_fp_values and scored_targets:
                rem, seen_keys = [], set()
                for it in scored_targets:
                    node_obj = store.get_node(str(it.get("node_id") or ""), project_id=project_id) if it.get("node_id") else None
                    prev_fp = str(node_obj.attributes.get("config_recon_batch_fp") or "") if node_obj else ""
                    file_attr = str(it.get("file") or "").strip()
                    cur_file_fp = confined_file_fingerprint(recon_roots, file_attr)[1] if file_attr else ""
                    if prev_fp and prev_fp in prior_batch_fp_values and cur_file_fp == (str(node_obj.attributes.get("config_recon_file_fp") or "") if node_obj else ""):
                        pk = str(node_obj.attributes.get("config_recon_batch_key") or "") if node_obj else ""
                        if pk and pk not in seen_keys:
                            seen_keys.add(pk)
                            skipped_batches.append(pk)
                            if on_progress is not None:
                                on_progress({"batch": pk, "skipped": True, "reason": "checkpoint_hit"})
                        continue
                    rem.append(it)
                active_targets = rem
            batch_specs = _partition_recon_batches(active_targets, batch_size=self.batch_size, max_batches=self.max_batches, concurrency=concurrency) if active_targets else ([("all", [])] if normalized_targets and not skipped_batches else [])
            if batch_specs:
                redactor, work_ledger = RegexRedactor(), SharedWorkLedger()
                workspace_map = build_workspace_map(recon_roots, max_depth=2, max_entries=40)
                mid_nodes = {n.node_id: copy.deepcopy(n.attributes) for n in store.list_nodes(project_id=project_id)}
                eff_budget = self.budget if self.budget is not None else DEFAULT_CONFIG_RECON_BUDGET
                indexed = []
                for idx, (dom, bt) in enumerate(batch_specs, start=1):
                    bk = f"{project_id}:config-recon" if len(batch_specs) == 1 else f"{project_id}:config-recon:batch-{idx}"
                    bfp = _compute_recon_batch_fingerprint(recon_roots, dom, bt, normalized_targets)
                    if prior_batch_fps.get(bk) == bfp or bfp in prior_batch_fp_values:
                        skipped_batches.append(bk)
                        if on_progress is not None:
                            on_progress({"batch": bk, "skipped": True, "reason": "checkpoint_hit"})
                        continue
                    indexed.append((idx, dom, bt, bk, bfp))

                def _run_one(spec: tuple[int, str, list[dict[str, Any]], str, str], b_budget: AgentBudget) -> tuple[str, AgentRunResult | None, str | None]:
                    b_idx, b_dom, b_tgts, b_key, b_fp = spec
                    b_sp = AgentScratchpad()
                    b_tools = build_config_recon_tools(
                        store=store, project_id=project_id, workspace_root=self.workspace_root, redactor=redactor,
                        allowed_roots=self.allowed_roots, session=CodeAuditSessionState(max_file_bytes=self.max_file_bytes),
                        max_file_bytes=self.max_file_bytes, exploration=exploration, work_ledger=work_ledger,
                        worker_id=b_key, scratchpad=b_sp,
                    )
                    cands, c_tot = self._build_batch_candidate_catalog(store=store, project_id=project_id, batch_targets=b_tgts, redactor=redactor, max_candidates=self.max_candidate_nodes)
                    peers = [{"batch_index": pi, "domain": pd, "target_node_ids": [str(t["node_id"]) for t in pt[:10]]} for pi, (pd, pt) in enumerate(batch_specs, 1) if pi != b_idx]
                    payload: dict[str, Any] = {
                        "project_id": project_id, "batch_index": b_idx, "total_batches": len(batch_specs), "owned_domain": b_dom,
                        "target_files": list(normalized_targets), "workspace_map": workspace_map, "prioritized_targets": b_tgts,
                        "candidate_nodes": cands, "candidate_nodes_total": c_tot, "candidate_nodes_truncated": len(cands) < c_tot,
                        "inherited_hints": inherited_hints, **({"peer_domains": peers} if peers else {}),
                    }
                    trunc_hint = " (candidate_nodes truncated; call query_graph to inspect remaining nodes)" if len(cands) < c_tot else ""
                    prompt = (
                        "Inspect configuration/IaC/proxy/host-posture files for this prioritized batch. "
                        "Persist confirmed cross-layer edges (record_alignment_edge) or config findings (record_config_finding) immediately"
                        f"{trunc_hint}:\n"
                        + json.dumps(redactor.redact_mapping(payload), ensure_ascii=False)
                    )
                    harness = AgentHarness(llm_client=self.llm_client, tools=b_tools, redactor=redactor, budget=b_budget, max_consecutive_tool_errors=8, scratchpad=b_sp, exploration_fsm=ExplorationFSM(b_sp, config=RECON_FSM_CONFIG))  # type: ignore[arg-type]
                    try:
                        run_res = harness.run(_CONFIG_RECON_SYSTEM_PROMPT, prompt, raise_on_budget=False, on_step=(lambda p: on_progress({**p, "batch": b_key})) if on_progress is not None else None)
                        self._record_batch_exploration(exploration, b_key, run_res)
                        err_msg = redactor.redact_text(run_res.termination_detail or run_res.termination_reason.value) if run_res.termination_reason not in (TerminationReason.COMPLETED, TerminationReason.FSM_CONVERGED) else None
                        if err_msg is None:
                            for ti in b_tgts:
                                tid = str(ti.get("node_id") or "").strip()
                                ex = store.get_node(tid, project_id=project_id) if tid else None
                                if ex is None:
                                    continue
                                fa = str(ti.get("file") or "").strip()
                                store.upsert_node(SecurityNode(
                                    node_id=ex.node_id, node_type=ex.node_type, layer=ex.layer, name=ex.name,
                                    attributes={**ex.attributes, "config_recon_reviewed": True, "config_recon_batch_fp": b_fp, "config_recon_batch_key": b_key, "config_recon_file_fp": confined_file_fingerprint(recon_roots, fa)[1] if fa else ""},
                                    evidence=ex.evidence, project_id=ex.project_id, provenance=ex.provenance, review_status=ex.review_status, layered_anchors=ex.layered_anchors,
                                ))
                        if on_batch_complete is not None:
                            on_batch_complete(b_key, b_fp, run_res, err_msg)
                        return b_key, run_res, err_msg
                    except AgentGuardrailError as exc:
                        et = redactor.redact_text(str(exc))
                        if on_batch_complete is not None:
                            on_batch_complete(b_key, b_fp, None, et)
                        return b_key, None, et

                if concurrency > 1 and len(indexed) > 1:
                    with ThreadPoolExecutor(max_workers=min(len(indexed), concurrency)) as pool:
                        for bk, rr, err in pool.map(lambda s: _run_one(s, eff_budget), indexed):
                            if rr is not None:
                                agent_runs[bk] = rr
                            if err is not None:
                                batch_errors[bk] = err
                else:
                    u_steps = u_calls = u_toks = 0
                    for spec in indexed:
                        r_steps, r_calls = eff_budget.max_steps - u_steps, eff_budget.max_tool_calls - u_calls
                        r_toks = None if eff_budget.max_tokens is None else eff_budget.max_tokens - u_toks
                        if r_steps <= 0 or r_calls <= 0 or (r_toks is not None and r_toks <= 0):
                            batch_errors[spec[3]] = f"Cumulative AgentBudget exhausted before batch {spec[0]}."
                            break
                        bk, rr, err = _run_one(spec, AgentBudget(max_steps=r_steps, max_tool_calls=r_calls, max_tokens=r_toks, max_context_tokens=eff_budget.max_context_tokens, compact_trigger_ratio=eff_budget.compact_trigger_ratio))
                        if rr is not None:
                            agent_runs[bk] = rr
                            if rr.termination_reason in (TerminationReason.COMPLETED, TerminationReason.FSM_CONVERGED):
                                u_steps, u_calls, u_toks = u_steps + rr.steps_used, u_calls + rr.tool_calls_used, u_toks + rr.tokens_used
                        if err is not None:
                            batch_errors[bk] = err
                if self.run_deterministic and any(n.node_id not in mid_nodes or n.attributes != mid_nodes.get(n.node_id) for n in store.list_nodes(project_id=project_id)):
                    DeterministicEntityAligner().align(store, project_id=project_id, bindings=self.bindings)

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

    def _record_batch_exploration(self, exploration: ExplorationGraph | None, batch_key: str, run_res: AgentRunResult) -> None:
        if exploration is None:
            return
        intent_id = f"intent:agent:{batch_key}"
        if exploration.get_node(intent_id) is None:
            exploration.record_intent(f"configuration recon batch {batch_key}", node_id=intent_id, summary=run_res.final_answer[:400], attributes={"run_key": batch_key, "kind": "config_recon_batch"})
        for r in run_res.audit_log:
            exploration.record_trace(intent_id, f"{batch_key}:step-{r.step}", summary=f"{r.tool_name} on {batch_key}", tool_name=r.tool_name, detail=f"{r.args_summary} -> {r.result_summary}")

    def _record_alignment_facts(self, exploration: ExplorationGraph, store: GraphStore, project_id: str, created_edges: Sequence[SecurityEdge]) -> None:
        for edge in created_edges:
            rel = edge.relation.value if isinstance(edge.relation, RelationType) else str(edge.relation)
            fid = f"fact:{project_id}:config-recon:{edge.source_id}->{edge.target_id}:{rel}"
            if exploration.get_node(fid) is not None:
                continue
            cf, cfp = self._asset_fingerprint(store, project_id, edge.target_id)
            fact = exploration.record_fact(
                f"config recon aligned {edge.source_id} -> {edge.target_id} ({rel})", node_id=fid,
                attributes={"origin": "config-recon", "source_node_id": edge.source_id, "target_node_id": edge.target_id, "relation": rel, "asset_file": cf, "asset_content_fingerprint": cfp, "asset_fingerprint": asset_fingerprint(edge.target_id)},
                evidence=tuple(edge.evidence),
            )
            exploration.record_anchor(fact.node_id, edge.target_id)

    def _asset_fingerprint(self, store: GraphStore, project_id: str, asset_node_id: str) -> tuple[str, str]:
        node = store.get_node(asset_node_id, project_id=project_id)
        fa = str(node.attributes.get("file") or "") if node is not None else ""
        return confined_file_fingerprint(normalize_roots(self.workspace_root, self.allowed_roots), fa) if fa.strip() else ("", "")

    def _record_unaligned_hints(self, exploration: ExplorationGraph, project_id: str, unaligned_after: Sequence[str]) -> None:
        for nid in unaligned_after:
            hid = f"hint:{project_id}:config-recon:{nid}"
            if exploration.get_node(hid) is None:
                node = exploration.record_hint(f"node {nid} is still unaligned after configuration recon", node_id=hid, attributes={"origin": "config-recon", "asset_node_id": nid})
                exploration.record_anchor(node.node_id, nid)

    def align(self, store: GraphStore, project_id: str = "default") -> list[SecurityEdge]:
        return list(self.recon(store, project_id=project_id).created_edges)

    @staticmethod
    def _snapshot_edges(store: GraphStore, project_id: str) -> dict[tuple[str, str, str], tuple[str, float, int]]:
        return {
            (e.source_id, e.target_id, _edge_rel_name(e)): (e.origin.value, e.confidence, len(e.evidence))
            for n in store.list_nodes(project_id=project_id) for e in store.outgoing(n.node_id, project_id=project_id)
        }

    @staticmethod
    def _diff_edges(store: GraphStore, project_id: str, before_sigs: dict[tuple[str, str, str], tuple[str, float, int]]) -> tuple[SecurityEdge, ...]:
        return tuple(
            e for n in sorted(store.list_nodes(project_id=project_id), key=lambda it: it.node_id)
            for e in store.outgoing(n.node_id, project_id=project_id)
            if before_sigs.get((e.source_id, e.target_id, _edge_rel_name(e))) != (e.origin.value, e.confidence, len(e.evidence))
        )

    _KEY_ANCHOR_TYPES = frozenset({
        NodeType.INGRESS_ROUTE, NodeType.CODE_ENDPOINT, NodeType.CONTAINER, NodeType.HOST,
        NodeType.IAM_ROLE, NodeType.CROWN_JEWEL, NodeType.WAF_POLICY, NodeType.EDR_AGENT, NodeType.EDR_POLICY,
    })

    @classmethod
    def _build_batch_candidate_catalog(
        cls, store: GraphStore, project_id: str, batch_targets: list[dict[str, Any]], redactor: RegexRedactor, max_candidates: int,
    ) -> tuple[list[dict[str, Any]], int]:
        nodes = sorted(store.list_nodes(project_id=project_id), key=lambda item: item.node_id)
        batch_ids = {str(it["node_id"]) for it in batch_targets}
        batch_svcs = {str(it.get("service") or "").strip().lower() for it in batch_targets if str(it.get("service") or "").strip()}
        batch_layers = {str(it.get("layer") or "").strip().lower() for it in batch_targets if str(it.get("layer") or "").strip()}
        nbrs = {e.source_id for bid in batch_ids for e in store.incoming(bid, project_id=project_id)} | {e.target_id for bid in batch_ids for e in store.outgoing(bid, project_id=project_id)}
        isolated = set(find_unaligned_nodes(store, project_id=project_id))
        scored = []
        for n in nodes:
            svc = str(n.attributes.get("service") or n.attributes.get("app") or "").strip().lower()
            sc = (60 if svc and svc in batch_svcs else 0) + (45 if n.node_id in nbrs else 0) + (40 if n.node_id in isolated else 0) + (35 if n.attributes.get("agent_reviewed") else 0) + (25 if batch_layers and n.layer.value not in batch_layers else 0) + (20 if n.node_id in batch_ids else 0) + (10 if n.node_type in cls._KEY_ANCHOR_TYPES else 0)
            scored.append((sc, n.node_id, {
                "node_id": n.node_id, "node_type": n.node_type.value, "layer": n.layer.value, "name": redactor.redact_text(n.name),
                "service": n.attributes.get("service", ""), "path": n.attributes.get("path", n.attributes.get("path_prefix", "")),
                "host": n.attributes.get("host", ""), "image": n.attributes.get("image", ""),
            }))
        scored.sort(key=lambda item: (-item[0], item[1]))
        return [it[2] for it in scored[:max_candidates]], len(nodes)

    @staticmethod
    def _build_recon_targets(store: GraphStore, project_id: str, normalized_targets: tuple[str, ...], max_fallback: int = 8) -> list[dict[str, Any]]:
        nodes = sorted(store.list_nodes(project_id=project_id), key=lambda item: item.node_id)
        isolated = set(find_unaligned_nodes(store, project_id=project_id))
        cands: list[dict[str, Any]] = []
        for n in nodes:
            if is_stale_snapshot(n) or is_suppressed(n):
                continue
            inc = store.incoming(n.node_id, project_id=project_id)
            out = store.outgoing(n.node_id, project_id=project_id)
            in_r, out_r = {_edge_rel_name(e) for e in inc}, {_edge_rel_name(e) for e in out}
            gaps, sc = [], 0
            if n.node_id in isolated:
                gaps.append("isolated_unaligned_node"); sc += 45  # noqa: E702
            if n.node_type == NodeType.INGRESS_ROUTE and RelationType.EXPOSES.value not in out_r:
                gaps.append("ingress_missing_exposes_endpoint"); sc += 40  # noqa: E702
            elif n.node_type == NodeType.CODE_ENDPOINT and (RelationType.EXPOSES.value not in in_r or RelationType.DEPLOYED_ON.value not in out_r):
                gaps.append("endpoint_missing_ingress_or_runtime_binding"); sc += 35  # noqa: E702
            elif n.node_type in (NodeType.CONTAINER, NodeType.HOST) and ((RelationType.MONITORED_BY.value not in out_r and RelationType.DETECTED_BY.value not in out_r) or (RelationType.ASSUMES_ROLE.value not in out_r and RelationType.HAS_BASELINE.value not in out_r)):
                gaps.append("runtime_missing_edr_iam_or_baseline"); sc += 30  # noqa: E702
            elif n.node_type == NodeType.WAF_POLICY and RelationType.PROTECTED_BY.value not in out_r:
                gaps.append("waf_policy_unattached_to_ingress"); sc += 25  # noqa: E702
            elif n.node_type == NodeType.IAM_ROLE and (RelationType.ASSUMES_ROLE.value not in in_r or RelationType.CAN_ACCESS.value not in out_r):
                gaps.append("iam_role_missing_workload_or_resource_link"); sc += 25  # noqa: E702
            elif n.node_type == NodeType.CROWN_JEWEL and not inc:
                gaps.append("crown_jewel_unreachable_from_graph"); sc += 25  # noqa: E702
            if gaps:
                cands.append({"node_id": n.node_id, "node_type": n.node_type.value, "layer": n.layer.value, "name": n.name, "file": n.attributes.get("file", ""), "service": n.attributes.get("service", ""), "gap_reasons": gaps, "priority_score": sc})
        cands.sort(key=lambda it: (-int(it["priority_score"]), str(it["node_id"])))
        if normalized_targets:
            matched = [it for it in cands if (nf := _normalize_target(str(it.get("file") or ""))) and any(nf == t or nf.endswith("/" + t) or t.endswith("/" + nf) for t in normalized_targets)]
            return matched or [{**it, "fallback_unaligned_context": True} for it in cands[:max_fallback]]
        return cands


__all__ = ["ConfigReconAgent", "ConfigReconReport", "resolve_workspace_config_roots"]
