"""Multi-turn autonomous configuration reconnaissance and cross-layer graph integration."""

from __future__ import annotations

import copy
import hashlib
import json
import threading
from collections.abc import Callable, Mapping, Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from wallfacer.agentcore import (
    AgentBudget,
    AgentHarness,
    AgentRunResult,
    CodeAuditSessionState,
    LLMClient,
    RegexRedactor,
    SharedWorkLedger,
    TerminationReason,
    build_config_recon_tools,
    build_workspace_map,
    is_live_network_llm_client,
    resolve_role_client,
)
from wallfacer.agentcore.confinement import (
    _is_secret_env_file,
    confined_file_fingerprint,
    normalize_roots,
)
from wallfacer.agentcore.scratchpad import AgentScratchpad
from wallfacer.agentcore.tools import DEFAULT_MAX_FILE_BYTES
from wallfacer.graph import GraphStore
from wallfacer.graph.aligner import DeterministicEntityAligner, find_unaligned_nodes
from wallfacer.graph.attributes import is_stale_snapshot, is_suppressed
from wallfacer.graph.exploration import ExplorationGraph
from wallfacer.models import (
    LLM_ROLE_WORKER,
    AttrLayer,
    DeploymentBinding,
    NodeType,
    RelationType,
    SecurityEdge,
    SecurityNode,
    WorkspaceConfig,
)
from wallfacer.paths import asset_fingerprint

_CONFIG_RECON_SYSTEM_PROMPT = (
    "You are Cyber Wallfacer's blue-team configuration & infrastructure reconnaissance agent. "
    "Your primary role is configuration, perimeter, IaC, WAF, EDR, IAM, and host-posture "
    "analysis and cross-layer entity alignment. "
    "Prioritize inspect_config_section, find_config_references, query_graph, inspect_waf_rules, "
    "and list_workspace_files on configuration files (Caddyfile, Nginx/Apache/Envoy configs, "
    "Compose/Helm/Dockerfile, Terraform, IAM/K8s manifests, WAF rules, host-posture snapshots). "
    "You MUST inspect a workspace file first before calling record_alignment_edge "
    "(with verified file_path and line range connecting existing nodes) or record_config_finding "
    "(to record or enrich infrastructure/WAF/EDR/IAM/host entities with disk evidence). "
    "INCREMENTAL CHECKPOINTING: Persist each confirmed alignment edge, config finding, or "
    "code-audit handoff immediately as you confirm it—do not defer all write-backs to the end "
    "of a long session. "
    "SMART CROSS-LAYER BOUNDARY: You may briefly inspect application entrypoints or routing "
    "bootstrap code to verify how a proxy/config route actually binds to a handler, but do NOT "
    "spend dozens of turns auditing deep application business logic yourself. Whenever config, "
    "host-posture, or quick entrypoint checks reveal exposed routes, missing proxy/WAF/auth "
    "guards, dangerous FastCGI/WebDAV/admin exposure, or weak runtime hardening (e.g. missing "
    "disable_functions/open_basedir, writable configs, disabled systemd sandbox, detect_only/missing "
    "EDR) that warrants deep source-code review, immediately call request_code_audit(...) to hand "
    "off a structured audit request to CodeAuditAgent, then move on. When running in parallel "
    "batches, stay focused on your assigned owned_domain and do not duplicate peer_domains. "
    "Always keep offline host-posture conclusions labeled as configured/static_analysis hypotheses "
    "rather than verified runtime proof."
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
        if path.exists() and path.is_file() and not _is_secret_env_file(path) and path not in seen:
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
    max_steps=40,
    max_tool_calls=80,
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

                store_stamp_lock = threading.Lock()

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
                        llm_client=self.llm_client,  # type: ignore[arg-type]
                        tools=batch_tools,
                        redactor=redactor,
                        budget=batch_budget,
                        max_consecutive_tool_errors=8,
                        scratchpad=batch_scratchpad,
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
                            if run_res.termination_reason != TerminationReason.COMPLETED
                            else None
                        )
                        if err_msg is None:
                            for target_item in batch_targets:
                                tid = str(target_item.get("node_id") or "").strip()
                                if not tid:
                                    continue
                                with store_stamp_lock:
                                    existing_node = store.get_node(tid, project_id=project_id)
                                    if existing_node is None:
                                        continue
                                    updated_attrs = dict(existing_node.attributes)
                                    updated_owners = dict(existing_node.attr_owners)
                                    updated_attrs["config_recon_reviewed"] = True
                                    updated_attrs["config_recon_batch_fp"] = batch_fp
                                    updated_attrs["config_recon_batch_key"] = batch_key
                                    file_attr = str(target_item.get("file") or "").strip()
                                    updated_attrs["config_recon_file_fp"] = (
                                        confined_file_fingerprint(recon_roots, file_attr)[1]
                                        if file_attr
                                        else ""
                                    )
                                    for ck in (
                                        "config_recon_reviewed",
                                        "config_recon_batch_fp",
                                        "config_recon_batch_key",
                                        "config_recon_file_fp",
                                    ):
                                        updated_owners[ck] = AttrLayer.AGENT.value
                                    store.upsert_node(
                                        SecurityNode(
                                            node_id=existing_node.node_id,
                                            node_type=existing_node.node_type,
                                            layer=existing_node.layer,
                                            name=existing_node.name,
                                            attributes=updated_attrs,
                                            attr_owners=updated_owners,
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
                    except Exception as exc:  # noqa: BLE001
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
                            if run_res.termination_reason == TerminationReason.COMPLETED:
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
        sigs: dict[tuple[str, str, str], tuple[str, float, int]] = {}
        for node in store.list_nodes(project_id=project_id):
            for edge in store.outgoing(node.node_id, project_id=project_id):
                key = (edge.source_id, edge.target_id, _edge_rel_name(edge))
                sigs[key] = (edge.origin.value, edge.confidence, len(edge.evidence))
        return sigs

    @staticmethod
    def _diff_edges(
        store: GraphStore,
        project_id: str,
        before_sigs: dict[tuple[str, str, str], tuple[str, float, int]],
    ) -> tuple[SecurityEdge, ...]:
        created: list[SecurityEdge] = []
        for node in sorted(store.list_nodes(project_id=project_id), key=lambda item: item.node_id):
            for edge in store.outgoing(node.node_id, project_id=project_id):
                key = (edge.source_id, edge.target_id, _edge_rel_name(edge))
                sig = (edge.origin.value, edge.confidence, len(edge.evidence))
                if key not in before_sigs or before_sigs[key] != sig:
                    created.append(edge)
        return tuple(created)

    _KEY_ANCHOR_TYPES = frozenset(
        {
            NodeType.INGRESS_ROUTE,
            NodeType.CODE_ENDPOINT,
            NodeType.CONTAINER,
            NodeType.HOST,
            NodeType.IAM_ROLE,
            NodeType.CROWN_JEWEL,
            NodeType.WAF_POLICY,
            NodeType.EDR_AGENT,
            NodeType.EDR_POLICY,
        }
    )

    @classmethod
    def _build_batch_candidate_catalog(
        cls,
        store: GraphStore,
        project_id: str,
        batch_targets: list[dict[str, Any]],
        redactor: RegexRedactor,
        max_candidates: int,
    ) -> tuple[list[dict[str, Any]], int]:
        nodes = sorted(store.list_nodes(project_id=project_id), key=lambda item: item.node_id)
        total = len(nodes)
        batch_ids = {str(item["node_id"]) for item in batch_targets}
        batch_services = {
            str(item.get("service") or "").strip().lower()
            for item in batch_targets
            if str(item.get("service") or "").strip()
        }
        batch_layers = {
            str(item.get("layer") or "").strip().lower()
            for item in batch_targets
            if str(item.get("layer") or "").strip()
        }
        neighbor_ids: set[str] = set()
        for bid in batch_ids:
            for edge in store.incoming(bid, project_id=project_id):
                neighbor_ids.add(edge.source_id)
            for edge in store.outgoing(bid, project_id=project_id):
                neighbor_ids.add(edge.target_id)
        isolated_ids = set(find_unaligned_nodes(store, project_id=project_id))

        scored: list[tuple[int, str, dict[str, Any]]] = []
        for n in nodes:
            score = 0
            node_svc = str(n.attributes.get("service") or n.attributes.get("app") or "").strip().lower()
            if node_svc and node_svc in batch_services:
                score += 60
            if n.node_id in neighbor_ids:
                score += 45
            if n.node_id in isolated_ids:
                score += 40
            if n.attributes.get("agent_reviewed"):
                score += 35
            if batch_layers and n.layer.value not in batch_layers:
                score += 25
            if n.node_id in batch_ids:
                score += 20
            if n.node_type in cls._KEY_ANCHOR_TYPES:
                score += 10

            entry = {
                "node_id": n.node_id,
                "node_type": n.node_type.value,
                "layer": n.layer.value,
                "name": redactor.redact_text(n.name),
                "service": n.attributes.get("service", ""),
                "path": n.attributes.get("path", n.attributes.get("path_prefix", "")),
                "host": n.attributes.get("host", ""),
                "image": n.attributes.get("image", ""),
            }
            scored.append((score, n.node_id, entry))

        scored.sort(key=lambda item: (-item[0], item[1]))
        return [item[2] for item in scored[:max_candidates]], total

    @staticmethod
    def _build_recon_targets(
        store: GraphStore,
        project_id: str,
        normalized_targets: tuple[str, ...],
        max_fallback: int = 8,
    ) -> list[dict[str, Any]]:
        nodes = sorted(store.list_nodes(project_id=project_id), key=lambda item: item.node_id)
        isolated_ids = set(find_unaligned_nodes(store, project_id=project_id))

        candidates: list[dict[str, Any]] = []
        for node in nodes:
            if is_stale_snapshot(node) or is_suppressed(node):
                continue
            incoming = store.incoming(node.node_id, project_id=project_id)
            outgoing = store.outgoing(node.node_id, project_id=project_id)
            in_rels = {_edge_rel_name(e) for e in incoming}
            out_rels = {_edge_rel_name(e) for e in outgoing}

            gap_reasons: list[str] = []
            score = 0
            if node.node_id in isolated_ids:
                gap_reasons.append("isolated_unaligned_node")
                score += 45

            if node.node_type == NodeType.INGRESS_ROUTE and RelationType.EXPOSES.value not in out_rels:
                gap_reasons.append("ingress_missing_exposes_endpoint")
                score += 40
            elif node.node_type == NodeType.CODE_ENDPOINT and (
                RelationType.EXPOSES.value not in in_rels
                or RelationType.DEPLOYED_ON.value not in out_rels
            ):
                gap_reasons.append("endpoint_missing_ingress_or_runtime_binding")
                score += 35
            elif node.node_type in (NodeType.CONTAINER, NodeType.HOST) and (
                (
                    RelationType.MONITORED_BY.value not in out_rels
                    and RelationType.DETECTED_BY.value not in out_rels
                )
                or (
                    RelationType.ASSUMES_ROLE.value not in out_rels
                    and RelationType.HAS_BASELINE.value not in out_rels
                )
            ):
                gap_reasons.append("runtime_missing_edr_iam_or_baseline")
                score += 30
            elif node.node_type == NodeType.WAF_POLICY and (
                RelationType.PROTECTED_BY.value not in out_rels
                and RelationType.PROTECTED_BY.value not in in_rels
            ):
                gap_reasons.append("waf_policy_unattached_to_ingress")
                score += 25
            elif node.node_type == NodeType.IAM_ROLE and (
                RelationType.ASSUMES_ROLE.value not in in_rels
                or RelationType.CAN_ACCESS.value not in out_rels
            ):
                gap_reasons.append("iam_role_missing_workload_or_resource_link")
                score += 25
            elif node.node_type == NodeType.CROWN_JEWEL and not incoming:
                gap_reasons.append("crown_jewel_unreachable_from_graph")
                score += 25

            if not gap_reasons:
                continue

            candidates.append(
                {
                    "node_id": node.node_id,
                    "node_type": node.node_type.value,
                    "layer": node.layer.value,
                    "name": node.name,
                    "file": node.attributes.get("file", ""),
                    "service": node.attributes.get("service", ""),
                    "gap_reasons": gap_reasons,
                    "priority_score": score,
                }
            )

        candidates.sort(key=lambda item: (-int(item["priority_score"]), str(item["node_id"])))

        if normalized_targets:
            matched: list[dict[str, Any]] = []
            for item in candidates:
                node_file = _normalize_target(str(item.get("file") or ""))
                if node_file and any(
                    node_file == t or node_file.endswith("/" + t) or t.endswith("/" + node_file)
                    for t in normalized_targets
                ):
                    matched.append(item)
            if matched:
                return matched
            fallback = [
                {**item, "fallback_unaligned_context": True}
                for item in candidates[:max_fallback]
            ]
            return fallback

        return candidates


__all__ = ["ConfigReconAgent", "ConfigReconReport", "resolve_workspace_config_roots"]
