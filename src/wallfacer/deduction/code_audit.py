"""Bounded local source-code audit agent prioritized by blue-team graph risk."""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Callable, Mapping, Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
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
from wallfacer.deduction.finding_critic import FindingCritic
from wallfacer.deduction.policies import evaluate_edr_posture, is_blocking_edr_policy
from wallfacer.graph import GraphStore
from wallfacer.graph.attributes import is_active_sink, is_stale_snapshot, is_suppressed
from wallfacer.graph.exploration import ExplorationGraph
from wallfacer.guardrails import (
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
    ControlLayer,
    EvidenceGrade,
    NodeType,
    RelationType,
    ReviewStatus,
    SecurityNode,
    VulnType,
    WorkspaceConfig,
)
from wallfacer.paths import asset_fingerprint
from wallfacer.playbooks import render_playbook_guidance, select_code_audit_playbooks

AUDIT_TARGET_KINDS: tuple[str, ...] = ("changed_file", "endpoint", "sink", "high_risk_dir")
_HIGH_SEVERITY_VULN_TYPES: frozenset[str] = frozenset({
    VulnType.SQLI.value, VulnType.CMD_INJECTION.value, VulnType.CODE_EXEC.value, VulnType.SSTI.value, VulnType.PATH_TRAVERSAL.value,
    VulnType.SSRF.value, VulnType.DESERIALIZATION.value, VulnType.XXE.value, VulnType.IDOR.value, VulnType.AUTH_BYPASS.value,
})
_OBJECT_ID_PATH_RE = re.compile(r"(?:/(?::[A-Za-z_][A-Za-z0-9_]*|\{[A-Za-z_][A-Za-z0-9_]*\}|<[^>]+>))")
_CONFIG_HANDOFF_RISK: dict[str, int] = {"high": 85, "medium": 70, "low": 55}
_CHANGED_FILE_RISK, _SINK_BASE_RISK, _SINK_HIGH_SEVERITY_BONUS, _SINK_UNANCHORED_BONUS = 70, 55, 15, 10
_HIGH_RISK_DIR_BASE, _HIGH_RISK_DIR_PER_FILE, _HIGH_RISK_DIR_FILE_CAP = 40, 5, 6
_MAX_DIR_TARGETS, _MAX_DIR_FILES, _MAX_BATCH_EXISTING_SINKS = 5, 10, 15
_NON_AUDIT_SOURCE_RE = re.compile(r"(?:^|/)(?:test_[^/]+\.py|[^/]+_test\.go|[^/]+Test\.java|[^/]+\.(?:test|spec)\.[jt]sx?|[^/]+\.pb(?:\.gw)?\.go|[^/]+_gen\.go|[^/]+\.generated\.[^/]+)$", re.IGNORECASE)


def _is_non_audit_source_path(path_str: str) -> bool:
    return bool(_NON_AUDIT_SOURCE_RE.search(_normalize_target(path_str)))


def _filter_batch_existing_sinks(batch_targets: Sequence[dict[str, Any]], existing_sinks: Sequence[dict[str, Any]], *, limit: int = _MAX_BATCH_EXISTING_SINKS) -> tuple[list[dict[str, Any]], int]:
    if len(existing_sinks) <= limit:
        return list(existing_sinks), 0
    t_files, t_dirs, t_sids = set(), set(), set()
    for it in batch_targets:
        if it.get("kind") == "sink" and it.get("node_id"):
            t_sids.add(str(it["node_id"]))
        for k in ("file", "directory"):
            if (v := str(it.get(k) or "").strip()):
                n = _normalize_target(v)
                if k == "file":
                    t_files.add(n)
                    t_dirs.add(_parent_rel(n))
                else:
                    t_dirs.add(n)
        for uf in it.get("uninstrumented_files") or ():
            n = _normalize_target(str(uf))
            t_files.add(n); t_dirs.add(_parent_rel(n))  # noqa: E702
    same_f, same_d = [], []
    for s in existing_sinks:
        sf = _normalize_target(str(s.get("file") or ""))
        if str(s.get("node_id") or "") in t_sids or (sf and sf in t_files):
            same_f.append(s)
        elif sf and _parent_rel(sf) in t_dirs:
            same_d.append(s)
    scoped = (same_f + same_d)[:limit]
    return scoped, max(0, len(existing_sinks) - len(scoped))


_CODE_AUDIT_SYSTEM_PROMPT = (
    "You are Cyber Wallfacer's white-box source-code auditor. Use list_workspace_files, get_file_outline, "
    "search_code, find_callers, and read_code_context to trace entrypoints into dangerous sinks "
    "(SQLi, SSRF, CMD_INJECTION, PATH_TRAVERSAL, CODE_EXEC, SSTI, IDOR, AUTH_BYPASS). "
    "Check sibling routes for auth/ownership symmetry violations. "
    "read_code_context is required before record_code_finding or review_ast_finding with exact evidence_refs. "
    "Persist each confirmed finding immediately instead of batching all writes at the end."
)


def _normalize_target(path_str: str) -> str:
    return path_str.strip().removeprefix("./").replace("\\", "/")


def _parent_rel(rel: str) -> str:
    return PurePosixPath(rel).parent.as_posix()


def resolve_workspace_code_roots(ws: WorkspaceConfig) -> tuple[Path, ...]:
    root_dir = Path(ws.root_dir).resolve()
    roots: list[Path] = [root_dir]
    seen: set[Path] = {root_dir}

    def _add(raw: str, require_dir: bool = False) -> None:
        if not raw or not str(raw).strip():
            return
        c = Path(str(raw).strip())
        r = c.resolve() if c.is_absolute() else (root_dir / c).resolve()
        if (r.is_dir() if require_dir else r.exists()) and r not in seen:
            seen.add(r); roots.append(r)  # noqa: E702

    for raw in ws.repo_paths:
        _add(str(raw))
    for src in ws.sources:
        if src.layer != ControlLayer.CODE:
            continue
        for raw in src.options.get("repo_paths", []):
            _add(str(raw))
        _add(str(src.location or ""), require_dir=True)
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
    stale_sink_count: int = 0
    audited_targets: tuple[str, ...] = ()
    target_counts: dict[str, int] = field(default_factory=dict)
    llm_skipped: bool = False
    skip_reason: str = ""
    skipped_batches: tuple[str, ...] = ()


def _compute_audit_batch_fingerprint(roots: tuple[Path, ...], batch_targets: Sequence[dict[str, Any]], config_requests: Sequence[dict[str, Any]]) -> str:
    """Compute a deterministic content-aware fingerprint for one code-audit batch."""
    rows = sorted(
        (str(it.get("target_id") or it.get("node_id") or ""), str(it.get("kind") or ""), *(confined_file_fingerprint(roots, fa) if (fa := str(it.get("file") or it.get("path_hint") or "")).strip() else ("", "")))
        for it in batch_targets
    )
    reqs = sorted((str(r.get("node_id") or ""), str(r.get("title") or ""), str(r.get("summary") or "")[:200]) for r in config_requests)
    return hashlib.sha256(json.dumps({"targets": rows, "config_requests": reqs}, sort_keys=True, ensure_ascii=False).encode()).hexdigest()[:24]


def _resource_group_key(target: dict[str, Any]) -> str:
    for sk in ("shared_state", "resource_key", "model"):
        if (sv := str(target.get(sk) or "").strip().lower()):
            return f"state:{sv}"
    rp = str(target.get("path") or "").strip()
    if rp.startswith("/"):
        segs = [s for s in rp.split("/") if s and not s.startswith("{") and s.lower() not in {"api", "v1", "v2"}]
        if segs:
            return f"resource:{segs[0].lower()}"
    return f"file:{target['file']}" if str(target.get("file") or "").strip() else f"other:{target.get('kind', 'unknown')}"


def _audit_domain_key(target: dict[str, Any]) -> str:
    if str(target.get("kind") or "") == "config_handoff":
        route = str(target.get("route_or_path") or "").strip().strip("/")
        if route and (parts := [p for p in route.split("/") if p and not p.startswith((":", "{", "<"))]):
            return f"handoff:{'/'.join(parts[:2]).lower()}"
        toks = [t for t in re.split(r"[^a-z0-9]+", str(target.get("target_area") or "").strip().lower()) if len(t) >= 3]
        return f"handoff:{toks[0]}" if toks else f"handoff:{target.get('target_id', '')}"
    for key in ("directory", "file"):
        if (raw := str(target.get(key) or "").strip()) and (parts := [p for p in _normalize_target(raw).split("/") if p]):
            return f"mod:{'/'.join(parts[:2]).lower()}"
    return _resource_group_key(target)


def _partition_audit_batches(targets: list[dict[str, Any]], *, batch_size: int | None, max_batches: int, group_by_resource: bool, concurrency: int = 1) -> list[list[dict[str, Any]]]:
    if not targets:
        return []
    if batch_size is None:
        if concurrency > 1 and len(targets) >= 4:
            k = min(concurrency, max_batches, max(2, (len(targets) + 1) // 2))
            gd: dict[str, list[dict[str, Any]]] = {}
            for t in targets:
                gd.setdefault(_audit_domain_key(t), []).append(t)
            buckets: list[list[dict[str, Any]]] = [[] for _ in range(k)]
            for grp in sorted(gd.values(), key=lambda g: (-len(g), -max(int(x.get("risk_score") or 0) for x in g))):
                min(buckets, key=len).extend(grp)
            non_empty = [b for b in buckets if b]
            if len(non_empty) == 1:
                striped: list[list[dict[str, Any]]] = [[] for _ in range(k)]
                for idx, it in enumerate(targets):
                    striped[idx % k].append(it)
                return [b for b in striped if b]
            return non_empty
        return [targets]
    if not group_by_resource:
        return [targets[i : i + batch_size] for i in range(0, len(targets), batch_size)][:max_batches]
    grouped: dict[str, list[dict[str, Any]]] = {}
    for t in targets:
        grouped.setdefault(_resource_group_key(t), []).append(t)
    batches: list[list[dict[str, Any]]] = []
    for items in grouped.values():
        for i in range(0, len(items), batch_size):
            batches.append(items[i : i + batch_size])
            if len(batches) >= max_batches:
                return batches
    return batches


def _build_recon_context_summary(store: GraphStore, project_id: str, *, limit: int = 15) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for n in sorted(store.list_nodes(project_id=project_id), key=lambda x: x.node_id):
        if n.layer == ControlLayer.CODE or is_stale_snapshot(n) or is_suppressed(n):
            continue
        if str(n.attributes.get("detector") or "") != "config-recon-agent" and not n.attributes.get("agent_reviewed"):
            continue
        item: dict[str, Any] = {"node_id": n.node_id, "node_type": n.node_type.value, "layer": n.layer.value, "name": n.name}
        if n.attributes.get("file"):
            item["file"] = str(n.attributes["file"])
            if n.attributes.get("line"):
                item["line"] = int(n.attributes["line"])
        if n.attributes.get("path") or n.attributes.get("path_prefix"):
            item["path"] = str(n.attributes.get("path") or n.attributes.get("path_prefix") or "")
        if n.attributes.get("summary"):
            item["summary"] = str(n.attributes["summary"])[:240]
        out.append(item)
        if len(out) >= limit:
            break
    return out


DEFAULT_CODE_AUDIT_BUDGET = AgentBudget(
    max_steps=200,
    max_tool_calls=600,
    max_tokens=None,
)


class CodeAuditAgent:
    """Graph-prioritized local source-code audit orchestrator complementing static collectors."""

    def __init__(
        self, llm_client: LLMClient | None = None, workspace_root: str | Path = ".",
        budget: AgentBudget | None = None, allowed_roots: Sequence[str | Path] | None = None,
        batch_size: int | None = None, max_batches: int = 16,
        exploration: ExplorationGraph | None = None, use_playbooks: bool = True,
        llm_role: str = LLM_ROLE_WORKER, group_by_resource: bool = False,
        http_session: Any = None, max_batch_concurrency: int | None = None,
    ) -> None:
        self.llm_role = str(llm_role or LLM_ROLE_WORKER).strip() or LLM_ROLE_WORKER
        self.llm_client = resolve_role_client(llm_client, self.llm_role)
        self.workspace_root = Path(workspace_root)
        self.budget = budget if budget is not None else DEFAULT_CODE_AUDIT_BUDGET
        self.allowed_roots = tuple(allowed_roots) if allowed_roots is not None else ()
        self.batch_size: int | None = None if batch_size is None else max(1, batch_size)
        self.max_batches, self.exploration, self.use_playbooks = max(1, max_batches), exploration, use_playbooks
        self.group_by_resource, self.http_session = bool(group_by_resource), http_session
        self.max_batch_concurrency = max(1, int(max_batch_concurrency)) if max_batch_concurrency is not None else None

    def _effective_batch_concurrency(self) -> int:
        return self.max_batch_concurrency if self.max_batch_concurrency is not None else (3 if is_live_network_llm_client(self.llm_client) else 1)

    def audit(
        self, store: GraphStore, project_id: str = "default", target_files: Sequence[str] | None = None,
        on_progress: Callable[[dict[str, Any]], None] | None = None, *,
        completed_batch_fingerprints: Mapping[str, str] | None = None,
        on_batch_complete: Callable[[str, str, AgentRunResult | None, str | None], None] | None = None,
        strict_target_scope: bool = False,
    ) -> CodeAuditReport:
        nodes = store.list_nodes(project_id=project_id)
        normalized_targets = tuple(_normalize_target(t) for t in (target_files or ()) if t.strip())
        ep_nodes = sorted((n for n in nodes if n.node_type == NodeType.CODE_ENDPOINT), key=lambda n: n.node_id)
        matched_eps = (
            [ep for ep in ep_nodes if (ef := _normalize_target(str(ep.attributes.get("file") or ""))) and any(ef == t or ef.endswith("/" + t) or t.endswith("/" + ef) for t in normalized_targets)]
            if normalized_targets else [ep for ep in ep_nodes if not _is_non_audit_source_path(str(ep.attributes.get("file") or ""))]
        )
        scored_eps = sorted((self._build_endpoint_context(store, project_id, ep) for ep in matched_eps), key=lambda it: (-int(it["risk_score"]), str(it["node_id"])))
        audited_endpoints = tuple(str(it["node_id"]) for it in scored_eps)
        exploration = self.exploration
        inherited_hints: list[dict[str, Any]] = []
        if exploration is not None:
            exploration.record_goal(f"audit prioritized code targets of {project_id}", node_id=f"goal:{project_id}:code-audit")
            inherited_hints = [{"node_id": h.node_id, "title": h.title, "summary": h.summary, "attributes": dict(h.attributes)} for h in exploration.open_hints()]
            for it in scored_eps:
                for ht in it.get("audit_hints") or []:
                    hid = f"hint:{project_id}:code-audit:{it['node_id']}:{ht}"
                    if exploration.get_node(hid) is None:
                        node = exploration.record_hint(f"{ht} on endpoint {it['node_id']}", node_id=hid, attributes={"origin": "code-audit", "endpoint_node_id": str(it["node_id"]), "audit_hint": str(ht)})
                        exploration.record_anchor(node.node_id, str(it["node_id"]))
        before_sink_ids = {n.node_id for n in nodes if n.node_type == NodeType.CODE_SINK}
        existing_sinks_summary = [
            {"node_id": n.node_id, "file": n.attributes.get("file", ""), "line": n.attributes.get("line", 1), "vuln_type": n.attributes.get("vuln_type", ""), "detector": n.attributes.get("detector", "")}
            for n in sorted(nodes, key=lambda x: x.node_id) if n.node_type == NodeType.CODE_SINK and is_active_sink(n)
        ]
        agent_runs: dict[str, AgentRunResult] = {}
        batch_errors: dict[str, str] = {}
        skipped_batches: list[str] = []
        prior_batch_fps = {str(k): str(v) for k, v in (completed_batch_fingerprints or {}).items() if str(v)}
        prior_batch_fp_values = set(prior_batch_fps.values())
        llm_skipped, skip_reason = False, ""
        config_audit_requests = [h for h in inherited_hints if str((h.get("attributes") or {}).get("handoff_target") or "").strip().lower() == "code_audit"]
        targets = self._build_audit_targets(nodes=nodes, scored_endpoints=scored_eps, normalized_targets=normalized_targets, config_audit_requests=config_audit_requests, strict_target_scope=strict_target_scope)
        target_counts = {k: sum(1 for it in targets if it["kind"] == k) for k in AUDIT_TARGET_KINDS}
        if (hc := sum(1 for it in targets if it["kind"] == "config_handoff")) > 0:
            target_counts["config_handoff"] = hc
        audited_targets = tuple(str(it["target_id"]) for it in targets)

        if self.llm_client is None or not targets:
            llm_skipped, skip_reason = True, ("no llm client configured" if self.llm_client is None else "no audit targets")
        else:
            redactor, work_ledger = RegexRedactor(), SharedWorkLedger()
            audit_roots = normalize_roots(self.workspace_root, self.allowed_roots)
            workspace_map, recon_ctx = build_workspace_map(audit_roots, max_depth=2, max_entries=40), _build_recon_context_summary(store, project_id)
            concurrency = self._effective_batch_concurrency()
            batches = _partition_audit_batches(targets, batch_size=self.batch_size, max_batches=self.max_batches, group_by_resource=self.group_by_resource, concurrency=concurrency)
            indexed = []
            for b_idx, b_tgts in enumerate(batches, 1):
                bk = f"{project_id}:code-audit" if len(batches) == 1 else f"{project_id}:code-audit:batch-{b_idx}"
                h_ids = {str(t.get("target_id") or "") for t in b_tgts if t.get("kind") == "config_handoff" and t.get("target_id")}
                b_reqs = [r for r in config_audit_requests if str(r.get("node_id") or "") in h_ids] if len(batches) > 1 and h_ids else config_audit_requests
                bfp = _compute_audit_batch_fingerprint(audit_roots, b_tgts, b_reqs)
                if prior_batch_fps.get(bk) == bfp or bfp in prior_batch_fp_values:
                    skipped_batches.append(bk)
                    if on_progress is not None:
                        on_progress({"batch": bk, "skipped": True, "reason": "checkpoint_hit"})
                else:
                    indexed.append((b_idx, b_tgts, bk, bfp, b_reqs))

            def _run_one(item: tuple[int, list[dict[str, Any]], str, str, list[dict[str, Any]]]) -> tuple[str, AgentRunResult | None, str | None]:
                b_idx, b_tgts, b_key, b_fp, b_reqs = item
                b_sp = AgentScratchpad()
                b_tools = build_code_audit_tools(store=store, project_id=project_id, workspace_root=self.workspace_root, redactor=redactor, allowed_roots=self.allowed_roots, session=CodeAuditSessionState(), exploration=exploration, http_session=self.http_session, work_ledger=work_ledger, worker_id=b_key, scratchpad=b_sp)
                b_sinks = tuple(str(it["node_id"]) for it in b_tgts if it.get("kind") == "sink" and it.get("node_id"))
                fsm = ExplorationFSM(b_sp, config=CODE_AUDIT_FSM_CONFIG, has_pending_review_queue=lambda: any((n := store.get_node(sid, project_id=project_id)) is not None and n.review_status == ReviewStatus.UNREVIEWED and not is_suppressed(n) for sid in b_sinks))
                scoped_sinks, omitted_sinks = _filter_batch_existing_sinks(b_tgts, existing_sinks_summary)
                bt_files = [str(it.get("file")) for it in b_tgts if it.get("file")]
                peers = [{"batch_index": pi, "targets": [str(t.get("route_or_path") or t.get("file") or t.get("directory") or t.get("target_id")) for t in pt[:8]]} for pi, pt in enumerate(batches, 1) if pi != b_idx]
                ctx: dict[str, Any] = {
                    "project_id": project_id, "batch_index": b_idx, "total_batches": len(batches), "target_files": bt_files, "workspace_map": workspace_map,
                    "omitted_other_targets_count": max(0, len(normalized_targets) - len(bt_files)), "audit_targets": b_tgts,
                    "prioritized_endpoints": [it for it in b_tgts if it["kind"] == "endpoint"], "existing_sinks": scoped_sinks,
                    "omitted_existing_sinks_count": omitted_sinks, "config_recon_audit_requests": b_reqs, "inherited_hints": inherited_hints,
                    **({"recon_context_summary": recon_ctx} if recon_ctx else {}), **({"peer_batch_scopes": peers} if peers else {}),
                }
                prompt = "Audit this prioritized batch of targets. Read cited lines with read_code_context before write-back, record confirmed sinks via record_code_finding, and adjudicate static candidates via review_ast_finding:\n" + json.dumps(redactor.redact_mapping(ctx), ensure_ascii=False)
                sys_p = _CODE_AUDIT_SYSTEM_PROMPT + render_playbook_guidance(select_code_audit_playbooks(b_tgts, use_playbooks=self.use_playbooks))
                harness = AgentHarness(llm_client=self.llm_client, tools=b_tools, redactor=redactor, budget=self.budget, max_consecutive_tool_errors=8, scratchpad=b_sp, exploration_fsm=fsm)  # type: ignore[arg-type]
                try:
                    rr = harness.run(sys_p, prompt, raise_on_budget=False, on_step=(lambda p: on_progress({**p, "batch": b_key})) if on_progress is not None else None)
                    self._record_batch_exploration(exploration, b_key, rr)
                    em = redactor.redact_text(rr.termination_detail or rr.termination_reason.value) if rr.termination_reason not in (TerminationReason.COMPLETED, TerminationReason.FSM_CONVERGED) else None
                    if on_batch_complete is not None:
                        on_batch_complete(b_key, b_fp, rr, em)
                    return b_key, rr, em
                except Exception as exc:
                    et = redactor.redact_text(str(exc))
                    if on_batch_complete is not None:
                        on_batch_complete(b_key, b_fp, None, et)
                    return b_key, None, et

            if concurrency > 1 and len(indexed) > 1:
                with ThreadPoolExecutor(max_workers=min(len(indexed), concurrency)) as pool:
                    out_rows = list(pool.map(_run_one, indexed))
            else:
                out_rows = [_run_one(it) for it in indexed]
            for bk, rr, err in out_rows:
                if rr is not None:
                    agent_runs[bk] = rr
                if err is not None:
                    batch_errors[bk] = err

        final_sinks = [n for n in store.list_nodes(project_id=project_id) if n.node_type == NodeType.CODE_SINK]
        after_sink_ids = {n.node_id for n in final_sinks}
        discovered_sink_ids = tuple(sorted(after_sink_ids - before_sink_ids))
        if discovered_sink_ids:
            FindingCritic().review_nodes(store, project_id, discovered_sink_ids, workspace_root=self.workspace_root, allowed_roots=self.allowed_roots or None, llm_client=self.llm_client if is_live_network_llm_client(self.llm_client) else None)
            final_sinks = [n for n in store.list_nodes(project_id=project_id) if n.node_type == NodeType.CODE_SINK]
        if exploration is not None:
            self._record_sink_facts(exploration, store, project_id, discovered_sink_ids)
        suppressed_sink_count = sum(1 for n in final_sinks if is_suppressed(n))
        stale_sink_count = sum(1 for n in final_sinks if is_stale_snapshot(n))
        active_sink_count = sum(1 for n in final_sinks if is_active_sink(n))
        linked_call_edges = sum(1 for ep in matched_eps for e in store.outgoing(ep.node_id, project_id=project_id) if (e.relation.value if isinstance(e.relation, RelationType) else str(e.relation)) == RelationType.CALLS.value)

        return CodeAuditReport(
            project_id=project_id, audited_endpoints=audited_endpoints, discovered_sink_ids=discovered_sink_ids,
            total_sink_count=len(after_sink_ids), linked_call_edges=linked_call_edges, agent_runs=agent_runs,
            batch_errors=batch_errors, active_sink_count=active_sink_count, suppressed_sink_count=suppressed_sink_count,
            stale_sink_count=stale_sink_count, audited_targets=audited_targets, target_counts=target_counts,
            llm_skipped=llm_skipped, skip_reason=skip_reason, skipped_batches=tuple(skipped_batches),
        )

    def _record_batch_exploration(self, exploration: ExplorationGraph | None, batch_key: str, run_res: AgentRunResult) -> None:
        if exploration is None:
            return
        iid = f"intent:agent:{batch_key}"
        if exploration.get_node(iid) is None:
            exploration.record_intent(f"audit batch {batch_key}", node_id=iid, summary=run_res.final_answer[:400], attributes={"run_key": batch_key, "kind": "code_audit_batch"})
        for r in run_res.audit_log:
            exploration.record_trace(iid, f"{batch_key}:step-{r.step}", summary=f"{r.tool_name} on {batch_key}", tool_name=r.tool_name, detail=f"{r.args_summary} -> {r.result_summary}")

    def _record_sink_facts(self, exploration: ExplorationGraph, store: GraphStore, project_id: str, sink_ids: Sequence[str]) -> None:
        for sid in sink_ids:
            sn = store.get_node(sid, project_id=project_id)
            fid = f"fact:{project_id}:code-audit:{sid}"
            if sn is None or exploration.get_node(fid) is not None:
                continue
            fa = str(sn.attributes.get("file") or "")
            cf, cfp = self._asset_fingerprint(fa)
            fact = exploration.record_fact(
                f"audit confirmed sink {sid}", node_id=fid,
                attributes={"origin": "code-audit", "sink_node_id": sid, "vuln_type": str(sn.attributes.get("vuln_type") or ""), "file": fa, "line": int(sn.attributes.get("line") or 1), "asset_file": cf, "asset_content_fingerprint": cfp, "asset_fingerprint": asset_fingerprint(sid)},
            )
            exploration.record_anchor(fact.node_id, sid)

    def _asset_fingerprint(self, file_attr: str) -> tuple[str, str]:
        if not file_attr.strip():
            return "", ""
        return confined_file_fingerprint(code_tool_helpers.normalize_roots(self.workspace_root, self.allowed_roots), file_attr)

    def _build_audit_targets(
        self, *, nodes: Sequence[SecurityNode], scored_endpoints: Sequence[dict[str, Any]],
        normalized_targets: Sequence[str], config_audit_requests: Sequence[dict[str, Any]] = (),
        strict_target_scope: bool = False,
    ) -> list[dict[str, Any]]:
        targets: list[dict[str, Any]] = []
        ep_files = {str(it.get("file") or "") for it in scored_endpoints}
        covered: set[str] = set()
        roots = code_tool_helpers.normalize_roots(self.workspace_root, self.allowed_roots)
        for req in config_audit_requests:
            attrs: dict[str, Any] = req["attributes"] if isinstance(req.get("attributes"), dict) else {}
            prio, route = str(attrs.get("priority") or "high").strip().lower(), str(attrs.get("route_or_path") or "").strip()
            te: dict[str, Any] = {
                "kind": "config_handoff", "target_id": str(req.get("node_id") or f"config-handoff:{len(targets)}"),
                "target_area": str(attrs.get("target_area") or req.get("title") or ""), "reason": str(req.get("summary") or ""),
                "route_or_path": route, "priority": prio, "risk_score": _CONFIG_HANDOFF_RISK.get(prio, 75),
                **({"suspected_vuln_types": list(attrs["suspected_vuln_types"])} if attrs.get("suspected_vuln_types") else {}),
                **({"config_evidence_ref": str(attrs["config_evidence_ref"])} if attrs.get("config_evidence_ref") else {}),
                **({"asset_node_id": str(attrs["asset_node_id"])} if attrs.get("asset_node_id") else {}),
            }
            if route and not route.startswith("/"):
                try:
                    cand, mr = code_tool_helpers.resolve_confined_path(roots, route)
                    if cand.is_file():
                        te["file"] = rel = code_tool_helpers.display_path(cand, mr)
                        covered.add(rel)
                except AgentGuardrailError:
                    pass
            targets.append(te)
        for raw in normalized_targets:
            try:
                cand, mr = code_tool_helpers.resolve_confined_path(roots, raw)
            except AgentGuardrailError:
                continue
            if cand.is_file():
                rel = code_tool_helpers.display_path(cand, mr)
                covered.add(rel)
                targets.append({"kind": "changed_file", "target_id": f"file:{rel}", "file": rel, "risk_score": _CHANGED_FILE_RISK})
        for it in scored_endpoints:
            targets.append({"kind": "endpoint", "target_id": str(it["node_id"]), "risk_score": int(it["risk_score"]), **it})
            if (rel := self._canonical_rel(roots, str(it.get("file") or ""))):
                covered.add(rel)
        sink_dirs: set[str] = set()
        for n in sorted((x for x in nodes if x.node_type == NodeType.CODE_SINK and is_active_sink(x)), key=lambda x: x.node_id):
            if n.attributes.get("review_status"):
                continue
            fa = str(n.attributes.get("file") or "")
            if normalized_targets and not ((nf := _normalize_target(fa)) and any(nf == t or nf.endswith("/" + t) or t.endswith("/" + nf) for t in normalized_targets)):
                continue
            ln = int(n.attributes.get("line") or 1)
            risk = _SINK_BASE_RISK + (_SINK_HIGH_SEVERITY_BONUS if str(n.attributes.get("vuln_type") or "") in _HIGH_SEVERITY_VULN_TYPES else 0) + (_SINK_UNANCHORED_BONUS if fa not in ep_files else 0)
            targets.append({
                "kind": "sink", "target_id": n.node_id, "node_id": n.node_id, "name": n.name, "file": fa,
                "line": ln, "end_line": int(n.attributes.get("end_line") or ln), "vuln_type": str(n.attributes.get("vuln_type") or ""),
                "detector": str(n.attributes.get("detector") or ""), "ruleset": str(n.attributes.get("ruleset") or ""),
                "message": str(n.attributes.get("message") or "")[:400], "risk_score": risk,
            })
            if (rel := self._canonical_rel(roots, fa)):
                covered.add(rel)
                sink_dirs.add(_parent_rel(rel))
        if not strict_target_scope:
            targets.extend(self._build_high_risk_dir_targets(roots, sink_dirs, covered))
        return sorted(targets, key=lambda it: (-int(it["risk_score"]), str(it["target_id"])))

    def _build_high_risk_dir_targets(self, roots: Sequence[Path], sink_dir_rels: set[str], covered_rel: set[str]) -> list[dict[str, Any]]:
        if not sink_dir_rels:
            return []
        by_dir: dict[str, list[str]] = {}
        for _fp, rel in code_tool_helpers.iter_confined_files(roots):
            dr = _parent_rel(rel)
            if dr in sink_dir_rels and rel not in covered_rel:
                by_dir.setdefault(dr, []).append(rel)
        return [
            {"kind": "high_risk_dir", "target_id": f"dir:{dr}", "directory": dr, "uninstrumented_files": uc, "risk_score": _HIGH_RISK_DIR_BASE + _HIGH_RISK_DIR_PER_FILE * min(len(uc), _HIGH_RISK_DIR_FILE_CAP)}
            for dr in sorted(by_dir) if (uc := sorted(by_dir[dr])[:_MAX_DIR_FILES])
        ][:_MAX_DIR_TARGETS]

    @staticmethod
    def _canonical_rel(roots: Sequence[Path], file_attr: str) -> str:
        if not file_attr.strip():
            return ""
        try:
            cand, mr = code_tool_helpers.resolve_confined_path(roots, file_attr)
        except AgentGuardrailError:
            return ""
        return code_tool_helpers.display_path(cand, mr) if cand.is_file() else ""

    @staticmethod
    def _is_blocking_edr_policy(pol: SecurityNode) -> bool:
        return is_blocking_edr_policy(pol)

    @staticmethod
    def _build_endpoint_context(store: GraphStore, project_id: str, ep: SecurityNode) -> dict[str, Any]:
        auth_guards: list[str] = []
        known_sinks: list[str] = []
        for e in store.outgoing(ep.node_id, project_id=project_id):
            rel = e.relation.value if isinstance(e.relation, RelationType) else str(e.relation)
            (auth_guards if rel == RelationType.GUARDED_BY_AUTH.value else known_sinks if rel == RelationType.CALLS.value else []).append(e.target_id)
        ext = any(
            (n := store.get_node(nid, project_id=project_id)) is not None and n.node_type in (NodeType.NETWORK_ENTRY, NodeType.INGRESS_ROUTE)
            for p in store.find_backward_paths(ep.node_id, project_id=project_id, max_depth=6, min_confidence=0.75) for nid in p
        )
        blast = store.find_blast_radius(ep.node_id, project_id=project_id, max_depth=8, min_confidence=0.75)
        reaches_cj = any(n.node_type == NodeType.CROWN_JEWEL for n in blast)
        iam_roles = [n.node_id for n in blast if n.node_type == NodeType.IAM_ROLE]
        edr_agents, edr_pols = [n for n in blast if n.node_type == NodeType.EDR_AGENT], [n for n in blast if n.node_type == NodeType.EDR_POLICY]
        edr_silent = (any(n.node_type in (NodeType.HOST, NodeType.CONTAINER) for n in blast) or bool(edr_agents) or bool(edr_pols)) and evaluate_edr_posture(store, project_id, edr_agents, fallback_policies=edr_pols, min_confidence=0.75).enforcement_mode != "block"
        rp = str(ep.attributes.get("path") or ep.name or "")
        obj_id = bool(_OBJECT_ID_PATH_RE.search(rp) or (isinstance(ep.attributes.get("path_params"), (list, tuple)) and bool(ep.attributes.get("path_params"))))
        hints = [("check_object_ownership_idor" if auth_guards else "check_missing_auth_and_idor")] if obj_id else []
        score = (40 if ext else 0) + (35 if reaches_cj else 15 if iam_roles else 0) + (20 if edr_silent else 0) + (25 if not auth_guards else 0) + (10 if not known_sinks else 0) + (15 if obj_id else 0)
        return {
            "node_id": ep.node_id, "name": ep.name, "file": ep.attributes.get("file", ""),
            "line": ep.attributes.get("line", 1), "end_line": ep.attributes.get("end_line", ep.attributes.get("line", 1)),
            "service": ep.attributes.get("service", ""), "has_auth_guard": bool(auth_guards), "auth_guards": sorted(auth_guards),
            "known_sink_ids": sorted(known_sinks), "external_exposure": ext, "reaches_crown_jewel": reaches_cj,
            "edr_silent": edr_silent, "object_id_candidate": obj_id, "audit_hints": hints, "risk_score": score,
        }

    def anchor_runtime_observations(
        self, store: GraphStore, project_id: str, workspace_root: str | Path, *, allowed_roots: Sequence[str | Path] | None = None, max_observations: int = 5,
    ) -> dict[str, Any]:
        pending = sorted(
            (n for n in store.list_nodes(project_id) if n.node_type == NodeType.RUNTIME_OBSERVATION and str(n.attributes.get("evidence_grade") or EvidenceGrade.OBSERVED.value) == EvidenceGrade.OBSERVED.value and not bool(n.attributes.get("suppressed"))),
            key=lambda n: n.node_id,
        )[: max(0, max_observations)]
        if not pending or self.llm_client is None:
            return {"processed": 0, "anchored": 0, "refuted": 0, "remaining_observed": len(pending), "llm_skipped": True}
        redactor = RegexRedactor()
        harness = AgentHarness(llm_client=self.llm_client, tools=build_code_audit_tools(store, project_id, workspace_root, redactor=redactor, allowed_roots=allowed_roots), budget=self.budget, redactor=redactor)
        anchored = refuted = 0
        for obs in pending:
            prompt = json.dumps({
                "task": "code_anchor", "observation_id": obs.node_id, "title": obs.name,
                "vuln_type": obs.attributes.get("vuln_type", ""), "entry_point": obs.attributes.get("entry_point", ""),
                "method": obs.attributes.get("method", ""), "summary": obs.attributes.get("summary", ""),
                "hint_file": obs.attributes.get("hint_file", ""), "hint_line": obs.attributes.get("hint_line", 0),
                "instruction": "Read source code with read_code_context, then call anchor_runtime_observation or refute_runtime_observation.",
            }, ensure_ascii=False)
            harness.run(system_prompt="You are a blue-team code auditor anchoring runtime observations to verified source lines.", user_prompt=prompt)
            ref = store.get_node(obs.node_id, project_id=project_id)
            grade = str(ref.attributes.get("evidence_grade") or EvidenceGrade.OBSERVED.value) if ref is not None else EvidenceGrade.OBSERVED.value
            anchored += int(grade == EvidenceGrade.CODE_ANCHORED.value)
            refuted += int(grade == EvidenceGrade.REFUTED.value)
        remaining = sum(1 for n in store.list_nodes(project_id) if n.node_type == NodeType.RUNTIME_OBSERVATION and str(n.attributes.get("evidence_grade") or EvidenceGrade.OBSERVED.value) == EvidenceGrade.OBSERVED.value and not bool(n.attributes.get("suppressed")))
        return {"processed": len(pending), "anchored": anchored, "refuted": refuted, "remaining_observed": remaining, "llm_skipped": False}


__all__ = ["CodeAuditAgent", "CodeAuditReport", "resolve_workspace_code_roots"]
