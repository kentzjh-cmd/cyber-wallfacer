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
"""Entry kinds that may open an LLM audit batch, in documentation order."""
_HIGH_SEVERITY_VULN_TYPES: frozenset[str] = frozenset({
    VulnType.SQLI.value, VulnType.CMD_INJECTION.value, VulnType.CODE_EXEC.value, VulnType.SSTI.value, VulnType.PATH_TRAVERSAL.value,
    VulnType.SSRF.value, VulnType.DESERIALIZATION.value, VulnType.XXE.value, VulnType.IDOR.value, VulnType.AUTH_BYPASS.value,
})
_OBJECT_ID_PATH_RE = re.compile(
    r"(?:/(?::[A-Za-z_][A-Za-z0-9_]*|\{[A-Za-z_][A-Za-z0-9_]*\}|<[^>]+>))"
)

_CONFIG_HANDOFF_RISK: dict[str, int] = {"high": 85, "medium": 70, "low": 55}
_CHANGED_FILE_RISK = 70
_SINK_BASE_RISK = 55
_SINK_HIGH_SEVERITY_BONUS = 15
_SINK_UNANCHORED_BONUS = 10
_HIGH_RISK_DIR_BASE = 40
_HIGH_RISK_DIR_PER_FILE = 5
_HIGH_RISK_DIR_FILE_CAP = 6
_MAX_DIR_TARGETS = 5
_MAX_DIR_FILES = 10
_MAX_BATCH_EXISTING_SINKS = 15

_NON_AUDIT_SOURCE_RE = re.compile(
    r"(?:^|/)(?:test_[^/]+\.py|[^/]+_test\.go|[^/]+Test\.java|"
    r"[^/]+\.(?:test|spec)\.[jt]sx?|"
    r"[^/]+\.pb(?:\.gw)?\.go|[^/]+_gen\.go|[^/]+\.generated\.[^/]+)$",
    re.IGNORECASE,
)


def _is_non_audit_source_path(path_str: str) -> bool:
    return bool(_NON_AUDIT_SOURCE_RE.search(_normalize_target(path_str)))


def _filter_batch_existing_sinks(
    batch_targets: Sequence[dict[str, Any]],
    existing_sinks: Sequence[dict[str, Any]],
    *,
    limit: int = _MAX_BATCH_EXISTING_SINKS,
) -> tuple[list[dict[str, Any]], int]:
    """Scope existing_sinks in a batch prompt to files/dirs relevant to batch_targets."""
    if len(existing_sinks) <= limit:
        return list(existing_sinks), 0
    target_files: set[str] = set()
    target_dirs: set[str] = set()
    target_sink_ids: set[str] = set()
    for item in batch_targets:
        if item.get("kind") == "sink" and item.get("node_id"):
            target_sink_ids.add(str(item["node_id"]))
        for key in ("file", "directory"):
            val = str(item.get(key) or "").strip()
            if val:
                norm = _normalize_target(val)
                if key == "file":
                    target_files.add(norm)
                    target_dirs.add(_parent_rel(norm))
                else:
                    target_dirs.add(norm)
        for uf in item.get("uninstrumented_files") or ():
            norm = _normalize_target(str(uf))
            target_files.add(norm)
            target_dirs.add(_parent_rel(norm))

    same_file: list[dict[str, Any]] = []
    same_dir: list[dict[str, Any]] = []
    for sink in existing_sinks:
        sid = str(sink.get("node_id") or "")
        sfile = _normalize_target(str(sink.get("file") or ""))
        if sid in target_sink_ids or (sfile and sfile in target_files):
            same_file.append(sink)
        elif sfile and _parent_rel(sfile) in target_dirs:
            same_dir.append(sink)

    scoped = (same_file + same_dir)[:limit]
    omitted = max(0, len(existing_sinks) - len(scoped))
    return scoped, omitted

_CODE_AUDIT_SYSTEM_PROMPT = (
    "You are Cyber Wallfacer's blue-team white-box source-code auditor. "
    "Use list_workspace_files, get_file_outline, search_code, find_callers, and read_code_context "
    "to trace prioritized entrypoints across functions and files into dangerous sinks "
    "(SQLi, SSRF, CMD_INJECTION, PATH_TRAVERSAL, CODE_EXEC, SSTI, IDOR, AUTH_BYPASS). "
    "Symmetry-violation audit (domain-agnostic): first infer this project's own security "
    "conventions (auth middleware, ownership/tenant checks, state-transition guards), then "
    "compare sibling entrypoints touching the same shared resource or state (web, API, batch, "
    "export, legacy/proxy bypass routes) to find exceptions that omit or short-circuit those "
    "guards (record as IDOR or AUTH_BYPASS, and include an actionable exploit_hypothesis with "
    "auth barrier and next-hop vector so Stage 3 can prioritize lowest-resistance chains). "
    "Write-back contract: read_code_context is the ONLY way to unlock a write. A search_code hit "
    "does NOT count as having read those lines. Before record_code_finding or "
    "review_ast_finding you MUST read the exact lines you are about to cite, and pass "
    "evidence_refs as 'path:start-end' entries covering that range; refs that were not read, do "
    "not exist, or fall outside the file are rejected. "
    "INCREMENTAL CHECKPOINTING: Call record_code_finding as soon as you confirm a concrete "
    "vulnerability with read source evidence—do not accumulate 30+ read steps before recording "
    "your first finding. Persisted findings act as durable memory even if earlier tool outputs "
    "are compacted. Use record_code_finding for new sinks "
    "(verified file_path, line range, optional call_chain and exploit_hypothesis) and "
    "review_ast_finding to confirm or suppress noisy static AST/SARIF candidates. If a target "
    "cannot be verified from source you actually read, report it in your final answer instead of "
    "writing a finding. "
    "PLAN PROTOCOL: Before reading files, call update_plan to declare active_id + intent_type. "
    "Mark confirmed/dead_end only with a non-empty evidence_ref. Every 6-8 read steps, persist "
    "confirmed findings via record_* instead of batching all writes at the end."
)


def _normalize_target(path_str: str) -> str:
    return path_str.strip().removeprefix("./").replace("\\", "/")


def _parent_rel(rel: str) -> str:
    """Return the canonical parent directory coordinate of a canonical file path."""
    return PurePosixPath(rel).parent.as_posix()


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
    stale_sink_count: int = 0
    audited_targets: tuple[str, ...] = ()
    target_counts: dict[str, int] = field(default_factory=dict)
    llm_skipped: bool = False
    skip_reason: str = ""
    skipped_batches: tuple[str, ...] = ()


def _compute_audit_batch_fingerprint(
    roots: tuple[Path, ...],
    batch_targets: Sequence[dict[str, Any]],
    config_requests: Sequence[dict[str, Any]],
) -> str:
    """Compute a deterministic content-aware fingerprint for one code-audit batch."""
    target_rows: list[tuple[str, str, str, str]] = []
    for item in batch_targets:
        tid = str(item.get("target_id") or item.get("node_id") or "")
        kind = str(item.get("kind") or "")
        file_attr = str(item.get("file") or item.get("path_hint") or "")
        canonical, content_fp = ("", "")
        if file_attr.strip():
            canonical, content_fp = confined_file_fingerprint(roots, file_attr)
        target_rows.append((tid, kind, canonical or file_attr, content_fp))
    target_rows.sort()
    req_rows = sorted(
        (
            str(req.get("node_id") or ""),
            str(req.get("title") or ""),
            str(req.get("summary") or "")[:200],
        )
        for req in config_requests
    )
    payload = json.dumps(
        {"targets": target_rows, "config_requests": req_rows},
        sort_keys=True,
        ensure_ascii=False,
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()[:24]


def _resource_group_key(target: dict[str, Any]) -> str:
    """Group related workflow targets by shared state/resource key, API segment, or source file."""
    for shared_key in ("shared_state", "resource_key", "model"):
        shared_val = str(target.get(shared_key) or "").strip().lower()
        if shared_val:
            return f"state:{shared_val}"
    raw_path = str(target.get("path") or "").strip()
    if raw_path.startswith("/"):
        segments = [
            seg
            for seg in raw_path.split("/")
            if seg and not seg.startswith("{") and seg.lower() not in {"api", "v1", "v2"}
        ]
        if segments:
            return f"resource:{segments[0].lower()}"
    raw_file = str(target.get("file") or "").strip()
    if raw_file:
        return f"file:{raw_file}"
    return f"other:{target.get('kind', 'unknown')}"


def _audit_domain_key(target: dict[str, Any]) -> str:
    """Group audit targets by business/module domain so parallel batches stay disjoint."""
    kind = str(target.get("kind") or "")
    if kind == "config_handoff":
        route = str(target.get("route_or_path") or "").strip().strip("/")
        if route:
            parts = [p for p in route.split("/") if p and not p.startswith((":", "{", "<"))]
            if parts:
                return f"handoff:{'/'.join(parts[:2]).lower()}"
        area = str(target.get("target_area") or "").strip().lower()
        tokens = [tok for tok in re.split(r"[^a-z0-9]+", area) if len(tok) >= 3]
        if tokens:
            return f"handoff:{tokens[0]}"
        return f"handoff:{target.get('target_id', '')}"
    for key in ("directory", "file"):
        raw = str(target.get(key) or "").strip()
        if raw:
            norm = _normalize_target(raw)
            parts = [p for p in norm.split("/") if p]
            if len(parts) >= 2:
                return f"mod:{'/'.join(parts[:2]).lower()}"
            if parts:
                return f"mod:{parts[0].lower()}"
    return _resource_group_key(target)


def _partition_audit_batches(
    targets: list[dict[str, Any]],
    *,
    batch_size: int | None,
    max_batches: int,
    group_by_resource: bool,
    concurrency: int = 1,
) -> list[list[dict[str, Any]]]:
    if not targets:
        return []
    if batch_size is None:
        # When live concurrency is enabled and there are enough targets (e.g. PHP/non-AST
        # projects driven by config_handoff + high_risk_dir), shard across disjoint business
        # domains so workers run concurrently with focused context windows.
        if concurrency > 1 and len(targets) >= 4:
            desired_batches = min(concurrency, max_batches, max(2, (len(targets) + 1) // 2))
            grouped_domains: dict[str, list[dict[str, Any]]] = {}
            for target in targets:
                grouped_domains.setdefault(_audit_domain_key(target), []).append(target)
            # Greedy load-balancing of domain clusters across worker buckets.
            clusters = sorted(
                grouped_domains.values(),
                key=lambda grp: (-len(grp), -max(int(x.get("risk_score") or 0) for x in grp)),
            )
            buckets: list[list[dict[str, Any]]] = [[] for _ in range(desired_batches)]
            for cluster in clusters:
                target_bucket = min(buckets, key=len)
                target_bucket.extend(cluster)
            non_empty = [b for b in buckets if b]
            # If all targets shared one coarse domain key, fall back to round-robin striping.
            if len(non_empty) == 1 and len(targets) >= 4:
                striped: list[list[dict[str, Any]]] = [[] for _ in range(desired_batches)]
                for idx, item in enumerate(targets):
                    striped[idx % desired_batches].append(item)
                return [b for b in striped if b]
            return non_empty
        # Adaptive single-session mode: let the model plan ordering and cross-file hops.
        return [targets]
    if not group_by_resource:
        return [
            targets[idx : idx + batch_size]
            for idx in range(0, len(targets), batch_size)
        ][:max_batches]
    grouped: dict[str, list[dict[str, Any]]] = {}
    for target in targets:
        grouped.setdefault(_resource_group_key(target), []).append(target)
    batches: list[list[dict[str, Any]]] = []
    for items in grouped.values():
        for idx in range(0, len(items), batch_size):
            batches.append(items[idx : idx + batch_size])
            if len(batches) >= max_batches:
                return batches
    return batches


def _build_recon_context_summary(
    store: GraphStore,
    project_id: str,
    *,
    limit: int = 15,
) -> list[dict[str, Any]]:
    """Summarize ConfigReconAgent findings from GraphStore so CodeAuditAgent skips redundant recon."""
    summary: list[dict[str, Any]] = []
    for node in sorted(store.list_nodes(project_id=project_id), key=lambda n: n.node_id):
        if node.layer == ControlLayer.CODE or is_stale_snapshot(node) or is_suppressed(node):
            continue
        detector = str(node.attributes.get("detector") or "")
        if detector != "config-recon-agent" and not node.attributes.get("agent_reviewed"):
            continue
        item: dict[str, Any] = {
            "node_id": node.node_id,
            "node_type": node.node_type.value,
            "layer": node.layer.value,
            "name": node.name,
        }
        if node.attributes.get("file"):
            item["file"] = str(node.attributes["file"])
            if node.attributes.get("line"):
                item["line"] = int(node.attributes["line"])
        if node.attributes.get("path") or node.attributes.get("path_prefix"):
            item["path"] = str(
                node.attributes.get("path") or node.attributes.get("path_prefix") or ""
            )
        if node.attributes.get("summary"):
            item["summary"] = str(node.attributes["summary"])[:240]
        summary.append(item)
        if len(summary) >= limit:
            break
    return summary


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
        """Build the prioritized audit entries from every supported entry kind.

        Endpoints are no longer the only way into an audit: explicit changed files,
        ConfigReconAgent code-audit handoff requests, unadjudicated static sinks, and
        high-risk directories that still contain uninstrumented code all produce targets.
        An empty result means there is genuinely nothing to audit and no LLM request may
        be issued.
        """
        targets: list[dict[str, Any]] = []
        endpoint_files = {str(item.get("file") or "") for item in scored_endpoints}
        covered_rel: set[str] = set()

        roots = code_tool_helpers.normalize_roots(self.workspace_root, self.allowed_roots)

        for req in config_audit_requests:
            raw_attrs = req.get("attributes")
            attrs: dict[str, Any] = raw_attrs if isinstance(raw_attrs, dict) else {}
            prio = str(attrs.get("priority") or "high").strip().lower()
            route_or_path = str(attrs.get("route_or_path") or "").strip()
            target_entry: dict[str, Any] = {
                "kind": "config_handoff",
                "target_id": str(req.get("node_id") or f"config-handoff:{len(targets)}"),
                "target_area": str(attrs.get("target_area") or req.get("title") or ""),
                "reason": str(req.get("summary") or ""),
                "route_or_path": route_or_path,
                "priority": prio,
                "risk_score": _CONFIG_HANDOFF_RISK.get(prio, 75),
            }
            if attrs.get("suspected_vuln_types"):
                target_entry["suspected_vuln_types"] = list(attrs["suspected_vuln_types"])
            if attrs.get("config_evidence_ref"):
                target_entry["config_evidence_ref"] = str(attrs["config_evidence_ref"])
            if attrs.get("asset_node_id"):
                target_entry["asset_node_id"] = str(attrs["asset_node_id"])
            if route_or_path and not route_or_path.startswith("/"):
                try:
                    candidate, matched_root = code_tool_helpers.resolve_confined_path(
                        roots, route_or_path
                    )
                    if candidate.is_file():
                        rel = code_tool_helpers.display_path(candidate, matched_root)
                        target_entry["file"] = rel
                        covered_rel.add(rel)
                except AgentGuardrailError:
                    pass
            targets.append(target_entry)

        for raw in normalized_targets:
            try:
                candidate, matched_root = code_tool_helpers.resolve_confined_path(roots, raw)
            except AgentGuardrailError:
                continue
            if not candidate.is_file():
                continue
            rel = code_tool_helpers.display_path(candidate, matched_root)
            covered_rel.add(rel)
            targets.append(
                {
                    "kind": "changed_file",
                    "target_id": f"file:{rel}",
                    "file": rel,
                    "risk_score": _CHANGED_FILE_RISK,
                }
            )

        for item in scored_endpoints:
            targets.append(
                {
                    "kind": "endpoint",
                    "target_id": str(item["node_id"]),
                    "risk_score": int(item["risk_score"]),
                    **item,
                }
            )
            file_attr = str(item.get("file") or "")
            if file_attr:
                rel = self._canonical_rel(roots, file_attr)
                if rel:
                    covered_rel.add(rel)

        active_sinks = sorted(
            (n for n in nodes if n.node_type == NodeType.CODE_SINK and is_active_sink(n)),
            key=lambda n: n.node_id,
        )
        sink_dir_rels: set[str] = set()
        for node in active_sinks:
            if node.attributes.get("review_status"):
                # Already adjudicated by a previous review layer; re-auditing burns tokens.
                continue
            file_attr = str(node.attributes.get("file") or "")
            if normalized_targets:
                norm_sink_file = _normalize_target(file_attr)
                if not norm_sink_file or not any(
                    norm_sink_file == t
                    or norm_sink_file.endswith("/" + t)
                    or t.endswith("/" + norm_sink_file)
                    for t in normalized_targets
                ):
                    continue
            line = int(node.attributes.get("line") or 1)
            risk = _SINK_BASE_RISK
            if str(node.attributes.get("vuln_type") or "") in _HIGH_SEVERITY_VULN_TYPES:
                risk += _SINK_HIGH_SEVERITY_BONUS
            if file_attr not in endpoint_files:
                risk += _SINK_UNANCHORED_BONUS
            targets.append(
                {
                    "kind": "sink",
                    "target_id": node.node_id,
                    "node_id": node.node_id,
                    "name": node.name,
                    "file": file_attr,
                    "line": line,
                    "end_line": int(node.attributes.get("end_line") or line),
                    "vuln_type": str(node.attributes.get("vuln_type") or ""),
                    "detector": str(node.attributes.get("detector") or ""),
                    "ruleset": str(node.attributes.get("ruleset") or ""),
                    "message": str(node.attributes.get("message") or "")[:400],
                    "risk_score": risk,
                }
            )
            rel = self._canonical_rel(roots, file_attr)
            if rel:
                covered_rel.add(rel)
                sink_dir_rels.add(_parent_rel(rel))

        if not strict_target_scope:
            targets.extend(self._build_high_risk_dir_targets(roots, sink_dir_rels, covered_rel))
        return sorted(
            targets,
            key=lambda item: (-int(item["risk_score"]), str(item["target_id"])),
        )

    def _build_high_risk_dir_targets(
        self,
        roots: Sequence[Path],
        sink_dir_rels: set[str],
        covered_rel: set[str],
    ) -> list[dict[str, Any]]:
        """Emit directory entries for sink-bearing dirs that still hold uninstrumented code."""
        if not sink_dir_rels:
            return []

        files_by_dir: dict[str, list[str]] = {}
        for _fpath, rel in code_tool_helpers.iter_confined_files(roots):
            dir_rel = _parent_rel(rel)
            if dir_rel not in sink_dir_rels or rel in covered_rel:
                continue
            files_by_dir.setdefault(dir_rel, []).append(rel)

        dir_targets: list[dict[str, Any]] = []
        for dir_rel in sorted(files_by_dir):
            uncovered = sorted(files_by_dir[dir_rel])[:_MAX_DIR_FILES]
            if not uncovered:
                continue
            dir_targets.append(
                {
                    "kind": "high_risk_dir",
                    "target_id": f"dir:{dir_rel}",
                    "directory": dir_rel,
                    "uninstrumented_files": uncovered,
                    "risk_score": _HIGH_RISK_DIR_BASE
                    + _HIGH_RISK_DIR_PER_FILE * min(len(uncovered), _HIGH_RISK_DIR_FILE_CAP),
                }
            )
        return dir_targets[:_MAX_DIR_TARGETS]

    @staticmethod
    def _canonical_rel(roots: Sequence[Path], file_attr: str) -> str:
        """Return the canonical ``{repo_id}/{rel_path}`` coordinate of ``file_attr``."""
        if not file_attr.strip():
            return ""
        try:
            candidate, matched_root = code_tool_helpers.resolve_confined_path(roots, file_attr)
        except AgentGuardrailError:
            return ""
        if not candidate.is_file():
            return ""
        return code_tool_helpers.display_path(candidate, matched_root)

    @staticmethod
    def _is_blocking_edr_policy(pol: SecurityNode) -> bool:
        return is_blocking_edr_policy(pol)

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

        edr_posture = evaluate_edr_posture(
            store,
            project_id,
            edr_agents,
            fallback_policies=edr_policies,
            min_confidence=0.75,
        )
        has_blocking_edr = edr_posture.enforcement_mode == "block"

        edr_silent = (has_runtime or bool(edr_agents) or bool(edr_policies)) and not has_blocking_edr

        route_path = str(ep.attributes.get("path") or ep.name or "")
        path_params = ep.attributes.get("path_params")
        object_id_candidate = bool(
            _OBJECT_ID_PATH_RE.search(route_path)
            or (isinstance(path_params, (list, tuple)) and bool(path_params))
        )
        audit_hints: list[str] = []
        if object_id_candidate:
            audit_hints.append(
                "check_object_ownership_idor" if auth_guards else "check_missing_auth_and_idor"
            )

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
        if object_id_candidate:
            risk_score += 15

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
            "object_id_candidate": object_id_candidate,
            "audit_hints": audit_hints,
            "risk_score": risk_score,
        }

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
