"""Pure targeting, batching, fingerprinting, and context helpers for ``CodeAuditAgent``."""

from __future__ import annotations

import hashlib
import json
import math
import re
from collections.abc import Mapping, Sequence
from dataclasses import replace
from pathlib import Path, PurePosixPath
from typing import Any

from wallfacer.agentcore import AgentBudget
from wallfacer.agentcore import code_tools as code_tool_helpers
from wallfacer.agentcore.exploration_fsm import CODE_AUDIT_FSM_CONFIG, ExplorationFSMConfig
from wallfacer.deduction.code_audit_prompts import CODE_AUDIT_STATIC_PREFIX
from wallfacer.deduction.policies import evaluate_edr_posture
from wallfacer.graph import GraphStore
from wallfacer.graph.attributes import is_active_sink, is_stale_snapshot, is_suppressed
from wallfacer.guardrails import AgentGuardrailError, confined_file_fingerprint
from wallfacer.models import (
    ControlLayer,
    NodeType,
    RelationType,
    SecurityNode,
    VulnType,
    WorkspaceConfig,
)

AUDIT_TARGET_KINDS: tuple[str, ...] = ("changed_file", "endpoint", "sink", "high_risk_dir")
"""Entry kinds that may open an LLM audit batch, in documentation order."""

_HIGH_SEVERITY_VULN_TYPES: frozenset[str] = frozenset(
    {
        VulnType.SQLI.value,
        VulnType.CMD_INJECTION.value,
        VulnType.CODE_EXEC.value,
        VulnType.SSTI.value,
        VulnType.PATH_TRAVERSAL.value,
        VulnType.SSRF.value,
        VulnType.DESERIALIZATION.value,
        VulnType.XXE.value,
        VulnType.IDOR.value,
        VulnType.AUTH_BYPASS.value,
    }
)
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

_CODE_AUDIT_SYSTEM_PROMPT = CODE_AUDIT_STATIC_PREFIX

_DOMAIN_BOILERPLATE_SEGMENTS = frozenset(
    {
        "src",
        "main",
        "java",
        "kotlin",
        "resources",
        "app",
        "pkg",
        "internal",
        "lib",
        "com",
        "org",
        "io",
        "net",
    }
)


def _normalize_target(path_str: str) -> str:
    return path_str.strip().removeprefix("./").replace("\\", "/")


def _parent_rel(rel: str) -> str:
    """Return the canonical parent directory coordinate of a canonical file path."""
    return PurePosixPath(rel).parent.as_posix()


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


def _target_complexity_weight(target: Mapping[str, Any]) -> int:
    """Estimate relative audit cost of one target for balanced sharding and budget scaling."""
    kind = str(target.get("kind") or "")
    if kind == "high_risk_dir":
        files = target.get("uninstrumented_files")
        extra = len(files) if isinstance(files, (list, tuple)) else 0
        return 3 + min(extra, 5)
    if kind == "config_handoff":
        return 3
    if kind == "endpoint":
        return 3 if int(target.get("risk_score") or 0) >= 70 else 2
    if kind == "changed_file":
        return 2
    return 1


def compute_batch_budget(
    base_budget: AgentBudget,
    batch_targets: Sequence[Mapping[str, Any]],
) -> AgentBudget:
    """Mildly scale ``max_steps`` by batch complexity while honoring ``base_budget`` ceiling."""
    if not batch_targets:
        return base_budget
    complexity = sum(_target_complexity_weight(t) for t in batch_targets)
    floor = min(base_budget.max_steps, 40)
    scaled = min(base_budget.max_steps, max(floor, 24 + complexity * 4))
    if scaled == base_budget.max_steps:
        return base_budget
    return replace(base_budget, max_steps=scaled)


def compute_batch_fsm_config(
    batch_targets: Sequence[Mapping[str, Any]],
) -> ExplorationFSMConfig:
    """Mildly scale FSM idle wind-down tolerance by batch complexity within ``[18, 32]``."""
    complexity = sum(_target_complexity_weight(t) for t in batch_targets)
    idle_steps = min(32, max(18, 16 + complexity // 2))
    return replace(CODE_AUDIT_FSM_CONFIG, wind_down_idle_steps=idle_steps)


def _audit_domain_key(target: Mapping[str, Any]) -> str:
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
            meaningful = [p for p in parts if p.lower() not in _DOMAIN_BOILERPLATE_SEGMENTS]
            if len(meaningful) >= 2:
                return f"mod:{'/'.join(meaningful[-2:]).lower()}"
            if meaningful:
                return f"mod:{meaningful[0].lower()}"
            if len(parts) >= 2:
                return f"mod:{'/'.join(parts[:2]).lower()}"
            if parts:
                return f"mod:{parts[0].lower()}"
    return _resource_group_key(dict(target))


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

            # Split oversized domain clusters so one cluster never collapses into batch-1.
            max_cluster_len = max(2, math.ceil(len(targets) / desired_batches))
            split_clusters: list[list[dict[str, Any]]] = []
            for grp in grouped_domains.values():
                if len(grp) <= max_cluster_len:
                    split_clusters.append(grp)
                    continue
                by_file: dict[str, list[dict[str, Any]]] = {}
                for item in grp:
                    fkey = str(item.get("file") or item.get("directory") or item.get("target_id") or "")
                    by_file.setdefault(fkey, []).append(item)
                if len(by_file) > 1:
                    for sub in by_file.values():
                        if len(sub) <= max_cluster_len:
                            split_clusters.append(sub)
                        else:
                            for i in range(0, len(sub), max_cluster_len):
                                split_clusters.append(sub[i : i + max_cluster_len])
                else:
                    for i in range(0, len(grp), max_cluster_len):
                        split_clusters.append(grp[i : i + max_cluster_len])

            # Greedy load-balancing by complexity weight (tie-broken by item count).
            clusters = sorted(
                split_clusters,
                key=lambda grp: (
                    -sum(_target_complexity_weight(x) for x in grp),
                    -len(grp),
                    -max(int(x.get("risk_score") or 0) for x in grp),
                ),
            )
            buckets: list[list[dict[str, Any]]] = [[] for _ in range(desired_batches)]
            bucket_weights = [0] * desired_batches
            for cluster in clusters:
                best_idx = min(
                    range(desired_batches),
                    key=lambda idx: (bucket_weights[idx], len(buckets[idx]), idx),
                )
                buckets[best_idx].extend(cluster)
                bucket_weights[best_idx] += sum(_target_complexity_weight(x) for x in cluster)
            non_empty = [b for b in buckets if b]
            # If all targets still collapsed into one bucket, fall back to round-robin striping.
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


def _build_high_risk_dir_targets(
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


def _build_audit_targets(
    workspace_root: Path,
    allowed_roots: Sequence[str | Path],
    *,
    nodes: Sequence[SecurityNode],
    scored_endpoints: Sequence[dict[str, Any]],
    normalized_targets: Sequence[str],
    config_audit_requests: Sequence[dict[str, Any]] = (),
    strict_target_scope: bool = False,
) -> list[dict[str, Any]]:
    """Build the prioritized audit entries from every supported entry kind."""
    targets: list[dict[str, Any]] = []
    endpoint_files = {str(item.get("file") or "") for item in scored_endpoints}
    covered_rel: set[str] = set()

    roots = code_tool_helpers.normalize_roots(workspace_root, allowed_roots)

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
            rel = _canonical_rel(roots, file_attr)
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
        rel = _canonical_rel(roots, file_attr)
        if rel:
            covered_rel.add(rel)
            sink_dir_rels.add(_parent_rel(rel))

    if not strict_target_scope:
        targets.extend(_build_high_risk_dir_targets(roots, sink_dir_rels, covered_rel))
    return sorted(
        targets,
        key=lambda item: (-int(item["risk_score"]), str(item["target_id"])),
    )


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


__all__ = [
    "AUDIT_TARGET_KINDS",
    "_CODE_AUDIT_SYSTEM_PROMPT",
    "_audit_domain_key",
    "_build_audit_targets",
    "_build_endpoint_context",
    "_build_high_risk_dir_targets",
    "_build_recon_context_summary",
    "_canonical_rel",
    "_compute_audit_batch_fingerprint",
    "_filter_batch_existing_sinks",
    "_is_non_audit_source_path",
    "_normalize_target",
    "_parent_rel",
    "_partition_audit_batches",
    "_resource_group_key",
    "_target_complexity_weight",
    "compute_batch_budget",
    "compute_batch_fsm_config",
    "resolve_workspace_code_roots",
]
