"""Pure domain, batching, targeting, and edge-diff helpers for ``ConfigReconAgent``."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from wallfacer.graph import GraphStore
from wallfacer.graph.aligner import find_unaligned_nodes
from wallfacer.graph.attributes import is_stale_snapshot, is_suppressed
from wallfacer.guardrails import RegexRedactor, confined_file_fingerprint
from wallfacer.models import NodeType, RelationType, SecurityEdge, WorkspaceConfig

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
    "rather than verified runtime proof. PLAN PROTOCOL: Before reading files, call update_plan to "
    "declare active_id + intent_type; mark confirmed/dead_end only with a non-empty evidence_ref. "
    "Every 6-8 read steps, persist confirmed edges/findings via record_* instead of batching all writes at the end."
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


def _should_run_llm_recon(
    store: GraphStore,
    project_id: str,
    *,
    run_deterministic: bool,
    unaligned_before: Sequence[str],
    normalized_targets: Sequence[str],
) -> bool:
    """Decide whether to invoke the LLM after deterministic alignment.

    When ``run_deterministic`` is enabled, unaligned nodes are re-queried after the
    deterministic aligner runs so that if alignment clears every gap and no explicit
    ``normalized_targets`` were requested, the LLM pass is skipped (early stop).
    """
    if normalized_targets:
        return True
    remaining = (
        find_unaligned_nodes(store, project_id=project_id)
        if run_deterministic
        else unaligned_before
    )
    return bool(remaining)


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


def _build_batch_candidate_catalog(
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
        if n.node_type in _KEY_ANCHOR_TYPES:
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
        elif node.node_type == NodeType.WAF_POLICY and RelationType.PROTECTED_BY.value not in out_rels:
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
        return [{**item, "fallback_unaligned_context": True} for item in candidates[:max_fallback]]

    return candidates


__all__ = [
    "_CONFIG_RECON_SYSTEM_PROMPT",
    "_KEY_ANCHOR_TYPES",
    "_PERIMETER_CONFIG_HINTS",
    "_build_batch_candidate_catalog",
    "_build_recon_targets",
    "_compute_recon_batch_fingerprint",
    "_diff_edges",
    "_edge_rel_name",
    "_normalize_target",
    "_partition_recon_batches",
    "_recon_domain",
    "_should_run_llm_recon",
    "_snapshot_edges",
    "resolve_workspace_config_roots",
]
