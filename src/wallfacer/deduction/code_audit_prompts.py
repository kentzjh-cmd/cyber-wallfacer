"""Cache-friendly prompt assembly and micro Check Cards for ``CodeAuditAgent``.

Structures the system prompt as:
    fixed methodology prefix -> cache boundary -> stack/scenario micro Check Cards -> playbooks
and orders user-prompt JSON keys with workspace-invariant fields first and
dynamic per-batch scope (plus optional topology hint / review queue) last,
maximizing KV prefix-cache hit rates across parallel batches and projects.
"""

from __future__ import annotations

import json
from collections.abc import Mapping, Sequence
from typing import Any

from wallfacer.playbooks import AgentPlaybook, detect_target_languages, render_playbook_guidance

CODE_AUDIT_CACHE_BOUNDARY = "\n\n---\n"

CODE_AUDIT_STATIC_PREFIX = (
    "You are Cyber Wallfacer's blue-team white-box source-code auditor. "
    "Use list_workspace_files, get_file_outline, search_code, find_callers, and read_code_context "
    "to trace prioritized entrypoints across functions and files into dangerous sinks "
    "(SQLi, SSRF, CMD_INJECTION, PATH_TRAVERSAL, CODE_EXEC, SSTI, IDOR, AUTH_BYPASS). "
    "Symmetry-violation audit (domain-agnostic): first infer this project's own security "
    "conventions (auth middleware, ownership/object-ACL checks, state-transition guards), then "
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

_STACK_CHECK_CARDS: dict[str, tuple[str, ...]] = {
    "java": (
        "Trace shared base resource classes, servlet/security filters, and interceptors called across controllers.",
        "Check JAX-RS/Spring parameter bindings for unvalidated identifiers passed directly into DAO/ACL lookup helpers.",
        "Verify native/JPQL/HQL queries, JNDI/URL fetchers, and ProcessBuilder/deserialization sinks against actual inputs.",
    ),
    "python": (
        "Check view decorators, middleware, and dependency overrides for unprotected routes or early-return auth skips.",
        "Inspect ORM filters for missing caller-ownership predicates, plus raw SQL, template rendering, and subprocess calls.",
        "Verify pickle/yaml/eval loaders, file path joins, and outbound HTTP helpers against user-controlled parameters.",
    ),
    "javascript": (
        "Audit router-level vs handler-level middleware ordering so alternate paths cannot bypass auth guards.",
        "Check object/query spreading for mass assignment, dynamic property lookup, and missing ownership filters.",
        "Verify path resolution, child_process/vm execution, and template/HTML sinks against request inputs.",
    ),
    "typescript": (
        "Audit router/controller guards, decorators, and middleware chains for unprotected sibling handlers.",
        "Check DTO/body spreading for mass assignment and verify service/repository queries scope by caller identity.",
        "Verify file-path handling, shell/eval calls, and outbound fetch targets for SSRF or traversal.",
    ),
    "go": (
        "Compare router group middleware attachment across handlers for routes registered outside auth groups.",
        "Inspect SQL query builders, filepath.Join usage, exec.Command args, and http.Client calls with user inputs.",
        "Verify context-derived caller identity is enforced in repository queries rather than trusting request params.",
    ),
}

_SCENARIO_CHECK_CARDS: dict[str, tuple[str, ...]] = {
    "auth_acl_symmetry": (
        "Trace shared base classes, filters, and principal/ACL target-list builders to confirm every branch verifies caller scope.",
        "Check auxiliary query/header/path parameters for domain confusion where caller-supplied identifiers alter ACL or identity scope.",
        "Compare read, download, export, and sibling handlers on the same resource for missing or weaker ownership checks.",
    ),
    "search_index_acl": (
        "Inspect search, list, autocomplete, facet, and count endpoints for secondary response fields built from global indexes.",
        "Verify full-text/index/cache lookups apply caller-ACL predicates identical to the primary object-read path.",
    ),
    "config_handoff": (
        "Locate the backing handler for every delegated config/proxy finding and verify runtime exposure against source guards.",
        "Check whether reverse-proxy or container flags bypass authentication or filter assumptions in application code.",
    ),
}


def select_code_audit_check_cards(
    batch_targets: Sequence[Mapping[str, Any]],
) -> tuple[tuple[str, tuple[str, ...]], ...]:
    """Select compact stack and scenario micro Check Cards for one audit batch."""
    cards: list[tuple[str, tuple[str, ...]]] = []
    seen: set[str] = set()

    for lang in sorted(detect_target_languages(batch_targets)):
        bullets = _STACK_CHECK_CARDS.get(lang)
        if bullets and lang not in seen:
            seen.add(lang)
            cards.append((f"stack:{lang}", bullets))

    kinds = {str(item.get("kind") or "") for item in batch_targets}
    if kinds & {"endpoint", "high_risk_dir", "changed_file", "sink"}:
        cards.append(("scenario:auth_acl_symmetry", _SCENARIO_CHECK_CARDS["auth_acl_symmetry"]))
        cards.append(("scenario:search_index_acl", _SCENARIO_CHECK_CARDS["search_index_acl"]))
    if "config_handoff" in kinds:
        cards.append(("scenario:config_handoff", _SCENARIO_CHECK_CARDS["config_handoff"]))
    return tuple(cards)


def render_code_audit_check_cards(
    cards: Sequence[tuple[str, Sequence[str]]],
) -> str:
    """Render selected micro Check Cards into a compact text block."""
    if not cards:
        return ""
    lines: list[str] = ["Batch Check Cards:"]
    for label, bullets in cards:
        lines.append(f"[{label}]")
        for bullet in bullets:
            lines.append(f"- {bullet}")
    return "\n".join(lines)


def compose_code_audit_system_prompt(
    batch_targets: Sequence[Mapping[str, Any]],
    playbooks: Sequence[AgentPlaybook] = (),
) -> str:
    """Compose ``static_prefix -> cache_boundary -> check_cards -> playbooks``."""
    tail_parts: list[str] = []
    rendered_cards = render_code_audit_check_cards(select_code_audit_check_cards(batch_targets))
    if rendered_cards:
        tail_parts.append(rendered_cards)
    rendered_playbooks = render_playbook_guidance(playbooks).strip()
    if rendered_playbooks:
        tail_parts.append(rendered_playbooks)
    if not tail_parts:
        return CODE_AUDIT_STATIC_PREFIX
    return CODE_AUDIT_STATIC_PREFIX + CODE_AUDIT_CACHE_BOUNDARY + "\n\n".join(tail_parts)


def build_code_audit_user_prompt(
    *,
    project_id: str,
    workspace_map: Any,
    recon_context_summary: Sequence[Mapping[str, Any]],
    inherited_hints: Sequence[Mapping[str, Any]],
    batch_index: int,
    total_batches: int,
    batch_target_files: Sequence[str],
    omitted_other_targets_count: int,
    batch_targets: Sequence[Mapping[str, Any]],
    scoped_sinks: Sequence[Mapping[str, Any]],
    omitted_sinks_count: int,
    batch_config_requests: Sequence[Mapping[str, Any]],
    peer_scopes: Sequence[Mapping[str, Any]],
    redactor: Any,
    topology_hint: Mapping[str, Any] | None = None,
    mandatory_review_queue: Sequence[Mapping[str, Any]] = (),
) -> str:
    """Build a cache-ordered user prompt (shared prefix first, dynamic scope last)."""
    # Shared workspace-invariant prefix keys first for cross-batch KV cache reuse.
    payload: dict[str, Any] = {
        "project_id": project_id,
        "workspace_map": workspace_map,
    }
    if recon_context_summary:
        payload["recon_context_summary"] = list(recon_context_summary)
    payload["inherited_hints"] = list(inherited_hints)

    # Dynamic per-batch scope after shared prefix.
    payload["batch_index"] = batch_index
    payload["total_batches"] = total_batches
    payload["target_files"] = list(batch_target_files)
    payload["omitted_other_targets_count"] = omitted_other_targets_count
    payload["audit_targets"] = list(batch_targets)
    payload["prioritized_endpoints"] = [
        item for item in batch_targets if item.get("kind") == "endpoint"
    ]
    payload["existing_sinks"] = list(scoped_sinks)
    payload["omitted_existing_sinks_count"] = omitted_sinks_count
    payload["config_recon_audit_requests"] = list(batch_config_requests)
    if peer_scopes:
        payload["peer_batch_scopes"] = list(peer_scopes)
    if topology_hint:
        payload["topology_hint"] = dict(topology_hint)
    if mandatory_review_queue:
        payload["mandatory_review_queue"] = list(mandatory_review_queue)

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
        if total_batches > 1
        else "Plan your own audit order across audit_targets and follow cross-file "
        "helper calls as needed. Record each confirmed finding immediately via "
        "record_code_finding as evidence solidifies. "
    )
    queue_note = (
        "Review every item under mandatory_review_queue: read the referenced file with "
        "read_code_context and either record a finding or explicitly rule it out with an "
        "anchored evidence_ref in update_plan. "
        if mandatory_review_queue
        else ""
    )
    instructions = (
        "Audit this prioritized batch of targets in the project workspace. "
        + handoff_note
        + scope_note
        + queue_note
        + "Read the exact lines you cite with read_code_context before any write-back, "
        "and pass evidence_refs covering them. Record confirmed sinks with optional "
        "call_chain/exploit_hypothesis via record_code_finding, adjudicate existing "
        "static candidates via review_ast_finding, and report anything you cannot "
        "verify from source you actually read:\n"
    )
    return instructions + json.dumps(redactor.redact_mapping(payload), ensure_ascii=False)


__all__ = [
    "CODE_AUDIT_CACHE_BOUNDARY",
    "CODE_AUDIT_STATIC_PREFIX",
    "build_code_audit_user_prompt",
    "compose_code_audit_system_prompt",
    "render_code_audit_check_cards",
    "select_code_audit_check_cards",
]
