"""Structured RemediationBrief and PR Proof-of-Closure Markdown renderer (M7).

Produces machine-readable, redacted remediation context for external Coding
Agents (via ``wallfacer mcp``) and deterministic Markdown closure evidence
blocks ready to attach to pull requests after sandbox regression verification.
"""

from __future__ import annotations

from collections.abc import Sequence
from typing import TYPE_CHECKING, Any

from wallfacer.agentcore import Redactor, RegexRedactor
from wallfacer.closure.planner import MinimalCostClosurePlanner
from wallfacer.models import (
    AttackChain,
    ChokePointRecommendation,
    GateVerdict,
    NodeType,
    ProofOfClosureResult,
    RemediationOption,
    VerificationContext,
)
from wallfacer.vulns import normalize_vuln_type

if TYPE_CHECKING:
    from wallfacer.graph import GraphStore

REMEDIATION_BRIEF_SCHEMA_VERSION = "wallfacer.remediation_brief.v1"

_SNIPPET_LIMIT = 800


def _redact_value(value: Any, redactor: Redactor) -> Any:
    if isinstance(value, str):
        return redactor.redact_text(value)
    if isinstance(value, dict):
        return {str(k): _redact_value(v, redactor) for k, v in value.items()}
    if isinstance(value, list):
        return [_redact_value(item, redactor) for item in value]
    if isinstance(value, tuple):
        return [_redact_value(item, redactor) for item in value]
    return value


def _serialize_remediation(option: RemediationOption) -> dict[str, Any]:
    return {
        "layer": option.layer.value,
        "action_type": option.action_type,
        "title": option.title,
        "estimated_cost": option.estimated_cost,
        "time_to_apply": option.time_to_apply,
        "target_stage": option.target_stage.value if option.target_stage is not None else None,
        "patch_preview": option.patch_preview,
        "advisory": option.advisory,
        "closable": option.closable,
        "closure_note": option.closure_note,
    }


def select_remediation_option(
    options: Sequence[RemediationOption],
    action_type: str | None = None,
) -> RemediationOption:
    """Select a remediation option by ``action_type``, defaulting to the top-ranked closable option.

    N2-1 / PRD §6.11: when no explicit ``action_type`` is requested, a
    remediation that the HTTP-only benign-control contract can actually replay
    (i.e. ``closable``) is preferred over an advisory
    (``sg_tighten`` / ``iam_least_privilege`` / ``baseline_harden`` /
    ``edr_policy_harden``) option, so a close request never silently picks a
    remediation that cannot be verified.
    """
    if not options:
        raise ValueError("No remediation options available for this attack chain.")
    requested = (action_type or "").strip()
    if not requested:
        closable = [opt for opt in options if opt.closable]
        return closable[0] if closable else options[0]
    for opt in options:
        if opt.action_type == requested:
            return opt
    available = ", ".join(opt.action_type for opt in options)
    raise ValueError(
        f"Requested remediation action_type '{requested}' is not available for this chain "
        f"(available: {available})."
    )


def build_remediation_brief(
    chain: AttackChain,
    store: GraphStore | None = None,
    *,
    options: Sequence[RemediationOption] | None = None,
    preferred_action: str | None = "code_patch",
    sandbox_kind: str = "local_rule",
    context: VerificationContext | None = None,
    redactor: Redactor | None = None,
) -> dict[str, Any]:
    """Compile a redacted, Coding-Agent-ready ``wallfacer.remediation_brief.v1`` payload."""
    active_redactor = redactor or RegexRedactor()
    ranked_options: list[RemediationOption] = (
        list(options)
        if options is not None
        else MinimalCostClosurePlanner().plan_remediations(chain, store=store, context=context)
    )

    recommended: RemediationOption | None = None
    if ranked_options:
        requested = (preferred_action or "").strip()
        if requested:
            recommended = next(
                (opt for opt in ranked_options if opt.action_type == requested),
                select_remediation_option(ranked_options),
            )
        else:
            recommended = select_remediation_option(ranked_options)

    vuln_type_raw = ""
    cwe = ""
    sink_file = ""
    sink_start_line = 0
    sink_end_line = 0
    sink_name = ""
    sink_snippet = ""

    entry_method = ""
    entry_route = ""
    entry_handler = ""
    entry_framework = ""
    entry_auth_required: bool | None = None
    param_hints: list[str] = []

    if context is not None:
        if context.entry.allowed_methods:
            entry_method = context.entry.allowed_methods[0]
        entry_route = context.entry.external_path or context.entry.backend_path
        entry_auth_required = context.entry.auth_required
        param_hints.extend(context.entry.parameter_hints)
        sink_file = context.sink.file
        sink_start_line = context.sink.line
        sink_end_line = context.sink.end_line or context.sink.line
        sink_name = context.sink.name
        vuln_type_raw = context.sink.vuln_type

    if chain.exploit_hypothesis is not None:
        if not vuln_type_raw:
            vuln_type_raw = chain.exploit_hypothesis.vuln_type
        if not entry_route:
            entry_route = chain.exploit_hypothesis.entry_point

    pid = chain.project_id
    if store is not None:
        sink_node = store.get_node(chain.target_node_id, project_id=pid)
        if sink_node is not None:
            attrs = sink_node.attributes
            sink_file = str(attrs.get("file") or sink_file)
            line_val = int(attrs.get("line") or attrs.get("start_line") or sink_start_line or 0)
            sink_start_line = line_val
            sink_end_line = int(attrs.get("end_line") or line_val)
            sink_name = str(attrs.get("sink") or attrs.get("sink_name") or sink_node.name or sink_name)
            vuln_type_raw = str(attrs.get("vuln_type") or vuln_type_raw)
            cwe = str(attrs.get("cwe") or attrs.get("cwe_id") or cwe)
            raw_snippet = str(attrs.get("snippet") or "")
            if raw_snippet:
                sink_snippet = active_redactor.redact_text(raw_snippet)[:_SNIPPET_LIMIT]

        for node_id in chain.path_node_ids:
            node = store.get_node(node_id, project_id=pid)
            if node is None:
                continue
            if node.node_type == NodeType.CODE_ENDPOINT:
                attrs = node.attributes
                if not entry_method:
                    entry_method = str(attrs.get("method") or "")
                if not entry_route:
                    entry_route = str(attrs.get("route") or attrs.get("path") or "")
                if not entry_handler:
                    entry_handler = str(attrs.get("handler") or "")
                if not entry_framework:
                    entry_framework = str(attrs.get("framework") or "")
                if "auth_required" in attrs and entry_auth_required is None:
                    entry_auth_required = bool(attrs.get("auth_required"))
                for carrier, attr_name in (
                    ("query", "query_params"),
                    ("body", "body_params"),
                    ("path", "path_params"),
                    ("header", "header_params"),
                ):
                    raw_params = attrs.get(attr_name)
                    if isinstance(raw_params, (list, tuple)):
                        for p in raw_params:
                            hint = f"{carrier}:{str(p).strip()}"
                            if hint not in param_hints:
                                param_hints.append(hint)
            elif node.node_type == NodeType.VULNERABILITY and not cwe:
                cwe = str(node.attributes.get("cwe") or node.attributes.get("cwe_id") or "")

    normalized_vuln = normalize_vuln_type(vuln_type_raw or "unknown")
    failed_gates = [
        {
            "gate_id": gate.gate_id,
            "stage": gate.stage.value,
            "verdict": gate.verdict.value,
            "verification_level": gate.verification_level.value,
            "confidence": gate.confidence,
            "evidence_summary": (
                gate.evidences[-1].summary if gate.evidences else gate.description
            ),
        }
        for gate in chain.gates
        if gate.verdict in (GateVerdict.BYPASSED, GateVerdict.PARTIAL, GateVerdict.UNKNOWN)
    ]

    brief: dict[str, Any] = {
        "schema_version": REMEDIATION_BRIEF_SCHEMA_VERSION,
        "project_id": chain.project_id,
        "chain_id": chain.chain_id,
        "status": chain.status.value,
        "vuln_type": normalized_vuln,
        "cwe": cwe or None,
        "entry": {
            "method": entry_method or "GET",
            "route": entry_route,
            "handler": entry_handler,
            "framework": entry_framework,
            "parameter_hints": param_hints,
            "auth_required": entry_auth_required,
        },
        "sink": {
            "file": sink_file,
            "start_line": sink_start_line,
            "end_line": sink_end_line,
            "sink_name": sink_name,
            "snippet": sink_snippet,
        },
        "failed_gates": failed_gates,
        "recommended_remediation": (
            _serialize_remediation(recommended) if recommended is not None else None
        ),
        "all_remediations": [_serialize_remediation(opt) for opt in ranked_options],
        "regression_contract": {
            "sandbox_kind": sandbox_kind,
            "attack_must_fail": True,
            "benign_control_required": True,
            "notes": (
                "Apply a minimal remediation (for example a code patch or virtual patch), "
                "reload the isolated sandbox target if applicable, then call "
                "wallfacer_close_chain with apply_sandbox=true and matching action_type "
                "to obtain verified Proof-of-Closure before opening a PR."
            ),
        },
    }
    redacted = _redact_value(brief, active_redactor)
    return dict(redacted)


def render_pr_closure_markdown(
    chain: AttackChain,
    proof: ProofOfClosureResult,
    *,
    redactor: Redactor | None = None,
) -> str:
    """Render a deterministic, redacted Proof-of-Closure Markdown block for PR descriptions."""
    active_redactor = redactor or RegexRedactor()
    status_label = "CLOSED (Verified)" if proof.closed else "NOT CLOSED (Verification Failed)"
    if proof.control_passed is True:
        control_label = "PASS"
    elif proof.control_passed is False:
        control_label = "FAIL"
    else:
        control_label = "SKIPPED (no benign control probe declared)"

    tier_label = (
        proof.replay_result.sandbox_tier.value
        if proof.replay_result is not None and proof.replay_result.sandbox_tier is not None
        else "unspecified"
    )
    lines: list[str] = [
        "## Cyber Wallfacer Proof-of-Closure",
        "",
        "| Field | Value |",
        "| --- | --- |",
        f"| Chain ID | `{chain.chain_id}` |",
        f"| Closure Verdict | **{status_label}** |",
        f"| Remediation | `{proof.remediation.action_type}` ({proof.remediation.layer.value}) — {active_redactor.redact_text(proof.remediation.title)} |",
        f"| Sandbox Tier | `{tier_label}` |",
        f"| Benign Control Check | `{control_label}` |",
    ]
    if proof.replay_result is not None:
        rr = proof.replay_result
        rules = ", ".join(rr.matched_rule_ids) if rr.matched_rule_ids else "none"
        lines.extend(
            [
                f"| Replay Outcome | `probe_executed={rr.probe_executed}`, `waf_blocked={rr.waf_blocked}`, `sink_triggered={rr.sink_triggered}`, `http_status={rr.http_status}`, `matched_rules={rules}` |",
            ]
        )
    lines.extend(["", "### Verification Evidence", ""])
    if proof.evidences:
        for ev in proof.evidences:
            summary = active_redactor.redact_text(ev.summary)
            location = active_redactor.redact_text(ev.location)
            lines.append(f"- **`{ev.source}`** (`{location}`): {summary}")
    else:
        lines.append("- _No verification evidence recorded._")
    return "\n".join(lines) + "\n"


def render_choke_points_markdown(
    choke_points: Sequence[ChokePointRecommendation],
    *,
    redactor: Redactor | None = None,
) -> str:
    """Render cross-chain Top-N Choke Point convergence recommendations as Markdown."""
    if not choke_points:
        return ""
    active_redactor = redactor or RegexRedactor()
    lines = [
        "## Global Choke Points (Cross-Chain Convergence)",
        "",
        "### Top Priority Fixes (Highest Least-Resistance Risk Reduction)",
        "",
    ]
    for rank, cp in enumerate(choke_points[:3], start=1):
        target = active_redactor.redact_text(cp.target_summary or cp.name or cp.node_id)
        advisory_tag = "advisory" if cp.advisory else "closable"
        lines.append(
            f"{rank}. **`{cp.recommended_action}`** on `{target}` (`{cp.layer.value}` / `{cp.node_type.value}`, {advisory_tag}) — "
            f"frontier risk **-{cp.frontier_risk_reduction:.2f}**, cuts **{cp.top_frontier_chains_cut}** top-frontier chain(s), "
            f"**{len(cp.newly_cut_chain_ids)}/{cp.total_active_chains}** active chain(s) (cumulative **{cp.cumulative_cut_ratio * 100:.1f}%**)."
        )
    lines.extend(
        [
            "",
            "| Rank | Node | Target | Layer | Action | Frontier Cut | Top-Frontier | Marginal Cut | Total Cut % | Cumulative % | Leverage | Advisory |",
            "| --- | --- | --- | --- | --- | ---: | ---: | ---: | --- | --- | --- | --- |",
        ]
    )
    for rank, cp in enumerate(choke_points, start=1):
        node_id = active_redactor.redact_text(cp.node_id)
        target = active_redactor.redact_text(cp.target_summary or cp.name or cp.node_id)
        marginal = f"{len(cp.newly_cut_chain_ids)}/{cp.total_active_chains}"
        lines.append(
            f"| {rank} | `{node_id}` | `{target}` | `{cp.layer.value}` "
            f"| `{cp.recommended_action}` | -{cp.frontier_risk_reduction:.2f} | {cp.top_frontier_chains_cut} "
            f"| {marginal} | {cp.cut_ratio * 100:.1f}% "
            f"| {cp.cumulative_cut_ratio * 100:.1f}% | {cp.leverage_score:.2f} "
            f"| {'advisory' if cp.advisory else 'closable'} |"
        )
    return "\n".join(lines)


__all__ = [
    "REMEDIATION_BRIEF_SCHEMA_VERSION",
    "build_remediation_brief",
    "render_choke_points_markdown",
    "render_pr_closure_markdown",
    "select_remediation_option",
]
