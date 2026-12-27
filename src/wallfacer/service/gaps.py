"""Structured blue-team gap analyzer for ``wallfacer gaps --json`` and MCP (S4-1)."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from wallfacer.agentcore.layer_freshness import (
    collect_layer_snapshots,
    evaluate_layer_freshness,
    resolve_freshness_policy,
)
from wallfacer.deduction.signals import unconsumed_signal_summary
from wallfacer.graph import GraphStore
from wallfacer.models import (
    AttackChain,
    ChainStatus,
    ConnectorStatus,
    ControlLayer,
    EvidenceGrade,
    GateVerdict,
    NodeType,
    Reachability,
    SecurityNode,
    WorkspaceConfig,
)
from wallfacer.service.anchoring_policy import (
    evaluate_anchoring_policy,
    resolve_anchoring_policy,
)
from wallfacer.workspace import LocalWorkspaceManager
from wallfacer.workspace.schema import validate_workspace_manifest

GAPS_SCHEMA_VERSION = "wallfacer.gaps.v1"


def _unconsumed_signal_report(store: GraphStore, project_id: str) -> dict[str, Any]:
    """Return the per-layer signal cap summary without tripping on a bare store."""
    try:
        return unconsumed_signal_summary(store, project_id)
    except Exception:  # pragma: no cover - defensive: gaps must never fail on signals
        return {
            "total_signals": 0,
            "consumed_signals": 0,
            "unconsumed_signals": 0,
            "caps": {},
            "total_by_layer": {},
            "consumed_by_layer": {},
            "unconsumed_by_layer": {},
            "project_id": project_id,
            "unconsumed_signal_ids": [],
        }

_CORE_BLUE_TEAM_LAYERS: tuple[ControlLayer, ...] = (
    ControlLayer.CODE,
    ControlLayer.WAF,
    ControlLayer.HOST,
    ControlLayer.EDR,
    ControlLayer.CLOUD,
)


@dataclass(frozen=True, slots=True)
class GapItem:
    """One actionable blue-team visibility, verification, or closure gap."""

    gap_id: str
    category: str
    severity: str  # "critical" | "high" | "medium" | "low"
    summary: str
    target_id: str
    recommended_tool: str
    recommended_command: str
    details: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "gap_id": self.gap_id,
            "category": self.category,
            "severity": self.severity,
            "summary": self.summary,
            "target_id": self.target_id,
            "recommended_tool": self.recommended_tool,
            "recommended_command": self.recommended_command,
            "details": dict(self.details),
        }


def compute_observation_anchoring_metrics(
    nodes: list[SecurityNode] | tuple[SecurityNode, ...],
) -> dict[str, Any]:
    """Summarize runtime-observation grades and the white-box anchoring rate."""
    from wallfacer.service.decision_report import is_refuted_or_correction_node

    observed = 0
    code_anchored = 0
    refuted = 0
    for node in nodes:
        if node.node_type == NodeType.RUNTIME_OBSERVATION:
            grade = str(node.attributes.get("evidence_grade") or EvidenceGrade.OBSERVED.value)
            if is_refuted_or_correction_node(node) or grade == EvidenceGrade.REFUTED.value:
                refuted += 1
            elif grade == EvidenceGrade.CODE_ANCHORED.value:
                code_anchored += 1
            else:
                observed += 1
        elif (
            node.node_type == NodeType.CODE_SINK
            and bool(node.attributes.get("verified_by_stateful_session"))
            and not str(node.attributes.get("observation_id") or "").strip()
        ):
            grade = str(node.attributes.get("evidence_grade") or "")
            if is_refuted_or_correction_node(node) or grade == EvidenceGrade.REFUTED.value:
                refuted += 1
            elif grade == EvidenceGrade.CODE_ANCHORED.value:
                # Directly anchored on first record without a separate RUNTIME_OBSERVATION node.
                code_anchored += 1
    denom = observed + code_anchored
    rate = round(code_anchored / denom, 4) if denom > 0 else None
    return {
        "observations_by_grade": {
            "observed": observed,
            "code_anchored": code_anchored,
            "refuted": refuted,
        },
        "white_box_anchoring_rate": rate,
    }


def analyze_workspace_gaps(
    manager: LocalWorkspaceManager,
    store: GraphStore,
    workspace: WorkspaceConfig,
    *,
    chains: list[AttackChain] | None = None,
) -> dict[str, Any]:
    """Produce a stable, versioned JSON-serializable blue-team gap inventory."""
    gaps: list[GapItem] = []
    ws_ref = workspace.root_dir or "."

    # 1. Manifest schema & secret hygiene
    manifest_path = Path(ws_ref) / "wallfacer.yaml"
    if manifest_path.is_file():
        validation = validate_workspace_manifest(manifest_path)
        for idx, issue in enumerate(validation.issues, start=1):
            gaps.append(
                GapItem(
                    gap_id=f"gap-manifest-{idx}",
                    category="manifest_validation",
                    severity="high" if issue.severity == "error" else "low",
                    summary=f"Manifest {issue.field_path}: {issue.message}",
                    target_id=issue.field_path,
                    recommended_tool="wallfacer_workspace_status",
                    recommended_command=f"wallfacer workspace status --workspace {ws_ref}",
                    details=issue.to_dict(),
                )
            )

    # 2. Missing 5-layer blue-team telemetry coverage (respecting explicit optional disabled_layers)
    present_layers = {src.layer for src in workspace.sources}
    disabled_layers = set(workspace.disabled_layers)
    for layer in _CORE_BLUE_TEAM_LAYERS:
        if layer in disabled_layers:
            continue
        if layer not in present_layers:
            gaps.append(
                GapItem(
                    gap_id=f"gap-layer-{layer.value}",
                    category="missing_layer",
                    severity="high" if layer == ControlLayer.CODE else "medium",
                    summary=f"No '{layer.value}' data source configured in workspace.",
                    target_id=layer.value,
                    recommended_tool=(
                        "wallfacer_discover_workspace"
                        if layer == ControlLayer.CODE
                        else "wallfacer_configure_source"
                    ),
                    recommended_command=(
                        f"wallfacer discover {ws_ref} --dry-run"
                        if layer == ControlLayer.CODE
                        else f"wallfacer source add --workspace {ws_ref} --layer {layer.value} --id src-{layer.value} --provider <provider> --location <path>"
                    ),
                    details={"layer": layer.value, "optional": layer != ControlLayer.CODE},
                )
            )

    # 3. Source readability / connectivity issues (read-only: never mutate wallfacer.yaml)
    source_statuses = manager.check_sources(workspace, persist=False)
    for src in workspace.sources:
        st = source_statuses.get(src.source_id, src.status)
        if st == ConnectorStatus.ERROR:
            gaps.append(
                GapItem(
                    gap_id=f"gap-source-{src.source_id}",
                    category="source_error",
                    severity="high",
                    summary=f"Source '{src.source_id}' ({src.layer.value}/{src.provider}) check failed at '{src.location}'.",
                    target_id=src.source_id,
                    recommended_tool="wallfacer_workspace_status",
                    recommended_command=f"wallfacer source check --workspace {ws_ref}",
                    details={
                        "source_id": src.source_id,
                        "layer": src.layer.value,
                        "provider": src.provider,
                        "location": src.location,
                    },
                )
            )

    # 4. Graph & chain verification / closure gaps
    active_chains = chains if chains is not None else store.list_chains(workspace.project_id)
    ver_opts = getattr(workspace.verification, "options", None)
    auth_env_configured = bool(
        isinstance(ver_opts, dict)
        and (ver_opts.get("auth_headers_env") or ver_opts.get("auth_profiles"))
    )
    auth_nodes = [
        n
        for n in store.list_nodes(workspace.project_id)
        if n.node_type == NodeType.AUTH_MIDDLEWARE
    ]
    if auth_nodes and not auth_env_configured:
        gaps.append(
            GapItem(
                gap_id="gap-auth-credentials",
                category="missing_auth_credentials",
                severity="medium",
                summary=(
                    f"Detected {len(auth_nodes)} auth middleware node(s) in graph, but "
                    "verification.options.auth_headers_env is not configured for authenticated sandbox probes."
                ),
                target_id="verification.options.auth_headers_env",
                recommended_tool="wallfacer_verify_gate",
                recommended_command=f"wallfacer verify --workspace {ws_ref}",
                details={"auth_middleware_count": len(auth_nodes)},
            )
        )

    # 4b. Unanchored runtime observations (M16-A)
    for node in store.list_nodes(workspace.project_id):
        if node.node_type != NodeType.RUNTIME_OBSERVATION:
            continue
        grade = str(node.attributes.get("evidence_grade") or EvidenceGrade.OBSERVED.value)
        if grade != EvidenceGrade.OBSERVED.value or bool(node.attributes.get("suppressed")):
            continue
        entry_point = str(node.attributes.get("entry_point") or "")
        gaps.append(
            GapItem(
                gap_id=f"gap-anchor-{node.node_id}",
                category="unanchored_runtime_observation",
                severity="medium",
                summary=(
                    f"Runtime observation '{node.node_id}' ({node.name}) is only backed by "
                    "HTTP receipts and requires verified source-code anchoring before it can "
                    "produce attack chains or close."
                ),
                target_id=node.node_id,
                recommended_tool="wallfacer_anchor_runtime_observation",
                recommended_command=(
                    f"wallfacer_anchor_runtime_observation(workspace={ws_ref!r}, "
                    f"observation_id={node.node_id!r}, evidence_refs=[...], code_quotes={{...}})"
                ),
                details={
                    "observation_id": node.node_id,
                    "evidence_grade": grade,
                    "vuln_type": str(node.attributes.get("vuln_type") or ""),
                    "entry_point": entry_point,
                    "hint_file": str(node.attributes.get("hint_file") or ""),
                    "hint_line": int(node.attributes.get("hint_line") or 0),
                },
            )
        )

    for chain in active_chains:
        if getattr(chain, "reachability", None) == Reachability.NO_ROUTE:
            # N1-3 / PRD §6.3: an anchor with no backward path is a coverage gap.
            gaps.append(
                GapItem(
                    gap_id=f"gap-no-route-{chain.chain_id}",
                    category="no_route",
                    severity="medium",
                    summary=(
                        f"Anchor '{chain.anchor_node_id}' has no backward path from any entry; "
                        "reachability=no_route."
                    ),
                    target_id=chain.chain_id,
                    recommended_tool="wallfacer_workspace_status",
                    recommended_command=f"wallfacer workspace status --workspace {ws_ref}",
                    details={
                        "chain_id": chain.chain_id,
                        "reachability": Reachability.NO_ROUTE.value,
                        "anchor_node_id": chain.anchor_node_id,
                    },
                )
            )
            continue
        if chain.status == ChainStatus.NEEDS_SANDBOX_CHECK:
            open_gates = [g.gate_id for g in chain.gates if g.verdict == GateVerdict.UNKNOWN]
            gaps.append(
                GapItem(
                    gap_id=f"gap-verify-{chain.chain_id}",
                    category="unverified_chain",
                    severity="high",
                    summary=(
                        f"Attack chain '{chain.chain_id}' requires sandbox verification "
                        f"(open gates: {', '.join(open_gates) or 'none'})."
                    ),
                    target_id=chain.chain_id,
                    recommended_tool="wallfacer_verify_gate",
                    recommended_command=f"wallfacer verify --workspace {ws_ref} --chain {chain.chain_id}",
                    details={
                        "chain_id": chain.chain_id,
                        "status": chain.status.value,
                        "open_gates": open_gates,
                    },
                )
            )
        elif chain.status == ChainStatus.EXPLOITABLE:
            gaps.append(
                GapItem(
                    gap_id=f"gap-close-{chain.chain_id}",
                    category="unclosed_exploitable_chain",
                    severity="critical",
                    summary=(
                        f"Exploitable attack chain '{chain.chain_id}' (impact={chain.impact_level.value}) "
                        "is not yet remediated and closed with sandbox proof."
                    ),
                    target_id=chain.chain_id,
                    recommended_tool="wallfacer_close_chain",
                    recommended_command=(
                        f"wallfacer close --workspace {ws_ref} --chain {chain.chain_id} --apply-sandbox"
                    ),
                    details={
                        "chain_id": chain.chain_id,
                        "impact_level": chain.impact_level.value,
                        "status": chain.status.value,
                    },
                )
            )

    # 5. Signal volume safeguard: report signals that per-layer caps did not consume
    signal_summary = _unconsumed_signal_report(store, workspace.project_id)
    if signal_summary["unconsumed_signals"] > 0:
        gaps.append(
            GapItem(
                gap_id="gap-signal-caps",
                category="unconsumed_signals",
                severity="low",
                summary=(
                    f"{signal_summary['unconsumed_signals']} of {signal_summary['total_signals']} "
                    "risk signal(s) were not consumed because per-layer caps were reached."
                ),
                target_id="signal_caps",
                recommended_tool="wallfacer_layer_signals",
                recommended_command=(
                    f"wallfacer gaps --workspace {ws_ref} --json"
                ),
                details=signal_summary,
            )
        )

    # 6. M16-B anchoring policy gate (N3-4): configurable thresholds, layered rules
    all_nodes = store.list_nodes(workspace.project_id)
    policy_options = (
        workspace.verification.options.get("anchoring_policy")
        if isinstance(workspace.verification.options, dict)
        else None
    )
    anchoring_policy = resolve_anchoring_policy(policy_options)
    ws_roots = (Path(workspace.root_dir),) if workspace.root_dir else None
    policy_report = evaluate_anchoring_policy(
        all_nodes,
        policy=anchoring_policy,
        roots=ws_roots,
    )
    if not policy_report["policy_ok"]:
        for violation in policy_report["violations"]:
            gaps.append(
                GapItem(
                    gap_id=f"gap-anchoring-{violation['rule']}",
                    category="anchoring_policy",
                    severity="medium",
                    summary=(
                        f"Anchoring policy gate '{violation['rule']}' failed: "
                        f"{violation['message']}"
                    ),
                    target_id="anchoring_policy",
                    recommended_tool="wallfacer_anchor_runtime_observation",
                    recommended_command=f"wallfacer gaps --workspace {ws_ref} --json",
                    details=dict(violation),
                )
            )

    # 7. N4-0 / PRD §6.10: per-layer context freshness and the cross-layer
    #    time-drift gap.
    freshness_options = (
        workspace.verification.options.get("freshness")
        if isinstance(workspace.verification.options, dict)
        else None
    )
    freshness_policy = resolve_freshness_policy(freshness_options)
    freshness_report = evaluate_layer_freshness(
        collect_layer_snapshots(all_nodes),
        policy=freshness_policy,
    )
    if not freshness_report["policy_ok"]:
        gaps.append(
            GapItem(
                gap_id="gap-cross-layer-time-drift",
                category="cross_layer_time_drift",
                severity="medium",
                summary=(
                    f"Layer snapshots span {freshness_report['measured_time_drift_seconds']:.0f}s, "
                    f"beyond the {freshness_report['max_time_drift_seconds']:.0f}s threshold "
                    f"({freshness_report['oldest_layer']} -> {freshness_report['newest_layer']}); "
                    "effective claims and pruning decisions across the skewed layers are invalidated."
                ),
                target_id="layer_freshness",
                recommended_tool="wallfacer_workspace_status",
                recommended_command=f"wallfacer gaps --workspace {ws_ref} --json",
                details={
                    "measured_time_drift_seconds": freshness_report["measured_time_drift_seconds"],
                    "max_time_drift_seconds": freshness_report["max_time_drift_seconds"],
                    "oldest_layer": freshness_report["oldest_layer"],
                    "newest_layer": freshness_report["newest_layer"],
                    "skewed_layers": list(freshness_report["skewed_layers"]),
                },
            )
        )

    from wallfacer.service.review_queue import build_review_queue

    ws_root_path = Path(workspace.root_dir)
    review_roots = [ws_root_path]
    for src in getattr(workspace, "sources", ()):
        loc = getattr(src, "location", "") or ""
        if not loc or "://" in loc:
            continue
        candidate = (ws_root_path / loc).resolve()
        if candidate.is_dir() and candidate not in review_roots:
            review_roots.append(candidate)
    unconsumed_list = list(signal_summary.get("items", ())) if isinstance(signal_summary, dict) else []
    stale_layers = list(freshness_report.get("skewed_layers", ())) if isinstance(freshness_report, dict) else []
    review_queue = build_review_queue(
        ws_root_path,
        store=store,
        roots=review_roots,
        project_id=workspace.project_id,
        unconsumed_signals=unconsumed_list,
        stale_layers=stale_layers,
        revalidate_anchors=False,
    )
    if not review_queue["review_complete"]:
        gaps.append(
            GapItem(
                gap_id="gap-review-queue-incomplete",
                severity="medium",
                category="review_queue",
                summary=(
                    f"{review_queue['high_priority_unreviewed']} high-priority external "
                    "surface item(s) remain unreviewed (web proxy configs / public entrypoints)."
                ),
                target_id="review_queue",
                recommended_tool="wallfacer_get_review_queue",
                recommended_command=f"wallfacer gaps --workspace {ws_ref} --json",
                details={
                    "high_priority_unreviewed": review_queue["high_priority_unreviewed"],
                    "total_unreviewed": review_queue["total_unreviewed"],
                    "counts_by_kind": dict(review_queue["counts_by_kind"]),
                },
            )
        )

    by_severity: dict[str, int] = {}
    by_category: dict[str, int] = {}
    for g in gaps:
        by_severity[g.severity] = by_severity.get(g.severity, 0) + 1
        by_category[g.category] = by_category.get(g.category, 0) + 1

    return {
        "schema_version": GAPS_SCHEMA_VERSION,
        "project_id": workspace.project_id,
        "workspace_root": ws_ref,
        "disabled_layers": sorted(layer.value for layer in disabled_layers),
        "summary": {
            "total_gaps": len(gaps),
            "by_severity": by_severity,
            "by_category": by_category,
        },
        "unconsumed_signals": signal_summary,
        "anchoring_policy": policy_report,
        "layer_freshness": freshness_report,
        "review_queue": review_queue,
        "gaps": [g.to_dict() for g in gaps],
    }


__all__ = [
    "GAPS_SCHEMA_VERSION",
    "GapItem",
    "analyze_workspace_gaps",
]
