"""Structured blue-team gap analyzer for ``wallfacer gaps --json`` and MCP (S4-1)."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from wallfacer.graph import GraphStore
from wallfacer.models import (
    AttackChain,
    ChainStatus,
    ConnectorStatus,
    ControlLayer,
    GateVerdict,
    NodeType,
    WorkspaceConfig,
)
from wallfacer.workspace import LocalWorkspaceManager
from wallfacer.workspace.schema import validate_workspace_manifest

GAPS_SCHEMA_VERSION = "wallfacer.gaps.v1"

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

    for chain in active_chains:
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
        "gaps": [g.to_dict() for g in gaps],
    }


__all__ = [
    "GAPS_SCHEMA_VERSION",
    "GapItem",
    "analyze_workspace_gaps",
]
