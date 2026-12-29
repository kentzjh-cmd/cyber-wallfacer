"""``wallfacer export`` subcommand emitting SARIF 2.1.0, OpenVEX, and RiskDelta Markdown."""

from __future__ import annotations

import json
from collections import Counter
from pathlib import Path
from typing import Any

from wallfacer.cli.openvex import chains_to_openvex
from wallfacer.cli.sarif import chains_to_sarif
from wallfacer.models import ChainStatus
from wallfacer.service.risk_delta import RiskDelta, load_risk_delta
from wallfacer.workspace import WorkspaceStatus
from wallfacer.workspace.chain_codec import load_run_chains


def render_risk_delta_markdown(delta: RiskDelta) -> str:
    """Render a concise PR-comment Markdown table summarizing a ``RiskDelta``."""
    summary = delta.compact_summary()
    lines = [
        "## Cyber Wallfacer Risk Delta",
        "",
        f"- **Base run**: `{delta.base_run_id or 'none'}`",
        f"- **Current run**: `{delta.curr_run_id or 'unknown'}`",
        f"- **Empty delta**: `{delta.is_empty}`",
        "",
        "| Category | Count |",
        "| --- | ---: |",
        f"| Newly reachable CVEs | {summary['newly_reachable_cves']} |",
        f"| Revived chains | {summary['revived_chains']} |",
        f"| New chains | {summary['new_chains']} |",
        f"| New findings | {summary['new_findings']} |",
        f"| Tier-upgraded findings | {summary['tier_upgraded_findings']} |",
        f"| Resolved items | {summary['resolved_items']} |",
    ]
    if delta.revived_chains:
        lines.extend(["", "### Revived Chains", ""])
        for item in delta.revived_chains:
            lines.append(f"- `{item.get('chain_id') or item.get('key')}` ({item.get('status')})")
    if delta.newly_reachable_cves:
        lines.extend(["", "### Newly Reachable CVEs", ""])
        for item in delta.newly_reachable_cves:
            lines.append(f"- `{item.get('chain_id') or item.get('key')}` ({item.get('status')})")
    if delta.resolved_items:
        lines.extend(["", "### Resolved Items", ""])
        for item in delta.resolved_items:
            lines.append(f"- `{item.get('key')}` ({item.get('kind')})")
    return "\n".join(lines) + "\n"


def _load_workspace_status(run_dir: Path, chains: list[Any]) -> tuple[WorkspaceStatus, str | None]:
    project_id = "default"
    ws_name = run_dir.name
    termination_reason: str | None = None
    summary_path = run_dir / "summary.json"
    if summary_path.is_file():
        try:
            doc = json.loads(summary_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            doc = {}
        if isinstance(doc, dict):
            ws_info = doc.get("workspace")
            if isinstance(ws_info, dict):
                project_id = str(ws_info.get("project_id") or project_id)
                ws_name = str(ws_info.get("name") or ws_name)
            termination_reason = (
                str(doc["termination_reason"]) if doc.get("termination_reason") else None
            )
    counts = Counter(c.status for c in chains)
    status = WorkspaceStatus(
        project_id=project_id,
        workspace_name=ws_name,
        chain_counts_by_status={ChainStatus(k): v for k, v in counts.items()},
    )
    return status, termination_reason


def _load_snapshot_nodes(run_dir: Path) -> list[Any]:
    snap_path = run_dir / "graph_snapshot.json"
    if not snap_path.is_file():
        return []
    try:
        doc = json.loads(snap_path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return []
    nodes = doc.get("nodes") if isinstance(doc, dict) else None
    return nodes if isinstance(nodes, list) else []


def handle_export(args: Any) -> int:
    """Export persisted run artifacts as SARIF 2.1.0, OpenVEX v0.2.0, or RiskDelta Markdown."""
    run_dir = Path(args.run_dir)
    if not run_dir.is_dir():
        raise FileNotFoundError(f"Run directory not found: {run_dir}")

    chains = load_run_chains(run_dir)
    status, term_reason = _load_workspace_status(run_dir, chains)
    fmt = str(args.format).strip().lower()

    if fmt == "sarif":
        payload = chains_to_sarif(status, chains, termination_reason=term_reason)
        output_text = json.dumps(payload, indent=2, ensure_ascii=False) + "\n"
    elif fmt == "openvex":
        payload = chains_to_openvex(status, chains, graph_nodes=_load_snapshot_nodes(run_dir))
        output_text = json.dumps(payload, indent=2, ensure_ascii=False) + "\n"
    elif fmt == "risk-delta-md":
        delta = load_risk_delta(run_dir) or RiskDelta(base_run_id="", curr_run_id=run_dir.name)
        output_text = render_risk_delta_markdown(delta)
    else:
        raise ValueError(f"Unsupported export format: {fmt}")

    out_path = getattr(args, "output", "") or ""
    if out_path:
        dest = Path(out_path)
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(output_text, encoding="utf-8")
    else:
        print(output_text, end="")
    return 0


__all__ = ["handle_export", "render_risk_delta_markdown"]
