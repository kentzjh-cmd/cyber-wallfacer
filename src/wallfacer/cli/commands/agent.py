"""CLI handlers for ``gaps``, ``discover``, and ``mcp`` agent-surface commands (M4)."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

from wallfacer.cli.commands.common import _build_store
from wallfacer.cli.mcp_server import WallfacerMcpServer
from wallfacer.service import WorkspacePipelineService, analyze_workspace_gaps
from wallfacer.workspace import LocalWorkspaceManager, discover_workspace


def handle_gaps(manager: LocalWorkspaceManager, args: Any) -> int:
    """Execute ``wallfacer gaps`` and emit the versioned gap inventory."""
    ws = manager.load_workspace(args.workspace)
    try:
        store, should_close = _build_store(args.store, ws.root_dir)
    except RuntimeError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2
    try:
        chains = None
        if not getattr(args, "no_sync", False):
            service = WorkspacePipelineService(manager)
            service.sync_and_align(ws, store)
            chains = service.deduce(ws, store)
        report = analyze_workspace_gaps(manager, store, ws, chains=chains)
        fmt = "json" if getattr(args, "json", False) else str(getattr(args, "format", "json"))
        if fmt == "json":
            print(json.dumps(report, indent=2, ensure_ascii=False))
        else:
            summary = report["summary"]
            print(
                f"Workspace '{report['project_id']}' gaps: {summary['total_gaps']} "
                f"(by_severity={summary['by_severity']})"
            )
            for item in report["gaps"]:
                print(
                    f"- [{item['severity'].upper()}] {item['gap_id']} ({item['category']}): "
                    f"{item['summary']} -> {item['recommended_command']}"
                )
        return 0
    finally:
        close_fn = getattr(store, "close", None)
        if should_close and callable(close_fn):
            close_fn()


def handle_discover(manager: LocalWorkspaceManager, args: Any) -> int:
    """Execute ``wallfacer discover`` (dry-run preview by default; ``--write`` to persist)."""
    write_manifest = bool(getattr(args, "write", False)) and not bool(
        getattr(args, "dry_run", False)
    )
    if write_manifest:
        ws = manager.init_auto_workspace(
            args.dir,
            project_id=getattr(args, "project_id", "") or "",
            name=getattr(args, "name", "") or "",
            waf_url=getattr(args, "waf_url", "") or "",
            target_url=getattr(args, "target_url", "") or "",
            waf_host_header=getattr(args, "waf_host_header", "") or "",
            edr_url=getattr(args, "edr_url", "") or "",
            edr_indexer_url=getattr(args, "edr_indexer_url", "") or "",
        )
    else:
        ws = discover_workspace(
            args.dir,
            project_id=getattr(args, "project_id", "") or "",
            name=getattr(args, "name", "") or "",
            waf_url=getattr(args, "waf_url", "") or "",
            target_url=getattr(args, "target_url", "") or "",
            waf_host_header=getattr(args, "waf_host_header", "") or "",
            edr_url=getattr(args, "edr_url", "") or "",
            edr_indexer_url=getattr(args, "edr_indexer_url", "") or "",
        )

    payload: dict[str, Any] = {
        "dry_run": not write_manifest,
        "written": write_manifest,
        "manifest_path": str(Path(ws.root_dir) / "wallfacer.yaml"),
        "project_id": ws.project_id,
        "name": ws.name,
        "sandbox": ws.verification.sandbox,
        "sources": [
            {
                "source_id": s.source_id,
                "layer": s.layer.value,
                "provider": s.provider,
                "location": s.location,
                "mode": s.mode.value,
            }
            for s in ws.sources
        ],
    }
    fmt = "json" if getattr(args, "json", False) else str(getattr(args, "format", "text"))
    if fmt == "json":
        print(json.dumps(payload, indent=2, ensure_ascii=False))
    else:
        mode_label = "Wrote" if write_manifest else "Dry-run preview for"
        print(
            f"{mode_label} workspace '{ws.name}' ({ws.project_id}) at {ws.root_dir}: "
            f"{len(ws.sources)} source(s), sandbox={ws.verification.sandbox}"
        )
        for src in ws.sources:
            print(f"  - [{src.layer.value}] {src.source_id}: {src.provider} @ {src.location}")
        if not write_manifest:
            print("Pass --write to persist wallfacer.yaml.")
    return 0


def handle_mcp(manager: LocalWorkspaceManager, args: Any) -> int:
    """Launch the zero-dependency stdio MCP server."""
    raw_roots = list(getattr(args, "allow_root", None) or [])
    allowed_roots = tuple(Path(r) for r in raw_roots) if raw_roots else None
    server = WallfacerMcpServer(manager=manager, allowed_roots=allowed_roots)
    return server.serve_stdio()


__all__ = ["handle_discover", "handle_gaps", "handle_mcp"]
