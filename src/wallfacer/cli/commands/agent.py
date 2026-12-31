"""CLI handlers for ``gaps``, ``discover``, and ``mcp`` agent-surface commands (M4)."""

from __future__ import annotations

import json
import sys
from importlib import resources as importlib_resources
from pathlib import Path
from typing import Any

from wallfacer.cli.commands.common import _build_store
from wallfacer.cli.mcp_server import WallfacerMcpServer
from wallfacer.cli.render import render_onboarding_text
from wallfacer.cli.sarif import chains_to_sarif
from wallfacer.playbooks import discover_skills, validate_skill_path
from wallfacer.service import (
    WorkspacePipelineService,
    analyze_workspace_gaps,
    build_baseline,
    evaluate_pr_gate,
    run_guided_onboarding,
)
from wallfacer.service.doctor import render_doctor_text, run_doctor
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
        "crown_jewel_candidates": list(ws.crown_jewel_candidates),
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


def handle_onboard(manager: LocalWorkspaceManager, args: Any) -> int:
    """Execute ``wallfacer onboard`` — the N2-1 no-Docker guided onboarding path."""
    payload = run_guided_onboarding(
        manager,
        args.dir,
        project_id=getattr(args, "project_id", "") or "",
        name=getattr(args, "name", "") or "",
        write_manifest=bool(getattr(args, "write", False)),
        sandbox=str(getattr(args, "sandbox", "") or "local_rule"),
        include_crown_jewels=not bool(getattr(args, "no_crown_jewels", False)),
        choke_point_top_n=int(getattr(args, "top_n", 5) or 5),
    )
    fmt = "json" if getattr(args, "json", False) else str(getattr(args, "format", "text"))
    print(json.dumps(payload, indent=2, ensure_ascii=False) if fmt == "json" else render_onboarding_text(payload))
    return 0


def _load_gate_changed_paths(path: str) -> list[str]:
    """Read the changed-path list for diff-aware gating (one JSON/text list or one path per line)."""
    if not path:
        return []
    candidate = Path(path)
    if not candidate.is_file():
        raise FileNotFoundError(f"--diff-paths file not found: {candidate}")
    raw = candidate.read_text(encoding="utf-8").strip()
    if not raw:
        return []
    try:
        data = json.loads(raw)
    except json.JSONDecodeError:
        data = None
    if isinstance(data, list):
        return [str(item).strip() for item in data if str(item).strip()]
    if isinstance(data, dict):
        items = data.get("changed_paths") or data.get("paths") or []
        if isinstance(items, list):
            return [str(item).strip() for item in items if str(item).strip()]
    return [line.strip() for line in raw.splitlines() if line.strip()]


def _load_gate_baseline_keys(path: str) -> list[str]:
    """Read a gate baseline JSON document and return its suppressed finding keys."""
    candidate = Path(path)
    if not candidate.is_file():
        return []
    data = json.loads(candidate.read_text(encoding="utf-8"))
    if isinstance(data, dict):
        keys = data.get("keys") or data.get("baseline") or []
    elif isinstance(data, list):
        keys = data
    else:
        keys = []
    return [str(k).strip() for k in keys if str(k).strip()]


def handle_gate(manager: LocalWorkspaceManager, args: Any) -> int:
    """Execute ``wallfacer gate`` — the N2-2 diff-aware PR gate with baseline suppression.

    Exit code 0 when the gate passes, 1 when newly introduced reachable risks
    fail it. ``--text``/``--json``/``--format sarif`` choose the output shape.
    """
    ws = manager.load_workspace(args.workspace)
    try:
        store, should_close = _build_store(args.store, ws.root_dir)
    except RuntimeError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2
    try:
        service = WorkspacePipelineService(manager)
        service.sync_and_align(ws, store)
        chains = service.deduce(ws, store)

        baseline_file = str(getattr(args, "baseline", "") or "")
        baseline_keys = _load_gate_baseline_keys(baseline_file) if baseline_file else []
        changed_paths = _load_gate_changed_paths(str(getattr(args, "diff_paths", "") or ""))
        report = evaluate_pr_gate(
            chains,
            baseline_keys=baseline_keys,
            changed_paths=changed_paths or None,
            project_id=ws.project_id,
        )

        write_baseline_path = str(getattr(args, "write_baseline", "") or "")
        if write_baseline_path:
            baseline_doc = build_baseline(chains)
            out_path = Path(write_baseline_path)
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_text(
                json.dumps(baseline_doc, indent=2, ensure_ascii=False),
                encoding="utf-8",
            )

        fmt = "json" if getattr(args, "json", False) else str(getattr(args, "format", "text"))
        if fmt == "sarif":
            status = manager.get_status(ws, store=store)
            failing_ids = {f.chain_id for f in report.new_findings}
            gated_chains = [c for c in chains if c.chain_id in failing_ids]
            sarif = chains_to_sarif(status, gated_chains)
            sarif["runs"][0].setdefault("properties", {})["gate_passed"] = report.passed
            print(json.dumps(sarif, indent=2, ensure_ascii=False))
        elif fmt == "json":
            print(json.dumps(report.to_dict(), indent=2, ensure_ascii=False))
        else:
            print(_render_gate_text(report))
    finally:
        close_fn = getattr(store, "close", None)
        if should_close and callable(close_fn):
            close_fn()
    return 0 if report.passed else 1


def _render_gate_text(report: Any) -> str:
    lines = [
        f"PR gate: {'PASS' if report.passed else 'FAIL'} "
        f"(project={report.project_id}, new_failures={len(report.new_findings)}, "
        f"baselined={len(report.baselined_findings)}, excluded={len(report.excluded_findings)})"
    ]
    for finding in report.new_findings:
        lines.append(
            f"  - NEW [{finding.impact_level}] {finding.chain_id} "
            f"(reachability={finding.reachability}, exploitability={finding.exploitability})"
        )
    for finding in report.baselined_findings:
        lines.append(f"  - baselined: {finding.chain_id}")
    return "\n".join(lines)


def handle_mcp(manager: LocalWorkspaceManager, args: Any) -> int:
    """Launch the zero-dependency stdio MCP server."""
    raw_roots = list(getattr(args, "allow_root", None) or [])
    allowed_roots = tuple(Path(r) for r in raw_roots) if raw_roots else None
    server = WallfacerMcpServer(manager=manager, allowed_roots=allowed_roots)
    return server.serve_stdio()


def _read_packaged_skill(filename: str = "SKILL.md") -> str:
    """Load a packaged skill playbook bundled inside ``wallfacer.playbooks``."""
    skill_res = importlib_resources.files("wallfacer.playbooks").joinpath(filename)
    if not skill_res.is_file():
        raise FileNotFoundError(f"Packaged {filename} not found in wallfacer.playbooks.")
    return skill_res.read_text(encoding="utf-8")


def _read_packaged_references() -> list[tuple[str, str]]:
    """Load packaged Markdown reference docs under ``wallfacer.playbooks/references``."""
    refs_res = importlib_resources.files("wallfacer.playbooks").joinpath("references")
    if not refs_res.is_dir():
        return []
    return [
        (entry.name, entry.read_text(encoding="utf-8"))
        for entry in sorted(refs_res.iterdir(), key=lambda p: p.name)
        if entry.is_file() and entry.name.endswith(".md")
    ]


def _skill_target_root(target: str) -> Path:
    mapping = {
        "agy": Path.home() / ".gemini" / "config" / "skills",
        "agents": Path.cwd() / ".agents" / "skills",
        "claude": Path.home() / ".claude" / "skills",
        "cursor": Path.cwd() / ".cursor" / "skills",
        "codex": Path.home() / ".codex" / "skills",
        "mcode": Path.home() / ".minimax" / "skills",
        "zcode": Path.home() / ".zcode" / "skills",
        "pi": Path.home() / ".pi" / "agent" / "skills",
        "opencode": Path.home() / ".config" / "opencode" / "skills",
        "kimi": Path.home() / ".kimi" / "skills",
    }
    if target not in mapping:
        raise ValueError(f"Unsupported skill target {target!r}; expected one of {', '.join(mapping)}.")
    return mapping[target]


def _write_skill_file(dest_file: Path, text: str, *, force: bool) -> None:
    if (dest_file.exists() or dest_file.is_symlink()) and not force:
        raise FileExistsError(f"Skill already exists at '{dest_file}'. Pass --force to overwrite.")
    dest_file.parent.mkdir(parents=True, exist_ok=True)
    if dest_file.is_symlink():
        dest_file.unlink()
    dest_file.write_text(text, encoding="utf-8")


def handle_skill(args: Any) -> int:
    """Execute ``wallfacer skill show|install|list|validate`` for agent skills."""
    action = str(getattr(args, "skill_action", "") or "").strip()
    if action == "list":
        ws_root = str(getattr(args, "workspace", "") or "").strip() or None
        skills_dirs = list(getattr(args, "skills_dirs", None) or [])
        stage_filter = str(getattr(args, "stage", "") or "").strip()
        max_tier = str(getattr(args, "max_sandbox_tier", "live") or "live").strip()
        registry = discover_skills(
            workspace_root=ws_root,
            skills_dirs=skills_dirs,
            max_sandbox_tier=max_tier,
        )
        skills = [
            pb for pb in registry.skills if not stage_filter or (pb.stage or pb.role) == stage_filter
        ]
        payload: dict[str, Any] = {
            "skills": [
                {
                    "name": pb.contract.name,
                    "stage": pb.stage or pb.role,
                    "tier": pb.tier,
                    "source": pb.source,
                    "source_path": pb.source_path,
                    "languages": list(pb.languages),
                    "triggers": list(pb.triggers),
                    "verification_ceiling": pb.contract.verification_ceiling,
                }
                for pb in skills
            ],
            "shadowed": list(registry.shadowed),
            "rejected": [err.to_dict() for err in registry.rejected],
        }
        if bool(getattr(args, "json", False)):
            print(json.dumps(payload, indent=2, ensure_ascii=False))
        else:
            for item in payload["skills"]:
                print(
                    f"[{item['source']}] {item['name']} "
                    f"(stage={item['stage']}, tier={item['tier']}, langs={','.join(item['languages'])}, "
                    f"triggers={','.join(item['triggers']) or '*'})"
                )
            if payload["shadowed"]:
                print(f"Shadowed: {len(payload['shadowed'])}")
            if payload["rejected"]:
                print(f"Rejected: {len(payload['rejected'])}")
                for err in payload["rejected"]:
                    print(f"  - {err['path']}: {'; '.join(err['errors'])}")
        return 0
    if action == "validate":
        target_path = str(getattr(args, "path", "") or "").strip()
        max_tier = str(getattr(args, "max_sandbox_tier", "live") or "live").strip()
        results = validate_skill_path(target_path, max_sandbox_tier=max_tier)
        all_ok = bool(results) and all(bool(r["valid"]) for r in results)
        if bool(getattr(args, "json", False)):
            print(json.dumps({"ok": all_ok, "results": results}, indent=2, ensure_ascii=False))
        else:
            if not results:
                print(f"No Markdown skill files found at '{target_path}'.")
            for res in results:
                status = "OK" if res["valid"] else "INVALID"
                print(f"[{status}] {res['name']} ({res['path']})")
                for err in res["errors"]:
                    print(f"  - {err}")
        return 0 if all_ok else 1
    content = _read_packaged_skill("SKILL.md")
    if action == "show":
        sys.stdout.write(content if content.endswith("\n") else content + "\n")
        return 0
    if action == "install":
        collect_content = _read_packaged_skill("COLLECT_SKILL.md")
        custom_dir = str(getattr(args, "dir", "") or "").strip()
        target = str(getattr(args, "target", "agy") or "agy").strip().lower()
        force = bool(getattr(args, "force", False))
        if custom_dir:
            base = Path(custom_dir).expanduser().resolve()
            pairs = [(base / "SKILL.md", content), (base / "wallfacer-collect" / "SKILL.md", collect_content)]
            ref_base = base / "references"
        else:
            root = _skill_target_root(target)
            pairs = [(root / "wallfacer" / "SKILL.md", content), (root / "wallfacer-collect" / "SKILL.md", collect_content)]
            ref_base = root / "wallfacer" / "references"
        for ref_name, ref_text in _read_packaged_references():
            pairs.append((ref_base / ref_name, ref_text))
        for dest_file, text in pairs:
            _write_skill_file(dest_file, text, force=force)
            print(f"Installed Cyber Wallfacer skill to {dest_file}")
        return 0
    raise ValueError(f"Unknown skill action {action!r}; expected 'show', 'install', 'list', or 'validate'.")


def handle_doctor(args: Any) -> int:
    """Run zero-dependency environment & workspace readiness diagnostics."""
    ws_arg = getattr(args, "workspace", None) or None
    report = run_doctor(ws_arg)
    if bool(getattr(args, "json", False)) or getattr(args, "format", "text") == "json":
        print(json.dumps(report, indent=2, ensure_ascii=False))
    else:
        print(render_doctor_text(report))
    return 0 if report["ok"] else 1


__all__ = ["handle_discover", "handle_doctor", "handle_gaps", "handle_mcp", "handle_skill"]
