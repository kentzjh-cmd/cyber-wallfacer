"""CLI handler for ``wallfacer lab`` verification environment lifecycle commands."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

from wallfacer.workspace import LocalWorkspaceManager


def _lab_scaffold_path(template: str, workspace_dir: Path) -> Path:
    from wallfacer.lab.template import package_template_dir, repository_root

    if template:
        candidate = Path(template).expanduser()
        if candidate.is_absolute():
            return candidate
        for root in (workspace_dir, repository_root(), package_template_dir().parent):
            resolved = root / candidate
            if resolved.is_file():
                return resolved
        raise FileNotFoundError(f"template {template!r} not found")
    return package_template_dir() / "kvm-node.yaml"


def handle_lab(manager: LocalWorkspaceManager, args: Any) -> int:
    """Execute a ``wallfacer lab`` subcommand."""
    from wallfacer.lab import LabBuildError, TemplateError, describe_status, load_builder
    from wallfacer.lab.template import read_document
    from wallfacer.workspace import load_env_local

    workspace_dir = Path(args.workspace).expanduser().resolve()
    if not workspace_dir.is_dir():
        print(f"Error: workspace not found: {workspace_dir}", file=sys.stderr)
        return 2

    if args.subcommand == "init":
        target_file = workspace_dir / "environment.yaml"
        if target_file.exists() and not args.force:
            print(
                f"Error: {target_file} already exists (use --force to overwrite)",
                file=sys.stderr,
            )
            return 2
        try:
            source = _lab_scaffold_path(args.template, workspace_dir)
        except FileNotFoundError as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 2
        if not source.is_file():
            print(f"Error: template not found: {source}", file=sys.stderr)
            return 2
        try:
            document = read_document(source)
        except TemplateError as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 2
        target_file.write_text(
            json.dumps(document, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
        )
        print(f"verification environment written to {target_file}")
        print("reference it from wallfacer.yaml:")
        print("  verification:")
        print("    environment:")
        print("      file: environment.yaml")
        return 0

    try:
        ws = manager.load_workspace(str(workspace_dir))
    except (OSError, ValueError) as exc:
        print(f"Error: cannot load the workspace manifest: {exc}", file=sys.stderr)
        return 2

    reference = ws.verification.environment
    if not reference.template and not reference.file:
        print(
            "Error: the workspace manifest declares no verification.environment.\n"
            "Add it under 'verification:' in wallfacer.yaml, for example:\n"
            "  verification:\n"
            "    environment:\n"
            "      template: templates/juice-shop-node.yaml",
            file=sys.stderr,
        )
        return 2

    secrets = load_env_local(ws.root_dir)
    state_dir = Path(args.state_dir).expanduser() if getattr(args, "state_dir", "") else None
    if state_dir is None and reference.state_dir:
        state_dir = Path(reference.state_dir).expanduser()
        if not state_dir.is_absolute():
            state_dir = Path(ws.root_dir) / state_dir

    try:
        builder, document_path = load_builder(
            reference,
            Path(ws.root_dir),
            state_dir=state_dir,
            secrets=secrets,
        )
    except (TemplateError, LabBuildError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    try:
        if args.subcommand == "render":
            written = builder.render()
            if getattr(args, "json", False):
                print(
                    json.dumps(
                        {
                            "template": str(document_path),
                            "state_dir": str(builder.state_dir),
                            "artifacts": [str(path) for path in written],
                        },
                        indent=2,
                        ensure_ascii=False,
                    )
                )
            else:
                print(f"template : {document_path}")
                print(f"state    : {builder.state_dir}")
                for path in written:
                    print(f"  {path}")
            return 0
        if args.subcommand == "build":
            paths = builder.build()
            if getattr(args, "json", False):
                print(
                    json.dumps(
                        {key: str(value) for key, value in paths.items()},
                        indent=2,
                        ensure_ascii=False,
                    )
                )
            else:
                labels = {
                    "disk": "target disk",
                    "seed": "seed image",
                    "source": "source cd",
                    "ssh_key": "ssh key",
                    "bootstrap": "bootstrap",
                    "cloud_image": "cloud image",
                    "image": "image",
                    "container": "container",
                }
                for key, value in paths.items():
                    print(f"{labels.get(key, key):<12} : {value}")
            return 0
        if args.subcommand == "up":
            status = builder.up(wait=not getattr(args, "no_wait", False))
            print(describe_status(status))
            return 0 if status.state == "running" else 1
        if args.subcommand == "down":
            print(describe_status(builder.down()))
            return 0
        if args.subcommand == "status":
            print(describe_status(builder.status()))
            return 0
        if args.subcommand == "destroy":
            builder.destroy()
            print(f"removed the generated state of {builder.state_dir}")
            return 0
    except LabBuildError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    print(f"Error: unknown lab subcommand {args.subcommand!r}", file=sys.stderr)
    return 2


__all__ = ["_lab_scaffold_path", "handle_lab"]
