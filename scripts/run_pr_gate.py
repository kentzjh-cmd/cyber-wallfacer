#!/usr/bin/env python3
"""Diff-aware PR gate runner for Cyber Wallfacer (N2-2, PRD §5, ARCH §8).

One command for local runs and CI:

    PYTHONPATH=src python3 scripts/run_pr_gate.py \
        --workspace examples/orders-benchmark \
        --diff-paths /tmp/changed-paths.txt \
        --baseline .wallfacer/baseline.json \
        --sarif-out /tmp/wallfacer-gate.sarif.json

Exit code 0 when the gate passes (no newly introduced reachable risk), 1 when
it fails. ``--base-ref`` computes the changed-path list from git against a base
ref when no ``--diff-paths`` file is supplied.
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path

from wallfacer.cli.sarif import chains_to_sarif
from wallfacer.graph import SecurityGraph
from wallfacer.service import (
    WorkspacePipelineService,
    build_baseline,
    evaluate_pr_gate,
)
from wallfacer.workspace import LocalWorkspaceManager


def _git_changed_paths(base_ref: str) -> list[str]:
    """Return changed file paths between ``base_ref`` and HEAD."""
    if not base_ref:
        return []
    try:
        out = subprocess.run(
            ["git", "diff", "--name-only", f"{base_ref}...HEAD"],
            capture_output=True,
            text=True,
            check=False,
        )
    except OSError:
        return []
    return [line.strip() for line in out.stdout.splitlines() if line.strip()]


def _load_changed_paths(path: str) -> list[str]:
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


def _load_baseline_keys(path: str) -> list[str]:
    if not path:
        return []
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


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Cyber Wallfacer diff-aware PR gate")
    parser.add_argument("--workspace", required=True, help="Path to workspace directory")
    parser.add_argument("--baseline", default="", help="Baseline JSON document of suppressed keys")
    parser.add_argument("--diff-paths", default="", dest="diff_paths", help="Changed-path list file")
    parser.add_argument("--base-ref", default="", dest="base_ref", help="Git base ref for diffing")
    parser.add_argument("--write-baseline", default="", dest="write_baseline", help="Write a baseline here")
    parser.add_argument("--sarif-out", default="", dest="sarif_out", help="Write SARIF 2.1.0 output here")
    parser.add_argument("--json", action="store_true", help="Emit the JSON gate report on stdout")
    args = parser.parse_args(argv)

    manager = LocalWorkspaceManager()
    ws = manager.load_workspace(args.workspace)
    store = SecurityGraph()
    service = WorkspacePipelineService(manager)
    service.sync_and_align(ws, store)
    chains = service.deduce(ws, store)

    changed_paths = _load_changed_paths(args.diff_paths) or _git_changed_paths(args.base_ref)
    baseline_keys = _load_baseline_keys(args.baseline)
    report = evaluate_pr_gate(
        chains,
        baseline_keys=baseline_keys,
        changed_paths=changed_paths or None,
        project_id=ws.project_id,
    )

    if args.write_baseline:
        out = Path(args.write_baseline)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(
            json.dumps(build_baseline(chains), indent=2, ensure_ascii=False),
            encoding="utf-8",
        )

    if args.sarif_out:
        status = manager.get_status(ws, store=store)
        failing_ids = {f.chain_id for f in report.new_findings}
        gated_chains = [c for c in chains if c.chain_id in failing_ids]
        sarif = chains_to_sarif(status, gated_chains)
        sarif["runs"][0].setdefault("properties", {})["gate_passed"] = report.passed
        out = Path(args.sarif_out)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(sarif, indent=2, ensure_ascii=False), encoding="utf-8")

    if args.json:
        print(json.dumps(report.to_dict(), indent=2, ensure_ascii=False))
    else:
        print(
            f"PR gate {'PASS' if report.passed else 'FAIL'} "
            f"({len(report.new_findings)} new, {len(report.baselined_findings)} baselined, "
            f"{len(report.excluded_findings)} excluded)"
        )
        for finding in report.new_findings:
            print(f"  - NEW {finding.chain_id}")
    return 0 if report.passed else 1


if __name__ == "__main__":
    sys.exit(main())
