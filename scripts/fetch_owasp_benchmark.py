#!/usr/bin/env python3
"""Materialise the OWASP Benchmark (Python) corpus for Phase 0 quantitative evaluation.

The OWASP Benchmark is licensed under GPLv3, therefore **no benchmark source file is
vendored into this repository**. Instead this script clones the upstream repository at a
pinned commit into a git-ignored cache directory and derives a machine-readable ground
truth index (``annotations.jsonl``) from the upstream ``expectedresults-0.1.csv``.

Usage::

    python3 scripts/fetch_owasp_benchmark.py                # clone/refresh cache
    python3 scripts/fetch_owasp_benchmark.py --check-only   # verify cache only
    python3 scripts/fetch_owasp_benchmark.py --cache-dir .cache/owasp-benchmark

The derived index carries only *facts* (test id, category, CWE, ground-truth label) and is
regenerated on demand; it is never committed.
"""

from __future__ import annotations

import argparse
import csv
import json
import shutil
import subprocess
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

BENCHMARK_REPO = "https://github.com/OWASP-Benchmark/BenchmarkPython.git"
BENCHMARK_COMMIT = "f1291485808b66e20ddb6b01b10dc71b3df8c8ba"
BENCHMARK_LICENSE = "GPL-3.0"
GROUND_TRUTH_CSV = "expectedresults-0.1.csv"
TESTCODE_DIR = "testcode"
ANNOTATION_NAME = "annotations.jsonl"
MANIFEST_NAME = "manifest.json"

_COL_NAME = "# test name"
_CATEGORY_COL = " category"
_REAL_COL = " real vulnerability"
_CWE_COL = " cwe"


@dataclass(frozen=True, slots=True)
class GroundTruth:
    """One OWASP Benchmark test case with its official ground-truth label."""

    test_id: str
    category: str
    cwe: int
    is_true_positive: bool
    file: str


def _run_git(args: list[str], cwd: Path | None = None) -> None:
    result = subprocess.run(  # noqa: S603
        ["git", *args],
        cwd=str(cwd) if cwd is not None else None,
        capture_output=True,
        text=True,
        check=False,
    )
    if result.returncode != 0:
        raise RuntimeError(f"git {' '.join(args)} failed: {result.stderr.strip()}")


def ensure_checkout(cache_dir: Path, *, offline: bool = False) -> Path:
    """Clone or update the pinned benchmark checkout inside ``cache_dir`` and return it."""
    repo_dir = cache_dir / "BenchmarkPython"
    if offline:
        if not (repo_dir / GROUND_TRUTH_CSV).is_file():
            raise FileNotFoundError(
                f"Benchmark checkout missing at {repo_dir}; run without --offline to fetch it."
            )
        return repo_dir

    if repo_dir.exists():
        shutil.rmtree(repo_dir)
    cache_dir.mkdir(parents=True, exist_ok=True)
    print(f"[phase0] cloning {BENCHMARK_REPO} -> {repo_dir}")
    _run_git(["clone", "--quiet", BENCHMARK_REPO, str(repo_dir)])
    print(f"[phase0] checking out pinned commit {BENCHMARK_COMMIT}")
    _run_git(["checkout", "--quiet", BENCHMARK_COMMIT], cwd=repo_dir)
    return repo_dir


def parse_ground_truth(csv_path: Path) -> list[GroundTruth]:
    """Parse the upstream ground-truth CSV into typed records."""
    if not csv_path.is_file():
        raise FileNotFoundError(f"Ground truth CSV not found: {csv_path}")
    records: list[GroundTruth] = []
    with csv_path.open(encoding="utf-8", newline="") as handle:
        for row in csv.DictReader(handle):
            test_id = str(row.get(_COL_NAME, "")).strip()
            category = str(row.get(_CATEGORY_COL, "")).strip()
            real = str(row.get(_REAL_COL, "")).strip().lower()
            cwe_raw = str(row.get(_CWE_COL, "")).strip()
            if not test_id or not category or not cwe_raw:
                continue
            records.append(
                GroundTruth(
                    test_id=test_id,
                    category=category,
                    cwe=int(cwe_raw),
                    is_true_positive=real == "true",
                    file=f"{TESTCODE_DIR}/{test_id}.py",
                )
            )
    if not records:
        raise ValueError(f"No ground truth rows parsed from {csv_path}")
    return records


def write_annotations(cache_dir: Path, records: list[GroundTruth]) -> Path:
    """Write the derived ground-truth index as JSONL and return its path."""
    annotation_path = cache_dir / ANNOTATION_NAME
    with annotation_path.open("w", encoding="utf-8") as handle:
        for record in records:
            handle.write(json.dumps(asdict(record), ensure_ascii=False) + "\n")
    return annotation_path


def write_manifest(cache_dir: Path, repo_dir: Path, records: list[GroundTruth]) -> Path:
    """Write a provenance manifest describing the materialised corpus."""
    manifest = {
        "name": "OWASP Benchmark for Python",
        "repository": BENCHMARK_REPO,
        "commit": BENCHMARK_COMMIT,
        "license": BENCHMARK_LICENSE,
        "vendored": False,
        "source_dir": TESTCODE_DIR,
        "case_count": len(records),
        "true_positive_cases": sum(1 for r in records if r.is_true_positive),
        "false_positive_cases": sum(1 for r in records if not r.is_true_positive),
    }
    manifest_path = cache_dir / MANIFEST_NAME
    manifest_path.write_text(
        json.dumps(manifest, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    return manifest_path


def materialize(cache_dir: Path, *, offline: bool = False) -> dict[str, Any]:
    """Materialise the benchmark corpus and derived annotations, returning the manifest."""
    repo_dir = ensure_checkout(cache_dir, offline=offline)
    records = parse_ground_truth(repo_dir / GROUND_TRUTH_CSV)
    write_annotations(cache_dir, records)
    manifest_path = write_manifest(cache_dir, repo_dir, records)
    manifest: dict[str, Any] = json.loads(manifest_path.read_text(encoding="utf-8"))
    print(
        f"[phase0] materialised {manifest['case_count']} cases "
        f"({manifest['true_positive_cases']} TP / {manifest['false_positive_cases']} FP-labelled) "
        f"-> {cache_dir}"
    )
    return manifest


def main(argv: list[str] | None = None) -> int:
    """CLI entry point for materialising the benchmark corpus."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--cache-dir",
        default=".cache/owasp-benchmark",
        help="Git-ignored cache directory holding the benchmark checkout",
    )
    parser.add_argument(
        "--check-only",
        action="store_true",
        help="Only verify an existing cache; never touch the network",
    )
    parser.add_argument(
        "--offline",
        action="store_true",
        help="Require an existing cache instead of re-cloning",
    )
    args = parser.parse_args(argv)
    cache_dir = Path(args.cache_dir).resolve()
    try:
        if args.check_only or args.offline:
            repo_dir = ensure_checkout(cache_dir, offline=True)
            records = parse_ground_truth(repo_dir / GROUND_TRUTH_CSV)
            write_annotations(cache_dir, records)
            manifest_path = write_manifest(cache_dir, repo_dir, records)
            print(manifest_path.read_text(encoding="utf-8"))
        else:
            materialize(cache_dir)
    except (FileNotFoundError, RuntimeError, ValueError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
