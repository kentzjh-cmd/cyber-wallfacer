#!/usr/bin/env python3
"""Pure-stdlib LOC & anti-bloat ratchet reporter for Cyber Wallfacer."""

from __future__ import annotations

import argparse
from collections import defaultdict
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
SRC_ROOT = REPO_ROOT / "src" / "wallfacer"
TESTS_ROOT = REPO_ROOT / "tests"

TOTAL_LOC_BUDGET = 75882
PACKAGE_WARN_BUFFER = 150
SOFT_FILE_LOC = 500
MAX_LINE_LENGTH = 160

# Downward-only ceilings for test files already over 1,000 LOC.
# New regressions belong in focused domain test files rather than growing these.
FROZEN_TEST_FILE_BUDGETS: dict[str, int] = {
    "tests/test_code_audit_agent.py": 1506,
    "tests/test_config_recon_agent.py": 1470,
    "tests/test_model_pool.py": 1469,
    "tests/test_live_collectors_and_sandbox.py": 1445,
    "tests/test_live_probe_synthesis.py": 1396,
    "tests/test_collectors_and_bindings.py": 1079,
    "tests/test_context_compiler.py": 1012,
}

# Downward-only per-subpackage LOC ratchet. Lower values after each slimming PR;
# never raise without explicit architectural review.
PACKAGE_LOC_BUDGETS: dict[str, int] = {
    "agentcore": 7328,
    "sandbox": 10490,
    "collectors": 11812,
    "deduction": 10213,
    "cli": 6019,
    "graph": 6141,
    "service": 10620,
    "workspace": 4027,
    "guardrails": 2570,
    "models": 1967,
    "closure": 1961,
    "(root)": 1324,
    "playbooks": 1177,
}


def _count_lines(path: Path) -> int:
    return len(path.read_text(encoding="utf-8").splitlines())


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Report src/ and tests/ LOC against downward-only anti-bloat ratchets."
    )
    parser.add_argument(
        "--strict",
        action="store_true",
        help="Exit 1 if total, per-package budget, or unknown subpackage ratchet is violated.",
    )
    args = parser.parse_args(argv)

    by_pkg: dict[str, int] = defaultdict(int)
    file_stats: list[tuple[int, str]] = []
    line_violations: list[tuple[str, int, int]] = []
    max_line_len = 0
    total_src_loc = 0

    for py_file in sorted(SRC_ROOT.rglob("*.py")):
        rel = py_file.relative_to(SRC_ROOT)
        if "__pycache__" in rel.parts:
            continue
        lines = py_file.read_text(encoding="utf-8").splitlines()
        loc = len(lines)
        total_src_loc += loc
        rel_repo = str(py_file.relative_to(REPO_ROOT))
        for lineno, line in enumerate(lines, 1):
            line_len = len(line)
            if line_len > max_line_len:
                max_line_len = line_len
            if line_len > MAX_LINE_LENGTH:
                line_violations.append((rel_repo, lineno, line_len))
        pkg = "(root)" if len(rel.parts) == 1 else rel.parts[0]
        by_pkg[pkg] += loc
        file_stats.append((loc, rel_repo))

    test_files = [
        p for p in sorted(TESTS_ROOT.rglob("*.py")) if "__pycache__" not in p.relative_to(TESTS_ROOT).parts
    ]
    total_test_loc = sum(_count_lines(p) for p in test_files)

    delta_total = total_src_loc - TOTAL_LOC_BUDGET
    pct = (total_src_loc / TOTAL_LOC_BUDGET) * 100.0 if TOTAL_LOC_BUDGET else 0.0
    max_loc, max_file = max(file_stats, default=(0, "none"))
    soft_count = sum(1 for loc, _ in file_stats if loc > SOFT_FILE_LOC)

    print("Cyber Wallfacer LOC Budget Ratchet Report")
    print("=" * 52)
    print(f"src/wallfacer total : {total_src_loc:,} / {TOTAL_LOC_BUDGET:,} LOC ({pct:.1f}%, delta: {delta_total:+,})")
    print(f"src files           : {len(file_stats)} (largest: {max_file} @ {max_loc:,} LOC; >{SOFT_FILE_LOC} LOC: {soft_count})")
    print(f"max line length     : {max_line_len} / {MAX_LINE_LENGTH} chars (violations: {len(line_violations)})")
    print(f"tests total         : {total_test_loc:,} LOC across {len(test_files)} files")
    print("")
    print(f"{'Subpackage':<14} {'Current':>8} {'Ceiling':>8} {'Delta':>8}  Status")
    print("-" * 52)

    violations: list[str] = []
    warnings: list[str] = []
    tighten_hints: list[str] = []

    all_pkgs = sorted(set(by_pkg) | set(PACKAGE_LOC_BUDGETS), key=lambda p: (-by_pkg.get(p, 0), p))
    for pkg in all_pkgs:
        cur = by_pkg.get(pkg, 0)
        if pkg not in PACKAGE_LOC_BUDGETS:
            violations.append(f"new subpackage '{pkg}' ({cur} LOC) is not in PACKAGE_LOC_BUDGETS")
            print(f"{pkg:<14} {cur:>8,} {'(none)':>8} {'NEW':>8}  FAIL")
            continue
        ceil = PACKAGE_LOC_BUDGETS[pkg]
        delta = cur - ceil
        if cur > ceil + PACKAGE_WARN_BUFFER:
            violations.append(
                f"{pkg}: {cur} LOC > ceiling {ceil} + buffer {PACKAGE_WARN_BUFFER} (+{delta})"
            )
            status = "FAIL"
        elif cur > ceil:
            warnings.append(
                f"{pkg}: {cur} LOC > ceiling {ceil} (+{delta}, within +{PACKAGE_WARN_BUFFER} buffer)"
            )
            status = "WARN"
        elif cur < ceil:
            tighten_hints.append(f"{pkg}: {cur} (lower ceiling from {ceil})")
            status = "SHRINK"
        else:
            status = "OK"
        print(f"{pkg:<14} {cur:>8,} {ceil:>8,} {delta:>+8,}  {status}")

    if total_src_loc > TOTAL_LOC_BUDGET:
        violations.append(f"total: {total_src_loc} LOC > TOTAL_LOC_BUDGET {TOTAL_LOC_BUDGET} (+{delta_total})")

    for rel_repo, lineno, line_len in line_violations:
        violations.append(
            f"line-length: {rel_repo}:{lineno} is {line_len} chars (> {MAX_LINE_LENGTH})"
        )

    for rel_test, ceil in FROZEN_TEST_FILE_BUDGETS.items():
        test_path = REPO_ROOT / rel_test
        if not test_path.exists():
            continue
        cur = _count_lines(test_path)
        if cur > ceil:
            violations.append(f"frozen-test: {rel_test} is {cur} LOC > ceiling {ceil} (+{cur - ceil})")
        elif cur < ceil:
            tighten_hints.append(f"{rel_test}: {cur} (lower frozen ceiling from {ceil})")

    if warnings:
        print("")
        print("Budget warnings (within per-package bugfix buffer):")
        for w in warnings:
            print(f"  [WARN] {w}")

    if tighten_hints:
        print("")
        print("Ratchet can be tightened (packages shrank below ceiling):")
        for hint in tighten_hints:
            print(f"  [HINT] {hint}")

    if violations:
        print("")
        print("BUDGET CHECK FAILED:")
        for v in violations:
            print(f"  [FAIL] {v}")
        return 1 if args.strict else 0

    print("")
    print("Budget check OK.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
