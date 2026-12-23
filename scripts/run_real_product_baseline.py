"""Offline real-product precision baseline runner (N1-5).

Runs the deterministic core over the offline real-product snapshots in
`benchmarks/real/fixtures.json` with no Docker and no LLM, and reports
per-layer recall/precision and noise reduction. Exits non-zero when any
annotated expected finding is not matched, so CI fails on a regression.

Reproducible command (also in `benchmarks/real/README.md`):

    PYTHONPATH=src python3 scripts/run_real_product_baseline.py \
        --fixtures benchmarks/real/fixtures.json --json
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

_REPO_ROOT = Path(__file__).resolve().parent.parent
if str(_REPO_ROOT / "src") not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT / "src"))

from wallfacer.service.real_baseline import run_fixture_suite  # noqa: E402


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--fixtures",
        default="benchmarks/real/fixtures.json",
        help="Path to the offline fixture manifest (relative to repo root).",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit the full JSON report instead of a text summary.",
    )
    parser.add_argument(
        "--fail-on-miss",
        action="store_true",
        default=True,
        help="Exit non-zero when any annotated expected finding is not matched.",
    )
    args = parser.parse_args(argv)

    fixtures_path = Path(args.fixtures)
    if not fixtures_path.is_absolute():
        fixtures_path = _REPO_ROOT / fixtures_path
    doc = json.loads(fixtures_path.read_text(encoding="utf-8"))
    report = run_fixture_suite(doc.get("fixtures") or [], repo_root=_REPO_ROOT)

    if args.json:
        print(json.dumps(report, indent=2, ensure_ascii=False))
    else:
        for result in report["results"]:
            kind = "non-code" if result["is_non_code"] else "code"
            print(
                f"- {result['fixture_id']} ({kind}, {result['product']}): "
                f"recall={result['recall']:.2f} precision={result['precision']:.2f} "
                f"noise_reduction={result['noise_reduction']:.2f} "
                f"chains={result['chain_count']} no_route={result['no_route_count']}"
            )
            for layer, metrics in result["by_layer"].items():
                print(
                    f"    layer={layer} expected={metrics['expected']} "
                    f"found={metrics['found']} recall={metrics['recall']:.2f} "
                    f"precision={metrics['precision']:.2f}"
                )
        print(f"all_expected_matched={report['all_expected_matched']}")

    if args.fail_on_miss and not report["all_expected_matched"]:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
