"""Publish per-layer precision/recall metrics for real products (N4-4).

Runs the offline real-product baseline (N1-5) and writes the publication
document ``benchmarks/real/per_layer_metrics.json``, then prints the Markdown
table that [docs/BENCHMARK.md](../../docs/BENCHMARK.md) renders.

Reproducible command:

    PYTHONPATH=src python3 scripts/run_per_layer_metrics.py \
        --fixtures benchmarks/real/fixtures.json
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

_REPO_ROOT = Path(__file__).resolve().parent.parent
if str(_REPO_ROOT / "src") not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT / "src"))

from wallfacer.service.per_layer_metrics import (  # noqa: E402
    build_per_layer_metrics,
    render_per_layer_markdown,
    write_per_layer_metrics,
)
from wallfacer.service.real_baseline import run_fixture_suite  # noqa: E402


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--fixtures",
        default="benchmarks/real/fixtures.json",
        help="Path to the offline fixture manifest (relative to repo root).",
    )
    parser.add_argument(
        "--out",
        default="benchmarks/real/per_layer_metrics.json",
        help="Where to write the publication document.",
    )
    parser.add_argument(
        "--products",
        nargs="*",
        default=None,
        help="Restrict the publication to these product names.",
    )
    parser.add_argument(
        "--empirical-tier",
        default="static",
        help="Label for the claim strength of these metrics (below compose/lab).",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Print the full publication document as JSON.",
    )
    args = parser.parse_args(argv)

    fixtures_path = Path(args.fixtures)
    if not fixtures_path.is_absolute():
        fixtures_path = _REPO_ROOT / fixtures_path
    doc = json.loads(fixtures_path.read_text(encoding="utf-8"))
    report = run_fixture_suite(doc.get("fixtures") or [], repo_root=_REPO_ROOT)

    out_path = Path(args.out)
    if not out_path.is_absolute():
        out_path = _REPO_ROOT / out_path
    document = build_per_layer_metrics(
        report,
        products=args.products or None,
        empirical_tier=args.empirical_tier,
        empirical=False,
    )
    write_per_layer_metrics(
        report,
        out_path,
        products=args.products or None,
        empirical_tier=args.empirical_tier,
        empirical=False,
    )

    if args.json:
        print(json.dumps(document, indent=2, ensure_ascii=False))
    else:
        print(render_per_layer_markdown(document))
        print(f"\nwrote {out_path.relative_to(_REPO_ROOT)}")
    if not report["all_expected_matched"]:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
