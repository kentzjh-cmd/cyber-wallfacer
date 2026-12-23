"""N4-4: per-layer precision/recall evaluation published for real products."""

from __future__ import annotations

import json
import unittest
from pathlib import Path

from wallfacer.service import (
    EMPIRICAL_TIER_ORDER,
    PER_LAYER_METRICS_SCHEMA_VERSION,
    build_per_layer_metrics,
    render_per_layer_markdown,
    write_per_layer_metrics,
)
from wallfacer.service.real_baseline import run_fixture_suite

_REPO_ROOT = Path(__file__).resolve().parent.parent
_FIXTURES = _REPO_ROOT / "benchmarks" / "real" / "fixtures.json"
_PUBLISHED = _REPO_ROOT / "benchmarks" / "real" / "per_layer_metrics.json"
_SCRIPT = _REPO_ROOT / "scripts" / "run_per_layer_metrics.py"
_BENCHMARK = _REPO_ROOT / "docs" / "BENCHMARK.md"


class PublishedPerLayerMetricsTests(unittest.TestCase):
    def _document(self) -> dict:
        return json.loads(_PUBLISHED.read_text(encoding="utf-8"))

    def test_publication_file_exists_with_expected_schema(self) -> None:
        self.assertTrue(_PUBLISHED.is_file())
        document = self._document()
        self.assertEqual(
            document["schema_version"], PER_LAYER_METRICS_SCHEMA_VERSION
        )
        self.assertTrue(document["all_expected_matched"])

    def test_at_least_two_real_products_are_published(self) -> None:
        document = self._document()
        self.assertGreaterEqual(len(document["products"]), 2)
        self.assertIn("ruoyi-vue", document["products"])
        self.assertIn("juice-shop", document["products"])

    def test_every_published_entry_has_recall_and_precision_per_layer(self) -> None:
        document = self._document()
        for entry in document["entries"]:
            self.assertTrue(entry["by_layer"], entry["fixture_id"])
            for layer, metrics in entry["by_layer"].items():
                self.assertEqual(metrics["layer"], layer)
                self.assertIn("recall", metrics)
                self.assertIn("precision", metrics)
                self.assertGreaterEqual(metrics["tp"], 0)
                self.assertLessEqual(metrics["tp"], metrics["expected"])

    def test_publication_matches_a_fresh_baseline_run(self) -> None:
        document = self._document()
        fixtures = json.loads(_FIXTURES.read_text(encoding="utf-8"))["fixtures"]
        report = run_fixture_suite(fixtures, repo_root=_REPO_ROOT)
        fresh = build_per_layer_metrics(report)
        self.assertEqual(document["entries"], fresh["entries"])
        self.assertEqual(document["products"], fresh["products"])

    def test_optional_empirical_tiers_stay_below_compose_and_lab(self) -> None:
        self.assertEqual(EMPIRICAL_TIER_ORDER, ("rule", "twin", "compose", "lab"))
        document = self._document()
        self.assertFalse(document["empirical"])
        self.assertIsNone(document["empirical_tier"])

    def test_empirical_tier_rank_is_recorded_lower_than_compose(self) -> None:
        report = {
            "all_expected_matched": True,
            "results": [
                {
                    "fixture_id": "f",
                    "product": "p",
                    "is_non_code": False,
                    "chain_count": 1,
                    "noise_reduction": 1.0,
                    "by_layer": {
                        "cloud": {
                            "layer": "cloud",
                            "expected": 1,
                            "found": 1,
                            "tp": 1,
                            "recall": 1.0,
                            "precision": 1.0,
                        }
                    },
                }
            ],
        }
        document = build_per_layer_metrics(
            report, empirical=True, empirical_tier="rule"
        )
        self.assertTrue(document["empirical"])
        self.assertLess(
            document["empirical_tier_rank"], EMPIRICAL_TIER_ORDER.index("compose")
        )

    def test_render_markdown_lists_every_layer_row(self) -> None:
        document = self._document()
        markdown = render_per_layer_markdown(document)
        self.assertIn("| Product | Fixture | Layer | Expected | Found | TP | Recall | Precision |", markdown)
        rows = [line for line in markdown.splitlines() if line.startswith("| ")][2:]
        expected_rows = sum(len(e["by_layer"]) for e in document["entries"])
        self.assertEqual(len(rows), expected_rows)

    def test_publisher_script_exists(self) -> None:
        self.assertTrue(_SCRIPT.is_file())

    def test_benchmark_doc_publishes_the_per_layer_metrics(self) -> None:
        text = _BENCHMARK.read_text(encoding="utf-8")
        self.assertIn("per_layer_metrics.json", text)
        self.assertIn("Per-Layer Precision/Recall", text)


class WritePerLayerMetricsTests(unittest.TestCase):
    def test_write_round_trips(self) -> None:
        import tempfile

        report = {
            "all_expected_matched": True,
            "results": [
                {
                    "fixture_id": "fx",
                    "product": "prod",
                    "is_non_code": False,
                    "chain_count": 2,
                    "noise_reduction": 0.5,
                    "by_layer": {
                        "code": {
                            "layer": "code",
                            "expected": 1,
                            "found": 2,
                            "tp": 1,
                            "recall": 1.0,
                            "precision": 0.5,
                        }
                    },
                }
            ],
        }
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "nested" / "metrics.json"
            written = write_per_layer_metrics(report, target)
            self.assertEqual(written, target)
            document = json.loads(target.read_text(encoding="utf-8"))
            self.assertEqual(document["schema_version"], PER_LAYER_METRICS_SCHEMA_VERSION)
            self.assertEqual(document["products"], ["prod"])


if __name__ == "__main__":
    unittest.main()
