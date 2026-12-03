"""Tests for the 20-case quantitative evaluation benchmark suite and regression comparator."""

from __future__ import annotations

import importlib.util
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any

_REPO_ROOT = Path(__file__).resolve().parents[1]
_RUN_EVAL_PATH = _REPO_ROOT / "scripts" / "run_eval.py"
_SUITE_PATH = _REPO_ROOT / "benchmarks" / "eval" / "cases.json"
_BASELINE_PATH = _REPO_ROOT / "benchmarks" / "eval" / "baseline.json"


def _load_run_eval() -> Any:
    spec = importlib.util.spec_from_file_location("wallfacer_run_eval", _RUN_EVAL_PATH)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load {_RUN_EVAL_PATH}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


class TestEvalBenchmark(unittest.TestCase):
    def test_20_case_suite_passes_and_matches_baseline_thresholds(self) -> None:
        run_eval = _load_run_eval()
        report = run_eval.run_suite(_SUITE_PATH)
        summary = report["summary"]

        self.assertEqual(summary["total_cases"], 20)
        self.assertEqual(summary["passed_cases"], 20, msg=f"Failures: {report['cases']}")
        self.assertEqual(summary["recall"], 1.0)
        self.assertEqual(summary["fpr"], 0.0)
        self.assertEqual(summary["gate_verdict_accuracy"], 1.0)
        self.assertGreaterEqual(summary["waf_triggered"], 4)
        self.assertGreaterEqual(summary["unexecuted_probes"], 1)
        self.assertLessEqual(summary["wasted_probes"], summary["probes_sent"])

        with tempfile.TemporaryDirectory() as tmp:
            exit_code = run_eval.main(
                [
                    "--suite",
                    str(_SUITE_PATH),
                    "--baseline",
                    str(_BASELINE_PATH),
                    "--fail-on-regression",
                    "--format",
                    "json",
                    "--output",
                    str(Path(tmp) / "eval_check.json"),
                ]
            )
        self.assertEqual(exit_code, 0)

    def test_compare_against_baseline_detects_recall_and_fpr_regressions(self) -> None:
        run_eval = _load_run_eval()
        baseline = {
            "summary": {
                "total_cases": 20,
                "passed_cases": 20,
                "recall": 1.0,
                "fpr": 0.0,
                "gate_verdict_accuracy": 1.0,
                "wasted_probe_rate": 0.1,
                "total_tokens": 0,
            }
        }
        regressed = {
            "summary": {
                "total_cases": 20,
                "passed_cases": 18,
                "recall": 0.85,
                "fpr": 0.1,
                "gate_verdict_accuracy": 0.9,
                "wasted_probe_rate": 0.25,
                "total_tokens": 500,
            }
        }

        ok, regressions, deltas = run_eval.compare_against_baseline(regressed, baseline)
        self.assertFalse(ok)
        self.assertGreaterEqual(len(regressions), 4)
        self.assertEqual(deltas["recall_delta"], -0.15)
        self.assertEqual(deltas["fpr_delta"], 0.1)


if __name__ == "__main__":
    unittest.main()
