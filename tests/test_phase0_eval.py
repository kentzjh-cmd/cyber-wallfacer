"""Unit tests for the Phase 0 evaluation harness (scoring, baseline, and ratchets)."""

from __future__ import annotations

import importlib.util
import io
import sys
import unittest
from pathlib import Path
from typing import Any
from unittest.mock import patch

_SCRIPT_PATH = Path(__file__).resolve().parent.parent / "scripts" / "eval_phase0.py"


def _load_eval_phase0() -> Any:
    spec = importlib.util.spec_from_file_location("eval_phase0_under_test", _SCRIPT_PATH)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


eval_phase0 = _load_eval_phase0()


class Phase0EvaluateTests(unittest.TestCase):
    """Verify per-class scoring isolates unrelated UNKNOWN findings."""

    def test_unknown_findings_do_not_inflate_fp_or_wrong_type(self) -> None:
        annotations = [
            eval_phase0.Annotation("Test001", "sqli", 89, True, "testcode/Test001.py"),
            eval_phase0.Annotation("Test002", "sqli", 89, False, "testcode/Test002.py"),
            eval_phase0.Annotation("Test003", "pathtraver", 22, True, "testcode/Test003.py"),
            eval_phase0.Annotation("Test004", "pathtraver", 22, True, "testcode/Test004.py"),
            eval_phase0.Annotation("Test005", "cmdi", 78, False, "testcode/Test005.py"),
        ]
        detections = {
            "Test001": {"SQLi"},
            "Test002": {"UNKNOWN"},  # e.g. secure-set-cookie on a SQLi negative case
            "Test003": {"UNKNOWN"},  # missed PATH_TRAVERSAL, only cookie rule fired
            "Test004": {"CMD_INJECTION"},  # genuine wrong-type detection
            "Test005": {"CMD_INJECTION"},  # genuine same-type FP
        }
        result = eval_phase0.evaluate(annotations, detections)
        per_type = result["per_type"]

        self.assertEqual(per_type["SQLi"]["true_positives"], 1)
        self.assertEqual(per_type["SQLi"]["false_positives"], 0)
        self.assertEqual(per_type["SQLi"]["precision"], 1.0)

        self.assertEqual(per_type["PATH_TRAVERSAL"]["false_negatives"], 2)
        self.assertEqual(per_type["PATH_TRAVERSAL"]["wrong_type_detections"], 1)

        self.assertEqual(per_type["CMD_INJECTION"]["false_positives"], 1)
        self.assertEqual(result["overall"]["false_positives"], 1)


class Phase0RatchetTests(unittest.TestCase):
    """Verify baseline serialization and CALLS-edge / metric regression checks."""

    def _sample_report(self) -> dict[str, Any]:
        return {
            "harness": "phase0-sast-v2-semgrep",
            "engine": {"name": "Semgrep OSS", "version": "1.188.0", "config": "p/default"},
            "corpus": {"name": "OWASP Benchmark for Python"},
            "runtime": {
                "elapsed_sec": 4.2,
                "unparsed_file_count": 0,
                "vocabulary_coverage": 0.65,
                "linked_sink_count": 462,
                "calls_edge_count": 920,
            },
            "idempotent": True,
            "metrics": {
                "in_scope_cases": 311,
                "out_of_scope_files": 919,
                "out_of_scope_detections": 214,
                "per_type": {
                    "SQLi": {
                        "precision": 1.0,
                        "recall": 1.0,
                        "f1": 1.0,
                        "examples": ["x"],
                    }
                },
                "overall": {
                    "precision": 0.5,
                    "recall": 0.43,
                    "f1": 0.46,
                    "examples": ["y"],
                },
            },
        }

    def test_build_baseline_preserves_engine_and_strips_volatile_fields(self) -> None:
        baseline = eval_phase0.build_baseline(self._sample_report())
        self.assertEqual(
            baseline["engine"],
            {"name": "Semgrep OSS", "version": "1.188.0", "config": "p/default"},
        )
        self.assertNotIn("elapsed_sec", baseline["runtime"])
        self.assertNotIn("examples", baseline["metrics"]["overall"])
        self.assertNotIn("examples", baseline["metrics"]["per_type"]["SQLi"])

    def test_compare_to_baseline_catches_broken_calls_edges(self) -> None:
        report = self._sample_report()
        baseline = eval_phase0.build_baseline(report)
        self.assertEqual(eval_phase0.compare_to_baseline(report, baseline), [])

        broken = self._sample_report()
        broken["runtime"]["calls_edge_count"] = 0
        broken["runtime"]["linked_sink_count"] = 0
        regressions = eval_phase0.compare_to_baseline(broken, baseline)
        self.assertTrue(any("calls_edge_count" in item for item in regressions))
        self.assertTrue(any("linked_sink_count" in item for item in regressions))


class Phase0ComparabilityTests(unittest.TestCase):
    """Verify an unparsable corpus is reported as incomparable, not as a regression."""

    def test_split_unparsed_files_separates_interpreter_from_collector(self) -> None:
        interpreter, collector = eval_phase0.split_unparsed_files(
            [
                ("testcode/A.py", "SyntaxError: invalid syntax"),
                ("testcode/B.py", "Unreadable: [Errno 2] No such file or directory"),
            ]
        )
        self.assertEqual(interpreter, ["testcode/A.py"])
        self.assertEqual(collector, ["testcode/B.py"])

    def _baseline(self) -> dict[str, Any]:
        return {"runtime": {"unparsed_file_count": 0}}

    def test_interpreter_gap_is_not_comparable(self) -> None:
        report = {
            "runtime": {
                "unparsed_file_count": 470,
                "unparsed_interpreter_file_count": 470,
                "unparsed_collector_file_count": 0,
            }
        }
        message = eval_phase0.detect_incomparability(report, self._baseline())
        self.assertIsNotNone(message)
        assert message is not None
        self.assertIn("not comparable", message)
        self.assertIn("3.12", message)

    def test_collector_defect_stays_a_regression(self) -> None:
        report = {
            "runtime": {
                "unparsed_file_count": 3,
                "unparsed_interpreter_file_count": 2,
                "unparsed_collector_file_count": 1,
            }
        }
        self.assertIsNone(eval_phase0.detect_incomparability(report, self._baseline()))

    def test_comparable_run_is_not_flagged(self) -> None:
        report = {
            "runtime": {
                "unparsed_file_count": 0,
                "unparsed_interpreter_file_count": 0,
                "unparsed_collector_file_count": 0,
            }
        }
        self.assertIsNone(eval_phase0.detect_incomparability(report, self._baseline()))

    def test_baseline_with_unparsed_files_stays_comparable(self) -> None:
        baseline = {"runtime": {"unparsed_file_count": 470}}
        report = {
            "runtime": {
                "unparsed_file_count": 470,
                "unparsed_interpreter_file_count": 470,
                "unparsed_collector_file_count": 0,
            }
        }
        self.assertIsNone(eval_phase0.detect_incomparability(report, baseline))


class Phase0CallsEdgeMetricTests(unittest.TestCase):
    """The CALLS-edge ratchet must count connectivity, not duplicated emission."""

    def _calls_edge(self, source: str, target: str) -> Any:
        from wallfacer.models import RelationType, SecurityEdge

        return SecurityEdge(
            source_id=source,
            target_id=target,
            relation=RelationType.CALLS,
            project_id="p",
        )

    def test_unique_calls_pairs_collapse_duplicated_calls_edges(self) -> None:
        edges = [
            self._calls_edge("ep:get:/a", "sink-1"),
            self._calls_edge("ep:get:/a", "sink-1"),
            self._calls_edge("ep:get:/b", "sink-1"),
        ]
        pairs = eval_phase0.unique_calls_pairs(edges)
        self.assertEqual(
            pairs,
            {("ep:get:/a", "sink-1"), ("ep:get:/b", "sink-1")},
        )

    def test_unique_edge_keys_collapse_duplicated_edges(self) -> None:
        edges = [
            self._calls_edge("ep:get:/a", "sink-1"),
            self._calls_edge("ep:get:/a", "sink-1"),
        ]
        self.assertEqual(len(eval_phase0.unique_edge_keys(edges)), 1)

    def test_calls_edge_count_is_measured_on_unique_pairs(self) -> None:
        """Duplicated edges must not inflate the recorded ratchet metric."""
        edges = [
            self._calls_edge("ep:get:/a", "sink-1"),
            self._calls_edge("ep:get:/a", "sink-1"),
            self._calls_edge("ep:get:/b", "sink-1"),
        ]
        self.assertEqual(len(eval_phase0.unique_calls_pairs(edges)), 2)
        self.assertEqual(len(edges), 3)


class EvalPhase0RegressionCompareTests(unittest.TestCase):
    """Regression tests for this domain."""

    @staticmethod
    def _load_eval_phase0() -> Any:
        script_path = Path(__file__).resolve().parent.parent / "scripts" / "eval_phase0.py"
        spec = importlib.util.spec_from_file_location("wallfacer_eval_phase0", script_path)
        assert spec is not None and spec.loader is not None
        module = importlib.util.module_from_spec(spec)
        sys.modules["wallfacer_eval_phase0"] = module
        spec.loader.exec_module(module)
        return module

    def test_compare_to_baseline_flags_non_idempotent_regression(self) -> None:
        mod = self._load_eval_phase0()
        baseline = {
            "idempotent": True,
            "runtime": {"linked_sink_count": 1, "calls_edge_count": 1, "vocabulary_coverage": 1.0},
            "metrics": {"overall": {"precision": 0.5, "recall": 0.5, "f1": 0.5}, "per_type": {}},
        }
        report = {
            "idempotent": False,
            "runtime": {
                "unparsed_file_count": 0,
                "linked_sink_count": 1,
                "calls_edge_count": 1,
                "vocabulary_coverage": 1.0,
            },
            "metrics": {"overall": {"precision": 0.5, "recall": 0.5, "f1": 0.5}, "per_type": {}},
        }
        regressions = mod.compare_to_baseline(report, baseline)
        self.assertTrue(any("idempotent" in item for item in regressions), regressions)

    @staticmethod
    def _load_eval_phase0() -> Any:
        script_path = Path(__file__).resolve().parent.parent / "scripts" / "eval_phase0.py"
        spec = importlib.util.spec_from_file_location("wallfacer_eval_phase0", script_path)
        assert spec is not None and spec.loader is not None
        module = importlib.util.module_from_spec(spec)
        sys.modules["wallfacer_eval_phase0"] = module
        spec.loader.exec_module(module)
        return module

    def test_fail_on_regression_defaults_to_default_baseline(self) -> None:
        mod = self._load_eval_phase0()
        fake_report = {
            "idempotent": True,
            "runtime": {
                "elapsed_sec": 0.1,
                "sink_node_count": 0,
                "linked_sink_count": 0,
                "calls_edge_count": 0,
                "endpoint_node_count": 0,
                "node_count": 0,
                "unparsed_file_count": 0,
                "vocabulary_coverage": 1.0,
                "vuln_type_distribution": {},
            },
            "metrics": {
                "in_scope_cases": 1,
                "out_of_scope_files": 0,
                "out_of_scope_detections": 0,
                "per_type": {},
                "overall": {
                    "precision": 0.0,
                    "recall": 0.0,
                    "f1": 0.0,
                    "true_positives": 0,
                    "false_positives": 0,
                    "false_negatives": 1,
                },
            },
        }
        stderr_buf = io.StringIO()
        stdout_buf = io.StringIO()
        with (
            patch.object(mod, "build_report", return_value=fake_report),
            patch("sys.stderr", stderr_buf),
            patch("sys.stdout", stdout_buf),
        ):
            exit_code = mod.main(["--fail-on-regression"])
        self.assertEqual(exit_code, 1)
        self.assertIn("Phase 0 regression detected", stderr_buf.getvalue())


if __name__ == "__main__":
    unittest.main()
