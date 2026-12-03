#!/usr/bin/env python3
"""Quantitative Phase 0 evaluation for Cyber Wallfacer against the OWASP Benchmark.

Phase 0 has two blocks: the deterministic static audit (``collectors/code.py``) and the
LLM-assisted analysis audit (``deduction/code_audit.py``). This runner measures the
**deterministic block** against the OWASP Benchmark's official ground truth and reports
file-level precision / recall / F1 per vulnerability class, plus runtime and idempotency
facts.

Usage::

    PYTHONPATH=src python3 scripts/eval_phase0.py
    PYTHONPATH=src python3 scripts/eval_phase0.py --baseline benchmarks/phase0/baseline.json
    PYTHONPATH=src python3 scripts/eval_phase0.py --fail-on-regression --json /tmp/p0.json
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from wallfacer.collectors.code import CodeCollector
from wallfacer.models import ConnectorMode, ControlLayer, DataSourceConfig, NodeType, RelationType

DEFAULT_CACHE_DIR = ".cache/owasp-benchmark"
DEFAULT_BASELINE = "benchmarks/phase0/baseline.json"

#: OWASP Benchmark category -> vulnerability class claimed by the deterministic auditor.
CATEGORY_TO_VULN_TYPE: dict[str, str] = {
    "sqli": "SQLi",
    "cmdi": "CMD_INJECTION",
    "pathtraver": "PATH_TRAVERSAL",
    "codeinj": "CODE_EXEC",
    "deserialization": "DESERIALIZATION",
}

#: Categories outside the deterministic auditor's claimed coverage (reported separately).
OUT_OF_SCOPE_CATEGORIES: frozenset[str] = frozenset(
    {
        "xss",
        "xxe",
        "ldapi",
        "xpathi",
        "weakrand",
        "hash",
        "securecookie",
        "trustbound",
        "redirect",
    }
)


@dataclass(frozen=True, slots=True)
class Annotation:
    """One ground-truth benchmark case."""

    test_id: str
    category: str
    cwe: int
    is_true_positive: bool
    file: str


@dataclass(slots=True)
class TypeMetrics:
    """File-level confusion counters for one vulnerability class."""

    true_positives: int = 0
    false_positives: int = 0
    false_negatives: int = 0
    wrong_type_detections: int = 0
    examples: list[str] = field(default_factory=list)

    @property
    def precision(self) -> float:
        """Ratio of correctly flagged true cases among all flagged cases."""
        denominator = self.true_positives + self.false_positives
        return self.true_positives / denominator if denominator else 0.0

    @property
    def recall(self) -> float:
        """Ratio of true cases that were flagged."""
        denominator = self.true_positives + self.false_negatives
        return self.true_positives / denominator if denominator else 0.0

    @property
    def f1(self) -> float:
        """Harmonic mean of precision and recall."""
        precision, recall = self.precision, self.recall
        return 2 * precision * recall / (precision + recall) if (precision + recall) else 0.0

    def to_dict(self) -> dict[str, Any]:
        """Serialise the counters and derived ratios."""
        return {
            "true_positives": self.true_positives,
            "false_positives": self.false_positives,
            "false_negatives": self.false_negatives,
            "wrong_type_detections": self.wrong_type_detections,
            "precision": round(self.precision, 4),
            "recall": round(self.recall, 4),
            "f1": round(self.f1, 4),
            "examples": self.examples[:10],
        }


def load_annotations(cache_dir: Path) -> list[Annotation]:
    """Load the derived ground-truth index produced by ``fetch_owasp_benchmark.py``."""
    path = cache_dir / "annotations.jsonl"
    if not path.is_file():
        raise FileNotFoundError(
            f"Annotations missing at {path}; run scripts/fetch_owasp_benchmark.py first."
        )
    annotations: list[Annotation] = []
    for line in path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        payload = json.loads(line)
        annotations.append(
            Annotation(
                test_id=str(payload["test_id"]),
                category=str(payload["category"]),
                cwe=int(payload["cwe"]),
                is_true_positive=bool(payload["is_true_positive"]),
                file=str(payload["file"]),
            )
        )
    return annotations


def _benchmark_root(cache_dir: Path) -> Path:
    root = cache_dir / "BenchmarkPython"
    if not (root / "testcode").is_dir():
        raise FileNotFoundError(
            f"Benchmark checkout missing at {root}; run scripts/fetch_owasp_benchmark.py first."
        )
    return root


def _relation_name(relation: RelationType | str) -> str:
    """Return the wire name of a relation regardless of its runtime type."""
    return relation.value if isinstance(relation, RelationType) else str(relation)


SEMGREP_CONFIG = "p/default"
"""Semgrep rule set used as the primary detection engine for the benchmark harness."""

SEMGREP_BIN = os.environ.get("SEMGREP_BIN", "semgrep")
"""Semgrep executable; override when it lives outside PATH (e.g. a dedicated venv)."""


def _ensure_sarif(benchmark_root: Path) -> Path:
    """Return the benchmark SARIF, running Semgrep once if it has not been generated yet."""
    sarif = benchmark_root / "semgrep.sarif.json"
    if sarif.is_file():
        return sarif
    testcode = benchmark_root / "testcode"
    subprocess.run(
        [
            SEMGREP_BIN,
            "scan",
            "--config",
            SEMGREP_CONFIG,
            "--sarif",
            "--output",
            str(sarif),
            str(testcode),
        ],
        check=True,
        capture_output=True,
        timeout=1800,
    )
    return sarif


def run_static_audit(benchmark_root: Path, project_id: str) -> tuple[dict[str, set[str]], dict[str, Any]]:
    """Run the SARIF ingestion pipeline over the benchmark corpus and collect detections."""
    source_root = benchmark_root / "testcode"
    sarif = _ensure_sarif(benchmark_root)
    config = DataSourceConfig(
        source_id="benchmark-code",
        layer=ControlLayer.CODE,
        provider="semgrep-sarif",
        mode=ConnectorMode.OFFLINE_SNAPSHOT,
        location=str(sarif),
        options={"repo_paths": [str(source_root)]},
    )
    started = time.perf_counter()
    collector = CodeCollector()
    nodes, edges = collector.collect(config, project_id=project_id)
    elapsed = time.perf_counter() - started

    detections: dict[str, set[str]] = {}
    status_counts: dict[str, int] = {}
    for node in nodes:
        if node.node_type != NodeType.CODE_SINK:
            continue
        file_attr = str(node.attributes.get("file", ""))
        vuln_type = str(node.attributes.get("vuln_type", ""))
        if not file_attr or not vuln_type:
            continue
        status = str(node.attributes.get("finding_status") or "candidate")
        status_counts[status] = status_counts.get(status, 0) + 1
        if status != "candidate":
            # Only findings that survived taint analysis and mitigation checks
            # are scored as detections; the rest are tracked separately.
            continue
        detections.setdefault(Path(file_attr).stem, set()).add(vuln_type)

    sink_nodes = [n for n in nodes if n.node_type == NodeType.CODE_SINK]
    vuln_distribution: dict[str, int] = {}
    for node in sink_nodes:
        key = str(node.attributes.get("vuln_type", "UNKNOWN"))
        vuln_distribution[key] = vuln_distribution.get(key, 0) + 1
    unclassified = vuln_distribution.get("UNKNOWN", 0)
    facts = {
        "elapsed_sec": round(elapsed, 3),
        "node_count": len(nodes),
        "edge_count": len(edges),
        "sink_node_count": len(sink_nodes),
        "endpoint_node_count": sum(1 for n in nodes if n.node_type == NodeType.CODE_ENDPOINT),
        "unparsed_file_count": len(collector.unparsed_files),
        "unparsed_file_examples": [name for name, _ in collector.unparsed_files[:5]],
        "vuln_type_distribution": dict(sorted(vuln_distribution.items())),
        "finding_status_distribution": dict(sorted(status_counts.items())),
        "vocabulary_coverage": round(
            1.0 - (unclassified / len(sink_nodes)) if sink_nodes else 0.0, 4
        ),
        "edge_signatures": sorted(
            f"{e.source_id}|{_relation_name(e.relation)}|{e.target_id}" for e in edges
        ),
        "node_signatures": sorted(f"{n.node_id}|{n.node_type.value}" for n in nodes),
    }
    return detections, facts


def evaluate(annotations: list[Annotation], detections: dict[str, set[str]]) -> dict[str, Any]:
    """Compute file-level precision / recall / F1 per class and overall."""
    per_type: dict[str, TypeMetrics] = {}
    out_of_scope_detections: list[str] = []
    out_of_scope_files = 0
    scanned = 0

    for annotation in annotations:
        detected = detections.get(annotation.test_id, set())
        if annotation.category in OUT_OF_SCOPE_CATEGORIES:
            out_of_scope_files += 1
            if detected:
                out_of_scope_detections.append(
                    f"{annotation.test_id}:{sorted(detected)}"
                )
            continue
        expected_type = CATEGORY_TO_VULN_TYPE.get(annotation.category)
        if expected_type is None:
            continue
        scanned += 1
        metrics = per_type.setdefault(expected_type, TypeMetrics())
        if annotation.is_true_positive:
            if expected_type in detected:
                metrics.true_positives += 1
            elif detected:
                metrics.false_negatives += 1
                metrics.wrong_type_detections += 1
                metrics.examples.append(f"{annotation.test_id}->{sorted(detected)}")
            else:
                metrics.false_negatives += 1
        else:
            if detected:
                metrics.false_positives += 1
                metrics.examples.append(f"{annotation.test_id}->{sorted(detected)}")

    overall = TypeMetrics()
    for metrics in per_type.values():
        overall.true_positives += metrics.true_positives
        overall.false_positives += metrics.false_positives
        overall.false_negatives += metrics.false_negatives
        overall.wrong_type_detections += metrics.wrong_type_detections

    return {
        "in_scope_cases": scanned,
        "out_of_scope_files": out_of_scope_files,
        "out_of_scope_detections": len(out_of_scope_detections),
        "out_of_scope_examples": out_of_scope_detections[:10],
        "per_type": {name: metrics.to_dict() for name, metrics in sorted(per_type.items())},
        "overall": overall.to_dict(),
    }


def build_report(cache_dir: Path) -> dict[str, Any]:
    """Run the whole evaluation and return the report payload."""
    benchmark_root = _benchmark_root(cache_dir)
    annotations = load_annotations(cache_dir)
    detections, facts = run_static_audit(benchmark_root, project_id="phase0-benchmark")
    metrics = evaluate(annotations, detections)
    edge_signatures = facts.pop("edge_signatures")
    node_signatures = facts.pop("node_signatures")
    second_detections, second_facts = run_static_audit(benchmark_root, project_id="phase0-benchmark")
    idempotent = (
        second_detections == detections
        and second_facts["node_signatures"] == node_signatures
        and second_facts["edge_signatures"] == edge_signatures
    )
    facts.pop("node_signatures", None)
    facts.pop("edge_signatures", None)
    return {
        "harness": "phase0-sast-v2-semgrep",
        "engine": {
            "name": "semgrep",
            "config": SEMGREP_CONFIG,
            "bin": SEMGREP_BIN,
        },
        "corpus": {
            "name": "OWASP Benchmark for Python",
            "commit": "f1291485808b66e20ddb6b01b10dc71b3df8c8ba",
            "license": "GPL-3.0",
            "vendored": False,
        },
        "runtime": facts,
        "idempotent": idempotent,
        "metrics": metrics,
    }


def build_baseline(report: dict[str, Any]) -> dict[str, Any]:
    """Reduce a report to the stable subset used for regression comparison."""
    runtime = dict(report.get("runtime", {}))
    runtime.pop("elapsed_sec", None)
    metrics = report.get("metrics", {})
    per_type = {
        name: {key: value for key, value in metrics.get("per_type", {}).get(name, {}).items() if key != "examples"}
        for name in metrics.get("per_type", {})
    }
    overall = {key: value for key, value in metrics.get("overall", {}).items() if key != "examples"}
    return {
        "harness": report.get("harness"),
        "corpus": report.get("corpus"),
        "runtime": runtime,
        "idempotent": report.get("idempotent"),
        "metrics": {
            "in_scope_cases": metrics.get("in_scope_cases"),
            "out_of_scope_files": metrics.get("out_of_scope_files"),
            "out_of_scope_detections": metrics.get("out_of_scope_detections"),
            "per_type": per_type,
            "overall": overall,
        },
    }


def compare_to_baseline(report: dict[str, Any], baseline: dict[str, Any]) -> list[str]:
    """Return human-readable regression descriptions (empty when no regression)."""
    regressions: list[str] = []
    unparsed = int(report.get("runtime", {}).get("unparsed_file_count", 0))
    if unparsed:
        regressions.append(
            f"runtime.unparsed_file_count regressed: {unparsed} files could not be analysed"
        )
    coverage = float(report.get("runtime", {}).get("vocabulary_coverage", 0.0))
    baseline_coverage = float(baseline.get("runtime", {}).get("vocabulary_coverage", 0.0))
    if coverage + 1e-9 < baseline_coverage:
        regressions.append(
            f"runtime.vocabulary_coverage regressed: {coverage} < baseline {baseline_coverage}"
        )
    current = report.get("metrics", {}).get("overall", {})
    expected = baseline.get("metrics", {}).get("overall", {})
    for key in ("precision", "recall", "f1"):
        current_value = float(current.get(key, 0.0))
        expected_value = float(expected.get(key, 0.0))
        if current_value + 1e-9 < expected_value:
            regressions.append(
                f"overall.{key} regressed: {current_value:.4f} < baseline {expected_value:.4f}"
            )
    current_per_type = report.get("metrics", {}).get("per_type", {})
    expected_per_type = baseline.get("metrics", {}).get("per_type", {})
    for name, expected_metrics in expected_per_type.items():
        actual_metrics = current_per_type.get(name)
        if actual_metrics is None:
            regressions.append(f"per_type.{name} disappeared from the report")
            continue
        for key in ("precision", "recall", "f1"):
            actual_value = float(actual_metrics.get(key, 0.0))
            expected_value = float(expected_metrics.get(key, 0.0))
            if actual_value + 1e-9 < expected_value:
                regressions.append(
                    f"per_type.{name}.{key} regressed: {actual_value:.4f} < baseline "
                    f"{expected_value:.4f}"
                )
    return regressions


def main(argv: list[str] | None = None) -> int:
    """CLI entry point for the Phase 0 evaluation runner."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cache-dir", default=DEFAULT_CACHE_DIR)
    parser.add_argument("--baseline", default=None)
    parser.add_argument("--json", default=None, help="Write the JSON report to this path")
    parser.add_argument(
        "--write-baseline",
        default=None,
        help="Write the stable baseline subset of this report to the given path",
    )
    parser.add_argument(
        "--fail-on-regression",
        action="store_true",
        help="Exit non-zero when the report regresses against the baseline",
    )
    args = parser.parse_args(argv)

    cache_dir = Path(args.cache_dir).resolve()
    try:
        report = build_report(cache_dir)
    except (FileNotFoundError, ValueError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    overall = report["metrics"]["overall"]
    runtime = report["runtime"]
    print("Phase 0 static audit — OWASP Benchmark")
    print(
        f"  corpus      : {report['metrics']['in_scope_cases']} in-scope cases "
        f"({report['metrics']['out_of_scope_files']} out-of-scope files)"
    )
    print(
        f"  detections  : {runtime['sink_node_count']} sinks / "
        f"{runtime['endpoint_node_count']} endpoints / {runtime['node_count']} nodes"
    )
    print(f"  elapsed     : {runtime['elapsed_sec']}s  idempotent: {report['idempotent']}")
    print(
        f"  overall     : P={overall['precision']:.4f} R={overall['recall']:.4f} "
        f"F1={overall['f1']:.4f} (TP={overall['true_positives']} "
        f"FP={overall['false_positives']} FN={overall['false_negatives']})"
    )
    for name, metrics in report["metrics"]["per_type"].items():
        print(
            f"    - {name:<16} P={metrics['precision']:.4f} R={metrics['recall']:.4f} "
            f"F1={metrics['f1']:.4f} (TP={metrics['true_positives']} "
            f"FP={metrics['false_positives']} FN={metrics['false_negatives']})"
        )
    print(
        f"  out-of-scope detections: {report['metrics']['out_of_scope_detections']} "
        f"(not scored)"
    )
    unparsed = int(runtime.get("unparsed_file_count", 0))
    if unparsed:
        print(
            f"  WARNING: {unparsed} corpus files could not be parsed by this interpreter "
            f"(examples: {runtime.get('unparsed_file_examples')})",
        )
    print(
        f"  vocabulary  : coverage={runtime.get('vocabulary_coverage')} "
        f"distribution={runtime.get('vuln_type_distribution')}"
    )
    print(f"  finding status: {runtime.get('finding_status_distribution')}")

    if args.json:
        Path(args.json).write_text(
            json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
        )
        print(f"  report      : {args.json}")

    if args.write_baseline:
        baseline_path = Path(args.write_baseline)
        baseline_path.parent.mkdir(parents=True, exist_ok=True)
        baseline_path.write_text(
            json.dumps(build_baseline(report), indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )
        print(f"  baseline    : {baseline_path}")

    if args.baseline:
        baseline_path = Path(args.baseline)
        if not baseline_path.is_file():
            print(f"Error: baseline not found: {baseline_path}", file=sys.stderr)
            return 2
        baseline = json.loads(baseline_path.read_text(encoding="utf-8"))
        regressions = compare_to_baseline(report, baseline)
        if regressions:
            print("Phase 0 regression detected:", file=sys.stderr)
            for line in regressions:
                print(f"  - {line}", file=sys.stderr)
            if args.fail_on_regression:
                return 1
        else:
            print("  baseline    : no regression")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
