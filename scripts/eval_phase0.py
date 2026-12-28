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
from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from wallfacer.collectors.code import CodeCollector
from wallfacer.models import ConnectorMode, ControlLayer, DataSourceConfig, NodeType, RelationType

DEFAULT_CACHE_DIR = ".cache/owasp-benchmark"
DEFAULT_BASELINE = "benchmarks/phase0/baseline.json"

#: Minimum interpreter that can read the pinned corpus. The corpus contains PEP 701
#: f-strings (nested same-type quotes), which are a SyntaxError before Python 3.12.
MIN_PYTHON_FOR_CORPUS = (3, 12)

#: Exit code used when the run cannot be compared to the baseline at all.
EXIT_NOT_COMPARABLE = 3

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

SEMGREP_VERSION = "1.188.0"
"""Pinned Semgrep release expected by CI for reproducible Phase 0 scoring."""

SEMGREP_BIN = os.environ.get("SEMGREP_BIN", "semgrep")
"""Semgrep executable; override when it lives outside PATH (e.g. a dedicated venv)."""


def _ensure_sarif(cache_dir: Path, benchmark_root: Path, rescan: bool = False) -> Path:
    """Return the benchmark SARIF, running Semgrep once if it has not been generated yet."""
    sarif = cache_dir / "semgrep.sarif.json"
    if sarif.is_file() and not rescan:
        return sarif
    sarif.parent.mkdir(parents=True, exist_ok=True)
    testcode = benchmark_root / "testcode"
    try:
        proc = subprocess.run(
            [
                SEMGREP_BIN,
                "scan",
                "--config",
                SEMGREP_CONFIG,
                "--metrics",
                "off",
                "--disable-version-check",
                "--sarif",
                "--output",
                str(sarif),
                ".",
            ],
            cwd=testcode,
            check=False,
            capture_output=True,
            text=True,
            timeout=1800,
        )
    except subprocess.TimeoutExpired as exc:
        sarif.unlink(missing_ok=True)
        raise RuntimeError("Semgrep scan timed out after 1800s") from exc
    if proc.returncode != 0:
        sarif.unlink(missing_ok=True)
        detail = (proc.stderr or proc.stdout or "").strip()
        if len(detail) > 600:
            detail = detail[-600:]
        raise RuntimeError(
            f"Semgrep scan failed with exit code {proc.returncode}: {detail}"
        )
    return sarif


def unique_calls_pairs(edges: Sequence[Any]) -> set[tuple[str, str]]:
    """Return the unique (source_id, target_id) pairs behind CALLS edges.

    Duplicate CALLS edges are redundant copies of the same endpoint-to-sink
    wiring, so the Phase 0 ratchet must measure **connectivity**, not how many
    times the collector emitted an edge. Counting unique pairs keeps the metric
    stable no matter how the upstream sink clustering groups repeated findings.
    """
    return {
        (edge.source_id, edge.target_id)
        for edge in edges
        if _relation_name(edge.relation) == RelationType.CALLS.value
    }


def unique_edge_keys(edges: Sequence[Any]) -> set[tuple[str, str, str]]:
    """Return the distinct (source_id, target_id, relation) edges."""
    return {(edge.source_id, edge.target_id, _relation_name(edge.relation)) for edge in edges}

def run_static_audit(
    cache_dir: Path,
    benchmark_root: Path,
    project_id: str,
    rescan: bool = False,
) -> tuple[dict[str, set[str]], dict[str, Any]]:
    """Run the SARIF ingestion pipeline over the benchmark corpus and collect detections."""
    source_root = benchmark_root / "testcode"
    sarif = _ensure_sarif(cache_dir, benchmark_root, rescan=rescan)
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
    for node in nodes:
        if node.node_type != NodeType.CODE_SINK:
            continue
        file_attr = str(node.attributes.get("file", ""))
        vuln_type = str(node.attributes.get("vuln_type", ""))
        if not file_attr or not vuln_type:
            continue
        detections.setdefault(Path(file_attr).stem, set()).add(vuln_type)

    sink_nodes = [n for n in nodes if n.node_type == NodeType.CODE_SINK]
    calls_pairs = unique_calls_pairs(edges)
    linked_sink_ids = {target_id for _, target_id in calls_pairs}
    engine_name = (
        str(sink_nodes[0].attributes.get("ruleset") or "semgrep")
        if sink_nodes
        else "semgrep"
    )
    engine_version = (
        str(sink_nodes[0].attributes.get("ruleset_version") or SEMGREP_VERSION)
        if sink_nodes
        else SEMGREP_VERSION
    )
    vuln_distribution: dict[str, int] = {}
    for node in sink_nodes:
        key = str(node.attributes.get("vuln_type", "UNKNOWN"))
        vuln_distribution[key] = vuln_distribution.get(key, 0) + 1
    unclassified = vuln_distribution.get("UNKNOWN", 0)
    interpreter_unparsed, collector_unparsed = split_unparsed_files(collector.unparsed_files)
    facts = {
        "elapsed_sec": round(elapsed, 3),
        "node_count": len(nodes),
        "edge_count": len(unique_edge_keys(edges)),
        "calls_edge_count": len(calls_pairs),
        "linked_sink_count": len(linked_sink_ids),
        "sink_node_count": len(sink_nodes),
        "endpoint_node_count": sum(1 for n in nodes if n.node_type == NodeType.CODE_ENDPOINT),
        "unparsed_file_count": len(collector.unparsed_files),
        "unparsed_file_examples": [name for name, _ in collector.unparsed_files[:5]],
        "unparsed_interpreter_file_count": len(interpreter_unparsed),
        "unparsed_collector_file_count": len(collector_unparsed),
        "unparsed_interpreter_file_examples": interpreter_unparsed[:5],
        "unparsed_collector_file_examples": collector_unparsed[:5],
        "vuln_type_distribution": dict(sorted(vuln_distribution.items())),
        "vocabulary_coverage": round(
            1.0 - (unclassified / len(sink_nodes)) if sink_nodes else 0.0, 4
        ),
        "engine_name": engine_name,
        "engine_version": engine_version,
        "edge_signatures": sorted(
            f"{source}|{relation}|{target}"
            for source, target, relation in unique_edge_keys(edges)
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
            else:
                metrics.false_negatives += 1
                known_other = detected - {"UNKNOWN"}
                if known_other:
                    metrics.wrong_type_detections += 1
                    metrics.examples.append(f"{annotation.test_id}->{sorted(known_other)}")
        else:
            if expected_type in detected:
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


def build_report(cache_dir: Path, rescan: bool = False) -> dict[str, Any]:
    """Run the whole evaluation and return the report payload."""
    benchmark_root = _benchmark_root(cache_dir)
    annotations = load_annotations(cache_dir)
    detections, facts = run_static_audit(
        cache_dir, benchmark_root, project_id="phase0-benchmark", rescan=rescan
    )
    metrics = evaluate(annotations, detections)
    edge_signatures = facts.pop("edge_signatures")
    node_signatures = facts.pop("node_signatures")
    engine_name = str(facts.pop("engine_name", "semgrep"))
    engine_version = str(facts.pop("engine_version", SEMGREP_VERSION))
    second_detections, second_facts = run_static_audit(
        cache_dir, benchmark_root, project_id="phase0-benchmark", rescan=False
    )
    idempotent = (
        second_detections == detections
        and second_facts["node_signatures"] == node_signatures
        and second_facts["edge_signatures"] == edge_signatures
    )
    return {
        "harness": "phase0-sast-v2-semgrep",
        "engine": {
            "name": engine_name,
            "version": engine_version,
            "config": SEMGREP_CONFIG,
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
        "engine": report.get("engine"),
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


def split_unparsed_files(
    unparsed_files: Sequence[tuple[str, str]],
) -> tuple[list[str], list[str]]:
    """Split the files the collector could not parse by the cause of the failure.

    The collector parses a file with ``ast.parse``, so a ``SyntaxError`` means
    the running interpreter cannot read that file at all. Every other reason
    (an unreadable file, a decoding error) is a defect of the analysis run
    itself and must keep failing the ratchet.

    Args:
        unparsed_files: The ``(canonical_file, reason)`` pairs of the collector.

    Returns:
        The files the interpreter could not parse and the files the run failed
        to analyse for any other reason.
    """
    interpreter: list[str] = []
    collector: list[str] = []
    for name, reason in unparsed_files:
        if reason.startswith("SyntaxError"):
            interpreter.append(name)
        else:
            collector.append(name)
    return interpreter, collector


def detect_incomparability(
    report: dict[str, Any], baseline: dict[str, Any]
) -> str | None:
    """Return why this run cannot be compared to the baseline, if it cannot.

    A run that leaves corpus files unparsed analysed a smaller corpus than the
    baseline, so every count derived from it is smaller as well. Reporting that
    as a regression blames the code under test for an interpreter that cannot
    read the corpus. Only interpreter-level failures make a run incomparable; a
    file the interpreter reads fine but the collector skipped is a real
    regression and keeps failing the ratchet.

    Args:
        report: The report of the current run.
        baseline: The baseline the run is compared against.

    Returns:
        A description of the incomparability, or ``None`` when the run can be
        compared to the baseline.
    """
    runtime = report.get("runtime", {})
    baseline_runtime = baseline.get("runtime", {})
    unparsed = int(runtime.get("unparsed_file_count", 0))
    baseline_unparsed = int(baseline_runtime.get("unparsed_file_count", 0))
    if unparsed <= baseline_unparsed:
        return None
    interpreter_count = int(runtime.get("unparsed_interpreter_file_count", 0))
    collector_count = int(runtime.get("unparsed_collector_file_count", 0))
    if interpreter_count <= 0 or collector_count > 0:
        return None
    version = f"{sys.version_info.major}.{sys.version_info.minor}"
    required = f"{MIN_PYTHON_FOR_CORPUS[0]}.{MIN_PYTHON_FOR_CORPUS[1]}"
    return (
        f"{interpreter_count} corpus files could not be parsed by this interpreter "
        f"(Python {version}) while the baseline analysed every file; the pinned "
        f"corpus uses PEP 701 f-strings and needs Python >= {required}, so this run "
        f"is not comparable to the baseline"
    )


def compare_to_baseline(report: dict[str, Any], baseline: dict[str, Any]) -> list[str]:
    """Return human-readable regression descriptions (empty when no regression).

    ``runtime.calls_edge_count`` and ``runtime.linked_sink_count`` are compared on
    **unique** endpoint-to-sink pairs (see :func:`unique_calls_pairs`): a duplicated
    edge can never masquerade as added connectivity, and a deduplicated graph can
    never look like a coverage regression.
    """
    regressions: list[str] = []
    if baseline.get("idempotent") is True and report.get("idempotent") is not True:
        regressions.append(
            f"idempotent regressed: {report.get('idempotent')!r} != baseline True"
        )
    runtime = report.get("runtime", {})
    baseline_runtime = baseline.get("runtime", {})
    unparsed = int(runtime.get("unparsed_file_count", 0))
    if unparsed:
        regressions.append(
            f"runtime.unparsed_file_count regressed: {unparsed} files could not be analysed"
        )
    for key in ("linked_sink_count", "calls_edge_count"):
        expected_count = int(baseline_runtime.get(key, 0))
        actual_count = int(runtime.get(key, 0))
        if expected_count > 0 and actual_count < expected_count:
            regressions.append(
                f"runtime.{key} regressed: {actual_count} < baseline {expected_count}"
            )
    coverage = float(runtime.get("vocabulary_coverage", 0.0))
    baseline_coverage = float(baseline_runtime.get("vocabulary_coverage", 0.0))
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
        "--rescan",
        action="store_true",
        help="Force re-running Semgrep instead of reusing cached SARIF output",
    )
    parser.add_argument(
        "--fail-on-regression",
        action="store_true",
        help="Exit non-zero when the report regresses against the baseline",
    )
    args = parser.parse_args(argv)

    cache_dir = Path(args.cache_dir).resolve()
    try:
        report = build_report(cache_dir, rescan=args.rescan)
    except (FileNotFoundError, ValueError, RuntimeError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    baseline_arg = args.baseline or (DEFAULT_BASELINE if args.fail_on_regression else None)
    baseline: dict[str, Any] | None = None
    incomparability: str | None = None
    if baseline_arg:
        baseline_path = Path(baseline_arg)
        if not baseline_path.is_file():
            print(f"Error: baseline not found: {baseline_path}", file=sys.stderr)
            return 2
        baseline = json.loads(baseline_path.read_text(encoding="utf-8"))
        incomparability = detect_incomparability(report, baseline)
    report["baseline_comparable"] = None if baseline is None else incomparability is None

    overall = report["metrics"]["overall"]
    runtime = report["runtime"]
    print("Phase 0 static audit — OWASP Benchmark")
    print(
        f"  corpus      : {report['metrics']['in_scope_cases']} in-scope cases "
        f"({report['metrics']['out_of_scope_files']} out-of-scope files)"
    )
    print(
        f"  detections  : {runtime['sink_node_count']} sinks ({runtime['linked_sink_count']} linked, "
        f"{runtime['calls_edge_count']} CALLS edges) / "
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

    if args.json:
        json_path = Path(args.json)
        json_path.parent.mkdir(parents=True, exist_ok=True)
        json_path.write_text(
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

    if baseline is not None:
        if incomparability is not None:
            print(
                "Phase 0 baseline comparison is not possible on this interpreter:",
                file=sys.stderr,
            )
            print(f"  - {incomparability}", file=sys.stderr)
            if args.fail_on_regression:
                return EXIT_NOT_COMPARABLE
            return 0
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
