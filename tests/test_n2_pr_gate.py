"""Zero-token tests for N2-2: diff-aware PR gate, baseline suppression, and SARIF upload.

Pins the N2-2 contract from PRD §5 and ARCH §8:

1. only newly introduced reachable risks fail the gate;
2. ``no_route`` chains and mitigated/closed chains never fail the gate;
3. existing findings can be baselined and suppressed;
4. a diff path list narrows the gate to findings touching changed files;
5. the gate emits valid SARIF 2.1.0 and the GitHub Action / workflow exists.
"""

from __future__ import annotations

import contextlib
import io
import json
import unittest
from pathlib import Path

from wallfacer.cli.app import main as cli_main
from wallfacer.models import (
    AttackChain,
    ChainStatus,
    Reachability,
)
from wallfacer.service import (
    BASELINE_SCHEMA_VERSION,
    GATE_SCHEMA_VERSION,
    build_baseline,
    evaluate_pr_gate,
)

_REPO_ROOT = Path(__file__).resolve().parent.parent
_BENCHMARK_DIR = _REPO_ROOT / "examples" / "orders-benchmark"
_WORKFLOW = _REPO_ROOT / ".github" / "workflows" / "pr-gate.yml"
_BASELINE = _REPO_ROOT / ".wallfacer" / "baseline.json"
_RUNNER = _REPO_ROOT / "scripts" / "run_pr_gate.py"


def _chain(chain_id: str, *, status: ChainStatus = ChainStatus.EXPLOITABLE,
           reachability: Reachability = Reachability.REACHABLE,
           evidence_location: str = "orders-api/app.py:25") -> AttackChain:
    from wallfacer.models import (
        ControlGate,
        ControlLayer,
        Evidence,
        GateVerdict,
        KillChainStage,
    )

    return AttackChain(
        chain_id=chain_id,
        target_node_id="sink-1",
        path_node_ids=["net", "ep", "sink-1"],
        gates=[
            ControlGate(
                gate_id="gate-p3-waf",
                layer=ControlLayer.WAF,
                stage=KillChainStage.WAF_BYPASS,
                description="waf",
                verdict=GateVerdict.BYPASSED,
                evidences=[Evidence("rule", evidence_location, "bypassed")],
            )
        ],
        status=status,
        reachability=reachability,
    )


class PrGateTests(unittest.TestCase):
    def test_new_reachable_risk_fails_the_gate(self) -> None:
        report = evaluate_pr_gate([_chain("c:1")], project_id="p")
        self.assertFalse(report.passed)
        self.assertEqual(len(report.new_findings), 1)

    def test_no_route_chain_never_fails_the_gate(self) -> None:
        report = evaluate_pr_gate(
            [_chain("c:nr", reachability=Reachability.NO_ROUTE)], project_id="p"
        )
        self.assertTrue(report.passed)
        self.assertEqual(len(report.new_findings), 0)
        self.assertEqual(len(report.excluded_findings), 1)

    def test_mitigated_chain_never_fails_the_gate(self) -> None:
        report = evaluate_pr_gate(
            [_chain("c:mit", status=ChainStatus.MITIGATED)], project_id="p"
        )
        self.assertTrue(report.passed)

    def test_baseline_suppresses_existing_findings(self) -> None:
        chains = [_chain("c:1")]
        baseline = build_baseline(chains)
        self.assertEqual(baseline["schema_version"], BASELINE_SCHEMA_VERSION)
        report = evaluate_pr_gate(chains, baseline_keys=baseline, project_id="p")
        self.assertTrue(report.passed)
        self.assertEqual(len(report.baselined_findings), 1)

    def test_diff_paths_narrow_the_gate(self) -> None:
        chains = [_chain("c:1", evidence_location="orders-api/app.py:25")]
        # Changed path outside the finding -> pass
        outside = evaluate_pr_gate(chains, changed_paths=["README.md"], project_id="p")
        self.assertTrue(outside.passed)
        self.assertEqual(len(outside.excluded_findings), 1)
        # Changed path touches the finding -> fail
        inside = evaluate_pr_gate(chains, changed_paths=["orders-api/app.py"], project_id="p")
        self.assertFalse(inside.passed)

    def test_gate_report_schema_version(self) -> None:
        report = evaluate_pr_gate([_chain("c:1")], project_id="p")
        payload = report.to_dict()
        self.assertEqual(payload["schema_version"], GATE_SCHEMA_VERSION)
        self.assertIn("summary", payload)


class PrGateCliTests(unittest.TestCase):
    def test_gate_cli_json_and_exit_code(self) -> None:
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            code = cli_main(["gate", "--workspace", str(_BENCHMARK_DIR), "--format", "json"])
        payload = json.loads(buf.getvalue())
        self.assertEqual(payload["schema_version"], GATE_SCHEMA_VERSION)
        self.assertFalse(payload["passed"])
        self.assertEqual(code, 1)

    def test_gate_cli_passes_with_baseline(self) -> None:
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            code = cli_main(
                [
                    "gate",
                    "--workspace",
                    str(_BENCHMARK_DIR),
                    "--baseline",
                    str(_BASELINE),
                    "--format",
                    "json",
                ]
            )
        self.assertEqual(code, 0)
        payload = json.loads(buf.getvalue())
        self.assertTrue(payload["passed"])

    def test_gate_cli_sarif_output(self) -> None:
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            code = cli_main(["gate", "--workspace", str(_BENCHMARK_DIR), "--format", "sarif"])
        sarif = json.loads(buf.getvalue())
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertEqual(len(sarif["runs"]), 1)
        self.assertIn("gate_passed", sarif["runs"][0]["properties"])
        self.assertEqual(code, 1)


class PrGateWorkflowTests(unittest.TestCase):
    def test_github_action_workflow_exists_and_uploads_sarif(self) -> None:
        self.assertTrue(_WORKFLOW.is_file(), ".github/workflows/pr-gate.yml missing")
        text = _WORKFLOW.read_text(encoding="utf-8")
        self.assertIn("upload-sarif", text)
        self.assertIn("pull_request", text)
        self.assertIn("run_pr_gate.py", text)

    def test_gate_baseline_and_runner_exist(self) -> None:
        self.assertTrue(_BASELINE.is_file(), ".wallfacer/baseline.json missing")
        self.assertTrue(_RUNNER.is_file(), "scripts/run_pr_gate.py missing")
        baseline = json.loads(_BASELINE.read_text(encoding="utf-8"))
        self.assertEqual(baseline["schema_version"], BASELINE_SCHEMA_VERSION)


if __name__ == "__main__":
    unittest.main()
