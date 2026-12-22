"""Zero-token tests for N2-3: decision-first report contract (CLI + Web).

Pins the N2-3 contract from PRD §5, §6.11, §7 and ARCH §8, §6.6, §9.2 L12: the
report first screen shows the five decision views **before** the raw finding
list — noise reduction, confirmed chains, anchoring rate, closure proofs, and
Top Choke Points (with the share of high-risk paths each one cuts) — for both
the CLI report and the Web workbench payload.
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
    ChokePointRecommendation,
    ControlLayer,
    NodeType,
    Reachability,
)
from wallfacer.service.decision_report import (
    DECISION_REPORT_SCHEMA_VERSION,
    build_decision_report,
)

_REPO_ROOT = Path(__file__).resolve().parent.parent
_BENCHMARK_DIR = _REPO_ROOT / "examples" / "orders-benchmark"


class DecisionReportBuilderTests(unittest.TestCase):
    def test_five_decision_views_are_present(self) -> None:
        chains = [
            AttackChain("c:1", "sink-1", ["net", "ep", "sink-1"], reachability=Reachability.REACHABLE),
            AttackChain("c:nr", "sink-2", [], reachability=Reachability.NO_ROUTE),
        ]
        cp = ChokePointRecommendation(
            node_id="waf-core",
            node_type=NodeType.WAF_POLICY,
            layer=ControlLayer.WAF,
            name="waf-core",
            covered_chain_ids=("c:1",),
            newly_cut_chain_ids=("c:1",),
            total_active_chains=1,
            cut_ratio=1.0,
            cumulative_cut_ratio=1.0,
            weighted_cut_risk=5.0,
            remediation_cost=1.0,
            leverage_score=5.0,
            recommended_action="waf_virtual_patch",
        )
        report = build_decision_report(chains, choke_points=[cp])
        self.assertEqual(report["schema_version"], DECISION_REPORT_SCHEMA_VERSION)
        for key in (
            "noise_reduction",
            "confirmed_chains",
            "anchoring_rate",
            "closure_proofs",
            "top_choke_points",
        ):
            self.assertIn(key, report)
        self.assertEqual(report["noise_reduction"]["total_chains"], 2)
        self.assertEqual(report["noise_reduction"]["noise_chains"], 1)
        self.assertEqual(report["top_choke_points"][0]["node_id"], "waf-core")
        self.assertEqual(report["top_choke_points"][0]["cut_ratio"], 1.0)


class DecisionReportCliTests(unittest.TestCase):
    def test_cli_json_has_decision_report_with_five_views(self) -> None:
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            code = cli_main(["run", "--workspace", str(_BENCHMARK_DIR), "--format", "json"])
        self.assertEqual(code, 0)
        payload = json.loads(buf.getvalue())
        decision = payload["decision_report"]
        self.assertEqual(decision["schema_version"], DECISION_REPORT_SCHEMA_VERSION)
        for key in (
            "noise_reduction",
            "confirmed_chains",
            "anchoring_rate",
            "closure_proofs",
            "top_choke_points",
        ):
            self.assertIn(key, decision)

    def test_cli_markdown_shows_decision_summary_before_chains(self) -> None:
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            code = cli_main(["run", "--workspace", str(_BENCHMARK_DIR), "--format", "markdown"])
        self.assertEqual(code, 0)
        text = buf.getvalue()
        self.assertIn("## Decision Summary", text)
        for label in (
            "Noise Reduction",
            "Confirmed Chains",
            "Anchoring Rate",
            "Closure Proofs",
            "Top Choke Points",
        ):
            self.assertIn(label, text)
        # The decision summary must precede the raw chain list.
        self.assertLess(
            text.index("## Decision Summary"),
            text.index("## Deduced Attack Chains"),
        )


class DecisionReportWebTests(unittest.TestCase):
    def test_web_status_payload_includes_decision_report(self) -> None:
        from wallfacer.web.server import WorkbenchState

        state = WorkbenchState([str(_BENCHMARK_DIR)])
        try:
            state.sync("orders-benchmark")
            payload = state.get_status("orders-benchmark")
            self.assertIn("decision_report", payload)
            decision = payload["decision_report"]
            self.assertEqual(decision["schema_version"], DECISION_REPORT_SCHEMA_VERSION)
            for key in (
                "noise_reduction",
                "confirmed_chains",
                "anchoring_rate",
                "closure_proofs",
                "top_choke_points",
            ):
                self.assertIn(key, decision)
        finally:
            state.shutdown()


if __name__ == "__main__":
    unittest.main()
