"""Zero-token tests for N2-1: no-Docker guided onboarding and advisory remediation honesty.

Pins the N2-1 contract from PRD §4, §6.1, §6.11 and ARCH §8, §6.6, §9.2 L12:

1. one guided command path (``wallfacer onboard`` / ``run_guided_onboarding``)
   works on a fresh machine without Docker for both an unmodified code
   repository and a non-code IaC/K8s/Trivy snapshot directory;
2. the output is a ranked report with explicit coverage gaps;
3. non-HTTP remediations (``sg_tighten`` / ``iam_least_privilege`` /
   ``baseline_harden`` / ``edr_policy_harden``) are labelled advisory and
   not closable under the current HTTP-only verification contract, and no
   sandbox tier may report closure for them.
"""

from __future__ import annotations

import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path

from wallfacer.cli.app import main as cli_main
from wallfacer.closure import MinimalCostClosurePlanner
from wallfacer.graph import SecurityGraph
from wallfacer.models import (
    ADVISORY_ACTION_TYPES,
    AttackChain,
    ChainStatus,
    ControlGate,
    ControlLayer,
    ExploitHypothesis,
    GateVerdict,
    KillChainStage,
    RemediationOption,
)
from wallfacer.sandbox import LocalRuleSandbox
from wallfacer.service import run_guided_onboarding
from wallfacer.service.onboarding import configure_workspace_source, init_guided_workspace
from wallfacer.workspace import LocalWorkspaceManager

_REPO_ROOT = Path(__file__).resolve().parent.parent
_CODE_LAB = _REPO_ROOT / "examples" / "orders-benchmark"
_NON_CODE_LAB = _REPO_ROOT / "examples" / "k8s-iam-ci-lab"


class GuidedOnboardingTests(unittest.TestCase):
    def test_guided_onboarding_works_on_a_code_repository(self) -> None:
        payload = run_guided_onboarding(LocalWorkspaceManager(), _CODE_LAB)
        self.assertEqual(payload["schema_version"], "wallfacer.onboarding.v1")
        self.assertFalse(payload["manifest_written"])
        self.assertEqual(payload["llm_calls"], 0)
        self.assertTrue(payload["code_layer_present"])
        self.assertGreater(payload["chain_count"], 0)
        self.assertIn("coverage_gaps", payload)
        self.assertIn("top_choke_points", payload)

    def test_guided_onboarding_works_on_a_non_code_workspace(self) -> None:
        payload = run_guided_onboarding(LocalWorkspaceManager(), _NON_CODE_LAB)
        self.assertTrue(payload["non_code_workspace"])
        self.assertFalse(payload["code_layer_present"])
        self.assertGreater(payload["chain_count"], 0)
        self.assertGreaterEqual(len(payload["sources"]), 1)
        self.assertTrue(all(s["layer"] == "cloud" for s in payload["sources"]))

    def test_guided_onboarding_reports_explicit_coverage_gaps(self) -> None:
        payload = run_guided_onboarding(LocalWorkspaceManager(), _NON_CODE_LAB)
        self.assertIsInstance(payload["coverage_gaps"], list)
        for gap in payload["coverage_gaps"]:
            self.assertIn("gap_id", gap)
            self.assertIn("category", gap)
            self.assertIn("severity", gap)

    def test_non_http_remediations_are_labelled_advisory_and_not_closable(self) -> None:
        payload = run_guided_onboarding(LocalWorkspaceManager(), _NON_CODE_LAB)
        seen = set()
        for item in payload["ranked_findings"]:
            for option in item["remediations"]:
                seen.add(option["action_type"])
                if option["action_type"] in ADVISORY_ACTION_TYPES:
                    self.assertTrue(option["advisory"])
                    self.assertFalse(option["closable"])
                else:
                    self.assertFalse(option["advisory"])
                    self.assertTrue(option["closable"])
                self.assertIn("closure_note", option)
        self.assertTrue(seen & ADVISORY_ACTION_TYPES)

    def test_verification_note_states_http_only_contract(self) -> None:
        payload = run_guided_onboarding(LocalWorkspaceManager(), _NON_CODE_LAB)
        self.assertEqual(payload["verification_contract"], "http_only_benign_control")
        self.assertIn("HTTP-only", payload["verification_note"])

    def test_cli_onboard_emits_text_and_json(self) -> None:
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            code = cli_main(["onboard", str(_NON_CODE_LAB), "--json"])
        self.assertEqual(code, 0)
        data = json.loads(buf.getvalue())
        self.assertEqual(data["schema_version"], "wallfacer.onboarding.v1")

        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            code = cli_main(["onboard", str(_NON_CODE_LAB)])
        self.assertEqual(code, 0)
        self.assertIn("Guided onboarding", buf.getvalue())
        self.assertIn("advisory; not closable", buf.getvalue())


class AdvisoryRemediationHonestyTests(unittest.TestCase):
    def _chain(self) -> AttackChain:
        return AttackChain(
            chain_id="n21:chain",
            target_node_id="sink-1",
            path_node_ids=["net", "ep", "sink-1"],
            gates=[
                ControlGate(
                    gate_id="gate-p1-perim",
                    layer=ControlLayer.CLOUD,
                    stage=KillChainStage.PERIMETER_EXPOSURE,
                    description="perimeter",
                    verdict=GateVerdict.BYPASSED,
                )
            ],
            project_id="n21",
            exploit_hypothesis=ExploitHypothesis(
                vuln_type="SQLi", vector="GET", entry_point="/search"
            ),
        )

    def test_remediation_option_closability_properties(self) -> None:
        advisory = RemediationOption(
            layer=ControlLayer.CLOUD,
            title="Tighten SG",
            action_type="sg_tighten",
            estimated_cost="low",
        )
        closable = RemediationOption(
            layer=ControlLayer.CODE,
            title="Patch sink",
            action_type="code_patch",
            estimated_cost="medium",
        )
        self.assertTrue(advisory.advisory)
        self.assertFalse(advisory.closable)
        self.assertIn("not closable", advisory.closure_note)
        self.assertFalse(closable.advisory)
        self.assertTrue(closable.closable)

    def test_local_rule_sandbox_never_closes_an_advisory_remediation(self) -> None:
        store = SecurityGraph()
        chain = self._chain()
        store.save_chain(chain)
        sandbox = LocalRuleSandbox(store, project_id="n21")
        planner = MinimalCostClosurePlanner()
        options = planner.plan_remediations(chain, store=store)
        advisory = next(opt for opt in options if opt.advisory)
        proof = planner.close_chain(chain, advisory, sandbox)
        self.assertFalse(proof.closed)
        self.assertNotEqual(chain.status, ChainStatus.CLOSED)

    def test_select_remediation_option_prefers_a_closable_option(self) -> None:
        from wallfacer.closure.brief import select_remediation_option

        advisory = RemediationOption(
            layer=ControlLayer.CLOUD,
            title="Tighten SG",
            action_type="sg_tighten",
            estimated_cost="low",
        )
        closable = RemediationOption(
            layer=ControlLayer.CODE,
            title="Patch sink",
            action_type="code_patch",
            estimated_cost="medium",
        )
        picked = select_remediation_option([advisory, closable])
        self.assertEqual(picked.action_type, "code_patch")


def _make_minimal_workspace(tmp: str) -> Path:
    root = Path(tmp) / "ws"
    (root / "app").mkdir(parents=True)
    (root / "app" / "main.py").write_text("def ok():\n    return 1\n", encoding="utf-8")
    return root


class OnboardingPathConfinementTests(unittest.TestCase):
    """Regression tests for this domain."""

    def test_online_readonly_rejects_escaping_filesystem_location(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = _make_minimal_workspace(tmp)
            manager = LocalWorkspaceManager()
            init_guided_workspace(manager, root)

            for bad in ("/etc/passwd", "../../etc/passwd", "../outside/repo", "~/secret"):
                with self.subTest(location=bad):
                    with self.assertRaises(ValueError):
                        configure_workspace_source(
                            manager,
                            root,
                            action="upsert",
                            source_id="src-escape",
                            layer="code",
                            provider="local_repo",
                            location=bad,
                            mode="online_readonly",
                        )

            ws = manager.load_workspace(str(root))
            self.assertNotIn("src-escape", [s.source_id for s in ws.sources])

    def test_online_readonly_accepts_remote_uris_and_contained_paths(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = _make_minimal_workspace(tmp)
            manager = LocalWorkspaceManager()
            init_guided_workspace(manager, root)

            res_http = configure_workspace_source(
                manager,
                root,
                action="upsert",
                source_id="src-waf-http",
                layer="waf",
                provider="safeline",
                location="https://waf.example.internal/api",
                mode="online_readonly",
            )
            self.assertEqual(res_http["source"]["location"], "https://waf.example.internal/api")

            res_arn = configure_workspace_source(
                manager,
                root,
                action="upsert",
                source_id="src-cloud-arn",
                layer="cloud",
                provider="aws_iam",
                location="arn:aws:iam::123456789012:role/SecurityAudit",
                mode="online_readonly",
            )
            self.assertTrue(res_arn["source"]["location"].startswith("arn:aws:"))

            res_local = configure_workspace_source(
                manager,
                root,
                action="upsert",
                source_id="src-edr-local",
                layer="edr",
                provider="wazuh",
                location="sources/edr",
                mode="online_readonly",
            )
            self.assertEqual(res_local["source"]["location"], "sources/edr")

    def test_configure_workspace_source_confines_options_repo_paths(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = _make_minimal_workspace(tmp)
            manager = LocalWorkspaceManager()
            init_guided_workspace(manager, root)

            for bad_paths in (["../outside"], ["/etc"], ["~/elsewhere"], "../escape", 123):
                with self.subTest(repo_paths=bad_paths):
                    with self.assertRaises(ValueError):
                        configure_workspace_source(
                            manager,
                            root,
                            action="upsert",
                            source_id="src-code-opt",
                            layer="code",
                            provider="local_repo",
                            location="app",
                            mode="offline_snapshot",
                            options={"repo_paths": bad_paths},
                        )

            ok = configure_workspace_source(
                manager,
                root,
                action="upsert",
                source_id="src-code-opt",
                layer="code",
                provider="local_repo",
                location="app",
                mode="offline_snapshot",
                options={"repo_paths": ["./app/"]},
            )
            self.assertEqual(ok["source"]["source_id"], "src-code-opt")
            ws = manager.load_workspace(str(root))
            saved = next(s for s in ws.sources if s.source_id == "src-code-opt")
            self.assertEqual(saved.options["repo_paths"], ["app"])


if __name__ == "__main__":
    unittest.main()
