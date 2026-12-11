"""Unit tests for M3-B Phase S0 sandbox tier tags and backend telemetry."""

from __future__ import annotations

import json
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch

from wallfacer.cli.app import main as cli_main
from wallfacer.cli.render import _serialize_collaboration_report
from wallfacer.cli.sarif import chains_to_sarif
from wallfacer.deduction.collaboration import AsyncCollaborationCoordinator
from wallfacer.graph import SecurityGraph
from wallfacer.models import (
    AttackChain,
    ChainStatus,
    ControlGate,
    ControlLayer,
    Evidence,
    ExploitHypothesis,
    GateVerdict,
    KillChainStage,
    ObservationOutcome,
    SandboxReplayResult,
    SandboxTier,
    VerificationTask,
    VerificationTaskKind,
)
from wallfacer.sandbox import (
    LiveHttpSandbox,
    LiveProbe,
    LiveProbeProfile,
    LocalRuleSandbox,
    resolve_sandbox_backend,
)
from wallfacer.sandbox.live import ProbeResponse
from wallfacer.workspace import WorkspaceStatus
from wallfacer.workspace.runs import save_run_audit


def _sample_chain() -> AttackChain:
    return AttackChain(
        chain_id="chain:s0:1",
        target_node_id="sink:sqli:1",
        anchor_node_id="sink:sqli:1",
        path_node_ids=["sink:sqli:1"],
        project_id="proj-s0",
        exploit_hypothesis=ExploitHypothesis(
            vuln_type="SQLi",
            vector="HTTP GET query",
            entry_point="/api/search",
            minimal_payload="1' OR 1=1--",
            expected_indicator="SQLITE_ERROR",
        ),
        gates=[
            ControlGate(
                gate_id="gate-p3-waf",
                layer=ControlLayer.WAF,
                stage=KillChainStage.WAF_BYPASS,
                description="WAF check",
                verdict=GateVerdict.UNKNOWN,
            ),
        ],
    )


def _sample_status() -> WorkspaceStatus:
    return WorkspaceStatus(
        project_id="proj-s0",
        workspace_name="s0-test",
        source_statuses={},
        node_count=1,
        edge_count=0,
        unaligned_node_ids=[],
        chain_counts_by_status={ChainStatus.NEEDS_SANDBOX_CHECK: 1},
    )


def _sample_live_profile() -> LiveProbeProfile:
    return LiveProbeProfile(
        profile_id="test-live",
        waf_base_url="http://127.0.0.1:18081",
        direct_base_url="http://127.0.0.1:18082",
        waf_host_header="",
        default_blocked_status=(403,),
        default_block_markers=("slg-title",),
        probes=(
            LiveProbe(
                probe_id="sqli-search",
                vuln_type="SQLi",
                entry_point="/api/search",
                method="GET",
                params={"q": "1' OR 1=1--"},
                blocked_status=(403,),
                block_markers=("slg-title",),
                sink={"type": "status_in", "value": [200]},
            ),
        ),
    )


class SandboxTierModelTests(unittest.TestCase):
    def test_sandbox_tier_enum_values(self) -> None:
        self.assertEqual(SandboxTier.RULE.value, "rule")
        self.assertEqual(SandboxTier.TWIN.value, "twin")
        self.assertEqual(SandboxTier.COMPOSE.value, "compose")
        self.assertEqual(SandboxTier.LAB.value, "lab")

    def test_replay_result_defaults_to_none_tier(self) -> None:
        res = SandboxReplayResult(
            chain_id="c1",
            gate_id="g1",
            waf_blocked=False,
            sink_triggered=True,
        )
        self.assertIsNone(res.sandbox_tier)


class LocalRuleSandboxTierTests(unittest.TestCase):
    def setUp(self) -> None:
        self.store = SecurityGraph()
        self.sandbox = LocalRuleSandbox(self.store, project_id="proj-s0")
        self.chain = _sample_chain()

    def test_replay_chain_stamps_rule_tier_and_prefix(self) -> None:
        replay = self.sandbox.replay_chain(self.chain)
        self.assertEqual(replay.sandbox_tier, SandboxTier.RULE)
        self.assertTrue(replay.evidences)
        self.assertTrue(all(ev.source == "rule:local-rule-sandbox" for ev in replay.evidences))

    def test_replay_task_all_paths_stamp_rule_tier_and_prefix(self) -> None:
        # 1. Cancelled path
        cancel = threading.Event()
        cancel.set()
        obs_cancel = self.sandbox.replay_task(
            self.chain,
            VerificationTask(
                intent_id="t-cancel",
                chain_id=self.chain.chain_id,
                gate_id="gate-p3-waf",
            ),
            cancel_event=cancel,
        )
        self.assertEqual(obs_cancel.runtime_artifacts["sandbox_tier"], "rule")
        self.assertEqual(obs_cancel.evidences[0].source, "rule:local-rule-sandbox")

        # 2. Missing remediation override on closure regression
        obs_missing_rem = self.sandbox.replay_task(
            self.chain,
            VerificationTask(
                intent_id="t-missing-rem",
                chain_id=self.chain.chain_id,
                gate_id="closure:waf",
                kind=VerificationTaskKind.CLOSURE_REGRESSION,
            ),
        )
        self.assertEqual(obs_missing_rem.outcome, ObservationOutcome.INCONCLUSIVE)
        self.assertEqual(obs_missing_rem.runtime_artifacts["sandbox_tier"], "rule")
        self.assertEqual(obs_missing_rem.evidences[0].source, "rule:local-rule-sandbox")

        # 3. Closure regression with remediation
        obs_closure = self.sandbox.replay_task(
            self.chain,
            VerificationTask(
                intent_id="t-closure",
                chain_id=self.chain.chain_id,
                gate_id="closure:waf",
                kind=VerificationTaskKind.CLOSURE_REGRESSION,
                probe_overrides={
                    "remediation": {
                        "layer": "waf",
                        "title": "Apply virtual patch",
                        "action_type": "waf_virtual_patch",
                        "estimated_cost": 1,
                    }
                },
            ),
        )
        self.assertEqual(obs_closure.outcome, ObservationOutcome.BLOCKED)
        self.assertEqual(obs_closure.runtime_artifacts["sandbox_tier"], "rule")
        assert obs_closure.replay_result is not None
        self.assertEqual(obs_closure.replay_result.sandbox_tier, SandboxTier.RULE)
        self.assertEqual(obs_closure.evidences[0].source, "rule:local-rule-sandbox")

        # 4. Unsupported stage
        obs_unsupported = self.sandbox.replay_task(
            self.chain,
            VerificationTask(
                intent_id="t-edr",
                chain_id=self.chain.chain_id,
                gate_id="gate-p1-edr",
                stage=KillChainStage.EDR_EVASION,
            ),
        )
        self.assertEqual(obs_unsupported.outcome, ObservationOutcome.INCONCLUSIVE)
        self.assertEqual(obs_unsupported.runtime_artifacts["sandbox_tier"], "rule")
        self.assertEqual(obs_unsupported.evidences[0].source, "rule:local-rule-sandbox")

        # 5. Normal gate replay
        obs_normal = self.sandbox.replay_task(
            self.chain,
            VerificationTask(
                intent_id="t-normal",
                chain_id=self.chain.chain_id,
                gate_id="gate-p3-waf",
            ),
        )
        self.assertEqual(obs_normal.outcome, ObservationOutcome.TRIGGERED)
        self.assertEqual(obs_normal.runtime_artifacts["sandbox_tier"], "rule")
        assert obs_normal.replay_result is not None
        self.assertEqual(obs_normal.replay_result.sandbox_tier, SandboxTier.RULE)
        self.assertEqual(obs_normal.evidences[0].source, "rule:local-rule-sandbox")


class LiveHttpSandboxTierTests(unittest.TestCase):
    def setUp(self) -> None:
        self.store = SecurityGraph()
        self.profile = _sample_live_profile()
        self.sandbox = LiveHttpSandbox(self.store, project_id="proj-s0", profile=self.profile)
        self.chain = _sample_chain()

    def test_replay_chain_and_task_stamp_lab_tier_and_preserve_sources(self) -> None:
        def _fake_request(
            method: str,
            base_url: str,
            entry_point: str,
            params: dict[str, str],
            headers: dict[str, str],
            body: str | None,
            timeout: int = 15,
            **kwargs: object,
        ) -> ProbeResponse:
            _ = (method, params, headers, body, timeout, kwargs)
            url = f"{base_url}{entry_point}"
            if ":18081" in base_url:
                return ProbeResponse(
                    url=url,
                    status=403,
                    body="<title id='slg-title'>Blocked</title>",
                )
            return ProbeResponse(url=url, status=200, body="ok")

        with patch.object(self.sandbox, "_request", side_effect=_fake_request):
            replay = self.sandbox.replay_chain(self.chain)
            self.assertEqual(replay.sandbox_tier, SandboxTier.LAB)
            self.assertTrue(
                all(ev.source.startswith("live-target-probe") for ev in replay.evidences)
            )

            obs = self.sandbox.replay_task(
                self.chain,
                VerificationTask(
                    intent_id="t-live-1",
                    chain_id=self.chain.chain_id,
                    gate_id="gate-p3-waf",
                ),
            )
            self.assertEqual(obs.runtime_artifacts["sandbox_tier"], "lab")
            assert obs.replay_result is not None
            self.assertEqual(obs.replay_result.sandbox_tier, SandboxTier.LAB)
            self.assertTrue(
                all(ev.source.startswith("live-target-probe") for ev in obs.evidences)
            )

    def test_replay_task_early_returns_stamp_lab_tier(self) -> None:
        cancel = threading.Event()
        cancel.set()
        obs_cancel = self.sandbox.replay_task(
            self.chain,
            VerificationTask(
                intent_id="t-live-cancel",
                chain_id=self.chain.chain_id,
                gate_id="gate-p3-waf",
            ),
            cancel_event=cancel,
        )
        self.assertEqual(obs_cancel.runtime_artifacts["sandbox_tier"], "lab")
        self.assertEqual(obs_cancel.evidences[0].source, "live-target-probe")

        obs_missing_rem = self.sandbox.replay_task(
            self.chain,
            VerificationTask(
                intent_id="t-live-missing-rem",
                chain_id=self.chain.chain_id,
                gate_id="closure:waf",
                kind=VerificationTaskKind.CLOSURE_REGRESSION,
            ),
        )
        self.assertEqual(obs_missing_rem.runtime_artifacts["sandbox_tier"], "lab")

        obs_unsupported = self.sandbox.replay_task(
            self.chain,
            VerificationTask(
                intent_id="t-live-edr",
                chain_id=self.chain.chain_id,
                gate_id="gate-p1-edr",
                stage=KillChainStage.EDR_EVASION,
            ),
        )
        self.assertEqual(obs_unsupported.runtime_artifacts["sandbox_tier"], "lab")

        no_profile_sb = LiveHttpSandbox(self.store, project_id="proj-s0", profile=None)
        obs_no_prof = no_profile_sb.replay_task(
            self.chain,
            VerificationTask(
                intent_id="t-live-noprof",
                chain_id=self.chain.chain_id,
                gate_id="gate-p3-waf",
            ),
        )
        self.assertEqual(obs_no_prof.runtime_artifacts["sandbox_tier"], "lab")

        unmatched_chain = AttackChain(
            chain_id="chain:unmatched",
            target_node_id="sink:xss:1",
            path_node_ids=["sink:xss:1"],
            project_id="proj-s0",
            exploit_hypothesis=ExploitHypothesis(
                vuln_type="XSS",
                vector="HTTP GET",
                entry_point="/no-such-route",
            ),
        )
        obs_nomatch = self.sandbox.replay_task(
            unmatched_chain,
            VerificationTask(
                intent_id="t-live-nomatch",
                chain_id=unmatched_chain.chain_id,
                gate_id="gate-p3-waf",
            ),
        )
        self.assertEqual(obs_nomatch.runtime_artifacts["sandbox_tier"], "lab")

        transport_err_sb = LiveHttpSandbox(self.store, project_id="proj-s0", profile=self.profile)
        with patch.object(
            transport_err_sb,
            "_request",
            return_value=ProbeResponse(
                url="http://127.0.0.1:18081/api/search",
                status=0,
                body="",
                error="connection refused",
            ),
        ):
            obs_err = transport_err_sb.replay_task(
                self.chain,
                VerificationTask(
                    intent_id="t-live-err",
                    chain_id=self.chain.chain_id,
                    gate_id="gate-p3-waf",
                ),
            )
            self.assertEqual(obs_err.outcome, ObservationOutcome.ENV_ERROR)
            self.assertEqual(obs_err.runtime_artifacts["sandbox_tier"], "lab")


class SandboxBackendTelemetryTests(unittest.TestCase):
    def test_resolve_sandbox_backend(self) -> None:
        store = SecurityGraph()
        self.assertEqual(resolve_sandbox_backend(None), "")
        self.assertEqual(resolve_sandbox_backend(LocalRuleSandbox(store)), "rule")
        self.assertEqual(
            resolve_sandbox_backend(LiveHttpSandbox(store, profile=_sample_live_profile())),
            "live",
        )

        class _DowngradedStub:
            sandbox_backend = "downgraded"

        self.assertEqual(resolve_sandbox_backend(_DowngradedStub()), "downgraded")

    def test_collaboration_and_save_run_persist_sandbox_backend(self) -> None:
        store = SecurityGraph()
        sandbox = LocalRuleSandbox(store, project_id="proj-s0")
        chain = _sample_chain()
        coordinator = AsyncCollaborationCoordinator(
            store,
            project_id="proj-s0",
            sandbox=sandbox,
        )
        report = coordinator.run_sync(initial_chains=[chain])
        self.assertEqual(report.telemetry.sandbox_backend, "rule")

        serialized = _serialize_collaboration_report(report)
        self.assertEqual(serialized["telemetry"]["sandbox_backend"], "rule")

        with tempfile.TemporaryDirectory() as tmp:
            run_dir = save_run_audit(
                tmp,
                status=_sample_status(),
                chains=list(report.chains),
                run_id="s0-collab",
                telemetry=serialized["telemetry"],
            )
            summary = json.loads((Path(run_dir) / "summary.json").read_text(encoding="utf-8"))
            self.assertEqual(summary["telemetry"]["sandbox_backend"], "rule")

            run_dir_det = save_run_audit(
                tmp,
                status=_sample_status(),
                chains=[chain],
                run_id="s0-det",
                sandbox_backend="downgraded",
            )
            summary_det = json.loads(
                (Path(run_dir_det) / "summary.json").read_text(encoding="utf-8")
            )
            self.assertEqual(summary_det["telemetry"]["sandbox_backend"], "downgraded")

    def test_cli_run_save_run_persists_sandbox_backend(self) -> None:
        repo_root = Path(__file__).resolve().parent.parent
        bench_ws = repo_root / "examples" / "orders-benchmark"
        with tempfile.TemporaryDirectory() as tmp:
            runs_dir = Path(tmp) / "runs"
            exit_code = cli_main(
                [
                    "run",
                    "--workspace",
                    str(bench_ws),
                    "--verify",
                    "--close",
                    "--save-run",
                    "--runs-dir",
                    str(runs_dir),
                    "--format",
                    "json",
                ]
            )
            self.assertEqual(exit_code, 0)
            run_subdirs = [p for p in runs_dir.iterdir() if p.is_dir()]
            self.assertEqual(len(run_subdirs), 1)
            summary = json.loads((run_subdirs[0] / "summary.json").read_text(encoding="utf-8"))
            self.assertEqual(summary["telemetry"]["sandbox_backend"], "rule")

    def test_sarif_ignores_tier_prefixed_locations(self) -> None:
        chain = AttackChain(
            chain_id="chain:sarif:1",
            target_node_id="sink:sqli:1",
            path_node_ids=["sink:sqli:1"],
            project_id="proj-s0",
            exploit_hypothesis=ExploitHypothesis(
                vuln_type="SQLi",
                vector="HTTP GET",
                entry_point="/api/orders",
            ),
            gates=[
                ControlGate(
                    gate_id="gate-p3-waf",
                    layer=ControlLayer.WAF,
                    stage=KillChainStage.WAF_BYPASS,
                    description="WAF check",
                    verdict=GateVerdict.BYPASSED,
                    evidences=[
                        Evidence(
                            source="rule:local-rule-sandbox",
                            location="rule:coraza/policy.conf:942100",
                            summary="Simulated parser-diff bypass",
                        )
                    ],
                )
            ],
        )
        sarif = chains_to_sarif(_sample_status(), [chain])
        uri = sarif["runs"][0]["results"][0]["locations"][0]["physicalLocation"][
            "artifactLocation"
        ]["uri"]
        self.assertEqual(uri, "api/orders")


if __name__ == "__main__":
    unittest.main()
