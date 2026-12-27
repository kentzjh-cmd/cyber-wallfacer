"""Round 28 regression tests: readiness probe validation, diff_gate, review_queue, decision_report, SKILL/MCP parity & workers."""

from __future__ import annotations

import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from wallfacer.cli.mcp.pipeline_tools import PIPELINE_TOOL_DEFINITIONS, handle_run_pipeline
from wallfacer.graph import SecurityGraph
from wallfacer.models import (
    AttackChain,
    ChainStatus,
    ConnectorMode,
    ControlGate,
    ControlLayer,
    DataSourceConfig,
    Evidence,
    GateVerdict,
    GraphProvenance,
    KillChainStage,
    NodeType,
    Reachability,
    RelationType,
    ReviewStatus,
    SecurityEdge,
    SecurityNode,
    VerificationConfig,
    WorkspaceConfig,
)
from wallfacer.service.decision_report import build_decision_report
from wallfacer.service.diff_gate import _paths_intersect, build_baseline, evaluate_pr_gate
from wallfacer.service.onboarding import check_workspace_readiness
from wallfacer.service.pipeline import WorkspacePipelineService
from wallfacer.service.review_queue import build_review_queue, discover_proxy_config_files
from wallfacer.workers.base import DefensiveScanIntent, redact_graph_artifacts
from wallfacer.workers.policy import CommandRunOutput, default_subprocess_runner
from wallfacer.workers.semgrep import SemgrepWorker
from wallfacer.workers.trivy import TrivyWorker
from wallfacer.workspace.discovery import discover_workspace
from wallfacer.workspace.manager import LocalWorkspaceManager


def _make_chain(chain_id: str, status: ChainStatus, reach: Reachability = Reachability.REACHABLE, loc: str = "app/a.py:10") -> AttackChain:
    closure_evs = (
        [Evidence(source="closure", location=loc, summary="verified fix")]
        if status == ChainStatus.CLOSED
        else []
    )
    chain = AttackChain(
        chain_id=chain_id,
        target_node_id="sink:1",
        path_node_ids=["ep:1", "sink:1"],
        status=status,
        reachability=reach,
        closure_evidences=closure_evs,
        gates=[
            ControlGate(
                gate_id="gate-p3-auth",
                layer=ControlLayer.CODE,
                stage=KillChainStage.INITIAL_ACCESS,
                description="auth",
                verdict=GateVerdict.BYPASSED if status == ChainStatus.EXPLOITABLE else GateVerdict.BLOCKED,
                evidences=[Evidence(source="code", location=loc, summary="s")],
            )
        ],
    )
    return chain


class Round28OnboardingReadinessTests(unittest.TestCase):
    def _base_ws(self, ws_dir: Path, verification: VerificationConfig) -> LocalWorkspaceManager:
        (ws_dir / "repos" / "app").mkdir(parents=True, exist_ok=True)
        (ws_dir / "repos" / "app" / "app.py").write_text("print('ok')\n", encoding="utf-8")
        manager = LocalWorkspaceManager()
        ws = WorkspaceConfig(
            project_id="r28",
            name="R28",
            root_dir=str(ws_dir),
            sources=[
                DataSourceConfig(
                    source_id="src-code",
                    layer=ControlLayer.CODE,
                    provider="python-ast",
                    mode=ConnectorMode.OFFLINE_SNAPSHOT,
                    location="repos/app",
                )
            ],
            verification=verification,
        )
        manager.save_workspace(ws)
        return manager

    def test_missing_and_invalid_probe_profile_and_live_without_url_fail_readiness(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            # 1. Missing probe_profile file
            ws1 = Path(tmp) / "ws1"
            mgr1 = self._base_ws(
                ws1,
                VerificationConfig(sandbox="live", probe_profile="probes/missing.json"),
            )
            r1 = check_workspace_readiness(mgr1, ws1, check_sources=False, test_auth_profiles=False)
            self.assertFalse(r1["ready"])
            self.assertTrue(any("not found" in s for s in r1["next_steps"]), r1["next_steps"])

            # 2. probe_profile missing waf.base_url
            ws2 = Path(tmp) / "ws2"
            (ws2 / "probes").mkdir(parents=True)
            (ws2 / "probes" / "bad.probes.json").write_text(
                json.dumps({"entry_url": "https://127.0.0.1:15098", "probes": []}),
                encoding="utf-8",
            )
            mgr2 = self._base_ws(
                ws2,
                VerificationConfig(sandbox="live", probe_profile="probes/bad.probes.json"),
            )
            r2 = check_workspace_readiness(mgr2, ws2, check_sources=False, test_auth_profiles=False)
            self.assertFalse(r2["ready"])
            self.assertTrue(any("invalid" in s for s in r2["next_steps"]), r2["next_steps"])

            # 3. sandbox=live without probe_profile or URL options
            ws3 = Path(tmp) / "ws3"
            mgr3 = self._base_ws(ws3, VerificationConfig(sandbox="live"))
            r3 = check_workspace_readiness(mgr3, ws3, check_sources=False, test_auth_profiles=False)
            self.assertFalse(r3["ready"])
            self.assertTrue(
                any("requires verification.probe_profile" in s for s in r3["next_steps"]),
                r3["next_steps"],
            )

    def test_waf_swap_url_shadowing_emits_warning(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws_dir = Path(tmp) / "ws"
            (ws_dir / "probes").mkdir(parents=True)
            (ws_dir / "probes" / "p.probes.json").write_text(
                json.dumps(
                    {
                        "profile_id": "p",
                        "waf": {"base_url": "https://127.0.0.1:15001"},
                        "direct": {"base_url": "http://127.0.0.1:18001"},
                        "probes": [],
                    }
                ),
                encoding="utf-8",
            )
            mgr = self._base_ws(
                ws_dir,
                VerificationConfig(
                    sandbox="live",
                    probe_profile="probes/p.probes.json",
                    options={"waf_base_url": "https://127.0.0.1:15999"},
                ),
            )
            res = check_workspace_readiness(mgr, ws_dir, check_sources=False, test_auth_profiles=False)
            self.assertTrue(res["ready"])
            self.assertTrue(
                any("uses probe_profile" in s for s in res["next_steps"]),
                res["next_steps"],
            )


class Round28DiffGateTests(unittest.TestCase):
    def test_baseline_excludes_mitigated_closed_no_route_so_regressions_fail_gate(self) -> None:
        mit = _make_chain("c:reg", ChainStatus.MITIGATED)
        closed = _make_chain("c:closed", ChainStatus.CLOSED)
        noroute = _make_chain("c:noroute", ChainStatus.EXPLOITABLE, Reachability.NO_ROUTE)
        active = _make_chain("c:active", ChainStatus.EXPLOITABLE)

        baseline = build_baseline([mit, closed, noroute, active])
        self.assertEqual(baseline["keys"], ["c:active"])

        # Regression: c:reg becomes EXPLOITABLE -> must FAIL the PR gate.
        regressed = _make_chain("c:reg", ChainStatus.EXPLOITABLE)
        report = evaluate_pr_gate([regressed, active], baseline_keys=baseline, project_id="p")
        self.assertFalse(report.passed)
        self.assertEqual([f.chain_id for f in report.new_findings], ["c:reg"])
        self.assertEqual([f.chain_id for f in report.baselined_findings], ["c:active"])

    def test_paths_intersect_preserves_dotfiles(self) -> None:
        self.assertTrue(
            _paths_intersect(
                ["repo/.github/workflows/deploy.yml"],
                [".github/workflows/deploy.yml"],
            )
        )
        self.assertTrue(
            _paths_intersect(
                ["repo/.github/workflows/deploy.yml"],
                ["./.github/workflows/deploy.yml"],
            )
        )


class Round28ReviewQueueAndDecisionReportTests(unittest.TestCase):
    def test_review_queue_resolves_multi_root_anchors_and_skips_escaping_symlinks(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            outer = Path(tmp)
            ws = outer / "ws"
            sub = ws / "sources" / "waf" / "proxy"
            sub.mkdir(parents=True)
            (ws / "nginx.conf").write_text("server {}\n", encoding="utf-8")
            (sub / "nginx.conf").write_text("server {}\n", encoding="utf-8")
            (sub / "Caddyfile").write_text(":80 {}\n", encoding="utf-8")

            outside = outer / "outside.conf"
            outside.write_text("server {}\n", encoding="utf-8")
            os.symlink(outside, sub / "evil.nginx")

            discovered = [p.name for p, _ in discover_proxy_config_files((ws, sub))]
            self.assertNotIn("evil.nginx", discovered)

            store = SecurityGraph()
            # Anchor sub/nginx.conf via relative "nginx.conf" and sub/Caddyfile via "Caddyfile"
            store.upsert_node(
                SecurityNode(
                    "cfg:sub-nginx",
                    NodeType.INGRESS_ROUTE,
                    ControlLayer.WAF,
                    "sub nginx",
                    project_id="p",
                    provenance=GraphProvenance.AGENT_ANCHORED,
                    review_status=ReviewStatus.CONFIRMED,
                    layered_anchors=(
                        {"layer": "config", "kind": "config_quote", "location": "nginx.conf", "ref": "nginx.conf:1-1", "fingerprint": "x"},
                    ),
                )
            )
            store.upsert_node(
                SecurityNode(
                    "cfg:sub-caddy",
                    NodeType.INGRESS_ROUTE,
                    ControlLayer.WAF,
                    "sub caddy",
                    project_id="p",
                    provenance=GraphProvenance.AGENT_ANCHORED,
                    review_status=ReviewStatus.CONFIRMED,
                    layered_anchors=(
                        {"layer": "config", "kind": "config_quote", "location": "Caddyfile", "ref": "Caddyfile:1-1", "fingerprint": "y"},
                    ),
                )
            )
            queue = build_review_queue(
                ws,
                store=store,
                roots=(ws, sub),
                project_id="p",
                revalidate_anchors=False,
            )
            unreviewed_locs = {
                item["location"]
                for item in queue["items"]
                if item["kind"] == "web_proxy_config"
            }
            # Note: depending on which root matched "nginx.conf" first (ws vs sub), exactly one nginx.conf
            # must remain unreviewed, and Caddyfile must be marked reviewed.
            self.assertEqual(len([loc for loc in unreviewed_locs if loc.endswith("nginx.conf")]), 1)
            self.assertFalse(any(loc.endswith("Caddyfile") for loc in unreviewed_locs))

    def test_decision_report_dedups_promoted_observation_and_separates_stale_unreviewed(self) -> None:
        obs = SecurityNode(
            "obs:stateful:r1",
            NodeType.RUNTIME_OBSERVATION,
            ControlLayer.CODE,
            "obs",
            attributes={"promoted_node_id": "sink:stateful:r1", "verified_by_stateful_session": True},
            project_id="p",
            provenance=GraphProvenance.AGENT_ANCHORED,
            review_status=ReviewStatus.CONFIRMED,
        )
        sink = SecurityNode(
            "sink:stateful:r1",
            NodeType.CODE_SINK,
            ControlLayer.CODE,
            "promoted sink",
            attributes={"observation_id": "obs:stateful:r1", "verified_by_stateful_session": True},
            project_id="p",
            provenance=GraphProvenance.AGENT_ANCHORED,
            review_status=ReviewStatus.CONFIRMED,
        )
        stale = SecurityNode(
            "sink:agent:stale",
            NodeType.CODE_SINK,
            ControlLayer.CODE,
            "stale sink",
            attributes={"stale_review_reason": "file_changed"},
            project_id="p",
            provenance=GraphProvenance.AGENT_ANCHORED,
            review_status=ReviewStatus.UNREVIEWED,
        )
        report = build_decision_report([], nodes=[obs, sink, stale])
        ad = report["agent_discoveries"]
        self.assertEqual(ad["confirmed_count"], 1)
        self.assertEqual(ad["unreviewed_count"], 1)
        self.assertEqual(ad["confirmed"][0]["node_id"], "sink:stateful:r1")
        self.assertEqual(ad["unreviewed"][0]["node_id"], "sink:agent:stale")


class Round28SkillMcpDiscoveryTests(unittest.TestCase):
    def test_skill_files_identical_and_target_files_wired_and_proxy_profiles_skipped(self) -> None:
        repo = Path(__file__).resolve().parents[1]
        a = (repo / "skills" / "wallfacer" / "SKILL.md").read_text(encoding="utf-8")
        b = (repo / "src" / "wallfacer" / "playbooks" / "SKILL.md").read_text(encoding="utf-8")
        self.assertEqual(a, b)

        pipe_tool = next(t for t in PIPELINE_TOOL_DEFINITIONS if t["name"] == "wallfacer_run_pipeline")
        self.assertIn("target_files", pipe_tool["inputSchema"]["properties"])

        with tempfile.TemporaryDirectory() as tmp:
            ws_dir = Path(tmp) / "ws"
            (ws_dir / "repos" / "app").mkdir(parents=True)
            (ws_dir / "repos" / "app" / "app.py").write_text("print(1)\n", encoding="utf-8")
            (ws_dir / "proxy-profiles").mkdir()
            (ws_dir / "proxy-profiles" / "nginx.conf").write_text("server {}\n", encoding="utf-8")

            disc = discover_workspace(ws_dir)
            src_locs = [s.location for s in disc.sources]
            self.assertFalse(any("proxy-profiles" in loc for loc in src_locs), src_locs)

            mgr = LocalWorkspaceManager()
            ws = WorkspaceConfig(
                project_id="p-mcp",
                name="P",
                root_dir=str(ws_dir),
                sources=[
                    DataSourceConfig(
                        source_id="src-code",
                        layer=ControlLayer.CODE,
                        provider="python-ast",
                        mode=ConnectorMode.OFFLINE_SNAPSHOT,
                        location="repos/app",
                    )
                ],
            )
            mgr.save_workspace(ws)
            fake_server = mock.Mock()
            fake_server._resolve_workspace_path.return_value = ws_dir
            fake_server._resolve_workspace.return_value = (ws_dir, ws)
            fake_server._collect_stage_warnings.return_value = []
            fake_server._manager = mgr
            fake_server._pipeline_stores = {}

            fake_audit_report = mock.Mock(batch_errors=[], llm_skipped=False, skip_reason="")
            with (
                mock.patch("wallfacer.cli.commands.common._build_llm_client", return_value=mock.Mock()),
                mock.patch.object(
                    WorkspacePipelineService,
                    "audit_code",
                    return_value=(fake_audit_report, []),
                ) as mock_audit,
                mock.patch.object(
                    WorkspacePipelineService,
                    "recon_config",
                    return_value=(mock.Mock(batch_errors=[]), []),
                ),
            ):
                handle_run_pipeline(
                    fake_server,
                    {
                        "workspace": str(ws_dir),
                        "audit_code": True,
                        "use_llm": True,
                        "target_files": ["repos/app/app.py"],
                        "include_choke_points": False,
                    },
                )
                self.assertEqual(mock_audit.call_args.kwargs["target_files"], ["repos/app/app.py"])


class Round28WorkersHardeningTests(unittest.TestCase):
    def test_redact_graph_artifacts_preserves_provenance_review_anchors_and_requires_all(self) -> None:
        anchor = {"layer": "code", "kind": "code_quote", "ref": "a.py:1-1", "fingerprint": "fp"}
        node = SecurityNode(
            "sink:1",
            NodeType.CODE_SINK,
            ControlLayer.CODE,
            "s",
            project_id="p",
            provenance=GraphProvenance.AGENT_ANCHORED,
            review_status=ReviewStatus.CONFIRMED,
            layered_anchors=(anchor,),
        )
        edge = SecurityEdge(
            "a",
            "b",
            RelationType.CAN_ASSUME_ROLE,
            requires_all=("credential_exposed", "no_mfa"),
            provenance=GraphProvenance.AGENT_ANCHORED,
            review_status=ReviewStatus.CONFIRMED,
            layered_anchors=(anchor,),
            project_id="p",
        )
        nodes, edges, _ = redact_graph_artifacts([node], [edge])
        self.assertEqual(nodes[0].provenance, GraphProvenance.AGENT_ANCHORED)
        self.assertEqual(nodes[0].review_status, ReviewStatus.CONFIRMED)
        self.assertEqual(nodes[0].layered_anchors, (anchor,))
        self.assertEqual(edges[0].requires_all, ("credential_exposed", "no_mfa"))
        self.assertEqual(edges[0].provenance, GraphProvenance.AGENT_ANCHORED)
        self.assertEqual(edges[0].review_status, ReviewStatus.CONFIRMED)
        self.assertEqual(edges[0].layered_anchors, (anchor,))

    def test_default_subprocess_runner_handles_post_kill_timeout_expired(self) -> None:
        fake_proc = mock.Mock()
        fake_proc.pid = 999999
        fake_proc.stdout = None
        fake_proc.stderr = None
        fake_proc.poll.return_value = None
        fake_proc.wait.side_effect = [
            subprocess.TimeoutExpired(["sleep"], 0.1),
            subprocess.TimeoutExpired(["sleep"], 5),
        ]
        with (
            mock.patch("wallfacer.workers.policy.subprocess.Popen", return_value=fake_proc),
            mock.patch("wallfacer.workers.policy._kill_process_group"),
        ):
            out = default_subprocess_runner(["echo", "ok"], Path("."), 0.1, {})
        self.assertTrue(out.timed_out)
        self.assertEqual(out.returncode, -1)

    def test_trivy_honors_target_files_and_semgrep_chunks_large_file_lists(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            df = root / "Dockerfile"
            df.write_text("FROM alpine:3.18\n", encoding="utf-8")
            seen_trivy: list[tuple[str, ...]] = []

            def fake_trivy_runner(argv, cwd, timeout, env):
                seen_trivy.append(tuple(argv))
                return CommandRunOutput(returncode=0, stdout=json.dumps({"Results": []}), stderr="", argv=tuple(argv))

            tworker = TrivyWorker(runner=fake_trivy_runner)
            t_intent = DefensiveScanIntent(
                intent_id="t1",
                project_id="p",
                worker_type="trivy",
                scan_mode="config",
                target_path=".",
                target_files=("Dockerfile",),
            )
            t_res = tworker.execute_intent(t_intent, workspace_root=root)
            self.assertEqual(t_res.receipt.status.value, "completed")
            self.assertEqual(len(seen_trivy), 1)
            self.assertTrue(seen_trivy[0][-1].endswith("Dockerfile"))

            # Semgrep: 45 files must chunk cleanly under max_argv_len=48
            files: list[str] = []
            for i in range(45):
                f = root / f"f{i}.py"
                f.write_text("x = 1\n", encoding="utf-8")
                files.append(f.name)
            seen_semgrep: list[tuple[str, ...]] = []

            def fake_semgrep_runner(argv, cwd, timeout, env):
                seen_semgrep.append(tuple(argv))
                return CommandRunOutput(returncode=0, stdout=json.dumps({"runs": []}), stderr="", argv=tuple(argv))

            sworker = SemgrepWorker(runner=fake_semgrep_runner)
            s_intent = DefensiveScanIntent(
                intent_id="s1",
                project_id="p",
                worker_type="semgrep",
                scan_mode="scan",
                target_files=tuple(files),
            )
            s_res = sworker.execute_intent(s_intent, workspace_root=root)
            self.assertEqual(s_res.receipt.status.value, "completed")
            self.assertGreaterEqual(len(seen_semgrep), 2)
            for argv in seen_semgrep:
                self.assertLessEqual(len(argv), 48)


if __name__ == "__main__":
    unittest.main()
