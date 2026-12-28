"""End-to-end pipeline and CLI tests against the built-in 5-layer benchmark workspace."""

from __future__ import annotations

import argparse
import contextlib
import io
import json
import tempfile
import unittest
from argparse import Namespace
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest import mock
from unittest.mock import patch

from wallfacer.cli import main as cli_main
from wallfacer.cli.commands.run import handle_pipeline
from wallfacer.deduction import WallbreakerDeductionEngine
from wallfacer.graph import (
    DeterministicEntityAligner,
    ExplorationGraph,
    SecurityGraph,
    default_graph_snapshot_path,
    load_graph_snapshot,
    save_graph_snapshot,
)
from wallfacer.models import (
    AttackChain,
    ChainStatus,
    ConnectorMode,
    ConnectorStatus,
    ControlLayer,
    DataSourceConfig,
    Evidence,
    ImpactLevel,
    KillChainStage,
    NodeType,
    SecurityNode,
    VerificationLevel,
)
from wallfacer.service.pipeline import WorkspacePipelineService
from wallfacer.workspace import (
    LocalWorkspaceManager,
    RunCheckpointStore,
    find_run_graph_snapshot,
    list_persisted_runs,
    load_persisted_run,
    load_run_checkpoint,
)

_BENCHMARK_DIR = Path(__file__).resolve().parent.parent / "examples" / "orders-benchmark"


class BenchmarkPipelineE2ETests(unittest.TestCase):
    def test_five_layer_benchmark_sync_align_and_deduce(self) -> None:
        manager = LocalWorkspaceManager()
        ws = manager.load_workspace(str(_BENCHMARK_DIR))

        # Check all 5 sources are healthy without mutating source manifest permanently
        statuses = manager.check_sources(ws, persist=False)
        self.assertEqual(len(statuses), 5)
        self.assertTrue(all(st == ConnectorStatus.CONNECTED for st in statuses.values()))

        graph = SecurityGraph()
        ws_status = manager.sync_sources(ws, store=graph, persist=False)
        self.assertGreaterEqual(ws_status.node_count, 15)

        aligned_edges = DeterministicEntityAligner().align(graph, project_id=ws.project_id)
        self.assertGreaterEqual(len(aligned_edges), 6)

        engine = WallbreakerDeductionEngine()
        chains = engine.deduce_all_sinks(graph, project_id=ws.project_id)
        by_target: dict[str, list] = {}
        for chain in chains:
            by_target.setdefault(chain.target_node_id, []).append(chain)

        # 1. sink-sqli-orders: 2 paths (public WAF NEEDS_SANDBOX_CHECK + VPC bypass EXPLOITABLE)
        sqli_chains = by_target["sink-sqli-orders"]
        self.assertEqual(len(sqli_chains), 2)
        sqli_statuses = {tuple(c.path_node_ids): c.status for c in sqli_chains}
        self.assertEqual(
            sqli_statuses[("net-internet", "waf-orders", "ing-orders", "ep:get:/api/v1/orders/export", "sink-sqli-orders")],
            ChainStatus.NEEDS_SANDBOX_CHECK,
        )
        self.assertEqual(
            sqli_statuses[("net-vpc-bypass", "ep:get:/api/v1/orders/export", "sink-sqli-orders")],
            ChainStatus.EXPLOITABLE,
        )
        for c in sqli_chains:
            self.assertIn("rds-orders-prod", c.blast_radius_node_ids)
            self.assertEqual(c.impact_level, ImpactLevel.CRITICAL)
            self.assertEqual(c.crown_jewel_ids, ["rds-orders-prod"])
            priorities = [g.priority for g in c.ordered_gates()]
            self.assertEqual(priorities, sorted(priorities))

        # 2. sink-diag-cmd: pruned at P1 (low impact + blocking EDR), zero P2/P3 gates evaluated
        diag_chains = by_target["sink-diag-cmd"]
        self.assertEqual(len(diag_chains), 1)
        diag_chain = diag_chains[0]
        self.assertEqual(diag_chain.status, ChainStatus.MITIGATED)
        self.assertEqual(diag_chain.broken_stage, KillChainStage.EDR_EVASION)
        self.assertEqual(diag_chain.impact_level, ImpactLevel.LOW)
        self.assertEqual(diag_chain.crown_jewel_ids, [])
        self.assertTrue(all(g.priority == 1 for g in diag_chain.gates))

    def test_modular_cli_commands_on_benchmark(self) -> None:
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            code = cli_main(["source", "check", "--workspace", str(_BENCHMARK_DIR)])
        self.assertEqual(code, 0)
        check_data = json.loads(buf.getvalue())
        self.assertEqual(len(check_data), 5)

        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            code = cli_main(["run", "--workspace", str(_BENCHMARK_DIR), "--format", "json"])
        self.assertEqual(code, 0)
        report = json.loads(buf.getvalue())
        self.assertEqual(report["workspace"]["project_id"], "orders-benchmark")
        # Signal-first default: code-sink chains stay intact and confluent
        # high-value corridors are instantiated alongside them (N1-1b).
        chain_ids = {c["chain_id"] for c in report["chains"]}
        self.assertIn("orders-benchmark:sink-sqli-orders:1", chain_ids)
        self.assertIn("orders-benchmark:sink-sqli-orders:2", chain_ids)
        self.assertIn("orders-benchmark:sink-diag-cmd:pruned-p1", chain_ids)
        self.assertGreater(len(report["chains"]), 3)

        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            code = cli_main(["run", "--workspace", str(_BENCHMARK_DIR), "--format", "markdown"])
        self.assertEqual(code, 0)
        md = buf.getvalue()
        self.assertIn("orders-benchmark", md)
        self.assertIn("exploitable", md)
        self.assertIn("mitigated", md)

    def test_cli_verify_close_and_run_full_loop(self) -> None:
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            code = cli_main(["verify", "--workspace", str(_BENCHMARK_DIR), "--format", "json"])
        self.assertEqual(code, 0)
        verified = json.loads(buf.getvalue())
        ver_statuses = {c["chain_id"]: c["status"] for c in verified["chains"]}
        self.assertEqual(ver_statuses["orders-benchmark:sink-sqli-orders:2"], "exploitable")

        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            code = cli_main(
                ["close", "--workspace", str(_BENCHMARK_DIR), "--apply-sandbox", "--format", "json"]
            )
        self.assertEqual(code, 0)
        closed = json.loads(buf.getvalue())
        cls_statuses = {c["chain_id"]: c["status"] for c in closed["chains"]}
        self.assertEqual(cls_statuses["orders-benchmark:sink-sqli-orders:1"], "closed")
        self.assertEqual(cls_statuses["orders-benchmark:sink-sqli-orders:2"], "closed")

        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            code = cli_main(
                ["run", "--workspace", str(_BENCHMARK_DIR), "--verify", "--close", "--format", "json"]
            )
        self.assertEqual(code, 0)
        full = json.loads(buf.getvalue())
        # Signal-first default closes the confluent corridor chains as well.
        self.assertGreaterEqual(full["workspace"]["chain_counts_by_status"].get("closed", 0), 2)
        self.assertEqual(full["workspace"]["chain_counts_by_status"].get("mitigated", 0), 1)


def _ev(loc: str = "test:1", summary: str = "evidence") -> Evidence:
    return Evidence(source="unit-test", location=loc, summary=summary)


def _create_mini_workspace(root: Path) -> Path:
    ws_dir = root / "ws"
    ws_dir.mkdir(parents=True, exist_ok=True)
    app_dir = ws_dir / "app"
    app_dir.mkdir(parents=True, exist_ok=True)
    (app_dir / "orders.py").write_text(
        "from flask import Flask, request\n"
        "app = Flask(__name__)\n\n"
        "@app.route('/orders/<order_id>')\n"
        "def get_order(order_id):\n"
        "    return {'id': order_id}\n",
        encoding="utf-8",
    )
    (app_dir / "admin.py").write_text(
        "from flask import Flask, request\n"
        "app = Flask(__name__)\n\n"
        "@app.route('/admin/export')\n"
        "def export_all():\n"
        "    return {'ok': True}\n",
        encoding="utf-8",
    )
    proxy_dir = ws_dir / "sources" / "waf"
    proxy_dir.mkdir(parents=True, exist_ok=True)
    (proxy_dir / "nginx.conf").write_text(
        "server {\n"
        "    listen 80;\n"
        "    location /orders/ {\n"
        "        proxy_pass http://app:8000;\n"
        "    }\n"
        "}\n",
        encoding="utf-8",
    )
    mgr = LocalWorkspaceManager()
    ws = mgr.init_workspace(str(ws_dir), name="ckpt-ws", project_id="ckpt-proj")
    mgr.register_source(
        ws,
        DataSourceConfig(
            source_id="code-app",
            layer=ControlLayer.CODE,
            mode=ConnectorMode.OFFLINE_SNAPSHOT,
            provider="python_code",
            location="app",
        ),
    )
    mgr.register_source(
        ws,
        DataSourceConfig(
            source_id="proxy-nginx",
            layer=ControlLayer.WAF,
            mode=ConnectorMode.OFFLINE_SNAPSHOT,
            provider="nginx",
            location="sources/waf/nginx.conf",
        ),
    )
    return ws_dir


def _ok_reply(content: str) -> dict[str, Any]:
    return {
        "content": content,
        "tool_calls": [],
        "usage": {"prompt_tokens": 100, "completion_tokens": 20, "total_tokens": 120},
    }


def _tool_reply(call_id: str, name: str, arguments: dict[str, Any]) -> dict[str, Any]:
    return {
        "content": "",
        "tool_calls": [{"id": call_id, "name": name, "arguments": arguments}],
        "usage": {"prompt_tokens": 100, "completion_tokens": 20, "total_tokens": 120},
    }


class PipelineCliFailureTests(unittest.TestCase):
    """Regression tests for this domain."""

    def test_handle_pipeline_marks_run_failed_on_sandbox_system_exit(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            mgr = LocalWorkspaceManager()
            mgr.init_workspace(tmp, name="Demo", project_id="demo")
            args = Namespace(
                command="verify",
                workspace=tmp,
                store="memory",
                sandbox="live_http",
                chain=None,
                target=None,
                assume_breach=None,
                include_crown_jewels=False,
                collaborate=False,
                use_llm=False,
                format="json",
                no_record_run=False,
                save_run=False,
                runs_dir=None,
                resume_run="",
                allow_synthesis=None,
            )
            with self.assertRaises(SystemExit) as ctx:
                handle_pipeline(mgr, args)
            self.assertEqual(ctx.exception.code, 2)
            runs_root = Path(tmp) / "runs"
            run_dirs = [p for p in runs_root.iterdir() if p.is_dir()]
            self.assertTrue(run_dirs)
            run_data = load_persisted_run(tmp, run_dirs[0].name)
            self.assertEqual(run_data["status"], "failed")

    def test_handle_pipeline_verify_threads_resume_and_closes_sandbox(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            mgr = LocalWorkspaceManager()
            mgr.init_workspace(tmp, name="Demo", project_id="demo")
            fake_sb = mock.MagicMock()
            fake_resume = SimpleNamespace(
                graph=ExplorationGraph(project_id="demo"),
                reusable_gate_keys=(("c1", "g1"),),
                summary=lambda: {
                    "reused_intents": ["i1"],
                    "invalidated_intents": [],
                    "open_hints": [],
                    "reusable_gates": [["c1", "g1"]],
                },
            )
            args = Namespace(
                command="verify",
                workspace=tmp,
                store="memory",
                sandbox="local_rule",
                chain=None,
                target=None,
                assume_breach=None,
                include_crown_jewels=False,
                collaborate=False,
                use_llm=False,
                format="json",
                no_record_run=True,
                save_run=False,
                runs_dir=None,
                resume_run="run-prev",
                allow_synthesis=None,
            )
            with (
                mock.patch("wallfacer.cli.commands.run.build_sandbox", return_value=fake_sb),
                mock.patch.object(
                    WorkspacePipelineService,
                    "resume_exploration",
                    return_value=fake_resume,
                ),
                mock.patch.object(
                    WorkspacePipelineService,
                    "verify_chains",
                    return_value=([], []),
                ) as mock_verify,
                mock.patch("builtins.print"),
            ):
                rc = handle_pipeline(mgr, args)
            self.assertEqual(rc, 0)
            mock_verify.assert_called_once()
            _, kwargs = mock_verify.call_args
            self.assertIs(kwargs["exploration"], fake_resume.graph)
            self.assertEqual(kwargs["skip_gate_keys"], (("c1", "g1"),))
            fake_sb.close.assert_called_once()


class PipelineCloseChainsTests(unittest.TestCase):
    """Regression tests for this domain."""

    def test_pipeline_close_chains_skips_closed_unconditionally(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            mgr = LocalWorkspaceManager()
            ws = mgr.init_workspace(tmp, "p-close", project_id="p-close")
            graph = SecurityGraph()
            closed_chain = AttackChain(
                chain_id="p-close:c1",
                project_id="p-close",
                target_node_id="s1",
                path_node_ids=["s1"],
                status=ChainStatus.CLOSED,
                verification_level=VerificationLevel.SANDBOX_CONFIRMED,
                closure_evidences=[_ev()],
            )
            svc = WorkspacePipelineService(manager=mgr)
            _, proofs = svc.close_chains(
                ws,
                graph,
                [closed_chain],
                apply_sandbox=True,
                only_exploitable=True,
            )
            self.assertEqual(proofs, [])


class PipelineResumeTests(unittest.TestCase):
    """Regression tests for this domain."""

    def test_cli_pipeline_resume_skips_completed_recon_and_restores_handoffs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws_dir = _create_mini_workspace(Path(tmp))
            mgr = LocalWorkspaceManager()

            recon_calls = 0
            audit_calls = 0

            def _make_run1_client(*_args: Any, **_kwargs: Any) -> Any:
                class _Run1Client:
                    def complete(
                        self,
                        messages: list[dict[str, Any]],
                        tools: list[dict[str, Any]] | None = None,
                    ) -> dict[str, Any]:
                        nonlocal recon_calls, audit_calls
                        sys_prompt = str(messages[0].get("content") or "") if messages else ""
                        if "configuration & infrastructure reconnaissance" in sys_prompt:
                            recon_calls += 1
                            if recon_calls == 1:
                                return _tool_reply(
                                    "c1",
                                    "request_code_audit",
                                    {
                                        "target_area": "Admin export route",
                                        "reason": "Exposed behind permissive proxy",
                                        "route_or_path": "/admin/export",
                                    },
                                )
                            return _ok_reply("Recon finished.")
                        if "white-box source-code auditor" in sys_prompt:
                            audit_calls += 1
                            raise RuntimeError("MiniMax quota exhausted during audit")
                        return _ok_reply("Deduce done.")

                return _Run1Client()

            args_1 = argparse.Namespace(
                command="run",
                workspace=str(ws_dir),
                store="memory",
                use_llm=True,
                recon_config=True,
                fast_align=False,
                audit_code=True,
                verify=False,
                close=False,
                collaborate=False,
                save_run=True,
                no_record_run=False,
                runs_dir=None,
                resume_run=None,
                format="json",
                target=None,
                assume_breach=None,
                include_crown_jewels=False,
                include_cves=False,
                min_cve_severity="HIGH",
                max_rounds=2,
                max_concurrency=1,
                sandbox=None,
                allow_synthesis=None,
            )
            with (
                patch(
                    "wallfacer.cli.commands.run.build_llm_client", side_effect=_make_run1_client
                ),
                redirect_stdout(io.StringIO()),
                redirect_stderr(io.StringIO()),
            ):
                rc1 = handle_pipeline(mgr, args_1)
            self.assertEqual(rc1, 0)
            self.assertGreaterEqual(recon_calls, 2)
            self.assertGreaterEqual(audit_calls, 1)

            runs_after_1 = list_persisted_runs(ws_dir)
            self.assertEqual(len(runs_after_1), 1)
            run1_id = runs_after_1[0]["run_id"]

            ckpt_1 = load_run_checkpoint(ws_dir, run1_id)
            self.assertIsNotNone(ckpt_1)
            assert ckpt_1 is not None
            self.assertIn("recon", ckpt_1["completed_stages"])
            self.assertNotIn("audit", ckpt_1["completed_stages"])
            self.assertIsNotNone(find_run_graph_snapshot(ws_dir, run1_id))

            # Run 2: resume from run1_id on backup model -> recon skipped (0 calls),
            # audit receives restored request_code_audit handoff and finishes cleanly!
            recon_calls_2 = 0
            audit_prompts_2: list[str] = []

            def _make_run2_client(*_args: Any, **_kwargs: Any) -> Any:
                class _Run2Client:
                    def complete(
                        self,
                        messages: list[dict[str, Any]],
                        tools: list[dict[str, Any]] | None = None,
                    ) -> dict[str, Any]:
                        nonlocal recon_calls_2
                        sys_prompt = str(messages[0].get("content") or "") if messages else ""
                        if "configuration & infrastructure reconnaissance" in sys_prompt:
                            recon_calls_2 += 1
                            return _ok_reply("Should not run.")
                        if "white-box source-code auditor" in sys_prompt:
                            user_msg = (
                                str(messages[1].get("content") or "") if len(messages) > 1 else ""
                            )
                            audit_prompts_2.append(user_msg)
                            return _ok_reply("Audit finished on GLM.")
                        return _ok_reply("Deduce finished on GLM.")

                return _Run2Client()

            args_2 = argparse.Namespace(**vars(args_1))
            args_2.resume_run = run1_id
            with (
                patch(
                    "wallfacer.cli.commands.run.build_llm_client", side_effect=_make_run2_client
                ),
                redirect_stdout(io.StringIO()),
                redirect_stderr(io.StringIO()),
            ):
                rc2 = handle_pipeline(mgr, args_2)
            self.assertEqual(rc2, 0)
            self.assertEqual(recon_calls_2, 0, "Completed recon stage should be skipped on resume")
            self.assertGreaterEqual(len(audit_prompts_2), 1)
            self.assertIn(
                "Admin export route",
                audit_prompts_2[0],
                "Restored exploration.jsonl handoff hint must reach CodeAuditAgent on resume",
            )

            runs_after_2 = list_persisted_runs(ws_dir)
            run2_id = next(r["run_id"] for r in runs_after_2 if r["run_id"] != run1_id)
            ckpt_2 = load_run_checkpoint(ws_dir, run2_id)
            assert ckpt_2 is not None
            self.assertEqual(ckpt_2["resumed_from_run_id"], run1_id)
            self.assertIn("recon", ckpt_2["completed_stages"])
            self.assertIn("audit", ckpt_2["completed_stages"])

            # Run 3: edit nginx.conf -> recon stage fingerprint changes, so recon MUST re-run
            (ws_dir / "sources" / "waf" / "nginx.conf").write_text(
                "server {\n    listen 80;\n    location /secret/ { proxy_pass http://app:8000; }\n}\n",
                encoding="utf-8",
            )
            recon_calls_3 = 0

            def _make_run3_client(*_args: Any, **_kwargs: Any) -> Any:
                class _Run3Client:
                    def complete(
                        self,
                        messages: list[dict[str, Any]],
                        tools: list[dict[str, Any]] | None = None,
                    ) -> dict[str, Any]:
                        nonlocal recon_calls_3
                        sys_prompt = str(messages[0].get("content") or "") if messages else ""
                        if "configuration & infrastructure reconnaissance" in sys_prompt:
                            recon_calls_3 += 1
                        return _ok_reply("Done.")

                return _Run3Client()

            args_3 = argparse.Namespace(**vars(args_1))
            args_3.resume_run = run2_id
            with (
                patch(
                    "wallfacer.cli.commands.run.build_llm_client", side_effect=_make_run3_client
                ),
                redirect_stdout(io.StringIO()),
                redirect_stderr(io.StringIO()),
            ):
                rc3 = handle_pipeline(mgr, args_3)
            self.assertEqual(rc3, 0)
            self.assertGreaterEqual(
                recon_calls_3,
                1,
                "Modified config file must invalidate recon checkpoint and re-run recon",
            )

    def test_resume_run_skips_stale_workspace_snapshot_and_runs_dir_is_symmetric(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            ws_dir = root / "ws"
            src_dir = ws_dir / "sources" / "code"
            src_dir.mkdir(parents=True)
            (src_dir / "app.py").write_text("def handle(): return 'ok'\n", encoding="utf-8")

            mgr = LocalWorkspaceManager()
            ws = mgr.init_workspace(str(ws_dir), project_id="snap-iso", name="Snap Iso")
            mgr.register_source(
                ws,
                DataSourceConfig(
                    source_id="src-code",
                    layer=ControlLayer.CODE,
                    mode=ConnectorMode.OFFLINE_SNAPSHOT,
                    provider="python_code",
                    location="sources/code",
                ),
            )
            ws = mgr.load_workspace(str(ws_dir))

            # Create a clean prior run snapshot WITHOUT the stale node.
            prior_run_id = "20260101T000000Z-prior01"
            ckpt = RunCheckpointStore(
                ws_dir,
                run_id=prior_run_id,
                project_id=ws.project_id,
            )
            clean_store = SecurityGraph()
            clean_store.upsert_node(
                SecurityNode(
                    node_id="obs:stateful:from-prior",
                    node_type=NodeType.CODE_SINK,
                    layer=ControlLayer.CODE,
                    name="from prior",
                    project_id=ws.project_id,
                )
            )
            save_graph_snapshot(
                clean_store, ckpt.graph_snapshot_path, project_id=ws.project_id
            )
            ckpt.mark_stage_completed("deduce", fingerprint="fp-1", detail="done", meta={"used_llm": True})

            # Pollute default workspace snapshot with a stale node from a previous failed run.
            stale_store = SecurityGraph()
            stale_store.upsert_node(
                SecurityNode(
                    node_id="obs:stateful:stale-ws",
                    node_type=NodeType.CODE_SINK,
                    layer=ControlLayer.CODE,
                    name="stale workspace node",
                    project_id=ws.project_id,
                )
            )
            save_graph_snapshot(
                stale_store, default_graph_snapshot_path(ws_dir), project_id=ws.project_id
            )

            class _DoneClient:
                def complete(
                    self,
                    messages: list[dict[str, Any]],
                    tools: list[dict[str, Any]] | None = None,
                ) -> dict[str, Any]:
                    return _ok_reply("Done.")

            base_args = dict(
                command="run",
                workspace=str(ws_dir),
                store="memory",
                use_llm=True,
                recon_config=False,
                fast_align=True,
                audit_code=False,
                verify=False,
                close=False,
                collaborate=False,
                save_run=True,
                no_record_run=False,
                runs_dir=None,
                resume_run=prior_run_id,
                format="json",
                target=None,
                assume_breach=None,
                include_crown_jewels=False,
                include_cves=False,
                min_cve_severity="HIGH",
                max_rounds=1,
                max_concurrency=1,
                sandbox=None,
                allow_synthesis=None,
            )
            with (
                patch("wallfacer.cli.commands.run.build_llm_client", return_value=_DoneClient()),
                redirect_stdout(io.StringIO()),
                redirect_stderr(io.StringIO()),
            ):
                rc = handle_pipeline(mgr, argparse.Namespace(**base_args))
            self.assertEqual(rc, 0)

            resumed_runs = [
                r["run_id"] for r in list_persisted_runs(ws_dir) if r["run_id"] != prior_run_id
            ]
            self.assertEqual(len(resumed_runs), 1)
            resumed_snap = find_run_graph_snapshot(ws_dir, resumed_runs[0])
            self.assertIsNotNone(resumed_snap)
            assert resumed_snap is not None
            loaded_resumed = load_graph_snapshot(resumed_snap, project_id=ws.project_id)
            self.assertIsNotNone(
                loaded_resumed.get_node("obs:stateful:from-prior", project_id=ws.project_id)
            )
            self.assertIsNone(
                loaded_resumed.get_node("obs:stateful:stale-ws", project_id=ws.project_id),
                "--resume-run must not merge stale default workspace graph_snapshot.json",
            )

            # Custom --runs-dir must read snapshot from runs_dir/graph_snapshot.json,
            # matching where handle_pipeline writes it.
            custom_runs_dir = root / "custom-runs"
            custom_runs_dir.mkdir()
            custom_store = SecurityGraph()
            custom_store.upsert_node(
                SecurityNode(
                    node_id="obs:stateful:from-custom-runs",
                    node_type=NodeType.CODE_SINK,
                    layer=ControlLayer.CODE,
                    name="from custom runs dir",
                    project_id=ws.project_id,
                )
            )
            save_graph_snapshot(
                custom_store,
                custom_runs_dir / "graph_snapshot.json",
                project_id=ws.project_id,
            )

            custom_args = dict(base_args)
            custom_args["runs_dir"] = str(custom_runs_dir)
            custom_args["resume_run"] = None
            with (
                patch("wallfacer.cli.commands.run.build_llm_client", return_value=_DoneClient()),
                redirect_stdout(io.StringIO()),
                redirect_stderr(io.StringIO()),
            ):
                rc_custom = handle_pipeline(mgr, argparse.Namespace(**custom_args))
            self.assertEqual(rc_custom, 0)

            custom_runs = list_persisted_runs(ws_dir, runs_dir=custom_runs_dir)
            self.assertEqual(len(custom_runs), 1)
            custom_snap = find_run_graph_snapshot(
                ws_dir, custom_runs[0]["run_id"], runs_dir=custom_runs_dir
            )
            self.assertIsNotNone(custom_snap)
            assert custom_snap is not None
            loaded_custom = load_graph_snapshot(custom_snap, project_id=ws.project_id)
            self.assertIsNotNone(
                loaded_custom.get_node("obs:stateful:from-custom-runs", project_id=ws.project_id),
                "--runs-dir must load snapshot from <runs_dir>/graph_snapshot.json",
            )
            self.assertIsNone(
                loaded_custom.get_node("obs:stateful:stale-ws", project_id=ws.project_id),
                "--runs-dir must not fall back to default workspace graph_snapshot.json",
            )


if __name__ == "__main__":
    unittest.main()
