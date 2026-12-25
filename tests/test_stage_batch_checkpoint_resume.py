"""Tests for stage- and batch-level pipeline checkpointing and --resume-run recovery."""

from __future__ import annotations

import argparse
import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from typing import Any
from unittest.mock import patch

from wallfacer.cli.commands.run import handle_pipeline
from wallfacer.deduction import CodeAuditAgent
from wallfacer.graph import (
    ConfigReconAgent,
    SecurityGraph,
    default_graph_snapshot_path,
    load_graph_snapshot,
    save_graph_snapshot,
)
from wallfacer.models import (
    ConnectorMode,
    ControlLayer,
    DataSourceConfig,
    NodeType,
    SecurityNode,
)
from wallfacer.workspace import (
    CHECKPOINT_SCHEMA_VERSION,
    LocalWorkspaceManager,
    RunCheckpointStore,
    find_run_graph_snapshot,
    list_persisted_runs,
    load_persisted_run,
    load_run_checkpoint,
)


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


class _CountingLLMClient:
    """Scripted LLM client that counts calls and can raise on demand."""

    def __init__(self, responses: list[dict[str, Any] | Exception]) -> None:
        self._responses = list(responses)
        self.calls: int = 0
        self.prompts: list[str] = []

    def complete(
        self,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        self.calls += 1
        user_msgs = [str(m.get("content") or "") for m in messages if m.get("role") == "user"]
        self.prompts.append(user_msgs[0] if user_msgs else "")
        if not self._responses:
            return _ok_reply("Done.")
        nxt = self._responses.pop(0)
        if isinstance(nxt, Exception):
            raise nxt
        return nxt


class TestStageBatchCheckpointResume(unittest.TestCase):
    def test_checkpoint_store_roundtrip_inheritance_and_redaction(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws_root = Path(tmp)
            store = RunCheckpointStore(
                ws_root,
                run_id="run-1",
                project_id="proj-a",
            )
            store.mark_batch_failed(
                "audit",
                "proj-a:code-audit:batch-2",
                "quota failed with Bearer sk-secret-token-1234567890",
            )
            store.mark_batch_completed("audit", "proj-a:code-audit:batch-1", "fp-batch-1")
            store.mark_stage_completed(
                "recon",
                fingerprint="fp-recon",
                detail="Recon done",
                meta={"used_llm": True, "edges": 5},
            )

            loaded = load_run_checkpoint(ws_root, "run-1")
            self.assertIsNotNone(loaded)
            assert loaded is not None
            self.assertEqual(loaded["schema_version"], CHECKPOINT_SCHEMA_VERSION)
            self.assertEqual(
                loaded["completed_batches"]["audit"]["proj-a:code-audit:batch-1"],
                "fp-batch-1",
            )
            self.assertIn("recon", loaded["completed_stages"])
            self.assertNotIn(
                "sk-secret-token-1234567890",
                loaded["failed_batches"]["audit"]["proj-a:code-audit:batch-2"],
            )

            resumed = RunCheckpointStore(
                ws_root,
                run_id="run-2",
                project_id="proj-a",
                resumed_from_run_id="run-1",
                inherited=loaded,
            )
            resumed.mark_batch_completed("audit", "proj-a:code-audit:batch-2", "fp-batch-2")
            loaded_2 = load_run_checkpoint(ws_root, "run-2")
            assert loaded_2 is not None
            self.assertEqual(loaded_2["resumed_from_run_id"], "run-1")
            self.assertEqual(
                set(loaded_2["completed_batches"]["audit"].keys()),
                {"proj-a:code-audit:batch-1", "proj-a:code-audit:batch-2"},
            )
            self.assertIn("recon", loaded_2["completed_stages"])

            (ws_root / "runs" / "run-2" / "progress.json").write_text(
                json.dumps({"run_id": "run-2", "project_id": "proj-a", "status": "running"}),
                encoding="utf-8",
            )
            listed = list_persisted_runs(ws_root)
            rec = next(item for item in listed if item["run_id"] == "run-2")
            self.assertTrue(rec["has_checkpoint"])
            self.assertEqual(rec["checkpoint"]["completed_stages"], ["recon"])
            full = load_persisted_run(ws_root, "run-2")
            self.assertEqual(full["checkpoint"]["resumed_from_run_id"], "run-1")

    def test_code_audit_batch_checkpoint_skip_and_file_invalidation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "orders.py").write_text("def get_order():\n    return 1\n", encoding="utf-8")
            (root / "admin.py").write_text("def export_all():\n    return 2\n", encoding="utf-8")

            graph = SecurityGraph()
            graph.upsert_node(
                SecurityNode(
                    node_id="ep:/orders",
                    node_type=NodeType.CODE_ENDPOINT,
                    layer=ControlLayer.CODE,
                    name="/orders",
                    attributes={"file": "orders.py", "line": 1, "path": "/orders"},
                    project_id="p1",
                )
            )
            graph.upsert_node(
                SecurityNode(
                    node_id="ep:/admin",
                    node_type=NodeType.CODE_ENDPOINT,
                    layer=ControlLayer.CODE,
                    name="/admin",
                    attributes={"file": "admin.py", "line": 1, "path": "/admin"},
                    project_id="p1",
                )
            )

            completed_fps: dict[str, str] = {}
            failed_keys: list[str] = []

            def _on_batch(b_key: str, b_fp: str, _res: Any, err: str | None) -> None:
                if err is None:
                    completed_fps[b_key] = b_fp
                else:
                    failed_keys.append(b_key)

            llm_1 = _CountingLLMClient(
                [
                    _ok_reply("Batch 1 audited cleanly."),
                    RuntimeError("simulated quota exceeded on batch 2"),
                ]
            )
            agent_1 = CodeAuditAgent(
                llm_client=llm_1,  # type: ignore[arg-type]
                workspace_root=root,
                batch_size=1,
                max_batch_concurrency=1,
            )
            rep_1 = agent_1.audit(graph, project_id="p1", on_batch_complete=_on_batch)
            self.assertEqual(len(completed_fps), 1)
            self.assertEqual(len(failed_keys), 1)
            self.assertEqual(len(rep_1.batch_errors), 1)
            self.assertEqual(llm_1.calls, 2)

            # Resume: skips batch-1, runs ONLY batch-2
            llm_2 = _CountingLLMClient([_ok_reply("Batch 2 audited cleanly on backup GLM.")])
            agent_2 = CodeAuditAgent(
                llm_client=llm_2,  # type: ignore[arg-type]
                workspace_root=root,
                batch_size=1,
                max_batch_concurrency=1,
            )
            rep_2 = agent_2.audit(
                graph,
                project_id="p1",
                completed_batch_fingerprints=completed_fps,
                on_batch_complete=_on_batch,
            )
            self.assertEqual(llm_2.calls, 1)
            self.assertEqual(len(rep_2.skipped_batches), 1)
            self.assertEqual(len(rep_2.batch_errors), 0)
            self.assertEqual(len(completed_fps), 2)

            # Edit orders.py -> only the edited file's batch invalidates and re-runs
            (root / "orders.py").write_text("def get_order():\n    return 999\n", encoding="utf-8")
            llm_3 = _CountingLLMClient([_ok_reply("Re-audited modified orders.py.")])
            agent_3 = CodeAuditAgent(
                llm_client=llm_3,  # type: ignore[arg-type]
                workspace_root=root,
                batch_size=1,
                max_batch_concurrency=1,
            )
            rep_3 = agent_3.audit(
                graph,
                project_id="p1",
                completed_batch_fingerprints=completed_fps,
            )
            self.assertEqual(llm_3.calls, 1)
            self.assertEqual(len(rep_3.skipped_batches), 1)

    def test_config_recon_batch_checkpoint_skip_and_invalidation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "nginx.conf").write_text(
                "location /api { proxy_pass http://app; }\n", encoding="utf-8"
            )
            (root / "host.json").write_text('{"edr": "none"}\n', encoding="utf-8")

            graph = SecurityGraph()
            graph.upsert_node(
                SecurityNode(
                    node_id="proxy:nginx:/api",
                    node_type=NodeType.INGRESS_ROUTE,
                    layer=ControlLayer.WAF,
                    name="/api",
                    attributes={"file": "nginx.conf", "path": "/api"},
                    project_id="p1",
                )
            )
            graph.upsert_node(
                SecurityNode(
                    node_id="host:web-01",
                    node_type=NodeType.HOST,
                    layer=ControlLayer.HOST,
                    name="web-01",
                    attributes={"file": "host.json"},
                    project_id="p1",
                )
            )

            completed_fps: dict[str, str] = {}

            def _on_batch(b_key: str, b_fp: str, _res: Any, err: str | None) -> None:
                if err is None:
                    completed_fps[b_key] = b_fp

            llm_1 = _CountingLLMClient([_ok_reply("Batch 1 done."), _ok_reply("Batch 2 done.")])
            agent_1 = ConfigReconAgent(
                llm_client=llm_1,  # type: ignore[arg-type]
                workspace_root=root,
                batch_size=1,
                max_batch_concurrency=1,
                run_deterministic=False,
            )
            agent_1.recon(graph, project_id="p1", on_batch_complete=_on_batch)
            self.assertEqual(len(completed_fps), 2)
            self.assertEqual(llm_1.calls, 2)

            llm_2 = _CountingLLMClient([])
            agent_2 = ConfigReconAgent(
                llm_client=llm_2,  # type: ignore[arg-type]
                workspace_root=root,
                batch_size=1,
                max_batch_concurrency=1,
                run_deterministic=False,
            )
            rep_2 = agent_2.recon(
                graph,
                project_id="p1",
                completed_batch_fingerprints=completed_fps,
            )
            self.assertEqual(llm_2.calls, 0)
            self.assertEqual(len(rep_2.skipped_batches), 2)

            (root / "nginx.conf").write_text(
                "location /admin { proxy_pass http://app; }\n", encoding="utf-8"
            )
            llm_3 = _CountingLLMClient([_ok_reply("Re-recon nginx.")])
            agent_3 = ConfigReconAgent(
                llm_client=llm_3,  # type: ignore[arg-type]
                workspace_root=root,
                batch_size=1,
                max_batch_concurrency=1,
                run_deterministic=False,
            )
            rep_3 = agent_3.recon(
                graph,
                project_id="p1",
                completed_batch_fingerprints=completed_fps,
            )
            self.assertEqual(llm_3.calls, 1)
            self.assertEqual(len(rep_3.skipped_batches), 1)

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
                    "wallfacer.cli.commands.run._build_llm_client", side_effect=_make_run1_client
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
                    "wallfacer.cli.commands.run._build_llm_client", side_effect=_make_run2_client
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
                    "wallfacer.cli.commands.run._build_llm_client", side_effect=_make_run3_client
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
                patch("wallfacer.cli.commands.run._build_llm_client", return_value=_DoneClient()),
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
                patch("wallfacer.cli.commands.run._build_llm_client", return_value=_DoneClient()),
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
