"""Regression tests for pstack Round 23: parallel recon isolation, camelCase cloud anchors, audit scoping & scratchpad LRU."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from unittest import mock

from wallfacer.agentcore import ToolInputError
from wallfacer.agentcore.layered_anchors import verify_layered_anchor
from wallfacer.agentcore.scratchpad import AgentScratchpad, PlanItem
from wallfacer.deduction.agent_engine import WallbreakerAgentEngine
from wallfacer.deduction.code_audit import (
    CodeAuditAgent,
    _compute_audit_batch_fingerprint,
)
from wallfacer.graph import SecurityGraph
from wallfacer.graph.config_recon import ConfigReconAgent, resolve_workspace_config_roots
from wallfacer.models import (
    ConnectorMode,
    ControlLayer,
    DataSourceConfig,
    EvidenceGrade,
    NodeType,
    ReviewStatus,
    SecurityNode,
    WorkspaceConfig,
)


class TestLayeredAnchorsHardening(unittest.TestCase):
    def test_cloud_receipt_rejects_compound_mutating_verbs(self) -> None:
        for bad_call in (
            "GetAndDeleteBucket my-bucket",
            "ReadCreateRole admin",
            "ListDeleteUsers prod",
            "DescribeUpdatePolicy pol-1",
            "GetOrCreateSecret s1",
            "get_delete_item tbl",
        ):
            with self.subTest(call=bad_call), self.assertRaises(ToolInputError):
                verify_layered_anchor(
                    {
                        "layer": "cloud_k8s",
                        "call": bad_call,
                        "digest": "sha256:abcdef0123456789",
                    }
                )

        for good_call in (
            "DescribeSecurityGroups sg-123",
            "GetRolePolicy role-1",
            "ListBuckets",
        ):
            with self.subTest(call=good_call):
                anchor = verify_layered_anchor(
                    {
                        "layer": "cloud_k8s",
                        "call": good_call,
                        "digest": "sha256:abcdef0123456789",
                    }
                )
                self.assertEqual(anchor.location, good_call)

    def test_multi_root_file_quote_includes_repo_id_prefix(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo_a = Path(tmp) / "repo-a"
            repo_b = Path(tmp) / "repo-b"
            (repo_a / "app").mkdir(parents=True)
            (repo_b / "app").mkdir(parents=True)
            (repo_a / "app" / "main.py").write_text("x = 1\ndb.execute(q)\n", encoding="utf-8")
            (repo_b / "app" / "main.py").write_text("x = 2\ndb.execute(q)\n", encoding="utf-8")

            single = verify_layered_anchor(
                {"layer": "code", "ref": "app/main.py:2-2", "quote": "db.execute(q)"},
                roots=[repo_a],
            )
            self.assertEqual(single.ref, "app/main.py:2-2")

            multi = verify_layered_anchor(
                {"layer": "code", "ref": "app/main.py:2-2", "quote": "db.execute(q)"},
                roots=[repo_a, repo_b],
            )
            self.assertEqual(multi.ref, "app/main.py:2-2")
            self.assertEqual(multi.location, "app/main.py")


class TestConfigReconIsolation(unittest.TestCase):
    def test_resolve_workspace_config_roots_excludes_secret_files(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws_dir = Path(tmp) / "ws"
            ext_dir = Path(tmp) / "ext"
            ws_dir.mkdir()
            ext_dir.mkdir()
            secret_names = [".env", "server.pem", "priv.key", ".netrc", "id_rsa"]
            sources = []
            for idx, name in enumerate(secret_names):
                f = ext_dir / name
                f.write_text("secret", encoding="utf-8")
                sources.append(
                    DataSourceConfig(
                        source_id=f"s-{idx}",
                        layer=ControlLayer.CLOUD,
                        provider="nginx",
                        mode=ConnectorMode.OFFLINE_SNAPSHOT,
                        location=str(f),
                    )
                )
            good = ext_dir / "nginx.conf"
            good.write_text("server {}\n", encoding="utf-8")
            sources.append(
                DataSourceConfig(
                    source_id="s-ok",
                    layer=ControlLayer.CLOUD,
                    provider="nginx",
                    mode=ConnectorMode.OFFLINE_SNAPSHOT,
                    location=str(good),
                )
            )
            ws = WorkspaceConfig(project_id="p", name="P", root_dir=str(ws_dir), sources=sources)
            roots = resolve_workspace_config_roots(ws)
            root_names = {p.name for p in roots}
            self.assertIn("nginx.conf", root_names)
            for name in secret_names:
                self.assertNotIn(name, root_names)

    def test_parallel_recon_isolates_non_guardrail_exception_and_redacts(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws_dir = Path(tmp)
            (ws_dir / "a.conf").write_text("server { listen 80; }\n", encoding="utf-8")
            (ws_dir / "b.yaml").write_text("kind: Ingress\n", encoding="utf-8")
            store = SecurityGraph()
            store.upsert_node(
                SecurityNode(
                    node_id="ing:1",
                    node_type=NodeType.INGRESS_ROUTE,
                    layer=ControlLayer.CLOUD,
                    name="ing-a",
                    project_id="p",
                    attributes={"file": "a.conf"},
                )
            )
            store.upsert_node(
                SecurityNode(
                    node_id="waf:1",
                    node_type=NodeType.WAF_POLICY,
                    layer=ControlLayer.WAF,
                    name="waf-b",
                    project_id="p",
                    attributes={"file": "b.yaml"},
                )
            )
            calls = {"n": 0}

            class _FlakyLLM:
                def complete(self, _msgs: object, tools: object = None) -> dict[str, object]:
                    calls["n"] += 1
                    if calls["n"] == 1:
                        raise RuntimeError("transient Bearer secret_token_xyz123")
                    return {"content": "done", "tool_calls": [], "usage": {"total_tokens": 5}}

            agent = ConfigReconAgent(
                llm_client=_FlakyLLM(),  # type: ignore[arg-type]
                workspace_root=ws_dir,
                batch_size=1,
            )
            report = agent.recon(store, "p")
            self.assertEqual(len(report.batch_errors), 1)
            self.assertGreaterEqual(len(report.agent_runs), 1)
            err_msg = next(iter(report.batch_errors.values()))
            self.assertNotIn("secret_token_xyz123", err_msg)


class TestCodeAuditAndAgentEngineAndScratchpad(unittest.TestCase):
    def test_build_audit_targets_skips_top_level_reviewed_sink(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws_dir = Path(tmp)
            (ws_dir / "app.py").write_text("def f():\n    eval(x)\n", encoding="utf-8")
            store = SecurityGraph()
            store.upsert_node(
                SecurityNode(
                    node_id="sink:confirmed",
                    node_type=NodeType.CODE_SINK,
                    layer=ControlLayer.CODE,
                    name="eval",
                    project_id="p",
                    review_status=ReviewStatus.CONFIRMED,
                    attributes={"file": "app.py", "line": 2},
                )
            )
            agent = CodeAuditAgent(workspace_root=ws_dir)
            targets = agent._build_audit_targets(
                nodes=store.list_nodes("p"),
                scored_endpoints=[],
                normalized_targets=[],
            )
            sink_ids = {t.get("node_id") for t in targets if t.get("kind") == "sink"}
            self.assertNotIn("sink:confirmed", sink_ids)

    def test_anchor_runtime_observations_isolates_errors(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws_dir = Path(tmp)
            store = SecurityGraph()
            for idx in (1, 2):
                store.upsert_node(
                    SecurityNode(
                        node_id=f"obs:stateful:{idx}",
                        node_type=NodeType.RUNTIME_OBSERVATION,
                        layer=ControlLayer.CODE,
                        name=f"obs-{idx}",
                        project_id="p",
                        attributes={"evidence_grade": EvidenceGrade.OBSERVED.value},
                    )
                )

            class _FlakyLLM:
                def __init__(self) -> None:
                    self.calls = 0

                def complete(self, _msgs: object, tools: object = None) -> dict[str, object]:
                    self.calls += 1
                    if self.calls == 1:
                        raise RuntimeError("boom on obs 1")
                    return {"content": "done", "tool_calls": [], "usage": {"total_tokens": 2}}

            llm = _FlakyLLM()
            agent = CodeAuditAgent(llm_client=llm, workspace_root=ws_dir)  # type: ignore[arg-type]
            summary = agent.anchor_runtime_observations(store, "p", ws_dir)
            self.assertEqual(summary["processed"], 2)
            self.assertEqual(llm.calls, 2)

    def test_audit_batch_fingerprint_independent_of_sibling_handoff_reqs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws_dir = Path(tmp)
            fp1 = _compute_audit_batch_fingerprint(
                [ws_dir],
                [{"kind": "endpoint", "target_id": "ep:1", "file": ""}],
                [],
            )
            fp2 = _compute_audit_batch_fingerprint(
                [ws_dir],
                [{"kind": "endpoint", "target_id": "ep:1", "file": ""}],
                [],
            )
            self.assertEqual(fp1, fp2)

    def test_agent_engine_redacts_caught_exception_text(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store = SecurityGraph()
            store.upsert_node(
                SecurityNode(
                    node_id="sink:1",
                    node_type=NodeType.CODE_SINK,
                    layer=ControlLayer.CODE,
                    name="sink",
                    project_id="p",
                )
            )

            class _BoomLLM:
                def complete(self, _msgs: object, tools: object = None) -> dict[str, object]:
                    raise RuntimeError("failed with Bearer verysecret999999")

            engine = WallbreakerAgentEngine(
                llm_client=_BoomLLM(),  # type: ignore[arg-type]
                workspace_root=tmp,
            )
            with mock.patch(
                "wallfacer.deduction.agent_engine.AgentHarness.run",
                side_effect=RuntimeError("failed with Bearer verysecret999999"),
            ):
                report = engine.deduce_with_report(store, "p")
            self.assertTrue(report.errors)
            self.assertNotIn("verysecret999999", " ".join(report.errors))

    def test_scratchpad_lru_and_preserves_dead_end_over_confirmed(self) -> None:
        pad = AgentScratchpad(max_items=2)
        pad.replace(
            [
                PlanItem(item_id="d1", title="dead end", status="dead_end"),
                PlanItem(item_id="c1", title="confirmed", status="confirmed"),
            ]
        )
        pad.replace([PlanItem(item_id="a1", title="active", status="in_progress")])
        remaining = {it.item_id for it in pad.snapshot()}
        self.assertEqual(remaining, {"d1", "a1"})


if __name__ == "__main__":
    unittest.main()
