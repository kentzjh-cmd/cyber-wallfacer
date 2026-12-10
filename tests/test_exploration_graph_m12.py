"""M12-1 / M12-2 / M12-3 regression tests for the dual-graph exploration lineage."""

from __future__ import annotations

import contextlib
import io
import shutil
import tempfile
import unittest
from pathlib import Path
from typing import Any

from wallfacer.agentcore import build_exploration_tools
from wallfacer.agentcore.confinement import confined_file_fingerprint, normalize_roots
from wallfacer.cli import main as cli_main
from wallfacer.deduction import WallbreakerAgentEngine
from wallfacer.deduction.blackboard import CollaborationBlackboard
from wallfacer.graph import DeterministicEntityAligner, SecurityGraph
from wallfacer.graph.exploration import ExplorationGraph
from wallfacer.models import (
    AttackChain,
    CollaborationBudget,
    ControlGate,
    ControlLayer,
    Evidence,
    ExecutionObservation,
    ExplorationEdgeType,
    ExplorationNodeType,
    ExplorationStatus,
    GateVerdict,
    KillChainStage,
    ObservationOutcome,
)
from wallfacer.paths import asset_fingerprint
from wallfacer.service import WorkspacePipelineService
from wallfacer.service.pipeline import ExplorationResume
from wallfacer.workspace import (
    LocalWorkspaceManager,
    append_exploration_records,
    load_exploration_records,
)

_BENCHMARK_DIR = Path(__file__).resolve().parent.parent / "examples" / "orders-benchmark"


def _sink_fingerprint(workspace_root: Path, file_attr: str) -> tuple[str, str]:
    roots = normalize_roots(workspace_root, [workspace_root / "repos" / "orders-api"])
    return confined_file_fingerprint(roots, file_attr)


class ExplorationGraphVocabularyTests(unittest.TestCase):
    def test_five_node_types_five_edge_types_and_audit_anchors(self) -> None:
        graph = ExplorationGraph(project_id="demo", total_assets=3)
        graph.record_goal("close every P1 chain")
        intent = graph.record_intent("verify the WAF gate", node_id="intent:1")
        fact = graph.record_fact("rule 942100 matched the probe")
        hint = graph.record_hint("check the auth middleware of /orders")
        self.assertEqual(hint.node_type, ExplorationNodeType.HINT)
        finding = graph.record_finding("WAF gate is bypassable")
        trace = graph.record_trace(
            "intent:1",
            "step-1",
            summary="inspected waf rules",
            tool_name="inspect_waf_rules",
        )

        self.assertEqual(
            {n.node_type for n in graph.nodes()},
            {
                ExplorationNodeType.GOAL,
                ExplorationNodeType.INTENT,
                ExplorationNodeType.FACT,
                ExplorationNodeType.HINT,
                ExplorationNodeType.FINDING,
                ExplorationNodeType.TRACE_REF,
            },
        )
        graph.record_edge(intent.node_id, fact.node_id, ExplorationEdgeType.DERIVED_FROM)
        graph.record_edge(trace.node_id, fact.node_id, ExplorationEdgeType.YIELDS)
        graph.record_edge(fact.node_id, finding.node_id, ExplorationEdgeType.PROVES)
        graph.record_edge(fact.node_id, intent.node_id, ExplorationEdgeType.INVALIDATES)
        self.assertEqual(
            {e.edge_type for e in graph.edges()},
            {
                ExplorationEdgeType.SPAWNS,
                ExplorationEdgeType.DERIVED_FROM,
                ExplorationEdgeType.YIELDS,
                ExplorationEdgeType.PROVES,
                ExplorationEdgeType.INVALIDATES,
            },
        )

        graph.record_anchor(fact.node_id, "waf-rule:942100")
        self.assertEqual(graph.anchored_assets(fact.node_id), ("waf-rule:942100",))
        self.assertEqual(graph.exploration_nodes_for_asset("waf-rule:942100"), (fact.node_id,))

    def test_coverage_reports_covered_assets_over_total_assets(self) -> None:
        graph = ExplorationGraph(project_id="demo", total_assets=4)
        first = graph.record_fact("first")
        second = graph.record_fact("second")
        graph.record_anchor(first.node_id, "asset-a")
        graph.record_anchor(second.node_id, "asset-a")
        graph.record_anchor(second.node_id, "asset-b")

        coverage = graph.coverage()
        self.assertEqual(coverage["covered_assets"], 2)
        self.assertEqual(coverage["total_assets"], 4)
        self.assertEqual(coverage["coverage_ratio"], 0.5)

    def test_records_round_trip_and_jsonl_log_is_append_only(self) -> None:
        graph = ExplorationGraph(project_id="demo", total_assets=2)
        intent = graph.record_intent("verify the WAF gate", node_id="intent:1")
        graph.record_trace("intent:1", "step-1", summary="inspected waf rules")
        fact = graph.record_fact("probe was blocked")
        graph.record_edge(intent.node_id, fact.node_id, ExplorationEdgeType.DERIVED_FROM)
        graph.record_anchor(fact.node_id, "asset-a")

        restored = ExplorationGraph.from_records(graph.to_records(), project_id="demo")
        self.assertEqual(len(restored.nodes()), len(graph.nodes()))
        self.assertEqual(len(restored.edges()), len(graph.edges()))
        self.assertEqual(len(restored.anchors()), len(graph.anchors()))
        self.assertEqual(restored.open_intents()[0].node_id, intent.node_id)

        with tempfile.TemporaryDirectory() as tmp:
            append_exploration_records(tmp, "run-a", graph.to_records())
            append_exploration_records(tmp, "run-a", graph.to_records())
            records = load_exploration_records(tmp, "run-a")
            self.assertEqual(len(records), 2 * len(graph.to_records()))
            self.assertEqual(records[0]["kind"], "node")
            self.assertEqual(records[0]["node_type"], "intent")

    def test_trace_search_and_lookup(self) -> None:
        graph = ExplorationGraph(project_id="demo")
        graph.record_trace(
            "intent:agent:strategist:initial",
            "step-1",
            summary="inspected waf rules",
            tool_name="inspect_waf_rules",
        )
        graph.record_trace(
            "intent:agent:strategist:initial",
            "step-2",
            summary="dispatched verification task",
            tool_name="dispatch_verification_task",
        )
        graph.record_trace(
            "intent:agent:config-recon",
            "step-1",
            summary="inspected compose file",
            tool_name="inspect_config_section",
        )

        hits = graph.search_traces("waf")
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0]["tool_name"], "inspect_waf_rules")

        steps = graph.get_trace("intent:agent:strategist:initial")
        self.assertEqual(len(steps), 2)
        filtered = graph.get_trace("intent:agent:strategist:initial", ["step-2"])
        self.assertEqual(len(filtered), 1)
        self.assertEqual(filtered[0]["step_id"], "step-2")

    def test_exploration_tools_read_the_shared_lineage(self) -> None:
        graph = ExplorationGraph(project_id="demo")
        graph.record_trace(
            "intent:agent:strategist:initial",
            "step-1",
            summary="inspected waf rules",
            tool_name="inspect_waf_rules",
        )
        tools = {tool.name: tool for tool in build_exploration_tools(graph)}
        self.assertEqual(set(tools), {"search_worker_traces", "get_worker_trace"})

        found = tools["search_worker_traces"].execute({"query": "waf"})
        self.assertEqual(found["count"], 1)
        self.assertEqual(found["traces"][0]["tool_name"], "inspect_waf_rules")

        trace = tools["get_worker_trace"].execute({"intent_id": "intent:agent:strategist:initial"})
        self.assertEqual(trace["count"], 1)


class DualGraphBlackboardTests(unittest.TestCase):
    def _chain(self) -> AttackChain:
        chain = AttackChain("c1", "sink-1", ["waf-1", "sink-1"])
        chain.gates.append(
            ControlGate(
                gate_id="gate-p3-waf",
                layer=ControlLayer.WAF,
                description="WAF virtual patch",
                stage=KillChainStage.WAF_BYPASS,
                node_id="waf-rule:942100",
            )
        )
        return chain

    def test_blackboard_records_intent_fact_and_finding(self) -> None:
        graph = SecurityGraph()
        exploration = ExplorationGraph(project_id="demo", total_assets=1)
        blackboard = CollaborationBlackboard(store=graph, project_id="demo", exploration=exploration)
        chain = self._chain()
        blackboard.register_chain(chain)

        task = blackboard.enqueue_task("c1", "gate-p3-waf", KillChainStage.WAF_BYPASS)
        intent = exploration.get_node(f"intent:{task.task_id}")
        self.assertIsNotNone(intent)
        self.assertEqual(intent.node_type, ExplorationNodeType.INTENT)

        observation = ExecutionObservation(
            task_id=task.task_id,
            chain_id="c1",
            gate_id="gate-p3-waf",
            outcome=ObservationOutcome.BLOCKED,
            evidences=(Evidence(source="sandbox", location="loc", summary="blocked"),),
        )
        self.assertTrue(blackboard.record_observation(observation))
        fact = exploration.get_node(f"fact:{task.task_id}")
        self.assertIsNotNone(fact)
        self.assertEqual(fact.node_type, ExplorationNodeType.FACT)
        self.assertEqual(exploration.anchored_assets(fact.node_id), ("waf-rule:942100",))
        self.assertTrue(
            any(
                e.edge_type == ExplorationEdgeType.INVALIDATES
                and e.source_id == fact.node_id
                and e.target_id == intent.node_id
                for e in exploration.edges()
            )
        )

        gate = ControlGate(
            gate_id="gate-p3-waf",
            layer=ControlLayer.WAF,
            description="WAF virtual patch",
            verdict=GateVerdict.BLOCKED,
            stage=KillChainStage.WAF_BYPASS,
            node_id="waf-rule:942100",
            evidences=(Evidence(source="sandbox", location="loc", summary="blocked"),),
        )
        blackboard.apply_verified_gate("c1", gate)
        finding = exploration.get_node("finding:c1:gate-p3-waf")
        self.assertIsNotNone(finding)
        self.assertEqual(finding.node_type, ExplorationNodeType.FINDING)
        self.assertEqual(exploration.get_node(intent.node_id).status, ExplorationStatus.REFUTED)

    def test_agent_engine_budget_is_injectable_and_not_clamped(self) -> None:
        engine = WallbreakerAgentEngine(
            collaboration_budget=CollaborationBudget(
                max_rounds_per_gate=5,
                max_concurrent_verifications=6,
            ),
            exploration=ExplorationGraph(project_id="demo"),
        )
        self.assertEqual(engine.collaboration_budget.max_rounds_per_gate, 5)
        self.assertEqual(engine.collaboration_budget.max_concurrent_verifications, 6)

        default_engine = WallbreakerAgentEngine()
        self.assertIsNone(default_engine.collaboration_budget)


class FingerprintResumeTests(unittest.TestCase):
    def _workspace(self, tmp: str) -> tuple[Path, SecurityGraph]:
        workspace_root = Path(tmp) / "orders-benchmark"
        shutil.copytree(_BENCHMARK_DIR, workspace_root)
        manager = LocalWorkspaceManager()
        ws = manager.load_workspace(str(workspace_root))
        graph = SecurityGraph()
        manager.sync_sources(ws, store=graph, persist=False)
        DeterministicEntityAligner().align(graph, project_id=ws.project_id)
        return workspace_root, graph

    def _seed_lineage(
        self,
        workspace_root: Path,
        graph: SecurityGraph,
        runs_dir: Path,
    ) -> tuple[str, str]:
        manager = LocalWorkspaceManager()
        ws = manager.load_workspace(str(workspace_root))
        service = WorkspacePipelineService(manager=manager)
        exploration = service.create_exploration(ws, graph)

        sink = next(
            n for n in graph.list_nodes(project_id=ws.project_id) if n.node_id == "sink-sqli-orders"
        )
        file_attr = str(sink.attributes.get("file") or "")
        canonical, content_fp = _sink_fingerprint(workspace_root, file_attr)
        self.assertTrue(content_fp)

        intent = exploration.record_intent(
            "verify the SQLi sink against the WAF gate",
            node_id="intent:task-0001",
            status=ExplorationStatus.REFUTED,
            attributes={
                "asset_file": canonical,
                "asset_content_fingerprint": content_fp,
                "asset_fingerprint": asset_fingerprint(sink.node_id),
            },
        )
        exploration.record_anchor(intent.node_id, sink.node_id)
        exploration.record_hint(
            "re-check the export endpoint after the patch",
            node_id="hint:1",
        )
        service.persist_exploration(ws, exploration, run_id="run-a", runs_dir=runs_dir)
        return sink.node_id, content_fp

    def test_resume_skips_refuted_intent_when_fingerprint_is_unchanged(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            runs_dir = Path(tmp) / "runs"
            workspace_root, graph = self._workspace(tmp)
            sink_id, _ = self._seed_lineage(workspace_root, graph, runs_dir)

            manager = LocalWorkspaceManager()
            ws = manager.load_workspace(str(workspace_root))
            service = WorkspacePipelineService(manager=manager)
            resume = service.resume_exploration(
                ws,
                graph,
                run_id="run-a",
                runs_dir=runs_dir,
            )
            self.assertEqual(resume.reused_intent_ids, ("intent:task-0001",))
            self.assertEqual(resume.invalidated_intent_ids, ())
            self.assertEqual(resume.open_hint_ids, ("hint:1",))
            self.assertIn(sink_id, resume.unchanged_asset_ids)

    def test_resume_invalidates_refuted_intent_when_fingerprint_changed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            runs_dir = Path(tmp) / "runs"
            workspace_root, graph = self._workspace(tmp)
            sink_id, _ = self._seed_lineage(workspace_root, graph, runs_dir)

            target = workspace_root / "repos" / "orders-api" / "app.py"
            target.write_text(target.read_text(encoding="utf-8") + "\n# touched\n", encoding="utf-8")

            manager = LocalWorkspaceManager()
            ws = manager.load_workspace(str(workspace_root))
            service = WorkspacePipelineService(manager=manager)
            resume = service.resume_exploration(
                ws,
                graph,
                run_id="run-a",
                runs_dir=runs_dir,
            )
            self.assertEqual(resume.reused_intent_ids, ())
            self.assertEqual(resume.invalidated_intent_ids, ("intent:task-0001",))
            self.assertIn(sink_id, resume.changed_asset_ids)

    def test_exploration_state_is_disposable_without_explicit_resume(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            runs_dir = Path(tmp) / "runs"
            workspace_root, graph = self._workspace(tmp)
            self._seed_lineage(workspace_root, graph, runs_dir)

            manager = LocalWorkspaceManager()
            ws = manager.load_workspace(str(workspace_root))
            service = WorkspacePipelineService(manager=manager)
            fresh = service.create_exploration(ws, graph)
            self.assertEqual(len(fresh.nodes()), 1)
            self.assertEqual(fresh.nodes()[0].node_type, ExplorationNodeType.GOAL)
            self.assertEqual(fresh.coverage()["covered_assets"], 0)


class ExplorationCliTests(unittest.TestCase):
    def test_run_persists_the_exploration_jsonl_beside_the_audit_bundle(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                code = cli_main(
                    [
                        "run",
                        "--workspace",
                        str(_BENCHMARK_DIR),
                        "--save-run",
                        "--runs-dir",
                        tmp,
                        "--format",
                        "json",
                    ]
                )
            self.assertEqual(code, 0)
            run_dirs = [p for p in Path(tmp).iterdir() if p.is_dir()]
            self.assertEqual(len(run_dirs), 1)
            self.assertTrue((run_dirs[0] / "exploration.jsonl").is_file())
            records = load_exploration_records(str(_BENCHMARK_DIR), run_dirs[0].name, runs_dir=tmp)
            self.assertTrue(records)
            self.assertTrue(any(rec.get("kind") == "node" for rec in records))


class BlackboardResumeFingerprintTests(unittest.TestCase):
    """A refuted intent is only reusable while its asset fingerprint holds."""

    def _workspace(self, tmp: str) -> Path:
        workspace_root = Path(tmp) / "orders-benchmark"
        shutil.copytree(_BENCHMARK_DIR, workspace_root)
        return workspace_root

    def _store(self, workspace_root: Path) -> tuple[Any, Any, SecurityGraph]:
        manager = LocalWorkspaceManager()
        ws = manager.load_workspace(str(workspace_root))
        store = SecurityGraph()
        manager.sync_sources(ws, store=store, persist=False)
        DeterministicEntityAligner().align(store, project_id=ws.project_id)
        return manager, ws, store

    def _seed_refuted_intent(
        self,
        workspace_root: Path,
        ws: Any,
        store: SecurityGraph,
        runs_dir: Path,
    ) -> str:
        exploration = ExplorationGraph(project_id=ws.project_id)
        blackboard = CollaborationBlackboard(
            store=store,
            project_id=ws.project_id,
            exploration=exploration,
            workspace_root=workspace_root,
            allowed_roots=[workspace_root / "repos" / "orders-api"],
        )
        chain = AttackChain("c1", "sink-sqli-orders", ["sink-sqli-orders"])
        chain.gates.append(
            ControlGate(
                gate_id="gate-p3-waf",
                layer=ControlLayer.WAF,
                description="WAF virtual patch",
                stage=KillChainStage.WAF_BYPASS,
                node_id="sink-sqli-orders",
            )
        )
        blackboard.register_chain(chain)
        task = blackboard.enqueue_task("c1", "gate-p3-waf", KillChainStage.WAF_BYPASS)

        gate = ControlGate(
            gate_id="gate-p3-waf",
            layer=ControlLayer.WAF,
            description="WAF virtual patch",
            verdict=GateVerdict.BLOCKED,
            stage=KillChainStage.WAF_BYPASS,
            node_id="sink-sqli-orders",
            evidences=(Evidence(source="sandbox", location="loc", summary="blocked"),),
        )
        blackboard.apply_verified_gate("c1", gate)

        intent = exploration.get_node(f"intent:{task.task_id}")
        self.assertIsNotNone(intent)
        assert intent is not None
        self.assertEqual(intent.status, ExplorationStatus.REFUTED)
        self.assertEqual(exploration.anchored_assets(intent.node_id), ("sink-sqli-orders",))
        self.assertTrue(intent.attributes.get("asset_content_fingerprint"))

        service = WorkspacePipelineService()
        service.persist_exploration(ws, exploration, run_id="run-a", runs_dir=runs_dir)
        return intent.node_id

    def _resume(self, workspace_root: Path, runs_dir: Path) -> ExplorationResume:
        _manager, ws, store = self._store(workspace_root)
        service = WorkspacePipelineService()
        return service.resume_exploration(ws, store, run_id="run-a", runs_dir=runs_dir)

    def test_refuted_intent_is_reused_while_the_asset_is_unchanged(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            runs_dir = Path(tmp) / "runs"
            workspace_root = self._workspace(tmp)
            _manager, ws, store = self._store(workspace_root)
            intent_id = self._seed_refuted_intent(workspace_root, ws, store, runs_dir)

            resume = self._resume(workspace_root, runs_dir)
            self.assertEqual(resume.reused_intent_ids, (intent_id,))
            self.assertEqual(resume.invalidated_intent_ids, ())

    def test_refuted_intent_is_invalidated_when_the_asset_file_changed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            runs_dir = Path(tmp) / "runs"
            workspace_root = self._workspace(tmp)
            _manager, ws, store = self._store(workspace_root)
            intent_id = self._seed_refuted_intent(workspace_root, ws, store, runs_dir)

            target = workspace_root / "repos" / "orders-api" / "app.py"
            target.write_text(
                target.read_text(encoding="utf-8") + chr(10) + "# touched" + chr(10),
                encoding="utf-8",
            )

            resume = self._resume(workspace_root, runs_dir)
            self.assertEqual(resume.reused_intent_ids, ())
            self.assertEqual(resume.invalidated_intent_ids, (intent_id,))
            self.assertIn("sink-sqli-orders", resume.changed_asset_ids)


class ExplorationResumeCliTests(unittest.TestCase):
    def test_resume_run_continues_the_previous_lineage(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                code = cli_main(
                    [
                        "run",
                        "--workspace",
                        str(_BENCHMARK_DIR),
                        "--save-run",
                        "--runs-dir",
                        tmp,
                        "--format",
                        "json",
                    ]
                )
            self.assertEqual(code, 0)
            run_dirs = sorted(p for p in Path(tmp).iterdir() if p.is_dir())
            self.assertEqual(len(run_dirs), 1)
            first_run = run_dirs[0]
            first_records = load_exploration_records(
                str(_BENCHMARK_DIR), first_run.name, runs_dir=tmp
            )
            self.assertTrue(first_records)
            self.assertTrue(any(rec.get("kind") == "coverage" for rec in first_records))

            buf = io.StringIO()
            err = io.StringIO()
            with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(err):
                code = cli_main(
                    [
                        "run",
                        "--workspace",
                        str(_BENCHMARK_DIR),
                        "--save-run",
                        "--runs-dir",
                        tmp,
                        "--format",
                        "json",
                        "--resume-run",
                        first_run.name,
                    ]
                )
            self.assertEqual(code, 0)
            self.assertIn(first_run.name, err.getvalue())
            second_runs = [
                p for p in Path(tmp).iterdir() if p.is_dir() and p.name != first_run.name
            ]
            self.assertEqual(len(second_runs), 1)
            second_records = load_exploration_records(
                str(_BENCHMARK_DIR), second_runs[0].name, runs_dir=tmp
            )
            self.assertTrue(any(rec.get("kind") == "coverage" for rec in second_records))
            first_nodes = {
                rec["node_id"] for rec in first_records if rec.get("kind") == "node"
            }
            second_nodes = {
                rec["node_id"] for rec in second_records if rec.get("kind") == "node"
            }
            self.assertTrue(first_nodes.issubset(second_nodes))


if __name__ == "__main__":
    unittest.main()
