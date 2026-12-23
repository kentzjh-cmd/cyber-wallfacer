"""Negative regression tests for the M12 hardening pass.

Each test locks in one defect that was found by reviewing the M12-1 / M12-2 /
M12-3 pull request, plus the receipt-evidence guardrail hardening:

* the exploration graph lost its id counter on reload, so a resumed run could
  silently overwrite historical nodes;
* an explicit resume computed its reuse / invalidation decision but never
  applied it downstream;
* non-file assets (WAF policy, IAM role, EDR policy) were fingerprinted by node
  id alone, so a policy drift was invisible to a resume;
* persisting the same exploration twice duplicated its edges and anchors, and
  the lineage log only masked credential patterns, not literal secrets;
* an evidence that references a receipt could skip the receipt verification
  entirely when it carried no verbatim quote.
"""

from __future__ import annotations

import shutil
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path

from wallfacer.agentcore import AgentGuardrailError, ToolInputError, enforce_verdict_evidence
from wallfacer.deduction.blackboard import CollaborationBlackboard
from wallfacer.deduction.collab_agents import DeterministicStrategist
from wallfacer.graph import DeterministicEntityAligner, SecurityGraph
from wallfacer.graph.exploration import ExplorationGraph
from wallfacer.models import (
    AttackChain,
    ControlGate,
    ControlLayer,
    Evidence,
    ExplorationEdgeType,
    ExplorationStatus,
    GateVerdict,
    KillChainStage,
    NodeType,
    SecurityNode,
    VerificationLevel,
    WorkspaceConfig,
)
from wallfacer.service import WorkspacePipelineService
from wallfacer.workspace import LocalWorkspaceManager, load_exploration_records

_BENCHMARK_DIR = Path(__file__).resolve().parent.parent / "examples" / "orders-benchmark"
_ASSET_NODE_ID = "waf-policy:synthetic-001"


def _waf_node(mode: str, project_id: str) -> SecurityNode:
    """Return a non-file asset node whose attributes carry the policy posture."""
    return SecurityNode(
        node_id=_ASSET_NODE_ID,
        node_type=NodeType.WAF_RULE,
        layer=ControlLayer.WAF,
        name="942100",
        attributes={"mode": mode},
        project_id=project_id,
    )


def _chain() -> AttackChain:
    """Return one attack chain whose WAF gate is anchored to the policy asset."""
    chain = AttackChain("c1", "sink-1", ["waf-1", "sink-1"])
    chain.gates.append(
        ControlGate(
            gate_id="gate-p3-waf",
            layer=ControlLayer.WAF,
            description="WAF virtual patch",
            stage=KillChainStage.WAF_BYPASS,
            node_id=_ASSET_NODE_ID,
        )
    )
    return chain


class ExplorationIdContinuityTests(unittest.TestCase):
    def test_reloaded_graph_does_not_overwrite_historical_nodes(self) -> None:
        graph = ExplorationGraph(project_id="demo")
        first = graph.record_hint("first")
        second = graph.record_hint("second")

        restored = ExplorationGraph.from_records(graph.to_records(), project_id="demo")
        original_ids = {n.node_id for n in restored.nodes()}
        fresh = restored.record_hint("third")

        self.assertNotIn(fresh.node_id, original_ids)
        self.assertEqual(len(restored.nodes()), 3)
        self.assertEqual(restored.get_node(first.node_id).title, "first")
        self.assertEqual(restored.get_node(second.node_id).title, "second")

    def test_hand_written_ids_do_not_consume_the_id_counter(self) -> None:
        graph = ExplorationGraph(project_id="demo")
        graph.record_goal("goal", node_id="goal:demo:run")
        graph.record_intent("intent", node_id="intent:task-0001")

        fresh = graph.record_hint("hint")

        self.assertTrue(fresh.node_id.endswith(":0001"), fresh.node_id)

    def test_edges_and_anchors_are_idempotent(self) -> None:
        graph = ExplorationGraph(project_id="demo")
        intent = graph.record_intent("i", node_id="intent:1")
        fact = graph.record_fact("f", node_id="fact:1")
        for _ in range(3):
            graph.record_edge(intent.node_id, fact.node_id, ExplorationEdgeType.DERIVED_FROM)
            graph.record_anchor(fact.node_id, "asset-a")

        self.assertEqual(len(graph.edges()), 1)
        self.assertEqual(len(graph.anchors()), 1)

    def test_from_records_tolerates_repeated_persisted_records(self) -> None:
        graph = ExplorationGraph(project_id="demo")
        intent = graph.record_intent("i", node_id="intent:1")
        fact = graph.record_fact("f", node_id="fact:1")
        graph.record_edge(intent.node_id, fact.node_id, ExplorationEdgeType.DERIVED_FROM)
        graph.record_anchor(fact.node_id, "asset-a")

        restored = ExplorationGraph.from_records(graph.to_records() * 2, project_id="demo")

        self.assertEqual(len(restored.nodes()), 2)
        self.assertEqual(len(restored.edges()), 1)
        self.assertEqual(len(restored.anchors()), 1)


class ResumeClosureTests(unittest.TestCase):
    def _workspace(self, tmp: str) -> tuple[Path, SecurityGraph]:
        workspace_root = Path(tmp) / "orders-benchmark"
        shutil.copytree(_BENCHMARK_DIR, workspace_root)
        manager = LocalWorkspaceManager()
        ws = manager.load_workspace(str(workspace_root))
        graph = SecurityGraph()
        manager.sync_sources(ws, store=graph, persist=False)
        DeterministicEntityAligner().align(graph, project_id=ws.project_id)
        return workspace_root, graph

    def _seed_refuted_intent(
        self,
        ws: WorkspaceConfig,
        store: SecurityGraph,
        runs_dir: Path,
    ) -> str:
        """Record and persist one refuted verification intent for the WAF asset."""
        exploration = ExplorationGraph(project_id=ws.project_id)
        blackboard = CollaborationBlackboard(
            store=store,
            project_id=ws.project_id,
            exploration=exploration,
            workspace_root=ws.root_dir,
        )
        blackboard.register_chain(_chain())
        task = blackboard.enqueue_task("c1", "gate-p3-waf", KillChainStage.WAF_BYPASS)
        blackboard.apply_verified_gate(
            "c1",
            ControlGate(
                gate_id="gate-p3-waf",
                layer=ControlLayer.WAF,
                description="WAF virtual patch",
                verdict=GateVerdict.BLOCKED,
                stage=KillChainStage.WAF_BYPASS,
                node_id=_ASSET_NODE_ID,
                evidences=(
                    Evidence(source="sandbox", location="loc", summary="blocked"),
                ),
            ),
        )
        intent_id = f"intent:{task.task_id}"
        self.assertEqual(
            exploration.get_node(intent_id).status,
            ExplorationStatus.REFUTED,
        )
        service = WorkspacePipelineService()
        service.persist_exploration(ws, exploration, run_id="run-a", runs_dir=runs_dir)
        return intent_id

    def test_collection_timestamp_stamp_does_not_invalidate_the_refutation(self) -> None:
        """A re-sync's collected_at / snapshot_id is observation metadata, not
        an asset change: it must not break reuse of a proven refutation (N4-0)."""
        with tempfile.TemporaryDirectory() as tmp:
            runs_dir = Path(tmp) / "runs"
            workspace_root, store = self._workspace(tmp)
            manager = LocalWorkspaceManager()
            ws = manager.load_workspace(str(workspace_root))
            stamped = _waf_node("block", ws.project_id)
            stamped = replace(
                stamped,
                attributes={
                    **stamped.attributes,
                    "collected_at": "2026-01-01T00:00:00+00:00",
                    "snapshot_id": "snap-a",
                    "collection_mode": "offline_snapshot",
                    "stale_snapshot": False,
                    "stale_since_snapshot": None,
                },
            )
            store.add_node(stamped)
            intent_id = self._seed_refuted_intent(ws, store, runs_dir)
            service = WorkspacePipelineService()

            stamp = stamped.attributes["collected_at"]
            resynced = replace(
                stamped,
                attributes={
                    **stamped.attributes,
                    "collected_at": stamp.replace("00:00:00", "00:00:07"),
                    "snapshot_id": "snap-b",
                },
            )
            store.add_node(resynced)

            resumed = service.resume_exploration(
                ws, store, run_id="run-a", runs_dir=runs_dir
            )
            self.assertEqual(resumed.reused_intent_ids, (intent_id,))
            self.assertEqual(resumed.invalidated_intent_ids, ())
            self.assertEqual(resumed.reusable_gate_keys, (("c1", "gate-p3-waf"),))

    def test_non_file_policy_drift_invalidates_the_refutation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            runs_dir = Path(tmp) / "runs"
            workspace_root, store = self._workspace(tmp)
            manager = LocalWorkspaceManager()
            ws = manager.load_workspace(str(workspace_root))
            store.add_node(_waf_node("block", ws.project_id))
            intent_id = self._seed_refuted_intent(ws, store, runs_dir)
            service = WorkspacePipelineService()

            unchanged = service.resume_exploration(
                ws, store, run_id="run-a", runs_dir=runs_dir
            )
            self.assertEqual(unchanged.reused_intent_ids, (intent_id,))
            self.assertEqual(unchanged.invalidated_intent_ids, ())
            self.assertEqual(unchanged.reusable_gate_keys, (("c1", "gate-p3-waf"),))

            store.add_node(_waf_node("detect_only", ws.project_id))
            drifted = service.resume_exploration(
                ws, store, run_id="run-a", runs_dir=runs_dir
            )

            self.assertEqual(drifted.invalidated_intent_ids, (intent_id,))
            self.assertEqual(drifted.reused_intent_ids, ())
            self.assertEqual(drifted.reusable_gate_keys, ())
            node = drifted.graph.get_node(intent_id)
            self.assertIsNotNone(node)
            self.assertEqual(node.status, ExplorationStatus.OPEN)
            self.assertTrue(node.attributes.get("invalidated_by_fingerprint_change"))

    def test_reused_gate_is_not_verified_again(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            runs_dir = Path(tmp) / "runs"
            workspace_root, store = self._workspace(tmp)
            manager = LocalWorkspaceManager()
            ws = manager.load_workspace(str(workspace_root))
            store.add_node(_waf_node("block", ws.project_id))
            self._seed_refuted_intent(ws, store, runs_dir)
            service = WorkspacePipelineService()
            resume = service.resume_exploration(
                ws, store, run_id="run-a", runs_dir=runs_dir
            )

            plain = CollaborationBlackboard(store=store, project_id=ws.project_id)
            plain.register_chain(_chain())
            DeterministicStrategist(plain).plan_initial([_chain()])
            self.assertEqual(len(plain.snapshot_tasks()), 1)

            reused = CollaborationBlackboard(
                store=store,
                project_id=ws.project_id,
                exploration=resume.graph,
                reusable_gate_keys=resume.reusable_gate_keys,
            )
            reused.register_chain(_chain())
            DeterministicStrategist(reused).plan_initial([_chain()])
            self.assertEqual(len(reused.snapshot_tasks()), 0)

            with self.assertRaises(ToolInputError):
                reused.enqueue_task("c1", "gate-p3-waf", KillChainStage.WAF_BYPASS)

    def test_persisting_twice_does_not_duplicate_records(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            workspace_root, store = self._workspace(tmp)
            manager = LocalWorkspaceManager()
            ws = manager.load_workspace(str(workspace_root))
            service = WorkspacePipelineService()
            exploration = service.create_exploration(ws, store)
            intent = exploration.record_intent("verify", node_id="intent:1")
            fact = exploration.record_fact("observed", node_id="fact:1")
            exploration.record_edge(intent.node_id, fact.node_id, ExplorationEdgeType.DERIVED_FROM)
            exploration.record_anchor(fact.node_id, "asset-a")

            service.persist_exploration(ws, exploration, run_id="run-a")
            service.persist_exploration(ws, exploration, run_id="run-a")

            records = load_exploration_records(ws.root_dir, "run-a")
            self.assertEqual(len([r for r in records if r.get("kind") == "edge"]), 1)
            self.assertEqual(len([r for r in records if r.get("kind") == "anchor"]), 1)

    def test_exploration_log_masks_literal_workspace_secrets(self) -> None:
        # An opaque workspace value that no credential pattern recognises, so only
        # the literal masker can remove it.
        literal = "ws-literal-6b31e8d4"
        with tempfile.TemporaryDirectory() as tmp:
            workspace_root, store = self._workspace(tmp)
            (workspace_root / ".env.local").write_text(
                f"WALLFACER_LITERAL_MARKER={literal}" + chr(10),
                encoding="utf-8",
            )
            manager = LocalWorkspaceManager()
            ws = manager.load_workspace(str(workspace_root))
            service = WorkspacePipelineService()
            exploration = service.create_exploration(ws, store)
            exploration.record_fact(
                f"the login state was {literal}",
                node_id="fact:1",
            )

            service.persist_exploration(ws, exploration, run_id="run-a")

            raw = (
                Path(ws.root_dir) / "runs" / "run-a" / "exploration.jsonl"
            ).read_text(encoding="utf-8")
            self.assertNotIn(literal, raw)
            self.assertIn("[REDACTED_SECRET]", raw)


class ReceiptEvidenceTests(unittest.TestCase):
    def _gate(self, summary: str, raw_ref: str) -> ControlGate:
        return ControlGate(
            gate_id="gate-p3-waf",
            layer=ControlLayer.WAF,
            description="WAF probe",
            verdict=GateVerdict.BLOCKED,
            stage=KillChainStage.WAF_BYPASS,
            node_id=_ASSET_NODE_ID,
            verification_level=VerificationLevel.SANDBOX_CONFIRMED,
            evidences=(
                Evidence(
                    source="live-target-probe:waf",
                    location="loc",
                    summary=summary,
                    raw_ref=raw_ref,
                ),
            ),
        )

    def test_unknown_receipt_is_rejected(self) -> None:
        gate = self._gate('HTTP 403 quote="HTTP 403"', "receipt:rcpt-missing")
        with self.assertRaises(AgentGuardrailError):
            enforce_verdict_evidence(gate, receipt_resolver=lambda ref: None)

    def test_receipt_evidence_without_a_quote_is_rejected(self) -> None:
        gate = self._gate("WAF answered 403", "receipt:rcpt-1")
        with self.assertRaises(AgentGuardrailError):
            enforce_verdict_evidence(gate, receipt_resolver=lambda ref: "HTTP 403" + chr(10))

    def test_quote_must_appear_verbatim_in_the_receipt(self) -> None:
        gate = self._gate('quote="HTTP 200"', "receipt:rcpt-1")
        with self.assertRaises(AgentGuardrailError):
            enforce_verdict_evidence(gate, receipt_resolver=lambda ref: "HTTP 403" + chr(10))

    def test_verifiable_quote_passes(self) -> None:
        gate = self._gate('HTTP 403 quote="HTTP 403"', "receipt:rcpt-1")
        enforce_verdict_evidence(gate, receipt_resolver=lambda ref: "HTTP 403" + chr(10))

    def test_blackboard_verifies_receipt_backed_gate_evidence(self) -> None:
        graph = SecurityGraph()
        blackboard = CollaborationBlackboard(
            store=graph,
            project_id="demo",
            receipt_resolver=lambda ref: "HTTP 403" + chr(10),
        )
        blackboard.register_chain(_chain())
        forged = ControlGate(
            gate_id="gate-p3-waf",
            layer=ControlLayer.WAF,
            description="WAF probe",
            verdict=GateVerdict.BLOCKED,
            stage=KillChainStage.WAF_BYPASS,
            node_id=_ASSET_NODE_ID,
            verification_level=VerificationLevel.SANDBOX_CONFIRMED,
            evidences=(
                Evidence(
                    source="live-target-probe:direct",
                    location="loc",
                    summary="Direct target answered 403",
                    raw_ref="receipt:rcpt-1",
                ),
            ),
        )
        with self.assertRaises(AgentGuardrailError):
            blackboard.apply_verified_gate("c1", forged)

    def test_blackboard_accepts_a_quoted_receipt_backed_gate(self) -> None:
        graph = SecurityGraph()
        blackboard = CollaborationBlackboard(
            store=graph,
            project_id="demo",
            receipt_resolver=lambda ref: "HTTP 403" + chr(10),
        )
        blackboard.register_chain(_chain())
        quoted = ControlGate(
            gate_id="gate-p3-waf",
            layer=ControlLayer.WAF,
            description="WAF probe",
            verdict=GateVerdict.BLOCKED,
            stage=KillChainStage.WAF_BYPASS,
            node_id=_ASSET_NODE_ID,
            verification_level=VerificationLevel.SANDBOX_CONFIRMED,
            evidences=(
                Evidence(
                    source="live-target-probe:direct",
                    location="loc",
                    summary='HTTP 403 quote="HTTP 403"',
                    raw_ref="receipt:rcpt-1",
                ),
            ),
        )
        blackboard.apply_verified_gate("c1", quoted)


class SandboxContainmentTests(unittest.TestCase):
    def test_undeclared_container_is_rejected(self) -> None:
        from wallfacer.sandbox import build_cve_runtime_verifier

        ws = WorkspaceConfig(project_id="demo", name="demo", root_dir=".")
        with self.assertRaises(ValueError):
            build_cve_runtime_verifier(ws, container_name="prod-database")

    def test_declared_container_is_accepted(self) -> None:
        from wallfacer.sandbox import build_cve_runtime_verifier

        ws = WorkspaceConfig(project_id="demo", name="demo", root_dir=".")
        ws.verification.options["sandbox_container"] = "wallfacer-sandbox"
        verifier = build_cve_runtime_verifier(ws)
        self.assertIsNotNone(verifier)


if __name__ == "__main__":
    unittest.main()
