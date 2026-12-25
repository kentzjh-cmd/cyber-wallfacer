"""Regression tests for live defects caught during Round 12 Dolibarr run."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from wallfacer.agentcore import AgentGuardrailError, RegexRedactor, ToolInputError
from wallfacer.agentcore.code_write_tools import RecordCodeFindingTool, ReviewAstFindingTool
from wallfacer.agentcore.graph_tools import RecordGateVerdictTool, ReplayInSandboxTool
from wallfacer.agentcore.harness import AgentBudget, AgentHarness
from wallfacer.agentcore.llm import ScriptedLLMClient
from wallfacer.agentcore.probe_tools import SubmitSandboxProbeTool
from wallfacer.agentcore.session_tools import RecordStatefulFindingTool
from wallfacer.deduction.agent_engine import WallbreakerAgentEngine
from wallfacer.deduction.context_brief import build_cross_layer_brief
from wallfacer.graph import SecurityGraph
from wallfacer.models import (
    AttackChain,
    ControlGate,
    ControlLayer,
    Evidence,
    GateVerdict,
    GraphProvenance,
    KillChainStage,
    NodeType,
    RelationType,
    ReviewStatus,
    SecurityEdge,
    SecurityNode,
    VerificationLevel,
)
from wallfacer.sandbox.receipt import HttpReceipt


class Round12LiveFixesTests(unittest.TestCase):
    def test_record_gate_verdict_schema_has_enums(self) -> None:
        props = RecordGateVerdictTool.input_schema["properties"]
        self.assertEqual(props["layer"]["enum"], [e.value for e in ControlLayer])
        self.assertEqual(props["stage"]["enum"], [e.value for e in KillChainStage])
        self.assertEqual(props["verdict"]["enum"], [e.value for e in GateVerdict])
        self.assertEqual(
            props["verification_level"]["enum"], [e.value for e in VerificationLevel]
        )

    def test_record_code_finding_sets_agent_anchored_and_surfaces_in_brief(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target = root / "app.php"
            target.write_text("<?php\n$x = $_GET['id'];\neval($x);\n", encoding="utf-8")

            store = SecurityGraph()
            tool = RecordCodeFindingTool(
                store=store,
                project_id="proj",
                workspace_root=root,
                redactor=RegexRedactor(),
            )
            res = tool.execute(
                {
                    "file_path": "app.php",
                    "start_line": 2,
                    "end_line": 3,
                    "vuln_type": "CODE_EXEC",
                    "sink_name": "eval($x)",
                    "summary": "Unsanitized GET parameter passed to eval().",
                    "evidence_refs": ["app.php:2-3"],
                }
            )
            sink = store.get_node(res["sink_id"], project_id="proj")
            assert sink is not None
            self.assertEqual(sink.provenance, GraphProvenance.AGENT_ANCHORED)
            self.assertEqual(sink.review_status, ReviewStatus.CONFIRMED)

            brief = build_cross_layer_brief(store, "proj")
            self.assertTrue(
                any(item["node_id"] == res["sink_id"] for item in brief.code_audit_highlights)
            )

    def test_review_ast_finding_updates_node_review_status(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target = root / "safe.php"
            target.write_text("<?php\n$id = (int)$_GET['id'];\n", encoding="utf-8")

            store = SecurityGraph()
            store.upsert_node(
                SecurityNode(
                    node_id="sink:ast:1",
                    node_type=NodeType.CODE_SINK,
                    layer=ControlLayer.CODE,
                    name="casted sqli",
                    attributes={"file": f"{root.name}/safe.php", "line": 2, "end_line": 2},
                    project_id="proj",
                    provenance=GraphProvenance.COLLECTOR,
                    review_status=ReviewStatus.UNREVIEWED,
                )
            )
            tool = ReviewAstFindingTool(
                store=store,
                project_id="proj",
                workspace_root=root,
                redactor=RegexRedactor(),
            )
            tool.execute(
                {
                    "sink_id": "sink:ast:1",
                    "verdict": "false_positive",
                    "file_path": "safe.php",
                    "start_line": 2,
                    "reason": "Explicit (int) cast prevents SQL injection.",
                    "evidence_refs": ["safe.php:2-2"],
                }
            )
            updated = store.get_node("sink:ast:1", project_id="proj")
            assert updated is not None
            self.assertEqual(updated.provenance, GraphProvenance.COLLECTOR)
            self.assertEqual(updated.review_status, ReviewStatus.REFUTED)

    def test_record_stateful_finding_sets_agent_anchored_confirmed(self) -> None:
        rcpt = HttpReceipt(
            receipt_id="rcpt-test-1",
            channel="waf",
            method="GET",
            url="http://127.0.0.1:18080/admin/test_buttons.php",
            status_code=200,
            request_headers={},
            request_body="",
            response_headers={},
            response_body_snippet="DEBUG_BUTTONS_EXPOSED",
        )
        class _FakeSession:
            def receipt_resolver(self) -> object:
                return lambda receipt_id: rcpt if receipt_id == rcpt.receipt_id else None

            def get_receipt(self, receipt_id: str) -> HttpReceipt | None:
                return rcpt if receipt_id == rcpt.receipt_id else None

            def request(self, *args: object, **kwargs: object) -> HttpReceipt:
                return rcpt

            def reset(self) -> None:
                pass

            def list_receipts(self) -> list[HttpReceipt]:
                return [rcpt]

        store = SecurityGraph()
        tool = RecordStatefulFindingTool(
            session=_FakeSession(),  # type: ignore[arg-type]
            store=store,
            project_id="proj",
        )
        out = tool.execute(
            {
                "title": "Unauthenticated admin debug page",
                "vuln_type": "AUTH_BYPASS",
                "summary": "Exposed anonymously with HTTP 200.",
                "entry_point": "/admin/test_buttons.php",
                "receipt_ids": [rcpt.receipt_id],
                "verbatim_quotes": {rcpt.receipt_id: "DEBUG_BUTTONS_EXPOSED"},
            }
        )
        node = store.get_node(out["node_id"], project_id="proj")
        assert node is not None
        self.assertEqual(node.provenance, GraphProvenance.AGENT_ANCHORED)
        self.assertEqual(node.review_status, ReviewStatus.CONFIRMED)

    def test_find_backward_paths_skips_baseline_dedupes_and_caps_shortest_first(self) -> None:
        store = SecurityGraph()
        for nid in ("entry", "mid", "sink", "host", "baseline"):
            store.upsert_node(
                SecurityNode(nid, NodeType.HOST, ControlLayer.HOST, nid, project_id="p")
            )
        # Parallel edges between entry -> mid must produce one deduplicated path.
        store.upsert_edge(SecurityEdge("entry", "mid", RelationType.EXPOSES, project_id="p"))
        store.upsert_edge(SecurityEdge("entry", "mid", RelationType.ALLOWS_TRAFFIC, project_id="p"))
        store.upsert_edge(SecurityEdge("mid", "sink", RelationType.CALLS, project_id="p"))
        # Passive HAS_BASELINE hop must never be walked backward.
        store.upsert_edge(SecurityEdge("host", "baseline", RelationType.HAS_BASELINE, project_id="p"))
        store.upsert_edge(SecurityEdge("baseline", "mid", RelationType.HAS_BASELINE, project_id="p"))
        # Direct shorter path entry -> sink must arrive before 3-hop path.
        store.upsert_edge(SecurityEdge("entry", "sink", RelationType.EXPOSES, project_id="p"))

        paths = store.find_backward_paths("sink", project_id="p", max_paths=10)
        self.assertEqual(paths, [["entry", "sink"], ["entry", "mid", "sink"]])

    def test_stage3_prompt_bounds_chain_count(self) -> None:
        chains = [
            AttackChain(
                chain_id=f"p:sink:{i}",
                target_node_id=f"sink:{i}",
                anchor_node_id=f"sink:{i}",
                path_node_ids=["entry", f"sink:{i}"],
                gates=[
                    ControlGate(
                        gate_id="gate-p3-waf",
                        layer=ControlLayer.WAF,
                        stage=KillChainStage.WAF_BYPASS,
                        description="test",
                        verdict=GateVerdict.UNKNOWN,
                        evidences=[Evidence(source="t", location="l", summary="s")],
                    )
                ],
                project_id="p",
            )
            for i in range(60)
        ]
        prompt = WallbreakerAgentEngine._build_stage3_prompt(
            "p", chains, max_prompt_chains=10
        )
        self.assertIn("showing top 10 prioritized chains; 50 additional chain(s) omitted", prompt)
        self.assertIn("query_graph", prompt)

    def test_submit_sandbox_probe_stage_enum(self) -> None:
        props = SubmitSandboxProbeTool.input_schema["properties"]
        self.assertEqual(props["stage"]["enum"], [e.value for e in KillChainStage])

    def test_record_gate_verdict_unverified_raises_recoverable_tool_input_error(self) -> None:
        store = SecurityGraph()
        store.save_chain(
            AttackChain(
                chain_id="p:c1",
                target_node_id="sink:1",
                path_node_ids=["entry", "sink:1"],
                project_id="p",
            )
        )
        tool = RecordGateVerdictTool(store, "p", verified_sandbox_gates={})
        with self.assertRaises(ToolInputError) as ctx:
            tool.execute(
                {
                    "chain_id": "p:c1",
                    "gate_id": "gate-p3-waf",
                    "layer": "waf",
                    "stage": "waf_bypass",
                    "verdict": "blocked",
                    "verification_level": "sandbox_confirmed",
                    "description": "claimed without session replay",
                    "evidences": [{"source": "s", "location": "l", "summary": "x"}],
                }
            )
        self.assertIsInstance(ctx.exception, AgentGuardrailError)
        self.assertIn("poll_sandbox_probes", str(ctx.exception))

    def test_record_gate_verdict_layer_change_is_recoverable(self) -> None:
        store = SecurityGraph()
        store.save_chain(
            AttackChain(
                chain_id="p:c2",
                target_node_id="sink:2",
                path_node_ids=["entry", "sink:2"],
                gates=[
                    ControlGate(
                        gate_id="gate-p3-waf",
                        layer=ControlLayer.WAF,
                        stage=KillChainStage.WAF_BYPASS,
                        description="waf gate",
                        verdict=GateVerdict.UNKNOWN,
                    )
                ],
                project_id="p",
            )
        )
        tool = RecordGateVerdictTool(store, "p")
        with self.assertRaises(ToolInputError) as ctx:
            tool.execute(
                {
                    "chain_id": "p:c2",
                    "gate_id": "gate-p3-waf",
                    "layer": "code",
                    "stage": "waf_bypass",
                    "verdict": "blocked",
                    "verification_level": "static_analysis",
                    "description": "wrong layer",
                    "evidences": [{"source": "s", "location": "l", "summary": "x"}],
                }
            )
        self.assertIsInstance(ctx.exception, AgentGuardrailError)
        self.assertIn("separate gate_id", str(ctx.exception))

    def test_replay_in_sandbox_exposes_probe_executed_false_hint(self) -> None:
        from types import SimpleNamespace

        store = SecurityGraph()
        store.save_chain(
            AttackChain(
                chain_id="p:noprobe",
                target_node_id="sink:np",
                path_node_ids=["entry", "sink:np"],
                project_id="p",
            )
        )

        class _NoProbeSandbox:
            def replay_chain(self, chain: AttackChain) -> object:
                return SimpleNamespace(
                    chain_id=chain.chain_id,
                    gate_id="gate-p3-waf",
                    probe_executed=False,
                    waf_blocked=False,
                    sink_triggered=False,
                    http_status=None,
                    matched_rule_ids=(),
                    evidences=(),
                )

        res = ReplayInSandboxTool(store, "p", _NoProbeSandbox()).execute(  # type: ignore[arg-type]
            {"chain_id": "p:noprobe"}
        )
        self.assertFalse(res["probe_executed"])
        self.assertIn("verdict='unknown'", res["note"])

    def test_harness_preserves_telemetry_when_non_recoverable_guardrail_fires(self) -> None:
        class _GuardrailTool:
            name = "trip_guardrail"
            description = "always raises AgentGuardrailError"
            input_schema: dict[str, object] = {"type": "object", "properties": {}}

            def execute(self, args: dict[str, object]) -> dict[str, object]:
                raise AgentGuardrailError("hard block")

        llm = ScriptedLLMClient(
            [
                {
                    "content": "",
                    "tool_calls": [{"id": "1", "name": "trip_guardrail", "arguments": {}}],
                    "usage": {"prompt_tokens": 12, "completion_tokens": 3, "total_tokens": 15},
                }
            ]
        )
        res = AgentHarness(llm, [_GuardrailTool()], budget=AgentBudget(max_steps=5)).run(
            "sys", "usr", raise_on_budget=False
        )
        self.assertEqual(res.termination_reason.value, "error")
        self.assertEqual(res.steps_used, 1)
        self.assertEqual(res.tokens_used, 15)
        self.assertIn("hard block", res.termination_detail)

    def test_record_gate_verdict_evidence_failures_are_recoverable(self) -> None:
        store = SecurityGraph()
        store.save_chain(
            AttackChain(
                chain_id="p:ev",
                target_node_id="sink:ev",
                path_node_ids=["entry", "sink:ev"],
                project_id="p",
            )
        )
        tool = RecordGateVerdictTool(
            store,
            "p",
            receipt_resolver=lambda ref: "HTTP 200 OK body=ADMIN" if ref == "receipt:r1" else None,
        )
        # Missing evidences must raise ToolInputError (subclass of AgentGuardrailError).
        with self.assertRaises(ToolInputError) as ctx_empty:
            tool.execute(
                {
                    "chain_id": "p:ev",
                    "gate_id": "gate-code",
                    "layer": "code",
                    "stage": "privilege_escalation",
                    "verdict": "bypassed",
                    "verification_level": "static_analysis",
                    "description": "missing evidence",
                    "evidences": [],
                }
            )
        self.assertIsInstance(ctx_empty.exception, AgentGuardrailError)
        self.assertIn("Evidence", str(ctx_empty.exception))

        # Unknown receipt_id must raise recoverable ToolInputError.
        with self.assertRaises(ToolInputError) as ctx_missing:
            tool.execute(
                {
                    "chain_id": "p:ev",
                    "gate_id": "gate-code",
                    "layer": "code",
                    "stage": "privilege_escalation",
                    "verdict": "bypassed",
                    "verification_level": "static_analysis",
                    "description": "unknown receipt",
                    "evidences": [
                        {
                            "source": "sandbox",
                            "location": "GET /admin",
                            "summary": 'quote="ADMIN"',
                            "raw_ref": "receipt:does-not-exist",
                        }
                    ],
                }
            )
        self.assertIn("unknown receipt", str(ctx_missing.exception))

        # Mismatched verbatim quote must raise recoverable ToolInputError.
        with self.assertRaises(ToolInputError) as ctx_quote:
            tool.execute(
                {
                    "chain_id": "p:ev",
                    "gate_id": "gate-code",
                    "layer": "code",
                    "stage": "privilege_escalation",
                    "verdict": "bypassed",
                    "verification_level": "static_analysis",
                    "description": "bad quote",
                    "evidences": [
                        {
                            "source": "sandbox",
                            "location": "GET /admin",
                            "summary": 'quote="WRONG_QUOTE"',
                            "raw_ref": "receipt:r1",
                        }
                    ],
                }
            )
        self.assertIn("WRONG_QUOTE", str(ctx_quote.exception))

    def test_find_backward_paths_bounds_bfs_expansions(self) -> None:
        store = SecurityGraph()
        # Wide layered DAG with branching factor 4 and depth 4 (256 terminal paths).
        store.upsert_node(
            SecurityNode("sink", NodeType.CODE_SINK, ControlLayer.CODE, "sink", project_id="p")
        )
        frontier = ["sink"]
        for depth in range(1, 5):
            next_frontier: list[str] = []
            for parent in frontier:
                for b in range(4):
                    nid = f"n_{depth}_{parent}_{b}"
                    store.upsert_node(
                        SecurityNode(nid, NodeType.HOST, ControlLayer.HOST, nid, project_id="p")
                    )
                    store.upsert_edge(
                        SecurityEdge(nid, parent, RelationType.CALLS, project_id="p")
                    )
                    next_frontier.append(nid)
            frontier = next_frontier

        # With max_expansions=5, loop pops at most 5 nodes (sink + 4 depth-1 nodes)
        # and terminates immediately without discovering any depth-4 terminal.
        bounded = store.find_backward_paths(
            "sink", project_id="p", max_depth=8, max_paths=64, max_expansions=5
        )
        self.assertEqual(bounded, [])

        # With sufficient expansions, all max_paths=10 terminals are found.
        full = store.find_backward_paths(
            "sink", project_id="p", max_depth=8, max_paths=10, max_expansions=1000
        )
        self.assertEqual(len(full), 10)
        self.assertTrue(all(len(p) == 5 for p in full))


if __name__ == "__main__":
    unittest.main()
