"""Regression tests for Round 1A pstack guardrail, redaction, and harness fixes."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from typing import Any

from wallfacer.agentcore import (
    AgentBudget,
    RegexRedactor,
    TerminationReason,
    ToolInputError,
)
from wallfacer.agentcore.code_write_tools import RecordCodeFindingTool, ReviewAstFindingTool
from wallfacer.agentcore.confinement import _is_rejected_code_anchor, _is_secret_env_file
from wallfacer.agentcore.graph_tools import RecordGateVerdictTool
from wallfacer.agentcore.harness import AgentHarness, _compact_to_checkpoint
from wallfacer.agentcore.layered_anchors import verify_layered_anchor
from wallfacer.agentcore.llm import ScriptedLLMClient
from wallfacer.agentcore.scratchpad import AgentScratchpad, PlanItem, UpdatePlanTool
from wallfacer.agentcore.session_tools import (
    RecordStatefulFindingTool,
    ReplayStatefulClosureTool,
)
from wallfacer.cli.mcp.assert_refute import handle_assert_link
from wallfacer.cli.mcp.server import WallfacerMcpServer
from wallfacer.graph import SecurityGraph
from wallfacer.graph.snapshot import default_graph_snapshot_path, save_graph_snapshot
from wallfacer.models import (
    ADVISORY_ACTION_TYPES,
    AttackChain,
    ControlGate,
    ControlLayer,
    EpistemicState,
    Evidence,
    GateApplicability,
    GateVerdict,
    KillChainStage,
    NodeType,
    ReviewStatus,
    SecurityNode,
    VerificationLevel,
)
from wallfacer.sandbox.receipt import HttpReceipt


class _CaptureSessionTool:
    name = "sandbox_http_request"
    description = "Capture raw args passed to tool.execute"
    input_schema = {"type": "object", "properties": {"session_id": {"type": "string"}}}

    def __init__(self) -> None:
        self.received: list[dict[str, Any]] = []

    def execute(self, args: dict[str, Any]) -> dict[str, Any]:
        self.received.append(dict(args))
        return {"ok": True, "session_id": args.get("session_id")}


class _DummyReadTool:
    name = "read_code_context"
    description = "Read"
    input_schema = {"type": "object", "properties": {"path": {"type": "string"}}}

    def execute(self, args: dict[str, Any]) -> dict[str, Any]:
        return {"path": args.get("path", "a.py"), "content": "x" * 200}


class _DummyWriteTool:
    name = "record_code_finding"
    description = "Write"
    input_schema = {"type": "object", "properties": {}}

    def execute(self, _args: dict[str, Any]) -> dict[str, Any]:
        return {"recorded": True}


class PstackR1AHarnessTests(unittest.TestCase):
    def test_tool_receives_unredacted_session_id_and_quote_while_audit_redacts(self) -> None:
        tool = _CaptureSessionTool()
        llm = ScriptedLLMClient(
            [
                {
                    "tool_calls": [
                        {
                            "id": "c1",
                            "name": "sandbox_http_request",
                            "arguments": json.dumps(
                                {
                                    "session_id": "alice_sess",
                                    "body": {"password": "my secret pass"},
                                }
                            ),
                        },
                        {
                            "id": "c2",
                            "name": "sandbox_http_request",
                            "arguments": json.dumps(
                                {
                                    "session_id": "bob_sess",
                                    "body": {"password": "other secret pass"},
                                }
                            ),
                        },
                    ]
                },
                {"content": "done"},
            ]
        )
        harness = AgentHarness(llm_client=llm, tools=[tool])  # type: ignore[list-item]
        res = harness.run("sys", "usr")
        self.assertEqual(res.termination_reason, TerminationReason.COMPLETED)
        self.assertEqual([r["session_id"] for r in tool.received], ["alice_sess", "bob_sess"])
        self.assertEqual(tool.received[0]["body"]["password"], "my secret pass")
        self.assertNotIn("alice_sess", res.audit_log[0].args_summary)
        self.assertNotIn("my secret pass", res.audit_log[0].args_summary)

    def test_unknown_tool_is_recoverable_instead_of_crashing(self) -> None:
        llm = ScriptedLLMClient(
            [
                {"tool_calls": [{"id": "c1", "name": "nonexistent_tool", "arguments": "{}"}]},
                {"content": "recovered cleanly"},
            ]
        )
        harness = AgentHarness(
            llm_client=llm,
            tools=[_DummyReadTool()],  # type: ignore[list-item]
            raise_on_budget=False,
        )
        res = harness.run_bounded("sys", "usr")
        self.assertEqual(res.termination_reason, TerminationReason.COMPLETED)
        self.assertEqual(res.final_answer, "recovered cleanly")

    def test_update_plan_does_not_reset_readonly_nudge_counter(self) -> None:
        pad = AgentScratchpad()
        responses: list[dict[str, Any]] = [
            {
                "tool_calls": [
                    {
                        "id": "p1",
                        "name": "update_plan",
                        "arguments": json.dumps(
                            {"items": [{"id": "l1", "title": "Check auth", "status": "in_progress"}]}
                        ),
                    }
                ]
            },
            {"tool_calls": [{"id": "r1", "name": "read_code_context", "arguments": "{}"}]},
            {"tool_calls": [{"id": "r2", "name": "read_code_context", "arguments": "{}"}]},
            {"content": "done"},
        ]
        llm = ScriptedLLMClient(responses)
        harness = AgentHarness(
            llm_client=llm,
            tools=[UpdatePlanTool(pad, RegexRedactor()), _DummyReadTool(), _DummyWriteTool()],  # type: ignore[list-item]
            readonly_nudge_steps=3,
            scratchpad=pad,
        )
        harness.run("sys", "usr")
        # After 3 steps (update_plan + 2 reads), checkpoint reminder must fire.
        turn3_msgs = [str(m.get("content") or "") for m in llm.recorded_messages[3]]
        self.assertTrue(any("[Checkpoint reminder]" in c for c in turn3_msgs))
        self.assertFalse(any("update_plan" in c and "using " in c for c in turn3_msgs))

    def test_convergence_notice_sent_once_per_tier(self) -> None:
        responses = [
            {"tool_calls": [{"id": f"c{i}", "name": "read_code_context", "arguments": "{}"}]}
            for i in range(18)
        ]
        responses.append({"content": "done"})
        llm = ScriptedLLMClient(responses)
        harness = AgentHarness(
            llm_client=llm,
            tools=[_DummyReadTool(), _DummyWriteTool()],  # type: ignore[list-item]
            budget=AgentBudget(max_steps=25, max_tool_calls=50, max_tokens=None),
            readonly_nudge_steps=0,
            loop_detection_threshold=0,
            convergence_warning_steps=20,
        )
        harness.run("sys", "usr")
        final_msgs = [str(m.get("content") or "") for m in llm.recorded_messages[-1]]
        warns = [c for c in final_msgs if c.startswith("[Budget convergence] ")]
        urgents = [c for c in final_msgs if c.startswith("[Budget convergence URGENT] ")]
        self.assertEqual(len(warns), 1)
        self.assertEqual(len(urgents), 1)

    def test_l2_checkpoint_carries_forward_prior_plan_prefixed_checkpoint_and_counts_tokens(self) -> None:
        pad = AgentScratchpad()
        pad.replace([PlanItem(item_id="a", title="Inspect login", status="in_progress")])
        messages: list[dict[str, Any]] = [
            {"role": "system", "content": "sys"},
            {"role": "user", "content": "usr"},
            {
                "role": "user",
                "content": (
                    "[Active Plan — scratchpad]\n- [in_progress] a: Inspect login\n\n"
                    "[Working-Memory Checkpoint — compacted earlier history]\nPRIOR_MARKER_123"
                ),
            },
        ]
        for i in range(6):
            messages.append({"role": "assistant", "content": f"step {i}"})
            messages.append({"role": "tool", "name": "read_code_context", "content": "{}"})
        usage_out: dict[str, int] = {}
        llm = ScriptedLLMClient(
            [
                {
                    "content": "LLM handoff summary",
                    "usage": {"prompt_tokens": 11, "completion_tokens": 7, "total_tokens": 18},
                }
            ]
        )
        compacted = _compact_to_checkpoint(
            messages,
            llm_client=llm,
            redactor=RegexRedactor(),
            keep_recent_turns=2,
            allow_llm_summary=True,
            scratchpad=pad,
            usage_out=usage_out,
        )
        self.assertIn("PRIOR_MARKER_123", compacted[2]["content"])
        self.assertEqual(usage_out, {"prompt_tokens": 11, "completion_tokens": 7, "total_tokens": 18})

    def test_regex_redactor_multiword_quoted_password_and_headers(self) -> None:
        r = RegexRedactor()
        text = (
            'password = "correct horse battery staple"\n'
            "AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY\n"
            "Authorization: CustomScheme abc123def456\n"
            "Cookie: sid=xyz789\n"
            "Set-Cookie: sid=new789; HttpOnly\n"
        )
        red = r.redact_text(text)
        for secret in (
            "correct horse battery staple",
            "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
            "abc123def456",
            "xyz789",
            "new789",
        ):
            self.assertNotIn(secret, red)


class PstackR1AGuardrailTests(unittest.TestCase):
    def test_llm_deduced_gate_cannot_promote_to_effective(self) -> None:
        gate = ControlGate(
            gate_id="g1",
            layer=ControlLayer.CODE,
            stage=KillChainStage.EXECUTION,
            description="llm guess",
            verdict=GateVerdict.BLOCKED,
            verification_level=VerificationLevel.LLM_DEDUCED,
            applicability=GateApplicability.APPLICABLE,
            evidences=[Evidence(source="llm", location="a.py", summary="guess")],
        )
        self.assertIs(gate.resolved_epistemic_state, EpistemicState.CONFIGURED)
        self.assertFalse(gate.resolved_epistemic_state.allows_prune)

    def test_mark_closed_defaults_to_static_analysis_not_sandbox_confirmed(self) -> None:
        chain = AttackChain(chain_id="c1", target_node_id="s1", path_node_ids=["e1", "s1"])
        chain.mark_closed([Evidence(source="test", location="a.py", summary="fixed")])
        self.assertEqual(chain.verification_level, VerificationLevel.STATIC_ANALYSIS)

    def test_advisory_actions_include_container_and_host_hardening(self) -> None:
        self.assertIn("base_image_or_runtime_harden", ADVISORY_ACTION_TYPES)
        self.assertIn("host_harden", ADVISORY_ACTION_TYPES)

    def test_confinement_rejects_suffix_env_and_runs_files(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.assertTrue(_is_secret_env_file(root / "prod.env"))
            self.assertFalse(_is_secret_env_file(root / "prod.example.env"))
            run_py = root / "runs" / "r1" / "dump.py"
            run_py.parent.mkdir(parents=True)
            run_py.write_text("x = 1\n", encoding="utf-8")
            self.assertTrue(_is_rejected_code_anchor(run_py, root))

    def test_layered_anchors_reject_wallfacer_yaml_and_bogus_cloud_receipt(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            wf = root / "wallfacer.yaml"
            wf.write_text("project_id: demo\n", encoding="utf-8")
            with self.assertRaises(ToolInputError):
                verify_layered_anchor(
                    {"layer": "config", "ref": "wallfacer.yaml:1-1", "quote": "project_id: demo"},
                    roots=[root],
                )
        with self.assertRaises(ToolInputError):
            verify_layered_anchor(
                {"layer": "cloud_k8s", "call": "getrekt nothing", "digest": "sha256:abcdef01"}
            )
        with self.assertRaises(ToolInputError):
            verify_layered_anchor(
                {"layer": "cloud_k8s", "call": "ListRoles", "digest": "x"}
            )

    def test_assert_link_rejects_missing_endpoints(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            code = ws / "app.py"
            code.write_text("def handle(): pass\n", encoding="utf-8")
            store = SecurityGraph()
            save_graph_snapshot(store, default_graph_snapshot_path(ws), project_id="default")
            server = WallfacerMcpServer(allowed_roots=(ws,))
            with self.assertRaises(ToolInputError):
                handle_assert_link(
                    server,
                    {
                        "workspace": str(ws),
                        "source_id": "missing:a",
                        "target_id": "missing:b",
                        "relation": "ROUTES_TO",
                        "anchor": {
                            "layer": "code",
                            "ref": "app.py:1-1",
                            "quote": "def handle(): pass",
                        },
                    },
                )

    def test_sibling_propagation_blocks_partial_unknown_waf_vuln_type(self) -> None:
        store = SecurityGraph()
        for cid, tid, vtype in (("c1", "s1", "xss"), ("c2", "s2", "")):
            store.upsert_node(
                SecurityNode(
                    node_id=tid,
                    node_type=NodeType.CODE_SINK,
                    layer=ControlLayer.CODE,
                    name=tid,
                    attributes={"file": "app.py", "vuln_type": vtype},
                    project_id="p",
                )
            )
            store.save_chain(
                AttackChain(
                    chain_id=cid,
                    target_node_id=tid,
                    path_node_ids=["net:public", tid],
                    project_id="p",
                    gates=[
                        ControlGate(
                            gate_id="gate-waf",
                            layer=ControlLayer.WAF,
                            stage=KillChainStage.WAF_BYPASS,
                            description="waf",
                            verdict=GateVerdict.UNKNOWN,
                            node_id="waf:1",
                        )
                    ],
                )
            )
        verified = {("c1", "gate-waf"): {GateVerdict.BLOCKED}}
        tool = RecordGateVerdictTool(
            store,
            project_id="p",
            verified_sandbox_gates=verified,
        )
        res = tool.execute(
            {
                "chain_id": "c1",
                "gate_id": "gate-waf",
                "layer": "waf",
                "stage": "waf_bypass",
                "description": "waf blocked",
                "verdict": "blocked",
                "verification_level": "sandbox_confirmed",
                "evidences": [{"source": "sandbox", "location": "waf", "summary": "403"}],
                "propagate_to_sibling_chains": True,
            }
        )
        self.assertEqual(res["propagated_count"], 0)
        c2 = store.get_chain("c2", project_id="p")
        assert c2 is not None
        self.assertEqual(c2.gates[0].verdict, GateVerdict.UNKNOWN)

    def test_code_write_tools_prevent_cross_file_clobber_and_needs_review_confirm(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "a.py").write_text("cursor.execute(q)\n", encoding="utf-8")
            (root / "b.py").write_text("eval(x)\n", encoding="utf-8")
            store = SecurityGraph()
            store.upsert_node(
                SecurityNode(
                    node_id="sink:existing",
                    node_type=NodeType.CODE_SINK,
                    layer=ControlLayer.CODE,
                    name="existing",
                    attributes={"file": f"{root.name}/a.py", "line": 1},
                    project_id="p",
                )
            )
            rec = RecordCodeFindingTool(store, project_id="p", workspace_root=root, redactor=RegexRedactor())
            with self.assertRaisesRegex(ToolInputError, "already belongs to file"):
                rec.execute(
                    {
                        "sink_id": "sink:existing",
                        "sink_name": "eval sink",
                        "file_path": "b.py",
                        "start_line": 1,
                        "end_line": 1,
                        "vuln_type": "rce",
                        "summary": "clobber",
                        "evidence_refs": ["b.py:1-1"],
                    }
                )
            rev = ReviewAstFindingTool(store, project_id="p", workspace_root=root, redactor=RegexRedactor())
            rev.execute(
                {
                    "sink_id": "sink:existing",
                    "file_path": "a.py",
                    "start_line": 1,
                    "verdict": "needs_review",
                    "reason": "unclear",
                    "evidence_refs": ["a.py:1-1"],
                }
            )
            node = store.get_node("sink:existing", project_id="p")
            assert node is not None
            self.assertEqual(node.review_status, ReviewStatus.UNREVIEWED)
            self.assertTrue(node.layered_anchors)

    def test_stateful_finding_cannot_resurrect_refuted_node_and_closure_rejects_refuted(self) -> None:
        rcpt = HttpReceipt(
            receipt_id="rcpt-1",
            method="GET",
            url="http://app/api/me",
            request_headers=(),
            request_body="",
            status_code=200,
            response_headers=(),
            response_body_snippet="secret",
            channel="waf",
        )

        class _FakeSession:
            def receipt_resolver(self) -> Any:
                return lambda rid: rcpt if rid == rcpt.receipt_id else None

            def replay_closure(self, **_kwargs: Any) -> dict[str, Any]:
                return {"closed": True, "summary": "ok"}

        store = SecurityGraph()
        store.upsert_node(
            SecurityNode(
                node_id="obs:stateful:rcpt-1",
                node_type=NodeType.RUNTIME_OBSERVATION,
                layer=ControlLayer.CODE,
                name="Refuted",
                attributes={},
                project_id="p",
                review_status=ReviewStatus.REFUTED,
            )
        )
        rec = RecordStatefulFindingTool(_FakeSession(), store=store, project_id="p")  # type: ignore[arg-type]
        with self.assertRaises(ToolInputError):
            rec.execute(
                {
                    "title": "Re-report",
                    "vuln_type": "idor",
                    "summary": "should fail",
                    "receipt_ids": ["rcpt-1"],
                }
            )
        replay = ReplayStatefulClosureTool(_FakeSession(), store=store, project_id="p")  # type: ignore[arg-type]
        out = replay.execute({"finding_id": "obs:stateful:rcpt-1", "attack_receipt_ids": ["rcpt-1"]})
        self.assertFalse(out["closure_eligible"])
        self.assertEqual(out["closure_reason"], "finding_refuted")


if __name__ == "__main__":
    unittest.main()
