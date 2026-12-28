"""Unit tests for M12-4 (TerminationReason), M12-5 (HttpReceipt & raw_ref), and M12-3 budget passthrough."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from wallfacer.agentcore import (
    AgentBudget,
    AgentGuardrailError,
    AgentHarness,
    AgentRunResult,
    ScriptedLLMClient,
    TerminationReason,
    enforce_verdict_evidence,
)
from wallfacer.deduction import (
    CollaborationReport,
    WallbreakerAgentEngine,
)
from wallfacer.graph import SecurityGraph
from wallfacer.models import (
    AttackChain,
    CollaborationBudget,
    ControlGate,
    ControlLayer,
    Evidence,
    GateVerdict,
    KillChainStage,
)
from wallfacer.sandbox import (
    HttpReceiptStore,
    build_http_receipt,
    verify_verbatim_quote,
)
from wallfacer.workspace import WorkspaceStatus, save_run_audit


class _NoopTool:
    name = "noop"
    description = "No-op test tool"
    input_schema = {"type": "object", "properties": {}}

    def execute(self, args: dict[str, object]) -> dict[str, object]:
        return {"ok": True}


class TerminationReasonTests(unittest.TestCase):
    def test_harness_run_bounded_returns_truncated_budget_and_wall_clock(self) -> None:
        # Token budget exceeded -> TRUNCATED_BUDGET
        llm_tok = ScriptedLLMClient(
            [{"content": "done", "tool_calls": [], "usage": {"total_tokens": 500}}]
        )
        res_tok = AgentHarness(
            llm_tok,
            [_NoopTool()],
            budget=AgentBudget(max_steps=5, max_tool_calls=5, max_tokens=100),
        ).run_bounded("sys", "usr")
        self.assertEqual(res_tok.termination_reason, TerminationReason.TRUNCATED_BUDGET)
        self.assertIn("token budget", res_tok.termination_detail.lower())

        # Tool-call budget exceeded -> TRUNCATED_BUDGET
        llm_calls = ScriptedLLMClient(
            [
                {
                    "content": "",
                    "tool_calls": [
                        {"id": "1", "name": "noop", "arguments": {}},
                        {"id": "2", "name": "noop", "arguments": {}},
                    ],
                    "usage": {"total_tokens": 10},
                }
            ]
        )
        res_calls = AgentHarness(
            llm_calls,
            [_NoopTool()],
            budget=AgentBudget(max_steps=5, max_tool_calls=1, max_tokens=1000),
        ).run_bounded("sys", "usr")
        self.assertEqual(res_calls.termination_reason, TerminationReason.TRUNCATED_BUDGET)
        self.assertIn("tool-call budget", res_calls.termination_detail.lower())

        # Step budget exceeded -> TRUNCATED_BUDGET
        llm_steps = ScriptedLLMClient(
            [
                {
                    "content": "",
                    "tool_calls": [{"id": "1", "name": "noop", "arguments": {}}],
                    "usage": {"total_tokens": 10},
                }
            ]
        )
        res_steps = AgentHarness(
            llm_steps,
            [_NoopTool()],
            budget=AgentBudget(max_steps=1, max_tool_calls=5, max_tokens=1000),
        ).run_bounded("sys", "usr")
        self.assertEqual(res_steps.termination_reason, TerminationReason.TRUNCATED_BUDGET)
        self.assertIn("step budget", res_steps.termination_detail.lower())

        # Wall-clock budget exceeded -> TRUNCATED_WALL_CLOCK
        llm_wc = ScriptedLLMClient([{"content": "done", "tool_calls": [], "usage": {}}])
        res_wc = AgentHarness(
            llm_wc,
            [_NoopTool()],
            budget=AgentBudget(max_steps=3, max_wall_clock_seconds=0.0),
        ).run_bounded("sys", "usr")
        self.assertEqual(res_wc.termination_reason, TerminationReason.TRUNCATED_WALL_CLOCK)

    def test_collaboration_report_derives_termination_reason(self) -> None:
        self.assertEqual(CollaborationReport(chains=()).termination_reason, TerminationReason.COMPLETED)
        self.assertEqual(
            CollaborationReport(chains=(), budget_exhausted_reason="max_total_tasks reached").termination_reason,
            TerminationReason.TRUNCATED_BUDGET,
        )
        self.assertEqual(
            CollaborationReport(chains=(), budget_exhausted_reason="wall_clock timeout exceeded").termination_reason,
            TerminationReason.TRUNCATED_WALL_CLOCK,
        )
        self.assertEqual(
            CollaborationReport(chains=(), errors=("boom",)).termination_reason,
            TerminationReason.ERROR,
        )

    def test_agent_engine_accepts_collaboration_budget_passthrough(self) -> None:
        custom_budget = CollaborationBudget(max_rounds_per_gate=4, max_concurrent_verifications=3)
        engine = WallbreakerAgentEngine(
            llm_client=None,
            collaboration_budget=custom_budget,
        )
        self.assertEqual(engine.collaboration_budget, custom_budget)
        report = engine.deduce_with_report(SecurityGraph(), project_id="p")
        self.assertEqual(report.termination_reason, TerminationReason.COMPLETED)


class HttpReceiptAndRawRefTests(unittest.TestCase):
    def test_content_addressed_receipt_store_redaction_and_verbatim_quote(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            store = HttpReceiptStore(Path(tmpdir) / "receipts")
            receipt = build_http_receipt(
                method="POST",
                url="http://127.0.0.1:8080/api/orders?api_key=supersecret123",
                status_code=500,
                request_headers={"Authorization": "Bearer secret-jwt-token"},
                request_body='{"q":"1\' OR 1=1--"}',
                response_headers={"X-WAF-Block": "false", "Content-Type": "application/json"},
                response_body_snippet='{"error": "SQLITE_ERROR: syntax error near OR"}',
                channel="direct",
                chain_id="c1",
                gate_id="gate-p3-waf",
            )
            raw_ref = store.save(receipt)
            self.assertTrue(raw_ref.startswith("receipt:rcpt-"))
            self.assertTrue((Path(tmpdir) / "receipts" / f"{receipt.receipt_id}.json").is_file())

            # Reload from disk on a fresh store instance
            reloaded = HttpReceiptStore(Path(tmpdir) / "receipts").load(raw_ref)
            self.assertIsNotNone(reloaded)
            assert reloaded is not None
            self.assertNotIn("supersecret123", reloaded.url)
            self.assertNotIn("secret-jwt-token", str(reloaded.request_headers))
            self.assertTrue(verify_verbatim_quote("SQLITE_ERROR: syntax error near OR", reloaded))
            self.assertTrue(verify_verbatim_quote("HTTP 500", reloaded))
            self.assertFalse(verify_verbatim_quote("FABRICATED_QUOTE", reloaded))
            self.assertEqual(store.latest_for_chain("c1", channel="direct"), receipt)

            # enforce_verdict_evidence accepts valid verbatim quote
            valid_gate = ControlGate(
                gate_id="gate-p3-waf",
                layer=ControlLayer.WAF,
                stage=KillChainStage.WAF_BYPASS,
                description="Sink triggered",
                verdict=GateVerdict.BYPASSED,
                evidences=[
                    Evidence(
                        source="live-target-probe:direct",
                        location="/api/orders",
                        summary='Observed quote="SQLITE_ERROR: syntax error near OR"',
                        raw_ref=raw_ref,
                    )
                ],
            )
            enforce_verdict_evidence(valid_gate, receipt_resolver=store.resolve_corpus)

            # Rejects hallucinated quote
            bad_gate = ControlGate(
                gate_id="gate-p3-waf",
                layer=ControlLayer.WAF,
                stage=KillChainStage.WAF_BYPASS,
                description="Hallucinated",
                verdict=GateVerdict.BYPASSED,
                evidences=[
                    Evidence(
                        source="live-target-probe:direct",
                        location="/api/orders",
                        summary='Observed quote="NON_EXISTENT_CANARY"',
                        raw_ref=raw_ref,
                    )
                ],
            )
            with self.assertRaises(AgentGuardrailError):
                enforce_verdict_evidence(bad_gate, receipt_resolver=store.resolve_corpus)

            # Rejects unknown receipt ref
            missing_ref_gate = ControlGate(
                gate_id="gate-p3-waf",
                layer=ControlLayer.WAF,
                stage=KillChainStage.WAF_BYPASS,
                description="Missing receipt",
                verdict=GateVerdict.BYPASSED,
                evidences=[
                    Evidence(
                        source="live-target-probe:direct",
                        location="/api/orders",
                        summary='Observed quote="HTTP 500"',
                        raw_ref="receipt:rcpt-0000000000000000",
                    )
                ],
            )
            with self.assertRaises(AgentGuardrailError):
                enforce_verdict_evidence(missing_ref_gate, receipt_resolver=store.resolve_corpus)

    def test_save_run_audit_preserves_raw_ref_and_surfaces_termination_reason(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            gate = ControlGate(
                gate_id="gate-p3-waf",
                layer=ControlLayer.WAF,
                stage=KillChainStage.WAF_BYPASS,
                description="WAF bypassed",
                verdict=GateVerdict.BYPASSED,
                evidences=[
                    Evidence(
                        source="live-target-probe:waf",
                        location="/api/orders",
                        summary="HTTP 200 pass-through",
                        raw_ref="receipt:rcpt-abcdef0123456789",
                    )
                ],
            )
            chain = AttackChain(
                chain_id="p:sink-1:1",
                target_node_id="sink-1",
                path_node_ids=["ep-1", "sink-1"],
                gates=[gate],
                project_id="p",
            )
            chain.mark_closed(
                [
                    Evidence(
                        source="live-target-probe:closure",
                        location="remediation:waf_virtual_patch",
                        summary="Blocked after patch",
                        raw_ref="receipt:rcpt-9999888877776666",
                    )
                ]
            )
            status = WorkspaceStatus(
                project_id="p",
                workspace_name="test-ws",
                source_statuses={},
                node_count=2,
                edge_count=1,
                unaligned_node_ids=[],
                chain_counts_by_status={},
            )
            truncated_run = AgentRunResult(
                final_answer="",
                steps_used=2,
                tool_calls_used=4,
                tokens_used=500,
                audit_log=(),
                termination_reason=TerminationReason.TRUNCATED_BUDGET,
                termination_detail="Agent step budget exceeded after 2 steps",
            )
            run_dir = save_run_audit(
                tmpdir,
                status=status,
                chains=[chain],
                agent_runs={"p:sink-1:1": truncated_run},
                run_id="run-m12-test",
            )

            chains_doc = json.loads((run_dir / "chains.json").read_text(encoding="utf-8"))
            self.assertEqual(
                chains_doc["chains"][0]["gates"][0]["evidences"][0]["raw_ref"],
                "receipt:rcpt-abcdef0123456789",
            )
            self.assertEqual(
                chains_doc["chains"][0]["closure_evidences"][0]["raw_ref"],
                "receipt:rcpt-9999888877776666",
            )

            audit_doc = json.loads((run_dir / "audit_log.json").read_text(encoding="utf-8"))
            self.assertEqual(audit_doc["termination_reason"], "truncated_budget")
            self.assertEqual(
                audit_doc["agent_runs"]["p:sink-1:1"]["termination_reason"],
                "truncated_budget",
            )

            sarif_doc = json.loads((run_dir / "report.sarif.json").read_text(encoding="utf-8"))
            self.assertEqual(
                sarif_doc["runs"][0]["properties"]["termination_reason"],
                "truncated_budget",
            )
            self.assertEqual(
                sarif_doc["runs"][0]["results"][0]["properties"]["evidences"][0]["raw_ref"],
                "receipt:rcpt-abcdef0123456789",
            )

            md_text = (run_dir / "report.md").read_text(encoding="utf-8")
            self.assertIn("Termination Reason", md_text)
            self.assertIn("`truncated_budget`", md_text)


class HttpReceiptUrlRedactionTests(unittest.TestCase):
    """Regression tests for this domain."""

    def test_receipt_redacts_url_userinfo(self) -> None:
        rcpt = build_http_receipt(
            method="GET",
            url="http://admin:superpass@127.0.0.1:8080/api?token=abc123",
            status_code=200,
        )
        self.assertNotIn("superpass", rcpt.url)
        self.assertNotIn("abc123", rcpt.url)


if __name__ == "__main__":
    unittest.main()
