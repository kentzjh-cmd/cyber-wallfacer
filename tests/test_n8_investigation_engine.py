"""Unit tests for N8-3 unified InvestigationEngine, 3-mode projection, and vertical episodes."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from typing import Any

from wallfacer.agentcore.config_tools import build_config_recon_tools
from wallfacer.agentcore.llm import ScriptedLLMClient
from wallfacer.deduction.agent_engine import (
    MODE_SYSTEM_PROMPTS,
    MODE_TOOL_PROJECTION,
    InvestigationEngine,
    project_tools_for_mode,
)
from wallfacer.deduction.frontier import UncertaintyItem
from wallfacer.graph import SecurityGraph
from wallfacer.models import (
    AttackChain,
    ChainStatus,
    ControlGate,
    ControlLayer,
    Evidence,
    GateVerdict,
    KillChainStage,
    NodeType,
    RelationType,
    SecurityEdge,
    SecurityNode,
    VerificationLevel,
)


class _DummyTool:
    def __init__(self, name: str) -> None:
        self.name = name
        self.description = f"dummy {name}"
        self.input_schema: dict[str, Any] = {"type": "object", "properties": {}}

    def execute(self, args: dict[str, Any]) -> dict[str, Any]:
        return {"ok": True, "args": args}


class TestInvestigationEngine(unittest.TestCase):
    def test_mode_tool_projection_counts_and_frozen_order(self) -> None:
        self.assertEqual(len(MODE_TOOL_PROJECTION["TOPOLOGY"]), 7)
        self.assertEqual(len(MODE_TOOL_PROJECTION["REACHABILITY"]), 8)
        self.assertEqual(len(MODE_TOOL_PROJECTION["VERIFICATION"]), 10)
        self.assertEqual(set(MODE_SYSTEM_PROMPTS), {"TOPOLOGY", "REACHABILITY", "VERIFICATION"})

        all_names = list(
            dict.fromkeys(
                [
                    *MODE_TOOL_PROJECTION["TOPOLOGY"],
                    *MODE_TOOL_PROJECTION["REACHABILITY"],
                    *MODE_TOOL_PROJECTION["VERIFICATION"],
                ]
            )
        )
        # Reversing input order must still yield byte-identical projected schema order.
        tools = [_DummyTool(n) for n in reversed(all_names)]
        for mode, expected in MODE_TOOL_PROJECTION.items():
            projected = [t.name for t in project_tools_for_mode(tools, mode)]
            self.assertEqual(tuple(projected), expected)

    def test_request_code_audit_absent_from_config_recon_tools(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            names = [t.name for t in build_config_recon_tools(SecurityGraph(), "p", tmp)]
            self.assertNotIn("request_code_audit", names)

    def test_investigate_orders_by_mode_clears_episodes_and_switches_vertically(self) -> None:
        store = SecurityGraph()
        pid = "n8-eng"
        sink = SecurityNode("sink-1", NodeType.CODE_SINK, ControlLayer.CODE, "sqli", {"vuln_type": "sqli"}, project_id=pid)
        store.upsert_node(sink)
        chain = AttackChain(f"{pid}:sink:sink-1:no-route", "sink-1", ["sink-1"], project_id=pid)
        store.save_chain(chain)

        # Simulate a REACHABILITY LLM that links an endpoint->sink on step 1, then finishes.
        def _fake_add_route(store_arg: Any, nids: Any) -> list[AttackChain]:
            ep = SecurityNode("ep:/search", NodeType.CODE_ENDPOINT, ControlLayer.CODE, "/search", {"path": "/search"}, project_id=pid)
            store_arg.upsert_node(ep)
            store_arg.upsert_edge(SecurityEdge("ep:/search", "sink-1", RelationType.CALLS, project_id=pid))
            routed = AttackChain(
                f"{pid}:sink:sink-1:routed",
                "sink-1",
                ["ep:/search", "sink-1"],
                gates=[ControlGate(gate_id="gate-p3-waf", stage=KillChainStage.WAF_BYPASS, layer=ControlLayer.WAF, verdict=GateVerdict.PARTIAL, description="waf")],
                project_id=pid,
            )
            store_arg.save_chain(routed)
            return [routed]

        class _MutatingLLM(ScriptedLLMClient):
            def __init__(self) -> None:
                super().__init__([{"content": "done", "tool_calls": []}, {"content": "verified", "tool_calls": []}])
                self.calls = 0

            def complete(self, messages: list[dict[str, Any]], tools: list[dict[str, Any]] | None = None) -> dict[str, Any]:
                self.calls += 1
                if self.calls == 1:
                    # First episode is REACHABILITY; add edge to trigger vertical switch.
                    store.upsert_edge(SecurityEdge("ep:/seed", "sink-1", RelationType.CALLS, project_id=pid))
                    # Second episode starts fresh (only system + user messages).
                self.assertEqual(len(messages), 2)
                return super().complete(messages, tools=tools)

        llm = _MutatingLLM()
        with tempfile.TemporaryDirectory() as tmp:
            engine = InvestigationEngine(
                llm_client=llm,
                sandbox=object(),  # type: ignore[arg-type]
                workspace_root=Path(tmp),
            )
            report = engine.investigate(
                store,
                project_id=pid,
                initial_chains=[chain],
                allowed_kinds={"unrouted_sink"},
                max_episode_steps=4,
                subgraph_refresher=lambda nids: _fake_add_route(store, nids),
            )
        self.assertEqual(llm.calls, 2)
        self.assertTrue(any(k.startswith("episode:reachability:") for k in report.agent_runs))
        self.assertTrue(any(k.startswith("episode:verify:") for k in report.agent_runs))

    def test_investigate_broadcasts_verified_representative_to_siblings(self) -> None:
        store = SecurityGraph()
        pid = "bcast"
        waf = SecurityNode("waf-1", NodeType.WAF_POLICY, ControlLayer.WAF, "waf", project_id=pid)
        store.upsert_node(waf)
        chains = []
        for i in range(2):
            sid = f"sink-{i}"
            store.upsert_node(SecurityNode(sid, NodeType.CODE_SINK, ControlLayer.CODE, sid, {"vuln_type": "sqli"}, project_id=pid))
            ep_id = f"ep-{i}"
            store.upsert_node(SecurityNode(ep_id, NodeType.CODE_ENDPOINT, ControlLayer.CODE, f"/api/item/{i}", {"path": f"/api/item/{i}"}, project_id=pid))
            c = AttackChain(
                f"{pid}:sink:{sid}",
                sid,
                [waf.node_id, ep_id, sid],
                gates=[
                    ControlGate(
                        gate_id="gate-p3-waf",
                        stage=KillChainStage.WAF_BYPASS,
                        layer=ControlLayer.WAF,
                        verdict=GateVerdict.SANDBOX_CONFIRMED if False else GateVerdict.BYPASSED if i == 0 else GateVerdict.PARTIAL,
                        verification_level=VerificationLevel.SANDBOX_CONFIRMED if i == 0 else VerificationLevel.STATIC_ANALYSIS,
                        description="waf",
                        node_id=waf.node_id,
                        evidences=[Evidence("sandbox", "waf", "ok", raw_ref="receipt:rcpt-xyz")] if i == 0 else [],
                    )
                ],
                project_id=pid,
            )
            store.save_chain(c)
            chains.append(c)

        with tempfile.TemporaryDirectory() as tmp:
            engine = InvestigationEngine(llm_client=None, workspace_root=Path(tmp))
            item = UncertaintyItem("unverified_gate:c0", "unverified_gate", "sink-0", "VERIFICATION", 2.0, (chains[1].chain_id,), chains[0].chain_id)
            engine._maybe_broadcast(store, pid, item)
        reloaded = store.get_chain(chains[1].chain_id, project_id=pid)
        assert reloaded is not None
        self.assertEqual(reloaded.status, ChainStatus.EXPLOITABLE)
        self.assertEqual(reloaded.verification_level, VerificationLevel.SANDBOX_CONFIRMED)


if __name__ == "__main__":
    unittest.main()
