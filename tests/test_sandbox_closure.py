"""Unit tests for LocalRuleSandbox, Compose generation, and MinimalCostClosurePlanner."""

from __future__ import annotations

import unittest
from pathlib import Path

from wallfacer.closure import MinimalCostClosurePlanner
from wallfacer.deduction import WallbreakerDeductionEngine
from wallfacer.graph import DeterministicEntityAligner, SecurityGraph
from wallfacer.models import (
    AttackChain,
    ChainStatus,
    ControlLayer,
    ExploitHypothesis,
    KillChainStage,
    NodeType,
    RelationType,
    SandboxTier,
    SecurityEdge,
    SecurityNode,
    VerificationLevel,
)
from wallfacer.sandbox import LocalRuleSandbox, generate_sandbox_compose
from wallfacer.workspace import LocalWorkspaceManager

_BENCHMARK_DIR = Path(__file__).resolve().parent.parent / "examples" / "orders-benchmark"


class SandboxAndClosureTests(unittest.TestCase):
    def test_local_rule_sandbox_parser_diff_bypass_and_hardened_block(self) -> None:
        manager = LocalWorkspaceManager()
        ws = manager.load_workspace(str(_BENCHMARK_DIR))
        graph = SecurityGraph()
        manager.sync_sources(ws, store=graph, persist=False)
        DeterministicEntityAligner().align(graph, project_id=ws.project_id)
        chains = WallbreakerDeductionEngine().deduce_all_sinks(graph, project_id=ws.project_id)

        public_waf_chain = next(
            c for c in chains if c.chain_id == "orders-benchmark:sink-sqli-orders:2"
        )
        vpc_bypass_chain = next(
            c for c in chains if c.chain_id == "orders-benchmark:sink-sqli-orders:1"
        )
        self.assertEqual(public_waf_chain.status, ChainStatus.NEEDS_SANDBOX_CHECK)

        sandbox = LocalRuleSandbox(graph, project_id=ws.project_id)
        # Verify WAF gate: rule 942100 lacks Unicode normalization -> bypassed
        waf_gate = next(
            g for g in public_waf_chain.gates if g.stage == KillChainStage.WAF_BYPASS
        )
        sandbox.verify_gate(public_waf_chain, waf_gate)
        # S5-3: LocalRuleSandbox (L0) MUST NOT emit SANDBOX_CONFIRMED.
        self.assertEqual(waf_gate.verification_level, VerificationLevel.STATIC_ANALYSIS)
        self.assertEqual(public_waf_chain.verification_level, VerificationLevel.STATIC_ANALYSIS)
        self.assertEqual(public_waf_chain.status, ChainStatus.EXPLOITABLE)

        # Verify remediation cost ranking & Proof-of-Closure for both chains
        planner = MinimalCostClosurePlanner()
        waf_options = planner.plan_remediations(public_waf_chain)
        self.assertEqual(waf_options[0].action_type, "waf_virtual_patch")
        self.assertEqual(waf_options[0].estimated_cost, "low")

        vpc_options = planner.plan_remediations(vpc_bypass_chain)
        self.assertEqual(vpc_options[0].action_type, "sg_tighten")
        self.assertEqual(vpc_options[0].estimated_cost, "low")

        proof_waf = planner.close_chain(public_waf_chain, waf_options[0], sandbox)
        self.assertTrue(proof_waf.closed)
        self.assertEqual(public_waf_chain.status, ChainStatus.CLOSED)
        self.assertGreaterEqual(len(public_waf_chain.closure_evidences), 1)

        # N2-1 / PRD §6.11: sg_tighten is advisory and NOT closable under the
        # HTTP-only benign-control contract; the sandbox must not claim closure.
        self.assertTrue(vpc_options[0].advisory)
        self.assertFalse(vpc_options[0].closable)
        proof_vpc = planner.close_chain(vpc_bypass_chain, vpc_options[0], sandbox)
        self.assertFalse(proof_vpc.closed)
        self.assertNotEqual(vpc_bypass_chain.status, ChainStatus.CLOSED)

        # A closable (code_patch) remediation still closes the same chain.
        code_opt = next(opt for opt in vpc_options if opt.closable)
        proof_vpc_code = planner.close_chain(vpc_bypass_chain, code_opt, sandbox)
        self.assertTrue(proof_vpc_code.closed)
        self.assertEqual(vpc_bypass_chain.status, ChainStatus.CLOSED)

        # Render isolated compose template and check internal network
        compose_yaml = generate_sandbox_compose(ws, public_waf_chain)
        self.assertIn("internal: true", compose_yaml)
        self.assertIn("waf-proxy:", compose_yaml)
        self.assertIn("target-app:", compose_yaml)
        self.assertIn("canary-imds:", compose_yaml)

    def test_local_rule_sandbox_blocks_when_transforms_normalize_payload(self) -> None:
        graph = SecurityGraph()
        graph.upsert_node(
            SecurityNode(
                "waf-hardened",
                NodeType.WAF_POLICY,
                ControlLayer.WAF,
                "waf-hardened",
                attributes={"mode": "block"},
            )
        )
        graph.upsert_node(
            SecurityNode(
                "waf-rule:942100",
                NodeType.WAF_RULE,
                ControlLayer.WAF,
                "SecRule 942100",
                attributes={
                    "rule_id": "942100",
                    "action": "deny",
                    "transforms": ["urlDecodeUni", "jsDecode"],
                    "tags": ["attack-sqli"],
                },
            )
        )
        graph.upsert_edge(SecurityEdge("waf-hardened", "waf-rule:942100", RelationType.HAS_RULE))

        chain = AttackChain(
            chain_id="c-hardened",
            target_node_id="sink-1",
            path_node_ids=["waf-hardened", "sink-1"],
            exploit_hypothesis=ExploitHypothesis(
                vuln_type="SQLi",
                vector="HTTP",
                entry_point="/orders",
                minimal_payload='{"id":"1\\u0027 OR 1=1--"}',
            ),
        )
        sandbox = LocalRuleSandbox(graph)
        replay = sandbox.replay_chain(chain)
        self.assertTrue(replay.waf_blocked)
        self.assertFalse(replay.sink_triggered)
        self.assertEqual(replay.http_status, 403)
        self.assertEqual(replay.matched_rule_ids, ("942100",))

    def test_s5_3_non_empirical_tiers_never_emit_sandbox_confirmed(self) -> None:
        self.assertFalse(SandboxTier.RULE.confirms_empirically)
        self.assertFalse(SandboxTier.TWIN.confirms_empirically)
        self.assertTrue(SandboxTier.COMPOSE.confirms_empirically)
        self.assertTrue(SandboxTier.LAB.confirms_empirically)

        graph = SecurityGraph()
        graph.upsert_node(
            SecurityNode(
                "waf-hardened",
                NodeType.WAF_POLICY,
                ControlLayer.WAF,
                "Hardened WAF",
                attributes={"mode": "block"},
            )
        )
        graph.upsert_node(
            SecurityNode(
                "waf-rule:942100",
                NodeType.WAF_RULE,
                ControlLayer.WAF,
                "SecRule 942100",
                attributes={
                    "rule_id": "942100",
                    "action": "deny",
                    "transforms": ["urlDecodeUni", "jsDecode"],
                    "tags": ["attack-sqli"],
                },
            )
        )
        graph.upsert_edge(SecurityEdge("waf-hardened", "waf-rule:942100", RelationType.HAS_RULE))

        from wallfacer.models import ControlGate, GateVerdict

        gate = ControlGate(
            gate_id="gate-p3-waf",
            stage=KillChainStage.WAF_BYPASS,
            layer=ControlLayer.WAF,
            verdict=GateVerdict.PARTIAL,
            description="Pending check",
            verification_level=VerificationLevel.STATIC_ANALYSIS,
        )
        chain = AttackChain(
            chain_id="c-s5-3",
            target_node_id="sink-1",
            path_node_ids=["waf-hardened", "sink-1"],
            gates=[gate],
            exploit_hypothesis=ExploitHypothesis(
                vuln_type="SQLi",
                vector="HTTP",
                entry_point="/orders",
                minimal_payload='{"id":"1\\u0027 OR 1=1--"}',
            ),
        )
        sandbox = LocalRuleSandbox(graph)
        sandbox.verify_gate(chain, gate)
        self.assertEqual(gate.verdict, GateVerdict.BLOCKED)
        self.assertEqual(gate.verification_level, VerificationLevel.STATIC_ANALYSIS)
        self.assertEqual(chain.verification_level, VerificationLevel.STATIC_ANALYSIS)



if __name__ == "__main__":
    unittest.main()
