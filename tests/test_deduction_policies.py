"""Unit tests for deterministic WAF and EDR policy helpers in deduction/policies.py."""

from __future__ import annotations

import unittest

from wallfacer.deduction.policies import (
    collect_waf_policies,
    evaluate_edr_posture,
    is_agent_blocking_under_policy,
    is_blocking_edr_policy,
    normalize_edr_mode,
    normalize_waf_mode,
    waf_rule_matches_vuln,
)
from wallfacer.graph import SecurityGraph
from wallfacer.models import (
    ControlLayer,
    EdgeOrigin,
    NodeType,
    RelationType,
    SecurityEdge,
    SecurityNode,
)


def _node(node_id: str, node_type: NodeType, **attrs: object) -> SecurityNode:
    return SecurityNode(
        node_id=node_id,
        node_type=node_type,
        layer=ControlLayer.WAF,
        name=node_id,
        attributes=dict(attrs),
        project_id="p1",
    )


class DeductionPoliciesTests(unittest.TestCase):
    def test_normalize_waf_and_edr_modes(self) -> None:
        self.assertEqual(normalize_waf_mode("On"), "block")
        self.assertEqual(normalize_waf_mode("blocking"), "block")
        self.assertEqual(normalize_waf_mode("DetectionOnly"), "detection_only")
        self.assertEqual(normalize_waf_mode("detect"), "detection_only")
        self.assertEqual(normalize_waf_mode("off"), "off")
        self.assertEqual(normalize_waf_mode("weird"), "unknown")

        self.assertEqual(normalize_edr_mode("enforcing"), "block")
        self.assertEqual(normalize_edr_mode("audit"), "detect_only")
        self.assertEqual(normalize_edr_mode("disabled"), "off")
        self.assertEqual(normalize_edr_mode("something-else"), "")

    def test_waf_rule_matches_vuln_tokens_phrases_and_special_cases(self) -> None:
        self.assertFalse(
            waf_rule_matches_vuln(_node("r0", NodeType.WAF_RULE, msg="SQLi"), "UNKNOWN")
        )
        self.assertTrue(
            waf_rule_matches_vuln(
                _node("r1", NodeType.WAF_RULE, tags=["attack-sqli"]), "SQLi"
            )
        )
        self.assertTrue(
            waf_rule_matches_vuln(
                _node("r2", NodeType.WAF_RULE, msg="Server Side Request Forgery"), "SSRF"
            )
        )
        self.assertTrue(
            waf_rule_matches_vuln(
                _node("r3", NodeType.WAF_RULE, operator="169.254.169.254"), "SSRF"
            )
        )
        self.assertTrue(
            waf_rule_matches_vuln(
                _node("r4", NodeType.WAF_RULE, operator="../etc/passwd"), "PATH_TRAVERSAL"
            )
        )
        self.assertFalse(
            waf_rule_matches_vuln(
                _node("r5", NodeType.WAF_RULE, msg="generic rate limit"), "XSS"
            )
        )

    def test_collect_waf_policies_on_path_and_side_attached_with_confidence(self) -> None:
        store = SecurityGraph()
        ep = _node("ep-1", NodeType.CODE_ENDPOINT)
        ing = _node("ing-1", NodeType.CLOUD_RESOURCE)
        waf_path = _node("waf-path", NodeType.WAF_POLICY, mode="block")
        waf_hi = _node("waf-hi", NodeType.WAF_POLICY, mode="block")
        waf_lo = _node("waf-lo", NodeType.WAF_POLICY, mode="detection_only")
        for n in (ep, ing, waf_path, waf_hi, waf_lo):
            store.upsert_node(n)
        store.upsert_edge(
            SecurityEdge(
                source_id="ing-1",
                target_id="waf-hi",
                relation=RelationType.PROTECTED_BY,
                origin=EdgeOrigin.DETERMINISTIC,
                confidence=0.95,
                project_id="p1",
            )
        )
        store.upsert_edge(
            SecurityEdge(
                source_id="ep-1",
                target_id="waf-lo",
                relation=RelationType.PROTECTED_BY,
                origin=EdgeOrigin.LLM_INFERRED,
                confidence=0.4,
                project_id="p1",
            )
        )

        all_pols = collect_waf_policies(
            store, "p1", path_nodes=[waf_path], ingress_nodes=[ing], endpoint=ep
        )
        self.assertEqual([p.node_id for p in all_pols], ["waf-hi", "waf-lo", "waf-path"])

        strict_pols = collect_waf_policies(
            store,
            "p1",
            path_nodes=[waf_path],
            ingress_nodes=[ing],
            endpoint=ep,
            min_confidence=0.8,
        )
        self.assertEqual([p.node_id for p in strict_pols], ["waf-hi", "waf-path"])

    def test_edr_blocking_helpers_and_fallback_postures(self) -> None:
        store = SecurityGraph()
        pol_block = _node(
            "pol-block",
            NodeType.EDR_POLICY,
            policy_mode="block",
            covered_tactics=["execution", "lateral_movement"],
        )
        pol_detect = _node("pol-detect", NodeType.EDR_POLICY, mode="detect_only")
        pol_off = _node("pol-off", NodeType.EDR_POLICY, policy_mode="off")
        pol_unknown = _node("pol-unk", NodeType.EDR_POLICY)

        self.assertTrue(is_blocking_edr_policy(pol_block))
        self.assertFalse(is_blocking_edr_policy(pol_detect))

        offline_agent = _node("ag-off", NodeType.EDR_AGENT, agent_status="offline")
        self.assertFalse(is_agent_blocking_under_policy(offline_agent, pol_block))

        no_ar_agent = _node(
            "ag-no-ar",
            NodeType.EDR_AGENT,
            agent_status="online",
            active_response_enforcing=False,
        )
        self.assertFalse(is_agent_blocking_under_policy(no_ar_agent, pol_block))

        detect_agent = _node(
            "ag-det",
            NodeType.EDR_AGENT,
            agent_status="online",
            policy_mode="detect_only",
        )
        self.assertFalse(is_agent_blocking_under_policy(detect_agent, pol_block))

        # No agents, no fallback policies -> none
        self.assertEqual(evaluate_edr_posture(store, "p1", []).enforcement_mode, "none")

        # Fallback policy-only modes: block, detect_only, off, unconfigured
        p_block = evaluate_edr_posture(
            store, "p1", [], fallback_policies=[pol_detect, pol_block]
        )
        self.assertEqual(p_block.enforcement_mode, "block")
        self.assertEqual(p_block.blocking_policy, pol_block)
        self.assertEqual(p_block.covered_tactics, ("execution", "lateral_movement"))

        self.assertEqual(
            evaluate_edr_posture(
                store, "p1", [], fallback_policies=[pol_off, pol_detect]
            ).enforcement_mode,
            "detect_only",
        )
        self.assertEqual(
            evaluate_edr_posture(store, "p1", [], fallback_policies=[pol_off]).enforcement_mode,
            "off",
        )
        self.assertEqual(
            evaluate_edr_posture(
                store, "p1", [], fallback_policies=[pol_unknown]
            ).enforcement_mode,
            "unconfigured",
        )

    def test_evaluate_edr_posture_with_agents_across_all_modes(self) -> None:
        store = SecurityGraph()
        pol_block = _node("pol-b", NodeType.EDR_POLICY, policy_mode="block")
        pol_off = _node("pol-o", NodeType.EDR_POLICY, policy_mode="off")
        ag_no_ar = _node(
            "ag-no-ar",
            NodeType.EDR_AGENT,
            agent_status="online",
            active_response_enforcing=False,
        )
        ag_off_pol = _node("ag-off-pol", NodeType.EDR_AGENT, agent_status="online")
        ag_unconf = _node("ag-unconf", NodeType.EDR_AGENT, agent_status="online")
        ag_offline = _node("ag-offline", NodeType.EDR_AGENT, agent_status="offline")

        for n in (pol_block, pol_off, ag_no_ar, ag_off_pol, ag_unconf, ag_offline):
            store.upsert_node(n)
        store.upsert_edge(
            SecurityEdge(
                source_id="ag-no-ar",
                target_id="pol-b",
                relation=RelationType.DETECTED_BY,
                confidence=0.9,
                project_id="p1",
            )
        )
        store.upsert_edge(
            SecurityEdge(
                source_id="ag-off-pol",
                target_id="pol-o",
                relation=RelationType.DETECTED_BY,
                confidence=0.9,
                project_id="p1",
            )
        )
        store.upsert_edge(
            SecurityEdge(
                source_id="ag-offline",
                target_id="pol-b",
                relation=RelationType.DETECTED_BY,
                confidence=0.9,
                project_id="p1",
            )
        )

        # active_response_enforcing=False downgrades block policy to detect_only
        self.assertEqual(
            evaluate_edr_posture(store, "p1", [ag_no_ar]).enforcement_mode, "detect_only"
        )
        # online agent linked to off policy -> off
        self.assertEqual(
            evaluate_edr_posture(store, "p1", [ag_off_pol]).enforcement_mode, "off"
        )
        # online agent with no policies -> unconfigured
        self.assertEqual(
            evaluate_edr_posture(store, "p1", [ag_unconf]).enforcement_mode, "unconfigured"
        )
        # offline agent -> offline
        self.assertEqual(
            evaluate_edr_posture(store, "p1", [ag_offline]).enforcement_mode, "offline"
        )
        # min_confidence filters out edges -> unconfigured
        self.assertEqual(
            evaluate_edr_posture(
                store, "p1", [ag_off_pol], min_confidence=0.99
            ).enforcement_mode,
            "unconfigured",
        )


if __name__ == "__main__":
    unittest.main()
