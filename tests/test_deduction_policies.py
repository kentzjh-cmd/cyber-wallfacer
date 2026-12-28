"""Unit tests for deterministic WAF and EDR policy helpers in deduction/policies.py."""

from __future__ import annotations

import unittest
from typing import Any

from wallfacer.deduction import (
    CodeAuditAgent,
    VerificationContextCompiler,
    WallbreakerDeductionEngine,
)
from wallfacer.deduction.policies import (
    PASSING_BASELINE_STATUSES,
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
    ChainStatus,
    ControlLayer,
    EdgeOrigin,
    GateVerdict,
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


def _node_review_batch2_correctness(
    node_id: str,
    node_type: NodeType,
    layer: ControlLayer,
    name: str | None = None,
    *,
    project_id: str = "p",
    **attributes: Any,
) -> SecurityNode:
    return SecurityNode(
        node_id=node_id,
        node_type=node_type,
        layer=layer,
        name=name or node_id,
        attributes=dict(attributes),
        project_id=project_id,
    )


def _edge(
    source_id: str,
    target_id: str,
    relation: RelationType,
    *,
    project_id: str = "p",
    origin: EdgeOrigin = EdgeOrigin.DETERMINISTIC,
    confidence: float = 1.0,
) -> SecurityEdge:
    return SecurityEdge(
        source_id=source_id,
        target_id=target_id,
        relation=relation,
        origin=origin,
        confidence=confidence,
        project_id=project_id,
    )


def _node_review_batch2_correctness_2(
    node_id: str,
    node_type: NodeType,
    layer: ControlLayer,
    name: str | None = None,
    *,
    project_id: str = "p",
    **attributes: Any,
) -> SecurityNode:
    return SecurityNode(
        node_id=node_id,
        node_type=node_type,
        layer=layer,
        name=name or node_id,
        attributes=dict(attributes),
        project_id=project_id,
    )


def _node_review_batch2_correctness_3(
    node_id: str,
    node_type: NodeType,
    layer: ControlLayer,
    name: str | None = None,
    *,
    project_id: str = "p",
    **attributes: Any,
) -> SecurityNode:
    return SecurityNode(
        node_id=node_id,
        node_type=node_type,
        layer=layer,
        name=name or node_id,
        attributes=dict(attributes),
        project_id=project_id,
    )


class WafAndCodeExecPolicyTests(unittest.TestCase):
    """Regression tests for this domain."""

    def test_offpath_protected_by_waf_with_on_mode_and_code_exec_matches(self) -> None:
        graph = SecurityGraph()
        for n in (
            _node_review_batch2_correctness("net", NodeType.NETWORK_ENTRY, ControlLayer.CLOUD, public_exposed=True, cidr="0.0.0.0/0"),
            _node_review_batch2_correctness("ing", NodeType.INGRESS_ROUTE, ControlLayer.CLOUD, path_prefix="/api"),
            _node_review_batch2_correctness("waf", NodeType.WAF_POLICY, ControlLayer.WAF, mode="on"),
            _node_review_batch2_correctness(
                "rule-rce",
                NodeType.WAF_RULE,
                ControlLayer.WAF,
                rule_id="932100",
                tags=["attack-rce"],
                msg="Remote Code Execution Blocked",
            ),
            _node_review_batch2_correctness("ep", NodeType.CODE_ENDPOINT, ControlLayer.CODE, "POST /api/eval", path="/api/eval"),
            _node_review_batch2_correctness("sink", NodeType.CODE_SINK, ControlLayer.CODE, "eval", vuln_type="code_exec"),
            _node_review_batch2_correctness("ctr", NodeType.CONTAINER, ControlLayer.HOST, "app"),
            _node_review_batch2_correctness("cj", NodeType.CROWN_JEWEL, ControlLayer.CLOUD, "db"),
        ):
            graph.upsert_node(n)

        for e in (
            _edge("net", "ing", RelationType.ALLOWS_TRAFFIC),
            _edge("ing", "ep", RelationType.EXPOSES),
            _edge("waf", "ing", RelationType.PROTECTED_BY),
            _edge("waf", "rule-rce", RelationType.HAS_RULE),
            _edge("ep", "sink", RelationType.CALLS),
            _edge("sink", "ctr", RelationType.DEPLOYED_ON),
            _edge("ctr", "cj", RelationType.CAN_ACCESS),
        ):
            graph.upsert_edge(e)

        chains = WallbreakerDeductionEngine().deduce_chains(graph, "sink", project_id="p")
        # Both backward roots ([net, ing, ep, sink] without waf on-path, and [waf, ing, ep, sink])
        # must resolve the attached WAF policy instead of marking [net, ing, ep, sink] BYPASSED.
        net_chain = next(c for c in chains if "net" in c.path_node_ids)
        self.assertNotIn("waf", net_chain.path_node_ids)
        waf_gate = next(g for g in net_chain.gates if g.gate_id == "gate-p3-waf")
        self.assertEqual(waf_gate.verdict, GateVerdict.PARTIAL)
        self.assertEqual(waf_gate.node_id, "waf")
        self.assertEqual(net_chain.status, ChainStatus.NEEDS_SANDBOX_CHECK)

        ctx = VerificationContextCompiler().compile(graph, net_chain, project_id="p")
        self.assertEqual(ctx.waf.effective_mode, "block")
        self.assertEqual(ctx.waf.matching_rule_ids, ("932100",))


class P2BaselineAllowlistTests(unittest.TestCase):
    """Regression tests for this domain."""

    def test_p2_baseline_requires_explicit_passing_allowlist(self) -> None:
        self.assertIn("passed", PASSING_BASELINE_STATUSES)
        for bad_status in ("unknown", "non_compliant", "error", ""):
            graph = SecurityGraph()
            for n in (
                _node_review_batch2_correctness_2("ep", NodeType.CODE_ENDPOINT, ControlLayer.CODE, "/x", path="/x"),
                _node_review_batch2_correctness_2("sink", NodeType.CODE_SINK, ControlLayer.CODE, "cmd", vuln_type="CMD_INJECTION"),
                _node_review_batch2_correctness_2("host", NodeType.HOST, ControlLayer.HOST, "h1", egress_open=True, readonly_rootfs=False),
                _node_review_batch2_correctness_2("base", NodeType.BASELINE_CONTROL, ControlLayer.HOST, "cis-1", status=bad_status),
                _node_review_batch2_correctness_2("cj", NodeType.CROWN_JEWEL, ControlLayer.CLOUD, "db"),
            ):
                graph.upsert_node(n)
            for e in (
                _edge("ep", "sink", RelationType.CALLS),
                _edge("sink", "host", RelationType.DEPLOYED_ON),
                _edge("host", "base", RelationType.HAS_BASELINE),
                _edge("host", "cj", RelationType.CAN_ACCESS),
            ):
                graph.upsert_edge(e)

            chains = WallbreakerDeductionEngine().deduce_chains(graph, "sink", project_id="p")
            priv_gate = next(g for g in chains[0].gates if g.gate_id == "gate-p2-priv-esc")
            self.assertEqual(
                priv_gate.verdict,
                GateVerdict.BYPASSED,
                msg=f"status={bad_status!r} must not harden P2 gate",
            )

        graph_ok = SecurityGraph()
        for n in (
            _node_review_batch2_correctness_2("ep", NodeType.CODE_ENDPOINT, ControlLayer.CODE, "/x", path="/x"),
            _node_review_batch2_correctness_2("sink", NodeType.CODE_SINK, ControlLayer.CODE, "cmd", vuln_type="CMD_INJECTION"),
            _node_review_batch2_correctness_2("host", NodeType.HOST, ControlLayer.HOST, "h1"),
            _node_review_batch2_correctness_2("base", NodeType.BASELINE_CONTROL, ControlLayer.HOST, "cis-1", status="Compliant"),
            _node_review_batch2_correctness_2("cj", NodeType.CROWN_JEWEL, ControlLayer.CLOUD, "db"),
        ):
            graph_ok.upsert_node(n)
        for e in (
            _edge("ep", "sink", RelationType.CALLS),
            _edge("sink", "host", RelationType.DEPLOYED_ON),
            _edge("host", "base", RelationType.HAS_BASELINE),
            _edge("host", "cj", RelationType.CAN_ACCESS),
        ):
            graph_ok.upsert_edge(e)
        chains_ok = WallbreakerDeductionEngine().deduce_chains(graph_ok, "sink", project_id="p")
        priv_ok = next(g for g in chains_ok[0].gates if g.gate_id == "gate-p2-priv-esc")
        self.assertEqual(priv_ok.verdict, GateVerdict.BLOCKED)


class EdrPostureConsistencyTests(unittest.TestCase):
    """Regression tests for this domain."""

    def test_shared_edr_posture_consistency_and_confidence_filter(self) -> None:
        # Case 1: agent attribute overrides shared block policy when active_response_enforcing=False
        # Case 2: low-confidence DETECTED_BY edge is ignored by engine & code_audit
        for scenario in ("non_enforcing_agent", "low_confidence_edge"):
            graph = SecurityGraph()
            ep = _node_review_batch2_correctness_3("ep", NodeType.CODE_ENDPOINT, ControlLayer.CODE, "/orders", path="/orders")
            sink = _node_review_batch2_correctness_3("sink", NodeType.CODE_SINK, ControlLayer.CODE, "cmd", vuln_type="CMD_INJECTION")
            host = _node_review_batch2_correctness_3("host", NodeType.HOST, ControlLayer.HOST, "h1")
            agent_attrs: dict[str, Any] = {"agent_status": "online"}
            edge_conf = 1.0
            if scenario == "non_enforcing_agent":
                agent_attrs["active_response_enforcing"] = False
                agent_attrs["policy_mode"] = "detect_only"
            else:
                edge_conf = 0.4

            agent = _node_review_batch2_correctness_3("edr-agent", NodeType.EDR_AGENT, ControlLayer.EDR, "wz-1", **agent_attrs)
            pol = _node_review_batch2_correctness_3("edr-pol", NodeType.EDR_POLICY, ControlLayer.EDR, "pol", policy_mode="block")
            for n in (ep, sink, host, agent, pol):
                graph.upsert_node(n)
            for e in (
                _edge("ep", "sink", RelationType.CALLS),
                _edge("ep", "host", RelationType.DEPLOYED_ON),
                _edge("sink", "host", RelationType.DEPLOYED_ON),
                _edge("host", "edr-agent", RelationType.MONITORED_BY),
                _edge("edr-agent", "edr-pol", RelationType.DETECTED_BY, confidence=edge_conf),
            ):
                graph.upsert_edge(e)

            chains = WallbreakerDeductionEngine().deduce_chains(graph, "sink", project_id="p")
            edr_gate = next(g for g in chains[0].gates if g.gate_id == "gate-p1-edr")
            self.assertEqual(edr_gate.verdict, GateVerdict.BYPASSED, msg=scenario)

            ep_ctx = CodeAuditAgent._build_endpoint_context(graph, "p", ep)
            self.assertTrue(ep_ctx["edr_silent"], msg=scenario)

            ctx = VerificationContextCompiler().compile(graph, chains[0], project_id="p")
            self.assertNotEqual(ctx.edr.enforcement_mode, "block", msg=scenario)


if __name__ == "__main__":
    unittest.main()
