"""Unit tests for M11-1 (Gate Applicability Matrix) and M11-2 (Orthogonal Detection Coverage)."""

from __future__ import annotations

import unittest

from wallfacer.cli.render import _serialize_chain
from wallfacer.cli.sarif import chains_to_sarif
from wallfacer.deduction import WallbreakerDeductionEngine
from wallfacer.deduction.policies import (
    evaluate_gate_applicability,
    infer_anchor_primitive,
)
from wallfacer.graph import SecurityGraph
from wallfacer.models import (
    ControlLayer,
    DetectionCoverage,
    GateApplicability,
    GateVerdict,
    NodeType,
    PrimitiveType,
    RelationType,
    SecurityEdge,
    SecurityNode,
)
from wallfacer.workspace import WorkspaceStatus
from wallfacer.workspace.runs import _serialize_chain as _serialize_run_chain


def _build_workload_graph(
    *,
    vuln_type: str,
    edr_mode: str = "block",
    waf_mode: str = "block",
    include_edr: bool = True,
    primitive_override: str | None = None,
) -> SecurityGraph:
    store = SecurityGraph()
    sink_attrs: dict[str, object] = {
        "vuln_type": vuln_type,
        "file": "app/orders.py",
        "line": 42,
    }
    if primitive_override is not None:
        sink_attrs["primitive_type"] = primitive_override

    nodes = [
        SecurityNode(
            node_id="net-pub",
            node_type=NodeType.NETWORK_ENTRY,
            layer=ControlLayer.CLOUD,
            name="internet",
            attributes={"public_exposed": True, "cidr": "0.0.0.0/0"},
        ),
        SecurityNode(
            node_id="waf-pol",
            node_type=NodeType.WAF_POLICY,
            layer=ControlLayer.WAF,
            name="waf",
            attributes={"mode": waf_mode},
        ),
        SecurityNode(
            node_id="waf-rule-1",
            node_type=NodeType.WAF_RULE,
            layer=ControlLayer.WAF,
            name="sqli-rule",
            attributes={"rule_id": "942100", "tags": ["attack-sqli", "rce"]},
        ),
        SecurityNode(
            node_id="ep-orders",
            node_type=NodeType.CODE_ENDPOINT,
            layer=ControlLayer.CODE,
            name="GET /api/orders/:id",
            attributes={"path": "/api/orders/:id", "file": "app/orders.py", "line": 12},
        ),
        SecurityNode(
            node_id="sink-target",
            node_type=NodeType.CODE_SINK,
            layer=ControlLayer.CODE,
            name="orders_handler",
            attributes=sink_attrs,
        ),
        SecurityNode(
            node_id="ctr-app",
            node_type=NodeType.CONTAINER,
            layer=ControlLayer.HOST,
            name="orders-ctr",
            attributes={"privileged": False},
        ),
    ]
    for node in nodes:
        store.add_node(node)

    edges = [
        SecurityEdge("net-pub", "waf-pol", RelationType.ALLOWS_TRAFFIC),
        SecurityEdge("waf-pol", "ep-orders", RelationType.ALLOWS_TRAFFIC),
        SecurityEdge("waf-pol", "waf-rule-1", RelationType.HAS_RULE),
        SecurityEdge("ep-orders", "sink-target", RelationType.CALLS),
        SecurityEdge("ep-orders", "ctr-app", RelationType.DEPLOYED_ON),
    ]
    if include_edr:
        store.add_node(
            SecurityNode(
                node_id="edr-agent-1",
                node_type=NodeType.EDR_AGENT,
                layer=ControlLayer.EDR,
                name="wazuh-agent",
                attributes={"agent_status": "online"},
            )
        )
        store.add_node(
            SecurityNode(
                node_id="edr-pol-1",
                node_type=NodeType.EDR_POLICY,
                layer=ControlLayer.EDR,
                name="wazuh-policy",
                attributes={"policy_mode": edr_mode},
            )
        )
        edges.extend(
            [
                SecurityEdge("ctr-app", "edr-agent-1", RelationType.MONITORED_BY),
                SecurityEdge("edr-agent-1", "edr-pol-1", RelationType.DETECTED_BY),
            ]
        )

    for edge in edges:
        store.add_edge(edge)
    return store


class GateApplicabilityAndDetectionTests(unittest.TestCase):
    def test_primitive_inference_and_applicability_matrix(self) -> None:
        sqli = SecurityNode("s1", NodeType.CODE_SINK, ControlLayer.CODE, "s1", {"vuln_type": "SQLi"})
        idor = SecurityNode("s2", NodeType.CODE_SINK, ControlLayer.CODE, "s2", {"vuln_type": "IDOR"})
        cmdi = SecurityNode("s3", NodeType.CODE_SINK, ControlLayer.CODE, "s3", {"vuln_type": "CMD_INJECTION"})
        ssrf = SecurityNode("s4", NodeType.CODE_SINK, ControlLayer.CODE, "s4", {"vuln_type": "SSRF"})
        cve = SecurityNode("v1", NodeType.VULNERABILITY, ControlLayer.HOST, "CVE-2025-0001")
        iam = SecurityNode("r1", NodeType.IAM_ROLE, ControlLayer.IDENTITY, "admin-role")
        override = SecurityNode(
            "s5",
            NodeType.CODE_SINK,
            ControlLayer.CODE,
            "s5",
            {"vuln_type": "CMD_INJECTION", "primitive_type": "data_query"},
        )

        self.assertEqual(infer_anchor_primitive(sqli), PrimitiveType.DATA_QUERY)
        self.assertEqual(infer_anchor_primitive(idor), PrimitiveType.IDENTITY_ABUSE)
        self.assertEqual(infer_anchor_primitive(cmdi), PrimitiveType.CODE_EXEC)
        self.assertEqual(infer_anchor_primitive(ssrf), PrimitiveType.NETWORK_PIVOT)
        self.assertEqual(infer_anchor_primitive(cve), PrimitiveType.SUPPLY_CHAIN)
        self.assertEqual(infer_anchor_primitive(iam), PrimitiveType.IDENTITY_ABUSE)
        self.assertEqual(infer_anchor_primitive(override), PrimitiveType.DATA_QUERY)

        self.assertEqual(
            evaluate_gate_applicability(ControlLayer.EDR, PrimitiveType.DATA_QUERY),
            GateApplicability.BLIND,
        )
        self.assertEqual(
            evaluate_gate_applicability(ControlLayer.EDR, PrimitiveType.IDENTITY_ABUSE),
            GateApplicability.BLIND,
        )
        self.assertEqual(
            evaluate_gate_applicability(ControlLayer.EDR, PrimitiveType.CODE_EXEC),
            GateApplicability.APPLICABLE,
        )
        self.assertEqual(
            evaluate_gate_applicability(ControlLayer.WAF, PrimitiveType.IDENTITY_ABUSE),
            GateApplicability.BLIND,
        )
        self.assertEqual(
            evaluate_gate_applicability(ControlLayer.WAF, PrimitiveType.DATA_QUERY),
            GateApplicability.APPLICABLE,
        )
        for layer in (ControlLayer.HOST, ControlLayer.CLOUD):
            self.assertEqual(
                evaluate_gate_applicability(layer, PrimitiveType.DATA_QUERY),
                GateApplicability.BLIND,
            )
            self.assertEqual(
                evaluate_gate_applicability(layer, PrimitiveType.IDENTITY_ABUSE),
                GateApplicability.BLIND,
            )
            self.assertEqual(
                evaluate_gate_applicability(layer, PrimitiveType.CODE_EXEC),
                GateApplicability.APPLICABLE,
            )
            self.assertEqual(
                evaluate_gate_applicability(layer, PrimitiveType.SUPPLY_CHAIN),
                GateApplicability.APPLICABLE,
            )
            self.assertEqual(
                evaluate_gate_applicability(layer, PrimitiveType.NETWORK_PIVOT),
                GateApplicability.APPLICABLE,
            )

    def test_hardened_host_baseline_never_mitigates_app_layer_flaws_but_blocks_code_exec(
        self,
    ) -> None:
        def _attach_hardened_baseline(store: SecurityGraph) -> None:
            container = store.get_node("ctr-app")
            if container is None:
                self.fail("Expected ctr-app container node")
            container.attributes["egress_open"] = False
            container.attributes["readonly_rootfs"] = True
            container.attributes["privileged"] = False
            store.upsert_node(container)
            store.upsert_node(
                SecurityNode(
                    "base:non-root",
                    NodeType.BASELINE_CONTROL,
                    ControlLayer.HOST,
                    "Container runs as non-root with read-only rootfs",
                    {"status": "passed"},
                )
            )
            store.upsert_edge(
                SecurityEdge("ctr-app", "base:non-root", RelationType.HAS_BASELINE)
            )

        for vuln_type in ("IDOR", "AUTH_BYPASS", "SQLi"):
            with self.subTest(vuln_type=vuln_type):
                store = _build_workload_graph(
                    vuln_type=vuln_type, edr_mode="block", waf_mode="detection_only"
                )
                _attach_hardened_baseline(store)
                chains = WallbreakerDeductionEngine().deduce_all_sinks(store)
                self.assertEqual(len(chains), 1)
                chain = chains[0]
                self.assertNotEqual(chain.status.value, "mitigated")
                gates = {g.gate_id: g for g in chain.gates}
                for gid in ("gate-p2-persistence", "gate-p2-priv-esc"):
                    self.assertEqual(gates[gid].applicability, GateApplicability.BLIND)
                    self.assertEqual(gates[gid].verdict, GateVerdict.BYPASSED)

        # Execution-plane primitive (CMD_INJECTION) is still blocked by hardened host/egress controls.
        store_cmd = _build_workload_graph(
            vuln_type="CMD_INJECTION", edr_mode="detect_only", waf_mode="detection_only"
        )
        _attach_hardened_baseline(store_cmd)
        cmd_chains = WallbreakerDeductionEngine().deduce_all_sinks(store_cmd)
        self.assertEqual(len(cmd_chains), 1)
        self.assertEqual(cmd_chains[0].status.value, "mitigated")
        cmd_gates = {g.gate_id: g for g in cmd_chains[0].gates}
        for gid in ("gate-p2-persistence", "gate-p2-priv-esc"):
            self.assertEqual(cmd_gates[gid].applicability, GateApplicability.APPLICABLE)
            self.assertEqual(cmd_gates[gid].verdict, GateVerdict.BLOCKED)

    def test_blind_edr_never_prunes_app_layer_idor_or_sqli(self) -> None:
        for vuln_type in ("IDOR", "AUTH_BYPASS", "SQLi"):
            with self.subTest(vuln_type=vuln_type):
                store = _build_workload_graph(vuln_type=vuln_type, edr_mode="block")
                chains = WallbreakerDeductionEngine().deduce_all_sinks(store)
                self.assertEqual(len(chains), 1)
                chain = chains[0]
                self.assertFalse(chain.chain_id.endswith(":pruned-p1"))
                gates = {g.gate_id: g for g in chain.gates}
                edr_gate = gates["gate-p1-edr"]
                self.assertEqual(edr_gate.applicability, GateApplicability.BLIND)
                self.assertEqual(edr_gate.verdict, GateVerdict.BYPASSED)
                self.assertEqual(edr_gate.detection_coverage, DetectionCoverage.SILENT)
                self.assertIn("gate-p3-waf", gates)
                if vuln_type in ("IDOR", "AUTH_BYPASS"):
                    self.assertEqual(gates["gate-p3-waf"].applicability, GateApplicability.BLIND)
                    self.assertEqual(gates["gate-p3-waf"].verdict, GateVerdict.BYPASSED)
                    self.assertEqual(
                        gates["gate-p3-waf"].detection_coverage,
                        DetectionCoverage.SILENT,
                    )

    def test_applicable_edr_block_still_prunes_low_impact_cmdi_with_alerting_coverage(self) -> None:
        store = _build_workload_graph(vuln_type="CMD_INJECTION", edr_mode="block")
        chains = WallbreakerDeductionEngine().deduce_all_sinks(store)
        self.assertEqual(len(chains), 1)
        chain = chains[0]
        self.assertTrue(chain.chain_id.endswith(":pruned-p1"))
        edr_gate = chain.gates[0]
        self.assertEqual(edr_gate.applicability, GateApplicability.APPLICABLE)
        self.assertEqual(edr_gate.verdict, GateVerdict.BLOCKED)
        self.assertEqual(edr_gate.detection_coverage, DetectionCoverage.ALERTING)

    def test_edr_detect_only_separates_prevention_from_detection_coverage(self) -> None:
        store = _build_workload_graph(vuln_type="CMD_INJECTION", edr_mode="detect_only")
        chains = WallbreakerDeductionEngine().deduce_all_sinks(store)
        self.assertEqual(len(chains), 1)
        edr_gate = next(g for g in chains[0].gates if g.gate_id == "gate-p1-edr")
        self.assertEqual(edr_gate.applicability, GateApplicability.APPLICABLE)
        self.assertEqual(edr_gate.verdict, GateVerdict.BYPASSED)
        self.assertEqual(edr_gate.detection_coverage, DetectionCoverage.ALERTING)

        store_silent = _build_workload_graph(vuln_type="CMD_INJECTION", include_edr=False)
        chains_silent = WallbreakerDeductionEngine().deduce_all_sinks(store_silent)
        edr_silent = next(g for g in chains_silent[0].gates if g.gate_id == "gate-p1-edr")
        self.assertEqual(edr_silent.verdict, GateVerdict.BYPASSED)
        self.assertEqual(edr_silent.detection_coverage, DetectionCoverage.SILENT)

    def test_serialization_and_sarif_expose_applicability_and_detection_coverage(self) -> None:
        store = _build_workload_graph(vuln_type="IDOR", edr_mode="block")
        chains = WallbreakerDeductionEngine().deduce_all_sinks(store)
        serialized = _serialize_chain(chains[0])
        edr_json = next(g for g in serialized["gates"] if g["gate_id"] == "gate-p1-edr")
        self.assertEqual(edr_json["applicability"], "blind")
        self.assertEqual(edr_json["detection_coverage"], "silent")

        run_serialized = _serialize_run_chain(chains[0])
        run_edr = next(g for g in run_serialized["gates"] if g["gate_id"] == "gate-p1-edr")
        self.assertEqual(run_edr["applicability"], "blind")
        self.assertEqual(run_edr["detection_coverage"], "silent")

        ws_status = WorkspaceStatus(
            project_id="default",
            workspace_name="test-ws",
        )
        sarif = chains_to_sarif(ws_status, chains)
        evidences = sarif["runs"][0]["results"][0]["properties"]["evidences"]
        edr_ev = next(e for e in evidences if e["gate_id"] == "gate-p1-edr")
        self.assertEqual(edr_ev["applicability"], "blind")
        self.assertEqual(edr_ev["detection_coverage"], "silent")


if __name__ == "__main__":
    unittest.main()
