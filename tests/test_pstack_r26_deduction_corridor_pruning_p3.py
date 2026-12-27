"""Round 26 regression tests: corridor P3 anchor, pruning timestamps, P2/P3 fail-closed & batch errors."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from wallfacer.cli.app import main as cli_main
from wallfacer.deduction.engine import WallbreakerDeductionEngine
from wallfacer.deduction.engine_gates import (
    _is_precondition_satisfied,
    build_pruning_decision,
    evaluate_non_sink_p2_gates,
)
from wallfacer.deduction.engine_p3 import evaluate_p3_gates
from wallfacer.graph import SecurityGraph
from wallfacer.models import (
    ControlGate,
    ControlLayer,
    EpistemicState,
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
from wallfacer.service.pipeline import WorkspacePipelineService
from wallfacer.workspace.manager import LocalWorkspaceManager


class Round26CorridorP3AnchorTests(unittest.TestCase):
    def test_corridor_with_sqli_sink_and_blocking_waf_blocks_p3_waf_gate(self) -> None:
        graph = SecurityGraph()
        pid = "p"
        ep = SecurityNode(
            "ep:search",
            NodeType.CODE_ENDPOINT,
            ControlLayer.CODE,
            "GET /search",
            {"path": "/search"},
            project_id=pid,
        )
        sink = SecurityNode(
            "sink:sqli",
            NodeType.CODE_SINK,
            ControlLayer.CODE,
            "SQLi in search",
            {"vuln_type": "SQLi"},
            project_id=pid,
        )
        waf = SecurityNode(
            "waf:sqli-block",
            NodeType.WAF_POLICY,
            ControlLayer.WAF,
            "waf-sqli",
            {"mode": "block"},
            project_id=pid,
        )
        waf_rule = SecurityNode(
            "rule:942100",
            NodeType.WAF_RULE,
            ControlLayer.WAF,
            "SQLi detection rule",
            {"rule_id": "942100", "tags": ["sqli"], "msg": "SQL Injection Attack"},
            project_id=pid,
        )
        cj = SecurityNode(
            "cj:orders-db",
            NodeType.CROWN_JEWEL,
            ControlLayer.CLOUD,
            "orders-db",
            project_id=pid,
        )
        for node in (ep, sink, waf, waf_rule, cj):
            graph.upsert_node(node)
        graph.upsert_edge(SecurityEdge("ep:search", "sink:sqli", RelationType.CALLS, project_id=pid))
        graph.upsert_edge(SecurityEdge("sink:sqli", "cj:orders-db", RelationType.CAN_ACCESS, project_id=pid))
        graph.upsert_edge(SecurityEdge("ep:search", "waf:sqli-block", RelationType.PROTECTED_BY, project_id=pid))
        graph.upsert_edge(SecurityEdge("waf:sqli-block", "rule:942100", RelationType.HAS_RULE, project_id=pid))

        chains = WallbreakerDeductionEngine().deduce_from_crown_jewels(graph, project_id=pid)
        self.assertEqual(len(chains), 1)
        chain = chains[0]
        self.assertEqual(chain.target_node_id, "cj:orders-db")
        self.assertEqual(chain.anchor_node_id, "cj:orders-db")
        waf_gate = next(g for g in chain.gates if g.gate_id == "gate-p3-waf")
        self.assertEqual(waf_gate.verdict, GateVerdict.PARTIAL)
        self.assertIn("942100", waf_gate.description)
        assert chain.exploit_hypothesis is not None
        self.assertEqual(chain.exploit_hypothesis.vuln_type, "SQLi")

    def test_corridor_with_idor_sink_behind_auth_sets_p3_auth_partial(self) -> None:
        graph = SecurityGraph()
        pid = "p"
        ep = SecurityNode(
            "ep:user",
            NodeType.CODE_ENDPOINT,
            ControlLayer.CODE,
            "GET /users/{id}",
            {"path": "/users/{id}"},
            project_id=pid,
        )
        auth = SecurityNode(
            "auth:jwt",
            NodeType.AUTH_MIDDLEWARE,
            ControlLayer.CODE,
            "jwt-auth",
            {"enforced": True},
            project_id=pid,
        )
        sink = SecurityNode(
            "sink:idor",
            NodeType.CODE_SINK,
            ControlLayer.CODE,
            "IDOR in user fetch",
            {"vuln_type": "IDOR"},
            project_id=pid,
        )
        cj = SecurityNode(
            "cj:users-db",
            NodeType.CROWN_JEWEL,
            ControlLayer.CLOUD,
            "users-db",
            project_id=pid,
        )
        for node in (ep, auth, sink, cj):
            graph.upsert_node(node)
        graph.upsert_edge(SecurityEdge("ep:user", "auth:jwt", RelationType.GUARDED_BY_AUTH, project_id=pid))
        graph.upsert_edge(SecurityEdge("ep:user", "sink:idor", RelationType.CALLS, project_id=pid))
        graph.upsert_edge(SecurityEdge("sink:idor", "cj:users-db", RelationType.CAN_ACCESS, project_id=pid))

        chains = WallbreakerDeductionEngine().deduce_from_crown_jewels(graph, project_id=pid)
        self.assertEqual(len(chains), 1)
        auth_gate = next(g for g in chains[0].gates if g.gate_id == "gate-p3-auth")
        self.assertEqual(auth_gate.verdict, GateVerdict.PARTIAL)

    def test_corridor_with_stateful_confirmed_sink_upgrades_p3_waf_gate(self) -> None:
        graph = SecurityGraph()
        pid = "p"
        ep = SecurityNode(
            "ep:export",
            NodeType.CODE_ENDPOINT,
            ControlLayer.CODE,
            "GET /export",
            {"path": "/export"},
            project_id=pid,
        )
        sink = SecurityNode(
            "sink:stateful:exp",
            NodeType.CODE_SINK,
            ControlLayer.CODE,
            "Confirmed SQLi via WAF",
            {
                "vuln_type": "SQLi",
                "verified_by_stateful_session": True,
                "receipt_ids": ["rcpt-1"],
                "channel": "waf",
                "waf_traversed": True,
                "evidence_grade": "code_anchored",
            },
            evidence=(
                Evidence(
                    source="sandbox:stateful-session",
                    location="receipt:rcpt-1",
                    summary="HTTP 200 through WAF",
                    raw_ref="receipt:rcpt-1",
                ),
            ),
            provenance=GraphProvenance.AGENT_ANCHORED,
            review_status=ReviewStatus.CONFIRMED,
            project_id=pid,
        )
        cj = SecurityNode(
            "cj:export-db",
            NodeType.CROWN_JEWEL,
            ControlLayer.CLOUD,
            "export-db",
            project_id=pid,
        )
        for node in (ep, sink, cj):
            graph.upsert_node(node)
        graph.upsert_edge(SecurityEdge("ep:export", "sink:stateful:exp", RelationType.CALLS, project_id=pid))
        graph.upsert_edge(SecurityEdge("sink:stateful:exp", "cj:export-db", RelationType.CAN_ACCESS, project_id=pid))

        chains = WallbreakerDeductionEngine().deduce_from_crown_jewels(graph, project_id=pid)
        self.assertEqual(len(chains), 1)
        waf_gate = next(g for g in chains[0].gates if g.gate_id == "gate-p3-waf")
        self.assertEqual(waf_gate.verdict, GateVerdict.BYPASSED)
        self.assertEqual(waf_gate.verification_level, VerificationLevel.SANDBOX_CONFIRMED)
        self.assertEqual(waf_gate.epistemic_state, EpistemicState.VERIFIED)


class Round26PruningAndGatesTests(unittest.TestCase):
    def test_build_pruning_decision_captures_gate_node_layer_timestamp(self) -> None:
        graph = SecurityGraph()
        graph.upsert_node(
            SecurityNode(
                "waf:1",
                NodeType.WAF_POLICY,
                ControlLayer.WAF,
                "waf",
                {"collected_at": "2026-12-27T01:00:00Z"},
                project_id="p",
            )
        )
        graph.upsert_node(
            SecurityNode(
                "host:1",
                NodeType.HOST,
                ControlLayer.HOST,
                "host",
                {"collected_at": "2026-12-27T02:30:00Z"},
                project_id="p",
            )
        )
        gate = ControlGate(
            gate_id="gate-test",
            layer=ControlLayer.WAF,
            stage=KillChainStage.WAF_BYPASS,
            node_id="host:1",
            description="cross-layer gate",
            verdict=GateVerdict.BLOCKED,
        )
        decision = build_pruning_decision(gate, store=graph, project_id="p")
        self.assertEqual(decision.layers, ("host", "waf"))
        self.assertEqual(
            decision.layer_timestamps,
            {
                "waf": "2026-12-27T01:00:00Z",
                "host": "2026-12-27T02:30:00Z",
            },
        )

    def test_evaluate_non_sink_p2_gates_blames_unprotected_role_first(self) -> None:
        role_mfa = SecurityNode(
            "iam:mfa",
            NodeType.IAM_ROLE,
            ControlLayer.IDENTITY,
            "mfa-role",
            {"is_admin": False, "mfa_required": True},
            project_id="p",
        )
        role_nomfa = SecurityNode(
            "iam:nomfa",
            NodeType.IAM_ROLE,
            ControlLayer.IDENTITY,
            "nomfa-role",
            {"is_admin": False, "mfa_required": False},
            project_id="p",
        )
        gates = evaluate_non_sink_p2_gates(
            control_nodes=[],
            path_nodes=[role_mfa, role_nomfa],
            project_id="p",
            anchor_node_id="cj:1",
        )
        iam_gate = next(g for g in gates if g.gate_id == "gate-p2-iam")
        self.assertEqual(iam_gate.verdict, GateVerdict.BYPASSED)
        self.assertEqual(iam_gate.node_id, "iam:nomfa")

    def test_network_reachable_precondition_fails_closed_without_exposure_evidence(self) -> None:
        graph = SecurityGraph()
        internal_ingress = SecurityNode(
            "ing:internal",
            NodeType.INGRESS_ROUTE,
            ControlLayer.CLOUD,
            "internal-ingress",
            {"cidr": "10.20.0.0/16"},
            project_id="p",
        )
        ipv6_entry = SecurityNode(
            "net:ipv6",
            NodeType.NETWORK_ENTRY,
            ControlLayer.CLOUD,
            "ipv6-entry",
            {"cidr": "::/0"},
            project_id="p",
        )
        public_true = SecurityNode(
            "net:pub",
            NodeType.NETWORK_ENTRY,
            ControlLayer.CLOUD,
            "pub-entry",
            {"public": True},
            project_id="p",
        )
        public_exposed = SecurityNode(
            "net:pub-exp",
            NodeType.NETWORK_ENTRY,
            ControlLayer.CLOUD,
            "pub-exp",
            {"public_exposed": True},
            project_id="p",
        )
        self.assertFalse(
            _is_precondition_satisfied(
                "network_reachable",
                store=graph,
                project_id="p",
                context_nodes=[internal_ingress],
            )
        )
        for node in (ipv6_entry, public_true, public_exposed):
            self.assertTrue(
                _is_precondition_satisfied(
                    "network_reachable",
                    store=graph,
                    project_id="p",
                    context_nodes=[node],
                ),
                msg=f"expected True for {node.node_id}",
            )


class Round26P3PerimeterAndStatefulFailClosedTests(unittest.TestCase):
    def test_p3_perimeter_treats_ipv6_wildcard_as_public(self) -> None:
        graph = SecurityGraph()
        net = SecurityNode(
            "net:ipv6",
            NodeType.NETWORK_ENTRY,
            ControlLayer.CLOUD,
            "ipv6-public",
            {"cidr": "::/0", "public_exposed": False},
            project_id="p",
        )
        sink = SecurityNode(
            "sink:1",
            NodeType.CODE_SINK,
            ControlLayer.CODE,
            "sink",
            {"vuln_type": "SQLi"},
            project_id="p",
        )
        graph.upsert_node(net)
        graph.upsert_node(sink)
        gates, _ = evaluate_p3_gates(
            graph, ["net:ipv6", "sink:1"], sink, "p", "c1", min_confidence=0.75
        )
        perim = next(g for g in gates if g.gate_id == "gate-p3-perimeter")
        self.assertIn("Public Internet exposure", perim.description)
        self.assertIn("::/0", perim.description)

    def test_p3_stateful_missing_or_unknown_channel_does_not_upgrade_waf_gate(self) -> None:
        for channel in ("", "unknown"):
            with self.subTest(channel=channel):
                graph = SecurityGraph()
                attrs = {
                    "vuln_type": "SQLi",
                    "verified_by_stateful_session": True,
                    "receipt_ids": ["r1"],
                    "evidence_grade": "code_anchored",
                }
                if channel:
                    attrs["channel"] = channel
                sink = SecurityNode(
                    "sink:stateful:1",
                    NodeType.CODE_SINK,
                    ControlLayer.CODE,
                    "stateful sink",
                    attrs,
                    evidence=(
                        Evidence(
                            source="sandbox:stateful-session",
                            location="receipt:r1",
                            summary="HTTP 200",
                            raw_ref="receipt:r1",
                        ),
                    ),
                    provenance=GraphProvenance.AGENT_ANCHORED,
                    review_status=ReviewStatus.CONFIRMED,
                    project_id="p",
                )
                graph.upsert_node(sink)
                gates, _ = evaluate_p3_gates(
                    graph, ["sink:stateful:1"], sink, "p", "c1", min_confidence=0.75
                )
                waf_gate = next(g for g in gates if g.gate_id == "gate-p3-waf")
                self.assertNotEqual(waf_gate.verification_level, VerificationLevel.SANDBOX_CONFIRMED)
                self.assertNotEqual(waf_gate.epistemic_state, EpistemicState.VERIFIED)

        graph = SecurityGraph()
        sink_waf = SecurityNode(
            "sink:stateful:waf",
            NodeType.CODE_SINK,
            ControlLayer.CODE,
            "stateful waf sink",
            {
                "vuln_type": "SQLi",
                "verified_by_stateful_session": True,
                "receipt_ids": ["r2"],
                "channel": "waf",
                "evidence_grade": "code_anchored",
            },
            evidence=(
                Evidence(
                    source="sandbox:stateful-session",
                    location="receipt:r2",
                    summary="HTTP 200 via waf",
                    raw_ref="receipt:r2",
                ),
            ),
            provenance=GraphProvenance.AGENT_ANCHORED,
            review_status=ReviewStatus.CONFIRMED,
            project_id="p",
        )
        graph.upsert_node(sink_waf)
        gates_waf, _ = evaluate_p3_gates(
            graph, ["sink:stateful:waf"], sink_waf, "p", "c2", min_confidence=0.75
        )
        waf_gate_ok = next(g for g in gates_waf if g.gate_id == "gate-p3-waf")
        self.assertEqual(waf_gate_ok.verdict, GateVerdict.BYPASSED)
        self.assertEqual(waf_gate_ok.verification_level, VerificationLevel.SANDBOX_CONFIRMED)
        self.assertEqual(waf_gate_ok.epistemic_state, EpistemicState.VERIFIED)


class Round26BatchErrorReportingTests(unittest.TestCase):
    def test_run_stage_completion_reports_batch_errors_for_recon_and_audit(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws_dir = Path(tmp) / "ws"
            runs_dir = Path(tmp) / "runs"
            manager = LocalWorkspaceManager()
            ws = manager.init_workspace(str(ws_dir), name="r26-ws", project_id="r26")
            manager.save_workspace(ws)

            fake_recon_report = mock.Mock(
                agent_runs={},
                batch_errors=["batch-3: HTTP 429"],
                skipped_batches=[],
                to_dict=lambda: {"batch_errors": ["batch-3: HTTP 429"]},
            )
            fake_audit_report = mock.Mock(
                agent_runs={},
                batch_errors=["batch-1: HTTP 429"],
                skipped_batches=[],
                discovered_sink_ids=[],
                to_dict=lambda: {"batch_errors": ["batch-1: HTTP 429"]},
            )

            with (
                mock.patch.object(
                    WorkspacePipelineService,
                    "recon_config",
                    return_value=(fake_recon_report, []),
                ),
                mock.patch.object(
                    WorkspacePipelineService,
                    "audit_code",
                    return_value=(fake_audit_report, []),
                ),
            ):
                rc = cli_main(
                    [
                        "run",
                        "--workspace",
                        str(ws_dir),
                        "--recon-config",
                        "--audit-code",
                        "--runs-dir",
                        str(runs_dir),
                        "--format",
                        "json",
                    ]
                )
            self.assertEqual(rc, 0)
            progress_files = list(runs_dir.glob("*/progress.json"))
            self.assertEqual(len(progress_files), 1)
            progress = json.loads(progress_files[0].read_text(encoding="utf-8"))
            stages = {s["id"]: s["detail"] for s in progress.get("stages", [])}
            self.assertIn("1 batch error(s)", stages.get("recon", ""))
            self.assertIn("1 batch error(s)", stages.get("audit", ""))


if __name__ == "__main__":
    unittest.main()
