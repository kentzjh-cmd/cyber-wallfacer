"""Regression tests for Batch 2: evidence closure, agent write-back, and deduction correctness."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from wallfacer.agentcore import AgentGuardrailError, RegexRedactor, ToolInputError
from wallfacer.agentcore.code_tools import CodeAuditSessionState, ReadCodeContextTool
from wallfacer.agentcore.code_write_tools import RecordCodeFindingTool, ReviewAstFindingTool
from wallfacer.agentcore.config_tools import RecordConfigFindingTool
from wallfacer.agentcore.graph_tools import RecordGateVerdictTool
from wallfacer.agentcore.strategist_tools import (
    DispatchVerificationTaskTool,
    RecordVerifiedGateVerdictTool,
)
from wallfacer.closure import MinimalCostClosurePlanner
from wallfacer.closure.brief import build_remediation_brief, render_pr_closure_markdown
from wallfacer.deduction import WallbreakerDeductionEngine
from wallfacer.deduction.blackboard import CollaborationBlackboard
from wallfacer.deduction.collab_telemetry import _build_gate_from_observation
from wallfacer.deduction.collaboration import AsyncCollaborationCoordinator, _CoordinatorSession
from wallfacer.deduction.cve_verifier import (
    check_package_code_reachability,
    deduce_cve_chains,
)
from wallfacer.deduction.engine_gates import (
    evaluate_edge_preconditions,
    evaluate_edr_gate,
    evaluate_non_sink_p2_gates,
    evaluate_p2_gates,
)
from wallfacer.deduction.engine_paths import find_forward_paths
from wallfacer.graph import SecurityGraph
from wallfacer.graph.exploration import ExplorationGraph
from wallfacer.graph.neo4j_store import _deserialize_chain, _serialize_chain
from wallfacer.models import (
    AnchorMode,
    AttackChain,
    ChainStatus,
    ControlGate,
    ControlLayer,
    DetectionCoverage,
    EdrProfile,
    EntryContract,
    Evidence,
    ExecutionObservation,
    GateApplicability,
    GateVerdict,
    KillChainStage,
    NodeType,
    ObservationOutcome,
    ProofOfClosureResult,
    RelationType,
    RemediationOption,
    SandboxReplayResult,
    SandboxTier,
    SecurityEdge,
    SecurityNode,
    SinkCriteria,
    VerificationContext,
    VerificationLevel,
    WafProfile,
)
from wallfacer.sandbox.local import LocalRuleSandbox
from wallfacer.sandbox.runtime_cve import is_version_fixed
from wallfacer.service.pipeline import WorkspacePipelineService
from wallfacer.workspace import LocalWorkspaceManager


def _ev(loc: str = "test:1", summary: str = "evidence") -> Evidence:
    return Evidence(source="unit-test", location=loc, summary=summary)


class Neo4jAndClosureInvariantsTests(unittest.TestCase):
    def test_neo4j_chain_serialization_round_trip_preserves_anchor_and_gate_fields(self) -> None:
        gate = ControlGate(
            gate_id="gate-p1-edr",
            layer=ControlLayer.EDR,
            stage=KillChainStage.EDR_EVASION,
            description="EDR blind to identity abuse",
            verdict=GateVerdict.BYPASSED,
            applicability=GateApplicability.BLIND,
            detection_coverage=DetectionCoverage.SILENT,
            requires_all=("credential_exposed",),
            evidences=[_ev("edr:1", "blind")],
        )
        chain = AttackChain(
            chain_id="p:c1",
            project_id="p",
            target_node_id="role-admin",
            path_node_ids=["role-admin"],
            gates=[gate],
            status=ChainStatus.EXPLOITABLE,
            anchor_mode=AnchorMode.IDENTITY,
        )
        raw = _serialize_chain(chain)
        restored = _deserialize_chain(raw)
        self.assertEqual(restored.anchor_mode, AnchorMode.IDENTITY)
        self.assertEqual(restored.gates[0].applicability, GateApplicability.BLIND)
        self.assertEqual(restored.gates[0].detection_coverage, DetectionCoverage.SILENT)
        self.assertEqual(restored.gates[0].requires_all, ("credential_exposed",))

    def test_attack_chain_closed_invariants_and_sandbox_tier_level(self) -> None:
        with self.assertRaises(ValueError):
            AttackChain(
                chain_id="c-empty",
                target_node_id="s1",
                path_node_ids=["s1"],
                status=ChainStatus.CLOSED,
                closure_evidences=[],
            )

        chain = AttackChain(chain_id="c-1", target_node_id="s1", path_node_ids=["s1"])
        with self.assertRaises(ValueError):
            chain.mark_closed([Evidence(source=" ", location="x", summary="y")])

        chain.mark_closed([_ev()], sandbox_tier=SandboxTier.RULE)
        self.assertEqual(chain.status, ChainStatus.CLOSED)
        self.assertEqual(chain.verification_level, VerificationLevel.STATIC_ANALYSIS)

        chain2 = AttackChain(chain_id="c-2", target_node_id="s1", path_node_ids=["s1"])
        chain2.mark_closed([_ev()], sandbox_tier=SandboxTier.LAB)
        self.assertEqual(chain2.verification_level, VerificationLevel.SANDBOX_CONFIRMED)

    def test_close_chain_rejects_failed_control_and_normalizes_proof_closed_flag(self) -> None:
        chain = AttackChain(
            chain_id="c-ctrl",
            target_node_id="s1",
            path_node_ids=["s1"],
            status=ChainStatus.EXPLOITABLE,
            gates=[
                ControlGate(
                    gate_id="gate-p3-waf",
                    layer=ControlLayer.WAF,
                    stage=KillChainStage.WAF_BYPASS,
                    description="waf bypassed",
                    verdict=GateVerdict.BYPASSED,
                    evidences=[_ev()],
                )
            ],
        )
        remediation = RemediationOption(
            layer=ControlLayer.WAF,
            title="Virtual patch",
            action_type="waf_virtual_patch",
            estimated_cost="low",
        )

        class _FailedControlSandbox:
            def verify_closure(
                self, c: AttackChain, r: RemediationOption
            ) -> ProofOfClosureResult:
                return ProofOfClosureResult(
                    chain_id=c.chain_id,
                    remediation=r,
                    closed=True,
                    replay_result=SandboxReplayResult(
                        chain_id=c.chain_id,
                        gate_id="gate-p3-waf",
                        waf_blocked=True,
                        sink_triggered=False,
                        probe_executed=True,
                        sandbox_tier=SandboxTier.LAB,
                    ),
                    evidences=(_ev(),),
                    control_passed=False,
                )

        proof = MinimalCostClosurePlanner().close_chain(
            chain, remediation, _FailedControlSandbox()  # type: ignore[arg-type]
        )
        self.assertFalse(proof.closed)
        self.assertNotEqual(chain.status, ChainStatus.CLOSED)
        md = render_pr_closure_markdown(chain, proof)
        self.assertIn("NOT CLOSED", md)

    def test_brief_preserves_external_path_and_includes_partial_gates(self) -> None:
        graph = SecurityGraph()
        graph.upsert_node(
            SecurityNode(
                node_id="ep-1",
                node_type=NodeType.CODE_ENDPOINT,
                layer=ControlLayer.CODE,
                name="GET /internal/orders",
                attributes={"route": "/internal/orders", "method": "GET"},
            )
        )
        chain = AttackChain(
            chain_id="c-brief",
            target_node_id="sink-1",
            path_node_ids=["ep-1", "sink-1"],
            gates=[
                ControlGate(
                    gate_id="gate-p3-waf",
                    layer=ControlLayer.WAF,
                    stage=KillChainStage.WAF_BYPASS,
                    description="partial waf",
                    verdict=GateVerdict.PARTIAL,
                    evidences=[_ev()],
                )
            ],
        )
        ctx = VerificationContext(
            chain_id="c-brief",
            project_id="default",
            entry=EntryContract(
                external_path="/api/v1/orders",
                backend_path="/internal/orders",
                allowed_methods=("GET",),
            ),
            waf=WafProfile(),
            edr=EdrProfile(),
            sink=SinkCriteria(
                sink_node_id="sink-1",
                name="execute",
                file="app.py",
                line=10,
                end_line=12,
                vuln_type="SQLi",
            ),
        )
        brief = build_remediation_brief(chain, store=graph, context=ctx)
        self.assertEqual(brief["entry"]["route"], "/api/v1/orders")
        self.assertEqual([g["gate_id"] for g in brief["failed_gates"]], ["gate-p3-waf"])

    def test_pipeline_close_chains_skips_closed_unconditionally(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            mgr = LocalWorkspaceManager()
            ws = mgr.init_workspace(tmp, "p-close", project_id="p-close")
            graph = SecurityGraph()
            closed_chain = AttackChain(
                chain_id="p-close:c1",
                project_id="p-close",
                target_node_id="s1",
                path_node_ids=["s1"],
                status=ChainStatus.CLOSED,
                verification_level=VerificationLevel.SANDBOX_CONFIRMED,
                closure_evidences=[_ev()],
            )
            svc = WorkspacePipelineService(manager=mgr)
            _, proofs = svc.close_chains(
                ws,
                graph,
                [closed_chain],
                apply_sandbox=True,
                only_exploitable=True,
            )
            self.assertEqual(proofs, [])


class AgentWriteBackGuardrailsTests(unittest.TestCase):
    def test_config_recon_two_call_protected_attr_bypass_blocked(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cfg = root / "nginx.conf"
            cfg.write_text("server {\n  listen 80;\n}\n", encoding="utf-8")
            graph = SecurityGraph()
            graph.upsert_node(
                SecurityNode(
                    node_id="waf-1",
                    node_type=NodeType.WAF_POLICY,
                    layer=ControlLayer.WAF,
                    name="waf-1",
                    attributes={"mode": "on"},  # deterministic node without "detector"
                )
            )
            tool = RecordConfigFindingTool(graph, "default", root, RegexRedactor())
            base_args = {
                "node_id": "waf-1",
                "node_type": "waf_policy",
                "layer": "waf",
                "name": "waf-1",
                "file_path": "nginx.conf",
                "start_line": 1,
                "end_line": 3,
                "summary": "inspect waf",
                "attributes": {"mode": "off"},
            }
            tool.execute(base_args)
            tool.execute(base_args)
            node = graph.get_node("waf-1")
            assert node is not None
            self.assertEqual(node.attributes["mode"], "on")

    def test_code_tools_span_cap_and_write_guardrails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            app = root / "app.py"
            app.write_text("\n".join(f"line_{i} = {i}" for i in range(1, 301)), encoding="utf-8")
            session = CodeAuditSessionState()
            redactor = RegexRedactor()
            reader = ReadCodeContextTool(root, redactor, session=session)
            res = reader.execute({"path": "app.py", "start_line": 1, "end_line": 300})
            self.assertTrue(res["truncated"])
            self.assertLessEqual(res["end_line"], 200)
            self.assertTrue(session.has_read_range(app, 1, res["end_line"]))
            self.assertFalse(session.has_read_range(app, 250, 250))

            graph = SecurityGraph()
            graph.upsert_node(
                SecurityNode("waf-node", NodeType.WAF_POLICY, ControlLayer.WAF, "waf")
            )
            graph.upsert_node(
                SecurityNode(
                    "sink-1",
                    NodeType.CODE_SINK,
                    ControlLayer.CODE,
                    "sink",
                    {"file": "app.py", "line": 50, "end_line": 52, "vuln_type": "SQLi"},
                )
            )
            writer = RecordCodeFindingTool(graph, "default", root, redactor, session=session)
            with self.assertRaises(ToolInputError):
                writer.execute(
                    {
                        "file_path": "app.py",
                        "start_line": 5,
                        "end_line": None,
                        "vuln_type": "SQLi",
                        "sink_name": "exec",
                        "summary": "bad",
                        "sink_id": "waf-node",
                        "evidence_refs": ["app.py:5-5"],
                    }
                )

            reviewer = ReviewAstFindingTool(graph, "default", root, redactor, session=session)
            with self.assertRaises(ToolInputError):
                reviewer.execute(
                    {
                        "sink_id": "sink-1",
                        "verdict": "false_positive",
                        "file_path": "app.py",
                        "start_line": 5,
                        "reason": "wrong line cited",
                        "evidence_refs": ["app.py:5-5"],
                    }
                )

    def test_gate_verdict_tools_block_waf_layer_substitution_and_bad_priority(self) -> None:
        graph = SecurityGraph()
        chain = AttackChain(
            chain_id="c-waf",
            target_node_id="s1",
            path_node_ids=["s1"],
            gates=[
                ControlGate(
                    gate_id="gate-p3-waf",
                    layer=ControlLayer.WAF,
                    stage=KillChainStage.WAF_BYPASS,
                    description="waf",
                    verdict=GateVerdict.PARTIAL,
                    evidences=[_ev()],
                )
            ],
        )
        graph.save_chain(chain)
        tool = RecordGateVerdictTool(graph, "default")
        with self.assertRaises(AgentGuardrailError):
            tool.execute(
                {
                    "chain_id": "c-waf",
                    "gate_id": "gate-p3-waf",
                    "layer": "code",
                    "stage": "waf_bypass",
                    "verdict": "blocked",
                    "verification_level": "static_analysis",
                    "description": "re-layered",
                    "evidences": [{"source": "s", "location": "l", "summary": "ok"}],
                }
            )

        bb = CollaborationBlackboard(store=graph, project_id="default")
        bb.register_chain(chain)
        dispatch_tool = DispatchVerificationTaskTool(bb)
        with self.assertRaises(ToolInputError):
            dispatch_tool.execute({"chain_id": "c-waf", "gate_id": "gate-p3-waf", "priority": 0})

        strat_tool = RecordVerifiedGateVerdictTool(bb)
        with self.assertRaises(AgentGuardrailError):
            strat_tool.execute(
                {
                    "chain_id": "c-waf",
                    "gate_id": "gate-p3-waf",
                    "layer": "code",
                    "stage": "waf_bypass",
                    "verdict": "blocked",
                    "verification_level": "static_analysis",
                    "description": "re-layered",
                    "evidences": [{"source": "s", "location": "l", "summary": "ok"}],
                }
            )


class DeductionAndCveCorrectnessTests(unittest.TestCase):
    def test_idor_with_generic_auth_middleware_is_partial_not_blocked(self) -> None:
        graph = SecurityGraph()
        graph.upsert_node(
            SecurityNode("ep-idor", NodeType.CODE_ENDPOINT, ControlLayer.CODE, "/orders/{id}", {"path": "/orders/{id}"})
        )
        graph.upsert_node(
            SecurityNode("auth-jwt", NodeType.AUTH_MIDDLEWARE, ControlLayer.CODE, "jwt", {"enforced": True})
        )
        graph.upsert_node(
            SecurityNode(
                "sink-idor",
                NodeType.CODE_SINK,
                ControlLayer.CODE,
                "get_order",
                {"vuln_type": "IDOR", "file": "app.py", "line": 12},
            )
        )
        graph.upsert_edge(SecurityEdge("ep-idor", "auth-jwt", RelationType.GUARDED_BY_AUTH))
        graph.upsert_edge(SecurityEdge("ep-idor", "sink-idor", RelationType.CALLS))
        chains = WallbreakerDeductionEngine().deduce_chains(graph, "sink-idor")
        self.assertEqual(len(chains), 1)
        auth_gate = next(g for g in chains[0].gates if g.gate_id == "gate-p3-auth")
        self.assertEqual(auth_gate.verdict, GateVerdict.PARTIAL)

    def test_edr_scoping_non_sink_p2_netpol_and_edge_preconditions(self) -> None:
        graph = SecurityGraph()
        sink = SecurityNode("sink-1", NodeType.CODE_SINK, ControlLayer.CODE, "exec")
        rt_unmonitored = SecurityNode("rt-app", NodeType.CONTAINER, ControlLayer.HOST, "app", {"namespace": "app-ns", "readonly_rootfs": True, "egress_open": True})
        rt_downstream = SecurityNode("rt-db", NodeType.HOST, ControlLayer.HOST, "db", {"namespace": "db-ns"})
        edr_agent = SecurityNode("edr-db", NodeType.EDR_AGENT, ControlLayer.EDR, "edr", {"agent_status": "online"})
        edr_pol = SecurityNode("pol-db", NodeType.EDR_POLICY, ControlLayer.EDR, "block", {"mode": "block"})
        netpol_other = SecurityNode("np-db", NodeType.CLOUD_RESOURCE, ControlLayer.CLOUD, "np-db", {"kind": "NetworkPolicy", "namespace": "db-ns", "egress_restricted": True})
        role_ok = SecurityNode("role-mfa", NodeType.IAM_ROLE, ControlLayer.IDENTITY, "role-mfa", {"mfa_required": True, "is_admin": False})
        role_nomfa = SecurityNode("role-nomfa", NodeType.IAM_ROLE, ControlLayer.IDENTITY, "role-nomfa", {"mfa_required": False, "is_admin": True})
        isolated_entry = SecurityNode("net-iso", NodeType.NETWORK_ENTRY, ControlLayer.CLOUD, "iso", {"isolated": True})
        for n in (sink, rt_unmonitored, rt_downstream, edr_agent, edr_pol, netpol_other, role_ok, role_nomfa, isolated_entry):
            graph.upsert_node(n)
        graph.upsert_edge(SecurityEdge("sink-1", "rt-app", RelationType.DEPLOYED_ON))
        graph.upsert_edge(SecurityEdge("rt-app", "rt-db", RelationType.CAN_ACCESS))
        graph.upsert_edge(SecurityEdge("rt-db", "edr-db", RelationType.MONITORED_BY))
        graph.upsert_edge(SecurityEdge("edr-db", "pol-db", RelationType.PROTECTED_BY))

        # Downstream hardened EDR must NOT mark unmonitored anchor runtime as BLOCKED.
        edr_gate = evaluate_edr_gate(
            graph, "sink-1", [rt_unmonitored, rt_downstream, edr_agent, edr_pol], "default", min_confidence=0.75
        )
        self.assertEqual(edr_gate.verdict, GateVerdict.BYPASSED)

        # NetworkPolicy in db-ns must NOT protect container in app-ns.
        p2_gates = evaluate_p2_gates([rt_unmonitored, netpol_other], "default", "sink-1")
        pers = next(g for g in p2_gates if g.gate_id == "gate-p2-persistence")
        self.assertEqual(pers.verdict, GateVerdict.BYPASSED)

        # Non-sink P2 must include BOTH runtime and IAM gates.
        non_sink_gates = evaluate_non_sink_p2_gates(
            [rt_unmonitored], [rt_unmonitored, role_nomfa], "default", "rt-app"
        )
        gate_ids = {g.gate_id for g in non_sink_gates}
        self.assertIn("gate-p2-persistence", gate_ids)
        self.assertIn("gate-p2-iam", gate_ids)

        # Edge preconditions: isolated entry is not network_reachable; no_mfa scopes to target role.
        edge = SecurityEdge(
            "rt-app",
            "role-mfa",
            RelationType.CAN_ASSUME_ROLE,
            requires_all=("network_reachable", "no_mfa"),
        )
        precond_gates = evaluate_edge_preconditions(
            store=graph,
            path_edges=[edge],
            context_nodes=[isolated_entry, role_ok, role_nomfa],
            project_id="default",
        )
        self.assertEqual(precond_gates[0].verdict, GateVerdict.BLOCKED)

    def test_find_forward_paths_deduplicates_parallel_edges_and_caps_paths(self) -> None:
        graph = SecurityGraph()
        for nid in ("a", "b", "c"):
            graph.upsert_node(SecurityNode(nid, NodeType.HOST, ControlLayer.HOST, nid))
        graph.upsert_edge(SecurityEdge("a", "b", RelationType.CAN_ACCESS))
        graph.upsert_edge(SecurityEdge("a", "b", RelationType.ALLOWS_TRAFFIC))
        graph.upsert_edge(SecurityEdge("b", "c", RelationType.CAN_ACCESS))
        paths = find_forward_paths(graph, "a", "default", min_confidence=0.75, max_paths=10)
        self.assertEqual(paths, [["a", "b", "c"]])

    def test_cve_version_comparison_readonly_rootfs_and_truncation(self) -> None:
        self.assertFalse(is_version_fixed("3.0.11-1~deb12u1", "3.0.11-1~deb12u2"))
        self.assertTrue(is_version_fixed("3.0.11-1~deb12u2", "3.0.11-1~deb12u2"))
        self.assertTrue(is_version_fixed("1:1.0.0", "2.0.0"))
        self.assertFalse(is_version_fixed("1.0.0~rc1", "1.0.0"))

        graph = SecurityGraph()
        wl = SecurityNode(
            "wl-1",
            NodeType.CONTAINER,
            ControlLayer.HOST,
            "wl-1",
            {"readonly_rootfs": True, "privileged": False},
        )
        cve = SecurityNode(
            "cve-1",
            NodeType.VULNERABILITY,
            ControlLayer.HOST,
            "CVE-2024-0001",
            {
                "cve_id": "CVE-2024-0001",
                "package_name": "openssl",
                "installed_version": "3.0.11-1~deb12u1",
                "fixed_version": "3.0.11-1~deb12u2",
                "severity": "HIGH",
            },
        )
        baseline = SecurityNode(
            "base-1",
            NodeType.BASELINE_CONTROL,
            ControlLayer.HOST,
            "cis-hardened",
            {"status": "pass"},
        )
        net = SecurityNode("net-1", NodeType.NETWORK_ENTRY, ControlLayer.CLOUD, "public")
        for n in (wl, cve, baseline, net):
            graph.upsert_node(n)
        graph.upsert_edge(SecurityEdge("net-1", "wl-1", RelationType.EXPOSES))
        graph.upsert_edge(SecurityEdge("wl-1", "cve-1", RelationType.HAS_VULNERABILITY))
        graph.upsert_edge(SecurityEdge("wl-1", "base-1", RelationType.HAS_BASELINE))
        chains = deduce_cve_chains(graph, project_id="default")
        self.assertEqual(len(chains), 1)
        self.assertEqual(chains[0].status, ChainStatus.MITIGATED)

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for idx in range(3):
                (root / f"f{idx}.py").write_text("x = 1\n", encoding="utf-8")
            with patch("wallfacer.deduction.cve_verifier._MAX_SCAN_FILES", 2):
                found, _ = check_package_code_reachability("requests", [root])
            self.assertIsNone(found)

    def test_blackboard_coverage_signature_gate_preservation_and_chain_needs_verify(self) -> None:
        graph = SecurityGraph()
        expl = ExplorationGraph(project_id="default")
        gate = ControlGate(
            gate_id="gate-p1-edr",
            layer=ControlLayer.EDR,
            stage=KillChainStage.EDR_EVASION,
            description="edr",
            verdict=GateVerdict.UNKNOWN,
            applicability=GateApplicability.BLIND,
            detection_coverage=DetectionCoverage.SILENT,
            requires_all=("privileged_runtime",),
            evidences=[_ev()],
        )
        chain = AttackChain(
            chain_id="c-bb",
            target_node_id="s1",
            path_node_ids=["s1"],
            gates=[gate],
        )
        graph.save_chain(chain)
        bb = CollaborationBlackboard(store=graph, project_id="default", exploration=expl)
        bb.register_chain(chain)
        obs_inc = ExecutionObservation(
            task_id="t1",
            chain_id="c-bb",
            gate_id="gate-p1-edr",
            outcome=ObservationOutcome.INCONCLUSIVE,
            evidences=(_ev("sb", "inconclusive"),),
        )
        bb.record_observation(obs_inc)
        sig_after_first = bb.coverage_signature()
        self.assertEqual(sig_after_first[3], 0)  # INCONCLUSIVE does not count as a knowledge fact
        bb.record_observation(
            ExecutionObservation(
                task_id="t2",
                chain_id="c-bb",
                gate_id="gate-p1-edr",
                outcome=ObservationOutcome.ENV_ERROR,
                evidences=(_ev("sb", "env error"),),
            )
        )
        self.assertEqual(bb.coverage_signature(), sig_after_first)

        rebuilt = _build_gate_from_observation(
            chain,
            obs_inc,
            default_stage=KillChainStage.EDR_EVASION,
            verdict=GateVerdict.UNKNOWN,
            description="inconclusive",
            verification_level=VerificationLevel.STATIC_ANALYSIS,
        )
        self.assertEqual(rebuilt.applicability, GateApplicability.BLIND)
        self.assertEqual(rebuilt.detection_coverage, DetectionCoverage.SILENT)
        self.assertEqual(rebuilt.requires_all, ("privileged_runtime",))

        updated_chain, _ = bb.apply_verified_gate(
            "c-bb",
            ControlGate(
                gate_id="gate-p1-edr",
                layer=ControlLayer.EDR,
                stage=KillChainStage.EDR_EVASION,
                description="confirmed",
                verdict=GateVerdict.BYPASSED,
                evidences=[_ev("sb2", "bypassed")],
            ),
        )
        self.assertEqual(updated_chain.gates[0].applicability, GateApplicability.BLIND)
        self.assertEqual(updated_chain.gates[0].detection_coverage, DetectionCoverage.SILENT)
        self.assertEqual(updated_chain.gates[0].requires_all, ("privileged_runtime",))

        coord = AsyncCollaborationCoordinator(store=graph, sandbox=LocalRuleSandbox(graph))
        state = _CoordinatorSession(
            coordinator=coord,
            blackboard=bb,
            executor=None,  # type: ignore[arg-type]
            det_strategist=None,  # type: ignore[arg-type]
            strategist=None,
            run_started=0.0,
            deadline=10.0,
        )
        mitigated = AttackChain(
            chain_id="c-mit",
            target_node_id="s1",
            path_node_ids=["s1"],
            gates=[
                ControlGate(
                    gate_id="g1",
                    layer=ControlLayer.EDR,
                    stage=KillChainStage.EDR_EVASION,
                    description="blocked",
                    verdict=GateVerdict.BLOCKED,
                    evidences=[_ev()],
                )
            ],
            status=ChainStatus.MITIGATED,
        )
        self.assertFalse(state._chain_needs_verification(mitigated))


if __name__ == "__main__":
    unittest.main()
