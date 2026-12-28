"""Unit tests for LocalRuleSandbox, Compose generation, and MinimalCostClosurePlanner."""

from __future__ import annotations

import http.server
import json
import threading
import unittest
from pathlib import Path
from typing import Any

from wallfacer.closure import MinimalCostClosurePlanner
from wallfacer.closure.brief import render_pr_closure_markdown
from wallfacer.deduction import WallbreakerDeductionEngine
from wallfacer.graph import DeterministicEntityAligner, SecurityGraph
from wallfacer.models import (
    AttackChain,
    ChainStatus,
    ControlGate,
    ControlLayer,
    Evidence,
    ExploitHypothesis,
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
    VerificationLevel,
    VerificationTask,
    VerificationTaskKind,
    WorkspaceConfig,
)
from wallfacer.sandbox import LocalRuleSandbox, generate_sandbox_compose
from wallfacer.sandbox.live import (
    LiveHttpSandbox,
    LiveProbe,
    LiveProbeProfile,
    ProbeResponse,
    evaluate_sink,
)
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


def _ev(loc: str = "test:1", summary: str = "evidence") -> Evidence:
    return Evidence(source="unit-test", location=loc, summary=summary)


def _make_chain(chain_id: str = "c-1") -> AttackChain:
    return AttackChain(
        chain_id,
        "sink-1",
        ["net-1", "ing-1", "ep-1", "sink-1"],
        gates=[
            ControlGate(
                gate_id="gate-p3-waf",
                layer=ControlLayer.WAF,
                stage=KillChainStage.WAF_BYPASS,
                description="WAF control",
                verdict=GateVerdict.PARTIAL,
                verification_level=VerificationLevel.STATIC_ANALYSIS,
            )
        ],
        exploit_hypothesis=ExploitHypothesis(
            vuln_type="SQLi",
            vector="query",
            entry_point="/api/items",
            minimal_payload="' OR '1'='1",
            expected_indicator="SQLITE_ERROR",
        ),
    )


def _chain_with_gate(
    *,
    verdict: GateVerdict = GateVerdict.PARTIAL,
    level: VerificationLevel = VerificationLevel.STATIC_ANALYSIS,
    vuln_type: str = "SQLi",
    entry_point: str = "/rest/products/search",
    node_id: str | None = "waf:1",
) -> tuple[AttackChain, ControlGate]:
    gate = ControlGate(
        gate_id="gate-p3-waf",
        layer=ControlLayer.WAF,
        stage=KillChainStage.WAF_BYPASS,
        description="WAF inspection",
        verdict=verdict,
        node_id=node_id,
        verification_level=level,
        evidences=[Evidence(source="waf-secrule", location="waf:1", summary="Candidate rule")],
    )
    chain = AttackChain(
        chain_id="chain-b3",
        target_node_id="sink:sqli:1",
        anchor_node_id="sink:sqli:1",
        path_node_ids=["net:public", "ep:get:/rest/products/search", "sink:sqli:1"],
        gates=[gate],
        project_id="proj-b3",
        exploit_hypothesis=ExploitHypothesis(
            vuln_type=vuln_type,
            vector="HTTP GET query q",
            entry_point=entry_point,
            minimal_payload="' OR 1=1--",
        ),
    )
    return chain, gate


class ClosureControlGateValidationTests(unittest.TestCase):
    """Regression tests for this domain."""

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


class LocalSandboxRedactionTests(unittest.TestCase):
    """Regression tests for this domain."""

    def test_local_sandbox_redacts_headers_and_payload(self) -> None:
        graph = SecurityGraph()
        chain = _make_chain()
        graph.save_chain(chain)
        sb = LocalRuleSandbox(graph)
        task = VerificationTask(
            intent_id="t-1",
            chain_id="c-1",
            gate_id="gate-p3-waf",
            kind=VerificationTaskKind.GATE_VERIFY,
            hypothesis=ExploitHypothesis(
                vuln_type="SQLi",
                vector="query",
                entry_point="/api/items",
                minimal_payload="api_key=stub-secret-aaa",
                expected_indicator="SQLITE_ERROR",
            ),
            probe_overrides={"headers": {"Authorization": "Bearer stub-bearer-token-bbb"}},
        )
        obs = sb.replay_task(chain, task)
        self.assertNotIn("stub-bearer-token-bbb", json.dumps(obs.runtime_artifacts["headers"]))
        self.assertNotIn("stub-secret-aaa", str(obs.runtime_artifacts["payload_tested"]))


class SinkEvaluationGuardTests(unittest.TestCase):
    """Regression tests for this domain."""

    def test_empty_or_invalid_sink_never_produces_false_blocked_or_closed(self) -> None:
        class _AllowHandler(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b"ok")

            def log_message(self, format: str, *args: Any) -> None:
                _ = (format, args)

        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _AllowHandler)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()

        try:
            graph = SecurityGraph()
            chain = _make_chain()
            graph.save_chain(chain)
            profile = LiveProbeProfile(
                profile_id="empty-sink",
                waf_base_url=f"http://127.0.0.1:{port}",
                direct_base_url=f"http://127.0.0.1:{port}",
                probes=(
                    LiveProbe(
                        probe_id="no-sink",
                        vuln_type="SQLi",
                        entry_point="/api/items",
                        params={"q": "1"},
                        sink={},
                    ),
                ),
            )
            sb = LiveHttpSandbox(profile=profile, store=graph)
            rem = RemediationOption(
                layer=ControlLayer.WAF,
                title="Patch",
                action_type="waf_virtual_patch",
                estimated_cost="low",
            )
            closure = sb.verify_closure(chain, rem)
            self.assertFalse(closure.closed)
            assert closure.replay_result is not None
            self.assertFalse(closure.replay_result.probe_executed)

            task = VerificationTask(
                intent_id="t-nosink",
                chain_id="c-1",
                gate_id="gate-p3-waf",
                kind=VerificationTaskKind.CLOSURE_REGRESSION,
                probe_overrides={"remediation": {"layer": "waf", "title": "Patch", "action_type": "waf_virtual_patch", "estimated_cost": "low"}},
            )
            obs = sb.replay_task(chain, task)
            self.assertEqual(obs.outcome, ObservationOutcome.INCONCLUSIVE)
            assert obs.replay_result is not None
            self.assertFalse(obs.replay_result.probe_executed)
            self.assertFalse(obs.runtime_artifacts["closure_verified"])
            self.assertTrue(
                any(ev.source == "live-target-probe:closure" for ev in obs.replay_result.evidences)
            )
        finally:
            server.shutdown()
            server.server_close()

    def test_evaluate_sink_handles_invalid_regex_and_blocks_static_sink_override(self) -> None:
        matched, reason = evaluate_sink(
            {"type": "body_regex", "value": "[unclosed"},
            ProbeResponse(url="http://127.0.0.1/x", status=200, body="test"),
        )
        self.assertFalse(matched)
        self.assertIn("invalid sink predicate", reason)

        graph = SecurityGraph()
        chain = _make_chain()
        graph.save_chain(chain)
        profile = LiveProbeProfile(
            profile_id="static",
            waf_base_url="http://127.0.0.1:8080",
            direct_base_url="http://127.0.0.1:18080",
            probes=(
                LiveProbe(
                    probe_id="sql-static",
                    vuln_type="SQLi",
                    entry_point="/api/items",
                    sink={"type": "body_regex", "value": "SQLITE_ERROR"},
                ),
            ),
        )
        sb = LiveHttpSandbox(profile=profile, store=graph)
        obs = sb.replay_task(
            chain,
            VerificationTask(
                intent_id="t-override-sink",
                chain_id="c-1",
                gate_id="gate-p3-waf",
                kind=VerificationTaskKind.GATE_VERIFY,
                probe_overrides={"sink": {"type": "status_in", "value": [200]}},
            ),
        )
        self.assertEqual(obs.outcome, ObservationOutcome.INCONCLUSIVE)
        self.assertEqual(obs.runtime_artifacts["reason"], "static_sink_override_rejected")


class LocalSandboxComposeSanitizationTests(unittest.TestCase):
    """Regression tests for this domain."""

    def test_local_sandbox_compose_sanitization_multirule_and_url_encoding(self) -> None:
        ws = WorkspaceConfig(project_id="demo\nevil_service:", name="demo", root_dir="/tmp")
        chain, _ = _chain_with_gate()
        compose = generate_sandbox_compose(ws, chain)
        self.assertIn("# Project: demo evil_service:", compose)
        self.assertNotIn("demo\nevil_service:", compose)

        store = SecurityGraph()
        store.upsert_node(
            SecurityNode(
                "sink:sqli:1",
                NodeType.CODE_SINK,
                ControlLayer.CODE,
                "db.query",
                {"vuln_type": "SQLi"},
                "p",
            )
        )
        store.upsert_node(
            SecurityNode(
                "ep:get:/rest/products/search",
                NodeType.CODE_ENDPOINT,
                ControlLayer.CODE,
                "GET /rest/products/search",
                {},
                "p",
            )
        )
        store.upsert_node(
            SecurityNode(
                "waf:1", NodeType.WAF_POLICY, ControlLayer.WAF, "WAF 1", {"mode": "detect"}, "p"
            )
        )
        store.upsert_node(
            SecurityNode(
                "waf:2", NodeType.WAF_POLICY, ControlLayer.WAF, "WAF 2", {"mode": "block"}, "p"
            )
        )
        store.upsert_node(
            SecurityNode(
                "rule:sqli",
                NodeType.WAF_RULE,
                ControlLayer.WAF,
                "Rule SQLi",
                {
                    "rule_id": "942100",
                    "action": "deny",
                    "variables": "ARGS",
                    "operator": "@detectSQLi",
                    "transforms": ["urlDecodeUni", "urlDecode"],
                },
                "p",
            )
        )
        store.upsert_edge(
            SecurityEdge("waf:1", "ep:get:/rest/products/search", RelationType.PROTECTED_BY, project_id="p")
        )
        store.upsert_edge(
            SecurityEdge("waf:2", "ep:get:/rest/products/search", RelationType.PROTECTED_BY, project_id="p")
        )
        store.upsert_edge(
            SecurityEdge("waf:2", "rule:sqli", RelationType.HAS_RULE, project_id="p")
        )

        sandbox = LocalRuleSandbox(store, project_id="p")
        double_encoded = AttackChain(
            chain_id="c-enc",
            target_node_id="sink:sqli:1",
            anchor_node_id="sink:sqli:1",
            path_node_ids=["waf:1", "waf:2", "ep:get:/rest/products/search", "sink:sqli:1"],
            project_id="p",
            exploit_hypothesis=ExploitHypothesis(
                vuln_type="SQLi",
                vector="HTTP query",
                entry_point="/rest/products/search",
                minimal_payload="%2527%20UNION%20SELECT%201",
            ),
        )
        res = sandbox.replay_chain(double_encoded)
        self.assertTrue(res.waf_blocked)
        self.assertIn("942100", res.matched_rule_ids)


class ClosurePlannerDedupeTests(unittest.TestCase):
    """Closure planner must dedupe WAF options and refuse unproven closures."""

    def test_closure_planner_dedupes_waf_options_and_rejects_fake_replay(self) -> None:
        planner = MinimalCostClosurePlanner()
        chain, _ = _chain_with_gate(
            vuln_type="XSS", entry_point="/search?q=1.*", node_id="waf:1"
        )
        chain.gates.append(
            ControlGate(
                gate_id="gate-p3-waf-2",
                layer=ControlLayer.WAF,
                stage=KillChainStage.WAF_BYPASS,
                description="dup waf",
                verdict=GateVerdict.BYPASSED,
                node_id="waf:1",
                evidences=[Evidence(source="test", location="waf:2", summary="bypass")],
            )
        )
        options = planner.plan_remediations(chain)
        waf_opts = [o for o in options if o.action_type == "waf_virtual_patch"]
        self.assertEqual(len(waf_opts), 1)
        self.assertIn("@detectXSS", waf_opts[0].patch_preview)
        self.assertIn(r"/search?q=1.*", waf_opts[0].patch_preview)

        class _NoReplaySandbox:
            def verify_closure(
                self, c: AttackChain, remediation: RemediationOption
            ) -> ProofOfClosureResult:
                return ProofOfClosureResult(
                    chain_id="wrong-chain",
                    remediation=remediation,
                    closed=True,
                    replay_result=SandboxReplayResult(
                        chain_id=c.chain_id,
                        gate_id="g",
                        waf_blocked=True,
                        sink_triggered=False,
                        probe_executed=False,
                    ),
                )

        proof = planner.close_chain(chain, waf_opts[0], _NoReplaySandbox())  # type: ignore[arg-type]
        self.assertFalse(proof.closed)
        self.assertNotEqual(chain.status, ChainStatus.CLOSED)


if __name__ == "__main__":
    unittest.main()
