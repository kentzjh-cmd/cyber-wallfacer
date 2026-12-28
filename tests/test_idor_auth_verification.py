"""Unit tests for IDOR/BOLA & auth-bypass taxonomy, code-audit hints, differential live verification, and closure."""

from __future__ import annotations

import http.server
import json
import threading
import unittest
from typing import Any

from wallfacer.closure import MinimalCostClosurePlanner
from wallfacer.deduction import WallbreakerDeductionEngine
from wallfacer.deduction.code_audit import CodeAuditAgent
from wallfacer.graph import SecurityGraph
from wallfacer.models import (
    AttackChain,
    ChainStatus,
    ControlGate,
    ControlLayer,
    ExploitHypothesis,
    GateVerdict,
    KillChainStage,
    NodeType,
    RelationType,
    SecurityEdge,
    SecurityNode,
    VulnType,
)
from wallfacer.sandbox.auth_session import build_auth_session_provider
from wallfacer.sandbox.live import LiveHttpSandbox
from wallfacer.sandbox.probe_profile import BenignControlSpec, LiveProbe, LiveProbeProfile
from wallfacer.vulns import classify_vuln_type, normalize_vuln_type


class _IdorTargetState:
    def __init__(self) -> None:
        self.enforce_ownership = False
        self.resource_exists = True


def _make_idor_handler(state: _IdorTargetState) -> type[http.server.BaseHTTPRequestHandler]:
    tokens = {
        "tok-alice-secret-value": "alice",
        "tok-bob-secret-value": "bob",
    }

    class _Handler(http.server.BaseHTTPRequestHandler):
        def do_POST(self) -> None:  # noqa: N802
            length = int(self.headers.get("Content-Length", "0"))
            body = json.loads(self.rfile.read(length).decode("utf-8")) if length else {}
            if self.path == "/api/login":
                user = body.get("username")
                pwd = body.get("password")
                if user == "alice" and pwd == "AlicePass!23":
                    self._send_json(200, {"token": "tok-alice-secret-value"})
                    return
                if user == "bob" and pwd == "BobPass!45":
                    self._send_json(200, {"token": "tok-bob-secret-value"})
                    return
            self._send_json(401, {"error": "unauthorized"})

        def do_GET(self) -> None:  # noqa: N802
            auth = self.headers.get("Authorization", "")
            tok = auth.removeprefix("Bearer ").strip() if auth.startswith("Bearer ") else ""
            caller = tokens.get(tok)
            if self.path == "/api/orders/1001":
                if not caller:
                    self._send_json(401, {"error": "login required"})
                    return
                if not state.resource_exists:
                    self._send_json(404, {"error": "not found"})
                    return
                if state.enforce_ownership and caller != "alice":
                    self._send_json(403, {"error": "forbidden: not resource owner"})
                    return
                self._send_json(200, {"order_id": 1001, "owner": "alice", "amount": 999})
                return
            self._send_json(404, {"error": "not found"})

        def _send_json(self, status: int, data: dict[str, Any]) -> None:
            payload = json.dumps(data).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        def log_message(self, format: str, *args: object) -> None:  # noqa: A002
            return

    return _Handler


class IdorAndAuthBypassTests(unittest.TestCase):
    def test_vuln_taxonomy_normalizes_idor_bola_and_auth_bypass(self) -> None:
        self.assertEqual(normalize_vuln_type("bola"), VulnType.IDOR.value)
        self.assertEqual(normalize_vuln_type("bfla"), VulnType.IDOR.value)
        self.assertEqual(normalize_vuln_type("broken_access_control"), VulnType.IDOR.value)
        self.assertEqual(normalize_vuln_type("missing_auth"), VulnType.AUTH_BYPASS.value)
        self.assertEqual(classify_vuln_type(rule_id="", cwes=["CWE-639"])[0], VulnType.IDOR.value)
        self.assertEqual(classify_vuln_type(rule_id="", cwes=["CWE-862"])[0], VulnType.IDOR.value)
        self.assertEqual(
            classify_vuln_type(rule_id="", cwes=["CWE-287"])[0], VulnType.AUTH_BYPASS.value
        )
        self.assertEqual(
            classify_vuln_type(rule_id="", cwes=["CWE-306"])[0], VulnType.AUTH_BYPASS.value
        )

    def test_code_audit_prioritizes_object_id_endpoints_with_idor_hints(self) -> None:
        graph = SecurityGraph()
        graph.upsert_node(
            SecurityNode(
                node_id="auth:jwt",
                node_type=NodeType.AUTH_MIDDLEWARE,
                layer=ControlLayer.CODE,
                name="JWTMiddleware",
            )
        )
        graph.upsert_node(
            SecurityNode(
                node_id="ep:get:/api/orders/{id}",
                node_type=NodeType.CODE_ENDPOINT,
                layer=ControlLayer.CODE,
                name="GET /api/orders/{id}",
                attributes={"path": "/api/orders/{id}", "file": "orders/routes.py", "line": 12},
            )
        )
        graph.upsert_node(
            SecurityNode(
                node_id="ep:get:/api/health",
                node_type=NodeType.CODE_ENDPOINT,
                layer=ControlLayer.CODE,
                name="GET /api/health",
                attributes={"path": "/api/health", "file": "orders/routes.py", "line": 4},
            )
        )
        graph.add_edge(
            SecurityEdge(
                source_id="ep:get:/api/orders/{id}",
                target_id="auth:jwt",
                relation=RelationType.GUARDED_BY_AUTH,
            )
        )
        graph.add_edge(
            SecurityEdge(
                source_id="ep:get:/api/health",
                target_id="auth:jwt",
                relation=RelationType.GUARDED_BY_AUTH,
            )
        )

        ctx_idor = CodeAuditAgent._build_endpoint_context(
            graph, "default", graph.get_node("ep:get:/api/orders/{id}")  # type: ignore[arg-type]
        )
        ctx_health = CodeAuditAgent._build_endpoint_context(
            graph, "default", graph.get_node("ep:get:/api/health")  # type: ignore[arg-type]
        )
        self.assertTrue(ctx_idor["object_id_candidate"])
        self.assertIn("check_object_ownership_idor", ctx_idor["audit_hints"])
        self.assertFalse(ctx_health["object_id_candidate"])
        self.assertGreater(ctx_idor["risk_score"], ctx_health["risk_score"])

    def test_planner_prefers_code_patch_and_skips_waf_virtual_patch_for_idor(self) -> None:
        chain = AttackChain(
            chain_id="orders:idor:1",
            project_id="orders",
            target_node_id="sink:idor-orders",
            path_node_ids=["ep:get:/api/orders/{id}", "sink:idor-orders"],
            status=ChainStatus.EXPLOITABLE,
            exploit_hypothesis=ExploitHypothesis(
                vuln_type="IDOR",
                vector="GET /api/orders/1001 as non-owner bob",
                entry_point="/api/orders/1001",
            ),
            gates=[
                ControlGate(
                    gate_id="gate-waf",
                    layer=ControlLayer.WAF,
                    stage=KillChainStage.WAF_BYPASS,
                    description="WAF cannot distinguish owner alice vs non-owner bob",
                    verdict=GateVerdict.BYPASSED,
                    node_id="waf-1",
                ),
                ControlGate(
                    gate_id="gate-code",
                    layer=ControlLayer.CODE,
                    stage=KillChainStage.INITIAL_ACCESS,
                    description="Missing ownership check",
                    verdict=GateVerdict.BYPASSED,
                ),
            ],
        )
        planner = MinimalCostClosurePlanner()
        options = planner.plan_remediations(chain)
        self.assertTrue(options)
        self.assertEqual(options[0].action_type, "code_patch")
        self.assertIn("owner_id", options[0].patch_preview)
        self.assertFalse(any(opt.action_type == "waf_virtual_patch" for opt in options))

    def test_differential_multi_role_idor_verification_and_proof_of_closure(self) -> None:
        state = _IdorTargetState()
        httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _make_idor_handler(state))
        port = httpd.server_address[1]
        thread = threading.Thread(target=httpd.serve_forever, daemon=True)
        thread.start()
        try:
            base_url = f"http://127.0.0.1:{port}"
            provider = build_auth_session_provider(
                {
                    "auth_profiles": {
                        "alice": {
                            "login": {
                                "path": "/api/login",
                                "method": "POST",
                                "json_body": {"username": "alice", "password": "${ALICE_PASS}"},
                                "extract_json_token_path": "token",
                            }
                        },
                        "bob": {
                            "login": {
                                "path": "/api/login",
                                "method": "POST",
                                "json_body": {"username": "bob", "password": "${BOB_PASS}"},
                                "extract_json_token_path": "token",
                            }
                        },
                    }
                },
                {"ALICE_PASS": "AlicePass!23", "BOB_PASS": "BobPass!45"},
                base_url=base_url,
            )
            assert provider is not None

            profile = LiveProbeProfile(
                profile_id="idor-test",
                waf_base_url=base_url,
                direct_base_url=base_url,
                probes=(
                    LiveProbe(
                        probe_id="probe-orders-idor",
                        vuln_type="IDOR",
                        entry_point="/api/orders/1001",
                        method="GET",
                        sink={"type": "json_contains", "path": "owner", "value": "alice"},
                        auth_profile="bob",
                        baseline_auth_profile="alice",
                        control=BenignControlSpec(
                            method="GET",
                            entry_point="/api/orders/1001",
                            expected_status=(200,),
                            auth_profile="alice",
                        ),
                    ),
                ),
            )
            graph = SecurityGraph()
            sandbox = LiveHttpSandbox(
                graph,
                project_id="orders",
                profile=profile,
                auth_provider=provider,
            )
            chain = AttackChain(
                chain_id="orders:idor:1",
                project_id="orders",
                target_node_id="sink:idor-orders",
                path_node_ids=["ep:get:/api/orders/{id}", "sink:idor-orders"],
                status=ChainStatus.NEEDS_SANDBOX_CHECK,
                exploit_hypothesis=ExploitHypothesis(
                    vuln_type="IDOR",
                    vector="GET /api/orders/1001",
                    entry_point="/api/orders/1001",
                ),
                gates=[
                    ControlGate(
                        gate_id="gate-idor",
                        layer=ControlLayer.CODE,
                        stage=KillChainStage.INITIAL_ACCESS,
                        description="Cross-user order access check",
                        verdict=GateVerdict.UNKNOWN,
                    )
                ],
            )

            # 1. Vulnerable state: both owner alice and non-owner bob receive HTTP 200 with alice's data.
            replay_vuln = sandbox.replay_chain(chain)
            self.assertTrue(replay_vuln.sink_triggered)
            self.assertTrue(
                any(ev.source == "live-target-probe:role-diff" for ev in replay_vuln.evidences)
            )
            joined_ev = " ".join(ev.summary for ev in replay_vuln.evidences)
            self.assertIn("baseline=alice (HTTP 200)", joined_ev)
            self.assertIn("attacker=bob (HTTP 200)", joined_ev)
            self.assertNotIn("AlicePass!23", joined_ev)
            self.assertNotIn("BobPass!45", joined_ev)
            self.assertNotIn("tok-alice-secret-value", joined_ev)
            self.assertNotIn("tok-bob-secret-value", joined_ev)

            # 2. Invalid baseline (404): must NOT falsely claim IDOR.
            state.resource_exists = False
            replay_missing = sandbox.replay_chain(chain)
            self.assertFalse(replay_missing.sink_triggered)
            state.resource_exists = True

            # 3. Patched state: ownership check enabled -> alice=200 (control passes), bob=403 -> CLOSED.
            state.enforce_ownership = True
            planner = MinimalCostClosurePlanner()
            options = planner.plan_remediations(chain)
            proof = planner.close_chain(chain, options[0], sandbox)
            self.assertTrue(proof.closed)
            self.assertTrue(proof.control_passed)
            self.assertEqual(chain.status, ChainStatus.CLOSED)
            self.assertIsNotNone(proof.replay_result)
            assert proof.replay_result is not None
            self.assertFalse(proof.replay_result.sink_triggered)
        finally:
            httpd.shutdown()
            httpd.server_close()

    def test_java_6_idor_and_auth_bypass_code_patch_outranks_sg_tighten_with_controller_hint(
        self,
    ) -> None:
        graph = SecurityGraph()
        graph.upsert_node(
            SecurityNode(
                node_id="ep:get:/system/notice/{noticeId}",
                node_type=NodeType.CODE_ENDPOINT,
                layer=ControlLayer.CODE,
                name="GET /system/notice/{noticeId}",
                attributes={
                    "framework": "spring_mvc",
                    "handler": "SysNoticeController.getInfo",
                    "path_params": ["noticeId"],
                },
                project_id="java-lab",
            )
        )
        graph.upsert_node(
            SecurityNode(
                node_id="sink:notice-idor",
                node_type=NodeType.CODE_SINK,
                layer=ControlLayer.CODE,
                name="SysNoticeController.getInfo",
                attributes={
                    "file": "SysNoticeController.java",
                    "line": 50,
                    "vuln_type": "IDOR",
                },
                project_id="java-lab",
            )
        )
        graph.upsert_node(
            SecurityNode(
                node_id="container:ruoyi",
                node_type=NodeType.CONTAINER,
                layer=ControlLayer.HOST,
                name="ruoyi",
                project_id="java-lab",
            )
        )

        for vuln_type in ("IDOR", "AUTH_BYPASS"):
            chain = AttackChain(
                chain_id=f"java-lab:{vuln_type.lower()}:1",
                project_id="java-lab",
                target_node_id="sink:notice-idor",
                path_node_ids=[
                    "container:ruoyi",
                    "ep:get:/system/notice/{noticeId}",
                    "sink:notice-idor",
                ],
                status=ChainStatus.EXPLOITABLE,
                exploit_hypothesis=ExploitHypothesis(
                    vuln_type=vuln_type,
                    vector="GET /system/notice/{noticeId}",
                    entry_point="/system/notice/{noticeId}",
                ),
                gates=[
                    ControlGate(
                        gate_id="gate-p2-perimeter",
                        layer=ControlLayer.CLOUD,
                        stage=KillChainStage.PERIMETER_EXPOSURE,
                        description="Container port binding",
                        verdict=GateVerdict.BYPASSED,
                    ),
                    ControlGate(
                        gate_id="gate-p3-waf",
                        layer=ControlLayer.WAF,
                        stage=KillChainStage.WAF_BYPASS,
                        description="WAF cannot enforce business authorization",
                        verdict=GateVerdict.BYPASSED,
                    ),
                    ControlGate(
                        gate_id="gate-p3-auth",
                        layer=ControlLayer.CODE,
                        stage=KillChainStage.INITIAL_ACCESS,
                        description="Missing @PreAuthorize on handler",
                        verdict=GateVerdict.BYPASSED,
                    ),
                ],
            )
            options = MinimalCostClosurePlanner().plan_remediations(chain, store=graph)
            self.assertGreaterEqual(len(options), 2)
            self.assertEqual(options[0].action_type, "code_patch")
            self.assertIn("SysNoticeController.getInfo", options[0].title)
            self.assertIn("@PreAuthorize", options[0].title)
            self.assertIn("@PreAuthorize", options[0].patch_preview)
            self.assertNotIn("127.0.0.1", options[0].title)

    def test_java_7_probe_profile_provides_readonly_probes_for_test_user_route(self) -> None:
        from pathlib import Path

        from wallfacer.sandbox.probe_profile import load_probe_profile

        probe_path = (
            Path(__file__).resolve().parents[1]
            / "examples"
            / "java-lab"
            / "probes"
            / "java-lab.probes.json"
        )
        profile = load_probe_profile(probe_path)
        for probe in profile.probes:
            self.assertEqual(
                probe.method.upper(),
                "GET",
                f"Java lab probe {probe.probe_id!r} must be non-destructive GET",
            )

        for vuln_type in ("IDOR", "AUTH_BYPASS"):
            selected = profile.select(
                ExploitHypothesis(
                    vuln_type=vuln_type,
                    vector=f"GET /test/user/{{userId}} ({vuln_type})",
                    entry_point="/test/user/{userId}",
                )
            )
            self.assertIsNotNone(selected, f"Missing read-only probe for {vuln_type} /test/user/{{userId}}")
            assert selected is not None
            self.assertEqual(selected.method.upper(), "GET")
            self.assertEqual(selected.baseline_auth_profile, "admin-console")
            self.assertEqual(selected.auth_profile, "operator-console")


class IdorGenericAuthMiddlewareTests(unittest.TestCase):
    """Regression tests for this domain."""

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


if __name__ == "__main__":
    unittest.main()
