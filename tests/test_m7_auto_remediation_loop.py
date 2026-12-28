"""Unit and end-to-end tests for M7 MCP auto-remediation loop and benign control guardrails."""

from __future__ import annotations

import json
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from wallfacer.cli.mcp_server import WallfacerMcpServer
from wallfacer.closure import (
    REMEDIATION_BRIEF_SCHEMA_VERSION,
    build_remediation_brief,
    render_pr_closure_markdown,
    select_remediation_option,
)
from wallfacer.graph import SecurityGraph
from wallfacer.models import (
    AttackChain,
    ChainStatus,
    ControlGate,
    ControlLayer,
    EdrProfile,
    EntryContract,
    Evidence,
    ExploitHypothesis,
    GateVerdict,
    KillChainStage,
    NodeType,
    ProofOfClosureResult,
    RemediationOption,
    SandboxReplayResult,
    SandboxTier,
    SecurityNode,
    SinkCriteria,
    VerificationContext,
    WafProfile,
)
from wallfacer.sandbox.live import (
    BenignControlSpec,
    LiveHttpSandbox,
    LiveProbe,
    LiveProbeProfile,
    load_probe_profile,
)

_ORDERS_BENCHMARK = Path(__file__).resolve().parent.parent / "examples" / "orders-benchmark"


def _make_sqli_chain(
    *,
    project_id: str = "demo",
    chain_id: str = "chain-sqli-1",
    entry_point: str = "/api/orders/search",
) -> tuple[SecurityGraph, AttackChain]:
    store = SecurityGraph()
    ep = SecurityNode(
        node_id="ep-search",
        node_type=NodeType.CODE_ENDPOINT,
        name="search_orders",
        layer=ControlLayer.CODE,
        project_id=project_id,
        attributes={
            "method": "GET",
            "route": entry_point,
            "handler": "search_orders",
            "framework": "flask",
            "query_params": ["q"],
            "auth_required": False,
        },
    )
    sink = SecurityNode(
        node_id="sink-sqli",
        node_type=NodeType.CODE_SINK,
        name="cursor.execute",
        layer=ControlLayer.CODE,
        project_id=project_id,
        attributes={
            "file": "app/orders.py",
            "line": 42,
            "end_line": 46,
            "sink": "cursor.execute",
            "vuln_type": "sqli",
            "cwe": "CWE-89",
            "snippet": "token = 'Bearer sk-secret-token-99999'\ncursor.execute(f'SELECT * FROM orders WHERE q={q}')",
        },
    )
    store.upsert_node(ep)
    store.upsert_node(sink)
    chain = AttackChain(
        chain_id=chain_id,
        project_id=project_id,
        target_node_id=sink.node_id,
        path_node_ids=[ep.node_id, sink.node_id],
        status=ChainStatus.EXPLOITABLE,
        exploit_hypothesis=ExploitHypothesis(
            vuln_type="sqli",
            entry_point=entry_point,
            vector="query param=q",
            minimal_payload="' OR 1=1--",
        ),
        gates=[
            ControlGate(
                gate_id="gate-p3-initial",
                stage=KillChainStage.INITIAL_ACCESS,
                layer=ControlLayer.CODE,
                description="SQLi sink reachable without parameterization",
                verdict=GateVerdict.BYPASSED,
                evidences=[
                    Evidence(
                        source="code-ast",
                        location="app/orders.py:42",
                        summary="Unsanitized query parameter reaches cursor.execute",
                    )
                ],
            ),
            ControlGate(
                gate_id="gate-p3-waf",
                stage=KillChainStage.WAF_BYPASS,
                layer=ControlLayer.WAF,
                description="WAF passed SQLi payload",
                verdict=GateVerdict.BYPASSED,
                evidences=[
                    Evidence(
                        source="live-target-probe:waf",
                        location=entry_point,
                        summary="WAF returned 200 for SQLi payload with Bearer sk-secret-token-99999",
                    )
                ],
            ),
        ],
    )
    return store, chain


class _StatefulTargetServer:
    """Loopback HTTP target that switches between vulnerable, properly patched, and broken states."""

    def __init__(self) -> None:
        self.mode: str = "vulnerable"  # "vulnerable" | "patched" | "broken_500"
        server_ref = self

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                if server_ref.mode == "broken_500":
                    body = b'{"error": "route deleted or broken"}'
                    self.send_response(500)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return

                if server_ref.mode == "vulnerable" and ("OR" in self.path or "%27" in self.path or "'" in self.path):
                    body = b'{"data": [{"id": 1}, {"id": 2}, {"id": 3}]}'
                else:
                    body = b'{"data": []}'
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, format: str, *args: Any) -> None:
                return

        self._httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self._thread = threading.Thread(target=self._httpd.serve_forever, daemon=True)
        self._thread.start()

    @property
    def base_url(self) -> str:
        host, port = self._httpd.server_address
        return f"http://{host}:{port}"

    def close(self) -> None:
        self._httpd.shutdown()
        self._httpd.server_close()


class RemediationBriefAndMarkdownTests(unittest.TestCase):
    def test_build_remediation_brief_redacts_secrets_and_selects_preferred_action(self) -> None:
        store, chain = _make_sqli_chain()
        brief = build_remediation_brief(
            chain,
            store,
            preferred_action="code_patch",
            sandbox_kind="twin",
        )
        self.assertEqual(brief["schema_version"], REMEDIATION_BRIEF_SCHEMA_VERSION)
        self.assertEqual(brief["vuln_type"], "SQLi")
        self.assertEqual(brief["cwe"], "CWE-89")
        self.assertEqual(brief["entry"]["route"], "/api/orders/search")
        self.assertEqual(brief["entry"]["parameter_hints"], ["query:q"])
        self.assertEqual(brief["sink"]["file"], "app/orders.py")
        self.assertEqual(brief["sink"]["start_line"], 42)
        self.assertEqual(brief["recommended_remediation"]["action_type"], "code_patch")
        self.assertEqual(brief["regression_contract"]["sandbox_kind"], "twin")

        serialized = json.dumps(brief)
        self.assertNotIn("sk-secret-token-99999", serialized)

    def test_render_pr_closure_markdown_formats_control_and_redacts_evidence(self) -> None:
        _store, chain = _make_sqli_chain()
        remediation = RemediationOption(
            layer=ControlLayer.CODE,
            title="Use parameterized query in search_orders",
            action_type="code_patch",
            estimated_cost="medium",
        )
        proof = ProofOfClosureResult(
            chain_id=chain.chain_id,
            remediation=remediation,
            closed=True,
            replay_result=SandboxReplayResult(
                chain_id=chain.chain_id,
                gate_id="gate-p3-waf",
                waf_blocked=False,
                sink_triggered=False,
                http_status=200,
                sandbox_tier=SandboxTier.LAB,
            ),
            evidences=(
                Evidence(
                    source="live-target-probe:control",
                    location="/api/orders/search",
                    summary="Benign control passed with token Bearer sk-secret-token-99999",
                ),
            ),
            control_passed=True,
        )
        md = render_pr_closure_markdown(chain, proof)
        self.assertIn("## Cyber Wallfacer Proof-of-Closure", md)
        self.assertIn("CLOSED (Verified)", md)
        self.assertIn("`PASS`", md)
        self.assertNotIn("sk-secret-token-99999", md)

    def test_select_remediation_option_rejects_unknown_action_type(self) -> None:
        opts = [
            RemediationOption(
                layer=ControlLayer.CODE,
                title="Patch",
                action_type="code_patch",
                estimated_cost="medium",
            )
        ]
        self.assertEqual(select_remediation_option(opts, "code_patch").action_type, "code_patch")
        with self.assertRaises(ValueError):
            select_remediation_option(opts, "does_not_exist")


class BenignControlClosureGuardrailTests(unittest.TestCase):
    def test_live_sandbox_verify_closure_blocks_destructive_fix_and_accepts_good_patch(self) -> None:
        store, chain = _make_sqli_chain()
        target = _StatefulTargetServer()
        try:
            probe = LiveProbe(
                probe_id="probe-sqli-orders",
                vuln_type="sqli",
                entry_point="/api/orders/search",
                method="GET",
                params={"q": "' OR 1=1--"},
                sink={"type": "json_min_items", "path": "data", "min_items": 2},
                control=BenignControlSpec(
                    params={"q": "normal-order"},
                    expected_status=(200,),
                ),
            )
            profile = LiveProbeProfile(
                profile_id="test-live-closure",
                waf_base_url=target.base_url,
                direct_base_url=target.base_url,
                probes=(probe,),
            )
            sandbox = LiveHttpSandbox(store, project_id="demo", profile=profile)
            remediation = RemediationOption(
                layer=ControlLayer.CODE,
                title="Parameterize SQL query",
                action_type="code_patch",
                estimated_cost="medium",
            )

            # 1. Vulnerable state: attack still triggers sink -> not closed.
            proof_vuln = sandbox.verify_closure(chain, remediation)
            self.assertFalse(proof_vuln.closed)
            self.assertTrue(proof_vuln.control_passed)

            # 2. Destructive / fake fix (500): attack fails, but benign control fails -> NOT closed!
            target.mode = "broken_500"
            proof_broken = sandbox.verify_closure(chain, remediation)
            self.assertFalse(proof_broken.closed)
            self.assertFalse(proof_broken.control_passed)
            self.assertTrue(
                any(ev.source == "live-target-probe:control" for ev in proof_broken.evidences)
            )

            # 3. Proper parameterized fix: attack stopped AND benign control returns 200 -> CLOSED!
            target.mode = "patched"
            proof_fixed = sandbox.verify_closure(chain, remediation)
            self.assertTrue(proof_fixed.closed)
            self.assertTrue(proof_fixed.control_passed)
        finally:
            target.close()

    def test_live_probe_profile_loads_optional_control_spec_from_json(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            profile_path = Path(tmp) / "probes.json"
            profile_path.write_text(
                json.dumps(
                    {
                        "profile_id": "json-control-test",
                        "waf": {"base_url": "http://127.0.0.1:8080"},
                        "direct": {"base_url": "http://127.0.0.1:8081"},
                        "probes": [
                            {
                                "probe_id": "p1",
                                "vuln_type": "sqli",
                                "entry_point": "/api/orders/search",
                                "params": {"q": "' OR 1=1--"},
                                "sink": {"type": "json_min_items", "path": "data", "min_items": 2},
                                "control": {
                                    "params": {"q": "hello"},
                                    "expected_status": [200],
                                },
                            }
                        ],
                    }
                ),
                encoding="utf-8",
            )
            profile = load_probe_profile(profile_path)
            self.assertEqual(len(profile.probes), 1)
            ctrl = profile.probes[0].control
            self.assertIsNotNone(ctrl)
            assert ctrl is not None
            self.assertEqual(ctrl.params, {"q": "hello"})
            self.assertEqual(ctrl.expected_status, (200,))


class McpAutoRemediationLoopTests(unittest.TestCase):
    def test_mcp_brief_and_close_chain_with_action_type_and_pr_markdown(self) -> None:
        server = WallfacerMcpServer(allowed_roots=(_ORDERS_BENCHMARK,))

        # 1. Tool discovery includes canonical wallfacer_closure.
        tools_resp = server.handle_message({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
        assert tools_resp is not None
        tool_names = {t["name"] for t in tools_resp["result"]["tools"]}
        self.assertIn("wallfacer_closure", tool_names)

        # 2. Run pipeline to locate an exploitable/unclosed chain.
        run_resp = server.handle_message(
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {
                    "name": "wallfacer_run_pipeline",
                    "arguments": {"workspace": str(_ORDERS_BENCHMARK), "verify": True},
                },
            }
        )
        assert run_resp is not None
        chains = run_resp["result"]["structuredContent"]["chains"]
        self.assertTrue(chains)
        unclosed = [c for c in chains if c["status"] not in ("mitigated", "closed")]
        self.assertTrue(unclosed, msg=f"Expected at least one unclosed chain, got {chains}")
        chain_id = unclosed[0]["chain_id"]

        # 3. Fetch structured remediation brief for external Coding Agent.
        brief_resp = server.handle_message(
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {
                    "name": "wallfacer_get_remediation_brief",
                    "arguments": {
                        "workspace": str(_ORDERS_BENCHMARK),
                        "chain_id": chain_id,
                        "preferred_action": "code_patch",
                    },
                },
            }
        )
        assert brief_resp is not None
        self.assertFalse(brief_resp["result"]["isError"])
        brief = brief_resp["result"]["structuredContent"]
        self.assertEqual(brief["schema_version"], REMEDIATION_BRIEF_SCHEMA_VERSION)
        self.assertEqual(brief["chain_id"], chain_id)
        self.assertIsNotNone(brief["recommended_remediation"])

        # 4. Verify closure with explicit action_type and PR-ready Markdown output.
        chosen_action = brief["recommended_remediation"]["action_type"]
        close_resp = server.handle_message(
            {
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {
                    "name": "wallfacer_close_chain",
                    "arguments": {
                        "workspace": str(_ORDERS_BENCHMARK),
                        "chain_id": chain_id,
                        "action_type": chosen_action,
                        "apply_sandbox": True,
                        "include_pr_evidence": True,
                    },
                },
            }
        )
        assert close_resp is not None
        self.assertFalse(close_resp["result"]["isError"])
        closed_payload = close_resp["result"]["structuredContent"]
        self.assertTrue(closed_payload["closed"])
        self.assertEqual(closed_payload["action_type"], chosen_action)
        self.assertIn("## Cyber Wallfacer Proof-of-Closure", closed_payload["closure_proof_markdown"])
        self.assertIn("CLOSED (Verified)", closed_payload["closure_proof_markdown"])

        # 5. Unknown action_type is rejected cleanly.
        bad_action_resp = server.handle_message(
            {
                "jsonrpc": "2.0",
                "id": 5,
                "method": "tools/call",
                "params": {
                    "name": "wallfacer_close_chain",
                    "arguments": {
                        "workspace": str(_ORDERS_BENCHMARK),
                        "chain_id": chain_id,
                        "action_type": "invalid_action_xyz",
                        "apply_sandbox": True,
                    },
                },
            }
        )
        assert bad_action_resp is not None
        self.assertTrue(bad_action_resp["result"]["isError"])


def _ev(loc: str = "test:1", summary: str = "evidence") -> Evidence:
    return Evidence(source="unit-test", location=loc, summary=summary)


class RemediationBriefPartialGateTests(unittest.TestCase):
    """Regression tests for this domain."""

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


if __name__ == "__main__":
    unittest.main()
