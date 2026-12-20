"""End-to-end Agent-Native multi-step stateful verification & closure tests (M15-2 & M15-3)."""

from __future__ import annotations

import json
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from wallfacer.agentcore import AgentBudget, AgentHarness, ToolInputError
from wallfacer.agentcore.llm import ModelPool, ModelProvider, ScriptedLLMClient
from wallfacer.agentcore.session_tools import (
    RecordStatefulFindingTool,
    ReplayStatefulClosureTool,
)
from wallfacer.agentcore.strategist_tools import validate_dispatch_preflight
from wallfacer.agentcore.tools import build_code_audit_tools
from wallfacer.cli.mcp_server import WallfacerMcpServer
from wallfacer.closure.planner import MinimalCostClosurePlanner
from wallfacer.deduction.code_audit import CodeAuditAgent
from wallfacer.deduction.policies import evaluate_gate_applicability, infer_anchor_primitive
from wallfacer.graph import SecurityGraph
from wallfacer.models import (
    LLM_ROLE_PLANNER,
    LLM_ROLE_WORKER,
    AttackChain,
    ControlGate,
    ControlLayer,
    EdrProfile,
    EntryContract,
    ExploitHypothesis,
    GateApplicability,
    GateVerdict,
    KillChainStage,
    NodeType,
    PrimitiveType,
    RemediationOption,
    SecurityNode,
    SinkCriteria,
    VerificationConfig,
    VerificationContext,
    VerificationTaskKind,
    WafProfile,
    WorkspaceConfig,
)
from wallfacer.sandbox import SandboxHttpSession
from wallfacer.workspace import LocalWorkspaceManager


class _PatchableWorkflowApp:
    """Stateful order/approval app whose fix mode can be toggled to test closure regression."""

    def __init__(self) -> None:
        self.mode: str = "vulnerable"  # "vulnerable" | "broken_fix" | "fixed"
        self.orders: dict[str, dict[str, str]] = {}
        self._server: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None
        self.base_url: str = ""

    def start(self) -> str:
        app = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: object) -> None:  # noqa: A002
                return

            def _send(
                self,
                status: int,
                payload: dict[str, Any],
                extra_headers: dict[str, str] | None = None,
            ) -> None:
                raw = json.dumps(payload).encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                for k, v in (extra_headers or {}).items():
                    self.send_header(k, v)
                self.end_headers()
                self.wfile.write(raw)

            def do_GET(self) -> None:  # noqa: N802
                if self.path.startswith("/orders/"):
                    oid = self.path.split("/orders/", 1)[1]
                    order = app.orders.get(oid)
                    if order is None:
                        self._send(404, {"error": "not_found"})
                        return
                    self._send(200, order)
                    return
                self._send(404, {"error": "unknown"})

            def do_POST(self) -> None:  # noqa: N802
                length = int(self.headers.get("Content-Length") or 0)
                raw = self.rfile.read(length).decode("utf-8") if length else "{}"
                cookie = self.headers.get("Cookie", "")

                if self.path == "/login":
                    data = json.loads(raw or "{}")
                    role = str(data.get("role") or "owner")
                    self._send(
                        200,
                        {"role": role},
                        extra_headers={"Set-Cookie": f"sid=tok-{role}-99999999; Path=/"},
                    )
                    return

                if self.path == "/orders":
                    if "tok-owner-99999999" not in cookie:
                        self._send(401, {"error": "unauthorized"})
                        return
                    oid = f"ord-{len(app.orders) + 1}"
                    app.orders[oid] = {"order_id": oid, "owner": "alice", "status": "PENDING"}
                    self._send(201, app.orders[oid])
                    return

                if self.path.startswith("/orders/") and self.path.endswith("/approve"):
                    oid = self.path[len("/orders/") : -len("/approve")]
                    order = app.orders.get(oid)
                    if order is None:
                        self._send(404, {"error": "not_found"})
                        return
                    if app.mode == "broken_fix":
                        self._send(403, {"error": "all_approvals_disabled"})
                        return
                    if app.mode == "fixed" and "tok-owner-99999999" not in cookie:
                        self._send(403, {"error": "forbidden_not_owner"})
                        return
                    order["status"] = "APPROVED"
                    self._send(200, order)
                    return

                self._send(404, {"error": "unknown"})

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        host, port = self._server.server_address
        self.base_url = f"http://{host}:{port}"
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()
        return self.base_url

    def stop(self) -> None:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
            self._server = None
        if self._thread is not None:
            self._thread.join(timeout=2)
            self._thread = None


class M15AgentStatefulChainingTests(unittest.TestCase):
    """Verify M15-2 evidence-gated findings/closure and M15-3 Agent-Native audit loop."""

    def test_open_finding_anti_hallucination_and_closure_replay_lifecycle(self) -> None:
        app = _PatchableWorkflowApp()
        base_url = app.start()
        try:
            store = SecurityGraph()
            session = SandboxHttpSession(direct_base_url=base_url, max_steps=30)
            record_tool = RecordStatefulFindingTool(session, store=store, project_id="p1")
            closure_tool = ReplayStatefulClosureTool(session)

            # Multi-step discovery without any probes.json
            s1 = session.request(
                method="POST", path="/login", json_body={"role": "owner"}, auth_profile="owner"
            )
            s2 = session.request(
                method="POST", path="/orders", json_body={"item": "laptop"}, auth_profile="owner"
            )
            s3 = session.request(
                method="POST",
                path="/orders/ord-1/approve",
                auth_profile="attacker",
            )
            s4 = session.request(method="GET", path="/orders/ord-1", auth_profile="owner")
            self.assertIn('"status": "APPROVED"', s4.body_snippet)

            # Anti-hallucination: fake receipt_id is rejected mechanically.
            with self.assertRaises(ToolInputError):
                record_tool.execute(
                    {
                        "title": "Fake finding",
                        "vuln_type": "workflow_bypass",
                        "summary": "Hallucinated",
                        "receipt_ids": ["rcpt-doesnotexist"],
                    }
                )

            # Anti-hallucination: mismatched verbatim quote is rejected mechanically.
            with self.assertRaises(ToolInputError):
                record_tool.execute(
                    {
                        "title": "Bad quote",
                        "vuln_type": "workflow_bypass",
                        "summary": "Wrong quote",
                        "receipt_ids": [s4.receipt_id],
                        "verbatim_quotes": {s4.receipt_id: '"status": "SUPER_ADMIN"'},
                    }
                )

            # Valid evidence-backed open finding succeeds and persists to graph.
            recorded = record_tool.execute(
                {
                    "title": "Cross-role order approval workflow bypass",
                    "vuln_type": "workflow_bypass",
                    "summary": "Unprivileged attacker approved alice's PENDING order.",
                    "receipt_ids": [s1.receipt_id, s2.receipt_id, s3.receipt_id, s4.receipt_id],
                    "verbatim_quotes": {
                        s2.receipt_id: '"status": "PENDING"',
                        s4.receipt_id: '"status": "APPROVED"',
                    },
                    "entry_point": "/orders/{id}/approve",
                    "remediation_title": "Enforce order owner check in approve_order()",
                    "remediation_patch_preview": "if order.owner != current_user: abort(403)",
                }
            )
            self.assertTrue(recorded["recorded"])
            self.assertEqual(recorded["primitive_type"], "identity_abuse")
            node = store.get_node(recorded["node_id"], project_id="p1")
            self.assertIsNotNone(node)
            assert node is not None
            self.assertEqual(infer_anchor_primitive(node), PrimitiveType.IDENTITY_ABUSE)
            self.assertEqual(
                evaluate_gate_applicability(ControlLayer.EDR, PrimitiveType.IDENTITY_ABUSE),
                GateApplicability.BLIND,
            )

            benign_steps = [
                {"method": "POST", "path": "/login", "json_body": {"role": "owner"}, "auth_profile": "owner"},
                {"method": "POST", "path": "/orders", "json_body": {"item": "ctrl"}, "auth_profile": "owner"},
                {"method": "POST", "path": "/orders/ord-1/approve", "auth_profile": "owner"},
            ]

            # 1) Before patch: attack still succeeds -> closed=False
            r_vuln = closure_tool.execute(
                {
                    "attack_receipt_ids": [s3.receipt_id],
                    "attack_indicator_quote": '"status": "APPROVED"',
                    "benign_steps": benign_steps,
                }
            )
            self.assertFalse(r_vuln["closed"])
            self.assertFalse(r_vuln["attack_blocked"])
            self.assertTrue(r_vuln["control_passed"])

            # 2) Over-broad broken fix: blocks attacker AND breaks owner benign control -> closed=False
            app.mode = "broken_fix"
            r_broken = closure_tool.execute(
                {
                    "attack_receipt_ids": [s3.receipt_id],
                    "attack_indicator_quote": '"status": "APPROVED"',
                    "benign_steps": benign_steps,
                }
            )
            self.assertFalse(r_broken["closed"])
            self.assertTrue(r_broken["attack_blocked"])
            self.assertFalse(r_broken["control_passed"])

            # 3) Proper fix: blocks attacker AND passes benign control -> closed=True
            app.mode = "fixed"
            r_fixed = closure_tool.execute(
                {
                    "attack_receipt_ids": [s3.receipt_id],
                    "attack_indicator_quote": '"status": "APPROVED"',
                    "benign_steps": benign_steps,
                }
            )
            self.assertTrue(r_fixed["closed"])
            self.assertTrue(r_fixed["attack_blocked"])
            self.assertTrue(r_fixed["control_passed"])
            self.assertGreaterEqual(r_fixed["evidence_count"], 4)
        finally:
            app.stop()

    def test_planner_preserves_agent_remediation_and_skips_waf_for_app_logic(self) -> None:
        agent_opt = RemediationOption(
            layer=ControlLayer.CODE,
            title="Enforce state transition & owner check in approve_order()",
            action_type="code_patch",
            estimated_cost="low",
            patch_preview="if order.owner != current_user or order.status != 'PENDING': abort(403)",
            target_stage=KillChainStage.INITIAL_ACCESS,
            time_to_apply="hours",
        )
        chain = AttackChain(
            chain_id="chain:logic:1",
            target_node_id="sink:logic:1",
            path_node_ids=["sink:logic:1"],
            gates=[
                ControlGate(
                    gate_id="gate-p3-waf",
                    stage=KillChainStage.WAF_BYPASS,
                    layer=ControlLayer.WAF,
                    verdict=GateVerdict.BYPASSED,
                    description="WAF cannot observe application business-logic state",
                    applicability=GateApplicability.BLIND,
                ),
                ControlGate(
                    gate_id="gate-p3-initial",
                    stage=KillChainStage.INITIAL_ACCESS,
                    layer=ControlLayer.CODE,
                    verdict=GateVerdict.BYPASSED,
                    description="Missing owner check in approve_order()",
                ),
            ],
            exploit_hypothesis=ExploitHypothesis(
                vuln_type="workflow_bypass",
                entry_point="/orders/{id}/approve",
                vector="POST /orders/{id}/approve",
            ),
            remediations=[agent_opt],
        )
        ranked = MinimalCostClosurePlanner().plan_remediations(chain)
        self.assertGreaterEqual(len(ranked), 1)
        self.assertEqual(ranked[0].title, agent_opt.title)
        self.assertFalse(any(opt.action_type == "waf_virtual_patch" for opt in ranked))

    def test_advisory_preflight_relaxes_route_and_method_blocks(self) -> None:
        chain = AttackChain(
            chain_id="chain:1",
            target_node_id="sink:1",
            path_node_ids=["sink:1"],
            exploit_hypothesis=ExploitHypothesis(
                vuln_type="workflow_bypass",
                entry_point="/orders/1/approve",
                vector="POST /orders/1/approve",
            ),
        )
        ctx = VerificationContext(
            chain_id="chain:1",
            project_id="p1",
            entry=EntryContract(
                endpoint_node_id="ep:orders",
                external_path="/orders",
                backend_path="/orders",
                allowed_methods=("GET",),
            ),
            waf=WafProfile(),
            edr=EdrProfile(),
            sink=SinkCriteria(sink_node_id="sink:1", vuln_type="workflow_bypass"),
        )
        # Strict mode (default) rejects route mismatch.
        strict_res = validate_dispatch_preflight(
            chain,
            "gate-p3-waf",
            VerificationTaskKind.GATE_VERIFY,
            ctx,
            chain.exploit_hypothesis,
            None,
            {"entry_point": "/orders/1/approve", "method": "POST"},
            (),
            lambda _: None,
        )
        self.assertIsNotNone(strict_res)
        assert strict_res is not None
        self.assertEqual(strict_res["reason_code"], "route_mismatch")

        # Advisory mode allows cross-endpoint / verb exploration.
        advisory_res = validate_dispatch_preflight(
            chain,
            "gate-p3-waf",
            VerificationTaskKind.GATE_VERIFY,
            ctx,
            chain.exploit_hypothesis,
            None,
            {"entry_point": "/orders/1/approve", "method": "POST"},
            (),
            lambda _: None,
            advisory_preflight=True,
        )
        self.assertIsNone(advisory_res)

    def test_code_audit_resource_grouping_planner_routing_and_agent_harness_trajectory(self) -> None:
        app = _PatchableWorkflowApp()
        base_url = app.start()
        try:
            with tempfile.TemporaryDirectory() as tmp:
                repo = Path(tmp)
                (repo / "orders.py").write_text(
                    "def create_order(): pass\ndef approve_order(): pass\n",
                    encoding="utf-8",
                )
                store = SecurityGraph()
                for idx, path in enumerate(
                    ["/api/v1/orders", "/api/v1/orders/{id}/approve", "/api/v1/orders/{id}", "/api/v1/users"],
                    start=1,
                ):
                    store.upsert_node(
                        SecurityNode(
                            node_id=f"ep:{idx}",
                            node_type=NodeType.CODE_ENDPOINT,
                            layer=ControlLayer.CODE,
                            name=path,
                            attributes={"path": path, "file": "orders.py", "line": 1},
                            project_id="p1",
                        )
                    )

                planner_calls: list[str] = []
                worker_calls: list[str] = []

                class _RecordingClient(ScriptedLLMClient):
                    def __init__(self, sink: list[str]) -> None:
                        super().__init__([{"content": "done", "tool_calls": []}])
                        self._sink = sink

                    def complete(
                        self,
                        messages: Any,
                        tools: Any = None,
                        **kwargs: Any,
                    ) -> dict[str, Any]:
                        self._sink.append(str(messages[-1].get("content", "")))
                        return {"content": "audited", "tool_calls": []}

                pool = ModelPool(
                    [
                        ModelProvider(
                            provider_id="planner-tier",
                            client=_RecordingClient(planner_calls),
                            priority=1,
                            roles=frozenset({LLM_ROLE_PLANNER}),
                        ),
                        ModelProvider(
                            provider_id="worker-tier",
                            client=_RecordingClient(worker_calls),
                            priority=2,
                            roles=frozenset({LLM_ROLE_WORKER}),
                        ),
                    ]
                )
                session = SandboxHttpSession(direct_base_url=base_url, max_steps=16)
                agent = CodeAuditAgent(
                    llm_client=pool,
                    workspace_root=repo,
                    batch_size=3,
                    max_batches=4,
                    llm_role=LLM_ROLE_PLANNER,
                    group_by_resource=True,
                    http_session=session,
                )
                report = agent.audit(store, project_id="p1")
                self.assertFalse(report.llm_skipped)
                # Routed to planner tier, not worker tier, and grouped /orders/* together (2 batches: orders + users).
                self.assertEqual(len(worker_calls), 0)
                self.assertEqual(len(planner_calls), 2)
                self.assertIn("/api/v1/orders/{id}/approve", planner_calls[0])
                self.assertIn("/api/v1/orders/{id}", planner_calls[0])

                # Also verify a full AgentHarness trajectory calling sandbox_http_request -> record_stateful_finding.
                tools = build_code_audit_tools(
                    store, "p1", repo, http_session=session
                )
                scripted = ScriptedLLMClient(
                    [
                        {
                            "content": "",
                            "tool_calls": [
                                {
                                    "id": "c1",
                                    "name": "sandbox_http_request",
                                    "arguments": {
                                        "method": "POST",
                                        "path": "/login",
                                        "json_body": {"role": "owner"},
                                        "auth_profile": "owner",
                                    },
                                }
                            ],
                        },
                        {
                            "content": "",
                            "tool_calls": [
                                {
                                    "id": "c2",
                                    "name": "sandbox_http_request",
                                    "arguments": {
                                        "method": "POST",
                                        "path": "/orders",
                                        "json_body": {"item": "phone"},
                                        "auth_profile": "owner",
                                    },
                                }
                            ],
                        },
                        {
                            "content": "Verified workflow creation via stateful session.",
                            "tool_calls": [],
                        },
                    ]
                )
                harness = AgentHarness(
                    llm_client=scripted,
                    tools=tools,
                    budget=AgentBudget(max_steps=5, max_tool_calls=5),
                )
                res = harness.run("Audit workflow", "Verify order creation")
                self.assertEqual(res.tool_calls_used, 2)
                self.assertEqual(session.steps_used, 2)

                # MCP round-trip for wallfacer_record_stateful_finding & wallfacer_replay_stateful_closure.
                ws_dir = Path(tmp) / "ws"
                ws_dir.mkdir()
                mgr = LocalWorkspaceManager()
                ws = WorkspaceConfig(
                    project_id="m15-mcp",
                    name="M15 MCP",
                    root_dir=str(ws_dir),
                    verification=VerificationConfig(
                        sandbox="live",
                        options={"target_base_url": base_url},
                    ),
                )
                mgr.save_workspace(ws)
                server = WallfacerMcpServer(manager=mgr, allowed_roots=(ws_dir,))
                m1 = server.call_tool(
                    "wallfacer_sandbox_request",
                    {
                        "workspace": str(ws_dir),
                        "method": "POST",
                        "path": "/orders/ord-1/approve",
                        "auth_profile": "attacker",
                    },
                )
                m_rec = server.call_tool(
                    "wallfacer_record_stateful_finding",
                    {
                        "workspace": str(ws_dir),
                        "title": "MCP workflow bypass",
                        "vuln_type": "workflow_bypass",
                        "summary": "Attacker approved order",
                        "receipt_ids": [m1["receipt_id"]],
                    },
                )
                self.assertTrue(m_rec["recorded"])
                app.mode = "fixed"
                m_close = server.call_tool(
                    "wallfacer_replay_stateful_closure",
                    {
                        "workspace": str(ws_dir),
                        "attack_receipt_ids": [m1["receipt_id"]],
                        "attack_indicator_quote": '"status": "APPROVED"',
                    },
                )
                self.assertTrue(m_close["closed"])
        finally:
            app.stop()


if __name__ == "__main__":
    unittest.main()
