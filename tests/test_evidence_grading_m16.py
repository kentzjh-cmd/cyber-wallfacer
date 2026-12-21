"""M16-A tests: evidence grading, code-anchor verification, closure binding, and auto-anchor intents."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from wallfacer.agentcore import ToolInputError
from wallfacer.agentcore.confinement import CodeAuditSessionState, verify_code_anchor
from wallfacer.agentcore.llm import ScriptedLLMClient
from wallfacer.agentcore.session_tools import (
    AnchorRuntimeObservationTool,
    RecordStatefulFindingTool,
    RefuteRuntimeObservationTool,
    ReplayStatefulClosureTool,
)
from wallfacer.cli.mcp_server import WallfacerMcpServer
from wallfacer.cli.render import _render_report
from wallfacer.cli.sarif import chains_to_sarif
from wallfacer.deduction import CodeAuditAgent, WallbreakerDeductionEngine
from wallfacer.deduction.blackboard import CollaborationBlackboard
from wallfacer.graph import SecurityGraph
from wallfacer.models import (
    ControlLayer,
    EvidenceGrade,
    NodeType,
    RelationType,
    SecurityNode,
    VerificationConfig,
    WorkspaceConfig,
)
from wallfacer.sandbox.http_session import SandboxHttpSession
from wallfacer.sandbox.probe_profile import ProbeResponse
from wallfacer.service.gaps import analyze_workspace_gaps, compute_observation_anchoring_metrics
from wallfacer.workspace import LocalWorkspaceManager, WorkspaceStatus
from wallfacer.workspace.runs import save_run_audit


def _stub_requester(
    method: str,
    base_url: str,
    path: str,
    params: dict[str, str],
    headers: dict[str, str],
    body: str | None,
    *,
    host_header: str = "",
    timeout: float = 5.0,
) -> ProbeResponse:
    del params, headers, body, host_header, timeout
    if method == "POST" and "/approve" in path:
        return ProbeResponse(
            status=200,
            headers={"Content-Type": "application/json"},
            body='{"id":"ord-1","status":"APPROVED"}',
            url=f"{base_url.rstrip('/')}{path}",
            error="",
        )
    return ProbeResponse(
        status=200,
        headers={"Content-Type": "application/json"},
        body='{"ok":true}',
        url=f"{base_url.rstrip('/')}{path}",
        error="",
    )


class EvidenceGradingM16Tests(unittest.TestCase):
    """Verify M16-A: free exploration with graded, machine-verified white-box anchoring."""

    def test_verify_code_anchor_rejects_forged_quotes_traversal_and_non_code_files(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "ws"
            app = root / "app"
            app.mkdir(parents=True)
            orders_py = app / "orders.py"
            orders_py.write_text(
                "def approve_order(order_id):\n"
                "    return {'id': order_id, 'status': 'APPROVED'}\n",
                encoding="utf-8",
            )
            (root / "wallfacer.yaml").write_text("project_id: p\nname: p\n", encoding="utf-8")
            (root / "README.md").write_text("# Docs\napprove_order\n", encoding="utf-8")
            outside = Path(tmp) / "outside.py"
            outside.write_text("def secret(): return 1\n", encoding="utf-8")

            # 1. Valid MCP verbatim code_quote succeeds
            refs, evs, rel, start, end = verify_code_anchor(
                ["app/orders.py:1-2"],
                roots=(root,),
                code_quotes={"app/orders.py:1-2": "def approve_order(order_id):"},
            )
            self.assertEqual(refs, ("ws/app/orders.py:1-2",))
            self.assertEqual((rel, start, end), ("ws/app/orders.py", 1, 2))
            self.assertEqual(evs[0].source, "code-anchor-verified")

            # 2. Forged quote rejected
            with self.assertRaises(ToolInputError):
                verify_code_anchor(
                    ["app/orders.py:1-2"],
                    roots=(root,),
                    code_quotes={"app/orders.py:1-2": "if order.owner != current_user:"},
                )

            # 3. Too-short trivial quote rejected
            with self.assertRaises(ToolInputError):
                verify_code_anchor(
                    ["app/orders.py:1-2"],
                    roots=(root,),
                    code_quotes={"app/orders.py:1-2": "def"},
                )

            # 4. Path escape rejected
            with self.assertRaises(ToolInputError):
                verify_code_anchor(
                    ["../outside.py:1-1"],
                    roots=(root,),
                    code_quotes={"../outside.py:1-1": "def secret():"},
                )

            # 5. Non-code manifest/doc files rejected
            with self.assertRaises(ToolInputError):
                verify_code_anchor(
                    ["wallfacer.yaml:1-2"],
                    roots=(root,),
                    code_quotes={"wallfacer.yaml:1-2": "project_id: p"},
                )
            with self.assertRaises(ToolInputError):
                verify_code_anchor(
                    ["README.md:1-2"],
                    roots=(root,),
                    code_quotes={"README.md:1-2": "approve_order"},
                )

            # 6. Out-of-range line span rejected
            with self.assertRaises(ToolInputError):
                verify_code_anchor(
                    ["app/orders.py:1-99"],
                    roots=(root,),
                    code_quotes={"app/orders.py:1-99": "def approve_order(order_id):"},
                )

            # 7. Internal session requires read_code_context coverage
            read_session = CodeAuditSessionState()
            with self.assertRaises(ToolInputError):
                verify_code_anchor(
                    ["app/orders.py:1-2"],
                    roots=(root,),
                    session=read_session,
                )
            read_session.mark_read(orders_py, 1, 2)
            refs2, *_ = verify_code_anchor(
                ["app/orders.py:1-2"],
                roots=(root,),
                session=read_session,
            )
            self.assertEqual(refs2, ("ws/app/orders.py:1-2",))

    def test_observed_finding_does_not_deduce_chains_until_anchored_with_calls_edge(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            app = root / "app"
            app.mkdir()
            (app / "orders.py").write_text(
                "def approve_order(order_id):\n"
                "    return {'id': order_id, 'status': 'APPROVED'}\n",
                encoding="utf-8",
            )
            store = SecurityGraph()
            store.upsert_node(
                SecurityNode(
                    node_id="ep:post:/orders/{id}/approve",
                    node_type=NodeType.CODE_ENDPOINT,
                    layer=ControlLayer.CODE,
                    name="POST /orders/{id}/approve",
                    attributes={"method": "POST", "path": "/orders/{id}/approve"},
                    project_id="p1",
                )
            )
            session = SandboxHttpSession(
                direct_base_url="http://127.0.0.1:9999",
                requester=_stub_requester,
            )
            step = session.request(method="POST", path="/orders/ord-1/approve")

            # Passing file_path without evidence_refs stays observed (no promotion).
            rec_tool = RecordStatefulFindingTool(
                session, store=store, project_id="p1", code_roots=(root,)
            )
            obs = rec_tool.execute(
                {
                    "title": "Order approval bypass",
                    "vuln_type": "workflow_bypass",
                    "summary": "Unprivileged caller approved order",
                    "receipt_ids": [step.receipt_id],
                    "file_path": "app/orders.py",
                    "start_line": 1,
                }
            )
            self.assertEqual(obs["evidence_grade"], EvidenceGrade.OBSERVED.value)
            self.assertEqual(obs["node_type"], NodeType.RUNTIME_OBSERVATION.value)
            self.assertEqual(obs["next_action"], "anchor_runtime_observation")

            engine = WallbreakerDeductionEngine()
            self.assertEqual(engine.deduce_all_sinks(store, "p1"), [])

            # Closure replay against unanchored observation is NOT closure_eligible.
            closure_tool = ReplayStatefulClosureTool(session, store=store, project_id="p1")
            unanchored_replay = closure_tool.execute(
                {
                    "finding_id": obs["node_id"],
                    "attack_receipt_ids": [step.receipt_id],
                    "attack_indicator_quote": '"status":"NONEXISTENT"',
                }
            )
            self.assertFalse(unanchored_replay["closure_eligible"])
            self.assertEqual(unanchored_replay["closure_reason"], "no_code_anchor")

            # Anchor observation -> promotes to CODE_SINK + OBSERVED_AS + CALLS edge.
            anchor_tool = AnchorRuntimeObservationTool(
                store=store, project_id="p1", code_roots=(root,)
            )
            anchored = anchor_tool.execute(
                {
                    "observation_id": obs["node_id"],
                    "evidence_refs": ["app/orders.py:1-2"],
                    "code_quotes": {"app/orders.py:1-2": "def approve_order(order_id):"},
                    "rationale": "Missing owner check before setting APPROVED.",
                }
            )
            self.assertTrue(anchored["anchored"])
            self.assertEqual(anchored["evidence_grade"], EvidenceGrade.CODE_ANCHORED.value)
            self.assertEqual(anchored["endpoint_node_id"], "ep:post:/orders/{id}/approve")
            self.assertFalse(anchored["endpoint_unresolved"])

            edges = {(e.source_id, e.relation, e.target_id) for e in store.list_edges("p1")}
            self.assertIn((obs["node_id"], RelationType.OBSERVED_AS, anchored["sink_node_id"]), edges)
            self.assertIn(
                ("ep:post:/orders/{id}/approve", RelationType.CALLS, anchored["sink_node_id"]),
                edges,
            )

            # Now deduction produces a chain and closure replay is eligible.
            chains = engine.deduce_all_sinks(store, "p1")
            self.assertEqual(len(chains), 1)
            self.assertIn("ep:post:/orders/{id}/approve", chains[0].path_node_ids)

            anchored_replay = closure_tool.execute(
                {
                    "finding_id": anchored["sink_node_id"],
                    "attack_receipt_ids": [step.receipt_id],
                    "attack_indicator_quote": '"status":"NONEXISTENT"',
                }
            )
            self.assertTrue(anchored_replay["closed"])
            self.assertTrue(anchored_replay["closure_eligible"])
            self.assertEqual(anchored_replay["closure_reason"], "verified_closed")

    def test_refute_observation_legacy_migration_gaps_sarif_and_auto_anchor_intent(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws_dir = Path(tmp) / "ws"
            app_dir = ws_dir / "app"
            app_dir.mkdir(parents=True)
            (app_dir / "orders.py").write_text(
                "def approve_order(order_id):\n"
                "    return {'id': order_id, 'status': 'APPROVED'}\n",
                encoding="utf-8",
            )
            manager = LocalWorkspaceManager()
            ws = WorkspaceConfig(
                project_id="m16-mig",
                name="M16 Migration",
                root_dir=str(ws_dir),
                verification=VerificationConfig(
                    sandbox="live",
                    options={"target_base_url": "http://127.0.0.1:9999"},
                ),
            )
            manager.save_workspace(ws)

            # Seed a legacy M15 unanchored CODE_SINK in mcp-stateful-findings.json.
            findings_path = ws_dir / "runs" / "mcp-stateful-findings.json"
            findings_path.parent.mkdir(parents=True, exist_ok=True)
            findings_path.write_text(
                json.dumps(
                    {
                        "project_id": ws.project_id,
                        "findings": [
                            {
                                "node_id": "sink:stateful:rcpt-legacy",
                                "node_type": "code_sink",
                                "layer": "code",
                                "name": "Legacy unanchored bypass",
                                "project_id": ws.project_id,
                                "attributes": {
                                    "vuln_type": "workflow_bypass",
                                    "entry_point": "/orders/ord-1/approve",
                                    "file": "app/orders.py",
                                    "line": 1,
                                    "verified_by_stateful_session": True,
                                },
                                "evidence": [
                                    {
                                        "source": "sandbox:stateful-session",
                                        "location": "POST http://127.0.0.1:9999/orders/ord-1/approve",
                                        "summary": "HTTP 200",
                                        "raw_ref": "receipt:rcpt-legacy",
                                    }
                                ],
                            }
                        ],
                    }
                ),
                encoding="utf-8",
            )

            server = WallfacerMcpServer(manager=manager, allowed_roots=(ws_dir,))
            pipeline = server.call_tool("wallfacer_run_pipeline", {"workspace": str(ws_dir)})
            self.assertEqual(pipeline["chain_count"], 0)
            self.assertEqual(pipeline["observations_by_grade"]["observed"], 1)
            self.assertEqual(pipeline["white_box_anchoring_rate"], 0.0)
            self.assertEqual(
                pipeline["runtime_observations"][0]["observation_id"],
                "obs:stateful:rcpt-legacy",
            )

            # Gaps, SARIF, Markdown report, and run summary all surface the observation.
            store = SecurityGraph()
            server._overlay_stateful_findings(ws, store)
            gaps_payload = analyze_workspace_gaps(manager, store, ws, chains=[])
            obs_gaps = [
                g for g in gaps_payload["gaps"] if g["category"] == "unanchored_runtime_observation"
            ]
            self.assertEqual(len(obs_gaps), 1)
            self.assertEqual(obs_gaps[0]["recommended_tool"], "wallfacer_anchor_runtime_observation")

            obs_nodes = [
                n for n in store.list_nodes(ws.project_id) if n.node_type == NodeType.RUNTIME_OBSERVATION
            ]
            status = WorkspaceStatus(
                project_id=ws.project_id,
                workspace_name=ws.name,
                source_statuses={},
                node_count=1,
                edge_count=0,
                unaligned_node_ids=(),
                chain_counts_by_status={},
            )
            sarif = chains_to_sarif(status, [], runtime_observations=obs_nodes)
            self.assertEqual(len(sarif["runs"][0]["results"]), 1)
            self.assertEqual(sarif["runs"][0]["results"][0]["level"], "note")
            self.assertEqual(
                sarif["runs"][0]["results"][0]["properties"]["evidence_grade"], "observed"
            )
            md = _render_report(status, [], fmt="markdown", runtime_observations=obs_nodes)
            self.assertIn("Runtime Observations (Pending Code Anchor)", md)

            anchoring = compute_observation_anchoring_metrics(store.list_nodes(ws.project_id))
            run_dir = save_run_audit(ws_dir, status, [], anchoring_metrics=anchoring)
            summary_doc = json.loads((run_dir / "summary.json").read_text(encoding="utf-8"))
            self.assertEqual(summary_doc["white_box_anchoring_rate"], 0.0)

            # Blackboard registers code_anchor intent and CodeAuditAgent anchors via scripted LLM.
            bb = CollaborationBlackboard(store=store, project_id=ws.project_id)
            intents = bb.register_code_anchor_intents(store, ws.project_id)
            self.assertEqual(len(intents), 1)
            self.assertEqual(intents[0].gate_id, "code_anchor")

            llm = ScriptedLLMClient(
                [
                    {
                        "content": "",
                        "tool_calls": [
                            {
                                "id": "c1",
                                "function": {
                                    "name": "read_code_context",
                                    "arguments": {
                                        "path": "app/orders.py",
                                        "start_line": 1,
                                        "end_line": 2,
                                    },
                                },
                            }
                        ],
                    },
                    {
                        "content": "",
                        "tool_calls": [
                            {
                                "id": "c2",
                                "function": {
                                    "name": "anchor_runtime_observation",
                                    "arguments": {
                                        "observation_id": "obs:stateful:rcpt-legacy",
                                        "evidence_refs": ["app/orders.py:1-2"],
                                        "rationale": "Verified missing owner check.",
                                    },
                                },
                            }
                        ],
                    },
                    {"content": "Anchored observation.", "tool_calls": []},
                ]
            )
            auditor = CodeAuditAgent(llm_client=llm, workspace_root=ws_dir)
            anchor_summary = auditor.anchor_runtime_observations(store, ws.project_id, ws_dir)
            self.assertEqual(anchor_summary["anchored"], 1)
            self.assertEqual(anchor_summary["remaining_observed"], 0)
            after_metrics = compute_observation_anchoring_metrics(store.list_nodes(ws.project_id))
            self.assertEqual(after_metrics["white_box_anchoring_rate"], 1.0)

            # Refutation requires evidence and marks node suppressed/refuted.
            store.upsert_node(
                SecurityNode(
                    node_id="obs:stateful:rcpt-fp",
                    node_type=NodeType.RUNTIME_OBSERVATION,
                    layer=ControlLayer.CODE,
                    name="Expected public healthcheck",
                    attributes={"evidence_grade": "observed"},
                    project_id=ws.project_id,
                )
            )
            refute_tool = RefuteRuntimeObservationTool(
                store=store, project_id=ws.project_id, code_roots=(ws_dir,)
            )
            with self.assertRaises(ToolInputError):
                refute_tool.execute({"observation_id": "obs:stateful:rcpt-fp", "rationale": "FP"})
            refuted = refute_tool.execute(
                {
                    "observation_id": "obs:stateful:rcpt-fp",
                    "rationale": "Expected public behavior",
                    "evidence_refs": ["app/orders.py:1-2"],
                    "code_quotes": {"app/orders.py:1-2": "def approve_order(order_id):"},
                }
            )
            self.assertTrue(refuted["refuted"])
            self.assertEqual(refuted["evidence_grade"], EvidenceGrade.REFUTED.value)


if __name__ == "__main__":
    unittest.main()
