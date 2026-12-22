"""N3-3 tests: bind M15 stateful receipts to chain steps as postcondition evidence."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from wallfacer.agentcore.session_tools import (
    AnchorRuntimeObservationTool,
    RecordStatefulFindingTool,
)
from wallfacer.cli.render import _render_report
from wallfacer.deduction import WallbreakerDeductionEngine
from wallfacer.deduction.chain_steps import derive_chain_steps
from wallfacer.graph import SecurityGraph
from wallfacer.models import (
    AttackChain,
    ChainStep,
    ControlLayer,
    NodeType,
    SecurityNode,
)
from wallfacer.sandbox.http_session import SandboxHttpSession
from wallfacer.sandbox.probe_profile import ProbeResponse
from wallfacer.workspace import LocalWorkspaceManager, WorkspaceStatus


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


class ChainStepReceiptTests(unittest.TestCase):
    def test_derive_chain_steps_pulls_receipt_ids_from_node_attributes(self) -> None:
        sink = SecurityNode(
            node_id="sink:stateful:r1",
            node_type=NodeType.CODE_SINK,
            layer=ControlLayer.CODE,
            name="stateful sink",
            attributes={"receipt_ids": ["r1", "r2"]},
        )
        chain = AttackChain(
            chain_id="p:1",
            target_node_id="sink:stateful:r1",
            path_node_ids=["sink:stateful:r1"],
        )
        steps = derive_chain_steps(chain, {"sink:stateful:r1": sink})
        self.assertEqual(steps[0].receipt_ids, ("r1", "r2"))
        self.assertEqual(steps[0].to_dict()["receipt_ids"], ["r1", "r2"])

    def test_chain_step_without_receipts_omits_field_from_dict(self) -> None:
        step = ChainStep(step_id="s0", node_id="n0")
        self.assertNotIn("receipt_ids", step.to_dict())
        self.assertEqual(ChainStep.from_dict(step.to_dict()).receipt_ids, ())

    def test_anchored_stateful_finding_chain_step_carries_receipt_ids(self) -> None:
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

            engine = WallbreakerDeductionEngine()
            chains = engine.deduce_all_sinks(store, "p1")
            self.assertTrue(chains)
            steps_with_receipts = [
                s for c in chains for s in c.steps if s.receipt_ids
            ]
            self.assertTrue(steps_with_receipts)
            self.assertIn(step.receipt_id, steps_with_receipts[0].receipt_ids)

            # Step-level evidence appears in the markdown report.
            rendered = _render_report(
                WorkspaceStatus(project_id="p1", workspace_name="p1"),
                chains,
                fmt="markdown",
            )
            self.assertIn("ChainStep capability handoff", rendered)
            self.assertIn(step.receipt_id, rendered)

    def test_report_renders_steps_only_when_present(self) -> None:
        chain = AttackChain(chain_id="p:1", target_node_id="sink", path_node_ids=["sink"])
        chain.steps = [ChainStep(step_id="p:1:step0", node_id="sink", receipt_ids=("r9",))]
        rendered = _render_report(
            WorkspaceStatus(project_id="p1", workspace_name="p1"),
            [chain],
            fmt="markdown",
        )
        self.assertIn("r9", rendered)
        chain.steps = []
        rendered_plain = _render_report(
            WorkspaceStatus(project_id="p1", workspace_name="p1"),
            [chain],
            fmt="markdown",
        )
        self.assertNotIn("ChainStep capability handoff", rendered_plain)


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
