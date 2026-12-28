"""Regression tests for the post-M15 review fixes."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from typing import Any

from wallfacer.agentcore.session_tools import SandboxSessionResetTool
from wallfacer.cli.mcp_server import WallfacerMcpServer
from wallfacer.collectors.code_extractors import find_brace_block_end
from wallfacer.graph import SecurityGraph
from wallfacer.models import (
    ChainStatus,
    ConnectorMode,
    ControlLayer,
    DataSourceConfig,
    DeploymentBinding,
    VerificationConfig,
    WorkspaceConfig,
)
from wallfacer.sandbox import (
    SandboxHttpSession,
    SessionBudgetError,
    build_workspace_http_session,
    build_workspace_sandbox,
)
from wallfacer.sandbox.probe_profile import ProbeResponse
from wallfacer.web.insights import chain_from_persisted_dict
from wallfacer.workspace import LocalWorkspaceManager, validate_workspace_manifest


def _stub_requester(
    method: str,
    base_url: str,
    path: str,
    params: dict[str, str],
    headers: dict[str, str],
    body: str | None,
    host_header: str = "",
    timeout: int = 15,
) -> ProbeResponse:
    return ProbeResponse(
        status=200,
        headers={"Content-Type": "application/json"},
        body='{"status": "APPROVED"}',
        url=f"{base_url.rstrip('/')}{path}",
        error="",
    )


class StatefulSessionBudgetTests(unittest.TestCase):
    def test_clear_history_does_not_replenish_max_steps_budget(self) -> None:
        session = SandboxHttpSession(
            direct_base_url="http://127.0.0.1:9999",
            max_steps=2,
            requester=_stub_requester,
        )
        session.request(path="/one")
        session.request(path="/two")
        with self.assertRaises(SessionBudgetError):
            session.request(path="/three")

        reset_tool = SandboxSessionResetTool(session)
        reset_info = reset_tool.execute({"clear_history": True})
        self.assertEqual(reset_info["cleared_steps"], 2)
        self.assertEqual(reset_info["steps_used"], 2)
        self.assertEqual(reset_info["steps_remaining"], 0)
        self.assertEqual(session.steps_used, 2)
        with self.assertRaises(SessionBudgetError):
            session.request(path="/four")


class McpStatefulFindingPersistenceTests(unittest.TestCase):
    def test_record_stateful_finding_persists_and_survives_restart(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws_dir = Path(tmp) / "ws"
            ws_dir.mkdir()
            manager = LocalWorkspaceManager()
            ws = WorkspaceConfig(
                project_id="m15-persist",
                name="M15 Persist",
                root_dir=str(ws_dir),
                verification=VerificationConfig(
                    sandbox="live",
                    options={"target_base_url": "http://127.0.0.1:9999"},
                ),
            )
            manager.save_workspace(ws)
            session = SandboxHttpSession(
                direct_base_url="http://127.0.0.1:9999",
                requester=_stub_requester,
            )
            server = WallfacerMcpServer(
                manager=manager,
                allowed_roots=(ws_dir,),
                http_session_factory=lambda _ws: session,
            )
            step = server.call_tool(
                "wallfacer_sandbox_request",
                {
                    "workspace": str(ws_dir),
                    "method": "POST",
                    "path": "/orders/ord-1/approve",
                },
            )
            recorded = server.call_tool(
                "wallfacer_record_stateful_finding",
                {
                    "workspace": str(ws_dir),
                    "title": "Approval bypass",
                    "vuln_type": "workflow_bypass",
                    "summary": "Attacker approved an order",
                    "receipt_ids": [step["receipt_id"]],
                },
            )
            self.assertTrue(recorded["recorded"])
            self.assertTrue(recorded["persisted"])
            findings_path = Path(str(recorded["findings_path"]))
            self.assertTrue(findings_path.is_file())
            stored = json.loads(findings_path.read_text(encoding="utf-8"))
            self.assertEqual(stored["project_id"], ws.project_id)
            self.assertEqual(stored["findings"][0]["node_id"], recorded["node_id"])

            # A fresh MCP server process sees the persisted finding in its graph.
            restarted = WallfacerMcpServer(manager=manager, allowed_roots=(ws_dir,))
            coverage = restarted.call_tool(
                "wallfacer_get_coverage",
                {"workspace": str(ws_dir)},
            )
            self.assertEqual(
                coverage["coverage"]["nodes_by_layer"].get("code", 0),
                1,
            )

            # Resetting an uninitialized workspace session still reports steps_used=0.
            empty_reset = restarted.call_tool(
                "wallfacer_sandbox_session_reset",
                {"workspace": str(ws_dir)},
            )
            self.assertEqual(empty_reset["steps_used"], 0)
            self.assertEqual(empty_reset["steps_remaining"], 0)

    def test_persisted_stateful_finding_participates_in_alignment(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws_dir = Path(tmp) / "ws"
            ws_dir.mkdir()
            cloud_snapshot = ws_dir / "cloud.json"
            cloud_snapshot.write_text(
                json.dumps(
                    {
                        "hosts": [
                            {
                                "node_id": "host:orders-1",
                                "name": "orders-1",
                                "ip": "10.0.0.10",
                            }
                        ]
                    }
                ),
                encoding="utf-8",
            )
            manager = LocalWorkspaceManager()
            ws = WorkspaceConfig(
                project_id="m15-align",
                name="M15 Align",
                root_dir=str(ws_dir),
                sources=[
                    DataSourceConfig(
                        source_id="cloud-snap",
                        layer=ControlLayer.CLOUD,
                        provider="aws_snapshot",
                        location=str(cloud_snapshot),
                        mode=ConnectorMode.OFFLINE_SNAPSHOT,
                    )
                ],
                deployment_bindings=[
                    DeploymentBinding(
                        binding_id="b-orders",
                        repo_path="app",
                        host_ids=("host:orders-1",),
                    )
                ],
                verification=VerificationConfig(
                    sandbox="live",
                    options={"target_base_url": "http://127.0.0.1:9999"},
                ),
            )
            manager.save_workspace(ws)
            session = SandboxHttpSession(
                direct_base_url="http://127.0.0.1:9999",
                requester=_stub_requester,
            )
            server = WallfacerMcpServer(
                manager=manager,
                allowed_roots=(ws_dir,),
                http_session_factory=lambda _ws: session,
            )
            app_dir = ws_dir / "app"
            app_dir.mkdir(parents=True, exist_ok=True)
            orders_py = app_dir / "orders.py"
            orders_py.write_text(
                "def approve_order(order_id):\n"
                "    return {'id': order_id, 'status': 'APPROVED'}\n",
                encoding="utf-8",
            )
            step = server.call_tool(
                "wallfacer_sandbox_request",
                {
                    "workspace": str(ws_dir),
                    "method": "POST",
                    "path": "/orders/ord-1/approve",
                },
            )
            obs = server.call_tool(
                "wallfacer_record_stateful_finding",
                {
                    "workspace": str(ws_dir),
                    "title": "Approval bypass",
                    "vuln_type": "workflow_bypass",
                    "summary": "Attacker approved an order",
                    "file_path": "app/orders.py",
                    "receipt_ids": [step["receipt_id"]],
                },
            )
            self.assertEqual(obs["evidence_grade"], "observed")
            self.assertEqual(obs["node_type"], "runtime_observation")

            # Unanchored observation does NOT produce chains yet.
            restarted = WallfacerMcpServer(manager=manager, allowed_roots=(ws_dir,))
            pipeline_unanchored = restarted.call_tool(
                "wallfacer_run_pipeline",
                {"workspace": str(ws_dir)},
            )
            self.assertEqual(pipeline_unanchored["chain_count"], 0)

            # Once anchored with verified code_quotes, it promotes to CODE_SINK and aligns.
            anchored = restarted.call_tool(
                "wallfacer_anchor_runtime_observation",
                {
                    "workspace": str(ws_dir),
                    "observation_id": obs["node_id"],
                    "evidence_refs": ["app/orders.py:1-2"],
                    "code_quotes": {"app/orders.py:1-2": "def approve_order(order_id):"},
                    "rationale": "Missing owner authorization check in approve_order.",
                },
            )
            self.assertTrue(anchored["anchored"])
            self.assertEqual(anchored["evidence_grade"], "code_anchored")

            restarted_after = WallfacerMcpServer(manager=manager, allowed_roots=(ws_dir,))
            pipeline = restarted_after.call_tool(
                "wallfacer_run_pipeline",
                {"workspace": str(ws_dir)},
            )
            self.assertEqual(pipeline["chain_count"], 1)


class WorkspaceConfinementTests(unittest.TestCase):
    def _workspace(self, root: Path, **overrides: Any) -> WorkspaceConfig:
        defaults: dict[str, Any] = {
            "project_id": "confine",
            "name": "Confine",
            "root_dir": str(root),
            "verification": VerificationConfig(
                sandbox="live",
                probe_profile="../outside.json",
            ),
        }
        defaults.update(overrides)
        return WorkspaceConfig(**defaults)

    def test_probe_profile_outside_workspace_root_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "ws"
            root.mkdir()
            outside = Path(tmp) / "outside.json"
            outside.write_text(
                json.dumps(
                    {
                        "profile_id": "outside",
                        "waf": {"base_url": "http://127.0.0.1:8080"},
                        "direct": {"base_url": "http://127.0.0.1:18080"},
                        "probes": [],
                    }
                ),
                encoding="utf-8",
            )
            ws = self._workspace(root)
            with self.assertRaises(ValueError):
                build_workspace_http_session(ws)
            with self.assertRaises(ValueError):
                build_workspace_sandbox(SecurityGraph(), ws)
            with self.assertRaises(ValueError):
                build_workspace_sandbox(SecurityGraph(), ws, sandbox_kind="twin")

            absolute_ws = self._workspace(
                root,
                verification=VerificationConfig(
                    sandbox="live",
                    probe_profile=str(outside),
                ),
            )
            with self.assertRaises(ValueError):
                build_workspace_http_session(absolute_ws)

    def test_probe_profile_inside_workspace_root_is_allowed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "ws"
            root.mkdir()
            (root / "probes.json").write_text(
                json.dumps(
                    {
                        "profile_id": "inside",
                        "waf": {"base_url": "http://127.0.0.1:8080"},
                        "direct": {"base_url": "http://127.0.0.1:18080"},
                        "probes": [],
                    }
                ),
                encoding="utf-8",
            )
            ws = self._workspace(
                root,
                verification=VerificationConfig(
                    sandbox="live",
                    probe_profile="probes.json",
                ),
            )
            session = build_workspace_http_session(ws)
            self.assertEqual(session.steps_used, 0)


class ManifestUserinfoValidationTests(unittest.TestCase):
    def test_non_url_strings_with_at_sign_are_not_flagged(self) -> None:
        manifest = {
            "project_id": "demo",
            "name": "Demo",
            "sources": [],
            "verification": {
                "sandbox": "live",
                "options": {
                    "git_remote": "git@github.com:org/repo.git",
                    "contact": "admin@example.com",
                    "query_url": "https://example.com?contact=admin@example.com",
                    "fragment_url": "https://example.com#user@host",
                },
            },
        }
        result = validate_workspace_manifest(manifest)
        self.assertTrue(result.valid, result.issues)

    def test_actual_url_userinfo_is_still_rejected(self) -> None:
        manifest = {
            "project_id": "demo",
            "name": "Demo",
            "sources": [],
            "verification": {
                "sandbox": "live",
                "options": {
                    "webhook": "https://alice:s3cret@example.com/hook",
                },
            },
        }
        result = validate_workspace_manifest(manifest)
        self.assertFalse(result.valid)
        self.assertTrue(
            any("Embedded URL credentials" in issue.message for issue in result.issues)
        )


class BraceBlockScanRegressionTests(unittest.TestCase):
    def test_go_channel_return_types_do_not_scan_to_eof(self) -> None:
        receive_only = [
            "func Watch() <-chan int {",
            "  ch := make(chan int)",
            "  return ch",
            "}",
        ]
        self.assertEqual(find_brace_block_end(receive_only, 0, wait_for_params=True), 4)
        send_only = [
            "func Feed(ch chan<- int) {",
            "  ch <- 1",
            "}",
        ]
        self.assertEqual(find_brace_block_end(send_only, 0, wait_for_params=True), 3)

    def test_typescript_generic_and_function_return_types_still_work(self) -> None:
        generic = [
            "function find(): Promise<{ id: string }> {",
            "  return Promise.resolve({ id: '1' });",
            "}",
        ]
        self.assertEqual(find_brace_block_end(generic, 0, wait_for_params=True), 3)
        function_return = [
            "function factory(): Promise<() => void> {",
            "  return Promise.resolve(() => {});",
            "}",
        ]
        self.assertEqual(find_brace_block_end(function_return, 0, wait_for_params=True), 3)


class PersistedClosureEvidenceTests(unittest.TestCase):
    def test_closed_chain_restores_closure_evidences(self) -> None:
        chain = chain_from_persisted_dict(
            {
                "chain_id": "chain:closed",
                "project_id": "demo",
                "target_node_id": "sink:1",
                "anchor_node_id": "sink:1",
                "path_node_ids": ["sink:1"],
                "status": "closed",
                "closure_evidences": [
                    {
                        "source": "sandbox:stateful-closure-replay",
                        "location": "POST /orders/1/approve#attack-1",
                        "summary": "Attack neutralized",
                        "raw_ref": "receipt:rcpt-1234",
                    }
                ],
            },
            project_id="demo",
        )
        self.assertEqual(chain.status, ChainStatus.CLOSED)
        self.assertEqual(len(chain.closure_evidences), 1)
        self.assertEqual(chain.closure_evidences[0].raw_ref, "receipt:rcpt-1234")


class ReviewQueueUnknownAuthTests(unittest.TestCase):
    def test_code_endpoint_with_unknown_auth_posture_is_unreviewed(self) -> None:
        from wallfacer.models import ControlLayer, NodeType, ReviewStatus, SecurityNode
        from wallfacer.service.review_queue import build_review_queue

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            graph = SecurityGraph()
            graph.upsert_node(
                SecurityNode(
                    node_id="ep:get:/ghost/api/admin/site/",
                    project_id="ghost-check",
                    layer=ControlLayer.CODE,
                    node_type=NodeType.CODE_ENDPOINT,
                    name="GET /ghost/api/admin/site/",
                    attributes={"auth_required": None},
                    review_status=ReviewStatus.UNREVIEWED,
                )
            )
            queue = build_review_queue(root, store=graph, project_id="ghost-check")
            self.assertFalse(queue["review_complete"])
            self.assertEqual(queue["counts_by_kind"].get("public_entrypoint"), 1)


if __name__ == "__main__":
    unittest.main()
