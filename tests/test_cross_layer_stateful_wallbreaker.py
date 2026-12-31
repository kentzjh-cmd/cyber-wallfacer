"""Tests for CrossLayerAuditBrief, stateful multi-role WallbreakerAgentEngine, and handoff."""

from __future__ import annotations

import argparse
import io
import json
import tempfile
import threading
import unittest
import urllib.parse
from contextlib import redirect_stderr, redirect_stdout
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from unittest.mock import patch

from wallfacer.agentcore import (
    AgentHarness,
    AgentTool,
    RequestCodeAuditTool,
    TerminationReason,
    ToolInputError,
    build_config_recon_tools,
)
from wallfacer.cli.commands.run import handle_pipeline
from wallfacer.deduction import (
    CodeAuditAgent,
    CrossLayerAuditBrief,
    WallbreakerAgentEngine,
    build_cross_layer_brief,
)
from wallfacer.graph import (
    ConfigReconAgent,
    SecurityGraph,
    default_graph_snapshot_path,
    load_graph_snapshot,
    save_graph_snapshot,
)
from wallfacer.graph.exploration import ExplorationGraph
from wallfacer.guardrails.confinement import resolve_confined_path
from wallfacer.models import (
    ControlLayer,
    Evidence,
    GraphProvenance,
    NodeType,
    ReviewStatus,
    SecurityNode,
)
from wallfacer.sandbox import (
    AuthMatrixReport,
    HttpReceiptStore,
    MatrixProbeResult,
    SandboxHttpSession,
    build_auth_session_provider,
)
from wallfacer.service.review_queue import build_review_queue
from wallfacer.workspace import LocalWorkspaceManager


class _DynamicScriptedLLM:
    """Scripted LLM that inspects tool results to forward real receipt IDs."""

    def __init__(self) -> None:
        self.prompts: list[str] = []
        self.tool_names_seen: list[str] = []
        self._step = 0
        self._receipt_ids: list[str] = []

    def complete(
        self,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        if self._step == 0:
            self.prompts = [str(m.get("content") or "") for m in messages]
            self.tool_names_seen = [
                str(t.get("function", {}).get("name") or t.get("name") or "")
                for t in (tools or [])
            ]
        # Capture any receipt_id returned by sandbox_http_request tool messages.
        for msg in messages:
            if msg.get("role") == "tool" and msg.get("name") == "sandbox_http_request":
                try:
                    data = json.loads(str(msg.get("content") or "{}"))
                    rid = str(data.get("receipt_id") or "")
                    if rid and rid not in self._receipt_ids:
                        self._receipt_ids.append(rid)
                except json.JSONDecodeError:
                    pass

        self._step += 1
        if self._step == 1:
            return {
                "content": "",
                "tool_calls": [
                    {
                        "id": "call-admin",
                        "name": "sandbox_http_request",
                        "arguments": {
                            "method": "GET",
                            "path": "/admin/export",
                            "auth_profile": "admin",
                            "channel": "direct",
                        },
                    }
                ],
            }
        if self._step == 2:
            return {
                "content": "",
                "tool_calls": [
                    {
                        "id": "call-viewer",
                        "name": "sandbox_http_request",
                        "arguments": {
                            "method": "GET",
                            "path": "/admin/export",
                            "auth_profile": "viewer",
                            "channel": "direct",
                        },
                    }
                ],
            }
        if self._step == 3:
            quotes = {rid: "SECRET_INVOICE_ROW_42" for rid in self._receipt_ids}
            return {
                "content": "",
                "tool_calls": [
                    {
                        "id": "call-record",
                        "name": "record_stateful_finding",
                        "arguments": {
                            "title": "Vertical privilege escalation on /admin/export",
                            "vuln_type": "IDOR",
                            "summary": (
                                "Low-privilege role 'viewer' receives identical HTTP 200 "
                                "sensitive export payload as 'admin'."
                            ),
                            "entry_point": "/admin/export",
                            "receipt_ids": list(self._receipt_ids),
                            "verbatim_quotes": quotes,
                        },
                    }
                ],
            }
        return {"content": "Verified multi-role vertical privilege escalation with receipts."}


class _FailIfCalledLLM:
    """LLM stub that raises if unexpectedly invoked."""

    def complete(
        self,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        del messages, tools
        raise AssertionError("LLM should not be called when offline with zero uncertain chains")


class _PromptCapturingLLM:
    """LLM stub that records every prompt it receives and returns a plain reply."""

    def __init__(self) -> None:
        self.prompts: list[str] = []

    def complete(
        self,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        del tools
        self.prompts.extend(str(m.get("content") or "") for m in messages)
        return {"content": "Acknowledged."}


def _start_stub_server(handler_cls: type[BaseHTTPRequestHandler]) -> tuple[ThreadingHTTPServer, str]:
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, f"http://127.0.0.1:{port}"


def _make_auth_matrix_target(probed: list[str]) -> type[BaseHTTPRequestHandler]:
    """Build a stub live target that records every probed path."""

    class _AuthMatrixTargetHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            del format, args

        def do_GET(self) -> None:
            probed.append(self.path)
            if self.path == "/login":
                body = b'<form><input type="password" name="password"></form>'
                content_type = "text/html"
            else:
                body = b'{"export":"ok"}'
                content_type = "application/json"
            self.send_response(200)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length", "0"))
            self.rfile.read(length)
            self.send_response(200)
            self.send_header("Set-Cookie", "sid=admin_tok_1111; Path=/")
            self.send_header("Content-Length", "0")
            self.end_headers()

    return _AuthMatrixTargetHandler


def _cli_pipeline_args(workspace: str) -> argparse.Namespace:
    """Build the argparse namespace of a ``wallfacer run --use-llm`` invocation."""
    return argparse.Namespace(
        command="run",
        workspace=workspace,
        store="memory",
        use_llm=True,
        recon_config=False,
        fast_align=False,
        audit_code=False,
        verify=False,
        close=False,
        collaborate=False,
        save_run=False,
        no_record_run=True,
        runs_dir=None,
        resume_run=None,
        format="json",
        target=None,
        assume_breach=None,
        include_crown_jewels=False,
        include_cves=False,
        min_cve_severity="HIGH",
        max_rounds=1,
        max_concurrency=1,
        sandbox=None,
        allow_synthesis=None,
        chain=None,
        apply_sandbox=False,
    )


class CrossLayerAuditBriefTests(unittest.TestCase):
    """Acceptance criterion 1: CrossLayerAuditBrief aggregation & bounded truncation."""

    def test_aggregates_all_layers_and_enforces_max_items(self) -> None:
        store = SecurityGraph()
        project_id = "cross-layer-demo"

        # 1. Host posture nodes (HOST + multiple BASELINE_CONTROL weaknesses + EDR detect_only)
        store.upsert_node(
            SecurityNode(
                node_id="host:app-1",
                node_type=NodeType.HOST,
                layer=ControlLayer.HOST,
                name="app-1",
                attributes={
                    "edr_mode": "detect_only",
                    "writable_configs": ["/etc/app/conf.php"],
                    "systemd_sandbox": {"ProtectSystem": False, "NoNewPrivileges": False},
                    "disable_functions": "",
                    "open_basedir": "",
                },
                project_id=project_id,
            )
        )
        for idx in range(5):
            store.upsert_node(
                SecurityNode(
                    node_id=f"posture:weak-{idx}",
                    node_type=NodeType.BASELINE_CONTROL,
                    layer=ControlLayer.HOST,
                    name=f"Weak host posture control #{idx}",
                    attributes={
                        "status": "failed",
                        "severity": "CRITICAL" if idx == 0 else "HIGH",
                        "category": "privesc",
                        "scanner": "host-posture-offline",
                    },
                    evidence=(
                        Evidence(
                            source="host-posture",
                            location=f"/etc/service-{idx}.conf",
                            summary="world-writable config",
                        ),
                    ),
                    project_id=project_id,
                )
            )

        # 2. Unaligned perimeter node + agent-anchored code audit findings
        store.upsert_node(
            SecurityNode(
                node_id="proxy:caddy:/admin",
                node_type=NodeType.INGRESS_ROUTE,
                layer=ControlLayer.WAF,
                name="/admin",
                attributes={"path": "/admin"},
                project_id=project_id,
            )
        )
        for idx in range(4):
            store.upsert_node(
                SecurityNode(
                    node_id=f"sink:audit-{idx}",
                    node_type=NodeType.CODE_SINK,
                    layer=ControlLayer.CODE,
                    name=f"Audit finding #{idx}",
                    attributes={
                        "vuln_type": "IDOR",
                        "severity": "HIGH",
                        "file": f"app/ctrl_{idx}.php",
                        "line": 42 + idx,
                    },
                    provenance=GraphProvenance.AGENT_ANCHORED,
                    review_status=ReviewStatus.CONFIRMED,
                    project_id=project_id,
                )
            )
        # Refuted node should be excluded from highlights.
        store.upsert_node(
            SecurityNode(
                node_id="sink:refuted",
                node_type=NodeType.CODE_SINK,
                layer=ControlLayer.CODE,
                name="False positive",
                provenance=GraphProvenance.AGENT_ANCHORED,
                review_status=ReviewStatus.REFUTED,
                project_id=project_id,
            )
        )

        # 3. Review queue payload (unreviewed proxy config + public entrypoint + reviewed item)
        review_queue = {
            "items": [
                {
                    "item_id": "proxy_config:Caddyfile",
                    "kind": "web_proxy_config",
                    "priority": "high",
                    "review_status": "unreviewed",
                    "location": "Caddyfile",
                },
                {
                    "item_id": "entrypoint:proxy:caddy:/admin",
                    "kind": "public_entrypoint",
                    "priority": "high",
                    "review_status": "unreviewed",
                    "node_id": "proxy:caddy:/admin",
                    "name": "/admin",
                    "layer": "waf",
                },
                {
                    "item_id": "proxy_config:reviewed.conf",
                    "kind": "web_proxy_config",
                    "priority": "high",
                    "review_status": "confirmed",
                    "location": "reviewed.conf",
                },
            ]
        }

        # 4. AuthMatrixReport with anonymous exposure + admin/viewer 200 parity
        auth_matrix = AuthMatrixReport(
            base_url="http://127.0.0.1:18081",
            anon_exposures=("/public/debug.php",),
            role_login_status={"admin": True, "viewer": True},
            results=(
                MatrixProbeResult("anon", "/public/debug.php", 200, "ALLOWED"),
                MatrixProbeResult("anon", "/admin/export", 403, "DENIED"),
                MatrixProbeResult("admin", "/admin/export", 200, "ALLOWED"),
                MatrixProbeResult("viewer", "/admin/export", 200, "ALLOWED"),
                MatrixProbeResult("admin", "/admin/only", 200, "ALLOWED"),
                MatrixProbeResult("viewer", "/admin/only", 403, "DENIED"),
            ),
        )

        brief = build_cross_layer_brief(
            store,
            project_id,
            review_queue=review_queue,
            auth_matrix=auth_matrix,
            auth_profiles=("admin", "sales", "viewer"),
            max_items=3,
        )

        self.assertTrue(brief.has_actionable_context())
        self.assertEqual(brief.available_auth_profiles, ("admin", "sales", "viewer"))

        # Strict max_items=3 truncation across every list.
        self.assertEqual(len(brief.host_posture_weaknesses), 3)
        self.assertEqual(brief.host_posture_weaknesses[0]["severity"], "CRITICAL")
        self.assertLessEqual(len(brief.perimeter_review_items), 3)
        self.assertTrue(
            any(item.get("location") == "Caddyfile" for item in brief.perimeter_review_items)
        )
        self.assertFalse(
            any(item.get("location") == "reviewed.conf" for item in brief.perimeter_review_items)
        )

        # Auth matrix anomalies capture both anon exposure and viewer/admin 200 parity (not /admin/only).
        anomaly_paths = {a["path"]: a["kind"] for a in brief.auth_matrix_anomalies}
        self.assertEqual(anomaly_paths.get("/public/debug.php"), "anonymous_exposure")
        self.assertEqual(anomaly_paths.get("/admin/export"), "cross_role_parity")
        self.assertNotIn("/admin/only", anomaly_paths)

        # Code audit highlights capped at 3 and exclude refuted nodes.
        self.assertEqual(len(brief.code_audit_highlights), 3)
        self.assertFalse(
            any(h["node_id"] == "sink:refuted" for h in brief.code_audit_highlights)
        )

        prompt_dict = brief.to_prompt_dict()
        self.assertEqual(prompt_dict["available_auth_profiles"], ["admin", "sales", "viewer"])
        self.assertIn("host_posture_weaknesses", prompt_dict)
        self.assertIn("auth_matrix_anomalies", prompt_dict)
        self.assertIn("code_audit_highlights", prompt_dict)


class StatefulMultiRoleWallbreakerTests(unittest.TestCase):
    """Acceptance criterion 2 & 3: Active multi-role verification without static uncertain chains."""

    def test_multi_role_idor_persisted_with_receipts_when_no_uncertain_chains(self) -> None:
        seen_cookies: list[str] = []

        class _IdorStubHandler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                del format, args

            def do_GET(self) -> None:
                if self.path == "/login":
                    body = b'<form><input type="hidden" name="_csrf" value="csrf_stub_val_99"></form>'
                    self.send_response(200)
                    self.send_header("Content-Type", "text/html")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return

                if self.path == "/admin/export":
                    cookie = self.headers.get("Cookie", "")
                    seen_cookies.append(cookie)
                    if "sid=admin_tok_1111" in cookie:
                        body = b'{"export":"SECRET_INVOICE_ROW_42","caller":"admin","ok":true}'
                    elif "sid=viewer_tok_2222" in cookie:
                        body = b'{"export":"SECRET_INVOICE_ROW_42","caller":"viewer","ok":true}'
                    else:
                        body = b"Forbidden"
                        self.send_response(403)
                        self.send_header("Content-Length", str(len(body)))
                        self.end_headers()
                        self.wfile.write(body)
                        return
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return

                self.send_response(404)
                self.end_headers()

            def do_POST(self) -> None:
                length = int(self.headers.get("Content-Length", "0"))
                raw = self.rfile.read(length).decode("utf-8", "replace")
                form = urllib.parse.parse_qs(raw)
                if form.get("_csrf", [""])[0] != "csrf_stub_val_99":
                    self.send_response(403)
                    self.end_headers()
                    self.wfile.write(b"Missing _csrf")
                    return
                user = form.get("username", [""])[0]
                if user == "wf_admin":
                    cookie_val = "sid=admin_tok_1111; Path=/"
                elif user == "wf_viewer":
                    cookie_val = "sid=viewer_tok_2222; Path=/"
                else:
                    self.send_response(401)
                    self.end_headers()
                    return
                body = b"Logged in"
                self.send_response(200)
                self.send_header("Set-Cookie", cookie_val)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        server, base_url = _start_stub_server(_IdorStubHandler)
        try:
            with tempfile.TemporaryDirectory() as tmp:
                tmp_path = Path(tmp)
                options = {
                    "direct_base_url": base_url,
                    "auth_profiles": {
                        "admin": {
                            "login_url": "/login",
                            "body": {"username": "wf_admin", "password": "${ADMIN_PASS}"},
                        },
                        "viewer": {
                            "login_url": "/login",
                            "body": {"username": "wf_viewer", "password": "${VIEWER_PASS}"},
                        },
                    },
                }
                auth_provider = build_auth_session_provider(
                    options,
                    {"ADMIN_PASS": "admin_secret_123", "VIEWER_PASS": "viewer_secret_456"},
                    base_url=base_url,
                )
                self.assertIsNotNone(auth_provider)
                http_session = SandboxHttpSession(
                    direct_base_url=base_url,
                    auth_provider=auth_provider,
                    receipt_store=HttpReceiptStore(tmp_path / "receipts"),
                )

                store = SecurityGraph()
                brief = CrossLayerAuditBrief(
                    project_id="idor-lab",
                    auth_matrix_anomalies=(
                        {
                            "kind": "cross_role_parity",
                            "path": "/admin/export",
                            "admin_roles": ["admin"],
                            "non_admin_roles": ["viewer"],
                            "statuses": {"anon": 403, "admin": 200, "viewer": 200},
                        },
                    ),
                    available_auth_profiles=("admin", "viewer"),
                )

                llm = _DynamicScriptedLLM()
                engine = WallbreakerAgentEngine(
                    llm_client=llm,
                    sandbox=None,
                    workspace_root=tmp_path,
                    http_session=http_session,
                    cross_layer_brief=brief,
                )
                # Zero static uncertain chains!
                report = engine.deduce_with_report(
                    store,
                    project_id="idor-lab",
                    initial_chains=[],
                )

                self.assertIn("wallbreaker:stage3", report.agent_runs)
                self.assertEqual(report.errors, ())
                self.assertIn("sandbox_http_request", llm.tool_names_seen)
                self.assertIn("record_stateful_finding", llm.tool_names_seen)
                self.assertTrue(
                    any("Cross-Layer Audit Brief" in p and "/admin/export" in p for p in llm.prompts)
                )
                self.assertEqual(len(llm._receipt_ids), 2)
                # Distinct per-role cookies were used on /admin/export.
                self.assertTrue(any("sid=admin_tok_1111" in c for c in seen_cookies))
                self.assertTrue(any("sid=viewer_tok_2222" in c for c in seen_cookies))

                # Finding persisted to SecurityGraph with real HttpReceipt evidence.
                stateful_nodes = [
                    n
                    for n in store.list_nodes(project_id="idor-lab")
                    if n.node_id.startswith("obs:stateful:")
                ]
                self.assertEqual(len(stateful_nodes), 1)
                finding = stateful_nodes[0]
                self.assertTrue(finding.attributes.get("verified_by_stateful_session"))
                self.assertEqual(finding.attributes.get("vuln_type"), "IDOR")
                self.assertEqual(len(finding.attributes.get("receipt_ids", [])), 2)
                self.assertTrue(
                    all(e.raw_ref.startswith("receipt:") for e in finding.evidence)
                )

                # Snapshot persistence round-trip preserves the stateful finding.
                snap_path = tmp_path / "runs" / "graph_snapshot.json"
                save_graph_snapshot(store, snap_path, project_id="idor-lab")
                reloaded = load_graph_snapshot(snap_path, project_id="idor-lab")
                reloaded_node = reloaded.get_node(finding.node_id, project_id="idor-lab")
                self.assertIsNotNone(reloaded_node)
                assert reloaded_node is not None
                self.assertEqual(reloaded_node.attributes.get("vuln_type"), "IDOR")
        finally:
            server.shutdown()
            server.server_close()

    def test_offline_compat_no_http_session_skips_llm_when_no_uncertain_chains(self) -> None:
        store = SecurityGraph()
        brief = CrossLayerAuditBrief(
            project_id="offline-ws",
            host_posture_weaknesses=(
                {"node_id": "host:1", "category": "edr_posture", "severity": "HIGH", "summary": "none"},
            ),
        )
        engine = WallbreakerAgentEngine(
            llm_client=_FailIfCalledLLM(),
            sandbox=None,
            http_session=None,
            cross_layer_brief=brief,
        )
        report = engine.deduce_with_report(store, project_id="offline-ws", initial_chains=[])
        self.assertEqual(report.agent_runs, {})
        self.assertEqual(report.chains, ())

    def test_cli_pipeline_probes_graph_entrypoints_with_live_stateful_context(self) -> None:
        probed: list[str] = []
        server, base_url = _start_stub_server(_make_auth_matrix_target(probed))
        try:
            with tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                mgr = LocalWorkspaceManager()
                ws = mgr.init_workspace(str(root), "CLI live workspace", "offline-cli")
                ws.verification.options.update(
                    {
                        "direct_base_url": base_url,
                        "auth_profiles": {
                            "admin": {
                                "login_url": "/login",
                                "body": {"username": "wf_admin", "password": "${ADMIN_PASS}"},
                            }
                        },
                    }
                )
                mgr.save_workspace(ws)
                (root / ".env.local").write_text(
                    "ADMIN_PASS=admin_secret_123\n", encoding="utf-8"
                )

                store = SecurityGraph()
                store.upsert_node(
                    SecurityNode(
                        node_id="proxy:caddy:/admin",
                        node_type=NodeType.INGRESS_ROUTE,
                        layer=ControlLayer.WAF,
                        name="/admin",
                        attributes={"path": "/admin"},
                        project_id="offline-cli",
                    )
                )
                save_graph_snapshot(
                    store, default_graph_snapshot_path(root), project_id="offline-cli"
                )

                llm = _PromptCapturingLLM()
                with (
                    patch("wallfacer.cli.commands.run.build_llm_client", return_value=llm),
                    redirect_stdout(io.StringIO()),
                    redirect_stderr(io.StringIO()),
                ):
                    rc = handle_pipeline(mgr, _cli_pipeline_args(str(root)))
                self.assertEqual(rc, 0)

                # No explicit auth-matrix path is configured, so the probe below proves
                # the pipeline collected the ingress route path from the workspace graph.
                self.assertIn("/admin", probed)

                # The stateful context (live HTTP session + cross-layer brief) reached
                # the Stage 3/4 Wallbreaker agent prompt.
                stage3 = [p for p in llm.prompts if "Uncertain AttackChains" in p]
                self.assertTrue(stage3, "expected the stateful Wallbreaker stage to run")
                prompt = stage3[-1]
                self.assertIn("Cross-Layer Audit Brief", prompt)
                self.assertIn("entrypoint:proxy:caddy:/admin", prompt)
                self.assertIn("auth_matrix_anomalies", prompt)
                self.assertIn("/admin", prompt)
                self.assertIn("Interactive multi-role sandbox HTTP session is active", prompt)
        finally:
            server.shutdown()
            server.server_close()

    def test_cli_pipeline_offline_workspace_creates_no_live_stateful_session(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            mgr = LocalWorkspaceManager()
            mgr.init_workspace(str(root), "CLI offline workspace", "offline-cli")

            store = SecurityGraph()
            store.upsert_node(
                SecurityNode(
                    node_id="proxy:caddy:/admin",
                    node_type=NodeType.INGRESS_ROUTE,
                    layer=ControlLayer.WAF,
                    name="/admin",
                    attributes={"path": "/admin"},
                    project_id="offline-cli",
                )
            )
            save_graph_snapshot(
                store, default_graph_snapshot_path(root), project_id="offline-cli"
            )

            llm = _PromptCapturingLLM()
            with (
                patch("wallfacer.cli.commands.run.build_llm_client", return_value=llm),
                redirect_stdout(io.StringIO()),
                redirect_stderr(io.StringIO()),
            ):
                rc = handle_pipeline(mgr, _cli_pipeline_args(str(root)))
            self.assertEqual(rc, 0)

            # Without a live target the pipeline builds no HTTP session, so no
            # stateful multi-role verification stage is started at all.
            self.assertFalse(any("Stage 3/4 Wallbreaker" in p for p in llm.prompts))

            # The offline cross-layer context stays actionable: the unreviewed public
            # entrypoint of the workspace graph surfaces in the review queue and hence
            # in the cross-layer audit brief built from it.
            review_queue = build_review_queue(root, store=store, project_id="offline-cli")
            brief = build_cross_layer_brief(store, "offline-cli", review_queue=review_queue)
            self.assertTrue(brief.has_actionable_context())
            self.assertTrue(
                any(
                    item.get("node_id") == "proxy:caddy:/admin"
                    for item in brief.perimeter_review_items
                )
            )

    def test_resolve_confined_path_recovers_leading_slash_stripped_inside_root(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            sub = root / "sources" / "app.php"
            sub.parent.mkdir(parents=True)
            sub.write_text("<?php echo 1;", encoding="utf-8")

            stripped_root = str(root).lstrip("/")
            stripped_sub = str(sub).lstrip("/")
            resolved_dir, matched = resolve_confined_path((root,), stripped_root)
            self.assertEqual(resolved_dir, root)
            self.assertEqual(matched, root)

            resolved_file, matched_f = resolve_confined_path((root,), stripped_sub)
            self.assertEqual(resolved_file, sub)
            self.assertEqual(matched_f, root)

            # Outside path stripped of leading '/' must NOT resolve to /etc/hosts.
            outside, _ = resolve_confined_path((root,), "etc/hosts")
            self.assertFalse(outside.exists())

    def test_harness_raise_on_budget_false_preserves_result_on_consecutive_tool_errors(
        self,
    ) -> None:
        class _AlwaysBadTool(AgentTool):
            name = "bad_tool"
            description = "always raises ToolInputError"
            input_schema: dict[str, Any] = {"type": "object", "properties": {}}

            def execute(self, args: dict[str, Any]) -> dict[str, Any]:
                del args
                raise ToolInputError("missing subdir")

        class _RepeatCallLLM:
            def complete(
                self,
                messages: list[dict[str, Any]],
                tools: list[dict[str, Any]] | None = None,
            ) -> dict[str, Any]:
                del messages, tools
                return {
                    "content": "",
                    "tool_calls": [{"id": "c1", "name": "bad_tool", "arguments": {}}],
                }

        harness = AgentHarness(
            llm_client=_RepeatCallLLM(),
            tools=[_AlwaysBadTool()],
            max_consecutive_tool_errors=2,
        )
        res = harness.run("sys", "user", raise_on_budget=False)
        self.assertEqual(res.termination_reason, TerminationReason.ERROR)
        self.assertIn("Consecutive recoverable tool errors reached limit (2)", res.termination_detail)
        self.assertGreaterEqual(res.tool_calls_used, 2)
        self.assertEqual(len(res.audit_log), 2)




class ConfigReconToCodeAuditHandoffTests(unittest.TestCase):
    """Verify ConfigReconAgent delegates source review to CodeAuditAgent via request_code_audit."""

    def test_request_code_audit_tool_attached_only_with_exploration_and_idempotent(self) -> None:
        store = SecurityGraph()
        with tempfile.TemporaryDirectory() as tmp:
            without_exp = [t.name for t in build_config_recon_tools(store, "p", workspace_root=tmp)]
            self.assertEqual(len(without_exp), 10)
            self.assertNotIn("request_code_audit", without_exp)

            exp = ExplorationGraph(project_id="p")
            with_exp = [
                t.name
                for t in build_config_recon_tools(store, "p", workspace_root=tmp, exploration=exp)
            ]
            self.assertIn("request_code_audit", with_exp)

            tool = RequestCodeAuditTool(exp, project_id="p")
            r1 = tool.execute(
                {
                    "target_area": "Dolibarr /dav/fileserver.php handler",
                    "reason": "Caddy proxies /dav without auth and PHP disable_functions is empty",
                    "route_or_path": "/dav/fileserver.php",
                    "suspected_vuln_types": ["AUTH_BYPASS", "PATH_TRAVERSAL"],
                    "config_evidence_ref": "Caddyfile:12-20",
                    "asset_node_id": "proxy:caddy:/dav",
                    "priority": "high",
                }
            )
            r2 = tool.execute(
                {
                    "target_area": "Dolibarr /dav/fileserver.php handler",
                    "reason": "Caddy proxies /dav without auth and PHP disable_functions is empty",
                    "route_or_path": "/dav/fileserver.php",
                }
            )
            self.assertTrue(r1["recorded"])
            self.assertEqual(r1["hint_id"], r2["hint_id"])
            self.assertEqual(len(exp.open_hints()), 1)
            self.assertIn("proxy:caddy:/dav", exp.anchored_assets(r1["hint_id"]))

    def test_config_recon_handoff_opens_code_audit_batch_without_static_endpoints_and_feeds_brief(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "Caddyfile").write_text(
                ":18080 {\n  reverse_proxy /admin/* 127.0.0.1:18081\n}\n",
                encoding="utf-8",
            )
            php_dir = root / "htdocs" / "admin"
            php_dir.mkdir(parents=True)
            (php_dir / "export.php").write_text(
                "<?php\n// missing role check\necho file_get_contents($_GET['f']);\n",
                encoding="utf-8",
            )

            store = SecurityGraph()
            store.upsert_node(
                SecurityNode(
                    node_id="proxy:caddy:/admin",
                    node_type=NodeType.INGRESS_ROUTE,
                    layer=ControlLayer.WAF,
                    name="/admin",
                    attributes={"path": "/admin"},
                    project_id="php-app",
                )
            )
            exp = ExplorationGraph(project_id="php-app")

            class _ReconHandoffLLM:
                def __init__(self) -> None:
                    self._step = 0

                def complete(
                    self,
                    messages: list[dict[str, Any]],
                    tools: list[dict[str, Any]] | None = None,
                ) -> dict[str, Any]:
                    del messages, tools
                    self._step += 1
                    if self._step == 1:
                        return {
                            "content": "",
                            "tool_calls": [
                                {
                                    "id": "rc-1",
                                    "name": "request_code_audit",
                                    "arguments": {
                                        "target_area": "PHP /admin export handler",
                                        "reason": "Caddyfile exposes /admin/* without proxy auth.",
                                        "route_or_path": "htdocs/admin/export.php",
                                        "suspected_vuln_types": ["AUTH_BYPASS", "PATH_TRAVERSAL"],
                                        "config_evidence_ref": "Caddyfile:1-3",
                                        "asset_node_id": "proxy:caddy:/admin",
                                        "priority": "high",
                                    },
                                }
                            ],
                        }
                    return {"content": "Delegated /admin PHP handler audit to CodeAuditAgent."}

            recon_agent = ConfigReconAgent(
                llm_client=_ReconHandoffLLM(),
                workspace_root=root,
                run_deterministic=False,
                exploration=exp,
            )
            recon_agent.recon(store, project_id="php-app")

            # Verify CrossLayerAuditBrief picks up the config_recon handoff too.
            brief = build_cross_layer_brief(
                store,
                "php-app",
                exploration_hints=[
                    {
                        "node_id": h.node_id,
                        "title": h.title,
                        "summary": h.summary,
                        "attributes": dict(h.attributes),
                    }
                    for h in exp.open_hints()
                ],
            )
            self.assertEqual(len(brief.config_recon_handoffs), 1)
            self.assertEqual(
                brief.config_recon_handoffs[0]["route_or_path"], "htdocs/admin/export.php"
            )

            # Verify CodeAuditAgent opens a batch even with ZERO static CODE_ENDPOINT/CODE_SINK nodes!
            seen_prompts: list[str] = []

            class _AuditConsumerLLM:
                def complete(
                    self,
                    messages: list[dict[str, Any]],
                    tools: list[dict[str, Any]] | None = None,
                ) -> dict[str, Any]:
                    del tools
                    seen_prompts.extend(str(m.get("content") or "") for m in messages)
                    return {"content": "Audited delegated config_handoff target."}

            audit_report = CodeAuditAgent(
                llm_client=_AuditConsumerLLM(),
                workspace_root=root,
                exploration=exp,
            ).audit(store, project_id="php-app")
            self.assertFalse(audit_report.llm_skipped)
            self.assertEqual(audit_report.target_counts.get("config_handoff"), 1)
            self.assertTrue(
                any("PHP /admin export handler" in p and "config_handoff" in p for p in seen_prompts)
            )


if __name__ == "__main__":
    unittest.main()
