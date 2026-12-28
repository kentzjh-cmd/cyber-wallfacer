"""Regression tests for universal cross-stack N6 defects exposed on Java/Spring Boot."""

from __future__ import annotations

import http.server
import json
import tempfile
import threading
import unittest
from pathlib import Path

from wallfacer.agentcore import RegexRedactor, ToolInputError
from wallfacer.agentcore.code_write_tools import RecordCodeFindingTool
from wallfacer.deduction.context_brief import classify_auth_profile_tier
from wallfacer.deduction.frontier import rank_frontier_chains
from wallfacer.graph import SecurityGraph
from wallfacer.guardrails.confinement import CodeAuditSessionState, verify_code_anchor
from wallfacer.models import (
    AttackChain,
    ChainStatus,
    ControlLayer,
    NodeType,
    RelationType,
    SecurityNode,
)
from wallfacer.sandbox.auth_matrix import run_auth_matrix, run_workspace_auth_matrix
from wallfacer.sandbox.http_session import SandboxHttpSession


class _MockJwtAppHandler(http.server.BaseHTTPRequestHandler):
    """Minimal loopback HTTP server returning JSON JWT + HTTP-200 envelope codes."""

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        return

    def do_POST(self) -> None:
        length = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(length).decode("utf-8", "replace")
        if self.path == "/login":
            data = json.loads(body or "{}")
            user = data.get("username")
            if user == "admin":
                resp = json.dumps({"code": 200, "token": "tok-admin"}).encode("utf-8")
            elif user == "auditor":
                resp = json.dumps({"code": 200, "token": "tok-auditor"}).encode("utf-8")
            else:
                resp = json.dumps({"code": 401, "msg": "bad credentials"}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(resp)
            return
        self.send_response(404)
        self.end_headers()

    def do_GET(self) -> None:
        auth = self.headers.get("Authorization", "")
        if self.path == "/api/public":
            payload = {"code": 200, "data": "ok"}
        elif self.path == "/api/notice/1":
            if not auth:
                payload = {"code": 401, "msg": "unauthenticated"}
            elif auth == "Bearer tok-admin":
                payload = {"code": 200, "data": {"noticeContent": "secret"}}
            else:
                payload = {"code": 403, "msg": "no permission"}
        elif self.path == "/api/test/user/1":
            if not auth:
                payload = {"code": 401, "msg": "unauthenticated"}
            else:
                payload = {"code": 200, "data": {"userId": 1, "username": "admin"}}
        else:
            self.send_response(404)
            self.end_headers()
            return
        raw = json.dumps(payload).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(raw)


class TestCrossStackN6Fixes(unittest.TestCase):
    def test_record_code_finding_auto_links_enclosing_endpoint(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "repo"
            ctrl = root / "src" / "NoticeController.java"
            ctrl.parent.mkdir(parents=True)
            ctrl.write_text(
                "public class NoticeController {\n"
                "  @GetMapping(\"/{id}\")\n"
                "  public Object getInfo(Long id) {\n"
                "    return noticeService.find(id);\n"
                "  }\n"
                "  @GetMapping(\"/list\")\n"
                "  public Object list() {\n"
                "    return noticeService.list();\n"
                "  }\n"
                "}\n",
                encoding="utf-8",
            )
            store = SecurityGraph()
            project_id = "proj-java"
            store.upsert_node(
                SecurityNode(
                    node_id="ep:get:/system/notice/{id}",
                    node_type=NodeType.CODE_ENDPOINT,
                    layer=ControlLayer.CODE,
                    name="GET /system/notice/{id}",
                    project_id=project_id,
                    attributes={
                        "file": "repo/src/NoticeController.java",
                        "handler_file": "repo/src/NoticeController.java",
                        "line": 2,
                        "handler_start_line": 2,
                        "handler_end_line": 5,
                        "service": "ruoyi",
                    },
                )
            )
            store.upsert_node(
                SecurityNode(
                    node_id="ep:get:/system/notice/list",
                    node_type=NodeType.CODE_ENDPOINT,
                    layer=ControlLayer.CODE,
                    name="GET /system/notice/list",
                    project_id=project_id,
                    attributes={
                        "file": "repo/src/NoticeController.java",
                        "handler_file": "repo/src/NoticeController.java",
                        "line": 6,
                        "handler_start_line": 6,
                        "handler_end_line": 9,
                        "service": "ruoyi",
                    },
                )
            )

            session = CodeAuditSessionState()
            session.mark_read(ctrl, 1, 10)
            tool = RecordCodeFindingTool(
                store=store,
                project_id=project_id,
                workspace_root=root,
                redactor=RegexRedactor(),
                session=session,
            )
            # Omit endpoint_node_id intentionally — must auto-link to enclosing handler.
            res = tool.execute(
                {
                    "file_path": "src/NoticeController.java",
                    "start_line": 3,
                    "end_line": 5,
                    "vuln_type": "IDOR",
                    "sink_name": "NoticeController.getInfo",
                    "summary": "Missing @PreAuthorize on getInfo",
                    "evidence_refs": ["src/NoticeController.java:3-5"],
                }
            )
            self.assertEqual(res["endpoint_node_id"], "ep:get:/system/notice/{id}")
            calls = [
                e
                for e in store.list_edges(project_id=project_id)
                if e.relation == RelationType.CALLS
                and e.source_id == "ep:get:/system/notice/{id}"
                and e.target_id == res["sink_id"]
            ]
            self.assertEqual(len(calls), 1)
            sink = store.get_node(res["sink_id"], project_id=project_id)
            self.assertIsNotNone(sink)
            assert sink is not None
            self.assertEqual(sink.attributes.get("service"), "ruoyi")

    def test_auth_matrix_supports_declarative_jwt_and_json_200_envelopes(self) -> None:
        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _MockJwtAppHandler)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            base = f"http://127.0.0.1:{port}"
            session = SandboxHttpSession(direct_base_url=base)
            self.assertEqual(session.direct_base_url, base)

            profiles = {
                "admin-console": {
                    "login": {
                        "path": "/login",
                        "method": "POST",
                        "json_body": {"username": "${ADMIN_U}", "password": "x"},
                        "extract_json_token_path": "token",
                        "token_header": "Authorization",
                        "token_prefix": "Bearer ",
                    }
                },
                "operator-console": {
                    "login": {
                        "path": "/login",
                        "method": "POST",
                        "json_body": {"username": "${OP_U}", "password": "x"},
                        "extract_json_token_path": "token",
                        "token_header": "Authorization",
                        "token_prefix": "Bearer ",
                    }
                },
            }
            secrets = {"ADMIN_U": "admin", "OP_U": "auditor"}
            report = run_workspace_auth_matrix(
                {"auth_profiles": profiles},
                ["/api/public", "/api/notice/1", "/api/test/user/1"],
                secrets,
                base_url=session.direct_base_url,
            )
            self.assertEqual(
                report.role_login_status,
                {"admin-console": True, "operator-console": True},
            )
            self.assertEqual(report.anon_exposures, ("/api/public",))
            by_key = {(r.role, r.path): r.verdict for r in report.results}
            self.assertEqual(by_key[("anon", "/api/notice/1")], "LOGIN")
            self.assertEqual(by_key[("operator-console", "/api/notice/1")], "DENIED")
            self.assertEqual(by_key[("admin-console", "/api/notice/1")], "ALLOWED")
            self.assertEqual(by_key[("operator-console", "/api/test/user/1")], "ALLOWED")
            self.assertEqual(by_key[("admin-console", "/api/test/user/1")], "ALLOWED")

            # Direct call to run_auth_matrix also succeeds with same declarative profile.
            direct_report = run_auth_matrix(
                base, ["/api/notice/1"], profiles, secrets
            )
            self.assertTrue(direct_report.role_login_status["operator-console"])
        finally:
            server.shutdown()
            server.server_close()

    def test_verify_code_anchor_allows_repo_app_config_but_rejects_workspace_artifacts(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp) / "ws"
            repo_cfg = ws / "repos" / "app" / "src" / "main" / "resources" / "application-druid.yml"
            repo_cfg.parent.mkdir(parents=True)
            repo_cfg.write_text(
                "spring:\n  datasource:\n    druid:\n      statViewServlet:\n        enabled: true\n",
                encoding="utf-8",
            )
            (ws / "wallfacer.yaml").write_text("project_id: p\n", encoding="utf-8")
            (ws / "README.md").write_text("# Doc\nenabled: true\n", encoding="utf-8")
            snap = ws / "sources" / "waf" / "snapshot.json"
            snap.parent.mkdir(parents=True)
            snap.write_text('{"mode": "block"}\n', encoding="utf-8")
            probe = ws / "probes" / "app.probes.json"
            probe.parent.mkdir(parents=True)
            probe.write_text('{"probes": []}\n', encoding="utf-8")

            # App-bundled YAML inside repo succeeds with verbatim quote
            refs, _evs, rel, start, end = verify_code_anchor(
                ["repos/app/src/main/resources/application-druid.yml:4-5"],
                roots=(ws,),
                code_quotes={
                    "repos/app/src/main/resources/application-druid.yml:4-5": "statViewServlet:\n enabled: true"
                },
            )
            self.assertEqual(
                refs, ("ws/repos/app/src/main/resources/application-druid.yml:4-5",)
            )
            self.assertEqual((start, end), (4, 5))
            self.assertTrue(rel.endswith("application-druid.yml"))

            # Workspace manifest, docs, collector snapshots, and probe profiles remain rejected
            for bad_ref, bad_quote in (
                ("wallfacer.yaml:1-1", "project_id: p"),
                ("README.md:1-2", "enabled: true"),
                ("sources/waf/snapshot.json:1-1", '"mode": "block"'),
                ("probes/app.probes.json:1-1", '"probes": []'),
            ):
                with self.assertRaises(ToolInputError):
                    verify_code_anchor(
                        [bad_ref],
                        roots=(ws,),
                        code_quotes={bad_ref: bad_quote},
                    )

    def test_operator_console_classified_consistently_as_low_priv(self) -> None:
        self.assertEqual(classify_auth_profile_tier("operator-console"), ("low_priv", False))

        store = SecurityGraph()
        project_id = "proj-op"
        store.upsert_node(
            SecurityNode(
                node_id="ep:user",
                node_type=NodeType.CODE_ENDPOINT,
                layer=ControlLayer.CODE,
                name="/api/item",
                project_id=project_id,
                attributes={"auth_required": True, "auth_level": "authenticated"},
            )
        )
        store.upsert_node(
            SecurityNode(
                node_id="sink:idor",
                node_type=NodeType.CODE_SINK,
                layer=ControlLayer.CODE,
                name="item",
                project_id=project_id,
                attributes={"vuln_type": "IDOR", "file": "item.java"},
            )
        )
        chain = AttackChain(
            chain_id="c:item",
            project_id=project_id,
            target_node_id="sink:idor",
            path_node_ids=("ep:user", "sink:idor"),
            status=ChainStatus.NEEDS_SANDBOX_CHECK,
        )
        # Even without explicit auth_profile_tiers, operator-console is recognized as low_priv.
        ranked = rank_frontier_chains(
            [chain],
            store,
            project_id=project_id,
            available_auth_profiles=("admin-console", "operator-console"),
        )
        self.assertIn("low_priv_foothold", ranked[0].resistance_tags)


if __name__ == "__main__":
    unittest.main()
