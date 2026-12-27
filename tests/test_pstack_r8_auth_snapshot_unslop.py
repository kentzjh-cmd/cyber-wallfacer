"""Regression tests for Round 8 pstack fixes: snapshot persistence, auth_session 302/origin, CODE_SINK specificity."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from wallfacer.cli.app import main as cli_main
from wallfacer.deduction.engine import WallbreakerDeductionEngine
from wallfacer.graph import SecurityGraph, default_graph_snapshot_path, load_graph_snapshot
from wallfacer.models import (
    ControlLayer,
    NodeType,
    RelationType,
    SecurityEdge,
    SecurityNode,
)
from wallfacer.sandbox.auth_session import AuthLoginSpec, AuthSessionProvider


class PstackRound8Tests(unittest.TestCase):
    def test_source_sync_and_run_persist_graph_snapshot_for_mcp(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ws = Path(td)
            code_dir = ws / "repos" / "app"
            code_dir.mkdir(parents=True)
            (code_dir / "app.py").write_text(
                "from flask import Flask\napp = Flask(__name__)\n@app.get('/hello')\ndef hello(): return 'hi'\n",
                encoding="utf-8",
            )
            (ws / "wallfacer.yaml").write_text(
                json.dumps(
                    {
                        "project_id": "snap-test",
                        "name": "Snapshot Test",
                        "repo_paths": ["repos/app"],
                        "sources": [
                            {
                                "source_id": "src-code",
                                "layer": "code",
                                "provider": "python-ast",
                                "mode": "offline_snapshot",
                                "location": "repos/app",
                            }
                        ],
                    }
                ),
                encoding="utf-8",
            )
            rc_sync = cli_main(["source", "sync", "--workspace", str(ws)])
            self.assertEqual(rc_sync, 0)
            snap_path = default_graph_snapshot_path(ws)
            self.assertTrue(snap_path.is_file())
            loaded = load_graph_snapshot(snap_path, project_id="snap-test")
            self.assertGreater(len(loaded.list_nodes(project_id="snap-test")), 0)

            snap_path.unlink()
            rc_run = cli_main(["run", "--workspace", str(ws)])
            self.assertEqual(rc_run, 0)
            self.assertTrue(snap_path.is_file())
            loaded_after_run = load_graph_snapshot(snap_path, project_id="snap-test")
            self.assertGreater(len(loaded_after_run.list_nodes(project_id="snap-test")), 0)

    def test_auth_session_rejects_mismatched_login_base_url_origin(self) -> None:
        provider = AuthSessionProvider(
            profiles={},
            base_url="http://127.0.0.1:8080",
            allow_remote=False,
        )
        headers, err = provider._perform_login(
            AuthLoginSpec(
                path="/login",
                base_url="http://127.0.0.1:9999",
                method="POST",
                json_body={"u": "a", "p": "b"},
            )
        )
        self.assertEqual(headers, {})
        self.assertIn("does not match sandbox origin", err)

    def test_auth_session_rejects_302_failed_login_with_preflight_cookie_only(self) -> None:
        provider = AuthSessionProvider(
            profiles={},
            base_url="http://127.0.0.1:8080",
            allow_remote=False,
        )
        calls = iter(
            [
                (200, "", ["JSESSIONID=ANON_PRE"], {"x-csrf-token": "csrf_anon"}, ""),
                (302, "", [], {"location": "/login?error=bad_creds"}, ""),
            ]
        )
        provider._http_call = lambda *args, **kwargs: next(calls)  # type: ignore[method-assign]
        headers, err = provider._perform_login(
            AuthLoginSpec(
                path="/login",
                method="POST",
                csrf_preflight_path="/login",
                csrf_header="X-CSRF-Token",
                extract_cookies=True,
                form_body={"u": "a", "p": "wrong"},
            )
        )
        self.assertEqual(headers, {})
        self.assertIn("redirected", err)
        self.assertIn("without issuing a session cookie or token", err)

    def test_auth_session_rejects_bare_csrf_header_without_cookie_or_token(self) -> None:
        provider = AuthSessionProvider(
            profiles={},
            base_url="http://127.0.0.1:8080",
            allow_remote=False,
        )
        calls = iter(
            [
                (200, "", [], {"x-csrf-token": "csrf_anon"}, ""),
                (200, "ok", [], {}, ""),
            ]
        )
        provider._http_call = lambda *args, **kwargs: next(calls)  # type: ignore[method-assign]
        headers, err = provider._perform_login(
            AuthLoginSpec(
                path="/login",
                method="POST",
                csrf_preflight_path="/login",
                csrf_header="X-CSRF-Token",
                extract_cookies=False,
                form_body={"u": "a", "p": "b"},
            )
        )
        self.assertEqual(headers, {})
        self.assertIn("neither session cookies nor a token", err)

    def test_deduce_all_signals_keeps_code_sink_when_vuln_ranks_earlier(self) -> None:
        store = SecurityGraph()
        store.upsert_node(
            SecurityNode("entry:1", NodeType.INGRESS_ROUTE, ControlLayer.CLOUD, "entry")
        )
        store.upsert_node(
            SecurityNode(
                "vuln:1",
                NodeType.VULNERABILITY,
                ControlLayer.CLOUD,
                "CVE-2026-0001",
                attributes={"severity": "CRITICAL", "cve_id": "CVE-2026-0001"},
            )
        )
        store.upsert_node(
            SecurityNode(
                "sink:1",
                NodeType.CODE_SINK,
                ControlLayer.CODE,
                "exec",
                attributes={"vuln_type": "CMD_INJECTION", "severity": "HIGH", "file": "a.py", "line": 10},
            )
        )
        store.upsert_edge(SecurityEdge("entry:1", "vuln:1", RelationType.EXPOSES))
        store.upsert_edge(SecurityEdge("vuln:1", "sink:1", RelationType.CALLS))
        engine = WallbreakerDeductionEngine()
        chains = engine.deduce_all_signals(store, project_id="default")
        anchors = {c.anchor_node_id for c in chains}
        self.assertIn("sink:1", anchors)


if __name__ == "__main__":
    unittest.main()
