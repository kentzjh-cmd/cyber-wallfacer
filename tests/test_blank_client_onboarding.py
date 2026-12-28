"""Regression tests for blank-client installation, skill CLI, and cold-start discovery."""

from __future__ import annotations

import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from wallfacer.cli.app import main as cli_main
from wallfacer.cli.mcp_server import WallfacerMcpServer
from wallfacer.workspace import LocalWorkspaceManager, discover_workspace


class BlankClientOnboardingTests(unittest.TestCase):
    """Verify blank-client skill CLI, repo_paths auto-discovery, and closure control_note."""

    def test_discover_detects_app_dir_and_loose_source_files(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "demo-app"
            (root / "app").mkdir(parents=True)
            (root / "app" / "main.py").write_text(
                "from fastapi import FastAPI\napp = FastAPI()\n@app.get('/api/ping')\ndef ping():\n    return {'ok': True}\n",
                encoding="utf-8",
            )
            ws = discover_workspace(root)
            self.assertEqual(ws.repo_paths, ["."])

            # Java marker without src/ still detects "."
            java_root = Path(tmp) / "java-demo"
            java_root.mkdir()
            (java_root / "pom.xml").write_text("<project/>", encoding="utf-8")
            self.assertEqual(discover_workspace(java_root).repo_paths, ["."])

            # Loose Go file at root detects "."
            go_root = Path(tmp) / "go-demo"
            go_root.mkdir()
            (go_root / "main.go").write_text("package main\nfunc main() {}\n", encoding="utf-8")
            self.assertEqual(discover_workspace(go_root).repo_paths, ["."])

            # Snapshot-only workspace (only sources/code/semgrep.sarif.json) keeps repo_paths empty
            snap_root = Path(tmp) / "snap-only"
            (snap_root / "sources" / "code").mkdir(parents=True)
            (snap_root / "sources" / "code" / "semgrep.sarif.json").write_text(
                '{"version":"2.1.0","runs":[]}',
                encoding="utf-8",
            )
            self.assertEqual(discover_workspace(snap_root).repo_paths, [])

    def test_skill_cli_show_and_install(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = cli_main(["skill", "show"])
        self.assertEqual(rc, 0)
        self.assertIn("Cyber Wallfacer", buf.getvalue())
        self.assertIn("wallfacer_workspace", buf.getvalue())
        self.assertIn("_state", buf.getvalue())

        with tempfile.TemporaryDirectory() as tmp:
            dest = Path(tmp) / "custom-skill"
            rc_install = cli_main(["skill", "install", "--dir", str(dest)])
            self.assertEqual(rc_install, 0)
            installed = dest / "SKILL.md"
            self.assertTrue(installed.is_file())
            self.assertIn("wallfacer_closure", installed.read_text(encoding="utf-8"))

            # Refuses to overwrite without --force
            rc_dup = cli_main(["skill", "install", "--dir", str(dest)])
            self.assertEqual(rc_dup, 2)

            # Overwrites cleanly with --force
            rc_force = cli_main(["skill", "install", "--dir", str(dest), "--force"])
            self.assertEqual(rc_force, 0)

    def test_mcp_cold_start_extracts_real_route_and_emits_control_note(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "demo-app"
            (root / "app").mkdir(parents=True)
            (root / "waf").mkdir(parents=True)
            (root / "app" / "main.py").write_text(
                "import sqlite3\n"
                "from fastapi import FastAPI\n"
                "app = FastAPI()\n\n"
                "@app.get('/api/orders/search')\n"
                "def search_orders(q: str = ''):\n"
                "    conn = sqlite3.connect(':memory:')\n"
                "    cursor = conn.cursor()\n"
                "    cursor.execute(f\"SELECT id FROM orders WHERE customer = '{q}'\")\n"
                "    return {'results': cursor.fetchall()}\n",
                encoding="utf-8",
            )
            (root / "sast.sarif").write_text(
                json.dumps(
                    {
                        "version": "2.1.0",
                        "runs": [
                            {
                                "tool": {"driver": {"name": "semgrep"}},
                                "results": [
                                    {
                                        "ruleId": "python.lang.security.audit.formatted-sql-query",
                                        "message": {"text": "SQL injection in search_orders"},
                                        "properties": {"cwe": ["CWE-89"]},
                                        "locations": [
                                            {
                                                "physicalLocation": {
                                                    "artifactLocation": {"uri": "app/main.py"},
                                                    "region": {"startLine": 9},
                                                }
                                            }
                                        ],
                                    }
                                ],
                            }
                        ],
                    }
                ),
                encoding="utf-8",
            )
            (root / "waf" / "rules.conf").write_text(
                "SecRuleEngine DetectionOnly\n",
                encoding="utf-8",
            )

            manager = LocalWorkspaceManager()
            server = WallfacerMcpServer(manager=manager, allowed_roots=(Path(tmp),))
            init_res = server.call_tool(
                "wallfacer_init_workspace",
                {"directory": str(root), "disabled_layers": ["edr", "host", "cloud"]},
            )
            self.assertTrue(init_res["written"])
            loaded_ws = manager.load_workspace(str(root))
            self.assertEqual(loaded_ws.repo_paths, ["."])

            pipe_res = server.call_tool(
                "wallfacer_run_pipeline",
                {"workspace": str(root), "verify": True},
            )
            self.assertEqual(len(pipe_res["chains"]), 1)
            chain_id = pipe_res["chains"][0]["chain_id"]

            brief = server.call_tool(
                "wallfacer_get_remediation_brief",
                {"workspace": str(root), "chain_id": chain_id},
            )
            self.assertEqual(brief["entry"]["route"], "/api/orders/search")

            closed = server.call_tool(
                "wallfacer_close_chain",
                {
                    "workspace": str(root),
                    "chain_id": chain_id,
                    "action_type": "code_patch",
                    "apply_sandbox": True,
                },
            )
            self.assertTrue(closed["closed"])
            self.assertTrue(closed["control_passed"])
            self.assertNotIn("control_note", closed)

    def test_local_rule_sandbox_rejects_overly_broad_virtual_patch_on_benign_control(self) -> None:
        from wallfacer.graph import SecurityGraph
        from wallfacer.models import (
            AttackChain,
            ControlLayer,
            ExploitHypothesis,
            KillChainStage,
            RemediationOption,
        )
        from wallfacer.sandbox.local import LocalRuleSandbox

        graph = SecurityGraph()
        sandbox = LocalRuleSandbox(graph, project_id="proj-control")
        chain = AttackChain(
            chain_id="chain-sqli-1",
            project_id="proj-control",
            target_node_id="sink:sqli",
            path_node_ids=("ep:search", "sink:sqli"),
            exploit_hypothesis=ExploitHypothesis(
                vuln_type="SQLi",
                vector="query param q",
                entry_point="/api/orders/search",
                minimal_payload="' OR 1=1 --",
                expected_indicator="sql_error",
            ),
        )
        overbroad = RemediationOption(
            layer=ControlLayer.WAF,
            title="Block all requests",
            action_type="waf_virtual_patch",
            estimated_cost="low",
            patch_preview='SecRule ARGS "@rx .*" "id:99001,phase:2,deny,status:403"',
            target_stage=KillChainStage.WAF_BYPASS,
        )
        scoped = RemediationOption(
            layer=ControlLayer.WAF,
            title="Block SQLi only",
            action_type="waf_virtual_patch",
            estimated_cost="low",
            patch_preview='SecRule ARGS:q "@detectSQLi" "id:99001,phase:2,deny,status:403"',
            target_stage=KillChainStage.WAF_BYPASS,
        )

        bad_proof = sandbox.verify_closure(chain, overbroad)
        self.assertFalse(bad_proof.control_passed)
        self.assertFalse(bad_proof.closed)

        good_proof = sandbox.verify_closure(chain, scoped)
        self.assertTrue(good_proof.control_passed)
        self.assertTrue(good_proof.closed)
