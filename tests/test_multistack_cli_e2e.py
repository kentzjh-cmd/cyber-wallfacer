"""Multi-stack (Java / TypeScript / Go / Python) offline CLI & SARIF E2E suite.

Exercises the complete zero-dependency white-box blue-team CLI pipeline across
all four supported language extractors (Spring Boot Java, Express TypeScript,
Gin Go, and FastAPI Python) inside self-contained 5-layer temporary workspaces:

  1. ``wallfacer discover --dir <ws> --dry-run --json``
  2. ``wallfacer gaps --workspace <ws> --json``
  3. ``wallfacer run --workspace <ws> --verify --close --format json``
  4. ``wallfacer run --workspace <ws> --verify --close --format sarif``

Every workspace is generated in a ``TemporaryDirectory`` with zero external
network calls, zero real credentials, and deterministic local sandbox proofs.
"""

from __future__ import annotations

import io
import json
import tempfile
import unittest
from argparse import Namespace
from contextlib import redirect_stderr, redirect_stdout
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from unittest import mock

from wallfacer.cli.app import main as cli_main
from wallfacer.cli.commands.agent import handle_discover, handle_gaps
from wallfacer.workspace import LocalWorkspaceManager


@dataclass(frozen=True)
class _StackSpec:
    stack_id: str
    service: str
    repo_name: str
    rel_source_path: str
    source_code: str
    sink_line: int
    expected_vuln_entry: str
    expected_auth_entry: str
    sarif_rule_id: str
    sarif_cwe: str
    sarif_message: str
    waf_scope_path: str


_STACK_SPECS: tuple[_StackSpec, ...] = (
    _StackSpec(
        stack_id="java-spring",
        service="billing-java",
        repo_name="billing-java",
        rel_source_path="src/main/java/com/acme/OrderController.java",
        source_code=(
            "package com.acme;\n"
            "import org.springframework.web.bind.annotation.*;\n"
            "import org.springframework.security.access.prepost.PreAuthorize;\n"
            "\n"
            "@RestController\n"
            '@RequestMapping("/api/v1/orders")\n'
            "public class OrderController {\n"
            '    @GetMapping("/export")\n'
            '    public String exportOrders(@RequestParam("id") String id) {\n'
            '        return jdbcTemplate.queryForObject("SELECT * FROM orders WHERE id = " + id, String.class);\n'
            "    }\n"
            "\n"
            '    @PreAuthorize("hasRole(\'ADMIN\')")\n'
            '    @GetMapping("/admin")\n'
            "    public String adminSummary() {\n"
            '        return "ok";\n'
            "    }\n"
            "}\n"
        ),
        sink_line=10,
        expected_vuln_entry="/api/v1/orders/export",
        expected_auth_entry="/api/v1/orders/admin",
        sarif_rule_id="java.lang.security.audit.sqli.jdbc-sqli",
        sarif_cwe="CWE-89",
        sarif_message="SQL injection via unsanitized JDBC query concatenation.",
        waf_scope_path="/api/v1/orders",
    ),
    _StackSpec(
        stack_id="ts-express",
        service="catalog-ts",
        repo_name="catalog-ts",
        rel_source_path="src/routes/orders.ts",
        source_code=(
            'import express from "express";\n'
            "const app = express();\n"
            "\n"
            "export function exportOrders(req: any, res: any) {\n"
            "  const id = req.query.id;\n"
            '  const rows = db.query("SELECT * FROM orders WHERE id = " + id);\n'
            "  res.json(rows);\n"
            "}\n"
            "\n"
            "export function adminOrders(req: any, res: any) {\n"
            '  res.json({ ok: true });\n'
            "}\n"
            "\n"
            'app.get("/api/v1/orders/export", exportOrders);\n'
            'app.get("/api/v1/orders/admin", requireAuth, adminOrders);\n'
        ),
        sink_line=6,
        expected_vuln_entry="/api/v1/orders/export",
        expected_auth_entry="/api/v1/orders/admin",
        sarif_rule_id="javascript.express.security.audit.sqli",
        sarif_cwe="CWE-89",
        sarif_message="SQL injection via concatenated Express query parameter.",
        waf_scope_path="/api/v1/orders",
    ),
    _StackSpec(
        stack_id="go-gin",
        service="ledger-go",
        repo_name="ledger-go",
        rel_source_path="cmd/server/orders.go",
        source_code=(
            "package main\n"
            "\n"
            'import "github.com/gin-gonic/gin"\n'
            "\n"
            "func exportOrders(c *gin.Context) {\n"
            '    id := c.Query("id")\n'
            '    db.Query("SELECT * FROM orders WHERE id = " + id)\n'
            "}\n"
            "\n"
            "func adminOrders(c *gin.Context) {\n"
            '    c.JSON(200, gin.H{"ok": true})\n'
            "}\n"
            "\n"
            "func registerRoutes(r *gin.Engine) {\n"
            '    api := r.Group("/api/v1/orders")\n'
            '    api.GET("/export", exportOrders)\n'
            '    admin := api.Group("/admin")\n'
            "    admin.Use(AuthMiddleware())\n"
            '    admin.GET("/summary", adminOrders)\n'
            "}\n"
        ),
        sink_line=7,
        expected_vuln_entry="/api/v1/orders/export",
        expected_auth_entry="/api/v1/orders/admin/summary",
        sarif_rule_id="go.lang.security.audit.sqli.database-sql",
        sarif_cwe="CWE-89",
        sarif_message="SQL injection in Go database/sql query.",
        waf_scope_path="/api/v1/orders",
    ),
    _StackSpec(
        stack_id="py-fastapi",
        service="reports-py",
        repo_name="reports-py",
        rel_source_path="app/routes.py",
        source_code=(
            "from fastapi import Depends, FastAPI\n"
            "\n"
            "app = FastAPI()\n"
            "\n"
            '@app.get("/api/v1/orders/export")\n'
            "def export_orders(id: str):\n"
            '    return cursor.execute("SELECT * FROM orders WHERE id = " + id)\n'
            "\n"
            '@app.get("/api/v1/orders/admin")\n'
            "def admin_orders(user=Depends(get_current_user)):\n"
            '    return {"ok": True}\n'
        ),
        sink_line=7,
        expected_vuln_entry="/api/v1/orders/export",
        expected_auth_entry="/api/v1/orders/admin",
        sarif_rule_id="python.lang.security.audit.sqli.formatted-sql-query",
        sarif_cwe="CWE-89",
        sarif_message="SQL injection in Python cursor.execute.",
        waf_scope_path="/api/v1/orders",
    ),
)


def _run_cli(argv: list[str]) -> tuple[int, str, str]:
    out = io.StringIO()
    err = io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        rc = cli_main(argv)
    return rc, out.getvalue(), err.getvalue()


def _materialize_workspace(root: Path, spec: _StackSpec) -> Path:
    """Create a complete, self-contained 5-layer workspace for ``spec``."""
    ws = root / spec.stack_id
    src_file = ws / "repos" / spec.repo_name / spec.rel_source_path
    src_file.parent.mkdir(parents=True, exist_ok=True)
    src_file.write_text(spec.source_code, encoding="utf-8")

    # 1. SARIF 2.1.0 finding anchored to the exact sink line
    sarif_dir = ws / "sources" / "code"
    sarif_dir.mkdir(parents=True, exist_ok=True)
    sarif_doc = {
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "semgrep",
                        "rules": [
                            {
                                "id": spec.sarif_rule_id,
                                "properties": {"tags": [f"CWE:{spec.sarif_cwe}", "security"]},
                            }
                        ],
                    }
                },
                "results": [
                    {
                        "ruleId": spec.sarif_rule_id,
                        "level": "error",
                        "message": {"text": spec.sarif_message},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {
                                        "uri": f"{spec.repo_name}/{spec.rel_source_path}"
                                    },
                                    "region": {"startLine": spec.sink_line},
                                }
                            }
                        ],
                    }
                ],
            }
        ],
    }
    (sarif_dir / "semgrep.sarif.json").write_text(
        json.dumps(sarif_doc, indent=2), encoding="utf-8"
    )

    # 2. Coraza WAF rule (missing Unicode normalization, identical to benchmark pattern)
    waf_dir = ws / "sources" / "waf"
    waf_dir.mkdir(parents=True, exist_ok=True)
    (waf_dir / "coraza.conf").write_text(
        "SecRuleEngine On\n"
        'SecRule ARGS "@detectSQLi" \\\n'
        '    "id:942100,phase:2,deny,status:403,t:none,t:lowercase,'
        "msg:'SQL Injection Attack Detected',tag:'attack-sqli'\"\n",
        encoding="utf-8",
    )

    # 3. Host baseline snapshot
    baseline_dir = ws / "sources" / "baseline"
    baseline_dir.mkdir(parents=True, exist_ok=True)
    (baseline_dir / "host_baseline.json").write_text(
        json.dumps(
            {
                "provider": "defender",
                "controls": [
                    {
                        "control_id": "DEF-PRIV-001",
                        "node_id": f"baseline-{spec.stack_id}-priv",
                        "title": "Disallow privileged container security context",
                        "status": "failed",
                        "severity": "HIGH",
                        "service": spec.service,
                        "image": f"{spec.service}:1.0",
                    }
                ],
            },
            indent=2,
        ),
        encoding="utf-8",
    )

    # 4. EDR detect_only snapshot
    edr_dir = ws / "sources" / "edr"
    edr_dir.mkdir(parents=True, exist_ok=True)
    (edr_dir / "edr_snapshot.json").write_text(
        json.dumps(
            {
                "provider": "wazuh",
                "policies": [
                    {
                        "policy_id": f"edr-policy-{spec.stack_id}",
                        "name": "Detect Only Policy",
                        "policy_mode": "detect_only",
                        "covered_tactics": ["execution", "discovery"],
                    }
                ],
                "agents": [
                    {
                        "agent_id": f"edr-agent-{spec.stack_id}",
                        "service": spec.service,
                        "agent_status": "online",
                        "policy_id": f"edr-policy-{spec.stack_id}",
                        "version": "4.14.0",
                    }
                ],
            },
            indent=2,
        ),
        encoding="utf-8",
    )

    # 5. Cloud / Ingress / Container / IAM / Crown-jewel snapshot
    cloud_dir = ws / "sources" / "cloud"
    cloud_dir.mkdir(parents=True, exist_ok=True)
    (cloud_dir / "infra.json").write_text(
        json.dumps(
            {
                "network_entries": [
                    {
                        "node_id": "net-internet",
                        "name": "Public ALB 0.0.0.0/0",
                        "public_exposed": True,
                        "cidr": "0.0.0.0/0",
                    }
                ],
                "ingress_routes": [
                    {
                        "node_id": f"ing-{spec.stack_id}",
                        "name": f"{spec.service} Public Ingress",
                        "path_prefix": spec.waf_scope_path,
                        "service": spec.service,
                        "waf_policy_id": f"waf-{spec.stack_id}",
                    }
                ],
                "containers": [
                    {
                        "node_id": f"ctr-{spec.stack_id}",
                        "name": f"{spec.service}:1.0",
                        "service": spec.service,
                        "image": f"{spec.service}:1.0",
                        "egress_open": True,
                        "readonly_rootfs": False,
                        "privileged": True,
                    }
                ],
                "iam_roles": [
                    {
                        "node_id": f"Role-{spec.stack_id}",
                        "name": f"Role-{spec.stack_id}",
                        "permissions": ["rds-data:*"],
                    }
                ],
                "crown_jewels": [
                    {
                        "node_id": f"rds-{spec.stack_id}-prod",
                        "name": f"{spec.service} Production RDS",
                        "criticality": "critical",
                    }
                ],
                "edges": [
                    {
                        "source_id": "net-internet",
                        "target_id": f"ing-{spec.stack_id}",
                        "relation": "ROUTES_TO",
                    },
                    {
                        "source_id": f"ing-{spec.stack_id}",
                        "target_id": f"ctr-{spec.stack_id}",
                        "relation": "ROUTES_TO",
                    },
                    {
                        "source_id": f"ctr-{spec.stack_id}",
                        "target_id": f"Role-{spec.stack_id}",
                        "relation": "HAS_ROLE",
                    },
                    {
                        "source_id": f"Role-{spec.stack_id}",
                        "target_id": f"rds-{spec.stack_id}-prod",
                        "relation": "CAN_ACCESS",
                    },
                ],
            },
            indent=2,
        ),
        encoding="utf-8",
    )

    # 6. Workspace manifest (wallfacer.yaml)
    manifest = (
        f"project_id: {spec.stack_id}-e2e\n"
        f"name: {spec.stack_id} E2E Workspace\n"
        "repo_paths:\n"
        f"  - repos/{spec.repo_name}\n"
        "crown_jewel_ids:\n"
        f"  - rds-{spec.stack_id}-prod\n"
        "sources:\n"
        "  - source_id: src-code\n"
        "    layer: code\n"
        "    provider: semgrep-sarif\n"
        "    mode: offline_snapshot\n"
        "    location: sources/code/semgrep.sarif.json\n"
        "    secret_env_keys: []\n"
        "    status: unconfigured\n"
        "    options: {}\n"
        "  - source_id: src-waf\n"
        "    layer: waf\n"
        "    provider: coraza-secrule\n"
        "    mode: offline_snapshot\n"
        "    location: sources/waf/coraza.conf\n"
        "    secret_env_keys: []\n"
        "    status: unconfigured\n"
        "    options:\n"
        f"      policy_id: waf-{spec.stack_id}\n"
        f"      service: {spec.service}\n"
        f"      scope_path: {spec.waf_scope_path}\n"
        "  - source_id: src-baseline\n"
        "    layer: host\n"
        "    provider: defender-trivy\n"
        "    mode: offline_snapshot\n"
        "    location: sources/baseline/host_baseline.json\n"
        "    secret_env_keys: []\n"
        "    status: unconfigured\n"
        "    options: {}\n"
        "  - source_id: src-edr\n"
        "    layer: edr\n"
        "    provider: edr-snapshot\n"
        "    mode: offline_snapshot\n"
        "    location: sources/edr/edr_snapshot.json\n"
        "    secret_env_keys: []\n"
        "    status: unconfigured\n"
        "    options: {}\n"
        "  - source_id: src-cloud\n"
        "    layer: cloud\n"
        "    provider: cloud-iac-json\n"
        "    mode: offline_snapshot\n"
        "    location: sources/cloud/infra.json\n"
        "    secret_env_keys: []\n"
        "    status: unconfigured\n"
        "    options: {}\n"
    )
    (ws / "wallfacer.yaml").write_text(manifest, encoding="utf-8")
    return ws


class MultiStackCliE2ETests(unittest.TestCase):
    """Verify full offline CLI E2E parity across Java, TypeScript, Go, and Python."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp_root = Path(self._tmp.name)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_four_language_stacks_discover_gaps_run_sarif_and_closure_e2e(self) -> None:
        for spec in _STACK_SPECS:
            with self.subTest(stack=spec.stack_id):
                ws = _materialize_workspace(self.tmp_root, spec)

                # 1. wallfacer discover --dry-run --json
                rc, disc_out, disc_err = _run_cli(
                    ["discover", str(ws), "--dry-run", "--json"]
                )
                self.assertEqual(rc, 0, msg=f"{spec.stack_id} discover failed: {disc_err}")
                disc_payload: dict[str, Any] = json.loads(disc_out)
                self.assertTrue(disc_payload["dry_run"])
                self.assertFalse(disc_payload["written"])
                discovered_layers = {s["layer"] for s in disc_payload["sources"]}
                self.assertIn("code", discovered_layers)
                self.assertIn("waf", discovered_layers)

                # 2. wallfacer gaps --json
                rc, gaps_out, gaps_err = _run_cli(
                    ["gaps", "--workspace", str(ws), "--json"]
                )
                self.assertEqual(rc, 0, msg=f"{spec.stack_id} gaps failed: {gaps_err}")
                gaps_payload: dict[str, Any] = json.loads(gaps_out)
                self.assertEqual(gaps_payload["schema_version"], "wallfacer.gaps.v1")
                self.assertEqual(gaps_payload["project_id"], f"{spec.stack_id}-e2e")
                self.assertIn("summary", gaps_payload)
                self.assertIsInstance(gaps_payload["gaps"], list)

                # 3. wallfacer run --verify --close --format json
                rc, run_out, run_err = _run_cli(
                    [
                        "run",
                        "--workspace",
                        str(ws),
                        "--verify",
                        "--close",
                        "--format",
                        "json",
                    ]
                )
                self.assertEqual(rc, 0, msg=f"{spec.stack_id} run json failed: {run_err}")
                run_payload: dict[str, Any] = json.loads(run_out)
                ws_status = run_payload["workspace"]
                self.assertGreater(ws_status["node_count"], 5)
                self.assertGreater(ws_status["edge_count"], 5)
                self.assertEqual(ws_status["unaligned_node_ids"], [])
                self.assertTrue(
                    all(v == "synced" for v in ws_status["source_statuses"].values()),
                    msg=f"{spec.stack_id} source_statuses={ws_status['source_statuses']}",
                )

                chains = run_payload["chains"]
                self.assertGreaterEqual(
                    len(chains),
                    1,
                    msg=f"{spec.stack_id} produced 0 chains: {run_payload}",
                )

                # Verify canonical endpoint-to-sink linkage and sandbox-confirmed closure
                entry_points = {
                    (c.get("exploit_hypothesis") or {}).get("entry_point", "")
                    for c in chains
                }
                self.assertIn(
                    spec.expected_vuln_entry,
                    entry_points,
                    msg=f"{spec.stack_id} missing {spec.expected_vuln_entry} in {entry_points}",
                )
                closed_chains = [c for c in chains if c.get("status") == "closed"]
                self.assertGreaterEqual(
                    len(closed_chains),
                    1,
                    msg=f"{spec.stack_id} expected >=1 closed chain, got {[c.get('status') for c in chains]}",
                )
                for chain in closed_chains:
                    evidences = chain.get("closure_evidences") or []
                    self.assertTrue(evidences)
                    self.assertTrue(
                        any(ev.get("source") == "rule:local-rule-sandbox" for ev in evidences),
                        msg=f"{spec.stack_id} unexpected closure evidences: {evidences}",
                    )
                    waf_gates = [
                        g for g in chain.get("gates", []) if g.get("gate_id") == "gate-p3-waf"
                    ]
                    self.assertEqual(len(waf_gates), 1)
                    self.assertEqual(waf_gates[0]["verdict"], "bypassed")

                # 4. wallfacer run --verify --close --format sarif
                rc, sarif_out, sarif_err = _run_cli(
                    [
                        "run",
                        "--workspace",
                        str(ws),
                        "--verify",
                        "--close",
                        "--format",
                        "sarif",
                    ]
                )
                self.assertEqual(rc, 0, msg=f"{spec.stack_id} run sarif failed: {sarif_err}")
                sarif_payload: dict[str, Any] = json.loads(sarif_out)
                self.assertEqual(sarif_payload["version"], "2.1.0")
                self.assertEqual(
                    sarif_payload["$schema"],
                    "https://json.schemastore.org/sarif-2.1.0.json",
                )
                self.assertEqual(len(sarif_payload["runs"]), 1)
                sarif_run = sarif_payload["runs"][0]
                self.assertTrue(sarif_run["tool"]["driver"]["rules"])
                self.assertEqual(len(sarif_run["results"]), len(chains))
                for result in sarif_run["results"]:
                    self.assertTrue(result["ruleId"].startswith("wallfacer/"))
                    props = result["properties"]
                    self.assertEqual(props["project_id"], f"{spec.stack_id}-e2e")
                    self.assertTrue(props["evidences"])
                    phys = result["locations"][0]["physicalLocation"]
                    self.assertTrue(phys["artifactLocation"]["uri"])


class CliAgentHandlerTests(unittest.TestCase):
    """Regression tests for this domain."""

    def test_cli_agent_handlers_gaps_and_discover(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            mgr = LocalWorkspaceManager()
            mgr.init_workspace(tmp, name="Demo", project_id="demo")

            buf = io.StringIO()
            with mock.patch("sys.stdout", buf):
                rc = handle_gaps(
                    mgr,
                    Namespace(workspace=tmp, store="memory", no_sync=True, json=True, format="json"),
                )
            self.assertEqual(rc, 0)
            parsed = json.loads(buf.getvalue())
            self.assertEqual(parsed["project_id"], "demo")

            buf_text = io.StringIO()
            with mock.patch("sys.stdout", buf_text):
                rc_text = handle_gaps(
                    mgr,
                    Namespace(workspace=tmp, store="memory", no_sync=True, json=False, format="text"),
                )
            self.assertEqual(rc_text, 0)
            self.assertIn("Workspace 'demo' gaps:", buf_text.getvalue())

            buf_disc = io.StringIO()
            with mock.patch("sys.stdout", buf_disc):
                rc_disc = handle_discover(
                    mgr,
                    Namespace(
                        dir=tmp,
                        write=False,
                        dry_run=True,
                        json=True,
                        format="json",
                        project_id="demo",
                        name="Demo",
                    ),
                )
            self.assertEqual(rc_disc, 0)
            disc_payload = json.loads(buf_disc.getvalue())
            self.assertTrue(disc_payload["dry_run"])
            self.assertFalse(disc_payload["written"])


if __name__ == "__main__":
    unittest.main()
