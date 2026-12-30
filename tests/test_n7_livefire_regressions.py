"""Regression tests captured during N7-1a ~ N7-4 open-standards live-fire testing."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from typing import Any
from unittest import mock

from wallfacer._yaml_fallback import load_all_yaml_or_json
from wallfacer.collectors.code import CodeCollector
from wallfacer.collectors.standards.cyclonedx import CycloneDxCollector
from wallfacer.collectors.standards.gateway_ir import GatewayIrCollector
from wallfacer.collectors.standards.iac_ir import EvaluatedIacCollector
from wallfacer.collectors.standards.ocsf import OcsfCollector
from wallfacer.collectors.standards.sarif import SarifCollector
from wallfacer.deduction.engine import WallbreakerDeductionEngine
from wallfacer.graph import SecurityGraph
from wallfacer.graph.aligner import DeterministicEntityAligner
from wallfacer.guardrails.confinement import resolve_confined_path
from wallfacer.guardrails.epistemic import AgentGuardrailError
from wallfacer.models import ControlLayer, DataSourceConfig, GateVerdict, NodeType
from wallfacer.paths import canonicalize_uri
from wallfacer.service.impact_router import _resolve_source_file


def _make_sqli_closure_chain(
    chain_id: str,
    *,
    gate_evidences: list[Any] | None = None,
) -> Any:
    from wallfacer.models import (
        AttackChain,
        ChainStatus,
        ControlGate,
        ExploitHypothesis,
        ImpactLevel,
        KillChainStage,
        VerificationLevel,
    )

    return AttackChain(
        chain_id=chain_id,
        target_node_id="ep:search",
        path_node_ids=["ep:search", "cj:db"],
        crown_jewel_ids=["cj:db"],
        impact_level=ImpactLevel.HIGH,
        status=ChainStatus.EXPLOITABLE,
        verification_level=VerificationLevel.SANDBOX_CONFIRMED,
        exploit_hypothesis=ExploitHypothesis(
            entry_point="/rest/products/search",
            vector="sqli",
            vuln_type="SQLi",
        ),
        gates=[
            ControlGate(
                gate_id="gate-p3-waf",
                layer=ControlLayer.WAF,
                stage=KillChainStage.WAF_BYPASS,
                node_id="ep:search",
                description="No WAF",
                verdict=GateVerdict.BYPASSED,
                evidences=list(gate_evidences or ()),
            )
        ],
    )


class TestN7LiveFireRegressions(unittest.TestCase):
    """Covers real dirty-data bugs found during offline live-fire verification."""

    def test_ocsf_prowler_status_code_normalization(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "prowler.ocsf.json"
            payload = [
                {
                    "class_uid": 2003,
                    "status_code": "FAIL",
                    "compliance": {"control": "CIS-2.1.5"},
                    "resources": [{"type": "AwsS3Bucket", "name": "b1", "data": {"arn": "arn:aws:s3:::b1"}}],
                },
                {
                    "class_uid": 2003,
                    "status_code": "PASS",
                    "compliance": {"control": "CIS-1.4"},
                    "resources": [{"type": "AwsIamUser", "uid": "arn:aws:iam::123:root", "name": "root"}],
                },
                {
                    "class_uid": 2003,
                    "status_code": "MANUAL",
                    "compliance": {"control": "CIS-9.9"},
                    "resources": [{"type": "AwsAccount", "name": "acct", "data": {"arn": "arn:aws:iam::123:root"}}],
                },
            ]
            path.write_text(json.dumps(payload), encoding="utf-8")
            cfg = DataSourceConfig(source_id="ocsf", layer=ControlLayer.HOST, provider="ocsf", location=str(path))
            nodes, _ = OcsfCollector().collect(cfg, project_id="p")
            by_ctrl = {
                n.attributes["control_id"]: n.attributes["status"]
                for n in nodes
                if n.node_type == NodeType.BASELINE_CONTROL
            }
            self.assertEqual(by_ctrl, {"CIS-2.1.5": "failed", "CIS-1.4": "passed", "CIS-9.9": "unknown"})

    def test_waf_rule_disabled_detect_only_and_log_bypass_under_block_policy(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            app_dir = root / "repos" / "demo"
            app_dir.mkdir(parents=True)
            (app_dir / "app.py").write_text(
                "from flask import Flask, request\n"
                "import sqlite3\n"
                "app = Flask(__name__)\n"
                "@app.route('/api/search', methods=['GET'])\n"
                "def search():\n"
                "    q = request.args.get('q', '')\n"
                "    return str(sqlite3.connect(':memory:').execute('SELECT ' + q))\n",
                encoding="utf-8",
            )
            sarif_path = root / "semgrep.sarif.json"
            sarif_path.write_text(
                json.dumps(
                    {
                        "version": "2.1.0",
                        "runs": [
                            {
                                "tool": {"driver": {"name": "semgrep", "rules": [{"id": "py.sqli", "properties": {"cwe": ["CWE-89"]}}]}},
                                "results": [
                                    {
                                        "ruleId": "py.sqli",
                                        "message": {"text": "SQLi"},
                                        "locations": [{"physicalLocation": {"artifactLocation": {"uri": "app.py"}, "region": {"startLine": 7}}}],
                                    }
                                ],
                            }
                        ],
                    }
                ),
                encoding="utf-8",
            )
            gw_dir = root / "gw"
            gw_dir.mkdir()
            cases = [
                ("block", "block", True, GateVerdict.PARTIAL),
                ("detect_only", "block", True, GateVerdict.BYPASSED),
                ("block", "log", True, GateVerdict.BYPASSED),
                ("block", "block", False, GateVerdict.BYPASSED),
            ]
            for r_mode, r_action, r_enabled, expected in cases:
                (gw_dir / "gateway.json").write_text(
                    json.dumps(
                        {
                            "policy_id": "gw-waf",
                            "service": "demo",
                            "mode": "block",
                            "routes": [{"route_id": "r:api", "match_path": "/api", "service": "demo", "waf_policy_id": "gw-waf"}],
                            "policy_rules": [
                                {
                                    "rule_id": "SQLI-1",
                                    "mode": r_mode,
                                    "enforcement_mode": r_mode,
                                    "action": r_action,
                                    "enabled": r_enabled,
                                    "scope_path": "/api",
                                    "tags": ["SQLi", "CWE-89"],
                                }
                            ],
                        }
                    ),
                    encoding="utf-8",
                )
                graph = SecurityGraph()
                code_cfg = DataSourceConfig(
                    source_id="code",
                    layer=ControlLayer.CODE,
                    provider="python-ast",
                    location=str(sarif_path),
                    options={"service": "demo", "repo_paths": [str(app_dir)]},
                )
                for node in CodeCollector().collect(code_cfg, "t")[0]:
                    graph.upsert_node(node)
                for edge in CodeCollector().collect(code_cfg, "t")[1]:
                    graph.upsert_edge(edge)
                gw_cfg = DataSourceConfig(
                    source_id="gw",
                    layer=ControlLayer.WAF,
                    provider="gateway_ir",
                    location=str(gw_dir),
                    options={"service": "demo", "waf_policy_id": "gw-waf"},
                )
                for node in GatewayIrCollector().collect(gw_cfg, "t")[0]:
                    graph.upsert_node(node)
                for edge in GatewayIrCollector().collect(gw_cfg, "t")[1]:
                    graph.upsert_edge(edge)
                DeterministicEntityAligner().align(graph, "t")
                chains = WallbreakerDeductionEngine().deduce_all_sinks(graph, project_id="t")
                waf_gate = next(g for g in chains[0].ordered_gates() if g.gate_id == "gate-p3-waf")
                self.assertEqual(waf_gate.verdict, expected, msg=f"case={(r_mode, r_action, r_enabled)}")

    def test_standard_collectors_tolerate_corrupt_files_and_warn(self) -> None:
        cases = [
            (
                "wallfacer.collectors.standards.sarif",
                SarifCollector(),
                ControlLayer.CODE,
                "sarif",
                "good.sarif",
                "bad.sarif",
                "utf8.sarif",
                json.dumps({"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "s"}}, "results": [{"ruleId": "r1", "message": {"text": "m"}, "locations": [{"physicalLocation": {"artifactLocation": {"uri": "a.py"}, "region": {"startLine": 1}}}]}]}]}),
            ),
            (
                "wallfacer.collectors.standards.cyclonedx",
                CycloneDxCollector(),
                ControlLayer.HOST,
                "cyclonedx",
                "good.json",
                "bad.json",
                "utf8.json",
                json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.5", "metadata": {"component": {"name": "app"}}, "vulnerabilities": [{"id": "CVE-2025-1", "affects": [{"ref": "pkg:npm/a@1.0"}]}]}),
            ),
            (
                "wallfacer.collectors.standards.ocsf",
                OcsfCollector(),
                ControlLayer.HOST,
                "ocsf",
                "good.ndjson",
                "bad.json",
                "utf8.json",
                '{"class_uid":2003,"status_code":"FAIL","compliance":{"control":"C1"},"resources":[{"type":"AwsS3Bucket","name":"b1"}]}\n{BAD\n',
            ),
            (
                "wallfacer.collectors.standards.iac_ir",
                EvaluatedIacCollector(),
                ControlLayer.CLOUD,
                "iac_ir",
                "good.yaml",
                "bad.json",
                "utf8.json",
                "apiVersion: v1\nkind: Service\nmetadata:\n  name: svc1\nspec:\n  type: LoadBalancer\n  ports:\n    - port: 80\n",
            ),
            (
                "wallfacer.collectors.standards.gateway_ir",
                GatewayIrCollector(),
                ControlLayer.WAF,
                "gateway_ir",
                "good.json",
                "bad.json",
                "utf8.json",
                json.dumps({"policy_id": "p1", "policy_rules": [{"rule_id": "r1", "mode": "block"}]}),
            ),
        ]
        for logger_name, collector, layer, provider, good_name, bad_name, utf8_name, good_body in cases:
            with tempfile.TemporaryDirectory() as tmp:
                d = Path(tmp)
                (d / good_name).write_text(good_body, encoding="utf-8")
                (d / bad_name).write_text('{"broken": [1, 2,', encoding="utf-8")
                (d / utf8_name).write_bytes(b"\xff\xfe\x80invalid")
                if provider in ("iac_ir", "gateway_ir"):
                    (d / "empty.yaml").write_text("  \n\n", encoding="utf-8")
                    (d / "malformed.yaml").write_text("apiVersion: v1\n  bad: [unclosed\n", encoding="utf-8")
                cfg = DataSourceConfig(source_id=provider, layer=layer, provider=provider, location=str(d))
                with self.assertLogs(logger_name, level="WARNING") as cm:
                    nodes, _ = collector.collect(cfg, project_id="p")
                self.assertGreaterEqual(len(nodes), 1, msg=f"{provider} dropped valid data")
                self.assertGreaterEqual(len(cm.output), 2, msg=f"{provider} missed warnings")

    def test_sarif_path_traversal_strictly_confined(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws_root = Path(tmp) / "ws"
            ws_root.mkdir()
            for evil in ("../../../../etc/passwd", "/etc/hosts", "sub/../../../../etc/passwd"):
                self.assertIsNone(_resolve_source_file(evil, [ws_root]))
                with self.assertRaises(AgentGuardrailError):
                    resolve_confined_path([ws_root], evil)
                norm = canonicalize_uri(evil, ["app"], repo_roots=[ws_root])
                self.assertNotIn("..", norm)
                self.assertFalse(norm.startswith("/"))
            evil_sarif = Path(tmp) / "evil.sarif"
            evil_sarif.write_text(
                json.dumps(
                    {
                        "version": "2.1.0",
                        "runs": [
                            {
                                "tool": {"driver": {"name": "evil"}},
                                "results": [
                                    {"ruleId": "t1", "message": {"text": "m"}, "locations": [{"physicalLocation": {"artifactLocation": {"uri": "../../../../etc/passwd"}, "region": {"startLine": 1}}}]},
                                    {"ruleId": "t2", "message": {"text": "m"}, "locations": [{"physicalLocation": {"artifactLocation": {"uri": "/etc/hosts"}, "region": {"startLine": 1}}}]},
                                ],
                            }
                        ],
                    }
                ),
                encoding="utf-8",
            )
            nodes, _ = SarifCollector().collect(
                DataSourceConfig(source_id="t", layer=ControlLayer.CODE, provider="sarif", location=str(evil_sarif)),
                project_id="p",
            )
            for node in nodes:
                file_val = str(node.attributes.get("file") or "")
                self.assertNotIn("..", file_val)
                self.assertFalse(file_val.startswith("/"))

    def test_yaml_fallback_parses_sequence_item_block_scalars(self) -> None:
        fixture = Path(__file__).parent / "fixtures" / "k8s_seq_block_scalar.yaml"
        docs = load_all_yaml_or_json(fixture.read_text(encoding="utf-8"))
        self.assertEqual(len(docs), 2)
        deploy = docs[0]
        self.assertEqual(deploy["kind"], "Deployment")
        init_cmd = deploy["spec"]["template"]["spec"]["initContainers"][0]["command"]
        self.assertEqual(init_cmd[0], "sh")
        self.assertEqual(init_cmd[1], "-c")
        self.assertIn('echo "Detecting runtime socket..."', init_cmd[2])
        self.assertIn("Found containerd socket", init_cmd[2])
        app_args = deploy["spec"]["template"]["spec"]["containers"][0]["args"]
        self.assertEqual(app_args, ["first folded line second folded line"])
        self.assertEqual(docs[1]["kind"], "ClusterRoleBinding")
        self.assertEqual(docs[1]["roleRef"]["name"], "cluster-admin")

        real_import = __import__

        def _block_yaml_import(name: str, *args: Any, **kwargs: Any) -> Any:
            if name == "yaml":
                raise ModuleNotFoundError("No module named 'yaml'")
            return real_import(name, *args, **kwargs)

        with mock.patch("builtins.__import__", side_effect=_block_yaml_import):
            nodes, edges = EvaluatedIacCollector().collect(
                DataSourceConfig(
                    source_id="iac",
                    layer=ControlLayer.CLOUD,
                    provider="iac_ir",
                    location=str(fixture),
                ),
                project_id="p",
            )
        node_ids = {n.node_id for n in nodes}
        self.assertIn("k8s-ctr:prod:socket-probe:app", node_ids)
        self.assertIn("k8s-role:cluster-admin", node_ids)
        self.assertTrue(any(e.target_id == "k8s-role:cluster-admin" for e in edges))

    def test_canonicalize_uri_anchors_cwd_relative_single_repo_path(self) -> None:
        roots = ("/workspace/cyber-wallfacer/examples/juice-shop-lab/repos/juice-shop",)
        self.assertEqual(
            canonicalize_uri(
                "examples/juice-shop-lab/repos/juice-shop/routes/search.ts",
                repo_ids=("juice-shop",),
                repo_roots=roots,
            ),
            "juice-shop/routes/search.ts",
        )
        self.assertEqual(
            canonicalize_uri(
                "repos/juice-shop/routes/login.ts",
                repo_ids=("juice-shop",),
                repo_roots=roots,
            ),
            "juice-shop/routes/login.ts",
        )
        self.assertEqual(
            canonicalize_uri("routes/search.ts", repo_ids=("juice-shop",), repo_roots=roots),
            "juice-shop/routes/search.ts",
        )
        self.assertEqual(
            canonicalize_uri("juice-shop/routes/search.ts", repo_ids=("juice-shop",), repo_roots=roots),
            "juice-shop/routes/search.ts",
        )
        # Without repo_roots, relative nested same-name dirs stay preserved under the root prefix.
        self.assertEqual(
            canonicalize_uri("src/juice-shop/handler.ts", repo_ids=("juice-shop",)),
            "juice-shop/src/juice-shop/handler.ts",
        )

    def test_closure_requires_positive_baseline_and_blocks_false_not_affected_openvex(self) -> None:
        import http.server
        import threading

        from wallfacer.cli.openvex import chains_to_openvex
        from wallfacer.closure.planner import MinimalCostClosurePlanner
        from wallfacer.models import (
            ChainStatus,
            Evidence,
            ObservationOutcome,
            RemediationOption,
            VerificationTask,
            VerificationTaskKind,
        )
        from wallfacer.sandbox.live import LiveHttpSandbox
        from wallfacer.sandbox.probe_profile import LiveProbe, LiveProbeProfile

        class _SilentNoWafHandler(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                body = b'{"status":"ok","data":[]}'
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, format: str, *args: Any) -> None:
                _ = (format, args)

        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _SilentNoWafHandler)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            url = f"http://127.0.0.1:{port}"
            profile = LiveProbeProfile(
                profile_id="no-waf-silent",
                waf_base_url=url,
                direct_base_url=url,
                probes=(
                    LiveProbe(
                        probe_id="probe-sqli",
                        vuln_type="SQLi",
                        entry_point="/rest/products/search",
                        params={"q": "' OR '1'='1"},
                        sink={"type": "body_regex", "value": r"SQLITE_ERROR|SQL syntax"},
                    ),
                ),
            )
            remediation = RemediationOption(
                layer=ControlLayer.CODE,
                title="Parameterize query",
                action_type="code_patch",
                estimated_cost="low",
            )
            graph = SecurityGraph()
            chain = _make_sqli_closure_chain("p:no-waf-sqli")
            sandbox = LiveHttpSandbox(graph, project_id="p", profile=profile)

            proof = MinimalCostClosurePlanner().close_chain(chain, remediation, sandbox)
            self.assertFalse(proof.closed)
            self.assertNotEqual(chain.status, ChainStatus.CLOSED)
            self.assertTrue(
                any("missing positive-control baseline" in ev.summary for ev in proof.evidences)
            )
            from types import SimpleNamespace

            vex = chains_to_openvex(SimpleNamespace(project_id="p"), [chain])  # type: ignore[arg-type]
            for stmt in vex.get("statements", []):
                self.assertNotEqual(stmt.get("status"), "not_affected")

            task = VerificationTask(
                intent_id="t-close-no-baseline",
                chain_id=chain.chain_id,
                gate_id="gate-p3-waf",
                kind=VerificationTaskKind.CLOSURE_REGRESSION,
                probe_overrides={
                    "remediation": {
                        "layer": "code",
                        "title": "Parameterize query",
                        "action_type": "code_patch",
                        "estimated_cost": "low",
                    }
                },
            )
            obs = sandbox.replay_task(chain, task)
            self.assertEqual(obs.outcome, ObservationOutcome.INCONCLUSIVE)
            self.assertFalse(obs.runtime_artifacts["closure_verified"])
            self.assertEqual(obs.runtime_artifacts["reason"], "missing_positive_control_baseline")

            # Cross-process persisted baseline with matching probe_id permits closure.
            chain_with_baseline = _make_sqli_closure_chain(
                "p:with-baseline",
                gate_evidences=[
                    Evidence(
                        source="live-target-probe:compare",
                        location="probe-sqli@/rest/products/search",
                        summary="waf_blocked=False, sink_triggered=True; waf_body=''",
                    )
                ],
            )
            proof_ok = LiveHttpSandbox(graph, project_id="p", profile=profile).verify_closure(
                chain_with_baseline, remediation
            )
            self.assertTrue(proof_ok.closed)

            # Mismatched probe_id in persisted baseline must NOT certify closure.
            chain_wrong_probe = _make_sqli_closure_chain(
                "p:wrong-baseline",
                gate_evidences=[
                    Evidence(
                        source="live-target-probe:compare",
                        location="other-probe@/rest/products/search",
                        summary="waf_blocked=False, sink_triggered=True; waf_body=''",
                    )
                ],
            )
            proof_mismatch = LiveHttpSandbox(graph, project_id="p", profile=profile).verify_closure(
                chain_wrong_probe, remediation
            )
            self.assertFalse(proof_mismatch.closed)
        finally:
            server.shutdown()
            server.server_close()

    def test_edge_direction_schema_rejects_inverted_edges_on_graph_writes(self) -> None:
        from wallfacer.graph import default_graph_snapshot_path, save_graph_snapshot
        from wallfacer.guardrails import CodeAuditSessionState, ToolInputError
        from wallfacer.models import SecurityNode
        from wallfacer.service.actions.config_write_actions import (
            action_record_alignment_edge,
            action_record_config_finding,
        )
        from wallfacer.service.actions.graph_write_actions import action_assert_link
        from wallfacer.workspace import LocalWorkspaceManager

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cfg = root / "waf.conf"
            cfg.write_text("SecRuleEngine On\nSecRule ARGS '@detectSQLi' id:1001,deny\n", encoding="utf-8")
            ws_dir = root / "ws"
            ws_dir.mkdir()
            (ws_dir / "wallfacer.yaml").write_text(
                "project_id: p\nname: p\nroot_dir: .\n", encoding="utf-8"
            )
            graph = SecurityGraph()
            nodes = [
                SecurityNode("ing:web", NodeType.INGRESS_ROUTE, ControlLayer.CLOUD, "/web", {}, "p"),
                SecurityNode("waf:main", NodeType.WAF_POLICY, ControlLayer.WAF, "main-waf", {}, "p"),
                SecurityNode("waf:rule:1", NodeType.WAF_RULE, ControlLayer.WAF, "rule-1", {}, "p"),
            ]
            for node in nodes:
                graph.upsert_node(node)
            session = CodeAuditSessionState()
            session.mark_read(cfg, 1, 2)

            # Inverted PROTECTED_BY and HAS_RULE must be rejected.
            for src, dst, rel in (
                ("ing:web", "waf:main", "PROTECTED_BY"),
                ("waf:rule:1", "waf:main", "HAS_RULE"),
            ):
                with self.assertRaises(ToolInputError):
                    action_record_alignment_edge(
                        graph, "p", root,
                        {
                            "source_id": src, "target_id": dst, "relation": rel,
                            "file_path": "waf.conf", "start_line": 1, "summary": "bad direction",
                        },
                        session=session,
                    )

            # Canonical directions succeed.
            for src, dst, rel in (
                ("waf:main", "ing:web", "PROTECTED_BY"),
                ("waf:main", "waf:rule:1", "HAS_RULE"),
            ):
                res = action_record_alignment_edge(
                    graph, "p", root,
                    {
                        "source_id": src, "target_id": dst, "relation": rel,
                        "file_path": "waf.conf", "start_line": 1, "summary": "canonical direction",
                    },
                    session=session,
                )
                self.assertEqual(res.data["relation"], rel)

            # action_record_config_finding with reversed link_direction rejects.
            with self.assertRaises(ToolInputError):
                action_record_config_finding(
                    graph, "p", root,
                    {
                        "node_type": "waf_rule", "layer": "waf", "name": "rule-2",
                        "file_path": "waf.conf", "start_line": 2, "summary": "reversed",
                        "link_to_node_id": "waf:main", "link_relation": "HAS_RULE",
                        "link_direction": "outgoing",
                    },
                    session=session,
                )

            # action_assert_link rejects reversed edges against snapshot nodes.
            save_graph_snapshot(graph, default_graph_snapshot_path(ws_dir), project_id="p")
            manager = LocalWorkspaceManager()
            for src, dst, rel in (
                ("ing:web", "waf:main", "PROTECTED_BY"),
                ("waf:rule:1", "waf:main", "HAS_RULE"),
            ):
                with self.assertRaises(ToolInputError):
                    action_assert_link(
                        manager, ws_dir,
                        {
                            "source_id": src, "target_id": dst, "relation": rel,
                            "anchor": {
                                "kind": "file_lines",
                                "path": str(cfg),
                                "start_line": 1,
                                "end_line": 1,
                                "quote": "SecRuleEngine On",
                            },
                        },
                    )

    def test_redactor_exempts_declarative_extract_fields_only(self) -> None:
        from wallfacer.guardrails import LiteralSecretRedactor, RegexRedactor

        secret = "opaque-live-session-secret-xyz"
        for redactor in (RegexRedactor(), LiteralSecretRedactor([secret])):
            args = {
                "path": "/rest/user/login",
                "extract_fields": {
                    "token": "json:authentication.token",
                    "session_id": "regex:sid=([a-z0-9]+)",
                    "api_key": "raw-not-an-extractor",
                    "auth_token": f"json:data.{secret}",
                },
            }
            redacted = redactor.redact_mapping(args)
            self.assertEqual(redacted["extract_fields"]["token"], "json:authentication.token")
            self.assertEqual(redacted["extract_fields"]["session_id"], "regex:sid=([a-z0-9]+)")
            self.assertEqual(redacted["extract_fields"]["api_key"], "[REDACTED_SECRET]")
            if isinstance(redactor, LiteralSecretRedactor):
                self.assertIn("[REDACTED_SECRET]", redacted["extract_fields"]["auth_token"])
                self.assertNotIn(secret, redacted["extract_fields"]["auth_token"])

            # Actual extracted response values MUST still be redacted.
            resp = redactor.redact_mapping({"extracted_fields": {"token": "live-jwt-value"}})
            self.assertEqual(resp["extracted_fields"]["token"], "[REDACTED_SECRET]")
