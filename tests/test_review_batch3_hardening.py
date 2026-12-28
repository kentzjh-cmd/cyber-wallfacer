"""Regression tests covering Full-Codebase Review Batch 3 hardening (`#32`)."""

from __future__ import annotations

import json
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from typing import Any
from unittest.mock import patch

from wallfacer import _yaml_fallback, models, paths, vulns
from wallfacer.agentcore import (
    AgentBudget,
    RegexRedactor,
    ToolInputError,
    code_tools,
)
from wallfacer.agentcore.llm import ScriptedLLMClient
from wallfacer.cli.sarif import chains_to_sarif
from wallfacer.closure.planner import MinimalCostClosurePlanner
from wallfacer.collectors.cloud import CloudCollector
from wallfacer.collectors.code import CodeCollector
from wallfacer.collectors.code_ts import extract_express_routes
from wallfacer.collectors.live.safeline import SafeLineClient
from wallfacer.collectors.live.wazuh import WazuhClient
from wallfacer.collectors.nginx import NginxProxyCollector
from wallfacer.collectors.waf import WafCollector
from wallfacer.graph import SecurityGraph
from wallfacer.graph.aligner import DeterministicEntityAligner
from wallfacer.graph.config_recon import ConfigReconAgent
from wallfacer.graph.neo4j_store import Neo4jConfig
from wallfacer.models import (
    AttackChain,
    ChainStatus,
    ControlGate,
    ControlLayer,
    DataSourceConfig,
    EdrProfile,
    EntryContract,
    Evidence,
    ExploitHypothesis,
    GateVerdict,
    KillChainStage,
    LabEnvironmentRef,
    NodeType,
    ProofOfClosureResult,
    RelationType,
    RemediationOption,
    SandboxReplayResult,
    SecurityEdge,
    SecurityNode,
    SinkCriteria,
    VerificationConfig,
    VerificationContext,
    VerificationLevel,
    WafProfile,
    WorkspaceConfig,
)
from wallfacer.sandbox.live import (
    LiveHttpSandbox,
    LiveProbe,
    LiveProbeProfile,
    synthesize_live_probe,
)
from wallfacer.sandbox.local import LocalRuleSandbox, generate_sandbox_compose
from wallfacer.workspace.manager import LocalWorkspaceManager, load_env_local
from wallfacer.workspace.runs import save_run_audit


def _minimal_lab_doc() -> dict[str, Any]:
    return {
        "apiVersion": "wallfacer.dev/v1",
        "kind": "VerificationEnvironment",
        "metadata": {"name": "hardening-lab", "target": "demo"},
        "spec": {
            "network": {"name": "lab-shared", "subnet": "10.99.0.0/24", "gateway": "10.99.0.1"},
            "components": [],
            "target": {
                "kind": "container",
                "name": "demo-target",
                "hostname": "demo-target.lab.local",
                "image": {"url": "ubuntu:24.04", "os": "ubuntu-24.04"},
                "container": {
                    "network": "lab-shared",
                    "workdir": "/srv/app",
                    "publish": ["127.0.0.1:3001:3000"],
                },
                "app": {"port": 3000, "host_port": 18080},
                "source": {"repo": "https://example.invalid/demo.git", "dir": "app"},
                "runtime": {
                    "kind": "node",
                    "version": "v20.11.0",
                    "install": "npm ci",
                    "start": "node app.js",
                    "env": {"SAFE_KEY": "ok"},
                },
                "health": {"path": "/", "expect_status": 200},
                "packages": ["git"],
                "ssh": {"user": "labuser", "port": 2222},
            },
        },
    }


def _chain_with_gate(
    *,
    verdict: GateVerdict = GateVerdict.PARTIAL,
    level: VerificationLevel = VerificationLevel.STATIC_ANALYSIS,
    vuln_type: str = "SQLi",
    entry_point: str = "/rest/products/search",
    node_id: str | None = "waf:1",
) -> tuple[AttackChain, ControlGate]:
    gate = ControlGate(
        gate_id="gate-p3-waf",
        layer=ControlLayer.WAF,
        stage=KillChainStage.WAF_BYPASS,
        description="WAF inspection",
        verdict=verdict,
        node_id=node_id,
        verification_level=level,
        evidences=[Evidence(source="waf-secrule", location="waf:1", summary="Candidate rule")],
    )
    chain = AttackChain(
        chain_id="chain-b3",
        target_node_id="sink:sqli:1",
        anchor_node_id="sink:sqli:1",
        path_node_ids=["net:public", "ep:get:/rest/products/search", "sink:sqli:1"],
        gates=[gate],
        project_id="proj-b3",
        exploit_hypothesis=ExploitHypothesis(
            vuln_type=vuln_type,
            vector="HTTP GET query q",
            entry_point=entry_point,
            minimal_payload="' OR 1=1--",
        ),
    )
    return chain, gate


class Batch3WebRunsLiveClientTests(unittest.TestCase):
    """B3-2: runs confinement, web workbench limits/redaction/authz, and live client hardening."""

    def test_save_run_audit_rejects_traversal_run_id(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            mgr = LocalWorkspaceManager()
            cfg = mgr.init_workspace(tmp, "p-run", "p-run")
            status = mgr.sync_sources(cfg, persist=False)
            with self.assertRaises(ValueError):
                save_run_audit(tmp, status, [], run_id="../escape")

    def test_live_clients_and_neo4j_hide_secrets_and_enforce_read_only(self) -> None:
        sl = SafeLineClient("https://127.0.0.1:9443", username="admin", password="stub-password-aaa")
        sl.token = "stub-token-aaa"
        wz = WazuhClient(
            "https://127.0.0.1:55000", username="wazuh-wui", password="stub-password-aaa"
        )
        wz.token = "stub-token-aaa"
        n4 = Neo4jConfig(
            uri="bolt://127.0.0.1:7687", user="neo4j", password="stub-password-aaa"
        )

        for secret in ("stub-password-aaa", "stub-token-aaa"):
            self.assertNotIn(secret, repr(sl))
            self.assertNotIn(secret, repr(wz))
            self.assertNotIn(secret, repr(n4))

        with self.assertRaises(ValueError):
            SafeLineClient("ftp://127.0.0.1:9443").request("GET", "/api/open/site")

        with self.assertRaises(PermissionError):
            sl.request("DELETE", "/api/open/site/1")

        with self.assertRaises(PermissionError):
            wz.request("POST", "/agents")

        seen_paths: list[str] = []

        def _fake_wz_request(
            method: str, path: str, payload: Any = None, **kwargs: Any
        ) -> dict[str, Any]:
            seen_paths.append(path)
            return {"data": {}}

        with (
            patch.object(wz, "ensure_token", return_value="stub-token-aaa"),
            patch.object(wz, "request", side_effect=_fake_wz_request),
        ):
            wz.agent_config("001/../agents", "logcollector", "localfile")
        self.assertEqual(seen_paths, ["agents/001%2F..%2Fagents/config/logcollector/localfile"])


class Batch3SandboxClosureAgentTests(unittest.TestCase):
    """B3-3: sandbox, closure, paths, models, vulns, agentcore, and config_recon hardening."""

    def test_local_sandbox_compose_sanitization_multirule_and_url_encoding(self) -> None:
        ws = WorkspaceConfig(project_id="demo\nevil_service:", name="demo", root_dir="/tmp")
        chain, _ = _chain_with_gate()
        compose = generate_sandbox_compose(ws, chain)
        self.assertIn("# Project: demo evil_service:", compose)
        self.assertNotIn("demo\nevil_service:", compose)

        store = SecurityGraph()
        store.upsert_node(
            SecurityNode(
                "sink:sqli:1",
                NodeType.CODE_SINK,
                ControlLayer.CODE,
                "db.query",
                {"vuln_type": "SQLi"},
                "p",
            )
        )
        store.upsert_node(
            SecurityNode(
                "ep:get:/rest/products/search",
                NodeType.CODE_ENDPOINT,
                ControlLayer.CODE,
                "GET /rest/products/search",
                {},
                "p",
            )
        )
        store.upsert_node(
            SecurityNode(
                "waf:1", NodeType.WAF_POLICY, ControlLayer.WAF, "WAF 1", {"mode": "detect"}, "p"
            )
        )
        store.upsert_node(
            SecurityNode(
                "waf:2", NodeType.WAF_POLICY, ControlLayer.WAF, "WAF 2", {"mode": "block"}, "p"
            )
        )
        store.upsert_node(
            SecurityNode(
                "rule:sqli",
                NodeType.WAF_RULE,
                ControlLayer.WAF,
                "Rule SQLi",
                {
                    "rule_id": "942100",
                    "action": "deny",
                    "variables": "ARGS",
                    "operator": "@detectSQLi",
                    "transforms": ["urlDecodeUni", "urlDecode"],
                },
                "p",
            )
        )
        store.upsert_edge(
            SecurityEdge("waf:1", "ep:get:/rest/products/search", RelationType.PROTECTED_BY, project_id="p")
        )
        store.upsert_edge(
            SecurityEdge("waf:2", "ep:get:/rest/products/search", RelationType.PROTECTED_BY, project_id="p")
        )
        store.upsert_edge(
            SecurityEdge("waf:2", "rule:sqli", RelationType.HAS_RULE, project_id="p")
        )

        sandbox = LocalRuleSandbox(store, project_id="p")
        double_encoded = AttackChain(
            chain_id="c-enc",
            target_node_id="sink:sqli:1",
            anchor_node_id="sink:sqli:1",
            path_node_ids=["waf:1", "waf:2", "ep:get:/rest/products/search", "sink:sqli:1"],
            project_id="p",
            exploit_hypothesis=ExploitHypothesis(
                vuln_type="SQLi",
                vector="HTTP query",
                entry_point="/rest/products/search",
                minimal_payload="%2527%20UNION%20SELECT%201",
            ),
        )
        res = sandbox.replay_chain(double_encoded)
        self.assertTrue(res.waf_blocked)
        self.assertIn("942100", res.matched_rule_ids)

    def test_live_sandbox_gate_preservation_synthesis_and_vuln_normalization(self) -> None:
        profile = LiveProbeProfile(
            profile_id="prof-1",
            waf_base_url="http://127.0.0.1:8080",
            direct_base_url="http://127.0.0.1:3000",
            probes=(
                LiveProbe(
                    probe_id="sqli-item",
                    vuln_type="SQLi",
                    method="GET",
                    entry_point="/api/items/{id}",
                    headers={"Accept": "application/json"},
                ),
                LiveProbe(
                    probe_id="sqli-json",
                    vuln_type="SQLi",
                    method="POST",
                    entry_point="/api/login",
                    headers={"Content-Type": "application/json"},
                    body=json.dumps({"user": "alice"}),
                ),
            ),
        )
        selected = profile.select(
            ExploitHypothesis(vuln_type="sql_injection", vector="GET", entry_point="/api/login")
        )
        self.assertIsNotNone(selected)

        sandbox = LiveHttpSandbox(
            store=SecurityGraph(),
            project_id="proj-b3",
            profile=profile,
        )
        confirmed_chain, confirmed_gate = _chain_with_gate(
            verdict=GateVerdict.BLOCKED,
            level=VerificationLevel.SANDBOX_CONFIRMED,
            entry_point="/unmatched",
        )
        sandbox.verify_gate(confirmed_chain, confirmed_gate)
        self.assertEqual(confirmed_gate.verdict, GateVerdict.BLOCKED)
        self.assertEqual(confirmed_gate.verification_level, VerificationLevel.SANDBOX_CONFIRMED)

        static_chain, static_gate = _chain_with_gate(
            verdict=GateVerdict.PARTIAL,
            level=VerificationLevel.STATIC_ANALYSIS,
            entry_point="/unmatched",
        )
        sandbox.verify_gate(static_chain, static_gate)
        self.assertEqual(static_gate.verdict, GateVerdict.UNKNOWN)

        ctx = VerificationContext(
            chain_id="c1",
            project_id="proj-b3",
            entry=EntryContract(
                external_path="/api/login",
                backend_path="/api/login",
                allowed_methods=("POST",),
            ),
            waf=WafProfile(),
            edr=EdrProfile(),
            sink=SinkCriteria(sink_node_id="sink:1", vuln_type="SQLi"),
        )
        syn_json = synthesize_live_probe(
            context=ctx,
            profile=profile,
            hypothesis=ExploitHypothesis(
                vuln_type="SQLi", vector="json user", entry_point="/api/login"
            ),
            overrides={"carrier": "json", "payload": "' OR 1=1", "encoding": "unicode"},
        )
        self.assertIsNotNone(syn_json.probe)
        assert syn_json.probe is not None and syn_json.probe.body is not None
        self.assertIn(r"\u0027", syn_json.probe.body)

        bad_path = synthesize_live_probe(
            context=VerificationContext(
                chain_id="c2",
                project_id="proj-b3",
                entry=EntryContract(
                    external_path="/api/no-placeholder",
                    backend_path="/api/no-placeholder",
                ),
                waf=WafProfile(),
                edr=EdrProfile(),
                sink=SinkCriteria(sink_node_id="sink:2", vuln_type="SQLi"),
            ),
            profile=profile,
            overrides={"carrier": "path", "payload": "' OR 1=1"},
        )
        self.assertIsNone(bad_path.probe)
        self.assertEqual(bad_path.reason, "no_matching_path_placeholder")

    def test_closure_paths_vulns_models_and_agentcore_hardening(self) -> None:
        planner = MinimalCostClosurePlanner()
        chain, _ = _chain_with_gate(vuln_type="XSS", entry_point="/search?q=1.*", node_id="waf:1")
        chain.gates.append(
            ControlGate(
                gate_id="gate-p3-waf-2",
                layer=ControlLayer.WAF,
                stage=KillChainStage.WAF_BYPASS,
                description="dup waf",
                verdict=GateVerdict.BYPASSED,
                node_id="waf:1",
                evidences=[Evidence(source="test", location="waf:2", summary="bypass")],
            )
        )
        options = planner.plan_remediations(chain)
        waf_opts = [o for o in options if o.action_type == "waf_virtual_patch"]
        self.assertEqual(len(waf_opts), 1)
        self.assertIn("@detectXSS", waf_opts[0].patch_preview)
        self.assertIn(r"/search?q=1.*", waf_opts[0].patch_preview)

        class _NoReplaySandbox:
            def verify_closure(
                self, c: AttackChain, remediation: RemediationOption
            ) -> ProofOfClosureResult:
                return ProofOfClosureResult(
                    chain_id="wrong-chain",
                    remediation=remediation,
                    closed=True,
                    replay_result=SandboxReplayResult(
                        chain_id=c.chain_id,
                        gate_id="g",
                        waf_blocked=True,
                        sink_triggered=False,
                        probe_executed=False,
                    ),
                )

        proof = planner.close_chain(chain, waf_opts[0], _NoReplaySandbox())  # type: ignore[arg-type]
        self.assertFalse(proof.closed)
        self.assertNotEqual(chain.status, ChainStatus.CLOSED)

        self.assertEqual(
            paths.canonicalize_uri("file://localhost/repo-a/src/../app.py", ["repo-a"], []),
            "repo-a/app.py",
        )
        self.assertEqual(paths.normalize_rel_path("./src//sub/../app.py"), "src/app.py")
        self.assertEqual(vulns.vuln_type_from_cwes(["cwe-89"]), models.VulnType.SQLI)
        for name in ("AttrLayer", "LabEnvironmentRef", "VerificationConfig", "VulnType"):
            self.assertIn(name, models.__all__)

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "app.py").write_text("eval(x)\n", encoding="utf-8")
            store = SecurityGraph()
            store.upsert_node(
                SecurityNode(
                    "sink:ast:1",
                    NodeType.CODE_SINK,
                    ControlLayer.CODE,
                    "eval",
                    {"file": "app.py", "line": 1},
                    "p",
                )
            )
            session = code_tools.CodeAuditSessionState()
            session.mark_read(root / "app.py", 1, 1)
            tool = code_tools.ReviewAstFindingTool(
                store=store,
                project_id="p",
                workspace_root=root,
                redactor=RegexRedactor(),
                session=session,
            )
            with self.assertRaises(ToolInputError):
                tool.execute(
                    {
                        "sink_id": "sink:ast:1",
                        "verdict": "confirmed",
                        "confidence": "not-a-float",
                        "reason": "test",
                        "file_path": "app.py",
                        "start_line": 1,
                        "evidence_refs": ["app.py:1"],
                    }
                )
            node = store.get_node("sink:ast:1", project_id="p")
            assert node is not None
            self.assertNotIn("review_status", node.attributes)

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cfg_file = root / "app.conf"
            cfg_file.write_text("server { listen 80; }\n", encoding="utf-8")
            store = SecurityGraph()
            for idx in range(4):
                store.upsert_node(
                    SecurityNode(
                        f"waf:{idx}",
                        NodeType.WAF_POLICY,
                        ControlLayer.WAF,
                        f"waf-{idx}",
                        {"file": "app.conf"},
                        "p",
                    )
                )

            llm = ScriptedLLMClient(
                [
                    {
                        "content": "done",
                        "tool_calls": [],
                        "usage": {"prompt_tokens": 60, "completion_tokens": 40, "total_tokens": 100},
                    }
                    for _ in range(4)
                ]
            )
            agent = ConfigReconAgent(
                llm_client=llm,
                workspace_root=root,
                budget=AgentBudget(max_tokens=100),
                batch_size=1,
                max_batches=4,
                run_deterministic=False,
            )
            report = agent.recon(store, project_id="p")
            total_tokens = sum(run.tokens_used for run in report.agent_runs.values())
            self.assertEqual(total_tokens, 100)
            self.assertEqual(len(llm.recorded_messages), 1)
            self.assertTrue(
                any("Cumulative AgentBudget exhausted" in msg for msg in report.batch_errors.values())
            )


class Batch3WorkspaceAlignerCollectorCliTests(unittest.TestCase):
    """B3-4: workspace sync/secrets, aligner, collectors, yaml fallback, and SARIF redaction."""

    def test_workspace_nested_secret_env_export_scoped_stale_and_manifest_preservation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / ".env.local").write_text('export API_KEY="stub-secret-aaa"\n', encoding="utf-8")
            self.assertEqual(load_env_local(root), {"API_KEY": "stub-secret-aaa"})

            mgr = LocalWorkspaceManager()
            cfg = mgr.init_workspace(root, "ws-b3", "ws-b3")
            cfg.verification = VerificationConfig(
                sandbox="live",
                options={"custom_flag": True},
                environment=LabEnvironmentRef(template="tpl.yaml", state_dir="/tmp/state"),
            )
            cfg.sources.append(
                DataSourceConfig(
                    source_id="src-bad",
                    layer=ControlLayer.CLOUD,
                    provider="aws",
                    location=str(root),
                    options={"nested": {"aws_secret_access_key": "stub-secret-aaa"}},
                )
            )
            with self.assertRaises(ValueError):
                mgr._save_manifest(cfg)

            cfg.sources.pop()
            src_a = DataSourceConfig(
                source_id="waf-a",
                layer=ControlLayer.WAF,
                provider="waf_json",
                location=str(root / "a.json"),
            )
            src_b = DataSourceConfig(
                source_id="waf-b",
                layer=ControlLayer.WAF,
                provider="waf_json",
                location=str(root / "b.json"),
            )
            (root / "a.json").write_text(
                json.dumps({"policy_id": "waf:a", "mode": "block"}), encoding="utf-8"
            )
            (root / "b.json").write_text(
                json.dumps({"policy_id": "waf:b", "mode": "block"}), encoding="utf-8"
            )
            cfg.sources.extend([src_a, src_b])
            mgr._save_manifest(cfg)

            reloaded = mgr.load_workspace(root)
            self.assertEqual(reloaded.verification.options, {"custom_flag": True})
            self.assertEqual(reloaded.verification.environment.state_dir, "/tmp/state")

            store = SecurityGraph()
            mgr.sync_sources(reloaded, store=store, persist=False)
            (root / "a.json").write_text(
                json.dumps({"policy_id": "waf:a2", "mode": "block"}), encoding="utf-8"
            )
            only_a = replace(reloaded, sources=[src_a])
            mgr.sync_sources(only_a, store=store, persist=False)
            node_a = store.get_node("waf:a", project_id="ws-b3")
            node_b = store.get_node("waf:b", project_id="ws-b3")
            assert node_a is not None and node_b is not None
            self.assertTrue(node_a.attributes.get("stale_snapshot"))
            self.assertFalse(node_b.attributes.get("stale_snapshot"))

    def test_aligner_private_ips_and_path_segment_boundaries(self) -> None:
        store = SecurityGraph()
        host = SecurityNode(
            "host:1",
            NodeType.HOST,
            ControlLayer.HOST,
            "app-1",
            {"private_ips": ["10.20.0.5"]},
            "p",
        )
        agent = SecurityNode(
            "edr:1", NodeType.EDR_AGENT, ControlLayer.EDR, "edr-1", {"ip": "10.20.0.5"}, "p"
        )
        waf = SecurityNode(
            "waf:1",
            NodeType.WAF_POLICY,
            ControlLayer.WAF,
            "waf-1",
            {"service": "orders", "scope_path": "/api", "mode": "block"},
            "p",
        )
        ing_other = SecurityNode(
            "ing:2",
            NodeType.INGRESS_ROUTE,
            ControlLayer.CLOUD,
            "/api2",
            {"service": "orders", "path": "/api2"},
            "p",
        )
        ing_match = SecurityNode(
            "ing:1",
            NodeType.INGRESS_ROUTE,
            ControlLayer.CLOUD,
            "/api/orders",
            {"service": "orders", "path": "/api/orders"},
            "p",
        )
        for n in (host, agent, waf, ing_other, ing_match):
            store.upsert_node(n)

        edges = DeterministicEntityAligner().align(store, project_id="p")
        pairs = {(e.source_id, e.target_id, e.relation) for e in edges}
        self.assertIn(("host:1", "edr:1", RelationType.MONITORED_BY), pairs)
        self.assertIn(("waf:1", "ing:1", RelationType.PROTECTED_BY), pairs)
        self.assertNotIn(("waf:1", "ing:2", RelationType.PROTECTED_BY), pairs)

    def test_collectors_python_ts_waf_cloud_and_nginx_edge_cases(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo = root / "repo"
            (repo / "node_modules" / "pkg").mkdir(parents=True)
            (repo / "node_modules" / "pkg" / "ignored.py").write_text(
                "@app.get('/bad')\ndef f(): pass\n", encoding="utf-8"
            )
            pkg = repo / "pkg"
            pkg.mkdir(parents=True)
            (pkg / "auth.py").write_text("def get_current_user(): return 'u'\n", encoding="utf-8")
            (pkg / "routes.py").write_text(
                "from typing import Annotated\n"
                "from .auth import get_current_user\n"
                "@app.route('/items', methods=['GET', 'POST'])\n"
                "@app.get('/v2/items', dependencies=[Depends(get_current_user)])\n"
                "def items(user: Annotated[str, Depends(get_current_user)]):\n"
                "    return 'ok'\n",
                encoding="utf-8",
            )
            nodes, edges = CodeCollector().collect(
                DataSourceConfig(
                    source_id="code-1",
                    layer=ControlLayer.CODE,
                    provider="repo",
                    location=str(repo),
                ),
                project_id="p",
            )
            ep_ids = {n.node_id for n in nodes if n.node_type == NodeType.CODE_ENDPOINT}
            self.assertIn("ep:get:/items", ep_ids)
            self.assertIn("ep:post:/items", ep_ids)
            self.assertIn("ep:get:/v2/items", ep_ids)
            self.assertNotIn("ep:get:/bad", ep_ids)
            self.assertTrue(any(e.relation == RelationType.GUARDED_BY_AUTH for e in edges))

            ts_src = (
                "function handler(req, res) {\n"
                "  const txt = '} }';\n"
                "  return db.query(req.query.q);\n"
                "}\n"
                "app.get('/ts', authMiddleware, asyncHandler(handler));\n"
            )
            routes = extract_express_routes(ts_src, "repo/routes.ts")
            self.assertEqual(len(routes), 1)
            self.assertEqual(routes[0].handler, "handler")

            waf_dir = root / "waf"
            waf_dir.mkdir()
            (waf_dir / "crs.conf").write_text(
                "# comment above rule\n"
                'SecRule ARGS "@rx foo\\"bar" \\\n'
                '"id:9001,phase:2,log,pass,msg:\'might deny later\'"\n',
                encoding="utf-8",
            )
            (waf_dir / "site.json").write_text(
                json.dumps(
                    {
                        "policy_id": "waf:off",
                        "mode": "block",
                        "attributes": {"is_enabled": False},
                    }
                ),
                encoding="utf-8",
            )
            waf_nodes, _ = WafCollector().collect(
                DataSourceConfig(
                    source_id="waf-1",
                    layer=ControlLayer.WAF,
                    provider="waf",
                    location=str(waf_dir),
                ),
                project_id="p",
            )
            by_id = {n.node_id: n for n in waf_nodes}
            self.assertEqual(by_id["waf:off"].attributes["mode"], "off")
            self.assertEqual(by_id["waf-rule:9001"].attributes["action"], "pass")

            (root / "tf.json").write_text(
                json.dumps(
                    {
                        "values": {
                            "root_module": {
                                "child_modules": [
                                    {
                                        "resources": [
                                            {
                                                "type": "aws_security_group",
                                                "name": "web",
                                                "values": {
                                                    "id": "sg-1",
                                                    "ingress": [
                                                        {
                                                            "from_port": 443,
                                                            "to_port": 443,
                                                            "ipv6_cidr_blocks": ["::/0"],
                                                        }
                                                    ],
                                                },
                                            }
                                        ]
                                    }
                                ]
                            }
                        }
                    }
                ),
                encoding="utf-8",
            )
            cloud_nodes, _ = CloudCollector().collect(
                DataSourceConfig(
                    source_id="cloud-1",
                    layer=ControlLayer.CLOUD,
                    provider="terraform",
                    location=str(root / "tf.json"),
                ),
                project_id="p",
            )
            self.assertTrue(any(n.attributes.get("public_exposed") for n in cloud_nodes))

            nx = root / "nginx"
            nx.mkdir()
            (nx / "00-upstreams.conf").write_text(
                "upstream app_backend {\n  server 10.0.0.9:3000;\n}\n", encoding="utf-8"
            )
            (nx / "10-site.conf").write_text(
                "server {\n  listen 80;\n  location /api {\n"
                "    location /api/admin {\n      proxy_pass http://app_backend;\n    }\n"
                "  }\n}\n",
                encoding="utf-8",
            )
            nx_nodes, _ = NginxProxyCollector().collect(
                DataSourceConfig(
                    source_id="nx-1",
                    layer=ControlLayer.CLOUD,
                    provider="nginx",
                    location=str(nx),
                ),
                project_id="p",
            )
            self.assertTrue(
                any(n.attributes.get("upstream_targets") == ["10.0.0.9:3000"] for n in nx_nodes)
            )

    def test_yaml_fallback_and_sarif_redaction(self) -> None:
        doc = _yaml_fallback.load_yaml_or_json(
            "items:\n"
            "  - script: | # block with comment\n"
            "      line1\n"
            "      line2\n"
            'tags: ["a,b", c]\n'
            "...\n"
        )
        self.assertEqual(doc["items"][0]["script"], "line1\nline2\n")
        self.assertEqual(doc["tags"], ["a,b", "c"])

        docs = _yaml_fallback.load_all_yaml_or_json(
            "a: |\n"
            "  hello\n"
            "  ---\n"
            "  world\n"
            "---\n"
            "b: |-\n"
            "  trimmed\n"
        )
        self.assertEqual(len(docs), 2)
        self.assertEqual(docs[0]["a"], "hello\n---\nworld\n")
        self.assertEqual(docs[1]["b"], "trimmed")

        mgr = LocalWorkspaceManager()
        with tempfile.TemporaryDirectory() as tmp:
            cfg = mgr.init_workspace(tmp, "sarif-b3", "sarif-b3")
            status = mgr.sync_sources(cfg, persist=False)
            chain, gate = _chain_with_gate()
            gate.evidences.append(
                Evidence(
                    source="scanner",
                    location="src/app.py:12",
                    summary="Bearer stub-token-aaa leaked",
                )
            )
            sarif = chains_to_sarif(status, [chain])
            dumped = json.dumps(sarif)
            self.assertNotIn("stub-token-aaa", dumped)
            loc = sarif["runs"][0]["results"][0]["locations"][0]
            self.assertEqual(loc["physicalLocation"]["artifactLocation"]["uri"], "src/app.py")
            self.assertEqual(loc["physicalLocation"]["region"]["startLine"], 12)
            self.assertEqual(loc["logicalLocations"][0]["kind"], "endpoint")


if __name__ == "__main__":
    unittest.main()
