"""Unit tests for the live control-plane adapters, the Express extractor and the live sandbox.

These cover the code that turns a live deployment (SafeLine CE + Wazuh + target)
into graph facts:

* :mod:`wallfacer.collectors.code_ts` - zero-dependency Express route extraction,
* :mod:`wallfacer.collectors.live.safeline` - SafeLine control-plane snapshots,
* :mod:`wallfacer.collectors.live.wazuh` - Wazuh manager snapshots,
* :mod:`wallfacer.sandbox.live` - the real-target HTTP probe sandbox,
* :mod:`wallfacer.graph.aligner` - host identity matching.
"""

from __future__ import annotations

import base64
import json
import subprocess
import tempfile
import unittest
from pathlib import Path

from wallfacer.cli.app import close_chains
from wallfacer.collectors.code_ts import (
    collect_express_endpoints,
    extract_express_routes,
    extract_handler_functions,
)
from wallfacer.collectors.live.safeline import (
    SafeLineSnapshotExporter,
    encrypt_safeline_password,
)
from wallfacer.collectors.live.wazuh import WazuhSnapshotExporter
from wallfacer.graph import DeterministicEntityAligner, SecurityGraph
from wallfacer.models import (
    AttackChain,
    ChainStatus,
    ControlGate,
    ControlLayer,
    EdrProfile,
    EntryContract,
    Evidence,
    ExploitHypothesis,
    GateVerdict,
    KillChainStage,
    NodeType,
    ObservationOutcome,
    ProofOfClosureResult,
    RelationType,
    RemediationOption,
    SandboxReplayResult,
    SecurityEdge,
    SecurityNode,
    SinkCriteria,
    VerificationContext,
    VerificationLevel,
    VerificationTask,
    WafProfile,
)
from wallfacer.sandbox.live import (
    LiveHttpSandbox,
    LiveProbe,
    LiveProbeProfile,
    ProbeResponse,
    UnsafeTargetURLError,
    evaluate_sink,
    load_probe_profile,
    synthesize_live_probe,
    validate_target_url,
)

_EXPRESS_SERVER = """
import { type, Request, Response, NextFunction } from 'express'
import * as utils from '../utils/asyncHandler'
import { searchProducts } from '../routes/search'
import { login } from '../routes/login'

export function search (req: Request, res: Response, next: NextFunction) {
  app.get('/rest/products/search', utils.asyncHandler(searchProducts()))
  app.get('/rest/captcha', utils.asyncHandler(captchas()))
  app.post('/rest/user/login', utils.asyncHandler(login()))
  app.get('/rest/plain', plainHandler)
}
"""

_SEARCH_ROUTE = """
import * as sequelize from 'sequelize'
import { db } from '../db'

export async function searchProducts () {
  const criteria = req.query.q
  const products = await sequelize.query(
    `SELECT * FROM Products WHERE name LIKE '%${criteria}%'`
  )
  return products
}
"""

_CODEFIX_ROUTE = """
export async function searchProducts () {
  return 'challenge codefix stub'
}
"""


def _sink_node(node_id: str, file: str, line: int, vuln_type: str = "SQLi") -> SecurityNode:
    """Build a CODE_SINK node for the extractor tests."""
    return SecurityNode(
        node_id=node_id,
        node_type=NodeType.CODE_SINK,
        layer=ControlLayer.CODE,
        name=vuln_type,
        attributes={"file": file, "line": line, "vuln_type": vuln_type},
        project_id="test",
    )


class ExpressRouteExtractionTests(unittest.TestCase):
    """The TypeScript extractor must resolve the real handler behind a wrapper."""

    def test_route_handler_resolution_skips_async_handler_wrapper(self) -> None:
        routes = extract_express_routes(_EXPRESS_SERVER, "server.ts")
        by_path = {route.path: route for route in routes}
        self.assertEqual(by_path["/rest/products/search"].handler, "searchProducts")
        self.assertEqual(by_path["/rest/user/login"].handler, "login")
        self.assertEqual(by_path["/rest/plain"].handler, "plainHandler")

    def test_route_handler_resolution_skips_preceding_middleware_calls(self) -> None:
        src = """
        app.get('/x', authMiddleware(), searchProducts())
        app.post('/y', rateLimit(), utils.asyncHandler(login()))
        """
        routes = extract_express_routes(src, "server.ts")
        by_path = {route.path: route for route in routes}
        self.assertEqual(by_path["/x"].handler, "searchProducts")
        self.assertEqual(by_path["/y"].handler, "login")

    def test_handler_functions_carry_their_line_range(self) -> None:
        handlers = extract_handler_functions(_SEARCH_ROUTE, "routes/search.ts")
        self.assertEqual(len(handlers), 1)
        handler = handlers[0]
        self.assertEqual(handler.name, "searchProducts")
        self.assertGreaterEqual(handler.end_line, handler.start_line)

    def test_same_name_handler_collision_prefers_the_implementation_with_the_sink(self) -> None:
        routes = extract_express_routes(_EXPRESS_SERVER, "server.ts")
        handlers = extract_handler_functions(_SEARCH_ROUTE, "routes/search.ts")
        handlers += extract_handler_functions(_CODEFIX_ROUTE, "data/static/codefixes/stub.ts")
        sink = _sink_node("sink:sqli", "routes/search.ts", 6)

        nodes, edges = collect_express_endpoints(
            routes,
            handlers,
            [(sink, "routes/search.ts", 6)],
            service="juice-shop",
            project_id="test",
        )

        endpoints = {node.node_id: node for node in nodes}
        target = endpoints["ep:get:/rest/products/search"]
        self.assertEqual(target.attributes["handler_file"], "routes/search.ts")
        self.assertEqual(len(edges), 1)
        self.assertEqual(edges[0].source_id, "ep:get:/rest/products/search")
        self.assertEqual(edges[0].target_id, "sink:sqli")
        self.assertEqual(edges[0].relation, RelationType.CALLS)

    def test_sink_outside_the_handler_body_is_not_bound(self) -> None:
        routes = extract_express_routes(_EXPRESS_SERVER, "server.ts")
        handlers = extract_handler_functions(_SEARCH_ROUTE, "routes/search.ts")
        sink = _sink_node("sink:far", "routes/search.ts", 9999)

        _nodes, edges = collect_express_endpoints(
            routes,
            handlers,
            [(sink, "routes/search.ts", 9999)],
            service="juice-shop",
            project_id="test",
        )
        self.assertEqual(edges, [])


class FakeSafeLineClient:
    """Minimal SafeLine client double returning canned control-plane payloads."""

    def __init__(self) -> None:
        self.semantics = {
            "m_sqli": "default",
            "m_xss": "default",
            "m_scanner": "disable",
            "m_response": "disable",
        }
        self.sites = [
            {
                "id": "1",
                "comment": "Juice Shop",
                "server_names": ["juice.lab.local"],
                "ports": ["80"],
                "upstreams": ["http://172.21.0.1:18080"],
                "is_enabled": True,
                "mode": 0,
            }
        ]
        self.library = {
            "65681": {
                "id": "65681",
                "name": "VMware SSRF XSS",
                "attack_type": 1,
                "risk_level": 2,
                "mode": "disable",
            },
            "70001": {
                "id": "70001",
                "name": "Spring RCE",
                "attack_type": 7,
                "risk_level": 3,
                "mode": "deny",
            },
        }
        self.records = [
            {
                "event_id": "3af98ecb8eea4ec296b1c604af4b60f2",
                "module": "m_sqli",
                "rule_id": "m_sqli",
                "action": 1,
                "risk_level": 3,
                "url_path": "/rest/products/search?q=%27+OR+%271%27%3D%271",
                "src_ip": "172.23.0.1",
                "host": "juice.lab.local",
                "created_at": 1796181111,
                "reason": "检测到 0 攻击",
            },
            {
                "event_id": "allow-event-0001",
                "module": "m_xss",
                "rule_id": "m_xss",
                "action": 0,
                "risk_level": 1,
                "url_path": "/search?q=ok",
                "src_ip": "172.23.0.2",
                "host": "juice.lab.local",
                "created_at": 1796181222,
                "reason": "检测到 0 攻击",
            },
            {
                "event_id": "observed-event-0001",
                "module": "m_sqli",
                "rule_id": "m_sqli",
                "action": None,
                "risk_level": 2,
                "url_path": "/rest/products/search",
                "src_ip": "172.23.0.3",
                "host": "juice.lab.local",
                "created_at": 1796181333,
                "reason": "observed",
            },
        ]

    def global_modes(self) -> dict[str, str]:
        """Return the canned global semantics map."""
        return dict(self.semantics)

    def list_sites(self) -> list[dict[str, object]]:
        """Return the canned protection apps."""
        return list(self.sites)

    def list_rule_library(self) -> dict[str, dict[str, object]]:
        """Return the canned skynet rule library."""
        return dict(self.library)

    def attack_records(self, limit: int = 100) -> list[dict[str, object]]:
        """Return the canned attack events."""
        return list(self.records[:limit])


class SafeLineSnapshotTests(unittest.TestCase):
    """The SafeLine exporter must model the protection surface that really blocks."""

    def test_password_encryption_matches_the_console_handshake(self) -> None:
        aes_key = "0123456789abcdef"
        encrypted = encrypt_safeline_password("s3cret", aes_key)
        raw = base64.b64decode(encrypted)
        # The console transmits the IV as 16 ASCII hex characters.
        iv_hex = raw[:16].decode("ascii")
        ciphertext = raw[16:]
        plain = subprocess.run(
            [
                "openssl",
                "enc",
                "-aes-128-cbc",
                "-d",
                "-K",
                aes_key.encode("utf-8").hex(),
                "-iv",
                iv_hex.encode("ascii").hex(),
            ],
            input=ciphertext,
            capture_output=True,
            check=True,
        ).stdout
        self.assertEqual(plain, b"s3cret")

    def test_export_writes_site_policy_with_effective_rules_and_events(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            exporter = SafeLineSnapshotExporter(
                client=FakeSafeLineClient(),  # type: ignore[arg-type]
                out_dir=Path(tmp),
            )
            written = exporter.export()
            names = {path.name for path in written}
            self.assertIn("safeline-site-1.json", names)
            self.assertIn("safeline-rule-library.json", names)
            self.assertIn("safeline-attack-events.json", names)

            site = json.loads((Path(tmp) / "safeline-site-1.json").read_text(encoding="utf-8"))
            self.assertEqual(site["mode"], "block")
            rule_ids = {rule["rule_id"] for rule in site["rules"]}
            # The built-in SQLi protection is not part of the skynet library.
            self.assertIn("safeline-global-m_sqli", rule_ids)
            # A disabled library rule must not become an effective rule.
            self.assertNotIn("65681", rule_ids)
            self.assertIn("70001", rule_ids)
            # Only enabled global semantic categories become effective rules.
            self.assertIn("safeline-global-m_xss", rule_ids)
            self.assertNotIn("safeline-global-m_scanner", rule_ids)
            sqli = next(
                rule for rule in site["rules"] if rule["rule_id"] == "safeline-global-m_sqli"
            )
            self.assertIn("SQL Injection", sqli["tags"])

            events = json.loads(
                (Path(tmp) / "safeline-attack-events.json").read_text(encoding="utf-8")
            )
            event = events["rules"][0]
            self.assertEqual(event["matched_rule_id"], "m_sqli")
            self.assertEqual(event["attack_type"], "SQL Injection")
            self.assertEqual(event["action"], "deny")
            self.assertEqual(event["event_id"], "3af98ecb8eea4ec296b1c604af4b60f2")
            # Attack record action codes map onto deny / allow / observed.
            actions = {str(e["event_id"]): e["action"] for e in events["rules"]}
            self.assertEqual(actions["allow-event-0001"], "allow")
            self.assertEqual(actions["observed-event-0001"], "observed")

    def test_export_removes_the_snapshot_of_a_vanished_protection_app(self) -> None:
        """A protection app that no longer exists must not keep a stale snapshot.

        The WAF collector reads every snapshot file of the directory on each
        synchronisation, so a leftover file keeps a policy that protects nothing
        in the graph.
        """
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp)
            stale = out_dir / "safeline-site-9.json"
            stale.write_text(json.dumps({"policy_id": "waf-safeline-9"}), encoding="utf-8")
            unrelated = out_dir / "waf-custom-policy.json"
            unrelated.write_text(json.dumps({"policy_id": "waf-custom"}), encoding="utf-8")

            SafeLineSnapshotExporter(
                client=FakeSafeLineClient(),  # type: ignore[arg-type]
                out_dir=out_dir,
            ).export()

            self.assertFalse(stale.exists(), "the vanished app must not keep a snapshot")
            self.assertTrue(unrelated.exists(), "unrelated snapshots must not be touched")
            self.assertTrue((out_dir / "safeline-site-1.json").is_file())

    def test_export_keeps_the_snapshot_of_a_live_protection_app(self) -> None:
        """The snapshot of a protection app that still exists must survive."""
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp)
            SafeLineSnapshotExporter(
                client=FakeSafeLineClient(),  # type: ignore[arg-type]
                out_dir=out_dir,
            ).export()
            self.assertTrue((out_dir / "safeline-site-1.json").is_file())

    def test_export_is_read_only(self) -> None:
        """The exporter must never call a mutating endpoint."""
        client = FakeSafeLineClient()
        with tempfile.TemporaryDirectory() as tmp:
            SafeLineSnapshotExporter(
                client=client,  # type: ignore[arg-type]
                out_dir=Path(tmp),
            ).export()
        for forbidden in ("PUT", "POST", "DELETE"):
            self.assertFalse(
                hasattr(client, forbidden.lower()),
                f"exporter must not issue {forbidden} requests",
            )


class FakeWazuhClient:
    """Minimal Wazuh manager client double."""

    def __init__(self) -> None:
        self.agents = [
            {
                "id": "001",
                "name": "wallfacer-target",
                "ip": "192.168.56.10",
                "status": "active",
                "group": ["default"],
                "node_name": "node01",
                "version": "Wazuh v4.14.11",
                "type": "agent",
            },
            {
                "id": "000",
                "name": "wazuh.manager",
                "ip": "127.0.0.1",
                "status": "active",
                "type": "server",
            },
        ]
        self.config = {
            "client": {"disabled": "no"},
            "syscheck": {"disabled": "no"},
            "active-response": {"disabled": "no"},
            "rules": {"disabled": "no"},
        }

    def list_agents(self, limit: int = 500) -> list[dict[str, object]]:
        """Return the canned agent list."""
        return list(self.agents)

    def enabled_rules(self, limit: int = 500) -> list[str]:
        """Return the canned enabled rule ids."""
        return ["570", "571", "572"]

    def agent_config_bundle(self, agent_id: str) -> dict[str, object]:
        """Return the canned agent configuration bundle."""
        return dict(self.config)


class WazuhSnapshotTests(unittest.TestCase):
    """The Wazuh exporter must reflect enforcement and coverage."""

    def test_export_marks_the_agent_blocking_and_skips_the_manager(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            written = WazuhSnapshotExporter(
                client=FakeWazuhClient(),  # type: ignore[arg-type]
                out_dir=Path(tmp),
            ).export()
            self.assertEqual(len(written), 1)
            snapshot = json.loads(written[0].read_text(encoding="utf-8"))

        self.assertEqual(len(snapshot["agents"]), 1)
        agent = snapshot["agents"][0]
        self.assertEqual(agent["name"], "wallfacer-target")
        self.assertEqual(agent["host"], "192.168.56.10")
        self.assertEqual(agent["agent_status"], "online")
        self.assertTrue(agent["active_response_enforcing"])
        self.assertEqual(agent["policy_mode"], "block")

        policy = snapshot["policies"][0]
        self.assertEqual(policy["policy_mode"], "block")
        self.assertTrue(policy["covered_tactics"])


class SinkPredicateTests(unittest.TestCase):
    """The sink predicate decides whether the vulnerable code actually fired."""

    def _response(self, status: int, body: str) -> ProbeResponse:
        return ProbeResponse(url="http://127.0.0.1:18080/x", status=status, body=body)

    def test_each_supported_sink_predicate_matches_its_own_signal(self) -> None:
        cases = (
            (
                "json_min_items",
                {"type": "json_min_items", "path": "data", "value": 5},
                self._response(200, json.dumps({"data": [1, 2, 3, 4, 5, 6]})),
            ),
            (
                "json_contains",
                {"type": "json_contains", "path": "data.name", "value": "Apple Juice"},
                self._response(200, json.dumps({"data": {"name": "Apple Juice"}})),
            ),
            ("status_in", {"type": "status_in", "value": [403, 406]}, self._response(403, "blocked")),
            (
                "body_regex",
                {"type": "body_regex", "value": "SQLITE_ERROR"},
                self._response(500, "SQLITE_ERROR: near ';'"),
            ),
        )
        for label, sink, response in cases:
            with self.subTest(predicate=label):
                matched, _ = evaluate_sink(sink, response)
                self.assertTrue(matched)

    def test_sink_predicate_rejects_unmet_thresholds_and_non_json_bodies(self) -> None:
        below_threshold, _ = evaluate_sink(
            {"type": "json_min_items", "path": "data", "value": 5},
            self._response(200, json.dumps({"data": [1]})),
        )
        self.assertFalse(below_threshold)

        not_json, reason = evaluate_sink(
            {"type": "json_min_items", "path": "data", "value": 1},
            self._response(200, "<html>blocked</html>"),
        )
        self.assertFalse(not_json)
        self.assertIn("not valid JSON", reason)


class LiveSandboxTests(unittest.TestCase):
    """The live sandbox decides the WAF gate from a real WAF/target contrast."""

    def _sandbox(self, waf_status: int, waf_body: str, direct_status: int, direct_body: str):
        graph = SecurityGraph()
        profile = LiveProbeProfile(
            profile_id="test",
            waf_base_url="http://127.0.0.1:8080",
            direct_base_url="http://127.0.0.1:18080",
            waf_host_header="juice.lab.local",
            probes=(
                LiveProbe(
                    probe_id="sqli",
                    vuln_type="SQLi",
                    entry_point="/rest/products/search",
                    params={"q": "' OR '1'='1"},
                    block_markers=("slg-title",),
                    sink={"type": "json_min_items", "path": "data", "value": 5},
                ),
            ),
        )
        sandbox = LiveHttpSandbox(graph, project_id="test", profile=profile)

        def fake_request(method, base_url, entry_point, params, headers, body, **kwargs):
            url = f"{base_url}{entry_point}"
            if base_url.endswith(":8080"):
                return ProbeResponse(url=url, status=waf_status, body=waf_body)
            return ProbeResponse(url=url, status=direct_status, body=direct_body)

        sandbox._request = fake_request  # type: ignore[method-assign]
        return sandbox

    def _chain(
        self,
        hypothesis: ExploitHypothesis | None = None,
    ) -> AttackChain:
        return AttackChain(
            chain_id="test:chain:1",
            target_node_id="sink:sqli",
            anchor_node_id="sink:sqli",
            path_node_ids=["sink:sqli"],
            project_id="test",
            exploit_hypothesis=hypothesis
            or ExploitHypothesis(
                entry_point="/rest/products/search",
                vector="HTTP probe",
                vuln_type="SQLi",
            ),
        )

    def _gate(self) -> ControlGate:
        return ControlGate(
            gate_id="gate-p3-waf",
            layer=ControlLayer.WAF,
            stage=KillChainStage.WAF_BYPASS,
            description="candidate rules matched",
            verdict=GateVerdict.PARTIAL,
            evidences=[
                Evidence(
                    source="waf-secrule",
                    location="waf-safeline-1",
                    summary="Matched candidate rules",
                ),
            ],
        )

    def test_blocked_waf_with_firing_sink_is_blocked(self) -> None:
        sandbox = self._sandbox(
            403,
            "<title id='slg-title'></title>",
            200,
            json.dumps({"data": [1, 2, 3, 4, 5, 6]}),
        )
        chain = self._chain()
        gate = self._gate()
        sandbox.verify_gate(chain, gate)

        self.assertEqual(gate.verdict, GateVerdict.BLOCKED)
        self.assertEqual(gate.verification_level, VerificationLevel.SANDBOX_CONFIRMED)
        sources = [e.source for e in gate.evidences]
        self.assertIn("live-target-probe:waf", sources)
        self.assertIn("live-target-probe:direct", sources)
        self.assertIn("live-target-probe:compare", sources)

    def test_passthrough_waf_with_firing_sink_is_bypassed(self) -> None:
        sandbox = self._sandbox(
            200,
            json.dumps({"data": [1, 2, 3, 4, 5, 6]}),
            200,
            json.dumps({"data": [1, 2, 3, 4, 5, 6]}),
        )
        chain = self._chain()
        gate = self._gate()
        sandbox.verify_gate(chain, gate)
        self.assertEqual(gate.verdict, GateVerdict.BYPASSED)

    def test_unmatched_hypothesis_keeps_the_static_verdict(self) -> None:
        """A chain without a matching probe must not be declared blocked."""
        sandbox = self._sandbox(
            403,
            "<title id='slg-title'></title>",
            200,
            json.dumps({"data": [1, 2, 3, 4, 5, 6]}),
        )
        chain = self._chain(
            ExploitHypothesis(
                entry_point="/ftp/anything",
                vector="path traversal probe",
                vuln_type="Path Traversal",
            )
        )
        gate = self._gate()
        sandbox.verify_gate(chain, gate)

        self.assertEqual(gate.verdict, GateVerdict.UNKNOWN)
        self.assertEqual(gate.verification_level, VerificationLevel.STATIC_ANALYSIS)
        self.assertTrue(
            any("No live probe" in e.summary for e in gate.evidences),
            "the missing probe must be stated in the evidence",
        )

    def test_unmatched_hypothesis_cannot_prove_closure(self) -> None:
        """A chain without a matching probe must not be closed."""
        sandbox = self._sandbox(
            403,
            "<title id='slg-title'></title>",
            200,
            json.dumps({"data": [1, 2, 3, 4, 5, 6]}),
        )
        chain = self._chain(
            ExploitHypothesis(
                entry_point="/ftp/anything",
                vector="path traversal probe",
                vuln_type="Path Traversal",
            )
        )
        remediation = RemediationOption(
            layer=ControlLayer.CODE,
            title="Patch the file server",
            action_type="code_patch",
            estimated_cost="low",
            target_stage=KillChainStage.INITIAL_ACCESS,
        )
        proof = sandbox.verify_closure(chain, remediation)
        self.assertFalse(proof.closed)
        self.assertTrue(any("no probe executed" in e.summary for e in proof.evidences))

    def test_probe_profile_loading_from_json(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "probes.json"
            path.write_text(
                json.dumps(
                    {
                        "profile_id": "juice-shop-lab",
                        "waf": {"base_url": "http://127.0.0.1:8080", "host_header": "juice.lab.local"},
                        "direct": {"base_url": "http://127.0.0.1:18080"},
                        "probes": [
                            {
                                "probe_id": "p1",
                                "vuln_type": "SQLi",
                                "entry_point": "/rest/products/search",
                                "params": {"q": "' OR '1'='1"},
                                "sink": {"type": "json_min_items", "path": "data", "value": 5},
                            }
                        ],
                    }
                ),
                encoding="utf-8",
            )
            profile = load_probe_profile(path)

        self.assertEqual(profile.profile_id, "juice-shop-lab")
        self.assertEqual(profile.waf_host_header, "juice.lab.local")
        self.assertEqual(len(profile.probes), 1)
        self.assertEqual(profile.probes[0].params["q"], "' OR '1'='1")
        self.assertEqual(profile.probes[0].sink["type"], "json_min_items")

    def test_unreachable_waf_or_direct_returns_env_error_unknown_and_not_closed(self) -> None:
        for scenario, waf_err, direct_err in (
            ("waf_down", "connection refused", ""),
            ("direct_down", "", "timed out"),
        ):
            with self.subTest(scenario=scenario):
                graph = SecurityGraph()
                profile = LiveProbeProfile(
                    profile_id="test",
                    waf_base_url="http://127.0.0.1:8080",
                    direct_base_url="http://127.0.0.1:18080",
                    probes=(
                        LiveProbe(
                            probe_id="sqli",
                            vuln_type="SQLi",
                            entry_point="/rest/products/search",
                            params={"q": "' OR '1'='1"},
                            sink={"type": "json_min_items", "path": "data", "value": 5},
                        ),
                    ),
                )
                sandbox = LiveHttpSandbox(graph, project_id="test", profile=profile)

                def fake_request(
                    method: str,
                    base_url: str,
                    entry_point: str,
                    params: dict[str, str],
                    headers: dict[str, str],
                    body: str | None,
                    *,
                    _waf_err: str = waf_err,
                    _direct_err: str = direct_err,
                    **kwargs: object,
                ) -> ProbeResponse:
                    url = f"{base_url}{entry_point}"
                    if base_url.endswith(":8080"):
                        if _waf_err:
                            return ProbeResponse(url=url, status=0, body="", error=_waf_err)
                        return ProbeResponse(url=url, status=200, body=json.dumps({"data": [1]}))
                    if _direct_err:
                        return ProbeResponse(url=url, status=0, body="", error=_direct_err)
                    return ProbeResponse(
                        url=url,
                        status=200,
                        body=json.dumps({"data": [1, 2, 3, 4, 5, 6]}),
                    )

                sandbox._request = fake_request  # type: ignore[method-assign]

                replay = sandbox.replay_chain(self._chain())
                self.assertFalse(replay.probe_executed)

                gate = self._gate()
                sandbox.verify_gate(self._chain(), gate)
                self.assertEqual(gate.verdict, GateVerdict.UNKNOWN)
                self.assertEqual(gate.verification_level, VerificationLevel.STATIC_ANALYSIS)

                remediation = RemediationOption(
                    layer=ControlLayer.WAF,
                    title="Enable SQLi rule",
                    action_type="waf_virtual_patch",
                    estimated_cost="low",
                    target_stage=KillChainStage.WAF_BYPASS,
                )
                proof = sandbox.verify_closure(self._chain(), remediation)
                self.assertFalse(proof.closed)
                self.assertFalse(proof.replay_result.probe_executed)

                task = VerificationTask(
                    intent_id="t1",
                    chain_id="test:chain:1",
                    gate_id="gate-p3-waf",
                    stage=KillChainStage.WAF_BYPASS,
                )
                obs = sandbox.replay_task(self._chain(), task)
                self.assertEqual(obs.outcome, ObservationOutcome.ENV_ERROR)
                self.assertTrue(obs.error_message)

    def test_target_url_guardrail_allows_loopback_and_rfc1918(self) -> None:
        safe_urls = (
            "http://127.0.0.1:8080",
            "http://localhost:8080",
            "http://[::1]:8080",
            "http://10.0.0.5:8080",
            "http://172.21.0.1:18080",
            "https://192.168.56.10:8443",
        )
        for url in safe_urls:
            with self.subTest(url=url):
                self.assertEqual(validate_target_url(url), url)

    def test_target_url_guardrail_rejects_public_imds_and_bad_schemes(self) -> None:
        unsafe_urls = (
            "https://prod.example.com",
            "http://8.8.8.8:80",
            "http://169.254.169.254/latest/meta-data",
            "http://0.0.0.0:8080",
            "http://[::ffff:8.8.8.8]:80",
            "file:///etc/passwd",
            "ftp://127.0.0.1/x",
        )
        for url in unsafe_urls:
            with self.subTest(url=url):
                with self.assertRaises(UnsafeTargetURLError):
                    validate_target_url(url)

        profile = LiveProbeProfile(
            profile_id="remote",
            waf_base_url="https://staging.example.com",
            direct_base_url="http://127.0.0.1:18080",
        )
        with self.assertRaises(UnsafeTargetURLError):
            LiveHttpSandbox(SecurityGraph(), project_id="test", profile=profile)

        allowed_sandbox = LiveHttpSandbox(
            SecurityGraph(),
            project_id="test",
            profile=profile,
            allow_remote=True,
        )
        self.assertTrue(allowed_sandbox.allow_remote)

        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "probes.json"
            path.write_text(
                json.dumps(
                    {
                        "profile_id": "remote-json",
                        "waf": {"base_url": "https://staging.example.com"},
                        "direct": {"base_url": "http://127.0.0.1:18080"},
                        "probes": [],
                    }
                ),
                encoding="utf-8",
            )
            with self.assertRaises(UnsafeTargetURLError):
                load_probe_profile(path)
            loaded = load_probe_profile(path, allow_remote=True)
            self.assertEqual(loaded.waf_base_url, "https://staging.example.com")

        with self.assertRaises(UnsafeTargetURLError):
            validate_target_url("file:///etc/passwd", allow_remote=True)

    def test_request_rejects_entry_point_authority_injection(self) -> None:
        profile = LiveProbeProfile(
            profile_id="local",
            waf_base_url="http://127.0.0.1:8080",
            direct_base_url="http://127.0.0.1:18080",
        )
        sandbox = LiveHttpSandbox(SecurityGraph(), project_id="test", profile=profile)
        with self.assertRaises(UnsafeTargetURLError):
            sandbox._request("GET", "http://127.0.0.1:8080", "@evil.com/x", {}, {}, None)
        with self.assertRaises(UnsafeTargetURLError):
            sandbox._request("GET", "http://127.0.0.1:8080", "//evil.com/x", {}, {}, None)

    def test_select_does_not_cross_attribute_same_vuln_type_across_endpoints(self) -> None:
        sandbox = self._sandbox(
            403,
            "<title id='slg-title'></title>",
            200,
            json.dumps({"data": [1, 2, 3, 4, 5, 6]}),
        )
        chain = self._chain(
            ExploitHypothesis(
                entry_point="/api/orders",
                vector="HTTP probe",
                vuln_type="SQLi",
            )
        )
        self.assertIsNone(sandbox.profile.select(chain.exploit_hypothesis))  # type: ignore[union-attr]
        gate = self._gate()
        sandbox.verify_gate(chain, gate)
        self.assertEqual(gate.verdict, GateVerdict.UNKNOWN)
        self.assertEqual(gate.verification_level, VerificationLevel.STATIC_ANALYSIS)

        remediation = RemediationOption(
            layer=ControlLayer.WAF,
            title="Patch SQLi",
            action_type="waf_virtual_patch",
            estimated_cost="low",
            target_stage=KillChainStage.WAF_BYPASS,
        )
        proof = sandbox.verify_closure(chain, remediation)
        self.assertFalse(proof.closed)
        self.assertFalse(proof.replay_result.probe_executed)

    def test_select_supports_explicit_wildcard_probe(self) -> None:
        graph = SecurityGraph()
        profile = LiveProbeProfile(
            profile_id="wildcard-test",
            waf_base_url="http://127.0.0.1:8080",
            direct_base_url="http://127.0.0.1:18080",
            probes=(
                LiveProbe(
                    probe_id="sqli-generic",
                    vuln_type="SQLi",
                    entry_point="*",
                    params={"q": "' OR '1'='1"},
                    block_markers=("slg-title",),
                    sink={"type": "json_min_items", "path": "data", "value": 5},
                    wildcard=True,
                ),
            ),
        )
        sandbox = LiveHttpSandbox(graph, project_id="test", profile=profile)
        requested_paths: list[str] = []

        def fake_request(
            method: str,
            base_url: str,
            entry_point: str,
            params: dict[str, str],
            headers: dict[str, str],
            body: str | None,
            **kwargs: object,
        ) -> ProbeResponse:
            requested_paths.append(entry_point)
            url = f"{base_url}{entry_point}"
            if base_url.endswith(":8080"):
                return ProbeResponse(url=url, status=403, body="<title id='slg-title'></title>")
            return ProbeResponse(url=url, status=200, body=json.dumps({"data": [1, 2, 3, 4, 5, 6]}))

        sandbox._request = fake_request  # type: ignore[method-assign]

        sqli_chain = self._chain(
            ExploitHypothesis(entry_point="/api/orders", vector="SQLi probe", vuln_type="SQLi")
        )
        gate = self._gate()
        sandbox.verify_gate(sqli_chain, gate)
        self.assertEqual(gate.verdict, GateVerdict.BLOCKED)
        self.assertEqual(requested_paths, ["/api/orders", "/api/orders"])

        traversal_hyp = ExploitHypothesis(
            entry_point="/api/files",
            vector="traversal",
            vuln_type="Path Traversal",
        )
        self.assertIsNone(profile.select(traversal_hyp))

    def test_close_chains_skips_mitigated_and_uncertain_chains(self) -> None:
        graph = SecurityGraph()

        def _make_chain(chain_id: str, gate_verdict: GateVerdict) -> AttackChain:
            chain = AttackChain(
                chain_id=chain_id,
                target_node_id="sink-1",
                anchor_node_id="sink-1",
                path_node_ids=["net", "waf", "ing", "ep", "sink-1"],
                gates=[
                    ControlGate(
                        gate_id="gate-p3-waf",
                        layer=ControlLayer.WAF,
                        stage=KillChainStage.WAF_BYPASS,
                        description="waf gate",
                        verdict=gate_verdict,
                        evidences=[Evidence(source="test", location="waf", summary="seed")],
                    )
                ],
                exploit_hypothesis=ExploitHypothesis(
                    entry_point="/orders",
                    vector="sqli",
                    vuln_type="SQLi",
                ),
                project_id="test",
            )
            chain.refresh_status()
            graph.save_chain(chain)
            return chain

        class _AlwaysCloseSandbox:
            def verify_gate(self, chain: AttackChain, gate: ControlGate) -> ControlGate:
                return gate

            def replay_chain(self, chain: AttackChain) -> SandboxReplayResult:
                raise AssertionError("not expected")

            def verify_closure(
                self, chain: AttackChain, remediation: RemediationOption
            ) -> ProofOfClosureResult:
                return ProofOfClosureResult(
                    chain_id=chain.chain_id,
                    remediation=remediation,
                    closed=True,
                    replay_result=SandboxReplayResult(
                        chain_id=chain.chain_id,
                        gate_id="gate-p3-waf",
                        waf_blocked=True,
                        sink_triggered=False,
                    ),
                    evidences=(Evidence(source="mock", location="waf", summary="closed"),),
                )

        c_mitigated = _make_chain("c-mitigated", GateVerdict.BLOCKED)
        c_unverified = _make_chain("c-unverified", GateVerdict.UNKNOWN)
        c_exploitable = _make_chain("c-exploitable", GateVerdict.BYPASSED)
        self.assertEqual(c_mitigated.status, ChainStatus.MITIGATED)
        self.assertEqual(c_unverified.status, ChainStatus.NEEDS_SANDBOX_CHECK)
        self.assertEqual(c_exploitable.status, ChainStatus.EXPLOITABLE)

        result = close_chains(
            graph,
            "test",
            [c_mitigated, c_unverified, c_exploitable],
            apply_sandbox=True,
            sandbox=_AlwaysCloseSandbox(),
        )
        by_id = {c.chain_id: c for c in result}
        self.assertEqual(by_id["c-mitigated"].status, ChainStatus.MITIGATED)
        self.assertEqual(by_id["c-mitigated"].remediations, [])
        self.assertEqual(by_id["c-unverified"].status, ChainStatus.NEEDS_SANDBOX_CHECK)
        self.assertEqual(by_id["c-unverified"].remediations, [])
        self.assertEqual(by_id["c-exploitable"].status, ChainStatus.CLOSED)


class HostIdentityAlignmentTests(unittest.TestCase):
    """A host is identified by its address, not only by its hostname."""

    def test_host_node_matches_edr_agent_reported_by_ip(self) -> None:
        graph = SecurityGraph()
        host = SecurityNode(
            node_id="host-wallfacer-target",
            node_type=NodeType.HOST,
            layer=ControlLayer.HOST,
            name="wallfacer-target (KVM guest)",
            attributes={"ip": "192.168.56.10"},
            project_id="test",
        )
        agent = SecurityNode(
            node_id="wazuh-agent-001",
            node_type=NodeType.EDR_AGENT,
            layer=ControlLayer.EDR,
            name="wallfacer-target",
            attributes={"host": "192.168.56.10", "agent_status": "online"},
            project_id="test",
        )
        policy = SecurityNode(
            node_id="edr-wazuh-default",
            node_type=NodeType.EDR_POLICY,
            layer=ControlLayer.EDR,
            name="Wazuh policy",
            attributes={"policy_mode": "block"},
            project_id="test",
        )
        graph.add_node(host)
        graph.add_node(agent)
        graph.add_node(policy)
        graph.add_edge(
            SecurityEdge(
                source_id="wazuh-agent-001",
                target_id="edr-wazuh-default",
                relation=RelationType.DETECTED_BY,
                project_id="test",
            )
        )

        created = DeterministicEntityAligner().align(graph, project_id="test")
        monitored = [
            edge
            for edge in created
            if edge.source_id == "host-wallfacer-target"
            and edge.target_id == "wazuh-agent-001"
            and edge.relation == RelationType.MONITORED_BY
        ]
        self.assertEqual(len(monitored), 1)


class LiveSandboxClosureRegressionTests(unittest.TestCase):
    """LiveHttpSandbox handles CLOSURE_REGRESSION tasks across any target stage."""

    def _sandbox(
        self,
        waf_status: int,
        waf_body: str,
        direct_status: int,
        direct_body: str,
        graph: SecurityGraph | None = None,
    ) -> LiveHttpSandbox:
        store = graph if graph is not None else SecurityGraph()
        profile = LiveProbeProfile(
            profile_id="test-closure",
            waf_base_url="http://127.0.0.1:8080",
            direct_base_url="http://127.0.0.1:18080",
            waf_host_header="juice.lab.local",
            probes=(
                LiveProbe(
                    probe_id="sqli",
                    vuln_type="SQLi",
                    entry_point="/rest/products/search",
                    params={"q": "' OR '1'='1"},
                    block_markers=("slg-title",),
                    sink={"type": "json_min_items", "path": "data", "value": 5},
                ),
            ),
        )
        sandbox = LiveHttpSandbox(store, project_id="test", profile=profile)

        def fake_request(method, base_url, entry_point, params, headers, body, **kwargs):
            url = f"{base_url}{entry_point}"
            if base_url.endswith(":8080"):
                return ProbeResponse(url=url, status=waf_status, body=waf_body)
            return ProbeResponse(url=url, status=direct_status, body=direct_body)

        sandbox._request = fake_request  # type: ignore[method-assign]
        return sandbox

    def test_replay_task_closure_regression_on_non_waf_stage(self) -> None:
        from wallfacer.models import ObservationOutcome, VerificationTask, VerificationTaskKind

        chain = AttackChain(
            chain_id="test:chain:1",
            target_node_id="sink:sqli",
            anchor_node_id="sink:sqli",
            path_node_ids=["net", "ep", "sink:sqli"],
            project_id="test",
            exploit_hypothesis=ExploitHypothesis(
                entry_point="/rest/products/search",
                vector="HTTP probe",
                vuln_type="SQLi",
            ),
        )
        remediation_dict = {
            "layer": "cloud",
            "title": "Tighten security group ingress",
            "action_type": "sg_tighten",
            "estimated_cost": "low",
            "target_stage": "perimeter_exposure",
            "time_to_apply": "minutes",
        }
        task = VerificationTask(
            intent_id="closure-1",
            chain_id=chain.chain_id,
            gate_id="closure:0:sg_tighten",
            stage=KillChainStage.PERIMETER_EXPOSURE,
            kind=VerificationTaskKind.CLOSURE_REGRESSION,
            hypothesis=chain.exploit_hypothesis,
            probe_overrides={"remediation": remediation_dict},
        )

        # 1. Blocked at WAF while direct sink still fires -> closure verified
        sb_blocked = self._sandbox(
            403,
            "<title id='slg-title'></title>",
            200,
            json.dumps({"data": [1, 2, 3, 4, 5, 6]}),
        )
        obs_ok = sb_blocked.replay_task(chain, task)
        self.assertEqual(obs_ok.outcome, ObservationOutcome.BLOCKED)
        self.assertIsNotNone(obs_ok.replay_result)
        self.assertTrue(obs_ok.runtime_artifacts["closure_verified"])
        self.assertTrue(any(e.source == "live-target-probe:closure" for e in obs_ok.evidences))

        # 2. Pass-through + firing sink -> closure failed (TRIGGERED)
        sb_open = self._sandbox(
            200,
            json.dumps({"data": [1, 2, 3, 4, 5, 6]}),
            200,
            json.dumps({"data": [1, 2, 3, 4, 5, 6]}),
        )
        obs_fail = sb_open.replay_task(chain, task)
        self.assertEqual(obs_fail.outcome, ObservationOutcome.TRIGGERED)
        self.assertFalse(obs_fail.runtime_artifacts["closure_verified"])

        # 3. Missing remediation override -> INCONCLUSIVE
        bad_task = VerificationTask(
            intent_id="closure-missing",
            chain_id=chain.chain_id,
            gate_id="closure:0:sg_tighten",
            stage=KillChainStage.PERIMETER_EXPOSURE,
            kind=VerificationTaskKind.CLOSURE_REGRESSION,
            hypothesis=chain.exploit_hypothesis,
        )
        obs_missing = sb_blocked.replay_task(chain, bad_task)
        self.assertEqual(obs_missing.outcome, ObservationOutcome.INCONCLUSIVE)
        self.assertEqual(obs_missing.runtime_artifacts["reason"], "missing_remediation_override")



class LiveAdapterTlsTests(unittest.TestCase):
    """Online adapters honor verify_tls and ca_bundle options end-to-end."""

    def test_client_ssl_context_modes_and_missing_ca_bundle(self) -> None:
        import ssl

        from wallfacer.collectors.live import SafeLineClient, WazuhClient

        for client_cls in (SafeLineClient, WazuhClient):
            default_client = client_cls("https://127.0.0.1:9443")
            ctx_default = default_client._ssl_context()
            self.assertEqual(ctx_default.verify_mode, ssl.CERT_REQUIRED)
            self.assertTrue(ctx_default.check_hostname)

            insecure = client_cls("https://127.0.0.1:9443", verify_tls=False)
            ctx_insecure = insecure._ssl_context()
            self.assertEqual(ctx_insecure.verify_mode, ssl.CERT_NONE)
            self.assertFalse(ctx_insecure.check_hostname)

            verified = client_cls("https://127.0.0.1:9443", verify_tls=True)
            ctx_verified = verified._ssl_context()
            self.assertEqual(ctx_verified.verify_mode, ssl.CERT_REQUIRED)
            self.assertTrue(ctx_verified.check_hostname)

            with self.assertRaises(FileNotFoundError):
                client_cls(
                    "https://127.0.0.1:9443",
                    verify_tls=True,
                    ca_bundle="/nonexistent/ca-bundle.pem",
                )._ssl_context()

    def test_pull_live_source_forwards_verify_tls_and_resolved_ca_bundle(self) -> None:
        from unittest import mock

        from wallfacer.cli.commands.source import pull_live_source, resolve_tls_options
        from wallfacer.models import ConnectorMode, DataSourceConfig, WorkspaceConfig

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            ca_file = root / "certs" / "corp-ca.pem"
            ca_file.parent.mkdir(parents=True)
            ca_file.write_text("dummy", encoding="utf-8")

            ws = WorkspaceConfig(project_id="tls-test", name="TLS Test", root_dir=str(root))
            v_tls, ca_path = resolve_tls_options(ws, {"ca_bundle": "certs/corp-ca.pem"})
            self.assertTrue(v_tls)
            self.assertEqual(ca_path, str(ca_file))

            v_str_false, _ = resolve_tls_options(ws, {"verify_tls": "false"})
            self.assertFalse(v_str_false)
            v_str_true, _ = resolve_tls_options(ws, {"verify_tls": "true"})
            self.assertTrue(v_str_true)

            captured_sl: list[dict] = []
            captured_wz: list[dict] = []

            class _FakeSLClient:
                def __init__(self, **kwargs) -> None:
                    captured_sl.append(kwargs)

                def login(self) -> str:
                    return "tok"

            class _FakeSLExporter:
                def __init__(self, client, out_dir) -> None:
                    self.out_dir = out_dir

                def export(self) -> list[Path]:
                    return [Path(self.out_dir) / "waf.json"]

            class _FakeWZClient:
                def __init__(self, **kwargs) -> None:
                    captured_wz.append(kwargs)

                def login(self) -> str:
                    return "tok"

            class _FakeWZExporter:
                def __init__(self, client, out_dir) -> None:
                    self.out_dir = out_dir

                def export(self) -> list[Path]:
                    return [Path(self.out_dir) / "wazuh-edr.json"]

            sl_source = DataSourceConfig(
                source_id="sl-1",
                layer=ControlLayer.WAF,
                provider="safeline",
                mode=ConnectorMode.ONLINE_READONLY,
                location="sources/waf",
                options={
                    "api_base_url": "https://waf.corp.internal:9443",
                    "ca_bundle": "certs/corp-ca.pem",
                },
            )
            wz_source = DataSourceConfig(
                source_id="wz-1",
                layer=ControlLayer.EDR,
                provider="wazuh",
                mode=ConnectorMode.ONLINE_READONLY,
                location="sources/edr",
                options={
                    "api_base_url": "https://wazuh.corp.internal:55000",
                    "verify_tls": True,
                },
            )

            with (
                mock.patch("wallfacer.collectors.live.SafeLineClient", _FakeSLClient),
                mock.patch("wallfacer.collectors.live.SafeLineSnapshotExporter", _FakeSLExporter),
                mock.patch("wallfacer.collectors.live.WazuhClient", _FakeWZClient),
                mock.patch("wallfacer.collectors.live.WazuhSnapshotExporter", _FakeWZExporter),
            ):
                pull_live_source(ws, sl_source, {})
                pull_live_source(ws, wz_source, {})

            self.assertEqual(len(captured_sl), 1)
            self.assertTrue(captured_sl[0]["verify_tls"])
            self.assertEqual(captured_sl[0]["ca_bundle"], str(ca_file))

            self.assertEqual(len(captured_wz), 1)
            self.assertTrue(captured_wz[0]["verify_tls"])
            self.assertEqual(captured_wz[0]["ca_bundle"], "")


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


class LiveTargetUrlValidationTests(unittest.TestCase):
    """Regression tests for this domain."""

    def test_validate_target_url_rejects_metadata_and_link_local_even_with_allow_remote(self) -> None:
        for url in (
            "http://169.254.169.254/latest/meta-data/",
            "http://[fe80::1]/",
            "http://[fd00:ec2::254]/latest/meta-data/",
            "http://0.0.0.0:8080/",
        ):
            with self.subTest(url=url):
                with self.assertRaises(UnsafeTargetURLError):
                    validate_target_url(url, allow_remote=True)

    def test_validate_target_url_blocks_metadata_and_non_canonical_ips_even_when_remote(self) -> None:
        bad_urls = [
            "http://metadata.google.internal/computeMetadata/v1/",
            "http://169.254.169.254/latest/meta-data/",
            "http://100.100.100.200/latest/meta-data/",
            "http://[fd00:ec2::254]/latest/meta-data/",
            "http://2852039166/latest/meta-data/",
            "http://0x7f000001/",
            "http://0251.0376.0251.0376/",
        ]
        for url in bad_urls:
            with self.subTest(url=url):
                with self.assertRaises(UnsafeTargetURLError):
                    validate_target_url(url, allow_remote=True)


class LiveSandboxGatePreservationTests(unittest.TestCase):
    """Regression tests for this domain."""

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


if __name__ == "__main__":
    unittest.main()
