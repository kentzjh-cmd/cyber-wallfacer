"""Unit tests for M3-B S4 dynamic EDR verification (MockEdrControlPlane + WazuhIndexerClient)."""

from __future__ import annotations

import json
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Thread
from typing import Any

from wallfacer.collectors.edr import EdrCollector
from wallfacer.collectors.live.wazuh import WazuhIndexerClient
from wallfacer.graph import SecurityGraph
from wallfacer.models import (
    AttackChain,
    ControlGate,
    ControlLayer,
    DataSourceConfig,
    ExploitHypothesis,
    GateVerdict,
    KillChainStage,
    NodeType,
    ObservationOutcome,
    SecurityNode,
    VerificationLevel,
    VerificationTask,
)
from wallfacer.sandbox import (
    LiveHttpSandbox,
    LiveProbe,
    LiveProbeProfile,
    MockEdrControlPlane,
)


def _edr_chain() -> tuple[SecurityGraph, AttackChain]:
    graph = SecurityGraph()
    pid = "p-edr"
    agent = SecurityNode(
        node_id="wazuh-agent-004",
        node_type=NodeType.EDR_AGENT,
        layer=ControlLayer.EDR,
        name="wallfacer-target.lab.local",
        attributes={"agent_id": "wazuh-agent-004", "host": "172.21.0.3"},
        project_id=pid,
    )
    graph.upsert_node(agent)
    edr_gate = ControlGate(
        gate_id="gate-p1-edr",
        priority=1,
        layer=ControlLayer.EDR,
        stage=KillChainStage.EDR_EVASION,
        node_id="edr-wazuh-default",
        description="Static EDR posture",
        verdict=GateVerdict.UNKNOWN,
        verification_level=VerificationLevel.STATIC_ANALYSIS,
    )
    waf_gate = ControlGate(
        gate_id="gate-p3-waf",
        priority=3,
        layer=ControlLayer.WAF,
        stage=KillChainStage.WAF_BYPASS,
        node_id="waf-1",
        description="WAF",
        verdict=GateVerdict.UNKNOWN,
        verification_level=VerificationLevel.STATIC_ANALYSIS,
    )
    chain = AttackChain(
        chain_id=f"{pid}:sink:1:1",
        target_node_id="sink:1",
        anchor_node_id="sink:1",
        path_node_ids=["ep:get:/rest/products/search", "sink:1"],
        gates=[edr_gate, waf_gate],
        project_id=pid,
        blast_radius_node_ids=["wazuh-agent-004"],
        exploit_hypothesis=ExploitHypothesis(
            vuln_type="SQLi",
            vector="query:q",
            entry_point="/rest/products/search",
            minimal_payload="' OR 1=1--",
        ),
    )
    chain.refresh_status()
    graph.save_chain(chain)
    return graph, chain


class EdrDynamicVerificationTests(unittest.TestCase):
    def test_mock_edr_plane_aligns_field_for_field_with_wazuh_snapshot(self) -> None:
        wazuh_fixture = (
            Path(__file__).resolve().parent.parent
            / "examples"
            / "juice-shop-lab"
            / "sources"
            / "edr"
            / "wazuh"
            / "wazuh-edr.json"
        )
        self.assertTrue(wazuh_fixture.is_file())
        collector = EdrCollector()
        real_nodes, real_edges = collector.collect(
            DataSourceConfig(
                source_id="src-edr",
                layer=ControlLayer.EDR,
                provider="wazuh",
                location=str(wazuh_fixture),
            ),
            project_id="align",
        )
        real_policy = next(n for n in real_nodes if n.node_type == NodeType.EDR_POLICY)
        real_agent = next(n for n in real_nodes if n.node_type == NodeType.EDR_AGENT)

        plane = MockEdrControlPlane(provider="wazuh")
        plane.register_agent(
            "wazuh-agent-004",
            "172.21.0.3",
            service="default",
            status="online",
            group="default",
            name="wallfacer-target.lab.local",
        )
        plane.set_policy(
            "edr-wazuh-default",
            "Wazuh policy for group default",
            "block",
            ["execution", "persistence", "privilege_escalation", "defense_evasion", "credential_access"],
            group="default",
        )
        snapshot = plane.export_snapshot()
        with tempfile.TemporaryDirectory() as tmpdir:
            snap_file = Path(tmpdir) / "mock-edr.json"
            snap_file.write_text(json.dumps(snapshot), encoding="utf-8")
            mock_nodes, mock_edges = collector.collect(
                DataSourceConfig(
                    source_id="src-mock-edr",
                    layer=ControlLayer.EDR,
                    provider="wazuh",
                    location=str(snap_file),
                ),
                project_id="align",
            )

        mock_policy = next(n for n in mock_nodes if n.node_type == NodeType.EDR_POLICY)
        mock_agent = next(n for n in mock_nodes if n.node_type == NodeType.EDR_AGENT)

        for key in ("policy_id", "policy_mode", "covered_tactics", "provider"):
            self.assertEqual(mock_policy.attributes[key], real_policy.attributes[key])
        for key in (
            "agent_id",
            "agent_status",
            "host",
            "service",
            "policy_mode",
            "active_response_enforcing",
            "covered_tactics",
        ):
            self.assertEqual(mock_agent.attributes[key], real_agent.attributes[key])
        self.assertEqual(len(mock_edges), len(real_edges))
        self.assertEqual(mock_edges[0].source_id, real_edges[0].source_id)
        self.assertEqual(mock_edges[0].target_id, real_edges[0].target_id)

    def test_mock_edr_heartbeat_policy_toggle_and_alert_window(self) -> None:
        plane = MockEdrControlPlane()
        plane.register_agent("wazuh-agent-004", "172.21.0.3", status="online", group="default")
        plane.set_policy("edr-wazuh-default", "default", "detect_only", ["initial_access"], group="default")

        t0 = datetime.now(timezone.utc)
        alert1 = plane.record_alert(
            "wazuh-agent-004",
            "31163",
            "SQL injection attempt",
            timestamp=t0,
        )
        self.assertFalse(alert1.enforced)
        self.assertEqual(alert1.tactics, ("initial_access",))

        plane.set_policy("edr-wazuh-default", "default", "block", ["initial_access"], group="default")
        alert2 = plane.record_alert(
            "wazuh-agent-004",
            "31163",
            "SQL injection attempt blocked",
            timestamp=t0 + timedelta(seconds=1),
        )
        self.assertTrue(alert2.enforced)

        obs = plane.query_alerts(
            t0 - timedelta(seconds=1),
            t0 + timedelta(seconds=2),
            agent_id="wazuh-agent-004",
        )
        self.assertEqual(obs.alerts_found, 2)
        self.assertTrue(obs.enforced)
        self.assertEqual(obs.matched_rule_ids, ("31163",))

        plane.set_heartbeat("wazuh-agent-004", "offline")
        with self.assertRaises(RuntimeError):
            plane.record_alert("wazuh-agent-004", "31163", "should fail offline")

    def test_live_sandbox_observe_edr_covers_silent_detect_only_and_block(self) -> None:
        graph, chain = _edr_chain()
        plane = MockEdrControlPlane()
        plane.register_agent("wazuh-agent-004", "172.21.0.3", status="online", group="default")

        sandbox = LiveHttpSandbox(
            graph,
            project_id="p-edr",
            edr_observer=plane,
        )
        self.assertIn(KillChainStage.EDR_EVASION, sandbox.supported_stages)

        now = datetime.now(timezone.utc)
        # 1. Silent EDR when sink triggered + 0 alerts -> BYPASSED
        ev_silent, obs_silent = sandbox.observe_edr(
            chain, now - timedelta(seconds=5), now + timedelta(seconds=5), sink_triggered=True
        )
        assert ev_silent is not None and obs_silent is not None
        self.assertIn("edr_silent_observed", ev_silent.summary)
        self.assertEqual(obs_silent.alerts_found, 0)

        # 2. Detect-only alert -> BYPASSED / SANDBOX_CONFIRMED
        plane.set_policy("edr-wazuh-default", "default", "detect_only", group="default")
        plane.record_alert("wazuh-agent-004", "31163", "SQLi logged", timestamp=now)
        edr_gate = next(g for g in chain.gates if g.stage == KillChainStage.EDR_EVASION)
        sandbox.verify_gate(chain, edr_gate)
        self.assertEqual(edr_gate.verdict, GateVerdict.BYPASSED)
        self.assertEqual(edr_gate.verification_level, VerificationLevel.SANDBOX_CONFIRMED)
        self.assertTrue(any("edr_detect_only_observed" in e.summary for e in edr_gate.evidences))

        # 3. Enforced alert via replay_task -> BLOCKED
        plane.set_policy("edr-wazuh-default", "default", "block", group="default")
        plane.record_alert(
            "wazuh-agent-004",
            "31163",
            "SQLi active-response block",
            timestamp=datetime.now(timezone.utc),
        )
        task = VerificationTask(
            intent_id="t-edr-1",
            chain_id=chain.chain_id,
            gate_id="gate-p1-edr",
            stage=KillChainStage.EDR_EVASION,
        )
        task_obs = sandbox.replay_task(chain, task)
        self.assertEqual(task_obs.outcome, ObservationOutcome.BLOCKED)
        self.assertTrue(any("edr_block_observed" in e.summary for e in task_obs.evidences))

    def test_wazuh_indexer_client_loopback_and_error_fallback(self) -> None:
        responses: list[dict[str, Any]] = [
            {
                "hits": {
                    "hits": [
                        {
                            "_id": "hit-1",
                            "_source": {
                                "@timestamp": "2026-12-07T07:00:00+00:00",
                                "agent": {"id": "004", "name": "wallfacer-target", "ip": "172.21.0.3"},
                                "rule": {
                                    "id": "31163",
                                    "level": 10,
                                    "description": "SQL injection attack",
                                    "groups": ["web", "attack"],
                                    "mitre": {"tactic": ["Initial Access"]},
                                },
                            },
                        }
                    ]
                }
            }
        ]

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self) -> None:  # noqa: N802
                payload = json.dumps(responses[0]).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        port = server.server_address[1]
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            client = WazuhIndexerClient(
                base_url=f"http://127.0.0.1:{port}",
                username="admin",
                password="secret",
            )
            obs = client.query_alerts(
                "2026-12-07T06:59:55+00:00",
                "2026-12-07T07:00:05+00:00",
                agent_id="wazuh-agent-004",
            )
            self.assertEqual(obs.query_error, "")
            self.assertEqual(obs.alerts_found, 1)
            self.assertFalse(obs.enforced)
            self.assertEqual(obs.matched_rule_ids, ("31163",))
        finally:
            server.shutdown()
            server.server_close()

        # Unreachable indexer degrades gracefully with query_error (does not raise)
        broken_client = WazuhIndexerClient(base_url=f"http://127.0.0.1:{port}")
        err_obs = broken_client.query_alerts(
            "2026-12-07T06:59:55+00:00",
            "2026-12-07T07:00:05+00:00",
        )
        self.assertTrue(bool(err_obs.query_error))
        self.assertEqual(err_obs.alerts_found, 0)

    def test_p3_replay_triggering_sink_silently_updates_p1_edr_gate(self) -> None:
        class Handler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802
                body = b"SQLITE_ERROR: near syntax"
                self.send_response(500)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        port = server.server_address[1]
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            graph, chain = _edr_chain()
            plane = MockEdrControlPlane()
            plane.register_agent("wazuh-agent-004", "172.21.0.3", status="online")
            profile = LiveProbeProfile(
                profile_id="loopback",
                waf_base_url=f"http://127.0.0.1:{port}",
                direct_base_url=f"http://127.0.0.1:{port}",
                probes=(
                    LiveProbe(
                        probe_id="p-sqli",
                        vuln_type="SQLi",
                        entry_point="/rest/products/search",
                        params={"q": "'"},
                        sink={"type": "body_regex", "value": "SQLITE_ERROR"},
                    ),
                ),
            )
            sandbox = LiveHttpSandbox(graph, project_id="p-edr", profile=profile, edr_observer=plane)
            waf_gate = next(g for g in chain.gates if g.stage == KillChainStage.WAF_BYPASS)
            sandbox.verify_gate(chain, waf_gate)
            edr_gate = next(g for g in chain.gates if g.stage == KillChainStage.EDR_EVASION)
            self.assertEqual(waf_gate.verdict, GateVerdict.BYPASSED)
            self.assertEqual(edr_gate.verdict, GateVerdict.BYPASSED)
            self.assertEqual(edr_gate.verification_level, VerificationLevel.SANDBOX_CONFIRMED)
            self.assertTrue(any("edr_silent_observed" in e.summary for e in edr_gate.evidences))
        finally:
            server.shutdown()
            server.server_close()


if __name__ == "__main__":
    unittest.main()
