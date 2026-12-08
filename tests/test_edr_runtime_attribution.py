"""Unit tests for runtime EDR observation wiring and workload-scoped attribution.

A runtime alert store usually serves several agents (other projects, other
workloads on the same host). These tests pin two generic guarantees:

1. the alert query is scoped to the agent that *monitors* the workload hosting
   the chain sink (``DEPLOYED_ON -> MONITORED_BY``), not to an arbitrary agent
   that happens to sit in the blast radius;
2. the observer is wired from the EDR layer source declaration, so a project
   can obtain runtime EDR evidence without an undocumented verification knob.
"""

from __future__ import annotations

import unittest
from datetime import datetime, timedelta, timezone
from typing import Any
from unittest import mock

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
    RelationType,
    SecurityEdge,
    SecurityNode,
    VerificationConfig,
    VerificationLevel,
    WorkspaceConfig,
)
from wallfacer.sandbox import LiveHttpSandbox
from wallfacer.sandbox.edr_plane import EdrAlertObservation
from wallfacer.sandbox.factory import build_workspace_sandbox

PROJECT_ID = "p-edr-attribution"


class _RecordingObserver:
    """Observer that records the identity the sandbox queries with."""

    def __init__(self, alerts_found: int = 0, enforced: bool = False) -> None:
        self.calls: list[tuple[str, str]] = []
        self.alerts_found = alerts_found
        self.enforced = enforced

    def query_alerts(
        self,
        window_start: datetime | str,
        window_end: datetime | str,
        *,
        agent_id: str = "",
        host: str = "",
    ) -> EdrAlertObservation:
        self.calls.append((agent_id, host))
        return EdrAlertObservation(
            window_start=str(window_start),
            window_end=str(window_end),
            alerts_found=self.alerts_found,
            enforced=self.enforced,
            summary="recorded",
        )


def _graph(*, monitored: bool) -> tuple[SecurityGraph, AttackChain]:
    """Build a graph with two agents; only the workload agent may be queried."""
    graph = SecurityGraph()
    sink = SecurityNode(
        node_id="sink:ssrf",
        node_type=NodeType.CODE_SINK,
        layer=ControlLayer.CODE,
        name="image_proxy",
        project_id=PROJECT_ID,
    )
    container = SecurityNode(
        node_id="ctr-app",
        node_type=NodeType.CONTAINER,
        layer=ControlLayer.HOST,
        name="app.lab.local",
        attributes={"ip": "172.21.0.5", "host": "app.lab.local"},
        project_id=PROJECT_ID,
    )
    workload_agent = SecurityNode(
        node_id="wazuh-agent-005",
        node_type=NodeType.EDR_AGENT,
        layer=ControlLayer.EDR,
        name="app.lab.local",
        attributes={"agent_id": "wazuh-agent-005", "host": "172.21.0.5"},
        project_id=PROJECT_ID,
    )
    unrelated_agent = SecurityNode(
        node_id="wazuh-agent-004",
        node_type=NodeType.EDR_AGENT,
        layer=ControlLayer.EDR,
        name="other.lab.local",
        attributes={"agent_id": "wazuh-agent-004", "host": "172.21.0.3"},
        project_id=PROJECT_ID,
    )
    for node in (sink, container, workload_agent, unrelated_agent):
        graph.upsert_node(node)
    graph.upsert_edge(
        SecurityEdge(
            source_id="sink:ssrf",
            target_id="ctr-app",
            relation=RelationType.DEPLOYED_ON,
            project_id=PROJECT_ID,
        )
    )
    if monitored:
        graph.upsert_edge(
            SecurityEdge(
                source_id="ctr-app",
                target_id="wazuh-agent-005",
                relation=RelationType.MONITORED_BY,
                project_id=PROJECT_ID,
            )
        )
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
    chain = AttackChain(
        chain_id=f"{PROJECT_ID}:sink:ssrf:1",
        target_node_id="sink:ssrf",
        anchor_node_id="sink:ssrf",
        path_node_ids=["sink:ssrf"],
        gates=[edr_gate],
        project_id=PROJECT_ID,
        # The unrelated agent is listed first on purpose: a blast-radius scan
        # would attribute that workload telemetry to this chain.
        blast_radius_node_ids=["wazuh-agent-004", "ctr-app", "wazuh-agent-005"],
        exploit_hypothesis=ExploitHypothesis(
            vuln_type="ssrf",
            vector="query:url",
            entry_point="/image",
            minimal_payload="url=http://internal/canary.svg",
        ),
    )
    chain.refresh_status()
    graph.save_chain(chain)
    return graph, chain


def _workspace(*, indexer_url: str) -> WorkspaceConfig:
    """Return a live-verification workspace with an EDR layer source."""
    options: dict[str, Any] = {}
    if indexer_url:
        options["indexer_url"] = indexer_url
    return WorkspaceConfig(
        project_id="edr-src-lab",
        name="EDR Source Lab",
        root_dir="",
        sources=[
            DataSourceConfig(
                source_id="src-edr",
                layer=ControlLayer.EDR,
                provider="wazuh",
                options=options,
            )
        ],
        verification=VerificationConfig(
            sandbox="live",
            probe_profile="",
            options={
                "waf_base_url": "http://127.0.0.1:8080",
                "target_base_url": "http://127.0.0.1:18080",
            },
        ),
    )


class EdrRuntimeAttributionTests(unittest.TestCase):
    """The runtime EDR query must target the monitoring agent of the workload."""

    def test_query_targets_the_monitoring_agent_not_a_blast_radius_agent(self) -> None:
        graph, chain = _graph(monitored=True)
        observer = _RecordingObserver()
        sandbox = LiveHttpSandbox(graph, project_id=PROJECT_ID, edr_observer=observer)
        now = datetime.now(timezone.utc)
        sandbox.observe_edr(
            chain, now - timedelta(seconds=5), now + timedelta(seconds=5), sink_triggered=True
        )
        self.assertEqual(len(observer.calls), 1)
        self.assertEqual(observer.calls[0], ("wazuh-agent-005", "172.21.0.5"))

    def test_falls_back_to_the_blast_radius_agent_without_monitoring_relation(self) -> None:
        graph, chain = _graph(monitored=False)
        observer = _RecordingObserver()
        sandbox = LiveHttpSandbox(graph, project_id=PROJECT_ID, edr_observer=observer)
        now = datetime.now(timezone.utc)
        sandbox.observe_edr(
            chain, now - timedelta(seconds=5), now + timedelta(seconds=5), sink_triggered=True
        )
        self.assertEqual(len(observer.calls), 1)
        self.assertEqual(observer.calls[0], ("wazuh-agent-004", "172.21.0.3"))

    def test_resolves_monitoring_agent_via_endpoint_on_chain_path(self) -> None:
        graph = SecurityGraph()
        endpoint = SecurityNode(
            node_id="ep:get:/image",
            node_type=NodeType.CODE_ENDPOINT,
            layer=ControlLayer.CODE,
            name="GET /image",
            project_id=PROJECT_ID,
        )
        sink = SecurityNode(
            node_id="sink:ssrf",
            node_type=NodeType.CODE_SINK,
            layer=ControlLayer.CODE,
            name="image_proxy",
            project_id=PROJECT_ID,
        )
        container = SecurityNode(
            node_id="ctr-app",
            node_type=NodeType.CONTAINER,
            layer=ControlLayer.HOST,
            name="app.lab.local",
            attributes={"ip": "172.21.0.5", "host": "app.lab.local"},
            project_id=PROJECT_ID,
        )
        workload_agent = SecurityNode(
            node_id="wazuh-agent-005",
            node_type=NodeType.EDR_AGENT,
            layer=ControlLayer.EDR,
            name="app.lab.local",
            attributes={"agent_id": "wazuh-agent-005", "host": "172.21.0.5"},
            project_id=PROJECT_ID,
        )
        unrelated_agent = SecurityNode(
            node_id="wazuh-agent-004",
            node_type=NodeType.EDR_AGENT,
            layer=ControlLayer.EDR,
            name="other.lab.local",
            attributes={"agent_id": "wazuh-agent-004", "host": "172.21.0.3"},
            project_id=PROJECT_ID,
        )
        for node in (endpoint, sink, container, workload_agent, unrelated_agent):
            graph.upsert_node(node)
        graph.upsert_edge(
            SecurityEdge(
                source_id="ep:get:/image",
                target_id="sink:ssrf",
                relation=RelationType.CALLS,
                project_id=PROJECT_ID,
            )
        )
        graph.upsert_edge(
            SecurityEdge(
                source_id="ep:get:/image",
                target_id="ctr-app",
                relation=RelationType.DEPLOYED_ON,
                project_id=PROJECT_ID,
            )
        )
        graph.upsert_edge(
            SecurityEdge(
                source_id="ctr-app",
                target_id="wazuh-agent-005",
                relation=RelationType.MONITORED_BY,
                project_id=PROJECT_ID,
            )
        )
        chain = AttackChain(
            chain_id=f"{PROJECT_ID}:sink:ssrf:path",
            target_node_id="sink:ssrf",
            anchor_node_id="sink:ssrf",
            path_node_ids=["ep:get:/image", "sink:ssrf"],
            gates=[],
            project_id=PROJECT_ID,
            blast_radius_node_ids=["wazuh-agent-004", "ctr-app", "wazuh-agent-005"],
        )
        observer = _RecordingObserver()
        sandbox = LiveHttpSandbox(graph, project_id=PROJECT_ID, edr_observer=observer)
        now = datetime.now(timezone.utc)
        sandbox.observe_edr(
            chain, now - timedelta(seconds=5), now + timedelta(seconds=5), sink_triggered=True
        )
        self.assertEqual(len(observer.calls), 1)
        self.assertEqual(observer.calls[0], ("wazuh-agent-005", "172.21.0.5"))


class EdrObserverWiringTests(unittest.TestCase):
    """The observer is wired from the EDR layer source declaration."""

    def test_observer_is_attached_from_the_edr_source_options(self) -> None:
        graph, chain = _graph(monitored=True)
        ws = _workspace(indexer_url="http://127.0.0.1:9")
        sandbox = build_workspace_sandbox(graph, ws)
        self.assertIsInstance(sandbox, LiveHttpSandbox)
        now = datetime.now(timezone.utc)
        evidence, observation = sandbox.observe_edr(
            chain, now - timedelta(seconds=5), now + timedelta(seconds=5), sink_triggered=True
        )
        # The observer answered (the endpoint is closed), so the sandbox must
        # report the query failure instead of staying silent.
        self.assertIsNotNone(observation)
        assert observation is not None
        self.assertTrue(bool(observation.query_error))
        self.assertIsNotNone(evidence)
        assert evidence is not None
        self.assertIn("edr_query_error", evidence.summary)

    def test_no_observer_without_an_edr_source_endpoint(self) -> None:
        graph, chain = _graph(monitored=True)
        ws = _workspace(indexer_url="")
        with mock.patch.dict("os.environ", {"WAZUH_INDEXER_URL": ""}):
            sandbox = build_workspace_sandbox(graph, ws)
        self.assertIsInstance(sandbox, LiveHttpSandbox)
        now = datetime.now(timezone.utc)
        evidence, observation = sandbox.observe_edr(
            chain, now - timedelta(seconds=5), now + timedelta(seconds=5), sink_triggered=True
        )
        self.assertIsNone(evidence)
        self.assertIsNone(observation)

    def test_multiple_edr_sources_select_source_with_indexer_url_and_parse_bool(self) -> None:
        graph, _ = _graph(monitored=True)
        ws = WorkspaceConfig(
            project_id="edr-multi-src",
            name="EDR Multi Source Lab",
            root_dir="",
            sources=[
                DataSourceConfig(
                    source_id="src-edr-offline",
                    layer=ControlLayer.EDR,
                    provider="wazuh",
                    options={},
                ),
                DataSourceConfig(
                    source_id="src-edr-indexer",
                    layer=ControlLayer.EDR,
                    provider="wazuh",
                    options={
                        "indexer_url": "https://127.0.0.1:9200",
                        "indexer_username": "indexer-ro",
                        "indexer_verify_tls": "false",
                    },
                ),
            ],
            verification=VerificationConfig(
                sandbox="live",
                probe_profile="",
                options={
                    "waf_base_url": "http://127.0.0.1:8080",
                    "target_base_url": "http://127.0.0.1:18080",
                },
            ),
        )
        sandbox = build_workspace_sandbox(graph, ws)
        self.assertIsInstance(sandbox, LiveHttpSandbox)
        assert isinstance(sandbox, LiveHttpSandbox)
        observer = sandbox._edr_observer
        self.assertIsNotNone(observer)
        self.assertEqual(getattr(observer, "base_url", None), "https://127.0.0.1:9200")
        self.assertEqual(getattr(observer, "username", None), "indexer-ro")
        self.assertFalse(getattr(observer, "verify_tls", True))


if __name__ == "__main__":
    unittest.main()
