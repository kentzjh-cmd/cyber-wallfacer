"""Targeted regression and invariant tests for Issue #32 Batch 2 hardening (B2-1..B2-5)."""

from __future__ import annotations

import importlib.util
import io
import json
import sys
import tempfile
import unittest
import urllib.error
from email.message import Message
from pathlib import Path
from typing import Any
from unittest.mock import patch

from wallfacer.agentcore import AgentGuardrailError, LLMClientError
from wallfacer.agentcore.llm import OpenAICompatibleClient
from wallfacer.collectors import BaseCollector, CollectorHealth
from wallfacer.collectors.edr import EdrCollector
from wallfacer.collectors.live.wazuh import WazuhSnapshotExporter, _enforcing_active_response
from wallfacer.deduction import (
    CodeAuditAgent,
    VerificationContextCompiler,
    WallbreakerDeductionEngine,
)
from wallfacer.deduction.policies import PASSING_BASELINE_STATUSES
from wallfacer.graph import (
    DeterministicEntityAligner,
    LLMEntityAligner,
    Neo4jGraphStore,
    SecurityGraph,
)
from wallfacer.legacy import AsyncCollaborationCoordinator
from wallfacer.models import (
    AttackChain,
    AttrLayer,
    ChainStatus,
    ConnectorMode,
    ControlGate,
    ControlLayer,
    DataSourceConfig,
    DeploymentBinding,
    EdgeOrigin,
    Evidence,
    ExecutionObservation,
    GateVerdict,
    KillChainStage,
    NodeType,
    ObservationOutcome,
    RelationType,
    SecurityEdge,
    SecurityNode,
    VerificationLevel,
    WorkspaceConfig,
)
from wallfacer.workspace import LocalWorkspaceManager


def _node(
    node_id: str,
    node_type: NodeType,
    layer: ControlLayer,
    name: str | None = None,
    *,
    project_id: str = "p",
    **attributes: Any,
) -> SecurityNode:
    return SecurityNode(
        node_id=node_id,
        node_type=node_type,
        layer=layer,
        name=name or node_id,
        attributes=dict(attributes),
        project_id=project_id,
    )


def _edge(
    source_id: str,
    target_id: str,
    relation: RelationType,
    *,
    project_id: str = "p",
    origin: EdgeOrigin = EdgeOrigin.DETERMINISTIC,
    confidence: float = 1.0,
) -> SecurityEdge:
    return SecurityEdge(
        source_id=source_id,
        target_id=target_id,
        relation=relation,
        origin=origin,
        confidence=confidence,
        project_id=project_id,
    )


class Batch2DeductionPolicyTests(unittest.TestCase):
    """B2-1: Off-path WAF PROTECTED_BY, P2 baseline allowlist, and shared EDR posture."""

    def test_offpath_protected_by_waf_with_on_mode_and_code_exec_matches(self) -> None:
        graph = SecurityGraph()
        for n in (
            _node("net", NodeType.NETWORK_ENTRY, ControlLayer.CLOUD, public_exposed=True, cidr="0.0.0.0/0"),
            _node("ing", NodeType.INGRESS_ROUTE, ControlLayer.CLOUD, path_prefix="/api"),
            _node("waf", NodeType.WAF_POLICY, ControlLayer.WAF, mode="on"),
            _node(
                "rule-rce",
                NodeType.WAF_RULE,
                ControlLayer.WAF,
                rule_id="932100",
                tags=["attack-rce"],
                msg="Remote Code Execution Blocked",
            ),
            _node("ep", NodeType.CODE_ENDPOINT, ControlLayer.CODE, "POST /api/eval", path="/api/eval"),
            _node("sink", NodeType.CODE_SINK, ControlLayer.CODE, "eval", vuln_type="code_exec"),
            _node("ctr", NodeType.CONTAINER, ControlLayer.HOST, "app"),
            _node("cj", NodeType.CROWN_JEWEL, ControlLayer.CLOUD, "db"),
        ):
            graph.upsert_node(n)

        for e in (
            _edge("net", "ing", RelationType.ALLOWS_TRAFFIC),
            _edge("ing", "ep", RelationType.EXPOSES),
            _edge("waf", "ing", RelationType.PROTECTED_BY),
            _edge("waf", "rule-rce", RelationType.HAS_RULE),
            _edge("ep", "sink", RelationType.CALLS),
            _edge("sink", "ctr", RelationType.DEPLOYED_ON),
            _edge("ctr", "cj", RelationType.CAN_ACCESS),
        ):
            graph.upsert_edge(e)

        chains = WallbreakerDeductionEngine().deduce_chains(graph, "sink", project_id="p")
        # Both backward roots ([net, ing, ep, sink] without waf on-path, and [waf, ing, ep, sink])
        # must resolve the attached WAF policy instead of marking [net, ing, ep, sink] BYPASSED.
        net_chain = next(c for c in chains if "net" in c.path_node_ids)
        self.assertNotIn("waf", net_chain.path_node_ids)
        waf_gate = next(g for g in net_chain.gates if g.gate_id == "gate-p3-waf")
        self.assertEqual(waf_gate.verdict, GateVerdict.PARTIAL)
        self.assertEqual(waf_gate.node_id, "waf")
        self.assertEqual(net_chain.status, ChainStatus.NEEDS_SANDBOX_CHECK)

        ctx = VerificationContextCompiler().compile(graph, net_chain, project_id="p")
        self.assertEqual(ctx.waf.effective_mode, "block")
        self.assertEqual(ctx.waf.matching_rule_ids, ("932100",))

    def test_p2_baseline_requires_explicit_passing_allowlist(self) -> None:
        self.assertIn("passed", PASSING_BASELINE_STATUSES)
        for bad_status in ("unknown", "non_compliant", "error", ""):
            graph = SecurityGraph()
            for n in (
                _node("ep", NodeType.CODE_ENDPOINT, ControlLayer.CODE, "/x", path="/x"),
                _node("sink", NodeType.CODE_SINK, ControlLayer.CODE, "cmd", vuln_type="CMD_INJECTION"),
                _node("host", NodeType.HOST, ControlLayer.HOST, "h1", egress_open=True, readonly_rootfs=False),
                _node("base", NodeType.BASELINE_CONTROL, ControlLayer.HOST, "cis-1", status=bad_status),
                _node("cj", NodeType.CROWN_JEWEL, ControlLayer.CLOUD, "db"),
            ):
                graph.upsert_node(n)
            for e in (
                _edge("ep", "sink", RelationType.CALLS),
                _edge("sink", "host", RelationType.DEPLOYED_ON),
                _edge("host", "base", RelationType.HAS_BASELINE),
                _edge("host", "cj", RelationType.CAN_ACCESS),
            ):
                graph.upsert_edge(e)

            chains = WallbreakerDeductionEngine().deduce_chains(graph, "sink", project_id="p")
            priv_gate = next(g for g in chains[0].gates if g.gate_id == "gate-p2-priv-esc")
            self.assertEqual(
                priv_gate.verdict,
                GateVerdict.BYPASSED,
                msg=f"status={bad_status!r} must not harden P2 gate",
            )

        graph_ok = SecurityGraph()
        for n in (
            _node("ep", NodeType.CODE_ENDPOINT, ControlLayer.CODE, "/x", path="/x"),
            _node("sink", NodeType.CODE_SINK, ControlLayer.CODE, "cmd", vuln_type="CMD_INJECTION"),
            _node("host", NodeType.HOST, ControlLayer.HOST, "h1"),
            _node("base", NodeType.BASELINE_CONTROL, ControlLayer.HOST, "cis-1", status="Compliant"),
            _node("cj", NodeType.CROWN_JEWEL, ControlLayer.CLOUD, "db"),
        ):
            graph_ok.upsert_node(n)
        for e in (
            _edge("ep", "sink", RelationType.CALLS),
            _edge("sink", "host", RelationType.DEPLOYED_ON),
            _edge("host", "base", RelationType.HAS_BASELINE),
            _edge("host", "cj", RelationType.CAN_ACCESS),
        ):
            graph_ok.upsert_edge(e)
        chains_ok = WallbreakerDeductionEngine().deduce_chains(graph_ok, "sink", project_id="p")
        priv_ok = next(g for g in chains_ok[0].gates if g.gate_id == "gate-p2-priv-esc")
        self.assertEqual(priv_ok.verdict, GateVerdict.BLOCKED)

    def test_shared_edr_posture_consistency_and_confidence_filter(self) -> None:
        # Case 1: agent attribute overrides shared block policy when active_response_enforcing=False
        # Case 2: low-confidence DETECTED_BY edge is ignored by engine & code_audit
        for scenario in ("non_enforcing_agent", "low_confidence_edge"):
            graph = SecurityGraph()
            ep = _node("ep", NodeType.CODE_ENDPOINT, ControlLayer.CODE, "/orders", path="/orders")
            sink = _node("sink", NodeType.CODE_SINK, ControlLayer.CODE, "cmd", vuln_type="CMD_INJECTION")
            host = _node("host", NodeType.HOST, ControlLayer.HOST, "h1")
            agent_attrs: dict[str, Any] = {"agent_status": "online"}
            edge_conf = 1.0
            if scenario == "non_enforcing_agent":
                agent_attrs["active_response_enforcing"] = False
                agent_attrs["policy_mode"] = "detect_only"
            else:
                edge_conf = 0.4

            agent = _node("edr-agent", NodeType.EDR_AGENT, ControlLayer.EDR, "wz-1", **agent_attrs)
            pol = _node("edr-pol", NodeType.EDR_POLICY, ControlLayer.EDR, "pol", policy_mode="block")
            for n in (ep, sink, host, agent, pol):
                graph.upsert_node(n)
            for e in (
                _edge("ep", "sink", RelationType.CALLS),
                _edge("ep", "host", RelationType.DEPLOYED_ON),
                _edge("sink", "host", RelationType.DEPLOYED_ON),
                _edge("host", "edr-agent", RelationType.MONITORED_BY),
                _edge("edr-agent", "edr-pol", RelationType.DETECTED_BY, confidence=edge_conf),
            ):
                graph.upsert_edge(e)

            chains = WallbreakerDeductionEngine().deduce_chains(graph, "sink", project_id="p")
            edr_gate = next(g for g in chains[0].gates if g.gate_id == "gate-p1-edr")
            self.assertEqual(edr_gate.verdict, GateVerdict.BYPASSED, msg=scenario)

            ep_ctx = CodeAuditAgent._build_endpoint_context(graph, "p", ep)
            self.assertTrue(ep_ctx["edr_silent"], msg=scenario)

            ctx = VerificationContextCompiler().compile(graph, chains[0], project_id="p")
            self.assertNotEqual(ctx.edr.enforcement_mode, "block", msg=scenario)


class Batch2CollaborationAndLLMClientTests(unittest.TestCase):
    """B2-2: Async race/out-of-order guards, OpenAICompatibleClient resilience, future cleanup."""

    def test_active_reaction_tasks_does_not_finalize_newer_round_early(self) -> None:
        graph = SecurityGraph()
        chain = AttackChain(
            chain_id="c-race",
            target_node_id="sink-1",
            anchor_node_id="sink-1",
            path_node_ids=["ep-1", "sink-1"],
            gates=[
                ControlGate(
                    gate_id="gate-p3-waf",
                    layer=ControlLayer.WAF,
                    stage=KillChainStage.WAF_BYPASS,
                    description="pending",
                    verdict=GateVerdict.UNKNOWN,
                )
            ],
            project_id="p",
        )
        graph.save_chain(chain)
        session = AsyncCollaborationCoordinator(store=graph, project_id="p")._create_session()
        session.blackboard.register_chain(chain)

        t1 = session.blackboard.enqueue_task("c-race", "gate-p3-waf")
        t2 = session.blackboard.enqueue_task("c-race", "gate-p3-waf")
        obs1 = ExecutionObservation(
            task_id=t1.task_id,
            chain_id="c-race",
            gate_id="gate-p3-waf",
            outcome=ObservationOutcome.BLOCKED,
            evidences=(Evidence("sb", "r1", "blocked r1"),),
            round_index=1,
        )
        obs2 = ExecutionObservation(
            task_id=t2.task_id,
            chain_id="c-race",
            gate_id="gate-p3-waf",
            outcome=ObservationOutcome.BLOCKED,
            evidences=(Evidence("sb", "r2", "blocked r2"),),
            round_index=2,
        )
        session.blackboard.record_observation(obs1)
        session.blackboard.record_observation(obs2)

        # Round 1 reaction was dispatched for t1, while t2 subsequently completed BLOCKED
        session.active_reaction_tasks[("c-race", "gate-p3-waf")] = t1.task_id
        session.deferred_blocked_obs[("c-race", "gate-p3-waf")] = (obs2, 0)
        session.pending_observations.append(obs2)

        session.reconcile_reacted_deferred_blocks()
        self.assertIn(("c-race", "gate-p3-waf"), session.deferred_blocked_obs)
        cur = session.blackboard.get_chain("c-race")
        assert cur is not None
        self.assertEqual(cur.gates[0].verdict, GateVerdict.UNKNOWN)

    def test_blocked_and_inconclusive_never_clobber_sandbox_confirmed_bypass(self) -> None:
        graph = SecurityGraph()
        chain = AttackChain(
            chain_id="c-oo",
            target_node_id="sink-1",
            anchor_node_id="sink-1",
            path_node_ids=["ep-1", "sink-1"],
            gates=[
                ControlGate(
                    gate_id="gate-p3-waf",
                    layer=ControlLayer.WAF,
                    stage=KillChainStage.WAF_BYPASS,
                    description="confirmed bypass",
                    verdict=GateVerdict.BYPASSED,
                    verification_level=VerificationLevel.SANDBOX_CONFIRMED,
                    evidences=[Evidence("sb", "app:/x", "sink triggered")],
                )
            ],
            project_id="p",
        )
        graph.save_chain(chain)
        session = AsyncCollaborationCoordinator(store=graph, project_id="p")._create_session()
        session.blackboard.register_chain(chain)

        obs_block = ExecutionObservation(
            task_id="t-old",
            chain_id="c-oo",
            gate_id="gate-p3-waf",
            outcome=ObservationOutcome.BLOCKED,
            evidences=(Evidence("sb", "waf", "403"),),
            round_index=1,
        )
        obs_inc = ExecutionObservation(
            task_id="t-inc",
            chain_id="c-oo",
            gate_id="gate-p3-waf",
            outcome=ObservationOutcome.INCONCLUSIVE,
            evidences=(Evidence("sb", "waf", "timeout"),),
            round_index=2,
        )
        session.blackboard.record_observation(obs_block)
        session.blackboard.record_observation(obs_inc)

        session.finalize_blocked_observation(obs_block)
        session.finalize_inconclusive_observation(obs_inc)

        cur = session.blackboard.get_chain("c-oo")
        assert cur is not None
        self.assertEqual(cur.gates[0].verdict, GateVerdict.BYPASSED)
        self.assertEqual(cur.gates[0].verification_level, VerificationLevel.SANDBOX_CONFIRMED)

    def test_openai_client_retries_caps_body_and_wraps_redacted_errors(self) -> None:
        class _FakeResp:
            def __init__(self, body: bytes) -> None:
                self._buf = io.BytesIO(body)

            def read(self, size: int = -1) -> bytes:
                return self._buf.read(size)

            def __enter__(self) -> _FakeResp:
                return self

            def __exit__(self, *args: object) -> None:
                return None

        # 1. Transient 503 then 200 success
        client = OpenAICompatibleClient(
            base_url="http://127.0.0.1:8000",
            model="m",
            max_retries=2,
            retry_backoff_seconds=0.0,
        )
        good_payload = json.dumps(
            {
                "choices": [{"message": {"content": "ok", "tool_calls": []}}],
                "usage": {"prompt_tokens": 1, "completion_tokens": 2},
            }
        ).encode("utf-8")
        err_503 = urllib.error.HTTPError(
            "http://127.0.0.1:8000/v1/chat/completions",
            503,
            "Service Unavailable",
            Message(),
            io.BytesIO(b"busy"),
        )
        with patch(
            "urllib.request.urlopen",
            side_effect=[err_503, _FakeResp(good_payload)],
        ) as mock_open:
            out = client.complete([{"role": "user", "content": "hi"}])
        self.assertEqual(out["content"], "ok")
        self.assertEqual(mock_open.call_count, 2)

        # 2. Oversized body -> LLMClientError (subclass of AgentGuardrailError)
        small_cap_client = OpenAICompatibleClient(
            base_url="http://127.0.0.1:8000",
            model="m",
            max_response_bytes=16,
            max_retries=1,
            retry_backoff_seconds=0.0,
        )
        with patch("urllib.request.urlopen", return_value=_FakeResp(b"x" * 100)):
            with self.assertRaises(LLMClientError) as exc_ctx:
                small_cap_client.complete([{"role": "user", "content": "hi"}])
        self.assertIsInstance(exc_ctx.exception, AgentGuardrailError)

        # 3. Non-retryable 400 HTTP error wraps & redacts secret tokens
        err_400 = urllib.error.HTTPError(
            "http://127.0.0.1:8000/v1/chat/completions",
            400,
            "Bad Request",
            Message(),
            io.BytesIO(b'{"error": "invalid api_key=stub-secret-aaa"}'),
        )
        with patch("urllib.request.urlopen", side_effect=err_400):
            with self.assertRaises(LLMClientError) as exc_ctx_400:
                client.complete([{"role": "user", "content": "hi"}])
        self.assertNotIn("stub-secret-aaa", str(exc_ctx_400.exception))
        self.assertIn("[REDACTED_SECRET]", str(exc_ctx_400.exception))

        # 4. Invalid JSON -> LLMClientError
        with patch("urllib.request.urlopen", return_value=_FakeResp(b"{not-json")):
            with self.assertRaises(LLMClientError):
                client.complete([{"role": "user", "content": "hi"}])

    def test_coordinator_catches_and_redacts_verifier_exception_without_leaking_futures(self) -> None:
        graph = SecurityGraph()
        chain = AttackChain(
            chain_id="c-boom",
            target_node_id="sink-1",
            anchor_node_id="sink-1",
            path_node_ids=["ep-1", "sink-1"],
            gates=[
                ControlGate(
                    gate_id="gate-p3-waf",
                    layer=ControlLayer.WAF,
                    stage=KillChainStage.WAF_BYPASS,
                    description="partial",
                    verdict=GateVerdict.PARTIAL,
                    evidences=[Evidence("waf", "w1", "candidate")],
                )
            ],
            status=ChainStatus.NEEDS_SANDBOX_CHECK,
            project_id="p",
        )
        with patch(
            "wallfacer.legacy.collaboration.VerificationExecutorAgent.execute_task",
            side_effect=RuntimeError("boom access_token=stub-token-aaa"),
        ):
            report = AsyncCollaborationCoordinator(
                store=graph,
                project_id="p",
            ).run_sync(initial_chains=[chain])
        self.assertEqual(len(report.errors), 1)
        self.assertIn("[REDACTED_SECRET]", report.errors[0])
        self.assertNotIn("stub-token-aaa", report.errors[0])


class Batch2GraphAndSyncTests(unittest.TestCase):
    """B2-3: attr_owners init + MANUAL override, Neo4j scoped_id isolation, two-pass sync."""

    def test_first_insert_attr_owners_and_manual_override_precedence(self) -> None:
        graph = SecurityGraph()
        graph.upsert_node(
            SecurityNode(
                node_id="sink-1",
                node_type=NodeType.CODE_SINK,
                layer=ControlLayer.CODE,
                name="cursor.execute",
                attributes={"vuln_type": "SQLi", "message": "semgrep msg"},
                project_id="p",
            )
        )
        first = graph.get_node("sink-1", project_id="p")
        assert first is not None
        self.assertEqual(
            first.attr_owners,
            {"vuln_type": "deterministic", "message": "deterministic"},
        )

        # Agent write cannot overwrite existing deterministic attributes, may add agent fields
        graph.upsert_node(
            SecurityNode(
                node_id="sink-1",
                node_type=NodeType.CODE_SINK,
                layer=ControlLayer.CODE,
                name="cursor.execute",
                attributes={"vuln_type": "XSS", "review_status": "confirmed"},
                attr_owners={"vuln_type": AttrLayer.AGENT.value, "review_status": AttrLayer.AGENT.value},
                project_id="p",
            )
        )
        after_agent = graph.get_node("sink-1", project_id="p")
        assert after_agent is not None
        self.assertEqual(after_agent.attributes["vuln_type"], "SQLi")
        self.assertEqual(after_agent.attributes["review_status"], "confirmed")

        # Manual override CAN replace agent-owned attribute and retains manual ownership
        graph.upsert_node(
            SecurityNode(
                node_id="sink-1",
                node_type=NodeType.CODE_SINK,
                layer=ControlLayer.CODE,
                name="cursor.execute",
                attributes={"review_status": "false_positive"},
                attr_owners={"review_status": AttrLayer.MANUAL.value},
                project_id="p",
            )
        )
        after_manual = graph.get_node("sink-1", project_id="p")
        assert after_manual is not None
        self.assertEqual(after_manual.attributes["review_status"], "false_positive")
        self.assertEqual(after_manual.attr_owners["review_status"], "manual")

        # Subsequent agent write cannot revert manual verdict
        graph.upsert_node(
            SecurityNode(
                node_id="sink-1",
                node_type=NodeType.CODE_SINK,
                layer=ControlLayer.CODE,
                name="cursor.execute",
                attributes={"review_status": "confirmed"},
                attr_owners={"review_status": AttrLayer.AGENT.value},
                project_id="p",
            )
        )
        final = graph.get_node("sink-1", project_id="p")
        assert final is not None
        self.assertEqual(final.attributes["review_status"], "false_positive")

    def test_neo4j_scoped_id_prevents_colon_tenant_collision_and_uses_execute_write(self) -> None:
        write_calls = 0
        stored_nodes: dict[str, dict[str, Any]] = {}

        class _FakeResult:
            def __init__(self, rows: list[dict[str, Any]]) -> None:
                self._rows = rows

            def data(self) -> list[dict[str, Any]]:
                return list(self._rows)

        class _CountingSession:
            def __enter__(self) -> _CountingSession:
                return self

            def __exit__(self, *args: Any) -> None:
                return None

            def execute_write(self, fn: Any) -> Any:
                nonlocal write_calls
                write_calls += 1
                return fn(self)

            def run(self, query: str, parameters: dict[str, Any] | None = None) -> _FakeResult:
                params = dict(parameters or {})
                if "UNWIND $scoped_ids AS sid MATCH (n:SecurityNode {scoped_id: sid})" in query:
                    rows = []
                    for sid in params["scoped_ids"]:
                        row = stored_nodes.get(sid)
                        if row is not None:
                            rows.append(
                                {
                                    "scoped_id": sid,
                                    "attributes_json": row["attributes_json"],
                                    "attr_owners_json": row["attr_owners_json"],
                                    "evidence_json": row["evidence_json"],
                                }
                            )
                    return _FakeResult(rows)
                if "MERGE (n:SecurityNode {scoped_id: $scoped_id})" in query:
                    stored_nodes[params["scoped_id"]] = dict(params)
                    return _FakeResult([])
                if "MATCH (n:SecurityNode {project_id: $project_id, node_id: $node_id})" in query:
                    matches = [
                        row
                        for row in stored_nodes.values()
                        if row["project_id"] == params["project_id"]
                        and row["node_id"] == params["node_id"]
                    ]
                    return _FakeResult(matches)
                return _FakeResult([])

        class _Driver:
            def session(self, database: str = "neo4j") -> _CountingSession:
                return _CountingSession()

        store = Neo4jGraphStore(_Driver())
        store.upsert_node(
            SecurityNode("c", NodeType.CODE_SINK, ControlLayer.CODE, "sink-ab", project_id="a:b", attributes={"k": 1})
        )
        store.upsert_node(
            SecurityNode("b:c", NodeType.CODE_SINK, ControlLayer.CODE, "sink-a", project_id="a", attributes={"k": 2})
        )
        self.assertEqual(write_calls, 2)
        self.assertEqual(len(stored_nodes), 2)
        n1 = store.get_node("c", project_id="a:b")
        n2 = store.get_node("b:c", project_id="a")
        assert n1 is not None and n2 is not None
        self.assertEqual(n1.name, "sink-ab")
        self.assertEqual(n2.name, "sink-a")

    def test_sync_sources_two_pass_upserts_nodes_before_cross_source_edges(self) -> None:
        class _StrictEndpointStore(SecurityGraph):
            def upsert_edge(self, edge: SecurityEdge) -> None:
                if (
                    self.get_node(edge.source_id, project_id=edge.project_id) is None
                    or self.get_node(edge.target_id, project_id=edge.project_id) is None
                ):
                    return
                super().upsert_edge(edge)

            def upsert_edges_batch(self, edges: list[SecurityEdge]) -> int:  # type: ignore[override]
                kept = 0
                for edge in edges:
                    if (
                        self.get_node(edge.source_id, project_id=edge.project_id) is not None
                        and self.get_node(edge.target_id, project_id=edge.project_id) is not None
                    ):
                        super().upsert_edge(edge)
                        kept += 1
                return kept

        class _StaticCollector(BaseCollector):
            def __init__(
                self,
                layer: ControlLayer,
                nodes: list[SecurityNode],
                edges: list[SecurityEdge],
            ) -> None:
                self.layer = layer
                self._nodes = nodes
                self._edges = edges

            def health_check(self, config: DataSourceConfig) -> CollectorHealth:
                return CollectorHealth(source_id=config.source_id, ok=True, message="ok", mode=config.mode)

            def collect(
                self,
                config: DataSourceConfig,
                project_id: str = "default",
            ) -> tuple[list[SecurityNode], list[SecurityEdge]]:
                return list(self._nodes), list(self._edges)

        with tempfile.TemporaryDirectory() as tmp:
            mgr = LocalWorkspaceManager(
                collectors={
                    ControlLayer.CODE: _StaticCollector(
                        ControlLayer.CODE,
                        [_node("ep-1", NodeType.CODE_ENDPOINT, ControlLayer.CODE, project_id="two-pass")],
                        # Cross-source edge targeting node produced by src-2
                        [_edge("ep-1", "ctr-2", RelationType.DEPLOYED_ON, project_id="two-pass")],
                    ),
                    ControlLayer.CLOUD: _StaticCollector(
                        ControlLayer.CLOUD,
                        [_node("ctr-2", NodeType.CONTAINER, ControlLayer.CLOUD, project_id="two-pass")],
                        [],
                    ),
                }
            )
            ws = WorkspaceConfig(
                project_id="two-pass",
                name="Two Pass",
                root_dir=tmp,
                sources=[
                    DataSourceConfig(
                        source_id="src-1",
                        layer=ControlLayer.CODE,
                        provider="prov-1",
                        mode=ConnectorMode.OFFLINE_SNAPSHOT,
                        location=tmp,
                    ),
                    DataSourceConfig(
                        source_id="src-2",
                        layer=ControlLayer.CLOUD,
                        provider="prov-2",
                        mode=ConnectorMode.OFFLINE_SNAPSHOT,
                        location=tmp,
                    ),
                ],
            )

            strict_store = _StrictEndpointStore()
            mgr.sync_sources(ws, store=strict_store, persist=False)
            edges = strict_store.outgoing("ep-1", project_id="two-pass")
            self.assertEqual(len(edges), 1)
            self.assertEqual(edges[0].target_id, "ctr-2")


class Batch2WazuhAndAlignerTests(unittest.TestCase):
    """B2-4: Wazuh conservative group policy & commands, EdrCollector, scope & LLM aligner guards."""

    def test_wazuh_mixed_group_and_enforcing_command_filter(self) -> None:
        self.assertFalse(
            _enforcing_active_response({"active-response": {"disabled": "no", "command": "restart-wazuh"}})
        )
        self.assertTrue(
            _enforcing_active_response({"active-response": {"disabled": "no", "command": "firewall-drop"}})
        )
        self.assertTrue(
            _enforcing_active_response(
                {
                    "active-response": [
                        {"disabled": "yes", "command": "firewall-drop"},
                        {"disabled": "no", "command": "iptables-block"},
                    ]
                }
            )
        )

        class _MixedClient:
            def list_agents(self, limit: int = 500) -> list[dict[str, Any]]:
                return [
                    {"id": "001", "name": "host-a", "ip": "10.0.0.1", "status": "active", "group": ["web"]},
                    {"id": "002", "name": "host-b", "ip": "10.0.0.2", "status": "active", "group": ["web"]},
                ]

            def enabled_rules(self, limit: int = 500) -> list[str]:
                return ["5710"]

            def agent_config_bundle(self, agent_id: str) -> dict[str, Any]:
                if agent_id == "001":
                    return {"active-response": {"disabled": "no", "command": "firewall-drop"}}
                return {"active-response": {"disabled": "no", "command": "restart-wazuh"}}

        with tempfile.TemporaryDirectory() as tmp:
            written = WazuhSnapshotExporter(client=_MixedClient(), out_dir=Path(tmp)).export()  # type: ignore[arg-type]
            nodes, edges = EdrCollector().collect(
                DataSourceConfig(
                    source_id="wz",
                    layer=ControlLayer.EDR,
                    provider="wazuh",
                    mode=ConnectorMode.ONLINE_READONLY,
                    location=str(written[0]),
                ),
                project_id="p",
            )
        policies = {n.node_id: n for n in nodes if n.node_type == NodeType.EDR_POLICY}
        agents = {n.node_id: n for n in nodes if n.node_type == NodeType.EDR_AGENT}
        self.assertEqual(policies["edr-wazuh-web"].attributes["policy_mode"], "block")
        self.assertEqual(policies["edr-wazuh-web:detect_only"].attributes["policy_mode"], "detect_only")
        self.assertEqual(agents["wazuh-agent-001"].attributes["policy_mode"], "block")
        self.assertEqual(agents["wazuh-agent-002"].attributes["policy_mode"], "detect_only")

        edge_map = {e.source_id: e.target_id for e in edges}
        self.assertEqual(edge_map["wazuh-agent-001"], "edr-wazuh-web")
        self.assertEqual(edge_map["wazuh-agent-002"], "edr-wazuh-web:detect_only")

    def test_deployment_binding_enforces_network_scope_across_all_targets(self) -> None:
        graph = SecurityGraph()
        for n in (
            _node("ep-staging", NodeType.CODE_ENDPOINT, ControlLayer.CODE, path="/orders", service="orders", network_scope="staging"),
            _node("ctr-prod", NodeType.CONTAINER, ControlLayer.HOST, service="orders", network_scope="prod"),
            _node("ctr-staging", NodeType.CONTAINER, ControlLayer.HOST, service="orders", network_scope="staging"),
            _node("host-prod", NodeType.HOST, ControlLayer.HOST, "h-prod", network_scope="prod"),
            _node("ing-prod", NodeType.INGRESS_ROUTE, ControlLayer.CLOUD, network_scope="prod"),
            _node("iam-staging", NodeType.IAM_ROLE, ControlLayer.CLOUD, network_scope="staging"),
        ):
            graph.upsert_node(n)

        binding = DeploymentBinding(
            binding_id="b-prod",
            service="orders",
            container_ids=("ctr-prod", "ctr-staging"),
            host_ids=("host-prod",),
            ingress_ids=("ing-prod",),
            iam_role_id="iam-staging",
            network_scope="prod",
        )
        edges = DeterministicEntityAligner().align(graph, project_id="p", bindings=(binding,))
        sigs = {(e.source_id, e.relation, e.target_id) for e in edges}
        self.assertIn(("ctr-prod", RelationType.DEPLOYED_ON, "host-prod"), sigs)
        self.assertNotIn(("ctr-staging", RelationType.DEPLOYED_ON, "host-prod"), sigs)
        self.assertNotIn(("ing-prod", RelationType.EXPOSES, "ep-staging"), sigs)
        self.assertNotIn(("ctr-prod", RelationType.ASSUMES_ROLE, "iam-staging"), sigs)

    def test_llm_aligner_guards_malformed_edges_scope_unaligned_and_authoritative_edges(self) -> None:
        class _FakeLLM:
            def __init__(self, payload: Any) -> None:
                self._payload = payload

            def complete(self, messages: list[dict[str, Any]], tools: list[dict[str, Any]] | None = None) -> dict[str, Any]:
                return {"content": json.dumps(self._payload)}

        graph = SecurityGraph()
        for n in (
            _node("ep-aligned", NodeType.CODE_ENDPOINT, ControlLayer.CODE, network_scope="prod"),
            _node("ctr-aligned", NodeType.CONTAINER, ControlLayer.HOST, network_scope="prod"),
            _node("ep-unaligned", NodeType.CODE_ENDPOINT, ControlLayer.CODE, network_scope="staging"),
            _node("host-prod", NodeType.HOST, ControlLayer.HOST, network_scope="prod"),
        ):
            graph.upsert_node(n)
        # Authoritative edge keeps ep-aligned and ctr-aligned aligned
        graph.upsert_edge(
            _edge("ep-aligned", "ctr-aligned", RelationType.DEPLOYED_ON, origin=EdgeOrigin.DETERMINISTIC, confidence=1.0)
        )

        # Non-list edges returns cleanly
        bad_out = LLMEntityAligner(_FakeLLM({"edges": "not-a-list"})).align(graph, project_id="p")  # type: ignore[arg-type]
        self.assertEqual(bad_out, [])

        # Mixed invalid edges:
        # 1) ep-aligned -> ctr-aligned: neither endpoint unaligned AND authoritative edge exists
        # 2) ep-unaligned -> host-prod: network_scope conflict (staging vs prod)
        # 3) ep-unaligned -> ctr-aligned: staging vs prod conflict
        # Also test valid: add host-staging and link ep-unaligned -> host-staging
        graph.upsert_node(_node("host-staging", NodeType.HOST, ControlLayer.HOST, network_scope="staging"))
        created = LLMEntityAligner(
            _FakeLLM(
                {
                    "edges": [
                        {
                            "source_id": "ep-aligned",
                            "target_id": "ctr-aligned",
                            "relation": "DEPLOYED_ON",
                            "confidence": 0.5,
                            "reason": "attempt overwrite deterministic",
                        },
                        {
                            "source_id": "ep-unaligned",
                            "target_id": "host-prod",
                            "relation": "DEPLOYED_ON",
                            "confidence": 0.9,
                            "reason": "cross scope",
                        },
                        {
                            "source_id": "ep-unaligned",
                            "target_id": "host-staging",
                            "relation": "DEPLOYED_ON",
                            "confidence": 0.85,
                            "reason": "same scope unaligned",
                        },
                    ]
                }
            )
        ).align(graph, project_id="p")

        self.assertEqual(len(created), 1)
        self.assertEqual((created[0].source_id, created[0].target_id), ("ep-unaligned", "host-staging"))
        det_edges = [e for e in graph.outgoing("ep-aligned", project_id="p") if e.target_id == "ctr-aligned"]
        self.assertEqual(det_edges[0].origin, EdgeOrigin.DETERMINISTIC)
        self.assertEqual(det_edges[0].confidence, 1.0)


class Batch2Phase0EvalTests(unittest.TestCase):
    """B2-5: eval_phase0 default baseline on --fail-on-regression & idempotent check."""

    @staticmethod
    def _load_eval_phase0() -> Any:
        script_path = Path(__file__).resolve().parent.parent / "scripts" / "eval_phase0.py"
        spec = importlib.util.spec_from_file_location("wallfacer_eval_phase0", script_path)
        assert spec is not None and spec.loader is not None
        module = importlib.util.module_from_spec(spec)
        sys.modules["wallfacer_eval_phase0"] = module
        spec.loader.exec_module(module)
        return module

    def test_compare_to_baseline_flags_non_idempotent_regression(self) -> None:
        mod = self._load_eval_phase0()
        baseline = {
            "idempotent": True,
            "runtime": {"linked_sink_count": 1, "calls_edge_count": 1, "vocabulary_coverage": 1.0},
            "metrics": {"overall": {"precision": 0.5, "recall": 0.5, "f1": 0.5}, "per_type": {}},
        }
        report = {
            "idempotent": False,
            "runtime": {
                "unparsed_file_count": 0,
                "linked_sink_count": 1,
                "calls_edge_count": 1,
                "vocabulary_coverage": 1.0,
            },
            "metrics": {"overall": {"precision": 0.5, "recall": 0.5, "f1": 0.5}, "per_type": {}},
        }
        regressions = mod.compare_to_baseline(report, baseline)
        self.assertTrue(any("idempotent" in item for item in regressions), regressions)

    def test_fail_on_regression_defaults_to_default_baseline(self) -> None:
        mod = self._load_eval_phase0()
        fake_report = {
            "idempotent": True,
            "runtime": {
                "elapsed_sec": 0.1,
                "sink_node_count": 0,
                "linked_sink_count": 0,
                "calls_edge_count": 0,
                "endpoint_node_count": 0,
                "node_count": 0,
                "unparsed_file_count": 0,
                "vocabulary_coverage": 1.0,
                "vuln_type_distribution": {},
            },
            "metrics": {
                "in_scope_cases": 1,
                "out_of_scope_files": 0,
                "out_of_scope_detections": 0,
                "per_type": {},
                "overall": {
                    "precision": 0.0,
                    "recall": 0.0,
                    "f1": 0.0,
                    "true_positives": 0,
                    "false_positives": 0,
                    "false_negatives": 1,
                },
            },
        }
        stderr_buf = io.StringIO()
        stdout_buf = io.StringIO()
        with (
            patch.object(mod, "build_report", return_value=fake_report),
            patch("sys.stderr", stderr_buf),
            patch("sys.stdout", stdout_buf),
        ):
            exit_code = mod.main(["--fail-on-regression"])
        self.assertEqual(exit_code, 1)
        self.assertIn("Phase 0 regression detected", stderr_buf.getvalue())


if __name__ == "__main__":
    unittest.main()
