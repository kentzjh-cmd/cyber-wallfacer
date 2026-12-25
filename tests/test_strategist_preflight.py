"""Tests for S3-3 (Strategist VerificationContext injection) and S3-4 (Pre-flight validation)."""

from __future__ import annotations

import json
import unittest
from typing import Any

from wallfacer.agentcore import ScriptedLLMClient
from wallfacer.cli.render import _serialize_collaboration_report
from wallfacer.graph import SecurityGraph
from wallfacer.legacy import (
    AsyncCollaborationCoordinator,
    CollaborationBlackboard,
    ThreatStrategistAgent,
    build_strategist_tools,
)
from wallfacer.models import (
    AttackChain,
    ChainStatus,
    CollaborationBudget,
    ControlGate,
    ControlLayer,
    EdgeOrigin,
    Evidence,
    ExecutionObservation,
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
    VerificationTask,
)


def _node(
    node_id: str,
    node_type: NodeType,
    layer: ControlLayer,
    name: str,
    *,
    attributes: dict[str, Any] | None = None,
    project_id: str = "p",
) -> SecurityNode:
    return SecurityNode(
        node_id=node_id,
        node_type=node_type,
        layer=layer,
        name=name,
        attributes=attributes or {},
        project_id=project_id,
    )


def _edge(
    source_id: str,
    target_id: str,
    relation: RelationType | str,
    *,
    project_id: str = "p",
) -> SecurityEdge:
    return SecurityEdge(
        source_id=source_id,
        target_id=target_id,
        relation=relation,
        origin=EdgeOrigin.DETERMINISTIC,
        confidence=1.0,
        project_id=project_id,
    )


class _RecordingLLMClient:
    """Mock LLMClient capturing every prompt sent by ThreatStrategistAgent."""

    def __init__(self, responses: list[dict[str, Any]]) -> None:
        self._inner = ScriptedLLMClient(responses)
        self.calls: list[list[dict[str, Any]]] = []

    def complete(
        self,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        self.calls.append(messages)
        return self._inner.complete(messages, tools=tools)


class _RewriteAndWafSandbox:
    """Mock sandbox enforcing external route '/edge/export' and blocking unencoded SQLi."""

    def __init__(self) -> None:
        self.seen_tasks: list[VerificationTask] = []

    def replay_task(self, chain: AttackChain, task: VerificationTask) -> ExecutionObservation:
        self.seen_tasks.append(task)
        hyp = task.hypothesis or chain.exploit_hypothesis
        entry_point = hyp.entry_point if hyp is not None else "/"
        payload = hyp.minimal_payload if hyp is not None else ""

        if entry_point != "/edge/export":
            return ExecutionObservation(
                task_id=task.task_id,
                chain_id=chain.chain_id,
                gate_id=task.gate_id,
                outcome=ObservationOutcome.INCONCLUSIVE,
                runtime_artifacts={"http_status": 404, "entry_point": entry_point},
                evidences=(
                    Evidence(
                        source="mock-nginx-waf",
                        location=f"route:{entry_point}",
                        summary=f"404 on {entry_point}",
                    ),
                ),
                round_index=task.round_index,
                project_id=task.project_id,
            )

        if "\\u0027" in payload:
            return ExecutionObservation(
                task_id=task.task_id,
                chain_id=chain.chain_id,
                gate_id=task.gate_id,
                outcome=ObservationOutcome.TRIGGERED,
                replay_result=SandboxReplayResult(
                    chain_id=chain.chain_id,
                    gate_id=task.gate_id,
                    waf_blocked=False,
                    sink_triggered=True,
                    http_status=200,
                    matched_rule_ids=(),
                    evidences=(
                        Evidence(
                            source="mock-nginx-waf",
                            location="/edge/export",
                            summary="Unicode bypass triggered SQLi sink canary",
                        ),
                    ),
                    probe_executed=True,
                ),
                runtime_artifacts={
                    "http_status": 200,
                    "waf_blocked": False,
                    "sink_triggered": True,
                    "entry_point": entry_point,
                    "payload_tested": payload,
                },
                evidences=(
                    Evidence(
                        source="mock-nginx-waf",
                        location="/edge/export",
                        summary="Unicode bypass triggered SQLi sink canary",
                    ),
                ),
                round_index=task.round_index,
                project_id=task.project_id,
            )

        return ExecutionObservation(
            task_id=task.task_id,
            chain_id=chain.chain_id,
            gate_id=task.gate_id,
            outcome=ObservationOutcome.BLOCKED,
            replay_result=SandboxReplayResult(
                chain_id=chain.chain_id,
                gate_id=task.gate_id,
                waf_blocked=True,
                sink_triggered=False,
                http_status=403,
                matched_rule_ids=("942100",),
                evidences=(
                    Evidence(
                        source="mock-nginx-waf",
                        location="coraza:942100",
                        summary="Blocked by CRS rule 942100",
                    ),
                ),
                probe_executed=True,
            ),
            runtime_artifacts={
                "http_status": 403,
                "waf_blocked": True,
                "matched_rule_ids": ["942100"],
                "entry_point": entry_point,
                "payload_tested": payload,
            },
            evidences=(
                Evidence(
                    source="mock-nginx-waf",
                    location="coraza:942100",
                    summary="Blocked by CRS rule 942100",
                ),
            ),
            round_index=task.round_index,
            project_id=task.project_id,
        )

    def verify_gate(self, chain: AttackChain, gate: ControlGate) -> ControlGate:
        return gate

    def replay_chain(self, chain: AttackChain) -> SandboxReplayResult:
        return SandboxReplayResult(chain.chain_id, "gate-p3-waf", True, False, 403)

    def verify_closure(
        self, chain: AttackChain, remediation: RemediationOption
    ) -> ProofOfClosureResult:
        return ProofOfClosureResult(chain.chain_id, remediation, True)


def _build_rewritten_chain_fixture(
    *,
    allowed_methods: list[str] | tuple[str, ...] = ("GET",),
    secret_hint: str = "",
    endpoint_name: str = "GET /api/v1/export",
) -> tuple[SecurityGraph, AttackChain]:
    graph = SecurityGraph()
    graph.upsert_node(
        _node(
            "net-pub",
            NodeType.NETWORK_ENTRY,
            ControlLayer.CLOUD,
            "public-alb",
            attributes={"public_exposed": True, "cidr": "0.0.0.0/0"},
        )
    )
    graph.upsert_node(
        _node(
            "ing-edge",
            NodeType.INGRESS_ROUTE,
            ControlLayer.CLOUD,
            "/edge",
            attributes={
                "path_prefix": "/edge",
                "rewrite_target": "/api/v1",
                "public": True,
            },
        )
    )
    graph.upsert_node(
        _node(
            "waf-1",
            NodeType.WAF_POLICY,
            ControlLayer.WAF,
            "coraza-main",
            attributes={"policy_id": "coraza-main", "mode": "block"},
        )
    )
    rule_msg = "SQL Injection Attack Detected"
    if secret_hint:
        rule_msg = f"{rule_msg} key={secret_hint}"
    graph.upsert_node(
        _node(
            "rule-942100",
            NodeType.WAF_RULE,
            ControlLayer.WAF,
            "942100",
            attributes={
                "rule_id": "942100",
                "action": "deny",
                "tags": ["attack-sqli"],
                "msg": rule_msg,
                "transforms": ["urlDecodeUni"],
            },
        )
    )
    graph.upsert_node(
        _node(
            "ep-export",
            NodeType.CODE_ENDPOINT,
            ControlLayer.CODE,
            endpoint_name,
            attributes={
                "path": "/api/v1/export",
                "methods": list(allowed_methods),
                "query_params": ["q"],
            },
        )
    )
    graph.upsert_node(
        _node(
            "auth-jwt",
            NodeType.AUTH_MIDDLEWARE,
            ControlLayer.CODE,
            "require_jwt",
            attributes={"enforced": True},
        )
    )
    graph.upsert_node(
        _node(
            "sink-sqli",
            NodeType.CODE_SINK,
            ControlLayer.CODE,
            "sqlite3.execute",
            attributes={"vuln_type": "SQLi", "file": "app.py", "line": 42},
        )
    )
    graph.upsert_node(
        _node(
            "ctr-app",
            NodeType.CONTAINER,
            ControlLayer.HOST,
            "orders-app",
        )
    )
    graph.upsert_node(
        _node(
            "edr-1",
            NodeType.EDR_AGENT,
            ControlLayer.EDR,
            "wazuh-agent-1",
            attributes={"agent_status": "online"},
        )
    )
    graph.upsert_node(
        _node(
            "edr-pol-1",
            NodeType.EDR_POLICY,
            ControlLayer.EDR,
            "wazuh-detect",
            attributes={"policy_mode": "detect_only"},
        )
    )

    graph.upsert_edge(_edge("net-pub", "waf-1", RelationType.ALLOWS_TRAFFIC))
    graph.upsert_edge(_edge("waf-1", "ing-edge", RelationType.ALLOWS_TRAFFIC))
    graph.upsert_edge(_edge("waf-1", "rule-942100", RelationType.HAS_RULE))
    graph.upsert_edge(_edge("ing-edge", "ep-export", RelationType.EXPOSES))
    graph.upsert_edge(_edge("ep-export", "auth-jwt", RelationType.GUARDED_BY_AUTH))
    graph.upsert_edge(_edge("ep-export", "sink-sqli", RelationType.CALLS))
    graph.upsert_edge(_edge("sink-sqli", "ctr-app", RelationType.DEPLOYED_ON))
    graph.upsert_edge(_edge("ctr-app", "edr-1", RelationType.MONITORED_BY))
    graph.upsert_edge(_edge("edr-1", "edr-pol-1", RelationType.DETECTED_BY))

    chain = AttackChain(
        chain_id="chain-rewrite-sqli",
        target_node_id="sink-sqli",
        anchor_node_id="sink-sqli",
        path_node_ids=["net-pub", "waf-1", "ing-edge", "ep-export", "sink-sqli"],
        gates=[
            ControlGate(
                gate_id="gate-p3-waf",
                layer=ControlLayer.WAF,
                stage=KillChainStage.WAF_BYPASS,
                priority=3,
                description="WAF check",
                verdict=GateVerdict.PARTIAL,
            )
        ],
        status=ChainStatus.NEEDS_SANDBOX_CHECK,
        exploit_hypothesis=ExploitHypothesis(
            vuln_type="SQLi",
            vector="HTTP query probe",
            entry_point="/edge/export",
            minimal_payload="' OR 1=1--",
        ),
        project_id="p",
    )
    return graph, chain


def _extract_json_payload(prompt_content: str) -> dict[str, Any]:
    _, json_part = prompt_content.split(":\n", maxsplit=1)
    loaded: dict[str, Any] = json.loads(json_part)
    return loaded


class StrategistContextInjectionTests(unittest.TestCase):
    """S3-3: Automatic VerificationContext injection and redaction."""

    def test_plan_initial_and_react_inject_redacted_verification_context(self) -> None:
        secret = "AKIAIOSFODNN7EXAMPLE"
        graph, chain = _build_rewritten_chain_fixture(secret_hint=secret)
        blackboard = CollaborationBlackboard(store=graph, project_id="p")
        blackboard.register_chain(chain)

        llm = _RecordingLLMClient(
            [
                {"content": "Initial done.", "tool_calls": [], "usage": {"total_tokens": 10}},
                {"content": "Reaction done.", "tool_calls": [], "usage": {"total_tokens": 10}},
            ]
        )
        strategist = ThreatStrategistAgent(llm_client=llm, blackboard=blackboard)

        strategist.plan_initial([chain])
        init_user_msg = llm.calls[0][1]["content"]
        self.assertNotIn(secret, init_user_msg)
        init_payload = _extract_json_payload(init_user_msg)
        self.assertEqual(len(init_payload["chains"]), 1)
        vc = init_payload["chains"][0]["verification_context"]
        self.assertEqual(vc["entry"]["external_path"], "/edge/export")
        self.assertEqual(vc["entry"]["backend_path"], "/api/v1/export")
        self.assertEqual(vc["entry"]["allowed_methods"], ["GET"])
        self.assertIn("query:q", vc["entry"]["parameter_hints"])
        self.assertTrue(vc["entry"]["auth_required"])
        self.assertEqual(vc["waf"]["matching_rule_ids"], ["942100"])
        self.assertEqual(vc["edr"]["enforcement_mode"], "detect_only")
        self.assertEqual(vc["sink"]["vuln_type"], "SQLi")

        obs1 = ExecutionObservation(
            task_id="task-0001",
            chain_id=chain.chain_id,
            gate_id="gate-p3-waf",
            outcome=ObservationOutcome.BLOCKED,
            round_index=1,
            evidences=(Evidence(source="test", location="942100", summary="blocked"),),
            project_id="p",
        )
        obs2 = ExecutionObservation(
            task_id="task-0002",
            chain_id=chain.chain_id,
            gate_id="gate-p3-waf",
            outcome=ObservationOutcome.INCONCLUSIVE,
            round_index=2,
            evidences=(Evidence(source="test", location="retry", summary="inconclusive"),),
            project_id="p",
        )
        strategist.react_to_observations([obs1, obs2])
        react_user_msg = llm.calls[1][1]["content"]
        self.assertNotIn(secret, react_user_msg)
        react_payload = _extract_json_payload(react_user_msg)
        self.assertEqual(list(react_payload["verification_contexts"].keys()), [chain.chain_id])
        react_vc = react_payload["verification_contexts"][chain.chain_id]
        self.assertEqual(react_vc["entry"]["external_path"], "/edge/export")
        self.assertEqual(react_vc["waf"]["matching_rule_ids"], ["942100"])

    def test_expand_chain_anchor_returns_verification_context(self) -> None:
        graph, chain = _build_rewritten_chain_fixture()
        blackboard = CollaborationBlackboard(store=graph, project_id="p")
        tools = {
            t.name: t
            for t in build_strategist_tools(
                blackboard,
                workspace_root=".",
                expand_anchor_fn=lambda _anchor: [chain],
            )
        }
        result = tools["expand_chain_anchor"].execute({"anchor_node_id": "sink-sqli"})
        self.assertEqual(result["chain_count"], 1)
        vc = result["chains"][0]["verification_context"]
        self.assertEqual(vc["entry"]["external_path"], "/edge/export")
        self.assertEqual(vc["waf"]["effective_mode"], "block")


class DispatchPreflightTests(unittest.TestCase):
    """S3-4: Deterministic Pre-flight checks on dispatch_verification_task."""

    def test_route_mismatch_rejects_unrewritten_and_accepts_external_with_query(self) -> None:
        graph, chain = _build_rewritten_chain_fixture()
        blackboard = CollaborationBlackboard(store=graph, project_id="p")
        blackboard.register_chain(chain)
        dispatch_tool = {
            t.name: t for t in build_strategist_tools(blackboard, workspace_root=".")
        }["dispatch_verification_task"]

        rejected = dispatch_tool.execute(
            {
                "chain_id": chain.chain_id,
                "gate_id": "gate-p3-waf",
                "hypothesis": {"entry_point": "/api/v1/export", "minimal_payload": "' OR 1=1--"},
            }
        )
        self.assertTrue(rejected["preflight_rejected"])
        self.assertFalse(rejected["accepted"])
        self.assertEqual(rejected["reason_code"], "route_mismatch")
        self.assertIn("unrewritten backend path", rejected["reason"])
        self.assertEqual(rejected["expected"]["external_path"], "/edge/export")
        self.assertEqual(rejected["expected"]["backend_path"], "/api/v1/export")
        self.assertEqual(len(blackboard.snapshot_tasks()), 0)

        accepted = dispatch_tool.execute(
            {
                "chain_id": chain.chain_id,
                "gate_id": "gate-p3-waf",
                "hypothesis": {"entry_point": "/edge/export?foo=1", "minimal_payload": "' OR 1=1--"},
            }
        )
        self.assertTrue(accepted["accepted"])
        self.assertFalse(accepted["preflight_rejected"])
        self.assertEqual(accepted["round_index"], 1)
        self.assertEqual(len(blackboard.snapshot_tasks()), 1)

    def test_parameterized_route_template_matching(self) -> None:
        graph = SecurityGraph()
        graph.upsert_node(
            _node(
                "ep-param",
                NodeType.CODE_ENDPOINT,
                ControlLayer.CODE,
                "GET /users/<int:user_id>/orders/:orderId",
                attributes={"path": "/users/<int:user_id>/orders/:orderId", "method": "GET"},
            )
        )
        graph.upsert_node(
            _node("sink-1", NodeType.CODE_SINK, ControlLayer.CODE, "db.exec", attributes={"vuln_type": "SQLi"})
        )
        graph.upsert_edge(_edge("ep-param", "sink-1", RelationType.CALLS))
        chain = AttackChain(
            chain_id="chain-param",
            target_node_id="sink-1",
            anchor_node_id="sink-1",
            path_node_ids=["ep-param", "sink-1"],
            project_id="p",
        )
        blackboard = CollaborationBlackboard(store=graph, project_id="p")
        blackboard.register_chain(chain)
        dispatch_tool = {
            t.name: t for t in build_strategist_tools(blackboard, workspace_root=".")
        }["dispatch_verification_task"]

        ok_res = dispatch_tool.execute(
            {
                "chain_id": "chain-param",
                "gate_id": "gate-p3-waf",
                "hypothesis": {"entry_point": "/users/42/orders/abc", "minimal_payload": "1'"},
            }
        )
        self.assertTrue(ok_res["accepted"])

        bad_res = dispatch_tool.execute(
            {
                "chain_id": "chain-param",
                "gate_id": "gate-p3-waf",
                "hypothesis": {"entry_point": "/users/42/wrong", "minimal_payload": "1'"},
            }
        )
        self.assertTrue(bad_res["preflight_rejected"])
        self.assertEqual(bad_res["reason_code"], "route_mismatch")

    def test_wildcard_and_path_subpath_enforce_prefix_segments(self) -> None:
        cases = (
            (
                "/api/v1/files/<path:subpath>",
                ("/api/v1/files/a/b.txt",),
                ("/wrong/other/route/secret.txt", "/api/v1/files"),
            ),
            (
                "/admin/*",
                ("/admin/users/42",),
                ("/public/foo",),
            ),
        )
        for idx, (tpl_path, accepted_paths, rejected_paths) in enumerate(cases):
            graph = SecurityGraph()
            graph.upsert_node(
                _node(
                    f"ep-wc-{idx}",
                    NodeType.CODE_ENDPOINT,
                    ControlLayer.CODE,
                    f"GET {tpl_path}",
                    attributes={"path": tpl_path, "method": "GET"},
                )
            )
            graph.upsert_node(
                _node(
                    f"sink-wc-{idx}",
                    NodeType.CODE_SINK,
                    ControlLayer.CODE,
                    "open",
                    attributes={"vuln_type": "PATH_TRAVERSAL"},
                )
            )
            graph.upsert_edge(_edge(f"ep-wc-{idx}", f"sink-wc-{idx}", RelationType.CALLS))
            chain = AttackChain(
                chain_id=f"chain-wc-{idx}",
                target_node_id=f"sink-wc-{idx}",
                anchor_node_id=f"sink-wc-{idx}",
                path_node_ids=[f"ep-wc-{idx}", f"sink-wc-{idx}"],
                project_id="p",
            )
            blackboard = CollaborationBlackboard(store=graph, project_id="p")
            blackboard.register_chain(chain)
            dispatch_tool = {
                t.name: t for t in build_strategist_tools(blackboard, workspace_root=".")
            }["dispatch_verification_task"]

            for path in accepted_paths:
                ok_res = dispatch_tool.execute(
                    {
                        "chain_id": chain.chain_id,
                        "gate_id": "gate-p3-waf",
                        "hypothesis": {"entry_point": path, "minimal_payload": "../../etc/passwd"},
                    }
                )
                self.assertTrue(ok_res["accepted"], f"{tpl_path} should accept {path}")

            for path in rejected_paths:
                bad_res = dispatch_tool.execute(
                    {
                        "chain_id": chain.chain_id,
                        "gate_id": "gate-p3-waf",
                        "hypothesis": {"entry_point": path, "minimal_payload": "../../etc/passwd"},
                    }
                )
                self.assertTrue(bad_res["preflight_rejected"], f"{tpl_path} should reject {path}")
                self.assertEqual(bad_res["reason_code"], "route_mismatch")

    def test_method_not_allowed_checks_explicit_methods_and_passes_unconstrained(self) -> None:
        graph, chain = _build_rewritten_chain_fixture(allowed_methods=("GET",))
        blackboard = CollaborationBlackboard(store=graph, project_id="p")
        blackboard.register_chain(chain)
        dispatch_tool = {
            t.name: t for t in build_strategist_tools(blackboard, workspace_root=".")
        }["dispatch_verification_task"]

        for bad_args in (
            {
                "chain_id": chain.chain_id,
                "gate_id": "gate-p3-waf",
                "probe_overrides": {"method": "POST"},
            },
            {
                "chain_id": chain.chain_id,
                "gate_id": "gate-p3-waf",
                "hypothesis": {"entry_point": "/edge/export", "method": "POST"},
            },
            {
                "chain_id": chain.chain_id,
                "gate_id": "gate-p3-waf",
                "hypothesis": {"entry_point": "/edge/export", "vector": "HTTP POST body"},
            },
        ):
            res = dispatch_tool.execute(bad_args)
            self.assertTrue(res["preflight_rejected"])
            self.assertEqual(res["reason_code"], "method_not_allowed")
            self.assertEqual(res["expected"]["allowed_methods"], ["GET"])

        allowed_res = dispatch_tool.execute(
            {
                "chain_id": chain.chain_id,
                "gate_id": "gate-p3-waf",
                "hypothesis": {"entry_point": "/edge/export", "method": "GET"},
            }
        )
        self.assertTrue(allowed_res["accepted"])

        # Unconstrained methods pass through
        graph_uncon, chain_uncon = _build_rewritten_chain_fixture(
            allowed_methods=(),
            endpoint_name="/api/v1/export",
        )
        bb_uncon = CollaborationBlackboard(store=graph_uncon, project_id="p")
        bb_uncon.register_chain(chain_uncon)
        tool_uncon = {
            t.name: t for t in build_strategist_tools(bb_uncon, workspace_root=".")
        }["dispatch_verification_task"]
        res_uncon = tool_uncon.execute(
            {
                "chain_id": chain_uncon.chain_id,
                "gate_id": "gate-p3-waf",
                "probe_overrides": {"method": "POST"},
            }
        )
        self.assertTrue(res_uncon["accepted"])

    def test_duplicate_blocked_payload_checks_fingerprint_mutation_and_closure(self) -> None:
        graph, chain = _build_rewritten_chain_fixture()
        blackboard = CollaborationBlackboard(store=graph, project_id="p")
        blackboard.register_chain(chain)
        dispatch_tool = {
            t.name: t for t in build_strategist_tools(blackboard, workspace_root=".")
        }["dispatch_verification_task"]

        first = dispatch_tool.execute(
            {
                "chain_id": chain.chain_id,
                "gate_id": "gate-p3-waf",
                "hypothesis": {"entry_point": "/edge/export", "minimal_payload": "' OR 1=1--"},
            }
        )
        self.assertTrue(first["accepted"])

        blackboard.record_observation(
            ExecutionObservation(
                task_id=first["task_id"],
                chain_id=chain.chain_id,
                gate_id="gate-p3-waf",
                outcome=ObservationOutcome.BLOCKED,
                replay_result=SandboxReplayResult(
                    chain_id=chain.chain_id,
                    gate_id="gate-p3-waf",
                    waf_blocked=True,
                    sink_triggered=False,
                    http_status=403,
                    matched_rule_ids=("942100",),
                    probe_executed=True,
                ),
                runtime_artifacts={
                    "entry_point": "/edge/export",
                    "payload_tested": "' OR 1=1--",
                    "matched_rule_ids": ["942100"],
                },
                evidences=(Evidence(source="waf", location="942100", summary="blocked"),),
                round_index=1,
                project_id="p",
            )
        )

        # Identical retry is rejected
        dup = dispatch_tool.execute(
            {
                "chain_id": chain.chain_id,
                "gate_id": "gate-p3-waf",
                "hypothesis": {"entry_point": "/edge/export", "minimal_payload": "' OR 1=1--"},
            }
        )
        self.assertTrue(dup["preflight_rejected"])
        self.assertEqual(dup["reason_code"], "duplicate_blocked_payload")
        self.assertEqual(dup["expected"]["blocked_rule_ids"], ["942100"])

        # Unicode escape / encoding / carrier mutations are accepted
        mutated = dispatch_tool.execute(
            {
                "chain_id": chain.chain_id,
                "gate_id": "gate-p3-waf",
                "hypothesis": {"entry_point": "/edge/export", "minimal_payload": "\\u0027 OR 1=1--"},
            }
        )
        self.assertTrue(mutated["accepted"])

        diff_enc = dispatch_tool.execute(
            {
                "chain_id": chain.chain_id,
                "gate_id": "gate-p3-waf",
                "hypothesis": {"entry_point": "/edge/export", "minimal_payload": "' OR 1=1--"},
                "probe_overrides": {"encoding": "unicode"},
            }
        )
        self.assertTrue(diff_enc["accepted"])

        # Same payload via different carrier/param is allowed within budget
        blackboard_car = CollaborationBlackboard(store=graph, project_id="p")
        blackboard_car.register_chain(chain)
        tool_car = {
            t.name: t for t in build_strategist_tools(blackboard_car, workspace_root=".")
        }["dispatch_verification_task"]
        r1 = tool_car.execute(
            {
                "chain_id": chain.chain_id,
                "gate_id": "gate-p3-waf",
                "hypothesis": {"entry_point": "/edge/export", "minimal_payload": "' OR 1=1--"},
            }
        )
        blackboard_car.record_observation(
            ExecutionObservation(
                task_id=r1["task_id"],
                chain_id=chain.chain_id,
                gate_id="gate-p3-waf",
                outcome=ObservationOutcome.BLOCKED,
                runtime_artifacts={
                    "entry_point": "/edge/export",
                    "payload_tested": "' OR 1=1--",
                    "matched_rule_ids": ["942100"],
                },
                evidences=(Evidence(source="waf", location="942100", summary="blocked"),),
                round_index=1,
                project_id="p",
            )
        )
        diff_carrier = tool_car.execute(
            {
                "chain_id": chain.chain_id,
                "gate_id": "gate-p3-waf",
                "hypothesis": {"entry_point": "/edge/export", "minimal_payload": "' OR 1=1--"},
                "probe_overrides": {"carrier": "header", "param": "X-Filter"},
            }
        )
        self.assertTrue(diff_carrier["accepted"])

        # Same payload via distinct params / json / cookies overrides also passes Pre-flight
        for override_variant in (
            {"params": {"sort": "' OR 1=1--"}},
            {"json": {"id": "' OR 1=1--"}},
            {"cookies": {"filter": "' OR 1=1--"}},
        ):
            bb_var = CollaborationBlackboard(store=graph, project_id="p")
            bb_var.register_chain(chain)
            tool_var = {
                t.name: t for t in build_strategist_tools(bb_var, workspace_root=".")
            }["dispatch_verification_task"]
            v1 = tool_var.execute(
                {
                    "chain_id": chain.chain_id,
                    "gate_id": "gate-p3-waf",
                    "hypothesis": {"entry_point": "/edge/export", "minimal_payload": "' OR 1=1--"},
                    "probe_overrides": {"params": {"q": "' OR 1=1--"}},
                }
            )
            bb_var.record_observation(
                ExecutionObservation(
                    task_id=v1["task_id"],
                    chain_id=chain.chain_id,
                    gate_id="gate-p3-waf",
                    outcome=ObservationOutcome.BLOCKED,
                    runtime_artifacts={
                        "entry_point": "/edge/export",
                        "payload_tested": "' OR 1=1--",
                        "matched_rule_ids": ["942100"],
                    },
                    evidences=(Evidence(source="waf", location="942100", summary="blocked"),),
                    round_index=1,
                    project_id="p",
                )
            )
            v2 = tool_var.execute(
                {
                    "chain_id": chain.chain_id,
                    "gate_id": "gate-p3-waf",
                    "hypothesis": {"entry_point": "/edge/export", "minimal_payload": "' OR 1=1--"},
                    "probe_overrides": override_variant,
                }
            )
            self.assertTrue(v2["accepted"], f"Expected override {override_variant} to bypass duplicate check")

        # Prior block without matched_rule_ids passes through (conservative)
        blackboard_norule = CollaborationBlackboard(store=graph, project_id="p")
        blackboard_norule.register_chain(chain)
        tool_norule = {
            t.name: t for t in build_strategist_tools(blackboard_norule, workspace_root=".")
        }["dispatch_verification_task"]
        n1 = tool_norule.execute(
            {
                "chain_id": chain.chain_id,
                "gate_id": "gate-p3-waf",
                "hypothesis": {"entry_point": "/edge/export", "minimal_payload": "' OR 1=1--"},
            }
        )
        blackboard_norule.record_observation(
            ExecutionObservation(
                task_id=n1["task_id"],
                chain_id=chain.chain_id,
                gate_id="gate-p3-waf",
                outcome=ObservationOutcome.BLOCKED,
                runtime_artifacts={"entry_point": "/edge/export", "payload_tested": "' OR 1=1--"},
                evidences=(Evidence(source="waf", location="app", summary="generic 403"),),
                round_index=1,
                project_id="p",
            )
        )
        n2 = tool_norule.execute(
            {
                "chain_id": chain.chain_id,
                "gate_id": "gate-p3-waf",
                "hypothesis": {"entry_point": "/edge/export", "minimal_payload": "' OR 1=1--"},
            }
        )
        self.assertTrue(n2["accepted"])

        # CLOSURE_REGRESSION is never rejected by Pre-flight
        closure_res = tool_car.execute(
            {
                "chain_id": chain.chain_id,
                "gate_id": "closure:waf_patch",
                "kind": "closure_regression",
                "hypothesis": {"entry_point": "/api/v1/export", "minimal_payload": "' OR 1=1--"},
                "probe_overrides": {"method": "POST"},
            }
        )
        self.assertTrue(closure_res["accepted"])

    def test_synthetic_chain_without_endpoint_passes_preflight_for_recall(self) -> None:
        graph = SecurityGraph()
        graph.upsert_node(
            _node("sink-only", NodeType.CODE_SINK, ControlLayer.CODE, "eval", attributes={"vuln_type": "RCE"})
        )
        chain = AttackChain(
            chain_id="chain-no-ep",
            target_node_id="sink-only",
            anchor_node_id="sink-only",
            path_node_ids=["sink-only"],
            exploit_hypothesis=ExploitHypothesis(
                vuln_type="CODE_EXEC",
                vector="POST body",
                entry_point="/arbitrary",
                minimal_payload="__import__('os').system('id')",
            ),
            project_id="p",
        )
        blackboard = CollaborationBlackboard(store=graph, project_id="p")
        blackboard.register_chain(chain)
        dispatch_tool = {
            t.name: t for t in build_strategist_tools(blackboard, workspace_root=".")
        }["dispatch_verification_task"]

        res = dispatch_tool.execute(
            {
                "chain_id": "chain-no-ep",
                "gate_id": "gate-p3-waf",
                "hypothesis": {
                    "entry_point": "/anything/at/all",
                    "method": "DELETE",
                    "minimal_payload": "id",
                },
            }
        )
        self.assertTrue(res["accepted"])
        self.assertFalse(res["preflight_rejected"])

    def test_coordinator_end_to_end_self_correction_and_preflight_telemetry(self) -> None:
        graph, chain = _build_rewritten_chain_fixture()
        sandbox = _RewriteAndWafSandbox()
        llm = _RecordingLLMClient(
            [
                # Initial Step 1: wrong unrewritten backend path -> preflight route_mismatch
                {
                    "content": "",
                    "tool_calls": [
                        {
                            "id": "c1",
                            "name": "dispatch_verification_task",
                            "arguments": {
                                "chain_id": chain.chain_id,
                                "gate_id": "gate-p3-waf",
                                "hypothesis": {
                                    "vuln_type": "SQLi",
                                    "entry_point": "/api/v1/export",
                                    "minimal_payload": "' OR 1=1--",
                                },
                            },
                        }
                    ],
                    "usage": {"prompt_tokens": 50, "completion_tokens": 20},
                },
                # Initial Step 2: self-corrects using preflight feedback to /edge/export -> accepted (Round 1)
                {
                    "content": "",
                    "tool_calls": [
                        {
                            "id": "c2",
                            "name": "dispatch_verification_task",
                            "arguments": {
                                "chain_id": chain.chain_id,
                                "gate_id": "gate-p3-waf",
                                "hypothesis": {
                                    "vuln_type": "SQLi",
                                    "entry_point": "/edge/export",
                                    "minimal_payload": "' OR 1=1--",
                                },
                            },
                        }
                    ],
                    "usage": {"prompt_tokens": 60, "completion_tokens": 20},
                },
                {"content": "Dispatched Round 1 on /edge/export.", "tool_calls": [], "usage": {"total_tokens": 20}},
                # Reaction Step 1: accidentally retries exact blocked payload -> preflight duplicate_blocked_payload
                {
                    "content": "",
                    "tool_calls": [
                        {
                            "id": "c3",
                            "name": "dispatch_verification_task",
                            "arguments": {
                                "chain_id": chain.chain_id,
                                "gate_id": "gate-p3-waf",
                                "hypothesis": {
                                    "vuln_type": "SQLi",
                                    "entry_point": "/edge/export",
                                    "minimal_payload": "' OR 1=1--",
                                },
                            },
                        }
                    ],
                    "usage": {"prompt_tokens": 55, "completion_tokens": 15},
                },
                # Reaction Step 2: mutates payload to Unicode escape -> accepted (Round 2) -> TRIGGERED
                {
                    "content": "",
                    "tool_calls": [
                        {
                            "id": "c4",
                            "name": "dispatch_verification_task",
                            "arguments": {
                                "chain_id": chain.chain_id,
                                "gate_id": "gate-p3-waf",
                                "hypothesis": {
                                    "vuln_type": "SQLi",
                                    "entry_point": "/edge/export",
                                    "minimal_payload": "\\u0027 OR 1=1--",
                                },
                            },
                        }
                    ],
                    "usage": {"prompt_tokens": 65, "completion_tokens": 25},
                },
                {"content": "Dispatched Round 2 bypass.", "tool_calls": [], "usage": {"total_tokens": 20}},
            ]
        )

        report = AsyncCollaborationCoordinator(
            store=graph,
            project_id="p",
            sandbox=sandbox,
            llm_client=llm,
            budget=CollaborationBudget(max_rounds_per_gate=2),
        ).run_sync(initial_chains=[chain])

        self.assertEqual(report.errors, ())
        self.assertEqual(report.telemetry.preflight_rejections, 2)
        self.assertEqual(report.telemetry.probes_sent, 2)
        self.assertEqual(report.rounds_by_gate[f"{chain.chain_id}::gate-p3-waf"], 2)
        self.assertEqual(len(report.preflight_rejections), 2)
        self.assertEqual(
            [item["reason_code"] for item in report.preflight_rejections],
            ["route_mismatch", "duplicate_blocked_payload"],
        )
        self.assertEqual(len(sandbox.seen_tasks), 2)
        self.assertEqual(report.chains[0].status, ChainStatus.EXPLOITABLE)

        serialized = _serialize_collaboration_report(report)
        self.assertEqual(serialized["telemetry"]["preflight_rejections"], 2)


if __name__ == "__main__":
    unittest.main()
