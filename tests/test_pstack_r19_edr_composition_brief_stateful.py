"""Regression tests for pstack Round 19: EDR scoping, derived-chain composition, brief & stateful closure."""

from __future__ import annotations

import unittest
from datetime import datetime, timedelta, timezone
from unittest import mock

from wallfacer.closure.brief import build_remediation_brief, render_choke_points_markdown
from wallfacer.closure.stateful import evaluate_stateful_closure
from wallfacer.deduction.chain_steps import derive_chain_steps, step_capability_handoff
from wallfacer.deduction.composition import compose_chains
from wallfacer.graph import SecurityGraph
from wallfacer.models import (
    AttackChain,
    CapabilityKind,
    ChainStatus,
    ChainStep,
    ChokePointRecommendation,
    ControlGate,
    ControlLayer,
    Evidence,
    GateVerdict,
    ImpactLevel,
    KillChainStage,
    NodeType,
    Reachability,
    RemediationOption,
    SecurityNode,
    VerificationLevel,
)
from wallfacer.sandbox.edr_observer import (
    apply_edr_observation_to_gate,
    observe_edr_window,
)
from wallfacer.sandbox.edr_plane import MockEdrControlPlane


class TestEdrUnresolvedTargetFailClosed(unittest.TestCase):
    def test_observe_edr_window_does_not_query_when_target_unresolved(self) -> None:
        store = SecurityGraph()
        chain = AttackChain(
            chain_id="p:unscoped:1",
            project_id="proj-a",
            target_node_id="sink:1",
            path_node_ids=["sink:1"],
            blast_radius_node_ids=[],
        )
        edr_gate = ControlGate(
            gate_id="gate-edr",
            layer=ControlLayer.EDR,
            stage=KillChainStage.EDR_EVASION,
            node_id="edr:pol",
            description="EDR",
            verdict=GateVerdict.UNKNOWN,
            verification_level=VerificationLevel.STATIC_ANALYSIS,
        )
        plane = MockEdrControlPlane()
        now = datetime.now(timezone.utc)
        plane.register_agent("other-agent", "10.9.9.9", status="online", group="proj-b")
        plane.set_policy("pol-b", "block-b", "block", ["initial_access"], group="proj-b")
        plane.record_alert("other-agent", "31163", "unrelated alert", timestamp=now)

        with mock.patch.object(plane, "query_alerts", wraps=plane.query_alerts) as spy:
            ev, obs = observe_edr_window(
                plane,
                store,
                chain,
                now - timedelta(seconds=5),
                now + timedelta(seconds=5),
                redact_text=lambda s: s,
                sink_triggered=True,
            )
            spy.assert_not_called()

        self.assertEqual(obs.query_error, "edr_target_unresolved")
        self.assertEqual(obs.alerts_found, 0)
        self.assertIsNotNone(ev)
        assert ev is not None
        self.assertIn("edr_target_unresolved", ev.summary)

        apply_edr_observation_to_gate(edr_gate, ev, obs, sink_triggered=True)
        self.assertEqual(edr_gate.verdict, GateVerdict.UNKNOWN)
        self.assertEqual(edr_gate.verification_level, VerificationLevel.STATIC_ANALYSIS)


class TestDerivedChainStepsAndComposition(unittest.TestCase):
    def test_derived_auth_sink_and_crown_jewel_compose_with_prefix_chains(self) -> None:
        nodes = {
            "auth:jwt": SecurityNode(
                node_id="auth:jwt",
                node_type=NodeType.AUTH_MIDDLEWARE,
                layer=ControlLayer.CODE,
                name="jwt-auth",
            ),
            "ep:admin": SecurityNode(
                node_id="ep:admin",
                node_type=NodeType.CODE_ENDPOINT,
                layer=ControlLayer.CODE,
                name="/admin/exec",
                attributes={"auth_required": True, "method": "POST"},
            ),
            "sink:exec": SecurityNode(
                node_id="sink:exec",
                node_type=NodeType.CODE_SINK,
                layer=ControlLayer.CODE,
                name="exec",
            ),
            "iam:role": SecurityNode(
                node_id="iam:role",
                node_type=NodeType.IAM_ROLE,
                layer=ControlLayer.CLOUD,
                name="admin-role",
            ),
            "cj:db": SecurityNode(
                node_id="cj:db",
                node_type=NodeType.CROWN_JEWEL,
                layer=ControlLayer.CLOUD,
                name="prod-db",
            ),
            "ep:public": SecurityNode(
                node_id="ep:public",
                node_type=NodeType.CODE_ENDPOINT,
                layer=ControlLayer.CODE,
                name="/public/search",
                attributes={"auth_required": False, "method": "GET"},
            ),
        }

        token_prefix = AttackChain(
            chain_id="p:prefix:token",
            target_node_id="auth:jwt",
            path_node_ids=["auth:jwt"],
        )
        token_prefix.steps = derive_chain_steps(token_prefix, nodes)

        auth_sink_suffix = AttackChain(
            chain_id="p:suffix:auth-sink",
            target_node_id="sink:exec",
            path_node_ids=["ep:admin", "sink:exec"],
        )
        auth_sink_suffix.steps = derive_chain_steps(auth_sink_suffix, nodes)
        self.assertEqual(
            auth_sink_suffix.steps[1].precondition, (CapabilityKind.TOKEN.value,)
        )

        iam_prefix = AttackChain(
            chain_id="p:prefix:iam",
            target_node_id="iam:role",
            path_node_ids=["iam:role"],
        )
        iam_prefix.steps = derive_chain_steps(iam_prefix, nodes)

        cj_suffix = AttackChain(
            chain_id="p:suffix:cj",
            target_node_id="cj:db",
            path_node_ids=["cj:db"],
        )
        cj_suffix.steps = derive_chain_steps(cj_suffix, nodes)
        self.assertEqual(cj_suffix.steps[0].precondition, (CapabilityKind.IDENTITY.value,))

        public_sink = AttackChain(
            chain_id="p:public:sink",
            target_node_id="sink:exec",
            path_node_ids=["ep:public", "sink:exec"],
        )
        public_sink.steps = derive_chain_steps(public_sink, nodes)
        self.assertEqual(
            step_capability_handoff(public_sink.steps)["unresolved_preconditions"], []
        )

        compositions = compose_chains([token_prefix, auth_sink_suffix, iam_prefix, cj_suffix])
        comp_ids = {c.composition_id for c in compositions}
        self.assertIn("p:prefix:token+p:suffix:auth-sink:token", comp_ids)
        self.assertIn("p:prefix:iam+p:suffix:cj:identity", comp_ids)

    def test_gate_stage_applies_when_node_type_missing_from_defaults(self) -> None:
        gate = ControlGate(
            gate_id="g-custom",
            layer=ControlLayer.CODE,
            stage=KillChainStage.PRIVILEGE_ESCALATION,
            node_id="unknown:node",
            description="custom gate",
            verdict=GateVerdict.UNKNOWN,
        )
        chain = AttackChain(
            chain_id="p:custom",
            target_node_id="unknown:node",
            path_node_ids=["unknown:node"],
            gates=[gate],
        )
        steps = derive_chain_steps(chain, {})
        self.assertEqual(steps[0].stage, KillChainStage.PRIVILEGE_ESCALATION)

    def test_compose_chains_skips_blocked_suffix(self) -> None:
        prefix = AttackChain(
            chain_id="p:pref",
            target_node_id="iam:role",
            path_node_ids=["iam:role"],
            steps=[
                ChainStep(
                    step_id="p:pref:s0",
                    node_id="iam:role",
                    postcondition=("identity",),
                    capability_delta=("identity",),
                )
            ],
        )
        suffix = AttackChain(
            chain_id="p:suff",
            target_node_id="cj:db",
            path_node_ids=["cj:db"],
            gates=[
                ControlGate(
                    gate_id="g-block",
                    layer=ControlLayer.CLOUD,
                    stage=KillChainStage.PRIVILEGE_ESCALATION,
                    description="blocking IAM policy",
                    verdict=GateVerdict.BLOCKED,
                    scope="effective",
                    evidences=[
                        Evidence(
                            source="unit-test",
                            location="policy.json",
                            summary="deny rule verified",
                        )
                    ],
                )
            ],
            steps=[
                ChainStep(
                    step_id="p:suff:s0",
                    node_id="cj:db",
                    precondition=("identity",),
                )
            ],
        )
        self.assertTrue(suffix.is_blocked)
        self.assertEqual(compose_chains([prefix, suffix]), [])


class TestBriefAndStatefulClosureHygiene(unittest.TestCase):
    def test_brief_uses_first_endpoint_and_redacts_before_truncation(self) -> None:
        store = SecurityGraph()
        store.upsert_node(
            SecurityNode(
                node_id="ep:first",
                node_type=NodeType.CODE_ENDPOINT,
                layer=ControlLayer.CODE,
                name="first",
                project_id="p",
                attributes={
                    "method": "GET",
                    "route": "/api/first",
                    "handler": "first_handler",
                    "framework": "flask",
                    "auth_required": False,
                },
            )
        )
        store.upsert_node(
            SecurityNode(
                node_id="ep:second",
                node_type=NodeType.CODE_ENDPOINT,
                layer=ControlLayer.CODE,
                name="second",
                project_id="p",
                attributes={
                    "method": "DELETE",
                    "route": "/api/second",
                    "handler": "second_handler",
                    "framework": "fastapi",
                    "auth_required": True,
                },
            )
        )
        boundary_secret = "Bearer " + ("A" * 40)
        raw_snippet = ("x" * 795) + boundary_secret
        store.upsert_node(
            SecurityNode(
                node_id="sink:1",
                node_type=NodeType.CODE_SINK,
                layer=ControlLayer.CODE,
                name="sink",
                project_id="p",
                attributes={"file": "app.py", "line": 10, "snippet": raw_snippet},
            )
        )
        chain = AttackChain(
            chain_id="p:c1",
            project_id="p",
            target_node_id="sink:1",
            path_node_ids=["ep:first", "ep:second", "sink:1"],
            status=ChainStatus.EXPLOITABLE,
            reachability=Reachability.REACHABLE,
            impact_level=ImpactLevel.HIGH,
        )
        opt = RemediationOption(
            layer=ControlLayer.CODE,
            title="Fix sink",
            action_type="code_patch",
            estimated_cost="low",
        )
        brief = build_remediation_brief(chain, store=store, options=[opt])
        entry = brief["entry"]
        self.assertEqual(entry["method"], "GET")
        self.assertEqual(entry["route"], "/api/first")
        self.assertEqual(entry["handler"], "first_handler")
        self.assertEqual(entry["framework"], "flask")
        self.assertIs(entry["auth_required"], False)
        self.assertNotIn("Bearer AA", brief["sink"]["snippet"])

    def test_render_choke_points_markdown_redacts_secrets(self) -> None:
        cp = ChokePointRecommendation(
            node_id="node:Bearer supersecrettoken999999",
            node_type=NodeType.WAF_POLICY,
            layer=ControlLayer.WAF,
            name="waf",
            recommended_action="waf_virtual_patch",
            covered_chain_ids=("c1",),
            newly_cut_chain_ids=("c1",),
            total_active_chains=1,
            cut_ratio=1.0,
            cumulative_cut_ratio=1.0,
            weighted_cut_risk=1.0,
            remediation_cost=1.0,
            leverage_score=1.0,
            target_summary="Authorization: Bearer supersecrettoken999999",
        )
        md = render_choke_points_markdown([cp])
        self.assertNotIn("supersecrettoken999999", md)

    def test_evaluate_stateful_closure_ignores_empty_node_and_receipt_strings(self) -> None:
        chain = AttackChain(
            chain_id="p:st:1",
            target_node_id="sink:1",
            path_node_ids=["sink:1"],
            steps=[
                ChainStep(
                    step_id="s0",
                    node_id="",
                    receipt_ids=("",),
                )
            ],
        )
        res = evaluate_stateful_closure(
            chain,
            closed_attack=True,
            control_passed=True,
            blocked_node_ids=("",),
            blocked_receipt_ids=("",),
        )
        self.assertFalse(res["closed"])
        self.assertEqual(res["steps"][0]["blocked"], False)


if __name__ == "__main__":
    unittest.main()
