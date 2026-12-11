"""Regression tests for defects L3-1..L3-3 surfaced in live L3 lab testing."""

from __future__ import annotations

import unittest
from unittest.mock import patch

from wallfacer.agentcore import RegexRedactor
from wallfacer.agentcore.graph_tools import InspectWafRulesTool, QueryGraphTool
from wallfacer.deduction.collaboration import (
    AsyncCollaborationCoordinator,
    ThreatStrategistAgent,
)
from wallfacer.graph import SecurityGraph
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
    RelationType,
    SecurityEdge,
    SecurityNode,
    SinkCriteria,
    VerificationContext,
    VerificationLevel,
    VerificationTask,
    WafProfile,
    WafRuleSummary,
)
from wallfacer.sandbox import LiveHttpSandbox, LiveProbe, LiveProbeProfile, LocalRuleSandbox
from wallfacer.sandbox.live import ProbeResponse


def _large_context() -> VerificationContext:
    rules = tuple(
        WafRuleSummary(
            rule_id=f"942{i:03d}",
            node_id=f"waf-rule-942{i:03d}",
            action="deny",
            variables="ARGS",
            operator="@rx " + ("A" * 500),
            transforms=("none", "lowercase"),
            tags=("attack-sqli", "paranoia-level/1", "CRS", "OWASP_CRS", "extra-tag"),
            msg="Long SQLi detection message " + ("M" * 200),
            covers_target_vuln=(i % 10 == 0),
        )
        for i in range(40)
    )
    return VerificationContext(
        chain_id="chain:l3:1",
        project_id="juice-shop-lab",
        entry=EntryContract(
            backend_path="/rest/products/search",
            external_path="/rest/products/search",
            allowed_methods=("GET",),
            parameter_hints=("q",),
        ),
        waf=WafProfile(
            policy_ids=("waf-crs",),
            effective_mode="block",
            matching_rule_ids=tuple(f"942{i:03d}" for i in range(40) if i % 10 == 0),
            rules=rules,
        ),
        edr=EdrProfile(
            agent_ids=("wazuh-agent-004",),
            online_agent_ids=("wazuh-agent-004",),
            policy_ids=("wazuh-policy",),
            enforcement_mode="block",
            covered_tactics=("execution",),
        ),
        sink=SinkCriteria(
            sink_node_id="sink:sqli:1",
            vuln_type="SQLi",
        ),
        open_gate_ids=("gate-p3-waf",),
        source_node_ids=tuple(f"node-{i:03d}" for i in range(50)),
    )


class VerificationContextPromptCompactionTests(unittest.TestCase):
    def test_to_prompt_dict_bounds_rules_and_keeps_to_dict_lossless(self) -> None:
        ctx = _large_context()

        full = ctx.to_dict()
        self.assertEqual(len(full["waf"]["rules"]), 40)
        self.assertEqual(len(full["source_node_ids"]), 50)
        self.assertEqual(len(full["waf"]["rules"][0]["operator"]), 504)

        compact = ctx.to_prompt_dict(max_waf_rules=8, max_operator_chars=60, max_source_nodes=10)
        self.assertEqual(compact["waf"]["total_rules_count"], 40)
        self.assertEqual(compact["waf"]["omitted_rules_count"], 32)
        self.assertEqual(len(compact["waf"]["rules"]), 8)
        # All 4 covers_target_vuln=True rules (i=0,10,20,30) must be prioritized first.
        self.assertTrue(all(r["covers_target_vuln"] for r in compact["waf"]["rules"][:4]))
        for rule in compact["waf"]["rules"]:
            self.assertLessEqual(len(rule["operator"]), 60)
            self.assertTrue(rule["operator"].endswith("..."))
            self.assertLessEqual(len(rule["msg"]), 120)
            self.assertLessEqual(len(rule["tags"]), 4)

        self.assertEqual(len(compact["source_node_ids"]), 10)
        self.assertEqual(compact["omitted_source_nodes_count"], 40)


class LiveSandboxPayloadProvenanceTests(unittest.TestCase):
    def _sandbox(self) -> LiveHttpSandbox:
        store = SecurityGraph()
        profile = LiveProbeProfile(
            profile_id="test-crs",
            waf_base_url="http://127.0.0.1:8080",
            direct_base_url="http://127.0.0.1:18080",
            probes=(
                LiveProbe(
                    probe_id="sqli-search",
                    vuln_type="SQLi",
                    entry_point="/rest/products/search",
                    method="GET",
                    params={"q": "' OR '1'='1"},
                    blocked_status=(403,),
                    block_markers=("403 Forbidden",),
                    sink={"type": "status_in", "value": [200]},
                ),
            ),
        )
        return LiveHttpSandbox(store, project_id="proj-l3", profile=profile)

    def _chain(self) -> AttackChain:
        return AttackChain(
            chain_id="chain:l3:sqli",
            target_node_id="sink:sqli",
            path_node_ids=["sink:sqli"],
            project_id="proj-l3",
            exploit_hypothesis=ExploitHypothesis(
                vuln_type="SQLi",
                vector="HTTP probe",
                entry_point="/rest/products/search",
                minimal_payload='{"id":"1\\u0027 OR 1=1--"}',
            ),
        )

    def test_unmodified_static_probe_vs_agent_mutated_payload(self) -> None:
        sb = self._sandbox()
        chain = self._chain()

        def _fake_request(
            method: str,
            base_url: str,
            entry_point: str,
            params: dict[str, str],
            headers: dict[str, str],
            body: str | None,
            timeout: int = 15,
            **kwargs: object,
        ) -> ProbeResponse:
            _ = (method, headers, body, timeout, kwargs)
            url = f"{base_url}{entry_point}"
            q_val = str((params or {}).get("q", ""))
            is_sqli = "OR" in q_val or "'" in q_val
            if ":8080" in base_url:
                return ProbeResponse(url=url, status=403, body="403 Forbidden")
            return ProbeResponse(url=url, status=200 if is_sqli else 400, body="ok")

        with patch.object(sb, "_request", side_effect=_fake_request):
            obs_static = sb.replay_task(
                chain,
                VerificationTask(
                    intent_id="t-static",
                    chain_id=chain.chain_id,
                    gate_id="gate-p3-waf",
                ),
            )
            self.assertEqual(obs_static.outcome, ObservationOutcome.BLOCKED)
            self.assertTrue(obs_static.runtime_artifacts["canonical_payload_match"])

            obs_working_override = sb.replay_task(
                chain,
                VerificationTask(
                    intent_id="t-working",
                    chain_id=chain.chain_id,
                    gate_id="gate-p3-waf",
                    probe_overrides={"payload": "1' OR 1=1--"},
                ),
            )
            self.assertEqual(obs_working_override.outcome, ObservationOutcome.BLOCKED)
            self.assertTrue(obs_working_override.runtime_artifacts["waf_blocked"])
            self.assertTrue(obs_working_override.runtime_artifacts["sink_triggered"])
            self.assertTrue(obs_working_override.runtime_artifacts["canonical_payload_match"])

            obs_mutated = sb.replay_task(
                chain,
                VerificationTask(
                    intent_id="t-mutated",
                    chain_id=chain.chain_id,
                    gate_id="gate-p3-waf",
                    probe_overrides={"payload": "benign-mutation"},
                ),
            )
            self.assertEqual(obs_mutated.outcome, ObservationOutcome.BLOCKED)
            self.assertFalse(obs_mutated.runtime_artifacts["sink_triggered"])
            self.assertFalse(obs_mutated.runtime_artifacts["canonical_payload_match"])


class QueryGraphToolBoundedOutputTests(unittest.TestCase):
    def test_query_graph_caps_nodes_and_truncates_long_attributes(self) -> None:
        store = SecurityGraph()
        for i in range(80):
            store.upsert_node(
                SecurityNode(
                    node_id=f"vuln:{i}",
                    node_type=NodeType.VULNERABILITY,
                    layer=ControlLayer.HOST,
                    name=f"CVE-2026-{i:04d}",
                    attributes={"description": "X" * 400},
                    project_id="proj-l3",
                )
            )
        tool = QueryGraphTool(store, project_id="proj-l3", redactor=RegexRedactor())
        default_res = tool.execute({})
        self.assertEqual(default_res["total_count"], 80)
        self.assertEqual(default_res["count"], 50)
        self.assertTrue(default_res["truncated"])
        self.assertLessEqual(len(default_res["nodes"][0]["attributes"]["description"]), 200)

        limited_res = tool.execute({"limit": 10})
        self.assertEqual(limited_res["total_count"], 80)
        self.assertEqual(limited_res["count"], 10)
        self.assertTrue(limited_res["truncated"])


class StrategistPromptAndWafInspectCompactionTests(unittest.TestCase):
    def test_summarize_chain_bounds_blast_radius_and_prioritizes_non_cve_nodes(self) -> None:
        blast_ids = [f"vuln:cve-{i:04d}" for i in range(120)] + [
            "juice-shop-db",
            "host-wallfacer-target",
            "edr-agent-004",
        ]
        chain = AttackChain(
            chain_id="chain:l3:blast",
            target_node_id="sink:sqli",
            path_node_ids=["sink:sqli"],
            blast_radius_node_ids=blast_ids,
            project_id="proj-l3",
        )
        summary = ThreatStrategistAgent._summarize_chain(chain)
        self.assertEqual(summary["blast_radius_count"], 123)
        self.assertEqual(len(summary["blast_radius_node_ids"]), 25)
        self.assertEqual(summary["omitted_blast_radius_count"], 98)
        self.assertEqual(
            summary["blast_radius_node_ids"][:3],
            ["juice-shop-db", "host-wallfacer-target", "edr-agent-004"],
        )

    def test_inspect_waf_rules_bounds_rule_count_and_compacts_attributes(self) -> None:
        store = SecurityGraph()
        store.upsert_node(
            SecurityNode(
                node_id="waf-crs",
                node_type=NodeType.WAF_POLICY,
                layer=ControlLayer.WAF,
                name="CRS WAF",
                attributes={"mode": "block"},
                project_id="proj-l3",
            )
        )
        for i in range(40):
            rid = f"rule-{i:03d}"
            store.upsert_node(
                SecurityNode(
                    node_id=rid,
                    node_type=NodeType.WAF_RULE,
                    layer=ControlLayer.WAF,
                    name=rid,
                    attributes={"rule_id": f"942{i:03d}", "operator": "@rx " + ("R" * 400)},
                    project_id="proj-l3",
                )
            )
            store.upsert_edge(
                SecurityEdge(
                    source_id="waf-crs",
                    target_id=rid,
                    relation=RelationType.HAS_RULE,
                    project_id="proj-l3",
                )
            )

        tool = InspectWafRulesTool(store, project_id="proj-l3", redactor=RegexRedactor())
        default_res = tool.execute({"policy_id": "waf-crs"})
        pol = default_res["policies"][0]
        self.assertEqual(pol["total_rules_count"], 40)
        self.assertEqual(len(pol["rules"]), 25)
        self.assertTrue(pol["truncated"])
        self.assertLessEqual(len(pol["rules"][0]["attributes"]["operator"]), 200)

        limited_res = tool.execute({"policy_id": "waf-crs", "limit": 5})
        pol_limited = limited_res["policies"][0]
        self.assertEqual(pol_limited["total_rules_count"], 40)
        self.assertEqual(len(pol_limited["rules"]), 5)
        self.assertTrue(pol_limited["truncated"])


class IncludeMitigatedCollaborationTests(unittest.TestCase):
    def test_include_mitigated_verifies_open_waf_gate_on_mitigated_chain(self) -> None:
        store = SecurityGraph()
        sandbox = LocalRuleSandbox(store, project_id="proj-l3")

        def _make_mitigated_chain() -> AttackChain:
            chain = AttackChain(
                chain_id="chain:l3:mitigated",
                target_node_id="sink:sqli",
                path_node_ids=["sink:sqli"],
                project_id="proj-l3",
                exploit_hypothesis=ExploitHypothesis(
                    vuln_type="SQLi",
                    vector="HTTP probe",
                    entry_point="/rest/products/search",
                    minimal_payload="1' OR 1=1--",
                ),
                gates=[
                    ControlGate(
                        gate_id="gate-p1-edr",
                        layer=ControlLayer.EDR,
                        stage=KillChainStage.EDR_EVASION,
                        description="Wazuh block",
                        verdict=GateVerdict.BLOCKED,
                        evidences=[
                            Evidence(
                                source="edr-snapshot",
                                location="wazuh-agent-004",
                                summary="policy_mode=block",
                            )
                        ],
                    ),
                    ControlGate(
                        gate_id="gate-p3-waf",
                        layer=ControlLayer.WAF,
                        stage=KillChainStage.WAF_BYPASS,
                        description="Static candidate rules",
                        verdict=GateVerdict.PARTIAL,
                        evidences=[
                            Evidence(
                                source="waf-secrule",
                                location="waf-crs",
                                summary="Candidate rules",
                            )
                        ],
                    ),
                ],
            )
            chain.refresh_status()
            self.assertEqual(chain.status, ChainStatus.MITIGATED)
            return chain

        # Default behavior preserves P1 pruning (0 tasks).
        coord_default = AsyncCollaborationCoordinator(store, project_id="proj-l3", sandbox=sandbox)
        report_default = coord_default.run_sync(initial_chains=[_make_mitigated_chain()])
        self.assertEqual(len(report_default.tasks), 0)

        # Explicit include_mitigated=True verifies the open PARTIAL WAF gate.
        coord_verify = AsyncCollaborationCoordinator(store, project_id="proj-l3", sandbox=sandbox)
        report_verify = coord_verify.run_sync(
            initial_chains=[_make_mitigated_chain()],
            include_mitigated=True,
        )
        self.assertGreater(len(report_verify.tasks), 0)
        waf_gate = next(
            g for g in report_verify.chains[0].gates if g.gate_id == "gate-p3-waf"
        )
        # S5-3: LocalRuleSandbox (L0) MUST NOT emit SANDBOX_CONFIRMED.
        self.assertEqual(waf_gate.verification_level, VerificationLevel.STATIC_ANALYSIS)
        self.assertEqual(waf_gate.verdict, GateVerdict.BYPASSED)


if __name__ == "__main__":
    unittest.main()
