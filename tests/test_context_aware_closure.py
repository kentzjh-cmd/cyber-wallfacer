"""Unit tests for context-aware MinimalCostClosurePlanner remediation tailoring."""

from __future__ import annotations

import unittest
from unittest.mock import patch

from wallfacer.closure import MinimalCostClosurePlanner
from wallfacer.graph import SecurityGraph
from wallfacer.models import (
    AttackChain,
    ChainStatus,
    ControlGate,
    ControlLayer,
    Evidence,
    ExploitHypothesis,
    GateVerdict,
    KillChainStage,
    NodeType,
    ProofOfClosureResult,
    RemediationOption,
    SecurityNode,
    VerificationConfig,
    WorkspaceConfig,
)
from wallfacer.service.pipeline import WorkspacePipelineService
from wallfacer.workspace.manager import LocalWorkspaceManager


def _sample_graph_and_chain(*, waf_provider: str = "coraza", container: bool = True) -> tuple[SecurityGraph, AttackChain]:
    graph = SecurityGraph()
    pid = "ctx-proj"
    ep = SecurityNode(
        node_id="ep:get:/redirect",
        node_type=NodeType.CODE_ENDPOINT,
        layer=ControlLayer.CODE,
        name="GET /redirect",
        attributes={
            "method": "GET",
            "path": "/redirect",
            "framework": "express",
            "handler": "performRedirect",
            "query_params": ["to"],
        },
        project_id=pid,
    )
    sink = SecurityNode(
        node_id="sink:redir",
        node_type=NodeType.CODE_SINK,
        layer=ControlLayer.CODE,
        name="open_redirect",
        attributes={
            "file": "routes/redirect.ts",
            "line": 18,
            "vuln_type": "open_redirect",
        },
        project_id=pid,
    )
    waf_pol = SecurityNode(
        node_id="waf-1",
        node_type=NodeType.WAF_POLICY,
        layer=ControlLayer.WAF,
        name="WAF",
        attributes={"provider": waf_provider},
        project_id=pid,
    )
    edr_pol = SecurityNode(
        node_id="edr-wazuh",
        node_type=NodeType.EDR_POLICY,
        layer=ControlLayer.EDR,
        name="Wazuh",
        attributes={"provider": "wazuh", "policy_mode": "detect_only"},
        project_id=pid,
    )
    workload = SecurityNode(
        node_id="ctr-app",
        node_type=NodeType.CONTAINER if container else NodeType.CLOUD_RESOURCE,
        layer=ControlLayer.CLOUD,
        name="app",
        attributes={} if container else {"provider": "aws", "resource_type": "aws_ecs"},
        project_id=pid,
    )
    for node in (ep, sink, waf_pol, edr_pol, workload):
        graph.upsert_node(node)

    ev = [Evidence(source="test", location="test", summary="bypassed")]
    chain = AttackChain(
        chain_id=f"{pid}:sink:redir:1",
        target_node_id="sink:redir",
        anchor_node_id="sink:redir",
        path_node_ids=["waf-1", "ep:get:/redirect", "sink:redir"],
        blast_radius_node_ids=["ctr-app", "edr-wazuh"],
        gates=[
            ControlGate(
                gate_id="gate-p1-edr",
                priority=1,
                layer=ControlLayer.EDR,
                stage=KillChainStage.EDR_EVASION,
                node_id="edr-wazuh",
                description="EDR",
                verdict=GateVerdict.BYPASSED,
                evidences=list(ev),
            ),
            ControlGate(
                gate_id="gate-p3-perim",
                priority=3,
                layer=ControlLayer.CLOUD,
                stage=KillChainStage.PERIMETER_EXPOSURE,
                node_id="ctr-app",
                description="Perimeter",
                verdict=GateVerdict.BYPASSED,
                evidences=list(ev),
            ),
            ControlGate(
                gate_id="gate-p3-waf",
                priority=3,
                layer=ControlLayer.WAF,
                stage=KillChainStage.WAF_BYPASS,
                node_id="waf-1",
                description="WAF",
                verdict=GateVerdict.BYPASSED,
                evidences=list(ev),
            ),
            ControlGate(
                gate_id="gate-p3-init",
                priority=3,
                layer=ControlLayer.CODE,
                stage=KillChainStage.INITIAL_ACCESS,
                node_id="sink:redir",
                description="Code sink",
                verdict=GateVerdict.BYPASSED,
                evidences=list(ev),
            ),
        ],
        project_id=pid,
        exploit_hypothesis=ExploitHypothesis(
            vuln_type="OPEN_REDIRECT",
            vector="query:to",
            entry_point="/redirect",
        ),
    )
    chain.refresh_status()
    return graph, chain


class ContextAwareClosureTests(unittest.TestCase):
    def test_backward_compatible_without_store(self) -> None:
        _graph, chain = _sample_graph_and_chain()
        options = MinimalCostClosurePlanner().plan_remediations(chain)
        self.assertGreaterEqual(len(options), 4)
        self.assertEqual(options[0].action_type, "waf_virtual_patch")

    def test_tailors_waf_code_edr_and_container_patches_from_graph(self) -> None:
        graph, chain = _sample_graph_and_chain(waf_provider="coraza", container=True)
        options = MinimalCostClosurePlanner().plan_remediations(chain, store=graph)
        by_action = {o.action_type: o for o in options}

        self.assertIn("ARGS:to", by_action["waf_virtual_patch"].patch_preview)
        self.assertIn("/redirect", by_action["waf_virtual_patch"].patch_preview)

        self.assertIn("<active-response>", by_action["edr_policy_harden"].patch_preview)
        self.assertIn("firewall-drop", by_action["edr_policy_harden"].patch_preview)

        self.assertIn("routes/redirect.ts:18", by_action["code_patch"].patch_preview)
        self.assertIn("ALLOWLIST", by_action["code_patch"].patch_preview)

        self.assertIn("127.0.0.1", by_action["sg_tighten"].patch_preview)
        self.assertNotIn("aws_security_group_rule", by_action["sg_tighten"].patch_preview)

    def test_safeline_waf_emits_safeline_json_patch(self) -> None:
        graph, chain = _sample_graph_and_chain(waf_provider="safeline", container=False)
        options = MinimalCostClosurePlanner().plan_remediations(chain, store=graph)
        waf_opt = next(o for o in options if o.action_type == "waf_virtual_patch")
        self.assertIn("safeline", waf_opt.title.lower())
        self.assertIn('"param": "to"', waf_opt.patch_preview)


class CliCloseChainsResourceTests(unittest.TestCase):
    """Regression tests for this domain."""

    def test_close_chains_closes_owned_sandbox(self) -> None:
        closed = {"count": 0}

        class _ClosableSandbox:
            def close(self) -> None:
                closed["count"] += 1

        stub_opt = RemediationOption(
            layer=ControlLayer.WAF,
            title="Block in WAF",
            action_type="waf_rule",
            estimated_cost=1.0,
        )

        class _StubPlanner:
            def plan_remediations(
                self, chain: AttackChain, store: object = None
            ) -> list[RemediationOption]:
                return [stub_opt]

            def close_chain(
                self, chain: AttackChain, opt: RemediationOption, sandbox: object
            ) -> ProofOfClosureResult:
                return ProofOfClosureResult(
                    chain_id=chain.chain_id,
                    remediation=opt,
                    closed=True,
                    evidences=(Evidence("test", "loc", "ok"),),
                )

        store = SecurityGraph()
        chain = AttackChain(
            chain_id="c1",
            project_id="p1",
            target_node_id="sink:1",
            path_node_ids=("sink:1",),
            status=ChainStatus.EXPLOITABLE,
            gates=[
                ControlGate(
                    gate_id="g1",
                    priority=1,
                    stage=KillChainStage.INITIAL_ACCESS,
                    layer=ControlLayer.WAF,
                    verdict=GateVerdict.BYPASSED,
                    description="WAF bypassed",
                )
            ],
        )
        ws = WorkspaceConfig(
            project_id="p1",
            name="p1",
            root_dir=".",
            verification=VerificationConfig(sandbox="twin"),
        )
        service = WorkspacePipelineService(LocalWorkspaceManager())
        service.planner = _StubPlanner()  # type: ignore[assignment]
        with patch(
            "wallfacer.service.pipeline.build_workspace_sandbox",
            return_value=_ClosableSandbox(),
        ):
            _, proofs = service.close_chains(ws, store, [chain], apply_sandbox=True)
        self.assertEqual(len(proofs), 1)
        self.assertEqual(closed["count"], 1)


if __name__ == "__main__":
    unittest.main()
