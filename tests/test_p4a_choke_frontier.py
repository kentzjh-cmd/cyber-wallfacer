"""P4-A regression tests: Choke Point binding to least-resistance frontier & role tiers."""

from __future__ import annotations

import unittest

from wallfacer.cli.render import _render_report
from wallfacer.closure import (
    MinimalCostClosurePlanner,
    rank_choke_points,
    render_choke_points_markdown,
)
from wallfacer.deduction.frontier import build_frontier_choke_inputs
from wallfacer.graph import SecurityGraph
from wallfacer.models import (
    AttackChain,
    ChainStatus,
    ControlGate,
    ControlLayer,
    Evidence,
    ExploitHypothesis,
    GateApplicability,
    GateVerdict,
    GraphProvenance,
    ImpactLevel,
    KillChainStage,
    NodeType,
    RelationType,
    SecurityEdge,
    SecurityNode,
    VerificationLevel,
)
from wallfacer.workspace import WorkspaceStatus


def _confirmed_bypass_gate(
    gate_id: str,
    layer: ControlLayer,
    stage: KillChainStage,
    node_id: str | None = None,
    applicability: GateApplicability = GateApplicability.APPLICABLE,
) -> ControlGate:
    return ControlGate(
        gate_id=gate_id,
        layer=layer,
        stage=stage,
        description="Confirmed bypass",
        verdict=GateVerdict.BYPASSED,
        verification_level=VerificationLevel.SANDBOX_CONFIRMED,
        applicability=applicability,
        node_id=node_id,
        evidences=[
            Evidence(
                source="sandbox:stateful-session",
                location="receipt:rcpt-p4a-001",
                summary='HTTP 200 quote="confirmed"',
            )
        ],
    )


class TestP4AChokePointFrontierBinding(unittest.TestCase):
    """Verify Top 1-2 Choke Points converge on empirically confirmed least-resistance roots."""

    def test_dolibarr_benchmark_graph_surfaces_install_step1_and_test_buttons_top(self) -> None:
        graph = SecurityGraph()
        pid = "dolibarr"

        # 1. /install/step1.php (Tier 0 anonymous, sandbox_confirmed exploitable) + writable conf.php
        ep_install = SecurityNode(
            node_id="ep:get:/install/step1.php",
            node_type=NodeType.CODE_ENDPOINT,
            layer=ControlLayer.CODE,
            name="GET /install/step1.php",
            attributes={
                "method": "GET",
                "route": "/install/step1.php",
                "file": "htdocs/install/step1.php",
                "line": 31,
                "auth_required": False,
            },
            project_id=pid,
        )
        ctrl_conf = SecurityNode(
            node_id="baseline:conf-php-writable",
            node_type=NodeType.BASELINE_CONTROL,
            layer=ControlLayer.HOST,
            name="/opt/dolibarr/htdocs/conf/conf.php writable by www-data",
            attributes={"path": "/opt/dolibarr/htdocs/conf/conf.php"},
            project_id=pid,
        )
        sink_install = SecurityNode(
            node_id="sink:stateful:install-step1",
            node_type=NodeType.CODE_SINK,
            layer=ControlLayer.CODE,
            name="write_conf_file",
            provenance=GraphProvenance.AGENT_ANCHORED,
            attributes={"vuln_type": "unauthenticated_file_write", "severity": "critical"},
            project_id=pid,
        )

        # 2. /admin/tools/ui/components/test_buttons.php (Tier 0 anonymous, sandbox_confirmed exploitable)
        ep_test_buttons = SecurityNode(
            node_id="ep:get:/admin/tools/ui/components/test_buttons.php",
            node_type=NodeType.CODE_ENDPOINT,
            layer=ControlLayer.CODE,
            name="GET /admin/tools/ui/components/test_buttons.php",
            attributes={
                "method": "GET",
                "route": "/admin/tools/ui/components/test_buttons.php",
                "file": "htdocs/admin/tools/ui/components/test_buttons.php",
                "line": 22,
                "auth_required": False,
            },
            project_id=pid,
        )
        sink_test_buttons = SecurityNode(
            node_id="sink:stateful:test-buttons",
            node_type=NodeType.CODE_SINK,
            layer=ControlLayer.CODE,
            name="NOLOGIN admin UI exposure",
            provenance=GraphProvenance.AGENT_ANCHORED,
            attributes={"vuln_type": "auth_bypass", "severity": "high"},
            project_id=pid,
        )

        # 3. Unverified Tier 2 admin-only noise chain (should NOT outrank Tier 0 confirmed roots)
        ep_admin_noise = SecurityNode(
            node_id="ep:post:/admin/system/about.php",
            node_type=NodeType.CODE_ENDPOINT,
            layer=ControlLayer.CODE,
            name="POST /admin/system/about.php",
            attributes={"auth_required": True, "auth_level": "admin"},
            project_id=pid,
        )
        waf_generic = SecurityNode(
            node_id="waf:generic-edge",
            node_type=NodeType.WAF_POLICY,
            layer=ControlLayer.WAF,
            name="Generic Edge WAF",
            project_id=pid,
        )
        sink_noise = SecurityNode(
            node_id="sink:collector:admin-noise",
            node_type=NodeType.CODE_SINK,
            layer=ControlLayer.CODE,
            name="Static candidate",
            provenance=GraphProvenance.COLLECTOR,
            attributes={"vuln_type": "unknown", "severity": "medium"},
            project_id=pid,
        )

        for n in (
            ep_install,
            ctrl_conf,
            sink_install,
            ep_test_buttons,
            sink_test_buttons,
            ep_admin_noise,
            waf_generic,
            sink_noise,
        ):
            graph.upsert_node(n)

        for src, dst, rel in (
            (ep_install.node_id, sink_install.node_id, RelationType.CALLS),
            (ep_test_buttons.node_id, sink_test_buttons.node_id, RelationType.CALLS),
            (waf_generic.node_id, ep_admin_noise.node_id, RelationType.EXPOSES),
            (ep_admin_noise.node_id, sink_noise.node_id, RelationType.CALLS),
        ):
            graph.upsert_edge(
                SecurityEdge(source_id=src, target_id=dst, relation=rel, project_id=pid)
            )

        chain_install = AttackChain(
            chain_id="dolibarr:install-step1:1",
            project_id=pid,
            target_node_id=sink_install.node_id,
            anchor_node_id=sink_install.node_id,
            path_node_ids=[ep_install.node_id, sink_install.node_id],
            impact_level=ImpactLevel.CRITICAL,
            status=ChainStatus.EXPLOITABLE,
            verification_level=VerificationLevel.SANDBOX_CONFIRMED,
            exploit_hypothesis=ExploitHypothesis(
                vuln_type="unauthenticated_file_write",
                vector="GET /install/step1.php",
                entry_point="/install/step1.php",
            ),
            gates=[
                _confirmed_bypass_gate(
                    "gate-p3-auth",
                    ControlLayer.CODE,
                    KillChainStage.INITIAL_ACCESS,
                    node_id=ep_install.node_id,
                ),
                _confirmed_bypass_gate(
                    "gate-p2-conf-perm",
                    ControlLayer.HOST,
                    KillChainStage.PRIVILEGE_ESCALATION,
                    node_id=ctrl_conf.node_id,
                ),
            ],
        )

        chain_test_buttons = AttackChain(
            chain_id="dolibarr:test-buttons:1",
            project_id=pid,
            target_node_id=sink_test_buttons.node_id,
            anchor_node_id=sink_test_buttons.node_id,
            path_node_ids=[ep_test_buttons.node_id, sink_test_buttons.node_id],
            impact_level=ImpactLevel.HIGH,
            status=ChainStatus.EXPLOITABLE,
            verification_level=VerificationLevel.SANDBOX_CONFIRMED,
            exploit_hypothesis=ExploitHypothesis(
                vuln_type="auth_bypass",
                vector="GET /admin/tools/ui/components/test_buttons.php",
                entry_point="/admin/tools/ui/components/test_buttons.php",
            ),
            gates=[
                _confirmed_bypass_gate(
                    "gate-p3-auth",
                    ControlLayer.CODE,
                    KillChainStage.INITIAL_ACCESS,
                    node_id=ep_test_buttons.node_id,
                ),
                ControlGate(
                    gate_id="gate-p3-waf",
                    layer=ControlLayer.WAF,
                    stage=KillChainStage.WAF_BYPASS,
                    description="WAF blind to NOLOGIN bypass",
                    verdict=GateVerdict.UNKNOWN,
                    applicability=GateApplicability.BLIND,
                ),
            ],
        )

        chain_noise = AttackChain(
            chain_id="dolibarr:admin-noise:1",
            project_id=pid,
            target_node_id=sink_noise.node_id,
            anchor_node_id=sink_noise.node_id,
            path_node_ids=[waf_generic.node_id, ep_admin_noise.node_id, sink_noise.node_id],
            impact_level=ImpactLevel.MEDIUM,
            status=ChainStatus.NEEDS_SANDBOX_CHECK,
            verification_level=VerificationLevel.STATIC_ANALYSIS,
            gates=[
                ControlGate(
                    gate_id="gate-p3-waf",
                    layer=ControlLayer.WAF,
                    stage=KillChainStage.WAF_BYPASS,
                    description="Unverified WAF",
                    verdict=GateVerdict.PARTIAL,
                    node_id=waf_generic.node_id,
                )
            ],
        )

        chains = [chain_noise, chain_test_buttons, chain_install]
        f_scores, f_tags = build_frontier_choke_inputs(
            chains,
            graph,
            project_id=pid,
            available_auth_profiles=("anonymous", "viewer", "admin"),
            auth_profile_tiers={"anonymous": "anonymous", "viewer": "low_priv", "admin": "privileged"},
        )
        cps = MinimalCostClosurePlanner().plan_choke_points(
            chains,
            store=graph,
            top_n=3,
            frontier_scores=f_scores,
            frontier_tags=f_tags,
        )

        self.assertGreaterEqual(len(cps), 2)
        top2_ids = {cps[0].node_id, cps[1].node_id}
        self.assertEqual(
            top2_ids,
            {ep_install.node_id, ep_test_buttons.node_id},
        )
        self.assertGreater(cps[0].frontier_risk_reduction, 0.0)
        self.assertGreaterEqual(cps[0].top_frontier_chains_cut, 1)
        self.assertIn("/install/step1.php", cps[0].target_summary)
        # Confirmed Tier-0 roots must strictly outrank unverified Tier-2 admin noise
        self.assertGreater(cps[0].leverage_score, cps[-1].leverage_score)

    def test_ruoyi_benchmark_graph_surfaces_notice_idor_top(self) -> None:
        graph = SecurityGraph()
        pid = "java-lab"

        ep_notice = SecurityNode(
            node_id="ep:get:/system/notice/{noticeId}",
            node_type=NodeType.CODE_ENDPOINT,
            layer=ControlLayer.CODE,
            name="GET /system/notice/{noticeId}",
            attributes={
                "method": "GET",
                "route": "/system/notice/{noticeId}",
                "handler_file": "ruoyi-admin/src/main/java/com/ruoyi/web/controller/system/SysNoticeController.java",
                "handler_start_line": 45,
                "auth_required": True,
                "auth_level": "authenticated",
            },
            project_id=pid,
        )
        sink_notice = SecurityNode(
            node_id="java-lab:sink:notice-idor",
            node_type=NodeType.CODE_SINK,
            layer=ControlLayer.CODE,
            name="SysNoticeController.getInfo",
            provenance=GraphProvenance.AGENT_ANCHORED,
            attributes={"vuln_type": "idor", "severity": "high"},
            project_id=pid,
        )
        waf_crs = SecurityNode(
            node_id="waf:owasp-crs",
            node_type=NodeType.WAF_POLICY,
            layer=ControlLayer.WAF,
            name="OWASP CRS v4",
            attributes={"rule_count": 796},
            project_id=pid,
        )
        ep_admin = SecurityNode(
            node_id="ep:post:/system/config",
            node_type=NodeType.CODE_ENDPOINT,
            layer=ControlLayer.CODE,
            name="POST /system/config",
            attributes={"auth_required": True, "auth_level": "admin"},
            project_id=pid,
        )
        sink_admin = SecurityNode(
            node_id="java-lab:sink:admin-only",
            node_type=NodeType.CODE_SINK,
            layer=ControlLayer.CODE,
            name="Admin config update",
            provenance=GraphProvenance.COLLECTOR,
            attributes={"vuln_type": "sqli", "severity": "medium"},
            project_id=pid,
        )

        for n in (ep_notice, sink_notice, waf_crs, ep_admin, sink_admin):
            graph.upsert_node(n)
        graph.upsert_edge(
            SecurityEdge(
                source_id=ep_notice.node_id,
                target_id=sink_notice.node_id,
                relation=RelationType.CALLS,
                project_id=pid,
            )
        )
        graph.upsert_edge(
            SecurityEdge(
                source_id=waf_crs.node_id,
                target_id=ep_admin.node_id,
                relation=RelationType.EXPOSES,
                project_id=pid,
            )
        )
        graph.upsert_edge(
            SecurityEdge(
                source_id=ep_admin.node_id,
                target_id=sink_admin.node_id,
                relation=RelationType.CALLS,
                project_id=pid,
            )
        )

        chain_notice = AttackChain(
            chain_id="java-lab:sink:notice-idor:1",
            project_id=pid,
            target_node_id=sink_notice.node_id,
            anchor_node_id=sink_notice.node_id,
            path_node_ids=[ep_notice.node_id, sink_notice.node_id],
            impact_level=ImpactLevel.HIGH,
            status=ChainStatus.EXPLOITABLE,
            verification_level=VerificationLevel.SANDBOX_CONFIRMED,
            exploit_hypothesis=ExploitHypothesis(
                vuln_type="idor",
                vector="GET /system/notice/1 as operator-console",
                entry_point="/system/notice/{noticeId}",
            ),
            gates=[
                _confirmed_bypass_gate(
                    "gate-p3-auth",
                    ControlLayer.CODE,
                    KillChainStage.INITIAL_ACCESS,
                    node_id=ep_notice.node_id,
                ),
                ControlGate(
                    gate_id="gate-p3-waf",
                    layer=ControlLayer.WAF,
                    stage=KillChainStage.WAF_BYPASS,
                    description="WAF blind to IDOR",
                    verdict=GateVerdict.BYPASSED,
                    verification_level=VerificationLevel.SANDBOX_CONFIRMED,
                    applicability=GateApplicability.BLIND,
                    node_id=waf_crs.node_id,
                ),
            ],
        )

        chain_admin = AttackChain(
            chain_id="java-lab:sink:admin-only:1",
            project_id=pid,
            target_node_id=sink_admin.node_id,
            anchor_node_id=sink_admin.node_id,
            path_node_ids=[waf_crs.node_id, ep_admin.node_id, sink_admin.node_id],
            impact_level=ImpactLevel.MEDIUM,
            status=ChainStatus.NEEDS_SANDBOX_CHECK,
            verification_level=VerificationLevel.STATIC_ANALYSIS,
            gates=[
                ControlGate(
                    gate_id="gate-p3-waf",
                    layer=ControlLayer.WAF,
                    stage=KillChainStage.WAF_BYPASS,
                    description="Unverified WAF",
                    verdict=GateVerdict.PARTIAL,
                    node_id=waf_crs.node_id,
                ),
            ],
        )

        chains = [chain_admin, chain_notice]
        f_scores, f_tags = build_frontier_choke_inputs(
            chains,
            graph,
            project_id=pid,
            available_auth_profiles=("operator-console", "admin-console"),
            auth_profile_tiers={"operator-console": "low_priv", "admin-console": "privileged"},
        )
        cps = rank_choke_points(
            chains,
            store=graph,
            top_n=3,
            frontier_scores=f_scores,
            frontier_tags=f_tags,
        )

        self.assertGreaterEqual(len(cps), 1)
        self.assertEqual(cps[0].node_id, ep_notice.node_id)
        self.assertGreater(cps[0].frontier_risk_reduction, 0.0)
        self.assertEqual(cps[0].top_frontier_chains_cut, 1)
        self.assertIn("SysNoticeController.java:45", cps[0].target_summary)

        # Markdown & CLI report must prominently lead with Top Priority Fixes & frontier cut
        md = render_choke_points_markdown(cps)
        self.assertIn("Top Priority Fixes", md)
        self.assertIn("Frontier Cut", md)
        self.assertIn("SysNoticeController.java:45", md)

        status = WorkspaceStatus(
            project_id=pid,
            workspace_name="java-lab",
            source_statuses={},
            node_count=5,
            edge_count=3,
            unaligned_node_ids=[],
            chain_counts_by_status={},
        )
        report_md = _render_report(status, chains, "markdown", choke_points=cps)
        self.assertIn("Top Priority Fixes", report_md)
        report_txt = _render_report(status, chains, "text", choke_points=cps)
        self.assertIn("frontier_cut=-", report_txt)

    def test_web_choke_points_payload_matches_cli_mcp_multi_role_tiers(self) -> None:
        from wallfacer.models import VerificationConfig, WorkspaceConfig
        from wallfacer.web.insights import build_choke_points_payload

        graph = SecurityGraph()
        pid = "multi-role-ws"
        ep_auth = SecurityNode(
            node_id="ep:get:/api/orders/{id}",
            node_type=NodeType.CODE_ENDPOINT,
            layer=ControlLayer.CODE,
            name="GET /api/orders/{id}",
            attributes={"auth_required": True, "auth_level": "authenticated"},
            project_id=pid,
        )
        sink_idor = SecurityNode(
            node_id="sink:idor:orders",
            node_type=NodeType.CODE_SINK,
            layer=ControlLayer.CODE,
            name="Orders IDOR",
            provenance=GraphProvenance.AGENT_ANCHORED,
            attributes={"vuln_type": "idor", "severity": "high"},
            project_id=pid,
        )
        graph.upsert_node(ep_auth)
        graph.upsert_node(sink_idor)
        graph.upsert_edge(
            SecurityEdge(
                source_id=ep_auth.node_id,
                target_id=sink_idor.node_id,
                relation=RelationType.CALLS,
                project_id=pid,
            )
        )
        chain = AttackChain(
            chain_id="multi-role:idor:1",
            project_id=pid,
            target_node_id=sink_idor.node_id,
            anchor_node_id=sink_idor.node_id,
            path_node_ids=[ep_auth.node_id, sink_idor.node_id],
            impact_level=ImpactLevel.HIGH,
            status=ChainStatus.EXPLOITABLE,
            verification_level=VerificationLevel.SANDBOX_CONFIRMED,
            exploit_hypothesis=ExploitHypothesis(
                vuln_type="idor",
                vector="GET /api/orders/1",
                entry_point="/api/orders/{id}",
            ),
            gates=[
                _confirmed_bypass_gate(
                    "gate-p3-auth",
                    ControlLayer.CODE,
                    KillChainStage.INITIAL_ACCESS,
                    node_id=ep_auth.node_id,
                )
            ],
        )
        graph.save_chain(chain)

        ws = WorkspaceConfig(
            project_id=pid,
            name="MultiRole",
            root_dir=".",
            verification=VerificationConfig(
                sandbox="live",
                options={
                    "auth_profiles": {
                        "operator-console": {"login": {"path": "/login"}},
                        "admin-console": {"login": {"path": "/login"}},
                    }
                },
            ),
        )

        # CLI/MCP reference computation with explicit multi-role tiers
        f_scores, f_tags = build_frontier_choke_inputs(
            [chain],
            graph,
            project_id=pid,
            available_auth_profiles=("operator-console", "admin-console"),
            auth_profile_tiers={"operator-console": "low_priv", "admin-console": "privileged"},
        )
        cli_cps = rank_choke_points(
            [chain], store=graph, top_n=5, frontier_scores=f_scores, frontier_tags=f_tags
        )

        web_payload = build_choke_points_payload(
            ws,
            graph,
            graph.list_nodes(project_id=pid),
            [chain],
            top_n=5,
        )
        self.assertEqual(len(web_payload["choke_points"]), 1)
        web_cp = web_payload["choke_points"][0]
        self.assertEqual(web_cp["node_id"], cli_cps[0].node_id)
        self.assertEqual(web_cp["frontier_risk_reduction"], cli_cps[0].frontier_risk_reduction)
        self.assertEqual(web_cp["leverage_score"], cli_cps[0].leverage_score)


if __name__ == "__main__":
    unittest.main()
