"""Tests for FindingCritic, objective evidence confidence tiers, and canonical deduplication."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from wallfacer.agentcore import ScriptedLLMClient
from wallfacer.cli.render import render_report
from wallfacer.deduction.code_audit import CodeAuditAgent
from wallfacer.deduction.finding_critic import FindingCritic
from wallfacer.graph import SecurityGraph
from wallfacer.guardrails import (
    CodeAuditSessionState,
    EvidenceTier,
    canonical_finding_key,
    deduplicate_agent_findings,
    evaluate_finding_confidence,
    is_bootstrap_or_operator_env_path,
    is_refuted_finding_node,
)
from wallfacer.models import (
    ControlLayer,
    GraphProvenance,
    NodeType,
    ReviewStatus,
    SecurityNode,
)
from wallfacer.sandbox.receipt import HttpReceipt
from wallfacer.service.actions.graph_write_actions import action_record_code_finding
from wallfacer.service.actions.session_finding_actions import action_record_stateful_finding
from wallfacer.service.decision_report import build_decision_report
from wallfacer.workspace import WorkspaceStatus


class _StubSessionRunner:
    """Minimal HttpSessionRunner returning pre-seeded receipts."""

    def __init__(self, receipts: list[HttpReceipt]) -> None:
        self._by_id = {r.receipt_id: r for r in receipts}

    def receipt_resolver(self):
        return lambda rid: self._by_id.get(rid)


class TestConfidenceAndDedup(unittest.TestCase):
    def test_bootstrap_path_and_objective_tiers(self) -> None:
        self.assertTrue(is_bootstrap_or_operator_env_path("repos/docs/docs-importer/env.sh"))
        self.assertTrue(is_bootstrap_or_operator_env_path("docker/docker-entrypoint.sh"))
        self.assertFalse(is_bootstrap_or_operator_env_path("src/UserResource.java"))

        env_node = SecurityNode(
            "sink:env",
            NodeType.CODE_SINK,
            ControlLayer.CODE,
            "env.sh sed interpolation",
            attributes={"file": "wallfacer-blind-java-teedy/repos/docs/docs-importer/env.sh", "line": 1},
            provenance=GraphProvenance.AGENT_ANCHORED,
            review_status=ReviewStatus.CONFIRMED,
        )
        env_conf = evaluate_finding_confidence(env_node)
        self.assertEqual(env_conf["evidence_tier"], EvidenceTier.HARDENING_HYPOTHESIS.value)
        self.assertEqual(env_conf["calibrated_confidence"], 0.50)

        runtime_node = SecurityNode(
            "sink:rt",
            NodeType.CODE_SINK,
            ControlLayer.CODE,
            "GET /api/user oracle",
            attributes={"file": "docs/UserResource.java", "line": 585, "receipt_ids": ["rcpt-1"]},
            provenance=GraphProvenance.AGENT_ANCHORED,
            review_status=ReviewStatus.CONFIRMED,
        )
        self.assertEqual(evaluate_finding_confidence(runtime_node)["evidence_tier"], "runtime_proven")
        self.assertEqual(evaluate_finding_confidence(runtime_node)["calibrated_confidence"], 0.95)

        critic_node = SecurityNode(
            "sink:cc",
            NodeType.CODE_SINK,
            ControlLayer.CODE,
            "UserDao.updatePassword",
            attributes={"file": "docs/UserDao.java", "line": 148, "critic_verdict": "confirmed"},
            provenance=GraphProvenance.AGENT_ANCHORED,
            review_status=ReviewStatus.CONFIRMED,
        )
        self.assertEqual(evaluate_finding_confidence(critic_node)["evidence_tier"], "code_confirmed")
        self.assertEqual(evaluate_finding_confidence(critic_node)["calibrated_confidence"], 0.85)

        unreviewed_node = SecurityNode(
            "sink:unrev",
            NodeType.CODE_SINK,
            ControlLayer.CODE,
            "Unreviewed claim",
            attributes={"file": "docs/Foo.java", "line": 20},
            provenance=GraphProvenance.AGENT_ANCHORED,
            review_status=ReviewStatus.CONFIRMED,
        )
        u_conf = evaluate_finding_confidence(unreviewed_node)
        self.assertEqual(u_conf["evidence_tier"], "hardening_hypothesis")
        self.assertEqual(u_conf["calibrated_confidence"], 0.65)
        self.assertTrue(u_conf["needs_critic"])

    def test_trailing_refuted_marker_and_decision_report_dedup(self) -> None:
        nodes = [
            SecurityNode(
                "sink:api:1",
                NodeType.CODE_SINK,
                ControlLayer.CODE,
                "GET /api/user oracle",
                attributes={"file": "docs/UserResource.java", "line": 586, "vuln_type": "unknown"},
                provenance=GraphProvenance.AGENT_ANCHORED,
                review_status=ReviewStatus.CONFIRMED,
            ),
            SecurityNode(
                "sink:stateful:rcpt-aaa",
                NodeType.CODE_SINK,
                ControlLayer.CODE,
                "GET /api/user anonymous oracle",
                attributes={
                    "file": "ws/repos/docs/UserResource.java",
                    "line": 585,
                    "vuln_type": "auth_bypass",
                    "receipt_ids": ["rcpt-aaa", "rcpt-bbb"],
                },
                provenance=GraphProvenance.AGENT_ANCHORED,
                review_status=ReviewStatus.CONFIRMED,
            ),
            SecurityNode(
                "sink:fp:trailing",
                NodeType.CODE_SINK,
                ControlLayer.CODE,
                "VideoFormatHandler ffmpeg (REFUTED)",
                attributes={"file": "docs/VideoFormatHandler.java", "line": 32},
                provenance=GraphProvenance.AGENT_ANCHORED,
                review_status=ReviewStatus.CONFIRMED,
            ),
        ]
        self.assertTrue(is_refuted_finding_node(nodes[2]))
        self.assertEqual(
            canonical_finding_key(nodes[0]),
            "docs/UserResource.java:585:generic",
        )
        self.assertEqual(
            canonical_finding_key(nodes[1]),
            "docs/UserResource.java:585:auth_bypass",
        )

        report = build_decision_report([], nodes=nodes)
        ad = report["agent_discoveries"]
        self.assertEqual(ad["raw_confirmed_count"], 2)
        self.assertEqual(ad["confirmed_count"], 1)
        self.assertEqual(ad["refuted_count"], 1)
        self.assertEqual(ad["by_tier"]["runtime_proven"], 1)
        winner = ad["confirmed"][0]
        self.assertEqual(winner["node_id"], "sink:stateful:rcpt-aaa")
        self.assertEqual(winner["duplicate_count"], 1)
        self.assertEqual(winner["receipt_count"], 2)

        # Standalone helper also merges receipts cleanly.
        merged = deduplicate_agent_findings(
            [
                {
                    "node_id": "sink:stateful:r1",
                    "canonical_key": "a.java:10:auth_bypass",
                    "evidence_tier": "runtime_proven",
                    "calibrated_confidence": 0.95,
                    "receipt_ids": ["r1"],
                },
                {
                    "node_id": "sink:stateful:r2",
                    "canonical_key": "a.java:10:auth_bypass",
                    "evidence_tier": "runtime_proven",
                    "calibrated_confidence": 0.95,
                    "receipt_ids": ["r2"],
                },
            ]
        )
        self.assertEqual(len(merged), 1)
        self.assertEqual(merged[0]["receipt_count"], 2)
        self.assertEqual(merged[0]["duplicate_count"], 1)

        # Markdown report displays Tier / Conf column and merged count.
        ws_status = WorkspaceStatus(project_id="p", workspace_name="ws")
        md = render_report(ws_status, [], fmt="markdown", nodes=nodes)
        self.assertIn("1 runtime-proven", md)
        self.assertIn("Tier / Conf", md)
        self.assertIn("`runtime_proven` (0.95)", md)
        self.assertIn("(+1 merged)", md)

    def test_write_time_dedup_and_trailing_refuted_in_actions(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src = root / "UserResource.java"
            src.write_text("line1\nline2\nline3\nline4\nline5\n", encoding="utf-8")
            store = SecurityGraph()
            session = CodeAuditSessionState()
            session.mark_read(src, 1, 5)

            # Trailing (REFUTED) stored directly as REFUTED + suppressed.
            ref_res = action_record_code_finding(
                store,
                "p",
                root,
                {
                    "file_path": "UserResource.java",
                    "start_line": 1,
                    "end_line": 2,
                    "vuln_type": "CMD_INJECTION",
                    "sink_name": "ProcessBuilder helper (REFUTED)",
                    "summary": "Fixed argv list, not exploitable.",
                    "evidence_refs": ["UserResource.java:1-2"],
                },
                session=session,
            ).data
            self.assertEqual(ref_res["review_status"], ReviewStatus.REFUTED.value)
            self.assertIsNone(ref_res["vuln_id"])
            ref_node = store.get_node(ref_res["sink_id"], project_id="p")
            assert ref_node is not None
            self.assertEqual(ref_node.review_status, ReviewStatus.REFUTED)
            self.assertTrue(ref_node.attributes.get("suppressed"))
            self.assertFalse(
                any(
                    n.node_type == NodeType.VULNERABILITY
                    for n in store.list_nodes(project_id="p")
                )
            )
            self.assertEqual(list(store.outgoing(ref_res["sink_id"], project_id="p")), [])

            # First finding recorded at lines 3-5.
            first = action_record_code_finding(
                store,
                "p",
                root,
                {
                    "file_path": "UserResource.java",
                    "start_line": 3,
                    "end_line": 5,
                    "vuln_type": "AUTH_BYPASS",
                    "sink_name": "GET /api/user oracle",
                    "summary": "Exposes default password flag.",
                    "evidence_refs": ["UserResource.java:3-5"],
                },
                session=session,
            ).data
            self.assertEqual(first["evidence_tier"], "hardening_hypothesis")

            # Stateful finding anchoring the same canonical bucket deduplicates into first node.
            rcpt = HttpReceipt(
                receipt_id="rcpt-001",
                method="GET",
                url="/api/user",
                request_headers=(),
                request_body="",
                status_code=200,
                response_headers=(),
                response_body_snippet='{"is_default_password":true}',
            )
            st_res = action_record_stateful_finding(
                _StubSessionRunner([rcpt]),  # type: ignore[arg-type]
                {
                    "title": "GET /api/user default password oracle",
                    "vuln_type": "AUTH_BYPASS",
                    "summary": "Live anonymous leak.",
                    "receipt_ids": ["rcpt-001"],
                    "evidence_refs": ["UserResource.java:3-4"],
                    "entry_point": "/api/user",
                },
                store=store,
                project_id="p",
                code_roots=(root,),
                code_session=session,
            ).data
            self.assertTrue(st_res["deduplicated"])
            self.assertEqual(st_res["node_id"], first["sink_id"])
            self.assertEqual(st_res["evidence_tier"], "runtime_proven")
            merged_node = store.get_node(first["sink_id"], project_id="p")
            assert merged_node is not None
            self.assertEqual(merged_node.attributes["receipt_ids"], ["rcpt-001"])

            # Specific canonical_key is preserved when stateful finding reports vuln_type="unknown".
            dao = root / "UserDao.java"
            dao.write_text("String sql = \"SELECT * FROM u WHERE id=\" + id;\n", encoding="utf-8")
            session.mark_read(dao, 1, 1)
            sqli = action_record_code_finding(
                store,
                "p",
                root,
                {
                    "file_path": "UserDao.java",
                    "start_line": 1,
                    "end_line": 1,
                    "vuln_type": "SQLI",
                    "sink_name": "Statement executeQuery",
                    "summary": "Concatenated SQL.",
                    "evidence_refs": ["UserDao.java:1-1"],
                },
                session=session,
            ).data
            sqli_before = store.get_node(sqli["sink_id"], project_id="p")
            assert sqli_before is not None
            self.assertEqual(sqli_before.attributes["canonical_key"], f"{root.name}/UserDao.java:0:sqli")
            rcpt2 = HttpReceipt(
                receipt_id="rcpt-002",
                method="GET",
                url="/api/sql",
                request_headers=(),
                request_body="",
                status_code=200,
                response_headers=(),
                response_body_snippet="sql syntax",
            )
            st_sqli = action_record_stateful_finding(
                _StubSessionRunner([rcpt2]),  # type: ignore[arg-type]
                {
                    "title": "GET /api/sql error",
                    "vuln_type": "unknown",
                    "summary": "Live SQL error.",
                    "receipt_ids": ["rcpt-002"],
                    "evidence_refs": ["UserDao.java:1-1"],
                    "entry_point": "/api/sql",
                },
                store=store,
                project_id="p",
                code_roots=(root,),
                code_session=session,
            ).data
            self.assertTrue(st_sqli["deduplicated"])
            self.assertEqual(st_sqli["node_id"], sqli["sink_id"])
            sqli_after = store.get_node(sqli["sink_id"], project_id="p")
            assert sqli_after is not None
            self.assertEqual(sqli_after.attributes["vuln_type"], "SQLi")
            self.assertEqual(sqli_after.attributes["canonical_key"], f"{root.name}/UserDao.java:0:sqli")


class TestFindingCritic(unittest.TestCase):
    def test_llm_critic_assigns_confirmed_hardening_and_false_positive(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "App.java").write_text("line1\nline2\nline3\n", encoding="utf-8")
            (root / "env.sh").write_text("#!/bin/sh\nsed -i s/x/$VAR/g f\n", encoding="utf-8")
            store = SecurityGraph()
            store.upsert_node(
                SecurityNode(
                    "sink:real",
                    NodeType.CODE_SINK,
                    ControlLayer.CODE,
                    "Real auth flaw",
                    attributes={"file": "App.java", "line": 1, "vuln_type": "auth_bypass"},
                    provenance=GraphProvenance.AGENT_ANCHORED,
                    review_status=ReviewStatus.CONFIRMED,
                    project_id="p",
                )
            )
            store.upsert_node(
                SecurityNode(
                    "sink:fp",
                    NodeType.CODE_SINK,
                    ControlLayer.CODE,
                    "Bcrypt vs cleartext confusion",
                    attributes={"file": "App.java", "line": 2, "vuln_type": "weak_crypto"},
                    provenance=GraphProvenance.AGENT_ANCHORED,
                    review_status=ReviewStatus.CONFIRMED,
                    project_id="p",
                )
            )
            store.upsert_node(
                SecurityNode(
                    "sink:env",
                    NodeType.CODE_SINK,
                    ControlLayer.CODE,
                    "env.sh sed interpolation",
                    attributes={"file": "env.sh", "line": 2, "vuln_type": "cmd_injection"},
                    provenance=GraphProvenance.AGENT_ANCHORED,
                    review_status=ReviewStatus.CONFIRMED,
                    project_id="p",
                )
            )
            llm = ScriptedLLMClient(
                [
                    {
                        "content": json.dumps(
                            {
                                "verdict": "confirmed",
                                "trust_boundary": "external",
                                "reason": "Unauthenticated endpoint leaks secret state.",
                            }
                        )
                    },
                    {
                        "content": json.dumps(
                            {
                                "verdict": "false_positive",
                                "trust_boundary": "operator_env",
                                "reason": "Constant is a bcrypt hash, not cleartext.",
                            }
                        )
                    },
                ]
            )
            report = FindingCritic().review_nodes(
                store,
                "p",
                ["sink:real", "sink:fp", "sink:env"],
                workspace_root=root,
                llm_client=llm,
            )
            self.assertEqual(report.reviewed_count, 3)
            self.assertEqual(report.confirmed_count, 1)
            self.assertEqual(report.hardening_count, 1)
            self.assertEqual(report.false_positive_count, 1)

            real = store.get_node("sink:real", project_id="p")
            fp = store.get_node("sink:fp", project_id="p")
            env = store.get_node("sink:env", project_id="p")
            assert real and fp and env
            self.assertEqual(real.attributes["evidence_tier"], "code_confirmed")
            self.assertEqual(real.attributes["calibrated_confidence"], 0.85)
            self.assertEqual(fp.review_status, ReviewStatus.REFUTED)
            self.assertTrue(fp.attributes["suppressed"])
            self.assertEqual(fp.attributes["evidence_tier"], "refuted")
            self.assertEqual(env.attributes["evidence_tier"], "hardening_hypothesis")
            self.assertEqual(env.attributes["calibrated_confidence"], 0.50)

    def test_critic_fallback_leaves_unreviewed_and_allows_rereview(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "App.java").write_text("line1\nline2\n", encoding="utf-8")
            (root / "env.sh").write_text("#!/bin/sh\necho $VAR\n", encoding="utf-8")
            store = SecurityGraph()
            for nid, fpath in (("sink:app", "App.java"), ("sink:env", "env.sh")):
                store.upsert_node(
                    SecurityNode(
                        nid,
                        NodeType.CODE_SINK,
                        ControlLayer.CODE,
                        nid,
                        attributes={"file": fpath, "line": 1, "vuln_type": "auth_bypass"},
                        provenance=GraphProvenance.AGENT_ANCHORED,
                        review_status=ReviewStatus.CONFIRMED,
                        project_id="p",
                    )
                )

            # Pass 1: no LLM client -> App.java stays unreviewed (0.65, needs_critic=True); env.sh is hardening (0.50).
            r1 = FindingCritic().review_nodes(store, "p", ["sink:app", "sink:env"], workspace_root=root)
            self.assertEqual(r1.reviewed_count, 1)
            self.assertEqual(r1.hardening_count, 1)
            self.assertEqual(r1.skipped_count, 1)
            app = store.get_node("sink:app", project_id="p")
            env = store.get_node("sink:env", project_id="p")
            assert app and env
            self.assertIs(app.attributes["critic_reviewed"], False)
            self.assertNotIn("critic_verdict", app.attributes)
            self.assertEqual(app.attributes["evidence_tier"], "hardening_hypothesis")
            self.assertEqual(app.attributes["calibrated_confidence"], 0.65)
            self.assertTrue(evaluate_finding_confidence(app)["needs_critic"])
            self.assertIs(env.attributes["critic_reviewed"], True)
            self.assertEqual(env.attributes["critic_verdict"], "hardening")
            self.assertEqual(env.attributes["calibrated_confidence"], 0.50)

            # Pass 2: invalid JSON from LLM still leaves sink:app unreviewed.
            bad_llm = ScriptedLLMClient([{"content": "not valid json"}])
            r2 = FindingCritic().review_nodes(
                store, "p", ["sink:app"], workspace_root=root, llm_client=bad_llm
            )
            self.assertEqual(r2.reviewed_count, 0)
            self.assertEqual(r2.skipped_count, 1)
            app = store.get_node("sink:app", project_id="p")
            assert app
            self.assertIs(app.attributes["critic_reviewed"], False)
            self.assertNotIn("critic_verdict", app.attributes)
            self.assertEqual(app.attributes["calibrated_confidence"], 0.65)

            # Pass 3: valid LLM verdict reviews sink:app (skips already-reviewed env.sh).
            good_llm = ScriptedLLMClient(
                [{"content": json.dumps({"verdict": "confirmed", "trust_boundary": "external", "reason": "Confirmed."})}]
            )
            r3 = FindingCritic().review_nodes(
                store, "p", ["sink:app", "sink:env"], workspace_root=root, llm_client=good_llm
            )
            self.assertEqual(r3.reviewed_count, 1)
            self.assertEqual(r3.confirmed_count, 1)
            self.assertEqual(r3.skipped_count, 1)
            app = store.get_node("sink:app", project_id="p")
            assert app
            self.assertIs(app.attributes["critic_reviewed"], True)
            self.assertEqual(app.attributes["critic_verdict"], "confirmed")
            self.assertEqual(app.attributes["evidence_tier"], "code_confirmed")
            self.assertEqual(app.attributes["calibrated_confidence"], 0.85)

    def test_code_audit_refreshes_sink_counts_after_critic_suppression(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src = root / "app.py"
            src.write_text("def handler():\n    return dangerous()\n", encoding="utf-8")
            store = SecurityGraph()
            store.upsert_node(
                SecurityNode(
                    "ep:get:/h",
                    NodeType.CODE_ENDPOINT,
                    ControlLayer.CODE,
                    "GET /h",
                    attributes={"file": "app.py", "line": 1, "method": "GET", "path": "/h"},
                    project_id="p",
                )
            )
            llm = ScriptedLLMClient(
                [
                    {
                        "content": "",
                        "tool_calls": [
                            {
                                "id": "1",
                                "function": {
                                    "name": "read_code_context",
                                    "arguments": {"path": "app.py", "start_line": 1, "end_line": 2},
                                },
                            }
                        ],
                    },
                    {
                        "content": "",
                        "tool_calls": [
                            {
                                "id": "2",
                                "function": {
                                    "name": "record_code_finding",
                                    "arguments": {
                                        "file_path": "app.py",
                                        "start_line": 2,
                                        "vuln_type": "CMD_INJECTION",
                                        "sink_name": "dangerous call",
                                        "summary": "Potential issue.",
                                        "endpoint_node_id": "ep:get:/h",
                                        "sink_id": "sink:agent:fp-test",
                                        "evidence_refs": ["app.py:1-2"],
                                    },
                                },
                            }
                        ],
                    },
                    {"content": "done", "tool_calls": []},
                    {
                        "content": json.dumps(
                            {"verdict": "false_positive", "trust_boundary": "internal", "reason": "Not reachable."}
                        )
                    },
                ]
            )
            with mock.patch("wallfacer.deduction.code_audit.is_live_network_llm_client", return_value=True):
                report = CodeAuditAgent(llm_client=llm, workspace_root=root).audit(store, project_id="p")
            self.assertEqual(report.discovered_sink_ids, ("sink:agent:fp-test",))
            self.assertEqual(report.suppressed_sink_count, 1)
            self.assertEqual(report.active_sink_count, 0)


if __name__ == "__main__":
    unittest.main()
