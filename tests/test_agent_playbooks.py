"""Unit tests for inner agent playbooks, ablation toggles, and CodeAuditAgent context hygiene."""

from __future__ import annotations

import json
import os
import tempfile
import unittest
from typing import Any
from unittest.mock import patch

from wallfacer.agentcore import AgentBudget, ScriptedLLMClient
from wallfacer.deduction.code_audit import CodeAuditAgent
from wallfacer.graph import SecurityGraph
from wallfacer.models import ControlLayer, NodeType, SecurityNode
from wallfacer.playbooks import (
    PLAYBOOK_ENV_VAR,
    detect_target_languages,
    load_agent_playbooks,
    render_playbook_guidance,
    resolve_playbook_selector,
    select_code_audit_playbooks,
    select_strategist_playbooks,
)
from wallfacer.playbooks.contracts import parse_skill_contracts, validate_skill_contract


def _audit_payload(llm: ScriptedLLMClient, index: int) -> dict[str, Any]:
    """Return the audit context payload the agent sent to the model in batch *index*."""
    content = str(llm.recorded_messages[index][-1]["content"])
    start = content.index('{"project_id"')
    payload, _ = json.JSONDecoder().raw_decode(content[start:])
    return dict(payload)


def _endpoint(node_id: str, file: str, project_id: str = "p") -> SecurityNode:
    return SecurityNode(
        node_id=node_id,
        node_type=NodeType.CODE_ENDPOINT,
        layer=ControlLayer.CODE,
        name=node_id,
        project_id=project_id,
        attributes={"file": file},
    )


def _sink(node_id: str, file: str, project_id: str = "p") -> SecurityNode:
    return SecurityNode(
        node_id=node_id,
        node_type=NodeType.CODE_SINK,
        layer=ControlLayer.CODE,
        name=node_id,
        project_id=project_id,
        # "review_status" marks the sink as already adjudicated, so it stays an
        # active known sink without becoming an audit target of its own.
        attributes={"file": file, "review_status": "confirmed"},
    )


class AgentPlaybookAndContextHygieneTests(unittest.TestCase):
    """Verify playbook selection/ablation controls and CodeAuditAgent budget/context fixes."""

    def test_default_agent_budget_has_no_cumulative_token_cap(self) -> None:
        budget = AgentBudget()
        self.assertIsNone(budget.max_tokens)
        self.assertIsNone(budget.max_wall_clock_seconds)
        self.assertGreaterEqual(budget.max_steps, 200)
        self.assertGreaterEqual(budget.max_tool_calls, 400)

    def test_strategist_waf_differential_playbook_loads_and_selects(self) -> None:
        load_agent_playbooks.cache_clear()
        playbooks = select_strategist_playbooks(has_waf_context=True, use_playbooks=True)
        names = {pb.contract.name for pb in playbooks}
        self.assertIn("strategist_waf_differential", names)

        guidance = render_playbook_guidance(playbooks)
        self.assertIn("Active Defensive Playbooks:", guidance)
        self.assertIn("strategist_waf_differential", guidance)

    def test_strategist_playbook_skipped_without_waf_context_or_when_disabled(self) -> None:
        self.assertEqual(
            select_strategist_playbooks(has_waf_context=False, use_playbooks=True),
            (),
        )
        self.assertEqual(
            select_strategist_playbooks(has_waf_context=True, use_playbooks=False),
            (),
        )
        with patch.dict(os.environ, {PLAYBOOK_ENV_VAR: "none"}):
            self.assertEqual(
                select_strategist_playbooks(has_waf_context=True, use_playbooks=True),
                (),
            )

    def test_resolve_playbook_selector_modes(self) -> None:
        self.assertIsNone(resolve_playbook_selector("all"))
        self.assertIsNone(resolve_playbook_selector(""))
        self.assertEqual(resolve_playbook_selector("none"), frozenset())
        self.assertEqual(resolve_playbook_selector("off"), frozenset())
        self.assertEqual(
            resolve_playbook_selector("strategist_waf_differential"),
            frozenset({"strategist_waf_differential"}),
        )

    def test_detect_target_languages_and_code_audit_pruned_default(self) -> None:
        langs = detect_target_languages(
            [
                {"file": "memos/api/v1/memo.go"},
                {"file": "ruoyi/SysUserController.java"},
                {"uninstrumented_files": ["app/routes.py", "web/index.ts"]},
            ]
        )
        self.assertEqual(langs, frozenset({"go", "java", "python", "typescript"}))
        go_playbooks = select_code_audit_playbooks([{"file": "memos/api/v1/memo.go"}])
        self.assertEqual([pb.contract.name for pb in go_playbooks], ["stack_go"])
        self.assertEqual(
            select_code_audit_playbooks([{"file": "memos/api/v1/memo.go"}], use_playbooks=False),
            (),
        )

    def test_non_audit_source_path_filters_tests_and_generated_stubs(self) -> None:
        skipped = (
            "memos/plugin/idp/oauth2/oauth2_test.go",
            "memos/proto/gen/api/v2/webhook_service.pb.gw.go",
            "memos/proto/gen/api/v2/memo_service.pb.go",
            "pkg/api/schema_gen.go",
            "src/test/java/com/acme/UserServiceTest.java",
            "tests/test_auth.py",
            "web/src/login.spec.ts",
        )
        kept = (
            "memos/api/v1/memo_relation.go",
            "memos/server/getter.go",
            "ruoyi-admin/src/main/java/com/ruoyi/web/controller/tool/TestController.java",
            "app/views.py",
        )

        store = SecurityGraph()
        for path in skipped:
            store.upsert_node(_endpoint(f"ep:skip:{path}", path))
        for path in kept:
            store.upsert_node(_endpoint(f"ep:keep:{path}", path))

        with tempfile.TemporaryDirectory() as tmp:
            report = CodeAuditAgent(workspace_root=tmp).audit(store, project_id="p")

        audited = set(report.audited_endpoints)
        for path in skipped:
            self.assertNotIn(f"ep:skip:{path}", audited, f"Expected skip: {path}")
        for path in kept:
            self.assertIn(f"ep:keep:{path}", audited, f"Expected keep: {path}")

    def test_filter_batch_existing_sinks_scopes_to_batch_files_and_dirs(self) -> None:
        store = SecurityGraph()
        store.upsert_node(_endpoint("ep:memo", "memos/api/v1/memo.go"))
        for index in range(25):
            store.upsert_node(_sink(f"sink:{index}", f"other/dir{index}/file{index}.go"))
        store.upsert_node(_sink("sink:same-file", "memos/api/v1/memo.go"))
        store.upsert_node(_sink("sink:same-dir", "memos/api/v1/user.go"))

        llm = ScriptedLLMClient(
            [{"content": "Audit batch done.", "tool_calls": [], "usage": {"total_tokens": 10}}]
        )
        with tempfile.TemporaryDirectory() as tmp:
            report = CodeAuditAgent(llm_client=llm, workspace_root=tmp).audit(store, project_id="p")

        self.assertEqual(len(report.agent_runs), 1)
        payload = _audit_payload(llm, 0)
        self.assertEqual(
            [sink["node_id"] for sink in payload["existing_sinks"]],
            ["sink:same-file", "sink:same-dir"],
        )
        self.assertEqual(payload["omitted_existing_sinks_count"], 25)


class PlaybookBoolContractTests(unittest.TestCase):
    """Skill contract boolean fields must be real JSON booleans."""

    def test_playbook_contract_rejects_non_boolean_flags(self) -> None:
        md = """
<!-- wallfacer-contract: {
  "name": "bad-bool",
  "covers_vuln_types": ["sqli"],
  "touches_gates": ["p3_initial_access"],
  "verification_ceiling": "live",
  "mcp_tools": [],
  "non_destructive_only": "false"
} -->
"""
        with self.assertRaises(ValueError):
            parse_skill_contracts(md)

        md_ok = md.replace('"false"', "true")
        contract = parse_skill_contracts(md_ok)[0]
        errs = validate_skill_contract(contract, max_sandbox_tier="nonexistent_tier")
        self.assertTrue(any("unknown max_sandbox_tier" in e for e in errs))


if __name__ == "__main__":
    unittest.main()
