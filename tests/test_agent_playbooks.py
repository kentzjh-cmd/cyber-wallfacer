"""Unit tests for inner agent playbooks, ablation toggles, and CodeAuditAgent context hygiene."""

from __future__ import annotations

import os
import unittest
from unittest.mock import patch

from wallfacer.agentcore import AgentBudget
from wallfacer.deduction.code_audit import (
    filter_batch_existing_sinks,
    is_non_audit_source_path,
)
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
        # Pruned after ablation: code_audit playbooks default to empty (zero prompt overhead).
        self.assertEqual(
            select_code_audit_playbooks([{"file": "memos/api/v1/memo.go"}]),
            (),
        )

    def test_non_audit_source_path_filters_tests_and_generated_stubs(self) -> None:
        for skipped in (
            "memos/plugin/idp/oauth2/oauth2_test.go",
            "memos/proto/gen/api/v2/webhook_service.pb.gw.go",
            "memos/proto/gen/api/v2/memo_service.pb.go",
            "pkg/api/schema_gen.go",
            "src/test/java/com/acme/UserServiceTest.java",
            "tests/test_auth.py",
            "web/src/login.spec.ts",
        ):
            self.assertTrue(is_non_audit_source_path(skipped), f"Expected skip: {skipped}")

        for kept in (
            "memos/api/v1/memo_relation.go",
            "memos/server/getter.go",
            "ruoyi-admin/src/main/java/com/ruoyi/web/controller/tool/TestController.java",
            "app/views.py",
        ):
            self.assertFalse(is_non_audit_source_path(kept), f"Expected keep: {kept}")

    def test_filter_batch_existing_sinks_scopes_to_batch_files_and_dirs(self) -> None:
        existing = [
            {"node_id": f"sink:{i}", "file": f"other/dir{i}/file{i}.go"} for i in range(25)
        ] + [
            {"node_id": "sink:same-file", "file": "memos/api/v1/memo.go"},
            {"node_id": "sink:same-dir", "file": "memos/api/v1/user.go"},
        ]
        batch_targets = [{"kind": "endpoint", "file": "memos/api/v1/memo.go"}]
        scoped, omitted = filter_batch_existing_sinks(batch_targets, existing, limit=15)
        scoped_ids = [s["node_id"] for s in scoped]
        self.assertEqual(scoped_ids, ["sink:same-file", "sink:same-dir"])
        self.assertEqual(omitted, 25)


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
