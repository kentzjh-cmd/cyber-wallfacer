"""Unit tests for PR-1 prompt caching, balanced multi-module batching, and mandatory review gating."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from wallfacer.agentcore import AgentBudget
from wallfacer.agentcore.scratchpad import AgentScratchpad, PlanItem
from wallfacer.deduction.code_audit_helpers import _partition_audit_batches, compute_batch_budget
from wallfacer.deduction.code_audit_prompts import (
    CODE_AUDIT_CACHE_BOUNDARY,
    CODE_AUDIT_STATIC_PREFIX,
    compose_code_audit_system_prompt,
)
from wallfacer.deduction.topology_warmup import (
    MandatoryReviewItem,
    is_mandatory_item_satisfied,
)
from wallfacer.graph import SecurityGraph
from wallfacer.guardrails import CodeAuditSessionState
from wallfacer.playbooks import select_code_audit_playbooks


class TestPromptCacheAndBalancedBatching(unittest.TestCase):
    def test_static_prefix_identical_across_stacks_with_cache_boundary(self) -> None:
        java_targets = [{"kind": "endpoint", "file": "src/main/java/AppResource.java"}]
        py_targets = [{"kind": "endpoint", "file": "app/views.py"}]
        java_prompt = compose_code_audit_system_prompt(
            java_targets,
            select_code_audit_playbooks(java_targets),
        )
        py_prompt = compose_code_audit_system_prompt(
            py_targets,
            select_code_audit_playbooks(py_targets),
        )
        self.assertTrue(java_prompt.startswith(CODE_AUDIT_STATIC_PREFIX + CODE_AUDIT_CACHE_BOUNDARY))
        self.assertTrue(py_prompt.startswith(CODE_AUDIT_STATIC_PREFIX + CODE_AUDIT_CACHE_BOUNDARY))
        java_head, java_tail = java_prompt.split(CODE_AUDIT_CACHE_BOUNDARY, 1)
        py_head, py_tail = py_prompt.split(CODE_AUDIT_CACHE_BOUNDARY, 1)
        self.assertEqual(java_head, py_head)
        self.assertIn("[stack_java]", java_tail)
        self.assertIn("[stack_python]", py_tail)
        self.assertIn("[scenario:auth_acl_symmetry]", java_tail)

    def test_multimodule_java_targets_balance_evenly_without_batch1_collapse(self) -> None:
        targets = [
            {
                "kind": "endpoint",
                "target_id": f"ep:{i}",
                "file": f"docs-web/src/main/java/com/acme/rest/resource/Res{i}.java",
                "risk_score": 60,
            }
            for i in range(9)
        ]
        batches = _partition_audit_batches(
            targets,
            batch_size=None,
            max_batches=6,
            group_by_resource=False,
            concurrency=3,
        )
        self.assertEqual(len(batches), 3)
        sizes = [len(b) for b in batches]
        self.assertLessEqual(max(sizes) - min(sizes), 1)

    def test_complexity_scaled_batch_budget_clamped_within_bounds(self) -> None:
        base = AgentBudget(max_steps=200, max_tool_calls=600, max_tokens=None)
        small = compute_batch_budget(base, [{"kind": "sink"}])
        self.assertEqual(small.max_steps, 40)
        large = compute_batch_budget(
            base,
            [
                {
                    "kind": "high_risk_dir",
                    "uninstrumented_files": [f"f{i}.java" for i in range(8)],
                }
                for _ in range(10)
            ],
        )
        self.assertEqual(large.max_steps, 200)

    def test_mandatory_review_queue_blocks_early_convergence_until_satisfied(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            helper = root / "BaseResource.java"
            helper.write_text("public abstract class BaseResource {}\n", encoding="utf-8")
            graph = SecurityGraph()
            item = MandatoryReviewItem(
                item_id="mq:helper:BaseResource",
                kind="high_fan_in_helper",
                file="BaseResource.java",
                symbol="BaseResource",
                line=1,
                reason="fan_in=4 (base_class)",
            )
            session = CodeAuditSessionState()
            pad = AgentScratchpad()
            self.assertFalse(
                is_mandatory_item_satisfied(
                    item,
                    roots=(root,),
                    session=session,
                    scratchpad=pad,
                    store=graph,
                    project_id="p1",
                )
            )
            session.mark_read(helper, 1, 1)
            self.assertFalse(
                is_mandatory_item_satisfied(
                    item,
                    roots=(root,),
                    session=session,
                    scratchpad=pad,
                    store=graph,
                    project_id="p1",
                )
            )
            pad.replace(
                [
                    PlanItem(
                        item_id="MQ1",
                        title="Review BaseResource",
                        status="dead_end",
                        evidence_ref="BaseResource.java:1-1",
                    )
                ]
            )
            self.assertTrue(
                is_mandatory_item_satisfied(
                    item,
                    roots=(root,),
                    session=session,
                    scratchpad=pad,
                    store=graph,
                    project_id="p1",
                )
            )


if __name__ == "__main__":
    unittest.main()
