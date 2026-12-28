"""Zero-LLM tests for the M13-1 AuditIntent / WorkerReceipt model contract."""

from __future__ import annotations

import unittest

from wallfacer.models import (
    AuditIntent,
    CollaborationBudget,
    VerificationTask,
    VerificationTaskStatus,
    WorkerReceipt,
)


class AuditIntentModelTests(unittest.TestCase):
    """The intent contract and its compatibility with the existing task shape."""

    def test_verification_task_is_a_compatible_audit_intent(self) -> None:
        task = VerificationTask("task-1", "chain-1", "gate-1")
        self.assertIsInstance(task, AuditIntent)
        self.assertEqual(task.intent_id, "task-1")
        self.assertEqual(task.task_id, task.intent_id)
        self.assertEqual(task.status, VerificationTaskStatus.PENDING)
        self.assertIsNone(task.lease_expires_at)
        self.assertEqual(task.version, 1)
        self.assertEqual(task.attempts, 0)

    def test_audit_intent_rejects_an_empty_identifier_and_bad_version(self) -> None:
        with self.assertRaises(ValueError):
            AuditIntent(intent_id="")
        with self.assertRaises(ValueError):
            AuditIntent(intent_id="intent-1", version=0)
        with self.assertRaises(ValueError):
            AuditIntent(intent_id="intent-1", attempts=-1)

    def test_verification_task_still_requires_a_chain_and_a_gate(self) -> None:
        with self.assertRaises(ValueError):
            VerificationTask("task-1")

    def test_worker_receipt_defaults_to_a_completed_verification(self) -> None:
        receipt = WorkerReceipt(intent_id="intent-1", worker_id="verification-executor")
        self.assertEqual(receipt.status, VerificationTaskStatus.COMPLETED)
        self.assertEqual(receipt.intent_version, 1)
        self.assertIsNone(receipt.observation)

    def test_budget_rejects_a_non_positive_lease(self) -> None:
        with self.assertRaises(ValueError):
            CollaborationBudget(intent_lease_seconds=0.0)
        with self.assertRaises(ValueError):
            CollaborationBudget(max_intent_attempts=0)


if __name__ == "__main__":
    unittest.main()
