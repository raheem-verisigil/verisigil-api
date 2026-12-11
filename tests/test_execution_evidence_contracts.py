"""Tests for provenance, approval and downstream outcome contracts."""
import unittest

from execution_assurance.evidence import (
    validate_human_approval,
    validate_outcome_event,
    validate_policy_evidence,
)
from execution_assurance.contracts import IntentValidationError

D = "a" * 64
NOW = "2026-12-11T12:00:00Z"


class EvidenceContractTests(unittest.TestCase):
    def policy(self):
        return {
            "jurisdiction": "UAE",
            "policy_id": "bank-sanctions-policy",
            "policy_version": "2026.12",
            "policy_digest": D,
            "intent_sha256": D,
            "effective_at": "2026-12-01T00:00:00Z",
            "evaluated_at": NOW,
            "source_references": ["institution-policy-register:v3"],
            "screening": {
                "provider": "bank-screening-service",
                "source_version": "list-2026-12-11",
                "result": "CLEAR",
                "screened_at": NOW,
                "subject_binding_sha256": D,
                "transaction_binding_sha256": D,
            },
        }

    def test_policy_and_screening_are_bound_to_intent(self):
        validate_policy_evidence(self.policy(), intent_sha256=D)

    def test_wrong_screening_transaction_binding_is_rejected(self):
        evidence = self.policy()
        evidence["screening"]["transaction_binding_sha256"] = "b" * 64
        with self.assertRaises(IntentValidationError):
            validate_policy_evidence(evidence, intent_sha256=D)

    def test_missing_screening_provenance_is_rejected(self):
        evidence = self.policy()
        del evidence["screening"]["provider"]
        with self.assertRaises(IntentValidationError):
            validate_policy_evidence(evidence, intent_sha256=D)

    def test_self_approval_is_rejected(self):
        approval = {
            "approval_id": "approval-1", "approver_id": "agent-1",
            "approver_role": "payment-approver", "reason": "Dual control",
            "intent_sha256": D, "approved_at": "2026-12-11T11:59:00Z",
            "expires_at": "2026-12-11T12:05:00Z", "status": "APPROVED",
        }
        with self.assertRaises(IntentValidationError):
            validate_human_approval(approval, requester_id="agent-1",
                                    intent_sha256=D, now=NOW)

    def test_approval_must_be_bound_and_unexpired(self):
        approval = {
            "approval_id": "approval-1", "approver_id": "human-1",
            "approver_role": "payment-approver", "reason": "Dual control",
            "intent_sha256": D, "approved_at": "2026-12-11T11:59:00Z",
            "expires_at": "2026-12-11T12:05:00Z", "status": "APPROVED",
        }
        validate_human_approval(approval, requester_id="agent-1",
                                intent_sha256=D, now=NOW)

    def test_settled_requires_settlement_reference(self):
        event = {
            "outcome_id": "outcome-1", "status": "SETTLED",
            "executor_id": "processor-1", "intent_sha256": D,
            "authorization_id": "auth-1", "occurred_at": NOW,
        }
        with self.assertRaises(IntentValidationError):
            validate_outcome_event(event, intent_sha256=D,
                                   authorization_id="auth-1")

    def test_unknown_is_not_mislabeled_settled(self):
        event = {
            "outcome_id": "outcome-1", "status": "UNKNOWN",
            "executor_id": "processor-1", "intent_sha256": D,
            "authorization_id": "auth-1", "occurred_at": NOW,
        }
        validate_outcome_event(event, intent_sha256=D,
                               authorization_id="auth-1")


if __name__ == "__main__":
    unittest.main()
