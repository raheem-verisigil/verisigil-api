"""Unit tests for deterministic, payload-bound execution intent envelopes."""
import unittest

from execution_assurance.contracts import (
    IntentValidationError,
    build_intent_envelope,
    verify_intent_envelope,
)

BASE = {
    "tenant_id": "tenant-gcc-bank-a",
    "transaction_id": "txn-0001",
    "agent_id": "agent-payment-01",
    "action": "payment.transfer",
    "target": "beneficiary-account-ref-01",
    "payload": {"amount": "125.50", "currency": "AED", "beneficiary_ref": "beneficiary-01"},
    "idempotency_key": "idem-0001",
    "execution_boundary": "payments-gateway-v1",
    "audience": "bank-a-payments",
    "issued_at": "2026-12-11T10:00:00Z",
    "expires_at": "2026-12-11T10:00:30Z",
}


class ExecutionIntentContractTests(unittest.TestCase):
    def build(self, **changes):
        values = {**BASE, **changes}
        return build_intent_envelope(**values)

    def test_envelope_binds_exact_payload(self):
        envelope = self.build()
        self.assertTrue(verify_intent_envelope(envelope, BASE["payload"]))
        changed = {**BASE["payload"], "amount": "125.51"}
        self.assertFalse(verify_intent_envelope(envelope, changed))

    def test_envelope_tampering_is_detected(self):
        envelope = self.build()
        envelope["target"] = "different-beneficiary"
        self.assertFalse(verify_intent_envelope(envelope, BASE["payload"]))

    def test_expiry_must_follow_issue_time(self):
        with self.assertRaises(IntentValidationError):
            self.build(expires_at="2026-12-11T10:00:00Z")

    def test_timestamps_must_be_timezone_aware(self):
        with self.assertRaises(IntentValidationError):
            self.build(issued_at="2026-12-11T10:00:00")

    def test_payload_must_be_an_object(self):
        with self.assertRaises(IntentValidationError):
            self.build(payload=["not", "an", "object"])

    def test_unknown_schema_is_not_verified(self):
        envelope = self.build()
        envelope["schema"] = "VGS-EXECUTION-INTENT-0.9"
        self.assertFalse(verify_intent_envelope(envelope, BASE["payload"]))

    def test_incomplete_envelope_is_not_verified(self):
        envelope = self.build()
        del envelope["audience"]
        self.assertFalse(verify_intent_envelope(envelope, BASE["payload"]))

    def test_raw_payload_is_not_embedded_in_envelope(self):
        envelope = self.build()
        self.assertNotIn("payload", envelope)
        self.assertNotIn("beneficiary_ref", str(envelope))


if __name__ == "__main__":
    unittest.main()
