"""Validation contracts for policy provenance, human approval and outcomes.

These validators check evidence shape and binding only. They do not perform
sanctions screening, determine legal compliance, authenticate external
providers, or independently confirm a payment processor's settlement state.
"""
from __future__ import annotations

import re
from datetime import datetime
from typing import Any

from .contracts import IntentValidationError, _aware_utc, _identifier, _SHA256_RE

SCREENING_RESULTS = {"CLEAR", "HIT", "INDETERMINATE", "UNAVAILABLE"}
OUTCOME_STATES = {
    "SUBMITTED", "ACCEPTED", "SETTLED", "FAILED",
    "REJECTED", "REVERSED", "UNKNOWN",
}


def _digest(value: Any, field: str) -> str:
    if not isinstance(value, str) or not _SHA256_RE.fullmatch(value):
        raise IntentValidationError(f"{field} must be a lowercase SHA-256 digest.")


def validate_policy_evidence(evidence: dict[str, Any], *, intent_sha256: str) -> None:
    """Validate versioned policy and screening provenance bound to one intent."""
    if not isinstance(evidence, dict):
        raise IntentValidationError("policy evidence must be an object.")
    for field in ("jurisdiction", "policy_id", "policy_version", "policy_digest"):
        if field not in evidence:
            raise IntentValidationError(f"policy evidence is missing {field}.")
    for field in ("jurisdiction", "policy_id", "policy_version"):
        _identifier(evidence[field], field)
    _digest(evidence["policy_digest"], "policy_digest")
    _digest(intent_sha256, "intent_sha256")
    if evidence.get("intent_sha256") != intent_sha256:
        raise IntentValidationError("policy evidence is not bound to this intent.")
    _aware_utc(evidence.get("effective_at"), "effective_at")
    _aware_utc(evidence.get("evaluated_at"), "evaluated_at")
    sources = evidence.get("source_references")
    if not isinstance(sources, list) or not sources:
        raise IntentValidationError("policy evidence requires source_references.")

    screening = evidence.get("screening")
    if not isinstance(screening, dict):
        raise IntentValidationError("screening provenance is required.")
    for field in ("provider", "source_version", "result", "screened_at",
                  "subject_binding_sha256", "transaction_binding_sha256"):
        if field not in screening:
            raise IntentValidationError(f"screening evidence is missing {field}.")
    _identifier(screening["provider"], "screening.provider")
    _identifier(screening["source_version"], "screening.source_version")
    if screening["result"] not in SCREENING_RESULTS:
        raise IntentValidationError("screening.result is not recognized.")
    _aware_utc(screening["screened_at"], "screening.screened_at")
    _digest(screening["subject_binding_sha256"], "screening.subject_binding_sha256")
    _digest(screening["transaction_binding_sha256"], "screening.transaction_binding_sha256")
    if screening["transaction_binding_sha256"] != intent_sha256:
        raise IntentValidationError("screening evidence is not bound to this intent.")


def validate_human_approval(approval: dict[str, Any], *, requester_id: str,
                            intent_sha256: str, now: str) -> None:
    """Require explicit, scoped, unexpired approval by a different principal."""
    if not isinstance(approval, dict):
        raise IntentValidationError("human approval must be an object.")
    required = ("approval_id", "approver_id", "approver_role", "reason",
                "intent_sha256", "approved_at", "expires_at", "status")
    if any(field not in approval for field in required):
        raise IntentValidationError("human approval is incomplete.")
    for field in ("approval_id", "approver_id", "approver_role"):
        _identifier(approval[field], field)
    if not isinstance(approval["reason"], str) or not approval["reason"].strip():
        raise IntentValidationError("human approval requires a reason.")
    if approval["status"] != "APPROVED":
        raise IntentValidationError("human approval is not approved.")
    _digest(intent_sha256, "intent_sha256")
    if approval["intent_sha256"] != intent_sha256:
        raise IntentValidationError("human approval is bound to a different intent.")
    if approval["approver_id"] == requester_id:
        raise IntentValidationError("requester cannot approve their own execution intent.")
    approved = _aware_utc(approval["approved_at"], "approved_at")
    expires = _aware_utc(approval["expires_at"], "expires_at")
    current = _aware_utc(now, "now")
    if expires <= approved or current < approved or current >= expires:
        raise IntentValidationError("human approval is not currently valid.")


def validate_outcome_event(event: dict[str, Any], *, intent_sha256: str,
                           authorization_id: str) -> None:
    """Validate outcome provenance; SETTLED requires a settlement reference."""
    if not isinstance(event, dict):
        raise IntentValidationError("outcome event must be an object.")
    required = ("outcome_id", "status", "executor_id", "intent_sha256",
                "authorization_id", "occurred_at")
    if any(field not in event for field in required):
        raise IntentValidationError("outcome event is incomplete.")
    for field in ("outcome_id", "executor_id", "authorization_id"):
        _identifier(event[field], field)
    if event["status"] not in OUTCOME_STATES:
        raise IntentValidationError("outcome status is not recognized.")
    _digest(intent_sha256, "intent_sha256")
    if event["intent_sha256"] != intent_sha256:
        raise IntentValidationError("outcome event is bound to a different intent.")
    if event["authorization_id"] != authorization_id:
        raise IntentValidationError("outcome event references a different authorization.")
    _aware_utc(event["occurred_at"], "occurred_at")
    if event["status"] == "SETTLED":
        _identifier(event.get("settlement_reference"), "settlement_reference")
