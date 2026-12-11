"""Canonical, action-bound intent envelope primitives.

This module deliberately does not issue authorization or call an executor.
It provides deterministic intent binding for higher-level policy and gateway
components. Authorization remains fail-closed until those components verify
identity, policy, screening evidence, approval, expiry and durable nonce state.
"""
from __future__ import annotations

import hashlib
import re
from datetime import datetime, timezone
from typing import Any

import rfc8785

SCHEMA = "VGS-EXECUTION-INTENT-1.0"
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:@/-]{0,127}$")


class IntentValidationError(ValueError):
    """The supplied execution intent cannot be safely bound."""


def _aware_utc(value: str, field: str) -> datetime:
    if not isinstance(value, str) or not value:
        raise IntentValidationError(f"{field} must be an ISO-8601 timestamp.")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise IntentValidationError(f"{field} must be an ISO-8601 timestamp.") from exc
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise IntentValidationError(f"{field} must include a timezone.")
    return parsed.astimezone(timezone.utc)


def _identifier(value: str, field: str) -> str:
    if not isinstance(value, str) or not _ID_RE.fullmatch(value):
        raise IntentValidationError(f"{field} is missing or invalid.")
    return value


def canonical_json(value: Any) -> bytes:
    """RFC 8785 canonical JSON bytes; rejects values outside the JSON model."""
    try:
        return rfc8785.dumps(value)
    except Exception as exc:
        raise IntentValidationError("Value cannot be represented as canonical JSON.") from exc


def sha256_digest(value: Any) -> str:
    return hashlib.sha256(canonical_json(value)).hexdigest()


def build_intent_envelope(
    *,
    tenant_id: str,
    transaction_id: str,
    agent_id: str,
    action: str,
    target: str,
    payload: dict[str, Any],
    idempotency_key: str,
    execution_boundary: str,
    audience: str,
    issued_at: str,
    expires_at: str,
) -> dict[str, Any]:
    """Build a versioned envelope bound to the exact payload digest.

    Raw payload is intentionally not copied into the evidence envelope.
    Callers should retain sensitive transaction data in their controlled
    transaction system and pass the same payload to the enforcing gateway.
    """
    for field, value in (
        ("tenant_id", tenant_id),
        ("transaction_id", transaction_id),
        ("agent_id", agent_id),
        ("action", action),
        ("target", target),
        ("idempotency_key", idempotency_key),
        ("execution_boundary", execution_boundary),
        ("audience", audience),
    ):
        _identifier(value, field)

    if not isinstance(payload, dict):
        raise IntentValidationError("payload must be a JSON object.")
    issued = _aware_utc(issued_at, "issued_at")
    expires = _aware_utc(expires_at, "expires_at")
    if expires <= issued:
        raise IntentValidationError("expires_at must be later than issued_at.")

    body = {
        "schema": SCHEMA,
        "tenant_id": tenant_id,
        "transaction_id": transaction_id,
        "agent_id": agent_id,
        "action": action,
        "target": target,
        "payload_sha256": sha256_digest(payload),
        "idempotency_key": idempotency_key,
        "execution_boundary": execution_boundary,
        "audience": audience,
        "issued_at": issued.isoformat(),
        "expires_at": expires.isoformat(),
    }
    return {**body, "intent_sha256": sha256_digest(body)}


def verify_intent_envelope(envelope: dict[str, Any], payload: dict[str, Any]) -> bool:
    """Verify schema, payload binding and envelope digest without authorizing."""
    if not isinstance(envelope, dict) or not isinstance(payload, dict):
        return False
    if envelope.get("schema") != SCHEMA:
        return False
    try:
        required = (
            "tenant_id", "transaction_id", "agent_id", "action", "target",
            "payload_sha256", "idempotency_key", "execution_boundary",
            "audience", "issued_at", "expires_at", "intent_sha256",
        )
        if any(key not in envelope for key in required):
            return False
        for field in (
            "tenant_id", "transaction_id", "agent_id", "action", "target",
            "idempotency_key", "execution_boundary", "audience",
        ):
            _identifier(envelope[field], field)
        issued = _aware_utc(envelope.get("issued_at"), "issued_at")
        expires = _aware_utc(envelope.get("expires_at"), "expires_at")
        if expires <= issued:
            return False
        if envelope.get("payload_sha256") != sha256_digest(payload):
            return False
        if not isinstance(envelope.get("payload_sha256"), str) or not _SHA256_RE.fullmatch(envelope["payload_sha256"]):
            return False
        supplied_digest = envelope.get("intent_sha256")
        if not isinstance(supplied_digest, str) or not _SHA256_RE.fullmatch(supplied_digest):
            return False
        body = {key: value for key, value in envelope.items() if key != "intent_sha256"}
        return supplied_digest == sha256_digest(body)
    except (IntentValidationError, TypeError, ValueError):
        return False
