#!/usr/bin/env python3
"""Two-phase isolated-staging restart continuity check for Passport authority.

Run: python tests/staging_restart_continuity.py prepare
Restart API A in Railway staging, wait for /readiness, then run:
     python tests/staging_restart_continuity.py verify

The checkpoint contains no passwords, access tokens, API keys, or private keys.
The authority TTL is capped at 60 seconds, so verification distinguishes durable
receipt survival from continued consumability after the expiry boundary.
"""
import base64
import hashlib
import json
import os
import sys
import urllib.error
import urllib.parse
import urllib.request
import uuid
from datetime import datetime, timezone
from pathlib import Path

import rfc8785
from nacl.signing import SigningKey

SUPA = os.environ.get("VERISIGIL_STAGING_SUPABASE_URL", "").rstrip("/")
ANON = os.environ.get("VERISIGIL_STAGING_SUPABASE_ANON_KEY", "")
OWNER = (
    os.environ.get("VERISIGIL_STAGING_TEST_OWNER_EMAIL", ""),
    os.environ.get("VERISIGIL_STAGING_TEST_OWNER_PASSWORD", ""),
)
BASES = [
    item.strip().rstrip("/")
    for item in os.environ.get("VGS_PASSPORT_STAGING_URLS", "").split(",")
    if item.strip()
]
CHECKPOINT = Path(os.environ.get(
    "VGS_STAGING_RESTART_CHECKPOINT", "verisigil_restart_checkpoint.json"
))

missing = [
    name for name, value in {
        "VERISIGIL_STAGING_SUPABASE_URL": SUPA,
        "VERISIGIL_STAGING_SUPABASE_ANON_KEY": ANON,
        "VERISIGIL_STAGING_TEST_OWNER_EMAIL": OWNER[0],
        "VERISIGIL_STAGING_TEST_OWNER_PASSWORD": OWNER[1],
        "VGS_PASSPORT_STAGING_URLS": BASES,
    }.items() if not value
]
if missing:
    raise SystemExit("Missing isolated-staging configuration: " + ", ".join(missing))
supa_url = urllib.parse.urlparse(SUPA)
if (
    supa_url.scheme != "https" or not supa_url.hostname
    or supa_url.username or supa_url.password or supa_url.query or supa_url.fragment
    or len(BASES) != 2
):
    raise SystemExit("Require an HTTPS Supabase URL and exactly two independent staging API URLs.")
API_HOSTS = []
for base in BASES:
    parsed = urllib.parse.urlparse(base)
    host = (parsed.hostname or "").lower()
    if (
        parsed.scheme != "https" or not host.endswith(".up.railway.app")
        or "production" in host or parsed.username or parsed.password
        or parsed.query or parsed.fragment or parsed.path not in ("", "/")
    ):
        raise SystemExit("Refusing non-isolated or non-HTTPS API target: " + host)
    API_HOSTS.append(host)
if API_HOSTS[0] == API_HOSTS[1]:
    raise SystemExit("API A and API B must be distinct independently deployed staging hosts.")

def call(base, path, method="GET", headers=None, payload=None):
    data = None if payload is None else json.dumps(payload).encode()
    req = urllib.request.Request(
        base + path, data=data, method=method,
        headers={
            "Accept": "application/json",
            **({"Content-Type": "application/json"} if data is not None else {}),
            **(headers or {}),
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=25) as response:
            raw = response.read()
            return response.status, json.loads(raw) if raw else None
    except urllib.error.HTTPError as exc:
        raw = exc.read()
        try:
            body = json.loads(raw) if raw else None
        except Exception:
            body = None
        return exc.code, body

def login():
    status, body = call(
        SUPA, "/auth/v1/token?grant_type=password", "POST",
        {"apikey": ANON}, {"email": OWNER[0], "password": OWNER[1]},
    )
    assert status == 200 and body.get("access_token"), f"owner login failed: HTTP {status}"
    return {"Authorization": "Bearer " + body["access_token"]}

def sign(key, payload):
    return "Ed25519:" + base64.b64encode(key.sign(rfc8785.dumps(payload)).signature).decode()

def prepare():
    if CHECKPOINT.exists():
        raise SystemExit(f"Checkpoint already exists: {CHECKPOINT}; verify or archive it first.")
    owner = login()
    status, created = call(
        BASES[0], "/v1/agent-identity/tenants", "POST", owner,
        {"tenant_name": "restart-continuity-" + uuid.uuid4().hex[:10]},
    )
    tenant = (created or {}).get("tenant") or {}
    org_id = tenant.get("org_id")
    assert status == 200 and org_id, f"isolated tenant creation failed: HTTP {status}"
    tenant_headers = {**owner, "x-org-id": org_id}

    key = SigningKey.generate()
    public = base64.b64encode(bytes(key.verify_key)).decode()
    fingerprint = hashlib.sha256(bytes(key.verify_key)).hexdigest()
    status, challenge = call(
        BASES[0], "/v1/agent-identity/challenges", "POST", tenant_headers,
        {"purpose": "REGISTER_AGENT", "public_key": public},
    )
    assert status == 200 and challenge.get("sign_this_exact_object"), (
        f"agent registration challenge failed: HTTP {status}"
    )
    registration = {
        "agent_name": "restart-continuity-" + uuid.uuid4().hex[:8],
        "public_key": public,
        "capabilities": ["payments.approve"],
        "expires_in_days": 1,
        "challenge_id": challenge["challenge_id"],
        "proof_of_possession": sign(key, challenge["sign_this_exact_object"]),
    }
    status, result = call(
        BASES[0], "/v1/agent-identity/agents", "POST", tenant_headers, registration
    )
    agent = (result or {}).get("agent") or {}
    agent_id = agent.get("agent_id")
    assert status == 200 and agent_id and (result.get("key") or {}).get("key_id") == fingerprint, (
        f"synthetic agent registration failed: HTTP {status}"
    )

    action = "payments.approve"
    parameters = {"probe_id": "RESTART-CONTINUITY-" + uuid.uuid4().hex, "amount_minor": 777}
    action_payload = {
        "agent_id": agent_id, "key_id": fingerprint, "action": action,
        "parameters": parameters, "delegation_id": None,
    }
    request = {
        **action_payload,
        "agent_signature": sign(key, action_payload),
        "ttl_seconds": 60,
    }
    status, decision = call(
        BASES[0], "/v1/runtime/authority/evaluate", "POST", tenant_headers, request
    )
    assert (
        status == 200 and decision.get("decision") == "AUTHORIZED"
        and decision.get("execution_authorized") is False
        and decision.get("actuator_invoked") is False
    ), f"authority evaluation failed: HTTP {status}"
    consume_request = {
        "commitment_id": decision["commitment_id"],
        "action": action,
        "parameters": parameters,
        "agent_signature": sign(key, {
            "commitment_id": decision["commitment_id"],
            "action_digest": decision["action_digest"],
            "agent_id": agent_id,
            "key_id": fingerprint,
        }),
    }
    checkpoint = {
        "created_at": datetime.now(timezone.utc).isoformat(),
        "org_id": org_id,
        "agent_id": agent_id,
        "commitment_id": decision["commitment_id"],
        "expires_at": decision["expires_at"],
        "consume_request": consume_request,
        "prepare_api": BASES[0],
        "verify_apis": BASES,
        "state": "prepared_restart_not_yet_verified",
    }
    CHECKPOINT.parent.mkdir(parents=True, exist_ok=True)
    with CHECKPOINT.open("x", encoding="utf-8") as stream:
        json.dump(checkpoint, stream, indent=2)
        stream.flush()
        os.fsync(stream.fileno())
    try:
        os.chmod(CHECKPOINT, 0o600)
    except OSError:
        pass
    print("PASS: pending signed authority commitment created on API A.")
    print(f"Checkpoint: {CHECKPOINT}")
    print("NEXT: restart API A only in the isolated Railway staging environment; wait for readiness; then run verify.")
    print("TTL is at most 60 seconds. A late restart may prove durable receipt survival but not continued consumability.")

def verify():
    if not CHECKPOINT.exists():
        raise SystemExit(f"Checkpoint not found: {CHECKPOINT}; run prepare first.")
    checkpoint = json.loads(CHECKPOINT.read_text(encoding="utf-8"))
    if checkpoint.get("prepare_api") != BASES[0] or checkpoint.get("verify_apis") != BASES:
        raise SystemExit("Refusing checkpoint: its API endpoints do not match the current isolated-staging configuration.")
    if not checkpoint.get("org_id") or not checkpoint.get("agent_id") or not checkpoint.get("commitment_id"):
        raise SystemExit("Refusing incomplete restart checkpoint.")
    owner = login()
    headers = {**owner, "x-org-id": checkpoint["org_id"]}
    try:
        observations = []
        for base in BASES:
            status, receipt = call(
                base, f"/v1/runtime/authority/receipts/{checkpoint['commitment_id']}",
                headers=headers,
            )
            assert status == 200 and receipt.get("issuer_signature_valid") is True, (
                f"receipt missing or signature invalid after restart at {base}: HTTP {status}"
            )
            assert receipt.get("consumed") is False, "restart probe unexpectedly consumed before verification"
            observations.append((base, receipt))
        assert all(
            item[1].get("receipt", {}).get("commitment_id") == checkpoint["commitment_id"]
            for item in observations
        ), "receipt identity changed across restart"
        print("PASS: signed pending receipt survived restart and is readable through both API instances.")

        consumable_states = [item[1].get("consumable") for item in observations]
        assert all(type(value) is bool for value in consumable_states), (
            "receipt endpoint did not return a boolean consumable state from both API instances"
        )
        remaining = [value is True for value in consumable_states]
        if all(remaining):
            status, consumed = call(
                BASES[1], "/v1/runtime/authority/consume",
                "POST", headers, checkpoint["consume_request"],
            )
            assert status == 200 and consumed.get("execution_authorized") is True and consumed.get("actuator_invoked") is False, (
                f"post-restart consume failed: HTTP {status}"
            )
            for base in BASES:
                status, final = call(
                    base, f"/v1/runtime/authority/receipts/{checkpoint['commitment_id']}",
                    headers=headers,
                )
                assert status == 200 and final.get("consumed") is True and final.get("consumable") is False, (
                    f"post-restart consumption not durable through {base}: HTTP {status}"
                )
            checkpoint["state"] = "restart_survival_and_post_restart_consume_verified"
            print("PASS: commitment remained consumable after restart and was consumed once across both API instances.")
        else:
            assert remaining == [False, False], "API instances disagree about post-restart consumability"
            expiry = datetime.fromisoformat(checkpoint["expires_at"].replace("Z", "+00:00"))
            assert datetime.now(timezone.utc) >= expiry, (
                "commitment became non-consumable before its recorded expiry; this is not a TTL partial pass"
            )
            checkpoint["state"] = "durable_receipt_survival_verified_but_ttl_expired_before_consume"
            print("PARTIAL: receipt persistence/signature survived restart; recorded TTL expired before post-restart consume.")
            print("NOT PROVEN: post-restart consumability. Repeat with a faster controlled restart inside the 60-second TTL.")

        checkpoint["verified_at"] = datetime.now(timezone.utc).isoformat()
        CHECKPOINT.write_text(json.dumps(checkpoint, indent=2) + "\n", encoding="utf-8")
    finally:
        status, revoked = call(
            BASES[1],
            f"/v1/agent-identity/agents/{checkpoint['agent_id']}/revoke",
            "POST", headers,
        )
        assert status == 200 and revoked.get("status") == "REVOKED", (
            f"restart probe agent cleanup/revocation failed: HTTP {status}"
        )
        checkpoint["cleanup"] = "agent_revoked"
        CHECKPOINT.write_text(json.dumps(checkpoint, indent=2) + "\n", encoding="utf-8")
        print("PASS: synthetic restart-probe agent revoked after verification.")

if __name__ == "__main__":
    if len(sys.argv) != 2 or sys.argv[1] not in {"prepare", "verify"}:
        raise SystemExit("Usage: python tests/staging_restart_continuity.py prepare|verify")
    prepare() if sys.argv[1] == "prepare" else verify()
