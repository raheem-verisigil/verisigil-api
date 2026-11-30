"""Provision a disposable Passport test agent using a verified tenant-owner JWT.

Secrets are written only to local files with owner-only permissions. Never run against
production. Requires OWNER_SUPABASE_JWT and a verified isolated-staging API URL.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import shlex
import uuid
from pathlib import Path

import httpx
import rfc8785
from nacl.signing import SigningKey

BASE = os.environ["VGS_PASSPORT_STAGING_BASE_URL"].rstrip("/")
OWNER_JWT = os.environ["OWNER_SUPABASE_JWT"]
ACTION = os.getenv("VGS_PASSPORT_TEST_ACTION", "synthetic.acceptance_probe")
PARAMETERS = {"fixture": "verisigil-isolated-staging", "run_id": str(uuid.uuid4())}
FIXTURE = Path(os.getenv("VGS_PASSPORT_FIXTURE", "passport_staging_fixture.json"))
ENV_FILE = Path(os.getenv("VGS_PASSPORT_ENV_FILE", "passport_staging.env"))

def headers() -> dict[str, str]:
    return {"Authorization": f"Bearer {OWNER_JWT}", "Content-Type": "application/json"}

def sign(key: SigningKey, value: dict) -> str:
    return base64.b64encode(key.sign(rfc8785.dumps(value)).signature).decode("ascii")

def main() -> None:
    key = SigningKey.generate()
    public_key = base64.b64encode(bytes(key.verify_key)).decode("ascii")
    fingerprint = hashlib.sha256(bytes(key.verify_key)).hexdigest()
    with httpx.Client(timeout=20) as client:
        challenge = client.post(
            f"{BASE}/v1/agent-identity/challenges",
            headers=headers(),
            json={"purpose": "REGISTER_AGENT", "public_key": public_key},
        )
        challenge.raise_for_status()
        challenge_body = challenge.json()
        registration = client.post(
            f"{BASE}/v1/agent-identity/agents",
            headers=headers(),
            json={
                "agent_name": f"Disposable staging acceptance {uuid.uuid4()}",
                "public_key": public_key,
                "capabilities": [ACTION],
                "expires_in_days": 7,
                "challenge_id": challenge_body["challenge_id"],
                "proof_of_possession": sign(key, challenge_body["sign_this_exact_object"]),
            },
        )
        registration.raise_for_status()
        agent = registration.json()["agent"]
        api_key_response = client.post(
            f"{BASE}/v1/agent-identity/api-keys",
            headers=headers(),
            json={
                "name": f"Disposable Passport acceptance {uuid.uuid4()}",
                "scopes": ["authority:evaluate", "authority:consume", "receipts:read"],
                "expires_in_days": 7,
            },
        )
        api_key_response.raise_for_status()
        api_key = api_key_response.json()

    fixture = {
        "agent_id": agent["agent_id"],
        "org_id": agent["org_id"],
        "key_id": fingerprint,
        "private_key_b64": base64.b64encode(bytes(key)).decode("ascii"),
        "action": ACTION,
        "parameters": PARAMETERS,
        "api_key_id": api_key["key_id"],
    }
    FIXTURE.write_text(json.dumps(fixture, indent=2) + "\n", encoding="utf-8")
    FIXTURE.chmod(0o600)
    env_text = "\n".join([
        f"export VGS_PASSPORT_STAGING_API_KEY={shlex.quote(api_key['api_key'])}",
        f"export VGS_PASSPORT_STAGING_URLS={shlex.quote(BASE)}",
        f"export VGS_PASSPORT_FIXTURE={shlex.quote(str(FIXTURE))}",
        "",
    ])
    ENV_FILE.write_text(env_text, encoding="utf-8")
    ENV_FILE.chmod(0o600)
    print("Provisioned disposable Passport staging fixture.")
    print(f"Tenant: {fixture['org_id']}")
    print(f"Agent: {fixture['agent_id']}")
    print(f"Fixture: {FIXTURE}")
    print(f"Private environment file: {ENV_FILE}")
    print("No credential values were printed. Keep both files out of Git.")

if __name__ == "__main__":
    main()
