"""Provision two isolated disposable Passport tenants and one synthetic agent.

Requires a verified Supabase owner JWT and an isolated-staging API URL. The script
creates new tenants through the supported API; it never reuses or edits existing
tenant data. Secrets are written only to local owner-only files.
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

def headers(org_id: str | None = None) -> dict[str, str]:
    result = {"Authorization": f"Bearer {OWNER_JWT}", "Content-Type": "application/json"}
    if org_id:
        result["x-org-id"] = org_id
    return result

def sign(key: SigningKey, value: dict) -> str:
    return base64.b64encode(key.sign(rfc8785.dumps(value)).signature).decode("ascii")

def create_tenant(client: httpx.Client, label: str) -> str:
    response = client.post(
        f"{BASE}/v1/agent-identity/tenants",
        headers=headers(),
        json={"tenant_name": f"Disposable Passport acceptance {label} {uuid.uuid4()}"},
    )
    response.raise_for_status()
    return response.json()["tenant"]["org_id"]

def create_api_key(client: httpx.Client, org_id: str, name: str, scopes: list[str]) -> dict:
    response = client.post(
        f"{BASE}/v1/agent-identity/api-keys",
        headers=headers(org_id),
        json={"name": name, "scopes": scopes, "expires_in_days": 7},
    )
    response.raise_for_status()
    return response.json()

def main() -> None:
    key = SigningKey.generate()
    public_key = base64.b64encode(bytes(key.verify_key)).decode("ascii")
    fingerprint = hashlib.sha256(bytes(key.verify_key)).hexdigest()
    with httpx.Client(timeout=20) as client:
        tenant_a = create_tenant(client, "A")
        tenant_b = create_tenant(client, "B")

        challenge = client.post(
            f"{BASE}/v1/agent-identity/challenges",
            headers=headers(tenant_a),
            json={"purpose": "REGISTER_AGENT", "public_key": public_key},
        )
        challenge.raise_for_status()
        challenge_body = challenge.json()
        registration = client.post(
            f"{BASE}/v1/agent-identity/agents",
            headers=headers(tenant_a),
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

        api_key_a = create_api_key(
            client, tenant_a, f"Disposable acceptance A {uuid.uuid4()}",
            ["authority:evaluate", "authority:consume", "receipts:read"],
        )
        api_key_b = create_api_key(
            client, tenant_b, f"Disposable isolation probe B {uuid.uuid4()}",
            ["authority:consume", "receipts:read"],
        )

    fixture = {
        "agent_id": agent["agent_id"],
        "org_id": tenant_a,
        "tenant_b_org_id": tenant_b,
        "key_id": fingerprint,
        "private_key_b64": base64.b64encode(bytes(key)).decode("ascii"),
        "action": ACTION,
        "parameters": PARAMETERS,
        "api_key_id": api_key_a["key_id"],
        "tenant_b_api_key_id": api_key_b["key_id"],
    }
    FIXTURE.write_text(json.dumps(fixture, indent=2) + "\n", encoding="utf-8")
    FIXTURE.chmod(0o600)
    env_text = "\n".join([
        f"export VGS_PASSPORT_STAGING_API_KEY={shlex.quote(api_key_a['api_key'])}",
        f"export VGS_PASSPORT_TENANT_B_API_KEY={shlex.quote(api_key_b['api_key'])}",
        f"export VGS_PASSPORT_STAGING_URLS={shlex.quote(BASE)}",
        f"export VGS_PASSPORT_FIXTURE={shlex.quote(str(FIXTURE))}",
        "",
    ])
    ENV_FILE.write_text(env_text, encoding="utf-8")
    ENV_FILE.chmod(0o600)
    print("Provisioned two disposable Passport staging tenants and one synthetic agent.")
    print(f"Tenant A: {tenant_a}")
    print(f"Tenant B: {tenant_b}")
    print(f"Agent: {fixture['agent_id']}")
    print(f"Fixture: {FIXTURE}")
    print(f"Private environment file: {ENV_FILE}")
    print("No credential values were printed. Keep both files out of Git.")

if __name__ == "__main__":
    main()
