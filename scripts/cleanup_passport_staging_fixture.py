"""Revoke only resources recorded in the Passport staging fixture journal.

Tenant deletion is not currently exposed by the Passport API. Cleanup therefore
revokes every created API key, agent key and agent, then reports retained empty
tenant records so they are not mistaken for deleted resources.
"""
from __future__ import annotations

import json
import os
from pathlib import Path

import httpx

BASE = os.environ["VGS_PASSPORT_STAGING_BASE_URL"].rstrip("/")
OWNER_JWT = os.environ["OWNER_SUPABASE_JWT"]
FIXTURE = Path(os.getenv("VGS_PASSPORT_FIXTURE", "passport_staging_fixture.json"))


def headers(org_id: str) -> dict[str, str]:
    return {
        "Authorization": f"Bearer {OWNER_JWT}",
        "Content-Type": "application/json",
        "x-org-id": org_id,
    }


def revoke(client: httpx.Client, label: str, url: str, org_id: str) -> bool:
    response = client.post(url, headers=headers(org_id))
    if response.status_code in (200, 204):
        print(f"{label}: HTTP {response.status_code}")
        return True
    # A 404 can mean wrong tenant, wrong identifier, or an already-revoked
    # resource. It is not sufficient evidence to certify cleanup.
    if response.status_code == 404:
        print(f"{label}: AMBIGUOUS HTTP 404; verify tenant and resource state")
        return False
    print(f"{label}: FAILED HTTP {response.status_code}; response body withheld")
    return False


def main() -> None:
    if not FIXTURE.exists():
        raise SystemExit(f"Fixture journal not found: {FIXTURE}")
    fixture = json.loads(FIXTURE.read_text(encoding="utf-8"))
    if fixture.get("base_url") and fixture["base_url"].rstrip("/") != BASE:
        raise SystemExit("Refusing cleanup: journal base URL does not match VGS_PASSPORT_STAGING_BASE_URL.")

    outcomes = []
    with httpx.Client(timeout=20) as client:
        org_a = fixture.get("org_id")
        org_b = fixture.get("tenant_b_org_id")
        # Revoke the public key before the agent identity so an agent-level
        # revocation cannot make the key-level result ambiguous.
        if org_a and fixture.get("api_key_id"):
            outcomes.append(revoke(
                client, "Tenant A API key",
                f"{BASE}/v1/agent-identity/api-keys/{fixture['api_key_id']}/revoke", org_a,
            ))
        if org_b and fixture.get("tenant_b_api_key_id"):
            outcomes.append(revoke(
                client, "Tenant B API key",
                f"{BASE}/v1/agent-identity/api-keys/{fixture['tenant_b_api_key_id']}/revoke", org_b,
            ))
        if org_a and fixture.get("key_id"):
            outcomes.append(revoke(
                client, "Agent public key",
                f"{BASE}/v1/agent-identity/keys/{fixture['key_id']}/revoke", org_a,
            ))
        if org_a and fixture.get("agent_id"):
            outcomes.append(revoke(
                client, "Agent identity",
                f"{BASE}/v1/agent-identity/agents/{fixture['agent_id']}/revoke", org_a,
            ))

    if outcomes and not all(outcomes):
        raise SystemExit("Cleanup incomplete. Keep the journal and retry only after investigating the reported failures.")
    if not outcomes:
        print("No credential or agent identifiers were recorded; no revocation requests were made.")
    else:
        print("All recorded credential and agent revocation requests returned HTTP 200/204.")

    tenants = [x for x in (fixture.get("org_id"), fixture.get("tenant_b_org_id")) if x]
    if tenants:
        print("Tenant records retained (the API has no tenant-delete endpoint): " + ", ".join(tenants))
    print("After independently verifying resource state, securely remove the local fixture and env files.")


if __name__ == "__main__":
    main()
