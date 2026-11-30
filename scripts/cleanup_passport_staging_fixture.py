"""Revoke only the disposable Passport agent and API keys created by the fixture script."""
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

def main() -> None:
    fixture = json.loads(FIXTURE.read_text(encoding="utf-8"))
    with httpx.Client(timeout=20) as client:
        key_a = client.post(
            f"{BASE}/v1/agent-identity/api-keys/{fixture['api_key_id']}/revoke",
            headers=headers(fixture["org_id"]),
        )
        agent = client.post(
            f"{BASE}/v1/agent-identity/agents/{fixture['agent_id']}/revoke",
            headers=headers(fixture["org_id"]),
        )
        key_b = client.post(
            f"{BASE}/v1/agent-identity/api-keys/{fixture['tenant_b_api_key_id']}/revoke",
            headers=headers(fixture["tenant_b_org_id"]),
        )
    for label, response in (("Tenant A API key", key_a), ("Tenant A agent", agent), ("Tenant B API key", key_b)):
        print(f"{label} revocation: HTTP {response.status_code}")
        response.raise_for_status()
    print("Disposable fixture credentials and agent revoked. Remove local fixture and env files securely.")

if __name__ == "__main__":
    main()
