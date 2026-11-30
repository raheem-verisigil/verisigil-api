"""Revoke only the disposable Passport agent and API key created by the fixture script.

Requires OWNER_SUPABASE_JWT and the local fixture JSON. Never run against production.
"""
from __future__ import annotations

import json
import os
from pathlib import Path

import httpx

BASE = os.environ["VGS_PASSPORT_STAGING_BASE_URL"].rstrip("/")
OWNER_JWT = os.environ["OWNER_SUPABASE_JWT"]
FIXTURE = Path(os.getenv("VGS_PASSPORT_FIXTURE", "passport_staging_fixture.json"))

def main() -> None:
    fixture = json.loads(FIXTURE.read_text(encoding="utf-8"))
    headers = {"Authorization": f"Bearer {OWNER_JWT}", "Content-Type": "application/json"}
    with httpx.Client(timeout=20) as client:
        key = client.post(
            f"{BASE}/v1/agent-identity/api-keys/{fixture['api_key_id']}/revoke",
            headers=headers,
        )
        agent = client.post(
            f"{BASE}/v1/agent-identity/agents/{fixture['agent_id']}/revoke",
            headers=headers,
        )
    print(f"API key revocation: HTTP {key.status_code}")
    print(f"Agent revocation: HTTP {agent.status_code}")
    key.raise_for_status()
    agent.raise_for_status()
    print("Disposable fixture authority revoked. Remove the local fixture and env file securely.")

if __name__ == "__main__":
    main()
