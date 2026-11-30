"""Provision isolated disposable Passport fixtures with a durable local recovery journal.

Tenant records cannot currently be deleted through the Passport API. If provisioning
fails, the journal preserves every created credential identifier so cleanup can
revoke credentials and identities without guessing or touching existing tenants.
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
PRIVATE_KEY_FILE = Path(os.getenv("VGS_PASSPORT_PRIVATE_KEY_FILE", "passport_staging_private_key.b64"))


def save_journal(state: dict) -> None:
    """Persist progress after each remote mutation; never print secrets."""
    tmp = FIXTURE.with_suffix(FIXTURE.suffix + ".tmp")
    payload = (json.dumps(state, indent=2) + "\n").encode("utf-8")
    # Create the temporary journal with restrictive permissions from the
    # first filesystem operation; chmod-after-write leaves a permission window.
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp, FIXTURE)
    except Exception:
        try:
            tmp.unlink()
        except FileNotFoundError:
            pass
        raise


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
    if FIXTURE.exists() or ENV_FILE.exists() or PRIVATE_KEY_FILE.exists():
        existing = [str(path) for path in (FIXTURE, ENV_FILE, PRIVATE_KEY_FILE) if path.exists()]
        raise SystemExit(
            "Refusing to overwrite existing local fixture material: "
            + ", ".join(existing)
            + ". Clean up or move it explicitly before starting another run."
        )
    key = SigningKey.generate()
    public_key = base64.b64encode(bytes(key.verify_key)).decode("ascii")
    fingerprint = hashlib.sha256(bytes(key.verify_key)).hexdigest()
    state = {
        "schema": "verisigil-passport-staging-fixture-v2",
        "base_url": BASE,
        "agent_id": None,
        "org_id": None,
        "tenant_b_org_id": None,
        "key_id": fingerprint,
        "action": ACTION,
        "parameters": PARAMETERS,
        "api_key_id": None,
        "tenant_b_api_key_id": None,
        "provisioning_complete": False,
    }
    # Keep the signing secret in a separate owner-only file; the recovery journal
    # contains identifiers only and can be inspected without exposing private key material.
    private_fd = os.open(PRIVATE_KEY_FILE, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(private_fd, "w", encoding="ascii") as private_handle:
        private_handle.write(base64.b64encode(bytes(key)).decode("ascii") + "\\n")
        private_handle.flush()
        os.fsync(private_handle.fileno())
    # Save before the first remote write so even an interrupted run has a journal.
    save_journal(state)
    api_key_a_raw = None
    api_key_b_raw = None
    try:
        with httpx.Client(timeout=20) as client:
            state["org_id"] = create_tenant(client, "A")
            save_journal(state)

            state["tenant_b_org_id"] = create_tenant(client, "B")
            save_journal(state)

            challenge = client.post(
                f"{BASE}/v1/agent-identity/challenges",
                headers=headers(state["org_id"]),
                json={"purpose": "REGISTER_AGENT", "public_key": public_key},
            )
            challenge.raise_for_status()
            challenge_body = challenge.json()
            registration = client.post(
                f"{BASE}/v1/agent-identity/agents",
                headers=headers(state["org_id"]),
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
            state["agent_id"] = registration.json()["agent"]["agent_id"]
            save_journal(state)

            api_key_a = create_api_key(
                client, state["org_id"], f"Disposable acceptance A {uuid.uuid4()}",
                ["authority:evaluate", "authority:consume", "receipts:read"],
            )
            state["api_key_id"] = api_key_a["key_id"]
            api_key_a_raw = api_key_a["api_key"]
            # The journal stores only the revocation identifier, never the raw API key.
            save_journal(state)

            api_key_b = create_api_key(
                client, state["tenant_b_org_id"], f"Disposable isolation probe B {uuid.uuid4()}",
                ["authority:consume", "receipts:read"],
            )
            state["tenant_b_api_key_id"] = api_key_b["key_id"]
            api_key_b_raw = api_key_b["api_key"]
            state["provisioning_complete"] = True
            save_journal(state)

    except Exception:
        print("Provisioning did not complete. A recovery journal was retained.")
        print(f"Journal: {FIXTURE}")
        print("Run scripts/cleanup_passport_staging_fixture.py with the same isolated staging URL and owner JWT.")
        print("Any tenant records already created remain empty; the API currently exposes no tenant-delete operation.")
        raise

    env_text = "\n".join([
        f"export VGS_PASSPORT_STAGING_API_KEY={shlex.quote(api_key_a_raw)}",
        f"export VGS_PASSPORT_TENANT_B_API_KEY={shlex.quote(api_key_b_raw)}",
        f"export VGS_PASSPORT_STAGING_URLS={shlex.quote(BASE)}",
        f"export VGS_PASSPORT_FIXTURE={shlex.quote(str(FIXTURE))}",
        f"export VGS_PASSPORT_PRIVATE_KEY_FILE={shlex.quote(str(PRIVATE_KEY_FILE))}",
        "",
    ])
    ENV_FILE.write_text(env_text, encoding="utf-8")
    ENV_FILE.chmod(0o600)
    print("Provisioned two disposable Passport staging tenants and one synthetic agent.")
    print(f"Tenant A: {state['org_id']}")
    print(f"Tenant B: {state['tenant_b_org_id']}")
    print(f"Agent: {state['agent_id']}")
    print(f"Fixture journal: {FIXTURE}")
    print(f"Private environment file: {ENV_FILE}")
    print(f"Private signing-key file: {PRIVATE_KEY_FILE}")
    print("No credential values were printed. Keep both files out of Git.")


if __name__ == "__main__":
    main()
