# Passport runtime-authority staging acceptance

This harness targets the implemented Passport routes, not legacy Terry endpoints. Use only an isolated staging tenant and a disposable synthetic agent. Never use production.

## Pre-provisioned fixture
A tenant owner provisions a synthetic agent whose passport declares the test action capability, then creates a tenant API key scoped to `authority:evaluate`, `authority:consume`, and `receipts:read`. Keep the private key and API key out of Git.

Create `passport_staging_fixture.json` locally:
```json
{
  "agent_id": "synthetic-agent-uuid",
  "key_id": "sha256-fingerprint-of-32-byte-ed25519-public-key",
  "private_key_b64": "base64-encoded-32-byte-ed25519-seed",
  "action": "synthetic.acceptance_probe",
  "parameters": {"fixture": "verisigil-staging-only", "sequence": 1}
}
```
The fingerprint is SHA-256 of the raw Ed25519 public key. The matching public key must be registered on this disposable agent.

## Run
`pip install pytest pytest-asyncio httpx pynacl rfc8785`
```bash
export VGS_PASSPORT_STAGING_URLS="https://instance-a.example,https://instance-b.example"
export VGS_PASSPORT_STAGING_API_KEY="synthetic-tenant-api-key"
export VGS_PASSPORT_FIXTURE="passport_staging_fixture.json"
pytest -q tests/passport_runtime_authority_acceptance.py
```
Only supply two URLs after verifying they are independently running API instances backed by the same isolated staging database.

## Separate lifecycle evidence still required
- Restart recovery: evaluate, restart the API without changing the DB, then read and consume the same commitment; record deployment IDs before/after.
- Revocation: evaluate, revoke the disposable agent/key, then consume; expect 403 and confirm commitment remains unconsumed.
- Tenant isolation: a second tenant must receive 404 when reading the first tenant's commitment.
- Synthetic sink: a test-only sink must accept work only after successful consume; verify rejected/revoked/expired/tampered/replayed requests create zero sink actions.
- Independent-instance evidence: prove distinct running instances and the same isolated Supabase project.

No gate is passed until the tests are run against verified staging endpoints.