 security/terry-fail-closed-execution-20261113
# Staging acceptance harness (black-box)

This harness targets **synthetic staging only**. It does not deploy, merge, or call a real actuator.

## Requirements
- Two independently deployed API instances (different deployment/service endpoints), configured to use the same isolated staging database.
- Synthetic-only API key and fixture.
- Both URLs must be staging endpoints. Do not point this harness at production.

## Fixture
Create `staging_acceptance_fixture.json` locally (do not commit secrets) with:
```json
{
  "revalidation": { "proposal_id": "synthetic-proposal", "agent_id": "synthetic-agent", "action_type": "synthetic-action", "capacity_assertion_id": "synthetic-assertion", "required_capacity": 1, "amount": 1 },
  "authorize": { "proposal_id": "synthetic-proposal", "ttl_seconds": 30 }
}
```
Adapt fixture fields to the actual staging API's documented schema and synthetic seeded state.

## Run
```bash
python -m pip install pytest pytest-asyncio httpx
export VGS_STAGING_BASE_URLS="https://instance-a.example,https://instance-b.example"
export VGS_STAGING_API_KEY="synthetic-only-key"
export VGS_STAGING_FIXTURE="staging_acceptance_fixture.json"
pytest -q tests/staging_acceptance_blackbox.py
```

The harness asserts cross-instance one-time consume (exactly one authorization succeeds), and missing receipts fail closed. Its first test creates a receipt and validates a successful API response; the persistence/restart proof is the cross-instance consume test, which must be run after a restart cycle as a separately recorded experiment to distinguish durability from replica sharing.

**Limitations:** current tests are not a complete restart protocol, revoked-authority test, altered-action test, tenant-isolation test, or sink enforcement test. Those require appropriate staging fixtures and/or API contracts. No test is considered passed until executed against the actual staging deployment.

# Passport Runtime-Authority Acceptance — Staging Only

This protocol targets the deployed Passport API and isolated Supabase staging project. It is not a pass report. No test may target production or use an existing customer/tenant record.

## Verified target

- Railway service: \`verisigil-passport-staging-api\`
- Environment: \`staging\`
- Deployment source branch: \`main\`
- Current public host: \`https://verisigil-passport-staging-api-staging.up.railway.app\`
- Supabase staging project ref: \`lgyxxxvlxlynylhjxbxb\`

Re-check the active deployment and host before each run. Record commit SHA, deployment ID, API host, project ref, test tenant ID, test agent ID, and UTC timestamps.

## Provision a disposable fixture

Use a verified Supabase access token for the isolated staging environment. Do not paste it into chat or commit it. The provisioning script creates two new disposable tenants through the supported tenant-creation endpoint, so it does not reuse existing tenant data.

\`\`\`bash
export VGS_PASSPORT_STAGING_BASE_URL="https://verisigil-passport-staging-api-staging.up.railway.app"
export OWNER_SUPABASE_JWT="<owner access token, supplied locally>"
python scripts/provision_passport_staging_fixture.py
\`\`\`

The script creates tenant A and tenant B, generates an Ed25519 keypair locally, registers the public key in tenant A through the challenge/proof-of-possession flow, and creates two tenant-scoped API keys. Tenant A's key has only:
- \`authority:evaluate\`
- \`authority:consume\`
- \`receipts:read\`

The private signing seed is written only to the local fixture file. The API key is written only to a local owner-only environment file. Neither file belongs in Git.

Run the acceptance tests:

\`\`\`bash
set -a
source passport_staging.env
set +a
# Route persistence and race tests across two separately deployed API services.
export VGS_PASSPORT_STAGING_URLS="https://verisigil-passport-staging-api-staging.up.railway.app,https://verisigil-passport-staging-api-b-staging.up.railway.app"
pytest -q tests/passport_runtime_authority_acceptance.py
\`\`\`

## Gates and evidence

1. API persistence round-trip and signed receipt verification.
2. Exact parameter binding and altered-parameter rejection.
3. Altered-action rejection.
4. Cross-tenant read and consume isolation (tenant B receives 404 for tenant A's commitment).
5. One-time consumption and replay rejection.
6. Concurrent consume across two independently deployed API instances, exactly one success.
7. Restart continuity: evaluate, restart an instance, then read and consume the same commitment without reseeding.
8. Revocation: evaluate, revoke the disposable agent/key, then prove consume is denied and the commitment remains unconsumed.
9. Synthetic sink enforcement: a test-only ledger accepts exactly one valid consumed receipt and records zero effects for absent, invalid, mismatched, expired, revoked, or replayed receipts.

The two Railway services are separately deployed and configured to reference the primary service's isolated-staging Supabase variables. Confirm both deployments remain healthy and both registry loads complete before the race test. The test uses the two public hosts above. Do not label concurrent multi-instance testing passed until the actual race produces exactly one HTTP 200 and one HTTP 409, followed by a persisted consumed receipt.

## Cleanup

After collecting evidence, run the cleanup script with the same owner token and fixture:

\`\`\`bash
python scripts/cleanup_passport_staging_fixture.py
\`\`\`

Confirm both revocations succeeded, then securely remove the local fixture and environment file. Cleanup must never touch records outside the disposable fixture.

**BLOCKED is not PASS.** Source inspection, startup health, mocks, or a successful SQL function review are not live lifecycle evidence. No merge to production or production deployment follows automatically from this protocol.
 main

## Automated two-instance staging acceptance

The manual GitHub Actions workflow [`Passport two-instance replay acceptance (staging only)`](.github/workflows/passport-two-instance-replay-acceptance.yml) provisions disposable synthetic tenants and an agent, runs the authenticated Passport acceptance suite against two distinct API hosts, and attempts credential/agent revocation in an `always()` cleanup step.

Configure these repository Actions secrets before dispatching it: `VGS_PASSPORT_STAGING_BASE_URL` (API A), `VGS_PASSPORT_STAGING_API_B_URL` (API B), and `OWNER_SUPABASE_JWT` (owner JWT for the isolated staging Supabase project). Both API services must use the same isolated staging database. The workflow rejects non-HTTPS, non-Railway, production-labelled, or duplicate API hosts. It does not restart a Railway service; restart continuity remains a separate controlled experiment using `tests/staging_restart_continuity.py`.

A successful workflow run demonstrates the acceptance suite against the named staging deployment only. It does not prove downstream actuator enforcement or production readiness. Cleanup failures must be investigated; do not treat an incomplete cleanup as success.

