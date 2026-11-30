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
