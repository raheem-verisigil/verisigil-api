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

Use a verified tenant-owner Supabase access token for the isolated staging environment. Do not paste it into chat or commit it.

\`\`\`bash
export VGS_PASSPORT_STAGING_BASE_URL="https://verisigil-passport-staging-api-staging.up.railway.app"
export OWNER_SUPABASE_JWT="<owner access token, supplied locally>"
python scripts/provision_passport_staging_fixture.py
\`\`\`

The script generates an Ed25519 keypair locally, registers the public key through the challenge/proof-of-possession flow, registers a disposable agent with one synthetic capability, and creates a tenant API key with only:
- \`authority:evaluate\`
- \`authority:consume\`
- \`receipts:read\`

The private signing seed is written only to the local fixture file. The API key is written only to a local owner-only environment file. Neither file belongs in Git.

Run the acceptance tests:

\`\`\`bash
set -a
source passport_staging.env
set +a
pytest -q tests/passport_runtime_authority_acceptance.py
\`\`\`

## Gates and evidence

1. API persistence round-trip and signed receipt verification.
2. Exact parameter binding and altered-parameter rejection.
3. Altered-action rejection.
4. One-time consumption and replay rejection.
5. Concurrent consume across two independently deployed API instances, exactly one success.
6. Restart continuity: evaluate, restart an instance, then read and consume the same commitment without reseeding.
7. Revocation: evaluate, revoke the disposable agent/key, then prove consume is denied and the commitment remains unconsumed.
8. Tenant isolation: tenant B cannot read or consume tenant A's commitment.
9. Synthetic sink enforcement: a test-only ledger accepts exactly one valid consumed receipt and records zero effects for absent, invalid, mismatched, expired, revoked, or replayed receipts.

A single Railway replica cannot satisfy the independent-instance gate. Do not label concurrent multi-instance testing passed until two separately identified deployments are verified against the same isolated Supabase project.

## Cleanup

After collecting evidence, run the cleanup script with the same owner token and fixture:

\`\`\`bash
python scripts/cleanup_passport_staging_fixture.py
\`\`\`

Confirm both revocations succeeded, then securely remove the local fixture and environment file. Cleanup must never touch records outside the disposable fixture.

**BLOCKED is not PASS.** Source inspection, startup health, mocks, or a successful SQL function review are not live lifecycle evidence. No merge to production or production deployment follows automatically from this protocol.
