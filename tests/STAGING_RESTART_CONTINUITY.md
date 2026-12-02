# Passport restart-continuity acceptance (isolated staging only)

This is a controlled, two-phase experiment. It is not a production test and must not use production credentials, customer data, or production Railway services.

## Preconditions

- Two independently deployed Railway **staging** API services (API A and API B).
- Both services use the same isolated staging Supabase project.
- Confirm both staging services are healthy before starting.
- The operator can restart API A only. Do not restart the database or a service with an attached data volume.
- Install the test dependencies locally: `python -m pip install pynacl rfc8785`.

## Environment

Set these locally in a protected shell; never commit them or paste them into chat:

- `VERISIGIL_STAGING_SUPABASE_URL`: isolated Supabase project URL.
- `VERISIGIL_STAGING_SUPABASE_ANON_KEY`: that project's anon key.
- `VERISIGIL_STAGING_TEST_OWNER_EMAIL`: dedicated staging owner account.
- `VERISIGIL_STAGING_TEST_OWNER_PASSWORD`: dedicated staging owner password.
- `VGS_PASSPORT_STAGING_URLS`: comma-separated API A and API B HTTPS Railway staging URLs.

The script requires exactly two distinct HTTPS Railway staging hosts, rejects production-labelled hosts and URL credentials/query strings, and binds the verification checkpoint to the exact API A/API B endpoint pair used during preparation. Keep the checkpoint file private; it contains tenant/agent/commitment identifiers and a signed consume request, but no passwords, access tokens, API keys, or private signing keys.

## Procedure

1. Confirm the environment values and verify that API A and API B are distinct staging deployments sharing the same isolated database.
2. Run `python tests/staging_restart_continuity.py prepare`.
3. Immediately restart **API A only** in the Railway staging environment. Do not redeploy or restart the database. Wait for API A's readiness endpoint to return healthy.
4. Run `python tests/staging_restart_continuity.py verify` as soon as possible. The authority commitment TTL is capped at 60 seconds.
5. Preserve the checkpoint and output as evidence. Verification revokes the synthetic agent in a `finally` cleanup path, including when a verification assertion fails. The API does not currently expose tenant deletion, so the empty synthetic tenant record remains.

## Pass criteria and interpretation

- **Full pass:** signed receipt is readable and valid through both APIs after API A restart; it remains consumable within TTL; API B consumes it once; both APIs subsequently report it consumed and non-consumable; synthetic agent revocation succeeds.
- **Partial pass:** receipt persistence/signature survives and both APIs report non-consumable only after the recorded expiry timestamp has elapsed. This does not prove post-restart consumability; repeat with a faster controlled restart.
- **Fail:** a commitment becomes non-consumable before its recorded expiry, the two APIs disagree, or the checkpoint endpoint pair differs from the current configured pair.
- **Fail:** receipt is missing/invalid, API instances disagree, post-restart consume is not exactly once, or cleanup/revocation fails.
- A successful run proves only the named staging deployment and tested code version. It does not prove downstream actuator enforcement or production readiness.

Never mark a blocked, skipped, timed-out, or partially completed run as a pass.
