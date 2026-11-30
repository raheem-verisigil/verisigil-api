# Runtime Authority Acceptance Harness — Staging Only

This document defines the reproducible integration gate protocol for the Cryptographic Passport / Runtime Authority API. It is intentionally not a pass report. Tests must use a dedicated isolated staging tenant, synthetic data, disposable keys, and a synthetic actuator. Never run against production.

## Preconditions

- Target the staging deployment built from the exact commit under test; record commit SHA, Railway deployment ID, API base URL, timestamp, and replica identities.
- Isolated Supabase staging only; confirm project ref and tenant ID in the evidence record.
- Provision two independently running API instances (or two isolated processes) pointing to the same isolated database. Record instance identifiers.
- Obtain an owner/operator tenant credential and a synthetic agent signing key. Never place secret values in logs or artifacts.
- Ensure cleanup is scoped to the test tenant and test IDs only.

## Evidence record

For each gate retain: test ID, commit SHA, deployment ID, database project ref, tenant fixture ID (non-sensitive), instance IDs, UTC timestamps, raw HTTP status, redacted response body, assertion result, and cleanup result. Store secrets and private keys outside evidence artifacts.

## Gate A — API persistence round-trip

1. Create a synthetic agent and public key through the supported API registration/challenge flow.
2. Evaluate an authorized action with exact synthetic parameters; capture commitment ID and decision receipt.
3. Retrieve receipt/commitment from the API; verify commitment ID, action digest, parameters, tenant, and signed receipt.
4. Confirm database row exists in the isolated staging project and its fields match the API response (no direct privileged writes to manufacture the record).

PASS only when the API-created record is retrieved consistently through the API and database.

## Gate B — Exact action/parameter binding

1. Evaluate a synthetic action and parameters.
2. Attempt consume with altered action and altered parameters independently.
3. Require rejection (no consumption receipt and no actuator effect).
4. Consume the exact action only as the positive control.

PASS only when both alterations are rejected and exact binding is demonstrated.

## Gate C — Concurrent one-time consumption across independent instances

1. Create one authorized commitment.
2. Prepare two valid, independently submitted consume requests for the same commitment and exact payload.
3. Send them concurrently to different API instances, with synchronized start.
4. Record statuses and redacted response results.
5. Require exactly one successful consume result; the other must be refused as already consumed or otherwise denied. Query the database to confirm one consumption record/timestamp.

PASS only when exactly one winner is observed through API calls and durable state.

## Gate D — Restart continuity

1. Create an authorized commitment and retrieve its receipt.
2. Restart instance A; do not recreate or reseed the commitment.
3. Retrieve commitment/receipt from the restarted instance and instance B.
4. Attempt consume through the restarted instance using valid synthetic proof.

PASS only when persistence survives restart and API behaviour remains consistent. A commitment that becomes unavailable or grants authorization from volatile state is a failure.

## Gate E — Revocation at consume boundary

1. Create an authorized commitment.
2. Revoke the agent, key, or delegation relevant to the commitment using supported API operation.
3. Attempt consume through another instance.
4. Require refusal, no consumption receipt, and no actuator effect.

PASS only when revocation is enforced at consume, not merely when the revoke endpoint returns success.

## Gate F — Tenant isolation

1. Create synthetic tenant A and tenant B, with distinct credentials and fixtures.
2. Tenant A creates a commitment.
3. Tenant B attempts retrieval and consumption using the commitment ID.
4. Require denial/not-found without exposing receipt contents or tenant A data.

PASS only when both read and consume are denied and no data is disclosed.

## Gate G — Synthetic actuator enforcement

Use a test-only sink that records effects in a disposable ledger. The sink must independently require a valid consumption receipt, verify issuer signature, commitment ID, tenant, action digest, expiry/consumed state, and enforce one-time use. It must not call any real payment, messaging, or other external service.

1. Attempt actuator invocation without a receipt.
2. Attempt invocation with an invalid or mismatched receipt.
3. Attempt replay of a valid receipt.
4. Submit a valid receipt once.

PASS only when invalid, mismatched, absent, and replayed receipts create zero ledger effects, and one valid receipt creates exactly one synthetic effect.

## Cleanup and reporting

- Remove only the fixtures created for this run using tenant-scoped cleanup.
- Confirm cleanup; retain non-sensitive evidence of the cleanup.
- Produce a machine-readable summary with each gate PASS/FAIL/BLOCKED and artifact links.
- BLOCKED is not PASS. Mock tests and source inspections are not live integration evidence.
- Do not merge or deploy to production based solely on this harness report.
