# Replay & Recovery Assurance — Engineering Completion Gate

This document is a release gate, not a claim that the feature is production-ready.

## Inspection findings

The durable-validation-receipt adapter in the reviewed source branch has the following architecture and risk boundaries:

- Validation receipts are stored and retrieved through Supabase REST.
- One-time consume is delegated to the `vgs_consume_validation_receipt` RPC.
- The API checks receipt signature, proposal binding, ALLOW ruling, consumed state and rechecks authority/capacity before calling the execution authorization core.
- The adapter's `consumed_at` pre-read is not a concurrency control. The database consume RPC must be the authoritative atomic guard.
- Consumption precedes authority/capacity rechecks and downstream authorization issuance. A failed recheck therefore consumes the receipt without issuing authorization. This may be safe against replay but creates a recovery/idempotency question and must be tested and designed deliberately.
- The adapter writes the generated execution authorization into `core._EXECUTION_AUTH`. This in-process storage is not evidence of durable state or cross-instance execution-token availability. Its downstream use, persistence, lifecycle and actual execution boundary must be traced before claiming restart/multi-instance readiness.
- A timeout around the consume RPC creates an ambiguous outcome: the database may have consumed the receipt while the caller did not receive confirmation. This must not be interpreted as authorization. Recovery must safely reconcile the state.

## Required architecture decisions before implementation is declared complete

1. **Single authoritative consume transition:** database-enforced conditional consume, immutable proposal binding and strict permission controls. Confirm schema, migration and RPC implementation against the deployed isolated backend.
2. **Execution authorization lifecycle:** trace issuance, validation, storage, retrieval, expiry, revocation and downstream execution. Identify every in-memory-only state and determine whether durable/distributed consistency is required.
3. **Ambiguous outcome handling:** define a safe state machine for timeout-after-commit, lost response, retry and recovery. Never issue duplicate authority; never turn uncertainty into ALLOW.
4. **Recovery:** define startup recovery and consistency reconciliation; stale or missing state must fail closed.
5. **Multi-instance:** demonstrate the authoritative consume and relevant authorization state across independent processes, not merely threads or mocks.
6. **Operational isolation:** live tests require explicit disposable/test backend identity and endpoint allowlisting; reject production targets and refuse tests without isolation proof.
7. **Evidence:** retain test results, test-run identity, environment identity, source SHA, dependency versions and failure logs. Evidence must be reproducible and tamper-evident.
8. **Execution boundary:** authorization issuance is not proof of downstream action control. Verify the actual enforcement integration and define the limit of the guarantee.

## Required test groups

- Receipt creation, retrieval, duplicate creation, malformed data and proposal mismatch.
- Atomic consume race with many independent requests and independent API processes.
- Reuse, stale receipt, expired receipt, invalid signature and altered payload.
- Process restart before consume, after consume and after an ambiguous consume response.
- Database outage, delayed responses, connection reset and partial failures.
- Authority/capacity changes before authorization, recheck failures and no issuance.
- Authorization lifecycle across instances and process restarts.
- Downstream enforcement, expiry and replay attempts at the actual action boundary.
- Recovery state mismatch, missing records, corrupted records and fail-closed behavior.
- CI isolation, secret handling, evidence retention and release gating.

## Release status

All live persistence, restart, multi-process, recovery, ambiguous-timeout, downstream enforcement and production-readiness claims remain **NOT PROVEN** until verified evidence is retained from the dedicated isolated environment. Mock tests and static inspection are not sufficient evidence.
