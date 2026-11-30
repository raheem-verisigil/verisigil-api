# Replay & Recovery Assurance — Build Gate (v0.1)

## Core architecture boundary

This work strengthens the existing durable validation-receipt adapter and
execution authorization boundary. It does not create a parallel authorization
system, replace the receipt consume RPC, or imply downstream sink enforcement.

## First implementation slice

The initial adapter contract tests cover:

- Persist/read request contract through a backend simulator.
- Atomic consume contract with exactly one winner under concurrent calls.
- Proposal identifier binding.
- Fail-closed behavior when the backend is unavailable.
- RPC payload binding to both receipt and proposal identifiers.

## Evidence boundary

The tests in `tests/test_replay_recovery_adapter_contract.py` are
**mock-backed contract tests**. They test adapter call shape and the contract
expected of a backend; they do not prove:

- real Supabase data persistence;
- restart recovery of the deployed application;
- database-level atomicity across two API instances;
- live API-to-Supabase receipt integration;
- registry durability/freshness;
- actuator-side enforcement.

## Required next gates

1. Run these adapter tests on the exact branch commit.
2. Build a disposable isolated Supabase integration target and apply the
   repository migration under test, not production.
3. Exercise API receipt creation/read/consume with that isolated target.
4. Restart a test process and independently verify the receipt's persisted state.
5. Run two separately launched API processes against the same disposable
   database and verify the database consume function permits only one winner.
6. Validate recovery uncertainty and database/network outage behavior.
7. Publish raw test output, commit, environment identity (non-secret), and
   test classification. Do not upgrade claims without observed results.

## Safety restrictions

- Test-only keys, synthetic fixtures and disposable backend.
- The integration runner must refuse production hostnames and must not execute
  unless the isolated target is explicitly configured.
- No production probes, migrations, requests, deployment or credential use.
- Do not mark restart recovery or multi-instance replay as proven from the
  simulator tests.

## Status vocabulary

- IMPLEMENTED: code exists.
- TESTED: exact test execution completed and output retained.
- DEMONSTRATED: behavior observed in named environment.
- INDEPENDENTLY VERIFIED: reproducible by another party using retained evidence.
- NOT PROVEN: insufficient evidence.
