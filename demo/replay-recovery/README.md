# VeriSigil Replay & Recovery Demonstrator

This folder contains a reproducible, independent **local reference-model demonstration** of the replay/recovery invariant raised in the Veriprajna correspondence.

## Run it

Requires Python 3.10+ and uses only the Python standard library:

```bash
python demo/replay-recovery/replay_recovery_demo.py
python demo/replay-recovery/replay_recovery_demo.py --json
python -m unittest discover -s demo/replay-recovery -v
```

The demo creates a temporary SQLite authority ledger, launches two independent OS processes that race to consume one commitment, then starts a fresh process that attempts replay. It also exercises a lost-response-after-commit retry and an altered-parameters attempt.

## What a passing run demonstrates

- At most one concurrent process wins the conditional consume transition.
- The consumed state remains visible after the original process exits and a new process reconnects.
- A second process cannot replay an already-consumed commitment.
- A retry after a simulated lost response does not mint a second authorization.
- A commitment cannot be substituted for different action parameters.
- An unavailable authority store raises a fail-closed error.

## Critical evidence boundary

**This is not a live VeriSigil API or Supabase integration test.** SQLite is used as an executable reference model for the transaction invariant. A passing local run is classified as `LOCAL_REFERENCE_MODEL`, not as proof of the deployed API, deployed database migration, Railway restart recovery, or downstream actuator enforcement.

The authenticated staging probes remain the authoritative route for those claims:

- `tests/staging_restart_continuity.py` — prepare, controlled API A restart, verify via API A and API B.
- `tests/staging_authenticated_lifecycle.py` — authenticated staging lifecycle.
- `tests/passport_runtime_authority_acceptance.py` — Passport runtime-authority acceptance.

Those probes require owner-supplied disposable staging credentials and explicit isolated endpoints. Do not place secrets in the repository or CI logs. Do not point them at production.

## Independent review challenge

A reviewer can run the commands above from a clean checkout, inspect the source, and then compare the reference-model invariant with the actual database RPC and staging evidence. The reference model intentionally does not claim that SQLite and Supabase have identical operational behavior.
