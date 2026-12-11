# Replay & Recovery Assurance — internal test boundary

## Purpose
Strengthen regression coverage around the existing durable validation-receipt adapter and atomic-consume migration without claiming live backend integration proof.

## Test scope
- Adapter RPC contract and bound request identifiers.
- No-row consume result remains non-authorizing.
- HTTP failure and malformed result fail as persistence-unavailable.
- SQL migration contract includes conditional consumption, primary-key uniqueness, restricted function privileges and SECURITY DEFINER.

## Evidence boundary
These checks use a mocked HTTP client and source-level migration assertions. They are **not evidence** of durable persistence against a real isolated backend, restart recovery, simultaneous consumption through two API instances, registry recovery, or downstream enforcement. The mock verifies the adapter request contract only; it does not prove backend behavior.

## Required future integration evidence
| Gate | Status |
|---|---|
| Adapter contract regression tests | Added in this branch; CI pending |
| API-to-real-backend create/read/consume | NOT PROVEN |
| Restart recovery on isolated staging | NOT PROVEN |
| Two-instance consume race on isolated staging | NOT PROVEN |
| Recovery after ambiguous timeout | NOT PROVEN |
| Registry recovery/freshness | NOT PROVEN |

## Safety
Only synthetic records and a dedicated test backend may be used for live integration. No production requests, credentials, migrations, restarts, deployments or customer records are permitted by this test suite.
