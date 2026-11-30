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
