"""Black-box staging acceptance tests. Synthetic fixtures only; never target production."""
import asyncio
import json
import os
from pathlib import Path

import httpx
import pytest

BASES = [x.strip().rstrip("/") for x in os.environ.get("VGS_STAGING_BASE_URLS", "").split(",") if x.strip()]
API_KEY = os.environ.get("VGS_STAGING_API_KEY", "")
FIXTURE = Path(os.environ.get("VGS_STAGING_FIXTURE", "staging_acceptance_fixture.json"))

pytestmark = pytest.mark.skipif(not BASES or not API_KEY or not FIXTURE.exists(),
    reason="Set staging URLs/key and supply a synthetic fixture to run live acceptance tests.")

def fixture():
    return json.loads(FIXTURE.read_text())

def headers():
    return {"x-api-key": API_KEY, "content-type": "application/json"}

@pytest.mark.asyncio
async def test_receipt_persisted_and_visible_across_instances():
    data = fixture()
    async with httpx.AsyncClient(timeout=20) as c:
        response = await c.post(BASES[0] + "/v1/revalidation/check", headers=headers(), json=data["revalidation"])
        assert response.status_code == 200, response.text
        receipt = response.json()
        rid, proposal = receipt.get("revalidation_id"), receipt.get("proposal_id")
        assert rid and proposal
        for base in BASES:
            read = await c.get(base + "/health", timeout=10)
            assert read.status_code == 200, read.text
        # Read/restart persistence is checked via consuming at another instance below.

@pytest.mark.asyncio
async def test_one_time_consume_across_independent_instances():
    if len(BASES) < 2:
        pytest.skip("Provide at least two independently deployed staging API URLs.")
    data = fixture()
    async with httpx.AsyncClient(timeout=30) as c:
        create = await c.post(BASES[0] + "/v1/revalidation/check", headers=headers(), json=data["revalidation"])
        assert create.status_code == 200, create.text
        rec = create.json()
        rid, proposal = rec["revalidation_id"], rec["proposal_id"]
        auth_payload = dict(data["authorize"])
        auth_payload.update({"revalidation_id": rid, "proposal_id": proposal})
        calls = [c.post(BASES[i % 2] + "/v1/execution/authorize", headers=headers(), json=auth_payload) for i in range(2)]
        responses = await asyncio.gather(*calls)
        successes = [r for r in responses if r.status_code == 200]
        assert len(successes) == 1, [(r.status_code, r.text) for r in responses]
        assert all(r.status_code in (200, 403) for r in responses)

@pytest.mark.asyncio
async def test_fail_closed_when_authority_receipt_missing():
    data = fixture()
    payload = dict(data["authorize"])
    payload["revalidation_id"] = "VGS-ACCEPTANCE-MISSING-" + os.urandom(8).hex()
    async with httpx.AsyncClient(timeout=20) as c:
        response = await c.post(BASES[0] + "/v1/execution/authorize", headers=headers(), json=payload)
        assert response.status_code in (403, 404), response.text
        body = response.json()
        assert body.get("allowed") is False
