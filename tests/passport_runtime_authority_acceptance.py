"""Black-box acceptance tests for the Passport runtime-authority API."""
import asyncio
import base64
import hashlib
import json
import os
import uuid
from pathlib import Path

import httpx
import pytest
import rfc8785
from nacl.signing import SigningKey

BASES = [v.strip().rstrip("/") for v in os.getenv("VGS_PASSPORT_STAGING_URLS", "").split(",") if v.strip()]
API_KEY = os.getenv("VGS_PASSPORT_STAGING_API_KEY", "")
TENANT_B_API_KEY = os.getenv("VGS_PASSPORT_TENANT_B_API_KEY", "")
FIXTURE = Path(os.getenv("VGS_PASSPORT_FIXTURE", "passport_staging_fixture.json"))
PRIVATE_KEY_FILE = Path(os.getenv("VGS_PASSPORT_PRIVATE_KEY_FILE", "passport_staging_private_key.b64"))
pytestmark = pytest.mark.skipif(
    not BASES or not API_KEY or not FIXTURE.exists() or not PRIVATE_KEY_FILE.exists(),
    reason="Requires isolated staging URLs, synthetic tenant API key and fixture.",
)

def data():
    d = json.loads(FIXTURE.read_text())
    required = {"agent_id", "org_id", "tenant_b_org_id", "key_id", "action", "parameters"}
    assert required.issubset(d), f"Missing fixture fields: {sorted(required - set(d))}"
    assert PRIVATE_KEY_FILE.exists(), "Separate owner-only private signing-key file is required"
    raw = base64.b64decode(PRIVATE_KEY_FILE.read_text(encoding="ascii").strip(), validate=True)
    assert len(raw) == 32
    key = SigningKey(raw)
    assert hashlib.sha256(bytes(key.verify_key)).hexdigest() == d["key_id"], "Key fingerprint mismatch"
    return d, key

def sign(key, obj):
    return base64.b64encode(key.sign(rfc8785.dumps(obj)).signature).decode()

def action_obj(d, params, action=None):
    return {
        "agent_id": d["agent_id"],
        "key_id": d["key_id"],
        "action": action or d["action"],
        "parameters": params,
        "delegation_id": d.get("delegation_id"),
    }

def headers(api_key=API_KEY):
    return {"x-api-key": api_key, "content-type": "application/json"}

async def evaluate(c, base, d, key, params=None):
    params = d["parameters"] if params is None else params
    obj = action_obj(d, params)
    payload = {**obj, "agent_signature": sign(key, obj), "ttl_seconds": 30}
    r = await c.post(base + "/v1/runtime/authority/evaluate", headers=headers(), json=payload)
    assert r.status_code == 200, r.text
    result = r.json()
    assert result["decision"] == "AUTHORIZED", result
    assert result["execution_authorized"] is False and result["actuator_invoked"] is False
    return result

async def consume(c, base, d, key, cid, params=None, action=None, api_key=API_KEY):
    params = d["parameters"] if params is None else params
    obj = action_obj(d, params, action)
    digest = hashlib.sha256(rfc8785.dumps(obj)).hexdigest()
    proof = {
        "commitment_id": cid,
        "action_digest": digest,
        "agent_id": d["agent_id"],
        "key_id": d["key_id"],
    }
    payload = {
        "commitment_id": cid,
        "action": obj["action"],
        "parameters": params,
        "agent_signature": sign(key, proof),
    }
    return await c.post(base + "/v1/runtime/authority/consume", headers=headers(api_key), json=payload)

@pytest.mark.asyncio
async def test_evaluation_is_persisted_and_receipt_readable():
    d, key = data()
    async with httpx.AsyncClient(timeout=20) as c:
        result = await evaluate(c, BASES[0], d, key)
        base = BASES[1] if len(BASES) > 1 else BASES[0]
        r = await c.get(base + f"/v1/runtime/authority/receipts/{result['commitment_id']}", headers=headers())
        assert r.status_code == 200, r.text
        assert r.json()["receipt"]["commitment_id"] == result["commitment_id"]
        assert r.json()["issuer_signature_valid"] is True
        assert r.json()["consumed"] is False

@pytest.mark.asyncio
async def test_altered_parameters_are_rejected_without_consuming():
    d, key = data()
    altered = dict(d["parameters"])
    altered["acceptance_tamper_probe"] = str(uuid.uuid4())
    async with httpx.AsyncClient(timeout=20) as c:
        result = await evaluate(c, BASES[0], d, key)
        r = await consume(c, BASES[0], d, key, result["commitment_id"], altered)
        assert r.status_code == 409, r.text
        read = await c.get(BASES[0] + f"/v1/runtime/authority/receipts/{result['commitment_id']}", headers=headers())
        assert read.status_code == 200 and read.json()["consumed"] is False

@pytest.mark.asyncio
async def test_altered_action_is_rejected_without_consuming():
    d, key = data()
    async with httpx.AsyncClient(timeout=20) as c:
        result = await evaluate(c, BASES[0], d, key)
        r = await consume(c, BASES[0], d, key, result["commitment_id"], action="synthetic.altered_probe")
        assert r.status_code == 409, r.text
        read = await c.get(BASES[0] + f"/v1/runtime/authority/receipts/{result['commitment_id']}", headers=headers())
        assert read.status_code == 200 and read.json()["consumed"] is False

@pytest.mark.asyncio
async def test_tenant_b_cannot_read_or_consume_tenant_a_commitment():
    if not TENANT_B_API_KEY:
        pytest.skip("A separate synthetic tenant-B API key is required.")
    d, key = data()
    async with httpx.AsyncClient(timeout=20) as c:
        result = await evaluate(c, BASES[0], d, key)
        path = f"/v1/runtime/authority/receipts/{result['commitment_id']}"
        read = await c.get(BASES[0] + path, headers=headers(TENANT_B_API_KEY))
        assert read.status_code == 404, read.text
        denied = await c.post(
            BASES[0] + "/v1/runtime/authority/consume",
            headers=headers(TENANT_B_API_KEY),
            json={
                "commitment_id": result["commitment_id"],
                "action": d["action"],
                "parameters": d["parameters"],
                "agent_signature": "not-a-valid-signature",
            },
        )
        assert denied.status_code == 404, denied.text

@pytest.mark.asyncio
async def test_concurrent_consume_across_independent_instances_has_one_winner():
    if len(BASES) < 2:
        pytest.skip("Two independently deployed staging API instance URLs are required.")
    d, key = data()
    async with httpx.AsyncClient(timeout=30) as c:
        result = await evaluate(c, BASES[0], d, key)
        rs = await asyncio.gather(
            consume(c, BASES[0], d, key, result["commitment_id"]),
            consume(c, BASES[1], d, key, result["commitment_id"]),
        )
        assert sorted(r.status_code for r in rs) == [200, 409], [(r.status_code, r.text) for r in rs]
        read = await c.get(BASES[0] + f"/v1/runtime/authority/receipts/{result['commitment_id']}", headers=headers())
        assert read.status_code == 200 and read.json()["consumed"] is True

@pytest.mark.asyncio
async def test_consumed_commitment_cannot_be_reused():
    d, key = data()
    async with httpx.AsyncClient(timeout=20) as c:
        result = await evaluate(c, BASES[0], d, key)
        first = await consume(c, BASES[0], d, key, result["commitment_id"])
        second = await consume(c, BASES[0], d, key, result["commitment_id"])
        assert first.status_code == 200, first.text
        assert second.status_code == 409, second.text
