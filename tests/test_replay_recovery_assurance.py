"""Replay/recovery assurance contract tests. Not live persistence or multi-instance proof."""
# RPC tests use monkeypatched clients and synthetic HTTPS/service-key settings only.
import os
from pathlib import Path
import pytest
os.environ.setdefault("DEPLOY_ENV", "test")
os.environ.setdefault("SUPABASE_URL", "https://unit-test.invalid")
os.environ.setdefault("SUPABASE_KEY", "test-key-not-a-credential")
import durable_validation_receipts as durable

class FakeResponse:
    def __init__(self, status_code, payload=None): self.status_code, self._payload = status_code, payload
    def json(self): return self._payload
class FakeAsyncClient:
    def __init__(self, response, capture): self.response, self.capture = response, capture
    async def __aenter__(self): return self
    async def __aexit__(self, *args): return False
    async def post(self, url, headers=None, json=None):
        self.capture.append({"url": url, "headers": headers, "json": json})
        return self.response

@pytest.mark.asyncio
async def test_consume_calls_authoritative_rpc_with_bound_ids(monkeypatch):
    monkeypatch.setenv("SUPABASE_URL", "https://unit-test.invalid")
    monkeypatch.setenv("SUPABASE_SERVICE_KEY", "unit-test-service-key-not-a-credential")
    capture=[]
    monkeypatch.setattr(durable.httpx,"AsyncClient",lambda **kwargs: FakeAsyncClient(type("R",(),{"status_code":200,"json":lambda self:{"ruling":"ALLOW","proposal_id":"p-1"}})(),capture))
    result=await durable.consume_validation_receipt("r-1","p-1")
    assert result=={"ruling":"ALLOW","proposal_id":"p-1"}
    assert len(capture)==1 and capture[0]["url"].endswith("/rpc/vgs_consume_validation_receipt")
    assert capture[0]["json"]=={"p_revalidation_id":"r-1","p_proposal_id":"p-1"}

@pytest.mark.asyncio
async def test_no_row_consume_result_is_non_authorizing(monkeypatch):
    monkeypatch.setenv("SUPABASE_URL", "https://unit-test.invalid")
    monkeypatch.setenv("SUPABASE_SERVICE_KEY", "unit-test-service-key-not-a-credential")
    capture=[]
    monkeypatch.setattr(durable.httpx,"AsyncClient",lambda **kwargs: FakeAsyncClient(type("R",(),{"status_code":200,"json":lambda self:None})(),capture))
    assert await durable.consume_validation_receipt("already-consumed","p-2") is None

@pytest.mark.asyncio
async def test_rpc_http_failure_is_unavailable(monkeypatch):
    monkeypatch.setenv("SUPABASE_URL", "https://unit-test.invalid")
    monkeypatch.setenv("SUPABASE_SERVICE_KEY", "unit-test-service-key-not-a-credential")
    capture=[]
    monkeypatch.setattr(durable.httpx,"AsyncClient",lambda **kwargs: FakeAsyncClient(type("R",(),{"status_code":503,"json":lambda self:{"error":"unavailable"}})(),capture))
    with pytest.raises(durable.ReceiptPersistenceUnavailable):
        await durable.consume_validation_receipt("r-3","p-3")

@pytest.mark.asyncio
async def test_rpc_invalid_response_shape_is_unavailable(monkeypatch):
    monkeypatch.setenv("SUPABASE_URL", "https://unit-test.invalid")
    monkeypatch.setenv("SUPABASE_SERVICE_KEY", "unit-test-service-key-not-a-credential")
    capture=[]
    monkeypatch.setattr(durable.httpx,"AsyncClient",lambda **kwargs: FakeAsyncClient(type("R",(),{"status_code":200,"json":lambda self:["unexpected"]})(),capture))
    with pytest.raises(durable.ReceiptPersistenceUnavailable):
        await durable.consume_validation_receipt("r-4","p-4")

def test_migration_contract_contains_conditional_atomic_consume():
    migration=Path(__file__).resolve().parents[1]/"supabase/migrations/20261113_durable_validation_receipts.sql"
    sql=migration.read_text(encoding="utf-8").lower()
    assert "revalidation_id text primary key" in sql
    assert "and consumed_at is null" in sql
    assert "returning record into consumed_record" in sql
    assert "security definer" in sql
    assert "revoke all on function public.vgs_consume_validation_receipt" in sql
    assert "grant execute on function public.vgs_consume_validation_receipt" in sql

def test_matrix_explicitly_marks_unproven_live_layers():
    doc=Path(__file__).resolve().parents[1]/"REPLAY_RECOVERY_ASSURANCE.md"
    content=doc.read_text(encoding="utf-8").lower()
    assert "not proven" in content and "real isolated backend" in content
    assert "two-instance" in content and "restart recovery" in content
