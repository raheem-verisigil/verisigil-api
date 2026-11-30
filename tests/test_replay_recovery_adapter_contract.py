"""Mock-backed contract tests for the durable validation-receipt adapter.

These tests validate adapter request shape and fail-closed handling against a
simulated backend. They do NOT establish real Supabase persistence, recovery,
or cross-process atomicity. Those remain separately gated integration tests.
"""
import asyncio
import unittest
from unittest.mock import patch

import durable_validation_receipts as adapter


class _Response:
    def __init__(self, status_code, payload=None):
        self.status_code = status_code
        self._payload = payload

    def json(self):
        return self._payload


class _MockBackend:
    def __init__(self):
        self.rows = {}
        self.lock = asyncio.Lock()
        self.consume_winners = 0
        self.calls = []

    async def request(self, method, url, headers=None, json=None, params=None):
        self.calls.append((method, url, json, params))
        if url.endswith("/rest/v1/vgs_validation_receipts") and method == "POST":
            rid = json["revalidation_id"]
            self.rows[rid] = {
                "revalidation_id": rid,
                "proposal_id": json["proposal_id"],
                "receipt": json["receipt"],
                "record": json["record"],
                "consumed_at": None,
            }
            return _Response(201)
        if url.endswith("/rest/v1/vgs_validation_receipts") and method == "GET":
            rid = params["revalidation_id"].removeprefix("eq.")
            return _Response(200, [self.rows[rid]] if rid in self.rows else [])
        if url.endswith("/rest/v1/rpc/vgs_consume_validation_receipt") and method == "POST":
            async with self.lock:
                rid = json["p_revalidation_id"]
                pid = json["p_proposal_id"]
                row = self.rows.get(rid)
                if not row or row["proposal_id"] != pid or row["consumed_at"]:
                    return _Response(200, None)
                row["consumed_at"] = "mock-consumed"
                self.consume_winners += 1
                return _Response(200, dict(row["record"]))
        return _Response(404)


class _Client:
    backend = None

    def __init__(self, timeout=None):
        self.backend = _Client.backend

    async def __aenter__(self):
        return self

    async def __aexit__(self, *args):
        return None

    async def post(self, url, headers=None, json=None):
        return await self.backend.request("POST", url, headers=headers, json=json)

    async def get(self, url, headers=None, params=None):
        return await self.backend.request("GET", url, headers=headers, params=params)


class AdapterContractTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.backend = _MockBackend()
        self.env = patch.dict("os.environ", {
            "SUPABASE_URL": "https://adapter-contract.invalid",
            "SUPABASE_KEY": "test-key-not-secret",
        })

    async def asyncSetUp(self):
        self.env.start()
        _Client.backend = self.backend
        self.client_patch = patch.object(adapter.httpx, "AsyncClient", _Client)
        self.client_patch.start()

    async def asyncTearDown(self):
        self.client_patch.stop()
        _Client.backend = None
        self.env.stop()

    async def test_persist_then_read_after_client_recreation(self):
        rid, pid = "contract-rid-1", "contract-proposal-1"
        receipt = {"ruling": "ALLOW", "signature": "synthetic"}
        record = {"ruling": "ALLOW", "allowed": True}
        await adapter.persist_validation_receipt(rid, pid, receipt, record)

        # A new adapter-client instance reads the backend-held row; this is
        # simulated backend continuity, not a process or database restart test.
        loaded = await adapter.load_validation_receipt(rid)
        self.assertEqual(loaded["proposal_id"], pid)
        self.assertEqual(loaded["receipt"], receipt)
        self.assertEqual(loaded["record"], record)
        self.assertIsNone(loaded["consumed_at"])

    async def test_atomic_consume_contract_allows_one_winner(self):
        rid, pid = "contract-rid-2", "contract-proposal-2"
        await adapter.persist_validation_receipt(
            rid, pid, {"synthetic": True}, {"allowed": True, "ruling": "ALLOW"}
        )
        results = await asyncio.gather(
            adapter.consume_validation_receipt(rid, pid),
            adapter.consume_validation_receipt(rid, pid),
        )
        self.assertEqual(sum(result is not None for result in results), 1)
        self.assertEqual(self.backend.consume_winners, 1)

    async def test_wrong_proposal_does_not_consume(self):
        rid, pid = "contract-rid-3", "contract-proposal-3"
        await adapter.persist_validation_receipt(rid, pid, {}, {"allowed": True})
        result = await adapter.consume_validation_receipt(rid, "wrong-proposal")
        self.assertIsNone(result)
        row = await adapter.load_validation_receipt(rid)
        self.assertIsNone(row["consumed_at"])

    async def test_unavailable_backend_fails_closed(self):
        class BrokenClient(_Client):
            async def post(self, url, headers=None, json=None):
                raise OSError("synthetic connection failure")
        with patch.object(adapter.httpx, "AsyncClient", BrokenClient):
            with self.assertRaises(adapter.ReceiptPersistenceUnavailable):
                await adapter.consume_validation_receipt("missing", "proposal")

    async def test_consume_rpc_payload_is_bound_to_both_identifiers(self):
        await adapter.consume_validation_receipt("rid-bound", "pid-bound")
        call = self.backend.calls[-1]
        self.assertTrue(call[1].endswith("/rpc/vgs_consume_validation_receipt"))
        self.assertEqual(call[2], {
            "p_revalidation_id": "rid-bound",
            "p_proposal_id": "pid-bound",
        })


if __name__ == "__main__":
    unittest.main()
