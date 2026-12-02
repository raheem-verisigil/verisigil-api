#!/usr/bin/env python3
"""Independent local replay/recovery demonstrator.

This is a reference model using SQLite transactions, not VeriSigil's deployed
Supabase/API implementation. It demonstrates the desired invariant:
a commitment is consumed at most once across independent processes, and the
consumed state survives process restart. See README.md for limits.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import multiprocessing as mp
import os
import sqlite3
import tempfile
import time
import uuid
from pathlib import Path
from typing import Any

SCHEMA = """
CREATE TABLE IF NOT EXISTS commitments (
    commitment_id TEXT PRIMARY KEY,
    action_digest TEXT NOT NULL,
    state TEXT NOT NULL CHECK (state IN ('PENDING', 'CONSUMED')),
    consumed_by TEXT,
    consumed_at_ns INTEGER
)
"""


class StoreUnavailable(RuntimeError):
    """The durable authority store cannot be reached; authorization must fail closed."""


def connect(db_path: str) -> sqlite3.Connection:
    try:
        db = sqlite3.connect(db_path, timeout=10, isolation_level=None)
        db.execute("PRAGMA busy_timeout = 10000")
        db.execute("PRAGMA synchronous = FULL")
        db.execute("PRAGMA journal_mode = WAL")
        db.execute(SCHEMA)
        return db
    except sqlite3.Error as exc:
        raise StoreUnavailable("durable authority store unavailable") from exc


def digest_action(action: str, parameters: dict[str, Any]) -> str:
    canonical = json.dumps(
        {"action": action, "parameters": parameters},
        sort_keys=True, separators=(",", ":"), ensure_ascii=False,
    ).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def issue(db_path: str, commitment_id: str, action_digest: str) -> None:
    db = connect(db_path)
    try:
        db.execute(
            "INSERT INTO commitments(commitment_id, action_digest, state) VALUES (?, ?, 'PENDING')",
            (commitment_id, action_digest),
        )
    finally:
        db.close()


def consume(
    db_path: str,
    commitment_id: str,
    action_digest: str,
    instance_id: str,
    *,
    lose_response_after_commit: bool = False,
) -> dict[str, Any]:
    """Atomically consume once; uncertainty and storage failure never grant authority."""
    db = connect(db_path)
    try:
        db.execute("BEGIN IMMEDIATE")
        row = db.execute(
            "SELECT action_digest, state FROM commitments WHERE commitment_id = ?",
            (commitment_id,),
        ).fetchone()
        if row is None:
            db.execute("ROLLBACK")
            return {"authorized": False, "reason": "UNKNOWN_COMMITMENT"}
        if row[0] != action_digest:
            db.execute("ROLLBACK")
            return {"authorized": False, "reason": "ACTION_BINDING_MISMATCH"}
        if row[1] != "PENDING":
            db.execute("ROLLBACK")
            return {"authorized": False, "reason": "ALREADY_CONSUMED"}

        now = time.time_ns()
        changed = db.execute(
            """UPDATE commitments
               SET state = 'CONSUMED', consumed_by = ?, consumed_at_ns = ?
               WHERE commitment_id = ? AND action_digest = ? AND state = 'PENDING'""",
            (instance_id, now, commitment_id, action_digest),
        ).rowcount
        if changed != 1:
            db.execute("ROLLBACK")
            return {"authorized": False, "reason": "CONCURRENT_CONSUME_LOST"}
        db.execute("COMMIT")
        if lose_response_after_commit:
            raise TimeoutError("simulated response loss after durable commit")
        return {"authorized": True, "reason": "CONSUMED_ONCE", "instance": instance_id}
    except StoreUnavailable:
        raise
    except sqlite3.Error as exc:
        try:
            db.execute("ROLLBACK")
        except sqlite3.Error:
            pass
        raise StoreUnavailable("durable authority store error; fail closed") from exc
    finally:
        db.close()


def inspect(db_path: str, commitment_id: str) -> dict[str, Any] | None:
    db = connect(db_path)
    try:
        row = db.execute(
            """SELECT commitment_id, action_digest, state, consumed_by, consumed_at_ns
               FROM commitments WHERE commitment_id = ?""",
            (commitment_id,),
        ).fetchone()
        if row is None:
            return None
        return dict(zip(
            ("commitment_id", "action_digest", "state", "consumed_by", "consumed_at_ns"),
            row,
        ))
    finally:
        db.close()


def _worker(db_path: str, commitment_id: str, action_digest: str, instance_id: str, barrier: Any, queue: Any) -> None:
    try:
        barrier.wait(timeout=10)
        queue.put(consume(db_path, commitment_id, action_digest, instance_id))
    except Exception as exc:  # surfaced to parent as a failed worker result
        queue.put({"authorized": False, "reason": "WORKER_ERROR", "error": type(exc).__name__})


def run_demo() -> dict[str, Any]:
    with tempfile.TemporaryDirectory(prefix="verisigil-replay-demo-") as tmp:
        db_path = str(Path(tmp) / "authority.sqlite3")
        commitment = "demo-" + uuid.uuid4().hex
        action_hash = digest_action("payments.approve", {"amount_minor": 777, "currency": "USD"})
        issue(db_path, commitment, action_hash)

        # Two independent OS processes race against one durable authority store.
        ctx = mp.get_context("spawn")
        barrier, queue = ctx.Barrier(2), ctx.Queue()
        workers = [
            ctx.Process(target=_worker, args=(db_path, commitment, action_hash, f"api-{n}", barrier, queue))
            for n in ("A", "B")
        ]
        for worker in workers:
            worker.start()
        results = [queue.get(timeout=20) for _ in workers]
        for worker in workers:
            worker.join(timeout=20)
            if worker.is_alive():
                worker.terminate()
                raise RuntimeError("demo worker did not exit")
            if worker.exitcode != 0:
                raise RuntimeError(f"demo worker exited with status {worker.exitcode}")

        winners = [result for result in results if result.get("authorized") is True]
        state_after_race = inspect(db_path, commitment)

        # A fresh process (new connection) attempts replay after the first process is gone.
        restart_replay = consume(db_path, commitment, action_hash, "api-after-restart")
        state_after_restart = inspect(db_path, commitment)

        # Separate commitment simulates commit succeeding but response being lost.
        ambiguous_id = "ambiguous-" + uuid.uuid4().hex
        issue(db_path, ambiguous_id, action_hash)
        try:
            consume(db_path, ambiguous_id, action_hash, "api-A", lose_response_after_commit=True)
        except TimeoutError:
            ambiguous_response = "LOST_AFTER_COMMIT"
        retry = consume(db_path, ambiguous_id, action_hash, "api-B")

        # A different action payload cannot reuse the original commitment.
        mismatch = consume(
            db_path, commitment,
            digest_action("payments.approve", {"amount_minor": 778, "currency": "USD"}),
            "api-tamper",
        )

        report = {
            "classification": "LOCAL_REFERENCE_MODEL_ONLY_NOT_DEPLOYED_VERISIGIL_EVIDENCE",
            "scenario": "two independent processes + restart + ambiguous response + parameter binding",
            "concurrent_results": results,
            "concurrent_winner_count": len(winners),
            "state_after_race": state_after_race,
            "restart_replay": restart_replay,
            "state_after_restart": state_after_restart,
            "ambiguous_outcome": ambiguous_response,
            "ambiguous_retry": retry,
            "parameter_mismatch": mismatch,
            "checks": {
                "exactly_one_concurrent_winner": len(winners) == 1,
                "durable_state_consumed": bool(state_after_race and state_after_race["state"] == "CONSUMED"),
                "restart_replay_denied": restart_replay["authorized"] is False and restart_replay["reason"] == "ALREADY_CONSUMED",
                "ambiguous_retry_denied": retry["authorized"] is False and retry["reason"] == "ALREADY_CONSUMED",
                "parameter_mismatch_denied": mismatch["authorized"] is False and mismatch["reason"] == "ACTION_BINDING_MISMATCH",
            },
        }
        report["passed"] = all(report["checks"].values())
        return report


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--json", action="store_true", help="emit machine-readable JSON")
    args = parser.parse_args()
    report = run_demo()
    if args.json:
        print(json.dumps(report, indent=2, sort_keys=True))
    else:
        print("VeriSigil Replay & Recovery — independent local reference demo")
        print("Classification:", report["classification"])
        for name, passed in report["checks"].items():
            print(f"{'PASS' if passed else 'FAIL'}  {name}")
        print("Concurrent outcomes:", report["concurrent_results"])
        print("Restart replay:", report["restart_replay"])
        print("Ambiguous commit retry:", report["ambiguous_retry"])
        print("Parameter mismatch:", report["parameter_mismatch"])
        print("Overall:", "PASS" if report["passed"] else "FAIL")
        print("NOTE: This validates the local SQLite reference model only; it does not prove deployed Supabase/API behavior.")
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
