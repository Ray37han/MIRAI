import asyncio
import time
from typing import Any

import httpx
import pytest

from app.main import app
from app.services.state import SessionManager


@pytest.fixture(autouse=True)
def reset_session_manager() -> None:
    app.state.session_manager = SessionManager()


def _client() -> httpx.AsyncClient:
    return httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app),
        base_url="http://testserver",
    )


def _customer(cid: str = "C-100") -> dict[str, Any]:
    return {
        "id": cid,
        "segment": "SALARIED",
        "age_band": "26-35",
        "account_age_days": 365,
        "last_active_days": 1,
        "avg_monthly_out": 20000,
        "home_geo": "Dhaka",
    }


def _session_start(
    session_id: str = "S-1",
    gap_timeout_ms: int = 1500,
    accounts: list[dict[str, Any]] | None = None,
    default_decision: str = "APPROVE",
) -> dict[str, Any]:
    if accounts is None:
        accounts = [{"account_id": "A-100", "customer_id": "C-100", "balance": 50000}]
    return {
        "session_id": session_id,
        "seq": 1,
        "type": "SESSION_START",
        "ts": "2026-12-10T22:00:00+06:00",
        "received_at": "2026-12-10T22:00:00+06:00",
        "config": {
            "night_start": "2026-12-10T22:00:00+06:00",
            "night_end": "2026-12-11T04:00:00+06:00",
            "hold_capacity_per_hour": 5,
            "gap_timeout_ms": gap_timeout_ms,
            "accounts": accounts,
            "rules": {
                "version": "R-1",
                "default": {"decision": default_decision, "reason": "NONE"},
                "rules": [],
            },
        },
    }


def _login(session_id: str, seq: int, ts: str = "2026-12-10T22:01:00+06:00") -> dict[str, Any]:
    return {
        "session_id": session_id,
        "seq": seq,
        "type": "LOGIN",
        "ts": ts,
        "received_at": ts,
        "customer": _customer(),
        "device_id": "D-1",
        "geo": "Dhaka",
        "success": True,
    }


def _transfer(
    session_id: str,
    seq: int,
    account_id: str = "A-100",
    amount: int = 1000,
    rail: str = "NPSB",
    cp_account_id: str = "X-999",
    first_seen: str | None = None,
) -> dict[str, Any]:
    return {
        "session_id": session_id,
        "seq": seq,
        "type": "TRANSFER",
        "ts": "2026-12-10T22:02:00+06:00",
        "received_at": "2026-12-10T22:02:01+06:00",
        "customer": _customer(),
        "account_id": account_id,
        "amount": amount,
        "rail": rail,
        "device_id": "D-1",
        "geo": "Dhaka",
        "counterparty": {
            "account_id": cp_account_id,
            "bank": "Test Bank",
            "name": "Receiver",
            "first_seen": first_seen,
        },
    }


@pytest.mark.asyncio
async def test_all_six_400_errors_and_seq_not_consumed() -> None:
    async with _client() as client:
        # 1. MALFORMED_JSON (invalid syntax + non-object root)
        res = await client.post("/decide", content=b"{bad json")
        assert res.status_code == 400
        assert res.json() == {"error": "MALFORMED_JSON"}

        res = await client.post("/decide", json=["not", "an", "object"])
        assert res.status_code == 400
        assert res.json() == {"error": "MALFORMED_JSON"}

        # 2. UNKNOWN_SESSION (before SESSION_START)
        res = await client.post("/decide", json=_login("S-VAL", seq=1))
        assert res.status_code == 400
        assert res.json() == {"error": "UNKNOWN_SESSION"}

        # Start session S-VAL (seq 1)
        res = await client.post("/decide", json=_session_start("S-VAL"))
        assert res.status_code == 200

        # 3. MISSING_FIELD (absent field & explicit null on required field)
        missing_geo = _login("S-VAL", seq=2)
        del missing_geo["geo"]
        res = await client.post("/decide", json=missing_geo)
        assert res.status_code == 400
        assert res.json() == {"error": "MISSING_FIELD"}

        null_geo = _login("S-VAL", seq=2)
        null_geo["geo"] = None
        res = await client.post("/decide", json=null_geo)
        assert res.status_code == 400
        assert res.json() == {"error": "MISSING_FIELD"}

        # 4. INVALID_FIELD (bool amount, negative amount, bad timestamp)
        bool_amount = _transfer("S-VAL", seq=2, amount=True)  # type: ignore[arg-type]
        res = await client.post("/decide", json=bool_amount)
        assert res.status_code == 400
        assert res.json() == {"error": "INVALID_FIELD"}

        neg_amount = _transfer("S-VAL", seq=2, amount=-50)
        res = await client.post("/decide", json=neg_amount)
        assert res.status_code == 400
        assert res.json() == {"error": "INVALID_FIELD"}

        bad_ts = _login("S-VAL", seq=2, ts="not-a-timestamp")
        res = await client.post("/decide", json=bad_ts)
        assert res.status_code == 400
        assert res.json() == {"error": "INVALID_FIELD"}

        # 5. UNKNOWN_TYPE
        bad_type = _login("S-VAL", seq=2)
        bad_type["type"] = "WIRE_MAGIC"
        res = await client.post("/decide", json=bad_type)
        assert res.status_code == 400
        assert res.json() == {"error": "UNKNOWN_TYPE"}

        # 6. UNKNOWN_ACCOUNT (source account + INTERNAL counterparty account)
        bad_acct = _transfer("S-VAL", seq=2, account_id="A-NOPE")
        res = await client.post("/decide", json=bad_acct)
        assert res.status_code == 400
        assert res.json() == {"error": "UNKNOWN_ACCOUNT"}

        bad_internal_cp = _transfer(
            "S-VAL", seq=2, account_id="A-100", rail="INTERNAL", cp_account_id="A-NOPE"
        )
        res = await client.post("/decide", json=bad_internal_cp)
        assert res.status_code == 400
        assert res.json() == {"error": "UNKNOWN_ACCOUNT"}

        # Verify seq=2 was NOT consumed by any of the 400 failures
        valid_seq2 = _transfer("S-VAL", seq=2, account_id="A-100", amount=2500)
        res = await client.post("/decide", json=valid_seq2)
        assert res.status_code == 200
        assert res.json()["balance_after"] == 47500


@pytest.mark.asyncio
async def test_idempotency_and_payload_mismatch() -> None:
    async with _client() as client:
        assert (await client.post("/decide", json=_session_start("S-IDEM"))).status_code == 200

        txn2 = _transfer("S-IDEM", seq=2, amount=3000)
        first = await client.post("/decide", json=txn2)
        assert first.status_code == 200
        first_body = first.json()
        assert first_body["balance_after"] == 47000

        # Change ruleset default decision to DECLINE at seq 3
        rules_update = {
            "session_id": "S-IDEM",
            "seq": 3,
            "type": "RULES_UPDATE",
            "ts": "2026-12-10T22:03:00+06:00",
            "received_at": "2026-12-10T22:03:00+06:00",
            "rules": {
                "version": "R-2",
                "default": {"decision": "DECLINE", "reason": "NONE"},
                "rules": [],
            },
        }
        assert (await client.post("/decide", json=rules_update)).status_code == 200

        # Duplicate seq 2 must return exact cached response without double-debiting
        dup = await client.post("/decide", json=txn2)
        assert dup.status_code == 200
        assert dup.json() == first_body

        # Different payload on seq 2 -> 409 PAYLOAD_MISMATCH
        mismatch = _transfer("S-IDEM", seq=2, amount=3001)
        bad = await client.post("/decide", json=mismatch)
        assert bad.status_code == 409
        assert bad.json() == {"error": "PAYLOAD_MISMATCH"}


@pytest.mark.asyncio
async def test_out_of_order_seq4_waits_for_seq3() -> None:
    async with _client() as client:
        assert (await client.post("/decide", json=_session_start("S-OOO"))).status_code == 200
        assert (await client.post("/decide", json=_login("S-OOO", seq=2))).status_code == 200

        completion_order: list[int] = []

        async def send_seq4() -> httpx.Response:
            resp = await client.post("/decide", json=_transfer("S-OOO", seq=4, amount=4000))
            completion_order.append(4)
            return resp

        async def send_seq3_delayed() -> httpx.Response:
            await asyncio.sleep(0.1)
            resp = await client.post("/decide", json=_transfer("S-OOO", seq=3, amount=10000))
            completion_order.append(3)
            return resp

        resp4, resp3 = await asyncio.gather(send_seq4(), send_seq3_delayed())
        assert resp3.status_code == 200
        assert resp4.status_code == 200
        assert resp3.json()["balance_after"] == 40000
        assert resp4.json()["balance_after"] == 36000
        assert completion_order == [3, 4]

        session = app.state.session_manager.get_session("S-OOO")
        assert session is not None
        assert [e["seq"] for e in session.events] == [1, 2, 3, 4]


@pytest.mark.asyncio
async def test_gap_timeout_skips_missing_seq_and_late_gets_stale() -> None:
    async with _client() as client:
        assert (
            await client.post("/decide", json=_session_start("S-GAP", gap_timeout_ms=1500))
        ).status_code == 200

        start = time.perf_counter()
        resp3 = await client.post("/decide", json=_login("S-GAP", seq=3))
        elapsed_ms = (time.perf_counter() - start) * 1000.0

        assert resp3.status_code == 200
        assert resp3.json()["decision"] == "ACK"
        assert 1400.0 <= elapsed_ms <= 2200.0

        late_seq2 = await client.post("/decide", json=_login("S-GAP", seq=2))
        assert late_seq2.status_code == 409
        assert late_seq2.json() == {"error": "STALE_SEQ"}


@pytest.mark.asyncio
async def test_session_isolation_concurrent_gap_does_not_block_other_session() -> None:
    async with _client() as client:
        assert (
            await client.post("/decide", json=_session_start("S-A", gap_timeout_ms=1500))
        ).status_code == 200
        assert (
            await client.post("/decide", json=_session_start("S-B", gap_timeout_ms=1500))
        ).status_code == 200

        session_b_latency_ms: float | None = None

        async def wait_session_a() -> httpx.Response:
            return await client.post("/decide", json=_login("S-A", seq=3))

        async def fast_session_b() -> httpx.Response:
            nonlocal session_b_latency_ms
            await asyncio.sleep(0.02)
            t0 = time.perf_counter()
            resp = await client.post("/decide", json=_login("S-B", seq=2))
            session_b_latency_ms = (time.perf_counter() - t0) * 1000.0
            return resp

        resp_a, resp_b = await asyncio.gather(wait_session_a(), fast_session_b())
        assert resp_a.status_code == 200
        assert resp_b.status_code == 200
        assert session_b_latency_ms is not None
        assert session_b_latency_ms < 50.0
