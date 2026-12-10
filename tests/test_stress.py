import asyncio
import time
from typing import Any

import httpx
import pytest

from app.core.config import settings
from app.main import app
from app.services.compiler import clear_compiler_cache
from app.services.state import SessionManager


@pytest.fixture(autouse=True)
def reset_state() -> None:
    app.state.session_manager = SessionManager()
    clear_compiler_cache()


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
        "account_age_days": 400,
        "last_active_days": 1,
        "avg_monthly_out": 20000,
        "home_geo": "Dhaka",
    }


def _session_start(
    session_id: str,
    balance: int,
    rules: list[dict[str, Any]] | None = None,
    hold_capacity_per_hour: int = 5,
    gap_timeout_ms: int = 1500,
    account_id: str = "A-100",
    customer_id: str = "C-100",
) -> dict[str, Any]:
    return {
        "session_id": session_id,
        "seq": 1,
        "type": "SESSION_START",
        "ts": "2026-12-10T22:00:00+06:00",
        "received_at": "2026-12-10T22:00:00+06:00",
        "config": {
            "night_start": "2026-12-10T22:00:00+06:00",
            "night_end": "2026-12-11T04:00:00+06:00",
            "hold_capacity_per_hour": hold_capacity_per_hour,
            "gap_timeout_ms": gap_timeout_ms,
            "accounts": [
                {"account_id": account_id, "customer_id": customer_id, "balance": balance}
            ],
            "rules": {
                "version": "R-1",
                "default": {"decision": "APPROVE", "reason": "NONE"},
                "rules": rules or [],
            },
        },
    }


def _transfer(
    session_id: str,
    seq: int,
    amount: int,
    ts: str = "2026-12-10T22:10:00+06:00",
    account_id: str = "A-100",
    customer_id: str = "C-100",
    device_id: str = "D-SHARED",
    cp_account_id: str = "X-TARGET",
    first_seen: str | None = None,
) -> dict[str, Any]:
    return {
        "session_id": session_id,
        "seq": seq,
        "type": "TRANSFER",
        "ts": ts,
        "received_at": ts,
        "customer": _customer(customer_id),
        "account_id": account_id,
        "amount": amount,
        "rail": "NPSB",
        "device_id": device_id,
        "geo": "Dhaka",
        "counterparty": {
            "account_id": cp_account_id,
            "bank": "Byte Bank",
            "name": "Target Payee",
            "first_seen": first_seen,
        },
    }


def _login(
    session_id: str,
    seq: int,
    ts: str,
    success: bool,
    customer_id: str = "C-100",
    device_id: str = "D-SHARED",
) -> dict[str, Any]:
    return {
        "session_id": session_id,
        "seq": seq,
        "type": "LOGIN",
        "ts": ts,
        "received_at": ts,
        "customer": _customer(customer_id),
        "device_id": device_id,
        "geo": "Dhaka",
        "success": success,
    }


def _rules_update(
    session_id: str,
    seq: int,
    ts: str,
    version: str,
    rules: list[dict[str, Any]],
) -> dict[str, Any]:
    return {
        "session_id": session_id,
        "seq": seq,
        "type": "RULES_UPDATE",
        "ts": ts,
        "received_at": ts,
        "rules": {
            "version": version,
            "default": {"decision": "APPROVE", "reason": "NONE"},
            "rules": rules,
        },
    }


@pytest.mark.asyncio
async def test_30_concurrent_money_out_rush_exact_balance(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(settings, "groq_api_key", "")
    monkeypatch.setattr(settings, "gemini_api_key", "")

    async with _client() as client:
        start_resp = await client.post(
            "/decide",
            json=_session_start(
                session_id="S-RUSH",
                balance=10000,
                account_id="A-RUSH",
                customer_id="C-RUSH",
            ),
        )
        assert start_resp.status_code == 200

        # Fire 30 concurrent 1000-Taka transfers in reversed arrival order against 10000 balance
        seqs = list(range(31, 1, -1))
        t0 = time.perf_counter()
        responses = await asyncio.gather(
            *(
                client.post(
                    "/decide",
                    json=_transfer(
                        session_id="S-RUSH",
                        seq=s,
                        amount=1000,
                        ts=f"2026-12-10T22:05:{s:02d}+06:00",
                        account_id="A-RUSH",
                        customer_id="C-RUSH",
                    ),
                )
                for s in seqs
            )
        )
        elapsed = time.perf_counter() - t0
        assert elapsed < 8.0

        by_seq = {s: r for s, r in zip(seqs, responses, strict=True)}
        approvals = 0
        insufficient_declines = 0

        for s in range(2, 32):
            resp = by_seq[s]
            assert resp.status_code == 200
            body = resp.json()
            assert body["balance_after"] >= 0
            if body["decision"] == "APPROVE":
                approvals += 1
                assert body["reason_codes"] == ["NONE"]
            else:
                assert body["decision"] == "DECLINE"
                assert body["reason_codes"] == ["INSUFFICIENT_FUNDS"]
                insufficient_declines += 1

        assert approvals == 10
        assert insufficient_declines == 20
        assert [by_seq[s].json()["balance_after"] for s in range(2, 12)] == [
            9000, 8000, 7000, 6000, 5000, 4000, 3000, 2000, 1000, 0
        ]
        assert all(by_seq[s].json()["balance_after"] == 0 for s in range(12, 32))

        session = app.state.session_manager.get_session("S-RUSH")
        assert session is not None
        assert session.accounts["A-RUSH"].balance == 0
        assert [e["seq"] for e in session.events] == list(range(1, 32))


@pytest.mark.asyncio
async def test_5_concurrent_isolated_sessions_chaos(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(settings, "groq_api_key", "")
    monkeypatch.setattr(settings, "gemini_api_key", "")

    shared_r2_rules = [
        {
            "id": "R-SIM-DECLINE",
            "priority": 10,
            "enabled": True,
            "text": (
                "If the customer's latest SIM swap was 60 minutes ago or less, "
                "and the amount is 5000 Taka or more, then decline it as an account takeover, "
                "and don't check any further rules."
            ),
        },
        {
            "id": "R-FAIL-HOLD",
            "priority": 20,
            "enabled": True,
            "text": (
                "If the customer has failed to log in 2 or more times in the 45 minutes "
                "before this event, hold it for the analysts as an account takeover, "
                "and keep checking the rest."
            ),
        },
        {
            "id": "R-FRAUD-PAYEE",
            "priority": 30,
            "enabled": True,
            "text": (
                "If whether the payee is confirmed fraud equals true, then decline it as "
                "mule activity, and don't check any further rules."
            ),
        },
    ]

    async def run_session_0(client: httpx.AsyncClient) -> float:
        t0 = time.perf_counter()
        sid = "S-CHAOS-0"
        assert (await client.post("/decide", json=_session_start(sid, balance=50000))).status_code == 200

        # OOO wave 1: [4, 2, 3]
        sim2 = {
            "session_id": sid,
            "seq": 2,
            "type": "SIM_SWAP",
            "ts": "2026-12-10T22:05:00+06:00",
            "received_at": "2026-12-10T22:05:00+06:00",
            "customer": _customer(),
        }
        l3 = _login(sid, 3, "2026-12-10T22:06:00+06:00", success=False)
        l4 = _login(sid, 4, "2026-12-10T22:07:00+06:00", success=False)
        w1 = await asyncio.gather(
            client.post("/decide", json=l4),
            client.post("/decide", json=sim2),
            client.post("/decide", json=l3),
        )
        assert all(r.status_code == 200 and r.json()["decision"] == "ACK" for r in w1)

        # OOO wave 2: [7, 5, 6, 6_dup]
        ru5 = _rules_update(sid, 5, "2026-12-10T22:10:00+06:00", "R-2", shared_r2_rules)
        tx6 = _transfer(sid, 6, amount=6000, ts="2026-12-10T22:15:00+06:00")
        tx7 = _transfer(sid, 7, amount=3000, ts="2026-12-10T22:16:00+06:00")
        r7, r5, r6, r6_dup = await asyncio.gather(
            client.post("/decide", json=tx7),
            client.post("/decide", json=ru5),
            client.post("/decide", json=tx6),
            client.post("/decide", json=tx6),
        )
        assert r5.status_code == 200
        assert r6.status_code == 200 and r6_dup.status_code == 200
        assert r6.json() == r6_dup.json()
        assert r6.json()["decision"] == "DECLINE"
        assert r6.json()["matched_rules"] == ["R-SIM-DECLINE"]
        assert r6.json()["balance_after"] == 50000

        assert r7.status_code == 200
        assert r7.json()["decision"] == "HOLD"
        assert r7.json()["matched_rules"] == ["R-FAIL-HOLD"]
        assert r7.json()["balance_after"] == 47000

        # Analyst verdict marks X-TARGET as confirmed fraud ONLY in S-CHAOS-0
        av8 = {
            "session_id": sid,
            "seq": 8,
            "type": "ANALYST_VERDICT",
            "ts": "2026-12-10T22:18:00+06:00",
            "received_at": "2026-12-10T22:18:00+06:00",
            "ref_seq": 6,
            "verdict": "FRAUD",
        }
        assert (await client.post("/decide", json=av8)).status_code == 200

        tx9 = _transfer(sid, 9, amount=1000, ts="2026-12-10T22:20:00+06:00")
        r9, r7_dup = await asyncio.gather(
            client.post("/decide", json=tx9),
            client.post("/decide", json=tx7),
        )
        assert r9.json()["decision"] == "DECLINE"
        assert r9.json()["matched_rules"] == ["R-FAIL-HOLD", "R-FRAUD-PAYEE"]
        assert r9.json()["reason_codes"] == ["ACCOUNT_TAKEOVER", "MULE_ACTIVITY"]
        assert r9.json()["facts"]["counterparty.confirmed_fraud"] is True
        assert r7_dup.json() == r7.json()

        end10 = {
            "session_id": sid,
            "seq": 10,
            "type": "SESSION_END",
            "ts": "2026-12-10T22:25:00+06:00",
            "received_at": "2026-12-10T22:25:00+06:00",
        }
        assert (await client.post("/decide", json=end10)).status_code == 200
        return time.perf_counter() - t0

    async def run_session_1(client: httpx.AsyncClient) -> float:
        # Clean customer sharing A-100, C-100, D-SHARED, X-TARGET: zero bleed from S-CHAOS-0
        t0 = time.perf_counter()
        sid = "S-CHAOS-1"
        assert (await client.post("/decide", json=_session_start(sid, balance=50000))).status_code == 200

        l2 = _login(sid, 2, "2026-12-10T22:05:00+06:00", success=True)
        l3 = _login(sid, 3, "2026-12-10T22:06:00+06:00", success=True)
        w1 = await asyncio.gather(client.post("/decide", json=l3), client.post("/decide", json=l2))
        assert all(r.status_code == 200 for r in w1)

        ru4 = _rules_update(sid, 4, "2026-12-10T22:10:00+06:00", "R-2", shared_r2_rules)
        tx5 = _transfer(sid, 5, amount=6000, ts="2026-12-10T22:25:00+06:00")
        r4, r5, r5_dup = await asyncio.gather(
            client.post("/decide", json=ru4),
            client.post("/decide", json=tx5),
            client.post("/decide", json=tx5),
        )
        assert r4.status_code == 200
        assert r5.status_code == 200 and r5_dup.status_code == 200
        assert r5.json() == r5_dup.json()
        b5 = r5.json()
        assert b5["decision"] == "APPROVE"
        assert b5["matched_rules"] == []
        assert b5["balance_after"] == 44000
        assert b5["facts"] == {
            "f.mins_since_sim_swap": None,
            "f.failed_logins_45m": 0,
            "counterparty.confirmed_fraud": False,
        }

        end6 = {
            "session_id": sid,
            "seq": 6,
            "type": "SESSION_END",
            "ts": "2026-12-10T22:30:00+06:00",
            "received_at": "2026-12-10T22:30:00+06:00",
        }
        assert (await client.post("/decide", json=end6)).status_code == 200
        return time.perf_counter() - t0

    async def run_session_2(client: httpx.AsyncClient) -> float:
        # Hold capacity + OOO RULES_UPDATE + post-update duplicate check
        t0 = time.perf_counter()
        sid = "S-CHAOS-2"
        r1 = [
            {
                "id": "R-HOLD-4K",
                "priority": 10,
                "enabled": True,
                "text": (
                    "If the amount is 4000 Taka or more, then hold it for the analysts "
                    "as mule activity, and don't check any further rules."
                ),
            }
        ]
        assert (
            await client.post(
                "/decide",
                json=_session_start(sid, balance=30000, rules=r1, hold_capacity_per_hour=1),
            )
        ).status_code == 200

        tx2 = _transfer(sid, 2, amount=4000, ts="2026-12-10T22:10:00+06:00")
        tx3 = _transfer(sid, 3, amount=4000, ts="2026-12-10T22:12:00+06:00")
        ru4 = _rules_update(
            sid,
            4,
            "2026-12-10T22:15:00+06:00",
            "R-2",
            [
                {
                    "id": "R-DECLINE-2K",
                    "priority": 10,
                    "enabled": True,
                    "text": (
                        "If the amount is 2000 Taka or more, then decline it as card testing, "
                        "and don't check any further rules."
                    ),
                }
            ],
        )
        res4, res2, res3 = await asyncio.gather(
            client.post("/decide", json=ru4),
            client.post("/decide", json=tx2),
            client.post("/decide", json=tx3),
        )
        assert res2.json()["decision"] == "HOLD"
        assert res2.json()["balance_after"] == 26000
        assert res3.json()["decision"] == "APPROVE"
        assert res3.json()["reason_codes"] == ["HOLD_CAPACITY_EXCEEDED"]
        assert res3.json()["balance_after"] == 22000
        assert res4.status_code == 200

        # Duplicate of seq 2 after RULES_UPDATE still returns original HOLD
        dup2 = await client.post("/decide", json=tx2)
        assert dup2.json() == res2.json()

        tx5 = _transfer(sid, 5, amount=2500, ts="2026-12-10T22:20:00+06:00")
        res5 = await client.post("/decide", json=tx5)
        assert res5.json()["decision"] == "DECLINE"
        assert res5.json()["matched_rules"] == ["R-DECLINE-2K"]
        assert res5.json()["balance_after"] == 22000

        end6 = {
            "session_id": sid,
            "seq": 6,
            "type": "SESSION_END",
            "ts": "2026-12-10T22:25:00+06:00",
            "received_at": "2026-12-10T22:25:00+06:00",
        }
        assert (await client.post("/decide", json=end6)).status_code == 200
        return time.perf_counter() - t0

    async def run_session_3(client: httpx.AsyncClient) -> float:
        # Money-in + BENEFICIARY_ADD + MFS_CASHOUT + OOO wave
        t0 = time.perf_counter()
        sid = "S-CHAOS-3"
        r1 = [
            {
                "id": "R-BEN-30M",
                "priority": 10,
                "enabled": True,
                "text": (
                    "If the minutes since this payee was added as a beneficiary is 30 or less, "
                    "then hold it for the analysts as a social engineering scam, "
                    "and don't check any further rules."
                ),
            }
        ]
        assert (
            await client.post("/decide", json=_session_start(sid, balance=20000, rules=r1))
        ).status_code == 200

        sal2 = {
            "session_id": sid,
            "seq": 2,
            "type": "SALARY_CREDIT",
            "ts": "2026-12-10T22:05:00+06:00",
            "received_at": "2026-12-10T22:05:00+06:00",
            "customer": _customer(),
            "account_id": "A-100",
            "amount": 5000,
            "source": "Employer",
        }
        ben3 = {
            "session_id": sid,
            "seq": 3,
            "type": "BENEFICIARY_ADD",
            "ts": "2026-12-10T22:10:00+06:00",
            "received_at": "2026-12-10T22:10:00+06:00",
            "customer": _customer(),
            "beneficiary": {"account_id": "X-TARGET", "bank": "Byte Bank", "name": "Target"},
        }
        tx4 = _transfer(sid, 4, amount=3000, ts="2026-12-10T22:20:00+06:00")

        res4, res3, res2 = await asyncio.gather(
            client.post("/decide", json=tx4),
            client.post("/decide", json=ben3),
            client.post("/decide", json=sal2),
        )
        assert res2.json()["balance_after"] == 25000
        assert res3.json()["decision"] == "ACK"
        assert res4.json()["decision"] == "HOLD"
        assert res4.json()["facts"] == {"counterparty.mins_since_beneficiary_add": 10}
        assert res4.json()["balance_after"] == 22000

        ru5 = _rules_update(sid, 5, "2026-12-10T22:22:00+06:00", "R-2", [])
        mfs6 = {
            "session_id": sid,
            "seq": 6,
            "type": "MFS_CASHOUT",
            "ts": "2026-12-10T22:25:00+06:00",
            "received_at": "2026-12-10T22:25:00+06:00",
            "customer": _customer(),
            "account_id": "A-100",
            "amount": 2000,
            "agent_id": "AG-1",
            "geo": "Dhaka",
        }
        res5, res6, dup4 = await asyncio.gather(
            client.post("/decide", json=ru5),
            client.post("/decide", json=mfs6),
            client.post("/decide", json=tx4),
        )
        assert res5.status_code == 200
        assert res6.json()["decision"] == "APPROVE"
        assert res6.json()["balance_after"] == 20000
        assert dup4.json() == res4.json()

        end7 = {
            "session_id": sid,
            "seq": 7,
            "type": "SESSION_END",
            "ts": "2026-12-10T22:30:00+06:00",
            "received_at": "2026-12-10T22:30:00+06:00",
        }
        assert (await client.post("/decide", json=end7)).status_code == 200
        return time.perf_counter() - t0

    async def run_session_4(client: httpx.AsyncClient) -> float:
        # Intentional 1500ms gap wait on seq 2 -> must NOT stall Sessions 0..3
        t0 = time.perf_counter()
        sid = "S-CHAOS-4"
        assert (
            await client.post(
                "/decide",
                json=_session_start(sid, balance=40000, gap_timeout_ms=1500),
            )
        ).status_code == 200

        # Skip seq 2, send seq 3 -> waits 1500ms then executes
        tx3 = _transfer(sid, 3, amount=5000, ts="2026-12-10T22:15:00+06:00")
        res3 = await client.post("/decide", json=tx3)
        assert res3.status_code == 200
        assert res3.json()["decision"] == "APPROVE"
        assert res3.json()["balance_after"] == 35000

        # Late seq 2 -> 409 STALE_SEQ
        late2 = await client.post("/decide", json=_login(sid, 2, "2026-12-10T22:10:00+06:00", True))
        assert late2.status_code == 409
        assert late2.json() == {"error": "STALE_SEQ"}

        ru4 = _rules_update(
            sid,
            4,
            "2026-12-10T22:20:00+06:00",
            "R-2",
            [
                {
                    "id": "R-DEC-10K",
                    "priority": 10,
                    "enabled": True,
                    "text": (
                        "If the amount is 10000 Taka or more, then decline it as mule activity, "
                        "and don't check any further rules."
                    ),
                }
            ],
        )
        tx5 = _transfer(sid, 5, amount=10000, ts="2026-12-10T22:25:00+06:00")
        res4, res5, dup3 = await asyncio.gather(
            client.post("/decide", json=ru4),
            client.post("/decide", json=tx5),
            client.post("/decide", json=tx3),
        )
        assert res4.status_code == 200
        assert res5.json()["decision"] == "DECLINE"
        assert res5.json()["matched_rules"] == ["R-DEC-10K"]
        assert res5.json()["balance_after"] == 35000
        assert dup3.json() == res3.json()

        end6 = {
            "session_id": sid,
            "seq": 6,
            "type": "SESSION_END",
            "ts": "2026-12-10T22:30:00+06:00",
            "received_at": "2026-12-10T22:30:00+06:00",
        }
        assert (await client.post("/decide", json=end6)).status_code == 200
        return time.perf_counter() - t0

    async with _client() as client:
        overall_start = time.perf_counter()
        latencies = await asyncio.gather(
            run_session_0(client),
            run_session_1(client),
            run_session_2(client),
            run_session_3(client),
            run_session_4(client),
        )
        total_elapsed = time.perf_counter() - overall_start

        # Sessions 0..3 must NOT wait behind Session 4's 1500ms gap timeout
        for idx in range(4):
            assert latencies[idx] < 1.0, f"Session {idx} blocked: {latencies[idx]:.3f}s"

        # All 5 sessions (including Session 4's 1.5s gap) finish well within 8s SLA
        assert total_elapsed < 8.0
        for idx, lat in enumerate(latencies):
            assert lat < 8.0, f"Session {idx} exceeded 8s: {lat:.3f}s"

        # Final isolated ledger check across all 5 sessions sharing A-100
        mgr = app.state.session_manager
        assert mgr.get_session("S-CHAOS-0").accounts["A-100"].balance == 47000  # type: ignore[union-attr]
        assert mgr.get_session("S-CHAOS-1").accounts["A-100"].balance == 44000  # type: ignore[union-attr]
        assert mgr.get_session("S-CHAOS-2").accounts["A-100"].balance == 22000  # type: ignore[union-attr]
        assert mgr.get_session("S-CHAOS-3").accounts["A-100"].balance == 20000  # type: ignore[union-attr]
        assert mgr.get_session("S-CHAOS-4").accounts["A-100"].balance == 35000  # type: ignore[union-attr]
