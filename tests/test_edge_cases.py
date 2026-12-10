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
    accounts: list[dict[str, Any]] | None = None,
    rules: list[dict[str, Any]] | None = None,
    hold_capacity_per_hour: int = 5,
    gap_timeout_ms: int = 1500,
    default_decision: str = "APPROVE",
) -> dict[str, Any]:
    if accounts is None:
        accounts = [
            {"account_id": "A-100", "customer_id": "C-100", "balance": 50000},
            {"account_id": "A-200", "customer_id": "C-200", "balance": 10000},
        ]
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
            "accounts": accounts,
            "rules": {
                "version": "R-1",
                "default": {"decision": default_decision, "reason": "NONE"},
                "rules": rules or [],
            },
        },
    }


def _transfer(
    session_id: str,
    seq: int,
    amount: int = 1000,
    rail: str = "NPSB",
    cp_account_id: str = "X-1",
    account_id: str = "A-100",
) -> dict[str, Any]:
    return {
        "session_id": session_id,
        "seq": seq,
        "type": "TRANSFER",
        "ts": f"2026-12-10T22:10:{seq:02d}+06:00",
        "received_at": f"2026-12-10T22:10:{seq:02d}+06:00",
        "customer": _customer(),
        "account_id": account_id,
        "amount": amount,
        "rail": rail,
        "device_id": "D-1",
        "geo": "Dhaka",
        "counterparty": {
            "account_id": cp_account_id,
            "bank": "Bank",
            "name": "Payee",
            "first_seen": None,
        },
    }


def _login(session_id: str, seq: int) -> dict[str, Any]:
    return {
        "session_id": session_id,
        "seq": seq,
        "type": "LOGIN",
        "ts": f"2026-12-10T22:05:{seq:02d}+06:00",
        "received_at": f"2026-12-10T22:05:{seq:02d}+06:00",
        "customer": _customer(),
        "device_id": "D-1",
        "geo": "Dhaka",
        "success": True,
    }


def _session_end(session_id: str, seq: int) -> dict[str, Any]:
    return {
        "session_id": session_id,
        "seq": seq,
        "type": "SESSION_END",
        "ts": f"2026-12-10T22:30:{seq:02d}+06:00",
        "received_at": f"2026-12-10T22:30:{seq:02d}+06:00",
    }


@pytest.mark.asyncio
async def test_exact_error_payload_schemas_for_all_9_codes(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(settings, "groq_api_key", "")
    monkeypatch.setattr(settings, "gemini_api_key", "")

    async with _client() as client:
        # 400 MALFORMED_JSON
        r = await client.post("/decide", content=b"{invalid")
        assert (r.status_code, r.json()) == (400, {"error": "MALFORMED_JSON"})

        # 400 UNKNOWN_SESSION
        r = await client.post("/decide", json=_login("S-NONE", 1))
        assert (r.status_code, r.json()) == (400, {"error": "UNKNOWN_SESSION"})

        # Start session
        assert (
            await client.post("/decide", json=_session_start("S-ERR", gap_timeout_ms=100))
        ).status_code == 200

        # 400 MISSING_FIELD, INVALID_FIELD, UNKNOWN_TYPE, UNKNOWN_ACCOUNT
        missing = _login("S-ERR", 2)
        del missing["geo"]
        r = await client.post("/decide", json=missing)
        assert (r.status_code, r.json()) == (400, {"error": "MISSING_FIELD"})

        invalid = _transfer("S-ERR", 2, amount=0)
        r = await client.post("/decide", json=invalid)
        assert (r.status_code, r.json()) == (400, {"error": "INVALID_FIELD"})

        unk_type = _login("S-ERR", 2)
        unk_type["type"] = "CRYPTO_SEND"
        r = await client.post("/decide", json=unk_type)
        assert (r.status_code, r.json()) == (400, {"error": "UNKNOWN_TYPE"})

        unk_acct = _transfer("S-ERR", 2, account_id="A-MISSING")
        r = await client.post("/decide", json=unk_acct)
        assert (r.status_code, r.json()) == (400, {"error": "UNKNOWN_ACCOUNT"})

        # 409 PAYLOAD_MISMATCH
        r = await client.post("/decide", json=_session_start("S-ERR", gap_timeout_ms=999))
        assert (r.status_code, r.json()) == (409, {"error": "PAYLOAD_MISMATCH"})

        # 409 STALE_SEQ (skip seq 2 by sending seq 3)
        assert (await client.post("/decide", json=_login("S-ERR", 3))).status_code == 200
        r = await client.post("/decide", json=_login("S-ERR", 2))
        assert (r.status_code, r.json()) == (409, {"error": "STALE_SEQ"})

        # 422 COMPILATION_FAILED
        bad_ru = {
            "session_id": "S-ERR",
            "seq": 4,
            "type": "RULES_UPDATE",
            "ts": "2026-12-10T22:12:00+06:00",
            "received_at": "2026-12-10T22:12:00+06:00",
            "rules": {
                "version": "R-BAD",
                "default": {"decision": "APPROVE", "reason": "NONE"},
                "rules": [
                    {
                        "id": "R-BAD-1",
                        "priority": 10,
                        "enabled": True,
                        "text": "Unparseable rule text without LLM keys.",
                    }
                ],
            },
        }
        r = await client.post("/decide", json=bad_ru)
        assert (r.status_code, r.json()) == (422, {"error": "COMPILATION_FAILED"})


@pytest.mark.asyncio
async def test_400_on_expected_seq_does_not_unblock_waiting_seq4_and_retry_succeeds() -> None:
    async with _client() as client:
        assert (await client.post("/decide", json=_session_start("S-WAIT400"))).status_code == 200
        assert (await client.post("/decide", json=_login("S-WAIT400", 2))).status_code == 200

        completion_order: list[int] = []

        async def send_seq4() -> httpx.Response:
            resp = await client.post("/decide", json=_transfer("S-WAIT400", 4, amount=4000))
            completion_order.append(4)
            return resp

        async def send_bad_then_good_seq3() -> tuple[httpx.Response, httpx.Response]:
            await asyncio.sleep(0.03)
            bad = await client.post("/decide", json=_transfer("S-WAIT400", 3, amount=-10))
            # While seq 3 was invalid (400), seq 4 must STILL be blocked waiting
            await asyncio.sleep(0.03)
            assert completion_order == []
            session = app.state.session_manager.get_session("S-WAIT400")
            assert session is not None
            assert session.next_seq == 3

            good = await client.post("/decide", json=_transfer("S-WAIT400", 3, amount=10000))
            completion_order.append(3)
            return bad, good

        r4, (r3_bad, r3_good) = await asyncio.gather(send_seq4(), send_bad_then_good_seq3())
        assert (r3_bad.status_code, r3_bad.json()) == (400, {"error": "INVALID_FIELD"})
        assert r3_good.status_code == 200 and r3_good.json()["balance_after"] == 40000
        assert r4.status_code == 200 and r4.json()["balance_after"] == 36000
        assert completion_order == [3, 4]


@pytest.mark.asyncio
async def test_422_consumes_seq_caches_idempotency_and_unblocks_waiting_seq(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(settings, "groq_api_key", "")
    monkeypatch.setattr(settings, "gemini_api_key", "")

    async with _client() as client:
        # 1. Failed SESSION_START -> 422, consumes seq 1, duplicate returns 422, mismatch returns 409
        bad_start = _session_start(
            "S-422-START",
            rules=[
                {
                    "id": "R-BAD",
                    "priority": 10,
                    "enabled": True,
                    "text": "Uncompilable rule text.",
                }
            ],
            default_decision="HOLD",
        )
        r1 = await client.post("/decide", json=bad_start)
        assert (r1.status_code, r1.json()) == (422, {"error": "COMPILATION_FAILED"})

        r1_dup = await client.post("/decide", json=bad_start)
        assert (r1_dup.status_code, r1_dup.json()) == (422, {"error": "COMPILATION_FAILED"})

        r1_mis = await client.post("/decide", json=_session_start("S-422-START", rules=[]))
        assert (r1_mis.status_code, r1_mis.json()) == (409, {"error": "PAYLOAD_MISMATCH"})

        # Seq 2 proceeds under empty rules + default HOLD
        r2 = await client.post("/decide", json=_transfer("S-422-START", 2, amount=1000))
        assert r2.status_code == 200
        assert r2.json()["decision"] == "HOLD"

        # 2. Existing session: waiting seq 3 unblocks after seq 2 RULES_UPDATE returns 422
        good_start = _session_start(
            "S-422-OOO",
            rules=[
                {
                    "id": "R-HOLD-1K",
                    "priority": 10,
                    "enabled": True,
                    "text": "If the amount is 1000 Taka or more, then hold it as mule activity, and don't check any further rules.",
                }
            ],
        )
        assert (await client.post("/decide", json=good_start)).status_code == 200

        bad_ru = {
            "session_id": "S-422-OOO",
            "seq": 2,
            "type": "RULES_UPDATE",
            "ts": "2026-12-10T22:05:00+06:00",
            "received_at": "2026-12-10T22:05:00+06:00",
            "rules": {
                "version": "R-BROKEN",
                "default": {"decision": "APPROVE", "reason": "NONE"},
                "rules": [
                    {
                        "id": "R-BROKEN",
                        "priority": 10,
                        "enabled": True,
                        "text": "Uncompilable update text.",
                    }
                ],
            },
        }

        async def send_seq3() -> httpx.Response:
            return await client.post("/decide", json=_transfer("S-422-OOO", 3, amount=2000))

        async def send_bad_ru_delayed() -> httpx.Response:
            await asyncio.sleep(0.03)
            return await client.post("/decide", json=bad_ru)

        r3, r2_ru = await asyncio.gather(send_seq3(), send_bad_ru_delayed())
        assert (r2_ru.status_code, r2_ru.json()) == (422, {"error": "COMPILATION_FAILED"})
        assert r3.status_code == 200
        assert r3.json()["decision"] == "HOLD"
        assert r3.json()["matched_rules"] == ["R-HOLD-1K"]
        # Duplicate of seq 2 still returns 422
        assert (await client.post("/decide", json=bad_ru)).status_code == 422


@pytest.mark.asyncio
async def test_concurrent_duplicates_of_waiting_seq_and_gap_expiry() -> None:
    async with _client() as client:
        # Case A: Two identical copies of seq 4 wait for seq 3 -> both return identical 200, single debit
        assert (await client.post("/decide", json=_session_start("S-DUP-WAIT"))).status_code == 200
        assert (await client.post("/decide", json=_login("S-DUP-WAIT", 2))).status_code == 200

        tx4 = _transfer("S-DUP-WAIT", 4, amount=5000)

        async def send_seq3_delayed() -> httpx.Response:
            await asyncio.sleep(0.04)
            return await client.post("/decide", json=_login("S-DUP-WAIT", 3))

        r4a, r4b, r3 = await asyncio.gather(
            client.post("/decide", json=tx4),
            client.post("/decide", json=tx4),
            send_seq3_delayed(),
        )
        assert r3.status_code == 200
        assert r4a.status_code == 200 and r4b.status_code == 200
        assert r4a.json() == r4b.json()
        assert r4a.json()["balance_after"] == 45000

        # Case B: Two different payloads for seq 4 wait for seq 3 -> one 200, one 409 PAYLOAD_MISMATCH
        assert (await client.post("/decide", json=_session_start("S-MIS-WAIT"))).status_code == 200
        assert (await client.post("/decide", json=_login("S-MIS-WAIT", 2))).status_code == 200

        async def send_seq3_mis() -> httpx.Response:
            await asyncio.sleep(0.04)
            return await client.post("/decide", json=_login("S-MIS-WAIT", 3))

        m4a, m4b, m3 = await asyncio.gather(
            client.post("/decide", json=_transfer("S-MIS-WAIT", 4, amount=1000)),
            client.post("/decide", json=_transfer("S-MIS-WAIT", 4, amount=2000)),
            send_seq3_mis(),
        )
        assert m3.status_code == 200
        statuses = sorted([m4a.status_code, m4b.status_code])
        assert statuses == [200, 409]
        err_resp = m4a if m4a.status_code == 409 else m4b
        assert err_resp.json() == {"error": "PAYLOAD_MISMATCH"}

        # Case C: Gap timeout expires while TWO copies of seq 4 are waiting for missing seq 3
        assert (
            await client.post("/decide", json=_session_start("S-GAP-DUP", gap_timeout_ms=150))
        ).status_code == 200
        assert (await client.post("/decide", json=_login("S-GAP-DUP", 2))).status_code == 200

        g4 = _transfer("S-GAP-DUP", 4, amount=3000)
        g4a, g4b = await asyncio.gather(
            client.post("/decide", json=g4),
            client.post("/decide", json=g4),
        )
        assert g4a.status_code == 200 and g4b.status_code == 200
        assert g4a.json() == g4b.json()
        assert g4a.json()["balance_after"] == 47000


@pytest.mark.asyncio
async def test_multiple_sequential_gaps_in_same_night_and_session_end() -> None:
    async with _client() as client:
        assert (
            await client.post("/decide", json=_session_start("S-MULTIGAP", gap_timeout_ms=120))
        ).status_code == 200

        # Gap 1: missing seq 2, send seq 3
        r3 = await client.post("/decide", json=_transfer("S-MULTIGAP", 3, amount=2000))
        assert r3.status_code == 200
        assert r3.json()["balance_after"] == 48000

        # Normal in-order events seq 4..6 must run immediately without waiting
        t0 = time.perf_counter()
        for seq in (4, 5, 6):
            res = await client.post("/decide", json=_login("S-MULTIGAP", seq))
            assert res.status_code == 200
        assert (time.perf_counter() - t0) < 0.08

        # Gap 2: missing seq 7, send seq 8 (SESSION_END)
        r8 = await client.post("/decide", json=_session_end("S-MULTIGAP", 8))
        assert r8.status_code == 200
        assert r8.json() == {
            "decision": "ACK",
            "reason_codes": ["NONE"],
            "matched_rules": [],
            "actions": [],
        }

        # Both skipped seqs return 409 STALE_SEQ
        for skipped in (2, 7):
            late = await client.post("/decide", json=_login("S-MULTIGAP", skipped))
            assert (late.status_code, late.json()) == (409, {"error": "STALE_SEQ"})


@pytest.mark.asyncio
async def test_analyst_verdict_edge_cases_hold_capacity_internal_and_frozen_money_in() -> None:
    rules = [
        {
            "id": "R-CONFIRMED",
            "priority": 5,
            "enabled": True,
            "text": "If whether the payee is confirmed fraud equals true, then decline it as mule activity, and don't check any further rules.",
        },
        {
            "id": "R-FREEZE-BIG",
            "priority": 10,
            "enabled": True,
            "text": "If the amount is 20000 Taka or more, then decline it as account takeover, and freeze the account, and don't check any further rules.",
        },
        {
            "id": "R-HOLD-5K",
            "priority": 20,
            "enabled": True,
            "text": "If the amount is 5000 Taka or more, then hold it for the analysts as mule activity, and don't check any further rules.",
        },
    ]

    async with _client() as client:
        assert (
            await client.post(
                "/decide",
                json=_session_start("S-VERD", rules=rules, hold_capacity_per_hour=1),
            )
        ).status_code == 200

        # Seq 2: internal transfer 6000 -> HOLD (uses 1/1 capacity); A-100: 44000, A-200: 10000
        r2 = await client.post(
            "/decide",
            json=_transfer("S-VERD", 2, amount=6000, rail="INTERNAL", cp_account_id="A-200"),
        )
        assert r2.json()["decision"] == "HOLD"
        assert r2.json()["balance_after"] == 44000

        # Seq 3: internal transfer 6000 exceeds capacity -> APPROVE HOLD_CAPACITY_EXCEEDED
        # Must debit A-100 (38000) AND immediately credit A-200 (16000), creating NO open hold
        r3 = await client.post(
            "/decide",
            json=_transfer("S-VERD", 3, amount=6000, rail="INTERNAL", cp_account_id="A-200"),
        )
        b3 = r3.json()
        assert b3["decision"] == "APPROVE"
        assert b3["reason_codes"] == ["HOLD_CAPACITY_EXCEEDED"]
        assert b3["matched_rules"] == ["R-HOLD-5K"]
        assert b3["balance_after"] == 38000

        session = app.state.session_manager.get_session("S-VERD")
        assert session is not None
        assert session.accounts["A-200"].balance == 16000

        # Seq 4: LEGIT verdict on seq 2 -> captures hold & credits A-200 (+6000 = 22000)
        assert (
            await client.post(
                "/decide",
                json={
                    "session_id": "S-VERD",
                    "seq": 4,
                    "type": "ANALYST_VERDICT",
                    "ts": "2026-12-10T22:11:00+06:00",
                    "received_at": "2026-12-10T22:11:00+06:00",
                    "ref_seq": 2,
                    "verdict": "LEGIT",
                },
            )
        ).json()["decision"] == "ACK"
        assert session.accounts["A-200"].balance == 22000

        # Seq 5: FRAUD verdict on seq 3 (an APPROVE from HOLD_CAPACITY_EXCEEDED) -> NO refund, marks A-200 fraud!
        assert (
            await client.post(
                "/decide",
                json={
                    "session_id": "S-VERD",
                    "seq": 5,
                    "type": "ANALYST_VERDICT",
                    "ts": "2026-12-10T22:12:00+06:00",
                    "received_at": "2026-12-10T22:12:00+06:00",
                    "ref_seq": 3,
                    "verdict": "FRAUD",
                },
            )
        ).status_code == 200
        assert session.accounts["A-100"].balance == 38000
        assert "A-200" in session.confirmed_fraud_payees

        # Seq 6: repeated FRAUD verdict on already-resolved seq 2 -> NO refund!
        # Seq 7: verdict on non-existent ref_seq=99 -> no-op ACK
        for seq, ref_seq in ((6, 2), (7, 99)):
            resp = await client.post(
                "/decide",
                json={
                    "session_id": "S-VERD",
                    "seq": seq,
                    "type": "ANALYST_VERDICT",
                    "ts": f"2026-12-10T22:13:{seq:02d}+06:00",
                    "received_at": f"2026-12-10T22:13:{seq:02d}+06:00",
                    "ref_seq": ref_seq,
                    "verdict": "FRAUD",
                },
            )
            assert resp.status_code == 200
            assert resp.json()["decision"] == "ACK"
        assert session.accounts["A-100"].balance == 38000

        # Seq 8: DECLINE on confirmed fraud payee X-BAD? First test DECLINE + FREEZE at seq 8 (25000)
        r8 = await client.post("/decide", json=_transfer("S-VERD", 8, amount=25000, cp_account_id="X-NEW"))
        assert r8.json()["decision"] == "DECLINE"
        assert r8.json()["actions"] == [{"type": "FREEZE", "account_id": "A-100"}]
        assert session.accounts["A-100"].frozen is True

        # Seq 9: FRAUD verdict on DECLINE seq 8 -> no money effect, marks X-NEW confirmed_fraud
        assert (
            await client.post(
                "/decide",
                json={
                    "session_id": "S-VERD",
                    "seq": 9,
                    "type": "ANALYST_VERDICT",
                    "ts": "2026-12-10T22:15:00+06:00",
                    "received_at": "2026-12-10T22:15:00+06:00",
                    "ref_seq": 8,
                    "verdict": "FRAUD",
                },
            )
        ).status_code == 200
        assert "X-NEW" in session.confirmed_fraud_payees
        assert session.accounts["A-100"].balance == 38000

        # Seq 10 & 11: Money-in (SALARY_CREDIT + REMITTANCE_IN) on frozen account still APPROVE & credit
        sal = {
            "session_id": "S-VERD",
            "seq": 10,
            "type": "SALARY_CREDIT",
            "ts": "2026-12-10T22:16:00+06:00",
            "received_at": "2026-12-10T22:16:00+06:00",
            "customer": _customer(),
            "account_id": "A-100",
            "amount": 5000,
            "source": "Employer",
        }
        remit = {
            "session_id": "S-VERD",
            "seq": 11,
            "type": "REMITTANCE_IN",
            "ts": "2026-12-10T22:17:00+06:00",
            "received_at": "2026-12-10T22:17:00+06:00",
            "customer": _customer(),
            "account_id": "A-100",
            "amount": 2000,
            "source_country": "MY",
        }
        r10 = await client.post("/decide", json=sal)
        r11 = await client.post("/decide", json=remit)
        assert r10.json()["decision"] == "APPROVE" and r10.json()["balance_after"] == 43000
        assert r11.json()["decision"] == "APPROVE" and r11.json()["balance_after"] == 45000

        # Seq 12: Money-out on frozen account declines with ACCOUNT_FROZEN
        r12 = await client.post("/decide", json=_transfer("S-VERD", 12, amount=100))
        assert r12.json()["decision"] == "DECLINE"
        assert r12.json()["reason_codes"] == ["ACCOUNT_FROZEN"]
        assert r12.json()["balance_after"] == 45000


@pytest.mark.asyncio
async def test_reason_codes_only_from_winning_decision_rules(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(settings, "groq_api_key", "")
    monkeypatch.setattr(settings, "gemini_api_key", "")

    rules = [
        {
            "id": "R-HOLD-1",
            "priority": 10,
            "enabled": True,
            "text": "If the amount is 1000 Taka or more, then hold it for the analysts as an account takeover, and keep checking the rest.",
        },
        {
            "id": "R-DEC-1",
            "priority": 20,
            "enabled": True,
            "text": "If the amount is 1000 Taka or more, then decline it as mule activity, and keep checking the rest.",
        },
        {
            "id": "R-DEC-2-DUP",
            "priority": 25,
            "enabled": True,
            "text": "If the amount is 1000 Taka or more, then decline it as mule activity, and keep checking the rest.",
        },
        {
            "id": "R-DEC-3",
            "priority": 30,
            "enabled": True,
            "text": "If the amount is 1000 Taka or more, then decline it as card testing, and don't check any further rules.",
        },
    ]

    async with _client() as client:
        assert (await client.post("/decide", json=_session_start("S-WIN", rules=rules))).status_code == 200
        r2 = await client.post("/decide", json=_transfer("S-WIN", 2, amount=2000))
        b2 = r2.json()
        assert b2["decision"] == "DECLINE"
        assert b2["matched_rules"] == ["R-HOLD-1", "R-DEC-1", "R-DEC-2-DUP", "R-DEC-3"]
        # Only DECLINE reasons appear (no ACCOUNT_TAKEOVER from HOLD, deduplicated MULE_ACTIVITY)
        assert b2["reason_codes"] == ["MULE_ACTIVITY", "CARD_TESTING"]


@pytest.mark.asyncio
async def test_duplicate_ignores_received_at_but_detects_other_payload_diffs(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(settings, "groq_api_key", "")
    monkeypatch.setattr(settings, "gemini_api_key", "")

    async with _client() as client:
        assert (await client.post("/decide", json=_session_start("S-RECV"))).status_code == 200

        tx2 = _transfer("S-RECV", 2, amount=3000)
        first = await client.post("/decide", json=tx2)
        assert first.status_code == 200
        assert first.json()["balance_after"] == 47000

        # Failed RULES_UPDATE at seq 3 -> 422 cached
        bad_ru = {
            "session_id": "S-RECV",
            "seq": 3,
            "type": "RULES_UPDATE",
            "ts": "2026-12-10T22:11:00+06:00",
            "received_at": "2026-12-10T22:11:01+06:00",
            "rules": {
                "version": "R-BAD",
                "default": {"decision": "DECLINE", "reason": "NONE"},
                "rules": [
                    {
                        "id": "R-BAD",
                        "priority": 10,
                        "enabled": True,
                        "text": "Uncompilable rule text.",
                    }
                ],
            },
        }
        r3 = await client.post("/decide", json=bad_ru)
        assert (r3.status_code, r3.json()) == (422, {"error": "COMPILATION_FAILED"})

        # Valid RULES_UPDATE at seq 4 changing default to DECLINE
        good_ru = {
            "session_id": "S-RECV",
            "seq": 4,
            "type": "RULES_UPDATE",
            "ts": "2026-12-10T22:12:00+06:00",
            "received_at": "2026-12-10T22:12:00+06:00",
            "rules": {
                "version": "R-2",
                "default": {"decision": "DECLINE", "reason": "NONE"},
                "rules": [],
            },
        }
        assert (await client.post("/decide", json=good_ru)).status_code == 200

        # Duplicate seq 2 with DIFFERENT received_at -> exact cached 200 (no double debit)
        tx2_diff_recv = {**tx2, "received_at": "2026-12-10T22:15:59+06:00"}
        dup2 = await client.post("/decide", json=tx2_diff_recv)
        assert dup2.status_code == 200
        assert dup2.json() == first.json()

        # Duplicate seq 3 (422) with DIFFERENT received_at -> exact cached 422
        bad_ru_diff_recv = {**bad_ru, "received_at": "2026-12-10T22:19:00+06:00"}
        dup3 = await client.post("/decide", json=bad_ru_diff_recv)
        assert (dup3.status_code, dup3.json()) == (422, {"error": "COMPILATION_FAILED"})

        # Invalid received_at still fails 400 INVALID_FIELD before duplicate check
        tx2_bad_recv = {**tx2, "received_at": "not-a-ts"}
        bad_ts_resp = await client.post("/decide", json=tx2_bad_recv)
        assert (bad_ts_resp.status_code, bad_ts_resp.json()) == (400, {"error": "INVALID_FIELD"})

        # Changing amount or ts -> 409 PAYLOAD_MISMATCH
        tx2_diff_amt = {**tx2, "amount": 3001}
        mis_amt = await client.post("/decide", json=tx2_diff_amt)
        assert (mis_amt.status_code, mis_amt.json()) == (409, {"error": "PAYLOAD_MISMATCH"})

        tx2_diff_ts = {**tx2, "ts": "2026-12-10T22:10:59+06:00"}
        mis_ts = await client.post("/decide", json=tx2_diff_ts)
        assert (mis_ts.status_code, mis_ts.json()) == (409, {"error": "PAYLOAD_MISMATCH"})
