from typing import Any

import httpx
import pytest

from app.main import app
from app.services import compiler
from app.services.compiler import CompilationError, CompiledRule, CompiledRuleset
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
        "avg_monthly_out": 10000,
        "home_geo": "Dhaka",
    }


def _session_start(
    session_id: str = "S-PIPE",
    hold_capacity_per_hour: int = 2,
    accounts: list[dict[str, Any]] | None = None,
    rules: list[dict[str, Any]] | None = None,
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
            "gap_timeout_ms": 1500,
            "accounts": accounts,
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
    rail: str = "NPSB",
    cp_account_id: str = "X-777",
    first_seen: str | None = None,
) -> dict[str, Any]:
    return {
        "session_id": session_id,
        "seq": seq,
        "type": "TRANSFER",
        "ts": ts,
        "received_at": ts,
        "customer": _customer(),
        "account_id": account_id,
        "amount": amount,
        "rail": rail,
        "device_id": "D-1",
        "geo": "Dhaka",
        "counterparty": {
            "account_id": cp_account_id,
            "bank": "Test Bank",
            "name": "Payee",
            "first_seen": first_seen,
        },
    }


@pytest.mark.asyncio
async def test_money_in_and_insufficient_funds() -> None:
    async with _client() as client:
        assert (await client.post("/decide", json=_session_start("S-M1"))).status_code == 200

        # Money-in: SALARY_CREDIT
        sal = {
            "session_id": "S-M1",
            "seq": 2,
            "type": "SALARY_CREDIT",
            "ts": "2026-12-10T22:05:00+06:00",
            "received_at": "2026-12-10T22:05:00+06:00",
            "customer": _customer(),
            "account_id": "A-100",
            "amount": 25000,
            "source": "Employer",
        }
        r2 = await client.post("/decide", json=sal)
        assert r2.status_code == 200
        b2 = r2.json()
        assert b2["decision"] == "APPROVE"
        assert b2["reason_codes"] == ["NONE"]
        assert b2["balance_after"] == 75000
        assert b2["facts"] == {}
        assert b2["explanation"]

        # Insufficient funds: 80000 > 75000 -> DECLINE, still recorded in session.events
        r3 = await client.post("/decide", json=_transfer("S-M1", seq=3, amount=80000))
        assert r3.status_code == 200
        b3 = r3.json()
        assert b3["decision"] == "DECLINE"
        assert b3["reason_codes"] == ["INSUFFICIENT_FUNDS"]
        assert b3["matched_rules"] == []
        assert b3["actions"] == []
        assert b3["balance_after"] == 75000

        session = app.state.session_manager.get_session("S-M1")
        assert session is not None
        assert [e["seq"] for e in session.events] == [1, 2, 3]


@pytest.mark.asyncio
async def test_freeze_persists_and_blocks_money_out_but_allows_money_in() -> None:
    rules = [
        {
            "id": "R-FREEZE",
            "priority": 10,
            "enabled": True,
            "text": "Decline and freeze if amount >= 40000",
            "when": {"fact": "event.amount", "op": "gte", "value": 40000},
            "then": {"decision": "DECLINE", "reason": "ACCOUNT_TAKEOVER", "freeze": True},
            "stop": True,
        },
        {
            "id": "R-DISABLED",
            "priority": 20,
            "enabled": False,
            "text": "Disabled rule referencing disabled fact",
            "when": {"fact": "f.disabled_only", "op": "gte", "value": 1},
            "then": {"decision": "HOLD", "reason": "MULE_ACTIVITY"},
            "stop": False,
        },
    ]

    async with _client() as client:
        assert (
            await client.post("/decide", json=_session_start("S-FRZ", rules=rules))
        ).status_code == 200

        # Seq 2 triggers freeze (amount 40000)
        r2 = await client.post("/decide", json=_transfer("S-FRZ", seq=2, amount=40000))
        assert r2.status_code == 200
        b2 = r2.json()
        assert b2["decision"] == "DECLINE"
        assert b2["reason_codes"] == ["ACCOUNT_TAKEOVER"]
        assert b2["matched_rules"] == ["R-FREEZE"]
        assert b2["actions"] == [{"type": "FREEZE", "account_id": "A-100"}]
        assert b2["balance_after"] == 50000
        # event.* and disabled rule's f.disabled_only must NOT appear in facts
        assert b2["facts"] == {}

        # Seq 3: small money-out on frozen account -> DECLINE ACCOUNT_FROZEN
        r3 = await client.post("/decide", json=_transfer("S-FRZ", seq=3, amount=500))
        assert r3.status_code == 200
        b3 = r3.json()
        assert b3["decision"] == "DECLINE"
        assert b3["reason_codes"] == ["ACCOUNT_FROZEN"]
        assert b3["matched_rules"] == []
        assert b3["actions"] == []
        assert b3["balance_after"] == 50000

        # Seq 4: REMITTANCE_IN still credits frozen account
        remit = {
            "session_id": "S-FRZ",
            "seq": 4,
            "type": "REMITTANCE_IN",
            "ts": "2026-12-10T22:20:00+06:00",
            "received_at": "2026-12-10T22:20:00+06:00",
            "customer": _customer(),
            "account_id": "A-100",
            "amount": 5000,
            "source_country": "AE",
        }
        r4 = await client.post("/decide", json=remit)
        assert r4.status_code == 200
        assert r4.json()["decision"] == "APPROVE"
        assert r4.json()["balance_after"] == 55000


@pytest.mark.asyncio
async def test_dhaka_hour_hold_capacity_and_non_recovery() -> None:
    rules = [
        {
            "id": "R-HOLD",
            "priority": 10,
            "enabled": True,
            "text": "Hold if amount >= 5000",
            "when": {
                "all": [
                    {"fact": "event.amount", "op": "gte", "value": 5000},
                    {"fact": "counterparty.is_new", "op": "eq", "value": True},
                ]
            },
            "then": {"decision": "HOLD", "reason": "MULE_ACTIVITY"},
            "stop": True,
        }
    ]

    async with _client() as client:
        assert (
            await client.post(
                "/decide",
                json=_session_start("S-CAP", hold_capacity_per_hour=1, rules=rules),
            )
        ).status_code == 200

        # Seq 2: first HOLD in Dhaka hour 22 -> HOLD, reserves 5000
        r2 = await client.post(
            "/decide",
            json=_transfer("S-CAP", seq=2, amount=5000, ts="2026-12-10T22:10:00+06:00"),
        )
        assert r2.status_code == 200
        b2 = r2.json()
        assert b2["decision"] == "HOLD"
        assert b2["reason_codes"] == ["MULE_ACTIVITY"]
        assert b2["matched_rules"] == ["R-HOLD"]
        assert b2["balance_after"] == 45000
        assert b2["facts"] == {"counterparty.is_new": True}

        # Seq 3: ANALYST_VERDICT FRAUD resolves hold -> refunds 5000, capacity NOT restored
        v3 = {
            "session_id": "S-CAP",
            "seq": 3,
            "type": "ANALYST_VERDICT",
            "ts": "2026-12-10T22:20:00+06:00",
            "received_at": "2026-12-10T22:20:00+06:00",
            "ref_seq": 2,
            "verdict": "FRAUD",
        }
        assert (await client.post("/decide", json=v3)).status_code == 200

        # Seq 4: second HOLD in same Dhaka hour 22 -> converted to APPROVE HOLD_CAPACITY_EXCEEDED
        r4 = await client.post(
            "/decide",
            json=_transfer(
                "S-CAP",
                seq=4,
                amount=5000,
                ts="2026-12-10T22:45:00+06:00",
                cp_account_id="X-888",
            ),
        )
        assert r4.status_code == 200
        b4 = r4.json()
        assert b4["decision"] == "APPROVE"
        assert b4["reason_codes"] == ["HOLD_CAPACITY_EXCEEDED"]
        assert b4["matched_rules"] == ["R-HOLD"]
        assert b4["balance_after"] == 45000  # 50000 (after refund) - 5000

        # Seq 5: next Dhaka hour 23 -> fresh capacity, HOLD succeeds again
        r5 = await client.post(
            "/decide",
            json=_transfer(
                "S-CAP",
                seq=5,
                amount=5000,
                ts="2026-12-10T23:05:00+06:00",
                cp_account_id="X-889",
            ),
        )
        assert r5.status_code == 200
        assert r5.json()["decision"] == "HOLD"
        assert r5.json()["balance_after"] == 40000


@pytest.mark.asyncio
async def test_analyst_verdict_fraud_confirmed_payee_and_legit_internal_credit() -> None:
    rules = [
        {
            "id": "R-CONFIRMED",
            "priority": 5,
            "enabled": True,
            "text": "Decline confirmed fraud payee",
            "when": {"fact": "counterparty.confirmed_fraud", "op": "eq", "value": True},
            "then": {"decision": "DECLINE", "reason": "MULE_ACTIVITY", "freeze": False},
            "stop": True,
        },
        {
            "id": "R-HOLD-ALL",
            "priority": 10,
            "enabled": True,
            "text": "Hold new payee transfers",
            "when": {"fact": "counterparty.is_new", "op": "eq", "value": True},
            "then": {"decision": "HOLD", "reason": "MULE_ACTIVITY"},
            "stop": True,
        },
    ]

    async with _client() as client:
        assert (
            await client.post(
                "/decide",
                json=_session_start("S-AV", hold_capacity_per_hour=5, rules=rules),
            )
        ).status_code == 200

        # Seq 2: external transfer held (10000) -> A-100 balance becomes 40000
        r2 = await client.post(
            "/decide",
            json=_transfer("S-AV", seq=2, amount=10000, cp_account_id="X-BAD"),
        )
        assert r2.json()["decision"] == "HOLD"
        assert r2.json()["balance_after"] == 40000

        # Seq 3: internal transfer to A-200 held (7000) -> A-100 = 33000, A-200 still 10000
        r3 = await client.post(
            "/decide",
            json=_transfer(
                "S-AV", seq=3, amount=7000, rail="INTERNAL", cp_account_id="A-200"
            ),
        )
        assert r3.json()["decision"] == "HOLD"
        assert r3.json()["balance_after"] == 33000

        session = app.state.session_manager.get_session("S-AV")
        assert session is not None
        assert session.accounts["A-200"].balance == 10000

        # Seq 4: FRAUD verdict on seq 2 -> refund 10000 to A-100 (43000) & mark X-BAD fraud
        v4 = {
            "session_id": "S-AV",
            "seq": 4,
            "type": "ANALYST_VERDICT",
            "ts": "2026-12-10T22:15:00+06:00",
            "received_at": "2026-12-10T22:15:00+06:00",
            "ref_seq": 2,
            "verdict": "FRAUD",
        }
        assert (await client.post("/decide", json=v4)).status_code == 200
        assert session.accounts["A-100"].balance == 43000
        assert "X-BAD" in session.confirmed_fraud_payees

        # Seq 5: LEGIT verdict on seq 3 -> captures hold & credits A-200 (+7000 = 17000)
        v5 = {
            "session_id": "S-AV",
            "seq": 5,
            "type": "ANALYST_VERDICT",
            "ts": "2026-12-10T22:16:00+06:00",
            "received_at": "2026-12-10T22:16:00+06:00",
            "ref_seq": 3,
            "verdict": "LEGIT",
        }
        assert (await client.post("/decide", json=v5)).status_code == 200
        assert session.accounts["A-100"].balance == 43000
        assert session.accounts["A-200"].balance == 17000

        # Seq 6: repeated verdict on already-resolved hold changes nothing
        v6 = {
            "session_id": "S-AV",
            "seq": 6,
            "type": "ANALYST_VERDICT",
            "ts": "2026-12-10T22:17:00+06:00",
            "received_at": "2026-12-10T22:17:00+06:00",
            "ref_seq": 2,
            "verdict": "LEGIT",
        }
        assert (await client.post("/decide", json=v6)).status_code == 200
        assert session.accounts["A-100"].balance == 43000

        # Seq 7: transfer to X-BAD now has counterparty.confirmed_fraud == True -> DECLINE
        r7 = await client.post(
            "/decide",
            json=_transfer(
                "S-AV", seq=7, amount=2000, cp_account_id="X-BAD", first_seen="2026-12-01"
            ),
        )
        b7 = r7.json()
        assert b7["decision"] == "DECLINE"
        assert b7["matched_rules"] == ["R-CONFIRMED"]
        assert b7["facts"]["counterparty.confirmed_fraud"] is True
        assert b7["balance_after"] == 43000


@pytest.mark.asyncio
async def test_compilation_failed_consumes_seq_and_keeps_fallback(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async def fail_compile(raw_ruleset: dict[str, Any], http_client: Any = None) -> CompiledRuleset:
        if raw_ruleset.get("version") == "BAD":
            raise CompilationError("bad english")
        return CompiledRuleset(
            version=raw_ruleset["version"],
            default_decision=raw_ruleset["default"]["decision"],
            default_reason=raw_ruleset["default"]["reason"],
            rules=[
                CompiledRule(
                    id="R-KEEP",
                    priority=10,
                    enabled=True,
                    when={"fact": "event.amount", "op": "gte", "value": 1000},
                    decision="HOLD",
                    reason="MULE_ACTIVITY",
                    freeze=False,
                    stop=True,
                )
            ],
        )

    monkeypatch.setattr(compiler, "compile_ruleset", fail_compile)

    async with _client() as client:
        # Valid SESSION_START sets R-KEEP
        assert (await client.post("/decide", json=_session_start("S-422"))).status_code == 200

        # Failed RULES_UPDATE returns 422 COMPILATION_FAILED and consumes seq 2
        bad_update = {
            "session_id": "S-422",
            "seq": 2,
            "type": "RULES_UPDATE",
            "ts": "2026-12-10T22:05:00+06:00",
            "received_at": "2026-12-10T22:05:00+06:00",
            "rules": {
                "version": "BAD",
                "default": {"decision": "APPROVE", "reason": "NONE"},
                "rules": [],
            },
        }
        r2 = await client.post("/decide", json=bad_update)
        assert r2.status_code == 422
        assert r2.json() == {"error": "COMPILATION_FAILED"}

        # Duplicate seq 2 gets same 422
        dup2 = await client.post("/decide", json=bad_update)
        assert dup2.status_code == 422

        # Seq 3 runs under previous ruleset (R-KEEP -> HOLD)
        r3 = await client.post("/decide", json=_transfer("S-422", seq=3, amount=1500))
        assert r3.status_code == 200
        assert r3.json()["decision"] == "HOLD"
        assert r3.json()["matched_rules"] == ["R-KEEP"]
