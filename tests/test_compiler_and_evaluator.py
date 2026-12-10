import json
from typing import Any

import httpx
import pytest

from app.core.config import settings
from app.main import app
from app.services import compiler
from app.services.compiler import (
    CompilationFailedError,
    clear_compiler_cache,
    compile_ruleset,
    deterministic_parse_rule,
)
from app.services.evaluator import evaluate_condition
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


def _customer() -> dict[str, Any]:
    return {
        "id": "C-100",
        "segment": "SALARIED",
        "age_band": "26-35",
        "account_age_days": 365,
        "last_active_days": 1,
        "avg_monthly_out": 20000,
        "home_geo": "Dhaka",
    }


def _transfer(seq: int, amount: int = 5000) -> dict[str, Any]:
    return {
        "session_id": "S-CE",
        "seq": seq,
        "type": "TRANSFER",
        "ts": "2026-12-10T22:10:00+06:00",
        "received_at": "2026-12-10T22:10:00+06:00",
        "customer": _customer(),
        "account_id": "A-100",
        "amount": amount,
        "rail": "NPSB",
        "device_id": "D-1",
        "geo": "Dhaka",
        "counterparty": {
            "account_id": "X-1",
            "bank": "Bank",
            "name": "Payee",
            "first_seen": None,
        },
    }


def test_evaluator_all_operators_and_strict_types() -> None:
    payload: dict[str, Any] = {
        "amount": 5000,
        "rail": "NPSB",
        "memo": "Cafe\u0301 payment",  # decomposed NFD 'é'
        "counterparty": {"first_seen": None},
    }
    facts: dict[str, Any] = {
        "counterparty.is_new": True,
        "f.mins_since_sim_swap": 15,
        "f.missing_fact": None,
        "f.str_num": "5000",
    }

    # eq / neq
    assert evaluate_condition({"fact": "event.amount", "op": "eq", "value": 5000}, payload, facts)
    assert evaluate_condition({"fact": "event.amount", "op": "neq", "value": 4999}, payload, facts)

    # bool is NOT int
    assert not evaluate_condition({"fact": "counterparty.is_new", "op": "eq", "value": 1}, payload, facts)
    assert not evaluate_condition({"fact": "counterparty.is_new", "op": "neq", "value": 1}, payload, facts)
    assert not evaluate_condition({"fact": "counterparty.is_new", "op": "gt", "value": 0}, payload, facts)
    assert not evaluate_condition({"fact": "event.amount", "op": "gt", "value": True}, payload, facts)

    # gt / gte / lt / lte
    assert evaluate_condition({"fact": "event.amount", "op": "gt", "value": 4999}, payload, facts)
    assert evaluate_condition({"fact": "event.amount", "op": "gte", "value": 5000}, payload, facts)
    assert evaluate_condition({"fact": "f.mins_since_sim_swap", "op": "lt", "value": 16}, payload, facts)
    assert evaluate_condition({"fact": "f.mins_since_sim_swap", "op": "lte", "value": 15}, payload, facts)

    # in / not_in (strict types + empty lists)
    assert evaluate_condition({"fact": "event.rail", "op": "in", "value": ["NPSB", "RTGS"]}, payload, facts)
    assert evaluate_condition({"fact": "event.rail", "op": "not_in", "value": ["BEFTN"]}, payload, facts)
    assert not evaluate_condition({"fact": "event.rail", "op": "in", "value": []}, payload, facts)
    assert evaluate_condition({"fact": "event.rail", "op": "not_in", "value": []}, payload, facts)
    assert not evaluate_condition({"fact": "counterparty.is_new", "op": "in", "value": [1]}, payload, facts)
    assert evaluate_condition({"fact": "counterparty.is_new", "op": "not_in", "value": [1]}, payload, facts)

    # None (missing) returns False for neq and not_in, True for is_missing, True under not(...)
    assert evaluate_condition({"fact": "f.missing_fact", "op": "is_missing", "value": True}, payload, facts)
    assert evaluate_condition({"fact": "event.nonexistent", "op": "is_missing", "value": False}, payload, facts)
    assert not evaluate_condition({"fact": "f.missing_fact", "op": "neq", "value": 0}, payload, facts)
    assert not evaluate_condition({"fact": "f.missing_fact", "op": "not_in", "value": ["BD"]}, payload, facts)
    assert evaluate_condition(
        {"not": {"fact": "f.missing_fact", "op": "neq", "value": 0}},
        payload,
        facts,
    )

    # contains_any with NFC Unicode normalization & case folding (composed 'café' vs decomposed 'Cafe\u0301')
    assert evaluate_condition(
        {"fact": "event.memo", "op": "contains_any", "value": ["caf\u00e9"]},
        payload,
        facts,
    )
    assert not evaluate_condition(
        {"fact": "event.memo", "op": "contains_any", "value": []},
        payload,
        facts,
    )
    assert not evaluate_condition(
        {"fact": "event.amount", "op": "contains_any", "value": ["5000"]},
        payload,
        facts,
    )


def test_deterministic_parser_night_0_and_variants() -> None:
    # R-ATO-02 seq 1 (If ... then ...)
    r_ato_02_v1 = (
        "If the customer's SIM was swapped 60 minutes ago or less, and it's a transfer to a payee "
        "they have never paid before, and on top of both of those either the amount is 50000 Taka or more "
        "or the account has already sent 1 or more outgoing payments (transfers, MFS cash-outs, "
        "card payments or bill payments) in the 10 minutes before this one, then decline it as an "
        "account takeover, freeze the account, and don't check any further rules."
    )
    parsed1 = deterministic_parse_rule(r_ato_02_v1)
    assert parsed1 is not None
    when1, dec1, reason1, freeze1, stop1 = parsed1
    assert dec1 == "DECLINE"
    assert reason1 == "ACCOUNT_TAKEOVER"
    assert freeze1 is True
    assert stop1 is True
    assert when1 == {
        "all": [
            {"fact": "f.mins_since_sim_swap", "op": "lte", "value": 60},
            {"fact": "counterparty.is_new", "op": "eq", "value": True},
            {
                "any": [
                    {"fact": "event.amount", "op": "gte", "value": 50000},
                    {"fact": "f.out_count_10m", "op": "gte", "value": 1},
                ]
            },
        ]
    }

    # R-ATO-02 seq 5 (Decline it ... when three things come together: ... Once that matches, ...)
    r_ato_02_v2 = (
        "Decline it as an account takeover and freeze the account when three things come together: "
        "the customer's latest SIM swap was 60 minutes ago or less, it's a transfer to a payee this "
        "customer has never paid before, and either the amount is at least 50000 Taka or this account "
        "already made at least 1 outgoing payment (a transfer, MFS cash-out, card payment or bill "
        "payment) in the 10 minutes before this one. Once that matches, don't check any further rules."
    )
    parsed2 = deterministic_parse_rule(r_ato_02_v2)
    assert parsed2 == parsed1

    # R-ATO-03 seq 5
    r_ato_03 = (
        "If the customer has failed to log in 2 or more times in the 45 minutes before this event, "
        "and their SIM was swapped 60 minutes ago or less, hold it for the analysts as an account "
        "takeover, and keep checking the rest."
    )
    parsed3 = deterministic_parse_rule(r_ato_03)
    assert parsed3 is not None
    when3, dec3, reason3, freeze3, stop3 = parsed3
    assert (dec3, reason3, freeze3, stop3) == ("HOLD", "ACCOUNT_TAKEOVER", False, False)
    assert when3 == {
        "all": [
            {"fact": "f.failed_logins_45m", "op": "gte", "value": 2},
            {"fact": "f.mins_since_sim_swap", "op": "lte", "value": 60},
        ]
    }

    # Variant: not, contains_any, not_in, is_missing
    v_extra = (
        'If both it is not the case that the merchant\'s country is none of these: "BD" and '
        'the memo contains any of these, ignoring case: "gift", "urgent", '
        "then hold it for the analysts as a social engineering scam, and keep checking the rest."
    )
    parsed_extra = deterministic_parse_rule(v_extra)
    assert parsed_extra is not None
    when_e, dec_e, reason_e, freeze_e, stop_e = parsed_extra
    assert (dec_e, reason_e, freeze_e, stop_e) == ("HOLD", "SOCIAL_ENGINEERING_SCAM", False, False)
    assert when_e == {
        "all": [
            {"not": {"fact": "event.merchant.country", "op": "not_in", "value": ["BD"]}},
            {"fact": "event.memo", "op": "contains_any", "value": ["gift", "urgent"]},
        ]
    }


@pytest.mark.asyncio
async def test_llm_fallback_groq_to_gemini_and_cache(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(settings, "groq_api_key", "gsk_test")
    monkeypatch.setattr(settings, "gemini_api_key", "gem_test")

    calls: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(request.url.host)
        if request.url.host == "api.groq.com":
            return httpx.Response(429, json={"error": "rate_limited"})
        return httpx.Response(
            200,
            json={
                "candidates": [
                    {
                        "content": {
                            "parts": [
                                {
                                    "text": json.dumps({
                                        "when": {"fact": "event.amount", "op": "gt", "value": 25000},
                                        "then": {
                                            "decision": "HOLD",
                                            "reason": "MULE_ACTIVITY",
                                            "freeze": False,
                                        },
                                        "stop": True,
                                    })
                                }
                            ]
                        }
                    }
                ]
            },
        )

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as mock_http:
        raw_ruleset = {
            "version": "R-LLM",
            "default": {"decision": "APPROVE", "reason": "NONE"},
            "rules": [
                {
                    "id": "R-UNUSUAL",
                    "priority": 10,
                    "enabled": True,
                    "text": "Unusual phrasing that bypasses Layer 1 -> hold when amount exceeds 25000.",
                }
            ],
        }
        compiled = await compile_ruleset(raw_ruleset, http_client=mock_http)
        assert compiled.rules[0].decision == "HOLD"
        assert compiled.rules[0].when == {"fact": "event.amount", "op": "gt", "value": 25000}
        assert calls == ["api.groq.com", "generativelanguage.googleapis.com"]

        # Second compile with identical rule text hits cache (0 HTTP calls)
        await compile_ruleset(raw_ruleset, http_client=mock_http)
        assert len(calls) == 2

        # Both failing raises CompilationFailedError
        def fail_handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(500, json={"error": "down"})

        async with httpx.AsyncClient(transport=httpx.MockTransport(fail_handler)) as fail_http:
            bad_ruleset = {
                "version": "R-FAIL",
                "default": {"decision": "APPROVE", "reason": "NONE"},
                "rules": [
                    {
                        "id": "R-BAD",
                        "priority": 10,
                        "enabled": True,
                        "text": "Completely unparseable rule text with no cache hit.",
                    }
                ],
            }
            with pytest.raises(CompilationFailedError):
                await compile_ruleset(bad_ruleset, http_client=fail_http)


@pytest.mark.asyncio
async def test_failed_session_start_422_and_failed_rules_update_preserves_old(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(settings, "groq_api_key", "")
    monkeypatch.setattr(settings, "gemini_api_key", "")

    async with _client() as client:
        # 1. Failed SESSION_START -> 422, night exists with empty rules (uses default HOLD)
        bad_start = {
            "session_id": "S-FAIL-START",
            "seq": 1,
            "type": "SESSION_START",
            "ts": "2026-12-10T22:00:00+06:00",
            "received_at": "2026-12-10T22:00:00+06:00",
            "config": {
                "night_start": "2026-12-10T22:00:00+06:00",
                "night_end": "2026-12-11T04:00:00+06:00",
                "hold_capacity_per_hour": 5,
                "gap_timeout_ms": 1500,
                "accounts": [{"account_id": "A-100", "customer_id": "C-100", "balance": 50000}],
                "rules": {
                    "version": "R-BAD",
                    "default": {"decision": "HOLD", "reason": "MULE_ACTIVITY"},
                    "rules": [
                        {
                            "id": "R-UNPARSEABLE",
                            "priority": 10,
                            "enabled": True,
                            "text": "Garbled rule text that cannot parse without LLM keys.",
                        }
                    ],
                },
            },
        }
        r1 = await client.post("/decide", json=bad_start)
        assert r1.status_code == 422
        assert r1.json() == {"error": "COMPILATION_FAILED"}

        # Subsequent transfer uses default (HOLD) with empty matched_rules
        txn = _transfer(seq=2, amount=1000)
        txn["session_id"] = "S-FAIL-START"
        r2 = await client.post("/decide", json=txn)
        assert r2.status_code == 200
        assert r2.json()["decision"] == "HOLD"
        assert r2.json()["matched_rules"] == []

        # 2. Valid SESSION_START -> failed RULES_UPDATE preserves old compiled ruleset
        good_start = {
            "session_id": "S-CE",
            "seq": 1,
            "type": "SESSION_START",
            "ts": "2026-12-10T22:00:00+06:00",
            "received_at": "2026-12-10T22:00:00+06:00",
            "config": {
                "night_start": "2026-12-10T22:00:00+06:00",
                "night_end": "2026-12-11T04:00:00+06:00",
                "hold_capacity_per_hour": 5,
                "gap_timeout_ms": 1500,
                "accounts": [{"account_id": "A-100", "customer_id": "C-100", "balance": 50000}],
                "rules": {
                    "version": "R-1",
                    "default": {"decision": "APPROVE", "reason": "NONE"},
                    "rules": [
                        {
                            "id": "R-OLD",
                            "priority": 10,
                            "enabled": True,
                            "text": (
                                "If the amount is 3000 Taka or more, then decline it as an "
                                "account takeover, and don't check any further rules."
                            ),
                        }
                    ],
                },
            },
        }
        assert (await client.post("/decide", json=good_start)).status_code == 200

        bad_update = {
            "session_id": "S-CE",
            "seq": 2,
            "type": "RULES_UPDATE",
            "ts": "2026-12-10T22:05:00+06:00",
            "received_at": "2026-12-10T22:05:00+06:00",
            "rules": {
                "version": "R-2",
                "default": {"decision": "APPROVE", "reason": "NONE"},
                "rules": [
                    {
                        "id": "R-BROKEN",
                        "priority": 10,
                        "enabled": True,
                        "text": "Another unparseable text with no LLM configured.",
                    }
                ],
            },
        }
        ru = await client.post("/decide", json=bad_update)
        assert ru.status_code == 422
        assert ru.json() == {"error": "COMPILATION_FAILED"}

        # Old rule R-OLD still runs on seq 3
        r3 = await client.post("/decide", json=_transfer(seq=3, amount=4000))
        assert r3.status_code == 200
        assert r3.json()["decision"] == "DECLINE"
        assert r3.json()["matched_rules"] == ["R-OLD"]
