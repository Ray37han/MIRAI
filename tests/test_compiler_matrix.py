import asyncio
import json
from typing import Any

import httpx
import pytest

from app.core.config import settings
from app.main import app
from app.services import compiler
from app.services.compiler import (
    CompilationError,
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


def _customer(
    cid: str = "C-100",
    segment: str = "SALARIED",
    age_band: str = "26-35",
    home_geo: str = "Dhaka",
) -> dict[str, Any]:
    return {
        "id": cid,
        "segment": segment,
        "age_band": age_band,
        "account_age_days": 500,
        "last_active_days": 1,
        "avg_monthly_out": 20000,
        "home_geo": home_geo,
    }


def _session_start(
    session_id: str,
    rules: list[dict[str, Any]],
    hold_capacity_per_hour: int = 5,
    default_decision: str = "APPROVE",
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
            "gap_timeout_ms": 1500,
            "accounts": [{"account_id": "A-100", "customer_id": "C-100", "balance": 100000}],
            "rules": {
                "version": "R-MAT",
                "default": {"decision": default_decision, "reason": "NONE"},
                "rules": rules,
            },
        },
    }


def _transfer(
    session_id: str,
    seq: int,
    amount: int = 5000,
    rail: str = "NPSB",
    memo: str | None = None,
    segment: str = "SALARIED",
    age_band: str = "26-35",
    geo: str = "Dhaka",
) -> dict[str, Any]:
    ev: dict[str, Any] = {
        "session_id": session_id,
        "seq": seq,
        "type": "TRANSFER",
        "ts": f"2026-12-10T22:10:{seq:02d}+06:00",
        "received_at": f"2026-12-10T22:10:{seq:02d}+06:00",
        "customer": _customer(segment=segment, age_band=age_band),
        "account_id": "A-100",
        "amount": amount,
        "rail": rail,
        "device_id": "D-1",
        "geo": geo,
        "counterparty": {
            "account_id": "X-1",
            "bank": "Bank",
            "name": "Payee",
            "first_seen": None,
        },
    }
    if memo is not None:
        ev["memo"] = memo
    return ev


def test_deterministic_nested_boolean_groups_and_list_masking() -> None:
    # Nested "all of these:" containing comma-heavy contains_any + "in" + "either ... or ..." + "not"
    text = (
        "If all of these: "
        'the memo contains any of these, ignoring case: "gift", "urgent", '
        'the transfer rail is one of these: NPSB, RTGS and BEFTN, '
        "either the amount is more than 10000 or the customer is elderly, "
        "and it is not the case that the merchant's category is missing or null, "
        "then hold it for the analysts as a social engineering scam, and keep checking the rest."
    )
    parsed = deterministic_parse_rule(text)
    assert parsed is not None
    when, decision, reason, freeze, stop = parsed
    assert (decision, reason, freeze, stop) == ("HOLD", "SOCIAL_ENGINEERING_SCAM", False, False)
    assert when == {
        "all": [
            {"fact": "event.memo", "op": "contains_any", "value": ["gift", "urgent"]},
            {"fact": "event.rail", "op": "in", "value": ["NPSB", "RTGS", "BEFTN"]},
            {
                "any": [
                    {"fact": "event.amount", "op": "gt", "value": 10000},
                    {"fact": "event.customer.segment", "op": "eq", "value": "ELDERLY"},
                ]
            },
            {"not": {"fact": "event.merchant.category", "op": "is_missing", "value": True}},
        ]
    }

    # "any one of these:" with "both ... and ...", "is not equal to", "is none of", "aged 60 or more"
    text_any = (
        "Decline it as card testing when any one of these: "
        "both sent by RTGS and the customer is aged 60 or more, "
        'the memo is not equal to "salary", '
        'the merchant\'s country is none of these: "BD", "SG". '
        "Once that matches, don't check any further rules."
    )
    parsed_any = deterministic_parse_rule(text_any)
    assert parsed_any is not None
    when_any, dec_any, reason_any, freeze_any, stop_any = parsed_any
    assert (dec_any, reason_any, freeze_any, stop_any) == ("DECLINE", "CARD_TESTING", False, True)
    assert when_any == {
        "any": [
            {
                "all": [
                    {"fact": "event.rail", "op": "eq", "value": "RTGS"},
                    {"fact": "event.customer.age_band", "op": "eq", "value": "60+"},
                ]
            },
            {"fact": "event.memo", "op": "neq", "value": "salary"},
            {"fact": "event.merchant.country", "op": "not_in", "value": ["BD", "SG"]},
        ]
    }

    # Empty all / empty any condition lists
    p_empty_all = deterministic_parse_rule(
        "If all of an empty list of conditions are met, which is always true, "
        "then approve it with no fraud reason, and keep checking the rest."
    )
    assert p_empty_all == ({"all": []}, "APPROVE", "NONE", False, False)

    p_empty_any = deterministic_parse_rule(
        "If any of an empty list of conditions are met, which is never true, "
        "then decline it as mule activity, and don't check any further rules."
    )
    assert p_empty_any == ({"any": []}, "DECLINE", "MULE_ACTIVITY", False, True)


def test_deterministic_all_10_operators_and_extended_feature_phrases() -> None:
    cases = [
        (
            "If the amount equals 5000, then hold it as mule activity, and don't check any further rules.",
            {"fact": "event.amount", "op": "eq", "value": 5000},
        ),
        (
            "If the amount does not equal 5000, then hold it as mule activity, and don't check any further rules.",
            {"fact": "event.amount", "op": "neq", "value": 5000},
        ),
        (
            "If the amount is more than 5000, then hold it as mule activity, and don't check any further rules.",
            {"fact": "event.amount", "op": "gt", "value": 5000},
        ),
        (
            "If the amount is at least 5000, then hold it as mule activity, and don't check any further rules.",
            {"fact": "event.amount", "op": "gte", "value": 5000},
        ),
        (
            "If the amount is less than 5000, then hold it as mule activity, and don't check any further rules.",
            {"fact": "event.amount", "op": "lt", "value": 5000},
        ),
        (
            "If the amount is no more than 5000, then hold it as mule activity, and don't check any further rules.",
            {"fact": "event.amount", "op": "lte", "value": 5000},
        ),
        (
            'If the rail is one of these: "NPSB", "RTGS", then hold it as mule activity, and don\'t check any further rules.',
            {"fact": "event.rail", "op": "in", "value": ["NPSB", "RTGS"]},
        ),
        (
            'If the rail is not one of these: "BEFTN", then hold it as mule activity, and don\'t check any further rules.',
            {"fact": "event.rail", "op": "not_in", "value": ["BEFTN"]},
        ),
        (
            'If the memo contains any of these, ignoring case: "OTP", then hold it as mule activity, and don\'t check any further rules.',
            {"fact": "event.memo", "op": "contains_any", "value": ["OTP"]},
        ),
        (
            "If the memo is missing or null, then hold it as mule activity, and don't check any further rules.",
            {"fact": "event.memo", "op": "is_missing", "value": True},
        ),
        # Extended f.* mappings
        (
            "If the number of different MFS agents in the 90 minutes before this event is 3 or more, then hold it as mule activity, and don't check any further rules.",
            {"fact": "f.agents_90m", "op": "gte", "value": 3},
        ),
        (
            "If the sum of outgoing payments in the 30 minutes before this event including this one is 50000 or more, then hold it as mule activity, and don't check any further rules.",
            {"fact": "f.out_sum_30m_inc", "op": "gte", "value": 50000},
        ),
        (
            "If the sum of outgoing payments in the 30 minutes before this event is 50000 or more, then hold it as mule activity, and don't check any further rules.",
            {"fact": "f.out_sum_30m", "op": "gte", "value": 50000},
        ),
        (
            "If the number of different senders to the same payee in the 60 minutes before this event including this one is 3 or more, then hold it as mule activity, and don't check any further rules.",
            {"fact": "f.senders_to_cp_60m", "op": "gte", "value": 3},
        ),
        (
            "If the number of different senders to the same payee in the 60 minutes before this event is 3 or more, then hold it as mule activity, and don't check any further rules.",
            {"fact": "f.payers_60m", "op": "gte", "value": 3},
        ),
        (
            "If the number of small card payments of at most 100 in the 10 minutes before this event is 3 or more, then decline it as card testing, and don't check any further rules.",
            {"fact": "f.small_card_10m", "op": "gte", "value": 3},
        ),
        (
            "If the largest earlier transfer amount in the 60 minutes before this event is 10000 or more, then hold it as mule activity, and don't check any further rules.",
            {"fact": "f.tr_max_60m", "op": "gte", "value": 10000},
        ),
    ]
    for text, expected_when in cases:
        parsed = deterministic_parse_rule(text)
        assert parsed is not None, f"Failed to parse: {text}"
        assert parsed[0] == expected_when


def test_evaluator_missing_mismatch_bool_and_unicode_nfc() -> None:
    payload = {"amount": 5000, "memo": "Test \u0065\u0301clair"}  # NFD e + acute
    facts = {"counterparty.is_new": True, "f.missing": None}

    assert not evaluate_condition({"fact": "f.missing", "op": "neq", "value": "x"}, payload, facts)
    assert not evaluate_condition({"fact": "f.missing", "op": "not_in", "value": ["x"]}, payload, facts)
    assert evaluate_condition({"not": {"fact": "f.missing", "op": "not_in", "value": ["x"]}}, payload, facts)
    assert not evaluate_condition({"fact": "counterparty.is_new", "op": "eq", "value": 1}, payload, facts)
    assert not evaluate_condition({"fact": "counterparty.is_new", "op": "neq", "value": 1}, payload, facts)
    assert not evaluate_condition({"fact": "event.amount", "op": "lte", "value": True}, payload, facts)
    assert evaluate_condition(
        {"fact": "event.memo", "op": "contains_any", "value": ["\u00c9CLAIR"]},  # NFC uppercase
        payload,
        facts,
    )


@pytest.mark.asyncio
async def test_priority_id_tiebreak_stop_accumulation_and_freeze_semantics(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(settings, "groq_api_key", "")
    monkeypatch.setattr(settings, "gemini_api_key", "")

    # Priority 10 ties: "R-B" vs "R-A" vs "R-a" (code-point order: R-A < R-B < R-a)
    rules = [
        {
            "id": "R-a",
            "priority": 10,
            "enabled": True,
            "text": "If the amount is 1000 Taka or more, then decline it as card testing, and freeze the account, and don't check any further rules.",
        },
        {
            "id": "R-B",
            "priority": 10,
            "enabled": True,
            "text": "If the amount is 1000 Taka or more, then hold it for the analysts as mule activity, and keep checking the rest.",
        },
        {
            "id": "R-A",
            "priority": 10,
            "enabled": True,
            "text": "If the amount is 1000 Taka or more, then approve it with no fraud reason, and keep checking the rest.",
        },
        {
            "id": "R-STOP-UNMATCHED",
            "priority": 5,
            "enabled": True,
            "text": "If the amount is 999999 Taka or more, then decline it as account takeover, and don't check any further rules.",
        },
    ]

    async with _client() as client:
        assert (await client.post("/decide", json=_session_start("S-PRIO", rules=rules))).status_code == 200
        # Non-matching stop=True (R-STOP-UNMATCHED) does not halt; R-A -> R-B -> R-a run in code-point order
        r2 = await client.post("/decide", json=_transfer("S-PRIO", seq=2, amount=2000))
        b2 = r2.json()
        assert b2["decision"] == "DECLINE"
        assert b2["matched_rules"] == ["R-A", "R-B", "R-a"]
        assert b2["reason_codes"] == ["MULE_ACTIVITY", "CARD_TESTING"]
        assert b2["actions"] == [{"type": "FREEZE", "account_id": "A-100"}]

        # Subsequent transfer blocked by freeze
        r3 = await client.post("/decide", json=_transfer("S-PRIO", seq=3, amount=100))
        assert r3.json()["decision"] == "DECLINE"
        assert r3.json()["reason_codes"] == ["ACCOUNT_FROZEN"]

    # HOLD capacity exceeded must NOT freeze
    hold_rules = [
        {
            "id": "R-H1",
            "priority": 10,
            "enabled": True,
            "text": "If the amount is 1000 Taka or more, then hold it for the analysts as mule activity, and don't check any further rules.",
        }
    ]
    async with _client() as client:
        assert (
            await client.post(
                "/decide",
                json=_session_start("S-NOFRZ", rules=hold_rules, hold_capacity_per_hour=0),
            )
        ).status_code == 200
        r2 = await client.post("/decide", json=_transfer("S-NOFRZ", seq=2, amount=2000))
        b2 = r2.json()
        assert b2["decision"] == "APPROVE"
        assert b2["reason_codes"] == ["HOLD_CAPACITY_EXCEEDED"]
        assert b2["actions"] == []


@pytest.mark.asyncio
async def test_llm_fence_stripping_strict_fact_validation_and_422_recovery(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(settings, "groq_api_key", "gsk_test")
    monkeypatch.setattr(settings, "gemini_api_key", "gem_test")

    # 1. Groq returns hallucinated fact -> rejected -> Gemini returns ```json fenced unknown.* -> accepted!
    seen_models: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.host == "api.groq.com":
            body = json.loads(request.content)
            seen_models.append(body["model"])
            return httpx.Response(
                200,
                json={
                    "choices": [
                        {
                            "message": {
                                "content": json.dumps({
                                    "when": {"fact": "customer.segment", "op": "eq", "value": "ELDERLY"},
                                    "then": {"decision": "HOLD", "reason": "MULE_ACTIVITY", "freeze": False},
                                    "stop": True,
                                })
                            }
                        }
                    ]
                },
            )
        seen_models.append(request.url.path)
        return httpx.Response(
            200,
            json={
                "candidates": [
                    {
                        "content": {
                            "parts": [
                                {
                                    "text": (
                                        "```json\n"
                                        + json.dumps({
                                            "when": {"fact": "unknown.risk_score", "op": "gt", "value": 80},
                                            "then": {"decision": "HOLD", "reason": "MULE_ACTIVITY", "freeze": False},
                                            "stop": True,
                                        })
                                        + "\n```"
                                    )
                                }
                            ]
                        }
                    }
                ]
            },
        )

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as mock_http:
        compiled = await compile_ruleset(
            {
                "version": "R-FENCE",
                "default": {"decision": "APPROVE", "reason": "NONE"},
                "rules": [
                    {
                        "id": "R-UNK",
                        "priority": 10,
                        "enabled": True,
                        "text": "Hold whenever risk score surpasses eighty.",
                    }
                ],
            },
            http_client=mock_http,
        )
        assert seen_models == [
            "openai/gpt-oss-20b",
            "/v1beta/models/gemini-4-hydrogen:generateContent",
        ]
        assert compiled.rules[0].when == {"fact": "unknown.risk_score", "op": "gt", "value": 80}

    # 2. String "false" for freeze must be rejected (never coerced via bool("false") -> True)
    with pytest.raises(CompilationError):
        compiler._parse_llm_json(
            json.dumps({
                "when": {"fact": "event.amount", "op": "gt", "value": 100},
                "then": {"decision": "DECLINE", "reason": "MULE_ACTIVITY", "freeze": "false"},
                "stop": True,
            })
        )

    # 3. Timeout in LLM triggers 422 COMPILATION_FAILED cleanly (never 500)
    monkeypatch.setattr(settings, "llm_timeout_seconds", 0.05)

    async def slow_handler(request: httpx.Request) -> httpx.Response:
        await asyncio.sleep(0.25)
        return httpx.Response(200, json={})

    async with httpx.AsyncClient(transport=httpx.MockTransport(slow_handler)) as slow_http:
        app.state.http_client = slow_http
        try:
            async with _client() as client:
                r1 = await client.post(
                    "/decide",
                    json=_session_start(
                        "S-LLM-TO",
                        rules=[
                            {
                                "id": "R-SLOW",
                                "priority": 10,
                                "enabled": True,
                                "text": "Nonsense rule requiring slow LLM fallback.",
                            }
                        ],
                    ),
                )
                assert r1.status_code == 422
                assert r1.json() == {"error": "COMPILATION_FAILED"}
        finally:
            if hasattr(app.state, "http_client"):
                delattr(app.state, "http_client")
