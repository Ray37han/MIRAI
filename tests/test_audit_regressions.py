import json
from typing import Any

import httpx
import pytest

from app.core.config import settings
from app.main import app
from app.services import compiler
from app.services.compiler import (
    _SYSTEM_PROMPT,
    _VALID_BUILTIN_FACTS,
    _VALID_EVENT_FIELDS,
    _VALID_FEATURES,
    _map_fact_phrase,
    _normalize_ast_facts,
    _parse_condition,
    _parse_llm_json,
    clear_compiler_cache,
    compile_ruleset,
    deterministic_parse_rule,
)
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
        "id": "C-REG",
        "segment": "SALARIED",
        "age_band": "26-35",
        "account_age_days": 500,
        "last_active_days": 1,
        "avg_monthly_out": 20000,
        "home_geo": "Dhaka",
    }


def _session_start(session_id: str, rules: list[dict[str, Any]]) -> dict[str, Any]:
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
            "gap_timeout_ms": 1500,
            "accounts": [{"account_id": "A-100", "customer_id": "C-REG", "balance": 100000}],
            "rules": {
                "version": "R-REG",
                "default": {"decision": "APPROVE", "reason": "NONE"},
                "rules": rules,
            },
        },
    }


def _transfer(session_id: str, seq: int, amount: int, rail: str = "NPSB") -> dict[str, Any]:
    return {
        "session_id": session_id,
        "seq": seq,
        "type": "TRANSFER",
        "ts": f"2026-12-10T22:10:{seq:02d}+06:00",
        "received_at": f"2026-12-10T22:10:{seq:02d}+06:00",
        "customer": _customer(),
        "account_id": "A-100",
        "amount": amount,
        "rail": rail,
        "device_id": "D-1",
        "geo": "Dhaka",
        "counterparty": {
            "account_id": "X-1",
            "bank": "Bank",
            "name": "Payee",
            "first_seen": None,
        },
    }


def test_sum_not_miscompiled_as_count() -> None:
    sum_phrase = (
        "the total amount of outgoing payments (transfers, MFS cash-outs, "
        "card payments or bill payments) in the 30 minutes before this one"
    )
    assert _map_fact_phrase(sum_phrase) == "f.out_sum_30m"

    inc_phrase = (
        "the total amount of outgoing payments (transfers, MFS cash-outs, "
        "card payments or bill payments) in the 30 minutes before this one, including this one"
    )
    assert _map_fact_phrase(inc_phrase) == "f.out_sum_30m_inc"

    # Ambiguous phrasing must return None (delegate to LLM), never miscompile as count
    ambiguous = "the total value of outgoing payments in the 45 minutes before this one"
    assert _map_fact_phrase(ambiguous) is None

    parsed = deterministic_parse_rule(
        "If the total amount of outgoing payments (transfers, MFS cash-outs, "
        "card payments or bill payments) in the 30 minutes before this one is 25000 Taka or more, "
        "then hold it for the analysts as mule activity, and don't check any further rules."
    )
    assert parsed is not None
    assert parsed[0] == {"fact": "f.out_sum_30m", "op": "gte", "value": 25000}


@pytest.mark.asyncio
async def test_mixed_boolean_precedence_delegates_to_llm_and_evaluates_correctly(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Layer 1 must return None for mixed outer ", and" / ", or" with leading not/either/both
    rule_text = (
        "If it is not the case that the rail is RTGS, and the amount is 50000 Taka or more, "
        "then decline it as an account takeover, and don't check any further rules."
    )
    assert deterministic_parse_rule(rule_text) is None
    assert (
        _parse_condition(
            "either the rail is RTGS or the amount is 50000 or more, and the customer is elderly"
        )
        is None
    )
    assert (
        _parse_condition(
            "both the rail is RTGS and the amount is 50000 or more, or the customer is elderly"
        )
        is None
    )

    # With Layer 2 LLM providing exact AST (not(RTGS) and amount >= 50000):
    monkeypatch.setattr(settings, "groq_api_key", "gsk_test")
    monkeypatch.setattr(settings, "gemini_api_key", "")

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={
                "choices": [
                    {
                        "message": {
                            "content": json.dumps({
                                "when": {
                                    "all": [
                                        {"not": {"fact": "event.rail", "op": "eq", "value": "RTGS"}},
                                        {"fact": "event.amount", "op": "gte", "value": 50000},
                                    ]
                                },
                                "then": {
                                    "decision": "DECLINE",
                                    "reason": "ACCOUNT_TAKEOVER",
                                    "freeze": False,
                                },
                                "stop": True,
                            })
                        }
                    }
                ]
            },
        )

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as mock_http:
        app.state.http_client = mock_http
        try:
            async with _client() as client:
                start = _session_start(
                    "S-BOOL-PREC",
                    rules=[
                        {
                            "id": "R-BOOL",
                            "priority": 10,
                            "enabled": True,
                            "text": rule_text,
                        }
                    ],
                )
                assert (await client.post("/decide", json=start)).status_code == 200

                # rail="NPSB", amount=1000 -> (True and False) = False -> APPROVE
                r2 = await client.post("/decide", json=_transfer("S-BOOL-PREC", 2, amount=1000, rail="NPSB"))
                assert r2.status_code == 200
                assert r2.json()["decision"] == "APPROVE"

                # rail="NPSB", amount=50000 -> (True and True) = True -> DECLINE
                r3 = await client.post("/decide", json=_transfer("S-BOOL-PREC", 3, amount=50000, rail="NPSB"))
                assert r3.status_code == 200
                assert r3.json()["decision"] == "DECLINE"
        finally:
            if hasattr(app.state, "http_client"):
                delattr(app.state, "http_client")


def test_normalize_ast_facts_aliases() -> None:
    raw_ast = {
        "all": [
            {"fact": "f.mins_since_beneficiary_add", "op": "lte", "value": 15},
            {
                "any": [
                    {"fact": "f.is_new", "op": "eq", "value": True},
                    {"not": {"fact": "f.balance", "op": "lt", "value": 500}},
                ]
            },
        ]
    }
    normalized = _normalize_ast_facts(raw_ast)
    assert normalized == {
        "all": [
            {"fact": "counterparty.mins_since_beneficiary_add", "op": "lte", "value": 15},
            {
                "any": [
                    {"fact": "counterparty.is_new", "op": "eq", "value": True},
                    {"not": {"fact": "account.balance", "op": "lt", "value": 500}},
                ]
            },
        ]
    }

    _, dec, reason, freeze, stop = _parse_llm_json(
        json.dumps({
            "when": {"fact": "f.mins_since_beneficiary_add", "op": "lte", "value": 10},
            "then": {"decision": "HOLD", "reason": "SOCIAL_ENGINEERING_SCAM", "freeze": False},
            "stop": True,
        })
    )
    assert (dec, reason, freeze, stop) == ("HOLD", "SOCIAL_ENGINEERING_SCAM", False, True)


@pytest.mark.asyncio
async def test_type_mismatch_numeric_comparison_compiles_and_evaluates_false(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(settings, "groq_api_key", "")
    monkeypatch.setattr(settings, "gemini_api_key", "")

    rule_text = (
        'If the amount is more than the string "7000", '
        "then decline it as mule activity, and don't check any further rules."
    )
    parsed = deterministic_parse_rule(rule_text)
    assert parsed is not None
    assert parsed[0] == {"fact": "event.amount", "op": "gt", "value": "7000"}

    # LLM path with gt against "7000" also passes validation cleanly
    llm_when, *_ = _parse_llm_json(
        json.dumps({
            "when": {"fact": "event.amount", "op": "gt", "value": "7000"},
            "then": {"decision": "DECLINE", "reason": "MULE_ACTIVITY", "freeze": False},
            "stop": True,
        })
    )
    assert llm_when == {"fact": "event.amount", "op": "gt", "value": "7000"}

    async with _client() as client:
        assert (
            await client.post(
                "/decide",
                json=_session_start(
                    "S-MISMATCH",
                    rules=[{"id": "R-MM", "priority": 10, "enabled": True, "text": rule_text}],
                ),
            )
        ).status_code == 200

        r2 = await client.post("/decide", json=_transfer("S-MISMATCH", 2, amount=10000))
        assert r2.status_code == 200
        assert r2.json()["decision"] == "APPROVE"
        assert r2.json()["matched_rules"] == []


def test_parse_llm_json_handles_prose_wrapped_and_fenced_json() -> None:
    payload = {
        "when": {"fact": "event.amount", "op": "gte", "value": 10000},
        "then": {"decision": "HOLD", "reason": "MULE_ACTIVITY", "freeze": False},
        "stop": True,
    }
    fenced = f"```json\n{json.dumps(payload)}\n```"
    prose = f"Here is the compiled rule JSON:\n{json.dumps(payload)}\nVerify schema."

    assert _parse_llm_json(fenced)[0] == payload["when"]
    assert _parse_llm_json(prose)[0] == payload["when"]


@pytest.mark.asyncio
async def test_system_prompt_completeness_gemini_fallback_and_openapi(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Verify every keyword in the official table + EXC/INC + elderly segment disambiguation appears in _SYSTEM_PROMPT
    for kw in _VALID_EVENT_FIELDS | _VALID_BUILTIN_FACTS | _VALID_FEATURES:
        assert kw in _SYSTEM_PROMPT
    assert "EXC" in _SYSTEM_PROMPT and "INC" in _SYSTEM_PROMPT
    assert 'NEVER map "elderly" to age_band' in _SYSTEM_PROMPT

    # Verify Swagger OpenAPI requestBody schema on POST /decide
    openapi = app.openapi()
    assert openapi["paths"]["/decide"]["post"]["requestBody"]["required"] is True

    # Verify Groq fail -> gemini-4-hydrogen (thinkingLevel LOW, no temperature) 429 -> gemini-3.5-flash-lite (MINIMAL)
    monkeypatch.setattr(settings, "groq_api_key", "gsk_test")
    monkeypatch.setattr(settings, "gemini_api_key", "gem_test")

    recorded_requests: list[tuple[str, dict[str, Any]]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content)
        recorded_requests.append((request.url.path, body))
        if request.url.host == "api.groq.com":
            return httpx.Response(503, json={"error": "unavailable"})
        if "gemini-4-hydrogen" in request.url.path:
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
                                        "when": {
                                            "all": [
                                                {"fact": "f.small_card_10m", "op": "gte", "value": 3},
                                                {"fact": "f.payers_60m", "op": "gte", "value": 2},
                                                {"fact": "f.senders_to_cp_60m", "op": "gte", "value": 3},
                                                {"fact": "f.out_new_sum_90m", "op": "gte", "value": 20000},
                                                {"fact": "f.dev_big_60m", "op": "gte", "value": 2},
                                            ]
                                        },
                                        "then": {
                                            "decision": "DECLINE",
                                            "reason": "CARD_TESTING",
                                            "freeze": True,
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
        compiled = await compile_ruleset(
            {
                "version": "R-GEM-CHAIN",
                "default": {"decision": "APPROVE", "reason": "NONE"},
                "rules": [
                    {
                        "id": "R-CHAIN",
                        "priority": 10,
                        "enabled": True,
                        "text": "Complex unusual rule phrasing testing all five features via LLM chain.",
                    }
                ],
            },
            http_client=mock_http,
        )

    assert len(recorded_requests) == 3
    assert recorded_requests[0][0] == "/openai/v1/chat/completions"
    assert recorded_requests[0][1]["model"] == "openai/gpt-oss-20b"
    assert recorded_requests[0][1]["reasoning_effort"] == "low"

    gem1_path, gem1_body = recorded_requests[1]
    assert gem1_path == "/v1beta/models/gemini-4-hydrogen:generateContent"
    assert gem1_body["generationConfig"] == {
        "responseMimeType": "application/json",
        "thinkingConfig": {"thinkingLevel": "LOW"},
    }
    assert "temperature" not in gem1_body["generationConfig"]

    gem2_path, gem2_body = recorded_requests[2]
    assert gem2_path == "/v1beta/models/gemini-3.5-flash-lite:generateContent"
    assert gem2_body["generationConfig"] == {
        "responseMimeType": "application/json",
        "thinkingConfig": {"thinkingLevel": "MINIMAL"},
    }
    assert "temperature" not in gem2_body["generationConfig"]

    assert [c["fact"] for c in compiled.rules[0].when["all"]] == [
        "f.small_card_10m",
        "f.payers_60m",
        "f.senders_to_cp_60m",
        "f.out_new_sum_90m",
        "f.dev_big_60m",
    ]


def test_unknown_dotted_fact_names_accepted() -> None:
    when, dec, reason, freeze, stop = _parse_llm_json(
        json.dumps({
            "when": {"fact": "unknown.customer.credit_bureau_risk_score", "op": "gt", "value": 80},
            "then": {"decision": "DECLINE", "reason": "MULE_ACTIVITY", "freeze": False},
            "stop": True,
        })
    )
    assert when == {"fact": "unknown.customer.credit_bureau_risk_score", "op": "gt", "value": 80}
    assert (dec, reason, freeze, stop) == ("DECLINE", "MULE_ACTIVITY", False, True)


@pytest.mark.asyncio
async def test_unmapped_event_fact_coerced_to_unknown_after_gemini_check(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """If all LLM tiers emit an out-of-table concept like event.customer.credit_bureau_risk_score,
    compile cleanly to unknown.* (Rule Language §1.6 item 5) instead of 422, while bare
    prefix-stripped real facts (like customer.segment) still fail."""
    monkeypatch.setattr(settings, "groq_api_key", "gsk_test")
    monkeypatch.setattr(settings, "gemini_api_key", "gem_test")

    def handler_unknown(request: httpx.Request) -> httpx.Response:
        payload = {
            "when": {"fact": "event.customer.credit_bureau_risk_score", "op": "gt", "value": 80},
            "then": {"decision": "DECLINE", "reason": "MULE_ACTIVITY", "freeze": False},
            "stop": True,
        }
        if request.url.host == "api.groq.com":
            return httpx.Response(200, json={"choices": [{"message": {"content": json.dumps(payload)}}]})
        return httpx.Response(
            200,
            json={"candidates": [{"content": {"parts": [{"text": json.dumps(payload)}]}}]},
        )

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler_unknown)) as mock_http:
        compiled = await compile_ruleset(
            {
                "version": "R-UNK-COERCE",
                "default": {"decision": "APPROVE", "reason": "NONE"},
                "rules": [
                    {
                        "id": "R-CREDIT",
                        "priority": 10,
                        "enabled": True,
                        "text": "If the customer's credit bureau risk score is more than 80, then decline it as mule activity, and don't check any further rules.",
                    }
                ],
            },
            http_client=mock_http,
        )
    assert compiled.rules[0].when == {
        "fact": "unknown.event_customer_credit_bureau_risk_score",
        "op": "gt",
        "value": 80,
    }

    # Bare prefix-stripped real fact (customer.segment) on all tiers must STILL raise CompilationError
    def handler_bare(request: httpx.Request) -> httpx.Response:
        payload = {
            "when": {"fact": "customer.segment", "op": "eq", "value": "ELDERLY"},
            "then": {"decision": "HOLD", "reason": "MULE_ACTIVITY", "freeze": False},
            "stop": True,
        }
        if request.url.host == "api.groq.com":
            return httpx.Response(200, json={"choices": [{"message": {"content": json.dumps(payload)}}]})
        return httpx.Response(
            200,
            json={"candidates": [{"content": {"parts": [{"text": json.dumps(payload)}]}}]},
        )

    clear_compiler_cache()
    async with httpx.AsyncClient(transport=httpx.MockTransport(handler_bare)) as mock_http:
        with pytest.raises(compiler.CompilationError):
            await compile_ruleset(
                {
                    "version": "R-BARE",
                    "default": {"decision": "APPROVE", "reason": "NONE"},
                    "rules": [
                        {
                            "id": "R-BARE",
                            "priority": 10,
                            "enabled": True,
                            "text": "Unusual rule referencing elderly segment.",
                        }
                    ],
                },
                http_client=mock_http,
            )
