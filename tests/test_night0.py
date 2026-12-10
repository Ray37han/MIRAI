import asyncio
import json
from pathlib import Path
from typing import Any

import httpx
import pytest

from app.core.config import settings
from app.main import app
from app.services.compiler import clear_compiler_cache
from app.services.state import SessionManager

NIGHT0_PATH = Path(__file__).resolve().parents[1] / "Essentials" / "Night_Watch_Night_0.json"


@pytest.fixture(autouse=True)
def reset_state() -> None:
    app.state.session_manager = SessionManager()
    clear_compiler_cache()


def _client() -> httpx.AsyncClient:
    return httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app),
        base_url="http://testserver",
    )


def _assert_delivery_match(resp: httpx.Response, expected: dict[str, Any]) -> None:
    assert resp.status_code == expected["status"]
    actual = resp.json()
    exp_body = expected["body"]

    assert actual["decision"] == exp_body["decision"]
    assert actual["reason_codes"] == exp_body["reason_codes"]
    assert actual["matched_rules"] == exp_body["matched_rules"]
    assert actual["actions"] == exp_body["actions"]

    if "balance_after" in exp_body:
        assert actual["balance_after"] == exp_body["balance_after"]
    if "facts" in exp_body:
        assert actual["facts"] == exp_body["facts"]
    if "explanation" in exp_body:
        assert isinstance(actual.get("explanation"), str)
        assert len(actual["explanation"]) > 0


@pytest.mark.skipif(not NIGHT0_PATH.exists(), reason="Night 0 fixture not in repo")
@pytest.mark.asyncio
async def test_night_0_exact_match_replay(monkeypatch: pytest.MonkeyPatch) -> None:
    # Night 0 must compile deterministically via Layer 1 without LLM fallback
    monkeypatch.setattr(settings, "groq_api_key", "")
    monkeypatch.setattr(settings, "gemini_api_key", "")

    night0 = json.loads(NIGHT0_PATH.read_text(encoding="utf-8"))
    by_seq = {d["event"]["seq"]: d for d in night0["deliveries"]}

    async with _client() as client:
        # seq 1: SESSION_START (R-1)
        r1 = await client.post("/decide", json=by_seq[1]["event"])
        _assert_delivery_match(r1, by_seq[1])

        # seq 2: LOGIN (failed at 22:40)
        r2 = await client.post("/decide", json=by_seq[2]["event"])
        _assert_delivery_match(r2, by_seq[2])

        # seq 4 (SIM_SWAP, 23:05) sent concurrently BEFORE seq 3 (failed LOGIN, 23:03)
        completion_order: list[int] = []

        async def send_seq4() -> httpx.Response:
            resp = await client.post("/decide", json=by_seq[4]["event"])
            completion_order.append(4)
            return resp

        async def send_seq3_staggered() -> httpx.Response:
            await asyncio.sleep(0.03)
            resp = await client.post("/decide", json=by_seq[3]["event"])
            completion_order.append(3)
            return resp

        r4, r3 = await asyncio.gather(send_seq4(), send_seq3_staggered())
        _assert_delivery_match(r3, by_seq[3])
        _assert_delivery_match(r4, by_seq[4])
        assert completion_order == [3, 4]

        session = app.state.session_manager.get_session(night0["deliveries"][0]["event"]["session_id"])
        assert session is not None
        assert [e["seq"] for e in session.events] == [1, 2, 3, 4]

        # seq 5: RULES_UPDATE (R-2 with R-ATO-02 and R-ATO-03)
        r5 = await client.post("/decide", json=by_seq[5]["event"])
        _assert_delivery_match(r5, by_seq[5])

        # seq 6: 15000 NPSB TRANSFER to new payee -> exact HOLD match
        r6 = await client.post("/decide", json=by_seq[6]["event"])
        _assert_delivery_match(r6, by_seq[6])
        b6 = r6.json()
        assert b6["decision"] == "HOLD"
        assert b6["reason_codes"] == ["ACCOUNT_TAKEOVER"]
        assert b6["matched_rules"] == ["R-ATO-03"]
        assert b6["actions"] == []
        assert b6["balance_after"] == 65000
        assert b6["facts"] == {
            "f.mins_since_sim_swap": 15,
            "counterparty.is_new": True,
            "f.out_count_10m": 0,
            "f.failed_logins_45m": 2,
        }

        # seq 7: SESSION_END
        r7 = await client.post("/decide", json=by_seq[7]["event"])
        _assert_delivery_match(r7, by_seq[7])

        # Duplicate replay of seq 6 must return identical cached response without re-debiting
        r6_dup = await client.post("/decide", json=by_seq[6]["event"])
        assert r6_dup.status_code == 200
        assert r6_dup.json() == b6
        assert session.accounts["A-113"].balance == 65000
