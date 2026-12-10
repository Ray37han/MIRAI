import time
from typing import Any

from app.services.compiler import CompiledRule, CompiledRuleset
from app.services.features import (
    FEATURE_SPECS,
    collect_required_facts,
    extract_facts,
)
from app.services.state import AccountState, SessionState


def _make_session() -> SessionState:
    return SessionState(
        session_id="S-FEAT",
        accounts={
            "A-1": AccountState(account_id="A-1", customer_id="C-1", balance=100000),
            "A-2": AccountState(account_id="A-2", customer_id="C-2", balance=100000),
        },
    )


def _customer(cid: str = "C-1", home_geo: str = "Dhaka", avg: int = 30000) -> dict[str, Any]:
    return {
        "id": cid,
        "segment": "SALARIED",
        "age_band": "26-35",
        "account_age_days": 500,
        "last_active_days": 2,
        "avg_monthly_out": avg,
        "home_geo": home_geo,
    }


def _transfer(
    seq: int,
    ts: str,
    account_id: str = "A-1",
    cid: str = "C-1",
    amount: int = 1000,
    cp_account_id: str = "X-1",
    first_seen: str | None = None,
    geo: str = "Dhaka",
) -> dict[str, Any]:
    return {
        "session_id": "S-FEAT",
        "seq": seq,
        "type": "TRANSFER",
        "ts": ts,
        "received_at": ts,
        "customer": _customer(cid=cid),
        "account_id": account_id,
        "amount": amount,
        "rail": "NPSB",
        "device_id": "D-1",
        "geo": geo,
        "counterparty": {
            "account_id": cp_account_id,
            "bank": "Test Bank",
            "name": "Payee",
            "first_seen": first_seen,
        },
    }


def test_closed_interval_window_boundaries() -> None:
    session = _make_session()
    # Current event t = 22:30:00 -> 10m window is [22:20:00, 22:30:00]
    # t - W - 1s = 22:19:59 (excluded), t - W = 22:20:00 (included)
    session.record_event(_transfer(1, "2026-12-10T22:19:59+06:00", amount=500))
    session.record_event(_transfer(2, "2026-12-10T22:20:00+06:00", amount=700))

    current = _transfer(3, "2026-12-10T22:30:00+06:00", amount=900)
    facts = extract_facts(session, current, {"f.out_count_10m", "f.out_sum_15m"})

    assert facts["f.out_count_10m"] == 1
    # 15m window [22:15:00, 22:30:00] includes both past events (500 + 700), excludes current
    assert facts["f.out_sum_15m"] == 1200


def test_include_current_event_true_vs_false() -> None:
    session = _make_session()
    # One prior transfer from A-1 to X-1 at 22:00:00 (amount 1000)
    session.record_event(
        _transfer(1, "2026-12-10T22:00:00+06:00", account_id="A-1", cid="C-1", amount=1000, cp_account_id="X-1")
    )

    # Current transfer from A-2 to X-1 at 22:10:00 (amount 2000)
    current = _transfer(
        2, "2026-12-10T22:10:00+06:00", account_id="A-2", cid="C-2", amount=2000, cp_account_id="X-1"
    )
    facts = extract_facts(
        session,
        current,
        {"f.senders_15m", "f.payers_60m", "f.out_sum_30m_inc", "f.out_sum_30m"},
    )

    # f.senders_15m has include_current_event=True -> A-1 + A-2 = 2
    assert facts["f.senders_15m"] == 2
    # f.payers_60m has include_current_event=False -> only A-1 = 1
    assert facts["f.payers_60m"] == 1
    # A-2 has no prior outgoing, current amount=2000:
    assert facts["f.out_sum_30m_inc"] == 2000
    assert facts["f.out_sum_30m"] == 0


def test_mins_since_floor_rounding_and_missing_prior() -> None:
    session = _make_session()
    sim_swap = {
        "session_id": "S-FEAT",
        "seq": 1,
        "type": "SIM_SWAP",
        "ts": "2026-12-10T22:00:01+06:00",
        "received_at": "2026-12-10T22:00:01+06:00",
        "customer": _customer(),
    }
    session.record_event(sim_swap)

    # 15m 59s later -> floor(959 / 60) == 15
    current = _transfer(2, "2026-12-10T22:16:00+06:00")
    facts = extract_facts(
        session,
        current,
        {"f.mins_since_sim_swap", "f.mins_since_reset", "counterparty.mins_since_beneficiary_add"},
    )

    assert facts["f.mins_since_sim_swap"] == 15
    assert facts["f.mins_since_reset"] is None
    assert facts["counterparty.mins_since_beneficiary_add"] is None


def test_txn_hour_in_asia_dhaka_and_builtins() -> None:
    session = _make_session()
    ben_add = {
        "session_id": "S-FEAT",
        "seq": 1,
        "type": "BENEFICIARY_ADD",
        "ts": "2026-12-10T16:10:00Z",  # 22:10+06:00
        "received_at": "2026-12-10T16:10:00Z",
        "customer": _customer(),
        "beneficiary": {"account_id": "X-1", "bank": "Bank", "name": "Payee"},
    }
    session.record_event(ben_add)

    # 17:45:00Z == 23:45:00+06:00 in Asia/Dhaka (hour 23, date 2026-12-10)
    current = _transfer(
        2,
        "2026-12-10T17:45:00Z",
        amount=15000,
        first_seen="2026-12-01",
        geo="Rajshahi",
    )
    facts = extract_facts(
        session,
        current,
        {
            "account.balance",
            "txn.hour",
            "txn.geo_is_home",
            "txn.amount_pct_of_monthly_avg",
            "counterparty.is_new",
            "counterparty.first_seen_days",
            "counterparty.confirmed_fraud",
            "counterparty.mins_since_beneficiary_add",
        },
    )

    assert facts["account.balance"] == 100000
    assert facts["txn.hour"] == 23
    assert facts["txn.geo_is_home"] is False
    assert facts["txn.amount_pct_of_monthly_avg"] == 50  # floor(15000*100/30000)
    assert facts["counterparty.is_new"] is False
    assert facts["counterparty.first_seen_days"] == 9
    assert facts["counterparty.confirmed_fraud"] is False
    assert facts["counterparty.mins_since_beneficiary_add"] == 95


def test_collect_required_facts_excludes_event_fields_and_disabled_rules() -> None:
    ruleset = CompiledRuleset(
        version="R-1",
        default_decision="APPROVE",
        default_reason="NONE",
        rules=[
            CompiledRule(
                id="R-EN",
                priority=10,
                enabled=True,
                when={
                    "all": [
                        {"fact": "event.amount", "op": "gte", "value": 5000},
                        {"fact": "f.mins_since_sim_swap", "op": "lte", "value": 60},
                        {
                            "any": [
                                {"fact": "counterparty.is_new", "op": "eq", "value": True},
                                {"not": {"fact": "txn.geo_is_home", "op": "eq", "value": True}},
                            ]
                        },
                    ]
                },
                decision="HOLD",
                reason="ACCOUNT_TAKEOVER",
                stop=True,
            ),
            CompiledRule(
                id="R-DIS",
                priority=20,
                enabled=False,
                when={"fact": "f.out_count_10m", "op": "gte", "value": 2},
                decision="DECLINE",
                reason="MULE_ACTIVITY",
                stop=True,
            ),
        ],
    )

    required = collect_required_facts(ruleset)
    assert required == {"f.mins_since_sim_swap", "counterparty.is_new", "txn.geo_is_home"}


def test_feature_registry_size_and_burst_performance() -> None:
    assert len(FEATURE_SPECS) == 49
    session = _make_session()
    for seq in range(1, 200):
        mm = seq % 60
        hh = 20 + (seq // 60)
        session.record_event(_transfer(seq, f"2026-12-10T{hh:02d}:{mm:02d}:00+06:00", amount=100))

    all_features = set(FEATURE_SPECS.keys())
    current = _transfer(200, "2026-12-10T23:25:00+06:00", amount=500)
    t0 = time.perf_counter()
    for _ in range(30):
        extract_facts(session, current, all_features)
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    assert elapsed_ms < 100.0
