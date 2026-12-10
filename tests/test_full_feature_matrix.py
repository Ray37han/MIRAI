from datetime import datetime, timedelta
from typing import Any
from zoneinfo import ZoneInfo

from app.services.compiler import _VALID_BUILTIN_FACTS, _VALID_FEATURES
from app.services.features import BUILTIN_FACTS, FEATURE_SPECS, extract_facts
from app.services.state import AccountState, SessionState

DHAKA_TZ = ZoneInfo("Asia/Dhaka")
BASE_TS = datetime(2026, 12, 10, 23, 0, 0, tzinfo=DHAKA_TZ)


def _ts(offset_mins: int = 0, offset_secs: int = 0) -> str:
    return (BASE_TS + timedelta(minutes=offset_mins, seconds=offset_secs)).isoformat()


def _cust(cid: str = "C-1", home_geo: str = "Dhaka", avg: int = 10000) -> dict[str, Any]:
    return {
        "id": cid,
        "segment": "SALARIED",
        "age_band": "26-35",
        "account_age_days": 500,
        "last_active_days": 1,
        "avg_monthly_out": avg,
        "home_geo": home_geo,
    }


def _session() -> SessionState:
    return SessionState(
        session_id="S-MAT",
        accounts={
            "A-1": AccountState(account_id="A-1", customer_id="C-1", balance=100000),
            "A-2": AccountState(account_id="A-2", customer_id="C-2", balance=100000),
        },
    )


def _transfer(
    seq: int,
    ts_str: str,
    account_id: str = "A-1",
    cid: str = "C-1",
    amount: int = 1000,
    device_id: str = "D-1",
    geo: str = "Dhaka",
    cp_id: str = "X-1",
    first_seen: str | None = None,
    memo: str | None = None,
    avg: int = 10000,
) -> dict[str, Any]:
    ev: dict[str, Any] = {
        "session_id": "S-MAT",
        "seq": seq,
        "type": "TRANSFER",
        "ts": ts_str,
        "received_at": ts_str,
        "customer": _cust(cid=cid, avg=avg),
        "account_id": account_id,
        "amount": amount,
        "rail": "NPSB",
        "device_id": device_id,
        "geo": geo,
        "counterparty": {
            "account_id": cp_id,
            "bank": "Bank",
            "name": "Payee",
            "first_seen": first_seen,
        },
    }
    if memo is not None:
        ev["memo"] = memo
    return ev


def _cashout(
    seq: int,
    ts_str: str,
    account_id: str = "A-1",
    cid: str = "C-1",
    amount: int = 2000,
    agent_id: Any = "AG-1",
    geo: str = "Dhaka",
    memo: str | None = None,
) -> dict[str, Any]:
    ev: dict[str, Any] = {
        "session_id": "S-MAT",
        "seq": seq,
        "type": "MFS_CASHOUT",
        "ts": ts_str,
        "received_at": ts_str,
        "customer": _cust(cid=cid),
        "account_id": account_id,
        "amount": amount,
        "agent_id": agent_id,
        "geo": geo,
    }
    if memo is not None:
        ev["memo"] = memo
    return ev


def _card(
    seq: int,
    ts_str: str,
    account_id: str = "A-1",
    cid: str = "C-1",
    card_id: str = "CARD-1",
    amount: int = 500,
) -> dict[str, Any]:
    return {
        "session_id": "S-MAT",
        "seq": seq,
        "type": "CARD_TXN",
        "ts": ts_str,
        "received_at": ts_str,
        "customer": _cust(cid=cid),
        "account_id": account_id,
        "amount": amount,
        "card_id": card_id,
        "merchant": {"id": "M-1", "category": "GROCERY", "country": "BD"},
        "entry_mode": "POS",
    }


def _bill(
    seq: int,
    ts_str: str,
    account_id: str = "A-1",
    cid: str = "C-1",
    amount: int = 300,
) -> dict[str, Any]:
    return {
        "session_id": "S-MAT",
        "seq": seq,
        "type": "BILL_PAY",
        "ts": ts_str,
        "received_at": ts_str,
        "customer": _cust(cid=cid),
        "account_id": account_id,
        "amount": amount,
        "biller_category": "ELECTRICITY",
    }


def _login(
    seq: int,
    ts_str: str,
    cid: str = "C-1",
    device_id: str = "D-1",
    success: bool = False,
) -> dict[str, Any]:
    return {
        "session_id": "S-MAT",
        "seq": seq,
        "type": "LOGIN",
        "ts": ts_str,
        "received_at": ts_str,
        "customer": _cust(cid=cid),
        "device_id": device_id,
        "geo": "Dhaka",
        "success": success,
    }


def test_keyword_table_registry_completeness() -> None:
    assert len(BUILTIN_FACTS) == 8
    assert len(FEATURE_SPECS) == 49
    assert _VALID_BUILTIN_FACTS == BUILTIN_FACTS
    assert _VALID_FEATURES == set(FEATURE_SPECS.keys())


def test_all_8_builtin_facts_and_edge_cases() -> None:
    session = _session()
    session.confirmed_fraud_payees.add("X-FRAUD")
    session.record_event({
        "session_id": "S-MAT",
        "seq": 1,
        "type": "BENEFICIARY_ADD",
        "ts": _ts(-12, -20),  # 12m 20s before t=0 -> floor = 12 mins
        "received_at": _ts(-12, -20),
        "customer": _cust("C-1"),
        "beneficiary": {"account_id": "X-FRAUD", "bank": "B", "name": "Bad"},
    })

    # Transfer at t=0 (23:00 Dhaka), avg_monthly_out=0 -> max(1, 0)=1, first_seen=2026-12-07 (3 days)
    cur = _transfer(
        2,
        _ts(0),
        account_id="A-1",
        cid="C-1",
        amount=5555,
        geo="Rajshahi",
        cp_id="X-FRAUD",
        first_seen="2026-12-07",
        avg=0,
    )
    facts = extract_facts(session, cur, set(BUILTIN_FACTS) | {"unknown.risk_score"})
    assert facts["account.balance"] == 100000
    assert facts["txn.hour"] == 23
    assert facts["txn.geo_is_home"] is False
    assert facts["txn.amount_pct_of_monthly_avg"] == 555500
    assert facts["counterparty.is_new"] is False
    assert facts["counterparty.first_seen_days"] == 3
    assert facts["counterparty.confirmed_fraud"] is True
    assert facts["counterparty.mins_since_beneficiary_add"] == 12
    assert facts["unknown.risk_score"] is None

    # Large >53-bit integer precision for txn.amount_pct_of_monthly_avg
    big = _transfer(3, _ts(0), amount=(2**54) + 1, avg=200)
    assert extract_facts(session, big, {"txn.amount_pct_of_monthly_avg"})[
        "txn.amount_pct_of_monthly_avg"
    ] == (((2**54) + 1) * 100) // 200

    # CARD_TXN: no geo -> txn.geo_is_home is None; counterparty.* all None
    card_ev = _card(4, _ts(0))
    card_facts = extract_facts(session, card_ev, set(BUILTIN_FACTS))
    assert card_facts["txn.geo_is_home"] is None
    assert card_facts["counterparty.is_new"] is None
    assert card_facts["counterparty.first_seen_days"] is None
    assert card_facts["counterparty.confirmed_fraud"] is None
    assert card_facts["counterparty.mins_since_beneficiary_add"] is None


def test_all_card_bill_cashout_and_agent_features() -> None:
    session = _session()

    # Empty defaults first on CARD_TXN, BILL_PAY, MFS_CASHOUT
    empty_card = extract_facts(
        session,
        _card(1, _ts(0), amount=250),
        {
            "f.card_cnt_5m",
            "f.card_count_10m",
            "f.small_card_10m",
            "f.card_txn_15m",
            "f.card_30m",
            "f.card_max_30m",
            "f.card_max_120m",
        },
    )
    assert empty_card == {
        "f.card_cnt_5m": 0,
        "f.card_count_10m": 0,
        "f.small_card_10m": 0,
        "f.card_txn_15m": 0,
        "f.card_30m": 0,
        "f.card_max_30m": None,
        "f.card_max_120m": 250,  # include_current_event=True
    }

    # Record card history at -120m (boundary), -30m, -15m, -10m (amt 100), -5m (amt 101)
    session.record_event(_card(1, _ts(-120), amount=900))
    session.record_event(_card(2, _ts(-31), amount=999))  # outside 30m
    session.record_event(_card(3, _ts(-30), amount=400))  # inside 30m
    session.record_event(_card(4, _ts(-15), amount=300))  # inside 15m
    session.record_event(_card(5, _ts(-10), amount=100))  # inside 10m & <= 100
    session.record_event(_card(6, _ts(-5), amount=101))   # inside 5m & > 100

    card_facts = extract_facts(
        session,
        _card(7, _ts(0), amount=850),
        {
            "f.card_cnt_5m",
            "f.card_count_10m",
            "f.small_card_10m",
            "f.card_txn_15m",
            "f.card_30m",
            "f.card_max_30m",
            "f.card_max_120m",
        },
    )
    assert card_facts == {
        "f.card_cnt_5m": 1,
        "f.card_count_10m": 2,
        "f.small_card_10m": 1,
        "f.card_txn_15m": 3,
        "f.card_30m": 4,
        "f.card_max_30m": 400,
        "f.card_max_120m": 999,
    }

    # Record bills & MFS cashouts in chronological ts order (spec §7.2)
    session.record_event(_cashout(8, _ts(-90), amount=500, agent_id="AG-1"))
    session.record_event(_cashout(9, _ts(-45), amount=12000, agent_id=1))     # (int, 1) != (str, "1")
    session.record_event(_bill(10, _ts(-21)))   # outside 20m
    session.record_event(_bill(11, _ts(-20)))   # inclusive boundary
    session.record_event(_cashout(12, _ts(-10), amount=700, agent_id="1"))

    cur_cash = _cashout(13, _ts(0), amount=300, agent_id="AG-2")
    cash_facts = extract_facts(
        session,
        cur_cash,
        {"f.bills_20m", "f.agents_90m", "f.cash_count_60m", "f.cashouts_10m", "f.cash_max_45m"},
    )
    assert cash_facts == {
        "f.bills_20m": 1,
        "f.agents_90m": 4,       # AG-1, 1 (int), "1" (str), AG-2 (current)
        "f.cash_count_60m": 2,
        "f.cashouts_10m": 1,
        "f.cash_max_45m": 12000,
    }


def test_all_login_device_last_and_mins_since_features() -> None:
    session = _session()

    # Verify missing -> None / 0 before any history
    tx_empty = _transfer(1, _ts(0))
    assert extract_facts(
        session,
        tx_empty,
        {
            "f.last_memo",
            "f.last_out_memo",
            "f.last_reset_method",
            "f.new_device",
            "f.mins_since_device_change",
            "f.mins_since_fail",
            "f.mins_since_login",
            "f.mins_since_out",
            "f.mins_since_reset",
            "f.mins_since_sim_swap",
            "f.dev_fail_30m",
            "f.dev_people_60m",
            "f.devices_60m",
            "f.failed_25m",
            "f.failed_logins_20m",
            "f.failed_logins_30m",
            "f.failed_logins_45m",
            "f.failed_logins_60m",
        },
    ) == {
        "f.last_memo": None,
        "f.last_out_memo": None,
        "f.last_reset_method": None,
        "f.new_device": None,
        "f.mins_since_device_change": None,
        "f.mins_since_fail": None,
        "f.mins_since_login": None,
        "f.mins_since_out": None,
        "f.mins_since_reset": None,
        "f.mins_since_sim_swap": None,
        "f.dev_fail_30m": 0,
        "f.dev_people_60m": 0,
        "f.devices_60m": 0,
        "f.failed_25m": 0,
        "f.failed_logins_20m": 0,
        "f.failed_logins_30m": 0,
        "f.failed_logins_45m": 0,
        "f.failed_logins_60m": 0,
    }

    # Build history
    session.record_event(_login(1, _ts(-60), cid="C-1", device_id="D-1", success=False))
    session.record_event(_login(2, _ts(-45), cid="C-1", device_id="D-2", success=False))
    session.record_event(_login(3, _ts(-30), cid="C-1", device_id="D-1", success=False))
    session.record_event(_login(4, _ts(-25), cid="C-1", device_id="D-3", success=False))
    session.record_event(_login(5, _ts(-20), cid="C-1", device_id="D-1", success=False))
    session.record_event(_login(6, _ts(-10), cid="C-2", device_id="D-1", success=True))   # other customer on D-1
    session.record_event(_login(7, _ts(-7, -45), cid="C-1", device_id="D-1", success=True))  # 7m 45s -> floor 7

    session.record_event({
        "session_id": "S-MAT",
        "seq": 8,
        "type": "SIM_SWAP",
        "ts": _ts(-14, -59),
        "received_at": _ts(-14, -59),
        "customer": _cust("C-1"),
    })
    session.record_event({
        "session_id": "S-MAT",
        "seq": 9,
        "type": "DEVICE_CHANGE",
        "ts": _ts(-11, -10),
        "received_at": _ts(-11, -10),
        "customer": _cust("C-1"),
        "old_device_id": "D-OLD",
        "new_device_id": "D-NEW",
    })
    session.record_event({
        "session_id": "S-MAT",
        "seq": 10,
        "type": "PASSWORD_RESET",
        "ts": _ts(-9, -30),
        "received_at": _ts(-9, -30),
        "customer": _cust("C-1"),
        "device_id": "D-1",
        "method": "CALL_CENTER",
    })
    # Earlier transfer WITH memo, then latest transfer WITHOUT memo -> f.last_memo must be None!
    session.record_event(_transfer(11, _ts(-8), memo="older memo", amount=1000))
    session.record_event(_transfer(12, _ts(-5, -30), memo=None, amount=2000))
    # Latest MFS cashout WITH memo -> f.last_out_memo picks cashout memo!
    session.record_event(_cashout(13, _ts(-3, -10), amount=500, memo="cashout note"))

    cur = _transfer(14, _ts(0), device_id="D-1", amount=1000)
    res = extract_facts(
        session,
        cur,
        {
            "f.last_memo",
            "f.last_out_memo",
            "f.last_reset_method",
            "f.new_device",
            "f.mins_since_device_change",
            "f.mins_since_fail",
            "f.mins_since_login",
            "f.mins_since_out",
            "f.mins_since_reset",
            "f.mins_since_sim_swap",
            "f.dev_fail_30m",
            "f.dev_people_60m",
            "f.devices_60m",
            "f.failed_25m",
            "f.failed_logins_20m",
            "f.failed_logins_30m",
            "f.failed_logins_45m",
            "f.failed_logins_60m",
        },
    )
    assert res == {
        "f.last_memo": None,
        "f.last_out_memo": "cashout note",
        "f.last_reset_method": "CALL_CENTER",
        "f.new_device": "D-NEW",
        "f.mins_since_device_change": 11,
        "f.mins_since_fail": 20,
        "f.mins_since_login": 7,
        "f.mins_since_out": 3,
        "f.mins_since_reset": 9,
        "f.mins_since_sim_swap": 14,
        "f.dev_fail_30m": 2,    # seq 3 (-30m) and seq 5 (-20m) on D-1
        "f.dev_people_60m": 2,  # C-1 and C-2 on D-1
        "f.devices_60m": 3,     # D-1, D-2, D-3 for C-1
        "f.failed_25m": 2,      # -25m and -20m
        "f.failed_logins_20m": 1,
        "f.failed_logins_30m": 3,
        "f.failed_logins_45m": 4,
        "f.failed_logins_60m": 5,
    }


def test_all_outgoing_sum_count_max_device_and_payee_features() -> None:
    session = _session()

    # Record outgoing & payee history
    session.record_event(_transfer(1, _ts(-90), account_id="A-1", cid="C-1", amount=1000, device_id="D-1", cp_id="X-1", first_seen=None))
    session.record_event(_transfer(2, _ts(-60), account_id="A-2", cid="C-2", amount=12000, device_id="D-1", cp_id="X-1", first_seen="2026-12-01"))
    session.record_event(_cashout(3, _ts(-30), account_id="A-1", cid="C-1", amount=10000, agent_id="AG-1"))
    session.record_event(_transfer(4, _ts(-25), account_id="A-1", cid="C-1", amount=2000, device_id="D-1", cp_id="X-2", first_seen="2026-12-01"))
    session.record_event(_card(5, _ts(-20), account_id="A-1", cid="C-1", amount=500))
    session.record_event(_bill(6, _ts(-15), account_id="A-1", cid="C-1", amount=400))
    session.record_event(_transfer(7, _ts(-10), account_id="A-1", cid="C-1", amount=3000, device_id="D-2", cp_id="X-1", first_seen=None))
    session.record_event(_login(8, _ts(-5), cid="C-1", device_id="D-1", success=True))

    cur = _transfer(9, _ts(0), account_id="A-1", cid="C-1", amount=700, device_id="D-1", cp_id="X-1", first_seen=None)
    # Also test A-3 (new sender to X-1) in payee distinct counts
    cur_new_sender = _transfer(9, _ts(0), account_id="A-3", cid="C-3", amount=700, device_id="D-1", cp_id="X-1", first_seen=None)

    feats = extract_facts(
        session,
        cur,
        {
            "f.cust_amt_60m",
            "f.dev_big_60m",
            "f.out_cnt_60m",
            "f.out_count_10m",
            "f.out_count_15m",
            "f.out_count_20m",
            "f.out_count_25m",
            "f.out_count_30m",
            "f.out_new_sum_90m",
            "f.out_sum_15m",
            "f.out_sum_30m",
            "f.out_sum_30m_inc",
            "f.out_sum_60m",
            "f.out_sum_90m",
            "f.tr_max_60m",
            "f.payers_60m",
            "f.cp_senders_30m",
            "f.senders_15m",
            "f.senders_to_cp_60m",
        },
    )
    assert feats == {
        "f.cust_amt_60m": 5000,     # C-1 TRANSFERs (2000 + 3000); LOGIN skipped (no amount); cashout not in {TRANSFER, LOGIN}
        "f.dev_big_60m": 1,         # seq 2 (TRANSFER 12000 on D-1); cashout had no device_id
        "f.out_cnt_60m": 5,         # seq 3, 4, 5, 6, 7 for A-1
        "f.out_count_10m": 1,       # seq 7
        "f.out_count_15m": 2,       # seq 6, 7
        "f.out_count_20m": 3,       # seq 5, 6, 7
        "f.out_count_25m": 4,       # seq 4, 5, 6, 7
        "f.out_count_30m": 5,       # seq 3, 4, 5, 6, 7
        "f.out_new_sum_90m": 4000,  # seq 1 (1000) + seq 7 (3000)
        "f.out_sum_15m": 3400,      # seq 6 (400) + seq 7 (3000)
        "f.out_sum_30m": 15900,     # seq 3..7 (10000+2000+500+400+3000)
        "f.out_sum_30m_inc": 16600, # + cur (700)
        "f.out_sum_60m": 15900,
        "f.out_sum_90m": 16900,     # + seq 1 (1000)
        "f.tr_max_60m": 3000,       # max A-1 TRANSFER in 60m (seq 7)
        "f.payers_60m": 2,          # A-2 (-60m), A-1 (-10m)
        "f.cp_senders_30m": 1,      # A-1 (-10m) + A-1 (cur) = 1
        "f.senders_15m": 1,         # A-1 (-10m) + A-1 (cur) = 1
        "f.senders_to_cp_60m": 2,   # A-2, A-1
    }

    # Verify include_current_event=True counts A-3 while f.payers_60m does not
    payee_new_sender = extract_facts(
        session,
        cur_new_sender,
        {"f.payers_60m", "f.cp_senders_30m", "f.senders_15m", "f.senders_to_cp_60m"},
    )
    assert payee_new_sender == {
        "f.payers_60m": 2,
        "f.cp_senders_30m": 2,      # A-1 (-10m) + A-3 (cur)
        "f.senders_15m": 2,         # A-1 (-10m) + A-3 (cur)
        "f.senders_to_cp_60m": 3,   # A-2, A-1, A-3 (cur)
    }

    # Missing group key (CARD_TXN has no counterparty) -> payee features return None (missing), not 0
    assert extract_facts(
        session,
        _card(10, _ts(0), card_id="CARD-UNUSED"),
        {"f.senders_15m", "f.card_30m"},
    ) == {
        "f.senders_15m": None,
        "f.card_30m": 0,
    }
