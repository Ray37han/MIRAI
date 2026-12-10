from collections.abc import Callable
from dataclasses import dataclass
from datetime import date, datetime, timedelta
import math
from typing import Any, Literal
from zoneinfo import ZoneInfo

from app.schemas.constants import EventType, MONEY_OUT_TYPES
from app.services.compiler import CompiledRule, CompiledRuleset
from app.services.state import SessionState

DHAKA_TZ = ZoneInfo("Asia/Dhaka")

_OUTGOING_TYPES: frozenset[str] = frozenset({
    EventType.TRANSFER.value,
    EventType.MFS_CASHOUT.value,
    EventType.CARD_TXN.value,
    EventType.BILL_PAY.value,
})

BUILTIN_FACTS: frozenset[str] = frozenset({
    "account.balance",
    "txn.hour",
    "txn.geo_is_home",
    "txn.amount_pct_of_monthly_avg",
    "counterparty.is_new",
    "counterparty.first_seen_days",
    "counterparty.confirmed_fraud",
    "counterparty.mins_since_beneficiary_add",
})


def _is_strict_number(val: Any) -> bool:
    return isinstance(val, (int, float)) and not isinstance(val, bool)


def _is_login_fail(e: dict[str, Any]) -> bool:
    return e.get("success") is False


def _is_login_ok(e: dict[str, Any]) -> bool:
    return e.get("success") is True


def _is_big_amount(e: dict[str, Any]) -> bool:
    amt = e.get("amount")
    return _is_strict_number(amt) and amt >= 10000


def _is_small_card_amount(e: dict[str, Any]) -> bool:
    amt = e.get("amount")
    return _is_strict_number(amt) and amt <= 100


def _is_new_payee_transfer(e: dict[str, Any]) -> bool:
    cp = e.get("counterparty")
    return isinstance(cp, dict) and cp.get("first_seen") is None


@dataclass(frozen=True)
class FeatureSpec:
    """Declarative specification for one f.* feature from the Keyword Table."""

    agg: Literal["count", "distinct_count", "sum", "max", "mins_since", "last_field"]
    event_types: frozenset[str]
    key_kind: Literal["account_id", "customer_id", "card_id", "device_id", "payee_id"]
    window_mins: int | None
    include_current_event: bool
    target_field: str | None = None
    event_filter: Callable[[dict[str, Any]], bool] | None = None
    empty_value: Any = 0


def _build_feature_specs() -> dict[str, FeatureSpec]:
    specs: dict[str, FeatureSpec] = {
        "f.agents_90m": FeatureSpec(
            agg="distinct_count",
            event_types=frozenset({EventType.MFS_CASHOUT.value}),
            key_kind="account_id",
            window_mins=90,
            include_current_event=True,
            target_field="agent_id",
            empty_value=0,
        ),
        "f.bills_20m": FeatureSpec(
            agg="count",
            event_types=frozenset({EventType.BILL_PAY.value}),
            key_kind="account_id",
            window_mins=20,
            include_current_event=False,
            empty_value=0,
        ),
        "f.card_30m": FeatureSpec(
            agg="count",
            event_types=frozenset({EventType.CARD_TXN.value}),
            key_kind="card_id",
            window_mins=30,
            include_current_event=False,
            empty_value=0,
        ),
        "f.card_cnt_5m": FeatureSpec(
            agg="count",
            event_types=frozenset({EventType.CARD_TXN.value}),
            key_kind="card_id",
            window_mins=5,
            include_current_event=False,
            empty_value=0,
        ),
        "f.card_count_10m": FeatureSpec(
            agg="count",
            event_types=frozenset({EventType.CARD_TXN.value}),
            key_kind="card_id",
            window_mins=10,
            include_current_event=False,
            empty_value=0,
        ),
        "f.card_max_120m": FeatureSpec(
            agg="max",
            event_types=frozenset({EventType.CARD_TXN.value}),
            key_kind="card_id",
            window_mins=120,
            include_current_event=True,
            target_field="amount",
            empty_value=None,
        ),
        "f.card_max_30m": FeatureSpec(
            agg="max",
            event_types=frozenset({EventType.CARD_TXN.value}),
            key_kind="card_id",
            window_mins=30,
            include_current_event=False,
            target_field="amount",
            empty_value=None,
        ),
        "f.card_txn_15m": FeatureSpec(
            agg="count",
            event_types=frozenset({EventType.CARD_TXN.value}),
            key_kind="card_id",
            window_mins=15,
            include_current_event=False,
            empty_value=0,
        ),
        "f.cash_count_60m": FeatureSpec(
            agg="count",
            event_types=frozenset({EventType.MFS_CASHOUT.value}),
            key_kind="customer_id",
            window_mins=60,
            include_current_event=False,
            empty_value=0,
        ),
        "f.cash_max_45m": FeatureSpec(
            agg="max",
            event_types=frozenset({EventType.MFS_CASHOUT.value}),
            key_kind="account_id",
            window_mins=45,
            include_current_event=False,
            target_field="amount",
            empty_value=None,
        ),
        "f.cashouts_10m": FeatureSpec(
            agg="count",
            event_types=frozenset({EventType.MFS_CASHOUT.value}),
            key_kind="account_id",
            window_mins=10,
            include_current_event=False,
            empty_value=0,
        ),
        "f.cp_senders_30m": FeatureSpec(
            agg="distinct_count",
            event_types=frozenset({EventType.TRANSFER.value}),
            key_kind="payee_id",
            window_mins=30,
            include_current_event=True,
            target_field="account_id",
            empty_value=0,
        ),
        "f.cust_amt_60m": FeatureSpec(
            agg="sum",
            event_types=frozenset({EventType.TRANSFER.value, EventType.LOGIN.value}),
            key_kind="customer_id",
            window_mins=60,
            include_current_event=False,
            target_field="amount",
            empty_value=0,
        ),
        "f.dev_big_60m": FeatureSpec(
            agg="count",
            event_types=frozenset({EventType.TRANSFER.value, EventType.MFS_CASHOUT.value}),
            key_kind="device_id",
            window_mins=60,
            include_current_event=False,
            event_filter=_is_big_amount,
            empty_value=0,
        ),
        "f.dev_fail_30m": FeatureSpec(
            agg="count",
            event_types=frozenset({EventType.LOGIN.value}),
            key_kind="device_id",
            window_mins=30,
            include_current_event=False,
            event_filter=_is_login_fail,
            empty_value=0,
        ),
        "f.dev_people_60m": FeatureSpec(
            agg="distinct_count",
            event_types=frozenset({EventType.LOGIN.value, EventType.TRANSFER.value}),
            key_kind="device_id",
            window_mins=60,
            include_current_event=False,
            target_field="customer.id",
            empty_value=0,
        ),
        "f.devices_60m": FeatureSpec(
            agg="distinct_count",
            event_types=frozenset({EventType.LOGIN.value}),
            key_kind="customer_id",
            window_mins=60,
            include_current_event=False,
            target_field="device_id",
            empty_value=0,
        ),
        "f.failed_25m": FeatureSpec(
            agg="count",
            event_types=frozenset({EventType.LOGIN.value}),
            key_kind="customer_id",
            window_mins=25,
            include_current_event=False,
            event_filter=_is_login_fail,
            empty_value=0,
        ),
        "f.last_memo": FeatureSpec(
            agg="last_field",
            event_types=frozenset({EventType.TRANSFER.value}),
            key_kind="account_id",
            window_mins=None,
            include_current_event=False,
            target_field="memo",
            empty_value=None,
        ),
        "f.last_out_memo": FeatureSpec(
            agg="last_field",
            event_types=frozenset({EventType.TRANSFER.value, EventType.MFS_CASHOUT.value}),
            key_kind="account_id",
            window_mins=None,
            include_current_event=False,
            target_field="memo",
            empty_value=None,
        ),
        "f.last_reset_method": FeatureSpec(
            agg="last_field",
            event_types=frozenset({EventType.PASSWORD_RESET.value}),
            key_kind="customer_id",
            window_mins=None,
            include_current_event=False,
            target_field="method",
            empty_value=None,
        ),
        "f.mins_since_device_change": FeatureSpec(
            agg="mins_since",
            event_types=frozenset({EventType.DEVICE_CHANGE.value}),
            key_kind="customer_id",
            window_mins=None,
            include_current_event=False,
            empty_value=None,
        ),
        "f.mins_since_fail": FeatureSpec(
            agg="mins_since",
            event_types=frozenset({EventType.LOGIN.value}),
            key_kind="customer_id",
            window_mins=None,
            include_current_event=False,
            event_filter=_is_login_fail,
            empty_value=None,
        ),
        "f.mins_since_login": FeatureSpec(
            agg="mins_since",
            event_types=frozenset({EventType.LOGIN.value}),
            key_kind="customer_id",
            window_mins=None,
            include_current_event=False,
            event_filter=_is_login_ok,
            empty_value=None,
        ),
        "f.mins_since_out": FeatureSpec(
            agg="mins_since",
            event_types=_OUTGOING_TYPES,
            key_kind="account_id",
            window_mins=None,
            include_current_event=False,
            empty_value=None,
        ),
        "f.mins_since_reset": FeatureSpec(
            agg="mins_since",
            event_types=frozenset({EventType.PASSWORD_RESET.value}),
            key_kind="customer_id",
            window_mins=None,
            include_current_event=False,
            empty_value=None,
        ),
        "f.mins_since_sim_swap": FeatureSpec(
            agg="mins_since",
            event_types=frozenset({EventType.SIM_SWAP.value}),
            key_kind="customer_id",
            window_mins=None,
            include_current_event=False,
            empty_value=None,
        ),
        "f.new_device": FeatureSpec(
            agg="last_field",
            event_types=frozenset({EventType.DEVICE_CHANGE.value}),
            key_kind="customer_id",
            window_mins=None,
            include_current_event=False,
            target_field="new_device_id",
            empty_value=None,
        ),
        "f.out_cnt_60m": FeatureSpec(
            agg="count",
            event_types=_OUTGOING_TYPES,
            key_kind="account_id",
            window_mins=60,
            include_current_event=False,
            empty_value=0,
        ),
        "f.out_new_sum_90m": FeatureSpec(
            agg="sum",
            event_types=frozenset({EventType.TRANSFER.value}),
            key_kind="account_id",
            window_mins=90,
            include_current_event=False,
            target_field="amount",
            event_filter=_is_new_payee_transfer,
            empty_value=0,
        ),
        "f.out_sum_30m_inc": FeatureSpec(
            agg="sum",
            event_types=_OUTGOING_TYPES,
            key_kind="account_id",
            window_mins=30,
            include_current_event=True,
            target_field="amount",
            empty_value=0,
        ),
        "f.payers_60m": FeatureSpec(
            agg="distinct_count",
            event_types=frozenset({EventType.TRANSFER.value}),
            key_kind="payee_id",
            window_mins=60,
            include_current_event=False,
            target_field="account_id",
            empty_value=0,
        ),
        "f.senders_15m": FeatureSpec(
            agg="distinct_count",
            event_types=frozenset({EventType.TRANSFER.value}),
            key_kind="payee_id",
            window_mins=15,
            include_current_event=True,
            target_field="account_id",
            empty_value=0,
        ),
        "f.senders_to_cp_60m": FeatureSpec(
            agg="distinct_count",
            event_types=frozenset({EventType.TRANSFER.value}),
            key_kind="payee_id",
            window_mins=60,
            include_current_event=True,
            target_field="account_id",
            empty_value=0,
        ),
        "f.small_card_10m": FeatureSpec(
            agg="count",
            event_types=frozenset({EventType.CARD_TXN.value}),
            key_kind="card_id",
            window_mins=10,
            include_current_event=False,
            event_filter=_is_small_card_amount,
            empty_value=0,
        ),
        "f.tr_max_60m": FeatureSpec(
            agg="max",
            event_types=frozenset({EventType.TRANSFER.value}),
            key_kind="account_id",
            window_mins=60,
            include_current_event=False,
            target_field="amount",
            empty_value=None,
        ),
    }

    for n in (20, 30, 45, 60):
        specs[f"f.failed_logins_{n}m"] = FeatureSpec(
            agg="count",
            event_types=frozenset({EventType.LOGIN.value}),
            key_kind="customer_id",
            window_mins=n,
            include_current_event=False,
            event_filter=_is_login_fail,
            empty_value=0,
        )

    for n in (10, 15, 20, 25, 30):
        specs[f"f.out_count_{n}m"] = FeatureSpec(
            agg="count",
            event_types=_OUTGOING_TYPES,
            key_kind="account_id",
            window_mins=n,
            include_current_event=False,
            empty_value=0,
        )

    for n in (15, 30, 60, 90):
        specs[f"f.out_sum_{n}m"] = FeatureSpec(
            agg="sum",
            event_types=_OUTGOING_TYPES,
            key_kind="account_id",
            window_mins=n,
            include_current_event=False,
            target_field="amount",
            empty_value=0,
        )

    return specs


FEATURE_SPECS: dict[str, FeatureSpec] = _build_feature_specs()


def _collect_from_condition(cond: dict[str, Any], out: set[str]) -> None:
    if "fact" in cond:
        fact_name = cond["fact"]
        if isinstance(fact_name, str) and not fact_name.startswith("event."):
            out.add(fact_name)
        return
    if "all" in cond:
        for child in cond["all"]:
            _collect_from_condition(child, out)
        return
    if "any" in cond:
        for child in cond["any"]:
            _collect_from_condition(child, out)
        return
    if "not" in cond:
        _collect_from_condition(cond["not"], out)


def collect_required_facts(ruleset: CompiledRuleset | list[CompiledRule] | None) -> set[str]:
    """Walk enabled rules' ASTs and collect all referenced non-event.* facts."""
    if ruleset is None:
        return set()
    rules = ruleset.rules if isinstance(ruleset, CompiledRuleset) else ruleset
    required: set[str] = set()
    for rule in rules:
        if rule.enabled:
            _collect_from_condition(rule.when, required)
    return required


def _get_dotted_field(event: dict[str, Any], path: str) -> Any:
    cur: Any = event
    for part in path.split("."):
        if not isinstance(cur, dict) or part not in cur:
            return None
        cur = cur[part]
    return cur


def _extract_group_key(payload: dict[str, Any], key_kind: str) -> str | None:
    if key_kind == "account_id":
        val = payload.get("account_id")
        return val if isinstance(val, str) else None
    if key_kind == "customer_id":
        cust = payload.get("customer")
        val = cust.get("id") if isinstance(cust, dict) else None
        return val if isinstance(val, str) else None
    if key_kind == "card_id":
        val = payload.get("card_id")
        return val if isinstance(val, str) else None
    if key_kind == "device_id":
        val = payload.get("device_id")
        return val if isinstance(val, str) else None
    if key_kind == "payee_id":
        cp = payload.get("counterparty")
        val = cp.get("account_id") if isinstance(cp, dict) else None
        return val if isinstance(val, str) else None
    return None


def _get_indexed_history(
    session: SessionState,
    key_kind: str,
    key_value: str,
) -> list[tuple[datetime, dict[str, Any]]]:
    if key_kind == "account_id":
        return session.events_by_account.get(key_value, [])
    if key_kind == "customer_id":
        return session.events_by_customer.get(key_value, [])
    if key_kind == "card_id":
        return session.events_by_card.get(key_value, [])
    if key_kind == "device_id":
        return session.events_by_device.get(key_value, [])
    if key_kind == "payee_id":
        return session.events_by_payee.get(key_value, [])
    return []


def _compute_feature(
    spec: FeatureSpec,
    session: SessionState,
    payload: dict[str, Any],
    ts_dt: datetime,
) -> Any:
    key_val = _extract_group_key(payload, spec.key_kind)
    if key_val is None:
        return None

    history = _get_indexed_history(session, spec.key_kind, key_val)

    def _matches(event: dict[str, Any]) -> bool:
        if event.get("type") not in spec.event_types:
            return False
        if spec.event_filter is not None and not spec.event_filter(event):
            return False
        return True

    if spec.agg == "mins_since":
        for past_ts, past_event in reversed(history):
            if _matches(past_event):
                return math.floor((ts_dt - past_ts).total_seconds() / 60)
        return None

    if spec.agg == "last_field":
        assert spec.target_field is not None
        for _, past_event in reversed(history):
            if _matches(past_event):
                return _get_dotted_field(past_event, spec.target_field)
        return None

    # Windowed aggregations over closed interval [ts_dt - W, ts_dt]
    t_start = ts_dt - timedelta(minutes=spec.window_mins) if spec.window_mins is not None else None
    candidates: list[dict[str, Any]] = []

    for past_ts, past_event in reversed(history):
        if t_start is not None and past_ts < t_start:
            break
        if past_ts <= ts_dt and _matches(past_event):
            candidates.append(past_event)

    if spec.include_current_event and _matches(payload):
        candidates.append(payload)

    if not candidates:
        return spec.empty_value

    if spec.agg == "count":
        return len(candidates)

    if spec.agg == "distinct_count":
        assert spec.target_field is not None
        distinct_vals: set[tuple[type, Any]] = set()
        for ev in candidates:
            val = _get_dotted_field(ev, spec.target_field)
            if val is not None:
                try:
                    distinct_vals.add((type(val), val))
                except TypeError:
                    distinct_vals.add((type(val), repr(val)))
        return len(distinct_vals)

    if spec.agg == "sum":
        assert spec.target_field is not None
        total: int | float = 0
        for ev in candidates:
            val = _get_dotted_field(ev, spec.target_field)
            if _is_strict_number(val):
                total += val
        return total

    if spec.agg == "max":
        assert spec.target_field is not None
        max_val: int | float | None = None
        for ev in candidates:
            val = _get_dotted_field(ev, spec.target_field)
            if _is_strict_number(val):
                if max_val is None or val > max_val:
                    max_val = val
        return max_val

    return spec.empty_value


def _compute_builtin(
    fact_name: str,
    session: SessionState,
    payload: dict[str, Any],
    ts_dt: datetime,
    dt_dhaka: datetime,
) -> Any:
    event_type = payload.get("type")
    is_money_out = event_type in MONEY_OUT_TYPES

    if fact_name == "account.balance":
        if not is_money_out:
            return None
        acct = session.accounts.get(payload["account_id"])
        return acct.balance if acct is not None else None

    if fact_name == "txn.hour":
        return dt_dhaka.hour if is_money_out else None

    if fact_name == "txn.geo_is_home":
        if not is_money_out:
            return None
        geo = payload.get("geo")
        if geo is None:
            return None
        return geo == payload["customer"]["home_geo"]

    if fact_name == "txn.amount_pct_of_monthly_avg":
        if not is_money_out:
            return None
        avg = max(1, payload["customer"]["avg_monthly_out"])
        return math.floor((payload["amount"] * 100) / avg)

    is_transfer = event_type == EventType.TRANSFER.value
    if not is_transfer:
        return None

    cp = payload.get("counterparty")
    if not isinstance(cp, dict):
        return None

    if fact_name == "counterparty.is_new":
        return cp.get("first_seen") is None

    if fact_name == "counterparty.first_seen_days":
        first_seen = cp.get("first_seen")
        if not isinstance(first_seen, str):
            return None
        return (dt_dhaka.date() - date.fromisoformat(first_seen)).days

    if fact_name == "counterparty.confirmed_fraud":
        return cp.get("account_id") in session.confirmed_fraud_payees

    if fact_name == "counterparty.mins_since_beneficiary_add":
        cust = payload.get("customer")
        cust_id = cust.get("id") if isinstance(cust, dict) else None
        payee_id = cp.get("account_id")
        if not isinstance(cust_id, str) or not isinstance(payee_id, str):
            return None
        last_add = session.last_beneficiary_add.get((cust_id, payee_id))
        if last_add is None:
            return None
        return math.floor((ts_dt - last_add).total_seconds() / 60)

    return None


def extract_facts(
    session: SessionState,
    payload: dict[str, Any],
    referenced_facts: set[str],
) -> dict[str, Any]:
    """Compute all non-event.* built-in and f.* facts referenced by enabled rules."""
    ts_dt = datetime.fromisoformat(payload["ts"])
    dt_dhaka = ts_dt.astimezone(DHAKA_TZ)

    facts: dict[str, Any] = {}
    for fact_name in sorted(referenced_facts):
        if fact_name in BUILTIN_FACTS:
            facts[fact_name] = _compute_builtin(fact_name, session, payload, ts_dt, dt_dhaka)
        elif fact_name in FEATURE_SPECS:
            facts[fact_name] = _compute_feature(
                FEATURE_SPECS[fact_name], session, payload, ts_dt
            )
        else:
            facts[fact_name] = None
    return facts
