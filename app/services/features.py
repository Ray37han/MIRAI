from datetime import datetime
from typing import Any
from zoneinfo import ZoneInfo

from app.schemas.constants import EventType, MONEY_OUT_TYPES
from app.services.state import SessionState

DHAKA_TZ = ZoneInfo("Asia/Dhaka")


def extract_facts(
    session: SessionState,
    payload: dict[str, Any],
    referenced_facts: set[str],
) -> dict[str, Any]:
    """Stub feature/fact extractor for non-event.* facts referenced by enabled rules."""
    event_type = EventType(payload["type"])
    is_money_out = event_type in MONEY_OUT_TYPES

    facts: dict[str, Any] = {}
    for fact_name in sorted(referenced_facts):
        if fact_name == "account.balance":
            if is_money_out:
                acct = session.accounts.get(payload["account_id"])
                facts[fact_name] = acct.balance if acct is not None else None
            else:
                facts[fact_name] = None
        elif fact_name == "txn.hour":
            if is_money_out:
                dt = datetime.fromisoformat(payload["ts"]).astimezone(DHAKA_TZ)
                facts[fact_name] = dt.hour
            else:
                facts[fact_name] = None
        elif fact_name == "txn.geo_is_home":
            if is_money_out and "geo" in payload:
                facts[fact_name] = payload["geo"] == payload["customer"]["home_geo"]
            else:
                facts[fact_name] = None
        elif fact_name == "txn.amount_pct_of_monthly_avg":
            if is_money_out:
                avg = max(1, payload["customer"]["avg_monthly_out"])
                facts[fact_name] = (payload["amount"] * 100) // avg
            else:
                facts[fact_name] = None
        elif fact_name == "counterparty.is_new":
            cp = payload.get("counterparty")
            facts[fact_name] = (cp["first_seen"] is None) if isinstance(cp, dict) else None
        elif fact_name == "counterparty.confirmed_fraud":
            cp = payload.get("counterparty")
            if isinstance(cp, dict):
                facts[fact_name] = cp["account_id"] in session.confirmed_fraud_payees
            else:
                facts[fact_name] = None
        else:
            facts[fact_name] = None

    return facts
