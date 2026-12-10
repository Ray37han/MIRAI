from datetime import datetime
from typing import Any
import unicodedata
from zoneinfo import ZoneInfo

import httpx

from app.schemas.constants import (
    Decision,
    ErrorCode,
    EventType,
    MONEY_IN_TYPES,
    MONEY_OUT_TYPES,
    Operator,
    Rail,
    Verdict,
)
from app.services import compiler, features
from app.services.compiler import CompilationError, CompiledRule, CompiledRuleset
from app.services.state import HoldRecord, SessionState

DHAKA_TZ = ZoneInfo("Asia/Dhaka")

_ACK_BODY: dict[str, Any] = {
    "decision": Decision.ACK.value,
    "reason_codes": ["NONE"],
    "matched_rules": [],
    "actions": [],
}

_DECISION_SEVERITY: dict[str, int] = {
    Decision.APPROVE.value: 0,
    Decision.HOLD.value: 1,
    Decision.DECLINE.value: 2,
}


def _collect_facts_from_condition(cond: dict[str, Any], out: set[str]) -> None:
    if "fact" in cond:
        fact_name = cond["fact"]
        if isinstance(fact_name, str) and not fact_name.startswith("event."):
            out.add(fact_name)
        return
    if "all" in cond:
        for child in cond["all"]:
            _collect_facts_from_condition(child, out)
        return
    if "any" in cond:
        for child in cond["any"]:
            _collect_facts_from_condition(child, out)
        return
    if "not" in cond:
        _collect_facts_from_condition(cond["not"], out)


def _collect_referenced_facts(rules: list[CompiledRule]) -> set[str]:
    referenced: set[str] = set()
    for rule in rules:
        _collect_facts_from_condition(rule.when, referenced)
    return referenced


def _resolve_event_fact(fact_name: str, payload: dict[str, Any]) -> Any:
    path = fact_name[len("event.") :]
    cur: Any = payload
    for part in path.split("."):
        if not isinstance(cur, dict) or part not in cur:
            return None
        cur = cur[part]
    return cur


def _is_strict_number(val: Any) -> bool:
    return isinstance(val, (int, float)) and not isinstance(val, bool)


def _strict_equal(a: Any, b: Any) -> bool:
    if isinstance(a, bool) or isinstance(b, bool):
        return isinstance(a, bool) and isinstance(b, bool) and a == b
    if _is_strict_number(a) and _is_strict_number(b):
        return a == b
    return type(a) is type(b) and a == b


def _normalize_nfc_lower(text: str) -> str:
    return unicodedata.normalize("NFC", text).lower()


def _eval_leaf(
    fact_name: str,
    op: str,
    expected: Any,
    payload: dict[str, Any],
    facts: dict[str, Any],
) -> bool:
    actual = (
        _resolve_event_fact(fact_name, payload)
        if fact_name.startswith("event.")
        else facts.get(fact_name)
    )

    if op == Operator.IS_MISSING.value:
        return actual is None

    if actual is None:
        return False

    if op == Operator.EQ.value:
        if expected is None:
            return False
        if isinstance(actual, bool) != isinstance(expected, bool):
            return False
        if _is_strict_number(actual) != _is_strict_number(expected):
            return False
        if type(actual) is not type(expected) and not (
            _is_strict_number(actual) and _is_strict_number(expected)
        ):
            return False
        return _strict_equal(actual, expected)

    if op == Operator.NEQ.value:
        if expected is None:
            return False
        if isinstance(actual, bool) != isinstance(expected, bool):
            return False
        if _is_strict_number(actual) != _is_strict_number(expected):
            return False
        if type(actual) is not type(expected) and not (
            _is_strict_number(actual) and _is_strict_number(expected)
        ):
            return False
        return not _strict_equal(actual, expected)

    if op in (Operator.GT.value, Operator.GTE.value, Operator.LT.value, Operator.LTE.value):
        if not _is_strict_number(actual) or not _is_strict_number(expected):
            return False
        if op == Operator.GT.value:
            return actual > expected
        if op == Operator.GTE.value:
            return actual >= expected
        if op == Operator.LT.value:
            return actual < expected
        return actual <= expected

    if op == Operator.IN.value:
        if not isinstance(expected, list):
            return False
        return any(_strict_equal(actual, item) for item in expected)

    if op == Operator.NOT_IN.value:
        if not isinstance(expected, list):
            return False
        return not any(_strict_equal(actual, item) for item in expected)

    if op == Operator.CONTAINS_ANY.value:
        if not isinstance(actual, str) or not isinstance(expected, list):
            return False
        if not expected:
            return False
        norm_actual = _normalize_nfc_lower(actual)
        for item in expected:
            if isinstance(item, str) and _normalize_nfc_lower(item) in norm_actual:
                return True
        return False

    return False


def _eval_condition(
    cond: dict[str, Any],
    payload: dict[str, Any],
    facts: dict[str, Any],
) -> bool:
    if "fact" in cond:
        return _eval_leaf(cond["fact"], cond["op"], cond.get("value"), payload, facts)
    if "all" in cond:
        return all(_eval_condition(c, payload, facts) for c in cond["all"])
    if "any" in cond:
        return any(_eval_condition(c, payload, facts) for c in cond["any"])
    if "not" in cond:
        return not _eval_condition(cond["not"], payload, facts)
    return False


def _update_customer_profiles(session: SessionState, payload: dict[str, Any]) -> None:
    customer = payload.get("customer")
    if not isinstance(customer, dict):
        return
    cust_id = customer.get("id")
    for acct in session.accounts.values():
        if acct.customer_id == cust_id:
            acct.update_profile_from_customer(customer)


def _dhaka_hour_key(ts_str: str) -> tuple[int, int, int, int]:
    dt = datetime.fromisoformat(ts_str).astimezone(DHAKA_TZ)
    return (dt.year, dt.month, dt.day, dt.hour)


def _apply_analyst_verdict(session: SessionState, payload: dict[str, Any]) -> None:
    ref_seq: int = payload["ref_seq"]
    verdict: str = payload["verdict"]

    hold = session.holds.get(ref_seq)
    if hold is not None and hold.status == "OPEN":
        if verdict == Verdict.FRAUD.value:
            hold.status = "RELEASED"
            session.accounts[hold.account_id].balance += hold.amount
        elif verdict == Verdict.LEGIT.value:
            hold.status = "CAPTURED"
            if hold.is_internal_transfer and hold.receiver_account_id is not None:
                session.accounts[hold.receiver_account_id].balance += hold.amount

    if verdict == Verdict.FRAUD.value:
        for past_event in session.events:
            if past_event.get("seq") == ref_seq:
                if past_event.get("type") == EventType.TRANSFER.value:
                    cp = past_event.get("counterparty")
                    if isinstance(cp, dict) and isinstance(cp.get("account_id"), str):
                        session.confirmed_fraud_payees.add(cp["account_id"])
                break


async def process_event(
    session: SessionState,
    payload: dict[str, Any],
    http_client: httpx.AsyncClient | None = None,
) -> tuple[int, dict[str, Any], bool]:
    """Execute one validated, in-order event against isolated session state."""
    event_type = EventType(payload["type"])
    _update_customer_profiles(session, payload)

    if event_type == EventType.SESSION_START:
        raw_rules = payload["config"]["rules"]
        try:
            compiled = await compiler.compile_ruleset(raw_rules, http_client)
        except CompilationError:
            session.ruleset = None
            session.default_decision = dict(raw_rules["default"])
            session.events.append(payload)
            return 422, {"error": ErrorCode.COMPILATION_FAILED.value}, True

        session.ruleset = compiled
        session.default_decision = {
            "decision": compiled.default_decision,
            "reason": compiled.default_reason,
        }
        session.events.append(payload)
        return 200, dict(_ACK_BODY), True

    if event_type == EventType.RULES_UPDATE:
        raw_rules = payload["rules"]
        try:
            compiled = await compiler.compile_ruleset(raw_rules, http_client)
        except CompilationError:
            session.events.append(payload)
            return 422, {"error": ErrorCode.COMPILATION_FAILED.value}, True

        session.ruleset = compiled
        session.default_decision = {
            "decision": compiled.default_decision,
            "reason": compiled.default_reason,
        }
        session.events.append(payload)
        return 200, dict(_ACK_BODY), True

    if event_type == EventType.ANALYST_VERDICT:
        _apply_analyst_verdict(session, payload)
        session.events.append(payload)
        return 200, dict(_ACK_BODY), True

    if event_type in MONEY_IN_TYPES:
        account = session.accounts[payload["account_id"]]
        amount: int = payload["amount"]
        account.balance += amount
        session.events.append(payload)
        return (
            200,
            {
                "decision": Decision.APPROVE.value,
                "reason_codes": ["NONE"],
                "matched_rules": [],
                "actions": [],
                "balance_after": account.balance,
                "facts": {},
                "explanation": f"Credited {amount} Taka to {account.account_id}.",
            },
            True,
        )

    if event_type in MONEY_OUT_TYPES:
        account = session.accounts[payload["account_id"]]
        amount = payload["amount"]

        # Step 1: Frozen account
        if account.frozen:
            session.events.append(payload)
            return (
                200,
                {
                    "decision": Decision.DECLINE.value,
                    "reason_codes": ["ACCOUNT_FROZEN"],
                    "matched_rules": [],
                    "actions": [],
                    "balance_after": account.balance,
                    "facts": {},
                    "explanation": f"Declined because {account.account_id} is frozen.",
                },
                True,
            )

        # Step 2: Insufficient funds
        if account.balance < amount:
            session.events.append(payload)
            return (
                200,
                {
                    "decision": Decision.DECLINE.value,
                    "reason_codes": ["INSUFFICIENT_FUNDS"],
                    "matched_rules": [],
                    "actions": [],
                    "balance_after": account.balance,
                    "facts": {},
                    "explanation": f"Declined due to insufficient funds on {account.account_id}.",
                },
                True,
            )

        # Step 3: Rule engine evaluation
        enabled_rules: list[CompiledRule] = []
        if isinstance(session.ruleset, CompiledRuleset):
            enabled_rules = sorted(
                (r for r in session.ruleset.rules if r.enabled),
                key=lambda r: (r.priority, r.id),
            )

        referenced_facts = _collect_referenced_facts(enabled_rules)
        facts = features.extract_facts(session, payload, referenced_facts)

        matched_rules: list[str] = []
        matched_reasons: list[str] = []
        matched_decisions: list[str] = []
        freeze_triggered = False

        for rule in enabled_rules:
            if _eval_condition(rule.when, payload, facts):
                matched_rules.append(rule.id)
                matched_decisions.append(rule.decision)
                if rule.reason != "NONE" and rule.reason not in matched_reasons:
                    matched_reasons.append(rule.reason)
                if rule.decision == Decision.DECLINE.value and rule.freeze:
                    freeze_triggered = True
                if rule.stop:
                    break

        if not matched_rules:
            decision = session.default_decision["decision"]
            reason_codes = [session.default_decision["reason"]]
        else:
            decision = max(matched_decisions, key=lambda d: _DECISION_SEVERITY.get(d, 0))
            reason_codes = matched_reasons if matched_reasons else ["NONE"]

        # Step 4: Dhaka clock-hour hold capacity
        if decision == Decision.HOLD.value:
            hour_key = _dhaka_hour_key(payload["ts"])
            used = session.holds_used_by_dhaka_hour.get(hour_key, 0)
            if used >= session.hold_capacity_per_hour:
                decision = Decision.APPROVE.value
                reason_codes = ["HOLD_CAPACITY_EXCEEDED"]
            else:
                session.holds_used_by_dhaka_hour[hour_key] = used + 1

        # Step 5: Permanent freeze on DECLINE with freeze=True
        actions: list[dict[str, str]] = []
        if decision == Decision.DECLINE.value and freeze_triggered:
            account.frozen = True
            actions = [{"type": "FREEZE", "account_id": account.account_id}]

        # Step 6: Apply ledger
        is_internal = (
            event_type == EventType.TRANSFER and payload["rail"] == Rail.INTERNAL.value
        )
        receiver_id = payload["counterparty"]["account_id"] if is_internal else None
        payee_id = (
            payload["counterparty"]["account_id"]
            if event_type == EventType.TRANSFER
            else None
        )

        if decision == Decision.APPROVE.value:
            account.balance -= amount
            if is_internal and receiver_id is not None:
                session.accounts[receiver_id].balance += amount
        elif decision == Decision.HOLD.value:
            account.balance -= amount
            seq: int = payload["seq"]
            session.holds[seq] = HoldRecord(
                seq=seq,
                event_id=f"{session.session_id}:{seq}",
                account_id=account.account_id,
                amount=amount,
                receiver_account_id=receiver_id,
                payee_id=payee_id,
                is_internal_transfer=is_internal,
                status="OPEN",
            )

        # Step 7: Append event & return
        session.events.append(payload)
        if matched_rules:
            explanation = (
                f"{decision} by {', '.join(matched_rules)} ({', '.join(reason_codes)})."
            )
        else:
            explanation = f"{decision} by default ({', '.join(reason_codes)})."

        return (
            200,
            {
                "decision": decision,
                "reason_codes": reason_codes,
                "matched_rules": matched_rules,
                "actions": actions,
                "balance_after": account.balance,
                "facts": facts,
                "explanation": explanation,
            },
            True,
        )

    # Remaining non-money events (LOGIN, SIM_SWAP, DEVICE_CHANGE, PASSWORD_RESET, BENEFICIARY_ADD, SESSION_END)
    session.events.append(payload)
    return 200, dict(_ACK_BODY), True
