from datetime import datetime
from typing import Any
from zoneinfo import ZoneInfo

import httpx

from app.schemas.constants import (
    Decision,
    ErrorCode,
    EventType,
    MONEY_IN_TYPES,
    MONEY_OUT_TYPES,
    Rail,
    Verdict,
)
from app.services import compiler, evaluator, features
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
    precompiled: CompiledRuleset | CompilationError | None = None,
) -> tuple[int, dict[str, Any], bool]:
    """Execute one validated, in-order event against isolated session state."""
    event_type = EventType(payload["type"])
    _update_customer_profiles(session, payload)

    if event_type == EventType.SESSION_START:
        raw_rules = payload["config"]["rules"]
        try:
            if isinstance(precompiled, CompilationError):
                raise precompiled
            compiled = (
                precompiled
                if isinstance(precompiled, CompiledRuleset)
                else await compiler.compile_ruleset(raw_rules, http_client)
            )
        except CompilationError:
            session.ruleset = None
            session.default_decision = dict(raw_rules["default"])
            session.record_event(payload)
            return 422, {"error": ErrorCode.COMPILATION_FAILED.value}, True

        session.ruleset = compiled
        session.default_decision = {
            "decision": compiled.default_decision,
            "reason": compiled.default_reason,
        }
        session.record_event(payload)
        return 200, dict(_ACK_BODY), True

    if event_type == EventType.RULES_UPDATE:
        raw_rules = payload["rules"]
        try:
            if isinstance(precompiled, CompilationError):
                raise precompiled
            compiled = (
                precompiled
                if isinstance(precompiled, CompiledRuleset)
                else await compiler.compile_ruleset(raw_rules, http_client)
            )
        except CompilationError:
            session.record_event(payload)
            return 422, {"error": ErrorCode.COMPILATION_FAILED.value}, True

        session.ruleset = compiled
        session.default_decision = {
            "decision": compiled.default_decision,
            "reason": compiled.default_reason,
        }
        session.record_event(payload)
        return 200, dict(_ACK_BODY), True

    if event_type == EventType.ANALYST_VERDICT:
        _apply_analyst_verdict(session, payload)
        session.record_event(payload)
        return 200, dict(_ACK_BODY), True

    if event_type in MONEY_IN_TYPES:
        account = session.accounts[payload["account_id"]]
        amount: int = payload["amount"]
        account.balance += amount
        session.record_event(payload)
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
            session.record_event(payload)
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
            session.record_event(payload)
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

        referenced_facts = features.collect_required_facts(enabled_rules)
        facts = features.extract_facts(session, payload, referenced_facts)

        matched_rule_objs: list[CompiledRule] = []
        matched_rules: list[str] = []
        freeze_triggered = False

        for rule in enabled_rules:
            if evaluator.evaluate_condition(rule.when, payload, facts):
                matched_rule_objs.append(rule)
                matched_rules.append(rule.id)
                if rule.decision == Decision.DECLINE.value and rule.freeze:
                    freeze_triggered = True
                if rule.stop:
                    break

        if not matched_rule_objs:
            decision = session.default_decision["decision"]
            reason_codes = [session.default_decision["reason"]]
        else:
            decision = max(
                (r.decision for r in matched_rule_objs),
                key=lambda d: _DECISION_SEVERITY.get(d, 0),
            )
            winning_reasons: list[str] = []
            for r in matched_rule_objs:
                if r.decision == decision and r.reason != "NONE" and r.reason not in winning_reasons:
                    winning_reasons.append(r.reason)
            reason_codes = winning_reasons if winning_reasons else ["NONE"]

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
        session.record_event(payload)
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
    session.record_event(payload)
    return 200, dict(_ACK_BODY), True
