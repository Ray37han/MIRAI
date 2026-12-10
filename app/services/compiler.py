import asyncio
from collections import OrderedDict
from dataclasses import dataclass
import json
import logging
import re
from typing import Any

import httpx

from app.core.config import settings
from app.schemas.constants import ALLOWED_OPERATORS, Decision, Operator, RULE_DECISIONS

logger = logging.getLogger("night_watch")

_ALLOWED_REASONS: frozenset[str] = frozenset({
    "ACCOUNT_TAKEOVER",
    "MULE_ACTIVITY",
    "SOCIAL_ENGINEERING_SCAM",
    "CARD_TESTING",
    "DORMANT_REACTIVATION",
    "NONE",
})

_OUTGOING_HINT_RE = re.compile(
    r"\(\s*(?:a\s+)?transfers?,\s*MFS\s+cash-outs?,\s*card\s+payments?\s+or\s+bill\s+payments?\s*\)",
    re.IGNORECASE,
)

_STOP_TRUE_RE = re.compile(
    r"(?:[.,]?\s*(?:and\s+)?(?:(?:once|when|if)\s+(?:that|it)\s+matches,?\s*)?(?:don't|do not)\s+check\s+any\s+further\s+rules\.?)",
    re.IGNORECASE,
)
_STOP_FALSE_RE = re.compile(
    r"(?:[.,]?\s*(?:and\s+)?(?:(?:once|when|if)\s+(?:that|it)\s+matches,?\s*)?keep\s+checking\s+the\s+rest\.?)",
    re.IGNORECASE,
)

_REASON_MAP: tuple[tuple[str, str], ...] = (
    ("account takeover", "ACCOUNT_TAKEOVER"),
    ("mule activity", "MULE_ACTIVITY"),
    ("social engineering scam", "SOCIAL_ENGINEERING_SCAM"),
    ("card testing", "CARD_TESTING"),
    ("dormant reactivation", "DORMANT_REACTIVATION"),
    ("no fraud reason", "NONE"),
)

_PLAIN_EVENT_TYPES: dict[str, str] = {
    "login": "LOGIN",
    "device change": "DEVICE_CHANGE",
    "sim swap": "SIM_SWAP",
    "password reset": "PASSWORD_RESET",
    "beneficiary add": "BENEFICIARY_ADD",
    "transfer": "TRANSFER",
    "mfs cash-out": "MFS_CASHOUT",
    "mfs cashout": "MFS_CASHOUT",
    "card payment": "CARD_TXN",
    "bill payment": "BILL_PAY",
    "salary credit": "SALARY_CREDIT",
    "incoming remittance": "REMITTANCE_IN",
    "analyst verdict": "ANALYST_VERDICT",
}

_PLAIN_SEGMENTS: dict[str, str] = {
    "student": "STUDENT",
    "salaried": "SALARIED",
    "business": "BUSINESS",
    "elderly": "ELDERLY",
    "expat family": "EXPAT_FAMILY",
    "expat_family": "EXPAT_FAMILY",
    "general": "GENERAL",
}

_VALID_EVENT_FIELDS: frozenset[str] = frozenset({
    "event.type",
    "event.amount",
    "event.account_id",
    "event.customer.id",
    "event.customer.segment",
    "event.customer.age_band",
    "event.customer.account_age_days",
    "event.customer.last_active_days",
    "event.customer.avg_monthly_out",
    "event.customer.home_geo",
    "event.geo",
    "event.device_id",
    "event.rail",
    "event.memo",
    "event.counterparty.account_id",
    "event.counterparty.bank",
    "event.counterparty.name",
    "event.counterparty.first_seen",
    "event.agent_id",
    "event.card_id",
    "event.merchant.id",
    "event.merchant.category",
    "event.merchant.country",
    "event.entry_mode",
    "event.biller_category",
    "event.source",
    "event.source_country",
    "event.success",
    "event.old_device_id",
    "event.new_device_id",
    "event.method",
    "event.beneficiary.account_id",
    "event.beneficiary.bank",
    "event.beneficiary.name",
    "event.ref_seq",
    "event.verdict",
})

_VALID_BUILTIN_FACTS: frozenset[str] = frozenset({
    "account.balance",
    "txn.hour",
    "txn.geo_is_home",
    "txn.amount_pct_of_monthly_avg",
    "counterparty.is_new",
    "counterparty.first_seen_days",
    "counterparty.confirmed_fraud",
    "counterparty.mins_since_beneficiary_add",
})

_VALID_FEATURES: frozenset[str] = frozenset({
    "f.agents_90m",
    "f.bills_20m",
    "f.card_30m",
    "f.card_cnt_5m",
    "f.card_count_10m",
    "f.card_max_120m",
    "f.card_max_30m",
    "f.card_txn_15m",
    "f.cash_count_60m",
    "f.cash_max_45m",
    "f.cashouts_10m",
    "f.cp_senders_30m",
    "f.cust_amt_60m",
    "f.dev_big_60m",
    "f.dev_fail_30m",
    "f.dev_people_60m",
    "f.devices_60m",
    "f.failed_25m",
    "f.failed_logins_20m",
    "f.failed_logins_30m",
    "f.failed_logins_45m",
    "f.failed_logins_60m",
    "f.last_memo",
    "f.last_out_memo",
    "f.last_reset_method",
    "f.mins_since_device_change",
    "f.mins_since_fail",
    "f.mins_since_login",
    "f.mins_since_out",
    "f.mins_since_reset",
    "f.mins_since_sim_swap",
    "f.new_device",
    "f.out_cnt_60m",
    "f.out_count_10m",
    "f.out_count_15m",
    "f.out_count_20m",
    "f.out_count_25m",
    "f.out_count_30m",
    "f.out_new_sum_90m",
    "f.out_sum_30m_inc",
    "f.out_sum_15m",
    "f.out_sum_30m",
    "f.out_sum_60m",
    "f.out_sum_90m",
    "f.payers_60m",
    "f.senders_15m",
    "f.senders_to_cp_60m",
    "f.small_card_10m",
    "f.tr_max_60m",
})

_VALID_FACTS: frozenset[str] = _VALID_EVENT_FIELDS | _VALID_BUILTIN_FACTS | _VALID_FEATURES
_BARE_REAL_FACT_NAMES: frozenset[str] = (
    frozenset(f[len("event.") :] for f in _VALID_EVENT_FIELDS)
    | frozenset(f[len("f.") :] for f in _VALID_FEATURES)
)
_UNKNOWN_FACT_RE = re.compile(r"^unknown\.[a-zA-Z0-9_.-]+$")

_DIRECT_FACT_PHRASES: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"^(?:the\s+)?(?:event\.?)?amount$"), "event.amount"),
    (re.compile(r"^(?:the\s+)?(?:event\s+)?type$"), "event.type"),
    (re.compile(r"^(?:the\s+)?(?:event(?:'s|\.)\s*)?account\s+id$"), "event.account_id"),
    (re.compile(r"^(?:the\s+)?(?:transfer\s+)?rail$"), "event.rail"),
    (re.compile(r"^(?:the\s+)?memo$"), "event.memo"),
    (re.compile(r"^(?:the\s+)?(?:event\s+)?geo$"), "event.geo"),
    (re.compile(r"^(?:the\s+)?old\s+device(?:\s+id)?$"), "event.old_device_id"),
    (re.compile(r"^(?:the\s+)?device\s+before\s+the\s+change$"), "event.old_device_id"),
    (re.compile(r"^(?:the\s+)?device\s+after\s+the\s+change$"), "event.new_device_id"),
    (re.compile(r"^(?:the\s+)?device(?:\s+id)?$"), "event.device_id"),
    (re.compile(r"^(?:the\s+)?customer(?:'s)?\s+id$"), "event.customer.id"),
    (re.compile(r"^(?:the\s+)?customer(?:'s)?\s+segment$"), "event.customer.segment"),
    (re.compile(r"^(?:the\s+)?customer(?:'s)?\s+age\s+band$"), "event.customer.age_band"),
    (re.compile(r"^(?:the\s+)?customer(?:'s)?\s+account\s+age(?:\s+in\s+days)?$"), "event.customer.account_age_days"),
    (re.compile(r"^(?:the\s+)?customer(?:'s)?\s+last\s+active\s+days$"), "event.customer.last_active_days"),
    (re.compile(r"^(?:the\s+)?customer(?:'s)?\s+average\s+monthly\s+(?:outgoing\s+amount|out)$"), "event.customer.avg_monthly_out"),
    (re.compile(r"^(?:the\s+)?customer(?:'s)?\s+home\s+(?:geo|city|district)$"), "event.customer.home_geo"),
    (re.compile(r"^(?:the\s+)?merchant(?:'s)?\s+id$"), "event.merchant.id"),
    (re.compile(r"^(?:the\s+)?merchant(?:'s)?\s+category$"), "event.merchant.category"),
    (re.compile(r"^(?:the\s+)?merchant(?:'s)?\s+country$"), "event.merchant.country"),
    (re.compile(r"^(?:the\s+)?entry\s+mode$"), "event.entry_mode"),
    (re.compile(r"^(?:the\s+)?biller\s+category$"), "event.biller_category"),
    (re.compile(r"^(?:the\s+)?salary\s+source$"), "event.source"),
    (re.compile(r"^(?:the\s+)?(?:remittance\s+)?source\s+country$"), "event.source_country"),
    (re.compile(r"^whether\s+(?:the\s+)?login\s+(?:succeeded|worked)$"), "event.success"),
    (re.compile(r"^(?:the\s+)?password\s+reset\s+method$"), "event.method"),
    (re.compile(r"^(?:the\s+)?beneficiary(?:'s)?\s+account(?:\s+id)?$"), "event.beneficiary.account_id"),
    (re.compile(r"^(?:the\s+)?beneficiary(?:'s)?\s+bank$"), "event.beneficiary.bank"),
    (re.compile(r"^(?:the\s+)?beneficiary(?:'s)?\s+name$"), "event.beneficiary.name"),
    (re.compile(r"^(?:the\s+)?referenced?\s+seq$"), "event.ref_seq"),
    (re.compile(r"^(?:the\s+)?analyst\s+verdict$"), "event.verdict"),
    (re.compile(r"^(?:the\s+)?(?:payee|counterparty)(?:'s)?\s+bank$"), "event.counterparty.bank"),
    (re.compile(r"^(?:the\s+)?(?:payee|counterparty)(?:'s)?\s+name$"), "event.counterparty.name"),
    (re.compile(r"^(?:the\s+)?(?:payee|counterparty)(?:'s)?\s+account(?:\s+id)?$"), "event.counterparty.account_id"),
    (re.compile(r"^(?:the\s+)?(?:payee|counterparty)(?:'s)?\s+first\s+seen(?:\s+date)?$"), "event.counterparty.first_seen"),
    (re.compile(r"^(?:the\s+)?(?:mfs\s+)?agent(?:\s+id)?$"), "event.agent_id"),
    (re.compile(r"^(?:the\s+)?card(?:\s+id)?$"), "event.card_id"),
    (re.compile(r"^(?:the\s+)?(?:account(?:'s)?\s+)?available\s+balance$"), "account.balance"),
    (re.compile(r"^(?:the\s+)?dhaka\s+hour$"), "txn.hour"),
    (re.compile(r"^whether\s+(?:the\s+)?geo\s+is\s+(?:the\s+)?home\s+geo$"), "txn.geo_is_home"),
    (re.compile(r"^(?:the\s+)?amount\s+percent(?:age)?\s+of\s+monthly\s+average$"), "txn.amount_pct_of_monthly_avg"),
    (re.compile(r"^whether\s+the\s+payee\s+is\s+new$"), "counterparty.is_new"),
    (re.compile(r"^(?:the\s+)?days\s+since\s+(?:the\s+customer\s+)?first\s+paid\s+(?:this\s+)?payee$"), "counterparty.first_seen_days"),
    (re.compile(r"^whether\s+the\s+payee\s+is\s+confirmed\s+fraud$"), "counterparty.confirmed_fraud"),
    (re.compile(r"^(?:the\s+)?minutes\s+since\s+(?:this|the)\s+payee\s+was\s+added\s+as\s+a?\s*beneficiary$"), "counterparty.mins_since_beneficiary_add"),
    (re.compile(r"^(?:the\s+)?last\s+transfer\s+memo$"), "f.last_memo"),
    (re.compile(r"^(?:the\s+)?last\s+outgoing\s+memo$"), "f.last_out_memo"),
    (re.compile(r"^(?:the\s+)?last\s+password\s+reset\s+method$"), "f.last_reset_method"),
    (re.compile(r"^(?:the\s+)?(?:latest\s+)?new\s+device(?:\s+id)?$"), "f.new_device"),
    (re.compile(r"^(?:the\s+)?minutes\s+since\s+(?:the\s+)?(?:customer's\s+)?(?:latest\s+)?sim\s+swap$"), "f.mins_since_sim_swap"),
    (re.compile(r"^(?:the\s+)?minutes\s+since\s+(?:the\s+)?(?:customer's\s+)?(?:latest\s+)?device\s+change$"), "f.mins_since_device_change"),
    (re.compile(r"^(?:the\s+)?minutes\s+since\s+(?:the\s+)?(?:customer's\s+)?(?:latest\s+)?password\s+reset$"), "f.mins_since_reset"),
    (re.compile(r"^(?:the\s+)?minutes\s+since\s+(?:the\s+)?(?:customer's\s+)?(?:latest\s+)?failed\s+login$"), "f.mins_since_fail"),
    (re.compile(r"^(?:the\s+)?minutes\s+since\s+(?:the\s+)?(?:customer's\s+)?(?:latest\s+)?(?:successful\s+)?login$"), "f.mins_since_login"),
    (re.compile(r"^(?:the\s+)?minutes\s+since\s+(?:the\s+)?(?:account's\s+)?(?:latest\s+)?outgoing\s+payment$"), "f.mins_since_out"),
)


class CompilationError(Exception):
    """Raised when a ruleset or rule cannot be compiled into executable rules."""


class UnknownFactCompilationError(CompilationError):
    """Raised when an LLM emits an out-of-table fact that can safely coerce to unknown.*."""

    def __init__(
        self,
        message: str,
        normalized_payload: tuple[dict[str, Any], str, str, bool, bool],
    ) -> None:
        super().__init__(message)
        self.normalized_payload = normalized_payload


CompilationFailedError = CompilationError


@dataclass(frozen=True)
class CompiledRule:
    """Executable representation of one Night Watch rule."""

    id: str
    priority: int
    enabled: bool
    when: dict[str, Any]
    decision: str
    reason: str
    freeze: bool = False
    stop: bool = True


@dataclass(frozen=True)
class CompiledRuleset:
    """Compiled ruleset with default outcome and rules."""

    version: str
    default_decision: str
    default_reason: str
    rules: list[CompiledRule]


# LRU cache keyed by normalized English text -> (when, decision, reason, freeze, stop)
_CACHE_MAX_SIZE = 4096
_RULE_CACHE: OrderedDict[str, tuple[dict[str, Any], str, str, bool, bool]] = OrderedDict()


def clear_compiler_cache() -> None:
    """Clear the in-memory compiled rule cache (useful in tests)."""
    _RULE_CACHE.clear()


def _normalize_text_key(text: str) -> str:
    return " ".join(text.strip().split())


def _cache_get(key: str) -> tuple[dict[str, Any], str, str, bool, bool] | None:
    hit = _RULE_CACHE.get(key)
    if hit is not None:
        _RULE_CACHE.move_to_end(key)
    return hit


def _cache_put(key: str, val: tuple[dict[str, Any], str, str, bool, bool]) -> None:
    _RULE_CACHE[key] = val
    _RULE_CACHE.move_to_end(key)
    while len(_RULE_CACHE) > _CACHE_MAX_SIZE:
        _RULE_CACHE.popitem(last=False)


_FACT_ALIASES: dict[str, str] = {
    "f.mins_since_beneficiary_add": "counterparty.mins_since_beneficiary_add",
    "event.counterparty.mins_since_beneficiary_add": "counterparty.mins_since_beneficiary_add",
    "f.is_new": "counterparty.is_new",
    "f.counterparty_is_new": "counterparty.is_new",
    "f.payee_is_new": "counterparty.is_new",
    "event.counterparty.is_new": "counterparty.is_new",
    "f.first_seen_days": "counterparty.first_seen_days",
    "f.counterparty_first_seen_days": "counterparty.first_seen_days",
    "event.counterparty.first_seen_days": "counterparty.first_seen_days",
    "f.confirmed_fraud": "counterparty.confirmed_fraud",
    "f.counterparty_confirmed_fraud": "counterparty.confirmed_fraud",
    "event.counterparty.confirmed_fraud": "counterparty.confirmed_fraud",
    "f.balance": "account.balance",
    "f.account_balance": "account.balance",
    "account.available_balance": "account.balance",
    "event.account.balance": "account.balance",
    "event.balance": "account.balance",
    "txn.balance": "account.balance",
    "f.hour": "txn.hour",
    "f.txn_hour": "txn.hour",
    "event.txn.hour": "txn.hour",
    "f.geo_is_home": "txn.geo_is_home",
    "event.geo_is_home": "txn.geo_is_home",
    "f.amount_pct_of_monthly_avg": "txn.amount_pct_of_monthly_avg",
    "event.amount_pct_of_monthly_avg": "txn.amount_pct_of_monthly_avg",
}


def _normalize_ast_facts(cond: Any) -> Any:
    """Recursively normalize known LLM fact-prefix aliases inside a condition AST."""
    if not isinstance(cond, dict):
        return cond
    if "fact" in cond:
        fact = cond.get("fact")
        if isinstance(fact, str) and fact in _FACT_ALIASES:
            return {**cond, "fact": _FACT_ALIASES[fact]}
        return cond
    if "all" in cond and isinstance(cond["all"], list):
        return {"all": [_normalize_ast_facts(c) for c in cond["all"]]}
    if "any" in cond and isinstance(cond["any"], list):
        return {"any": [_normalize_ast_facts(c) for c in cond["any"]]}
    if "not" in cond:
        return {"not": _normalize_ast_facts(cond["not"])}
    return cond


def _is_valid_fact_name(fact: str) -> bool:
    return fact in _VALID_FACTS or bool(_UNKNOWN_FACT_RE.match(fact))


def _coerce_unknown_facts_in_ast(cond: Any) -> Any | None:
    """Rewrite non-table facts (except bare prefix-stripped real facts) to unknown.<name>."""
    if not isinstance(cond, dict):
        return None
    if "fact" in cond:
        fact = cond.get("fact")
        if not isinstance(fact, str) or not fact:
            return None
        if _is_valid_fact_name(fact):
            return cond
        if fact in _BARE_REAL_FACT_NAMES:
            return None
        slug = re.sub(r"[^a-z0-9_]+", "_", fact.lower()).strip("_") or "fact"
        return {**cond, "fact": f"unknown.{slug}"}
    if "all" in cond and isinstance(cond["all"], list):
        children = []
        for child in cond["all"]:
            coerced = _coerce_unknown_facts_in_ast(child)
            if coerced is None:
                return None
            children.append(coerced)
        return {"all": children}
    if "any" in cond and isinstance(cond["any"], list):
        children = []
        for child in cond["any"]:
            coerced = _coerce_unknown_facts_in_ast(child)
            if coerced is None:
                return None
            children.append(coerced)
        return {"any": children}
    if "not" in cond:
        coerced = _coerce_unknown_facts_in_ast(cond["not"])
        if coerced is None:
            return None
        return {"not": coerced}
    return None


def validate_condition_ast(cond: Any, depth: int = 0, *, strict_facts: bool = False) -> None:
    """Strictly validate a compiled condition AST against allowed schema & operators."""
    if depth > 10 or not isinstance(cond, dict) or len(cond) == 0:
        raise CompilationError("Invalid condition node")

    if "fact" in cond:
        fact = cond.get("fact")
        op = cond.get("op")
        if not isinstance(fact, str) or not fact:
            raise CompilationError("Invalid fact name")
        if strict_facts and not _is_valid_fact_name(fact):
            raise CompilationError(f"Unknown fact outside keyword table: {fact}")
        if not isinstance(op, str) or op not in ALLOWED_OPERATORS:
            raise CompilationError(f"Unsupported operator: {op}")
        if op != Operator.IS_MISSING.value and "value" not in cond:
            raise CompilationError(f"Missing value for operator {op}")
        val = cond.get("value")
        if op in (Operator.EQ.value, Operator.NEQ.value):
            if val is None or isinstance(val, (dict, list)):
                raise CompilationError(f"Scalar operator {op} requires scalar non-null value")
        elif op in (Operator.GT.value, Operator.GTE.value, Operator.LT.value, Operator.LTE.value):
            # §1.4 & §1.7: type-mismatched values (e.g. string "7000") must compile and evaluate to False
            if val is None or isinstance(val, (dict, list)):
                raise CompilationError(f"Comparison operator {op} requires scalar non-null value")
        elif op in (Operator.IN.value, Operator.NOT_IN.value):
            if not isinstance(val, list) or any(v is None or isinstance(v, (dict, list)) for v in val):
                raise CompilationError(f"List operator {op} requires list of scalars")
        elif op == Operator.CONTAINS_ANY.value:
            if not isinstance(val, list) or not all(isinstance(x, str) for x in val):
                raise CompilationError("contains_any requires list of strings")
        return

    if "all" in cond and len(cond) == 1:
        children = cond["all"]
        if not isinstance(children, list):
            raise CompilationError("'all' must be a list")
        for child in children:
            validate_condition_ast(child, depth + 1, strict_facts=strict_facts)
        return

    if "any" in cond and len(cond) == 1:
        children = cond["any"]
        if not isinstance(children, list):
            raise CompilationError("'any' must be a list")
        for child in children:
            validate_condition_ast(child, depth + 1, strict_facts=strict_facts)
        return

    if "not" in cond and len(cond) == 1:
        validate_condition_ast(cond["not"], depth + 1, strict_facts=strict_facts)
        return

    raise CompilationError("Unknown condition AST shape")


def validate_compiled_payload(
    when: Any,
    decision: Any,
    reason: Any,
    freeze: Any,
    stop: Any,
    *,
    strict_facts: bool = False,
) -> tuple[dict[str, Any], str, str, bool, bool]:
    """Validate all compiled parts of a single rule."""
    validate_condition_ast(when, strict_facts=strict_facts)
    if not isinstance(decision, str) or decision not in RULE_DECISIONS:
        raise CompilationError(f"Invalid decision: {decision}")
    if not isinstance(reason, str) or reason not in _ALLOWED_REASONS:
        raise CompilationError(f"Invalid reason: {reason}")
    if not isinstance(freeze, bool):
        raise CompilationError("freeze must be bool")
    if freeze and decision != Decision.DECLINE.value:
        raise CompilationError("freeze=True is only valid on DECLINE rules")
    if not isinstance(stop, bool):
        raise CompilationError("stop must be bool")
    return when, decision, reason, freeze, stop


# ---------------------------------------------------------------------------
# Layer 1: Deterministic English Rule Parser
# ---------------------------------------------------------------------------

def _extract_outcome_and_condition(
    text: str,
) -> tuple[str, str, str, bool, bool] | None:
    """Split rule text into (condition_text, decision, reason, freeze, stop)."""
    working = _normalize_text_key(text)

    # 1. Extract stop flag
    if _STOP_TRUE_RE.search(working):
        stop = True
        working = _STOP_TRUE_RE.sub("", working).strip()
    elif _STOP_FALSE_RE.search(working):
        stop = False
        working = _STOP_FALSE_RE.sub("", working).strip()
    else:
        return None

    working = working.rstrip(".,; ").strip()

    # 2. Extract outcome clause (either tail after ", then " / ". " or head before " when "/" if ")
    outcome_str: str | None = None
    cond_str: str | None = None

    tail_match = re.search(
        r"(?:,\s*then|\.\s*then|\bthen)\s+((?:approve|hold|decline)\b.*)$",
        working,
        re.IGNORECASE,
    )
    if tail_match:
        outcome_str = tail_match.group(1).strip()
        cond_str = working[: tail_match.start()].strip()
    else:
        # Outcome-first phrasing: "Decline it as ... when/if <cond>"
        head_match = re.match(
            r"^((?:approve|hold|decline)\b.+?)\s+\b(?:when|if)\b\s+(.+)$",
            working,
            re.IGNORECASE,
        )
        if head_match:
            outcome_str = head_match.group(1).strip()
            cond_str = head_match.group(2).strip()
        else:
            # Implicit tail without "then": "If <cond>, decline it ..."
            comma_tail = re.search(
                r",\s*((?:approve|hold|decline)\s+it\b.*)$",
                working,
                re.IGNORECASE,
            )
            if comma_tail:
                outcome_str = comma_tail.group(1).strip()
                cond_str = working[: comma_tail.start()].strip()

    if not outcome_str or not cond_str:
        return None

    out_lower = outcome_str.lower()
    if re.search(r"\bdecline\b", out_lower):
        decision = Decision.DECLINE.value
    elif re.search(r"\bhold\b", out_lower):
        decision = Decision.HOLD.value
    elif re.search(r"\bapprove\b", out_lower):
        decision = Decision.APPROVE.value
    else:
        return None

    reason: str | None = None
    for phrase, code in _REASON_MAP:
        if phrase in out_lower:
            reason = code
            break
    if reason is None:
        return None

    freeze = "freeze the account" in out_lower
    if freeze and decision != Decision.DECLINE.value:
        return None

    # Strip leading "If " / "When " from condition text
    cond_str = re.sub(r"^(?:if|when)\s+", "", cond_str, flags=re.IGNORECASE).strip()
    cond_str = cond_str.rstrip(".").strip()
    return cond_str, decision, reason, freeze, stop


def _mask_protected(text: str) -> tuple[str, list[str]]:
    """Replace quoted strings and parentheticals with placeholders to protect delimiters."""
    saved: list[str] = []
    out: list[str] = []
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if ch == '"':
            j = i + 1
            while j < n:
                if text[j] == "\\" and j + 1 < n:
                    j += 2
                elif text[j] == '"':
                    j += 1
                    break
                else:
                    j += 1
            idx = len(saved)
            saved.append(text[i:j])
            out.append(f"__Q{idx}__")
            i = j
        elif ch == "(":
            depth = 1
            j = i + 1
            while j < n and depth > 0:
                if text[j] == "(":
                    depth += 1
                elif text[j] == ")":
                    depth -= 1
                j += 1
            idx = len(saved)
            saved.append(text[i:j])
            out.append(f"__P{idx}__")
            i = j
        else:
            out.append(ch)
            i += 1
    return "".join(out), saved


def _unmask(text: str, saved: list[str]) -> str:
    def _repl(match: re.Match[str]) -> str:
        return saved[int(match.group(1))]

    out = text
    for _ in range(4):
        nxt = re.sub(r"__[QPL](\d+)__", _repl, out)
        if nxt == out:
            break
        out = nxt
    return out


_LIST_ITEM_RE_BODY = (
    r"(?:"
    r'the\s+string\s+__Q\d+__'
    r"|__Q\d+__"
    r"|the\s+number\s+-?\d+"
    r"|-?\d+(?:\s*(?:taka|minutes?|days?|times?))?"
    r"|true|false|null"
    r"|NPSB|BEFTN|RTGS|INTERNAL|ONLINE|POS|FRAUD|LEGIT"
    r"|STUDENT|SALARIED|BUSINESS|ELDERLY|EXPAT_FAMILY|GENERAL"
    r"|expat\s+family|student|salaried|business|elderly|general"
    r"|18-25|26-35|36-45|46-59|60\+"
    r"|login|device\s+change|sim\s+swap|password\s+reset|beneficiary\s+add"
    r"|transfer|mfs\s+cash-?out|card\s+payment|bill\s+payment|salary\s+credit"
    r"|incoming\s+remittance|analyst\s+verdict"
    r")"
)

_LIST_CLAUSE_RE = re.compile(
    r"(?:contains\s+any\s+of(?:\s+these)?(?:\s*,\s*ignoring\s+case)?|is\s+(?:one|none|not\s+one)\s+of(?:\s+these)?)\s*:?\s*"
    r"(?:"
    r"(?:an\s+)?empty\s+list\s+of\s+values(?:\s*,\s*which\s+is\s+(?:never|always)\s+true)?"
    r"|"
    rf"{_LIST_ITEM_RE_BODY}(?=(?:\s*[,)]|\s|$))(?:(?:\s*,\s*(?:and\s+|or\s+)?|\s+(?:and|or)\s+){_LIST_ITEM_RE_BODY}(?=(?:\s*[,)]|\s|$)))*"
    r")",
    re.IGNORECASE,
)


def _mask_list_clauses(masked: str, saved: list[str]) -> str:
    """Protect commas and conjunctions inside list-operator value clauses."""
    def _repl(match: re.Match[str]) -> str:
        idx = len(saved)
        saved.append(match.group(0))
        return f"__L{idx}__"

    return _LIST_CLAUSE_RE.sub(_repl, masked)


def _split_top_level(masked: str, pattern: re.Pattern[str]) -> list[str]:
    parts: list[str] = []
    last = 0
    for m in pattern.finditer(masked):
        parts.append(masked[last : m.start()].strip())
        last = m.end()
    parts.append(masked[last:].strip())
    return [p for p in parts if p]


def _parse_typed_value(raw: str) -> tuple[bool, Any]:
    s = raw.strip().rstrip(".")
    m_num = re.fullmatch(r"the\s+number\s+(-?\d+)", s, re.IGNORECASE)
    if m_num:
        return True, int(m_num.group(1))
    m_str = re.fullmatch(r'the\s+string\s+("(?:\\.|[^"\\])*")', s, re.IGNORECASE)
    if m_str:
        try:
            return True, json.loads(m_str.group(1))
        except json.JSONDecodeError:
            return False, None
    if s.startswith('"') and s.endswith('"') and len(s) >= 2:
        try:
            val = json.loads(s)
            if isinstance(val, str):
                return True, val
        except json.JSONDecodeError:
            pass
    low = s.lower()
    if low == "true":
        return True, True
    if low == "false":
        return True, False
    if low == "null":
        return True, None
    m_int = re.fullmatch(r"(-?\d+)(?:\s*(?:taka|minutes?|days?|times?))?", low)
    if m_int:
        return True, int(m_int.group(1))
    if s in {"NPSB", "BEFTN", "RTGS", "INTERNAL", "ONLINE", "POS", "FRAUD", "LEGIT"}:
        return True, s
    if s in {"STUDENT", "SALARIED", "BUSINESS", "ELDERLY", "EXPAT_FAMILY", "GENERAL"}:
        return True, s
    if low in _PLAIN_SEGMENTS:
        return True, _PLAIN_SEGMENTS[low]
    if s in {"18-25", "26-35", "36-45", "46-59", "60+"}:
        return True, s
    if low in _PLAIN_EVENT_TYPES:
        return True, _PLAIN_EVENT_TYPES[low]
    return False, None


def _parse_value_list(raw: str) -> tuple[bool, list[Any]]:
    s = raw.strip().lstrip(":").strip()
    if "empty list" in s.lower():
        return True, []
    masked, saved = _mask_protected(s)
    items = [
        _unmask(p, saved).strip()
        for p in re.split(r"\s*,\s*|\s+\band\b\s+|\s+\bor\b\s+", masked)
        if p.strip()
    ]
    parsed: list[Any] = []
    for item in items:
        ok, val = _parse_typed_value(item)
        if not ok:
            return False, []
        parsed.append(val)
    return True, parsed


_AMBIGUOUS_AGG_WORDS: tuple[str, ...] = (
    "sum",
    "total",
    "amount",
    "value",
    "largest",
    "max",
    "including",
    "also counts",
)


def _map_fact_phrase(phrase: str) -> str | None:
    cleaned = _OUTGOING_HINT_RE.sub("", phrase).strip()
    cleaned = re.sub(r"\s+", " ", cleaned)
    low = cleaned.lower().strip()

    # Literal keyword in text
    if re.fullmatch(
        r"(?:event\.[a-z0-9_.]+|f\.[a-z0-9_]+|account\.balance|txn\.[a-z0-9_]+|counterparty\.[a-z0-9_]+)",
        low,
    ):
        return low

    for pat, kw in _DIRECT_FACT_PHRASES:
        if pat.match(low):
            return kw

    has_sum_or_max = any(w in low for w in ("sum", "total", "largest", "max"))
    has_inc = "including" in low or "also counts" in low
    has_exc = "does not count" in low

    # Dynamic window features
    if not has_sum_or_max and not has_inc and "minutes since" not in low:
        m = re.search(
            r"(?:failed\s+to\s+log\s+in|(?:number|count)\s+of\s+(?:earlier\s+)?failed\s+logins?)\b.*?\bin\s+the\s+(\d+)\s+minutes\s+before",
            low,
        )
        if m:
            w = int(m.group(1))
            if "same device" in low and w == 30:
                return "f.dev_fail_30m"
            if w in (20, 30, 45, 60) and "same device" not in low:
                return f"f.failed_logins_{w}m"
            if w == 25 and "same device" not in low:
                return "f.failed_25m"

    if not has_sum_or_max and re.search(
        r"(?:different|distinct)\s+(?:mfs\s+)?agents?\b.*?\b90\s+minutes", low
    ) and not has_exc:
        return "f.agents_90m"

    if not any(w in low for w in _AMBIGUOUS_AGG_WORDS) and re.search(
        r"(?:number|count)\s+of\s+(?:earlier\s+)?bill\s+payments?\b.*?\b20\s+minutes", low
    ):
        return "f.bills_20m"

    m = re.search(
        r"\b(?:largest|max(?:imum)?)\s+(?:earlier\s+)?(?:card\s+payment\s+)?(?:amount\b.*?)?\b(\d+)\s+minutes",
        low,
    )
    if m and "card" in low:
        w = int(m.group(1))
        if w == 120 and not has_exc:
            return "f.card_max_120m"
        if w == 30 and not has_inc:
            return "f.card_max_30m"

    if not any(w in low for w in ("sum", "total", "largest", "max", "including", "also counts")) and re.search(
        r"(?:number|count)\s+of\s+(?:earlier\s+)?(?:small\s+card\s+payments?|card\s+payments?\b.*?(?:at\s+most|no\s+more\s+than)\s+100)\b.*?\b10\s+minutes",
        low,
    ):
        return "f.small_card_10m"

    if not any(w in low for w in (*_AMBIGUOUS_AGG_WORDS, "at most", "no more than")):
        m = re.search(
            r"(?:number|count)\s+of\s+(?:earlier\s+)?card\s+payments?\b.*?\b(\d+)\s+minutes",
            low,
        )
        if m:
            w = int(m.group(1))
            card_map = {
                5: "f.card_cnt_5m",
                10: "f.card_count_10m",
                15: "f.card_txn_15m",
                30: "f.card_30m",
            }
            if w in card_map:
                return card_map[w]

    if not has_inc and re.search(
        r"\b(?:largest|max(?:imum)?)\s+(?:earlier\s+)?(?:mfs\s+)?cash-?out\b.*?\b45\s+minutes",
        low,
    ):
        return "f.cash_max_45m"

    if not any(w in low for w in (*_AMBIGUOUS_AGG_WORDS, "same device", "different", "distinct", "agent")):
        m = re.search(
            r"(?:number|count)\s+of\s+(?:earlier\s+)?(?:mfs\s+)?cash-?outs?\b.*?\b(\d+)\s+minutes",
            low,
        )
        if m:
            w = int(m.group(1))
            if w == 60 and "customer" in low:
                return "f.cash_count_60m"
            if w == 10 and "customer" not in low:
                return "f.cashouts_10m"

    if not has_sum_or_max:
        m = re.search(
            r"(?:different|distinct)\s+(?:senders|accounts|payers)\b.*?(?:payee|counterparty)\b.*?\b(\d+)\s+minutes",
            low,
        )
        if m:
            w = int(m.group(1))
            if w == 15 and not has_exc:
                return "f.senders_15m"
            if w == 30 and not has_exc:
                return "f.cp_senders_30m"
            if w == 60:
                if has_inc:
                    return "f.senders_to_cp_60m"
                return "f.payers_60m"

    if not has_inc and re.search(
        r"(?:sum|total)\b.*?\btransfers?\s+or\s+logins?\b.*?\b60\s+minutes",
        low,
    ):
        return "f.cust_amt_60m"

    if not has_sum_or_max and not has_inc and re.search(
        r"(?:number|count)\s+of\s+(?:earlier\s+)?(?:transfers?\s+or\s+mfs\s+cash-?outs?|big\s+payments?)\b.*?\bsame\s+device\b.*?\b10000\b.*?\b60\s+minutes",
        low,
    ):
        return "f.dev_big_60m"

    if not has_sum_or_max and not has_inc and re.search(
        r"(?:different|distinct)\s+customers?\b.*?\bsame\s+device\b.*?\b60\s+minutes",
        low,
    ):
        return "f.dev_people_60m"

    if not has_sum_or_max and not has_inc and re.search(
        r"(?:different|distinct)\s+devices?\b.*?\bsame\s+customer\b.*?\b60\s+minutes",
        low,
    ):
        return "f.devices_60m"

    if not has_inc and re.search(
        r"(?:sum|total)\b.*?\btransfers?\b.*?(?:new\s+payees?|never\s+paid\s+before)\b.*?\b90\s+minutes",
        low,
    ):
        return "f.out_new_sum_90m"

    if not has_inc and re.search(
        r"\b(?:largest|max(?:imum)?)\s+(?:earlier\s+)?transfer\b.*?\b60\s+minutes",
        low,
    ):
        return "f.tr_max_60m"

    if not any(w in low for w in ("new payee", "never paid", "largest", "max", "number of", "count of")):
        m = re.search(
            r"(?:sum|total)\b.*?\boutgoing\s+payments?\b.*?\bin\s+the\s+(\d+)\s+minutes\s+before",
            low,
        )
        if m:
            w = int(m.group(1))
            if w == 30 and has_inc:
                return "f.out_sum_30m_inc"
            if not has_inc and w in (15, 30, 60, 90):
                return f"f.out_sum_{w}m"

    # Guard outgoing-payment count so sum/total/amount/value/max/inc NEVER miscompile as count
    if not any(w in low for w in (*_AMBIGUOUS_AGG_WORDS, "new payee", "never paid")):
        m = re.search(
            r"(?:number|count)\s+of\s+(?:earlier\s+)?outgoing\s+payments?\b.*?\bin\s+the\s+(\d+)\s+minutes\s+before",
            low,
        )
        if m:
            w = int(m.group(1))
            if w in (10, 15, 20, 25, 30):
                return f"f.out_count_{w}m"
            if w == 60:
                return "f.out_cnt_60m"

    return None


def _parse_leaf(clause: str) -> dict[str, Any] | None:
    s = _normalize_text_key(clause).rstrip("., ")
    low = s.lower()

    # 1. Special idiomatic predicates from Rule Language §1.7 & Night 0
    m_sim = re.fullmatch(
        r"(?:(?:the\s+)?customer(?:'s)?|their)\s+(?:latest\s+)?sim\s+(?:was\s+swapped|swap\s+was)\s+(\d+)\s+minutes\s+ago\s+or\s+less",
        low,
    )
    if m_sim:
        return {"fact": "f.mins_since_sim_swap", "op": "lte", "value": int(m_sim.group(1))}

    if re.fullmatch(
        r"(?:it(?:'s|\s+is)\s+a\s+transfer\s+to\s+)?(?:a\s+)?payee\s+(?:they|this\s+customer|the\s+customer)\s+(?:has|have)\s+never\s+paid\s+before",
        low,
    ):
        return {"fact": "counterparty.is_new", "op": "eq", "value": True}

    m_fail_logins = re.fullmatch(
        r"(?:the\s+)?customer\s+has\s+failed\s+to\s+log\s+in\s+(\d+)\s+or\s+more\s+times\s+in\s+the\s+(\d+)\s+minutes\s+before\s+(?:this\s+(?:event|one))",
        low,
    )
    if m_fail_logins:
        cnt, w = int(m_fail_logins.group(1)), int(m_fail_logins.group(2))
        if w in (20, 30, 45, 60):
            return {"fact": f"f.failed_logins_{w}m", "op": "gte", "value": cnt}
        if w == 25:
            return {"fact": "f.failed_25m", "op": "gte", "value": cnt}

    m_out_cnt = re.fullmatch(
        r"(?:the|this)\s+account\s+(?:has\s+)?already\s+(?:sent|made)\s+(?:(\d+)\s+or\s+more|at\s+least\s+(\d+))\s+outgoing\s+payments?\s*(?:\([^)]*\))?\s*in\s+the\s+(\d+)\s+minutes\s+before\s+this\s+one",
        low,
    )
    if m_out_cnt:
        cnt = int(m_out_cnt.group(1) or m_out_cnt.group(2))
        w = int(m_out_cnt.group(3))
        if w in (10, 15, 20, 25, 30):
            return {"fact": f"f.out_count_{w}m", "op": "gte", "value": cnt}
        if w == 60:
            return {"fact": "f.out_cnt_60m", "op": "gte", "value": cnt}

    # 1b. Idiomatic §1.7 enums & standalone booleans
    m_rail_by = re.fullmatch(
        r"(?:it(?:'s|\s+is)\s+)?(?:sent|transferred|paid)\s+(?:by|via|over)\s+(NPSB|BEFTN|RTGS|INTERNAL)",
        s,
        re.IGNORECASE,
    )
    if m_rail_by:
        return {"fact": "event.rail", "op": Operator.EQ.value, "value": m_rail_by.group(1).upper()}

    m_seg = re.fullmatch(
        r"(?:(?:the\s+)?customer\s+is\s+(?:an?\s+)?)(student|salaried|business|elderly|expat\s+family|general)(?:\s+customer)?",
        low,
    )
    if m_seg:
        return {"fact": "event.customer.segment", "op": Operator.EQ.value, "value": _PLAIN_SEGMENTS[m_seg.group(1)]}

    m_age = re.fullmatch(
        r"(?:the\s+)?customer\s+is\s+(?:aged\s+)?(60\s+or\s+(?:more|older)|18\s*(?:to|-)\s*25|26\s*(?:to|-)\s*35|36\s*(?:to|-)\s*45|46\s*(?:to|-)\s*59|60\+)",
        low,
    )
    if m_age:
        raw_age = m_age.group(1)
        if "60" in raw_age:
            band = "60+"
        elif "18" in raw_age:
            band = "18-25"
        elif "26" in raw_age:
            band = "26-35"
        elif "36" in raw_age:
            band = "36-45"
        else:
            band = "46-59"
        return {"fact": "event.customer.age_band", "op": Operator.EQ.value, "value": band}

    if re.fullmatch(r"(?:the\s+)?(?:payee|counterparty)\s+is\s+confirmed\s+fraud", low):
        return {"fact": "counterparty.confirmed_fraud", "op": Operator.EQ.value, "value": True}

    if re.fullmatch(r"(?:the\s+)?geo\s+is\s+(?:the\s+)?(?:customer's\s+)?home\s+geo", low):
        return {"fact": "txn.geo_is_home", "op": Operator.EQ.value, "value": True}

    if re.fullmatch(r"(?:the\s+)?login\s+(?:succeeded|worked)", low):
        return {"fact": "event.success", "op": Operator.EQ.value, "value": True}

    if re.fullmatch(r"(?:the\s+)?login\s+failed", low):
        return {"fact": "event.success", "op": Operator.EQ.value, "value": False}

    m_ev = re.fullmatch(
        r"(?:it(?:'s|\s+is)|this\s+(?:event|one)\s+is)\s+(?:an?\s+)?(login|device\s+change|sim\s+swap|password\s+reset|beneficiary\s+add|transfer|mfs\s+cash-?out|card\s+payment|bill\s+payment|salary\s+credit|incoming\s+remittance|analyst\s+verdict)",
        low,
    )
    if m_ev:
        return {"fact": "event.type", "op": Operator.EQ.value, "value": _PLAIN_EVENT_TYPES[m_ev.group(1)]}

    # 2. General structured comparison operators from §1.7
    # is_missing
    m_miss = re.fullmatch(r"(.+?)\s+is\s+missing(?:\s+or\s+null)?", s, re.IGNORECASE)
    if m_miss:
        fact = _map_fact_phrase(m_miss.group(1))
        if fact:
            return {"fact": fact, "op": Operator.IS_MISSING.value, "value": True}
        return None

    # contains_any
    m_ca = re.fullmatch(
        r"(.+?)\s+contains\s+any\s+of(?:\s+these)?(?:,\s*ignoring\s+case)?\s*:?\s*(.+)",
        s,
        re.IGNORECASE,
    )
    if m_ca:
        fact = _map_fact_phrase(m_ca.group(1))
        ok, vals = _parse_value_list(m_ca.group(2))
        if fact and ok and all(isinstance(v, str) for v in vals):
            return {"fact": fact, "op": Operator.CONTAINS_ANY.value, "value": vals}
        return None

    # not_in
    m_nin = re.fullmatch(
        r"(.+?)\s+is\s+(?:none|not\s+one)\s+of(?:\s+these)?\s*:?\s*(.+)",
        s,
        re.IGNORECASE,
    )
    if m_nin:
        fact = _map_fact_phrase(m_nin.group(1))
        ok, vals = _parse_value_list(m_nin.group(2))
        if fact and ok:
            return {"fact": fact, "op": Operator.NOT_IN.value, "value": vals}
        return None

    # in
    m_in = re.fullmatch(
        r"(.+?)\s+is\s+one\s+of(?:\s+these)?\s*:?\s*(.+)",
        s,
        re.IGNORECASE,
    )
    if m_in:
        fact = _map_fact_phrase(m_in.group(1))
        ok, vals = _parse_value_list(m_in.group(2))
        if fact and ok:
            return {"fact": fact, "op": Operator.IN.value, "value": vals}
        return None

    # neq
    m_neq = re.fullmatch(
        r"(.+?)\s+(?:is\s+not\s+equal\s+to|does\s+not\s+equal|is\s+something\s+other\s+than)\s+(.+)",
        s,
        re.IGNORECASE,
    )
    if m_neq:
        fact = _map_fact_phrase(m_neq.group(1))
        ok, val = _parse_typed_value(m_neq.group(2))
        if fact and ok:
            return {"fact": fact, "op": Operator.NEQ.value, "value": val}
        return None

    # Comparison operators: gte, lte, gt, lt (allow mismatched scalar types per §1.4 & §1.7)
    m_gte_post = re.fullmatch(r"(.+?)\s+is\s+(.+?)\s+or\s+more", s, re.IGNORECASE)
    if m_gte_post:
        fact = _map_fact_phrase(m_gte_post.group(1))
        ok, val = _parse_typed_value(m_gte_post.group(2))
        if fact and ok and val is not None:
            return {"fact": fact, "op": Operator.GTE.value, "value": val}
        return None

    m_gte_pre = re.fullmatch(r"(.+?)\s+is\s+at\s+least\s+(.+)", s, re.IGNORECASE)
    if m_gte_pre:
        fact = _map_fact_phrase(m_gte_pre.group(1))
        ok, val = _parse_typed_value(m_gte_pre.group(2))
        if fact and ok and val is not None:
            return {"fact": fact, "op": Operator.GTE.value, "value": val}
        return None

    m_lte_post = re.fullmatch(r"(.+?)\s+is\s+(.+?)\s+or\s+less", s, re.IGNORECASE)
    if m_lte_post:
        fact = _map_fact_phrase(m_lte_post.group(1))
        ok, val = _parse_typed_value(m_lte_post.group(2))
        if fact and ok and val is not None:
            return {"fact": fact, "op": Operator.LTE.value, "value": val}
        return None

    m_lte_pre = re.fullmatch(r"(.+?)\s+is\s+(?:no\s+more\s+than|at\s+most)\s+(.+)", s, re.IGNORECASE)
    if m_lte_pre:
        fact = _map_fact_phrase(m_lte_pre.group(1))
        ok, val = _parse_typed_value(m_lte_pre.group(2))
        if fact and ok and val is not None:
            return {"fact": fact, "op": Operator.LTE.value, "value": val}
        return None

    m_gt = re.fullmatch(r"(.+?)\s+is\s+more\s+than\s+(.+)", s, re.IGNORECASE)
    if m_gt:
        fact = _map_fact_phrase(m_gt.group(1))
        ok, val = _parse_typed_value(m_gt.group(2))
        if fact and ok and val is not None:
            return {"fact": fact, "op": Operator.GT.value, "value": val}
        return None

    m_lt = re.fullmatch(r"(.+?)\s+is\s+less\s+than\s+(.+)", s, re.IGNORECASE)
    if m_lt:
        fact = _map_fact_phrase(m_lt.group(1))
        ok, val = _parse_typed_value(m_lt.group(2))
        if fact and ok and val is not None:
            return {"fact": fact, "op": Operator.LT.value, "value": val}
        return None

    # eq: check explicit 'equals'/'is equal to' before 'is' so facts containing 'is'
    # (e.g. "whether the payee is confirmed fraud") do not split prematurely.
    for sep_pat in (r"\s+(?:equals|is\s+equal\s+to)\s+", r"\s+is\s+"):
        for m_sep in re.finditer(sep_pat, s, re.IGNORECASE):
            fact = _map_fact_phrase(s[: m_sep.start()])
            ok, val = _parse_typed_value(s[m_sep.end() :])
            if fact and ok and val is not None:
                return {"fact": fact, "op": Operator.EQ.value, "value": val}

    return None


def _parse_condition(text: str) -> dict[str, Any] | None:
    s = text.strip().rstrip(".,").strip()
    if not s:
        return None
    low = s.lower()

    # Empty lists
    if "empty list of conditions" in low:
        if low.startswith("all "):
            return {"all": []}
        if low.startswith("any "):
            return {"any": []}

    # Negation prefix — guard against outer ", and" / ", or" connectors (delegate to LLM)
    m_not = re.match(r"^it\s+is\s+not\s+the\s+case\s+that\s+(.+)$", s, re.IGNORECASE)
    if m_not:
        inner_raw = m_not.group(1)
        inner_masked, inner_saved = _mask_protected(inner_raw)
        inner_masked = _mask_list_clauses(inner_masked, inner_saved)
        if re.search(r",\s*(?:and|or)\b", inner_masked, re.IGNORECASE):
            return None
        if not re.match(
            r"^(?:both|either|all\s+of|any\s+(?:one\s+)?of|(?:two|three|four|five|\d+)\s+things)\b",
            inner_masked,
            re.IGNORECASE,
        ) and re.search(
            r"\s+(?:and|or)\b\s+(?!more\b|less\b|null\b)",
            inner_masked,
            re.IGNORECASE,
        ):
            return None
        inner = _parse_condition(inner_raw)
        return {"not": inner} if inner is not None else None

    # Explicit list headers: "all of these: ...", "three things come together: ..."
    m_all_hdr = re.match(
        r"^(?:(?:all\s+of\s+(?:these|the\s+following))|(?:(?:two|three|four|five|\d+)\s+things(?:\s+come\s+together)?))\s*:\s*(.+)$",
        s,
        re.IGNORECASE,
    )
    if m_all_hdr:
        masked, saved = _mask_protected(m_all_hdr.group(1))
        masked = _mask_list_clauses(masked, saved)
        raw_items = _split_top_level(
            masked,
            re.compile(r"(?:,\s*\band\b\s+|\s*,\s*)", re.IGNORECASE),
        )
        if len(raw_items) >= 2:
            children: list[dict[str, Any]] = []
            for item in raw_items:
                child = _parse_condition(_unmask(item, saved))
                if child is None:
                    return None
                children.append(child)
            return {"all": children}

    m_any_hdr = re.match(
        r"^any\s+(?:one\s+)?of\s+(?:these|the\s+following)\s*:\s*(.+)$",
        s,
        re.IGNORECASE,
    )
    if m_any_hdr:
        masked, saved = _mask_protected(m_any_hdr.group(1))
        masked = _mask_list_clauses(masked, saved)
        raw_items = _split_top_level(
            masked,
            re.compile(r"(?:,\s*\bor\b\s+|\s*,\s*)", re.IGNORECASE),
        )
        if len(raw_items) >= 2:
            children = []
            for item in raw_items:
                child = _parse_condition(_unmask(item, saved))
                if child is None:
                    return None
                children.append(child)
            return {"any": children}

    masked, saved = _mask_protected(s)
    masked = _mask_list_clauses(masked, saved)

    # Guard mixed boolean precedence ("either"/"both"/"it is not the case that" with outer ", and"/ ", or")
    has_outer_comma_and = bool(re.search(r",\s*\band\b(?!\s+on\s+top\s+of\s+both\s+of\s+those)", masked, re.IGNORECASE))
    has_outer_comma_or = bool(re.search(r",\s*\bor\b", masked, re.IGNORECASE))
    if has_outer_comma_and and has_outer_comma_or:
        return None
    if re.match(r"^(?:either|both)\s+", masked, re.IGNORECASE) and (has_outer_comma_and or has_outer_comma_or):
        return None
    if not re.search(r"\band\s+on\s+top\s+of\s+both\s+of\s+those\b", masked, re.IGNORECASE):
        if (has_outer_comma_and or has_outer_comma_or) and re.search(
            r"\b(?:either|both)\b",
            masked,
            re.IGNORECASE,
        ):
            return None
        if has_outer_comma_or and re.search(r"\bit\s+is\s+not\s+the\s+case\s+that\b", masked, re.IGNORECASE):
            return None

    # Top-level conjunctions ("and on top of both of those", ", and ", " and ")
    and_pat = re.compile(
        r"(?:,?\s*\band\s+on\s+top\s+of\s+both\s+of\s+those\s+|,\s*\band\s+|\s+\band\s+(?!on\s+top))",
        re.IGNORECASE,
    )
    strong_and = re.compile(
        r"(?:,?\s*\band\s+on\s+top\s+of\s+both\s+of\s+those\s+|,\s*\band\s+)",
        re.IGNORECASE,
    )
    # Check if this whole expression is a single "either A or B" (no outer strong_and)
    if re.match(r"^either\s+", masked, re.IGNORECASE):
        body = re.sub(r"^either\s+", "", masked, count=1, flags=re.IGNORECASE)
        or_parts = _split_top_level(
            body,
            re.compile(r"\s+\bor\b\s+(?!more\b|less\b|null\b)", re.IGNORECASE),
        )
        if len(or_parts) >= 2:
            children = []
            for part in or_parts:
                child = _parse_condition(_unmask(part, saved))
                if child is None:
                    return None
                children.append(child)
            return {"any": children}

    # Check "both A and B"
    if re.match(r"^both\s+", masked, re.IGNORECASE):
        body = re.sub(r"^both\s+", "", masked, count=1, flags=re.IGNORECASE)
        parts = _split_top_level(body, and_pat)
        if len(parts) >= 2:
            children = []
            for part in parts:
                child = _parse_condition(_unmask(part, saved))
                if child is None:
                    return None
                children.append(child)
            return {"all": children}

    # Split on ", and " / " and on top of both of those " first, then plain " and "
    strong_parts = _split_top_level(masked, strong_and)
    if len(strong_parts) >= 2:
        children = []
        for part in strong_parts:
            child = _parse_condition(_unmask(part, saved))
            if child is None:
                return None
            children.append(child)
        return {"all": children}

    plain_and_parts = _split_top_level(masked, re.compile(r"\s+\band\b\s+", re.IGNORECASE))
    if len(plain_and_parts) >= 2:
        children = []
        for part in plain_and_parts:
            child = _parse_condition(_unmask(part, saved))
            if child is None:
                return None
            children.append(child)
        return {"all": children}

    or_parts = _split_top_level(
        masked,
        re.compile(r"\s+\bor\b\s+(?!more\b|less\b|null\b)", re.IGNORECASE),
    )
    if len(or_parts) >= 2:
        children = []
        for part in or_parts:
            child = _parse_condition(_unmask(part, saved))
            if child is None:
                return None
            children.append(child)
        return {"any": children}

    return _parse_leaf(s)


def deterministic_parse_rule(text: str) -> tuple[dict[str, Any], str, str, bool, bool] | None:
    """Layer 1: Deterministically parse regular desk English into validated rule components."""
    extracted = _extract_outcome_and_condition(text)
    if extracted is None:
        return None
    cond_str, decision, reason, freeze, stop = extracted
    when = _parse_condition(cond_str)
    if when is None:
        return None
    try:
        return validate_compiled_payload(when, decision, reason, freeze, stop, strict_facts=True)
    except CompilationError:
        return None


# ---------------------------------------------------------------------------
# Layer 2: Async LLM Fallback (Groq openai/gpt-oss-20b -> Gemini 4 Hydrogen -> Gemini 3.5 Flash-Lite)
# ---------------------------------------------------------------------------

_SYSTEM_PROMPT = """You compile Night Watch fraud rules from spoken English into strict JSON.
Return ONLY a single JSON object with keys: "when", "then", "stop".
Schema:
{
  "when": <condition>,
  "then": {"decision": "APPROVE"|"HOLD"|"DECLINE", "reason": <reason>, "freeze": boolean},
  "stop": boolean
}
Allowed conditions:
- {"fact": "<keyword>", "op": "<op>", "value": <val>}
- {"all": [<condition>, ...]}  (empty list [] is true)
- {"any": [<condition>, ...]}  (empty list [] is false)
- {"not": <condition>}
Allowed operators (ONLY these 10):
- eq, neq: exact scalar match (strings case-sensitive; bool != int)
- gt, gte, lt, lte: numeric comparison (keep typed values as written, e.g. string "7000" stays "7000")
- in, not_in: list of scalar values (empty list allowed)
- contains_any: list of strings (case-insensitive NFC substring match)
- is_missing: true if missing or null (set "value": true)
Allowed reasons:
ACCOUNT_TAKEOVER, MULE_ACTIVITY, SOCIAL_ENGINEERING_SCAM, CARD_TESTING, DORMANT_REACTIVATION, NONE
Enums (ALWAYS emit exact UPPERCASE strings below):
- event.type: LOGIN, DEVICE_CHANGE, SIM_SWAP, PASSWORD_RESET, BENEFICIARY_ADD, TRANSFER, MFS_CASHOUT, CARD_TXN, BILL_PAY, SALARY_CREDIT, REMITTANCE_IN, ANALYST_VERDICT
- event.rail: NPSB, BEFTN, RTGS, INTERNAL
- event.entry_mode: ONLINE, POS
- event.verdict: FRAUD, LEGIT
- event.customer.segment: STUDENT, SALARIED, BUSINESS, ELDERLY, EXPAT_FAMILY, GENERAL (plain words like "the customer is elderly" -> event.customer.segment == "ELDERLY", NEVER age_band)
- event.customer.age_band: 18-25, 26-35, 36-45, 46-59, 60+ (only for explicit age phrases like "aged 60 or more")
Grouping rules:
- "it is not the case that A, and B" -> {"all": [{"not": A}, B]} (only negate whole group if explicitly "it is not the case that both A and B" / "all of these")
- "either A or B, and C" -> {"all": [{"any": [A, B]}, C]}
- "both A and B, or C" -> {"any": [{"all": [A, B]}, C]}

KEYWORD TABLE:
1) Current event fields (event.*):
- event.type, event.amount, event.account_id, event.geo, event.device_id, event.rail, event.memo
- event.customer.id, event.customer.segment, event.customer.age_band, event.customer.account_age_days, event.customer.last_active_days, event.customer.avg_monthly_out, event.customer.home_geo
- event.counterparty.account_id, event.counterparty.bank, event.counterparty.name, event.counterparty.first_seen
- event.agent_id, event.card_id, event.merchant.id, event.merchant.category, event.merchant.country, event.entry_mode, event.biller_category
- event.source, event.source_country, event.success, event.old_device_id, event.new_device_id, event.method
- event.beneficiary.account_id, event.beneficiary.bank, event.beneficiary.name, event.ref_seq, event.verdict

2) Built-in facts (DO NOT prefix with f. or event.):
- account.balance: available balance of account_id just before this event (money-out only)
- txn.hour: Dhaka hour 0-23 (money-out only)
- txn.geo_is_home: geo == customer.home_geo (money-out with geo only)
- txn.amount_pct_of_monthly_avg: floor(amount*100 / max(1, avg_monthly_out)) (money-out only)
- counterparty.is_new: first_seen is null (TRANSFER only)
- counterparty.first_seen_days: days ago in Dhaka calendar (TRANSFER only)
- counterparty.confirmed_fraud: payee confirmed fraud by analyst (TRANSFER only)
- counterparty.mins_since_beneficiary_add: full mins since customer added payee as beneficiary (TRANSFER only)

3) Windowed & history features (EXC = current event excluded; INC = current event included if qualifying):
- f.agents_90m: distinct event.agent_id in MFS_CASHOUT, key account_id, 90m, INC, 0 if none
- f.bills_20m: count BILL_PAY, key account_id, 20m, EXC, 0 if none
- f.card_30m: count CARD_TXN, key card_id, 30m, EXC, 0 if none
- f.card_cnt_5m: count CARD_TXN, key card_id, 5m, EXC, 0 if none
- f.card_count_10m: count CARD_TXN, key card_id, 10m, EXC, 0 if none
- f.card_max_120m: max amount in CARD_TXN, key card_id, 120m, INC, null if none
- f.card_max_30m: max amount in CARD_TXN, key card_id, 30m, EXC, null if none
- f.card_txn_15m: count CARD_TXN, key card_id, 15m, EXC, 0 if none
- f.cash_count_60m: count MFS_CASHOUT, key customer.id, 60m, EXC, 0 if none
- f.cash_max_45m: max amount in MFS_CASHOUT, key account_id, 45m, EXC, null if none
- f.cashouts_10m: count MFS_CASHOUT, key account_id, 10m, EXC, 0 if none
- f.cp_senders_30m: distinct event.account_id in TRANSFER, key counterparty.account_id, 30m, INC, 0 if none
- f.cust_amt_60m: sum amount in TRANSFER|LOGIN, key customer.id, 60m, EXC, 0 if none
- f.dev_big_60m: count TRANSFER|MFS_CASHOUT with amount >= 10000, key device_id, 60m, EXC, 0 if none
- f.dev_fail_30m: count LOGIN (success=false), key device_id, 30m, EXC, 0 if none
- f.dev_people_60m: distinct event.customer.id in LOGIN|TRANSFER, key device_id, 60m, EXC, 0 if none
- f.devices_60m: distinct event.device_id in LOGIN, key customer.id, 60m, EXC, 0 if none
- f.failed_25m: count LOGIN (success=false), key customer.id, 25m, EXC, 0 if none
- f.failed_logins_20m: count LOGIN (success=false), key customer.id, 20m, EXC, 0 if none
- f.failed_logins_30m: count LOGIN (success=false), key customer.id, 30m, EXC, 0 if none
- f.failed_logins_45m: count LOGIN (success=false), key customer.id, 45m, EXC, 0 if none
- f.failed_logins_60m: count LOGIN (success=false), key customer.id, 60m, EXC, 0 if none
- f.last_memo: event.memo of latest earlier TRANSFER, key account_id, EXC, null if none
- f.last_out_memo: event.memo of latest earlier TRANSFER|MFS_CASHOUT, key account_id, EXC, null if none
- f.last_reset_method: event.method of latest earlier PASSWORD_RESET, key customer.id, EXC, null if none
- f.mins_since_device_change: floor mins since latest DEVICE_CHANGE, key customer.id, EXC, null if none
- f.mins_since_fail: floor mins since latest LOGIN (success=false), key customer.id, EXC, null if none
- f.mins_since_login: floor mins since latest LOGIN (success=true), key customer.id, EXC, null if none
- f.mins_since_out: floor mins since latest TRANSFER|MFS_CASHOUT|CARD_TXN|BILL_PAY, key account_id, EXC, null if none
- f.mins_since_reset: floor mins since latest PASSWORD_RESET, key customer.id, EXC, null if none
- f.mins_since_sim_swap: floor mins since latest SIM_SWAP, key customer.id, EXC, null if none
- f.new_device: event.new_device_id of latest earlier DEVICE_CHANGE, key customer.id, EXC, null if none
- f.out_cnt_60m: count TRANSFER|MFS_CASHOUT|CARD_TXN|BILL_PAY, key account_id, 60m, EXC, 0 if none
- f.out_count_10m: count TRANSFER|MFS_CASHOUT|CARD_TXN|BILL_PAY, key account_id, 10m, EXC, 0 if none
- f.out_count_15m: count TRANSFER|MFS_CASHOUT|CARD_TXN|BILL_PAY, key account_id, 15m, EXC, 0 if none
- f.out_count_20m: count TRANSFER|MFS_CASHOUT|CARD_TXN|BILL_PAY, key account_id, 20m, EXC, 0 if none
- f.out_count_25m: count TRANSFER|MFS_CASHOUT|CARD_TXN|BILL_PAY, key account_id, 25m, EXC, 0 if none
- f.out_count_30m: count TRANSFER|MFS_CASHOUT|CARD_TXN|BILL_PAY, key account_id, 30m, EXC, 0 if none
- f.out_new_sum_90m: sum amount in TRANSFER where counterparty.first_seen is missing/null, key account_id, 90m, EXC, 0 if none
- f.out_sum_30m_inc: sum amount in TRANSFER|MFS_CASHOUT|CARD_TXN|BILL_PAY, key account_id, 30m, INC, 0 if none
- f.out_sum_15m: sum amount in TRANSFER|MFS_CASHOUT|CARD_TXN|BILL_PAY, key account_id, 15m, EXC, 0 if none
- f.out_sum_30m: sum amount in TRANSFER|MFS_CASHOUT|CARD_TXN|BILL_PAY, key account_id, 30m, EXC, 0 if none
- f.out_sum_60m: sum amount in TRANSFER|MFS_CASHOUT|CARD_TXN|BILL_PAY, key account_id, 60m, EXC, 0 if none
- f.out_sum_90m: sum amount in TRANSFER|MFS_CASHOUT|CARD_TXN|BILL_PAY, key account_id, 90m, EXC, 0 if none
- f.payers_60m: distinct event.account_id in TRANSFER, key counterparty.account_id, 60m, EXC, 0 if none
- f.senders_15m: distinct event.account_id in TRANSFER, key counterparty.account_id, 15m, INC, 0 if none
- f.senders_to_cp_60m: distinct event.account_id in TRANSFER, key counterparty.account_id, 60m, INC, 0 if none
- f.small_card_10m: count CARD_TXN with amount <= 100, key card_id, 10m, EXC, 0 if none
- f.tr_max_60m: max amount in TRANSFER, key account_id, 60m, EXC, null if none

CRITICAL: Never invent facts or windows outside this keyword table. If a valid rule mentions a concept (e.g. a risk score, credit score) or window (e.g. 7 minutes) not listed here, you MUST still compile it using "unknown.<snake_case_name>" (e.g. "unknown.credit_bureau_risk_score", "unknown.out_count_7m") — NEVER return UNCOMPILABLE for unknown concepts or windows. Return {"error": "UNCOMPILABLE"} ONLY if the input text is unintelligible gibberish or lacks a valid decision (approve/hold/decline)."""


def _strip_markdown_fences(raw: str) -> str:
    s = raw.strip()
    if s.startswith("```"):
        s = re.sub(r"^```[a-zA-Z0-9_-]*\s*", "", s, count=1)
        s = re.sub(r"\s*```$", "", s, count=1)
    return s.strip()


def _extract_json_object(raw_content: str) -> Any:
    cleaned = _strip_markdown_fences(raw_content)
    try:
        return json.loads(cleaned)
    except json.JSONDecodeError as first_exc:
        start = cleaned.find("{")
        end = cleaned.rfind("}")
        if start != -1 and end > start:
            try:
                return json.loads(cleaned[start : end + 1])
            except json.JSONDecodeError as inner_exc:
                raise CompilationError("LLM returned invalid JSON") from inner_exc
        raise CompilationError("LLM returned invalid JSON") from first_exc


def _parse_llm_json(raw_content: str) -> tuple[dict[str, Any], str, str, bool, bool]:
    data = _extract_json_object(raw_content)
    if not isinstance(data, dict) or "when" not in data or "then" not in data or "stop" not in data:
        raise CompilationError("LLM JSON missing required keys")
    then = data["then"]
    if not isinstance(then, dict):
        raise CompilationError("LLM 'then' must be an object")
    normalized_when = _normalize_ast_facts(data["when"])
    decision = then.get("decision")
    reason = then.get("reason")
    freeze = then.get("freeze", False) if "freeze" in then else False
    stop = data["stop"]
    try:
        return validate_compiled_payload(
            when=normalized_when,
            decision=decision,
            reason=reason,
            freeze=freeze,
            stop=stop,
            strict_facts=True,
        )
    except CompilationError as strict_exc:
        coerced_when = _coerce_unknown_facts_in_ast(normalized_when)
        if coerced_when is not None and coerced_when != normalized_when:
            fallback_payload = validate_compiled_payload(
                when=coerced_when,
                decision=decision,
                reason=reason,
                freeze=freeze,
                stop=stop,
                strict_facts=True,
            )
            raise UnknownFactCompilationError(str(strict_exc), fallback_payload) from strict_exc
        raise


async def _call_groq(
    text: str,
    client: httpx.AsyncClient,
    timeout: float | None = None,
) -> tuple[dict[str, Any], str, str, bool, bool]:
    if not settings.groq_api_key:
        raise CompilationError("GROQ_API_KEY not configured")
    req_timeout = settings.llm_timeout_seconds if timeout is None else timeout
    resp = await client.post(
        "https://api.groq.com/openai/v1/chat/completions",
        headers={"Authorization": f"Bearer {settings.groq_api_key}"},
        json={
            "model": "openai/gpt-oss-20b",
            "temperature": 0,
            "reasoning_effort": "medium",
            "response_format": {"type": "json_object"},
            "messages": [
                {"role": "system", "content": _SYSTEM_PROMPT},
                {"role": "user", "content": text},
            ],
        },
        timeout=req_timeout,
    )
    resp.raise_for_status()
    body = resp.json()
    content = body["choices"][0]["message"]["content"]
    return _parse_llm_json(content)


async def _call_gemini_model(
    text: str,
    client: httpx.AsyncClient,
    *,
    model: str,
    thinking_level: str,
    timeout: float | None = None,
) -> tuple[dict[str, Any], str, str, bool, bool]:
    if not settings.gemini_api_key:
        raise CompilationError("GEMINI_API_KEY not configured")
    resp = await client.post(
        f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent",
        params={"key": settings.gemini_api_key},
        json={
            "systemInstruction": {"parts": [{"text": _SYSTEM_PROMPT}]},
            "contents": [{"role": "user", "parts": [{"text": text}]}],
            "generationConfig": {
                "responseMimeType": "application/json",
                "thinkingConfig": {"thinkingLevel": thinking_level},
            },
        },
        timeout=settings.llm_timeout_seconds if timeout is None else timeout,
    )
    resp.raise_for_status()
    body = resp.json()
    content = body["candidates"][0]["content"]["parts"][0]["text"]
    return _parse_llm_json(content)


async def _call_gemini(
    text: str,
    client: httpx.AsyncClient,
    timeout: float | None = None,
    *,
    deadline: float | None = None,
) -> tuple[dict[str, Any], str, str, bool, bool]:
    unknown_fallback: tuple[dict[str, Any], str, str, bool, bool] | None = None
    try:
        return await _call_gemini_model(
            text,
            client,
            model="gemini-4-hydrogen",
            thinking_level="LOW",
            timeout=timeout,
        )
    except UnknownFactCompilationError as primary_unk:
        unknown_fallback = primary_unk.normalized_payload
        logger.warning(f"Gemini primary emitted unknown fact, retrying gemini-3.5-flash-lite: {primary_unk}")
    except Exception as primary_exc:
        logger.warning(f"Gemini primary (gemini-4-hydrogen) failed, retrying gemini-3.5-flash-lite: {primary_exc}")

    fb_timeout = timeout
    if deadline is not None:
        rem = max(0.01, deadline - asyncio.get_running_loop().time())
        fb_timeout = min(settings.llm_timeout_seconds, rem)
    try:
        return await _call_gemini_model(
            text,
            client,
            model="gemini-3.5-flash-lite",
            thinking_level="MINIMAL",
            timeout=fb_timeout,
        )
    except UnknownFactCompilationError as fb_unk:
        if unknown_fallback is None:
            unknown_fallback = fb_unk.normalized_payload
        raise UnknownFactCompilationError(str(fb_unk), unknown_fallback) from fb_unk
    except Exception:
        if unknown_fallback is not None:
            raise UnknownFactCompilationError(
                "Gemini primary unknown fact fallback after secondary error",
                unknown_fallback,
            )
        raise


async def _llm_compile_rule(
    text: str,
    http_client: httpx.AsyncClient,
) -> tuple[dict[str, Any], str, str, bool, bool]:
    total_budget = min(6.5, settings.llm_timeout_seconds * 3.0 + 0.05)
    loop = asyncio.get_running_loop()
    deadline = loop.time() + total_budget
    unknown_fallback: tuple[dict[str, Any], str, str, bool, bool] | None = None

    async def _attempt() -> tuple[dict[str, Any], str, str, bool, bool]:
        nonlocal unknown_fallback
        groq_rate_limited = False
        rem = max(0.01, deadline - loop.time())
        groq_timeout = min(settings.llm_timeout_seconds, 3.5, rem)
        try:
            return await _call_groq(text, http_client, timeout=groq_timeout)
        except UnknownFactCompilationError as groq_unk:
            unknown_fallback = groq_unk.normalized_payload
            logger.warning(f"Groq emitted unknown fact, checking Gemini for strict match: {groq_unk}")
        except httpx.HTTPStatusError as groq_http_exc:
            groq_rate_limited = groq_http_exc.response.status_code == 429
            logger.warning(f"Groq rule compilation failed, trying Gemini: {groq_http_exc}")
        except Exception as groq_exc:
            logger.warning(f"Groq rule compilation failed, trying Gemini: {groq_exc}")
        rem = max(0.01, deadline - loop.time())
        gem_primary_timeout = min(settings.llm_timeout_seconds, 1.8, rem)
        try:
            return await _call_gemini(
                text,
                http_client,
                timeout=gem_primary_timeout,
                deadline=deadline,
            )
        except UnknownFactCompilationError as gem_unk:
            if unknown_fallback is None:
                unknown_fallback = gem_unk.normalized_payload
            return unknown_fallback
        except Exception as gem_exc:
            if unknown_fallback is not None:
                return unknown_fallback
            rem = deadline - loop.time()
            if groq_rate_limited and rem > 0.6:
                await asyncio.sleep(0.35)
                rem2 = max(0.2, deadline - loop.time())
                try:
                    return await _call_groq(text, http_client, timeout=rem2)
                except UnknownFactCompilationError as retry_unk:
                    return retry_unk.normalized_payload
                except Exception:
                    pass
            logger.warning(f"Gemini rule compilation failed: {gem_exc}")
            raise CompilationError("Both Groq and Gemini compilation failed") from gem_exc

    try:
        return await asyncio.wait_for(_attempt(), timeout=total_budget)
    except TimeoutError as exc:
        if unknown_fallback is not None:
            return unknown_fallback
        raise CompilationError("LLM rule compilation exceeded time budget") from exc


async def _compile_single_rule(
    raw_rule: dict[str, Any],
    http_client: httpx.AsyncClient | None,
    llm_sem: asyncio.Semaphore | None = None,
) -> CompiledRule:
    if "when" in raw_rule and "then" in raw_rule:
        then = raw_rule["then"]
        when, decision, reason, freeze, stop = validate_compiled_payload(
            when=raw_rule["when"],
            decision=then.get("decision"),
            reason=then.get("reason"),
            freeze=then.get("freeze", False),
            stop=raw_rule.get("stop", True),
        )
        return CompiledRule(
            id=raw_rule["id"],
            priority=raw_rule["priority"],
            enabled=raw_rule["enabled"],
            when=when,
            decision=decision,
            reason=reason,
            freeze=freeze,
            stop=stop,
        )

    text = raw_rule.get("text", "")
    cache_key = _normalize_text_key(text)
    cached = _cache_get(cache_key)
    if cached is not None:
        when, decision, reason, freeze, stop = cached
        return CompiledRule(
            id=raw_rule["id"],
            priority=raw_rule["priority"],
            enabled=raw_rule["enabled"],
            when=when,
            decision=decision,
            reason=reason,
            freeze=freeze,
            stop=stop,
        )

    parsed = deterministic_parse_rule(text)
    if parsed is not None:
        _cache_put(cache_key, parsed)
        when, decision, reason, freeze, stop = parsed
        return CompiledRule(
            id=raw_rule["id"],
            priority=raw_rule["priority"],
            enabled=raw_rule["enabled"],
            when=when,
            decision=decision,
            reason=reason,
            freeze=freeze,
            stop=stop,
        )

    async def _run_llm() -> tuple[dict[str, Any], str, str, bool, bool]:
        if http_client is not None:
            return await _llm_compile_rule(text, http_client)
        async with httpx.AsyncClient(timeout=settings.llm_timeout_seconds) as temp_client:
            return await _llm_compile_rule(text, temp_client)

    if llm_sem is not None:
        async with llm_sem:
            result = await _run_llm()
    else:
        result = await _run_llm()

    _cache_put(cache_key, result)
    when, decision, reason, freeze, stop = result
    return CompiledRule(
        id=raw_rule["id"],
        priority=raw_rule["priority"],
        enabled=raw_rule["enabled"],
        when=when,
        decision=decision,
        reason=reason,
        freeze=freeze,
        stop=stop,
    )


async def compile_ruleset(
    raw_ruleset: dict[str, Any],
    http_client: httpx.AsyncClient | None = None,
) -> CompiledRuleset:
    """Compile all rules in a ruleset (deterministic first, concurrent LLM fallback)."""
    default_cfg = raw_ruleset["default"]
    raw_rules = raw_ruleset.get("rules", [])

    if raw_rules:
        llm_sem = asyncio.Semaphore(2)
        compiled_rules = list(
            await asyncio.gather(
                *(_compile_single_rule(r, http_client, llm_sem=llm_sem) for r in raw_rules)
            )
        )
    else:
        compiled_rules = []

    return CompiledRuleset(
        version=raw_ruleset["version"],
        default_decision=default_cfg["decision"],
        default_reason=default_cfg["reason"],
        rules=compiled_rules,
    )
