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
    r"(?:,?\s*(?:and\s+)?(?:once that matches,?\s*)?(?:don't|do not)\s+check\s+any\s+further\s+rules\.?)",
    re.IGNORECASE,
)
_STOP_FALSE_RE = re.compile(
    r"(?:,?\s*(?:and\s+)?keep\s+checking\s+the\s+rest\.?)",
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

_DIRECT_FACT_PHRASES: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"^(?:the\s+)?(?:event\.?)?amount$"), "event.amount"),
    (re.compile(r"^(?:the\s+)?(?:event\s+)?type$"), "event.type"),
    (re.compile(r"^(?:the\s+)?(?:transfer\s+)?rail$"), "event.rail"),
    (re.compile(r"^(?:the\s+)?memo$"), "event.memo"),
    (re.compile(r"^(?:the\s+)?(?:event\s+)?geo$"), "event.geo"),
    (re.compile(r"^(?:the\s+)?device(?:\s+id)?$"), "event.device_id"),
    (re.compile(r"^(?:the\s+)?customer(?:'s)?\s+segment$"), "event.customer.segment"),
    (re.compile(r"^(?:the\s+)?customer(?:'s)?\s+age\s+band$"), "event.customer.age_band"),
    (re.compile(r"^(?:the\s+)?customer(?:'s)?\s+account\s+age(?:\s+in\s+days)?$"), "event.customer.account_age_days"),
    (re.compile(r"^(?:the\s+)?customer(?:'s)?\s+last\s+active\s+days$"), "event.customer.last_active_days"),
    (re.compile(r"^(?:the\s+)?customer(?:'s)?\s+home\s+(?:geo|city|district)$"), "event.customer.home_geo"),
    (re.compile(r"^(?:the\s+)?merchant(?:'s)?\s+category$"), "event.merchant.category"),
    (re.compile(r"^(?:the\s+)?merchant(?:'s)?\s+country$"), "event.merchant.country"),
    (re.compile(r"^(?:the\s+)?entry\s+mode$"), "event.entry_mode"),
    (re.compile(r"^(?:the\s+)?biller\s+category$"), "event.biller_category"),
    (re.compile(r"^(?:the\s+)?(?:payee|counterparty)(?:'s)?\s+bank$"), "event.counterparty.bank"),
    (re.compile(r"^(?:the\s+)?(?:payee|counterparty)(?:'s)?\s+name$"), "event.counterparty.name"),
    (re.compile(r"^(?:the\s+)?(?:payee|counterparty)(?:'s)?\s+account(?:\s+id)?$"), "event.counterparty.account_id"),
    (re.compile(r"^(?:the\s+)?(?:account(?:'s)?\s+)?available\s+balance$"), "account.balance"),
    (re.compile(r"^(?:the\s+)?dhaka\s+hour$"), "txn.hour"),
    (re.compile(r"^whether\s+(?:the\s+)?geo\s+is\s+(?:the\s+)?home\s+geo$"), "txn.geo_is_home"),
    (re.compile(r"^(?:the\s+)?amount\s+percent(?:age)?\s+of\s+monthly\s+average$"), "txn.amount_pct_of_monthly_avg"),
    (re.compile(r"^whether\s+the\s+payee\s+is\s+new$"), "counterparty.is_new"),
    (re.compile(r"^(?:the\s+)?days\s+since\s+(?:the\s+customer\s+)?first\s+paid\s+(?:this\s+)?payee$"), "counterparty.first_seen_days"),
    (re.compile(r"^whether\s+the\s+payee\s+is\s+confirmed\s+fraud$"), "counterparty.confirmed_fraud"),
    (re.compile(r"^(?:the\s+)?minutes\s+since\s+(?:this\s+)?payee\s+was\s+added\s+as\s+a?\s*beneficiary$"), "counterparty.mins_since_beneficiary_add"),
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


def _is_strict_number(val: Any) -> bool:
    return isinstance(val, (int, float)) and not isinstance(val, bool)


def validate_condition_ast(cond: Any, depth: int = 0) -> None:
    """Strictly validate a compiled condition AST against allowed schema & operators."""
    if depth > 10 or not isinstance(cond, dict) or len(cond) == 0:
        raise CompilationError("Invalid condition node")

    if "fact" in cond:
        fact = cond.get("fact")
        op = cond.get("op")
        if not isinstance(fact, str) or not fact:
            raise CompilationError("Invalid fact name")
        if not isinstance(op, str) or op not in ALLOWED_OPERATORS:
            raise CompilationError(f"Unsupported operator: {op}")
        if op != Operator.IS_MISSING.value and "value" not in cond:
            raise CompilationError(f"Missing value for operator {op}")
        val = cond.get("value")
        if op in (Operator.GT.value, Operator.GTE.value, Operator.LT.value, Operator.LTE.value):
            if not _is_strict_number(val):
                raise CompilationError(f"Numeric operator {op} requires number")
        elif op in (Operator.IN.value, Operator.NOT_IN.value):
            if not isinstance(val, list):
                raise CompilationError(f"List operator {op} requires list")
        elif op == Operator.CONTAINS_ANY.value:
            if not isinstance(val, list) or not all(isinstance(x, str) for x in val):
                raise CompilationError("contains_any requires list of strings")
        return

    if "all" in cond and len(cond) == 1:
        children = cond["all"]
        if not isinstance(children, list):
            raise CompilationError("'all' must be a list")
        for child in children:
            validate_condition_ast(child, depth + 1)
        return

    if "any" in cond and len(cond) == 1:
        children = cond["any"]
        if not isinstance(children, list):
            raise CompilationError("'any' must be a list")
        for child in children:
            validate_condition_ast(child, depth + 1)
        return

    if "not" in cond and len(cond) == 1:
        validate_condition_ast(cond["not"], depth + 1)
        return

    raise CompilationError("Unknown condition AST shape")


def validate_compiled_payload(
    when: Any,
    decision: Any,
    reason: Any,
    freeze: Any,
    stop: Any,
) -> tuple[dict[str, Any], str, str, bool, bool]:
    """Validate all compiled parts of a single rule."""
    validate_condition_ast(when)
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

    return re.sub(r"__[QP](\d+)__", _repl, text)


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
    m_str = re.fullmatch(r'the\s+string\s+"([^"]*)"', s, re.IGNORECASE)
    if m_str:
        return True, m_str.group(1)
    m_q = re.fullmatch(r'"([^"]*)"', s)
    if m_q:
        return True, m_q.group(1)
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


def _map_fact_phrase(phrase: str) -> str | None:
    cleaned = _OUTGOING_HINT_RE.sub("", phrase).strip()
    cleaned = re.sub(r"\s+", " ", cleaned)
    low = cleaned.lower().strip()

    # Literal keyword in text
    if re.fullmatch(r"(?:event\.[a-z0-9_.]+|f\.[a-z0-9_]+|account\.balance|txn\.[a-z0-9_]+|counterparty\.[a-z0-9_]+)", low):
        return low

    for pat, kw in _DIRECT_FACT_PHRASES:
        if pat.match(low):
            return kw

    # Dynamic window features
    m = re.search(
        r"failed\s+to\s+log\s+in\b.*?\bin\s+the\s+(\d+)\s+minutes\s+before",
        low,
    )
    if m:
        w = int(m.group(1))
        if w in (20, 30, 45, 60):
            return f"f.failed_logins_{w}m"
        if w == 25:
            return "f.failed_25m"

    m = re.search(
        r"outgoing\s+payments?.*?\bin\s+the\s+(\d+)\s+minutes\s+before",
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
        r"(.+?)\s+is\s+none\s+of(?:\s+these)?\s*:?\s*(.+)",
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
        r"(.+?)\s+(?:is\s+not\s+equal\s+to|is\s+something\s+other\s+than)\s+(.+)",
        s,
        re.IGNORECASE,
    )
    if m_neq:
        fact = _map_fact_phrase(m_neq.group(1))
        ok, val = _parse_typed_value(m_neq.group(2))
        if fact and ok:
            return {"fact": fact, "op": Operator.NEQ.value, "value": val}
        return None

    # Numeric comparisons: gte, lte, gt, lt
    m_gte_post = re.fullmatch(r"(.+?)\s+is\s+(.+?)\s+or\s+more", s, re.IGNORECASE)
    if m_gte_post:
        fact = _map_fact_phrase(m_gte_post.group(1))
        ok, val = _parse_typed_value(m_gte_post.group(2))
        if fact and ok and _is_strict_number(val):
            return {"fact": fact, "op": Operator.GTE.value, "value": val}
        return None

    m_gte_pre = re.fullmatch(r"(.+?)\s+is\s+at\s+least\s+(.+)", s, re.IGNORECASE)
    if m_gte_pre:
        fact = _map_fact_phrase(m_gte_pre.group(1))
        ok, val = _parse_typed_value(m_gte_pre.group(2))
        if fact and ok and _is_strict_number(val):
            return {"fact": fact, "op": Operator.GTE.value, "value": val}
        return None

    m_lte_post = re.fullmatch(r"(.+?)\s+is\s+(.+?)\s+or\s+less", s, re.IGNORECASE)
    if m_lte_post:
        fact = _map_fact_phrase(m_lte_post.group(1))
        ok, val = _parse_typed_value(m_lte_post.group(2))
        if fact and ok and _is_strict_number(val):
            return {"fact": fact, "op": Operator.LTE.value, "value": val}
        return None

    m_lte_pre = re.fullmatch(r"(.+?)\s+is\s+(?:no\s+more\s+than|at\s+most)\s+(.+)", s, re.IGNORECASE)
    if m_lte_pre:
        fact = _map_fact_phrase(m_lte_pre.group(1))
        ok, val = _parse_typed_value(m_lte_pre.group(2))
        if fact and ok and _is_strict_number(val):
            return {"fact": fact, "op": Operator.LTE.value, "value": val}
        return None

    m_gt = re.fullmatch(r"(.+?)\s+is\s+more\s+than\s+(.+)", s, re.IGNORECASE)
    if m_gt:
        fact = _map_fact_phrase(m_gt.group(1))
        ok, val = _parse_typed_value(m_gt.group(2))
        if fact and ok and _is_strict_number(val):
            return {"fact": fact, "op": Operator.GT.value, "value": val}
        return None

    m_lt = re.fullmatch(r"(.+?)\s+is\s+less\s+than\s+(.+)", s, re.IGNORECASE)
    if m_lt:
        fact = _map_fact_phrase(m_lt.group(1))
        ok, val = _parse_typed_value(m_lt.group(2))
        if fact and ok and _is_strict_number(val):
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
    s = text.strip().rstrip(".").strip()
    if not s:
        return None
    low = s.lower()

    # Empty lists
    if "empty list of conditions" in low:
        if low.startswith("all "):
            return {"all": []}
        if low.startswith("any "):
            return {"any": []}

    # Negation prefix
    m_not = re.match(r"^it\s+is\s+not\s+the\s+case\s+that\s+(.+)$", s, re.IGNORECASE)
    if m_not:
        inner = _parse_condition(m_not.group(1))
        return {"not": inner} if inner is not None else None

    # Explicit list headers: "all of these: ...", "three things come together: ..."
    m_all_hdr = re.match(
        r"^(?:(?:all\s+of\s+(?:these|the\s+following))|(?:(?:two|three|four|five|\d+)\s+things(?:\s+come\s+together)?))\s*:\s*(.+)$",
        s,
        re.IGNORECASE,
    )
    if m_all_hdr:
        masked, saved = _mask_protected(m_all_hdr.group(1))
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

    # Top-level conjunctions ("and on top of both of those", ", and ", " and ")
    # Note: do NOT split if wrapped directly by a single "either ... or ..." without top-level "and"
    and_pat = re.compile(
        r"(?:,?\s*\band\s+on\s+top\s+of\s+both\s+of\s+those\s+|,\s*\band\s+|\s+\band\s+(?!on\s+top))",
        re.IGNORECASE,
    )
    # Check if this whole expression is a single "either A or B" (no "and" outside the either/or branches)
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
    strong_and = re.compile(
        r"(?:,?\s*\band\s+on\s+top\s+of\s+both\s+of\s+those\s+|,\s*\band\s+)",
        re.IGNORECASE,
    )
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
        return validate_compiled_payload(when, decision, reason, freeze, stop)
    except CompilationError:
        return None


# ---------------------------------------------------------------------------
# Layer 2: Async LLM Fallback (Groq openai/gpt-oss-20b -> Gemini gemini-4-hydrogen)
# ---------------------------------------------------------------------------

_SYSTEM_PROMPT = """You compile Night Watch fraud rules from English into strict JSON.
Return ONLY a single JSON object with keys: "when", "then", "stop".
Schema:
{
  "when": <condition>,
  "then": {"decision": "APPROVE"|"HOLD"|"DECLINE", "reason": <reason>, "freeze": boolean},
  "stop": boolean
}
Allowed conditions:
- {"fact": "<keyword>", "op": "<op>", "value": <val>}
- {"all": [<condition>, ...]}
- {"any": [<condition>, ...]}
- {"not": <condition>}
Allowed operators (ONLY these 10):
eq, neq, gt, gte, lt, lte, in, not_in, contains_any, is_missing
Allowed reasons:
ACCOUNT_TAKEOVER, MULE_ACTIVITY, SOCIAL_ENGINEERING_SCAM, CARD_TESTING, DORMANT_REACTIVATION, NONE
Allowed event.* keywords:
event.type, event.amount, event.account_id, event.customer.id, event.customer.segment,
event.customer.age_band, event.customer.account_age_days, event.customer.last_active_days,
event.customer.avg_monthly_out, event.customer.home_geo, event.geo, event.device_id,
event.rail, event.memo, event.counterparty.account_id, event.counterparty.bank,
event.counterparty.name, event.counterparty.first_seen, event.agent_id, event.card_id,
event.merchant.id, event.merchant.category, event.merchant.country, event.entry_mode,
event.biller_category, event.source, event.source_country, event.success,
event.old_device_id, event.new_device_id, event.method, event.beneficiary.account_id,
event.beneficiary.bank, event.beneficiary.name, event.ref_seq, event.verdict
Allowed built-in facts:
account.balance, txn.hour, txn.geo_is_home, txn.amount_pct_of_monthly_avg,
counterparty.is_new, counterparty.first_seen_days, counterparty.confirmed_fraud,
counterparty.mins_since_beneficiary_add
Allowed f.* features:
f.agents_90m, f.bills_20m, f.card_30m, f.card_cnt_5m, f.card_count_10m,
f.card_max_120m, f.card_max_30m, f.card_txn_15m, f.cash_count_60m, f.cash_max_45m,
f.cashouts_10m, f.cp_senders_30m, f.cust_amt_60m, f.dev_big_60m, f.dev_fail_30m,
f.dev_people_60m, f.devices_60m, f.failed_25m, f.failed_logins_20m, f.failed_logins_30m,
f.failed_logins_45m, f.failed_logins_60m, f.last_memo, f.last_out_memo,
f.last_reset_method, f.mins_since_device_change, f.mins_since_fail, f.mins_since_login,
f.mins_since_out, f.mins_since_reset, f.mins_since_sim_swap, f.new_device, f.out_cnt_60m,
f.out_count_10m, f.out_count_15m, f.out_count_20m, f.out_count_25m, f.out_count_30m,
f.out_new_sum_90m, f.out_sum_30m_inc, f.out_sum_15m, f.out_sum_30m, f.out_sum_60m,
f.out_sum_90m, f.payers_60m, f.senders_15m, f.senders_to_cp_60m, f.small_card_10m,
f.tr_max_60m
CRITICAL: Never invent facts or windows outside this keyword table. If a rule mentions a concept or window not in the table, use "unknown.<name>"."""


def _parse_llm_json(raw_content: str) -> tuple[dict[str, Any], str, str, bool, bool]:
    data = json.loads(raw_content)
    if not isinstance(data, dict) or "when" not in data or "then" not in data or "stop" not in data:
        raise CompilationError("LLM JSON missing required keys")
    then = data["then"]
    if not isinstance(then, dict):
        raise CompilationError("LLM 'then' must be an object")
    return validate_compiled_payload(
        when=data["when"],
        decision=then.get("decision"),
        reason=then.get("reason"),
        freeze=bool(then.get("freeze", False)),
        stop=data["stop"],
    )


async def _call_groq(text: str, client: httpx.AsyncClient) -> tuple[dict[str, Any], str, str, bool, bool]:
    if not settings.groq_api_key:
        raise CompilationError("GROQ_API_KEY not configured")
    resp = await client.post(
        "https://api.groq.com/openai/v1/chat/completions",
        headers={"Authorization": f"Bearer {settings.groq_api_key}"},
        json={
            "model": "openai/gpt-oss-20b",
            "temperature": 0,
            "response_format": {"type": "json_object"},
            "messages": [
                {"role": "system", "content": _SYSTEM_PROMPT},
                {"role": "user", "content": text},
            ],
        },
        timeout=settings.llm_timeout_seconds,
    )
    resp.raise_for_status()
    body = resp.json()
    content = body["choices"][0]["message"]["content"]
    return _parse_llm_json(content)


async def _call_gemini(text: str, client: httpx.AsyncClient) -> tuple[dict[str, Any], str, str, bool, bool]:
    if not settings.gemini_api_key:
        raise CompilationError("GEMINI_API_KEY not configured")
    resp = await client.post(
        "https://generativelanguage.googleapis.com/v1beta/models/gemini-4-hydrogen:generateContent",
        params={"key": settings.gemini_api_key},
        json={
            "systemInstruction": {"parts": [{"text": _SYSTEM_PROMPT}]},
            "contents": [{"role": "user", "parts": [{"text": text}]}],
            "generationConfig": {
                "temperature": 0,
                "responseMimeType": "application/json",
            },
        },
        timeout=settings.llm_timeout_seconds,
    )
    resp.raise_for_status()
    body = resp.json()
    content = body["candidates"][0]["content"]["parts"][0]["text"]
    return _parse_llm_json(content)


async def _llm_compile_rule(
    text: str,
    http_client: httpx.AsyncClient,
) -> tuple[dict[str, Any], str, str, bool, bool]:
    try:
        return await _call_groq(text, http_client)
    except Exception as groq_exc:
        logger.warning(f"Groq rule compilation failed, trying Gemini: {groq_exc}")
    try:
        return await _call_gemini(text, http_client)
    except Exception as gem_exc:
        logger.warning(f"Gemini rule compilation failed: {gem_exc}")
        raise CompilationError("Both Groq and Gemini compilation failed") from gem_exc


async def _compile_single_rule(
    raw_rule: dict[str, Any],
    http_client: httpx.AsyncClient | None,
) -> CompiledRule:
    if "when" in raw_rule and "then" in raw_rule:
        then = raw_rule["then"]
        when, decision, reason, freeze, stop = validate_compiled_payload(
            when=raw_rule["when"],
            decision=then.get("decision"),
            reason=then.get("reason"),
            freeze=bool(then.get("freeze", False)),
            stop=bool(raw_rule.get("stop", True)),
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

    if http_client is not None:
        result = await _llm_compile_rule(text, http_client)
    else:
        async with httpx.AsyncClient(timeout=settings.llm_timeout_seconds) as temp_client:
            result = await _llm_compile_rule(text, temp_client)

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
        compiled_rules = list(
            await asyncio.gather(
                *(_compile_single_rule(r, http_client) for r in raw_rules)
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
