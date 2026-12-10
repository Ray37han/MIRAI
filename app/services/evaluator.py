from typing import Any
import unicodedata

from app.schemas.constants import Operator


def resolve_event_fact(fact_name: str, payload: dict[str, Any]) -> Any:
    """Resolve an event.<path> dotted reference from the current event payload."""
    path = fact_name[len("event.") :]
    cur: Any = payload
    for part in path.split("."):
        if not isinstance(cur, dict) or part not in cur:
            return None
        cur = cur[part]
    return cur


def _is_strict_number(val: Any) -> bool:
    return isinstance(val, (int, float)) and not isinstance(val, bool)


def _same_json_type(a: Any, b: Any) -> bool:
    if isinstance(a, bool) or isinstance(b, bool):
        return isinstance(a, bool) and isinstance(b, bool)
    if _is_strict_number(a) or _is_strict_number(b):
        return _is_strict_number(a) and _is_strict_number(b)
    return type(a) is type(b)


def _strict_equal(a: Any, b: Any) -> bool:
    return _same_json_type(a, b) and a == b


def _normalize_nfc_lower(text: str) -> str:
    return unicodedata.normalize("NFC", text).lower()


def evaluate_leaf(
    fact_name: str,
    op: str,
    expected: Any,
    payload: dict[str, Any],
    facts: dict[str, Any],
) -> bool:
    """Evaluate a single AST leaf comparison with strict Night Watch semantics."""
    actual = (
        resolve_event_fact(fact_name, payload)
        if fact_name.startswith("event.")
        else facts.get(fact_name)
    )

    if op == Operator.IS_MISSING.value:
        return actual is None

    if actual is None:
        return False

    if op == Operator.EQ.value:
        if expected is None or not _same_json_type(actual, expected):
            return False
        return actual == expected

    if op == Operator.NEQ.value:
        if expected is None or not _same_json_type(actual, expected):
            return False
        return actual != expected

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


def evaluate_condition(
    cond: dict[str, Any],
    payload: dict[str, Any],
    facts: dict[str, Any],
) -> bool:
    """Recursively evaluate a compiled rule condition AST."""
    if "fact" in cond:
        return evaluate_leaf(cond["fact"], cond["op"], cond.get("value"), payload, facts)
    if "all" in cond:
        return all(evaluate_condition(child, payload, facts) for child in cond["all"])
    if "any" in cond:
        return any(evaluate_condition(child, payload, facts) for child in cond["any"])
    if "not" in cond:
        return not evaluate_condition(cond["not"], payload, facts)
    return False
