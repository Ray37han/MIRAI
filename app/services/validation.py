from collections.abc import Container
from datetime import date, datetime
import re
from typing import Any

import orjson

from app.schemas.constants import (
    AgeBand,
    CustomerSegment,
    EntryMode,
    ErrorCode,
    EventType,
    MONEY_TYPES,
    RULE_DECISIONS,
    Rail,
    Verdict,
)

_TS_PATTERN = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:Z|[+-]\d{2}:\d{2})$")
_DATE_PATTERN = re.compile(r"^\d{4}-\d{2}-\d{2}$")

_ENVELOPE_FIELDS = ("session_id", "seq", "type", "ts", "received_at")
_CUSTOMER_FIELDS = (
    "id",
    "segment",
    "age_band",
    "account_age_days",
    "last_active_days",
    "avg_monthly_out",
    "home_geo",
)
_CONFIG_FIELDS = (
    "night_start",
    "night_end",
    "hold_capacity_per_hour",
    "gap_timeout_ms",
    "accounts",
    "rules",
)


class ValidationError(Exception):
    """Spec-defined validation failure that must not mutate state or consume seq."""

    def __init__(self, status_code: int, error_code: ErrorCode) -> None:
        super().__init__(error_code.value)
        self.status_code = status_code
        self.error_code = error_code


def _fail(error_code: ErrorCode, status_code: int = 400) -> ValidationError:
    return ValidationError(status_code=status_code, error_code=error_code)


def _is_strict_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_non_empty_str(value: Any) -> bool:
    return isinstance(value, str) and len(value.strip()) > 0


def _require_fields(obj: dict[str, Any], fields: tuple[str, ...]) -> None:
    for field in fields:
        if field not in obj or obj[field] is None:
            raise _fail(ErrorCode.MISSING_FIELD)


def _require_dict(obj: dict[str, Any], key: str) -> dict[str, Any]:
    if key not in obj or obj[key] is None:
        raise _fail(ErrorCode.MISSING_FIELD)
    val = obj[key]
    if not isinstance(val, dict):
        raise _fail(ErrorCode.INVALID_FIELD)
    return val


def _validate_timestamp(value: Any) -> None:
    if not isinstance(value, str) or not _TS_PATTERN.match(value):
        raise _fail(ErrorCode.INVALID_FIELD)
    try:
        datetime.fromisoformat(value)
    except ValueError as exc:
        raise _fail(ErrorCode.INVALID_FIELD) from exc


def _validate_date(value: Any) -> None:
    if not isinstance(value, str) or not _DATE_PATTERN.match(value):
        raise _fail(ErrorCode.INVALID_FIELD)
    try:
        date.fromisoformat(value)
    except ValueError as exc:
        raise _fail(ErrorCode.INVALID_FIELD) from exc


def _validate_non_empty_str(value: Any) -> None:
    if not _is_non_empty_str(value):
        raise _fail(ErrorCode.INVALID_FIELD)


def _validate_non_negative_int(value: Any) -> None:
    if not _is_strict_int(value) or value < 0:
        raise _fail(ErrorCode.INVALID_FIELD)


def _validate_positive_int(value: Any) -> None:
    if not _is_strict_int(value) or value <= 0:
        raise _fail(ErrorCode.INVALID_FIELD)


def _validate_enum(value: Any, enum_cls: type) -> None:
    if not isinstance(value, str):
        raise _fail(ErrorCode.INVALID_FIELD)
    try:
        enum_cls(value)
    except ValueError as exc:
        raise _fail(ErrorCode.INVALID_FIELD) from exc


def _validate_customer(payload: dict[str, Any]) -> None:
    customer = _require_dict(payload, "customer")
    _require_fields(customer, _CUSTOMER_FIELDS)
    _validate_non_empty_str(customer["id"])
    _validate_enum(customer["segment"], CustomerSegment)
    _validate_enum(customer["age_band"], AgeBand)
    _validate_non_negative_int(customer["account_age_days"])
    _validate_non_negative_int(customer["last_active_days"])
    _validate_non_negative_int(customer["avg_monthly_out"])
    _validate_non_empty_str(customer["home_geo"])


def _validate_ruleset(rules_obj: dict[str, Any]) -> None:
    _require_fields(rules_obj, ("version", "default", "rules"))
    if not isinstance(rules_obj["version"], str):
        raise _fail(ErrorCode.INVALID_FIELD)
    default_block = _require_dict(rules_obj, "default")
    _require_fields(default_block, ("decision", "reason"))
    if default_block["decision"] not in RULE_DECISIONS:
        raise _fail(ErrorCode.INVALID_FIELD)
    _validate_non_empty_str(default_block["reason"])

    rules_list = rules_obj["rules"]
    if not isinstance(rules_list, list):
        raise _fail(ErrorCode.INVALID_FIELD)
    for item in rules_list:
        if not isinstance(item, dict):
            raise _fail(ErrorCode.INVALID_FIELD)
        _require_fields(item, ("id", "priority", "enabled", "text"))
        _validate_non_empty_str(item["id"])
        if not _is_strict_int(item["priority"]):
            raise _fail(ErrorCode.INVALID_FIELD)
        if not isinstance(item["enabled"], bool):
            raise _fail(ErrorCode.INVALID_FIELD)
        if not isinstance(item["text"], str):
            raise _fail(ErrorCode.INVALID_FIELD)


def _validate_config(payload: dict[str, Any]) -> None:
    config = _require_dict(payload, "config")
    _require_fields(config, _CONFIG_FIELDS)
    _validate_timestamp(config["night_start"])
    _validate_timestamp(config["night_end"])
    _validate_non_negative_int(config["hold_capacity_per_hour"])
    _validate_positive_int(config["gap_timeout_ms"])

    accounts = config["accounts"]
    if not isinstance(accounts, list):
        raise _fail(ErrorCode.INVALID_FIELD)
    for acct in accounts:
        if not isinstance(acct, dict):
            raise _fail(ErrorCode.INVALID_FIELD)
        _require_fields(acct, ("account_id", "customer_id", "balance"))
        _validate_non_empty_str(acct["account_id"])
        _validate_non_empty_str(acct["customer_id"])
        _validate_non_negative_int(acct["balance"])

    rules = _require_dict(config, "rules")
    _validate_ruleset(rules)


def _validate_optional_memo(payload: dict[str, Any]) -> None:
    if "memo" in payload and payload["memo"] is not None and not isinstance(payload["memo"], str):
        raise _fail(ErrorCode.INVALID_FIELD)


def parse_json_object(raw_body: bytes) -> dict[str, Any]:
    """Decode raw request bytes into a JSON object, raising 400 MALFORMED_JSON on failure."""
    try:
        parsed = orjson.loads(raw_body)
    except (orjson.JSONDecodeError, ValueError) as exc:
        raise _fail(ErrorCode.MALFORMED_JSON) from exc
    if not isinstance(parsed, dict):
        raise _fail(ErrorCode.MALFORMED_JSON)
    return parsed


def validate_envelope(payload: dict[str, Any]) -> EventType:
    """Validate envelope fields shared across all events."""
    _require_fields(payload, _ENVELOPE_FIELDS)

    raw_type = payload["type"]
    if not isinstance(raw_type, str):
        raise _fail(ErrorCode.INVALID_FIELD)
    try:
        event_type = EventType(raw_type)
    except ValueError as exc:
        raise _fail(ErrorCode.UNKNOWN_TYPE) from exc

    _validate_non_empty_str(payload["session_id"])
    _validate_positive_int(payload["seq"])
    _validate_timestamp(payload["ts"])
    _validate_timestamp(payload["received_at"])
    return event_type


def validate_event_body(
    payload: dict[str, Any],
    event_type: EventType,
    session_accounts: Container[str] | None,
) -> None:
    """Validate session existence, type-specific fields, and account existence."""
    if event_type != EventType.SESSION_START and session_accounts is None:
        raise _fail(ErrorCode.UNKNOWN_SESSION)

    if event_type == EventType.SESSION_START:
        _validate_config(payload)
        return

    if event_type == EventType.SESSION_END:
        return

    if event_type == EventType.RULES_UPDATE:
        rules = _require_dict(payload, "rules")
        _validate_ruleset(rules)
        return

    if event_type == EventType.ANALYST_VERDICT:
        _require_fields(payload, ("ref_seq", "verdict"))
        _validate_positive_int(payload["ref_seq"])
        _validate_enum(payload["verdict"], Verdict)
        return

    # All remaining events require customer
    _validate_customer(payload)

    if event_type == EventType.SIM_SWAP:
        return

    if event_type == EventType.LOGIN:
        _require_fields(payload, ("device_id", "geo", "success"))
        _validate_non_empty_str(payload["device_id"])
        _validate_non_empty_str(payload["geo"])
        if not isinstance(payload["success"], bool):
            raise _fail(ErrorCode.INVALID_FIELD)
        return

    if event_type == EventType.DEVICE_CHANGE:
        _require_fields(payload, ("old_device_id", "new_device_id"))
        _validate_non_empty_str(payload["old_device_id"])
        _validate_non_empty_str(payload["new_device_id"])
        return

    if event_type == EventType.PASSWORD_RESET:
        _require_fields(payload, ("device_id", "method"))
        _validate_non_empty_str(payload["device_id"])
        _validate_non_empty_str(payload["method"])
        return

    if event_type == EventType.BENEFICIARY_ADD:
        ben = _require_dict(payload, "beneficiary")
        _require_fields(ben, ("account_id", "bank", "name"))
        _validate_non_empty_str(ben["account_id"])
        _validate_non_empty_str(ben["bank"])
        if not isinstance(ben["name"], str):
            raise _fail(ErrorCode.INVALID_FIELD)
        return

    if event_type in MONEY_TYPES:
        _require_fields(payload, ("account_id", "amount"))
        _validate_non_empty_str(payload["account_id"])
        _validate_positive_int(payload["amount"])

        if event_type == EventType.SALARY_CREDIT:
            _require_fields(payload, ("source",))
            _validate_non_empty_str(payload["source"])
        elif event_type == EventType.REMITTANCE_IN:
            _require_fields(payload, ("source_country",))
            _validate_non_empty_str(payload["source_country"])
        elif event_type == EventType.BILL_PAY:
            _require_fields(payload, ("biller_category",))
            _validate_non_empty_str(payload["biller_category"])
        elif event_type == EventType.MFS_CASHOUT:
            _require_fields(payload, ("agent_id", "geo"))
            _validate_non_empty_str(payload["agent_id"])
            _validate_non_empty_str(payload["geo"])
            _validate_optional_memo(payload)
        elif event_type == EventType.CARD_TXN:
            _require_fields(payload, ("card_id", "merchant", "entry_mode"))
            _validate_non_empty_str(payload["card_id"])
            _validate_enum(payload["entry_mode"], EntryMode)
            merchant = _require_dict(payload, "merchant")
            _require_fields(merchant, ("id", "category", "country"))
            _validate_non_empty_str(merchant["id"])
            _validate_non_empty_str(merchant["category"])
            _validate_non_empty_str(merchant["country"])
        elif event_type == EventType.TRANSFER:
            _require_fields(payload, ("rail", "device_id", "geo", "counterparty"))
            _validate_enum(payload["rail"], Rail)
            _validate_non_empty_str(payload["device_id"])
            _validate_non_empty_str(payload["geo"])
            _validate_optional_memo(payload)
            cp = _require_dict(payload, "counterparty")
            _require_fields(cp, ("account_id", "bank", "name"))
            if "first_seen" not in cp:
                raise _fail(ErrorCode.MISSING_FIELD)
            _validate_non_empty_str(cp["account_id"])
            _validate_non_empty_str(cp["bank"])
            if not isinstance(cp["name"], str):
                raise _fail(ErrorCode.INVALID_FIELD)
            if cp["first_seen"] is not None:
                _validate_date(cp["first_seen"])

        # Account existence checks after structural & field validation
        assert session_accounts is not None
        if payload["account_id"] not in session_accounts:
            raise _fail(ErrorCode.UNKNOWN_ACCOUNT)
        if event_type == EventType.TRANSFER and payload["rail"] == Rail.INTERNAL:
            if payload["counterparty"]["account_id"] not in session_accounts:
                raise _fail(ErrorCode.UNKNOWN_ACCOUNT)
