from enum import StrEnum


class EventType(StrEnum):
    """Supported Night Watch event types."""

    # Money-in
    SALARY_CREDIT = "SALARY_CREDIT"
    REMITTANCE_IN = "REMITTANCE_IN"

    # Money-out
    TRANSFER = "TRANSFER"
    MFS_CASHOUT = "MFS_CASHOUT"
    CARD_TXN = "CARD_TXN"
    BILL_PAY = "BILL_PAY"

    # Non-money
    SESSION_START = "SESSION_START"
    SESSION_END = "SESSION_END"
    RULES_UPDATE = "RULES_UPDATE"
    LOGIN = "LOGIN"
    DEVICE_CHANGE = "DEVICE_CHANGE"
    SIM_SWAP = "SIM_SWAP"
    PASSWORD_RESET = "PASSWORD_RESET"
    BENEFICIARY_ADD = "BENEFICIARY_ADD"
    ANALYST_VERDICT = "ANALYST_VERDICT"


MONEY_IN_TYPES: frozenset[EventType] = frozenset({
    EventType.SALARY_CREDIT,
    EventType.REMITTANCE_IN,
})

MONEY_OUT_TYPES: frozenset[EventType] = frozenset({
    EventType.TRANSFER,
    EventType.MFS_CASHOUT,
    EventType.CARD_TXN,
    EventType.BILL_PAY,
})

MONEY_TYPES: frozenset[EventType] = MONEY_IN_TYPES | MONEY_OUT_TYPES

NON_MONEY_TYPES: frozenset[EventType] = frozenset(EventType) - MONEY_TYPES


class Operator(StrEnum):
    """Allowed rule condition leaf operators."""

    EQ = "eq"
    NEQ = "neq"
    GT = "gt"
    GTE = "gte"
    LT = "lt"
    LTE = "lte"
    IN = "in"
    NOT_IN = "not_in"
    CONTAINS_ANY = "contains_any"
    IS_MISSING = "is_missing"


ALLOWED_OPERATORS: frozenset[str] = frozenset(Operator)


class ErrorCode(StrEnum):
    """Spec-defined HTTP error codes."""

    # 400 Bad Request
    MALFORMED_JSON = "MALFORMED_JSON"
    MISSING_FIELD = "MISSING_FIELD"
    INVALID_FIELD = "INVALID_FIELD"
    UNKNOWN_TYPE = "UNKNOWN_TYPE"
    UNKNOWN_SESSION = "UNKNOWN_SESSION"
    UNKNOWN_ACCOUNT = "UNKNOWN_ACCOUNT"

    # 409 Conflict
    PAYLOAD_MISMATCH = "PAYLOAD_MISMATCH"
    STALE_SEQ = "STALE_SEQ"

    # 422 Unprocessable Entity
    COMPILATION_FAILED = "COMPILATION_FAILED"


ERROR_HTTP_STATUS: dict[ErrorCode, int] = {
    ErrorCode.MALFORMED_JSON: 400,
    ErrorCode.MISSING_FIELD: 400,
    ErrorCode.INVALID_FIELD: 400,
    ErrorCode.UNKNOWN_TYPE: 400,
    ErrorCode.UNKNOWN_SESSION: 400,
    ErrorCode.UNKNOWN_ACCOUNT: 400,
    ErrorCode.PAYLOAD_MISMATCH: 409,
    ErrorCode.STALE_SEQ: 409,
    ErrorCode.COMPILATION_FAILED: 422,
}


class Rail(StrEnum):
    """Allowed TRANSFER rail values."""

    NPSB = "NPSB"
    BEFTN = "BEFTN"
    RTGS = "RTGS"
    INTERNAL = "INTERNAL"


class EntryMode(StrEnum):
    """Allowed CARD_TXN entry modes."""

    ONLINE = "ONLINE"
    POS = "POS"


class Verdict(StrEnum):
    """Allowed ANALYST_VERDICT verdicts."""

    FRAUD = "FRAUD"
    LEGIT = "LEGIT"


class CustomerSegment(StrEnum):
    """Allowed customer.segment values."""

    STUDENT = "STUDENT"
    SALARIED = "SALARIED"
    BUSINESS = "BUSINESS"
    ELDERLY = "ELDERLY"
    EXPAT_FAMILY = "EXPAT_FAMILY"
    GENERAL = "GENERAL"


class AgeBand(StrEnum):
    """Allowed customer.age_band values."""

    AGE_18_25 = "18-25"
    AGE_26_35 = "26-35"
    AGE_36_45 = "36-45"
    AGE_46_59 = "46-59"
    AGE_60_PLUS = "60+"


class Decision(StrEnum):
    """Allowed decision values."""

    APPROVE = "APPROVE"
    HOLD = "HOLD"
    DECLINE = "DECLINE"
    ACK = "ACK"


RULE_DECISIONS: frozenset[str] = frozenset({
    Decision.APPROVE,
    Decision.HOLD,
    Decision.DECLINE,
})

