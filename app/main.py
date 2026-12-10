from contextlib import asynccontextmanager
import logging
import time
from typing import Any

import httpx
from fastapi import FastAPI, Request
from fastapi.responses import ORJSONResponse

from app.core.config import settings
from app.core.logging import configure_logging
from app.schemas.constants import Decision, EventType, MONEY_IN_TYPES, Rail
from app.services.state import SessionManager, SessionState
from app.services.validation import (
    ValidationError,
    parse_json_object,
    validate_envelope,
    validate_event_body,
)

configure_logging(settings.log_level)
logger = logging.getLogger("night_watch")

_ACK_BODY: dict[str, Any] = {
    "decision": Decision.ACK.value,
    "reason_codes": ["NONE"],
    "matched_rules": [],
    "actions": [],
}


async def _handle_event(
    session: SessionState,
    payload: dict[str, Any],
) -> tuple[int, dict[str, Any], bool]:
    """Execute a validated, in-order event against isolated session state."""
    event_type = EventType(payload["type"])

    customer = payload.get("customer")
    if isinstance(customer, dict):
        cust_id = customer.get("id")
        for acct in session.accounts.values():
            if acct.customer_id == cust_id:
                acct.update_profile_from_customer(customer)

    session.events.append(payload)

    if event_type == EventType.RULES_UPDATE:
        rules_cfg = payload["rules"]
        session.ruleset = rules_cfg
        session.default_decision = dict(rules_cfg["default"])
        return 200, dict(_ACK_BODY), True

    if event_type in MONEY_IN_TYPES:
        account = session.accounts[payload["account_id"]]
        account.balance += payload["amount"]
        return (
            200,
            {
                "decision": Decision.APPROVE.value,
                "reason_codes": ["NONE"],
                "matched_rules": [],
                "actions": [],
                "balance_after": account.balance,
                "explanation": "Money credited.",
            },
            True,
        )

    if event_type in {
        EventType.TRANSFER,
        EventType.MFS_CASHOUT,
        EventType.CARD_TXN,
        EventType.BILL_PAY,
    }:
        account = session.accounts[payload["account_id"]]
        amount: int = payload["amount"]

        if account.frozen:
            return (
                200,
                {
                    "decision": Decision.DECLINE.value,
                    "reason_codes": ["ACCOUNT_FROZEN"],
                    "matched_rules": [],
                    "actions": [],
                    "balance_after": account.balance,
                    "explanation": "Account is frozen.",
                },
                True,
            )

        if account.balance < amount:
            return (
                200,
                {
                    "decision": Decision.DECLINE.value,
                    "reason_codes": ["INSUFFICIENT_FUNDS"],
                    "matched_rules": [],
                    "actions": [],
                    "balance_after": account.balance,
                    "explanation": "Insufficient available balance.",
                },
                True,
            )

        default_dec = session.default_decision["decision"]
        default_reason = session.default_decision["reason"]
        if default_dec == Decision.APPROVE.value:
            account.balance -= amount
            if event_type == EventType.TRANSFER and payload["rail"] == Rail.INTERNAL.value:
                receiver = session.accounts[payload["counterparty"]["account_id"]]
                receiver.balance += amount
        elif default_dec == Decision.HOLD.value:
            account.balance -= amount

        return (
            200,
            {
                "decision": default_dec,
                "reason_codes": [default_reason],
                "matched_rules": [],
                "actions": [],
                "balance_after": account.balance,
                "facts": {},
                "explanation": f"{default_dec} by default rule ({default_reason}).",
            },
            True,
        )

    return 200, dict(_ACK_BODY), True


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Manage shared async HTTP client and session manager lifecycle."""
    if not hasattr(app.state, "session_manager"):
        app.state.session_manager = SessionManager()
    app.state.http_client = httpx.AsyncClient(
        timeout=httpx.Timeout(settings.llm_timeout_seconds)
    )
    logger.info("Night Watch service started")
    try:
        yield
    finally:
        await app.state.http_client.aclose()
        logger.info("Night Watch service stopped")


app = FastAPI(
    title="Night Watch",
    default_response_class=ORJSONResponse,
    lifespan=lifespan,
)
app.state.session_manager = SessionManager()


@app.get("/health")
async def health() -> dict[str, str]:
    """Liveness check endpoint."""
    return {"status": "ok"}


@app.post("/decide")
async def decide(request: Request) -> ORJSONResponse:
    """Process one Night Watch event with manual 400 validation and OOO dispatch."""
    start = time.perf_counter()
    session_id: str | None = None
    seq: int | None = None

    try:
        raw_body = await request.body()
        payload = parse_json_object(raw_body)
        if isinstance(payload.get("session_id"), str):
            session_id = payload["session_id"]
        if isinstance(payload.get("seq"), int) and not isinstance(payload.get("seq"), bool):
            seq = payload["seq"]

        event_type = validate_envelope(payload)
        session_manager: SessionManager = request.app.state.session_manager
        existing = session_manager.get_session(payload["session_id"])
        session_accounts = existing.accounts if existing is not None else None
        validate_event_body(payload, event_type, session_accounts)

        if event_type == EventType.SESSION_START:
            session_manager.get_or_create_session(payload)

        status_code, body = await session_manager.dispatch(payload, _handle_event)
        latency_ms = round((time.perf_counter() - start) * 1000.0, 2)
        logger.info(
            "Event processed",
            extra={"session_id": session_id, "seq": seq, "latency_ms": latency_ms},
        )
        return ORJSONResponse(status_code=status_code, content=body)

    except ValidationError as exc:
        latency_ms = round((time.perf_counter() - start) * 1000.0, 2)
        logger.warning(
            f"Validation error: {exc.error_code.value}",
            extra={"session_id": session_id, "seq": seq, "latency_ms": latency_ms},
        )
        return ORJSONResponse(
            status_code=exc.status_code,
            content={"error": exc.error_code.value},
        )
