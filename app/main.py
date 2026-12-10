from contextlib import asynccontextmanager
import logging
import time
from typing import Any

import httpx
import orjson
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

from app.core.config import settings
from app.core.logging import configure_logging
from app.schemas.constants import EventType
from app.services import compiler
from app.services.compiler import CompilationError, CompiledRuleset
from app.services.pipeline import process_event
from app.services.state import SessionManager, SessionState
from app.services.validation import (
    ValidationError,
    parse_json_object,
    validate_envelope,
    validate_event_body,
)

configure_logging(settings.log_level)
logger = logging.getLogger("night_watch")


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


class FastORJSONResponse(JSONResponse):
    """JSON response serialized via orjson without FastAPI deprecation warning."""

    def render(self, content: Any) -> bytes:
        return orjson.dumps(content)


app = FastAPI(
    title="Night Watch",
    default_response_class=FastORJSONResponse,
    lifespan=lifespan,
)
app.state.session_manager = SessionManager()


@app.get("/health")
async def health() -> dict[str, str]:
    """Liveness check endpoint."""
    return {"status": "ok"}


@app.post(
    "/decide",
    openapi_extra={
        "requestBody": {
            "required": True,
            "content": {"application/json": {"schema": {"type": "object"}}},
        }
    },
)
async def decide(request: Request) -> FastORJSONResponse:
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

        http_client: httpx.AsyncClient | None = getattr(request.app.state, "http_client", None)
        precompiled: CompiledRuleset | CompilationError | None = None
        if event_type in (EventType.SESSION_START, EventType.RULES_UPDATE):
            should_precompile = existing is None or (
                payload["seq"] not in existing.processed
                and payload["seq"] >= existing.next_seq
            )
            if should_precompile:
                raw_rules = (
                    payload["config"]["rules"]
                    if event_type == EventType.SESSION_START
                    else payload["rules"]
                )
                try:
                    precompiled = await compiler.compile_ruleset(raw_rules, http_client)
                except CompilationError as exc:
                    precompiled = exc

        async def _handler(
            session: SessionState,
            event_payload: dict[str, Any],
        ) -> tuple[int, dict[str, Any], bool]:
            return await process_event(
                session,
                event_payload,
                http_client=http_client,
                precompiled=precompiled,
            )

        status_code, body = await session_manager.dispatch(payload, _handler)
        latency_ms = round((time.perf_counter() - start) * 1000.0, 2)
        logger.info(
            "Event processed",
            extra={"session_id": session_id, "seq": seq, "latency_ms": latency_ms},
        )
        return FastORJSONResponse(status_code=status_code, content=body)

    except ValidationError as exc:
        latency_ms = round((time.perf_counter() - start) * 1000.0, 2)
        logger.warning(
            f"Validation error: {exc.error_code.value}",
            extra={"session_id": session_id, "seq": seq, "latency_ms": latency_ms},
        )
        return FastORJSONResponse(
            status_code=exc.status_code,
            content={"error": exc.error_code.value},
        )
