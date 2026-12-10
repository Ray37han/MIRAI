from contextlib import asynccontextmanager
import logging

import httpx
from fastapi import FastAPI, Request
from fastapi.responses import ORJSONResponse

from app.core.config import settings
from app.core.logging import configure_logging

configure_logging(settings.log_level)
logger = logging.getLogger("night_watch")


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Manage shared async HTTP client lifecycle."""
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


@app.get("/health")
async def health() -> dict[str, str]:
    """Liveness check endpoint."""
    return {"status": "ok"}


@app.post("/decide")
async def decide(request: Request) -> ORJSONResponse:
    """Stub decision endpoint accepting raw Request (manual validation per spec)."""
    _ = request
    return ORJSONResponse(status_code=501, content={"error": "NOT_IMPLEMENTED"})
