# MIRAI — Night Watch Fraud Rule Engine

Real-time banking fraud detection and rule evaluation service built for **Night Watch** (Byte City AI Hackathon · RUET CSE Fest 2K27).

- **Live Deployment:** `https://api-mirai.onrender.com`
- **Health Check:** `GET https://api-mirai.onrender.com/health` → `{"status": "ok"}`
- **Decision Endpoint:** `POST https://api-mirai.onrender.com/decide`

---

## Architecture

Each incoming event flows through a deterministic, single-worker (`--workers 1`) async pipeline with per-session isolation:

```text
POST /decide (raw JSON)
  │
  ├─► 1. Validation (app/services/validation.py)
  │      Strict schema/type/range checks -> 400 {error} without consuming seq
  │
  ├─► 2. Session Ordering & Idempotency (app/services/state.py)
  │      • Per-session asyncio.Lock + asyncio.Condition (zero cross-session blocking)
  │      • Out-of-order seq buffering with configurable gap_timeout_ms
  │      • Canonical payload hash (excluding received_at) -> cached replay or 409 PAYLOAD_MISMATCH
  │      • Late arrivals after skipped gap -> 409 STALE_SEQ
  │
  ├─► 3. Hybrid English Rule Compiler (app/services/compiler.py)
  │      • Layer 1: Deterministic English parser (<1 ms) + LRU cache
  │      • Layer 2: Async LLM fallback within <=6.5 s total budget:
  │                 Groq (openai/gpt-oss-20b) -> Gemini (gemini-4-hydrogen -> gemini-3.5-flash-lite)
  │      • Validates AST against full keyword table; coerces out-of-table concepts to unknown.*
  │      • Uncompilable rulesets -> 422 COMPILATION_FAILED (consumes seq, preserves fallback)
  │
  ├─► 4. Feature Extraction & AST Evaluation (features.py + evaluator.py)
  │      • All 8 built-in facts + 49 windowed f.* features over [t - W, t] (exact integer math)
  │      • Strict JSON typing (bool != int), Unicode NFC case-insensitive contains_any
  │      • Priority + ascending rule-id tie-breaking; strictest decision wins (DECLINE > HOLD > APPROVE)
  │      • reason_codes populated strictly from matched rules matching the winning decision
  │
  └─► 5. Ledger, Hold Capacity & Verdicts (app/services/pipeline.py)
         • Frozen account & insufficient funds guards (money-in always credits & approves)
         • Asia/Dhaka clock-hour hold capacity (overflow -> APPROVE / HOLD_CAPACITY_EXCEEDED)
         • Atomic internal-transfer debit/credit, permanent FREEZE, and ANALYST_VERDICT resolution
```

---

## API Reference

| Endpoint | Method | Success | Error Codes |
|---|---|---|---|
| `/health` | `GET` | `200 {"status": "ok"}` | — |
| `/decide` | `POST` | `200` decision / ACK JSON | `400` (`MALFORMED_JSON`, `MISSING_FIELD`, `INVALID_FIELD`, `UNKNOWN_TYPE`, `UNKNOWN_SESSION`, `UNKNOWN_ACCOUNT`) · `409` (`PAYLOAD_MISMATCH`, `STALE_SEQ`) · `422` (`COMPILATION_FAILED`) |

---

## Repository Structure

```text
.
├── app/
│   ├── main.py                 # FastAPI app, FastORJSONResponse, /health, /decide
│   ├── core/
│   │   ├── config.py           # Environment-backed settings
│   │   └── logging.py          # Structured JSON logging
│   ├── schemas/
│   │   └── constants.py        # Event types, enums, operators, error codes
│   └── services/
│       ├── compiler.py         # Hybrid deterministic + LLM rule compiler & LRU cache
│       ├── evaluator.py        # Strict-type condition AST evaluator
│       ├── features.py         # 8 built-in facts + 49 windowed f.* extractors
│       ├── pipeline.py         # Decision pipeline, ledger, Dhaka hold capacity, verdicts
│       ├── state.py            # Per-session state, OOO seq barrier, idempotency cache
│       └── validation.py       # Strict raw-JSON payload validator
├── tests/                      # Unit, feature-matrix, compiler, edge-case & concurrency tests
├── pyproject.toml              # Python 3.12+ dependencies & pytest config
├── uv.lock                     # Locked dependency graph
├── render.yaml                 # Render single-worker deployment blueprint
├── Procfile                    # Uvicorn single-worker start command
└── .env.example                # Required environment variable template
```

---

## Configuration

Copy `.env.example` to `.env` for local development (never commit `.env`):

| Variable | Default | Description |
|---|---|---|
| `GROQ_API_KEY` | `""` | Groq API key for primary LLM fallback (`openai/gpt-oss-20b`) |
| `GEMINI_API_KEY` | `""` | Google Gemini API key for secondary fallback (`gemini-4-hydrogen` / `gemini-3.5-flash-lite`) |
| `GAP_TIMEOUT_MS` | `1500` | Default out-of-order gap wait timeout (overridden per session by `SESSION_START`) |
| `LLM_TIMEOUT_SECONDS` | `3.5` | Per-tier LLM request timeout (capped inside `6.5s` total budget) |
| `LOG_LEVEL` | `INFO` | Logging verbosity (`DEBUG`, `INFO`, `WARNING`, `ERROR`, `CRITICAL`) |

---

## Local Setup & Testing

Requires Python 3.12+ and [`uv`](https://docs.astral.sh/uv/).

```bash
# Install dependencies
uv sync

# Run server (strictly single-worker for in-memory session state)
uv run uvicorn app.main:app --host 0.0.0.0 --port 8000 --workers 1

# Run full test suite
uv run pytest -v
```

> Note: `tests/test_night0.py` automatically skips if the contest companion file `Essentials/Night_Watch_Night_0.json` is not present locally.

---

## Deployment

Configured for single-worker deployment on Render via `render.yaml` and `Procfile`:

```bash
uv run uvicorn app.main:app --host 0.0.0.0 --port $PORT --workers 1
```
