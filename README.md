# MIRAI — Night Watch Fraud Rule Engine

![Python](https://img.shields.io/badge/python-3.12%2B-3776AB?logo=python&logoColor=white)
![FastAPI](https://img.shields.io/badge/FastAPI-0.166-009688?logo=fastapi&logoColor=white)
![Tests](https://img.shields.io/badge/tests-50%20passing-brightgreen)

MIRAI is a real-time banking fraud decision service built for **Night Watch** (Byte City AI Hackathon · RUET CSE Fest 2K27). It receives a stream of banking events per session, compiles fraud rules written in plain English into executable conditions, and returns an `APPROVE` / `HOLD` / `DECLINE` decision for every money-out event while keeping a per-session ledger. It handles out-of-order delivery, duplicate deliveries, concurrent sessions, and analyst verdicts, all in memory.

**Live deployment:** https://api-mirai.onrender.com

---

## Tech Stack

- **Framework:** [FastAPI](https://fastapi.tiangolo.com/) on [Uvicorn](https://www.uvicorn.org/), fully `async`
- **Serialization:** [`orjson`](https://github.com/ijl/orjson) through a custom `JSONResponse` subclass
- **Configuration:** [`pydantic-settings`](https://docs.pydantic.dev/latest/concepts/pydantic_settings/) (environment variables or `.env`)
- **HTTP client:** [`httpx`](https://www.python-httpx.org/) `AsyncClient` for LLM calls
- **Rule compilation:** A deterministic English parser handles most rules. Anything it can't parse falls back to an LLM, tried in this order: Groq `openai/gpt-oss-20b` → Google Gemini `gemini-4-hydrogen` → `gemini-3.5-flash-lite`
- **Timezone:** `zoneinfo` + `tzdata` (`Asia/Dhaka` clock hours)
- **Storage:** None. All session state lives in memory, so the service **must run with a single worker**
- **Authentication:** None. The endpoints are public, as the contest grader requires
- **Tooling:** [`uv`](https://docs.astral.sh/uv/) (dependencies and lockfile), `pytest` + `pytest-asyncio`
- **Hosting:** Render ([`render.yaml`](render.yaml), [`Procfile`](Procfile))

---

## Project Structure

```text
.
├── app/
│   ├── main.py              # FastAPI app, lifespan (shared httpx client), /health and /decide
│   ├── core/
│   │   ├── config.py        # Settings loaded from environment / .env
│   │   └── logging.py       # Structured JSON logging (session_id, seq, latency_ms)
│   ├── schemas/
│   │   └── constants.py     # Event types, decisions, rails, operators, error codes
│   └── services/
│       ├── validation.py    # Manual raw-JSON validation → 400 error codes
│       ├── state.py         # Per-session state, out-of-order seq barrier, idempotency cache
│       ├── compiler.py      # English rule → condition AST (deterministic parser + LLM fallback, LRU cache)
│       ├── features.py      # 8 built-in facts and 49 time-windowed f.* features
│       ├── evaluator.py     # Strict-type condition evaluator (NFC-normalized contains_any)
│       └── pipeline.py      # Decision pipeline: freeze, funds, rules, hold capacity, ledger, verdicts
├── tests/                   # 50 tests: features, compiler, edge cases, out-of-order delivery, stress
├── pyproject.toml           # Dependencies and pytest configuration
├── uv.lock                  # Locked dependency versions
├── render.yaml              # Render blueprint (single worker)
├── Procfile                 # Process start command (single worker)
└── .env.example             # Environment variable template
```

> There is no `routers/` or `models/` package. The service has only two endpoints, both defined in `app/main.py`, and it uses no database models.

---

## Prerequisites & Installation

**Requirements:** Python **3.12+** and [`uv`](https://docs.astral.sh/uv/getting-started/installation/) (recommended) or `pip`.

```bash
# 1. Clone
git clone https://github.com/Ray37han/MIRAI.git
cd MIRAI

# 2. Install dependencies (uv creates .venv automatically)
uv sync

# 3. Configure environment
cp .env.example .env   # then add your API keys
```

<details>
<summary>Using pip instead of uv</summary>

```bash
python -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate
pip install "fastapi[standard-no-fastapi-cloud-cli]" orjson pydantic-settings httpx tzdata
pip install pytest pytest-asyncio  # for tests
```
</details>

> No database, so no migrations (Alembic is not used).

---

## Environment Variables

| Variable | Example | Description |
|---|---|---|
| `GROQ_API_KEY` | `gsk_xxxxxxxx` | Groq key for the primary LLM fallback (`openai/gpt-oss-20b`). Optional, but needed for rules the deterministic parser can't handle. |
| `GEMINI_API_KEY` | `AIzaxxxxxxxx` | Google Gemini key for the secondary fallbacks (`gemini-4-hydrogen` → `gemini-3.5-flash-lite`). Optional. |
| `GAP_TIMEOUT_MS` | `1500` | Default wait for a missing `seq` before skipping it. Each session can override it in `SESSION_START` config. Must be `> 0`. |
| `LLM_TIMEOUT_SECONDS` | `3.5` | Timeout for each LLM provider. The total compile budget is capped at 6.5 s to stay under the 8 s request limit. |
| `LOG_LEVEL` | `INFO` | One of `DEBUG`, `INFO`, `WARNING`, `ERROR`, `CRITICAL`. |

> ⚠️ Never commit `.env`. It is listed in `.gitignore`.

---

## Running the Application

**Local development (auto-reload):**

```bash
uv run fastapi dev app/main.py
# or
uv run uvicorn app.main:app --reload --port 8000
```

**Production (as deployed on Render):**

```bash
uv run uvicorn app.main:app --host 0.0.0.0 --port ${PORT:-8000} --workers 1
```

> ⚠️ **Always use `--workers 1`.** Sessions, ledgers, and seq buffers are held in process memory. With multiple workers, events from the same session could land on different processes.

**Docker:** The repository has no `Dockerfile` or `docker-compose.yml`. It is deployed natively on Render.

---

## API Documentation & Endpoints

Interactive docs are generated by FastAPI:

- **Swagger UI:** http://localhost:8000/docs · [live](https://api-mirai.onrender.com/docs)
- **ReDoc:** http://localhost:8000/redoc · [live](https://api-mirai.onrender.com/redoc)

| Method | Path | Auth Required | Description |
|---|---|---|---|
| `GET` | `/health` | No | Liveness check. Returns `{"status": "ok"}`. |
| `POST` | `/decide` | No | Processes one session event (`SESSION_START`, `RULES_UPDATE`, `LOGIN`, `TRANSFER`, `ANALYST_VERDICT`, `SESSION_END`, …) and returns a decision or a plain `ACK`. |

**`/decide` status codes**

| Status | Body | When |
|---|---|---|
| `200` | Decision / `ACK` object | Valid event (including cached replies to duplicate deliveries) |
| `400` | `{"error": "MALFORMED_JSON" \| "MISSING_FIELD" \| "INVALID_FIELD" \| "UNKNOWN_TYPE" \| "UNKNOWN_SESSION" \| "UNKNOWN_ACCOUNT"}` | Invalid request. The `seq` is **not** consumed. |
| `409` | `{"error": "PAYLOAD_MISMATCH" \| "STALE_SEQ"}` | A reused `seq` arrived with a different payload, or the event arrived after its gap was already skipped |
| `422` | `{"error": "COMPILATION_FAILED"}` | The ruleset in `SESSION_START` / `RULES_UPDATE` could not be compiled |

### Example 1: Start a session with an English rule

```bash
curl -X POST http://localhost:8000/decide \
  -H "Content-Type: application/json" \
  -d '{
    "session_id": "S-DEMO", "seq": 1, "type": "SESSION_START",
    "ts": "2026-12-10T22:00:00+06:00", "received_at": "2026-12-10T22:00:00+06:00",
    "config": {
      "night_start": "2026-12-10T22:00:00+06:00", "night_end": "2026-12-11T04:00:00+06:00",
      "hold_capacity_per_hour": 5, "gap_timeout_ms": 1500,
      "accounts": [{"account_id": "A-100", "customer_id": "C-100", "balance": 50000}],
      "rules": {
        "version": "R-1",
        "default": {"decision": "APPROVE", "reason": "NONE"},
        "rules": [{
          "id": "R-BIG", "priority": 10, "enabled": true,
          "text": "If the amount is 20000 Taka or more, then hold it for the analysts as mule activity, and don'\''t check any further rules."
        }]
      }
    }
  }'
```

```json
{"decision":"ACK","reason_codes":["NONE"],"matched_rules":[],"actions":[]}
```

### Example 2: Transfer that triggers the rule

```bash
curl -X POST http://localhost:8000/decide \
  -H "Content-Type: application/json" \
  -d '{
    "session_id": "S-DEMO", "seq": 2, "type": "TRANSFER",
    "ts": "2026-12-10T22:05:00+06:00", "received_at": "2026-12-10T22:05:01+06:00",
    "customer": {"id": "C-100", "segment": "SALARIED", "age_band": "26-35",
                 "account_age_days": 900, "last_active_days": 1,
                 "avg_monthly_out": 30000, "home_geo": "Dhaka"},
    "account_id": "A-100", "amount": 25000, "rail": "NPSB",
    "device_id": "D-1", "geo": "Dhaka",
    "counterparty": {"account_id": "X-9", "bank": "Eastern Bank",
                     "name": "Rakib Traders", "first_seen": null},
    "memo": "invoice"
  }'
```

```json
{
  "decision": "HOLD",
  "reason_codes": ["MULE_ACTIVITY"],
  "matched_rules": ["R-BIG"],
  "actions": [],
  "balance_after": 25000,
  "facts": {},
  "explanation": "HOLD by R-BIG (MULE_ACTIVITY)."
}
```

> `facts` lists only the built-in facts and `f.*` features that enabled rules read. `event.*` fields are never echoed. Here the rule reads only `event.amount`, so `facts` is empty.

---

## Running Tests

```bash
uv run pytest -v
```

The suite (50 tests) covers every built-in fact and `f.*` feature, the English rule compiler (LLM calls are mocked; no API keys needed), the validation error codes, out-of-order delivery and gap timeouts, idempotency, hold capacity and verdicts, a 30-request concurrent balance stress test, and isolation between sessions.

> `tests/test_night0.py` replays the official practice night. It is **skipped automatically** when the contest companion file `Essentials/Night_Watch_Night_0.json` is not present, which is the case on a fresh clone.
