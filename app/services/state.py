import asyncio
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from datetime import datetime
import hashlib
import json
from typing import Any, Literal

from app.core.config import settings
from app.schemas.constants import ErrorCode


def canonical_payload_hash(payload: dict[str, Any]) -> str:
    """Compute canonical JSON SHA-256 hash for idempotency checks (excluding received_at)."""
    canonical_payload = {k: v for k, v in payload.items() if k != "received_at"}
    canonical = json.dumps(
        canonical_payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


@dataclass
class AccountState:
    """In-memory state for a single customer account within a session."""

    account_id: str
    customer_id: str
    balance: int
    frozen: bool = False
    home_geo: str | None = None
    monthly_avg: int | None = None
    segment: str | None = None
    age_band: str | None = None
    account_age_days: int | None = None
    last_active_days: int | None = None

    def update_profile_from_customer(self, customer: dict[str, Any]) -> None:
        """Populate static profile fields from an event customer block."""
        if self.home_geo is None:
            self.home_geo = customer.get("home_geo")
        if self.monthly_avg is None:
            self.monthly_avg = customer.get("avg_monthly_out")
        if self.segment is None:
            self.segment = customer.get("segment")
        if self.age_band is None:
            self.age_band = customer.get("age_band")
        if self.account_age_days is None:
            self.account_age_days = customer.get("account_age_days")
        if self.last_active_days is None:
            self.last_active_days = customer.get("last_active_days")


@dataclass
class HoldRecord:
    """Tracks an open or resolved HOLD transaction."""

    seq: int
    event_id: str
    account_id: str
    amount: int
    receiver_account_id: str | None = None
    payee_id: str | None = None
    is_internal_transfer: bool = False
    status: Literal["OPEN", "RELEASED", "CAPTURED"] = "OPEN"


@dataclass
class SessionState:
    """Isolated per-session state, locks, ordering buffer, and bank ledger."""

    session_id: str
    hold_capacity_per_hour: int = 0
    gap_timeout_ms: int = field(default_factory=lambda: settings.gap_timeout_ms)
    default_decision: dict[str, str] = field(
        default_factory=lambda: {"decision": "APPROVE", "reason": "NONE"}
    )
    ruleset: Any | None = None
    accounts: dict[str, AccountState] = field(default_factory=dict)
    events: list[dict[str, Any]] = field(default_factory=list)
    events_by_account: dict[str, list[tuple[datetime, dict[str, Any]]]] = field(
        default_factory=dict
    )
    events_by_customer: dict[str, list[tuple[datetime, dict[str, Any]]]] = field(
        default_factory=dict
    )
    events_by_card: dict[str, list[tuple[datetime, dict[str, Any]]]] = field(
        default_factory=dict
    )
    events_by_device: dict[str, list[tuple[datetime, dict[str, Any]]]] = field(
        default_factory=dict
    )
    events_by_payee: dict[str, list[tuple[datetime, dict[str, Any]]]] = field(
        default_factory=dict
    )
    last_beneficiary_add: dict[tuple[str, str], datetime] = field(default_factory=dict)
    holds: dict[int, HoldRecord] = field(default_factory=dict)
    holds_used_by_dhaka_hour: dict[tuple[int, int, int, int], int] = field(default_factory=dict)
    confirmed_fraud_payees: set[str] = field(default_factory=set)

    next_seq: int = 1
    processed: dict[int, tuple[str, int, dict[str, Any]]] = field(default_factory=dict)
    skipped_seqs: set[int] = field(default_factory=set)
    waiting_seqs: set[int] = field(default_factory=set)
    _waiting_counts: dict[int, int] = field(default_factory=dict)
    _gap_seq: int | None = None
    _gap_started_at: float | None = None

    lock: asyncio.Lock = field(init=False)
    cond: asyncio.Condition = field(init=False)

    def __post_init__(self) -> None:
        self.lock = asyncio.Lock()
        self.cond = asyncio.Condition(self.lock)

    def add_waiter(self, seq: int) -> None:
        self._waiting_counts[seq] = self._waiting_counts.get(seq, 0) + 1
        self.waiting_seqs.add(seq)

    def remove_waiter(self, seq: int) -> None:
        count = self._waiting_counts.get(seq, 0)
        if count <= 1:
            self._waiting_counts.pop(seq, None)
            self.waiting_seqs.discard(seq)
        else:
            self._waiting_counts[seq] = count - 1
        if not self.waiting_seqs:
            self._gap_seq = None
            self._gap_started_at = None

    def expire_gap(self) -> None:
        """Advance next_seq to the earliest waiting seq and mark skipped gaps."""
        if not self.waiting_seqs:
            self._gap_seq = None
            self._gap_started_at = None
            return
        min_waiting = min(self.waiting_seqs)
        if min_waiting > self.next_seq:
            for skipped in range(self.next_seq, min_waiting):
                self.skipped_seqs.add(skipped)
            self.next_seq = min_waiting
        self._gap_seq = None
        self._gap_started_at = None
        self.cond.notify_all()

    def record_event(self, payload: dict[str, Any]) -> None:
        """Append event to master history and per-key indexes in seq order."""
        self.events.append(payload)
        ts_dt = datetime.fromisoformat(payload["ts"])
        entry = (ts_dt, payload)

        acct_id = payload.get("account_id")
        if isinstance(acct_id, str):
            self.events_by_account.setdefault(acct_id, []).append(entry)

        customer = payload.get("customer")
        cust_id = customer.get("id") if isinstance(customer, dict) else None
        if isinstance(cust_id, str):
            self.events_by_customer.setdefault(cust_id, []).append(entry)

        card_id = payload.get("card_id")
        if isinstance(card_id, str):
            self.events_by_card.setdefault(card_id, []).append(entry)

        device_id = payload.get("device_id")
        if isinstance(device_id, str):
            self.events_by_device.setdefault(device_id, []).append(entry)

        cp = payload.get("counterparty")
        payee_id = cp.get("account_id") if isinstance(cp, dict) else None
        if isinstance(payee_id, str):
            self.events_by_payee.setdefault(payee_id, []).append(entry)

        if payload.get("type") == "BENEFICIARY_ADD" and isinstance(cust_id, str):
            ben = payload.get("beneficiary")
            ben_acct = ben.get("account_id") if isinstance(ben, dict) else None
            if isinstance(ben_acct, str):
                self.last_beneficiary_add[(cust_id, ben_acct)] = ts_dt


EventHandler = Callable[[SessionState, dict[str, Any]], Awaitable[tuple[int, dict[str, Any], bool]]]


class SessionManager:
    """Manages isolated per-session states and out-of-order seq dispatch."""

    def __init__(self) -> None:
        self._sessions: dict[str, SessionState] = {}

    def get_session(self, session_id: str) -> SessionState | None:
        return self._sessions.get(session_id)

    def get_or_create_session(self, payload: dict[str, Any]) -> SessionState:
        """Return existing session or initialize a new one from SESSION_START config."""
        session_id: str = payload["session_id"]
        existing = self._sessions.get(session_id)
        if existing is not None:
            return existing

        config = payload["config"]
        accounts = {
            acct["account_id"]: AccountState(
                account_id=acct["account_id"],
                customer_id=acct["customer_id"],
                balance=acct["balance"],
            )
            for acct in config["accounts"]
        }
        rules_cfg = config["rules"]
        session = SessionState(
            session_id=session_id,
            hold_capacity_per_hour=config["hold_capacity_per_hour"],
            gap_timeout_ms=config.get("gap_timeout_ms", settings.gap_timeout_ms),
            default_decision=dict(rules_cfg["default"]),
            ruleset=None,
            accounts=accounts,
        )
        self._sessions[session_id] = session
        return session

    async def dispatch(
        self,
        payload: dict[str, Any],
        handler: EventHandler,
    ) -> tuple[int, dict[str, Any]]:
        """Enforce idempotency, OOO seq buffering, gap timeout, and atomic execution."""
        session_id: str = payload["session_id"]
        session = self._sessions.get(session_id)
        if session is None:
            return 400, {"error": ErrorCode.UNKNOWN_SESSION.value}

        seq: int = payload["seq"]
        payload_hash = canonical_payload_hash(payload)
        loop = asyncio.get_running_loop()

        async with session.cond:
            registered_waiter = False
            try:
                while True:
                    if seq in session.processed:
                        cached_hash, status_code, cached_body = session.processed[seq]
                        if cached_hash == payload_hash:
                            return status_code, cached_body
                        return 409, {"error": ErrorCode.PAYLOAD_MISMATCH.value}

                    if seq in session.skipped_seqs or seq < session.next_seq:
                        return 409, {"error": ErrorCode.STALE_SEQ.value}

                    if seq == session.next_seq:
                        if registered_waiter:
                            session.remove_waiter(seq)
                            registered_waiter = False
                        session._gap_seq = None
                        session._gap_started_at = None
                        break

                    if not registered_waiter:
                        session.add_waiter(seq)
                        registered_waiter = True

                    now = loop.time()
                    if (
                        session._gap_seq != session.next_seq
                        or session._gap_started_at is None
                    ):
                        session._gap_seq = session.next_seq
                        session._gap_started_at = now

                    timeout_sec = session.gap_timeout_ms / 1000.0
                    deadline = session._gap_started_at + timeout_sec
                    remaining = deadline - now
                    if remaining <= 0:
                        session.expire_gap()
                        continue

                    try:
                        await asyncio.wait_for(session.cond.wait(), timeout=remaining)
                    except TimeoutError:
                        if (
                            session._gap_seq == session.next_seq
                            and session._gap_started_at is not None
                            and loop.time() >= session._gap_started_at + timeout_sec - 1e-4
                        ):
                            session.expire_gap()
            finally:
                if registered_waiter:
                    session.remove_waiter(seq)

            # Execute atomically under session.lock while seq == session.next_seq
            status_code, body, consume_seq = await handler(session, payload)
            if consume_seq:
                session.processed[seq] = (payload_hash, status_code, body)
                session.next_seq += 1
                session.cond.notify_all()
            return status_code, body
