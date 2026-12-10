#!/usr/bin/env python3
"""Extreme end-to-end live verification suite (Suites 1-6) for MIRAI (Night Watch)."""

import argparse
import asyncio
import copy
import json
from pathlib import Path
import sys
import time
from typing import Any
import uuid

import httpx

DEFAULT_BASE_URL = "https://api-mirai.onrender.com"
NIGHT0_PATH = Path(__file__).resolve().parents[1] / "Essentials" / "Night_Watch_Night_0.json"


class SuiteStats:
    def __init__(self, name: str) -> None:
        self.name = name
        self.max_latency_s = 0.0
        self.calls = 0
        self.passed = False
        self.error: str | None = None

    def record(self, latency_s: float) -> None:
        self.calls += 1
        if latency_s > self.max_latency_s:
            self.max_latency_s = latency_s


async def post_event(
    client: httpx.AsyncClient,
    base_url: str,
    payload: dict[str, Any],
    stats: SuiteStats,
    *,
    timeout: float = 8.0,
) -> tuple[httpx.Response, float]:
    t0 = time.perf_counter()
    resp = await client.post(f"{base_url}/decide", json=payload, timeout=timeout)
    elapsed = time.perf_counter() - t0
    stats.record(elapsed)
    if elapsed >= 8.0:
        raise AssertionError(
            f"SLA breach ({elapsed:.2f}s >= 8.0s) on {payload.get('session_id')} seq={payload.get('seq')}"
        )
    return resp, elapsed


def _cust(
    cid: str = "C-100",
    segment: str = "SALARIED",
    age_band: str = "26-35",
    home_geo: str = "Dhaka",
    avg_monthly_out: int = 20000,
) -> dict[str, Any]:
    return {
        "id": cid,
        "segment": segment,
        "age_band": age_band,
        "account_age_days": 500,
        "last_active_days": 1,
        "avg_monthly_out": avg_monthly_out,
        "home_geo": home_geo,
    }


def _session_start(
    sid: str,
    accounts: list[dict[str, Any]] | None = None,
    rules: list[dict[str, Any]] | None = None,
    hold_capacity_per_hour: int = 5,
    gap_timeout_ms: int = 1500,
    default_decision: str = "APPROVE",
    ts: str = "2026-12-10T22:00:00+06:00",
) -> dict[str, Any]:
    if accounts is None:
        accounts = [
            {"account_id": "A-100", "customer_id": "C-100", "balance": 100000},
            {"account_id": "A-200", "customer_id": "C-200", "balance": 20000},
        ]
    return {
        "session_id": sid,
        "seq": 1,
        "type": "SESSION_START",
        "ts": ts,
        "received_at": ts,
        "config": {
            "night_start": "2026-12-10T22:00:00+06:00",
            "night_end": "2026-12-11T04:00:00+06:00",
            "hold_capacity_per_hour": hold_capacity_per_hour,
            "gap_timeout_ms": gap_timeout_ms,
            "accounts": accounts,
            "rules": {
                "version": "R-1",
                "default": {"decision": default_decision, "reason": "NONE"},
                "rules": rules or [],
            },
        },
    }


def _transfer(
    sid: str,
    seq: int,
    amount: int = 1000,
    ts: str = "2026-12-10T22:10:00+06:00",
    received_at: str | None = None,
    account_id: str = "A-100",
    cid: str = "C-100",
    segment: str = "SALARIED",
    rail: str = "NPSB",
    device_id: str = "D-1",
    geo: str = "Dhaka",
    cp_id: str = "X-1",
    first_seen: str | None = None,
    memo: str | None = None,
) -> dict[str, Any]:
    ev: dict[str, Any] = {
        "session_id": sid,
        "seq": seq,
        "type": "TRANSFER",
        "ts": ts,
        "received_at": received_at or ts,
        "customer": _cust(cid=cid, segment=segment),
        "account_id": account_id,
        "amount": amount,
        "rail": rail,
        "device_id": device_id,
        "geo": geo,
        "counterparty": {
            "account_id": cp_id,
            "bank": "Byte Bank",
            "name": "Receiver",
            "first_seen": first_seen,
        },
    }
    if memo is not None:
        ev["memo"] = memo
    return ev


def _card(
    sid: str,
    seq: int,
    amount: int,
    ts: str,
    card_id: str = "CARD-1",
    account_id: str = "A-100",
    cid: str = "C-100",
) -> dict[str, Any]:
    return {
        "session_id": sid,
        "seq": seq,
        "type": "CARD_TXN",
        "ts": ts,
        "received_at": ts,
        "customer": _cust(cid=cid),
        "account_id": account_id,
        "amount": amount,
        "card_id": card_id,
        "merchant": {"id": "M-1", "category": "GROCERY", "country": "BD"},
        "entry_mode": "ONLINE",
    }


def _cashout(
    sid: str,
    seq: int,
    amount: int,
    ts: str,
    agent_id: str = "AG-1",
    account_id: str = "A-100",
    cid: str = "C-100",
    memo: str | None = None,
) -> dict[str, Any]:
    ev: dict[str, Any] = {
        "session_id": sid,
        "seq": seq,
        "type": "MFS_CASHOUT",
        "ts": ts,
        "received_at": ts,
        "customer": _cust(cid=cid),
        "account_id": account_id,
        "amount": amount,
        "agent_id": agent_id,
        "geo": "Dhaka",
    }
    if memo is not None:
        ev["memo"] = memo
    return ev


def _login(
    sid: str,
    seq: int,
    ts: str,
    success: bool = True,
    cid: str = "C-100",
    device_id: str = "D-1",
) -> dict[str, Any]:
    return {
        "session_id": sid,
        "seq": seq,
        "type": "LOGIN",
        "ts": ts,
        "received_at": ts,
        "customer": _cust(cid=cid),
        "device_id": device_id,
        "geo": "Dhaka",
        "success": success,
    }


def _verdict(sid: str, seq: int, ref_seq: int, verdict: str, ts: str) -> dict[str, Any]:
    return {
        "session_id": sid,
        "seq": seq,
        "type": "ANALYST_VERDICT",
        "ts": ts,
        "received_at": ts,
        "ref_seq": ref_seq,
        "verdict": verdict,
    }


def _session_end(sid: str, seq: int, ts: str = "2026-12-10T23:55:00+06:00") -> dict[str, Any]:
    return {
        "session_id": sid,
        "seq": seq,
        "type": "SESSION_END",
        "ts": ts,
        "received_at": ts,
    }


def _assert_eq(label: str, actual: Any, expected: Any) -> None:
    if actual != expected:
        raise AssertionError(f"{label}: expected {expected!r}, got {actual!r}")


# ---------------------------------------------------------------------------
# Suite 1: Health, Cold-Start & Single-Worker Coherence
# ---------------------------------------------------------------------------
async def run_suite_1(client: httpx.AsyncClient, base_url: str, run_id: str) -> SuiteStats:
    stats = SuiteStats("Suite 1 — Health & Single-Worker Coherence")
    try:
        deadline = time.monotonic() + 90.0
        t_start = time.perf_counter()
        last_err = ""
        while True:
            try:
                r = await client.get(f"{base_url}/health", timeout=15.0)
                if r.status_code == 200 and r.json() == {"status": "ok"}:
                    cold_s = time.perf_counter() - t_start
                    break
                last_err = f"HTTP {r.status_code} {r.text}"
            except httpx.HTTPError as exc:
                last_err = str(exc)
            if time.monotonic() >= deadline:
                raise AssertionError(f"/health timeout: {last_err}")
            await asyncio.sleep(1.0)

        t_warm = time.perf_counter()
        rw = await client.get(f"{base_url}/health", timeout=5.0)
        warm_s = time.perf_counter() - t_warm
        _assert_eq("warm /health status", rw.status_code, 200)
        _assert_eq("warm /health body", rw.json(), {"status": "ok"})
        if warm_s >= 2.0:
            raise AssertionError(f"warm /health too slow: {warm_s:.2f}s")
        print(f"  [INFO] /health cold={cold_s:.2f}s warm={warm_s * 1000:.1f}ms")

        sid = f"LIVE-EXT-{run_id}-S1"
        r1, _ = await post_event(client, base_url, _session_start(sid), stats)
        _assert_eq("S1 start", r1.status_code, 200)
        for i in range(1, 6):
            r, _ = await post_event(
                client,
                base_url,
                _transfer(sid, i + 1, amount=1000, ts=f"2026-12-10T22:01:{i:02d}+06:00"),
                stats,
            )
            _assert_eq(f"S1 seq={i + 1} status", r.status_code, 200)
            _assert_eq(f"S1 seq={i + 1} balance", r.json()["balance_after"], 100000 - i * 1000)

        stats.passed = True
    except Exception as exc:
        stats.error = str(exc)
    return stats


# ---------------------------------------------------------------------------
# Suite 2: Night 0 Exact Replay
# ---------------------------------------------------------------------------
async def run_suite_2(client: httpx.AsyncClient, base_url: str, run_id: str) -> SuiteStats:
    stats = SuiteStats("Suite 2 — Night 0 Exact Replay")
    try:
        night0 = json.loads(NIGHT0_PATH.read_text(encoding="utf-8"))
        deliveries = copy.deepcopy(night0["deliveries"])
        sid = f"LIVE-EXT-{run_id}-N0"
        for d in deliveries:
            d["event"]["session_id"] = sid
        by_seq = {d["event"]["seq"]: d for d in deliveries}

        for s in (1, 2):
            r, _ = await post_event(client, base_url, by_seq[s]["event"], stats)
            _assert_eq(f"N0 seq {s}", (r.status_code, r.json()), (200, by_seq[s]["body"]))

        # Fire seq 4 150ms BEFORE seq 3 concurrently
        completion: list[int] = []

        async def _send4() -> httpx.Response:
            r, _ = await post_event(client, base_url, by_seq[4]["event"], stats)
            completion.append(4)
            return r

        async def _send3() -> httpx.Response:
            await asyncio.sleep(0.15)
            r, _ = await post_event(client, base_url, by_seq[3]["event"], stats)
            completion.append(3)
            return r

        r4, r3 = await asyncio.gather(_send4(), _send3())
        _assert_eq("N0 seq 3", (r3.status_code, r3.json()), (200, by_seq[3]["body"]))
        _assert_eq("N0 seq 4", (r4.status_code, r4.json()), (200, by_seq[4]["body"]))
        _assert_eq("N0 OOO completion order", completion, [3, 4])

        r5, _ = await post_event(client, base_url, by_seq[5]["event"], stats)
        _assert_eq("N0 seq 5", (r5.status_code, r5.json()), (200, by_seq[5]["body"]))

        r6, _ = await post_event(client, base_url, by_seq[6]["event"], stats)
        _assert_eq("N0 seq 6 status", r6.status_code, 200)
        b6 = r6.json()
        _assert_eq("N0 seq 6 decision", b6["decision"], "HOLD")
        _assert_eq("N0 seq 6 reason_codes", b6["reason_codes"], ["ACCOUNT_TAKEOVER"])
        _assert_eq("N0 seq 6 matched_rules", b6["matched_rules"], ["R-ATO-03"])
        _assert_eq("N0 seq 6 actions", b6["actions"], [])
        _assert_eq("N0 seq 6 balance_after", b6["balance_after"], 65000)
        _assert_eq(
            "N0 seq 6 facts",
            b6["facts"],
            {
                "f.mins_since_sim_swap": 15,
                "counterparty.is_new": True,
                "f.out_count_10m": 0,
                "f.failed_logins_45m": 2,
            },
        )
        if any(k.startswith("event.") for k in b6["facts"]):
            raise AssertionError(f"event.* leaked into facts: {b6['facts']}")

        r7, _ = await post_event(client, base_url, by_seq[7]["event"], stats)
        _assert_eq("N0 seq 7", (r7.status_code, r7.json()), (200, by_seq[7]["body"]))

        # Re-send seq 6 with a DIFFERENT received_at -> exact cached 200 response
        dup6 = {**by_seq[6]["event"], "received_at": "2026-12-10T23:45:00+06:00"}
        r6_dup, _ = await post_event(client, base_url, dup6, stats)
        _assert_eq("N0 seq 6 dup w/ diff received_at", (r6_dup.status_code, r6_dup.json()), (200, b6))

        stats.passed = True
    except Exception as exc:
        stats.error = str(exc)
    return stats


# ---------------------------------------------------------------------------
# Suite 3: Live Rule Compiler Extreme Torture
# ---------------------------------------------------------------------------
async def run_suite_3(client: httpx.AsyncClient, base_url: str, run_id: str) -> SuiteStats:
    stats = SuiteStats("Suite 3 — Live Rule Compiler Extreme Torture")
    try:
        # 3A: mins_since_beneficiary_add, out_new_sum_90m, dev_big_60m, out_sum_30m, out_sum_30m_inc, out_count_30m
        sid_a = f"LIVE-EXT-{run_id}-S3A"
        rules_a = [
            {
                "id": "R-3A-1",
                "priority": 10,
                "enabled": True,
                "text": (
                    "If the minutes since this payee was added as a beneficiary is 30 or less, "
                    "then hold it for the analysts as a social engineering scam, and keep checking the rest."
                ),
            },
            {
                "id": "R-3A-2",
                "priority": 20,
                "enabled": True,
                "text": (
                    "If the total amount of outgoing payments (transfers, MFS cash-outs, card payments "
                    "or bill payments) in the 30 minutes before this one is 10000 Taka or more, "
                    "then hold it for the analysts as mule activity, and keep checking the rest."
                ),
            },
            {
                "id": "R-3A-3",
                "priority": 30,
                "enabled": True,
                "text": (
                    "If the total amount of outgoing payments (transfers, MFS cash-outs, card payments "
                    "or bill payments) in the 30 minutes before this one, including this one, is 15000 Taka or more, "
                    "then hold it for the analysts as mule activity, and keep checking the rest."
                ),
            },
            {
                "id": "R-3A-4",
                "priority": 40,
                "enabled": True,
                "text": (
                    "If the number of earlier outgoing payments (transfers, MFS cash-outs, card payments "
                    "or bill payments) from the same account in the 30 minutes before this one is 5 or more, "
                    "then hold it for the analysts as mule activity, and keep checking the rest."
                ),
            },
            {
                "id": "R-3A-5",
                "priority": 50,
                "enabled": True,
                "text": (
                    "If the sum of earlier transfers from the same account to payees never paid before "
                    "in the 90 minutes before this event is 10000 Taka or more, "
                    "then hold it for the analysts as mule activity, and keep checking the rest."
                ),
            },
            {
                "id": "R-3A-6",
                "priority": 60,
                "enabled": True,
                "text": (
                    "If the number of earlier transfers or MFS cash-outs on the same device of at least "
                    "10000 Taka in the 60 minutes before this event is 1 or more, "
                    "then hold it for the analysts as an account takeover, and keep checking the rest."
                ),
            },
        ]
        r, _ = await post_event(client, base_url, _session_start(sid_a, rules=rules_a), stats)
        _assert_eq("3A start", r.status_code, 200)
        ben = {
            "session_id": sid_a,
            "seq": 2,
            "type": "BENEFICIARY_ADD",
            "ts": "2026-12-10T22:05:00+06:00",
            "received_at": "2026-12-10T22:05:00+06:00",
            "customer": _cust(),
            "beneficiary": {"account_id": "X-BEN", "bank": "Byte Bank", "name": "Ben"},
        }
        _assert_eq("3A ben", (await post_event(client, base_url, ben, stats))[0].status_code, 200)
        _assert_eq(
            "3A prior big tx",
            (
                await post_event(
                    client,
                    base_url,
                    _transfer(sid_a, 3, amount=12000, ts="2026-12-10T22:10:00+06:00", cp_id="X-NEW", first_seen=None),
                    stats,
                )
            )[0].status_code,
            200,
        )
        r4, _ = await post_event(
            client,
            base_url,
            _transfer(sid_a, 4, amount=5000, ts="2026-12-10T22:20:00+06:00", cp_id="X-BEN", first_seen=None),
            stats,
        )
        f4 = r4.json()["facts"]
        _assert_eq("3A facts", f4, {
            "counterparty.mins_since_beneficiary_add": 15,
            "f.out_sum_30m": 12000,
            "f.out_sum_30m_inc": 17000,
            "f.out_count_30m": 1,
            "f.out_new_sum_90m": 12000,
            "f.dev_big_60m": 1,
        })

        # 3B: f.small_card_10m + f.card_max_120m (INC)
        sid_b = f"LIVE-EXT-{run_id}-S3B"
        rules_b = [
            {
                "id": "R-3B-1",
                "priority": 10,
                "enabled": True,
                "text": (
                    "If the number of earlier card payments of the same card of at most 100 Taka "
                    "in the 10 minutes before this event is 2 or more, "
                    "then hold it for the analysts as card testing, and keep checking the rest."
                ),
            },
            {
                "id": "R-3B-2",
                "priority": 20,
                "enabled": True,
                "text": (
                    "If the largest card payment amount on the same card in the 120 minutes before "
                    "this event, including this one, is 400 Taka or more, "
                    "then decline it as card testing, and don't check any further rules."
                ),
            },
        ]
        _assert_eq("3B start", (await post_event(client, base_url, _session_start(sid_b, rules=rules_b), stats))[0].status_code, 200)
        await post_event(client, base_url, _card(sid_b, 2, 50, "2026-12-10T22:01:00+06:00"), stats)
        await post_event(client, base_url, _card(sid_b, 3, 100, "2026-12-10T22:02:00+06:00"), stats)
        await post_event(client, base_url, _card(sid_b, 4, 150, "2026-12-10T22:03:00+06:00"), stats)
        r5, _ = await post_event(client, base_url, _card(sid_b, 5, 80, "2026-12-10T22:05:00+06:00"), stats)
        _assert_eq("3B seq 5 facts", r5.json()["facts"], {"f.small_card_10m": 2, "f.card_max_120m": 150})
        _assert_eq("3B seq 5 decision", r5.json()["decision"], "HOLD")
        r6, _ = await post_event(client, base_url, _card(sid_b, 6, 500, "2026-12-10T22:06:00+06:00"), stats)
        _assert_eq("3B seq 6 facts", r6.json()["facts"], {"f.small_card_10m": 3, "f.card_max_120m": 500})
        _assert_eq("3B seq 6 decision", r6.json()["decision"], "DECLINE")

        # 3C: f.payers_60m (EXC) vs f.senders_to_cp_60m (INC)
        sid_c = f"LIVE-EXT-{run_id}-S3C"
        rules_c = [
            {
                "id": "R-3C-1",
                "priority": 10,
                "enabled": True,
                "text": (
                    "If the number of different senders to the same payee in the 60 minutes before "
                    "this event is 2 or more, then hold it for the analysts as mule activity, and keep checking the rest."
                ),
            },
            {
                "id": "R-3C-2",
                "priority": 20,
                "enabled": True,
                "text": (
                    "If the number of different senders to the same payee in the 60 minutes before "
                    "this event including this one is 2 or more, then decline it as mule activity, and don't check any further rules."
                ),
            },
        ]
        _assert_eq("3C start", (await post_event(client, base_url, _session_start(sid_c, rules=rules_c), stats))[0].status_code, 200)
        await post_event(client, base_url, _transfer(sid_c, 2, 1000, "2026-12-10T22:05:00+06:00", account_id="A-100", cid="C-100", cp_id="X-MULE"), stats)
        r3, _ = await post_event(client, base_url, _transfer(sid_c, 3, 1000, "2026-12-10T22:10:00+06:00", account_id="A-200", cid="C-200", cp_id="X-MULE"), stats)
        _assert_eq("3C off-by-1 facts", r3.json()["facts"], {"f.payers_60m": 1, "f.senders_to_cp_60m": 2})
        _assert_eq("3C decision", r3.json()["decision"], "DECLINE")

        # 3D: f.agents_90m (INC), f.cust_amt_60m, f.tr_max_60m, f.last_memo, f.last_out_memo, f.mins_since_device_change, f.mins_since_reset
        sid_d = f"LIVE-EXT-{run_id}-S3D"
        rules_d = [
            {
                "id": "R-3D-1",
                "priority": 10,
                "enabled": True,
                "text": "If the number of different MFS agents in the 90 minutes before this event is 2 or more, then hold it for the analysts as mule activity, and keep checking the rest.",
            },
            {
                "id": "R-3D-2",
                "priority": 20,
                "enabled": True,
                "text": "If the total amount over earlier transfers or logins of the same customer in the 60 minutes before this event is 999999 or more, then hold it for the analysts as mule activity, and keep checking the rest.",
            },
            {
                "id": "R-3D-3",
                "priority": 30,
                "enabled": True,
                "text": "If the largest earlier transfer amount in the 60 minutes before this event is 999999 or more, then hold it for the analysts as mule activity, and keep checking the rest.",
            },
            {
                "id": "R-3D-4",
                "priority": 40,
                "enabled": True,
                "text": 'If the last transfer memo contains any of these, ignoring case: "zzz", then hold it for the analysts as mule activity, and keep checking the rest.',
            },
            {
                "id": "R-3D-5",
                "priority": 50,
                "enabled": True,
                "text": 'If the last outgoing memo contains any of these, ignoring case: "zzz", then hold it for the analysts as mule activity, and keep checking the rest.',
            },
            {
                "id": "R-3D-6",
                "priority": 60,
                "enabled": True,
                "text": "If the minutes since the customer's latest device change is 1 or less, then hold it for the analysts as account takeover, and keep checking the rest.",
            },
            {
                "id": "R-3D-7",
                "priority": 70,
                "enabled": True,
                "text": "If the minutes since the customer's latest password reset is 1 or less, then hold it for the analysts as account takeover, and keep checking the rest.",
            },
        ]
        _assert_eq("3D start", (await post_event(client, base_url, _session_start(sid_d, rules=rules_d), stats))[0].status_code, 200)
        await post_event(client, base_url, {
            "session_id": sid_d, "seq": 2, "type": "DEVICE_CHANGE",
            "ts": "2026-12-10T22:02:00+06:00", "received_at": "2026-12-10T22:02:00+06:00",
            "customer": _cust(), "old_device_id": "D-OLD", "new_device_id": "D-NEW",
        }, stats)
        await post_event(client, base_url, {
            "session_id": sid_d, "seq": 3, "type": "PASSWORD_RESET",
            "ts": "2026-12-10T22:05:00+06:00", "received_at": "2026-12-10T22:05:00+06:00",
            "customer": _cust(), "device_id": "D-NEW", "method": "SMS_OTP",
        }, stats)
        await post_event(client, base_url, _transfer(sid_d, 4, 4000, "2026-12-10T22:08:00+06:00", memo="first note"), stats)
        await post_event(client, base_url, _cashout(sid_d, 5, 1000, "2026-12-10T22:10:00+06:00", agent_id="AG-1", memo="cash note"), stats)
        r6, _ = await post_event(client, base_url, _cashout(sid_d, 6, 500, "2026-12-10T22:20:00+06:00", agent_id="AG-2"), stats)
        _assert_eq("3D facts", r6.json()["facts"], {
            "f.agents_90m": 2,
            "f.cust_amt_60m": 4000,
            "f.tr_max_60m": 4000,
            "f.last_memo": "first note",
            "f.last_out_memo": "cash note",
            "f.mins_since_device_change": 18,
            "f.mins_since_reset": 15,
        })

        # 3E: Boolean precedence (LLM), NFD/NFC contains_any, type-mismatch numeric, bool-vs-int, missing neq/not_in/is_missing/unknown.*
        sid_e = f"LIVE-EXT-{run_id}-S3E"
        rules_e = [
            {
                "id": "R-PREC-NOT",
                "priority": 10,
                "enabled": True,
                "text": (
                    "If it is not the case that the rail is RTGS, and the amount is 50000 Taka or more, "
                    "then decline it as an account takeover, and don't check any further rules."
                ),
            },
            {
                "id": "R-PREC-EITHER",
                "priority": 20,
                "enabled": True,
                "text": (
                    "If either the rail is RTGS or the amount is 40000 Taka or more, and the customer is elderly, "
                    "then hold it for the analysts as a social engineering scam, and keep checking the rest."
                ),
            },
            {
                "id": "R-NFC",
                "priority": 30,
                "enabled": True,
                "text": (
                    'If all of these: the memo contains any of these, ignoring case: "café", "promo", '
                    'and the rail is one of these: NPSB, RTGS and BEFTN, '
                    "then hold it for the analysts as a social engineering scam, and keep checking the rest."
                ),
            },
            {
                "id": "R-TYPEMIS-NUM",
                "priority": 40,
                "enabled": True,
                "text": (
                    'If the amount is more than the string "7000", '
                    "then decline it as mule activity, and don't check any further rules."
                ),
            },
            {
                "id": "R-TYPEMIS-BOOL",
                "priority": 50,
                "enabled": True,
                "text": (
                    "If whether the payee is new equals the number 1, "
                    "then decline it as mule activity, and don't check any further rules."
                ),
            },
            {
                "id": "R-MISS-NEQ",
                "priority": 60,
                "enabled": True,
                "text": (
                    'If the merchant\'s country is not equal to "BD", '
                    "then decline it as card testing, and don't check any further rules."
                ),
            },
            {
                "id": "R-MISS-NOTIN",
                "priority": 70,
                "enabled": True,
                "text": (
                    'If the merchant\'s country is none of these: "BD", '
                    "then decline it as card testing, and don't check any further rules."
                ),
            },
            {
                "id": "R-UNK-CONCEPT",
                "priority": 80,
                "enabled": True,
                "text": (
                    "If the customer's credit bureau risk score is more than 80, "
                    "then decline it as mule activity, and don't check any further rules."
                ),
            },
        ]
        r_start, _ = await post_event(client, base_url, _session_start(sid_e, rules=rules_e), stats)
        _assert_eq("3E start", r_start.status_code, 200)

        # rail=NPSB, amount=1000, SALARIED -> NONE of R-PREC-NOT, R-PREC-EITHER, R-TYPEMIS-*, R-MISS-*, R-UNK should match!
        r2, _ = await post_event(client, base_url, _transfer(sid_e, 2, amount=1000, rail="NPSB", segment="SALARIED"), stats)
        _assert_eq("3E seq 2 decision (not-RTGS+1000 must APPROVE)", r2.json()["decision"], "APPROVE")
        _assert_eq("3E seq 2 matched_rules", r2.json()["matched_rules"], [])

        # rail=RTGS, amount=1000, ELDERLY -> matches R-PREC-EITHER -> HOLD
        r3, _ = await post_event(client, base_url, _transfer(sid_e, 3, amount=1000, rail="RTGS", segment="ELDERLY"), stats)
        _assert_eq("3E seq 3 decision (either+elderly)", r3.json()["decision"], "HOLD")
        _assert_eq("3E seq 3 matched", r3.json()["matched_rules"], ["R-PREC-EITHER"])

        # NFD decomposed "Cafe\u0301 urgent" matches NFC "café" in R-NFC
        r4, _ = await post_event(
            client,
            base_url,
            _transfer(sid_e, 4, amount=1000, rail="NPSB", memo="Cafe\u0301 urgent"),
            stats,
        )
        _assert_eq("3E seq 4 NFD->NFC", r4.json()["matched_rules"], ["R-NFC"])

        # rail=NPSB, amount=50000 -> matches R-PREC-NOT -> DECLINE
        r5, _ = await post_event(client, base_url, _transfer(sid_e, 5, amount=50000, rail="NPSB"), stats)
        _assert_eq("3E seq 5 not-RTGS+50k", r5.json()["decision"], "DECLINE")
        _assert_eq("3E seq 5 matched", r5.json()["matched_rules"], ["R-PREC-NOT"])

        # 3F: Truly uncompilable gibberish -> 422 COMPILATION_FAILED + recovery & idempotency
        sid_f1 = f"LIVE-EXT-{run_id}-S3F1"
        gib_start = _session_start(
            sid_f1,
            rules=[{"id": "R-GIB", "priority": 10, "enabled": True, "text": "blorp fizzle 999 ??? ###"}],
            default_decision="APPROVE",
        )
        rg1, _ = await post_event(client, base_url, gib_start, stats)
        _assert_eq("3F gibberish SESSION_START", (rg1.status_code, rg1.json()), (422, {"error": "COMPILATION_FAILED"}))
        rg2, _ = await post_event(client, base_url, _transfer(sid_f1, 2, amount=1000), stats)
        _assert_eq("3F after 422 start uses default", rg2.json()["decision"], "APPROVE")

        sid_f2 = f"LIVE-EXT-{run_id}-S3F2"
        good_start = _session_start(
            sid_f2,
            rules=[{
                "id": "R-ORIG", "priority": 10, "enabled": True,
                "text": "If the amount is 2000 Taka or more, then hold it for the analysts as mule activity, and don't check any further rules.",
            }],
        )
        _assert_eq("3F2 start", (await post_event(client, base_url, good_start, stats))[0].status_code, 200)
        bad_ru = {
            "session_id": sid_f2, "seq": 2, "type": "RULES_UPDATE",
            "ts": "2026-12-10T22:05:00+06:00", "received_at": "2026-12-10T22:05:00+06:00",
            "rules": {
                "version": "R-GIB", "default": {"decision": "APPROVE", "reason": "NONE"},
                "rules": [{"id": "R-GIB2", "priority": 10, "enabled": True, "text": "xqzv 4444 ??? !!!"}],
            },
        }
        r_ru, _ = await post_event(client, base_url, bad_ru, stats)
        _assert_eq("3F2 gibberish RULES_UPDATE", (r_ru.status_code, r_ru.json()), (422, {"error": "COMPILATION_FAILED"}))
        # Duplicate w/ different received_at replays 422
        r_ru_dup, _ = await post_event(client, base_url, {**bad_ru, "received_at": "2026-12-10T22:06:00+06:00"}, stats)
        _assert_eq("3F2 dup 422 diff received_at", (r_ru_dup.status_code, r_ru_dup.json()), (422, {"error": "COMPILATION_FAILED"}))
        # Altered payload -> 409 PAYLOAD_MISMATCH
        r_ru_mis, _ = await post_event(client, base_url, {**bad_ru, "ts": "2026-12-10T22:05:30+06:00"}, stats)
        _assert_eq("3F2 altered 409", (r_ru_mis.status_code, r_ru_mis.json()), (409, {"error": "PAYLOAD_MISMATCH"}))
        # Seq 3 runs under preserved R-ORIG
        r_tx3, _ = await post_event(client, base_url, _transfer(sid_f2, 3, amount=3000), stats)
        _assert_eq("3F2 preserved ruleset", r_tx3.json()["matched_rules"], ["R-ORIG"])

        stats.passed = True
    except Exception as exc:
        stats.error = str(exc)
    return stats


# ---------------------------------------------------------------------------
# Suite 4: Organizer Clarifications & Multi-Rule Engine Extreme Matrix
# ---------------------------------------------------------------------------
async def run_suite_4(client: httpx.AsyncClient, base_url: str, run_id: str) -> SuiteStats:
    stats = SuiteStats("Suite 4 — Organizer Clarifications & Multi-Rule Matrix")
    try:
        # 4A: APPROVE + HOLD + DECLINE (freeze=True) -> reason_codes ONLY from DECLINE; disabled rule excluded from facts
        sid_a = f"LIVE-EXT-{run_id}-S4A"
        rules_a = [
            {
                "id": "R-APP", "priority": 10, "enabled": True,
                "text": "If the amount is 1000 Taka or more, then approve it with no fraud reason, and keep checking the rest.",
            },
            {
                "id": "R-HOLD", "priority": 20, "enabled": True,
                "text": "If the amount is 1000 Taka or more, then hold it for the analysts as mule activity, and keep checking the rest.",
            },
            {
                "id": "R-DEC", "priority": 30, "enabled": True,
                "text": "If the amount is 1000 Taka or more, then decline it as an account takeover, freeze the account, and keep checking the rest.",
            },
            {
                "id": "R-DIS", "priority": 5, "enabled": False,
                "text": "If the customer's latest SIM swap was 60 minutes ago or less, then decline it as card testing, and don't check any further rules.",
            },
        ]
        _assert_eq("4A start", (await post_event(client, base_url, _session_start(sid_a, rules=rules_a), stats))[0].status_code, 200)
        r2, _ = await post_event(client, base_url, _transfer(sid_a, 2, amount=2000), stats)
        b2 = r2.json()
        _assert_eq("4A decision", b2["decision"], "DECLINE")
        _assert_eq("4A matched_rules", b2["matched_rules"], ["R-APP", "R-HOLD", "R-DEC"])
        _assert_eq("4A reason_codes (DECLINE only)", b2["reason_codes"], ["ACCOUNT_TAKEOVER"])
        _assert_eq("4A actions", b2["actions"], [{"type": "FREEZE", "account_id": "A-100"}])
        _assert_eq("4A disabled fact excluded", b2["facts"], {})

        # 4B: Multi-HOLD deduped reasons + (priority, id) tie-break + stop=True halt + received_at dup vs mismatch
        sid_b = f"LIVE-EXT-{run_id}-S4B"
        rules_b = [
            {
                "id": "R-a", "priority": 10, "enabled": True,
                "text": "If the amount is 1000 Taka or more, then hold it for the analysts as an account takeover, and keep checking the rest.",
            },
            {
                "id": "R-B", "priority": 10, "enabled": True,
                "text": "If the amount is 1000 Taka or more, then hold it for the analysts as mule activity, and keep checking the rest.",
            },
            {
                "id": "R-A", "priority": 10, "enabled": True,
                "text": "If the amount is 1000 Taka or more, then hold it for the analysts as mule activity, and keep checking the rest.",
            },
        ]
        _assert_eq("4B start", (await post_event(client, base_url, _session_start(sid_b, rules=rules_b), stats))[0].status_code, 200)
        tx2 = _transfer(sid_b, 2, amount=2000)
        r2b, _ = await post_event(client, base_url, tx2, stats)
        b2b = r2b.json()
        _assert_eq("4B decision", b2b["decision"], "HOLD")
        _assert_eq("4B code-point order", b2b["matched_rules"], ["R-A", "R-B", "R-a"])
        _assert_eq("4B deduped HOLD reasons", b2b["reason_codes"], ["MULE_ACTIVITY", "ACCOUNT_TAKEOVER"])

        # Update ruleset to test stop=True on prio 10 HOLD before prio 20 DECLINE
        ru3 = {
            "session_id": sid_b, "seq": 3, "type": "RULES_UPDATE",
            "ts": "2026-12-10T22:15:00+06:00", "received_at": "2026-12-10T22:15:00+06:00",
            "rules": {
                "version": "R-STOP", "default": {"decision": "APPROVE", "reason": "NONE"},
                "rules": [
                    {
                        "id": "R-STOP-HOLD", "priority": 10, "enabled": True,
                        "text": "If the amount is 1000 Taka or more, then hold it for the analysts as mule activity, and don't check any further rules.",
                    },
                    {
                        "id": "R-LATER-DEC", "priority": 20, "enabled": True,
                        "text": "If the amount is 1000 Taka or more, then decline it as card testing, and don't check any further rules.",
                    },
                ],
            },
        }
        _assert_eq("4B rules_update", (await post_event(client, base_url, ru3, stats))[0].status_code, 200)
        r4, _ = await post_event(client, base_url, _transfer(sid_b, 4, amount=2000, ts="2026-12-10T22:16:00+06:00"), stats)
        _assert_eq("4B stop=True halts before DECLINE", r4.json()["decision"], "HOLD")
        _assert_eq("4B matched_rules excludes R-LATER-DEC", r4.json()["matched_rules"], ["R-STOP-HOLD"])

        # Duplicate tx2 with different received_at AFTER RULES_UPDATE -> exact cached b2b
        r2_dup, _ = await post_event(client, base_url, {**tx2, "received_at": "2026-12-10T22:25:00+06:00"}, stats)
        _assert_eq("4B dup diff received_at", (r2_dup.status_code, r2_dup.json()), (200, b2b))
        # Altered amount/memo/ts -> 409 PAYLOAD_MISMATCH
        for field_name, bad_val in (("amount", 2001), ("memo", "altered"), ("ts", "2026-12-10T22:10:01+06:00")):
            r_mis, _ = await post_event(client, base_url, {**tx2, field_name: bad_val}, stats)
            _assert_eq(f"4B mismatch {field_name}", (r_mis.status_code, r_mis.json()), (409, {"error": "PAYLOAD_MISMATCH"}))

        stats.passed = True
    except Exception as exc:
        stats.error = str(exc)
    return stats


# ---------------------------------------------------------------------------
# Suite 5: Extreme Validation, OOO, Gap Timeout & In-Flight Duplicate Chaos
# ---------------------------------------------------------------------------
async def run_suite_5(client: httpx.AsyncClient, base_url: str, run_id: str) -> SuiteStats:
    stats = SuiteStats("Suite 5 — Validation, OOO, Gaps & In-Flight Dup Chaos")
    try:
        # 5A: All 6 400 error codes, seq unconsumed
        t0 = time.perf_counter()
        rm = await client.post(f"{base_url}/decide", content=b"{bad", timeout=8.0)
        stats.record(time.perf_counter() - t0)
        _assert_eq("5A MALFORMED_JSON", (rm.status_code, rm.json()), (400, {"error": "MALFORMED_JSON"}))

        ru, _ = await post_event(client, base_url, _login(f"LIVE-EXT-{run_id}-NOEXIST", 1, "2026-12-10T22:01:00+06:00"), stats)
        _assert_eq("5A UNKNOWN_SESSION", (ru.status_code, ru.json()), (400, {"error": "UNKNOWN_SESSION"}))

        sid = f"LIVE-EXT-{run_id}-S5A"
        _assert_eq("5A start", (await post_event(client, base_url, _session_start(sid), stats))[0].status_code, 200)

        null_geo = _login(sid, 2, "2026-12-10T22:01:00+06:00")
        null_geo["geo"] = None
        _assert_eq("5A MISSING_FIELD null", (await post_event(client, base_url, null_geo, stats))[0].json(), {"error": "MISSING_FIELD"})

        _assert_eq("5A INVALID_FIELD", (await post_event(client, base_url, _transfer(sid, 2, amount=-5), stats))[0].json(), {"error": "INVALID_FIELD"})

        bad_t = _login(sid, 2, "2026-12-10T22:01:00+06:00")
        bad_t["type"] = "NO_SUCH_TYPE"
        _assert_eq("5A UNKNOWN_TYPE", (await post_event(client, base_url, bad_t, stats))[0].json(), {"error": "UNKNOWN_TYPE"})

        _assert_eq("5A UNKNOWN_ACCOUNT", (await post_event(client, base_url, _transfer(sid, 2, account_id="A-NOPE"), stats))[0].json(), {"error": "UNKNOWN_ACCOUNT"})

        # seq 2 must still be unconsumed
        r2, _ = await post_event(client, base_url, _transfer(sid, 2, amount=1000), stats)
        _assert_eq("5A seq 2 unconsumed", (r2.status_code, r2.json()["balance_after"]), (200, 99000))

        # 5B: seq 4 waits, invalid 400 on seq 3 keeps seq 4 blocked, valid seq 3 unblocks [3, 4]
        done_5b: list[int] = []

        async def _s4() -> httpx.Response:
            r, _ = await post_event(client, base_url, _transfer(sid, 4, amount=4000, ts="2026-12-10T22:12:00+06:00"), stats)
            done_5b.append(4)
            return r

        async def _s3_bad_then_good() -> httpx.Response:
            await asyncio.sleep(0.15)
            rb, _ = await post_event(client, base_url, _transfer(sid, 3, amount=0), stats)
            _assert_eq("5B invalid seq 3", (rb.status_code, rb.json()), (400, {"error": "INVALID_FIELD"}))
            await asyncio.sleep(0.1)
            _assert_eq("5B seq 4 still waiting", done_5b, [])
            rg, _ = await post_event(client, base_url, _transfer(sid, 3, amount=2000, ts="2026-12-10T22:11:00+06:00"), stats)
            done_5b.append(3)
            return rg

        r4b, r3b = await asyncio.gather(_s4(), _s3_bad_then_good())
        _assert_eq("5B seq 3 balance", r3b.json()["balance_after"], 97000)
        _assert_eq("5B seq 4 balance", r4b.json()["balance_after"], 93000)
        _assert_eq("5B order", done_5b, [3, 4])

        # 5C: Reversed OOO wave [7, 6, 5] (wait: prompt says [7, 6, 5, 4, 3] on fresh session)
        sid_rev = f"LIVE-EXT-{run_id}-S5REV"
        _assert_eq("5C start", (await post_event(client, base_url, _session_start(sid_rev), stats))[0].status_code, 200)
        _assert_eq("5C seq 2", (await post_event(client, base_url, _login(sid_rev, 2, "2026-12-10T22:01:00+06:00"), stats))[0].status_code, 200)
        rev_seqs = [7, 6, 5, 4, 3]
        rev_resps = await asyncio.gather(*(
            post_event(
                client,
                base_url,
                _transfer(sid_rev, s, amount=s * 1000, ts=f"2026-12-10T22:05:{s:02d}+06:00"),
                stats,
            )
            for s in rev_seqs
        ))
        rev_map = {s: r.json()["balance_after"] for s, (r, _) in zip(rev_seqs, rev_resps, strict=True)}
        _assert_eq("5C strict sequential balances", rev_map, {3: 97000, 4: 93000, 5: 88000, 6: 82000, 7: 75000})

        # 5D: Concurrent in-flight duplicates of waiting seq 4 (2 identical w/ diff received_at + 1 altered) while seq 3 delayed 200ms
        sid_dup = f"LIVE-EXT-{run_id}-S5DUP"
        _assert_eq("5D start", (await post_event(client, base_url, _session_start(sid_dup), stats))[0].status_code, 200)
        _assert_eq("5D seq 2", (await post_event(client, base_url, _login(sid_dup, 2, "2026-12-10T22:01:00+06:00"), stats))[0].status_code, 200)
        tx4_a = _transfer(sid_dup, 4, amount=5000, ts="2026-12-10T22:05:00+06:00", received_at="2026-12-10T22:05:01+06:00")
        tx4_b = {**tx4_a, "received_at": "2026-12-10T22:05:09+06:00"}
        tx4_alt = {**tx4_a, "amount": 5555}

        async def _d_seq3() -> httpx.Response:
            await asyncio.sleep(0.2)
            return (await post_event(client, base_url, _login(sid_dup, 3, "2026-12-10T22:02:00+06:00"), stats))[0]

        async def _d_alt() -> httpx.Response:
            await asyncio.sleep(0.06)
            return (await post_event(client, base_url, tx4_alt, stats))[0]

        (ra, _), (rb, _), r_alt, r3d = await asyncio.gather(
            post_event(client, base_url, tx4_a, stats),
            post_event(client, base_url, tx4_b, stats),
            _d_alt(),
            _d_seq3(),
        )
        _assert_eq("5D seq 3", r3d.status_code, 200)
        # Either the identical pair won (both 200, alt 409) OR alt won (alt 200, pair both 409) — zero STALE_SEQ!
        all_codes = [ra.status_code, rb.status_code, r_alt.status_code]
        if ra.status_code == 200:
            _assert_eq("5D identical pair", (rb.status_code, rb.json()), (200, ra.json()))
            _assert_eq("5D balance single debit", ra.json()["balance_after"], 95000)
            _assert_eq("5D altered mismatch", (r_alt.status_code, r_alt.json()), (409, {"error": "PAYLOAD_MISMATCH"}))
        else:
            _assert_eq("5D alt won", r_alt.status_code, 200)
            _assert_eq("5D pair mismatch", (ra.status_code, ra.json(), rb.status_code, rb.json()), (409, {"error": "PAYLOAD_MISMATCH"}, 409, {"error": "PAYLOAD_MISMATCH"}))
        if any(c not in (200, 409) for c in all_codes):
            raise AssertionError(f"5D unexpected statuses: {all_codes}")

        # 5E: Multiple sequential gaps in the same night (omit seq 2, later omit seq 5)
        sid_gap = f"LIVE-EXT-{run_id}-S5GAP"
        _assert_eq("5E start", (await post_event(client, base_url, _session_start(sid_gap, gap_timeout_ms=1500), stats))[0].status_code, 200)
        r_g3, e_g3 = await post_event(client, base_url, _transfer(sid_gap, 3, amount=1000, ts="2026-12-10T22:03:00+06:00"), stats)
        _assert_eq("5E gap 1 seq 3", (r_g3.status_code, r_g3.json()["balance_after"]), (200, 99000))
        if e_g3 < 1.3:
            raise AssertionError(f"5E gap 1 expired too early: {e_g3:.2f}s")
        r_l2, _ = await post_event(client, base_url, _login(sid_gap, 2, "2026-12-10T22:02:00+06:00"), stats)
        _assert_eq("5E late seq 2 STALE", (r_l2.status_code, r_l2.json()), (409, {"error": "STALE_SEQ"}))

        r_g4, _ = await post_event(client, base_url, _login(sid_gap, 4, "2026-12-10T22:04:00+06:00"), stats)
        _assert_eq("5E in-order seq 4", r_g4.status_code, 200)

        r_g6, e_g6 = await post_event(client, base_url, _transfer(sid_gap, 6, amount=2000, ts="2026-12-10T22:06:00+06:00"), stats)
        _assert_eq("5E gap 2 seq 6", (r_g6.status_code, r_g6.json()["balance_after"]), (200, 97000))
        if e_g6 < 1.3:
            raise AssertionError(f"5E gap 2 expired too early: {e_g6:.2f}s")
        r_l5, _ = await post_event(client, base_url, _login(sid_gap, 5, "2026-12-10T22:05:00+06:00"), stats)
        _assert_eq("5E late seq 5 STALE", (r_l5.status_code, r_l5.json()), (409, {"error": "STALE_SEQ"}))

        stats.passed = True
    except Exception as exc:
        stats.error = str(exc)
    return stats


# ---------------------------------------------------------------------------
# Suite 6: Concurrency, Ledger, Dhaka Timezone Boundary, Verdicts & Isolation
# ---------------------------------------------------------------------------
async def run_suite_6(client: httpx.AsyncClient, base_url: str, run_id: str) -> SuiteStats:
    stats = SuiteStats("Suite 6 — Concurrency, Dhaka Rollover, Verdicts & Isolation")
    try:
        # 6A: 30-request atomic balance rush (balance 10000, 30 x 1000 reversed)
        sid_rush = f"LIVE-EXT-{run_id}-S6RUSH"
        _assert_eq(
            "6A start",
            (await post_event(
                client, base_url,
                _session_start(sid_rush, accounts=[{"account_id": "A-100", "customer_id": "C-100", "balance": 10000}]),
                stats,
            ))[0].status_code,
            200,
        )
        rush_seqs = list(range(31, 1, -1))
        rush_resps = await asyncio.gather(*(
            post_event(
                client,
                base_url,
                _transfer(sid_rush, s, amount=1000, ts=f"2026-12-10T22:05:{s:02d}+06:00"),
                stats,
            )
            for s in rush_seqs
        ))
        approves = 0
        insuffs = 0
        for s, (r, _) in zip(rush_seqs, rush_resps, strict=True):
            _assert_eq(f"6A seq {s} status", r.status_code, 200)
            b = r.json()
            if b["balance_after"] < 0:
                raise AssertionError(f"6A negative balance on seq {s}: {b['balance_after']}")
            if b["decision"] == "APPROVE":
                approves += 1
            elif b["decision"] == "DECLINE" and b["reason_codes"] == ["INSUFFICIENT_FUNDS"]:
                insuffs += 1
            else:
                raise AssertionError(f"6A unexpected seq {s}: {b}")
        _assert_eq("6A counts", (approves, insuffs), (10, 20))
        by_seq_rush = {s: r.json()["balance_after"] for s, (r, _) in zip(rush_seqs, rush_resps, strict=True)}
        _assert_eq("6A final balance", by_seq_rush[31], 0)

        # 6B: Dhaka Midnight & Hour Rollover + HOLD_CAPACITY_EXCEEDED INTERNAL + Verdicts + Frozen Account
        sid_tz = f"LIVE-EXT-{run_id}-S6TZ"
        rules_tz = [
            {
                "id": "R-FRZ", "priority": 5, "enabled": True,
                "text": "If the amount is 30000 Taka or more, then decline it as account takeover, freeze the account, and don't check any further rules.",
            },
            {
                "id": "R-HOLD-TZ", "priority": 10, "enabled": True,
                "text": (
                    "If all of these: the Dhaka hour is 0 or more, the available balance is 1 or more, "
                    "the amount is 5000 Taka or more, and the number of earlier outgoing payments "
                    "(transfers, MFS cash-outs, card payments or bill payments) from the same account "
                    "in the 10 minutes before this one is 0 or more, "
                    "then hold it for the analysts as mule activity, and don't check any further rules."
                ),
            },
        ]
        _assert_eq(
            "6B start",
            (await post_event(
                client, base_url,
                _session_start(sid_tz, hold_capacity_per_hour=1, rules=rules_tz),
                stats,
            ))[0].status_code,
            200,
        )
        # 17:58:00Z = 23:58+06:00 (txn.hour == 23) -> HOLD
        r2, _ = await post_event(
            client, base_url,
            _transfer(sid_tz, 2, amount=5000, ts="2026-12-10T17:58:00Z", cp_id="X-BAD"),
            stats,
        )
        _assert_eq("6B seq 2 decision", r2.json()["decision"], "HOLD")
        _assert_eq("6B seq 2 txn.hour", r2.json()["facts"]["txn.hour"], 23)
        _assert_eq("6B seq 2 balance", r2.json()["balance_after"], 95000)

        # FRAUD verdict -> refunds A-100 to 100000, does NOT restore hour-23 capacity
        _assert_eq("6B seq 3 FRAUD", (await post_event(client, base_url, _verdict(sid_tz, 3, 2, "FRAUD", "2026-12-10T17:58:30Z"), stats))[0].status_code, 200)

        # 17:59:00Z = 23:59+06:00 INTERNAL transfer -> HOLD_CAPACITY_EXCEEDED -> APPROVE, debits A-100 (95000), credits A-200 (25000)
        r4, _ = await post_event(
            client, base_url,
            _transfer(sid_tz, 4, amount=5000, ts="2026-12-10T17:59:00Z", rail="INTERNAL", cp_id="A-200"),
            stats,
        )
        _assert_eq("6B seq 4 cap exceeded", (r4.json()["decision"], r4.json()["reason_codes"], r4.json()["balance_after"]), ("APPROVE", ["HOLD_CAPACITY_EXCEEDED"], 95000))

        # LEGIT verdict on already-approved seq 4 -> plain ACK, NO double credit to A-200
        _assert_eq("6B seq 5 LEGIT noop", (await post_event(client, base_url, _verdict(sid_tz, 5, 4, "LEGIT", "2026-12-10T17:59:30Z"), stats))[0].json()["decision"], "ACK")

        # Verify A-200 available balance == 25000 (not 20000 and not 30000) via A-200's transfer at 18:01:00Z (00:01+06:00, txn.hour == 0) -> fresh capacity grants HOLD!
        r6, _ = await post_event(
            client, base_url,
            _transfer(sid_tz, 6, amount=5000, ts="2026-12-10T18:01:00Z", account_id="A-200", cid="C-200", cp_id="X-OK"),
            stats,
        )
        _assert_eq("6B seq 6 A-200 hour 0 HOLD", r6.json()["decision"], "HOLD")
        _assert_eq("6B seq 6 txn.hour == 0", r6.json()["facts"]["txn.hour"], 0)
        _assert_eq("6B seq 6 A-200 pre-balance == 25000", r6.json()["facts"]["account.balance"], 25000)
        _assert_eq("6B seq 6 A-200 post-balance == 20000", r6.json()["balance_after"], 20000)

        # Freeze A-100 (amount 30000) -> DECLINE + FREEZE
        r7, _ = await post_event(client, base_url, _transfer(sid_tz, 7, amount=30000, ts="2026-12-10T18:02:00Z"), stats)
        _assert_eq("6B seq 7 freeze", (r7.json()["decision"], r7.json()["actions"]), ("DECLINE", [{"type": "FREEZE", "account_id": "A-100"}]))

        # Frozen money-out -> DECLINE ACCOUNT_FROZEN
        r8, _ = await post_event(client, base_url, _transfer(sid_tz, 8, amount=100, ts="2026-12-10T18:03:00Z"), stats)
        _assert_eq("6B seq 8 ACCOUNT_FROZEN", (r8.json()["decision"], r8.json()["reason_codes"]), ("DECLINE", ["ACCOUNT_FROZEN"]))

        # Frozen money-in (SALARY_CREDIT & REMITTANCE_IN) -> APPROVE & credit
        r9, _ = await post_event(client, base_url, {
            "session_id": sid_tz, "seq": 9, "type": "SALARY_CREDIT",
            "ts": "2026-12-10T18:04:00Z", "received_at": "2026-12-10T18:04:00Z",
            "customer": _cust(), "account_id": "A-100", "amount": 4000, "source": "Corp",
        }, stats)
        r10, _ = await post_event(client, base_url, {
            "session_id": sid_tz, "seq": 10, "type": "REMITTANCE_IN",
            "ts": "2026-12-10T18:05:00Z", "received_at": "2026-12-10T18:05:00Z",
            "customer": _cust(), "account_id": "A-100", "amount": 1000, "source_country": "AE",
        }, stats)
        _assert_eq("6B seq 9 salary on frozen", (r9.json()["decision"], r9.json()["balance_after"]), ("APPROVE", 99000))
        _assert_eq("6B seq 10 remit on frozen", (r10.json()["decision"], r10.json()["balance_after"]), ("APPROVE", 100000))

        # 6C: 5-session parallel chaos & isolation (identical IDs; Session 5 hits 1500ms gap while Sessions 1-4 run fast)
        iso_rules = [{
            "id": "R-ISO-CF", "priority": 10, "enabled": True,
            "text": "If whether the payee is confirmed fraud equals true, then decline it as mule activity, and don't check any further rules.",
        }]

        async def _iso_fast(idx: int) -> float:
            sid_i = f"LIVE-EXT-{run_id}-S6ISO-{idx}"
            t0 = time.perf_counter()
            await post_event(client, base_url, _session_start(sid_i, rules=iso_rules), stats)
            r_t2, _ = await post_event(client, base_url, _transfer(sid_i, 2, amount=1000 * idx, cp_id="X-SHARED"), stats)
            _assert_eq(f"6C S{idx} seq 2 APPROVE", r_t2.json()["decision"], "APPROVE")
            if idx == 1:
                await post_event(client, base_url, _verdict(sid_i, 3, 2, "FRAUD", "2026-12-10T22:11:00+06:00"), stats)
                r_t4, _ = await post_event(client, base_url, _transfer(sid_i, 4, amount=500, ts="2026-12-10T22:12:00+06:00", cp_id="X-SHARED"), stats)
                _assert_eq("6C S1 confirmed_fraud DECLINE", r_t4.json()["decision"], "DECLINE")
            else:
                r_t3, _ = await post_event(client, base_url, _transfer(sid_i, 3, amount=500, ts="2026-12-10T22:12:00+06:00", cp_id="X-SHARED"), stats)
                _assert_eq(f"6C S{idx} zero fraud bleed", r_t3.json()["decision"], "APPROVE")
                _assert_eq(f"6C S{idx} balance", r_t3.json()["balance_after"], 100000 - 1000 * idx - 500)
            return time.perf_counter() - t0

        async def _iso_gap() -> float:
            sid_g = f"LIVE-EXT-{run_id}-S6ISO-5"
            t0 = time.perf_counter()
            await post_event(client, base_url, _session_start(sid_g, gap_timeout_ms=1500), stats)
            r_g3, _ = await post_event(client, base_url, _transfer(sid_g, 3, amount=2000), stats)
            _assert_eq("6C S5 gap seq 3", r_g3.json()["balance_after"], 98000)
            return time.perf_counter() - t0

        iso_times = await asyncio.gather(_iso_fast(1), _iso_fast(2), _iso_fast(3), _iso_fast(4), _iso_gap())
        print(f"  [INFO] 5-session isolation times: fast={[round(t, 2) for t in iso_times[:4]]}s, gap={iso_times[4]:.2f}s")
        if max(iso_times[:4]) >= iso_times[4]:
            # Still allow small network jitter, but fast sessions should complete well below 8s and not stall behind 1.5s gap
            if max(iso_times[:4]) >= 1.4:
                raise AssertionError(f"6C fast sessions may have stalled behind gap: {iso_times}")

        stats.passed = True
    except Exception as exc:
        stats.error = str(exc)
    return stats


async def main_async(base_url: str) -> int:
    base_url = base_url.rstrip("/")
    run_id = uuid.uuid4().hex[:8]
    print(f"=== MIRAI Extreme Live Verification ({base_url}, run={run_id}) ===")

    async with httpx.AsyncClient() as client:
        suites = [
            await run_suite_1(client, base_url, run_id),
            await run_suite_2(client, base_url, run_id),
            await run_suite_3(client, base_url, run_id),
            await run_suite_4(client, base_url, run_id),
            await run_suite_5(client, base_url, run_id),
            await run_suite_6(client, base_url, run_id),
        ]

    print("\n=== SUMMARY ===")
    failed = 0
    for s in suites:
        tag = "PASS" if s.passed else "FAIL"
        print(f"[{tag}] {s.name} | calls={s.calls} | max_latency={s.max_latency_s:.3f}s")
        if not s.passed:
            failed += 1
            print(f"       ERROR: {s.error}")

    return 0 if failed == 0 else 1


def main() -> int:
    parser = argparse.ArgumentParser(description="Run 6 extreme live verification suites against Night Watch.")
    parser.add_argument("base_url", nargs="?", default=DEFAULT_BASE_URL, help="Live service base URL")
    args = parser.parse_args()
    return asyncio.run(main_async(args.base_url))


if __name__ == "__main__":
    raise SystemExit(main())
