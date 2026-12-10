#!/usr/bin/env python3
"""Lightweight live smoke test for Night Watch (/health + Night 0 replay)."""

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

DEFAULT_NIGHT0_PATH = (
    Path(__file__).resolve().parents[1] / "Essentials" / "Night_Watch_Night_0.json"
)


def _assert_match(seq: int, resp: httpx.Response, expected: dict[str, Any]) -> None:
    if resp.status_code != expected["status"]:
        raise AssertionError(
            f"seq={seq}: expected HTTP {expected['status']}, got {resp.status_code}: {resp.text}"
        )
    actual = resp.json()
    exp = expected["body"]

    for key in ("decision", "reason_codes", "matched_rules", "actions"):
        if actual.get(key) != exp[key]:
            raise AssertionError(
                f"seq={seq}: {key} mismatch: expected {exp[key]!r}, got {actual.get(key)!r}"
            )
    if "balance_after" in exp and actual.get("balance_after") != exp["balance_after"]:
        raise AssertionError(
            f"seq={seq}: balance_after mismatch: expected {exp['balance_after']!r}, got {actual.get('balance_after')!r}"
        )
    if "facts" in exp and actual.get("facts") != exp["facts"]:
        raise AssertionError(
            f"seq={seq}: facts mismatch: expected {exp['facts']!r}, got {actual.get('facts')!r}"
        )
    if "explanation" in exp and (
        not isinstance(actual.get("explanation"), str) or not actual["explanation"]
    ):
        raise AssertionError(f"seq={seq}: missing or empty explanation")


async def _check_health(
    client: httpx.AsyncClient,
    base_url: str,
    health_timeout: float,
) -> None:
    deadline = time.monotonic() + health_timeout
    last_err = "unknown error"
    while True:
        try:
            resp = await client.get(f"{base_url}/health", timeout=10.0)
            if resp.status_code == 200 and resp.json() == {"status": "ok"}:
                print(f"[PASS] GET {base_url}/health -> {resp.json()}")
                return
            last_err = f"HTTP {resp.status_code}: {resp.text}"
        except httpx.HTTPError as exc:
            last_err = str(exc)

        if time.monotonic() >= deadline:
            raise AssertionError(f"/health failed within {health_timeout:.0f}s: {last_err}")
        await asyncio.sleep(1.0)


async def _send_delivery(
    client: httpx.AsyncClient,
    base_url: str,
    delivery: dict[str, Any],
    delay_s: float = 0.0,
) -> tuple[int, dict[str, Any], httpx.Response, float]:
    if delay_s > 0:
        await asyncio.sleep(delay_s)
    event = delivery["event"]
    t0 = time.perf_counter()
    resp = await client.post(f"{base_url}/decide", json=event, timeout=8.0)
    ms = (time.perf_counter() - t0) * 1000.0
    return event["seq"], delivery, resp, ms


async def run_smoke(
    base_url: str,
    night0_path: Path,
    health_timeout: float,
    fresh_session: bool,
) -> None:
    base_url = base_url.rstrip("/")
    night0 = json.loads(night0_path.read_text(encoding="utf-8"))
    deliveries: list[dict[str, Any]] = copy.deepcopy(night0["deliveries"])
    waves = night0.get("waves", [])

    if fresh_session:
        suffix = uuid.uuid4().hex[:6]
        for d in deliveries:
            d["event"]["session_id"] = f"{d['event']['session_id']}-{suffix}"

    async with httpx.AsyncClient() as client:
        await _check_health(client, base_url, health_timeout)

        i = 0
        while i < len(deliveries):
            d = deliveries[i]
            if d.get("wave") == "ooo":
                block_id = d.get("block")
                block_items: list[dict[str, Any]] = []
                while (
                    i < len(deliveries)
                    and deliveries[i].get("wave") == "ooo"
                    and deliveries[i].get("block") == block_id
                ):
                    block_items.append(deliveries[i])
                    i += 1

                by_seq = {item["event"]["seq"]: item for item in block_items}
                if isinstance(block_id, int) and block_id < len(waves):
                    order = [s for s in waves[block_id]["order"] if s in by_seq]
                else:
                    order = list(by_seq.keys())

                results = await asyncio.gather(
                    *(
                        _send_delivery(client, base_url, by_seq[seq], delay_s=idx * 0.03)
                        for idx, seq in enumerate(order)
                    )
                )
                for seq, expected, resp, ms in sorted(results, key=lambda r: r[0]):
                    _assert_match(seq, resp, expected)
                    print(
                        f"[PASS] seq={seq} ({expected['event']['type']}, ooo) -> "
                        f"{resp.json()['decision']} ({ms:.1f}ms)"
                    )
            else:
                seq, expected, resp, ms = await _send_delivery(client, base_url, d)
                _assert_match(seq, resp, expected)
                print(
                    f"[PASS] seq={seq} ({expected['event']['type']}) -> "
                    f"{resp.json()['decision']} ({ms:.1f}ms)"
                )
                i += 1

    print("[OK] Night 0 live smoke test passed.")


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Check /health and replay Night 0 against a live Night Watch URL."
    )
    parser.add_argument("base_url", help="Base URL, e.g. https://mirai.onrender.com")
    parser.add_argument(
        "--night0",
        type=Path,
        default=DEFAULT_NIGHT0_PATH,
        help="Path to Night_Watch_Night_0.json",
    )
    parser.add_argument(
        "--health-timeout",
        type=float,
        default=90.0,
        help="Seconds to wait for /health (default: 90)",
    )
    parser.add_argument(
        "--fresh-session",
        action="store_true",
        help="Append a random suffix to session_id for repeat runs on a live server",
    )
    args = parser.parse_args()

    try:
        asyncio.run(
            run_smoke(
                base_url=args.base_url,
                night0_path=args.night0,
                health_timeout=args.health_timeout,
                fresh_session=args.fresh_session,
            )
        )
        return 0
    except Exception as exc:
        print(f"[FAIL] {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
