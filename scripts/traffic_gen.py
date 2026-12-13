#!/usr/bin/env python3
"""Kestrel SOC - synthetic traffic producer (standard library only).

The producer exercises the same ingestion API that a forwarder or the client VM
would use. Every address comes from RFC 5737 / RFC 3849 documentation ranges, so
nothing here can point at a real host.

Examples
--------
  python scripts/traffic_gen.py --url http://localhost:8080/api/v1/ingest \
      --key "$KESTREL_BOOTSTRAP_API_KEY" --scenario mixed --rate 2

  docker compose --profile demo up traffic-gen
"""

from __future__ import annotations

import argparse
import json
import os
import random
import signal
import sys
import time
import urllib.error
import urllib.request
from itertools import cycle
from typing import Any

DOC_IPS = [
    "203.0.113.10",
    "203.0.113.24",
    "203.0.113.66",
    "203.0.113.77",
    "203.0.113.88",
    "198.51.100.15",
    "198.51.100.23",
    "192.0.2.50",
    "2001:db8:beef::44",
]
USERS = ["maya", "omar", "sara", "liam", "noah"]
HOSTS = ["kestrel-client", "kestrel-server"]
STOP = False


def _stop(_signum: int, _frame: Any) -> None:
    global STOP
    STOP = True


def send(url: str, key: str, payload: dict[str, Any], timeout: float = 5.0) -> dict[str, Any]:
    body = json.dumps(payload).encode()
    request = urllib.request.Request(
        url,
        data=body,
        method="POST",
        headers={
            "Content-Type": "application/json",
            "X-API-Key": key,
            "User-Agent": "kestrel-traffic-gen/1.0",
        },
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return json.loads(response.read().decode() or "{}")
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode(errors="replace")[:200]
        return {"error": exc.code, "detail": detail}
    except (urllib.error.URLError, TimeoutError) as exc:
        return {"error": "unreachable", "detail": str(exc)[:200]}


def base_event(event_type: str, username: str | None = None, ip: str | None = None) -> dict[str, Any]:
    return {
        "event_type": event_type,
        "username": username or random.choice(USERS),
        "src_ip": ip or random.choice(DOC_IPS),
        "host": random.choice(HOSTS),
        "source": "traffic-gen",
        "metadata": {"synthetic": True, "range": "TEST-NET"},
    }


def benign() -> list[dict[str, Any]]:
    roll = random.random()
    if roll < 0.55:
        return [base_event("http_request")]
    if roll < 0.85:
        return [base_event("login_success")]
    if roll < 0.95:
        return [base_event("login_failed")]
    return [base_event("sudo", username=random.choice(["maya", "omar"]))]


def brute_force() -> list[dict[str, Any]]:
    ip = random.choice(["203.0.113.66", "198.51.100.23"])
    return [base_event("login_failed", username="sara", ip=ip) for _ in range(7)]


def request_spike() -> list[dict[str, Any]]:
    ip = "203.0.113.90"
    return [base_event("http_request", ip=ip) for _ in range(55)]


def quiet_hours() -> list[dict[str, Any]]:
    return [base_event("login_success", username="maya", ip="198.51.100.15")]


def privileged() -> list[dict[str, Any]]:
    return [base_event("login_success", username=random.choice(["root", "admin"]), ip="192.0.2.50")]


SCENARIOS = {
    "benign": [benign],
    "brute": [brute_force],
    "spike": [request_spike],
    "quiet": [quiet_hours],
    "privileged": [privileged],
    "mixed": [benign, benign, benign, brute_force, request_spike, quiet_hours, privileged],
}


def main() -> int:
    parser = argparse.ArgumentParser(description="Kestrel SOC synthetic event producer")
    parser.add_argument("--url", default=os.getenv("KESTREL_INGEST_URL", "http://localhost:8080/api/v1/ingest"))
    parser.add_argument("--key", default=os.getenv("KESTREL_API_KEY", ""))
    parser.add_argument("--scenario", default="mixed", choices=sorted(SCENARIOS))
    parser.add_argument("--rate", type=float, default=1.0, help="batches per second")
    parser.add_argument("--duration", type=int, default=60, help="seconds; 0 = run until interrupted")
    parser.add_argument("--seed", type=int, default=None)
    args = parser.parse_args()

    if not args.key:
        print("error: provide --key or KESTREL_API_KEY", file=sys.stderr)
        return 2
    if args.seed is not None:
        random.seed(args.seed)

    signal.signal(signal.SIGINT, _stop)
    signal.signal(signal.SIGTERM, _stop)

    print(f"Kestrel traffic -> {args.url}  scenario={args.scenario} rate={args.rate}/s")
    started = time.monotonic()
    sent = alerts = errors = 0
    batches = cycle(SCENARIOS[args.scenario])
    interval = 1.0 / args.rate if args.rate > 0 else 0.0

    while not STOP:
        if args.duration and time.monotonic() - started >= args.duration:
            break
        for payload in next(batches)():
            result = send(args.url, args.key, payload)
            if "error" in result:
                errors += 1
                if errors in (1, 10, 50) or errors % 100 == 0:
                    print(f"  ! {result['error']}: {result.get('detail', '')}", file=sys.stderr)
                if result.get("error") == "unreachable":
                    time.sleep(2)
            else:
                sent += 1
                alerts += len(result.get("alerts") or [])
        if interval:
            time.sleep(interval)

    elapsed = max(0.1, time.monotonic() - started)
    print(
        f"done: {sent} events, {alerts} alerts raised, {errors} errors, "
        f"{sent / elapsed:.1f} events/s"
    )
    return 0 if sent else 1


if __name__ == "__main__":
    raise SystemExit(main())
