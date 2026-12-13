#!/usr/bin/env python3
"""Kestrel SOC - synthetic workload for the client VM.

Writes one line per simulated activity to /var/log/kestrel/demo.log. The Wazuh
agent forwards the file, and the manager's kestrel-demo decoder turns each line
into data.* fields. All addresses are from documentation ranges.

Line format (space separated, stable order):

    kestrel-demo tenant=<slug> event=<type> user=<name> srcip=<addr> host=<host>

The program is deliberately dependency-free so the client VM needs no pip
packages.
"""

from __future__ import annotations

import argparse
import os
import random
import signal
import socket
import time
from pathlib import Path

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
STOP = False


def _stop(_signum, _frame) -> None:
    global STOP
    STOP = True


class Writer:
    def __init__(self, path: Path, tenant: str, host: str) -> None:
        self.path = path
        self.tenant = tenant
        self.host = host
        self.handle = None

    def open(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.handle = self.path.open("a", encoding="utf-8", buffering=1)

    def line(self, event: str, user: str = "-", srcip: str = "-") -> None:
        if self.handle is None:
            return
        # Keep the decoder contract: tenant, event, user, srcip, host, then msg.
        self.handle.write(
            f"kestrel-demo tenant={self.tenant} event={event} "
            f"user={user} srcip={srcip} host={self.host} msg=\"synthetic {event}\"\n"
        )


def workload(writer: Writer, rng: random.Random, scenario: str) -> None:
    if scenario == "mixed":
        roll = rng.random()
        if roll < 0.45:
            scenario = "benign"
        elif roll < 0.60:
            scenario = "brute"
        elif roll < 0.72:
            scenario = "spike"
        elif roll < 0.86:
            scenario = "quiet"
        else:
            scenario = "privileged"

    if scenario == "brute":
        ip = rng.choice(["203.0.113.66", "198.51.100.23"])
        for _ in range(6):
            writer.line("login_failed", "sara", ip)
        return

    if scenario == "spike":
        for _ in range(45):
            writer.line("http_request", "-", "203.0.113.90")
        return

    if scenario == "quiet":
        writer.line("login_success", "maya", "198.51.100.15")
        return

    if scenario == "privileged":
        writer.line("login_success", rng.choice(["root", "admin"]), "192.0.2.50")
        return

    # Benign baseline. A few real-looking successes and failures.
    roll = rng.random()
    if roll < 0.55:
        writer.line("http_request", "-", rng.choice(DOC_IPS))
    elif roll < 0.85:
        writer.line("login_success", rng.choice(USERS), rng.choice(DOC_IPS))
    elif roll < 0.96:
        writer.line("login_failed", rng.choice(USERS), rng.choice(DOC_IPS))
    else:
        writer.line("sudo", rng.choice(["maya", "omar"]), "192.0.2.10")


def main() -> int:
    parser = argparse.ArgumentParser(description="Kestrel client synthetic workload")
    parser.add_argument("--log", default="/var/log/kestrel/demo.log")
    parser.add_argument("--tenant", default=os.getenv("KESTREL_TENANT_SLUG", "kestrel-labs"))
    parser.add_argument("--host", default=socket.gethostname())
    parser.add_argument("--interval", type=float, default=4.0)
    parser.add_argument("--scenario", default="mixed")
    parser.add_argument("--seed", type=int, default=None)
    parser.add_argument("--duration", type=int, default=0, help="seconds; 0 = forever")
    parser.add_argument("--once", action="store_true")
    args = parser.parse_args()

    if args.seed is not None:
        random.seed(args.seed)
    rng = random.Random(args.seed)
    signal.signal(signal.SIGINT, _stop)
    signal.signal(signal.SIGTERM, _stop)

    writer = Writer(Path(args.log), args.tenant, args.host)
    writer.open()
    started = time.monotonic()
    print(f"writing synthetic events to {args.log} as {args.host}", flush=True)

    while not STOP:
        if args.once or (args.duration and time.monotonic() - started >= args.duration):
            workload(writer, rng, args.scenario)
            break
        workload(writer, rng, args.scenario)
        time.sleep(max(0.2, args.interval))

    if writer.handle:
        writer.handle.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
