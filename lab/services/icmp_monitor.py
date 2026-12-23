#!/usr/bin/env python3
"""Fixed-period ICMP reachability monitor (scada-1 -> PLCs, switch SVI, ot-fw)."""
from __future__ import annotations

import argparse
import subprocess
import time


def ping(source: str, target: str) -> bool:
    try:
        result = subprocess.run(
            ["ping", "-n", "-c", "1", "-W", "1", "-I", source, target],
            capture_output=True, text=True, timeout=3)
    except subprocess.TimeoutExpired:
        return False
    return result.returncode == 0


def main() -> None:
    ap = argparse.ArgumentParser(description="scada-1 ICMP echo monitoring loop")
    ap.add_argument("source", help="local OT source address")
    ap.add_argument("targets", help="comma-separated target addresses")
    ap.add_argument("--interval", type=float, default=30.0)
    args = ap.parse_args()
    targets = [t.strip() for t in args.targets.split(",") if t.strip()]
    print(f"icmp-monitor: {args.source} -> {len(targets)} targets every {args.interval:g}s",
          flush=True)
    next_poll = time.monotonic()
    while True:
        for target in targets:
            ping(args.source, target)
        next_poll = max(next_poll + args.interval, time.monotonic())
        delay = next_poll - time.monotonic()
        if delay > 0:
            time.sleep(delay)


if __name__ == "__main__":
    main()
