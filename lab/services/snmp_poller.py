#!/usr/bin/env python3
"""SNMPv2c NMS poller for scada-1: sysUpTime + a handful of ifTable OIDs."""
from __future__ import annotations

import argparse
import subprocess
import time

OIDS = [
    "1.3.6.1.2.1.1.3.0",       # sysUpTime.0
    "1.3.6.1.2.1.2.1.0",       # ifNumber.0
    "1.3.6.1.2.1.2.2.1.2.1",   # ifDescr.1
    "1.3.6.1.2.1.2.2.1.2.2",   # ifDescr.2
    "1.3.6.1.2.1.2.2.1.2.3",   # ifDescr.3
    "1.3.6.1.2.1.2.2.1.8.1",   # ifOperStatus.1
    "1.3.6.1.2.1.2.2.1.8.2",   # ifOperStatus.2
    "1.3.6.1.2.1.2.2.1.10.1",  # ifInOctets.1
    "1.3.6.1.2.1.2.2.1.16.1",  # ifOutOctets.1
]


def poll(targets: list[str], community: str) -> None:
    for target in targets:
        cmd = ["snmpget", "-v2c", "-c", community, "-t", "1", "-r", "1",
               "-On", target, *OIDS]
        failure = ""
        for attempt in range(2):
            try:
                result = subprocess.run(cmd, capture_output=True, text=True, timeout=5)
            except subprocess.TimeoutExpired:
                failure = "timed out"
                result = None
            else:
                if result.returncode == 0:
                    failure = ""
                    break
                lines = (result.stderr or result.stdout).strip().splitlines()
                failure = lines[-1] if lines else str(result.returncode)
            if attempt == 0:
                time.sleep(4.0)
        if failure:
            print(f"snmp-poller: {target} failed: {failure}", flush=True)


def main() -> None:
    ap = argparse.ArgumentParser(description="scada-1 SNMPv2c NMS poll loop")
    ap.add_argument("targets", help="comma-separated agent OT addresses")
    ap.add_argument("--community", default="public")
    ap.add_argument("--interval", type=float, default=60.0)
    args = ap.parse_args()
    targets = [t.strip() for t in args.targets.split(",") if t.strip()]
    print(f"snmp-poller: {args.community} v2c -> {', '.join(targets)} every {args.interval:g}s",
          flush=True)
    time.sleep(4.0)
    next_poll = time.monotonic()
    while True:
        poll(targets, args.community)
        next_poll = max(next_poll + args.interval, time.monotonic())
        delay = next_poll - time.monotonic()
        if delay > 0:
            time.sleep(delay)


if __name__ == "__main__":
    main()
