#!/usr/bin/env python3
"""Shift-hour operator on an OT console.

Each running console draws independent Poisson setpoint actions (one FC6 write
with the same FC4/FC3 read-back as op.py). Actions occur only in the generator's
local-time shift windows; outside them the process sleeps instead of emitting
traffic. `--duration 0` means run until `just operators-stop`.
"""
import argparse
import random
import socket
import sys
import time
from datetime import datetime, timedelta
from pathlib import Path

from pymodbus.client import ModbusTcpClient

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from gen_topology import DYNAMICS, PLCS, ot_ip, shift_windows_arg


def parse_shift_windows(value: str) -> tuple[tuple[int, int], ...]:
    """Parse HH:MM-HH:MM,... into seconds since local midnight."""
    windows = []
    for item in value.split(","):
        start, end = item.strip().split("-", 1)
        parsed = []
        for clock in (start, end):
            hour, minute = (int(part) for part in clock.split(":"))
            if not 0 <= hour <= 23 or not 0 <= minute <= 59:
                raise ValueError(f"invalid shift clock {clock!r}")
            parsed.append(60 * hour + minute)
        if parsed[0] >= parsed[1]:
            raise ValueError("shift windows must not wrap midnight")
        windows.append(tuple(seconds * 60 for seconds in parsed))
    return tuple(sorted(windows))


def in_shift(ts: float, windows: tuple[tuple[int, int], ...]) -> bool:
    local = time.localtime(ts)
    second = local.tm_hour * 3600 + local.tm_min * 60 + local.tm_sec
    return any(start <= second < end for start, end in windows)


def next_shift_start(ts: float, windows: tuple[tuple[int, int], ...]) -> float:
    """Next local wall-clock window start strictly after ts (DST-safe)."""
    midnight = datetime.fromtimestamp(ts).replace(hour=0, minute=0,
                                                  second=0, microsecond=0)
    candidates = []
    for days in (0, 1, 2):
        for start, _end in windows:
            candidate = (midnight + timedelta(days=days, seconds=start)).timestamp()
            if candidate > ts:
                candidates.append(candidate)
    if not candidates:
        raise ValueError("at least one operator shift window is required")
    return min(candidates)


def parse_args(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--targets", default=",".join(PLCS),
                    help="comma-separated PLC hostnames")
    ap.add_argument("--write-mean", type=float,
                    default=DYNAMICS["operator_write_mean_s"],
                    help="mean seconds between Poisson writes in shifts")
    ap.add_argument("--shift-windows",
                    default=shift_windows_arg(),
                    help="local-time HH:MM-HH:MM windows, comma-separated")
    ap.add_argument("--duration", type=float, default=0.0,
                    help="seconds to run; 0 means until stopped (default: 0)")
    ap.add_argument("--sp-min", type=int, default=DYNAMICS["sp_min"])
    ap.add_argument("--sp-max", type=int, default=DYNAMICS["sp_max"])
    ap.add_argument("--sp-step", type=int, default=DYNAMICS["sp_step"])
    ap.add_argument("--selftest", action="store_true")
    args = ap.parse_args(argv)
    if args.write_mean <= 0 or args.duration < 0 or args.sp_step < 0:
        ap.error("write mean must be positive; duration and SP step cannot be negative")
    try:
        parse_shift_windows(args.shift_windows)
    except ValueError as exc:
        ap.error(str(exc))
    return args


def selftest() -> int:
    windows = parse_shift_windows("06:00-14:00,14:00-22:00")
    local = datetime.now().replace(hour=12, minute=0, second=0,
                                   microsecond=0).timestamp()
    assert in_shift(local, windows)
    assert in_shift(local + 4 * 3600, windows)
    assert not in_shift(local + 11 * 3600, windows)
    before = datetime.fromtimestamp(local).replace(hour=2).timestamp()
    morning = datetime.fromtimestamp(local).replace(hour=6).timestamp()
    assert abs(next_shift_start(before, windows) - morning) < 1
    night = datetime.fromtimestamp(local).replace(hour=23).timestamp()
    next_morning = morning + 24 * 3600
    assert abs(next_shift_start(night, windows) - next_morning) < 90 * 60
    a = parse_args(["--write-mean", "5", "--shift-windows", "06:00-14:00"])
    assert a.write_mean == 5 and a.duration == 0
    print("operator selftest OK: shift gate, next-shift scheduling, flags")
    return 0


def main() -> None:
    args = parse_args()
    windows = parse_shift_windows(args.shift_windows)
    targets = [host.strip() for host in args.targets.split(",") if host.strip()]
    if not targets:
        raise SystemExit("operator: at least one target is required")
    rng = random.Random()
    name = socket.gethostname()
    started = time.monotonic()
    deadline = started + args.duration if args.duration > 0 else None
    next_write = time.time() + rng.expovariate(1 / args.write_mean)
    sp_value = sum(p["sp"] for p in PLCS.values()) // len(PLCS)
    writes = 0
    print(f"operator {name}: Poisson mean {args.write_mean:g}s in "
          f"{args.shift_windows}; targets={','.join(targets)}", flush=True)
    try:
        while deadline is None or time.monotonic() < deadline:
            now = time.time()
            if not in_shift(now, windows):
                # Restart the Poisson process at the next shift, not at night.
                next_write = next_shift_start(now, windows) + rng.expovariate(
                    1 / args.write_mean)
                wake = min(next_shift_start(now, windows), now + 60)
            else:
                wake = min(next_write, now + 60)
            if now < next_write or not in_shift(now, windows):
                pause = max(0.0, min(wake, now + 60) - now)
                if deadline is not None:
                    pause = min(pause, max(0.0, deadline - time.monotonic()))
                time.sleep(pause)
                continue

            plc = rng.choice(targets)
            sp_value = max(args.sp_min, min(args.sp_max,
                           sp_value + rng.randint(-args.sp_step, args.sp_step)))
            client = ModbusTcpClient(ot_ip(plc), port=502)
            ts = time.strftime("%H:%M:%S")
            try:
                if not client.connect():
                    raise ConnectionError(f"connect to {plc}:502 failed")
                wr = client.write_register(0, sp_value, slave=1)
                if wr.isError():
                    print(f"[{ts}] operator {plc}: FC6 hr[0]={sp_value} FAILED: {wr}",
                          flush=True)
                else:
                    writes += 1
                    print(f"[{ts}] operator {plc}: setpoint {sp_value / 10:.1f} C",
                          flush=True)
                # Same confirmation read-back sequence as op.py and simulate.py.
                ri = client.read_input_registers(0, count=2, slave=1)
                rr = client.read_holding_registers(0, count=1, slave=1)
                if ri.isError() or rr.isError():
                    print(f"[{ts}] operator {plc}: read-back failed {ri} / {rr}",
                          flush=True)
            except Exception as exc:
                print(f"[{ts}] operator {plc}: {exc} (next action scheduled)",
                      flush=True)
            finally:
                client.close()
            next_write = time.time() + rng.expovariate(1 / args.write_mean)
    except KeyboardInterrupt:
        pass
    print(f"operator {name}: done, {writes} accepted writes", flush=True)


if __name__ == "__main__":
    if "--selftest" in sys.argv[1:]:
        sys.exit(selftest())
    main()
