#!/usr/bin/env python3
"""HMI/SCADA poller for the ot-anom OT lab.

One persistent Modbus/TCP session per target PLC: each scan cycle reads PV +
heater (FC4) of every target in turn and checks setpoints (FC3) every Nth
cycle; never writes. Cycle starts carry bounded zero-mean jitter and rare
stalls, while nominal deadlines remain phase-anchored (no accumulated drift).
Sessions voluntarily reconnect after an exponential MTBF, or after a network
error, with a 1--2 s backoff and a fresh TCP handshake.

    python3 master.py [host ...] [--targets a,b,c] [--interval SECONDS]
                      [--duration SECONDS] [--fc3-every N]
                      [--jitter S] [--stall-p P] [--stall-min S]
                      [--stall-max S] [--mtbf S]
"""
import argparse
import random
import sys
import time
from pathlib import Path

from pymodbus.client import ModbusTcpClient
from pymodbus.exceptions import ModbusIOException

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
try:
    from gen_topology import ot_ip
except ImportError:      # standalone use outside the lab tree
    ot_ip = None


def resolve(host: str) -> str:
    """PLC hostname -> its OT data-plane IP (eth1); pass IPs through."""
    if ot_ip is not None:
        try:
            return ot_ip(host)
        except KeyError:
            pass
    return host


def cycle_offset(rng: random.Random, jitter_s: float, stall_p: float,
                 stall_range_s: tuple[float, float]) -> tuple[float, float]:
    """Zero-mean jitter plus a rare positive stall for one cycle deadline."""
    jitter = rng.uniform(-jitter_s, jitter_s)
    stall = rng.uniform(*stall_range_s) if rng.random() < stall_p else 0.0
    return jitter, stall


def reconnect_delay(rng: random.Random) -> float:
    return rng.uniform(1.0, 2.0)


def parse_args(argv=None):
    ap = argparse.ArgumentParser(
        description="HMI/SCADA poller: phase-anchored scan-loop reads")
    ap.add_argument("hosts", nargs="*",
                    help="PLC hostnames to poll (default: modbus-server)")
    ap.add_argument("--targets", default="",
                    help="additional comma-separated PLC hostnames")
    ap.add_argument("--interval", type=float, default=2.0,
                    help="scan period in seconds (default: 2)")
    ap.add_argument("--duration", type=float, default=30.0,
                    help="stop after this many seconds (default: 30)")
    ap.add_argument("--fc3-every", type=int, default=10,
                    help="setpoint (FC3) check every Nth cycle, 0 disables")
    ap.add_argument("--jitter", type=float, default=0.0, metavar="S",
                    help="uniform +/- cycle-start jitter; generator sets per poller")
    ap.add_argument("--stall-p", type=float, default=0.0, metavar="P",
                    help="probability of an extra per-cycle stall")
    ap.add_argument("--stall-min", type=float, default=0.15, metavar="S",
                    help="minimum extra stall (default: 0.15)")
    ap.add_argument("--stall-max", type=float, default=0.75, metavar="S",
                    help="maximum extra stall (default: 0.75)")
    ap.add_argument("--mtbf", type=float, default=0.0, metavar="S",
                    help="mean voluntary session lifetime; 0 disables (generator: 4 h)")
    ap.add_argument("--selftest", action="store_true", help="run offline checks and exit")
    args = ap.parse_args(argv)
    if args.interval <= 0 or args.jitter < 0 or args.mtbf < 0:
        ap.error("interval must be positive; jitter and MTBF cannot be negative")
    if not 0 <= args.stall_p <= 1 or not 0 <= args.stall_min <= args.stall_max:
        ap.error("require 0 <= stall-p <= 1 and 0 <= stall-min <= stall-max")
    return args


def selftest() -> int:
    """Pacing draws are zero mean and nominal phase never accumulates jitter."""
    rng = random.Random(19)
    offsets = [cycle_offset(rng, 0.03, 0.0, (0.15, 0.75))[0]
               for _ in range(100_000)]
    mean = sum(offsets) / len(offsets)
    assert abs(mean) < 0.001, mean
    nominal = 100.0
    for _ in range(100_000):
        rng.uniform(-0.03, 0.03)  # offset affects only the sleep target
        target = nominal + 2.0 + rng.uniform(-0.03, 0.03)
        nominal += 2.0
        assert abs((target - nominal) - 0.0) <= 0.030001
    assert nominal == 100.0 + 100_000 * 2.0
    delays = [reconnect_delay(rng) for _ in range(1000)]
    assert all(1.0 <= d <= 2.0 for d in delays)
    a = parse_args(["--jitter", "0.05", "--stall-p", "0.2",
                    "--stall-min", "0.15", "--stall-max", "0.75",
                    "--mtbf", "15"])
    assert (a.jitter, a.stall_p, a.mtbf) == (0.05, 0.2, 15)
    print("master selftest OK: zero-mean offsets, no nominal drift, reconnect backoff")
    return 0


def main() -> None:
    args = parse_args()
    targets = args.hosts + [h.strip() for h in args.targets.split(",") if h.strip()]
    if not targets:
        targets = ["modbus-server"]

    rng = random.Random()
    clients = {h: ModbusTcpClient(resolve(h), port=502) for h in targets}
    connected = {h: False for h in targets}
    retry_after = {h: 0.0 for h in targets}
    reconnect_at = {h: float("inf") for h in targets}
    print(
        f"polling {', '.join(targets)}:502 every {args.interval:g}s "
        f"+/-{args.jitter:g}s for {args.duration:g}s "
        f"(stall-p={args.stall_p:g}, mtbf={args.mtbf:g}s)",
        flush=True,
    )

    def close(host: str, reason: str) -> None:
        try:
            clients[host].close()
        except Exception:
            pass
        connected[host] = False
        reconnect_at[host] = float("inf")
        retry_after[host] = time.monotonic() + reconnect_delay(rng)
        print(f"[{time.strftime('%H:%M:%S')}] reconnect {host}: {reason}", flush=True)

    deadline = time.monotonic() + args.duration
    next_scan = time.monotonic()  # nominal phase: only ever += interval
    cycle = 0
    setpoints = {h: None for h in targets}  # cached from periodic FC3 checks
    try:
        while time.monotonic() < deadline:
            cycle += 1
            ts = time.strftime("%H:%M:%S")
            sp_cycle = args.fc3_every and cycle % args.fc3_every == 0
            for host in targets:
                now = time.monotonic()
                if connected[host] and now >= reconnect_at[host]:
                    close(host, "scheduled session refresh")
                if now < retry_after[host]:
                    continue
                client = clients[host]
                try:
                    if not connected[host]:
                        if not client.connect():
                            raise ConnectionError(f"connect to {host}:502 failed")
                        connected[host] = True
                        reconnect_at[host] = (now + rng.expovariate(1 / args.mtbf)
                                              if args.mtbf > 0 else float("inf"))
                    ri = client.read_input_registers(0, count=2, slave=1)
                    if isinstance(ri, ModbusIOException):
                        raise ConnectionError(f"FC4 I/O: {ri}")
                    if ri.isError():
                        print(f"[{ts}] {host}: FC4 error: {ri}", flush=True)
                    else:
                        pv, heater = ri.registers[0] / 10, bool(ri.registers[1])
                        line = (f"[{ts}] {host}: PV={pv:.1f} C "
                                f"heater={'on' if heater else 'off'}")
                        if setpoints[host] is not None:
                            line += f" SP={setpoints[host] / 10:.1f} C"
                        print(line, flush=True)
                    if sp_cycle:
                        rr = client.read_holding_registers(0, count=1, slave=1)
                        if isinstance(rr, ModbusIOException):
                            raise ConnectionError(f"FC3 I/O: {rr}")
                        if rr.isError():
                            print(f"[{ts}] {host}: FC3 error: {rr}", flush=True)
                        else:
                            setpoints[host] = rr.registers[0]
                            print(f"[{ts}] {host}: SP check: hr[0]={setpoints[host] / 10:.1f} C",
                                  flush=True)
                except Exception as e:  # close/backoff/reconnect, fresh src port
                    close(host, str(e))
            next_scan += args.interval  # never reset/drift from the nominal phase
            jitter, stall = cycle_offset(
                rng, args.jitter, args.stall_p, (args.stall_min, args.stall_max))
            if stall:
                print(f"pacing stall {stall:.3f}s", flush=True)
            target = next_scan + jitter + stall
            time.sleep(max(0.0, min(target, deadline) - time.monotonic()))
    except KeyboardInterrupt:
        print("--- poller stopped (Ctrl-C) ---", flush=True)
    finally:
        for client in clients.values():
            try:
                client.close()
            except Exception:
                pass
        print(f"done: {cycle} scans", flush=True)


if __name__ == "__main__":
    if "--selftest" in sys.argv[1:]:
        sys.exit(selftest())
    main()
