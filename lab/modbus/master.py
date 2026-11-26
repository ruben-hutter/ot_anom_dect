#!/usr/bin/env python3
"""HMI/SCADA poller for the ot-anom OT lab.

One persistent Modbus/TCP session per target PLC, polling on a fixed period:
each scan cycle reads the process value + heater state (FC4) of EVERY target
in turn (like a SCADA scan loop walking its poll table), and every Nth cycle
also checks each target's setpoint (FC3). Never writes — operator changes go
through op.py (`just sp`). This fixed-period, read-mostly, multi-target scan
pattern is the "normal" traffic baseline for anomaly detection.

    python3 master.py [host ...] [--targets a,b,c] [--interval SECONDS]
                      [--duration SECONDS] [--fc3-every N]

Targets come from positional args and/or --targets (comma-separated); the
default is the original single-PLC lab target `modbus-server`. A flaky
target is logged and retried on the next cycle instead of killing the poller.

Ctrl-C ends the poll cleanly.
"""
import argparse
import time

from pymodbus.client import ModbusTcpClient


def main() -> None:
    ap = argparse.ArgumentParser(
        description="HMI/SCADA poller: fixed-period scan-loop reads of PV/heater/setpoint")
    ap.add_argument("hosts", nargs="*",
                    help="PLC hostnames to poll (default: modbus-server)")
    ap.add_argument("--targets", default="",
                    help="additional comma-separated PLC hostnames")
    ap.add_argument("--interval", type=float, default=2.0,
                    help="scan period in seconds (default: 2)")
    ap.add_argument("--duration", type=float, default=30.0,
                    help="stop after this many seconds (default: 30)")
    ap.add_argument("--fc3-every", type=int, default=10,
                    help="setpoint (FC3) check every Nth cycle, 0 disables (default: 10)")
    args = ap.parse_args()

    targets = args.hosts + [h.strip() for h in args.targets.split(",") if h.strip()]
    if not targets:
        targets = ["modbus-server"]

    clients = {h: ModbusTcpClient(h, port=502) for h in targets}
    print(
        f"polling {', '.join(targets)}:502 every {args.interval:g}s "
        f"for {args.duration:g}s (Ctrl-C to stop)",
        flush=True,
    )

    deadline = time.monotonic() + args.duration
    next_scan = time.monotonic()
    cycle = 0
    setpoints = {h: None for h in targets}  # cached from the periodic FC3 check
    try:
        while time.monotonic() < deadline:
            cycle += 1
            ts = time.strftime("%H:%M:%S")
            sp_cycle = args.fc3_every and cycle % args.fc3_every == 0
            for host in targets:
                client = clients[host]
                try:
                    if not client.connect():
                        raise ConnectionError(f"connect to {host}:502 failed")
                    ri = client.read_input_registers(0, count=2, slave=1)
                    if ri.isError():
                        print(f"[{ts}] {host}: FC4 error: {ri}", flush=True)
                    else:
                        pv, heater = ri.registers[0] / 10, bool(ri.registers[1])
                        line = (f"[{ts}] {host}: PV={pv:.1f} C "
                                f"heater={'on' if heater else 'off'}")
                        if setpoints[host] is not None:
                            line += f" SP={setpoints[host] / 10:.1f} C"
                        print(line, flush=True)
                    if sp_cycle:  # periodic setpoint check, cheap realistic variety
                        rr = client.read_holding_registers(0, count=1, slave=1)
                        if rr.isError():
                            print(f"[{ts}] {host}: FC3 error: {rr}", flush=True)
                        else:
                            setpoints[host] = rr.registers[0]
                            print(f"[{ts}] {host}: SP check: hr[0]={setpoints[host] / 10:.1f} C",
                                  flush=True)
                except Exception as e:  # flaky target: log, retry next cycle
                    print(f"[{ts}] {host}: {e} (will retry)", flush=True)
                    try:
                        client.close()
                    except Exception:
                        pass
            # fixed-period pacing: sleep out the remainder of this scan cycle
            next_scan = max(next_scan + args.interval, time.monotonic())
            if next_scan > time.monotonic():
                time.sleep(next_scan - time.monotonic())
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
    main()
