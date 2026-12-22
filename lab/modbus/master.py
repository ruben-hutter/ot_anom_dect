#!/usr/bin/env python3
"""HMI/SCADA poller for the ot-anom OT lab.

One persistent Modbus/TCP session per target PLC: each scan cycle reads PV +
heater (FC4) of every target in turn and checks setpoints (FC3) every Nth
cycle; never writes. This fixed-period, read-mostly, multi-target scan
pattern is the lab's "normal" traffic baseline. Targets are resolved to
their zoned OT data-plane IPs (gen_topology.ot_ip — 172.31.100/101/102.x
over eth1); bare hostnames still work for the 1-PLC smoke-test mode. Flaky
targets are logged and retried next cycle; Ctrl-C ends the poll cleanly.

    python3 master.py [host ...] [--targets a,b,c] [--interval SECONDS]
                      [--duration SECONDS] [--fc3-every N]
"""
import argparse
import socket
import sys
import time
from pathlib import Path

from pymodbus.client import ModbusTcpClient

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

    clients = {h: ModbusTcpClient(resolve(h), port=502) for h in targets}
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
