#!/usr/bin/env python3
"""Accelerated ~90-second live verification of P4 traffic dynamics.

Runs only hmi-1 -> plc-01 with demo jitter/stall/session settings, forces one
PLC outage, and asserts the observable effects in Zeek's Modbus and conn logs.
Other pollers may run, but an existing hmi-1 master is stopped to avoid mixing
sessions on the pair under test.
"""
import argparse
import json
import statistics
import subprocess
import time
from pathlib import Path

from gen_topology import ot_ip

MASTER = "hmi-1"
PLC = "plc-01"
DURATION = 84.0
RESTART_AFTER = 32.0
DOWNTIME = 5.0
PERIOD = 2.0
JITTER = 0.05
STALL_P = 0.20
STALL_RANGE = (0.15, 0.75)
MTBF = 12.0
LOG_DIR = Path("data/sensor-logs")


def docker(*args: str, check: bool = True) -> str:
    result = subprocess.run(["docker", *args], text=True,
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    if check and result.returncode:
        raise RuntimeError(f"docker {' '.join(args)}:\n{result.stdout}")
    return result.stdout


def json_records(path: Path, since: float) -> list[dict]:
    if not path.exists():
        return []
    rows = []
    for line in path.read_text(errors="replace").splitlines():
        try:
            row = json.loads(line)
            if float(row["ts"]) >= since:
                rows.append(row)
        except (ValueError, KeyError, TypeError, json.JSONDecodeError):
            continue
    return rows


def request_times(rows: list[dict], src: str, dst: str) -> list[float]:
    # Orphaned response flushes can repeat the request's uid+tid a few ms later;
    # count each Modbus transaction once, at its first (request) timestamp.
    ordered = sorted((row for row in rows
                      if row.get("id.orig_h") == src
                      and row.get("id.resp_h") == dst
                      and row.get("func") == "READ_INPUT_REGISTERS"),
                     key=lambda row: float(row["ts"]))
    seen, times = set(), []
    for row in ordered:
        key = (row.get("uid"), row.get("tid"))
        if key not in seen:
            seen.add(key)
            times.append(float(row["ts"]))
    return times


def summarize(times: list[float]) -> dict:
    gaps = [b - a for a, b in zip(times, times[1:])]
    regular = [gap for gap in gaps if PERIOD - 0.20 <= gap <= PERIOD + 0.20]
    return {
        "requests": len(times),
        "regular_gaps": len(regular),
        "iat_mean_s": statistics.mean(regular) if regular else None,
        "iat_sd_s": statistics.stdev(regular) if len(regular) >= 2 else None,
        "max_gap_s": max(gaps, default=0.0),
        "stall_gaps": sum(PERIOD + STALL_RANGE[0] <= gap <= 3.0
                           for gap in gaps),
        "gaps": gaps,
    }


def evaluate(times: list[float], connections: set[tuple[str, int]],
             restart_requested: float, poller_log: str) -> dict:
    stats = summarize(times)
    failures = []
    if stats["requests"] < 25:
        failures.append(f"only {stats['requests']} FC4 requests")
    if stats["iat_sd_s"] is None or not 0.005 <= stats["iat_sd_s"] <= 0.12:
        failures.append(f"regular IAT sd {stats['iat_sd_s']} outside 0.005..0.12 s")
    if not stats["stall_gaps"]:
        failures.append("no request IAT reached the 0.15 s minimum stall")
    if len(connections) < 2 or "scheduled session refresh" not in poller_log:
        failures.append(f"no observed reconnect handshake (connections={connections})")
    outage_end = restart_requested + DOWNTIME
    # The final in-flight unmatched request can be logged just as SIGTERM returns;
    # tolerate that boundary, but never traffic through the rest of the outage.
    during = [ts for ts in times if restart_requested + 1 <= ts < outage_end]
    before = [ts for ts in times if ts < restart_requested]
    resumed = [ts for ts in times if ts >= outage_end + 1]
    outage_gap = min(resumed) - max(before) if before and resumed else 0.0
    if during or outage_gap < DOWNTIME:
        failures.append("PLC outage was not a request-free gap >= downtime")
    if not resumed:
        failures.append("post-downtime traffic resumption missing")
    stats["outage_gap_s"] = outage_gap
    stats.pop("gaps")
    stats["unique_uid_source_ports"] = len(connections)
    stats["failures"] = failures
    return stats


def selftest() -> int:
    # 40 normal requests, one stall, one reconnect/outage gap, then recovery.
    times = [100.0]
    for i in range(1, 41):
        delta = 2.015 if i % 2 else 1.985
        if i == 10:
            delta += 0.4
        if i == 25:
            delta += 6.0
        times.append(times[-1] + delta)
    stats = evaluate(times, {("C1", 40000), ("C2", 40001)}, times[24] + 0.5,
                     "reconnect plc-01: scheduled session refresh")
    assert not stats["failures"], stats
    stats = evaluate(times[:12], {("C1", 40000)}, 146.0, "")
    assert len(stats["failures"]) >= 3, stats
    print("dynamics-check selftest OK: synthetic sensor assertions")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--selftest", action="store_true")
    args = ap.parse_args()
    if args.selftest:
        return selftest()

    mnode = f"clab-ot-anom-{MASTER}"
    pnode = f"clab-ot-anom-{PLC}"
    src, dst = ot_ip(MASTER), ot_ip(PLC)
    started = time.time()
    command = (
        "python3 /opt/modbus/master.py --targets plc-01 --interval 2"
        f" --duration {DURATION:g} --fc3-every 10 --jitter {JITTER:g}"
        f" --stall-p {STALL_P:g} --stall-min {STALL_RANGE[0]:g}"
        f" --stall-max {STALL_RANGE[1]:g} --mtbf {MTBF:g}"
        " >/tmp/dynamics-poller.log 2>&1"
    )
    try:
        docker("exec", mnode, "python3", "/opt/modbus/proc_signal.py",
               "/opt/modbus/master.py", check=False)
        docker("exec", "-d", mnode, "sh", "-c", command)
        print(f"dynamics-check: {MASTER} -> {PLC} for {DURATION:g}s; "
              f"restart at +{RESTART_AFTER:g}s (downtime {DOWNTIME:g}s)")
        time.sleep(max(0.0, RESTART_AFTER - (time.time() - started)))
        docker("exec", pnode, "sh", "/opt/modbus/restart.sh", f"{DOWNTIME:g}")
        restart_requested = time.time()
        time.sleep(max(0.0, DURATION + 5 - (time.time() - started)))
    finally:
        docker("exec", mnode, "python3", "/opt/modbus/proc_signal.py",
               "/opt/modbus/master.py", check=False)

    records = json_records(LOG_DIR / "modbus_detailed.log", started - 1)
    times = request_times(records, src, dst)
    conns = {
        (row.get("uid", ""), int(row.get("id.orig_p", 0)))
        for row in json_records(LOG_DIR / "conn.log", started - 1)
        if row.get("id.orig_h") == src and row.get("id.resp_h") == dst
        and int(row.get("id.resp_p", 0)) == 502 and row.get("uid")
    }
    poller_log = docker("exec", mnode, "sh", "-c",
                        "tail -100 /tmp/dynamics-poller.log 2>/dev/null || true", check=False)
    stats = evaluate(times, conns, restart_requested, poller_log)
    print(json.dumps(stats, indent=2))
    if stats["failures"]:
        print("FAIL dynamics-check: " + "; ".join(stats["failures"]))
        print("last poller lines:\n" + "\n".join(poller_log.splitlines()[-15:]))
        return 1
    print("PASS dynamics-check: jitter, stall, fresh TCP session, outage and recovery")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
