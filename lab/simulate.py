#!/usr/bin/env python3
"""Offline Modbus/TCP traffic simulator for the ot-anom lab (fleet-shaped).

Generates `events.jsonl` directly — no docker, no networking, no pymodbus.
The *traffic shape* mirrors the deployed 10-PLC fleet (gen_topology.py is the
single source of truth for pollers/profiles): the 4 pollers run fixed-period
scan loops over their target lists — one FC4 read per PLC per cycle
(ir[0..1] = PV + heater, count 2), plus an FC3 setpoint check (hr[0], count 1)
every Nth cycle, exactly like modbus/master.py walks its poll table:

    hmi-1        every  2 s over plc-01..05, FC3 every 10th cycle
    hmi-2        every  3 s over plc-06..10, FC3 every 10th cycle
    scada-1      every  5 s over all 10 PLCs,  FC3 every  5th cycle
    historian-1  every 30 s over all 10 PLCs, FC4 only (never reads setpoints)

Requests inside one burst follow each other at sub-10 ms gaps; the poller
sleeps out the rest of its scan period (master.py pacing). Rare operator FC6
setpoint writes (~1 per 10 min, from an op console IP, with an op.py-style
FC4/FC3 read-back) round it off. Register *values* come from per-PLC
heated-loop process sims using the fleet's process profiles (same formula as
modbus/server.py run_process), so simulated payloads look like real captures.

Poller/PLC IPs are synthetic but distinct per node — the featurizer only
cares about distinctness of src/dst, not the exact host numbers (the deployed
fleet lives on the same 172.27.100.0/24 mgmt subnet).

Output is the pinned events contract — one request/response pair per line,
keys in this exact order:

    {"ts": 1765000000.5, "src": "172.27.100.11", "dst": "172.27.100.101",
     "unit_id": 1, "fc": 4, "addr": 0, "count": 2, "values": [213, 1],
     "exception": false}

Anomaly scenarios (--scenario, deterministic given --seed) each target one
window feature (see featurize.py):

    normal           fleet baseline, as above
    poll-storm       one poller's period / 10 (hmi-1: 2 s -> 0.2 s)  -> n_req
    write-flood      operator FC6 write every ~2 s                   -> n_write_fc
    off-schedule     one poller's request gaps uniform 0.2-6 s       -> poll_gap_cv
                     (historian-1; the pooled cv DROPS vs normal, because
                     normal's pooled gap variance is dominated by the
                     historian's two ~30 s sweep gaps per window — the
                     featurizer pools gaps per master, see lab/README.md)
    rogue-master     extra src IP with its own 1 s loop on one PLC   -> n_masters
    exception-storm  ~1/3 of requests answered with exceptions       -> n_except

    python3 simulate.py --hours 1 --scenario normal --out data/sim-normal.jsonl
    python3 simulate.py --selftest
"""
from __future__ import annotations

import argparse
import json
import random
import sys
import tempfile
from collections import defaultdict
from pathlib import Path

from gen_topology import MASTERS, PLCS

# --- "wire" identity --------------------------------------------------------
# All nodes sit on the lab mgmt subnet 172.27.100.0/24. Host numbers here are
# synthetic-but-distinct per node (features only care about distinctness of
# src/dst, not the exact numbers); the deployed fleet uses containerlab-
# assigned addresses on the same subnet.
SUBNET = "172.27.100"
MASTER_IPS = {name: f"{SUBNET}.{11 + i}" for i, name in enumerate(MASTERS)}
PLC_IPS = {name: f"{SUBNET}.{101 + i}" for i, name in enumerate(PLCS)}
OP_IP = f"{SUBNET}.31"  # operator console (op.py): source of FC6 writes
ROGUE_IP = f"{SUBNET}.99"  # rogue master, rogue-master scenario only
UNIT_ID = 1  # every PLC serves unit id 1 (see lab/modbus/server.py)

# --- process simulation (per-PLC profiles come from gen_topology.PLCS; the
#     tick/update formula mirrors run_process in lab/modbus/server.py) ------
SP_MIN, SP_MAX = 180, 350  # plausible operator setpoint band, tenths °C
SP_STEP = 40  # max setpoint change per operator action, tenths °C
SP_DEFAULT = 250  # start of the operator setpoint walk

# --- traffic-shape constants -------------------------------------------------
REQ_DELAY = (0.001, 0.008)  # gap between requests inside one scan burst, s
PACING_JITTER = 0.01  # ± s of processing slack on the fixed scan period
FC3_DELAY = (0.001, 0.01)  # FC3 fires just after the FC4 of the same target
WRITE_MEAN_S = 600.0  # operator acts ~1 per 10 min
WRITE_MEAN_S_FLOOD = 2.0  # write-flood: an FC6 every ~2 s
EXCEPT_P = 1 / 3  # exception-storm: probability a request gets an exception
ROGUE_INTERVAL = 1.0  # rogue-master poll period, s
ROGUE_JITTER = 0.05
ROGUE_TARGET = "plc-01"  # the rogue loops against a single PLC
OFF_SCHEDULE_RANGE = (0.2, 6.0)  # off-schedule request gaps, uniform
POLL_STORM_POLLER = "hmi-1"  # its scan period is divided by 10
OFF_SCHEDULE_POLLER = "historian-1"  # its request gaps go uniform 0.2-6 s

SCENARIOS = [
    "normal",
    "poll-storm",
    "write-flood",
    "off-schedule",
    "rogue-master",
    "exception-storm",
]

EVENT_KEYS = ["ts", "src", "dst", "unit_id", "fc", "addr", "count", "values", "exception"]
DEFAULT_START_TS = 1765000000.0  # fixed default epoch so runs are reproducible


class Process:
    """Heated loop for one PLC profile — same formula as run_process in
    lab/modbus/server.py, stepped at the profile's own tick rate."""

    def __init__(self, rng: random.Random, profile: dict) -> None:
        self.rng = rng
        self.ambient = profile["ambient"]
        self.sp = profile["sp"]
        self.heat_gain = profile["heat_gain"]
        self.loss = profile["loss"]
        self.hysteresis = profile["hysteresis"]
        self.noise = profile["noise"]
        self.pv = self.ambient
        self.heater = False

    def tick(self) -> tuple[int, int, int]:
        delta = self.loss * (self.ambient - self.pv) + (self.heat_gain if self.heater else 0.0)
        delta += self.rng.randint(-self.noise, self.noise)
        self.pv = int(min(65535, max(0, self.pv + round(delta))))
        if self.heater:
            if self.pv >= self.sp + self.hysteresis:
                self.heater = False
        elif self.pv < self.sp - self.hysteresis:
            self.heater = True
        return self.pv, int(self.heater), self.sp


def build_timelines(rng: random.Random, seconds: float,
                    writes_by_plc: dict[str, dict[int, int]]) -> dict[str, list]:
    """Per-PLC (pv, heater, sp) timeline at the profile's tick rate, covering
    [0, seconds); writes_by_plc maps plc -> {tick index -> new setpoint}
    (operator writes land on the tick boundary)."""
    timelines: dict[str, list] = {}
    for plc, profile in PLCS.items():
        proc = Process(rng, profile)
        writes = writes_by_plc.get(plc, {})
        ticks = []
        for k in range(int(seconds / profile["tick"]) + 2):
            if k in writes:
                proc.sp = writes[k]
            ticks.append(proc.tick())
        timelines[plc] = ticks
    return timelines


def event(ts: float, src: str, dst: str, fc: int, addr: int | None,
          count: int | None, values: list[int] | None,
          exception: bool = False) -> dict:
    return {
        "ts": round(ts, 3),
        "src": src,
        "dst": dst,
        "unit_id": UNIT_ID,
        "fc": fc,
        "addr": addr,
        "count": count,
        "values": values,
        "exception": exception,
    }


def generate_events(rng: random.Random, hours: float, scenario: str,
                    start_ts: float) -> list[dict]:
    """Produce the scenario's events (already ts-sorted, deterministic in rng)."""
    dur = hours * 3600.0
    t0 = start_ts

    # -- 1. operator write schedule (drawn first: it drives the process sim) --
    write_mean = WRITE_MEAN_S_FLOOD if scenario == "write-flood" else WRITE_MEAN_S
    writes: list[tuple[float, str, int]] = []  # (ts, plc, new setpoint)
    sp = SP_DEFAULT
    t = t0 + rng.expovariate(1 / write_mean)
    while t < t0 + dur:
        plc = rng.choice(list(PLCS))
        sp = max(SP_MIN, min(SP_MAX, sp + rng.randint(-SP_STEP, SP_STEP)))
        writes.append((t, plc, sp))
        t += rng.expovariate(1 / write_mean)

    # -- 2. per-PLC process timelines the poll payloads read from --
    writes_by_plc: dict[str, dict[int, int]] = {plc: {} for plc in PLCS}
    for wt, plc, wsp in writes:
        idx = int((wt - t0) / PLCS[plc]["tick"])
        writes_by_plc[plc][idx] = wsp
    timelines = build_timelines(rng, dur + 60, writes_by_plc)

    def snap(plc: str, ts: float) -> tuple[int, int, int]:
        step = PLCS[plc]["tick"]
        k = max(0, min(int((ts - t0) / step), len(timelines[plc]) - 1))
        return timelines[plc][k]

    # -- 3. poll loops (fleet scan shape; MASTERS order keeps rng draws fixed) --
    events: list[dict] = []

    def read_fc4(ts: float, src: str, plc: str) -> None:
        pv, heater, _ = snap(plc, ts)
        events.append(event(ts, src, PLC_IPS[plc], 4, 0, 2, [pv, heater]))

    def read_fc3(ts: float, src: str, plc: str) -> None:
        _, _, sp_now = snap(plc, ts)
        events.append(event(ts, src, PLC_IPS[plc], 3, 0, 1, [sp_now]))

    for name, m in MASTERS.items():
        src = MASTER_IPS[name]
        period = m["interval"]
        if scenario == "poll-storm" and name == POLL_STORM_POLLER:
            period /= 10.0
        if scenario == "off-schedule" and name == OFF_SCHEDULE_POLLER:
            # free-run instead of the fixed sweep: every request lands 0.2-6 s
            # after the previous one (round-robin over the same targets)
            t = t0 + rng.uniform(0, 5)
            i = 0
            while t < t0 + dur:
                read_fc4(t, src, m["targets"][i % len(m["targets"])])
                t += rng.uniform(*OFF_SCHEDULE_RANGE)
                i += 1
            continue
        # fixed-period scan loop: walk the target list, then sleep out the
        # rest of the cycle (master.py pacing)
        t_burst = t0 + rng.uniform(0, period)
        cycle = 0
        while t_burst < t0 + dur:
            cycle += 1
            sp_cycle = m["fc3_every"] and cycle % m["fc3_every"] == 0
            t = t_burst
            for plc in m["targets"]:
                read_fc4(t, src, plc)
                if sp_cycle:
                    d = rng.uniform(*FC3_DELAY)
                    read_fc3(t + d, src, plc)
                t += rng.uniform(*REQ_DELAY)
            t_burst += period + rng.uniform(-PACING_JITTER, PACING_JITTER)

    if scenario == "rogue-master":
        t = t0 + rng.uniform(0, ROGUE_INTERVAL)
        while t < t0 + dur:
            read_fc4(t, ROGUE_IP, ROGUE_TARGET)
            t += ROGUE_INTERVAL + rng.uniform(-ROGUE_JITTER, ROGUE_JITTER)

    # -- 4. operator events (FC6 write from an op console + op.py-style
    #       read-back; the write-flood tool does not read back) --
    for wt, plc, wsp in writes:
        events.append(event(wt, OP_IP, PLC_IPS[plc], 6, 0, None, [wsp]))
        if scenario != "write-flood":
            read_fc4(wt + 0.03, OP_IP, plc)
            read_fc3(wt + 0.06, OP_IP, plc)

    # -- 5. merge, then mark exceptions (exception-storm) --
    events.sort(key=lambda e: e["ts"])
    if scenario == "exception-storm":
        for e in events:
            if rng.random() < EXCEPT_P:
                e["values"] = None
                e["exception"] = True
    return events


def write_events(events: list[dict], out: str) -> None:
    lines = [json.dumps(e) for e in events]
    if out == "-":
        sys.stdout.write("\n".join(lines) + "\n")
    else:
        Path(out).parent.mkdir(parents=True, exist_ok=True)
        Path(out).write_text("\n".join(lines) + "\n")


def load_events(path: str) -> list[dict]:
    with open(path) as fh:
        return [json.loads(line) for line in fh if line.strip()]


# ---------------------------------------------------------------- selftest


def _read_gaps(events: list[dict]) -> list[float]:
    """Gaps between consecutive FC3/FC4 read requests from the same master
    (the featurizer's poll-gap definition, reimplemented for assertions)."""
    by_master: dict[str, list[float]] = {}
    for e in events:
        if e["fc"] in (3, 4):
            by_master.setdefault(e["src"], []).append(e["ts"])
    gaps = []
    for ts in by_master.values():
        gaps.extend(b - a for a, b in zip(sorted(ts), sorted(ts)[1:]))
    return gaps


def _gaps_of(events: list[dict], src: str) -> list[float]:
    ts = sorted(e["ts"] for e in events if e["fc"] in (3, 4) and e["src"] == src)
    return [b - a for a, b in zip(ts, ts[1:])]


def _windows(events: list[dict], start_ts: float) -> dict[int, list[dict]]:
    """60 s window buckets (same alignment as featurize.build_windows)."""
    buckets: dict[int, list[dict]] = defaultdict(list)
    for e in events:
        buckets[int((e["ts"] - start_ts) // 60)].append(e)
    return buckets


def _full_windows(events: list[dict], start_ts: float) -> list[list[dict]]:
    """Windows with a full request load (edge/partial windows dropped)."""
    return [w for w in _windows(events, start_ts).values() if len(w) > 300]


def selftest() -> None:
    import statistics

    seed = 7
    hours = 1 / 6  # 600 s
    poller_ips = set(MASTER_IPS.values())
    plc_ips = set(PLC_IPS.values())
    with tempfile.TemporaryDirectory() as td:
        path = str(Path(td) / "sim.jsonl")

        # determinism: same seed -> identical file; different seed -> differs
        for expect_same in (True, False):
            s1, s2 = seed, (seed if expect_same else seed + 1)
            write_events(generate_events(random.Random(s1), hours, "normal", DEFAULT_START_TS), path)
            first = Path(path).read_text()
            write_events(generate_events(random.Random(s2), hours, "normal", DEFAULT_START_TS), path)
            same = Path(path).read_text() == first
            assert same == expect_same, f"determinism broken (same={expect_same})"

        ev = generate_events(random.Random(seed), hours, "normal", DEFAULT_START_TS)
        base_len = len(ev)
        # schema: exact keys, exact order, plausible types
        for e in ev:
            assert list(e.keys()) == EVENT_KEYS, e
            assert isinstance(e["ts"], float)
            assert e["src"] in poller_ips | {OP_IP}, e["src"]
            assert e["dst"] in plc_ips, e["dst"]
            assert e["unit_id"] == UNIT_ID and e["fc"] in (3, 4, 6)
            assert e["exception"] is False
        fc4 = [e for e in ev if e["fc"] == 4]
        fc3 = [e for e in ev if e["fc"] == 3]
        fc6 = [e for e in ev if e["fc"] == 6]
        # request budget over 600 s: hmi-1 1500 + hmi-2 1000 + scada-1 1200
        # + historian-1 200 FC4 reads; FC3 on every target of the Nth cycle
        # (master.py semantics): 5*30 + 5*20 + 10*24 = 490; ~1 operator action
        assert 3800 <= len(fc4) <= 4000, len(fc4)
        assert 460 <= len(fc3) <= 520, (len(fc4), len(fc3))
        assert 0 <= len(fc6) <= 3, len(fc6)
        for e in fc4:
            assert e["addr"] == 0 and e["count"] == 2 and len(e["values"]) == 2
            assert e["values"][1] in (0, 1) and 50 <= e["values"][0] <= 2000
        for e in fc3:
            assert e["addr"] == 0 and e["count"] == 1
            assert SP_MIN <= e["values"][0] <= SP_MAX
        for e in fc6:
            assert e["addr"] == 0 and e["count"] is None and SP_MIN <= e["values"][0] <= SP_MAX

        # fleet shape: all 4 pollers present in every full window,
        # ~440 requests/window, bursty pooled poll gaps (per-master pooling
        # makes within-burst gaps near zero -> mean ~0.4-0.5 s, cv well above
        # 2 — the real fleet's shape, NOT a clean 2 s heartbeat)
        full = _full_windows(ev, DEFAULT_START_TS)
        assert len(full) >= 8, len(full)
        for w in full:
            assert {e["src"] for e in w} >= poller_ips, "a poller went missing"
        mean_nreq = statistics.mean(len(w) for w in full)
        assert 370 <= mean_nreq <= 500, mean_nreq
        gaps = _read_gaps(ev)
        gap_mean = statistics.mean(gaps)
        gap_cv = statistics.pstdev(gaps) / gap_mean
        assert 0.3 <= gap_mean <= 0.7, gap_mean
        assert gap_cv > 2.0, gap_cv

        ev = generate_events(random.Random(seed), hours, "poll-storm", DEFAULT_START_TS)
        assert len(ev) > 3 * base_len, (len(ev), base_len)  # hmi-1 at 10x rate
        hmi1 = _gaps_of(ev, MASTER_IPS[POLL_STORM_POLLER])
        assert statistics.mean(hmi1) < 0.2, statistics.mean(hmi1)

        ev = generate_events(random.Random(seed), hours, "write-flood", DEFAULT_START_TS)
        fc6 = [e for e in ev if e["fc"] == 6]
        assert 250 <= len(fc6) <= 350, len(fc6)  # one write every ~2 s
        assert all(e["src"] == OP_IP and e["addr"] == 0 for e in fc6)

        ev = generate_events(random.Random(seed), hours, "off-schedule", DEFAULT_START_TS)
        hist = _gaps_of(ev, MASTER_IPS[OFF_SCHEDULE_POLLER])
        assert all(0.2 - 1e-9 <= g <= 6.0 + 1e-9 for g in hist), "gap outside uniform 0.2-6"
        assert statistics.pstdev(hist) / statistics.mean(hist) > 0.35, "cv not elevated"
        cv_off = statistics.pstdev(_read_gaps(ev)) / statistics.mean(_read_gaps(ev))
        assert cv_off < 0.8 * gap_cv, (cv_off, gap_cv)  # pooled cv DROPS (pooling artifact)
        # the free-running historian keeps its request budget: n_req ~ unchanged
        full_off = _full_windows(ev, DEFAULT_START_TS)
        assert abs(statistics.mean(len(w) for w in full_off) - mean_nreq) < 0.2 * mean_nreq

        ev = generate_events(random.Random(seed), hours, "rogue-master", DEFAULT_START_TS)
        srcs = {e["src"] for e in ev}
        assert ROGUE_IP in srcs and srcs <= poller_ips | {OP_IP, ROGUE_IP}, srcs
        rogue = [e for e in ev if e["src"] == ROGUE_IP]
        assert 500 <= len(rogue) <= 700, len(rogue)  # ~1 s period over 600 s
        assert {e["dst"] for e in rogue} == {PLC_IPS[ROGUE_TARGET]}

        ev = generate_events(random.Random(seed), hours, "exception-storm", DEFAULT_START_TS)
        frac = sum(e["exception"] for e in ev) / len(ev)
        assert 0.25 <= frac <= 0.42, frac
        assert all(e["values"] is None for e in ev if e["exception"])
        assert all(e["values"] is not None for e in ev if not e["exception"])

        # writer round-trip
        write_events(ev, path)
        rt = load_events(path)
        assert rt == ev, "jsonl round-trip mismatch"

    print("simulate selftest OK")


def main() -> None:
    ap = argparse.ArgumentParser(description="Offline fleet-traffic simulator -> events.jsonl")
    ap.add_argument("--hours", type=float, default=1.0, help="simulated duration in hours (default 1)")
    ap.add_argument("--scenario", choices=SCENARIOS, default="normal")
    ap.add_argument("--seed", type=int, default=42, help="RNG seed (default 42, runs are reproducible)")
    ap.add_argument("--start-ts", type=float, default=DEFAULT_START_TS,
                    help=f"epoch seconds of the first event (default {DEFAULT_START_TS})")
    ap.add_argument("--out", default="-", help="output jsonl path (default: stdout)")
    ap.add_argument("--selftest", action="store_true", help="run built-in tests and exit")
    args = ap.parse_args()

    if args.selftest:
        selftest()
        return

    events = generate_events(random.Random(args.seed), args.hours,
                             args.scenario, args.start_ts)
    write_events(events, args.out)
    out = args.out if args.out != "-" else "stdout"
    n_fc6 = sum(1 for e in events if e["fc"] == 6)
    n_masters = len({e["src"] for e in events})
    print(
        f"scenario={args.scenario} seed={args.seed}: {len(events)} events "
        f"({args.hours:g} h, {n_masters} src IPs, ~{n_fc6} operator writes) -> {out}",
        file=sys.stderr,
    )


if __name__ == "__main__":
    main()
