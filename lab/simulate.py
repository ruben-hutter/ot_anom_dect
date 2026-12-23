#!/usr/bin/env python3
"""Offline fleet-shaped Modbus/TCP traffic simulator -> events.jsonl.

No docker/networking: the 4 pollers from gen_topology.py run fixed-period
scan loops over their target lists (one FC4 read per PLC per cycle, FC3
setpoint check every Nth cycle, sub-10 ms gaps inside a burst), rare operator
FC6 writes and rare transient exceptions round it off, register values come
from per-PLC heated-loop process sims; poller/PLC IPs are synthetic but
distinct per node. Deterministic per --seed. Supports single-scenario runs
(--scenario) and multi-episode continuous timelines (generate_timeline) with
no poller phase resets across episode boundaries.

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

from gen_topology import MASTERS, OT_SUBNET, PLCS, ZONES, node_zone

# --- "wire" identity (mirrors gen_topology.py's three OT zones) ------------
SUBNET = OT_SUBNET       # field/PLC subnet (mgmt plane is 172.27.100)
MASTER_IPS = {
    name: f"{ZONES[node_zone(name)]['prefix']}."
          f"{11 + [n for n in MASTERS if node_zone(n) == node_zone(name)].index(name)}"
    for name in MASTERS
}
PLC_IPS = {name: f"{SUBNET}.{101 + i}" for i, name in enumerate(PLCS)}
OP_IP = f"{ZONES['operators']['prefix']}.31"  # operator console: FC6 write source
ROGUE_IP = f"{SUBNET}.99"   # field-zone rogue master, rogue-master scenario only
UNIT_ID = 1                 # every PLC serves unit id 1 (lab/modbus/server.py)

# --- process simulation (per-PLC profiles come from gen_topology.PLCS) ------
SP_MIN, SP_MAX = 180, 350   # plausible operator setpoint band, tenths °C
SP_STEP = 40                # max setpoint change per operator action, tenths °C
SP_DEFAULT = 250            # start of the operator setpoint walk

# --- baseline traffic-shape constants ---------------------------------------
REQ_DELAY = (0.001, 0.008)      # gap between requests inside one scan burst, s
PACING_JITTER = 0.08            # ± s of scheduling/RTT jitter on fixed periods
STALL_P = 0.01                  # rare benign cycle hiccup (PLC busy / switch)
STALL_RANGE = (0.15, 0.75)      # extra delay on a benign hiccup, s
FC3_DELAY = (0.001, 0.01)       # FC3 fires just after the FC4 of the same target
WRITE_MEAN_S = 600.0            # operator acts ~1 per 10 min
EXCEPT_P_NORMAL = 0.0005        # rare transient PLC busy/timeout (~0.22/min)

# --- anomaly scenario parameters (moderate, realistic OT incidents) ---------
POLL_STORM_POLLER = "hmi-1"
POLL_STORM_FACTOR = 1.6         # 1.6x scan rate (2.0 s -> 1.25 s, +21% fleet req)
WRITE_MEAN_S_FLOOD = 20.0       # unauthorized setpoint tampering (~3 writes/min)
WRITE_FLOOD_ADDRS = (0, 1, 2)   # touches multiple holding registers
OFF_SCHEDULE_POLLER = "historian-1"
OFF_SCHEDULE_RANGE = (1.0, 5.0) # irregular free-run around ~3 s (same ~20 req/min)
ROGUE_INTERVAL = 10.0           # stealthy 5th client polling 1 PLC every 10 s
ROGUE_JITTER = 0.5
ROGUE_TARGET = "plc-01"
PROBE_MEAN_S = 14.0             # recon/exception burst (~4.3 probes/min)
PROBE_BAD_ADDRS = (999, 1024, 2048, 4096)
DRIFT_MAX_JITTER_S = 1.2        # timing-drift: ± s zero-mean jitter at end of ramp
DRIFT_MAX_EXCEPT_P = 0.0035     # timing-drift: rising exception rate at end of ramp

RECON_SRC_MASTER = "scada-1"    # one master sweeps every PLC like `just recon`
RECON_DWELL_S = 3.0             # a few seconds probing each PLC in turn
# Probe sequence per PLC: (fc, addr, count, values, exception, unit_id).
# These are the wire probes of lab/modbus/recon.py; the unit-id sweep appends
# the four unit ids (0, 1, 2, 255) at the end of each PLC's burst.
RECON_PROBES = [
    (43, None, None, [3], False, UNIT_ID),   # 2B/0E basic device id (3 objects)
    (43, None, None, None, True, UNIT_ID),   # 2B/0E unknown object -> 0x02
    (7, None, None, None, True, UNIT_ID),    # FC07 serial-line only -> 0x01
    (11, None, None, None, True, UNIT_ID),   # FC0B serial-line only -> 0x01
    (17, None, None, None, True, UNIT_ID),   # FC11 serial-line only -> 0x01
    (22, None, None, None, True, UNIT_ID),   # FC16 mask write -> 0x01
    (23, None, None, None, True, UNIT_ID),   # FC17 read/write multiple -> 0x01
    (24, None, None, None, True, UNIT_ID),   # FC18 read FIFO queue -> 0x01
    (8, None, None, [0xBEEF], False, UNIT_ID),  # FC08/0000 echo
    (8, None, None, None, True, UNIT_ID),    # FC08 other sub-function -> 0x01
    (3, 60000, 2, None, True, UNIT_ID),      # out-of-range read -> 0x02
    (16, 0, 124, None, True, UNIT_ID),       # over-long FC16 write -> 0x03
    (90, None, None, None, True, UNIT_ID),   # unknown FC 0x5A -> 0x01
]
RECON_UNIT_SWEEP = (1, 0, 2, 255)            # only unit 1 answers

SCENARIOS = [
    "normal",
    "poll-storm",
    "write-flood",
    "off-schedule",
    "rogue-master",
    "exception-storm",
    "timing-drift",
    "recon",
]

EVENT_KEYS = ["ts", "src", "dst", "unit_id", "fc", "addr", "count", "values", "exception"]
DEFAULT_START_TS = 1765000020.0  # exact 60 s window boundary for clean alignment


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
    [0, seconds); writes_by_plc maps plc -> {tick index -> new setpoint}."""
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
          exception: bool = False, unit_id: int = UNIT_ID) -> dict:
    return {
        "ts": round(ts, 3),
        "src": src,
        "dst": dst,
        "unit_id": unit_id,
        "fc": fc,
        "addr": addr,
        "count": count,
        "values": values,
        "exception": exception,
    }


def generate_timeline(rng: random.Random, segments: list[tuple[str, float]],
                      start_ts: float = DEFAULT_START_TS) -> tuple[list[dict], list[dict]]:
    """Simulate a continuous fleet timeline over [(scenario, hours), ...].

    All 4 pollers and 10 PLC process sims run continuously across segment
    boundaries (no artificial phase resets at episode edges). Returns
    (events, spans) where each span is {scenario, hours, t_start, t_end}.
    """
    t0 = start_ts
    spans: list[dict] = []
    cur = t0
    for scn, hrs in segments:
        if scn not in SCENARIOS:
            raise ValueError(f"unknown scenario {scn!r}")
        dur = hrs * 3600.0
        spans.append({"scenario": scn, "hours": hrs, "t_start": cur, "t_end": cur + dur})
        cur += dur
    total_dur = cur - t0
    t_end = cur
    plc_names = list(PLCS)

    def active_span(ts: float) -> dict:
        for sp in spans:
            if sp["t_start"] <= ts < sp["t_end"]:
                return sp
        return spans[-1]

    # -- 1. operator writes (normal background everywhere + write-flood overlays) --
    writes: list[tuple[float, str, int, int, bool]] = []  # (ts, plc, addr, sp, is_flood)
    sp_val = SP_DEFAULT
    t = t0 + rng.expovariate(1 / WRITE_MEAN_S)
    while t < t_end:
        if active_span(t)["scenario"] != "write-flood":
            plc = rng.choice(plc_names)
            sp_val = max(SP_MIN, min(SP_MAX, sp_val + rng.randint(-SP_STEP, SP_STEP)))
            writes.append((t, plc, 0, sp_val, False))
        t += rng.expovariate(1 / WRITE_MEAN_S)
    for sp in spans:
        if sp["scenario"] != "write-flood":
            continue
        t = sp["t_start"] + rng.expovariate(1 / WRITE_MEAN_S_FLOOD)
        while t < sp["t_end"]:
            plc = rng.choice(plc_names)
            sp_val = max(SP_MIN, min(SP_MAX, sp_val + rng.randint(-SP_STEP, SP_STEP)))
            writes.append((t, plc, rng.choice(WRITE_FLOOD_ADDRS), sp_val, True))
            t += rng.expovariate(1 / WRITE_MEAN_S_FLOOD)
    writes.sort(key=lambda w: w[0])

    # -- 2. continuous per-PLC process timelines --
    writes_by_plc: dict[str, dict[int, int]] = {plc: {} for plc in PLCS}
    for wt, plc, addr, wsp, _flood in writes:
        if addr == 0:
            idx = int((wt - t0) / PLCS[plc]["tick"])
            writes_by_plc[plc][idx] = wsp
    timelines = build_timelines(rng, total_dur + 60, writes_by_plc)

    def snap(plc: str, ts: float) -> tuple[int, int, int]:
        step = PLCS[plc]["tick"]
        k = max(0, min(int((ts - t0) / step), len(timelines[plc]) - 1))
        return timelines[plc][k]

    # -- 3. continuous fleet poll loops --
    events: list[dict] = []

    def read_fc4(ts: float, src: str, plc: str) -> None:
        pv, heater, _ = snap(plc, ts)
        events.append(event(ts, src, PLC_IPS[plc], 4, 0, 2, [pv, heater]))

    def read_fc3(ts: float, src: str, plc: str) -> None:
        _, _, sp_now = snap(plc, ts)
        events.append(event(ts, src, PLC_IPS[plc], 3, 0, 1, [sp_now]))

    for name, m in MASTERS.items():
        src = MASTER_IPS[name]
        base_period = m["interval"]
        targets = m["targets"]
        t_burst = t0 + rng.uniform(0, base_period)
        cycle = 0
        off_idx = 0
        while t_burst < t_end:
            sp = active_span(t_burst)
            scn = sp["scenario"]
            if scn == "off-schedule" and name == OFF_SCHEDULE_POLLER:
                # free-run one target at a time during off-schedule; resume
                # normal sweep smoothly once the episode ends
                read_fc4(t_burst, src, targets[off_idx % len(targets)])
                off_idx += 1
                t_burst += rng.uniform(*OFF_SCHEDULE_RANGE)
                continue

            cycle += 1
            sp_cycle = m["fc3_every"] and cycle % m["fc3_every"] == 0
            t = t_burst
            for plc in targets:
                read_fc4(t, src, plc)
                if sp_cycle:
                    read_fc3(t + rng.uniform(*FC3_DELAY), src, plc)
                t += rng.uniform(*REQ_DELAY)

            period = base_period
            if scn == "poll-storm" and name == POLL_STORM_POLLER:
                period = base_period / POLL_STORM_FACTOR
            jitter = rng.uniform(-PACING_JITTER, PACING_JITTER)
            if rng.random() < STALL_P:
                jitter += rng.uniform(*STALL_RANGE)
            if scn == "timing-drift" and name in ("hmi-1", "hmi-2"):
                # gradual zero-mean jitter creep (mean rate stays constant)
                span_dur = max(1.0, sp["t_end"] - sp["t_start"])
                progress = min(1.0, max(0.0, (t_burst - sp["t_start"]) / span_dur))
                d = DRIFT_MAX_JITTER_S * progress
                jitter += rng.uniform(-d, d)
            t_burst += max(0.05, period + jitter)

    # -- 4. episode-local overlays: rogue-master, exception-storm, recon --
    for sp in spans:
        if sp["scenario"] == "rogue-master":
            t = sp["t_start"] + rng.uniform(0, ROGUE_INTERVAL)
            while t < sp["t_end"]:
                read_fc4(t, ROGUE_IP, ROGUE_TARGET)
                t += ROGUE_INTERVAL + rng.uniform(-ROGUE_JITTER, ROGUE_JITTER)
        elif sp["scenario"] == "exception-storm":
            probe_src = MASTER_IPS["hmi-2"]
            t = sp["t_start"] + rng.expovariate(1 / PROBE_MEAN_S)
            while t < sp["t_end"]:
                plc = rng.choice(plc_names)
                if rng.random() < 0.35:
                    fc = rng.choice((8, 43))
                    events.append(event(t, probe_src, PLC_IPS[plc], fc, None, None,
                                        None, exception=True))
                else:
                    addr = rng.choice(PROBE_BAD_ADDRS)
                    events.append(event(t, probe_src, PLC_IPS[plc], 3, addr, 10,
                                        None, exception=True))
                t += rng.expovariate(1 / PROBE_MEAN_S)
        elif sp["scenario"] == "recon":
            # `just recon`-style sweep: one master probes every PLC in turn,
            # a few seconds per PLC, repeating across the episode.
            src = MASTER_IPS[RECON_SRC_MASTER]
            t = sp["t_start"] + rng.uniform(0.0, 1.0)
            while t < sp["t_end"]:
                for plc in plc_names:
                    if t >= sp["t_end"]:
                        break
                    probes = list(RECON_PROBES)
                    pv, heater, _sp_now = snap(plc, t)
                    for unit in RECON_UNIT_SWEEP:
                        values = [pv, heater] if unit == UNIT_ID else None
                        probes.append((4, 0, 2, values, False, unit))
                    step = RECON_DWELL_S / (len(probes) + 1)
                    for i, (fc, addr, count, values, exc, unit) in enumerate(probes):
                        ts = t + step * (i + 1) + rng.uniform(-0.2 * step, 0.2 * step)
                        events.append(event(ts, src, PLC_IPS[plc], fc, addr, count,
                                            values, exception=exc, unit_id=unit))
                    t += RECON_DWELL_S

    # -- 5. operator write events (normal includes op.py read-back) --
    for wt, plc, addr, wsp, is_flood in writes:
        events.append(event(wt, OP_IP, PLC_IPS[plc], 6, addr, None, [wsp]))
        if not is_flood:
            read_fc4(wt + 0.03, OP_IP, plc)
            read_fc3(wt + 0.06, OP_IP, plc)

    # -- 6. sort, then apply rare baseline + ramping timing-drift exceptions --
    events.sort(key=lambda e: e["ts"])
    for e in events:
        if e["exception"]:
            continue
        sp = active_span(e["ts"])
        p_exc = EXCEPT_P_NORMAL
        if sp["scenario"] == "timing-drift":
            span_dur = max(1.0, sp["t_end"] - sp["t_start"])
            progress = min(1.0, max(0.0, (e["ts"] - sp["t_start"]) / span_dur))
            p_exc += DRIFT_MAX_EXCEPT_P * progress
        if rng.random() < p_exc:
            e["values"] = None
            e["exception"] = True

    return events, spans


def generate_events(rng: random.Random, hours: float, scenario: str,
                    start_ts: float = DEFAULT_START_TS) -> list[dict]:
    """Produce a single scenario's events (ts-sorted, deterministic in rng)."""
    events, _spans = generate_timeline(rng, [(scenario, hours)], start_ts)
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


def _window_gap_stats(events: list[dict], start_ts: float) -> tuple[float, float]:
    """Mean per-window (poll_gap_mean_s, poll_gap_cv) matching featurize.py."""
    import statistics

    buckets: dict[int, list[dict]] = defaultdict(list)
    for e in events:
        buckets[int((e["ts"] - start_ts) // 60)].append(e)
    means, cvs = [], []
    for w in buckets.values():
        if len(w) <= 300:
            continue
        by_m: dict[str, list[float]] = defaultdict(list)
        for e in w:
            if e["fc"] in (3, 4):
                by_m[e["src"]].append(e["ts"])
        gaps = []
        for ts in by_m.values():
            ts.sort()
            gaps.extend(b - a for a, b in zip(ts, ts[1:]))
        m = statistics.mean(gaps)
        means.append(m)
        cvs.append(statistics.pstdev(gaps) / m)
    return statistics.mean(means), statistics.mean(cvs)


def _gaps_of(events: list[dict], src: str) -> list[float]:
    ts = sorted(e["ts"] for e in events if e["fc"] in (3, 4) and e["src"] == src)
    return [b - a for a, b in zip(ts, ts[1:])]


def _full_windows(events: list[dict], start_ts: float) -> list[list[dict]]:
    buckets: dict[int, list[dict]] = defaultdict(list)
    for e in events:
        buckets[int((e["ts"] - start_ts) // 60)].append(e)
    return [w for w in buckets.values() if len(w) > 300]


def selftest() -> None:
    import statistics

    seed = 7
    hours = 0.5  # 1800 s (30 min)
    poller_ips = set(MASTER_IPS.values())
    plc_ips = set(PLC_IPS.values())
    with tempfile.TemporaryDirectory() as td:
        path = str(Path(td) / "sim.jsonl")

        for expect_same in (True, False):
            s1, s2 = seed, (seed if expect_same else seed + 1)
            write_events(generate_events(random.Random(s1), 1 / 6, "normal", DEFAULT_START_TS), path)
            first = Path(path).read_text()
            write_events(generate_events(random.Random(s2), 1 / 6, "normal", DEFAULT_START_TS), path)
            assert (Path(path).read_text() == first) == expect_same, "determinism broken"

        ev = generate_events(random.Random(seed), hours, "normal", DEFAULT_START_TS)
        base_len = len(ev)
        for e in ev:
            assert list(e.keys()) == EVENT_KEYS, e
            assert isinstance(e["ts"], float)
            assert e["src"] in poller_ips | {OP_IP}, e["src"]
            assert e["dst"] in plc_ips, e["dst"]
            assert e["unit_id"] == UNIT_ID and e["fc"] in (3, 4, 6)
            assert isinstance(e["exception"], bool)
        assert sum(e["exception"] for e in ev) / len(ev) < 0.005

        full = _full_windows(ev, DEFAULT_START_TS)
        assert len(full) >= 28, len(full)
        for w in full:
            assert {e["src"] for e in w} >= poller_ips
        mean_nreq = statistics.mean(len(w) for w in full)
        assert 370 <= mean_nreq <= 500, mean_nreq
        gap_mean, gap_cv = _window_gap_stats(ev, DEFAULT_START_TS)
        assert 0.3 <= gap_mean <= 0.7, gap_mean
        assert gap_cv > 2.5, gap_cv

        ev = generate_events(random.Random(seed), hours, "poll-storm", DEFAULT_START_TS)
        assert 1.15 * base_len < len(ev) < 1.5 * base_len, (len(ev), base_len)

        ev = generate_events(random.Random(seed), hours, "write-flood", DEFAULT_START_TS)
        fc6 = [e for e in ev if e["fc"] == 6]
        assert 55 <= len(fc6) <= 140, len(fc6)
        assert len({e["addr"] for e in fc6}) >= 2

        ev = generate_events(random.Random(seed), hours, "off-schedule", DEFAULT_START_TS)
        hist = _gaps_of(ev, MASTER_IPS[OFF_SCHEDULE_POLLER])
        assert all(OFF_SCHEDULE_RANGE[0] - 1e-9 <= g <= OFF_SCHEDULE_RANGE[1] + 1e-9 for g in hist)
        _gm_off, cv_off = _window_gap_stats(ev, DEFAULT_START_TS)
        assert cv_off < 0.8 * gap_cv, (cv_off, gap_cv)

        ev = generate_events(random.Random(seed), hours, "rogue-master", DEFAULT_START_TS)
        srcs = {e["src"] for e in ev}
        assert ROGUE_IP in srcs and srcs <= poller_ips | {OP_IP, ROGUE_IP}, srcs
        rogue = [e for e in ev if e["src"] == ROGUE_IP]
        assert 140 <= len(rogue) <= 220, len(rogue)  # ~10 s period over 1800 s
        assert {e["dst"] for e in rogue} == {PLC_IPS[ROGUE_TARGET]}

        ev = generate_events(random.Random(seed), hours, "exception-storm", DEFAULT_START_TS)
        assert sum(e["exception"] for e in ev) >= 80
        assert any(e["fc"] in (8, 43) for e in ev)

        ev = generate_events(random.Random(seed), hours, "recon", DEFAULT_START_TS)
        recon_src = MASTER_IPS[RECON_SRC_MASTER]
        probes = [e for e in ev if e["src"] == recon_src and (
            e["fc"] in (43, 7, 8, 11, 17, 22, 23, 24, 90, 16)
            or (e["fc"] == 3 and (e["addr"] or 0) >= 1000)
            or (e["fc"] == 4 and e["unit_id"] != UNIT_ID))]
        assert probes, "recon scenario produced no probes"
        assert {e["dst"] for e in probes} == set(PLC_IPS.values())
        assert {e["unit_id"] for e in probes} >= {0, 2, 255}
        assert sum(e["exception"] for e in ev) >= 200
        assert sum(e["fc"] not in (1, 2, 3, 4, 5, 6, 15, 16) for e in ev) >= 200
        assert all(e["exception"] or e["fc"] not in (1, 2, 3, 4, 5, 6, 15, 16)
                   for e in probes if e["fc"] != 4)

        ev = generate_events(random.Random(seed), hours, "timing-drift", DEFAULT_START_TS)
        mid = DEFAULT_START_TS + hours * 1800.0
        early_exc = sum(e["exception"] for e in ev if e["ts"] < mid)
        late_exc = sum(e["exception"] for e in ev if e["ts"] >= mid)
        assert late_exc > early_exc, (early_exc, late_exc)

        # multi-segment timeline continuity check
        tl, spans = generate_timeline(
            random.Random(seed),
            [("normal", 1 / 6), ("poll-storm", 1 / 6), ("normal", 1 / 6)],
            DEFAULT_START_TS,
        )
        assert len(spans) == 3 and len(tl) > base_len * 0.9

        write_events(ev, path)
        assert load_events(path) == ev, "jsonl round-trip mismatch"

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
