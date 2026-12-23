#!/usr/bin/env python3
"""Live Tier-1 sensor daemon: tail Zeek's modbus_detailed.log -> 60 s windows
-> k-means + EWMA -> Tier-2 incident bundles.

Tails the icsnpp-modbus `modbus_detailed.log` the passive sensor writes (JSON
lines or Zeek TSV), keeps a rolling 5-minute buffer of 1-minute JSONL slices
(`data/sensor-buffer/modbus_detailed-<minute>.jsonl`), featurizes every
completed 60 s window with the pinned 13-column contract (featurize.py), and
scores it with two channels:

* k-means  — the one-class model of detect_kmeans.py (z-score + nearest
  centroid distance > q99 of training scores). Either pre-trained
  (`--baseline DIR` with kmeans.joblib from `detect_kmeans.py --model-out`)
  or fitted live after `--warmup` minutes of observed traffic.
* EWMA     — the per-feature control chart of detect_ewma.py (span 20, 3
  sigma, winsorized at 10 train-sigma, latched new alarms) on poll_gap_cv,
  n_write_fc, n_masters, n_except; limits from `ewma.json` in the baseline
  dir or learned from the live warmup.

On a detection the daemon writes an incident bundle into the (simulated)
Tier-2 inbox: `data/tier2-inbox/incident-<utc>/alert.json` plus
`modbus_detailed_5min.jsonl.gz` (the raw last 5 minutes of the sensor log).
`--replay FILE` runs the identical pipeline over a whole log at once.

    python3 sensor/detector.py                       # live, live warmup
    python3 sensor/detector.py --baseline data/baseline
    python3 sensor/detector.py --replay data/sensor-logs/modbus_detailed.log
    python3 sensor/detector.py --selftest
"""
from __future__ import annotations

import argparse
import fcntl
import gzip
import os
import json
import random
import sys
import tempfile
import time
from collections import deque
from pathlib import Path

import joblib
import numpy as np
import pandas as pd

LAB = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(LAB))

import detect_kmeans  # noqa: E402
import detect_ewma  # noqa: E402
import featurize  # noqa: E402

WINDOW_S = 60.0
BUFFER_MINUTES = 5                       # rolling slice buffer / bundle depth
HISTORY_ROWS = 6 * 60                    # in-memory window history (6 h)
EWMA_FEATURES = detect_ewma.FEATURES_DEFAULT
ALERT_HEADER = "window_id,score,alert"

FC_NAMES = {code: name for name, code in featurize.ZEEK_FUNC_CODES.items()}


# ------------------------------------------------------------ zeek log I/O


def events_to_zeek_log(events: list[dict], rng: random.Random | None = None) -> list[str]:
    """Contract events (simulate.py / events.jsonl) -> icsnpp-modbus JSON lines.

    Produces exactly what the sensor's Zeek writes for the same traffic, so
    the offline simulator can drive the live detector (selftest, replay).
    """
    rng = rng or random.Random(0)
    ports: dict[str, int] = {}
    conns: dict[tuple, dict] = {}
    out = []
    for e in events:
        src, dst = e["src"], e["dst"]
        ports.setdefault(src, rng.randint(40000, 60000))
        conn = conns.setdefault((src, dst), {
            "uid": "".join(rng.choice("abcdefghijkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ0123456789")
                           for _ in range(20)) + rng.choice("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"),
            "tid": 0})
        conn["tid"] = (conn["tid"] + 1) & 0xFFFF
        row = {
            "ts": round(e["ts"], 6), "uid": conn["uid"],
            "id.orig_h": src, "id.orig_p": ports[src],
            "id.resp_h": dst, "id.resp_p": 502,
            "tid": conn["tid"], "unit": e["unit_id"],
            "func": FC_NAMES.get(e["fc"], f"unknown-{e['fc']}"),
            "matched": True,
        }
        if e.get("addr") is not None:
            row["address"] = e["addr"]
        if e.get("count") is not None:
            row["quantity"] = e["count"]
        if e["fc"] in featurize.WRITE_FCS and e.get("values"):
            row["request_values"] = e["values"]
            row["response_values"] = e["values"]
        elif e.get("values"):
            row["quantity"] = len(e["values"])
            row["response_values"] = e["values"]
        if e.get("exception"):
            row["exception_code"] = "ILLEGAL_DATA_ADDRESS"
        out.append(json.dumps(row))
    return out


class LogTailer:
    """Incremental reader for a growing Zeek log (JSON lines or TSV).

    Yields (raw_json_line, event) per new record. TSV input is normalized to
    JSON lines so slices/bundles are always JSONL. Survives truncation and
    the '#close'/'#open' header blocks Zeek writes on rotation.
    """

    def __init__(self, path: Path):
        self.path = path
        self.offset = 0
        self.inode: int | None = None
        self.partial = ""
        self.fields: list[str] | None = None
        self.format: str | None = None

    def read(self) -> list[tuple[str, dict]]:
        try:
            st = self.path.stat()
        except FileNotFoundError:
            return []
        size, inode = st.st_size, st.st_ino
        if size < self.offset or (self.inode is not None and inode != self.inode):
            # truncated or replaced (inode rotation): start over from byte 0
            self.offset, self.partial, self.fields, self.format = 0, "", None, None
        self.inode = inode
        if size == self.offset:
            return []
        with open(self.path, "rb") as fh:
            fh.seek(self.offset)
            chunk = fh.read().decode("utf-8", errors="replace")
        self.offset = size
        lines = (self.partial + chunk).split("\n")
        self.partial = lines.pop()        # trailing fragment (no newline yet)
        out = []
        for ln in lines:
            if not ln.strip():
                continue
            if self.format is None:
                self.format = "json" if ln.startswith("{") else "tsv"
            ev = self._parse(ln.rstrip("\r"))
            if ev is not None:
                out.append(ev)
        return out

    def _parse(self, ln: str) -> tuple[str, dict] | None:
        if self.format == "json":
            try:
                row = json.loads(ln)
            except json.JSONDecodeError:
                return None
        else:
            if ln.startswith("#fields"):
                self.fields = ln.split("\t")[1:]
                return None
            if ln.startswith("#") or self.fields is None:
                return None
            vals = ln.split("\t")
            vals += [""] * (len(self.fields) - len(vals))
            row = dict(zip(self.fields, vals))
            ln = json.dumps(row)
        ev = featurize._zeek_row_to_event(row)
        if ev is None or "ts" not in ev:
            return None
        return ln, ev


# --------------------------------------------------------------- channels


class KMeansChannel:
    """One-class k-means channel (detect_kmeans.py model, live or pre-trained)."""

    def __init__(self, model_path: Path | None, warmup: int, quantile: float = 0.99,
                 seed: int = 0):
        self.warmup = max(warmup, detect_kmeans.MIN_TRAIN)
        self.quantile, self.seed = quantile, seed
        self.model = joblib.load(model_path) if model_path else None
        self.train: list[dict] = []

    @property
    def mode(self) -> str:
        return "baseline" if self.model and not self._live else "live-warmup"

    def observe(self, row: dict) -> None:
        """Feed a completed window; fits the live model once warmup is reached."""
        if self.model is not None:
            return
        self.train.append(row)
        if len(self.train) < self.warmup:
            return
        df = pd.DataFrame(self.train)
        if "window_id" not in df:
            df.insert(0, "window_id", np.arange(len(df)))
        if "t_start" not in df:
            df.insert(1, "t_start", 0.0)
        if "t_end" not in df:
            df.insert(2, "t_end", WINDOW_S)
        _out, meta = detect_kmeans.detect(df, train_fraction=1.0,
                                          quantile=self.quantile, seed=self.seed)
        self.model = {"features": meta["features"], "scaler": meta["scaler"],
                      "kmeans": meta["model"], "threshold": meta["threshold"],
                      "impute_medians": meta["impute_medians"]}
        self._live = True

    _live = False

    def score(self, row: dict) -> dict | None:
        if self.model is None:
            return None
        m = self.model
        feats = list(m["features"])
        X = pd.DataFrame([row])[feats].apply(pd.to_numeric, errors="coerce")
        X = X.fillna(m["impute_medians"])
        z_vec = m["scaler"].transform(X)[0]
        dists = m["kmeans"].transform(z_vec.reshape(1, -1))[0]
        nearest = int(np.argmin(dists))
        d = float(dists[nearest])
        # Exact additive decomposition of squared distance to nearest centroid.
        sq_dev = (z_vec - m["kmeans"].cluster_centers_[nearest]) ** 2
        total_sq = float(sq_dev.sum())
        order = np.argsort(-sq_dev)[:3]
        top_features = [
            {
                "feature": feats[j],
                "value": round(float(X.iloc[0, j]), 4),
                "z": round(float(z_vec[j]), 3),
                "sq_dist_share": round(float(sq_dev[j] / total_sq), 4) if total_sq > 0 else 0.0,
            }
            for j in order
        ]
        return {"score": d, "threshold": float(m["threshold"]),
                "alert": bool(d > m["threshold"]), "k": int(m["kmeans"].n_clusters),
                "mode": self.mode,
                "z": {feats[j]: round(float(z_vec[j]), 3) for j in range(len(feats))},
                "top_features": top_features}


class EWMAChannel:
    """Streaming EWMA control chart with detect_ewma.py's semantics.

    Limits either come from `detect_ewma.py --model-out` (baseline) or are
    learned from the first `warmup` windows. The charted series is the EWMA
    (span 20) of the winsorized raw feature over the kept window history.
    """

    def __init__(self, limits_path: Path | None, warmup: int, span: int = 20,
                 sigma: float = 3.0, winsor_sigma: float = 10.0):
        self.span, self.sigma, self.winsor = span, sigma, winsor_sigma
        self.features = list(EWMA_FEATURES)
        self.limits: dict | None = None
        if limits_path:
            doc = json.loads(Path(limits_path).read_text())
            self.features = list(doc["features"])
            self.span, self.sigma = int(doc["span"]), float(doc["sigma"])
            self.limits = {}
            for f, d in doc["limits"].items():
                self.limits[f] = {
                    "mode": d["mode"], "mu": d["mean"], "eff_sd": max(d["ewma_std"], 1e-6),
                    # raw stats for winsorization (added to the limits file by
                    # detect_ewma.py; older files simply skip the clipping)
                    "raw_mu": d.get("raw_mean"), "raw_sd": d.get("raw_std")}
        self.warmup = warmup
        self.hist: list[dict] = []
        self.armed = {f: True for f in self.features}
        self.below = {f: 0 for f in self.features}

    @property
    def mode(self) -> str:
        return "baseline" if self.limits is not None and not self._live else "live-warmup"

    _live = False

    def _fit(self) -> None:
        df = pd.DataFrame(self.hist)[self.features].apply(pd.to_numeric, errors="coerce")
        df = df.fillna(df.mean())
        n = len(df)
        self.limits = {}
        for f in self.features:
            raw_mu, raw_sd = float(df[f].mean()), float(df[f].std(ddof=1))
            if raw_sd < 1e-9:
                charted, mode = df[f], "invariant"
            else:
                clipped = df[f].clip(raw_mu - self.winsor * raw_sd, raw_mu + self.winsor * raw_sd)
                charted, mode = clipped.ewm(span=self.span, adjust=False).mean(), "ewma"
            burn = min(2 * self.span, n // 2)
            mu, sd = float(charted.iloc[burn:].mean()), float(charted.iloc[burn:].std(ddof=1))
            self.limits[f] = {"mode": mode, "mu": mu, "eff_sd": sd if sd > 1e-9 else 1e-6,
                              "raw_mu": raw_mu, "raw_sd": raw_sd}
        self._live = True
        self.armed = {f: True for f in self.features}
        self.below = {f: 0 for f in self.features}

    def score(self, row: dict) -> dict | None:
        self.hist.append({f: row.get(f) for f in self.features})
        if len(self.hist) > HISTORY_ROWS:
            del self.hist[:len(self.hist) - HISTORY_ROWS]
        if self.limits is None:
            if len(self.hist) < max(self.warmup, detect_kmeans.MIN_TRAIN):
                return None
            self._fit()
        df = pd.DataFrame(self.hist)[self.features].apply(pd.to_numeric, errors="coerce")
        z, new_alarm = {}, False
        for f in self.features:
            lim = self.limits[f]
            # Fill undefined features (e.g. poll_gap_cv on a quiet minute) with
            # the training mean, not the rolling history mean (which may contain anomalies).
            fill = lim["raw_mu"] if lim["raw_mu"] is not None else lim["mu"]
            series = df[f].fillna(fill if fill is not None else df[f].mean())
            if lim["mode"] == "invariant":
                charted = series
            else:
                raw_mu, raw_sd = lim["raw_mu"], lim["raw_sd"]
                if raw_mu is None or raw_sd is None or raw_sd < 1e-9:
                    clipped = series
                else:
                    clipped = series.clip(raw_mu - self.winsor * raw_sd, raw_mu + self.winsor * raw_sd)
                charted = clipped.ewm(span=self.span, adjust=False).mean()
            dev = float(abs(charted.iloc[-1] - lim["mu"]))
            if lim["mode"] == "invariant":
                # hard invariant (constant in training): ANY deviation is out of
                # control; the reported z keeps a margin of 1 + the raw deviation
                z[f] = 0.0 if dev == 0 else self.sigma + 1.0 + dev
            else:
                z[f] = dev / lim["eff_sd"]
            ooc = z[f] > self.sigma
            # latched alarm: fires when the chart leaves its limits, re-arms
            # after two consecutive windows back inside (as detect_ewma.py)
            if self.armed[f] and ooc:
                new_alarm = True
                self.armed[f], self.below[f] = False, 0
            elif not ooc:
                self.below[f] += 1
                if self.below[f] >= 2:
                    self.armed[f] = True
            else:
                self.below[f] = 0
        worst = max(z.values())
        return {"score": round(max(worst - self.sigma, 0.0), 6),
                "z": {f: round(v, 3) for f, v in z.items()},
                "ooc": worst > self.sigma, "new_alarm": new_alarm,
                "sigma": self.sigma, "span": self.span, "mode": self.mode}


# ----------------------------------------------------------------- daemon


class Detector:
    """Tails one sensor log; owns the slice buffer, window history, channels."""

    def __init__(self, log: Path, inbox: Path, buffer: Path, state: Path,
                 baseline: Path | None = None, warmup: int = 15, cooldown: int = 10,
                 grace: float = 5.0, quiet: bool = False):
        self.log, self.inbox, self.buffer, self.state = log, inbox, buffer, state
        self.baseline = baseline
        for d in (inbox, buffer, state):
            d.mkdir(parents=True, exist_ok=True)
        # one daemon per state dir: a second instance would race on the offset
        # and the window history (replays use their own --state dir)
        self._lock = open(self.state / "detector.lock", "w")
        try:
            fcntl.flock(self._lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            sys.exit(f"detector: another daemon already runs on state dir {self.state}")
        self._lock.write(f"{os.getpid()}\n")
        self._lock.flush()
        self.cooldown, self.grace, self.quiet = cooldown, max(0.0, grace), quiet
        km_model = baseline / "kmeans.joblib" if baseline else None
        ew_limits = baseline / "ewma.json" if baseline else None
        if baseline and not km_model.exists():
            sys.exit(f"detector: {km_model} missing (run `just train-baseline`)")
        self.km = KMeansChannel(km_model, warmup)
        self.ew = EWMAChannel(ew_limits, warmup)
        self.tail = LogTailer(log)
        self.slices: dict[int, list[str]] = {}        # minute -> raw JSON lines
        self.events: dict[int, list[dict]] = {}
        self._dirty_slices: set[int] = set()
        self.history: list[dict] = []                 # scored window rows
        self.scored: set[int] = set()
        self.last_minute: int | None = None           # last scored window
        self.suppress_until: int | None = None        # cooldown (minute idx)
        self.incidents = 0
        self._resume_state = (state / "state.json").exists() or (state / "windows.csv").exists()
        self._ignore_before: int | None = None       # fresh live start: buffer, don't score backlog
        self._restore_state()

    # -- persistence -------------------------------------------------------
    def _restore_state(self) -> None:
        win_csv = self.state / "windows.csv"
        if win_csv.exists():
            try:
                df = pd.read_csv(win_csv)
                self.history = df.to_dict("records")
                for r in self.history:
                    r["window_id"] = int(r["window_id"])
                self.last_minute = max(r["window_id"] for r in self.history)
                self.scored = {r["window_id"] for r in self.history}
            except Exception:  # corrupt/partial state: start clean
                self.history = []
        st = self.state / "state.json"
        if st.exists():
            try:
                s = json.loads(st.read_text())
                if s.get("log") == str(self.log) and self.log.exists():
                    stat = self.log.stat()
                    saved_ino = s.get("inode")
                    if s.get("offset", 0) <= stat.st_size and (saved_ino is None or saved_ino == stat.st_ino):
                        self.tail.offset = int(s["offset"])
                        self.tail.inode = stat.st_ino
                self.suppress_until = s.get("suppress_until")
            except Exception:
                pass
        # EWMA is stateful: seed its chart from the baseline's training windows
        # as well as this daemon's persisted windows. Without the baseline tail,
        # a fresh pre-trained daemon restarts the recursion from its first new
        # window and can false-alarm even when that window is perfectly normal.
        if self.baseline is not None:
            baseline_windows = self.baseline / "windows.csv"
            if baseline_windows.exists():
                for r in pd.read_csv(baseline_windows).to_dict("records"):
                    self.ew.hist.append({f: r.get(f) for f in self.ew.features})
        # History feeds live warmup so a restart does not re-learn from zero.
        for r in self.history[-HISTORY_ROWS:]:
            if self.km.model is None:
                self.km.observe({k: r.get(k) for k in detect_kmeans.DEFAULT_FEATURES})
            self.ew.hist.append({f: r.get(f) for f in self.ew.features})
        if len(self.ew.hist) > HISTORY_ROWS:
            self.ew.hist = self.ew.hist[-HISTORY_ROWS:]
        if self.ew.limits is None and len(self.ew.hist) >= max(self.ew.warmup, detect_kmeans.MIN_TRAIN):
            self.ew._fit()

    def _save_state(self) -> None:
        if self.history:
            pd.DataFrame(self.history[-HISTORY_ROWS:]).to_csv(self.state / "windows.csv", index=False)
        (self.state / "state.json").write_text(json.dumps({
            "log": str(self.log), "offset": self.tail.offset, "inode": self.tail.inode,
            "suppress_until": self.suppress_until, "incidents": self.incidents,
            "updated": time.time()}) + "\n")

    # -- ingestion ---------------------------------------------------------
    def ingest(self, records: list[tuple[str, dict]]) -> int:
        n = 0
        for raw, ev in records:
            m = int(ev["ts"] // WINDOW_S)
            self.slices.setdefault(m, []).append(raw)
            self.events.setdefault(m, []).append(ev)
            self._dirty_slices.add(m)
            n += 1
        self._rotate()
        return n

    def _rotate(self) -> None:
        """Keep the rolling 5-minute buffer: drop slices older than the window
        once their minute has been scored (never before — a catch-up read may
        deliver many minutes at once). Only dirty minutes are written to disk."""
        if not self.slices:
            return
        newest = max(self.slices)
        for m in list(self.slices):
            # keep the open minute + the 5 full minutes before it
            if m < newest - BUFFER_MINUTES and m in self.scored:
                self.slices.pop(m, None)
                self.events.pop(m, None)
                self._dirty_slices.discard(m)
                p = self._slice_path(m)
                if p.exists():
                    p.unlink()
            elif m in self._dirty_slices:
                self._write_slice(m)
                self._dirty_slices.discard(m)

    def _slice_path(self, minute: int) -> Path:
        return self.buffer / (time.strftime("modbus_detailed-%Y%m%d-%H%M.jsonl",
                                            time.gmtime(minute * WINDOW_S)))

    def _write_slice(self, minute: int) -> None:
        lines = self.slices.get(minute)
        if lines:
            self._slice_path(minute).write_text("\n".join(lines) + "\n")

    # -- scoring -----------------------------------------------------------
    def complete_until(self, watermark: float) -> None:
        """Score every minute fully below the watermark, in order."""
        last_complete = int(watermark // WINDOW_S) - 1
        pending = sorted(m for m in self.events if m <= last_complete and m not in self.scored)
        for m in pending:
            if self._ignore_before is not None and m < self._ignore_before:
                self.scored.add(m)  # pre-start/open-at-start minute: evidence only
                continue
            evs = self.events[m]
            row = featurize.window_row(m, m * WINDOW_S, (m + 1) * WINDOW_S, evs)
            self.score(m, row)
        # minutes older than the buffer that never got events: nothing to score
        for m in list(self.scored):
            if m < last_complete - HISTORY_ROWS:
                self.scored.discard(m)
        self._rotate()

    def score(self, minute: int, row: dict) -> None:
        self.scored.add(minute)
        km = self.km.score(row)
        if km is None:
            self.km.observe(row)
            km = self.km.score(row)
        ew = self.ew.score(row)
        alert = bool((km and km["alert"]) or (ew and ew["new_alarm"]))
        self.history.append(row)
        if len(self.history) > HISTORY_ROWS:
            del self.history[:len(self.history) - HISTORY_ROWS]
        self.last_minute = minute
        stamp = time.strftime("%H:%M", time.gmtime(minute * WINDOW_S))
        if alert and self.suppress_until is not None and minute < self.suppress_until:
            alert = False
            if not self.quiet:
                print(f"[{stamp}] alert suppressed (cooldown) km={km and round(km['score'], 2)} "
                      f"ewma={ew and ew['score']}", flush=True)
        elif not self.quiet:
            kms = f"{km['score']:.2f}/{km['threshold']:.2f}" if km else "warming"
            ews = f"{ew['score']:.2f}" if ew else "warming"
            print(f"[{stamp}] n_req={row['n_req']} masters={row['n_masters']} writes={row['n_write_fc']} "
                  f"kmeans={kms} ewma={ews}" + ("  *** ALERT ***" if alert else ""), flush=True)
        if alert:
            self.write_incident(minute, row, km, ew)
            self.suppress_until = minute + self.cooldown
        self._save_state()

    # -- escalation --------------------------------------------------------
    def write_incident(self, minute: int, row: dict, km: dict | None, ew: dict | None) -> Path:
        self.incidents += 1
        name = time.strftime("incident-%Y%m%d-%H%M%S", time.gmtime((minute + 1) * WINDOW_S))
        dest = self.inbox / name
        i = 1
        while dest.exists():
            i += 1
            dest = self.inbox / f"{name}-{i}"
        dest.mkdir(parents=True)
        # bundle = the last 5 minutes of raw sensor log (slices on disk)
        # the 5 one-minute slices ending at the alerting window (m-4 .. m)
        slices = [self._slice_path(minute - i) for i in range(BUFFER_MINUTES - 1, -1, -1)]
        slices = [s for s in slices if s.exists()]
        n_lines = 0
        with gzip.open(dest / "modbus_detailed_5min.jsonl.gz", "wt") as gz:
            for s in slices:
                text = s.read_text()
                n_lines += text.count("\n")
                gz.write(text)
        feats = {k: (None if row[k] is None or (isinstance(row[k], float) and np.isnan(row[k])) else row[k])
                 for k in featurize.HEADER}
        alert = {
            "incident_id": dest.name,
            "tier": 1,
            "raised_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "window": {"window_id": minute, "t_start": row["t_start"], "t_end": row["t_end"],
                       "features": feats},
            "detectors": {
                "kmeans": km and {"score": round(km["score"], 4), "threshold": round(km["threshold"], 4),
                                  "alert": km["alert"], "k": km["k"], "mode": km["mode"],
                                  "z": km["z"], "top_features": km["top_features"]},
                "ewma": ew and {"score": ew["score"], "ooc": ew["ooc"], "new_alarm": ew["new_alarm"],
                                "sigma": ew["sigma"], "span": ew["span"], "mode": ew["mode"],
                                "z": {f: round(v, 3) for f, v in ew["z"].items()}},
            },
            "bundle": {"file": "modbus_detailed_5min.jsonl.gz", "lines": n_lines,
                       "slices": [s.name for s in slices], "minutes": BUFFER_MINUTES},
            "sensor_log": str(self.log),
        }
        (dest / "alert.json").write_text(json.dumps(alert, indent=2) + "\n")
        if not self.quiet:
            print(f"    -> incident bundle {dest} ({n_lines} log lines)", flush=True)
        return dest

    # -- run loops ---------------------------------------------------------
    def run(self, poll: float, once: bool = False) -> int:
        if not self.quiet:
            print(f"detector: tailing {self.log} (kmeans={self.km.mode}, ewma={self.ew.mode}, "
                  f"warmup={self.km.warmup} min, cooldown={self.cooldown} min) -> {self.inbox}",
                  flush=True)
        if not self._resume_state:
            # A live daemon must not replay yesterday/training traffic as new
            # incidents. Keep those raw records for 5-minute evidence bundles,
            # but start scoring after the minute that was open at startup.
            self._ignore_before = int(time.time() // WINDOW_S) + 1
            if not self.quiet:
                print("detector: fresh live start; pre-start minutes seed the buffer only", flush=True)
        self._resume_state = True
        while True:
            self.ingest(self.tail.read())
            self.complete_until(time.time() - self.grace)
            self._save_state()
            if once:
                return 0
            time.sleep(poll)

    def replay(self, speed: float = 0.0) -> int:
        """Process the whole log as fast as possible (watermark = last event)."""
        self.ingest(self.tail.read())
        newest = max(self.events) if self.events else 0
        self.complete_until(newest * WINDOW_S + 0.001)
        if self.events:
            m = max(self.events)
            evs = self.events[m]
            self.score(m, featurize.window_row(m, m * WINDOW_S, (m + 1) * WINDOW_S, evs))
        self._save_state()
        return self.incidents


# ---------------------------------------------------------------- selftest


def selftest() -> None:
    import simulate
    from unittest.mock import patch

    print("=== detector selftest: replay + escalation (simulated fleet -> zeek log) ===")
    # These controlled fixtures isolate write floods from unrelated random PLC
    # outages. The dedicated plc-restart scenario and live checks cover restart
    # escalation separately; no detector settings change here.
    with tempfile.TemporaryDirectory() as td, patch.dict(
            simulate.DYNAMICS, {"plc_restart_mtbf_s": 0.0}):
        tmp = Path(td)
        t0 = simulate.DEFAULT_START_TS
        normal = simulate.generate_events(random.Random(1), 12 / 60, "normal", t0)
        flood = simulate.generate_events(random.Random(2), 5 / 60, "write-flood", t0 + 12 * 60)
        tail = simulate.generate_events(random.Random(3), 6 / 60, "normal", t0 + 17 * 60)
        log = tmp / "modbus_detailed.log"
        log.write_text("\n".join(events_to_zeek_log(normal + flood + tail, random.Random(9))) + "\n")
        n_lines = log.read_text().count("\n")
        assert n_lines == len(normal) + len(flood) + len(tail), "log conversion lost events"

        # -- live warmup replay: nothing during normal, an incident in the flood
        det = Detector(log, tmp / "inbox", tmp / "buf", tmp / "st", warmup=10, cooldown=3, quiet=True)
        incidents = det.replay()
        bundles = sorted((tmp / "inbox").glob("incident-*"))
        assert incidents >= 1 and len(bundles) == incidents, (incidents, bundles)
        alerts = [json.loads((b / "alert.json").read_text()) for b in bundles]
        first = alerts[0]
        assert 12 <= first["window"]["window_id"] - int(t0 // 60) <= 15, first["window"]
        assert first["detectors"]["kmeans"]["alert"] or first["detectors"]["ewma"]["new_alarm"], first
        assert first["detectors"]["kmeans"]["mode"] == "live-warmup"
        km_alert = first["detectors"]["kmeans"]
        assert "z" in km_alert and "top_features" in km_alert and len(km_alert["top_features"]) == 3, km_alert
        assert any(f["feature"] in ("n_write_fc", "n_unique_write_addr")
                   for f in km_alert["top_features"]), km_alert["top_features"]
        # bundle holds the raw last 5 minutes of sensor log, JSON lines only
        with gzip.open(bundles[0] / "modbus_detailed_5min.jsonl.gz", "rt") as gz:
            bl = [json.loads(x) for x in gz.read().splitlines() if x.strip()]
        assert 0 < len(bl) <= 5 * 60 * 10 and all("ts" in r and "func" in r for r in bl)
        t_end = first["window"]["t_end"]
        assert all(t_end - 5 * 60 - 1 <= r["ts"] <= t_end + 1 for r in bl), "bundle is not the last 5 min"
        assert any(r["func"] == "WRITE_SINGLE_REGISTER" for r in bl), "bundle lacks the flood writes"
        slices = sorted((tmp / "buf").glob("modbus_detailed-*.jsonl"))
        assert 1 <= len(slices) <= BUFFER_MINUTES + 1, slices
        print(f"[PASS] live-warmup replay: {incidents} incident(s), first in window "
              f"+{first['window']['window_id'] - int(t0 // 60)} min (flood starts at +12), "
              f"bundle={len(bl)} lines from {len(slices)} slice(s)")

        # -- pre-trained baseline replay: models from the normal windows only
        wins = featurize.build_windows(
            [featurize.flag_pairs(e) for e in normal], WINDOW_S)
        wcsv = tmp / "normal-windows.csv"
        featurize.write_csv(wins, str(wcsv))
        base = tmp / "baseline"
        base.mkdir()
        df = pd.read_csv(wcsv)
        import contextlib, io
        with contextlib.redirect_stdout(io.StringIO()):  # the CLI detectors chat on stdout
            _out, meta = detect_kmeans.detect(df, train_fraction=1.0)
        joblib.dump({"features": meta["features"], "scaler": meta["scaler"],
                     "kmeans": meta["model"], "threshold": meta["threshold"],
                     "impute_medians": meta["impute_medians"], "k": meta["k"]},
                    base / "kmeans.joblib")
        # ewma limits through the real detect_ewma CLI (needs >= 20 rows: pad
        # with a second normal draw, then fit all rows as train-baseline does)
        more = simulate.generate_events(random.Random(11), 12 / 60, "normal", t0)
        wins2 = featurize.build_windows([featurize.flag_pairs(e) for e in more], WINDOW_S)
        wcsv2 = base / "windows.csv"  # also seeds the live pre-trained EWMA state
        featurize.write_csv(wins + wins2, str(wcsv2))
        with contextlib.redirect_stdout(io.StringIO()):
            rc = detect_ewma.main(["--in", str(wcsv2), "--out", str(tmp / "a.csv"),
                                   "--model-out", str(base / "ewma.json"),
                                   "--train-fraction", "1.0"])
        assert rc == 0
        assert (base / "ewma.json").exists() and (base / "kmeans.joblib").exists()

        flood_log = tmp / "flood.log"
        flood_lines = events_to_zeek_log(flood + tail, random.Random(10))
        flood_log.write_text("\n".join(flood_lines) + "\n")
        det2 = Detector(flood_log, tmp / "inbox2", tmp / "buf2", tmp / "st2",
                        baseline=base, cooldown=3, quiet=True)
        inc2 = det2.replay()
        b2 = sorted((tmp / "inbox2").glob("incident-*"))
        assert inc2 >= 1 and b2, "baseline mode missed the write flood"
        a2 = json.loads((b2[0] / "alert.json").read_text())
        assert a2["detectors"]["kmeans"]["mode"] == "baseline"
        assert a2["detectors"]["ewma"]["mode"] == "baseline"
        # the flood log starts at t0+12 min; the baseline must fire in its first (or next) window
        assert 12 <= a2["window"]["window_id"] - int(t0 // 60) <= 13, a2["window"]
        with gzip.open(b2[0] / "modbus_detailed_5min.jsonl.gz", "rt") as gz:
            assert sum(1 for x in gz if x.strip()) <= len(flood_lines)
        print(f"[PASS] baseline replay: {inc2} incident(s), first at flood minute "
              f"+{a2['window']['window_id'] - int(t0 // 60) - 12} (flood starts at +12), modes=baseline")

        # -- fresh live start: backlog seeds evidence but is not replayed as
        # alerts; newly arriving flood traffic still escalates immediately.
        from unittest.mock import patch
        live_log = tmp / "live-history.log"
        live_log.write_text("\n".join(events_to_zeek_log(normal, random.Random(12))) + "\n")
        det3 = Detector(live_log, tmp / "inbox3", tmp / "buf3", tmp / "st3",
                        baseline=base, cooldown=3, quiet=True)
        with patch.object(time, "time", return_value=t0 + 12 * 60 + 2):
            det3.run(0, once=True)
        assert det3.incidents == 0 and not det3.history, "live startup replayed its backlog"
        assert list((tmp / "buf3").glob("modbus_detailed-*.jsonl")), "backlog evidence missing"
        quiet_normal = simulate.generate_events(random.Random(13), 2 / 60, "normal", t0 + 12 * 60)
        with live_log.open("a") as fh:
            fh.write("\n".join(events_to_zeek_log(quiet_normal, random.Random(14))) + "\n")
        with patch.object(time, "time", return_value=t0 + 14 * 60 + 2):
            det3.run(0, once=True)
        # With default grace=5s, minute 13 is held open at +2s past the boundary
        # so late-flushed Zeek records are not dropped; +6s closes and scores it.
        assert det3.incidents == 0 and not det3.history, "grace lag failed to hold minute open at +2s"
        with patch.object(time, "time", return_value=t0 + 14 * 60 + 6):
            det3.run(0, once=True)
        assert det3.incidents == 0 and det3.history, "pre-trained EWMA false-alarmed on normal continuation"
        live_flood = simulate.generate_events(random.Random(15), 3 / 60, "write-flood", t0 + 14 * 60)
        with live_log.open("a") as fh:
            fh.write("\n".join(events_to_zeek_log(live_flood, random.Random(16))) + "\n")
        with patch.object(time, "time", return_value=t0 + 18 * 60):
            det3.run(0, once=True)
        assert det3.incidents >= 1, "fresh live baseline daemon missed new flood traffic"
        print("[PASS] fresh live pre-trained start: quiet backlog + grace lag + normal continuation, "
              "evidence retained, new flood escalated")

        # -- inode rotation: replacing the log with a larger new file resets cleanly
        rot_log = tmp / "rot.log"
        rot_log.write_text("\n".join(flood_lines[:5]) + "\n")
        tailer = LogTailer(rot_log)
        assert len(tailer.read()) == 5
        rot_new = tmp / "rot.log.new"
        rot_new.write_text("\n".join(flood_lines[:12]) + "\n")
        rot_new.replace(rot_log)
        assert len(tailer.read()) == 12, "LogTailer missed inode rotation to a larger file"
        print("[PASS] LogTailer inode rotation -> clean reset on replaced log")

        # -- TSV sensor log (Zeek's default writer) parses identically
        tsv = ["#separator \\x09", "#set_separator \t,", "#empty_field \t(empty)", "#unset_field \t-",
               "#path \tmodbus_detailed",
               "#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\ttid\tunit\tfunc\t"
               "address\tquantity\trequest_values\tresponse_values\tmatched",
               "#types\ttime\tstring\taddr\tport\taddr\tport\tcount\tcount\tstring\tcount\tcount\t"
               "vector[count]\tvector[count]\tbool"]
        def cell(v):  # Zeek TSV: unset '-', vectors comma-joined
            return "-" if v is None else (",".join(map(str, v)) if isinstance(v, list) else str(v))
        writes = [x for x in flood_lines if '"WRITE_SINGLE_REGISTER"' in x][:5]
        for r in (json.loads(x) for x in flood_lines[:50] + writes):
            tsv.append("\t".join(cell(r.get(k)) for k in (
                "ts", "uid", "id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p", "tid", "unit",
                "func", "address", "quantity", "request_values", "response_values", "matched")))
        tsv_log = tmp / "tsv.log"
        tsv_log.write_text("\n".join(tsv) + "\n")
        recs = LogTailer(tsv_log).read()
        assert len(recs) == 55 and all(isinstance(json.loads(r), dict) for r, _e in recs), len(recs)
        assert recs[0][1]["fc"] == 4 and recs[0][1]["values"] == [json.loads(flood_lines[0])["response_values"][0], json.loads(flood_lines[0])["response_values"][1]]
        assert recs[0][1]["src"].startswith("172.31.")
        assert {e["src"] for _r, e in recs} & {
            simulate.MASTER_IPS["scada-1"], simulate.MASTER_IPS["historian-1"]
        }
        assert any(e["fc"] == 6 and e["src"] == simulate.OP_IP for _r, e in recs)
        print("[PASS] TSV sensor log tailing (Zeek default writer) -> JSONL slices")
    print("=== detector selftest OK ===")


# -------------------------------------------------------------------- cli


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Live Tier-1 Modbus sensor detector (see module docstring)")
    ap.add_argument("--log", default=str(LAB / "data" / "sensor-logs" / "modbus_detailed.log"),
                    help="Zeek icsnpp modbus_detailed.log to tail (JSON lines or TSV)")
    ap.add_argument("--inbox", default=str(LAB / "data" / "tier2-inbox"),
                    help="Tier-2 inbox directory for incident bundles")
    ap.add_argument("--buffer", default=str(LAB / "data" / "sensor-buffer"),
                    help="rolling 1-minute JSONL slice directory")
    ap.add_argument("--state", default=str(LAB / "data" / "sensor-state"),
                    help="daemon state (window history, log offset)")
    ap.add_argument("--baseline", default=None, metavar="DIR",
                    help="dir with kmeans.joblib + ewma.json (just train-baseline); "
                         "default: live warmup")
    ap.add_argument("--warmup", type=int, default=15, help="live-warmup minutes before scoring (default 15)")
    ap.add_argument("--cooldown", type=int, default=10,
                    help="minutes to suppress further bundles after an incident (default 10)")
    ap.add_argument("--grace", type=float, default=5.0,
                    help="seconds to wait past a minute boundary before sealing it (default 5)")
    ap.add_argument("--poll", type=float, default=5.0, help="tail poll interval seconds (default 5)")
    ap.add_argument("--replay", action="store_true",
                    help="process the whole --log once (offline) and exit")
    ap.add_argument("--once", action="store_true", help="one tail pass and exit")
    ap.add_argument("--quiet", action="store_true", help="only print incidents")
    ap.add_argument("--selftest", action="store_true")
    args = ap.parse_args(argv)
    if args.selftest:
        selftest()
        return 0
    det = Detector(Path(args.log), Path(args.inbox), Path(args.buffer), Path(args.state),
                   baseline=Path(args.baseline) if args.baseline else None,
                   warmup=args.warmup, cooldown=args.cooldown, grace=args.grace, quiet=args.quiet)
    if args.replay:
        n = det.replay()
        print(f"detector: replay done, {n} incident bundle(s) -> {det.inbox}")
        return 0
    return det.run(args.poll, once=args.once)


if __name__ == "__main__":
    sys.exit(main())
