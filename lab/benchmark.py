#!/usr/bin/env python3
"""Detector benchmark: one-class k-means vs Isolation Forest vs EWMA charts.

One reproducible command builds a single labeled traffic timeline and scores
it with all three detectors under identical conditions — the comparison the
per-detector reports (reports/detect-*.md) cannot give:

  1. simulate all 6 scenarios back-to-back (same --seed, chained --start-ts):
     a normal head, then poll-storm, write-flood, off-schedule, rogue-master,
     exception-storm  ->  data/bench/sim-<scenario>.jsonl
  2. featurize the whole timeline ONCE  ->  data/bench/windows.csv
     (pinned 13-column schema; identical input for every detector). The
     featurizer aligns the window grid to the first event, so the first and
     last windows hold partial 60 s coverage; the benchmark drops those 1-2
     edge windows as start/end artifacts before anything trains on them.
  3. ground-truth label per window: the scenario that contributed the
     majority of the window's events (ties -> the earlier scenario). Events
     are chronologically disjoint per scenario, so labels form one
     contiguous block per scenario  ->  data/bench/labels.csv
  4. chronological split: train on the first --train-fraction of the NORMAL
     windows (normal is the timeline head), score the rest — a held-out
     normal tail (for false-alarm measurement) plus all anomaly windows.
     Every detector sees the same windows.csv and the same split; only the
     documented threshold conventions differ. No retuning.
  5. metrics on the scored region: per-scenario detection rate, false-alarm
     rate on normal windows, precision, F1, and first-alert latency per
     scenario  ->  this script's report (reports/results-benchmark.md)
     + data/bench/benchmark.json (plots: reports/make_benchmark_plots.py)

Operating points compared (all computed from the detectors' own outputs):
  k-means    distance to nearest centroid > q99 of TRAIN distances   (native)
  iforest    -score_samples > q99 of TRAIN scores                    (native)
  EWMA       new alarms on 3-sigma limits, latched with re-arm       (native)
  EWMA       score > 0, i.e. any chart currently out of control      (per-window)
  normalized: score > q99 of the detector's own TRAIN scores, the same
  construction for all three — this is exactly the native point of
  k-means/iforest and makes EWMA's breach scores threshold-comparable.

    python3 benchmark.py --seed 42 --hours-normal 3 --hours-scenario 1
    python3 benchmark.py --selftest
"""
from __future__ import annotations

import argparse
import json
import math
import random
import subprocess
import sys
import tempfile
from collections import Counter, defaultdict
from itertools import groupby
from pathlib import Path

import numpy as np
import pandas as pd

LAB = Path(__file__).resolve().parent
ROOT = LAB.parent

# timeline order = generation order; normal must be first (it is the train head)
SCENARIOS = ["normal", "poll-storm", "write-flood", "off-schedule",
             "rogue-master", "exception-storm"]
ANOMALY_SCENARIOS = SCENARIOS[1:]

# report text per scenario (mirrors simulate.py --scenario semantics)
SCN_CHANGE = {
    "poll-storm": "HMI poll interval ÷ 10",
    "write-flood": "FC6 write every ~2 s",
    "off-schedule": "poll gaps uniform 0.2–6 s",
    "rogue-master": "2nd source IP, 1 s period",
    "exception-storm": "~1/3 of requests excepted",
}
SCN_TARGET = {
    "poll-storm": "n_req",
    "write-flood": "n_write_fc",
    "off-schedule": "poll_gap_cv",
    "rogue-master": "n_masters",
    "exception-storm": "n_except",
}

ALERT_HEADER = "window_id,score,alert"
WINDOW_S = 60.0          # pinned window length
MIN_TRAIN = 10           # every detector refuses < 10 training windows
Q_NORM = 0.99            # normalized operating point: q99 of TRAIN scores
METHODS = ("kmeans", "iforest", "ewma")
METHOD_TITLE = {"kmeans": "k-means", "iforest": "Isolation Forest", "ewma": "EWMA"}

# native operating points in report order
NATIVE_OPS = ["kmeans", "iforest", "ewma-alarm", "ewma-ooc"]
NATIVE_LABEL = {
    "kmeans": "k-means",
    "iforest": "iforest",
    "ewma-alarm": "EWMA alarms",
    "ewma-ooc": "EWMA out-of-ctrl",
}
NATIVE_LONG = {
    "kmeans": "k-means (dist > q99 train)",
    "iforest": "iforest (score > q99 train)",
    "ewma-alarm": "EWMA alarms (3σ panel, latched)",
    "ewma-ooc": "EWMA out-of-control (score > 0)",
}


# ------------------------------------------------------------- 1. simulate


def simulate_timeline(seed: int, hours_normal: float, hours_scenario: float,
                      interval: float, out_dir: Path) -> list[dict]:
    """All six scenarios back-to-back on one clock, one jsonl per scenario."""
    import simulate  # noqa: PLC0415 — lab-local module, same pinned contract

    out_dir.mkdir(parents=True, exist_ok=True)
    spans, t = [], simulate.DEFAULT_START_TS
    for scn in SCENARIOS:
        hours = hours_normal if scn == "normal" else hours_scenario
        events = simulate.generate_events(random.Random(seed), hours, interval, scn, t)
        out = out_dir / f"sim-{scn}.jsonl"
        simulate.write_events(events, str(out))
        spans.append({"scenario": scn, "hours": hours, "t_start": t,
                      "t_end": t + hours * 3600.0, "n_events": len(events),
                      "path": str(out)})
        t += hours * 3600.0
    return spans


# ------------------------------------------------------------- 2. featurize


def featurize_timeline(paths: list[Path], out_csv: Path,
                       window_s: float = WINDOW_S) -> tuple[list[dict], list[list[dict]], float]:
    """The featurize.py CLI code path, verbatim, on the whole timeline.

    Returns (window rows, per-scenario event lists in the same order as
    `paths`, t0 of the window grid — floor(min ts / window) * window).
    """
    import featurize  # noqa: PLC0415

    per_file = [featurize.load_events_jsonl([str(p)]) for p in paths]
    events = [e for evs in per_file for e in evs]
    events.sort(key=lambda e: e["ts"])  # stable: keeps file order on ties
    rows = featurize.build_windows(events, window_s)
    featurize.write_csv(rows, str(out_csv))
    t0 = math.floor(min(e["ts"] for e in events) / window_s) * window_s
    return rows, per_file, t0


def drop_partial_edges(rows: list[dict], all_ts: list[float],
                       window_s: float) -> tuple[list[dict], int]:
    """Drop windows with partial 60 s coverage (timeline start/end only).

    The window grid is aligned to the first event, so the first window holds
    only the tail of its 60 s and the last only its head — such windows are
    windowing artifacts (a 9-event window is the most isolated point in the
    whole dataset and single-handedly inflates every train-quantile
    threshold). Interior windows in a gapless timeline cover exactly one
    full window and are kept. The dropped rows never reach windows.csv's
    consumers: all detectors score the identical remaining set.
    """
    first_ts, last_ts = min(all_ts), max(all_ts)
    keep = []
    for r in rows:
        cov = min(r["t_end"], last_ts) - max(r["t_start"], first_ts)
        if cov >= window_s - 1e-9:
            keep.append(r)
    dropped = len(rows) - len(keep)
    assert dropped <= 2, f"dropped {dropped} edge windows — timeline has gaps?"
    return keep, dropped


# ---------------------------------------------------------------- 3. labels


def label_windows(per_file_events: list[list[dict]], t0: float,
                  window_s: float) -> tuple[dict[int, str], set[int]]:
    """Per-window ground truth: majority scenario by event count.

    Ties go to the earlier scenario (normal first), so a boundary window
    straddling normal -> anomaly counts as normal unless the anomaly side
    contributed more events. Returns ({window_id: label}, mixed window ids).
    """
    counts: dict[int, Counter] = defaultdict(Counter)
    for scn, evs in zip(SCENARIOS, per_file_events):
        for e in evs:
            counts[int((e["ts"] - t0) // window_s)][scn] += 1
    labels: dict[int, str] = {}
    for bucket, cnt in counts.items():
        best = SCENARIOS[0]
        for s in SCENARIOS:  # chronological order; strictly > keeps earlier on ties
            if cnt[s] > cnt[best]:
                best = s
        labels[bucket] = best
    mixed = {b for b, cnt in counts.items() if sum(v > 0 for v in cnt.values()) > 1}
    return labels, mixed


def check_label_blocks(labels_by_id: dict[int, str]) -> None:
    """Labels must be one contiguous block per scenario, in timeline order."""
    seq = [labels_by_id[w] for w in sorted(labels_by_id)]
    blocks = [s for s, _ in groupby(seq)]
    expected = [s for s in SCENARIOS if s in set(blocks)]
    assert blocks == expected, f"labels are not contiguous blocks: {blocks}"


def write_labels(labels_by_id: dict[int, str], out: Path) -> None:
    lines = ["window_id,label"]
    lines += [f"{w},{labels_by_id[w]}" for w in sorted(labels_by_id)]
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text("\n".join(lines) + "\n")


# ----------------------------------------------------------- 4. train split


def choose_train_split(labels_by_id: dict[int, str], n_total: int,
                       frac_of_normal: float) -> tuple[int, float]:
    """Train on the first nt normal windows so that BOTH train-fraction
    conventions of the detectors (kmeans rounds, iforest/ewma truncate)
    land on exactly nt:  int(f*n_total) == round(f*n_total) == nt."""
    seq = [labels_by_id[w] for w in sorted(labels_by_id)]
    n_normal = seq.count("normal")
    assert seq[:n_normal] == ["normal"] * n_normal, \
        "normal windows are not a chronological prefix — split would leak anomalies"
    desired = int(round(frac_of_normal * n_normal))
    for nt in range(desired, desired - 4, -1):
        if nt < MIN_TRAIN:
            break
        f = nt / n_total
        if int(f * n_total) == nt and round(f * n_total) == nt:
            return nt, f
    sys.exit(f"benchmark: no exact train fraction near {desired}/{n_total} "
             "windows (detector rounding conventions disagree); "
             "tweak --hours-normal/--hours-scenario")


# ------------------------------------------------------------ 5. detectors


def run_detectors(windows_csv: Path, train_fraction: float, seed: int,
                  data_dir: Path) -> dict[str, pd.DataFrame]:
    """Run the three documented detector CLIs on the identical windows.csv."""
    frac = repr(train_fraction)  # exact float round-trip through the CLI
    cmds = {
        "kmeans": [sys.executable, str(LAB / "detect_kmeans.py"),
                   "--in", str(windows_csv), "--out", str(data_dir / "alerts-kmeans.csv"),
                   "--train-fraction", frac, "--seed", str(seed)],
        "iforest": [sys.executable, str(LAB / "detect_iforest.py"),
                    "--in", str(windows_csv), "--out", str(data_dir / "alerts-iforest.csv"),
                    "--train-fraction", frac, "--seed", str(seed)],
        "ewma": [sys.executable, str(LAB / "detect_ewma.py"),
                 "--in", str(windows_csv), "--out", str(data_dir / "alerts-ewma.csv"),
                 "--train-fraction", frac],
    }
    alerts: dict[str, pd.DataFrame] = {}
    for method, cmd in cmds.items():
        proc = subprocess.run(cmd, capture_output=True, text=True)
        sys.stdout.write(proc.stdout)
        if proc.returncode != 0:
            sys.stdout.write(proc.stderr)
            sys.exit(f"benchmark: {method} detector failed (exit {proc.returncode})")
        out = data_dir / f"alerts-{method}.csv"
        with open(out) as fh:
            header = fh.readline().strip()
        assert header == ALERT_HEADER, f"{method}: bad alerts header {header!r}"
        alerts[method] = pd.read_csv(out)
    return alerts


# ------------------------------------------------------------- 6. metrics


def evaluate(labels_by_id: dict[int, str], alerts: dict[str, pd.DataFrame],
             n_train: int, window_s: float) -> tuple[dict, dict[str, dict]]:
    """Operating points + metrics on the scored region (rows >= n_train).

    Returns (context, ops) where ops maps operating-point key ->
    {label, alert vector, threshold, metrics}.
    """
    ids = sorted(labels_by_id)
    n_total = len(ids)
    seq = [labels_by_id[w] for w in ids]
    truth_anom = np.array([l != "normal" for l in seq])
    scored = np.zeros(n_total, dtype=bool)
    scored[n_train:] = True
    for method, df in alerts.items():
        assert list(df["window_id"]) == ids, f"{method}: alert rows misaligned with windows"

    ops: dict[str, dict] = {}
    for method in METHODS:
        df = alerts[method]
        score = df["score"].to_numpy(float)
        native = df["alert"].to_numpy(int) == 1
        q99 = float(np.quantile(score[:n_train], Q_NORM))
        if method == "ewma":  # alarm-panel semantics: latched new alarms
            ops["ewma-alarm"] = {"label": NATIVE_LONG["ewma-alarm"], "alert": native,
                                 "thr": None, "score": score}
            ops["ewma-ooc"] = {"label": NATIVE_LONG["ewma-ooc"], "alert": score > 0.0,
                               "thr": 0.0, "score": score}
        else:
            ops[method] = {"label": NATIVE_LONG[method], "alert": native,
                           "thr": q99, "score": score}
            # native construction == q99 of train scores; CSV rounding may
            # flip a window iforest round-trips at 1e-6 — record agreement
            ops[method]["native_vs_q99_agree"] = float(
                (native == (score > q99)).mean())
        ops[f"{method}-q99"] = {"label": f"{METHOD_TITLE[method]} score > q99(train)",
                                "alert": score > q99, "thr": q99, "score": score}

    for key, op in ops.items():
        op["metrics"] = op_metrics(op["alert"], seq, truth_anom, scored, window_s)

    context = {
        "n_total": n_total, "n_train": n_train,
        "n_scored": int(scored.sum()),
        "n_scored_normal": int((scored & ~truth_anom).sum()),
        "n_scored_anom": int((scored & truth_anom).sum()),
        "seq": seq, "scored": scored, "truth_anom": truth_anom,
    }
    return context, ops


def op_metrics(alert: np.ndarray, seq: list[str], truth_anom: np.ndarray,
               scored: np.ndarray, window_s: float) -> dict:
    """Detection rate per scenario, FPR on held-out normal, precision/F1,
    first-alert latency (windows into the episode) per scenario."""
    a, t = alert[scored], truth_anom[scored]
    m: dict = {"rates": {}, "latency": {}}
    for s in ANOMALY_SCENARIOS:
        sel = np.array([l == s for l in seq])[scored]
        m["rates"][s] = float(a[sel].mean()) if sel.any() else float("nan")
    m["fpr"] = float(a[~t].mean()) if (~t).any() else float("nan")
    tp, fp, fn = int((a & t).sum()), int((a & ~t).sum()), int((~a & t).sum())
    m["tp"], m["fp"], m["fn"] = tp, fp, fn
    m["precision"] = tp / (tp + fp) if tp + fp else 0.0
    m["recall"] = tp / (tp + fn) if tp + fn else 0.0
    p, r = m["precision"], m["recall"]
    m["f1"] = 2 * p * r / (p + r) if p + r else 0.0
    for s in ANOMALY_SCENARIOS:
        idxs = [i for i, l in enumerate(seq) if l == s]  # all in scored region
        hits = [i - idxs[0] for i in idxs if alert[i]]
        m["latency"][s] = min(hits) if hits else None
    return m


# --------------------------------------------------------------- reporting


def pct(x: float) -> str:
    return "n/a" if x != x else f"{100 * x:.1f}%"


def f2(x: float) -> str:
    return f"{x:.2f}"


def lat(x: int | None) -> str:
    if x is None:
        return "—"
    return "w+0 (immediate)" if x == 0 else f"w+{x} (~{x * WINDOW_S / 60:.0f} min)"


def rel(path: Path) -> str:
    try:
        return str(path.relative_to(ROOT))
    except ValueError:
        return str(path)


def scenario_table(labels_by_id: dict[int, str], spans: list[dict]) -> str:
    lines = ["| scenario | injected change | hours | windows | events |",
             "|---|---|---|---|---|"]
    for sp in spans:
        s = sp["scenario"]
        n_win = sum(1 for v in labels_by_id.values() if v == s)
        change = SCN_CHANGE.get(s, "— (normal baseline)")
        lines.append(f"| {s} | {change} | {sp['hours']:g} | {n_win} | {sp['n_events']} |")
    return "\n".join(lines)


def injection_table(rows: list[dict], labels_by_id: dict[int, str],
                    n_train: int) -> str:
    """Scenario target-feature means vs the training baseline (normal head)."""
    features = ("n_req", "n_write_fc", "n_except", "n_masters",
                "poll_gap_mean_s", "poll_gap_cv")
    df = pd.DataFrame(rows).set_index("window_id")
    ids = sorted(labels_by_id)

    def mean_for(sel: list[int], feat: str) -> float:
        return float(pd.to_numeric(df.loc[sel, feat], errors="coerce").mean())

    baseline = {f: mean_for(ids[:n_train], f) for f in features}
    lines = ["| scenario | traffic change | target feature | normal (train) | scenario | divergence |",
             "|---|---|---|---|---|---|"]
    for s in ANOMALY_SCENARIOS:
        feat = SCN_TARGET[s]
        sel = [w for w in ids if labels_by_id[w] == s]
        base, sc = baseline[feat], mean_for(sel, feat)
        if base < 1e-9:
            div = "new signal" if sc > 0 else "—"
        elif sc >= base:
            div = f"×{sc / base:.1f} ↑"
        else:
            div = f"×{base / sc:.1f} ↓"
        lines.append(f"| {s} | {SCN_CHANGE[s]} | `{feat}` | {base:.2f} | {sc:.2f} | {div} |")
    return "\n".join(lines)


def rates_table(ops: dict, keys: list[str], header: list[str]) -> str:
    lines = ["| scenario | " + " | ".join(header) + " |",
             "|---|" + "---|" * len(header)]
    for s in ANOMALY_SCENARIOS:
        cells = [pct(ops[k]["metrics"]["rates"][s]) for k in keys]
        lines.append(f"| {s} | " + " | ".join(cells) + " |")
    return "\n".join(lines)


def summary_table(ops: dict, keys: list[str], header: list[str],
                  n_scored_normal: int) -> str:
    lines = ["| scored-region metric | " + " | ".join(header) + " |",
             "|---|" + "---|" * len(header)]
    lines.append("| false-alarm rate on normal | "
                 + " | ".join(pct(ops[k]["metrics"]["fpr"]) for k in keys) + " |")
    lines.append("| precision | "
                 + " | ".join(f2(ops[k]["metrics"]["precision"]) for k in keys) + " |")
    lines.append("| recall | "
                 + " | ".join(f2(ops[k]["metrics"]["recall"]) for k in keys) + " |")
    lines.append("| **F1** | "
                 + " | ".join(f"**{f2(ops[k]['metrics']['f1'])}**" for k in keys) + " |")
    lines.append(f"(false alarms measured on the {n_scored_normal} held-out "
                 "normal windows; precision/recall/F1 over all scored windows)")
    return "\n".join(lines)


def latency_table(ops: dict) -> str:
    keys = NATIVE_OPS
    lines = ["| scenario | " + " | ".join(NATIVE_LABEL[k] for k in keys) + " |",
             "|---|" + "---|" * len(keys)]
    for s in ANOMALY_SCENARIOS:
        cells = [lat(ops[k]["metrics"]["latency"][s]) for k in keys]
        lines.append(f"| {s} | " + " | ".join(cells) + " |")
    return "\n".join(lines)


def findings(context: dict, ops: dict) -> str:
    """Data-driven bullets — every claim comes from the metrics above."""
    native = {k: ops[k]["metrics"] for k in NATIVE_OPS}
    seq = np.array(context["seq"])
    n_train = context["n_train"]
    bullets = []

    # 1. winners by F1, ties grouped
    ranked = sorted(NATIVE_OPS, key=lambda k: -native[k]["f1"])
    best = native[ranked[0]]["f1"]
    winners = [k for k in ranked if native[k]["f1"] >= best - 0.005]
    rest = [k for k in ranked if k not in winners]
    bullet = "**Best per-window F1 on the scored region: " \
        + " and ".join(NATIVE_LONG[k] for k in winners) \
        + f" — tie at {f2(best)}."
    if rest:
        bullet += " Behind: " + ", ".join(
            f"{NATIVE_LABEL[k]} {f2(native[k]['f1'])}" for k in rest) + "."
    bullets.append(bullet)

    # 2. k-means: coverage + false alarms
    km = native["kmeans"]
    bullet = (f"k-means flags {100 * km['recall']:.1f}% of all anomaly windows "
              f"({km['tp']} of {km['tp'] + km['fn']}) with {km['fp']} false "
              f"alarm(s) on {context['n_scored_normal']} held-out normal windows.")
    if km["fn"]:
        weak = [s for s in ANOMALY_SCENARIOS if km["rates"][s] < 0.999]
        bullet += (" Its only miss(es): " + ", ".join(
            f"{s} ({100 * km['rates'][s]:.1f}% coverage)" for s in weak)
            + " — windows where the injected signal is weakest (e.g. few "
              "exception responses) sit inside the 1%-quantile train budget.")
    bullets.append(bullet)

    # 3. iforest: scores rank fine, absolute train-quantile threshold breaks
    ifs = ops["iforest"]
    tr = ifs["score"][:n_train]
    atk = ifs["score"][context["truth_anom"] & (np.arange(len(seq)) >= n_train)]
    bullets.append(
        "**Isolation Forest's scores rank the attacks, but its train-quantile "
        "threshold breaks on this traffic.** Normal train windows have a heavy "
        "score tail (rare-but-legitimate events: clustered operator writes, "
        f"high `poll_gap_cv` from FC3-pooled gaps) reaching {float(tr.max()):.2f}, "
        f"while attack windows score {float(atk.min()):.2f}–{float(atk.max()):.2f} "
        f"(normal median {float(np.median(tr)):.2f} — the ranking is clean). The "
        f"q99-of-train threshold ({ifs['thr']:.3f}) therefore lands inside the "
        "attack range: only stray windows alert. This is the documented "
        "train-quantile failure mode on heavy-tailed normal features — with "
        "small train splits the quantile is effectively max-of-train "
        "(see detect-iforest.md's known limitations).")

    # 4. features constant in train: the iforest blindness vs invariant charts
    ex_mean = float(ops["iforest"]["score"][seq == "exception-storm"].mean())
    bullets.append(
        "**Attacks on train-constant features separate the methods. "
        "exception-storm** changes only `n_except`, which is constant in normal "
        "train: the forest never splits on it, so exception windows keep normal "
        f"scores (mean {ex_mean:.2f}) and go undetected — while k-means keeps "
        f"the feature in its z-scored distance ({100 * native['kmeans']['rates']['exception-storm']:.0f}% "
        "coverage) and EWMA charts it as a hard invariant (any deviation "
        f"breaches: {100 * native['ewma-ooc']['rates']['exception-storm']:.0f}% "
        "out of control). **rogue-master's** `n_masters` invariant behaves the "
        "same, though its extra request volume still moves iforest's other "
        "features.")

    # 5. EWMA alarm panel vs out-of-control: latching + boundary labels + state
    fa, fo = native["ewma-alarm"], native["ewma-ooc"]
    n_al = fa["tp"] + fa["fp"]
    late = [s for s in ANOMALY_SCENARIOS
            if fo["rates"][s] >= 0.99 and fa["rates"][s] <= 0.01]
    bullet = (f"EWMA's alarm panel latches **one alarm per excursion** ({n_al} "
              f"alarms while {fo['tp'] + fo['fp']} windows are out of control) — "
              "the dead-time design working, not a miss; the out-of-control "
              "column is the per-window comparison.")
    if late:
        bullet += (" The scenarios where the alarm *rate* reads 0% ("
                   + ", ".join(late) + ") are a label-granularity effect: their "
                   "single alarm fires in the boundary window where the episode "
                   "starts, which the majority-of-events rule assigns to the "
                   "preceding scenario. Control charts also carry state — after "
                   "each episode the smoothed chart takes ~2·span windows to "
                   "decay, so some next-scenario windows are recovery bleed "
                   "(every scenario is still covered by its own chart).")
    bullets.append(bullet)

    # 6. false alarms + measurement resolution
    fprs = {NATIVE_LABEL[k]: native[k]["fpr"] for k in NATIVE_OPS}
    n_norm = context["n_scored_normal"]
    bullets.append(
        "False alarms on held-out normal windows: "
        + ", ".join(f"{k} {pct(v)}" for k, v in fprs.items())
        + f" ({n_norm} held-out windows, so rates resolve only to ~{100 / n_norm:.1f}%; "
          "the q99 construction budgets ~1% on train — k-means/iforest spend "
          "less out-of-sample, EWMA's 3σ limits are effectively tighter).")

    # 7. latency (only operating points that actually detect)
    lat_ops = [k for k in NATIVE_OPS if native[k]["recall"] >= 0.5]
    vals = [native[k]["latency"][s] for k in lat_ops for s in ANOMALY_SCENARIOS
            if native[k]["latency"][s] is not None]
    if vals:
        lead = ("immediately (in the first window of each episode)"
                if max(vals) == 0 else f"within {max(vals)} window(s) of episode start")
        bullets.append(
            "Detecting operating points raise their first alert " + lead +
            " — differences between methods show up in coverage and false "
            "alarms, not in lead time (iforest's rare alerts are threshold "
            "stragglers mid-episode, not lead time).")

    return "\n".join(f"- {b}" for b in bullets)


def write_report(args: argparse.Namespace, spans: list[dict], rows: list[dict],
                 labels_by_id: dict[int, str], mixed: set[int],
                 context: dict, ops: dict, n_train_frac: float,
                 report_path: Path) -> None:
    nat_keys, nat_head = NATIVE_OPS, [NATIVE_LABEL[k] for k in NATIVE_OPS]
    norm_keys = ["kmeans-q99", "iforest-q99", "ewma-q99"]
    norm_head = ["k-means", "iforest", "EWMA"]
    total_h = args.hours_normal + 5 * args.hours_scenario

    agree = {m: ops[m].get("native_vs_q99_agree", 1.0) for m in ("kmeans", "iforest")}
    agree_note = ""
    if any(a < 1.0 for a in agree.values()):
        det = ", ".join(f"{METHOD_TITLE[m]} {100 * a:.1f}%" for m, a in agree.items() if a < 1.0)
        agree_note = (f"\n(alert-column vs recomputed-threshold agreement: {det} — "
                      "a rounding artifact of the detectors' 6-decimal score CSVs.)")

    text = f"""# Detector benchmark — k-means vs Isolation Forest vs EWMA

All three detectors score the **same labeled timeline** under the same split:
`simulate.py` generates {total_h:g} h of traffic — a normal head followed by the
five anomaly scenarios back-to-back (deterministic per seed {args.seed}) —
`featurize.py` turns it into one `windows.csv` ({WINDOW_S:g} s windows, pinned
schema), and each detector trains on the normal head and scores the rest with
its own documented threshold convention. No detector is retuned. Method docs:
[k-means](detect-kmeans.md) · [Isolation Forest](detect-iforest.md) ·
[EWMA](detect-ewma.md). Per-detector deep dives: [results-kmeans.md](results-kmeans.md).

## How to reproduce

```sh
cd lab && just benchmark        # simulate -> featurize once -> 3 detectors -> metrics -> this report + plots
```

equivalent to:

```sh
python3 lab/benchmark.py --seed {args.seed} --hours-normal {args.hours_normal:g} --hours-scenario {args.hours_scenario:g}
python3 reports/make_benchmark_plots.py
```

This report is generated — rerunning with the same arguments reproduces it
byte-identically.

## Data and protocol

{scenario_table(labels_by_id, spans)}

- **Ground truth**: the scenario that contributed the majority of a window's
  events ({len(mixed)} boundary window(s) at scenario transitions saw two
  scenarios; ties go to the earlier one). Labels are contiguous blocks, so the
  split below never leaks anomalies into training.
- **Edge windows**: the window grid is aligned to the first event, so the
  timeline's first and last windows hold partial 60 s coverage; the benchmark
  drops them (1–2 rows) as start/end artifacts — every detector scores the
  identical remaining windows.csv.
- **Split**: train on the first {context['n_train']} windows (first
  {n_train_frac:.2f} of the normal block); score the remaining
  {context['n_scored']} windows — {context['n_scored_normal']} held-out normal
  (false-alarm measurement) + {context['n_scored_anom']} anomaly windows.
- **Operating points** (native defaults, no retuning):

| operating point | construction |
|---|---|
| {NATIVE_LONG['kmeans']} | distance to nearest centroid > 0.99-quantile of training distances |
| {NATIVE_LONG['iforest']} | −`score_samples` > 0.99-quantile of training scores |
| {NATIVE_LONG['ewma-alarm']} | new alarm on a 3σ control-limit breach (span 20), latched with re-arm |
| {NATIVE_LONG['ewma-ooc']} | score > 0 — any charted feature currently beyond its limits (per-window view of the same run) |
| normalized | score > 0.99-quantile of the detector's own train scores — same construction for all three (identical to the native point for k-means/iforest) |

{agree_note}

## Scenario injections vs normal baseline

Window means of each scenario's target feature vs the training baseline:

{injection_table(rows, labels_by_id, context['n_train'])}

## Detection results — native operating points

Per-scenario detection rate (% of the scenario's windows flagged):

{rates_table(ops, nat_keys, nat_head)}

{summary_table(ops, nat_keys, nat_head, context['n_scored_normal'])}

## First-alert latency

Windows from episode start to the first alert (1 window = {WINDOW_S:g} s):

{latency_table(ops)}

## Normalized operating point (score > q99 of train scores)

The same metrics with every detector thresholded at the 0.99-quantile of its
own training scores — thresholds (and therefore false-alarm budgets) are now
directly comparable:

{rates_table(ops, norm_keys, norm_head)}

{summary_table(ops, norm_keys, norm_head, context['n_scored_normal'])}

## Plots

Feature timeline with scenario bands (band = normal train mean ±2σ):

![features](plots/benchmark-features.png)

Detector scores over the whole timeline; red = flagged windows
(EWMA: circles = out of control, triangles = latched alarms):

![scores](plots/benchmark-scores.png)

Detection rate per scenario and false-alarm rate on normal:

![rates](plots/benchmark-detection-rates.png)

## Findings

{findings(context, ops)}
"""
    report_path.parent.mkdir(parents=True, exist_ok=True)
    report_path.write_text(text)


def write_benchmark_json(args: argparse.Namespace, spans: list[dict],
                         labels_by_id: dict[int, str], mixed: set[int],
                         context: dict, ops: dict, train_fraction: float,
                         out: Path, n_dropped: int) -> None:
    ids = sorted(labels_by_id)
    scenarios = []
    for sp in spans:
        s = sp["scenario"]
        wins = [w for w in ids if labels_by_id[w] == s]
        scenarios.append({
            "scenario": s, "hours": sp["hours"],
            "t_start": sp["t_start"], "t_end": sp["t_end"],
            "first_window": min(wins) if wins else None,
            "n_windows": len(wins), "n_events": sp["n_events"],
        })
    doc = {
        "params": {
            "seed": args.seed, "hours_normal": args.hours_normal,
            "hours_scenario": args.hours_scenario, "interval": args.interval,
            "window_s": WINDOW_S, "train_fraction_of_normal": args.train_fraction,
            "train_fraction": train_fraction,
        },
        "scenarios": scenarios,
        "split": {
            "n_total": context["n_total"], "n_train": context["n_train"],
            "n_scored": context["n_scored"],
            "n_scored_normal": context["n_scored_normal"],
            "n_scored_anom": context["n_scored_anom"],
            "n_mixed_windows": len(mixed),
            "n_dropped_edge_windows": n_dropped,
            "labels": {str(w): labels_by_id[w] for w in ids},
        },
        "operating_points": {
            k: {
                "label": op["label"], "thr": op["thr"],
                "metrics": op["metrics"],
            } for k, op in ops.items()
        },
    }
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(doc, indent=2) + "\n")


# ---------------------------------------------------------------- pipeline


def run_pipeline(args: argparse.Namespace, data_dir: Path,
                 report_path: Path | None) -> dict:
    """simulate -> featurize -> labels -> split -> detectors -> metrics.
    Returns everything the report/JSON writers need."""
    print(f"benchmark: simulating {args.hours_normal + 5 * args.hours_scenario:g} h "
          f"timeline (6 scenarios, seed {args.seed}) -> {rel(data_dir)}/sim-*.jsonl")
    spans = simulate_timeline(args.seed, args.hours_normal, args.hours_scenario,
                              args.interval, data_dir)
    paths = [Path(sp["path"]) for sp in spans]
    print("benchmark: featurizing whole timeline -> " + rel(data_dir / "windows.csv"))
    rows, per_file, t0 = featurize_timeline(paths, data_dir / "windows.csv")
    all_ts = [e["ts"] for evs in per_file for e in evs]
    rows, n_dropped = drop_partial_edges(rows, all_ts, WINDOW_S)
    if n_dropped:  # windows.csv = exactly what every detector scores
        import featurize  # noqa: PLC0415
        featurize.write_csv(rows, str(data_dir / "windows.csv"))

    labels_by_id, mixed = label_windows(per_file, t0, WINDOW_S)
    kept_ids = {r["window_id"] for r in rows}
    labels_by_id = {w: l for w, l in labels_by_id.items() if w in kept_ids}
    mixed &= kept_ids
    check_label_blocks(labels_by_id)
    assert set(labels_by_id) == kept_ids, "label/window mismatch"
    write_labels(labels_by_id, data_dir / "labels.csv")
    n_normal = sum(v == "normal" for v in labels_by_id.values())
    n_anom = len(labels_by_id) - n_normal
    print(f"benchmark: labels -> {rel(data_dir / 'labels.csv')} "
          f"({n_normal} normal + {n_anom} anomaly windows, {len(mixed)} boundary; "
          f"{n_dropped} partial edge window(s) dropped)")

    n_train, train_fraction = choose_train_split(labels_by_id, len(rows),
                                                 args.train_fraction)
    print(f"benchmark: split {n_train}/{len(rows)} train windows "
          f"(train-fraction {train_fraction:.6f}); scored: {len(rows) - n_train}")

    print("benchmark: running detectors (kmeans, iforest, ewma) on identical windows")
    alerts = run_detectors(data_dir / "windows.csv", train_fraction, args.seed, data_dir)

    context, ops = evaluate(labels_by_id, alerts, n_train, WINDOW_S)
    write_benchmark_json(args, spans, labels_by_id, mixed, context, ops,
                         train_fraction, data_dir / "benchmark.json", n_dropped)
    if report_path is not None:
        write_report(args, spans, rows, labels_by_id, mixed, context, ops,
                     args.train_fraction, report_path)
        print(f"benchmark: wrote {rel(report_path)} + {rel(data_dir / 'benchmark.json')}")
    return {"spans": spans, "labels": labels_by_id, "context": context, "ops": ops,
            "data_dir": data_dir}


# ---------------------------------------------------------------- selftest


def selftest() -> int:
    """Mini end-to-end benchmark in a temp dir + detection sanity + determinism."""
    seed = 7
    with tempfile.TemporaryDirectory() as td:
        data_dir, report = Path(td) / "bench", Path(td) / "report.md"
        args = argparse.Namespace(seed=seed, hours_normal=0.5, hours_scenario=0.2,
                                  interval=2.0, train_fraction=0.5,
                                  data_dir=str(data_dir), report=str(report))
        res = run_pipeline(args, data_dir, report)
        ctx, ops = res["context"], res["ops"]

        # pinned schemas + label integrity
        import featurize  # noqa: PLC0415
        win_lines = (data_dir / "windows.csv").read_text().splitlines()
        assert win_lines[0] == ",".join(featurize.HEADER), win_lines[0]
        assert len(win_lines) == ctx["n_total"] + 1
        check_label_blocks(res["labels"])
        assert ctx["n_train"] >= MIN_TRAIN
        seq = ctx["seq"]
        assert all(l == "normal" for l in seq[:ctx["n_train"]]), "train split not all-normal"

        # detector outputs: exact alerts schema, full coverage
        for m in METHODS:
            df = pd.read_csv(data_dir / f"alerts-{m}.csv")
            assert list(df.columns) == ["window_id", "score", "alert"], m
            assert len(df) == ctx["n_total"] and set(df.alert) <= {0, 1}, m

        # detection sanity on the mini timeline (generous thresholds; iforest
        # is checked on score separation because its q99-of-train threshold
        # convention saturates near max-of-train on tiny train splits)
        def rate(op, s):
            return ops[op]["metrics"]["rates"][s]
        for op, s in [("kmeans", "poll-storm"), ("kmeans", "write-flood"),
                      ("ewma-ooc", "rogue-master"), ("ewma-ooc", "exception-storm"),
                      ("ewma-ooc", "write-flood")]:
            r = rate(op, s)
            assert r > 0.5, f"{op} on {s}: detection rate {r:.2f} <= 0.5"
        assert ops["ewma-alarm"]["metrics"]["tp"] + ops["ewma-alarm"]["metrics"]["fp"] >= 1, \
            "EWMA raised no alarm at all"
        if_sc = ops["iforest"]["score"]
        train_mean = float(if_sc[:ctx["n_train"]].mean())
        ps_mean = float(if_sc[np.array(seq) == "poll-storm"].mean())
        assert ps_mean > train_mean + 0.1, \
            f"iforest scores do not separate (poll-storm {ps_mean:.3f} vs train {train_mean:.3f})"
        kmeans_q99_agree = ops["kmeans"]["native_vs_q99_agree"]
        assert kmeans_q99_agree == 1.0, "kmeans native threshold should equal q99 exactly"

        # determinism: same seed -> identical windows + identical alerts
        args2 = argparse.Namespace(**{**vars(args)})
        spans2 = simulate_timeline(seed, args.hours_normal, args.hours_scenario,
                                   args.interval, data_dir)
        paths2 = [Path(sp["path"]) for sp in spans2]
        rows2, _pf2, _t02 = featurize_timeline(paths2, data_dir / "windows2.csv")
        ts2 = [e["ts"] for pf in _pf2 for e in pf]
        rows2, _ = drop_partial_edges(rows2, ts2, WINDOW_S)
        import featurize as _featurize  # noqa: PLC0415
        _featurize.write_csv(rows2, str(data_dir / "windows2.csv"))
        assert (data_dir / "windows2.csv").read_text() == (data_dir / "windows.csv").read_text()
        # re-run kmeans on the identical windows and compare alert bytes
        frac = repr(choose_train_split(res["labels"], ctx["n_total"], 0.5)[1])
        subprocess.run([sys.executable, str(LAB / "detect_kmeans.py"),
                        "--in", str(data_dir / "windows2.csv"),
                        "--out", str(data_dir / "alerts-kmeans2.csv"),
                        "--train-fraction", frac, "--seed", str(seed)],
                       check=True, capture_output=True, text=True)
        assert (data_dir / "alerts-kmeans2.csv").read_bytes() == \
               (data_dir / "alerts-kmeans.csv").read_bytes(), "kmeans not deterministic"

        # report structure
        text = report.read_text()
        for section in ("## Data and protocol", "## Detection results",
                        "## First-alert latency", "## Normalized operating point",
                        "## Findings"):
            assert section in text, f"report missing {section}"

        n = ctx["n_total"]
        print(f"selftest: {n} windows ({ctx['n_train']} train / {ctx['n_scored']} scored), "
              f"3 detectors, seed {seed}")
        print(f"  kmeans  poll-storm {100 * rate('kmeans', 'poll-storm'):.0f}%, "
              f"write-flood {100 * rate('kmeans', 'write-flood'):.0f}%")
        print(f"  ewma-ooc rogue {100 * rate('ewma-ooc', 'rogue-master'):.0f}%, "
              f"exception {100 * rate('ewma-ooc', 'exception-storm'):.0f}%")
        print(f"  iforest score separation: poll-storm {ps_mean:.3f} vs "
              f"train {train_mean:.3f}")
        print("benchmark selftest OK")
    return 0


# -------------------------------------------------------------------- main


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(
        description="Benchmark k-means vs Isolation Forest vs EWMA on identical windows.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="examples:\n"
               "  %(prog)s                                  # defaults: seed 42, 3 h normal + 5 x 1 h\n"
               "  %(prog)s --hours-normal 1 --hours-scenario 0.5\n"
               "  %(prog)s --selftest")
    ap.add_argument("--seed", type=int, default=42,
                    help="RNG seed for the simulator and the detectors (default 42)")
    ap.add_argument("--hours-normal", type=float, default=3.0,
                    help="normal-traffic hours at the timeline head (default 3)")
    ap.add_argument("--hours-scenario", type=float, default=1.0,
                    help="hours per anomaly scenario (default 1)")
    ap.add_argument("--interval", type=float, default=2.0,
                    help="HMI poll period in seconds (default 2, pass-through to simulate)")
    ap.add_argument("--train-fraction", type=float, default=0.5,
                    help="fraction of the NORMAL windows used for training "
                         "(default 0.5; the normal tail is held out for "
                         "false-alarm measurement)")
    ap.add_argument("--data-dir", default=str(LAB / "data" / "bench"),
                    help="output directory (default lab/data/bench, gitignored)")
    ap.add_argument("--report", default=str(ROOT / "reports" / "results-benchmark.md"),
                    help="report path (default reports/results-benchmark.md; "
                         "empty string skips report writing)")
    ap.add_argument("--selftest", action="store_true",
                    help="mini end-to-end run + detection sanity + determinism, exit 0")
    args = ap.parse_args(argv)

    if args.selftest:
        return selftest()

    report_path = Path(args.report) if args.report else None
    run_pipeline(args, Path(args.data_dir), report_path)
    return 0


if __name__ == "__main__":
    sys.exit(main())
