#!/usr/bin/env python3
"""Detector benchmark: one-class k-means vs Isolation Forest vs EWMA.

Simulates one continuous ~24 h fleet timeline (12 h normal train, 4 h clean
held-out normal, and 6 realistic OT anomaly episodes separated by 60 min
normal recovery intervals — no poller phase resets across boundaries),
featurizes once into 60 s windows, and runs all three detector CLIs on the
identical split. Writes machine-readable metrics (ROC-AUC, PR-AUC, F1,
clean/all FPR, per-scenario recall & detection latency) to
lab/data/bench/benchmark.json; rendered into the single report
reports/benchmark.md (+ 2 figures) by lab/report.py.

    python3 benchmark.py --seed 42
    python3 benchmark.py --selftest
"""
from __future__ import annotations

import argparse
import json
import random
import subprocess
import sys
import tempfile
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.metrics import average_precision_score, roc_auc_score

LAB = Path(__file__).resolve().parent
ROOT = LAB.parent

WINDOW_S = 60.0
MIN_TRAIN = 10
ALERT_HEADER = "window_id,score,alert"
METHODS = ("kmeans", "iforest", "ewma")
METHOD_TITLE = {"kmeans": "k-means", "iforest": "Isolation Forest", "ewma": "EWMA"}

# Default realistic incident schedule: (scenario, duration_minutes)
DEFAULT_EPISODES: list[tuple[str, int]] = [
    ("poll-storm", 15),
    ("write-flood", 15),
    ("off-schedule", 20),
    ("rogue-master", 20),
    ("exception-storm", 5),
    ("timing-drift", 60),
]
ANOMALY_SCENARIOS = [s for s, _m in DEFAULT_EPISODES]

NATIVE_OPS = ["kmeans", "iforest", "ewma-ooc", "ewma-alarm"]
NATIVE_LONG = {
    "kmeans": "k-means (dist > q99 train)",
    "iforest": "Isolation Forest (score > q99 train)",
    "ewma-ooc": "EWMA out-of-control (score > 0)",
    "ewma-alarm": "EWMA latched alarms (3σ panel)",
}


# ------------------------------------------------------------- 1. simulate


def build_segments(hours_train: float, hours_normal_eval: float,
                   recovery_min: int,
                   episodes: list[tuple[str, int]] = DEFAULT_EPISODES) -> list[tuple[str, float]]:
    """Chronological timeline: train normal -> clean eval normal -> episodes
    separated by normal recovery gaps."""
    segs: list[tuple[str, float]] = [
        ("normal", hours_train),
        ("normal", hours_normal_eval),
    ]
    for scn, mins in episodes:
        segs.append((scn, mins / 60.0))
        if recovery_min > 0:
            segs.append(("normal", recovery_min / 60.0))
    return segs


def simulate_and_featurize(seed: int, segments: list[tuple[str, float]],
                           out_dir: Path) -> tuple[list[dict], list[dict]]:
    """Run one continuous fleet timeline and featurize into exact 60 s windows."""
    import featurize  # noqa: PLC0415
    import simulate  # noqa: PLC0415

    out_dir.mkdir(parents=True, exist_ok=True)
    events, spans = simulate.generate_timeline(
        random.Random(seed), segments, simulate.DEFAULT_START_TS)
    simulate.write_events(events, str(out_dir / "timeline.jsonl"))

    flagged = [featurize.flag_pairs(e) for e in events]
    rows = featurize.build_windows(flagged, WINDOW_S)
    # Keep only full 60 s windows inside [t_start, t_end] of the simulated span
    t_begin, t_finish = spans[0]["t_start"], spans[-1]["t_end"]
    rows = [r for r in rows
            if r["t_start"] >= t_begin - 1e-9 and r["t_end"] <= t_finish + 1e-9]
    featurize.write_csv(rows, str(out_dir / "windows.csv"))
    return rows, spans


# --------------------------------------------------------------- 2. labels


def label_windows(rows: list[dict], spans: list[dict]) -> tuple[dict[int, str], dict[int, str]]:
    """Assign each window the scenario & phase active at its midpoint.

    phase is one of: 'train' (span 0), 'clean_normal' (span 1), 'recovery'
    (normal spans after episodes start), or 'anomaly'.
    """
    labels: dict[int, str] = {}
    phases: dict[int, str] = {}
    for r in rows:
        mid = 0.5 * (r["t_start"] + r["t_end"])
        lbl, phase = "normal", "recovery"
        for idx, sp in enumerate(spans):
            if sp["t_start"] <= mid < sp["t_end"]:
                lbl = sp["scenario"]
                if lbl != "normal":
                    phase = "anomaly"
                elif idx == 0:
                    phase = "train"
                elif idx == 1:
                    phase = "clean_normal"
                else:
                    phase = "recovery"
                break
        labels[r["window_id"]] = lbl
        phases[r["window_id"]] = phase
    return labels, phases


def write_labels(labels: dict[int, str], phases: dict[int, str], out: Path) -> None:
    lines = ["window_id,label,phase"]
    for wid in sorted(labels):
        lines.append(f"{wid},{labels[wid]},{phases[wid]}")
    out.write_text("\n".join(lines) + "\n")


# ----------------------------------------------------------- 3. train split


def choose_train_split(phases: dict[int, str], n_total: int) -> tuple[int, float]:
    """Find exact train_fraction so both detector rounding rules (round vs int)
    select the identical training prefix of 'train' windows."""
    ids = sorted(phases)
    n_train_target = sum(1 for w in ids if phases[w] == "train")
    assert all(phases[w] == "train" for w in ids[:n_train_target]), \
        "train windows must form a chronological prefix"
    for nt in range(n_train_target, n_train_target - 5, -1):
        if nt < MIN_TRAIN:
            break
        f = nt / n_total
        if int(f * n_total) == nt and round(f * n_total) == nt:
            return nt, f
    sys.exit(f"benchmark: could not find exact train fraction near {n_train_target}/{n_total}")


# ------------------------------------------------------------ 4. detectors


def run_detectors(windows_csv: Path, train_fraction: float, seed: int,
                  data_dir: Path) -> dict[str, pd.DataFrame]:
    """Run all three detector CLIs verbatim on the identical windows.csv."""
    frac = repr(train_fraction)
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
        if proc.returncode != 0:
            sys.stdout.write(proc.stdout)
            sys.stderr.write(proc.stderr)
            sys.exit(f"benchmark: {method} detector failed (exit {proc.returncode})")
        out = data_dir / f"alerts-{method}.csv"
        with open(out) as fh:
            header = fh.readline().strip()
        assert header == ALERT_HEADER, f"{method}: bad alerts header {header!r}"
        alerts[method] = pd.read_csv(out)
    return alerts


# ------------------------------------------------------------- 5. metrics


def _safe_auc(y_true: np.ndarray, y_score: np.ndarray) -> float | None:
    if len(np.unique(y_true)) < 2:
        return None
    return float(roc_auc_score(y_true, y_score))


def _safe_ap(y_true: np.ndarray, y_score: np.ndarray) -> float | None:
    if len(np.unique(y_true)) < 2:
        return None
    return float(average_precision_score(y_true, y_score))


def op_metrics(alert: np.ndarray, score: np.ndarray, seq: list[str],
               phase_seq: list[str], n_train: int,
               scenarios: list[str]) -> dict:
    """Compute per-scenario recall/latency/AUC, clean vs all normal FPR,
    overall precision/recall/F1, and ROC-AUC / PR-AUC on the scored tail."""
    n = len(seq)
    scored = np.arange(n) >= n_train
    truth = np.array([l != "normal" for l in seq])
    clean_norm = scored & np.array([p == "clean_normal" for p in phase_seq])
    recov_norm = scored & np.array([p == "recovery" for p in phase_seq])
    all_norm = scored & ~truth

    a_sc, t_sc, s_sc = alert[scored], truth[scored], score[scored]
    tp = int((a_sc & t_sc).sum())
    fp = int((a_sc & ~t_sc).sum())
    fn = int((~a_sc & t_sc).sum())
    prec = tp / (tp + fp) if tp + fp else 0.0
    rec = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * prec * rec / (prec + rec) if prec + rec else 0.0

    rates, latency, scn_auc, caught = {}, {}, {}, {}
    for s in scenarios:
        idxs = [i for i, l in enumerate(seq) if l == s and i >= n_train]
        if not idxs:
            rates[s] = None
            latency[s] = None
            scn_auc[s] = None
            caught[s] = False
            continue
        hits = [i - idxs[0] for i in idxs if alert[i]]
        rates[s] = float(alert[idxs].mean())
        latency[s] = int(min(hits)) if hits else None
        caught[s] = bool(hits)
        # Per-scenario AUC vs clean held-out normal (unconfounded by recovery)
        sub_mask = np.array([l == s for l in seq]) | clean_norm
        scn_auc[s] = _safe_auc((np.array(seq)[sub_mask] == s).astype(int), score[sub_mask])

    return {
        "roc_auc": _safe_auc(t_sc.astype(int), s_sc),
        "pr_auc": _safe_ap(t_sc.astype(int), s_sc),
        "roc_auc_clean": _safe_auc(
            truth[clean_norm | (scored & truth)].astype(int),
            score[clean_norm | (scored & truth)],
        ),
        "fpr_clean": float(alert[clean_norm].mean()) if clean_norm.any() else 0.0,
        "fp_clean": int(alert[clean_norm].sum()),
        "n_clean_normal": int(clean_norm.sum()),
        "fpr_recovery": float(alert[recov_norm].mean()) if recov_norm.any() else 0.0,
        "fp_recovery": int(alert[recov_norm].sum()),
        "n_recovery_normal": int(recov_norm.sum()),
        "fpr": float(alert[all_norm].mean()) if all_norm.any() else 0.0,
        "tp": tp, "fp": fp, "fn": fn,
        "precision": prec, "recall": rec, "f1": f1,
        "episodes_caught": sum(1 for v in caught.values() if v),
        "episodes_total": len(scenarios),
        "rates": rates,
        "latency": latency,
        "scenario_auc": scn_auc,
    }


def evaluate(labels: dict[int, str], phases: dict[int, str],
             alerts: dict[str, pd.DataFrame], n_train: int,
             scenarios: list[str]) -> tuple[dict, dict[str, dict]]:
    ids = sorted(labels)
    seq = [labels[w] for w in ids]
    phase_seq = [phases[w] for w in ids]
    for method, df in alerts.items():
        assert list(df["window_id"]) == ids, f"{method}: alert window_id mismatch"

    ops: dict[str, dict] = {}
    for method in METHODS:
        df = alerts[method]
        score = df["score"].to_numpy(float)
        native = df["alert"].to_numpy(int) == 1
        q99 = float(np.quantile(score[:n_train], 0.99))
        if method == "ewma":
            ops["ewma-ooc"] = {"label": NATIVE_LONG["ewma-ooc"], "alert": score > 0.0,
                               "thr": 0.0, "score": score}
            ops["ewma-alarm"] = {"label": NATIVE_LONG["ewma-alarm"], "alert": native,
                                 "thr": None, "score": score}
        else:
            ops[method] = {"label": NATIVE_LONG[method], "alert": native,
                           "thr": q99, "score": score}

    for op in ops.values():
        op["metrics"] = op_metrics(op["alert"], op["score"], seq, phase_seq,
                                   n_train, scenarios)

    n_total = len(ids)
    n_clean = sum(1 for p in phase_seq[n_train:] if p == "clean_normal")
    n_recov = sum(1 for p in phase_seq[n_train:] if p == "recovery")
    n_anom = sum(1 for p in phase_seq[n_train:] if p == "anomaly")
    context = {
        "n_total": n_total, "n_train": n_train, "n_scored": n_total - n_train,
        "n_clean_normal": n_clean, "n_recovery_normal": n_recov,
        "n_scored_normal": n_clean + n_recov, "n_scored_anom": n_anom,
        "seq": seq, "phase_seq": phase_seq,
    }
    return context, ops


# --------------------------------------------------------------- persistence


def rel(path: Path) -> str:
    try:
        return str(path.relative_to(ROOT))
    except ValueError:
        return str(path)


def write_benchmark_json(args: argparse.Namespace, spans: list[dict],
                         labels: dict[int, str], context: dict,
                         ops: dict[str, dict], train_fraction: float,
                         out: Path) -> None:
    ids = sorted(labels)
    episodes_doc = []
    for sp in spans:
        scn = sp["scenario"]
        if scn == "normal":
            continue
        wins = [w for w in ids if labels[w] == scn]
        episodes_doc.append({
            "scenario": scn,
            "duration_min": int(round(sp["hours"] * 60)),
            "t_start": sp["t_start"],
            "t_end": sp["t_end"],
            "first_window": min(wins) if wins else None,
            "n_windows": len(wins),
        })
    doc = {
        "params": {
            "seed": args.seed,
            "hours_train": args.hours_train,
            "hours_normal_eval": args.hours_normal_eval,
            "recovery_min": args.recovery_min,
            "window_s": WINDOW_S,
            "train_fraction": train_fraction,
        },
        "episodes": episodes_doc,
        "split": {
            "n_total": context["n_total"],
            "n_train": context["n_train"],
            "n_scored": context["n_scored"],
            "n_clean_normal": context["n_clean_normal"],
            "n_recovery_normal": context["n_recovery_normal"],
            "n_scored_normal": context["n_scored_normal"],
            "n_scored_anom": context["n_scored_anom"],
        },
        "operating_points": {
            k: {"label": op["label"], "thr": op["thr"], "metrics": op["metrics"]}
            for k, op in ops.items()
        },
    }
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(doc, indent=2) + "\n")


# ---------------------------------------------------------------- pipeline


def run_pipeline(args: argparse.Namespace, data_dir: Path,
                 episodes: list[tuple[str, int]] = DEFAULT_EPISODES) -> dict:
    segments = build_segments(args.hours_train, args.hours_normal_eval,
                              args.recovery_min, episodes)
    total_h = sum(h for _s, h in segments)
    print(f"benchmark: simulating {total_h:.2f} h continuous fleet timeline "
          f"(seed {args.seed}) -> {rel(data_dir)}/windows.csv")
    rows, spans = simulate_and_featurize(args.seed, segments, data_dir)
    labels, phases = label_windows(rows, spans)
    write_labels(labels, phases, data_dir / "labels.csv")

    n_train, train_fraction = choose_train_split(phases, len(rows))
    print(f"benchmark: {len(rows)} windows ({n_train} train / "
          f"{len(rows) - n_train} scored); running k-means, iforest, ewma")
    alerts = run_detectors(data_dir / "windows.csv", train_fraction, args.seed, data_dir)

    scenarios = [s for s, _m in episodes]
    context, ops = evaluate(labels, phases, alerts, n_train, scenarios)
    write_benchmark_json(args, spans, labels, context, ops, train_fraction,
                         data_dir / "benchmark.json")

    for k in ("kmeans", "iforest", "ewma-ooc", "ewma-alarm"):
        m = ops[k]["metrics"]
        print(f"  {k:10s}: AUC={m['roc_auc']:.3f} PR-AUC={m['pr_auc']:.3f} "
              f"F1={m['f1']:.3f} clean-FPR={100 * m['fpr_clean']:4.1f}% "
              f"episodes={m['episodes_caught']}/{m['episodes_total']}")
    print(f"benchmark: wrote {rel(data_dir / 'benchmark.json')}")
    return {"spans": spans, "labels": labels, "phases": phases,
            "context": context, "ops": ops, "data_dir": data_dir}


# ---------------------------------------------------------------- selftest


def selftest() -> int:
    """Mini end-to-end benchmark in a temp dir + sanity + determinism checks."""
    seed = 7
    mini_episodes = [
        ("poll-storm", 8),
        ("write-flood", 8),
        ("off-schedule", 8),
        ("rogue-master", 8),
        ("exception-storm", 4),
        ("timing-drift", 24),
    ]
    with tempfile.TemporaryDirectory() as td:
        data_dir = Path(td) / "bench"
        args = argparse.Namespace(
            seed=seed, hours_train=3.0, hours_normal_eval=1.0,
            recovery_min=20, data_dir=str(data_dir),
        )
        res = run_pipeline(args, data_dir, episodes=mini_episodes)
        ctx, ops = res["context"], res["ops"]

        import featurize  # noqa: PLC0415
        win_lines = (data_dir / "windows.csv").read_text().splitlines()
        assert win_lines[0] == ",".join(featurize.HEADER)
        assert len(win_lines) == ctx["n_total"] + 1
        assert ctx["n_train"] >= MIN_TRAIN
        assert all(l == "normal" for l in ctx["seq"][:ctx["n_train"]])

        for m in METHODS:
            df = pd.read_csv(data_dir / f"alerts-{m}.csv")
            assert list(df.columns) == ["window_id", "score", "alert"]
            assert len(df) == ctx["n_total"] and set(df.alert) <= {0, 1}

        # sanity: every detector ranks anomalies well above chance and catches episodes
        assert ops["kmeans"]["metrics"]["roc_auc"] > 0.85
        assert ops["iforest"]["metrics"]["roc_auc"] > 0.80
        assert ops["ewma-ooc"]["metrics"]["roc_auc"] > 0.70
        assert ops["kmeans"]["metrics"]["episodes_caught"] >= 4
        assert ops["ewma-alarm"]["metrics"]["episodes_caught"] >= 3

        # determinism: re-running simulation with same seed produces identical windows
        segs = build_segments(args.hours_train, args.hours_normal_eval,
                              args.recovery_min, mini_episodes)
        d2 = Path(td) / "bench2"
        simulate_and_featurize(seed, segs, d2)
        assert (d2 / "windows.csv").read_text() == (data_dir / "windows.csv").read_text()

        doc = json.loads((data_dir / "benchmark.json").read_text())
        assert len(doc["episodes"]) == len(mini_episodes)
        assert all(k in doc["operating_points"] for k in NATIVE_OPS)
        print("benchmark selftest OK")
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(
        description="Benchmark k-means vs Isolation Forest vs EWMA on identical windows.")
    ap.add_argument("--seed", type=int, default=42, help="RNG seed (default 42)")
    ap.add_argument("--hours-train", type=float, default=12.0,
                    help="normal training hours at timeline head (default 12)")
    ap.add_argument("--hours-normal-eval", type=float, default=4.0,
                    help="clean held-out normal hours before first incident (default 4)")
    ap.add_argument("--recovery-min", type=int, default=60,
                    help="normal recovery minutes between episodes (default 60)")
    ap.add_argument("--data-dir", default=str(LAB / "data" / "bench"),
                    help="output directory (default lab/data/bench, gitignored)")
    ap.add_argument("--selftest", action="store_true",
                    help="mini end-to-end run + sanity + determinism, exit 0")
    args = ap.parse_args(argv)

    if args.selftest:
        return selftest()
    run_pipeline(args, Path(args.data_dir))
    return 0


if __name__ == "__main__":
    sys.exit(main())
