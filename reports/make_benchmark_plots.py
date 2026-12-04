#!/usr/bin/env python3
"""Regenerate the detector-benchmark plots in reports/plots/benchmark-*.png.

Inputs (lab/data/bench/, gitignored — regenerate with `cd lab && just benchmark`):
    lab/data/bench/windows.csv               featurized benchmark timeline
    lab/data/bench/labels.csv                per-window ground-truth scenario
    lab/data/bench/alerts-{method}.csv       detector outputs (score,alert)
    lab/data/bench/benchmark.json            split, thresholds, metrics, spans

Outputs: reports/plots/benchmark-*.png (~150 dpi, committed).
"""

import json
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
from matplotlib.patches import Patch

ROOT = Path(__file__).resolve().parent.parent
BENCH = ROOT / "lab" / "data" / "bench"
OUT = ROOT / "reports" / "plots"
COLORS = plt.get_cmap("tab10").colors

FEATURES = ["n_req", "n_write_fc", "n_except", "n_masters",
            "poll_gap_mean_s", "poll_gap_cv"]
OP_STYLE = {  # native operating points: color everywhere, marker on score rows
    "kmeans": {"label": "k-means", "color": COLORS[0]},
    "iforest": {"label": "Isolation Forest", "color": COLORS[2]},
    "ewma-alarm": {"label": "EWMA alarms", "color": COLORS[1]},
    "ewma-ooc": {"label": "EWMA out-of-ctrl", "color": COLORS[4]},
}


def load():
    windows = pd.read_csv(BENCH / "windows.csv")
    labels = pd.read_csv(BENCH / "labels.csv").set_index("window_id")["label"]
    alerts = {m: pd.read_csv(BENCH / f"alerts-{m}.csv").set_index("window_id")
              for m in ("kmeans", "iforest", "ewma")}
    doc = json.loads((BENCH / "benchmark.json").read_text())
    return windows, labels, alerts, doc


def scenario_spans(doc):
    """[(scenario, x0, x1)] from the benchmark doc, in timeline order."""
    return [(s["scenario"], s["first_window"] - 0.5,
             s["first_window"] + s["n_windows"] - 0.5)
            for s in doc["scenarios"] if s["n_windows"]]


def draw_bands(ax, spans, alpha=0.15):
    for i, (s, x0, x1) in enumerate(spans):
        color = "0.55" if s == "normal" else COLORS[i]  # normal is spans[0]
        ax.axvspan(x0, x1, color=color, alpha=alpha, lw=0)


def legend_handles(spans):
    handles = [Patch(facecolor=("0.55" if s == "normal" else COLORS[i]),
                     alpha=0.35, label=s) for i, (s, _x0, _x1) in enumerate(spans)]
    return handles


def plot_features(windows, doc):
    """Per-feature timeline: scenario bands + normal train mean ±2σ band."""
    n_train = doc["split"]["n_train"]
    train = windows.iloc[:n_train]
    spans = scenario_spans(doc)
    fig, axes = plt.subplots(2, 3, figsize=(13, 6.5), sharex=True)
    for ax, feat in zip(axes.flat, FEATURES):
        y = pd.to_numeric(windows[feat], errors="coerce")
        mu, sd = pd.to_numeric(train[feat], errors="coerce").mean(), \
            pd.to_numeric(train[feat], errors="coerce").std()
        ax.plot(windows.index, y, lw=0.9, color="0.25")
        ax.fill_between(windows.index, mu - 2 * sd, mu + 2 * sd,
                        alpha=0.30, color="0.75", label="normal train ±2σ")
        draw_bands(ax, spans)
        ax.set_title(feat, fontsize=10)
    for ax in axes[1]:
        ax.set_xlabel("window")
    axes[0, 0].legend(fontsize=7, loc="upper right")
    axes[0, 0].axvline(n_train - 0.5, ls="--", lw=1.0, color="k")
    axes[0, 0].text(n_train - 0.5, axes[0, 0].get_ylim()[1], " train | scored ",
                    fontsize=7, va="bottom", ha="center",
                    transform=axes[0, 0].get_xaxis_transform())
    fig.legend(handles=legend_handles(spans), fontsize=8, ncol=6,
               loc="lower center", frameon=False)
    fig.suptitle("benchmark timeline — 60 s window features with scenario bands "
                 "(seed 42: 3 h normal + 5 × 1 h anomaly scenarios)")
    fig.subplots_adjust(left=0.06, right=0.99, top=0.92, bottom=0.11, hspace=0.22)
    fig.savefig(OUT / "benchmark-features.png", dpi=150)
    plt.close(fig)


def plot_scores(alerts, doc):
    """Detector scores over the whole timeline, one row per detector."""
    n_train = doc["split"]["n_train"]
    spans = scenario_spans(doc)
    ops = doc["operating_points"]
    fig, axes = plt.subplots(3, 1, figsize=(13, 7.5), sharex=True)
    rows = [
        ("kmeans", "k-means score (distance to nearest centroid)",
         alerts["kmeans"].score, alerts["kmeans"].alert == 1, None, False),
        ("iforest", "Isolation Forest score (−score_samples)",
         alerts["iforest"].score, alerts["iforest"].alert == 1, None, False),
        ("ewma", "EWMA breach score (max |z| − 3σ over charted features; symlog)",
         alerts["ewma"].score, alerts["ewma"].score > 0, alerts["ewma"].alert == 1,
         True),
    ]
    for ax, (key, title, score, flagged, alarms, symlog) in zip(axes, rows):
        ax.plot(score.index, score, lw=0.9, color="0.25", label="score")
        ax.scatter(score.index[flagged], score[flagged], s=14, facecolors="none",
                   edgecolors="r", label="flagged")
        if alarms is not None:
            ax.scatter(score.index[alarms], score[alarms], s=42, marker="^",
                       color=OP_STYLE["ewma-alarm"]["color"],
                       edgecolors="k", lw=0.5, label="latched alarm")
        thr = ops["ewma-ooc"]["thr"] if key == "ewma" else ops[key]["thr"]
        if thr is not None:
            ax.axhline(thr, ls="--", lw=0.9, color="0.35",
                       label=f"threshold ({thr:.3g})")
        if symlog:
            ax.set_yscale("symlog", linthresh=0.1)
            ax.set_ylim(bottom=0)  # scores are max(breach, 0) — no negative region
        draw_bands(ax, spans)
        ax.axvline(n_train - 0.5, ls="--", lw=1.0, color="k")
        ax.set_title(title, fontsize=10, loc="left")
        ax.legend(fontsize=7, loc="upper left")
    axes[0].text(n_train - 0.5, 0.97, " train | scored ", fontsize=8,
                 va="top", ha="center", transform=axes[0].get_xaxis_transform())
    axes[-1].set_xlabel("window")
    fig.legend(handles=legend_handles(spans), fontsize=8, ncol=6,
               loc="lower center", frameon=False)
    fig.suptitle("detector scores over the benchmark timeline (red = flagged; "
                 "grey bands = ground-truth scenarios)")
    fig.subplots_adjust(left=0.06, right=0.99, top=0.93, bottom=0.11, hspace=0.3)
    fig.savefig(OUT / "benchmark-scores.png", dpi=150)
    plt.close(fig)


def plot_rates(doc):
    """Detection rate per scenario + false-alarm rate, 4 native operating points."""
    ops = doc["operating_points"]
    scenarios = [s["scenario"] for s in doc["scenarios"] if s["scenario"] != "normal"]
    groups = scenarios + ["normal\n(false alarms)"]
    keys = list(OP_STYLE)
    width, n = 0.8 / len(keys), len(groups)
    fig, ax = plt.subplots(figsize=(11, 4.2))
    for j, key in enumerate(keys):
        vals = [100 * ops[key]["metrics"]["rates"][s] for s in scenarios]
        vals.append(100 * ops[key]["metrics"]["fpr"])
        xs = np.arange(n) + j * width
        ax.bar(xs, vals, width * 0.92, color=OP_STYLE[key]["color"],
               label=OP_STYLE[key]["label"])
        for x, v in zip(xs, vals):
            if v > 0:
                ax.text(x, v + 1.5, f"{v:.0f}", ha="center", fontsize=6.5)
    ax.set_xticks(np.arange(n) + width * (len(keys) - 1) / 2)
    ax.set_xticklabels(groups, fontsize=9)
    ax.set_ylabel("flagged windows [%]")
    ax.set_ylim(0, 112)
    ax.axhline(100, lw=0.6, color="0.7")
    ax.legend(fontsize=8, ncol=4, loc="upper center", frameon=False)
    ax.set_title("per-scenario detection rate and false-alarm rate "
                 "(native threshold conventions, scored region)")
    fig.tight_layout()
    fig.savefig(OUT / "benchmark-detection-rates.png", dpi=150)
    plt.close(fig)


def main() -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    windows, _labels, alerts, doc = load()
    plot_features(windows, doc)
    plot_scores(alerts, doc)
    plot_rates(doc)
    for p in sorted(OUT.glob("benchmark-*.png")):
        print(f"wrote {p.relative_to(ROOT)}")


if __name__ == "__main__":
    main()
