#!/usr/bin/env python3
"""Regenerate the benchmark's graphical outputs from lab/data/bench/.

Inputs (lab/data/bench/, gitignored — regenerate with `cd lab && just benchmark`):
    lab/data/bench/windows.csv               featurized benchmark timeline
    lab/data/bench/labels.csv                per-window ground-truth scenario
    lab/data/bench/alerts-{method}.csv       detector outputs (score,alert)
    lab/data/bench/benchmark.json            split, thresholds, metrics, spans

Main output: reports/benchmark-overview.png — human-readable alert map with
one square per 60 s window and plain-English explanations of the strange
traffic. Supporting diagnostic plots: reports/plots/benchmark-*.png.
"""

import json
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
from matplotlib.patches import Patch, Rectangle

ROOT = Path(__file__).resolve().parent.parent
BENCH = ROOT / "lab" / "data" / "bench"
OUT = ROOT / "reports" / "plots"
OVERVIEW = ROOT / "reports" / "benchmark-overview.png"
COLORS = plt.get_cmap("tab10").colors
ALERT = "#dc2626"      # a window the detector considered strange
CLEAR = "#e5e7eb"      # a window the detector did not flag
INK = "#172033"
MUTED = "#56616f"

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


def plot_alert_map(windows, labels, alerts, doc):
    """Operator's view: what changed, and which minutes did each detector flag?

    One 60 s window is one square. Cards are known simulator episodes, not
    independent detections; the detector tiles make full covers and individual
    misses immediately visible. Normal training minutes are intentionally not
    shown; the held-out normal false-alarm check is summarised above them.
    """
    # Traffic-change descriptions in the same order as the benchmark timeline.
    copies = {
        "poll-storm": (
            "POLL STORM",
            "The HMI polls at an abnormally high rate",
            "Requests per minute", "n_req"),
        "write-flood": (
            "WRITE FLOOD",
            "Something is rapidly rewriting the PLC setpoint",
            "Write requests per minute", "n_write_fc"),
        "off-schedule": (
            "OFF-SCHEDULE POLLING",
            "The historian's fixed sweep becomes fast, irregular polling",
            "Pooled poll-gap variation (drops — the slow sweep is gone)", "poll_gap_cv"),
        "rogue-master": (
            "ROGUE MASTER",
            "An unexpected extra client is polling one PLC",
            "Masters seen per minute", "n_masters"),
        "exception-storm": (
            "EXCEPTION STORM",
            "The PLC is rejecting large numbers of requests",
            "Exception responses per minute", "n_except"),
    }
    rows = [
        ("k-means", "kmeans"),
        ("Isolation Forest", "iforest"),
        ("EWMA", "ewma"),
    ]
    episodes = [s["scenario"] for s in doc["scenarios"] if s["scenario"] != "normal"]
    numeric = windows.set_index("window_id").apply(pd.to_numeric, errors="coerce")
    n_train = doc["split"]["n_train"]
    baseline = numeric.iloc[:n_train].mean()

    def fmt(v):
        if abs(v) >= 20:
            return f"{v:.0f}"
        if abs(v) >= 1:
            return f"{v:.1f}"
        return f"{v:.2f}"

    fig = plt.figure(figsize=(14, 10.5), facecolor="white")
    fig.text(0.04, 0.961, "What looked strange in the traffic?",
             fontsize=24, fontweight="bold", color=INK)
    fig.text(0.04, 0.938,
             "Five simulated incidents, minute by minute — the text at left says what changed; "
             "the tiles show what each detector caught.",
             fontsize=11.5, color=MUTED)

    # Legend (figure-space patches so it stays independent of the tiled axes).
    for x, color in [(0.041, ALERT), (0.210, CLEAR)]:
        fig.add_artist(Rectangle((x, 0.905), 0.011, 0.010,
                                 transform=fig.transFigure, facecolor=color,
                                 edgecolor="none"))
    fig.text(0.057, 0.910, "flagged as strange", va="center",
             fontsize=10.5, color=INK)
    fig.text(0.226, 0.910, "not flagged", va="center",
             fontsize=10.5, color=INK)
    fig.text(0.372, 0.910, "each square = one 60-second window",
             va="center", fontsize=10.5, color=MUTED)
    fig.text(0.04, 0.880, "WHY THE TRAFFIC IS STRANGE (baseline → episode)",
             fontsize=9, fontweight="bold", color=MUTED)
    fig.text(0.875, 0.880, "FLAGGED / TOTAL", fontsize=9,
             fontweight="bold", color=MUTED)

    # False alarms against traffic that was not part of training either.
    n_normal = doc["split"]["n_scored_normal"]
    normal_flags = {
        label: int(round(doc["operating_points"][
            "ewma-ooc" if method == "ewma" else method
        ]["metrics"]["fpr"] * n_normal))
        for label, method in rows
    }
    if sum(normal_flags.values()) == 0:
        fig.text(0.04, 0.852,
                 f"✓  Normal-traffic check: all {n_normal} held-out normal minutes "
                 "stayed clean for every detector (no false alarms).",
                 fontsize=11, fontweight="bold", color="#147d4f")
    else:
        detail = "  ·  ".join(f"{label} {n}/{n_normal}" for label, n in normal_flags.items())
        fig.text(0.04, 0.852, "Normal-traffic check — false alarms: " + detail,
                 fontsize=11, fontweight="bold", color="#a16207")

    # Five uniformly-sized cards. Local x=0 is the start of each episode;
    # all scenarios are approximately one hour, so tile sizes match.
    grid_left, grid_width, axis_height = 0.320, 0.520, 0.060
    first_top, step = 0.820, 0.140
    scenario_ids = {s: labels.index[labels == s].to_numpy() for s in episodes}
    max_n = max(len(ids) for ids in scenario_ids.values())
    for card_idx, scenario in enumerate(episodes):
        top = first_top - card_idx * step
        title, description, measure, feature = copies[scenario]
        ids = scenario_ids[scenario]
        n = len(ids)
        color = COLORS[card_idx + 1]

        # A light card boundary plus a colored edge identifies the incident;
        # it does not imply that every square was detected by every method.
        fig.add_artist(Rectangle((0.028, top - 0.125), 0.944, 0.136,
                                 transform=fig.transFigure,
                                 facecolor="#fbfcfd", edgecolor="#e2e8f0",
                                 lw=0.8, zorder=-5))
        fig.add_artist(Rectangle((0.028, top - 0.125), 0.004, 0.136,
                                 transform=fig.transFigure,
                                 facecolor=color, edgecolor="none", zorder=-4))
        fig.text(0.040, top, title, fontsize=13, fontweight="bold", color=color,
                 va="center")
        fig.text(0.040, top - 0.021, description, fontsize=10.5,
                 color=INK, va="center")
        fig.text(0.040, top - 0.042,
                 f"{measure}: {fmt(baseline[feature])} → {fmt(numeric.loc[ids, feature].mean())}",
                 fontsize=10.5, fontweight="bold", color=INK, va="center")

        ax = fig.add_axes([grid_left, top - 0.121, grid_width, axis_height])
        ax.set_facecolor("none")
        for spine in ax.spines.values():
            spine.set_visible(False)
        ax.set_xlim(-0.5, max_n - 0.5)
        ax.set_ylim(-0.60, 2.55)
        ax.set_yticks([2, 1, 0], [label for label, _method in rows])
        ax.tick_params(axis="y", length=0, pad=9, labelsize=9.5, colors=INK)
        xticks = np.arange(0, max_n, 10)
        ax.set_xticks(xticks)
        ax.tick_params(axis="x", length=0, pad=6, labelsize=9,
                       labelbottom=card_idx == len(episodes) - 1, colors=MUTED)
        ax.set_xticks(xticks, minor=False)
        # The whole background is the known injected incident; the tiles in
        # front encode actual detector decisions.
        ax.axvspan(-0.5, n - 0.5, color=color, alpha=0.055, lw=0, zorder=0)

        for row_idx, (_label, method) in enumerate(rows):
            y = 2 - row_idx
            flagged = (alerts[method].loc[ids, "score"] > 0 if method == "ewma"
                       else alerts[method].loc[ids, "alert"] == 1).to_numpy()
            for x, is_flagged in enumerate(flagged):
                ax.barh(y, 0.92, left=x - 0.46, height=0.67,
                        color=ALERT if is_flagged else CLEAR,
                        edgecolor="white", linewidth=0.6, zorder=2)
            n_flagged = int(flagged.sum())
            ax.text(1.065, y, f"{n_flagged} / {n}",
                    transform=ax.get_yaxis_transform(), va="center", ha="left",
                    fontsize=10, fontweight="bold" if n_flagged == n else "normal",
                    color=ALERT if n_flagged else MUTED, clip_on=False)

    fig.text(grid_left, 0.105, "minutes since the start of each episode",
             fontsize=10, color=MUTED)
    fig.text(0.04, 0.070,
             f"The first {n_train} normal minutes train every detector and are not shown. "
             "Incidents run back-to-back: a boundary square can include both normal and attack traffic.",
             fontsize=9.2, color=MUTED)
    fig.text(0.04, 0.050,
             "EWMA red = at least one control chart outside its limits during that minute; "
             "its separate alarm panel sends one latched alarm per incident rather than one per minute.",
             fontsize=9.2, color=MUTED)
    fig.text(0.04, 0.025,
             f"Offline Modbus/TCP benchmark · seed {doc['params']['seed']} · "
             "Reproduce with: cd lab && just benchmark",
             fontsize=9.2, color=MUTED)
    fig.savefig(OVERVIEW, dpi=150)
    plt.close(fig)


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
    windows, labels, alerts, doc = load()
    plot_alert_map(windows, labels, alerts, doc)
    plot_features(windows, doc)
    plot_scores(alerts, doc)
    plot_rates(doc)
    print(f"wrote {OVERVIEW.relative_to(ROOT)}")
    for p in sorted(OUT.glob("benchmark-*.png")):
        print(f"wrote {p.relative_to(ROOT)}")


if __name__ == "__main__":
    main()
